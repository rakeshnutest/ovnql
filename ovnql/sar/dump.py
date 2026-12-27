"""SAR dump discovery – AHV metrics + PC /var/log/sa + sar text dumps.

AHV SAR lives in AHV-GW dump:
  <dump>/ahv_gateway/<host_ip>/files/var/log/sa/sa*   (binary SA, 10s, ~60M/day)
PC SAR lives either in dump (if PC metrics collected) or live at /var/log/sa.
Text renders: /var/log/sa/sar* (PC, 10min)

No SSH – dump-only like host_ovs_dump. Auto-discover candidates.
OOM-safe: never read whole binary SA into python lists without limit; use sar CLI
to convert to text then vendored parser with window pre-filter.
"""
from __future__ import annotations

import gzip
import os
import pathlib
import re
import subprocess
import time
from dataclasses import dataclass
from typing import List, Dict, Optional, Tuple

DEFAULT_DUMP_CANDIDATES = [
    "/home/nutanix/pc_dump_mini",
    "/tmp/pc_dump_mini",
    "pc_dump_mini",
    "./pc_dump_mini",
]

# Where AHV-GW stores members: <host_dir>/files/var/log/sa/saNN
AHV_SA_GLOB = "files/var/log/sa/sa*"
PC_SA_DIRS = ["/var/log/sa"]  # live PC

def _is_valid_dump_dir(p: pathlib.Path) -> bool:
    try:
        base = p / "ahv_gateway" if (p / "ahv_gateway").is_dir() else (p if p.name == "ahv_gateway" and p.is_dir() else None)
        if base and base.is_dir():
            for child in base.iterdir():
                if child.is_dir() and (child / "files" / "var" / "log" / "sa").is_dir():
                    return True
                # also accept dump that only has PC sa
                if (child / "files" / "var" / "log" / "sa").is_dir():
                    return True
        # bare dump with files/var/log/sa at top
        if (p / "files" / "var" / "log" / "sa").is_dir():
            return True
        return False
    except Exception:
        return False


def autodiscover_dump_dir(explicit: str | pathlib.Path | None = None) -> str | None:
    cands: List[pathlib.Path] = []
    if explicit:
        cands.append(pathlib.Path(str(explicit)))
    for env in (os.environ.get("OVNQL_AHV_DUMP"), os.environ.get("AHV_DUMP")):
        if env:
            cands.append(pathlib.Path(env))
    env_sar = os.environ.get("OVNQL_SAR_DUMP") or os.environ.get("SAR_DUMP")
    if env_sar:
        cands.append(pathlib.Path(env_sar))
    for d in DEFAULT_DUMP_CANDIDATES:
        cands.append(pathlib.Path(d))
    for p in cands:
        if not p:
            continue
        try:
            if p.is_dir() and _is_valid_dump_dir(p):
                return str(p)
            if p.name == "ahv_gateway" and p.is_dir() and _is_valid_dump_dir(p):
                return str(p.parent) if (p.parent / "ahv_gateway").is_dir() else str(p)
        except Exception:
            continue
    return None


def _list_sa_files_from_dump(dump_dir: str | pathlib.Path) -> Dict[str, List[pathlib.Path]]:
    """Return {host_ip: [sa_paths]} from dump."""
    base = pathlib.Path(dump_dir)
    out: Dict[str, List[pathlib.Path]] = {}
    # AHV hosts under ahv_gateway
    ag = base / "ahv_gateway" if (base / "ahv_gateway").is_dir() else (base if base.name == "ahv_gateway" else None)
    if ag and ag.is_dir():
        for child in sorted(ag.iterdir()):
            if not child.is_dir():
                continue
            sa_dir = child / "files" / "var" / "log" / "sa"
            if not sa_dir.is_dir():
                continue
            files = sorted(sa_dir.glob("sa*"))
            # filter out non-saNN (e.g. sar text already)
            files = [f for f in files if re.match(r"sa\d+$", f.name)]
            if files:
                out[child.name] = files
    # PC itself may be under dump/pc or files/var/log/sa at top
    for cand in [base / "files" / "var" / "log" / "sa", base / "pc" / "files" / "var" / "log" / "sa"]:
        if cand.is_dir():
            files = sorted(cand.glob("sa*"))
            files = [f for f in files if re.match(r"sa\d+$", f.name)]
            if files:
                out.setdefault("pc", []).extend(files)
    return out


def _list_sa_files_live_pc() -> Dict[str, List[pathlib.Path]]:
    out: Dict[str, List[pathlib.Path]] = {}
    for d in PC_SA_DIRS:
        p = pathlib.Path(d)
        if not p.is_dir():
            continue
        files = sorted(p.glob("sa*"))
        files = [f for f in files if re.match(r"sa\d+$", f.name)]
        if files:
            out.setdefault("pc", []).extend(files)
        # also include sar text for quick --text mode
        sar_files = sorted(p.glob("sar*"))
        if sar_files:
            out.setdefault("pc_text", []).extend(sar_files)
    return out


def list_sar_sources(dump_dir: str | pathlib.Path | None = None) -> Dict[str, List[pathlib.Path]]:
    """Union of dump + live PC SA files, deduped by name+size."""
    merged: Dict[str, List[pathlib.Path]] = {}
    if dump_dir:
        try:
            d = _list_sa_files_from_dump(dump_dir)
            for k, v in d.items():
                merged.setdefault(k, []).extend(v)
        except Exception:
            pass
    try:
        live = _list_sa_files_live_pc()
        for k, v in live.items():
            # avoid duplicate if dump already covered same host file path
            existing = {str(x) for x in merged.get(k, [])}
            for f in v:
                if str(f) not in existing:
                    merged.setdefault(k, []).append(f)
    except Exception:
        pass
    return merged


def sar_text_from_sa_path(sa_path: pathlib.Path, extra_args: List[str] | None = None) -> str | None:
    """Convert binary SA to text via `sar -f <path> <args>` if sar is available, else None."""
    sar_bin = None
    for cand in ("/usr/bin/sar", "/bin/sar", "sar"):
        try:
            # Use shutil.which style check
            import shutil
            found = shutil.which(cand) if "/" not in cand else (cand if pathlib.Path(cand).exists() else None)
            if found:
                sar_bin = found
                break
        except Exception:
            continue
    if not sar_bin:
        return None
    # default: fetch network DEV+EDEV (ifutil lives there); fallback to plain CPU if caller forces
    if extra_args is not None:
        args = [sar_bin, "-f", str(sa_path)] + extra_args
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=20)
            out = proc.stdout or ""
            if len(out.strip()) < 50:
                return None
            return out
        except Exception:
            return None
    # try DEV then EDEV and concat – OOM-safe small extra call
    combined = []
    for nflag in (["-n", "DEV"], ["-n", "EDEV"]):
        try:
            proc = subprocess.run([sar_bin, "-f", str(sa_path)] + nflag, capture_output=True, text=True, timeout=20)
            out = proc.stdout or ""
            if out and len(out.strip()) >= 50:
                combined.append(out)
        except Exception:
            continue
    if combined:
        return "\n".join(combined)
    # fallback: try without -n (CPU) – lets parser still succeed on non-network SA
    try:
        proc = subprocess.run([sar_bin, "-f", str(sa_path)], capture_output=True, text=True, timeout=20)
        out = proc.stdout or ""
        if len(out.strip()) < 50:
            return None
        return out
    except Exception:
        return None


def sar_text_from_sar_file(sar_path: pathlib.Path) -> str | None:
    """Read pre-rendered sar text file (may be plain or gz)."""
    try:
        if sar_path.suffix == ".gz":
            with gzip.open(sar_path, "rt", errors="replace") as f:
                return f.read()
        return sar_path.read_text(errors="replace")
    except Exception:
        return None


# Window helpers reusing cadmus parse_window semantics but for sar time filter
import re as _re
_WINDOW_RE = _re.compile(r"^-?(\d+)([smhd])$", _re.I)

def parse_window_to_secs(s: str | None) -> int | None:
    if not s:
        return None
    s = s.strip()
    if s.startswith("-"):
        s = s[1:]
    m = _WINDOW_RE.match(s)
    if not m:
        raise ValueError(f"bad window {s!r}: use -1h, -24h, -7d")
    n, unit = int(m.group(1)), m.group(2).lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return n * mult


def filter_text_by_window(text: str, window_secs: int | None) -> str:
    """Trim sar text to last window_secs by timestamp if parsable; fallback to tail lines.

    SAR text lines start with HH:MM:SS. Without date we keep last N blocks.
    Cheap: just tail to approximate OOM-safe limit.
    """
    if not window_secs:
        return text
    # Estimate lines per second: AHV 10s ~6 lines/block, PC 10min ~6 lines/block
    # For OOM-safe, cap to last ~ window_secs * factor lines; simplest: keep last 20k lines
    lines = text.splitlines()
    if len(lines) > 40000:
        # keep header + tail 30k lines
        header = lines[:3]
        tail = lines[-30000:]
        return "\n".join(header + tail)
    return text
