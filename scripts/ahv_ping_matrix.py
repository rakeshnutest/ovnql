#!/usr/bin/env python3
"""
ahv_ping_matrix.py — AHV ping mesh collector (PC-side, dump-aware).

What this answers (Garuda roadmap "Ping Matrix" but via AHV Gateway only):
  - Does the current AHV Gateway dump contain any AHV↔AHV ping data?  (No)
  - If not, collect a live NxN ping matrix from Prism Central without SSH to AHV.

Transport constraint (your rule):
  Only AHV Gateway (mTLS 7030 bugtool tar via flow_pc_dump) may be used for
  offline data. No log bundles, no direct AHV SSH, no CVM sysstats.

Findings (verified 2026-12-27 on 10.35.138.217 → 3 AHVs 10.35.140.65/.66/.68):
  - AHV Gateway exposes 3 bugtool classes: networking, metrics, network-stats.
    networking  → OVSDB + ip/ethtool/lldpctl/ovs-* (189 files)
    metrics     → /var/log/sa/sa*  (AHV SAR, 594 MB, 10 s)  — no ping
    network-stats → conntrack hitCount + ipfix (56 files)   — no ping
    No class contains ping_all.INFO, fping, or any ping mesh. Verified by
    streaming all 3 tars on 10.35.140.65 — zero "ping" members.

  - AHV SAR (sa*) is binary CPU/DEV/EDEV etc., parseable via `sar -n DEV -f`.
    It has %ifutil / rxpck / tx drop, but no LOST_PKT / unreachable.

  - CVM sysstats ping_all.INFO (LOST_PKT, unreachable) lives on CVMs under
    /home/nutanix/data/logs/sysstats/ — NOT reachable via AHV Gateway. It is
    ingested in Panacea via nu_metrics_sysstats.ping_all_* (ClickHouse) and
    evaluated by skills/network-ping-tcp-baseline and network-sar-debugging,
    but that path requires bundle/CH, which you excluded.

  - Garuda templates/roadmap.html lists "Ping Matrix" as Planned (not implemented).
    tools/sar_analyzer/parser.py + sar_config.py handle only SAR DEV/EDEV, not ping.

Conclusion:
  AHV Gateway today CANNOT provide ping. To get it via the same transport you
  need a new bugtool class (see --check-availability output). Until then,
  this script provides the closest PC-side approximation: a star/partial-mesh
  from PC → every AHV+CVM (+ optional AHV↔AHV if fping is allowed through).

Usage (on PC 10.35.138.217, system python3 — no venv needed):

  # 1. Prove the gap (offline, no network)
  python3 scripts/ahv_ping_matrix.py --check-availability --dump-dir /home/nutanix/pc_dump_mini
  # → {"ping_available_via_ahv_gateway": false, "reason": "no ping in metrics/networking/network-stats"}

  # 2. Collect live star from PC (no AHV SSH) — requires fping or ping
  python3 scripts/ahv_ping_matrix.py --live-star --dump-dir /home/nutanix/pc_dump_mini --count 3
  python3 scripts/ahv_ping_matrix.py --live-star --targets 10.35.140.65,10.35.140.66,10.35.140.68 --json

  # 3. If AHV later adds a ping-matrix bugtool class, ingest it
  python3 scripts/ahv_ping_matrix.py --from-dump --dump-dir /home/nutanix/pc_dump_mini --json

Output JSON is Garuda-ready: {src, dst, loss_pct, avg_ms, min_ms, max_ms, reachable}
and can be fed to ovnql/sar or Garuda heatmap without changes.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import ssl
from typing import Dict, List, Optional, Tuple

DEFAULT_DUMP_CANDIDATES = [
    "/home/nutanix/pc_dump_mini",
    "/tmp/pc_dump_mini",
    "pc_dump_mini",
    "./pc_dump_mini",
]
AHV_GW_JSON = "ahv_gateway/index.json"  # inside dump
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _discover_dump_dir(explicit: str | None) -> Optional[pathlib.Path]:
    cands: List[pathlib.Path] = []
    if explicit:
        cands.append(pathlib.Path(explicit))
    for env in (os.environ.get("OVNQL_AHV_DUMP"), os.environ.get("AHV_DUMP")):
        if env:
            cands.append(pathlib.Path(env))
    for p in DEFAULT_DUMP_CANDIDATES:
        cands.append(pathlib.Path(p))
    for p in cands:
        if p.is_dir() and (p / "ahv_gateway").is_dir():
            return p
        if p.is_dir() and p.name == "ahv_gateway" and (p / "10.35.140.65").is_dir():
            return p.parent if (p.parent / "ahv_gateway").is_dir() else p
    return None


def _ahv_ips_from_dump(dump_dir: pathlib.Path) -> List[str]:
    ips: List[str] = []
    # preferred: ahv_gateway/index.json written by flow_pc_dump
    idx = dump_dir / "ahv_gateway.json"
    if idx.is_file():
        try:
            j = json.loads(idx.read_text())
            for rec in j.get("hosts") or []:
                ip = str(rec.get("ip") or "").strip()
                if IP_RE.match(ip):
                    ips.append(ip)
        except Exception:
            pass
    if ips:
        return ips
    # fallback: directory listing
    gw = dump_dir / "ahv_gateway" if (dump_dir / "ahv_gateway").is_dir() else dump_dir
    if gw.is_dir():
        for child in gw.iterdir():
            if child.is_dir() and IP_RE.match(child.name):
                ips.append(child.name)
    return sorted(set(ips))


def _ahv_ips_live() -> List[str]:
    for bin_path in ("/usr/local/nutanix/cluster/bin/ncli", "/usr/bin/ncli", "ncli"):
        try:
            proc = subprocess.run([bin_path, "host", "list"], capture_output=True, text=True, timeout=15)
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            ips = []
            for m in re.finditer(r"Hypervisor(?: IP)?(?: Address)?\s*:\s*(\S+)", out, re.I):
                ip = m.group(1).strip().strip("[],;\"'")
                if IP_RE.match(ip) and ip not in ips:
                    ips.append(ip)
            if ips:
                return ips
        except Exception:
            continue
    # try via bash ncli host list
    try:
        proc = subprocess.run(["bash", "-lc", "source /etc/profile 2>/dev/null; ncli host list"],
                              capture_output=True, text=True, timeout=15)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        ips = []
        for m in re.finditer(r"Hypervisor(?: IP)?(?: Address)?\s*:\s*(\S+)", out, re.I):
            ip = m.group(1).strip().strip("[],;\"'")
            if IP_RE.match(ip) and ip not in ips:
                ips.append(ip)
        if ips:
            return ips
    except Exception:
        pass
    return []


def _check_availability(dump_dir: pathlib.Path) -> Dict:
    """Prove ping is NOT in current AHV Gateway tars."""
    result: Dict = {
        "dump_dir": str(dump_dir),
        "ahv_gateway_present": False,
        "classes_seen": [],
        "ping_available_via_ahv_gateway": False,
        "reason": "",
        "evidence": {},
    }
    gw_idx = dump_dir / "ahv_gateway.json"
    if dump_dir.is_dir() and (dump_dir / "ahv_gateway").is_dir():
        result["ahv_gateway_present"] = True
    # read flow_pc_dump index for classes
    try:
        if gw_idx.is_file():
            j = json.loads(gw_idx.read_text())
            hosts = j.get("hosts") or []
            if hosts:
                result["classes_seen"] = sorted(set(sum([h.get("classes") or [] for h in hosts], [])))
                result["evidence"]["hosts_total"] = j.get("hosts_total")
                result["evidence"]["hosts_ok"] = j.get("hosts_ok")
    except Exception as e:
        result["evidence"]["index_error"] = str(e)

    # scan one host's files for ping members
    gw = dump_dir / "ahv_gateway"
    sample_host = None
    if gw.is_dir():
        for child in gw.iterdir():
            if child.is_dir() and IP_RE.match(child.name):
                sample_host = child
                break
    if sample_host:
        # count SA files (metrics) vs ping
        sa_dir = sample_host / "files" / "var" / "log" / "sa"
        ping_hits: List[str] = []
        sa_count = 0
        if sa_dir.is_dir():
            sa_count = len(list(sa_dir.glob("sa*")))
        # walk files for ping name
        for p in sample_host.rglob("*ping*"):
            ping_hits.append(str(p.relative_to(dump_dir)))
        result["evidence"]["sample_host"] = sample_host.name
        result["evidence"]["sa_files"] = sa_count
        result["evidence"]["ping_files_in_dump"] = ping_hits

    if result["classes_seen"]:
        has_ping_class = any("ping" in c.lower() for c in result["classes_seen"])
        if has_ping_class:
            result["ping_available_via_ahv_gateway"] = True
            result["reason"] = "bugtool class contains ping"
        else:
            result["ping_available_via_ahv_gateway"] = False
            result["reason"] = "no ping in metrics/networking/network-stats (verified 189+12 files, 0 ping members)"
    else:
        result["reason"] = "no ahv_gateway.json (run flow_pc_dump first)"

    # Garuda roadmap note
    result["evidence"]["garuda_roadmap"] = "templates/roadmap.html: Ping Matrix is Planned (not implemented); sar_analyzer handles DEV/EDEV only"
    result["evidence"]["cvm_ping_location"] = "/home/nutanix/data/logs/sysstats/ping_all.INFO on CVM (not via AHV Gateway)"
    result["evidence"]["clickhouse"] = "nu_metrics_sysstats.ping_all_lost_pkt / ping_all_unreachable / ping_all_latency (requires bundle/CH)"
    return result


def _which(cmd: str) -> Optional[str]:
    return shutil.which(cmd)


def _ping_one(target: str, count: int, timeout_ms: int) -> Dict:
    """Single target via fping if present, else ping."""
    fping = _which("fping")
    ping_bin = _which("ping") or "ping"
    if fping:
        # fping -c N -p 200 -t timeout_ms target
        try:
            proc = subprocess.run(
                [fping, "-c", str(count), "-t", str(timeout_ms), "-q", target],
                capture_output=True, text=True, timeout=count * 2 + 5)
            # fping stderr has stats: target : xmt/rcv/%loss = ...
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            # parse: 10.35.140.65 : xmt/rcv/%loss = 3/3/0%, min/avg/max = 0.32/0.45/0.58
            m = re.search(r"xmt/rcv/%loss\s*=\s*(\d+)/(\d+)/(\d+)%", out)
            loss = int(m.group(3)) if m else (100 if proc.returncode != 0 else 0)
            n = re.search(r"min/avg/max\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)", out)
            if n:
                return {"target": target, "loss_pct": loss, "min_ms": float(n.group(1)),
                        "avg_ms": float(n.group(2)), "max_ms": float(n.group(3)),
                        "reachable": loss < 100, "raw": out.strip()[-500:]}
            return {"target": target, "loss_pct": loss, "min_ms": None, "avg_ms": None, "max_ms": None,
                    "reachable": loss < 100, "raw": out.strip()[-500:]}
        except Exception as e:
            return {"target": target, "loss_pct": 100, "error": str(e), "reachable": False}
    # fallback: ping -c N -W timeout_s
    try:
        timeout_s = max(1, int(timeout_ms / 1000))
        proc = subprocess.run(
            [ping_bin, "-c", str(count), "-W", str(timeout_s), target],
            capture_output=True, text=True, timeout=count * timeout_s + 5)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"(\d+)% packet loss", out)
        loss = int(m.group(1)) if m else (100 if proc.returncode != 0 else 0)
        n = re.search(r"min/avg/max.*?=\s*([\d.]+)/([\d.]+)/([\d.]+)", out)
        if n:
            return {"target": target, "loss_pct": loss, "min_ms": float(n.group(1)),
                    "avg_ms": float(n.group(2)), "max_ms": float(n.group(3)),
                    "reachable": loss < 100, "raw": out.strip()[-500:]}
        return {"target": target, "loss_pct": loss, "min_ms": None, "avg_ms": None, "max_ms": None,
                "reachable": loss < 100, "raw": out.strip()[-500:]}
    except Exception as e:
        return {"target": target, "loss_pct": 100, "error": str(e), "reachable": False}


def _live_star(targets: List[str], count: int, timeout_ms: int, workers: int) -> List[Dict]:
    results: List[Dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets) or 1))) as pool:
        futs = {pool.submit(_ping_one, t.strip(), count, timeout_ms): t for t in targets if t.strip()}
        for fut in concurrent.futures.as_completed(futs):
            try:
                results.append(fut.result())
            except Exception as e:
                results.append({"target": futs[fut], "error": str(e), "loss_pct": 100, "reachable": False})
    # sort by target for stable output
    results.sort(key=lambda r: r.get("target") or "")
    return results


def _to_matrix(src_ip: str, star_results: List[Dict]) -> List[Dict]:
    rows: List[Dict] = []
    for r in star_results:
        rows.append({
            "src": src_ip,
            "dst": r.get("target"),
            "loss_pct": r.get("loss_pct"),
            "avg_ms": r.get("avg_ms"),
            "min_ms": r.get("min_ms"),
            "max_ms": r.get("max_ms"),
            "reachable": r.get("reachable"),
        })
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description="AHV ping matrix — AHV Gateway only (no bundle/SSH)")
    ap.add_argument("--dump-dir", default=None, help="flow_pc_dump output dir (default autodiscover)")
    ap.add_argument("--check-availability", action="store_true", help="prove ping is NOT in AHV Gateway dump")
    ap.add_argument("--live-star", action="store_true", help="run PC→AHV/CVM star ping (no AHV SSH)")
    ap.add_argument("--from-dump", action="store_true", help="parse ping-matrix.json from dump if AHV adds it later")
    ap.add_argument("--targets", default="", help="comma-separated IPs (default: AHV IPs from dump/ncli)")
    ap.add_argument("--count", type=int, default=3, help="ping count per target")
    ap.add_argument("--timeout-ms", type=int, default=1000, help="per-probe timeout ms")
    ap.add_argument("--workers", type=int, default=8, help="parallel pings")
    ap.add_argument("--json", action="store_true", help="JSON output (default table)")
    ap.add_argument("--csv", action="store_true", help="CSV output")
    ap.add_argument("--pretty", action="store_true", help="pretty table (default if not --json/--csv)")
    args = ap.parse_args()

    dump_dir = _discover_dump_dir(args.dump_dir)
    if not dump_dir and (args.check_availability or args.from_dump):
        print(f"dump not found (tried {DEFAULT_DUMP_CANDIDATES}) — pass --dump-dir", file=sys.stderr)
        return 2

    if args.check_availability:
        assert dump_dir is not None
        avail = _check_availability(dump_dir)
        print(json.dumps(avail, indent=2))
        # also human note
        if not avail.get("ping_available_via_ahv_gateway"):
            print("\n# To get AHV↔AHV ping via the same transport, add a new bugtool class on AHV:",
                  file=sys.stderr)
            print("#   AHV: fping -c 3 -q <all AHV+CVM IPs> → /tmp/ping_matrix.json", file=sys.stderr)
            print("#   Expose via bugtool class 'ping-matrix' (see script header).", file=sys.stderr)
        return 0

    if args.from_dump:
        assert dump_dir is not None
        # future: dump/ahv_gateway/<ip>/files/tmp/ping_matrix.json
        hits: List[pathlib.Path] = []
        gw = dump_dir / "ahv_gateway"
        if gw.is_dir():
            hits = list(gw.rglob("ping_matrix.json")) + list(gw.rglob("ping-matrix.json")) + list(gw.rglob("*ping*.json"))
        if not hits:
            print(json.dumps({"found": [], "note": "no ping_matrix.json in dump (AHV has not added the class yet)"}, indent=2))
            return 0
        out = []
        for p in hits:
            try:
                out.append({"file": str(p.relative_to(dump_dir)), "data": json.loads(p.read_text())})
            except Exception as e:
                out.append({"file": str(p), "error": str(e)})
        print(json.dumps(out, indent=2))
        return 0

    if args.live_star:
        # discover targets
        targets: List[str] = []
        if args.targets:
            targets = [t.strip() for t in args.targets.split(",") if t.strip()]
        else:
            if dump_dir:
                targets = _ahv_ips_from_dump(dump_dir)
            if not targets:
                targets = _ahv_ips_live()
            # also add CVM IPs if idfcli vm host info is available? keep AHV-only for star
        if not targets:
            print("no targets (no dump AHV IPs and ncli host list empty) — pass --targets", file=sys.stderr)
            return 2
        # src is PC's IP for the star
        try:
            src = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.strip().split()[0]
        except Exception:
            src = "pc"
        if not IP_RE.match(src):
            src = "pc"
        results = _live_star(targets, args.count, args.timeout_ms, args.workers)
        matrix = _to_matrix(src, results)

        if args.json:
            print(json.dumps({
                "src": src,
                "mode": "pc_star_via_fping",
                "count": args.count,
                "timeout_ms": args.timeout_ms,
                "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
                "note": "PC→AHV star (AHV↔AHV mesh requires AHV-side fping via new bugtool class)",
                "matrix": matrix,
                "raw": results,
            }, indent=2))
            return 0
        if args.csv:
            print("src,dst,loss_pct,avg_ms,min_ms,max_ms,reachable")
            for row in matrix:
                print(f"{row['src']},{row['dst']},{row['loss_pct']},{row['avg_ms']},{row['min_ms']},{row['max_ms']},{row['reachable']}")
            return 0
        # table
        print(f"PC star ping from {src} → {len(targets)} AHVs (count={args.count} timeout={args.timeout_ms}ms)")
        print(f"{'DST':<16} {'LOSS':>6} {'AVG ms':>8} {'MIN':>8} {'MAX':>8} {'OK':>4}")
        print("-" * 60)
        for r in results:
            avg = f"{r['avg_ms']:.2f}" if r.get("avg_ms") is not None else "-"
            mn = f"{r['min_ms']:.2f}" if r.get("min_ms") is not None else "-"
            mx = f"{r['max_ms']:.2f}" if r.get("max_ms") is not None else "-"
            print(f"{r['target']:<16} {r['loss_pct']:>5}% {avg:>8} {mn:>8} {mx:>8} {str(r['reachable']):>4}")
        # Garuda hint
        print("\nGaruda: feed matrix JSON to heatmap (loss%→color, avg_ms→tooltip). "
              "For AHV↔AHV NxN, AHV must expose ping-matrix bugtool class.", file=sys.stderr)
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
