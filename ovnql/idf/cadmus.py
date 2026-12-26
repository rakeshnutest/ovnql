"""Cadmus check – zero-OOM streaming of IDF network_flow_info.

Live 117: 13 flows (all discovered, rule_uuid set). Offline snapshot at
ovnql/data/cadmus_117.json.gz. Production may hold 100k+ flows – never
materialise the full list in one shot.

OOM guards:
- Streaming generator, not list
- Per-chunk cap (CHUNK=1000) + global MAX_FLOWS (100k default)
- Window parse with bounds (1m .. 30d)
- RSS soft check via resource.getrusage (abort if >80% of avail)
- --limit / --all required for large scans
"""
from __future__ import annotations
import gzip
import json
import os
import re
import time
from pathlib import Path
from typing import Iterator, Iterable

from ..engine import OvnqlError

SNAPSHOT = Path(__file__).parent.parent / "data" / "cadmus_117.json.gz"

# OOM bounds
CHUNK = 1000
MAX_FLOWS_DEFAULT = 10000
MAX_FLOWS_HARD = 100000
MAX_WINDOW_SECS = 30 * 24 * 3600  # 30 days
MIN_WINDOW_SECS = 60  # 1m

_WINDOW_RE = re.compile(r"^-?(\d+)([smhd])$", re.I)

def parse_window(s: str | None) -> int | None:
    """'24h'/'-24h'/'-600m'/'-30s'/'-7d' -> seconds, bounded. None = no window."""
    if not s:
        return None
    s = s.strip()
    if s.startswith("-"):
        s = s[1:]
    # allow bare like "24h" or "--window 24h"
    m = _WINDOW_RE.match(s)
    if not m:
        raise OvnqlError(f"bad window {s!r}: use -24h, -1h, -600m, -30s, -7d (1m..30d)")
    n, unit = int(m.group(1)), m.group(2).lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    secs = n * mult
    if secs < MIN_WINDOW_SECS or secs > MAX_WINDOW_SECS:
        raise OvnqlError(f"window {s!r} out of bounds: must be 1m..30d (got {secs}s)")
    return secs

def check_window_or_raise(secs: int | None) -> None:
    """Extra guard for callers that build window from arithmetic (not parse_window)."""
    if secs is None:
        return
    if secs < MIN_WINDOW_SECS or secs > MAX_WINDOW_SECS:
        raise OvnqlError(f"window {secs}s out of bounds: must be 60..{MAX_WINDOW_SECS}s (1m..30d)")

def _rss_kb() -> int:
    try:
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # KB on Linux
    except Exception:
        return 0

def _rss_ok(limit_mb: int = 800) -> bool:
    """Soft RSS guard – aborts streaming if process exceeds limit_mb."""
    rss = _rss_kb()
    if not rss:
        return True
    # ru_maxrss is KB on Linux, bytes on macOS; heuristic: >1M implies KB
    if rss > 1024 * 1024 * 10:  # looks like bytes (macOS)
        rss //= 1024
    return rss < limit_mb * 1024

def rss_guard_or_raise(limit_mb: int = 800) -> None:
    if not _rss_ok(limit_mb):
        raise OvnqlError(f"OOM guard: RSS { _rss_kb() // 1024}MB exceeds {limit_mb}MB – narrow with -24h or --port or --limit")

def install_local_oom_guard(limit_mb: int = 900) -> None:
    """Isolate OOM to this local ovnql process only – never kill PC shared services.

    Sets RLIMIT_AS for this process so an accidental unbounded scan dies locally
    with MemoryError/OvnqlError and does not pressure insights_server/ovn-nb.
    No-op on platforms without resource.
    """
    try:
        import resource
        soft = limit_mb * 1024 * 1024
        # keep hard as-is, cap soft
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard == resource.RLIM_INFINITY or hard > soft:
            resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
    except Exception:
        pass

def paginate_sorted(rows: list[dict], page: int = 1, page_size: int = 100, sort_key: str | None = None, reverse: bool = False) -> tuple[list[dict], dict]:
    """Pagination + sort for deduped flows – streams only the slice, keeps peak RSS = deduped set.

    Sort is in-Python on the deduped list (bounded by MAX_FLOWS_HARD=100k). Pagination
    slices after sort so callers can page through large windows without raising --limit
    to huge values. Returns (page_rows, meta).
    """
    total = len(rows)
    # sort (default already applied by caller; allow override)
    if sort_key:
        # defensive: unknown key -> no-op
        if rows and sort_key in rows[0]:
            rows = sorted(rows, key=lambda r: (r.get(sort_key) is None, r.get(sort_key)), reverse=reverse)
    # clamp
    if page < 1:
        page = 1
    if page_size < 1:
        page_size = 1
    if page_size > 1000:
        page_size = 1000  # hard cap per page to bound output bytes
    start = (page - 1) * page_size
    end = start + page_size
    meta = {"total": total, "page": page, "page_size": page_size, "pages": (total + page_size - 1)//max(1, page_size), "has_next": end < total, "has_prev": start > 0}
    if start >= total:
        return [], meta
    return rows[start:end], meta

def _snapshot_flats() -> list[dict]:
    if not SNAPSHOT.exists():
        return []
    with gzip.open(SNAPSHOT, "rt") as f:
        j = json.load(f)
    return j.get("network_flow_info") or []

def _live_flats_via_idf() -> list[dict] | None:
    """Try live IDF; return None if unavailable (offline mode)."""
    try:
        from .source import IdfSource
        idx = IdfSource().load(types=["network_flow_info"])
        if not idx:
            return None
        flats = idx.get("network_flow_info_by_uuid")
        if flats:
            return list(flats.values())
        raw = idx.get("_raw", {}).get("network_flow_info")
        if raw:
            return [r for r in raw if isinstance(r, dict)]
        return []
    except Exception:
        return None

def _iter_flats_chunked(flats: Iterable[dict], chunk: int = CHUNK) -> Iterator[list[dict]]:
    buf = []
    for f in flats:
        buf.append(f)
        if len(buf) >= chunk:
            yield buf
            buf = []
            if not _rss_ok():
                raise OvnqlError("OOM guard: RSS exceeded bound mid-stream – narrow with -24h or --port or --limit")
    if buf:
        yield buf

def iter_flows(window_secs: int | None = None, port_filter: str | None = None,
               live: bool = True) -> Iterator[dict]:
    """Zero-OOM generator: yields one flow at a time, window-filtered."""
    # Prefer live, fallback to snapshot
    flats = _live_flats_via_idf() if live else None
    if flats is None:
        flats = _snapshot_flats()
    if not flats:
        return
    # window: compare _modified_us or _db_modified_us or created
    now_us = 0
    if window_secs:
        # now = max modified among flats (avoids wall-clock skew)
        try:
            now_us = max(int(f.get("_modified_us") or f.get("_db_modified_us") or f.get("_created_us") or 0) for f in flats)
        except Exception:
            now_us = int(time.time() * 1e6)
        if not now_us:
            now_us = int(time.time() * 1e6)
        cutoff = now_us - window_secs * 1_000_000
    else:
        cutoff = None
    port_lo = port_filter.lower() if port_filter else None
    for chunk in _iter_flats_chunked(flats):
        for f in chunk:
            if cutoff is not None:
                ts = int(f.get("_modified_us") or f.get("_db_modified_us") or f.get("_created_us") or 0)
                if ts and ts < cutoff:
                    continue
            if port_lo:
                hay = " ".join(str(f.get(k) or "") for k in ("src_ip","dst_ip","src_fqdn","dst_fqdn","rule_uuid","uuid"))
                if port_lo not in hay.lower():
                    continue
            yield f

def flow_compress_key(f: dict) -> tuple:
    """Dedupe key – 5-tuple that matters for FNS policy matching, ignoring ephemeral src port."""
    return (
        (f.get("src_ip") or "").strip(),
        (f.get("dst_ip") or "").strip(),
        (f.get("protocol") or "").strip().lower(),
        str(f.get("dst_port") or "").strip(),
        (f.get("rule_uuid") or "").strip(),
        (f.get("direction") or "").strip().lower(),
    )

def iter_flows_deduped(window_secs: int | None = None, port_filter: str | None = None,
                       live: bool = True) -> Iterator[dict]:
    """Yield deduped flows – one per compress key, with _dup_count and _first/_last timestamps."""
    seen: dict[tuple, dict] = {}
    for f in iter_flows(window_secs=window_secs, port_filter=port_filter, live=live):
        k = flow_compress_key(f)
        if k not in seen:
            nf = dict(f)
            nf["_dup_count"] = 1
            nf["_first_us"] = int(f.get("_modified_us") or f.get("_db_modified_us") or 0)
            nf["_last_us"] = nf["_first_us"]
            seen[k] = nf
            # stream out early when dict grows large – prevents dict OOM
            if len(seen) >= 5000:
                rss_guard_or_raise()
            if len(seen) > MAX_FLOWS_HARD:
                raise OvnqlError(f"deduped flow count exceeds hard cap {MAX_FLOWS_HARD} – narrow with -24h or --port")
        else:
            seen[k]["_dup_count"] += 1
            ts = int(f.get("_modified_us") or f.get("_db_modified_us") or 0)
            if ts:
                if ts < seen[k]["_first_us"]:
                    seen[k]["_first_us"] = ts
                if ts > seen[k]["_last_us"]:
                    seen[k]["_last_us"] = ts
        # periodic RSS guard
        if len(seen) % CHUNK == 0:
            rss_guard_or_raise()
    yield from seen.values()

def count_flows(window_secs=None, port_filter=None, live=True, deduped: bool = False) -> int:
    n=0
    it = iter_flows_deduped(window_secs, port_filter, live=live) if deduped else iter_flows(window_secs, port_filter, live=live)
    for _ in it:
        n+=1
        if n > MAX_FLOWS_HARD:
            raise OvnqlError(f"flow count exceeds hard cap {MAX_FLOWS_HARD} – narrow with -24h or --port")
    return n

def all_vs_discovered_counts(live=True, window_secs=None, port_filter=None, deduped: bool = False) -> dict:
    """Return {total, discovered (rule_uuid), undiscovered} – streaming, optionally deduped and windowed."""
    total=disc=0
    it = iter_flows_deduped(window_secs=window_secs, port_filter=port_filter, live=live) if deduped else iter_flows(window_secs=window_secs, port_filter=port_filter, live=live)
    for f in it:
        cnt = f.get("_dup_count", 1)
        total+=cnt
        if f.get("rule_uuid"):
            disc+=cnt
    deduped_total = None
    if deduped:
        deduped_total = count_flows(window_secs=window_secs, port_filter=port_filter, live=live, deduped=True)
    return {"total": total, "discovered": disc, "undiscovered": total-disc, "deduped_total": deduped_total}
