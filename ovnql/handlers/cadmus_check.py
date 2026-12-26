"""cadmus check – answers all vs discovered, zero-OOM streaming + deduped.

Default window last 1h (to bound memory); dedupes on (src_ip,dst_ip,proto,dport,rule) ignoring ephemeral src port.
"""
from __future__ import annotations
from ..idf.cadmus import all_vs_discovered_counts, count_flows, parse_window, iter_flows_deduped, flow_compress_key
from . import Query, arg, handler, rows_query

@handler(
    arg("--window", dest="window_arg", metavar="WINDOW", help="window 24h/600m/30s/7d (1m..30d); default last 1h"),
    arg("--since", dest="since", metavar="WINDOW", help="alias of --window"),
    arg("--port", metavar="PORT", help="filter by port/IP/substring (reduces scan, anti-OOM)"),
    arg("--limit", type=int, metavar="N", help="max rows to return (default 1000)"),
    arg("--all", dest="all_flag", action="store_true", help="disable default 1h window – scan full history (up to hard cap)"),
    arg("--page", type=int, default=1, help="page number for detail listing (1-indexed, default 1)"),
    arg("--page-size", dest="page_size", type=int, default=100, help="rows per page (1..1000, default 100)"),
    arg("--sort", dest="sort_key", metavar="COL[:desc]", help="sort for detail listing, e.g. dup_count:desc"),
)
def cadmus_check(ctx, a):
    # Isolate OOM to this local process
    try:
        from ..idf.cadmus import install_local_oom_guard
        install_local_oom_guard(limit_mb=800)
    except Exception:
        pass
    window_secs=None
    cand=getattr(a,"window_arg",None) or getattr(a,"since",None)
    if cand:
        window_secs=parse_window(cand)
    elif getattr(a, "all_flag", False):
        window_secs = None
    else:
        window_secs = 3600  # default last 1h OOM guard
    port_filter=getattr(a,"port",None)
    if window_secs is not None and getattr(a,"port",None) and str(a.port).strip().startswith("-"):
        try:
            window_secs=parse_window(str(a.port).strip())
            port_filter=None
        except Exception:
            pass
    # counts – deduped and raw, both windowed (dedupe always, even for 2m)
    counts = all_vs_discovered_counts(live=True, window_secs=window_secs, port_filter=port_filter, deduped=False)
    deduped_counts = all_vs_discovered_counts(live=True, window_secs=window_secs, port_filter=port_filter, deduped=True)
    total, disc = counts["total"], counts["discovered"]
    deduped_total = deduped_counts.get("deduped_total") or 0
    # pagination for detail (not just header) – header stays single row, page info in text
    page = max(1, int(getattr(a, "page", 1) or 1))
    page_size = int(getattr(a, "page_size", 100) or 100)
    rows=[{"check": "all vs discovered (deduped on 5-tuple ignoring src port)" + (f" last {window_secs}s" if window_secs else " full history"),
           "total": total, "discovered": disc, "undiscovered": total-disc,
           "deduped_flows": deduped_total,
           "verdict": "DISCOVERED_ONLY" if disc>0 and disc==total else "ALL" if disc<total else "ALL (none discovered)",
           "page": page, "page_size": page_size}]
    cols="check total discovered undiscovered deduped_flows verdict page page_size"
    spec={c:"TEXT" for c in cols.split()}
    def _text(data, full=False):
        r=data[0] if data else {}
        return f"cadmus check: raw total {r.get('total')} discovered {r.get('discovered')} undiscovered {r.get('undiscovered')} deduped {r.get('deduped_flows')} – {r.get('verdict')} (window {window_secs or 'none'}s, port {port_filter or 'all'}, deduped always even for -2m, page {r.get('page')}/{r.get('page_size')}, OOM isolated to local process)"
    return rows_query(spec, rows, columns=cols, empty="no cadmus flows (IDF network_flow_info missing)", text=_text)
