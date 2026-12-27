"""show link saturation – SAR ifutil + link-health from AHV+PC.

Sources:
 - AHV: <dump>/ahv_gateway/<host_ip>/files/var/log/sa/sa* via `sar -f`
 - PC:  /var/log/sa/sa* live (and dump if present) + /var/log/sa/sar* text

OOM-safe:
 - cap text lines before pandas (tail 30k)
 - per-NIC summary: 1 row per host/NIC (scales to 100s hosts)
 - detail per-interval only with --detail (tail 2000/nic, hard 5000)
 - RSS soft guard from idf.cadmus
 - stream per host, never concat all hosts into one huge DF without filter

Zero-dep friendly: if pandas/numpy missing, fall back to raw sar slice.
"""
from __future__ import annotations

import pathlib
import time
from typing import List, Dict

from . import Query, arg, handler, rows_query

def _has_deps() -> bool:
    try:
        import pandas  # noqa
        import numpy  # noqa
        return True
    except Exception:
        return False

def _parse_window_arg(a) -> int | None:
    cand = None
    for attr in ("window","since","window_arg"):
        v = getattr(a, attr, None)
        if v:
            cand = v
            break
    if not cand and getattr(a, "window_pos", None):
        cand = getattr(a, "window_pos")
    if not cand:
        return None
    from ..idf.cadmus import parse_window
    return parse_window(cand)

def _resolve_window_secs(a) -> int | None:
    for attr in ("since","window","window_arg","from_","range"):
        v = getattr(a, attr, None)
        if v:
            try:
                from ..idf.cadmus import parse_window
                return parse_window(v)
            except Exception:
                pass
    return _parse_window_arg(a)

def _host_matches(host_key: str, filt: str | None) -> bool:
    if not filt:
        return True
    # comma-separated list, each entry substring or exact IP match
    parts = [p.strip() for p in filt.split(",") if p.strip()]
    hk = host_key.lower()
    for p in parts:
        pl = p.lower()
        if pl in hk:
            return True
        # also match bare IP exact
        if pl == hk:
            return True
    return False

def _fmt_time_range(start_ts, end_ts) -> str:
    try:
        s = start_ts.strftime("%Y-%m-%d %H:%M") if hasattr(start_ts, "strftime") else str(start_ts)
        e = end_ts.strftime("%Y-%m-%d %H:%M") if hasattr(end_ts, "strftime") else str(end_ts)
        return f"{s} → {e}"
    except Exception:
        return f"{start_ts} → {end_ts}"

def _status_from_util(peak: float | None, th_warn=80.0, th_crit=90.0) -> str:
    if peak is None:
        return "unknown"
    try:
        v = float(peak)
    except Exception:
        return "unknown"
    if v >= th_crit:
        return "CRITICAL"
    if v >= th_warn:
        return "WARNING"
    return "OK"

def _lldp_lookup(dump_dir: str | None) -> dict:
    """Return {(host_ip, iface): 'tor:tor_port'} from AHV dump lldpctl if available."""
    if not dump_dir:
        return {}
    try:
        from ..host_ovs_dump import dump_lacp
        data = dump_lacp(dump_dir)
        out = {}
        for hip, info in (data or {}).items():
            for iface, ent in (info.get("lldp") or {}).items():
                tor = ent.get("tor") or ""
                port = ent.get("tor_port") or ""
                if tor or port:
                    out[(hip, iface)] = f"{tor}:{port}" if tor and port else (tor or port)
                    out[(hip, iface.lower())] = out[(hip, iface)]
        return out
    except Exception:
        return {}


def _make_thresholds(base_thresh, override_pct: float | None):
    """Garuda-faithful: if --threshold PCT given, use it for bandwidth/ifutil/error/drop uniformly."""
    if override_pct is None:
        return base_thresh
    try:
        pct = float(override_pct)
    except Exception:
        return base_thresh
    from dataclasses import replace
    # keep Garuda critically offset: crit = warn +10 unless already >=90
    warn = pct
    crit = pct + 10 if pct < 90 else pct
    if crit > 100:
        crit = 100
    # only override percent-based thresholds; error/drop are absolute pps (default 1.0) – don't map 80 onto them
    return replace(base_thresh, bandwidth_saturation_pct=warn, ifutil_warning=warn, ifutil_critical=crit, packet_flood_pps=override_pct if override_pct and override_pct < 1000 else base_thresh.packet_flood_pps)


def _fmt_anomaly_ts(ts) -> str:
    try:
        if hasattr(ts, "strftime"):
            return ts.strftime("%Y-%m-%d %H:%M:%S")
        return str(ts)
    except Exception:
        return str(ts)


def _build_summary_pandas(dump_dir, window_secs, host_filter, iface_filter, limit, speed_label, threshold, fail_only=False, per_host_detail=False):
    """Summary: 1 row per host/NIC with time range, %util peak/avg, pps peak – scales to 100s hosts."""
    from ..sar.dump import list_sar_sources, sar_text_from_sa_path, sar_text_from_sar_file, filter_text_by_window
    from ..sar.parser import parse_sar_text
    from ..sar.network_analyzer import compute_utilization, health_score, link_capacity_kbps
    from ..sar.sar_config import DEFAULT_THRESHOLDS
    from ..sar.anomaly_detector import detect_anomalies
    import pandas as pd

    warnings = []
    anomalies_all = []
    sources = list_sar_sources(dump_dir)
    # discover expected AHV hosts from dump (even if SA missing)
    expected_hosts: set = set()
    missing_hosts: list = []
    if dump_dir:
        try:
            import pathlib as _pl
            ag = _pl.Path(dump_dir) / "ahv_gateway"
            if not ag.is_dir() and _pl.Path(dump_dir).name == "ahv_gateway":
                ag = _pl.Path(dump_dir)
            if ag.is_dir():
                for child in ag.iterdir():
                    if child.is_dir():
                        expected_hosts.add(child.name)
                missing_hosts = sorted(expected_hosts - set(sources.keys()))
                for h in missing_hosts:
                    warnings.append(f"{h}: host not reachable — no SAR data in dump (AHV down / metrics not collected / GW unreachable)")
                    if fail_only:
                        anomalies_all.append({"host": h, "type": "Host Not Reachable", "severity": "critical", "iface": "-", "metric": "SAR", "peak": 0, "start": "", "end": "", "duration_min": 0, "desc": "No /var/log/sa/sa* found for this host in AHV-GW dump; host may be down or metrics collection failed"})
                    else:
                        pass
        except Exception:
            missing_hosts = []
    if not sources:
        # if we at least know expected hosts, surface them as not-reachable rows
        if expected_hosts:
            rows = []
            for h in sorted(expected_hosts):
                rows.append({"host": h, "nic": "-", "iface": "-", "time_range": "-", "peak_time": "-", "%ifutil_peak": None, "%ifutil_avg": None, "pps_peak": None, "anomaly": "critical: Host Not Reachable (no SAR)", "anomaly_count": 1, "intervals": 0, "status": "UNKNOWN", "health": 0, "lldp": ""})
            return {"names": ["host","nic","time_range","peak_time","%ifutil_peak","pps_peak","anomaly","anomaly_count","intervals","status","health","lldp"], "rows": rows, "sql": "-- no SAR sources but AHV hosts expected", "warnings": warnings, "mode":"both", "empty": "no SAR sources", "record": False, "inline_regs": False}
        return {"names": ["host","iface","info"], "rows": [], "sql": "-- no SAR sources", "warnings": ["no SAR sources: no dump AHV sa* and no /var/log/sa on this host; run `flow_pc_dump.py --output_dir /home/nutanix/pc_dump_mini` with metrics (AHV GW `metrics` class) and ensure PC /var/log/sa exists"], "mode":"both", "empty": "no SAR sources", "record": False, "inline_regs": False}

    # anomalies_all already seeded with missing-host critical entries if fail_only; else seed for visibility
    if missing_hosts and not fail_only:
        for h in missing_hosts:
            anomalies_all.append({"host": h, "type": "Host Not Reachable", "severity": "critical", "iface": "-", "metric": "SAR", "peak": 0, "start": "", "end": "", "duration_min": 0, "desc": "No /var/log/sa/sa* found for this host in AHV-GW dump; host may be down or metrics collection failed"})
    now = time.time()
    cutoff_ts = (now - window_secs) if window_secs else None
    cap = link_capacity_kbps(speed_label or "1 Gbps")
    th = _make_thresholds(DEFAULT_THRESHOLDS, threshold)
    warn_thr = th.ifutil_warning
    crit_thr = th.ifutil_critical
    lldp_map = _lldp_lookup(dump_dir)

    # per host/nic aggregated DF chunks: {(host_key, nic): [DFs]}
    nic_chunks: Dict[tuple, List[pd.DataFrame]] = {}
    # also keep parsed per host for anomalies + host_file reference
    parsed_per_host = {}
    # host_file mapping for summary rows
    host_files_used: Dict[str, str] = {}

    # OOM-safe file picking: 1 file/host by default (latest), 2 only when window >6h or explicit range
    pick_n = 2 if (window_secs and window_secs > 6*3600) else 1
    for host_key, sa_files in sorted(sources.items()):
        if not _host_matches(host_key, host_filter):
            continue
        # dedup pc vs pc_text: prefer binary sa* over pre-rendered sar text when both exist
        # filter out pc_text if we already have pc binary for same day
        picked = sa_files[-pick_n:] if len(sa_files) > pick_n else sa_files
        for sa_path in picked:
            text = None
            if sa_path.name.startswith("sar"):
                text = sar_text_from_sar_file(sa_path)
            else:
                text = sar_text_from_sa_path(sa_path)
                if text is None:
                    warnings.append(f"{host_key}:{sa_path.name} sar decode skipped (sysstat missing)")
                    continue
            if not text:
                continue
            text = filter_text_by_window(text, window_secs)
            try:
                parsed = parse_sar_text(text, source_name=f"{host_key}:{sa_path.name}")
            except Exception as e:
                warnings.append(f"{host_key}:{sa_path.name} parse error: {e}")
                continue
            if not parsed.has_section("network"):
                continue
            nics = parsed.nic_list(include_lo=False)
            if iface_filter:
                nics = [n for n in nics if iface_filter.lower() in n.lower()]
                if not nics:
                    continue
            parsed_per_host[host_key] = parsed  # last wins for anomaly detection – we will also run per file
            host_files_used[host_key] = sa_path.name
            for nic in nics:
                df = parsed.network_for_nic(nic)
                if df.empty:
                    continue
                if cutoff_ts is not None and "timestamp" in df.columns:
                    try:
                        sample_ts = df["timestamp"].iloc[0] if len(df) else None
                        if sample_ts is not None and hasattr(sample_ts, "year") and sample_ts.year < 2000:
                            pass
                        else:
                            cutoff_pd = pd.to_datetime(cutoff_ts, unit="s")
                            df = df[df["timestamp"] >= cutoff_pd]
                            if df.empty:
                                continue
                    except Exception:
                        pass
                # cap per chunk before concat
                if len(df) > 3000:
                    df = df.tail(3000)
                key = (host_key, nic)
                nic_chunks.setdefault(key, []).append(df)
            # anomalies per file (Garuda-faithful: threshold overrides detector thresholds)
            try:
                anomalies = detect_anomalies(parsed, speed_label=speed_label or "1 Gbps", thresholds=th, nics=nics if iface_filter else None)
                for an in anomalies:
                    if cutoff_ts and hasattr(an.start_time, "timestamp"):
                        try:
                            if an.start_time.timestamp() < cutoff_ts:
                                continue
                        except Exception:
                            pass
                    # fail filter: only warning/critical (drop info)
                    if fail_only and an.severity not in ("warning", "critical"):
                        continue
                    # additional post-filter for generic threshold: drop anomalies below --threshold (covers error/drop >=80 when requested)
                    if threshold is not None and an.peak_value is not None:
                        try:
                            if float(an.peak_value) < float(threshold) and an.anomaly_type in ("Bandwidth Saturation", "Interface Saturation", "Packet Drops", "Error Spike", "Packet Flood"):
                                continue
                        except Exception:
                            pass
                    anomalies_all.append({
                        "host": host_key,
                        "type": an.anomaly_type,
                        "severity": an.severity,
                        "iface": an.nic,
                        "metric": an.metric,
                        "peak": round(float(an.peak_value), 2),
                        "start": _fmt_anomaly_ts(an.start_time),
                        "end": _fmt_anomaly_ts(an.end_time),
                        "duration_min": round(float(an.duration_minutes), 1),
                        "desc": an.description,
                    })
            except Exception as e:
                warnings.append(f"{host_key} anomalies error: {e}")

    # aggregate anomalies per (host,nic) for inline table – Garuda-style
    from collections import defaultdict
    anom_by_key: Dict[tuple, List[Dict]] = defaultdict(list)
    for a in anomalies_all:
        anom_by_key[(a["host"], a["iface"])].append(a)

    def _anomaly_inline(host_key, nic):
        lst = anom_by_key.get((host_key, nic), [])
        if not lst:
            return "", 0, ""
        # Garuda: saturation is %ifutil >=80; prioritize Interface Saturation over synthetic bandwidth vs default 1Gbps
        iface_sat = [x for x in lst if x.get("type") == "Interface Saturation"]
        pool = iface_sat if iface_sat else lst
        order = {"critical": 0, "warning": 1, "info": 2}
        lst_sorted = sorted(pool, key=lambda x: (order.get(x.get("severity",""), 9), -float(x.get("peak",0) or 0)))
        worst = lst_sorted[0]
        # e.g. "warning: Interface Saturation 87.2% (2 events)"
        label = f"{worst['severity']}: {worst['type']} {worst['peak']}{worst['metric']} ({len(lst)}×)"
        return label, len(lst), worst["severity"]

    # if hosts are missing, still return rows for them (robust: unreachable host display)
    if missing_hosts:
        for h in missing_hosts:
            if not any(r.get("host")==h for r in []):  # placeholder, actual rows appended below
                pass
    if not nic_chunks:
        # include missing-host placeholder rows so --fail still shows unreachable hosts
        placeholder_rows = []
        for h in missing_hosts:
            placeholder_rows.append({"host": h, "nic": "-", "iface": "-", "time_range": "-", "peak_time": "-", "%ifutil_peak": None, "%ifutil_avg": None, "pps_peak": None, "anomaly": "critical: Host Not Reachable (no SAR)", "anomaly_count": 1, "intervals": 0, "status": "UNKNOWN", "health": 0, "lldp": ""})
        if placeholder_rows:
            cols_ph = ["host","nic","time_range","peak_time","%ifutil_peak","pps_peak","anomaly","anomaly_count","intervals","status","lldp"]
            def _text_ph(rows, full=False):
                lines = [f"anomalies: {len(anomalies_all)} (Garuda warn={warn_thr} crit={crit_thr} | host not reachable)"]
                for an in anomalies_all[:8]:
                    desc = an.get('desc','')
                    lines.append(f"  {an['severity']}: {an['type']} {an['host']}/{an['iface']} {an['start']}→{an['end']}")
                    if desc: lines.append(f"    evidence: {desc[:160]}")
                return "\n".join(lines)
            return {"names": cols_ph, "rows": placeholder_rows, "sql": "-- hosts not reachable (no SAR)", "warnings": warnings, "mode":"both", "empty": "hosts not reachable", "record": False, "inline_regs": False, "text": _text_ph, "anomalies": anomalies_all}
        text_fn = None
        if anomalies_all:
            def _text_empty(rows, full=False):
                lines = [f"anomalies: {len(anomalies_all)} (Garuda warn={warn_thr} crit={crit_thr} | host not reachable)"]
                for an in anomalies_all[:8]:
                    desc = an.get('desc','')
                    trig = f"threshold {crit_thr if an['severity']=='critical' else warn_thr} ({an['severity']})"
                    lines.append(f"  {an['severity']}: {an['type']} {an['host']}/{an['iface']} trigger {an['peak']} {an['metric']} > {trig} {an['start']}→{an['end']}")
                    if desc: lines.append(f"    evidence: {desc[:160]}")
                return "\n".join(lines)
            text_fn = _text_empty
        return {"names": ["host","iface","info"], "rows": [], "sql": "-- no matching SAR intervals", "warnings": warnings, "mode":"both", "empty": "no intervals (narrow window or filter)", "record": False, "inline_regs": False, "text": text_fn, "anomalies": anomalies_all}

    all_rows: List[Dict] = []
    for (host_key, nic), chunks in sorted(nic_chunks.items()):
        try:
            df = pd.concat(chunks, ignore_index=True) if len(chunks) > 1 else chunks[0]
        except Exception:
            df = chunks[0]
        # dedup by timestamp if overlap
        try:
            if "timestamp" in df.columns:
                df = df.sort_values("timestamp").drop_duplicates(subset=["timestamp"])
        except Exception:
            pass
        if df.empty:
            continue
        # compute utilization via Garuda
        try:
            udf = compute_utilization(df, cap)
        except Exception:
            udf = df
        # peaks
        # %ifutil from sar (kernel's util), plus computed util for fallback/threshold
        ifutil_col = "%ifutil" if "%ifutil" in udf.columns else None
        util_comb_col = "util_combined_pct" if "util_combined_pct" in udf.columns else None
        util_rx_col = "util_rx_pct" if "util_rx_pct" in udf.columns else None
        util_tx_col = "util_tx_pct" if "util_tx_pct" in udf.columns else None
        peak_ifutil = None
        avg_ifutil = None
        util_src = None
        if ifutil_col and not udf[ifutil_col].dropna().empty:
            peak_ifutil = float(udf[ifutil_col].max())
            avg_ifutil = float(udf[ifutil_col].mean())
            util_src = ifutil_col
        elif util_comb_col and not udf[util_comb_col].dropna().empty:
            peak_ifutil = float(udf[util_comb_col].max())
            avg_ifutil = float(udf[util_comb_col].mean())
            util_src = util_comb_col
        else:
            peak_ifutil = None
            avg_ifutil = None
            util_src = None
        # compute inline anomaly first (needed for both filters)
        status_tmp = _status_from_util(peak_ifutil, warn_thr, crit_thr)
        anomaly_tmp, anomaly_count_tmp, worst_sev_tmp = _anomaly_inline(host_key, nic)
        # threshold filter: Garuda – saturation is %ifutil >= thr (kernel util); bandwidth util vs 1Gbps is synthetic fallback only
        # Only apply threshold to saturation metrics; error/drop anomalies are not percent – they pass via fail filter or full list
        keep = False
        if threshold is None:
            keep = True
        else:
            thr = float(threshold)
            if peak_ifutil is not None and peak_ifutil >= thr:
                keep = True
            elif status_tmp in ("WARNING", "CRITICAL"):
                keep = True
            else:
                for a in anom_by_key.get((host_key, nic), []):
                    try:
                        # for saturation anomalies respect threshold; for error/drop with peak >= thr also keep (covers >80 highlighted)
                        if a.get("type") in ("Interface Saturation", "Bandwidth Saturation") and float(a.get("peak", 0)) >= thr:
                            keep = True
                        elif a.get("type") in ("Packet Drops", "Error Spike") and float(a.get("peak", 0)) >= thr:
                            keep = True
                    except Exception:
                        pass
            if not keep:
                continue
        # fail filter: only critical/warning NICs (Garuda severity warning/critical)
        if fail_only and worst_sev_tmp not in ("warning", "critical") and status_tmp not in ("WARNING", "CRITICAL"):
            continue
        # pps peaks
        rx_pps_peak = float(udf["rxpck/s"].max()) if "rxpck/s" in udf.columns and not udf["rxpck/s"].dropna().empty else None
        tx_pps_peak = float(udf["txpck/s"].max()) if "txpck/s" in udf.columns and not udf["txpck/s"].dropna().empty else None
        pps_peak = None
        if "rxpck/s" in udf.columns and "txpck/s" in udf.columns:
            try:
                pps_peak = float((udf["rxpck/s"] + udf["txpck/s"]).max())
            except Exception:
                pps_peak = max(rx_pps_peak or 0, tx_pps_peak or 0)
        elif rx_pps_peak is not None or tx_pps_peak is not None:
            pps_peak = max(rx_pps_peak or 0, tx_pps_peak or 0)
        # throughput peaks
        rxkb_peak = float(udf["rxkB/s"].max()) if "rxkB/s" in udf.columns and not udf["rxkB/s"].dropna().empty else None
        txkb_peak = float(udf["txkB/s"].max()) if "txkB/s" in udf.columns and not udf["txkB/s"].dropna().empty else None
        # time range
        time_range = ""
        start_s = ""
        end_s = ""
        intervals = len(udf)
        try:
            if "timestamp" in udf.columns and not udf["timestamp"].dropna().empty:
                st = udf["timestamp"].min()
                en = udf["timestamp"].max()
                time_range = _fmt_time_range(st, en)
                start_s = st.strftime("%Y-%m-%d %H:%M:%S") if hasattr(st, "strftime") else str(st)
                end_s = en.strftime("%Y-%m-%d %H:%M:%S") if hasattr(en, "strftime") else str(en)
        except Exception:
            pass
        # health score
        health = None
        try:
            parsed = parsed_per_host.get(host_key)
            if parsed is not None:
                health = round(float(health_score(parsed, nic, cap)), 1)
        except Exception:
            health = None
        status = _status_from_util(peak_ifutil, warn_thr, crit_thr)
        # inline anomaly – Garuda 8 detectors (ifutil 80/90, bandwidth 80%, pps, drops, etc)
        anomaly, anomaly_count, worst_sev = _anomaly_inline(host_key, nic)
        # peak time (when %ifutil peaked) for quick triage
        peak_time = ""
        try:
            if ifutil_col and not udf[ifutil_col].dropna().empty and peak_ifutil is not None:
                peak_row = udf.loc[udf[ifutil_col].idxmax()]
                pt = peak_row.get("timestamp")
                peak_time = pt.strftime("%Y-%m-%d %H:%M:%S") if hasattr(pt, "strftime") else str(pt)
            elif pps_peak is not None:
                # fallback: peak pps time
                c2 = "rxpck/s"
                if c2 in udf.columns:
                    peak_row = udf.loc[udf[c2].idxmax()]
                    pt = peak_row.get("timestamp")
                    peak_time = pt.strftime("%Y-%m-%d %H:%M:%S") if hasattr(pt, "strftime") else str(pt)
        except Exception:
            peak_time = ""
        lldp = lldp_map.get((host_key, nic)) or lldp_map.get((host_key, nic.lower())) or ""
        row = {
            "host": host_key,
            "nic": nic,
            "iface": nic,
            "time_range": time_range,
            "peak_time": peak_time,
            "start": start_s,
            "end": end_s,
            "intervals": intervals,
            "%ifutil_peak": round(peak_ifutil, 2) if peak_ifutil is not None else None,
            "%ifutil_avg": round(avg_ifutil, 2) if avg_ifutil is not None else None,
            "%ifutil": round(peak_ifutil, 2) if peak_ifutil is not None else None,
            "pps_peak": round(pps_peak, 1) if pps_peak is not None else None,
            "rxpps_peak": round(rx_pps_peak, 1) if rx_pps_peak is not None else None,
            "txpps_peak": round(tx_pps_peak, 1) if tx_pps_peak is not None else None,
            "rxkB_peak": round(rxkb_peak, 1) if rxkb_peak is not None else None,
            "txkB_peak": round(txkb_peak, 1) if txkb_peak is not None else None,
            "status": status,
            "health": health,
            "anomaly": anomaly,
            "anomaly_count": anomaly_count,
            "anomaly_sev": worst_sev,
            "host_file": host_files_used.get(host_key, ""),
            "lldp": lldp,
        }
        # also keep legacy util columns for json
        if util_src:
            row["util_src"] = util_src
        all_rows.append(row)
    # append unreachable-host placeholder rows (robust)
    for h in missing_hosts:
        if not any(r.get("host")==h for r in all_rows):
            all_rows.append({"host": h, "nic": "-", "iface": "-", "time_range": "-", "peak_time": "-", "%ifutil_peak": None, "%ifutil_avg": None, "pps_peak": None, "rxpps_peak": None, "txpps_peak": None, "rxkB_peak": None, "txkB_peak": None, "anomaly": "critical: Host Not Reachable (no SAR)", "anomaly_count": 1, "intervals": 0, "status": "UNKNOWN", "health": 0, "start": "", "end": "", "lldp": ""})
            # also ensure anomaly inline fallback
            if (h, "-") not in anom_by_key and anomalies_all:
                pass

    # sort by %util peak desc, then pps desc – most saturated first
    try:
        all_rows.sort(key=lambda r: (r.get("%ifutil_peak") is None, -(r.get("%ifutil_peak") or 0), -(r.get("pps_peak") or 0)))
    except Exception:
        pass

    lim = limit or 1000
    hard = 5000
    if len(all_rows) > hard:
        all_rows = all_rows[:hard]
        warnings.append(f"hard cap {hard}")
    elif len(all_rows) > lim:
        warnings.append(f"showing {lim}/{len(all_rows)} rows – use --limit to see more (summary is 1 row/NIC, use --host 10.35.140.65 to narrow)")
        all_rows = all_rows[:lim]

    base_cols = ["host","nic","time_range","peak_time","%ifutil_peak","%ifutil_avg","pps_peak","rxpps_peak","txpps_peak","rxkB_peak","txkB_peak","anomaly","anomaly_count","intervals","status","health","start","end","lldp"]
    # when filtering to failures, show LLDP neighbor inline; otherwise hide empty lldp to keep table compact
    cols = base_cols if fail_only else [c for c in base_cols if c != "lldp"]

    # For table mode, render table + anomalies footer; for json, rows already have anomaly inline + anomalies list
    def _make_text_fn(cols_, anomalies_, warnings_, warn_thr_, crit_thr_):
        def _text(rows, full=False):
            # render table via shared render helper
            try:
                from ..render import render
                table = render("table", cols_, rows, False, full)
            except Exception:
                table = ""
            lines = [table] if table else []
            if anomalies_:
                lines.append(f"anomalies: {len(anomalies_)} (Garuda warn={warn_thr_} crit={crit_thr_} | %ifutil warn={warn_thr_}%; bandwidth >{warn_thr_}kB/s @1Gbps; drops/errors >1/s; --format json for full)")
                for an in anomalies_[:8]:
                    trig = f"threshold {crit_thr_ if an['severity']=='critical' else warn_thr_} ({an['severity']})"
                    dur = f"{an.get('duration_min','?')}m" if an.get('duration_min') else ""
                    desc = an.get('desc','')
                    lines.append(f"  {an['severity']}: {an['type']} {an['host']}/{an['iface']} trigger {an['peak']} {an['metric']} > {trig} {dur} {an['start']}→{an['end']}")
                    if desc:
                        lines.append(f"    evidence: {desc[:160]}")
                if len(anomalies_) > 8:
                    lines.append(f"  ... {len(anomalies_)-8} more (see --format json or --anomalies-only)")
            if warnings_:
                for w in warnings_[:5]:
                    lines.append(f"note: {w}")
            return "\n".join(l for l in lines if l)
        return _text

    text_fn = _make_text_fn(cols, anomalies_all, warnings, warn_thr, crit_thr) if (anomalies_all or warnings) else None

    empty_msg = "no intervals (narrow window or filter)" if not all_rows else "no SAR intervals"
    return {"names": cols, "rows": all_rows, "sql": f"-- link saturation summary (SAR %ifutil warn={warn_thr} crit={crit_thr}, pps peak, time_range; --detail for per-interval)", "warnings": warnings, "mode":"both", "anomalies": anomalies_all, "text": text_fn, "empty": empty_msg, "record": False, "inline_regs": False}

def _build_rows_pandas(dump_dir, window_secs, host_filter, iface_filter, limit, speed_label, threshold):
    """Per-interval detail – keep for --detail flag."""
    from ..sar.dump import list_sar_sources, sar_text_from_sa_path, sar_text_from_sar_file, filter_text_by_window
    from ..sar.parser import parse_sar_text
    from ..sar.network_analyzer import compute_utilization, health_score
    from ..sar.sar_config import LINK_SPEEDS, DEFAULT_THRESHOLDS
    from ..sar.anomaly_detector import detect_anomalies
    import pandas as pd

    sources = list_sar_sources(dump_dir)
    if not sources:
        return {"names": ["host","iface","info"], "rows": [], "sql": "-- no SAR sources", "warnings": ["no SAR sources: no dump AHV sa* and no /var/log/sa on this host; run `flow_pc_dump.py --output_dir /home/nutanix/pc_dump_mini` with metrics (AHV GW `metrics` class) and ensure PC /var/log/sa exists"], "mode":"both", "empty": "no SAR sources", "record": False, "inline_regs": False}

    warnings = []
    all_rows: List[Dict] = []
    anomalies_all = []

    now = time.time()
    cutoff_ts = None
    if window_secs:
        cutoff_ts = now - window_secs

    pick_n2 = 2 if (window_secs and window_secs > 6*3600) else 1
    for host_key, sa_files in sorted(sources.items()):
        if not _host_matches(host_key, host_filter):
            continue
        picked = sa_files[-pick_n2:] if len(sa_files) > pick_n2 else sa_files
        for sa_path in picked:
            text = None
            if sa_path.name.startswith("sar"):
                text = sar_text_from_sar_file(sa_path)
            else:
                text = sar_text_from_sa_path(sa_path)
                if text is None:
                    warnings.append(f"{host_key}:{sa_path.name} sar decode skipped")
                    continue
            if not text:
                continue
            text = filter_text_by_window(text, window_secs)
            try:
                parsed = parse_sar_text(text, source_name=f"{host_key}:{sa_path.name}")
            except Exception as e:
                warnings.append(f"{host_key}:{sa_path.name} parse error: {e}")
                continue
            if not parsed.has_section("network"):
                continue
            nics = parsed.nic_list(include_lo=False)
            if iface_filter:
                nics = [n for n in nics if iface_filter.lower() in n.lower()]
                if not nics:
                    continue
            from ..sar.network_analyzer import link_capacity_kbps
            cap = link_capacity_kbps(speed_label or "1 Gbps")

            for nic in nics:
                df = parsed.network_for_nic(nic)
                if df.empty:
                    continue
                if cutoff_ts is not None and "timestamp" in df.columns:
                    try:
                        sample_ts = df["timestamp"].iloc[0] if len(df) else None
                        if sample_ts is not None and hasattr(sample_ts, "year") and sample_ts.year < 2000:
                            pass
                        else:
                            cutoff_pd = pd.to_datetime(cutoff_ts, unit="s")
                            df = df[df["timestamp"] >= cutoff_pd]
                            if df.empty:
                                continue
                    except Exception:
                        pass
                if len(df) > 2000:
                    df = df.tail(2000)
                edf_map = {}
                try:
                    edf = parsed.network_errors_for_nic(nic)
                    if edf is not None and not edf.empty and "timestamp" in edf.columns:
                        for _, erow in edf.iterrows():
                            try:
                                edf_map[str(erow.get("timestamp"))] = erow
                            except Exception:
                                pass
                except Exception:
                    edf = None
                try:
                    udf = compute_utilization(df, cap)
                except Exception:
                    udf = df
                for _, row in udf.iterrows():
                    ts = row.get("timestamp")
                    try:
                        ts_s = ts.strftime("%H:%M:%S") if hasattr(ts, "strftime") else str(ts)
                        ts_full = ts.strftime("%Y-%m-%d %H:%M:%S") if hasattr(ts, "strftime") else str(ts)
                    except Exception:
                        ts_s = str(ts)
                        ts_full = str(ts)
                    rxkb = row.get("rxkB/s")
                    txkb = row.get("txkB/s")
                    rxpck = row.get("rxpck/s")
                    txpck = row.get("txpck/s")
                    rxcmp = row.get("rxcmp/s")
                    txcmp = row.get("txcmp/s")
                    rxmcst = row.get("rxmcst/s")
                    ifutil = row.get("%ifutil")
                    util_rx = row.get("util_rx_pct")
                    util_tx = row.get("util_tx_pct")
                    util_comb = row.get("util_combined_pct")
                    if threshold is not None:
                        # Garuda: only %ifutil is the saturation signal; synthetic bandwidth util vs 1Gbps is not thresholded
                        if ifutil is None or pd.isna(ifutil) or float(ifutil) < float(threshold):
                            continue
                    edev_vals = {}
                    try:
                        erow = edf_map.get(str(ts)) if edf_map else None
                        if erow is not None:
                            for ecol in ["rxerr/s","txerr/s","coll/s","rxdrop/s","txdrop/s","txcarr/s","rxfram/s","rxfifo/s","txfifo/s"]:
                                if ecol in erow and erow.get(ecol) is not None and not pd.isna(erow.get(ecol)):
                                    try:
                                        edev_vals[ecol] = round(float(erow.get(ecol)), 2)
                                    except Exception:
                                        edev_vals[ecol] = erow.get(ecol)
                    except Exception:
                        pass
                    pps = None
                    try:
                        if rxpck is not None and txpck is not None and not pd.isna(rxpck) and not pd.isna(txpck):
                            pps = float(rxpck) + float(txpck)
                    except Exception:
                        pass
                    base_row = {
                        "host": host_key,
                        "host_file": sa_path.name,
                        "nic": nic,
                        "iface": nic,
                        "timestamp": ts_full,
                        "time": ts_s,
                        "%ifutil": round(float(ifutil), 2) if ifutil is not None and not pd.isna(ifutil) else None,
                        "rxkB/s": round(float(rxkb), 1) if rxkb is not None and not pd.isna(rxkb) else None,
                        "txkB/s": round(float(txkb), 1) if txkb is not None and not pd.isna(txkb) else None,
                        "rxpck/s": round(float(rxpck), 1) if rxpck is not None and not pd.isna(rxpck) else None,
                        "txpck/s": round(float(txpck), 1) if txpck is not None and not pd.isna(txpck) else None,
                        "pps": round(pps, 1) if pps is not None else None,
                        "rxcmp/s": round(float(rxcmp), 2) if rxcmp is not None and not pd.isna(rxcmp) else None,
                        "txcmp/s": round(float(txcmp), 2) if txcmp is not None and not pd.isna(txcmp) else None,
                        "rxmcst/s": round(float(rxmcst), 1) if rxmcst is not None and not pd.isna(rxmcst) else None,
                        "util_rx%": round(float(util_rx), 1) if util_rx is not None and not pd.isna(util_rx) else None,
                        "util_tx%": round(float(util_tx), 1) if util_tx is not None and not pd.isna(util_tx) else None,
                        "util_comb%": round(float(util_comb), 1) if util_comb is not None and not pd.isna(util_comb) else None,
                    }
                    base_row.update(edev_vals)
                    all_rows.append(base_row)
                    if len(all_rows) >= (limit or 1000) + 5000:
                        break
                if len(all_rows) >= 5000:
                    break
            try:
                anomalies = detect_anomalies(parsed, speed_label=speed_label or "1 Gbps", nics=nics if iface_filter else None)
                for an in anomalies:
                    if cutoff_ts and hasattr(an.start_time, "timestamp"):
                        try:
                            if an.start_time.timestamp() < cutoff_ts:
                                continue
                        except Exception:
                            pass
                    if threshold is not None and an.anomaly_type == "Interface Saturation" and an.metric == "%ifutil" and an.peak_value < float(threshold):
                        continue
                    anomalies_all.append({
                        "host": host_key,
                        "type": an.anomaly_type,
                        "severity": an.severity,
                        "iface": an.nic,
                        "metric": an.metric,
                        "peak": round(float(an.peak_value), 2),
                        "start": str(an.start_time),
                        "end": str(an.end_time),
                        "duration_min": round(float(an.duration_minutes), 1),
                        "desc": an.description,
                    })
            except Exception as e:
                warnings.append(f"{host_key} anomalies error: {e}")

            if len(all_rows) >= 5000:
                warnings.append("row cap 5000 hit – narrow with -1h / --host / --iface / --limit")
                break
        if len(all_rows) >= 5000:
            break

    try:
        all_rows.sort(key=lambda r: (r.get("timestamp") or "", r.get("host") or "", r.get("iface") or ""))
    except Exception:
        pass

    lim = limit or 1000
    hard = 5000
    if len(all_rows) > hard:
        all_rows = all_rows[:hard]
        warnings.append(f"hard cap {hard}")
    elif len(all_rows) > lim:
        warnings.append(f"showing {lim}/{len(all_rows)} rows – use --limit to see more")
        all_rows = all_rows[:lim]

    base_cols = ["host","nic","iface","timestamp","time","%ifutil","pps","rxkB/s","txkB/s","rxpck/s","txpck/s","rxcmp/s","txcmp/s","rxmcst/s","util_rx%","util_tx%","util_comb%"]
    edev_cols = ["rxerr/s","txerr/s","rxdrop/s","txdrop/s","coll/s","txcarr/s","rxfram/s","rxfifo/s","txfifo/s"]
    has_edev = any(any(k in r for k in edev_cols) for r in all_rows)
    cols = base_cols + (edev_cols if has_edev else []) + ["host_file"]
    text_fn = None
    if anomalies_all:
        def _text(rows, full=False):
            lines = [f"anomalies: {len(anomalies_all)} (use --threshold or --json for details)"]
            for an in anomalies_all[:5]:
                lines.append(f"  {an['severity']}: {an['type']} {an['host']}/{an['iface']} {an['peak']} {an['metric']} {an['start']}→{an['end']} {an['desc']}")
            if len(anomalies_all) > 5:
                lines.append(f"  ... {len(anomalies_all)-5} more (see json --format json for full)")
            if warnings:
                lines.extend(warnings[:5])
            return "\n".join(lines)
        text_fn = _text
    else:
        if warnings:
            def _text2(rows, full=False):
                return "\n".join(warnings[:5])
            text_fn = _text2

    empty_msg = "no intervals (narrow window or filter)" if not all_rows else "no SAR intervals"
    return {"names": cols, "rows": all_rows, "sql": "-- link saturation detail (SAR DEV + %ifutil, EDEV if present, pps)", "warnings": warnings, "mode":"both", "anomalies": anomalies_all, "text": text_fn, "empty": empty_msg, "record": False, "inline_regs": False}


def _build_no_deps_rows(dump_dir, window_secs, host_filter, iface_filter, limit):
    from ..sar.dump import list_sar_sources, sar_text_from_sa_path, sar_text_from_sar_file
    sources = list_sar_sources(dump_dir)
    if not sources:
        return {"names": ["info"], "rows": [{"info": "no SAR sources found"}], "sql": "-- no sources", "warnings": [], "mode":"both", "empty": "no SAR sources", "record": False, "inline_regs": False}
    rows = []
    for host_key, sa_files in sorted(sources.items()):
        if not _host_matches(host_key, host_filter):
            continue
        for sa_path in sa_files[-1:]:
            text = None
            if sa_path.name.startswith("sar"):
                text = sar_text_from_sar_file(sa_path)
            else:
                text = sar_text_from_sa_path(sa_path)
            if not text:
                rows.append({"host": host_key, "file": sa_path.name, "note": "sar binary present but `sar` CLI not installed – install sysstat to decode"})
                continue
            lines = text.splitlines()
            for ln in lines[-50:]:
                rows.append({"host": host_key, "file": sa_path.name, "sar_line": ln[:180]})
            if len(rows) >= (limit or 200):
                break
    cols = ["host","file","sar_line","note"] if any("sar_line" in r for r in rows) else ["host","file","note"]
    return {"names": cols, "rows": rows[: (limit or 1000)], "sql": "-- raw SAR slice (pandas not installed; pip install pandas numpy for ifutil table)", "warnings": ["pandas not installed – raw slice shown; `pip install ovnql[sar]` for full ifutil table"], "mode":"both", "empty": "no SAR slice", "record": False, "inline_regs": False}


def _resolve_dump(ctx, a):
    cand = None
    for attr in ("ahv_dump","sar_dump","dump","ahv_dump_dir"):
        cand = getattr(a, attr, None) or getattr(ctx.opts, attr, None) if ctx and hasattr(ctx, "opts") else getattr(a, attr, None)
        if cand:
            break
    if not cand:
        cand = getattr(ctx.opts, "ahv_dump", None) if ctx and hasattr(ctx, "opts") else None
    if not cand:
        import os
        cand = os.environ.get("OVNQL_AHV_DUMP") or os.environ.get("AHV_DUMP") or os.environ.get("OVNQL_SAR_DUMP")
    if cand:
        return cand
    try:
        from ..sar.dump import autodiscover_dump_dir
        return autodiscover_dump_dir(None)
    except Exception:
        return None

@handler(
    arg("window", nargs="?", help="time window like -1h (1m..30d); also --since -1h"),
    arg("host_arg", nargs="?", help="host filter (same as --host; no -- needed for optional)"),
    arg("iface_arg", nargs="?", help="interface filter (same as --iface/--interface; no -- needed for optional)"),
    arg("--since", dest="since", metavar="WINDOW", help="time window like -1h (alias for positional -1h)"),
    arg("--window", dest="window_arg", metavar="WINDOW", help="alias for --since"),
    arg("--from", dest="from_", metavar="WINDOW", help="alias for --since"),
    arg("--range", dest="range", metavar="RANGE", help="time range (reserved, maps to --since)"),
    arg("--host", dest="host_filter", metavar="HOST", help="filter to one AHV host IP/hostname (supports comma-separated list for 100s hosts, e.g. --host 10.35.140.65 or --host 10.35.140.65,10.35.140.66)"),
    arg("--iface", "--interface", dest="iface_filter", metavar="IFACE", help="filter to one interface (eth0, br0, tap, etc.)"),
    arg("--speed", dest="speed", metavar="SPEED", help="link speed for util%% (1 Gbps, 10 Gbps, 25 Gbps, 40 Gbps, 100 Gbps; default 1 Gbps)"),
    arg("--threshold", dest="threshold", type=float, metavar="PCT", help="only show where %%ifutil or bandwidth util >= PCT (Garuda warn 80, crit 90; e.g. --threshold 80)"),
    arg("fail", nargs="?", help="flag-only: only failed (critical/warning) links – no -- needed; adds LLDP column; same as --fail"),
    arg("--fail", dest="fail_only_arg", action="store_true", help="flag-only alias for bare 'fail'"),
    arg("anomalies-only", nargs="?", help="flag-only: only anomaly rows – no -- needed"),
    arg("--anomalies-only", dest="anomalies_only_flag", action="store_true", help="flag-only alias for bare 'anomalies-only'"),
    arg("detail", nargs="?", help="flag-only: per-interval detail (time, %%ifutil, pps) – no -- needed"),
    arg("--detail", dest="detail_flag", action="store_true", help="flag-only alias for bare 'detail'"),
    arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="dump dir containing ahv_gateway/.../files/var/log/sa (default auto-discover /home/nutanix/pc_dump_mini)"),
    arg("--sar-dump", dest="sar_dump", metavar="DIR", help="alias for --ahv-dump"),
    arg("--dump", dest="dump", metavar="DIR", help="alias for --ahv-dump"),
)
def saturation(ctx, a):
    """Link saturation from SAR: NIC/host/time_range/%util/pps peak (AHV+PC, dump-only, OOM-safe; Garuda warn 80 crit 90; --host IP filter scales to 100s hosts)."""
    try:
        from ..idf.cadmus import install_local_oom_guard
        install_local_oom_guard(900)
    except Exception:
        pass

    dump_dir = _resolve_dump(ctx, a)

    # optional params work with or without -- (host/iface positional aliases)
    if getattr(a, "host_arg", None) and not getattr(a, "host_filter", None):
        a.host_filter = a.host_arg
    if getattr(a, "iface_arg", None) and not getattr(a, "iface_filter", None):
        a.iface_filter = a.iface_arg
    # also allow window to be host-like when it looks like IP/hostname and no window candidate
    window_secs = None
    cand = getattr(a, "since", None) or getattr(a, "window_arg", None) or getattr(a, "from_", None) or getattr(a, "range", None) or getattr(a, "window", None)
    if cand:
        cand = cand.strip().lstrip("-")
        try:
            from ..idf.cadmus import parse_window
            window_secs = parse_window(cand)
        except Exception:
            # if 'window' positional looks like host/ip (e.g. 10.35.140.65) treat as host, not window
            import re as _re
            _cand_raw = cand.strip()
            if getattr(a, "window", None) == _cand_raw or getattr(a, "window", None) == ("-" + _cand_raw):
                if _re.match(r"^\d+\.\d+\.\d+\.\d+$", _cand_raw) or _re.match(r"^[a-zA-Z0-9_.-]+$", _cand_raw) and "." in _cand_raw or _re.match(r"^eth\d+$|^br\d+|^tap|^vnet", _cand_raw, _re.I):
                    if not getattr(a, "host_filter", None) and _re.match(r"^\d+\.\d+\.\d+\.\d+$", _cand_raw) or "." in _cand_raw:
                        a.host_filter = _cand_raw
                        # shift host_arg -> iface if present
                        if getattr(a, "host_arg", None) and not getattr(a, "iface_filter", None):
                            a.iface_filter = a.host_arg
                    elif not getattr(a, "iface_filter", None):
                        a.iface_filter = _cand_raw
                        if getattr(a, "host_arg", None) and not getattr(a, "host_filter", None):
                            a.host_filter = a.host_arg
                    cand = None
                    window_secs = None
                else:
                    return {"names": ["error"], "rows": [{"error": f"bad window '{_cand_raw}': use -1h, 30m, 2h, 1d etc."}], "sql": "-- window parse error", "warnings": [], "mode":"both", "empty": "bad window", "record": False, "inline_regs": False}
            else:
                return {"names": ["error"], "rows": [{"error": str(_cand_raw)}], "sql": "-- window parse error", "warnings": [], "mode":"both", "empty": "bad window", "record": False, "inline_regs": False}

    limit = getattr(ctx.opts, "limit", None) if ctx and hasattr(ctx, "opts") else None
    if limit is None:
        limit = getattr(a, "limit", None)
    if limit is None:
        limit = 1000
    try:
        limit = int(limit)
    except Exception:
        limit = 1000
    if limit > 5000:
        limit = 5000

    # flag-only options work without -- (bare word); value-taking options require --
    _fail_bare = getattr(a, "fail", None)
    if _fail_bare and str(_fail_bare).lower() in ("fail","failed","fails","failure"):
        a.fail_only_arg = True
    _ao_bare = getattr(a, "anomalies_only", None)
    if _ao_bare and str(_ao_bare).lower() in ("anomalies-only","anomalies","anomaly"):
        setattr(a, "anomalies_only", True)
    else:
        # flagged alias
        if getattr(a, "anomalies_only_flag", False):
            setattr(a, "anomalies_only", True)
    _det_bare = getattr(a, "detail", None)
    if _det_bare and str(_det_bare).lower() in ("detail","details","per-interval"):
        setattr(a, "detail", True)
    else:
        if getattr(a, "detail_flag", False):
            setattr(a, "detail", True)
    # --fail can come as leaf --fail, bare 'fail' word, or global --fail
    fail_only = bool(getattr(a, "fail_only_arg", False) or getattr(a, "fail", False) or getattr(a, "fail_only", False))
    if not fail_only and ctx and hasattr(ctx, "opts"):
        try:
            if getattr(ctx.opts, "fail", False):
                fail_only = True
        except Exception:
            pass
    # also handle positional 'fail' (forest may pass window='fail')
    for attr in ("window","since","window_arg","from_","range"):
        v = getattr(a, attr, None)
        if isinstance(v, str) and v.strip().lower() in ("fail","failed","fails"):
            fail_only = True
            if attr == "window":
                window_secs = None
            break
    if getattr(a, "anomalies_only", False):
        if not _has_deps():
            out = _build_no_deps_rows(dump_dir, window_secs, getattr(a,"host_filter",None), getattr(a,"iface_filter",None), limit)
            out.update({"empty": "no anomalies (install pandas for full detection)", "record": False, "inline_regs": False})
            return out
        out = _build_summary_pandas(dump_dir, window_secs, getattr(a,"host_filter",None), getattr(a,"iface_filter",None), limit, getattr(a,"speed",None) or "1 Gbps", getattr(a,"threshold",None), fail_only=fail_only)
        anomalies = out.get("anomalies") or []
        # fail filter on anomalies already applied inside _build_summary_pandas
        cols = ["host","type","severity","iface","metric","peak","start","end","duration_min","desc"]
        return {"names": cols, "rows": anomalies[:limit], "sql": "-- anomalies only (Garuda warn 80 crit 90)", "warnings": out.get("warnings",[]), "mode":"both", "empty": "no anomalies in window", "record": False, "inline_regs": False}

    if not _has_deps():
        return _build_no_deps_rows(dump_dir, window_secs, getattr(a,"host_filter",None), getattr(a,"iface_filter",None), limit)

    try:
        if getattr(a, "detail", False):
            return _build_rows_pandas(dump_dir, window_secs, getattr(a,"host_filter",None), getattr(a,"iface_filter",None), limit, getattr(a,"speed",None) or "1 Gbps", getattr(a,"threshold",None))
        return _build_summary_pandas(dump_dir, window_secs, getattr(a,"host_filter",None), getattr(a,"iface_filter",None), limit, getattr(a,"speed",None) or "1 Gbps", getattr(a,"threshold",None), fail_only=fail_only)
    except Exception as e:
        import traceback
        return {"names": ["error"], "rows": [{"error": str(e), "trace": traceback.format_exc()[:1000]}], "sql": "-- saturation error", "warnings": [], "mode":"both", "empty": "error", "record": False, "inline_regs": False}

def _filtered_saturation(ctx, a, allowed_types: set | None, fail_only_default: bool = False):
    """Shared impl for tcp loss / ping loss / latency filtered views over same SAR dump."""
    dump_dir = _resolve_dump(ctx, a)
    if getattr(a, "host_arg", None) and not getattr(a, "host_filter", None):
        a.host_filter = a.host_arg
    if getattr(a, "iface_arg", None) and not getattr(a, "iface_filter", None):
        a.iface_filter = a.iface_arg
    window_secs = None
    cand = getattr(a, "since", None) or getattr(a, "window_arg", None) or getattr(a, "from_", None) or getattr(a, "range", None) or getattr(a, "window", None)
    if cand:
        cand = cand.strip().lstrip("-")
        try:
            from ..idf.cadmus import parse_window
            window_secs = parse_window(cand)
        except Exception:
            import re as _re
            _cand_raw = cand.strip()
            if getattr(a, "window", None) == _cand_raw or getattr(a, "window", None) == ("-" + _cand_raw):
                if _re.match(r"^\d+\.\d+\.\d+\.\d+$", _cand_raw) or (_re.match(r"^[a-zA-Z0-9_.-]+$", _cand_raw) and "." in _cand_raw) or _re.match(r"^eth\d+$|^br\d+|^tap|^vnet", _cand_raw, _re.I):
                    if not getattr(a, "host_filter", None) and (_re.match(r"^\d+\.\d+\.\d+\.\d+$", _cand_raw) or "." in _cand_raw):
                        a.host_filter = _cand_raw
                        if getattr(a, "host_arg", None) and not getattr(a, "iface_filter", None):
                            a.iface_filter = a.host_arg
                    elif not getattr(a, "iface_filter", None):
                        a.iface_filter = _cand_raw
                        if getattr(a, "host_arg", None) and not getattr(a, "host_filter", None):
                            a.host_filter = a.host_arg
                    cand = None
                    window_secs = None
                else:
                    return {"names": ["error"], "rows": [{"error": f"bad window '{_cand_raw}': use -1h, 30m, 2h, 1d etc."}], "sql": "-- window parse error", "warnings": [], "mode": "both", "empty": "bad window", "record": False, "inline_regs": False}
            else:
                return {"names": ["error"], "rows": [{"error": str(_cand_raw)}], "sql": "-- window parse error", "warnings": [], "mode": "both", "empty": "bad window", "record": False, "inline_regs": False}
    limit = getattr(ctx.opts, "limit", None) if ctx and hasattr(ctx, "opts") else None
    if limit is None:
        limit = getattr(a, "limit", None)
    if limit is None:
        limit = 1000
    try:
        limit = int(limit)
    except Exception:
        limit = 1000
    if limit > 5000:
        limit = 5000
    _fail_bare = getattr(a, "fail", None)
    if _fail_bare and str(_fail_bare).lower() in ("fail", "failed", "fails", "failure"):
        a.fail_only_arg = True
    _ao_bare = getattr(a, "anomalies_only", None)
    if _ao_bare and str(_ao_bare).lower() in ("anomalies-only", "anomalies", "anomaly"):
        setattr(a, "anomalies_only", True)
    else:
        if getattr(a, "anomalies_only_flag", False):
            setattr(a, "anomalies_only", True)
    _det_bare = getattr(a, "detail", None)
    if _det_bare and str(_det_bare).lower() in ("detail", "details", "per-interval"):
        setattr(a, "detail", True)
    else:
        if getattr(a, "detail_flag", False):
            setattr(a, "detail", True)
    fail_only = bool(getattr(a, "fail_only_arg", False) or getattr(a, "fail", False) or getattr(a, "fail_only", False) or fail_only_default)
    if not fail_only and ctx and hasattr(ctx, "opts"):
        try:
            if getattr(ctx.opts, "fail", False):
                fail_only = True
        except Exception:
            pass
    for attr in ("window", "since", "window_arg", "from_", "range"):
        v = getattr(a, attr, None)
        if isinstance(v, str) and v.strip().lower() in ("fail", "failed", "fails"):
            fail_only = True
            if attr == "window":
                window_secs = None
            break
    if not _has_deps():
        return _build_no_deps_rows(dump_dir, window_secs, getattr(a, "host_filter", None), getattr(a, "iface_filter", None), limit)
    try:
        out = _build_summary_pandas(dump_dir, window_secs, getattr(a, "host_filter", None), getattr(a, "iface_filter", None), limit, getattr(a, "speed", None) or "1 Gbps", getattr(a, "threshold", None), fail_only=fail_only)
        if allowed_types is not None:
            anomalies = [an for an in (out.get("anomalies") or []) if an.get("type") in allowed_types]
            out["anomalies"] = anomalies
            # also filter rows to those whose inline anomaly type matches allowed set
            rows = out.get("rows") or []
            filt_rows = []
            for r in rows:
                an = (r.get("anomaly") or "")
                # anomaly string like "critical: Packet Drops ..."
                hit = any(t.lower() in an.lower() for t in allowed_types) if an else False
                # keep rows with no anomaly only when not fail_only (so latency fail still hides zeros)
                if hit or (not fail_only and not an):
                    filt_rows.append(r)
                elif fail_only and hit:
                    filt_rows.append(r)
            # if filtering by type yields rows, use it; otherwise fall back to all rows (so empty is explicit)
            if allowed_types and filt_rows or fail_only:
                # for latency fail we want only failed rows of that type
                if filt_rows:
                    out["rows"] = filt_rows
                elif fail_only:
                    out["rows"] = []
            out["sql"] = out.get("sql", "") + f" -- filtered to {','.join(sorted(allowed_types))}"
        return out
    except Exception as e:
        import traceback
        return {"names": ["error"], "rows": [{"error": str(e), "trace": traceback.format_exc()[:1000]}], "sql": "-- filtered saturation error", "warnings": [], "mode": "both", "empty": "error", "record": False, "inline_regs": False}


# Map requested `show <X>` to SAR anomaly types (Garuda detector names)
_TCP_LOSS_TYPES = {"Packet Drops", "Error Spike", "Packet Flood"}
_PING_LOSS_TYPES = {"Packet Drops", "Error Spike"}
_LATENCY_TYPES = {"Sudden Traffic Drop", "Traffic Asymmetry", "Bandwidth Saturation", "Interface Saturation"}


@handler(
    arg("window", nargs="?", help="time window like -1h (1m..30d); also --since -1h"),
    arg("host_arg", nargs="?", help="host filter (same as --host; no -- needed)"),
    arg("iface_arg", nargs="?", help="interface filter (same as --iface; no -- needed)"),
    arg("--since", dest="since", metavar="WINDOW", help="alias for positional -1h"),
    arg("--window", dest="window_arg", metavar="WINDOW", help="alias for --since"),
    arg("--from", dest="from_", metavar="WINDOW", help="alias for --since"),
    arg("--range", dest="range", metavar="RANGE", help="alias for --since"),
    arg("--host", dest="host_filter", metavar="HOST", help="filter to one AHV host IP/hostname"),
    arg("--iface", "--interface", dest="iface_filter", metavar="IFACE", help="filter to one interface"),
    arg("--speed", dest="speed", metavar="SPEED", help="link speed for util%% (default 1 Gbps)"),
    arg("--threshold", dest="threshold", type=float, metavar="PCT", help="only show where metric >= PCT"),
    arg("fail", nargs="?", help="flag-only: only failed (critical/warning) – no -- needed; same as --fail"),
    arg("--fail", dest="fail_only_arg", action="store_true", help="alias for bare 'fail'"),
    arg("anomalies-only", nargs="?", help="flag-only: only anomaly rows"),
    arg("--anomalies-only", dest="anomalies_only_flag", action="store_true", help="alias for bare 'anomalies-only'"),
    arg("detail", nargs="?", help="flag-only: per-interval detail"),
    arg("--detail", dest="detail_flag", action="store_true", help="alias for bare 'detail'"),
    arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="dump dir"),
    arg("--sar-dump", dest="sar_dump", metavar="DIR", help="alias for --ahv-dump"),
    arg("--dump", dest="dump", metavar="DIR", help="alias for --ahv-dump"),
)
def tcp_loss(ctx, a):
    """TCP loss from SAR: EDEV rxdrop/txdrop + error spikes per host/iface (AHV+PC SAR dump-only, OOM-safe)."""
    try:
        from ..idf.cadmus import install_local_oom_guard
        install_local_oom_guard(900)
    except Exception:
        pass
    return _filtered_saturation(ctx, a, _TCP_LOSS_TYPES)


@handler(
    arg("window", nargs="?", help="time window like -1h (1m..30d); also --since -1h"),
    arg("host_arg", nargs="?", help="host filter (same as --host; no -- needed)"),
    arg("iface_arg", nargs="?", help="interface filter (same as --iface; no -- needed)"),
    arg("--since", dest="since", metavar="WINDOW", help="time window like -1h"),
    arg("--window", dest="window_arg", metavar="WINDOW", help="alias for --since"),
    arg("--from", dest="from_", metavar="WINDOW", help="alias for --since"),
    arg("--range", dest="range", metavar="RANGE", help="alias for --since"),
    arg("--host", dest="host_filter", metavar="HOST", help="filter to one AHV host IP/hostname"),
    arg("--iface", "--interface", dest="iface_filter", metavar="IFACE", help="filter to one interface"),
    arg("--speed", dest="speed", metavar="SPEED", help="link speed for util%% (default 1 Gbps)"),
    arg("--threshold", dest="threshold", type=float, metavar="PCT", help="only show where metric >= PCT"),
    arg("fail", nargs="?", help="flag-only: only failed (critical/warning) – no -- needed"),
    arg("--fail", dest="fail_only_arg", action="store_true", help="alias for bare 'fail'"),
    arg("anomalies-only", nargs="?", help="flag-only: only anomaly rows"),
    arg("--anomalies-only", dest="anomalies_only_flag", action="store_true", help="alias for bare 'anomalies-only'"),
    arg("detail", nargs="?", help="flag-only: per-interval detail"),
    arg("--detail", dest="detail_flag", action="store_true", help="alias for bare 'detail'"),
    arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="dump dir"),
    arg("--sar-dump", dest="sar_dump", metavar="DIR", help="alias for --ahv-dump"),
    arg("--dump", dest="dump", metavar="DIR", help="alias for --ahv-dump"),
)
def ping_loss(ctx, a):
    """Ping loss from SAR: packet drops / errors per host/iface (AHV+PC SAR dump-only, OOM-safe)."""
    try:
        from ..idf.cadmus import install_local_oom_guard
        install_local_oom_guard(900)
    except Exception:
        pass
    return _filtered_saturation(ctx, a, _PING_LOSS_TYPES)


@handler(
    arg("window", nargs="?", help="time window like -1h (1m..30d); also --since -1h"),
    arg("host_arg", nargs="?", help="host filter (same as --host; no -- needed)"),
    arg("iface_arg", nargs="?", help="interface filter (same as --iface; no -- needed)"),
    arg("--since", dest="since", metavar="WINDOW", help="time window like -1h"),
    arg("--window", dest="window_arg", metavar="WINDOW", help="alias for --since"),
    arg("--from", dest="from_", metavar="WINDOW", help="alias for --since"),
    arg("--range", dest="range", metavar="RANGE", help="alias for --since"),
    arg("--host", dest="host_filter", metavar="HOST", help="filter to one AHV host IP/hostname"),
    arg("--iface", "--interface", dest="iface_filter", metavar="IFACE", help="filter to one interface"),
    arg("--speed", dest="speed", metavar="SPEED", help="link speed for util%% (default 1 Gbps)"),
    arg("--threshold", dest="threshold", type=float, metavar="PCT", help="only show where metric >= PCT"),
    arg("fail", nargs="?", help="flag-only: only failed (critical/warning) – no -- needed; same as --fail; enables fail filter for latency fail"),
    arg("--fail", dest="fail_only_arg", action="store_true", help="alias for bare 'fail'"),
    arg("anomalies-only", nargs="?", help="flag-only: only anomaly rows"),
    arg("--anomalies-only", dest="anomalies_only_flag", action="store_true", help="alias for bare 'anomalies-only'"),
    arg("detail", nargs="?", help="flag-only: per-interval detail"),
    arg("--detail", dest="detail_flag", action="store_true", help="alias for bare 'detail'"),
    arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="dump dir"),
    arg("--sar-dump", dest="sar_dump", metavar="DIR", help="alias for --ahv-dump"),
    arg("--dump", dest="dump", metavar="DIR", help="alias for --ahv-dump"),
)
def latency(ctx, a):
    """Latency from SAR: asymmetry + sudden drop per host/iface (AHV+PC SAR dump-only, OOM-safe; use `fail` for critical/warning only)."""
    try:
        from ..idf.cadmus import install_local_oom_guard
        install_local_oom_guard(900)
    except Exception:
        pass
    # `show latency fail` is routed here with window='fail' – _filtered_saturation handles it
    return _filtered_saturation(ctx, a, _LATENCY_TYPES)


# alias for forest leaf name "link" if someone does `show link`
def link(ctx, a):
    return saturation(ctx, a)
