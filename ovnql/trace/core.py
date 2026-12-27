"""trace – pure-Python trace execution (independent)."""
from __future__ import annotations

import ipaddress as ipa
import re
from .. import labels, paths, report
from ..engine import Flows, OvnqlError
from ..handlers.routing import load_net
from ..handlers.security import _acl_sides, _eval_one, _eval_sweep, _resolve_port, _verify_text
from ..handlers.trace import (
    EXTRA_TABLES as TRACE_TABLES,
    _arp_l2_info,
    _format_trace,
    _is_ovn_vip_or_nat,
    _iface_details,
    _pbr_details,
    _rc_endpoints,
    _route_explanation,
    _switch_arp_info,
    _switch_subnet,
    _tcpdump_plan,
)
from ..match import Names, resolve

PREFIX_RE = re.compile(r"ip[46]\.(?:dst|src)\s*==\s*([0-9a-fA-F.:/]+)")


IDF_ELIGIBLE_PY = {"vpc","vpcs","routers","router","subnet","subnets","sw","switches","switch","ports","port","dhcp","chassis"}

def _snapshot_opt_idf(engine, opts):
    for src in (getattr(engine, "_snapshot_idf", None) if engine else None, getattr(opts, "_snapshot_idf", None) if opts else None):
        if isinstance(src, dict) and src:
            return src
    return None

def _idf_for(opts, engine):
    if opts and getattr(opts, "no_idf", False):
        return {}
    if engine and getattr(engine, "is_ic", False):
        return {}
    snap = _snapshot_opt_idf(engine, opts)
    if opts and getattr(opts, "with_idf", False):
        if snap:
            try:
                from ..idf import IdfSource
                return IdfSource(snapshot_data=snap).load()
            except Exception:
                return {}
        try:
            from ..idf import IdfSource
            if not IdfSource().available():
                # still warn via engine if explicitly requested
                if engine is not None:
                    try: engine.warnings.append("IDF requested but unavailable (no probe/idfcli)")
                    except: pass
                return {}
            return IdfSource().load()
        except Exception:
            return {}
    elif opts and getattr(opts, "demo", False):
        if snap:
            try:
                from ..idf import IdfSource
                return IdfSource(snapshot_data=snap).load()
            except Exception:
                pass
        # fallback: load bundled demo_idf.json
        try:
            import json as _js
            from pathlib import Path as _P
            demo_idf_p = _P(__file__).parent / "data" / "demo_idf.json"
            if demo_idf_p.exists():
                raw = _js.loads(demo_idf_p.read_text())
                # raw may be {entity_type: [raw_entities]} – flatten via snapshot path
                from ..idf import IdfSource as _IDS
                # raw is already raw entities, let IdfSource flatten; wrap as snapshot_data
                # But our demo_idf.json was raw entities, need to flatten via IdfSource snapshot path:
                # If raw contains flattened already (has uuid), use directly; else flatten via IdfSource
                # Try both: pass raw as snapshot_data, IdfSource handles flatten
                idx = _IDS(snapshot_data=raw).load()
                if idx:
                    return idx
                # if raw is already flat format, second try with original raw not flattened
                # Build flat via flatten helper
                from ..idf.source import flatten_idf_entity as _flat
                flat = {}
                for k, lst in raw.items():
                    fl = [f for f in (_flat(e) for e in lst) if f]
                    if fl:
                        flat[k] = fl
                if flat:
                    return _IDS(snapshot_data=flat).load()
            else:
                if demo_idf_p.exists():
                    pass
        except Exception:
            pass
        return {}
    elif opts and getattr(opts, "snapshot", None):
        # snapshot without --with-idf never enriches (no fallback to live)
        return {}
    else:
        # auto mode: always attempt IDF for live eligible views; warn but don't bail if unavailable
        if snap:
            try:
                from ..idf import IdfSource
                return IdfSource(snapshot_data=snap).load()
            except Exception:
                return {}
        try:
            from ..idf import IdfSource
            snap_kwargs = {"snapshot_data": snap} if snap else {}
            src = IdfSource(**snap_kwargs)
            loaded = src.load()
            if not loaded or (not loaded.get("virtual_network_by_uuid") and not loaded.get("atlas_port_by_uuid")):
                # IDF unavailable – mention early but continue
                if engine is not None:
                    try:
                        live = getattr(engine, "endpoints", None)
                        is_live = bool(live and any("ssl:" in str(v) or "tcp:" in str(v) for v in live.values()))
                        if is_live:
                            engine.warnings.append("IDF unavailable (no probe/idfcli) – showing OVN names")
                    except: pass
                return {}
            return loaded
        except Exception:
            return {}


def _cookie_hex(uuid_str):
    return "0x" + (uuid_str[:8].lstrip("0") or "0")


def _sb_cookie_maps(engine):
    """Build (hint_cookies, route_cookies) maps directly from SB Logical_Flow in pure Python."""
    if engine.mode != "both":
        return {}, {}
    data = engine.fetch(
        [("ovn_sb", "Logical_Flow"), ("ovn_sb", "Datapath_Binding"), ("ovn_sb", "Logical_DP_Group")],
        Flows(hints=True),
    )
    dp_name = {}
    for d in data.get(("ovn_sb", "Datapath_Binding"), []):
        ext = d.get("external_ids") or {}
        dp_name[d["_uuid"]] = ext.get("name") or d.get("nb_uuid") or d["_uuid"]
    dp_groups = {g["_uuid"]: g.get("datapaths") or [] for g in data.get(("ovn_sb", "Logical_DP_Group"), [])}

    hint_map = {}
    route_map = {}
    for f in data.get(("ovn_sb", "Logical_Flow"), []):
        ext = f.get("external_ids") or {}
        hint = ext.get("stage-hint")
        if not hint:
            continue
        ck = _cookie_hex(f["_uuid"])
        dps = []
        if f.get("logical_datapath"):
            dps.append(f["logical_datapath"])
        if f.get("logical_dp_group") and f["logical_dp_group"] in dp_groups:
            dps.extend(dp_groups[f["logical_dp_group"]])
        dp_names = [dp_name[u] for u in dps if u in dp_name] or [None]
        match_s = f.get("match") or ""
        m = PREFIX_RE.search(match_s)
        pref = m.group(1) if m else ""
        stage = ext.get("stage-name") or ""
        for dn in dp_names:
            hint_map.setdefault((dn, hint), set()).add(ck)
            if stage == "lr_in_ip_routing":
                route_map.setdefault((dn, hint, pref), set()).add(ck)
    return (
        {k: sorted(v) for k, v in hint_map.items()},
        {k: sorted(v) for k, v in route_map.items()},
    )


def _attach_trace_cookies(engine, flat_rows):
    hint_map, route_map = _sb_cookie_maps(engine)
    for r in flat_rows:
        cks = set()
        dp = r.get("datapath")
        for h in r.get("rules") or []:
            cks.update(hint_map.get((dp, h), ()))
        for rt in r.get("routes") or []:
            h8 = rt[:8]
            pref = rt[9:] if len(rt) > 9 else ""
            cks.update(route_map.get((dp, h8, pref), ()))
            cks.update(route_map.get((dp, h8, ""), ()))
        r["cookies"] = sorted(cks)


def _attach_verify_cookies(engine, rows):
    hint_map, _ = _sb_cookie_maps(engine)
    for r in rows:
        sh, ssw = r.get("src_out_hint"), r.get("src_switch")
        dh, dsw = r.get("dst_in_hint"), r.get("dst_switch")
        r["src_out_cookies"] = hint_map.get((ssw, sh), []) if (ssw and sh) else []
        r["dst_in_cookies"] = hint_map.get((dsw, dh), []) if (dsw and dh) else []



def _run_trace(engine, a):
    src_arg = getattr(a, 'src', None) or getattr(a, 'src_pos', None)
    dst_arg = getattr(a, 'dst', None) or getattr(a, 'dst_pos', None) or getattr(a, 'to', None)
    if not src_arg or not dst_arg:
        raise OvnqlError("specify two endpoints: trace PORT1|IP1 PORT2|IP2 [--proto tcp --dport 443]")
    n = load_net(engine, TRACE_TABLES)
    src_port, src_ips = _resolve_port(n, src_arg, allow_ip=True)
    dst_port, dst_ips = _resolve_port(n, dst_arg, allow_ip=True)
    if not src_port and not dst_port and not (_is_ovn_vip_or_nat(n, src_ips) or _is_ovn_vip_or_nat(n, dst_ips)):
        raise OvnqlError("at least one endpoint must be an OVN port, Load Balancer VIP, or NAT IP")

    sport = int(a.from_port) if a.from_port and a.from_port.isdigit() else None
    if a.from_port and sport is None:
        raise OvnqlError("--from-port takes a single port number")
    dport = int(a.port_number) if a.port_number and a.port_number.isdigit() else None
    if a.port_number and dport is None:
        raise OvnqlError("trace takes a single --dport number (use `verify` for port ranges)")

    want_fams = [4] if a.proto == "icmp4" else [6] if a.proto == "icmp6" else [4, 6]
    proto = "icmp" if a.proto in ("icmp", "icmp4", "icmp6") else a.proto
    if dport is not None and not proto:
        raise OvnqlError("--dport requires --proto (tcp, udp, or sctp)")

    d1, d2 = ("incoming", "outgoing") if (not src_port and dst_port) else ("outgoing", "incoming")
    dir_pairs = [(d1, src_port, src_ips, dst_port, dst_ips)]
    if not getattr(a, 'one_way', False):
        dir_pairs.append((d2, dst_port, dst_ips, src_port, src_ips))

    # Host OVS tap/ofport from AHV-GW dump (dump-only, no SSH) – mirrors handlers/trace.py
    _dump_dir = getattr(a, "ahv_dump", None)
    if not _dump_dir:
        _opts = getattr(engine, "_py_opts", None)
        _dump_dir = getattr(_opts, "ahv_dump", None) if _opts else None
    if not _dump_dir:
        import os as _os
        _dump_dir = _os.environ.get("OVNQL_AHV_DUMP") or _os.environ.get("AHV_DUMP")
    host_ovs_map = None
    if _dump_dir:
        try:
            # Build chassis_hosts from already-loaded Net (no extra SQL needed)
            chassis_hosts = []
            for lbl, (enc_type, ip) in (n.encap or {}).items():
                if ip:
                    chassis_hosts.append({"chassis": lbl, "hostname": lbl, "host_ip": ip, "tunnel_ip": ip})
            # enrich hostname from Chassis rows if available
            for ch in n.data.get(("ovn_sb", "Chassis"), []):
                try:
                    from ..paths import _chassis_label as _lbl_fn
                    lbl2 = _lbl_fn(ch)
                    for h in chassis_hosts:
                        if h["chassis"] == lbl2 and ch.get("hostname"):
                            h["hostname"] = ch["hostname"]
                except Exception:
                    pass
            if chassis_hosts:
                try:
                    from ..host_ovs_dump import fetch_from_dump
                    _dm = fetch_from_dump(chassis_hosts, _dump_dir)
                    host_ovs_map = {}
                    for res in _dm.values():
                        for iface_id, info in (res.get("interfaces") or {}).items():
                            host_ovs_map[iface_id] = info
                except Exception:
                    host_ovs_map = {}
            else:
                host_ovs_map = {}
        except Exception:
            host_ovs_map = None

    reports, flat_rows, missing_notes, cache = [], [], [], {}

    def _run_path(direction_label, tkey, sp, sip, dp, dip, ver, gw_override=None, ecmp_index=0, lb_index=0):
        fam = f"IPv{ver}"
        walk = paths.Walk(n, sp, dip, proto, dport, sport, cache, src_ip=sip, dst_port=dp, gw_override=gw_override, ecmp_index=ecmp_index, lb_index=lb_index)
        hops = walk.run()
        hosts = []
        lb_iter = iter(walk.lb_hits)
        for h in hops:
            if h.get("chassis"):
                tip = n.encap.get(h["chassis"], (None, None))[1]
                if not hosts or hosts[-1][0] != h["chassis"]:
                    hosts.append((h["chassis"], tip))
            if h["device_type"] in ("endpoint", "switch", "router", "sfc", "external"):
                h["in_iface"] = _iface_details(n, h["device_type"], h.get("in_port"))
                h["out_iface"] = _iface_details(n, h["device_type"], h.get("out_port"))
                if host_ovs_map:
                    for side in ("in_port", "out_port"):
                        port = h.get(side)
                        if port and port in host_ovs_map:
                            info = host_ovs_map[port]
                            tap = info.get("tap")
                            ofport = info.get("ofport")
                            if tap:
                                h[f"{side}_tap"] = tap
                                h[f"{side}_ofport"] = ofport
                                base = h["in_iface"] if side == "in_port" else h["out_iface"]
                                base = base or port
                                enriched = f"{base}  tap={tap} ofport={ofport}" if ofport not in (None, -1) else f"{base}  tap={tap}"
                                if side == "in_port":
                                    h["in_iface"] = enriched
                                else:
                                    h["out_iface"] = enriched
            if h["device_type"] == "switch":
                h["subnet"] = _switch_subnet(n, h["device"])
                h["sw_arp_notes"] = _switch_arp_info(n, h["device"], h["in_port"], h["out_port"])
            elif h["device_type"] == "load-balancer" and h["action"] == "translate":
                h["lb_info"] = next(lb_iter, None)
            elif h["device_type"] == "router":
                h["route_info"] = _route_explanation(n, h["device"], h["in_port"], h["dst_ip"], h["src_ip"])
                h["pbr_info"] = _pbr_details(n, h["device"], h["in_port"], h["src_ip"], h["dst_ip"], proto, dport, sport, cache)
                out_rc = _rc_endpoints(n, h["device"], h["out_port"])
                in_rc = _rc_endpoints(n, h["device"], h["in_port"])
                h["rc_endpoints"] = out_rc or in_rc
                h["rc_lrp"] = h["out_port"] if out_rc else (h["in_port"] if in_rc else None)
                h["arp_info"] = _arp_l2_info(n, h["device"], h["in_port"], h["out_port"], h["dst_ip"], h["route_info"])
        disp_proto = ("icmp6" if ver == 6 else "icmp4") if proto == "icmp" else (proto or "any")
        reports.append({
            "key": tkey, "direction": direction_label, "ip_family": fam,
            "from_port": sp or sip, "from_ip": sip, "to_port": dp or dip, "to_ip": dip,
            "proto": disp_proto, "dport": dport, "hosts": hosts,
            "conditional": any(h["conditional"] for h in hops),
            "hops": hops,
            "tcpdump": _tcpdump_plan(hops, sp, dp, disp_proto, dport, sport, host_ovs_map=host_ovs_map),
        })
        for h in hops:
            flat_rows.append({
                "trace_key": tkey, "direction": direction_label, "ip_family": fam,
                "step": h["step"], "device_type": h["device_type"], "device": h["device"], "chassis": h["chassis"],
                "in_port": h["in_port"], "out_port": h["out_port"], "action": h["action"], "detail": h["detail"],
                "src_ip": h["src_ip"], "dst_ip": h["dst_ip"], "datapath": h["datapath"], "ovs_metadata": h["ovs_metadata"],
                "in_key": h["in_key"], "out_key": h["out_key"], "label": h["label"],
                "rules": list(h["rules"] or []), "routes": list(h["routes"] or []), "cookies": [],
            })
        return hops

    for direction, sp, sips, dp, dips in dir_pairs:
        for ver in want_fams:
            fam = f"IPv{ver}"
            sip = next((i for i in sips if (":" in i) == (ver == 6)), None)
            dip = next((i for i in dips if (":" in i) == (ver == 6)), None)
            if not sip or not dip:
                if direction == d1:
                    who = []
                    if not sip:
                        who.append(f"{sp or src_arg} has no {fam}")
                    if not dip:
                        who.append(f"{dp or dst_arg} has no {fam}")
                    missing_notes.append(f"{fam}: skipped ({', '.join(who)})")
                continue
            primary_hops = _run_path(direction, f"{direction}:{fam}", sp, sip, dp, dip, ver)
            max_lb = max(((h.get("lb_info") or {}).get("active_count", 1) for h in primary_hops if h.get("lb_info")), default=1)
            for idx in range(1, min(max_lb, 6)):
                _run_path(f"{direction} | LB backend {idx + 1}/{max_lb}", f"{direction}:{fam}:lb{idx}", sp, sip, dp, dip, ver, lb_index=idx)
            max_ecmp = max(((h.get("route_info") or {}).get("ecmp_count", 1) for h in primary_hops if h["device_type"] == "router"), default=1)
            for idx in range(1, min(max_ecmp, 4)):
                _run_path(f"{direction} | ECMP path {idx + 1}/{max_ecmp}", f"{direction}:{fam}:ecmp{idx}", sp, sip, dp, dip, ver, ecmp_index=idx)
            seen_rc, alt_rc_count = set(), 0
            for h in primary_hops:
                if h["device_type"] != "router" or not h.get("rc_endpoints") or len(h["rc_endpoints"]) <= 1:
                    continue
                rc_lrp = h.get("rc_lrp")
                if not rc_lrp:
                    continue
                active_ch = next((r["chassis"] for r in h["rc_endpoints"] if r["state"] == "active"), h["rc_endpoints"][0]["chassis"])
                for rc in h["rc_endpoints"]:
                    ch = rc.get("chassis")
                    if not ch or ch == active_ch or (rc_lrp, ch) in seen_rc:
                        continue
                    seen_rc.add((rc_lrp, ch))
                    alt_rc_count += 1
                    if alt_rc_count > 4:
                        break
                    prio = f", priority {rc['priority']}" if rc.get("priority") is not None else ""
                    _run_path(f"{direction} | RC path via {ch} [{rc['state'].upper()}{prio}]", f"{direction}:{fam}:rc:{ch}", sp, sip, dp, dip, ver, gw_override={rc_lrp: ch})

    if not reports:
        raise OvnqlError("no common IP family between source and destination (" + "; ".join(missing_notes) + ")")
    _attach_trace_cookies(engine, flat_rows)
    cols = ["direction", "ip_family", "step", "device_type", "device", "chassis", "in_port", "out_port", "action", "ovs_metadata", "cookies", "detail"]
    return {"names": cols, "rows": flat_rows, "text": _format_trace(reports, missing_notes), "record": False, "empty": "no trace hops"}


