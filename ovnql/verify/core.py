"""verify – pure-Python verify execution (independent)."""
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



def _run_verify(engine, a):
    src_arg = getattr(a, 'src', None) or getattr(a, 'src_pos', None)
    dst_arg = getattr(a, 'dst', None) or getattr(a, 'dst_pos', None) or getattr(a, 'to', None)
    if not src_arg or not dst_arg:
        raise OvnqlError("specify two endpoints: verify PORT1|IP1 PORT2|IP2 [--proto tcp --dport 443]")
    n = load_net(engine, paths.WALK_TABLES)
    src_port, src_ips = _resolve_port(n, src_arg, allow_ip=True)
    dst_port, dst_ips = _resolve_port(n, dst_arg, allow_ip=True)
    if not src_port and not dst_port:
        raise OvnqlError("at least one endpoint must be an OVN port (or an IP owned by an OVN port)")

    sport = int(a.from_port) if a.from_port and a.from_port.isdigit() else None
    if a.from_port and sport is None:
        raise OvnqlError("--from-port takes a single port number")
    want_fams = [4] if a.proto == "icmp4" else [6] if a.proto == "icmp6" else [4, 6]
    proto = "icmp" if a.proto in ("icmp", "icmp4", "icmp6") else a.proto
    if a.port_number and not proto:
        raise OvnqlError("--dport/--port-number requires --proto (tcp, udp, or sctp)")
    if a.port_number and proto == "icmp":
        raise OvnqlError("icmp does not take --dport/--port-number")

    d1, d2 = ("incoming", "outgoing") if (not src_port and dst_port) else ("outgoing", "incoming")
    dir_pairs = [(d1, src_port, src_ips, dst_port, dst_ips)]
    if not getattr(a, 'one_way', False):
        dir_pairs.append((d2, dst_port, dst_ips, src_port, src_ips))

    rows, missing_notes, cache = [], [], {}
    single_query = bool(proto and (not a.port_number or a.port_number.isdigit()))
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
            if proto:
                if proto == "icmp":
                    rows.append(_eval_one(n, sp, sip, dp, dip, "icmp", None, sport, direction, fam, cache))
                elif a.port_number and a.port_number.isdigit():
                    rows.append(_eval_one(n, sp, sip, dp, dip, proto, int(a.port_number), sport, direction, fam, cache))
                else:
                    rows += _eval_sweep(n, sp, sip, dp, dip, proto, a.port_number or "1-65535", sport, direction, fam, cache)
            else:
                rows.append(_eval_one(n, sp, sip, dp, dip, "icmp", None, sport, direction, fam, cache))
                rows += _eval_sweep(n, sp, sip, dp, dip, "tcp", "1-65535", sport, direction, fam, cache)
                rows += _eval_sweep(n, sp, sip, dp, dip, "udp", "1-65535", sport, direction, fam, cache)

    if not rows:
        raise OvnqlError("no common IP family between source and destination (" + "; ".join(missing_notes) + ")")
    _attach_verify_cookies(engine, rows)
    # inject allowed/conditional/ips etc for compatibility
    for r in rows:
        if "allowed" not in r:
            r["allowed"]= r.get("verdict")=="ALLOWED"
        if "conditional" not in r: r["conditional"]=False
        if "from_ip" not in r: r["from_ip"]= r.get("src_ip","") or ""
        if "to_ip" not in r: r["to_ip"]= r.get("dst_ip","") or ""
        for k in ("src_out_reason","src_out_hint","src_out_ct_label","src_reg14","dst_in_reason","dst_in_hint","dst_in_ct_label","dst_reg14"):
            r.setdefault(k, None)
        cols = ["direction", "ip_family", "from_port", "from_ip", "to_port", "to_ip", "proto", "port_number", "verdict", "allowed", "conditional", "src_host", "src_switch", "src_metadata", "src_out_verdict", "src_out_label", "src_out_cookies", "src_out_reason", "src_out_hint", "src_out_ct_label", "src_reg14", "dst_host", "dst_switch", "dst_metadata", "dst_in_verdict", "dst_in_label", "dst_in_cookies", "dst_in_reason", "dst_in_hint", "dst_in_ct_label", "dst_reg14"]
    return {"names": cols, "rows": rows, "text": _verify_text(single_query, missing_notes), "record": False, "empty": "no results"}


