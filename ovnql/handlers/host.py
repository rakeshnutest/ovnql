"""Host handlers – AHV hypervisor view + OVS tap/ofport from AHV-GW dump.

OVN knows: chassis → tunnel_ip → host_ip, and logical_port (iface-id) → chassis.
AHV OVSDB (conf.db from flow_pc_dump) knows: Interface.name (tap device) + ofport per iface-id.
Dump is the only source – no SSH (PC→CVM→AHV is firewalled). Pure-OVN always works;
with --ahv-dump /home/nutanix/pc_dump_mini ovnql fills real tap/ofport.
"""
from __future__ import annotations

from . import Query, Where, arg, handler, rows_query


def _chassis_hosts_from_engine(ctx):
    """Extract chassis → host_ip/cvm_ip list without SQL (works in pure mode)."""
    hosts = []
    try:
        from ..handlers.routing import load_net
        n = load_net(ctx.engine)
        for chassis_label, (enc_type, ip) in (n.encap or {}).items():
            # find original chassis row to get hostname
            # n.data has Chassis rows – find matching label
            chassis_rows = n.data.get(("ovn_sb", "Chassis"), [])
            hostname = None
            for c in chassis_rows:
                from ..paths import _chassis_label as _lbl
                if _lbl(c) == chassis_label:
                    hostname = c.get("hostname") or c.get("name")
                    break
            hosts.append({"chassis": chassis_label, "hostname": hostname or chassis_label, "host_ip": ip, "tunnel_ip": ip, "encap_type": enc_type})
        if hosts:
            try:
                from ..idf import host_details_for_chassis
                from ..idf.source import IdfSource
                snap_idf = getattr(ctx.engine, "_snapshot_idf", None) or getattr(ctx.opts, "_snapshot_idf", None)
                idf = None
                if snap_idf:
                    idf = IdfSource(snapshot_data=snap_idf).load()
                else:
                    try:
                        src = IdfSource()
                        if src.available():
                            idf = src.load()
                    except Exception:
                        idf = None
                if idf:
                    for h in hosts:
                        det = host_details_for_chassis(h["chassis"], h["tunnel_ip"], idf) or {}
                        if det.get("cvm_ip"):
                            h["cvm_ip"] = det["cvm_ip"]
                        # enrich other fields for completeness
                        for k in ("domain","cluster","host","host_ip","bmc_ip","node_status","hypervisor","cluster_uuid"):
                            if det.get(k):
                                h[k] = det[k]
            except Exception:
                pass
            return hosts
    except Exception:
        pass
    return hosts


# Helpers for CLI early-dispatch (pure-Python, no SQL)
def _build_host_rows(ctx, a):
    """Build show host / show hosts rows (pure Python). Returns dict for cli.run."""
    try:
        from ..handlers.routing import load_net
        from .. import paths
        n = load_net(ctx.engine)
        # IDF enrichment
        try:
            from ..idf.source import IdfSource
            from ..idf import host_details_for_chassis
            snap = getattr(ctx.engine, "_snapshot_idf", None) or getattr(ctx.opts, "_snapshot_idf", None)
            if snap:
                idf = IdfSource(snapshot_data=snap).load() or {}
            else:
                try:
                    src = IdfSource()
                    idf = src.load() if src.available() else {}
                except Exception:
                    idf = {}
        except Exception:
            idf = {}
        rows = []
        chassis_rows = n.data.get(("ovn_sb", "Chassis"), [])
        # Build encap map already in n.encap
        for c in sorted(chassis_rows, key=lambda x: paths._chassis_label(x)):
            lbl = paths._chassis_label(c)
            enc = n.encap.get(lbl, (None, None))
            needle = ""
            # a may have .name or .host_filter
            if hasattr(a, "host_filter") and a.host_filter:
                needle = a.host_filter.lower()
            elif getattr(a, "name", None):
                needle = (a.name or "").lower()
            if needle:
                if needle not in (lbl or "").lower() and needle not in (c.get("hostname") or "").lower() and needle not in (enc[1] or "").lower():
                    continue
            row = {"chassis": lbl, "hostname": c.get("hostname"), "encap_type": enc[0], "tunnel_ip": enc[1]}
            if idf:
                try:
                    det = host_details_for_chassis(lbl, enc[1], idf) or {}
                    for k in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid"):
                        if det.get(k):
                            row[k] = det[k]
                        else:
                            row.setdefault(k, None)
                except Exception:
                    pass
            for k in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid"):
                row.setdefault(k, None)
            try:
                pb = n.data.get(("ovn_sb", "Port_Binding"), [])
                cnt = 0
                for p in pb:
                    ch_uuid = p.get("chassis")
                    ch_label = n.chassis_by_uuid.get(ch_uuid) if ch_uuid else None
                    if ch_label == lbl or ch_uuid == c.get("_uuid"):
                        cnt += 1
                row["bound_ports"] = cnt
            except Exception:
                pass
            rows.append(row)
        cols = ["chassis","hostname","encap_type","tunnel_ip"]
        for c in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid","bound_ports"):
            if any(r.get(c) for r in rows) and c not in cols:
                cols.append(c)
        desired = ["chassis","hostname","domain","cluster","host","host_ip","tunnel_ip","encap_type","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid","bound_ports"]
        ordered = [c for c in desired if c in cols] + [c for c in cols if c not in desired]
        return {"names": ordered, "rows": rows, "sql": "-- pure host", "warnings": getattr(ctx.engine,"warnings",[]), "mode": getattr(ctx.engine,"mode","both"), "inline_regs": False, "record": False, "empty": "no chassis", "text": None}
    except Exception as e:
        import traceback
        return {"names": ["chassis","error"], "rows": [{"chassis": "error", "error": str(e), "trace": traceback.format_exc()[:800]}], "sql": "-- host error", "warnings": [], "mode": "both", "inline_regs": False, "record": False, "empty": "no chassis", "text": None}


def _resolve_ahv_dump(ctx, a=None):
    # global --ahv-dump, or handler-local, or env var
    import os
    cand = getattr(ctx.opts, "ahv_dump", None) if ctx and getattr(ctx, "opts", None) else None
    if not cand and a is not None:
        cand = getattr(a, "ahv_dump", None)
    if not cand:
        cand = os.environ.get("OVNQL_AHV_DUMP") or os.environ.get("AHV_DUMP")
    return cand


def _fetch_host_ovs_map(ctx, a, chassis_hosts, timeout=6):
    """Fetch tap/ofport exclusively from AHV-GW dump (flow_pc_dump). No SSH fallback."""
    live_map: dict = {}
    diags: list[str] = []
    dump_dir = _resolve_ahv_dump(ctx, a)
    # --with-host is now alias for --ahv-dump; no SSH path
    if not dump_dir:
        if getattr(a, "with_host", False):
            diags.append("use --ahv-dump /home/nutanix/pc_dump_mini (AHV-GW mTLS dump); PC→AHV SSH is firewalled and has been removed – dump is the only source for tap/ofport")
        return live_map, diags
    if not chassis_hosts:
        return live_map, diags
    try:
        from ..host_ovs_dump import fetch_from_dump
        dump_map = fetch_from_dump(chassis_hosts, dump_dir)
        if dump_map:
            for ch, dm in dump_map.items():
                live_map[ch] = dm
                diags.append(f"host {ch} ({dm.get('host_ip')}): tap/ofport from dump {dm.get('source')}")
            # hosts present in chassis_hosts but missing from dump → explain
            for h in chassis_hosts:
                ch = h.get("chassis") or h.get("host_ip")
                if ch not in live_map:
                    diags.append(f"host {ch} ({h.get('host_ip')}): not in dump {dump_dir} (expected <dump>/ahv_gateway/<host_ip>/files/etc/openvswitch/conf.db)")
        else:
            diags.append(f"ahv-dump {dump_dir}: empty (no conf.db found; expected <dump>/ahv_gateway/<host_ip>/files/etc/openvswitch/conf.db)")
    except Exception as e:
        diags.append(f"dump fetch error: {e}")
    return live_map, diags


def _build_host_ovs_rows(ctx, a):
    """Build show host-ovs rows (pure Python). Handles --with-host live fetch."""
    try:
        from ..handlers.routing import load_net
        from .. import paths
        n = load_net(ctx.engine)
        rows = []
        lsp_switch = n.switch_of
        lsp_map = n.lsp
        for port, pb in n.pb.items():
            chassis_uuid = pb.get("chassis")
            if not chassis_uuid:
                continue
            chassis = n.chassis_by_uuid.get(chassis_uuid) or chassis_uuid
            enc = n.encap.get(chassis, (None, None))
            tunnel_ip = enc[1]
            lsp = lsp_map.get(port)
            switch = lsp_switch.get(port) if lsp else None
            typ = (lsp.get("type") if lsp else None) or pb.get("type") or "vm"
            if typ == "":
                typ = "vm"
            # n.ips returns list of IP strings for that port
            plain_ips = n.ips(port) if port in n.names.ports else []
            # ensure list
            if isinstance(plain_ips, str):
                plain_ips = [plain_ips]
            # n.names.ports[port] = (macs, ips, has_unknown)
            try:
                macs = n.names.ports.get(port, ([], [], False))[0] if port in n.names.ports else []
            except Exception:
                macs = []
            up = pb.get("up") if pb.get("up") is not None else True
            host_filter = getattr(a, "host_filter", None)
            name = getattr(a, "name", None)
            if host_filter:
                if host_filter.lower() not in (chassis or "").lower() and host_filter != chassis and host_filter.lower() not in (tunnel_ip or "").lower():
                    continue
            if name and name.startswith("port_"):
                if port != name:
                    continue
            elif name and not host_filter:
                if name.lower() not in (chassis or "").lower() and name.lower() not in (port or "").lower() and name.lower() not in (tunnel_ip or "").lower():
                    continue
            ovs_bridge = "br-int"
            tap = None
            ofport = None
            rows.append({
                "chassis": chassis,
                "host_ip": tunnel_ip,
                "switch": switch,
                "port": port,
                "type": typ,
                "ips": plain_ips,
                "mac": macs,
                "up": up,
                "ovs_bridge": ovs_bridge,
                "tap": tap,
                "ofport": ofport,
                "ovs_port_key": pb.get("tunnel_key"),
                "ovs_metadata": n.key.get(switch) if switch else None,
                "seen_in": "nb+sb" if lsp else "sb-only",
            })
        # fetch tap/ofport exclusively from AHV-GW dump
        chassis_hosts = _chassis_hosts_from_engine(ctx)
        if getattr(a, "host_filter", None) or getattr(a, "name", None):
            needle = (getattr(a, "host_filter", None) or getattr(a, "name", None) or "").lower()
            if needle and not needle.startswith("port_"):
                chassis_hosts = [h for h in chassis_hosts if needle in (h["chassis"] or "").lower() or needle in (h["hostname"] or "").lower() or needle == (h["host_ip"] or "").lower()]
        # unify: _fetch_host_ovs_map decides live vs dump vs both
        live_map, live_diags = _fetch_host_ovs_map(ctx, a, chassis_hosts, timeout=6)
        # annotate rows with fetched tap/ofport when available
        if live_map:
            for r in rows:
                chassis = r.get("chassis")
                port = r.get("port")
                live = live_map.get(chassis) or {}
                iface = (live.get("interfaces") or {}).get(port) if live else None
                if iface:
                    r["tap"] = iface.get("tap") or iface.get("name")
                    ofp = iface.get("ofport")
                    r["ofport"] = ofp
                else:
                    r["tap"] = "<no dump data>" if live_map else "<--ahv-dump to fetch>"
                    r["ofport"] = None
        else:
            # no fetch attempted – show hint placeholder
            for r in rows:
                r["tap"] = "<--ahv-dump to fetch>"
                r["ofport"] = None
        bridge_filter = getattr(a, "bridge", None)
        if bridge_filter:
            rows = [r for r in rows if r.get("ovs_bridge") == bridge_filter]
        rows = sorted(rows, key=lambda x: (x.get("chassis") or "", x.get("switch") or "", x.get("port") or ""))
        cols = ["chassis","host_ip","switch","port","type","ips","mac","up","ovs_bridge","tap","ofport","ovs_port_key","ovs_metadata","seen_in"]
        hints = []
        if not _resolve_ahv_dump(ctx, a) and rows:
            hints.append("OVN view only – tap/ofport lives in AHV OVSDB conf.db. Pass --ahv-dump /home/nutanix/pc_dump_mini (from `panacea_cli flow_pc_dump.py --output_dir /home/nutanix/pc_dump_mini`) to fill tap/ofport; trace also honours --ahv-dump.")
        for d in live_diags:
            hints.append(f"host fetch: {d} – OVN fallback shown")
        warns = list(getattr(ctx.engine,"warnings",[]) or [])
        warns += hints
        return {"names": cols, "rows": rows, "sql": "-- pure host-ovs", "warnings": warns, "mode": getattr(ctx.engine,"mode","both"), "inline_regs": False, "record": False, "empty": "no ports bound to a chassis (OVN has no Port_Binding.chassis assignment)", "text": None}
    except Exception as e:
        import traceback
        return {"names": ["error"], "rows": [{"error": str(e), "trace": traceback.format_exc()[:1200]}], "sql": "-- host-ovs error", "warnings": [], "mode": "both", "inline_regs": False, "record": False, "empty": "error", "text": None}


@handler(arg("name", nargs="?", help="chassis/hostname, host IP or substring"),
         arg("--host", dest="host_filter", metavar="HOST", help="filter to one host"))
def hosts(ctx, a):
    """List AHV hosts (chassis) – host-centric view of `show chassis`."""
    w = Where().add(a.name, "(chassis LIKE ? OR hostname LIKE ?)")
    if a.host_filter:
        w.add(a.host_filter, "(chassis = ? OR hostname = ?)")
    params = []
    if a.name:
        params += [f"%{a.name}%", f"%{a.name}%"]
    if a.host_filter:
        params += [a.host_filter, a.host_filter]
    return Query(f"SELECT * FROM ovn_views.chassis{w} ORDER BY chassis", params,
                 "chassis hostname tunnel_ip encap_type bound_ports is_active_gw active_gw_ports ha_groups nb_cfg config_lag last_sync")


@handler(arg("name", nargs="?", help="chassis/hostname, host IP or logical port"),
         arg("--host", dest="host_filter", metavar="HOST"),
         arg("--bridge", metavar="BRIDGE", help="filter to one OVS bridge (e.g. br-int)"),
         arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="AHV-GW dump dir for tap/ofport (flow_pc_dump /home/nutanix/pc_dump_mini); only source – no SSH"),
         arg("--with-host", dest="with_host", action="store_true", help="deprecated alias for --ahv-dump (kept for compat; use --ahv-dump)"),
         arg("--host-user", dest="host_user", metavar="USER", help="unused (kept for compat)"),
         arg("--ssh-opts", dest="ssh_opts", metavar="OPTS", help="unused (kept for compat)"))
def host_ovs(ctx, a):
    """Per-host OVS view: every OVN port on each chassis with its OVS bridge + tap/ofport from --ahv-dump."""
    # support global --ahv-dump as well
    if not getattr(a, "ahv_dump", None) and getattr(ctx.opts, "ahv_dump", None):
        a.ahv_dump = ctx.opts.ahv_dump
    live_map, live_diags = ({}, [])
    # SQL path: we still want host_ovs_map for _enriched_text
    chassis_hosts = _chassis_hosts_from_engine(ctx)
    if a.host_filter or a.name:
        needle = (a.host_filter or a.name).lower() if (a.host_filter or a.name) else ""
        if needle and not needle.startswith("port_"):
            chassis_hosts = [h for h in chassis_hosts if needle in (h["chassis"] or "").lower() or needle in (h["hostname"] or "").lower() or needle == (h["host_ip"] or "").lower()]
    live_map, live_diags = _fetch_host_ovs_map(ctx, a, chassis_hosts, timeout=6)
    params = []
    where_sql = ""
    if a.host_filter:
        where_sql = " WHERE (chassis = ? OR chassis LIKE ?)"
        params = [a.host_filter, f"%{a.host_filter}%"]
    elif a.name and a.name.startswith("port_"):
        where_sql = " WHERE (port = ?)"
        params = [a.name]
    elif a.name:
        where_sql = " WHERE (chassis LIKE ? OR port LIKE ?)"
        params = [f"%{a.name}%", f"%{a.name}%"]
    base_sql = f"SELECT chassis, tunnel_ip AS host_ip, port, switch, type, plain_ips AS ips, mac, up, ovs_port_key, ovs_metadata, seen_in FROM ovn_views.port_meta WHERE chassis IS NOT NULL{where_sql} ORDER BY chassis, switch, port"
    def _text(rows, full=False):
        lines = []
        if not getattr(a, "ahv_dump", None) and not _resolve_ahv_dump(ctx, a) and rows:
            lines.append("OVN view only – tap/ofport lives in AHV OVSDB conf.db. Pass --ahv-dump /home/nutanix/pc_dump_mini to fill tap/ofport.")
        if live_diags:
            for d in live_diags:
                lines.append(f"host fetch: {d}")
        return "\n".join(lines) if lines else None
    q = Query(base_sql, params, "chassis host_ip switch port type ips mac up ovs_port_key ovs_metadata seen_in", text=_text)
    if live_map:
        orig_text = q.text
        def _enriched_text(rows2, full2=False):
            for r in rows2:
                chassis = r.get("chassis")
                port = r.get("port")
                live = live_map.get(chassis) or {}
                iface = (live.get("interfaces") or {}).get(port) if live else None
                if iface:
                    r["tap"] = iface.get("tap") or ""
                    ofp = iface.get("ofport")
                    r["ofport"] = str(ofp) if ofp not in (None, "") else ""
                    r["ovs_bridge"] = "br-int"
                else:
                    r["tap"] = "<no dump data>"
                    r["ofport"] = ""
                    r["ovs_bridge"] = "br-int"
            prefix = orig_text(rows2, full2) if orig_text else ""
            return prefix
        q.columns = ["chassis", "host_ip", "switch", "port", "type", "ips", "mac", "up", "ovs_bridge", "tap", "ofport", "ovs_port_key", "ovs_metadata", "seen_in"]
        q.text = _enriched_text
    return q
