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
    # global --ahv-dump, or handler-local, or env var, or auto-discovered default
    import os
    cand = getattr(ctx.opts, "ahv_dump", None) if ctx and getattr(ctx, "opts", None) else None
    if not cand and a is not None:
        cand = getattr(a, "ahv_dump", None)
    if not cand:
        cand = os.environ.get("OVNQL_AHV_DUMP") or os.environ.get("AHV_DUMP")
    if cand:
        return cand
    # auto-discover – so `show tap/lacp/bridges` works with no flag
    try:
        from ..host_ovs_dump import autodiscover_dump_dir
        return autodiscover_dump_dir(None)
    except Exception:
        return None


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


def _build_bridges_rows(ctx, a):
    try:
        dump_dir = _resolve_ahv_dump(ctx, a)
        if not dump_dir:
            return {"names": ["host_ip","bridge","role","tap_count","vnet_count","ports","ifaces"], "rows": [], "sql": "-- no ahv dump found", "warnings": ["no AHV dump found – run `panacea_cli flow_pc_dump.py --output_dir /home/nutanix/pc_dump_mini` on PC (or set $OVNQL_AHV_DUMP); auto-checked /home/nutanix/pc_dump_mini and /tmp/pc_dump_mini"], "mode": "both", "inline_regs": False, "record": False, "empty": "no AHV dump found (auto-checked /home/nutanix/pc_dump_mini, /tmp/pc_dump_mini)", "text": None}
        from ..host_ovs_dump import dump_bridges
        data = dump_bridges(dump_dir)
        rows = []
        needle = (getattr(a, "name", None) or getattr(a, "host_filter", None) or "").lower()
        for hip, info in sorted(data.items()):
            if needle and needle not in hip.lower():
                # also check bridge name
                if not any(needle in br.lower() for br in info.get("bridge_list", [])):
                    continue
            for br in sorted(info.get("bridges", {}).keys()):
                if needle and needle not in hip.lower() and needle not in br.lower():
                    continue
                binfo = info["bridges"][br]
                rows.append({
                    "host_ip": hip,
                    "bridge": br,
                    "role": binfo.get("role") or "",
                    "tap_count": binfo.get("tap_count", 0),
                    "vnet_count": binfo.get("vnet_count", 0),
                    "ports": len(binfo.get("ports", {})),
                    "ifaces": ", ".join(sorted(binfo.get("ifaces", [])))[:120],
                    "tags": ", ".join(f"{pn}:{p.get('tag')}" for pn,p in binfo.get("ports", {}).items() if p.get("tag")) or "",
                })
            # summary row if bridge filter not narrowing?
        cols = ["host_ip","bridge","role","tap_count","vnet_count","ports","ifaces","tags"]
        warns = []
        # vs0/vs1 hint
        vs0_hosts = sum(1 for v in data.values() if "br0" in v.get("bridge_list", []))
        vs1_hosts = sum(1 for v in data.values() if "br1" in v.get("bridge_list", []))
        if vs0_hosts:
            warns.append(f"vs0=br0 present on {vs0_hosts}/{len(data)} hosts; vs1=br1 present on {vs1_hosts}/{len(data)} hosts")
        return {"names": cols, "rows": sorted(rows, key=lambda r: (r["host_ip"], r["bridge"])), "sql": f"-- bridges from {dump_dir}", "warnings": warns, "mode": "both", "inline_regs": False, "record": False, "empty": "no bridges in dump", "text": None}
    except Exception as e:
        import traceback
        return {"names": ["error"], "rows": [{"error": str(e), "trace": traceback.format_exc()[:1200]}], "sql": "-- bridges error", "warnings": [], "mode": "both", "inline_regs": False, "record": False, "empty": "error", "text": None}


def _build_lacp_rows(ctx, a):
    try:
        dump_dir = _resolve_ahv_dump(ctx, a)
        if not dump_dir:
            return {"names": ["host_ip","bond","bond_mode","lacp","lacp_status","lacp_fallback_ab","active_member","members"], "rows": [], "sql": "-- need --ahv-dump", "warnings": ["pass --ahv-dump /home/nutanix/pc_dump_mini (or $OVNQL_AHV_DUMP) – dump is the only source for LACP"], "mode": "both", "inline_regs": False, "record": False, "empty": "no dump – pass --ahv-dump /home/nutanix/pc_dump_mini", "text": None}
        from ..host_ovs_dump import dump_lacp
        data = dump_lacp(dump_dir)
        # also want chassis mapping
        chassis_map = {h.get("host_ip"): h.get("chassis") for h in _chassis_hosts_from_engine(ctx) if h.get("host_ip")}
        rows = []
        needle = (getattr(a, "name", None) or getattr(a, "host_filter", None) or "").lower()
        for hip, info in sorted(data.items()):
            if needle and needle not in hip.lower() and needle not in (chassis_map.get(hip) or "").lower():
                # check bond name too
                if not any(needle in bn.lower() for bn in info.get("bonds", {})):
                    continue
            for bname, b in (info.get("bonds") or {}).items():
                if needle and needle not in hip.lower() and needle not in bname.lower() and needle not in (chassis_map.get(hip) or "").lower():
                    continue
                # neighbor per member via LLDP
                lldp = info.get("lldp") or {}
                members = b.get("members") or {}
                member_strs = []
                for mname, m in members.items():
                    nb = lldp.get(mname) or {}
                    tor = nb.get("tor") or ""
                    tor_port = nb.get("tor_port") or ""
                    vlan = nb.get("vlan") or ""
                    neigh = f"{tor}:{tor_port}" if tor else ""
                    if vlan:
                        neigh += f" vlan{vlan}"
                    # lacp actor/partner from info.lacp
                    lacp_info = (info.get("lacp") or {}).get(bname) or {}
                    lacp_port = (lacp_info.get("ports") or {}).get(mname) or {}
                    partner = lacp_port.get("partner", {}).get("sys_id") or ""
                    actor = lacp_port.get("actor", {}).get("sys_id") or ""
                    extra = ""
                    if partner:
                        extra = f" partner:{partner}"
                    if actor and actor != partner:
                        extra += f" actor:{actor}"
                    mtxt = f"{mname}({m.get('state','')}{',active' if m.get('active') else ''})"
                    if neigh:
                        mtxt += f"→{neigh}"
                    mtxt += extra
                    member_strs.append(mtxt)
                # drops for active member from ip -s link
                lacp_status = b.get("lacp") or (b.get("mode") and "off (active-backup)" if b.get("mode")=="active-backup" else b.get("lacp"))
                rows.append({
                    "host_ip": hip,
                    "chassis": chassis_map.get(hip) or "",
                    "bond": bname,
                    "bond_mode": b.get("mode") or "",
                    "lacp": b.get("lacp") or "",
                    "lacp_status": lacp_status or "",
                    "lacp_fallback_ab": b.get("lacp_fallback_ab") or "",
                    "active_member": b.get("active_member") or b.get("primary") or "",
                    "members": ", ".join(member_strs) or ", ".join(members.keys()),
                    "lldp": ", ".join(f"{k}→{v.get('tor')}:{v.get('tor_port')}" for k,v in lldp.items() if v.get("tor")) or "",
                })
            if not info.get("bonds"):
                # still show host with no bonds (e.g. lacp off but no bond_show)
                if not needle or needle in hip.lower():
                    rows.append({"host_ip": hip, "chassis": chassis_map.get(hip) or "", "bond": "-", "bond_mode": "-", "lacp": "no data", "lacp_status": "", "lacp_fallback_ab": "", "active_member": "", "members": "", "lldp": ""})
        cols = ["host_ip","chassis","bond","bond_mode","lacp","lacp_status","lacp_fallback_ab","active_member","members","lldp"]
        warns = []
        # summary of cluster-wide mode
        modes = set(r["bond_mode"] for r in rows if r["bond_mode"] not in ("","-"))
        if len(modes)==1:
            warns.append(f"cluster bond_mode={next(iter(modes))} on all hosts")
        # always render full (no 70-char truncate) — bond LLDP/members are long by design
        def _lacp_text(rows_, full=False):
            from ..render import render
            return render("table", cols, rows_, False, True)
        return {"names": cols, "rows": sorted(rows, key=lambda r: (r["host_ip"], r["bond"])), "sql": f"-- lacp from {dump_dir}", "warnings": warns, "mode": "both", "inline_regs": False, "record": False, "empty": "no bonds in dump", "text": _lacp_text}
    except Exception as e:
        import traceback
        return {"names": ["error"], "rows": [{"error": str(e), "trace": traceback.format_exc()[:1200]}], "sql": "-- lacp error", "warnings": [], "mode": "both", "inline_regs": False, "record": False, "empty": "error", "text": None}


def _build_taps_rows(ctx, a):
    try:
        dump_dir = _resolve_ahv_dump(ctx, a)
        if not dump_dir:
            return {"names": ["host_ip","iface","type","bridge","vm_name","port","mac","ips","ofport","rx_dropped","tx_dropped","rx_errors","tx_errors","state"], "rows": [], "sql": "-- need --ahv-dump", "warnings": ["pass --ahv-dump /home/nutanix/pc_dump_mini (or $OVNQL_AHV_DUMP) – dump is the only source for tap/physical + drops"], "mode": "both", "inline_regs": False, "record": False, "empty": "no dump – pass --ahv-dump /home/nutanix/pc_dump_mini", "text": None}
        from ..host_ovs_dump import dump_interfaces
        data = dump_interfaces(dump_dir)
        if not data:
            return {"names": ["host_ip","iface"], "rows": [], "sql": f"-- dump {dump_dir} empty", "warnings": [f"dump {dump_dir}: empty (expected <dump>/ahv_gateway/<host_ip>/files/etc/openvswitch/conf.db)"], "mode": "both", "inline_regs": False, "record": False, "empty": "no hosts in dump", "text": None}
        # OVN enrichment
        chassis_map = {h.get("host_ip"): h for h in _chassis_hosts_from_engine(ctx) if h.get("host_ip")}
        # load Net for port→mac/ips + chassis
        try:
            from ..handlers.routing import load_net
            from .. import paths
            n = load_net(ctx.engine)
            lsp_map = getattr(n, "lsp", {}) or {}
            switch_of = getattr(n, "switch_of", {}) or {}
            names_ports = getattr(getattr(n, "names", None), "ports", {}) or {}
            pb = getattr(n, "pb", {}) or {}
            # chassis per port (via SB)
            port_to_chassis = {}
            for pname, pbind in pb.items():
                ch_uuid = pbind.get("chassis")
                ch_label = n.chassis_by_uuid.get(ch_uuid) if ch_uuid else None
                if ch_label:
                    port_to_chassis[pname] = ch_label
        except Exception:
            n = None; lsp_map = {}; switch_of = {}; names_ports = {}; port_to_chassis = {}
        # IDF vm names
        idf = None
        try:
            from ..idf.source import IdfSource
            from ..idf import vm_name_for_port as _vm_name
            snap = getattr(ctx.engine, "_snapshot_idf", None) or getattr(ctx.opts, "_snapshot_idf", None)
            if snap:
                idf = IdfSource(snapshot_data=snap).load() or {}
            else:
                try:
                    src = IdfSource()
                    if src.available():
                        idf = src.load()
                except Exception:
                    idf = None
        except Exception:
            idf = None
            _vm_name = None
        rows = []
        needle = (getattr(a, "name", None) or getattr(a, "host_filter", None) or "").lower()
        for hip, info in sorted(data.items()):
            hrec = chassis_map.get(hip) or {}
            chassis = hrec.get("chassis") or ""
            hostname = hrec.get("hostname") or ""
            # invert bridge iface→bridge
            iface_to_bridge = {}
            for br, binfo in (info.get("bridges") or {}).items():
                for iface in binfo.get("ifaces", []):
                    iface_to_bridge[iface] = br
                for p, pinfo in (binfo.get("ports") or {}).items():
                    for iface in pinfo.get("ifaces", []):
                        iface_to_bridge.setdefault(iface, br)
            link_stats = info.get("link_stats") or {}
            addr_info = info.get("addr_info") or {}
            tap_map = info.get("tap_map") or {}
            tap_by_name = info.get("tap_by_name") or {}
            ethtool = info.get("ethtool") or {}
            # all interfaces seen in link_stats + bridges + tap_by_name (union)
            all_ifaces = set(link_stats.keys()) | set(addr_info.keys()) | set(iface_to_bridge.keys()) | set(tap_by_name.keys())
            # optional host/iface filter
            host_match = not needle or needle in hip.lower() or needle in chassis.lower() or needle in hostname.lower()
            for iface in sorted(all_ifaces):
                if iface == "lo":
                    continue
                # if filter is iface-specific, skip non-matching
                if needle and not host_match and needle not in iface.lower():
                    # also check vm_name later
                    pass
                ls = link_stats.get(iface) or {}
                ai = addr_info.get(iface) or {}
                bridge = iface_to_bridge.get(iface) or ""
                # guess type
                if iface.startswith("tap"):
                    itype = "tap"
                elif iface.startswith("vnet"):
                    itype = "vnet"
                elif iface.startswith("eth") or iface.startswith("en"):
                    itype = "physical"
                elif iface.startswith("br"):
                    itype = "bridge"
                elif iface.startswith("genev") or iface.startswith("vxlan"):
                    itype = "tunnel"
                else:
                    itype = "other"
                # only show tap + physical (+ bridge maybe) – user asked tap+physical, but keep bridge for context
                if itype not in ("tap","physical","bridge","vnet"):
                    # still show eth/br but skip random geneve internals unless verbose
                    if not getattr(a, "verbose", False) and itype in ("tunnel","other"):
                        continue
                # tap→port→vm
                port_id = tap_by_name.get(iface) if itype=="tap" else None
                if not port_id and iface.startswith("tap"):
                    # sometimes tap name appears but not in conf.db? try reverse via link_stats? skip
                    port_id = None
                vm_name = ""
                mac = ls.get("mac") or ai.get("mac") or ""
                ips = []
                ofport = ""
                switch = ""
                if port_id:
                    # vm name via IDF
                    try:
                        if idf is not None and _vm_name:
                            vm_name = _vm_name(port_id, idf) or ""
                    except Exception:
                        vm_name = ""
                    # mac/ips from OVN as primary for taps
                    try:
                        if port_id in names_ports:
                            macs, ip_list, _ = names_ports[port_id]
                            if macs:
                                mac = ", ".join(macs) if isinstance(macs, (list,tuple)) else str(macs)
                            if ip_list:
                                ips = ip_list if isinstance(ip_list, list) else [str(ip_list)]
                        # fallback to lsp addresses
                        if not mac and port_id in lsp_map:
                            addrs = lsp_map[port_id].get("addresses") or []
                            # addresses is list like ["fa:16:3e:.. 10.0.0.5"]
                            for a in addrs:
                                if isinstance(a, str) and ":" in a:
                                    parts = a.split()
                                    if not mac:
                                        mac = parts[0]
                                    ips.extend(parts[1:])
                    except Exception:
                        pass
                    switch = switch_of.get(port_id) or ""
                    # ofport from tap_map
                    tm = tap_map.get(port_id) or {}
                    if tm.get("ofport") is not None:
                        ofport = str(tm["ofport"])
                    # bridge for tap is typically br0 or br0.local – from vsctl already
                else:
                    # physical/bridge: mac from ethtool or addr_info
                    if iface in ethtool and ethtool[iface].get("Permanent address"):
                        if not mac:
                            mac = ethtool[iface]["Permanent address"].lower()
                    # speed for physical
                    # leave vm_name empty
                    pass
                # drops
                rx_dropped = ls.get("rx_dropped")
                tx_dropped = ls.get("tx_dropped")
                rx_errors = ls.get("rx_errors")
                tx_errors = ls.get("tx_errors")
                rx_packets = ls.get("rx_packets")
                tx_packets = ls.get("tx_packets")
                state = ls.get("state") or ai.get("state") or ls.get("flags") or ""
                mtu_val = ls.get("mtu") or ""
                # filter by needle – include mtu so `show tap 9000` works
                if needle and not host_match:
                    hay = " ".join([iface, port_id or "", vm_name or "", mac or "", bridge or "", str(mtu_val)]).lower()
                    if needle not in hay:
                        continue
                rows.append({
                    "host_ip": hip,
                    "chassis": chassis,
                    "hostname": hostname,
                    "iface": iface,
                    "type": itype,
                    "vm_name": vm_name or "",
                    "mac": mac or "",
                    "mtu": mtu_val,
                    "bridge": bridge,
                    "switch": switch,
                    "port": port_id or "",
                    "ips": ", ".join(ips) if ips else "",
                    "ofport": ofport,
                    "state": state,
                    "rx_dropped": rx_dropped if rx_dropped is not None else "",
                    "tx_dropped": tx_dropped if tx_dropped is not None else "",
                    "rx_errors": rx_errors if rx_errors is not None else "",
                    "tx_errors": tx_errors if tx_errors is not None else "",
                    "rx_packets": rx_packets if rx_packets is not None else "",
                    "tx_packets": tx_packets if tx_packets is not None else "",
                    "rx_bytes": ls.get("rx_bytes") if ls.get("rx_bytes") is not None else "",
                    "tx_bytes": ls.get("tx_bytes") if ls.get("tx_bytes") is not None else "",
                })
        # sort: physical first then tap
        type_order = {"physical":0,"bridge":1,"tap":2,"vnet":3,"tunnel":4,"other":5}
        rows.sort(key=lambda r: (r["host_ip"], type_order.get(r["type"], 9), r["iface"]))
        # TAP, VM, MAC, MTU together – MTU mismatch is a top drops cause
        cols = ["host_ip","chassis","hostname","iface","type","vm_name","mac","mtu","bridge","switch","port","ips","ofport","state","rx_dropped","tx_dropped","rx_errors","tx_errors","rx_packets","tx_packets","rx_bytes","tx_bytes"]
        warns = []
        if data:
            warns.append(f"{len(data)} hosts from dump {dump_dir}; tap/ofport from conf.db, drops from ip -s link")
        return {"names": cols, "rows": rows, "sql": f"-- taps+phys from {dump_dir}", "warnings": warns, "mode": "both", "inline_regs": False, "record": False, "empty": "no interfaces", "text": None}
    except Exception as e:
        import traceback
        return {"names": ["error"], "rows": [{"error": str(e), "trace": traceback.format_exc()[:1200]}], "sql": "-- taps error", "warnings": [], "mode": "both", "inline_regs": False, "record": False, "empty": "error", "text": None}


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


@handler(arg("name", nargs="?", help="chassis/hostname, host IP or bridge substring"),
         arg("--host", dest="host_filter", metavar="HOST"),
         arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="AHV-GW dump dir (flow_pc_dump /home/nutanix/pc_dump_mini)"),
         arg("--with-host", dest="with_host", action="store_true", help="deprecated alias"))
def bridges(ctx, a):
    if not getattr(a, "ahv_dump", None) and getattr(ctx.opts, "ahv_dump", None):
        a.ahv_dump = ctx.opts.ahv_dump
    out = _build_bridges_rows(ctx, a)
    # render via pure path – wrap as pseudo-Query using _run_show_host style: return dict
    # handlers can return dict directly; cli.run handles it
    # but to keep Query interface, we wrap rows as JSON param
    import json
    q = Query("SELECT * FROM (SELECT jsonb_array_elements(%s::jsonb)) t" if False else f"-- bridges from {a.ahv_dump or ''}", [json.dumps(out["rows"])], out["names"], text=lambda rows, full=False: None)
    # override to pure dict return – cli handles both; just return dict
    return out


@handler(arg("name", nargs="?", help="chassis/hostname, host IP, bond or ToR substring"),
         arg("--host", dest="host_filter", metavar="HOST"),
         arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="AHV-GW dump dir"),
         arg("--with-host", dest="with_host", action="store_true", help="deprecated alias"))
def lacp(ctx, a):
    if not getattr(a, "ahv_dump", None) and getattr(ctx.opts, "ahv_dump", None):
        a.ahv_dump = ctx.opts.ahv_dump
    return _build_lacp_rows(ctx, a)


@handler(arg("name", nargs="?", help="host IP, chassis, iface, VM name or MAC substring"),
         arg("--host", dest="host_filter", metavar="HOST", help="filter to one host"),
         arg("--ahv-dump", dest="ahv_dump", metavar="DIR", help="AHV-GW dump dir"),
         arg("--with-host", dest="with_host", action="store_true", help="deprecated alias"),
         arg("--verbose", action="store_true", help="also show tunnel/other ifaces"))
def taps(ctx, a):
    if not getattr(a, "ahv_dump", None) and getattr(ctx.opts, "ahv_dump", None):
        a.ahv_dump = ctx.opts.ahv_dump
    return _build_taps_rows(ctx, a)
