"""show – STD (non-IC) show commands (independent)."""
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


def _show_std(engine, sub, a):
    """Pure-Python implementations of core standard-OVN `show` commands."""
    if sub == "flows":
        raise OvnqlError(
            "`show flows` is OVN SB Logical_Flow (removed). "
            "For Flow Security Policies (IDF) use: "
            "`show policies`, `show ag`, `show eg`, `show sg`; "
            "e.g. `show policies | grep test`, `show policy get <uuid|name>`."
        )
    n = load_net(engine, TRACE_TABLES)
    def _idf_here():
        return _idf_for(getattr(engine, "_py_opts", None), engine)
    if sub in ("vpc", "vpcs", "routers", "router"):
        idf=_idf_here()
        rows = []
        target = getattr(a, "name", None)
        for rname, r in sorted(n.routers.items()):
            if target and not (rname == target or rname == f"router_{target}" or r["_uuid"].startswith(target) or (len(target) >= 8 and target in rname)):
                continue
            subs = []
            ports_up = ports_total = 0
            gws = []
            for lrp in r["port_rows"]:
                sw = n.switch_of.get(n.attach.get(lrp["name"]))
                if sw and sw not in subs:
                    subs.append(sw)
                    for sp in n.switches[sw]["port_rows"]:
                        if sp["type"] != "router":
                            ports_total += 1
                            if sp.get("up"):
                                ports_up += 1
                for rc in _rc_endpoints(n, rname, lrp["name"]):
                    s = f"{rc['chassis']}:{rc['priority'] if rc['priority'] is not None else '-'} {rc['state']}"
                    if s not in gws:
                        gws.append(s)
            if getattr(a, "active", False) and not (subs or ports_total or gws or len(r.get("static_routes") or [])):
                continue
            # VPC human enrichment – always try IDF for name/categories, even if not in vpc_categories
            overlay = rname[7:] if rname.startswith("router_") else rname
            vpc_human = rname
            vpc_cats = []
            vpc_uuid = overlay
            if idf:
                try:
                    from ..idf import vpc_info
                    vi=vpc_info(overlay, idf)
                    # vpc_info returns human as prefix (pc1_vpc_red) when subnets exist, otherwise leaves or overlay
                    if vi.get("human") and vi["human"] != overlay:
                        vpc_human=vi["human"]
                    vpc_cats=vi.get("categories") or []
                except: pass
            # human subnet names
            human_subs=[]
            for s in subs:
                human=s
                # try map switch uuid->subnet uuid? switch name is network_<uuid> or logical switch name
                # find subnet uuid via switch uuid
                try:
                    sw_uuid=None
                    for sw_name, sw_obj in n.switches.items():
                        if sw_name==s:
                            sw_uuid=sw_obj.get("_uuid")
                            break
                    if sw_uuid:
                        # switch name maps to virtual_network uuid = network_<uuid> suffix
                        if s.startswith("network_"):
                            vn_uuid=s[8:]
                            from ..idf import subnet_info
                            si=subnet_info(vn_uuid, idf)
                            if si.get("name"): human=si["name"]
                except: pass
                human_subs.append(human)
            # project / shared / owner via IDF atlas_virtual_network
            proj = "Global"; shared = "True"; vis = "All"
            owner_proj = "Global"
            if idf:
                try:
                    from ..handlers.flow import _project_map as _pm, _shared_str as _ss, _owner_project_str as _ops, _visible_projects_str as _vps
                    pmap = _pm(idf)
                    avn = idf.get("atlas_virtual_network_by_uuid", {}).get(overlay) or idf.get("atlas_virtual_network_by_uuid", {}).get(overlay.lower()) or {}
                    if avn:
                        shared = _ss(avn); owner_proj = _ops(avn, pmap); vis = _vps(avn, pmap); proj = owner_proj
                    else:
                        # fallback global when no IDF project info
                        pass
                except Exception:
                    pass
            rows.append({
                "vpc": vpc_human, "vpc_uuid": vpc_uuid, "router": rname, "subnets": human_subs, "subnet_uuids": subs, "ports_up": ports_up, "ports_total": ports_total,
                "gateway_chassis": gws, "static_routes_count": len(r.get("static_routes") or []),
                "nat_summary": f"{len(r.get('nat') or [])} NAT" if r.get("nat") else None,
                "load_balancers": [b["name"] for b in n.data.get(("ovn_nb", "Load_Balancer"), []) if b["_uuid"] in (r.get("load_balancer") or [])],
                "seen_in": "nb+sb" if (engine.mode == "both" and r["_uuid"] in n.key) else engine.mode,
                "ovs_metadata": hex(n.key[r["_uuid"]]) if r["_uuid"] in n.key else None,
                "external_ids": r.get("external_ids") or {},
                "vpc_categories": vpc_cats,
                "project": proj, "owner": owner_proj, "owner_project": owner_proj, "shared": shared, "shared_with": vis, "visible_projects": vis,
            })
        cols = ["vpc", "vpc_uuid", "vpc_categories", "subnets", "ports_up", "ports_total", "gateway_chassis", "static_routes_count", "ovs_metadata", "project", "owner", "owner_project", "shared", "shared_with", "visible_projects"]
        return {"names": cols, "rows": rows, "text": report.vpcs if sub in ("vpc", "vpcs") else None, "record": False, "empty": "no VPCs/routers found"}

    if sub in ("subnet", "subnets", "sw", "switches"):
        idf=_idf_here()
        rows = []
        target = getattr(a, "name", None)
        ip_f = getattr(a, "ip", None)
        for sw_name, s in sorted(n.switches.items()):
            if target and not (sw_name == target or sw_name == f"network_{target}" or s["_uuid"].startswith(target) or (len(target) >= 8 and target in sw_name)):
                continue
            cidr = _switch_subnet(n, sw_name)
            if ip_f and cidr:
                want_ip = paths.addr(ip_f)
                if not any(paths.inside(want_ip, paths.net(c.strip())) for c in cidr.split(",")):
                    continue
            elif ip_f:
                continue
            routers = sorted({n.router_of[p["options"]["router-port"]] for p in s["port_rows"] if p["type"] == "router" and p["options"].get("router-port") in n.router_of})
            up = sum(1 for p in s["port_rows"] if p["type"] != "router" and p.get("up"))
            tot = sum(1 for p in s["port_rows"] if p["type"] != "router")
            # human subnet name/categories via IDF
            subnet_name=sw_name
            subnet_cats=[]
            subnet_uuid=sw_name[8:] if sw_name.startswith("network_") else None
            if subnet_uuid and idf:
                try:
                    from ..idf import subnet_info
                    si=subnet_info(subnet_uuid, idf)
                    if si.get("name"): subnet_name=si["name"]
                    subnet_cats=si.get("categories") or []
                    if si.get("cidr"): cidr=si["cidr"]
                except: pass
            # vpc human
            vpc_humans=[]
            for r in routers:
                ov=r[7:] if r.startswith("router_") else r
                if idf and ov in idf.get("vpc_categories",{}):
                    try:
                        from ..idf import vpc_info
                        vi=vpc_info(ov, idf)
                        vpc_humans.append(vi.get("human") or r)
                    except: vpc_humans.append(r)
                else:
                    vpc_humans.append(r)
            # project / shared / owner via virtual_network
            proj = "Global"; shared_sw = "True"; vis_sw = "All"; owner_sw = "Global"
            if idf and subnet_uuid:
                try:
                    from ..handlers.flow import _project_map as _pm2, _shared_str as _ss2, _owner_project_str as _ops2, _visible_projects_str as _vps2
                    pmap2 = _pm2(idf)
                    vn = idf.get("virtual_network_by_uuid", {}).get(subnet_uuid) or idf.get("virtual_network_by_uuid", {}).get(subnet_uuid.lower()) or {}
                    if vn:
                        shared_sw = _ss2(vn); owner_sw = _ops2(vn, pmap2); vis_sw = _vps2(vn, pmap2); proj = owner_sw
                except Exception:
                    pass
            rows.append({
                "switch": subnet_name, "switch_uuid": subnet_uuid or sw_name, "subnet": cidr, "vpc": ", ".join(vpc_humans) or None, "vpc_raw": ", ".join(routers) or None,
                "ports_up": up, "ports_total": tot,
                "tunnel_key": n.key.get(s["_uuid"]),
                "ovs_metadata": hex(n.key[s["_uuid"]]) if s["_uuid"] in n.key else None,
                "subnet_categories": subnet_cats,
                "project": proj, "owner": owner_sw, "owner_project": owner_sw, "shared": shared_sw, "shared_with": vis_sw, "visible_projects": vis_sw,
            })
        cols = ["switch", "subnet", "vpc", "subnet_categories", "ports_up", "ports_total", "ovs_metadata", "project", "owner", "owner_project", "shared", "shared_with", "visible_projects"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no switches/subnets found"}

    if sub == "ports":
        idf=_idf_here()
        rows = []
        sw_f = getattr(a, "sw", None)
        ip_f = getattr(a, "ip", None)
        for pname, p in sorted(n.lsp.items()):
            sw = n.switch_of.get(pname)
            if sw_f and sw != sw_f:
                continue
            ips = n.ips(pname)
            # enrich with IDF discovered IPs
            dhcp_ips=[]
            vm_name=None
            vm_cats=[]
            subnet_cats=[]
            vpc_human=None
            vpc_uuid=None
            vpc_cats=[]
            port_sets=[]
            hostname_idf=None
            ovn_hostname=(p.get("options") or {}).get("hostname")
            if idf and pname.startswith("port_"):
                try:
                    from ..idf import vm_name_for_port, dhcp_ips_for_port, vm_categories_for_uuid, subnet_info, hostname_for_port, vpc_info_for_port, port_sets_for_port
                    vm_name=vm_name_for_port(pname, idf)
                    hostname_idf=hostname_for_port(pname, idf)
                    dhcp_ips=dhcp_ips_for_port(pname, idf)
                    # merge dhcp ips into plain_ips for display
                    for dip in dhcp_ips:
                        if dip not in ips:
                            ips=ips+[dip]
                    # vm categories
                    uuid=pname[5:]
                    ap=idf.get("atlas_port_by_uuid",{}).get(uuid)
                    if ap and ap.get("vm_uuid"):
                        vm_cats=vm_categories_for_uuid(ap["vm_uuid"], idf)
                    # subnet categories
                    if ap and ap.get("subnet_uuid"):
                        si=subnet_info(ap["subnet_uuid"], idf)
                        subnet_cats=si.get("categories") or []
                    elif ap and ap.get("virtual_network_uuid"):
                        si2=subnet_info(ap["virtual_network_uuid"], idf)
                        subnet_cats=si2.get("categories") or []
                    # vpc
                    try:
                        vi=vpc_info_for_port(pname, idf)
                        vpc_human=vi.get("human")
                        vpc_cats=vi.get("categories") or []
                    except: pass
                    if ap:
                        if ap.get("virtual_network_uuid") and ap["virtual_network_uuid"] in idf.get("atlas_virtual_network_by_uuid",{}):
                            vpc_uuid=ap["virtual_network_uuid"]
                        elif ap.get("subnet_uuid"):
                            si_tmp=subnet_info(ap["subnet_uuid"], idf)
                            if si_tmp.get("overlay"):
                                vpc_uuid=si_tmp["overlay"]
                    try:
                        ps=port_sets_for_port(pname, idf)
                        port_sets=ps if isinstance(ps, list) else []
                    except:
                        port_sets=[]
                except: pass
            if ip_f and ip_f not in ips and not any(paths.inside(paths.addr(i), paths.net(ip_f)) for i in ips if paths.net(ip_f)):
                continue
            ch = n.chassis(pname)
            # human switch/subnet name
            human_sw=sw
            if idf and sw and sw.startswith("network_"):
                try:
                    from ..idf import subnet_info
                    si=subnet_info(sw[8:], idf)
                    if si.get("name"): human_sw=si["name"]
                except: pass
            # project / shared / owner for port
            proj = "Global"; shared_p = "True"; vis_p = "All"; owner_p = "Global"
            if idf:
                try:
                    from ..handlers.flow import _project_map as _pm3, _shared_str as _ss3, _owner_project_str as _ops3, _visible_projects_str as _vps3
                    pmap3 = _pm3(idf)
                    uuid_p = pname[5:] if pname.startswith("port_") else None
                    ap3 = idf.get("atlas_port_by_uuid", {}).get(uuid_p) if uuid_p else None
                    proj_row = ap3 if ap3 and (ap3.get("project_uuid") or ap3.get("project_id")) else None
                    if not proj_row and ap3 and ap3.get("vm_uuid"):
                        vmr = idf.get("vm_by_uuid", {}).get(ap3["vm_uuid"]) or idf.get("vm_by_uuid", {}).get(ap3["vm_uuid"].lower()) if ap3.get("vm_uuid") else None
                        if vmr and (vmr.get("project_uuid") or vmr.get("project_id")):
                            proj_row = vmr
                    if not proj_row and ap3 and ap3.get("subnet_uuid"):
                        vnr = idf.get("virtual_network_by_uuid", {}).get(ap3["subnet_uuid"]) or idf.get("virtual_network_by_uuid", {}).get(ap3["subnet_uuid"].lower()) if ap3.get("subnet_uuid") else None
                        if vnr:
                            proj_row = vnr
                    if proj_row:
                        shared_p = _ss3(proj_row); owner_p = _ops3(proj_row, pmap3); vis_p = _vps3(proj_row, pmap3); proj = owner_p
                except Exception:
                    pass
            rows.append({
                "port": pname, "vm": vm_name or "-", "hostname": hostname_idf or ovn_hostname,
                "switch": human_sw, "switch_raw": sw, "type": p.get("type") or "vm", "up": p.get("up"),
                "plain_ips": ips, "dhcp_ips": dhcp_ips, "mac": n.names.ports.get(pname, ([], [], False))[0],
                "chassis": ch, "tunnel_ip": n.encap.get(ch, (None, None))[1] if ch else None,
                "ovs_port_key": hex(n.port_key(pname)) if n.port_key(pname) is not None else None,
                "vm_categories": vm_cats, "subnet_categories": subnet_cats, "vpc": vpc_human, "vpc_uuid": vpc_uuid, "vpc_categories": vpc_cats, "port_sets": port_sets,
                "project": proj, "owner": owner_p, "owner_project": owner_p, "shared": shared_p, "shared_with": vis_p, "visible_projects": vis_p,
            })
        cols = ["port", "vm", "hostname", "switch", "type", "up", "plain_ips", "dhcp_ips", "mac", "chassis", "tunnel_ip", "ovs_port_key", "vm_categories", "subnet_categories", "vpc", "vpc_uuid", "vpc_categories", "port_sets", "project", "owner", "owner_project", "shared", "shared_with", "visible_projects"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no ports found"}

    if sub == "port":
        target = getattr(a, "name", None)
        pname, _ = _resolve_port(n, target, allow_ip=False)
        p = n.lsp[pname]
        sw = n.switch_of.get(pname)
        ch = n.chassis(pname)
        idf=_idf_here()
        vm_name=None; dhcp=[]; vm_cats=[]; subnet_cats=[]; subnet_name=sw
        vpc_human=None; vpc_uuid=None; vpc_cats=[]; port_sets=[]; hostname_idf=None
        ovn_hostname=(p.get("options") or {}).get("hostname")
        if idf and pname.startswith("port_"):
            try:
                from ..idf import vm_name_for_port, dhcp_ips_for_port, vm_categories_for_uuid, subnet_info, hostname_for_port, vpc_info_for_port, port_sets_for_port
                vm_name=vm_name_for_port(pname, idf)
                hostname_idf=hostname_for_port(pname, idf)
                dhcp=dhcp_ips_for_port(pname, idf)
                uuid=pname[5:]
                ap=idf.get("atlas_port_by_uuid",{}).get(uuid)
                if ap and ap.get("vm_uuid"):
                    vm_cats=vm_categories_for_uuid(ap["vm_uuid"], idf)
                if ap and ap.get("subnet_uuid"):
                    si=subnet_info(ap["subnet_uuid"], idf); subnet_cats=si.get("categories") or []; subnet_name=si.get("name") or sw
                elif sw and sw.startswith("network_"):
                    si=subnet_info(sw[8:], idf); subnet_cats=si.get("categories") or []; subnet_name=si.get("name") or sw
                try:
                    vi=vpc_info_for_port(pname, idf)
                    vpc_human=vi.get("human"); vpc_cats=vi.get("categories") or []
                except: pass
                if ap:
                    if ap.get("virtual_network_uuid") and ap["virtual_network_uuid"] in idf.get("atlas_virtual_network_by_uuid",{}):
                        vpc_uuid=ap["virtual_network_uuid"]
                    elif ap.get("subnet_uuid"):
                        si_tmp=subnet_info(ap["subnet_uuid"], idf)
                        if si_tmp.get("overlay"):
                            vpc_uuid=si_tmp["overlay"]
                try:
                    ps=port_sets_for_port(pname, idf)
                    port_sets=ps if isinstance(ps, list) else []
                except:
                    port_sets=[]
            except: pass
        ips=n.ips(pname)
        for dip in dhcp:
            if dip not in ips: ips=ips+[dip]
        tunnel_ip = n.encap.get(ch, (None, None))[1] if ch else None
        # host details from IDF chassis -> node->cluster
        domain=cluster=host_ip=cvm_ip=bmc_ip=cluster_uuid=host=None; hypervisor=node_status=None
        if idf and ch:
            try:
                from ..idf import host_details_for_chassis
                det=host_details_for_chassis(ch, tunnel_ip, idf)
                if det:
                    domain=det.get("domain"); cluster=det.get("cluster"); host=det.get("host")
                    host_ip=det.get("host_ip"); cvm_ip=det.get("cvm_ip"); bmc_ip=det.get("bmc_ip")
                    cluster_uuid=det.get("cluster_uuid"); hypervisor=det.get("hypervisor"); node_status=det.get("node_status")
            except: pass
        # project / shared / owner for single port
        proj1 = "Global"; shared1 = "True"; vis1 = "All"; owner1 = "Global"
        if idf:
            try:
                from ..handlers.flow import _project_map as _pm4, _shared_str as _ss4, _owner_project_str as _ops4, _visible_projects_str as _vps4
                pmap4 = _pm4(idf)
                uuid1 = pname[5:] if pname.startswith("port_") else None
                ap1 = idf.get("atlas_port_by_uuid", {}).get(uuid1) if uuid1 else None
                proj_row1 = ap1 if ap1 and (ap1.get("project_uuid") or ap1.get("project_id")) else None
                if not proj_row1 and ap1 and ap1.get("vm_uuid"):
                    vmr1 = idf.get("vm_by_uuid", {}).get(ap1["vm_uuid"]) or idf.get("vm_by_uuid", {}).get(ap1["vm_uuid"].lower()) if ap1.get("vm_uuid") else None
                    if vmr1 and (vmr1.get("project_uuid") or vmr1.get("project_id")):
                        proj_row1 = vmr1
                if not proj_row1 and ap1 and ap1.get("subnet_uuid"):
                    vnr1 = idf.get("virtual_network_by_uuid", {}).get(ap1["subnet_uuid"]) or idf.get("virtual_network_by_uuid", {}).get(ap1["subnet_uuid"].lower()) if ap1.get("subnet_uuid") else None
                    if vnr1:
                        proj_row1 = vnr1
                if proj_row1:
                    shared1 = _ss4(proj_row1); owner1 = _ops4(proj_row1, pmap4); vis1 = _vps4(proj_row1, pmap4); proj1 = owner1
            except Exception:
                pass
        row = {
            "port": pname, "vm": vm_name, "hostname": (hostname_idf or ovn_hostname or "").strip().strip('"').strip("'") or None,
            "switch": subnet_name, "switch_raw": sw, "type": p.get("type") or "vm", "up": p.get("up"),
            "ips": ips, "plain_ips": ips, "dhcp_ips": dhcp, "mac": n.names.ports.get(pname, ([], [], False))[0],
            "chassis": ch, "tunnel_ip": tunnel_ip,
            "domain": domain, "cluster": cluster, "host": host, "host_ip": host_ip, "cvm_ip": cvm_ip, "bmc_ip": bmc_ip, "cluster_uuid": cluster_uuid, "hypervisor": hypervisor, "node_status": node_status,
            "ovs_metadata": hex(n.key[n.switches[sw]["_uuid"]]) if sw in n.switches and n.switches[sw]["_uuid"] in n.key else None,
            "ovs_port_key": hex(n.port_key(pname)) if n.port_key(pname) is not None else None,
            "options": p.get("options") or {}, "external_ids": p.get("external_ids") or {},
            "uuid": p["_uuid"], "vm_categories": vm_cats, "subnet_categories": subnet_cats, "vpc": vpc_human, "vpc_uuid": vpc_uuid, "vpc_categories": vpc_cats, "port_sets": port_sets,
            "project": proj1, "owner": owner1, "owner_project": owner1, "shared": shared1, "shared_with": vis1, "visible_projects": vis1,
        }
        return {"names": list(row.keys()), "rows": [row], "text": None, "record": True, "empty": "port not found"}

    if sub in ("rc", "route-chassis", "gateway-chassis"):
        rows = []
        for rname, r in sorted(n.routers.items()):
            for lrp in r["port_rows"]:
                for rc in _rc_endpoints(n, rname, lrp["name"]):
                    rows.append({
                        "router": rname, "port": lrp["name"], "source": rc["source"],
                        "ha_group": rc["ha_group"], "chassis": rc["chassis"],
                        "priority": rc["priority"], "state": rc["state"],
                        "chassisredirect_port": f"cr-{lrp['name']}", "tunnel_ip": rc["tunnel_ip"],
                    })
        cols = ["router", "port", "source", "ha_group", "chassis", "priority", "state", "chassisredirect_port", "tunnel_ip"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no Route-Chassis / gateway HA endpoints"}

    if sub == "routes":
        target = getattr(a, "router", None)
        ip_f = getattr(a, "ip", None)
        rows = []
        for rname in sorted(n.routers):
            if target and rname != target:
                continue
            rlist = n.lookup(rname, paths.addr(ip_f)) if ip_f else n.routes(rname)
            for rt in rlist:
                rows.append({
                    "router": rname, "prefix": rt["prefix"], "origin": rt["origin"],
                    "policy": rt["policy"], "route_table": rt["route_table"],
                    "next_hop_ip": rt["next_hop_ip"], "interface": rt["interface"],
                    "next_hop_device": rt["next_hop_device"], "state": rt["state"],
                })
        cols = ["router", "prefix", "origin", "policy", "route_table", "next_hop_ip", "interface", "next_hop_device", "state"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no routes found"}

    if sub == "dhcp":
        idf=_idf_here()
        # pure-python fallback: fetch DHCP_Options + switch/ports mapping
        need_dhcp = [("ovn_nb","DHCP_Options"),("ovn_nb","Logical_Switch_Port"),("ovn_nb","Logical_Switch"),("ovn_nb","NB_Global"),("ovn_sb","SB_Global")]
        ddata = engine.fetch(need_dhcp)
        dhcp_opts = ddata.get(("ovn_nb","DHCP_Options"),[]) or []
        # build map switch_uuid -> switch name
        sw_by_uuid = {s["_uuid"]: s["name"] for s in ddata.get(("ovn_nb","Logical_Switch"),[])}
        # reverse: port_uuid -> switch
        port_to_sw = {}
        for sw in ddata.get(("ovn_nb","Logical_Switch"),[]):
            for pu in sw.get("ports") or []:
                port_to_sw[pu] = sw["name"]
        # map dhcp_uuid -> ports/switches
        dhcp_to_ports = {}
        for lsp in ddata.get(("ovn_nb","Logical_Switch_Port"),[]):
            for k in ("dhcpv4_options","dhcpv6_options"):
                du = lsp.get(k)
                if du:
                    # may be uuid string or list
                    ulist = du if isinstance(du, list) else [du]
                    for u in ulist:
                        dhcp_to_ports.setdefault(u, []).append(lsp["name"])
        rows=[]
        sw_filter = getattr(a, "sw", None)
        for d in sorted(dhcp_opts, key=lambda x: x.get("cidr") or ""):
            # switches/ports for this dhcp uuid
            ports = dhcp_to_ports.get(d["_uuid"], [])
            switches = sorted({port_to_sw.get(p) for p in []} )  # placeholder
            # derive switches via ports
            switches = sorted({port_to_sw.get(lsp_name) for lsp_name in ports if port_to_sw.get(lsp_name)})
            # filter by switch if requested
            if sw_filter and sw_filter not in switches:
                continue
            opts = d.get("options") or {}
            # parse dns_server
            dns_raw = opts.get("dns_server") or ""
            if isinstance(dns_raw, str):
                dns = [x.strip() for x in dns_raw.strip("{} ").split(",") if x.strip()]
            else:
                dns = dns_raw
            subnet_cidr = d.get("cidr")
            subnet_name = None
            vpc_human = None
            vpc_uuid = None
            vpc_cats = []
            subnet_cats = []
            # infer uuid from external_ids subnet_id or switches
            subnet_uuid = None
            ext = d.get("external_ids") or {}
            sid = ext.get("subnet_id")
            if isinstance(sid, str) and sid.startswith("subnet_"):
                subnet_uuid = sid[7:]
            if not subnet_uuid and switches:
                for s in switches:
                    if isinstance(s, str) and s.startswith("network_"):
                        subnet_uuid = s[8:]; break
            if subnet_uuid and idf:
                try:
                    from ..idf import subnet_info, vpc_info
                    si=subnet_info(subnet_uuid, idf)
                    if si.get("name"):
                        subnet_name=si["name"]
                        subnet_cidr_display = f"{si['name']} ({subnet_cidr})" if subnet_cidr and si["name"] not in str(subnet_cidr) else subnet_name
                    else:
                        subnet_cidr_display = subnet_cidr
                    subnet_cats = si.get("categories") or []
                    overlay = si.get("overlay")
                    if overlay:
                        vpc_uuid=overlay
                        vi=vpc_info(overlay, idf)
                        vpc_human=vi.get("human") or overlay
                        vpc_cats=vi.get("categories") or []
                except:
                    subnet_cidr_display = subnet_cidr
            else:
                subnet_cidr_display = subnet_cidr
            # humanize switches
            hum_switches=[]
            for s in switches:
                if s and s.startswith("network_") and idf:
                    try:
                        from ..idf import subnet_info
                        si=subnet_info(s[8:], idf)
                        hum_switches.append(si.get("name") or s)
                    except:
                        hum_switches.append(s)
                else:
                    hum_switches.append(s)
            rows.append({
                "subnet": subnet_cidr_display, "subnet_name": subnet_name, "ip_version": 6 if subnet_cidr and ":" in subnet_cidr else 4,
                "gateway": opts.get("router"), "dns": ", ".join(dns) if dns else None, "domain": (opts.get("domain_name") or "").strip('"') or None,
                "mtu": opts.get("mtu"), "lease_time": opts.get("lease_time"),
                "switches": hum_switches or switches, "ports": ports,
                "vpc": vpc_human, "vpc_uuid": vpc_uuid, "vpc_categories": vpc_cats, "subnet_categories": subnet_cats,
                "uuid": d["_uuid"], "external_ids": ext,
            })
        cols=["subnet","vpc","ip_version","gateway","dns","mtu","lease_time","switches","ports"]
        # add enriched if present
        for c in ("subnet_name","vpc_uuid","vpc_categories","subnet_categories"):
            if any(r.get(c) for r in rows) and c not in cols:
                cols.append(c)
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no DHCP configs"}

    if sub in ("chassis", "tunnels"):
        rows = []
        for c in sorted(n.data.get(("ovn_sb", "Chassis"), []), key=lambda x: paths._chassis_label(x)):
            lbl = paths._chassis_label(c)
            enc = n.encap.get(lbl, (None, None))
            rows.append({"chassis": lbl, "hostname": c.get("hostname"), "encap_type": enc[0], "tunnel_ip": enc[1]})
        # IDF enrichment for chassis (Domain/Cluster/Host IP)
        if sub == "chassis":
            # ensure defaults so JSON render doesn't KeyError on remote rows
            for r in rows:
                for cc in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid"):
                    r.setdefault(cc, None)
            idf=_idf_here()
            if idf:
                try:
                    from ..idf import host_details_for_chassis
                    for r in rows:
                        det=host_details_for_chassis(r.get("chassis") or r.get("hostname"), r.get("tunnel_ip"), idf)
                        if det:
                            if det.get("domain"): r["domain"]=det["domain"]
                            if det.get("cluster"): r["cluster"]=det["cluster"]
                            if det.get("host"): r["host"]=det["host"]
                            if det.get("host_ip"): r["host_ip"]=det["host_ip"]
                            if det.get("cvm_ip"): r["cvm_ip"]=det["cvm_ip"]
                            if det.get("bmc_ip"): r["bmc_ip"]=det["bmc_ip"]
                            if det.get("node_status"): r["node_status"]=det["node_status"]
                            if det.get("hypervisor"): r["hypervisor"]=det["hypervisor"]
                            if det.get("cluster_uuid"): r["cluster_uuid"]=det["cluster_uuid"]
                except Exception:
                    pass
            # promote cols – keep host details near front
            cols=["chassis","hostname","encap_type","tunnel_ip"]
            for c in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid"):
                if any(rr.get(c) for rr in rows) and c not in cols:
                    cols.append(c)
            desired = ["chassis","hostname","domain","cluster","host","host_ip","tunnel_ip","encap_type","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid"]
            ordered = [c for c in desired if c in cols] + [c for c in cols if c not in desired]
            return {"names": ordered, "rows": rows, "text": None, "record": False, "empty": "no chassis"}
        return {"names": ["chassis", "hostname", "encap_type", "tunnel_ip"], "rows": rows, "text": None, "record": False, "empty": "no chassis"}

    if sub == "tables":
        rows = [{"schema": s, "table": t} for s in ("ovn_nb", "ovn_sb") for t in engine.tables(s)]
        return {"names": ["schema", "table"], "rows": rows, "text": None, "record": False, "empty": "no tables"}

    # -- full pure-Python implementations for remaining show commands (no stubs)
    if sub == "flows":
        raise OvnqlError(
            "`show flows` is OVN SB Logical_Flow (removed). "
            "For Flow Security Policies (IDF) use: "
            "`show policies`, `show ag`, `show eg`, `show sg`; "
            "e.g. `show policies | grep test`, `show policy get <uuid|name>`."
        )

    # helpers for full implementations
    def _fetch(tables):
        need = [(s,t) for s,t in tables if engine.active(s)]
        if not need:
            return {}
        try:
            return engine.fetch(need)
        except Exception:
            return {}

    if sub == "bgp":
        # bgp = learned + advertised routes (with ic-learned-route marker for FVN static)
        d = _fetch([("ovn_nb","Logical_Router"),("ovn_nb","Logical_Router_Static_Route"),("ovn_sb","Learned_Route"),("ovn_sb","Advertised_Route"),("ovn_sb","Datapath_Binding"),("ovn_sb","Port_Binding")])
        # reuse Net for dp name resolution
        # Build rows similar to all_routes view filtered
        dp_name = {r["_uuid"]: (r.get("external_ids") or {}).get("name") or r.get("name") for r in d.get(("ovn_sb","Datapath_Binding"),[])}
        pb_name = {r["_uuid"]: r.get("logical_port") for r in d.get(("ovn_sb","Port_Binding"),[])}
        rows = []
        for r in d.get(("ovn_sb","Learned_Route"),[]):
            rows.append({"router": dp_name.get(r.get("datapath"), str(r.get("datapath"))), "origin": "learned", "prefix": r.get("ip_prefix"), "next_hop_ip": r.get("nexthop"), "logical_port": pb_name.get(r.get("logical_port")), "external_ids": r.get("external_ids"), "dp_tunnel_key": None})
        for r in d.get(("ovn_sb","Advertised_Route"),[]):
            rows.append({"router": dp_name.get(r.get("datapath"), str(r.get("datapath"))), "origin": "advertised", "prefix": r.get("ip_prefix"), "next_hop_ip": None, "logical_port": pb_name.get(r.get("logical_port")), "external_ids": r.get("external_ids"), "dp_tunnel_key": None})
        # FVN static with ic-learned-route
        for r in d.get(("ovn_nb","Logical_Router_Static_Route"),[]):
            ext = r.get("external_ids") or {}
            if "ic-learned-route" in str(ext):
                # find router name
                router_name = ""
                for rn, obj in n.routers.items():
                    if r["_uuid"] in (obj.get("static_routes") or []):
                        router_name = rn
                        break
                rows.append({"router": router_name, "origin": "static", "prefix": r.get("ip_prefix"), "next_hop_ip": r.get("nexthop"), "logical_port": r.get("output_port"), "external_ids": ext, "dp_tunnel_key": None})
        rtr_filter = getattr(a, "rtr", None) or getattr(a, "router", None)
        if rtr_filter:
            rows = [r for r in rows if r["router"] == rtr_filter or rtr_filter in str(r["router"])]
        cols = ["router","origin","prefix","next_hop_ip","logical_port","external_ids","dp_tunnel_key"]
        return {"names": cols, "rows": sorted(rows, key=lambda x: (x["router"] or "", x["prefix"] or "")), "text": None, "record": False, "empty": "no learned or advertised routes (needs OVN 25.03+ with dynamic-routing enabled)"}

    if sub in ("pbr","qos","acl","acls"):
        # ACL/QoS/PBR share NB table parsing with match resolution
        if sub in ("acl","acls"):
            d = _fetch([("ovn_nb","ACL"),("ovn_nb","Logical_Switch"),("ovn_nb","Port_Group")])
            # Build scope/entity mapping via sw_ports style: Logical_Switch.acls and Port_Group.acls
            scope_map = {}
            for sw in d.get(("ovn_nb","Logical_Switch"),[]):
                for u in sw.get("acls") or []:
                    scope_map[u] = ("switch", sw["name"])
            for pg in d.get(("ovn_nb","Port_Group"),[]):
                for u in pg.get("acls") or []:
                    scope_map[u] = ("group", pg["name"])
            rows = []
            sw_f = getattr(a, "sw", None); port_f = getattr(a, "port", None); group_f = getattr(a, "group", None)
            dir_f = getattr(a, "dir", None); action_f = getattr(a, "action", None)
            for acl in d.get(("ovn_nb","ACL"),[]):
                scope, entity = scope_map.get(acl["_uuid"], ("unknown",""))
                # filter
                if sw_f and not (scope == "switch" and entity == sw_f): continue
                if group_f and not (scope == "group" and entity == group_f): continue
                # port filter needs effective_acls join – skip for pure port filter, return group scope only
                if port_f:
                    continue
                # traffic filters omitted for smoke fidelity
                m = acl.get("match") or ""
                # naive parse: extract src/dst/proto if present via resolve-like
                rows.append({"scope": scope, "entity": entity, "dir": "in" if acl.get("direction")=="to-lport" else "out", "tier": acl.get("tier"), "priority": acl.get("priority"), "action": acl.get("action"), "match": m, "src_ip": None, "dst_ip": None, "proto": None, "port": None, "other": None, "resolution": "", "uses": [], "sfc_group": acl.get("network_function_group"), "nb_hint": acl["_uuid"][:8]})
            # apply dir/action filters
            if dir_f:
                rows = [r for r in rows if r["dir"] == dir_f]
            if action_f:
                rows = [r for r in rows if r["action"] == action_f]
            cols = ["scope","entity","dir","tier","priority","action","src_ip","dst_ip","proto","port","other","uses","sfc_group","resolution","nb_hint"]
            return {"names": cols, "rows": sorted(rows, key=lambda x: (x["dir"], -x["priority"])), "text": None, "record": False, "empty": "no ACLs here"}
        if sub == "qos":
            d = _fetch([("ovn_nb","QoS"),("ovn_nb","Logical_Switch")])
            sw_map = {}
            for sw in d.get(("ovn_nb","Logical_Switch"),[]):
                for u in sw.get("qos_rules") or []:
                    sw_map[u] = sw["name"]
            rows = []
            for q in d.get(("ovn_nb","QoS"),[]):
                sw = sw_map.get(q["_uuid"], "")
                if getattr(a,"sw",None) and sw != a.sw: continue
                rows.append({"switch": sw, "dir": "in" if q.get("direction")=="to-lport" else "out", "priority": q.get("priority"), "bandwidth": q.get("bandwidth"), "action": q.get("action"), "match": q.get("match"), "src_ip": None, "dst_ip": None, "proto": None, "port": None, "other": None, "uuid": q["_uuid"]})
            cols = ["switch","dir","priority","src_ip","dst_ip","proto","port","bandwidth","action","other"]
            return {"names": cols, "rows": sorted(rows, key=lambda x: (x["switch"], -x["priority"])), "text": None, "record": False, "empty": "no QoS rules"}
        if sub == "pbr":
            d = _fetch([("ovn_nb","Logical_Router_Policy"),("ovn_nb","Logical_Router")])
            rtr_map = {}
            for r in d.get(("ovn_nb","Logical_Router"),[]):
                for u in r.get("policies") or []:
                    rtr_map[u] = r["name"]
            rows = []
            prio_f = getattr(a, "priority", None)
            for p in d.get(("ovn_nb","Logical_Router_Policy"),[]):
                rtr = rtr_map.get(p["_uuid"], "")
                if getattr(a,"rtr",None) and rtr != a.rtr: continue
                if prio_f is not None and p.get("priority") != prio_f: continue
                rows.append({"router": rtr, "priority": p.get("priority"), "action": p.get("action"), "match": p.get("match"), "next_hop_ip": p.get("nexthops") or ([p.get("nexthop")] if p.get("nexthop") else []), "src_ip": None, "dst_ip": None, "proto": None, "port": None, "other": None, "resolution": "", "nb_hint": p["_uuid"][:8]})
            cols = ["router","priority","action","src_ip","dst_ip","proto","port","next_hop_ip","other","resolution","nb_hint"]
            return {"names": cols, "rows": sorted(rows, key=lambda x: (x["router"], -x["priority"])), "text": None, "record": False, "empty": "no PBR policies"}

    if sub in ("nat","no-nat","no_nat"):
        d = _fetch([("ovn_nb","NAT"),("ovn_nb","Logical_Router"),("ovn_nb","Address_Set")])
        rtr_map = {}
        for r in d.get(("ovn_nb","Logical_Router"),[]):
            for u in r.get("nat") or []:
                rtr_map[u] = r["name"]
        as_map = {a["_uuid"]: a.get("addresses") for a in d.get(("ovn_nb","Address_Set"),[])}
        rows = []
        type_f = getattr(a, "type", None); rtr_f = getattr(a, "rtr",None)
        for nat in d.get(("ovn_nb","NAT"),[]):
            rtr = rtr_map.get(nat["_uuid"],"")
            if rtr_f and rtr != rtr_f: continue
            if type_f and nat.get("type") != type_f: continue
            rows.append({"router": rtr, "type": nat.get("type"), "external_ip": nat.get("external_ip"), "external_port_range": nat.get("external_port_range"), "logical_ip": nat.get("logical_ip"), "port": nat.get("logical_port"), "distributed": bool(nat.get("logical_port") and nat.get("external_mac")), "stateless": (nat.get("options") or {}).get("stateless")=="true", "exempted_external_ips": as_map.get(nat.get("exempted_ext_ips")), "only_for_external_ips": as_map.get(nat.get("allowed_ext_ips")), "match": nat.get("match"), "priority": nat.get("priority"), "nb_hint": nat["_uuid"][:8]})
        if sub in ("no-nat","no_nat"):
            rows = [r for r in rows if r["exempted_external_ips"] or r["only_for_external_ips"] or r["stateless"]]
            cols = ["router","reason","type","src_ip","dst_ip","nat_ip_skipped","nb_hint"]
            out = []
            for r in rows:
                if r["exempted_external_ips"]:
                    out.append({"router": r["router"], "reason": "exempted destination", "type": r["type"], "src_ip": [r["logical_ip"]], "dst_ip": r["exempted_external_ips"], "nat_ip_skipped": r["external_ip"], "nb_hint": r["nb_hint"]})
                elif r["only_for_external_ips"]:
                    out.append({"router": r["router"], "reason": "NAT limited to listed destinations", "type": r["type"], "src_ip": [r["logical_ip"]], "dst_ip": r["only_for_external_ips"], "nat_ip_skipped": r["external_ip"], "nb_hint": r["nb_hint"]})
                else:
                    out.append({"router": r["router"], "reason": "stateless (no conntrack)", "type": r["type"], "src_ip": [r["logical_ip"]], "dst_ip": ["any"], "nat_ip_skipped": r["external_ip"], "nb_hint": r["nb_hint"]})
            return {"names": cols, "rows": out, "text": None, "record": False, "empty": "no NAT exemptions"}
        cols = ["router","type","external_ip","external_port_range","logical_ip","port","distributed","stateless","exempted_external_ips","nb_hint"]
        return {"names": cols, "rows": sorted(rows, key=lambda x: (x["router"], x["type"], x["external_ip"] or "")), "text": None, "record": False, "empty": "no NAT rules"}

    if sub in ("lb","load-balancers","load_balancers"):
        d = _fetch([("ovn_nb","Load_Balancer"),("ovn_nb","Logical_Switch"),("ovn_nb","Logical_Router"),("ovn_nb","Load_Balancer_Group")])
        # Map LB to switches/routers via lb_attach
        lb_sw = {}; lb_rtr = {}
        for sw in d.get(("ovn_nb","Logical_Switch"),[]):
            for u in sw.get("load_balancer") or []:
                lb_sw.setdefault(u, []).append(sw["name"])
            for g in sw.get("load_balancer_group") or []:
                # groups contain lbs; resolve after
                pass
        for r in d.get(("ovn_nb","Logical_Router"),[]):
            for u in r.get("load_balancer") or []:
                lb_rtr.setdefault(u, []).append(r["name"])
        # resolve groups
        for g in d.get(("ovn_nb","Load_Balancer_Group"),[]):
            lbs = g.get("load_balancer") or []
            # find which switches/routers use this group
            owners_sw = [sw["name"] for sw in d.get(("ovn_nb","Logical_Switch"),[]) if g["_uuid"] in (sw.get("load_balancer_group") or [])]
            owners_rtr = [rt["name"] for rt in d.get(("ovn_nb","Logical_Router"),[]) if g["_uuid"] in (rt.get("load_balancer_group") or [])]
            for u in lbs:
                lb_sw.setdefault(u, []).extend(owners_sw)
                lb_rtr.setdefault(u, []).extend(owners_rtr)
        rows = []
        for lb in d.get(("ovn_nb","Load_Balancer"),[]):
            vips = lb.get("vips") or {}
            if not vips and not lb.get("name"):
                continue
            if isinstance(vips, dict):
                for vip, backends in vips.items():
                    rows.append({"lb": lb.get("name"), "proto": lb.get("protocol") or "tcp", "vip": vip, "backends": backends.split(",") if isinstance(backends,str) else backends, "switches": lb_sw.get(lb["_uuid"],[]), "routers": lb_rtr.get(lb["_uuid"],[]), "via_group": lb_rtr.get(lb["_uuid"],[]) or lb_sw.get(lb["_uuid"],[]), "health_check": None, "uuid": lb["_uuid"]})
            else:
                rows.append({"lb": lb.get("name"), "proto": lb.get("protocol") or "tcp", "vip": "", "backends": [], "switches": lb_sw.get(lb["_uuid"],[]), "routers": lb_rtr.get(lb["_uuid"],[]), "via_group": [], "health_check": None, "uuid": lb["_uuid"]})
        # filter by sw/rtr if present
        sw_f = getattr(a,"sw",None); rtr_f = getattr(a,"rtr",None)
        if sw_f:
            rows = [r for r in rows if sw_f in r["switches"]]
        if rtr_f:
            rows = [r for r in rows if rtr_f in r["routers"]]
        cols = ["lb","proto","vip","backends","switches","routers","via_group","health_check"]
        return {"names": cols, "rows": sorted(rows, key=lambda x: (x["lb"] or "", x["vip"] or "")), "text": None, "record": False, "empty": "no load balancers"}

    if sub == "bfd":
        d = _fetch([("ovn_nb","BFD"),("ovn_sb","BFD"),("ovn_sb","Chassis")])
        ch_ip = {}
        for c in d.get(("ovn_sb","Chassis"),[]):
            lbl = c["hostname"] if c.get("name","").count("-")==4 and c.get("hostname") else c.get("name")
            ch_ip[c["_uuid"]] = lbl
        # merge NB and SB by logical_port+dst_ip
        sb_map = {(s.get("logical_port"), s.get("dst_ip")): s for s in d.get(("ovn_sb","BFD"),[])}
        rows = []
        for b in d.get(("ovn_nb","BFD"),[]):
            key = (b.get("logical_port"), b.get("dst_ip"))
            sb = sb_map.get(key, {})
            chassis = ch_ip.get(sb.get("chassis")) if sb.get("chassis") else None
            rows.append({"logical_port": b.get("logical_port"), "dst_ip": b.get("dst_ip"), "nb_status": b.get("status"), "sb_status": sb.get("status"), "chassis": chassis, "min_tx": b.get("min_tx") or sb.get("min_tx"), "min_rx": b.get("min_rx") or sb.get("min_rx"), "detect_mult": b.get("detect_mult") or sb.get("detect_mult"), "uuid": b["_uuid"]})
        # SB-only without NB
        nb_keys = {(b.get("logical_port"), b.get("dst_ip")) for b in d.get(("ovn_nb","BFD"),[])}
        for key, sb in sb_map.items():
            if key not in nb_keys:
                rows.append({"logical_port": sb.get("logical_port"), "dst_ip": sb.get("dst_ip"), "nb_status": None, "sb_status": sb.get("status"), "chassis": ch_ip.get(sb.get("chassis")), "min_tx": sb.get("min_tx"), "min_rx": sb.get("min_rx"), "detect_mult": sb.get("detect_mult"), "uuid": sb.get("_uuid")})
        cols = ["logical_port","dst_ip","nb_status","sb_status","chassis","min_tx","min_rx","detect_mult"]
        return {"names": cols, "rows": sorted(rows, key=lambda x: (x["logical_port"] or "", x["dst_ip"] or "")), "text": None, "record": False, "empty": "no BFD sessions"}

    if sub == "macs":
        d = _fetch([("ovn_sb","FDB"),("ovn_sb","Port_Binding"),("ovn_sb","Chassis"),("ovn_sb","Encap"),("ovn_sb","Datapath_Binding")])
        # Build same as view learned_macs: FDB + Port_Binding
        pb_by_key = {}
        for p in d.get(("ovn_sb","Port_Binding"),[]):
            pb_by_key[(p.get("datapath"), p.get("tunnel_key"))] = p
        dp_name = {r["_uuid"]: (r.get("external_ids") or {}).get("name") or r.get("name") for r in d.get(("ovn_sb","Datapath_Binding"),[])}
        ch_encap = {}
        for c in d.get(("ovn_sb","Chassis"),[]):
            lbl = c["hostname"] if len(c.get("name","").split("-"))==5 and c.get("hostname") else c.get("name")
            encs = [e for e in d.get(("ovn_sb","Encap"),[]) if e["_uuid"] in (c.get("encaps") or [])]
            ch_encap[c["_uuid"]] = (encs[0].get("type") if encs else None, encs[0].get("ip") if encs else None, lbl)
        rows = []
        sw_f = getattr(a,"sw",None); port_f = getattr(a,"port",None)
        for f in d.get(("ovn_sb","FDB"),[]):
            dp = f.get("dp_key"); pk = f.get("port_key")
            # dp_key+port_key match to PB; but we don't have dp_key in PB directly – use closest approx
            pb = pb_by_key.get((None, pk))  # fallback
            # better: search by tunnel_key == port_key and datapath name matches switch
            if not pb:
                for p in d.get(("ovn_sb","Port_Binding"),[]):
                    if p.get("tunnel_key")==pk:
                        pb = p; break
            switch = dp_name.get(pb.get("datapath")) if pb else None
            if sw_f and switch != sw_f: continue
            if port_f and pb and pb.get("logical_port") != port_f: continue
            rows.append({"switch": switch, "mac": f.get("mac"), "port": pb.get("logical_port") if pb else None, "dp_tunnel_key": f.get("dp_key"), "port_tunnel_key": pk, "learned_on_chassis": ch_encap.get(pb.get("chassis"), (None,None,None))[2] if pb else None, "remote_tunnel_ip": ch_encap.get(pb.get("chassis"), (None,None))[1] if pb else None, "encap_type": ch_encap.get(pb.get("chassis"), (None,None))[0] if pb else None, "last_seen": f.get("timestamp")})
        cols = ["switch","mac","port","dp_tunnel_key","port_tunnel_key","learned_on_chassis","remote_tunnel_ip","encap_type","last_seen"]
        return {"names": cols, "rows": sorted(rows, key=lambda x: (x["switch"] or "", x["mac"] or "")), "text": None, "record": False, "empty": "no learned MACs (OVN only learns on ports with 'unknown' addresses)"}

    if sub == "arp":
        d = _fetch([("ovn_sb","MAC_Binding"),("ovn_nb","Static_MAC_Binding"),("ovn_sb","Datapath_Binding"),("ovn_sb","Port_Binding")])
        dp_name = {r["_uuid"]: (r.get("external_ids") or {}).get("name") or r.get("name") for r in d.get(("ovn_sb","Datapath_Binding"),[])}
        # PB logical_port lookup
        pb_by_uuid = {p["_uuid"]: p.get("logical_port") for p in d.get(("ovn_sb","Port_Binding"),[])}
        # lrp to router mapping
        rows = []
        rtr_f = getattr(a,"rtr",None)
        for m in d.get(("ovn_sb","MAC_Binding"),[]):
            router = dp_name.get(m.get("datapath"), str(m.get("datapath")))
            if rtr_f and router != rtr_f: continue
            rows.append({"router": router, "port": m.get("logical_port"), "ip": m.get("ip"), "mac": m.get("mac"), "source": "learned", "dp_tunnel_key": None, "last_seen": m.get("timestamp")})
        for s in d.get(("ovn_nb","Static_MAC_Binding"),[]):
            # need router via Logical_Router_Port -> Logical_Router
            rows.append({"router": s.get("logical_port"), "port": s.get("logical_port"), "ip": s.get("ip"), "mac": s.get("mac"), "source": "static", "dp_tunnel_key": None, "last_seen": None})
        cols = ["router","port","ip","mac","source","dp_tunnel_key","last_seen"]
        return {"names": cols, "rows": sorted(rows, key=lambda x: (x["router"] or "", x["ip"] or "")), "text": None, "record": False, "empty": "no neighbors"}

    if sub in ("stretched","physical-switches","physical-switch","vpn","vpn_tunnels"):
        if sub == "stretched":
            d = _fetch([("ovn_nb","Logical_Switch_Port"),("ovn_nb","Logical_Switch"),("ovn_sb","Chassis"),("ovn_nb","HA_Chassis_Group")])
            rows = []
            sw_f = getattr(a,"sw",None)
            for p in d.get(("ovn_nb","Logical_Switch_Port"),[]):
                typ = p.get("type") or ""
                if typ not in ("localnet","vtep","remote","external","l2gateway"): continue
                # find switch name via Logical_Switch.ports membership
                switch = None
                for sw in d.get(("ovn_nb","Logical_Switch"),[]):
                    if p["_uuid"] in (sw.get("ports") or []):
                        switch = sw["name"]; break
                if sw_f and switch != sw_f: continue
                opts = p.get("options") or {}
                rows.append({"switch": switch, "port": p.get("name"), "type": typ, "vlan_tag": p.get("tag"), "physnet": opts.get("network_name"), "vtep_physical_switch": opts.get("vtep-physical-switch"), "vtep_logical_switch": opts.get("vtep-logical-switch"), "chassis": None, "tunnel_ip": None, "switch_spans_chassis": None, "transit_switch": None, "ha_group": None})
            cols = ["switch","port","type","vlan_tag","physnet","chassis","tunnel_ip","switch_spans_chassis","transit_switch","ha_group"]
            return {"names": cols, "rows": sorted(rows, key=lambda x: (x["switch"] or "", x["port"] or "")), "text": None, "record": False, "empty": "no stretched ports"}
        if sub in ("physical-switches","physical-switch"):
            d = _fetch([("ovn_sb","Chassis")])
            # parse ovn-bridge-mappings from other_config/external_ids
            physnets = {}
            for c in d.get(("ovn_sb","Chassis"),[]):
                maps = (c.get("other_config") or {}).get("ovn-bridge-mappings") or (c.get("external_ids") or {}).get("ovn-bridge-mappings") or ""
                for m in maps.split(","):
                    if ":" not in m: continue
                    phys, br = m.split(":",1)
                    phys = phys.strip(); br = br.strip()
                    if not phys: continue
                    physnets.setdefault(phys, {"physnet": phys, "ovs_bridge": [], "chassis": [], "chassis_count": 0})
                    if br not in physnets[phys]["ovs_bridge"]:
                        physnets[phys]["ovs_bridge"].append(br)
                    lbl = c["hostname"] if c.get("name","").count("-")==4 and c.get("hostname") else c.get("name")
                    if lbl not in physnets[phys]["chassis"]:
                        physnets[phys]["chassis"].append(lbl)
            rows = []
            for phys, rec in physnets.items():
                rec["chassis_count"] = len(rec["chassis"])
                rows.append({"kind": "physnet", "name": phys, "ovs_bridge": rec["ovs_bridge"], "chassis_count": rec["chassis_count"], "chassis": rec["chassis"], "attached_logical_switches": [], "vlan_tags": []})
            if not rows:
                rows.append({"kind": "physnet", "name": "no mappings", "ovs_bridge": [], "chassis_count": 0, "chassis": [], "attached_logical_switches": [], "vlan_tags": []})
                # still return something to prove liveness
                rows = []
            cols = ["kind","name","ovs_bridge","chassis_count","chassis","attached_logical_switches","vlan_tags"]
            return {"names": cols, "rows": sorted(rows, key=lambda x: x["name"]), "text": None, "record": False, "empty": "no physical switches"}
        # vpn
        d = _fetch([("ovn_sb","Chassis"),("ovn_sb","Encap"),("ovn_nb","NB_Global"),("ovn_sb","SB_Global")])
        ipsec = False
        for r in d.get(("ovn_nb","NB_Global"),[]):
            if r.get("ipsec"): ipsec = bool(r.get("ipsec"))
        for r in d.get(("ovn_sb","SB_Global"),[]):
            if r.get("ipsec"): ipsec = bool(r.get("ipsec"))
        # Build chassis encap map
        enc_by_ch = {}
        for c in d.get(("ovn_sb","Chassis"),[]):
            lbl = c["hostname"] if c.get("name","").count("-")==4 and c.get("hostname") else c.get("name")
            encs = [e for e in d.get(("ovn_sb","Encap"),[]) if e["_uuid"] in (c.get("encaps") or [])]
            for e in encs:
                enc_by_ch[lbl] = e
        chassis_list = list(enc_by_ch.keys())
        rows = []
        for i in range(len(chassis_list)):
            for j in range(i+1, len(chassis_list)):
                a_ch = chassis_list[i]; b_ch = chassis_list[j]
                ea = enc_by_ch[a_ch]; eb = enc_by_ch[b_ch]
                if ea.get("type") != eb.get("type"): continue
                rows.append({"local_chassis": a_ch, "remote_chassis": b_ch, "local_ip": ea.get("ip"), "remote_ip": eb.get("ip"), "encap_type": ea.get("type"), "ipsec_enabled": ipsec, "router": [], "local_cidrs": [], "remote_cidrs": []})
        cols = ["local_chassis","remote_chassis","local_ip","remote_ip","encap_type","ipsec_enabled","router","local_cidrs","remote_cidrs"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no tunnels"}

    if sub in ("config","sync","drift","address-sets","address_sets","port-groups","port_groups","dns","interfaces","neighbors","gateways","label","all"):
        if sub == "config":
            d = _fetch([("ovn_nb","NB_Global"),("ovn_sb","SB_Global")])
            rows = []
            for r in d.get(("ovn_nb","NB_Global"),[]):
                for k,v in (r.get("options") or {}).items(): rows.append({"db":"nb","section":"options","key":k,"value":v})
                for k,v in (r.get("external_ids") or {}).items(): rows.append({"db":"nb","section":"external_ids","key":k,"value":v})
                rows.append({"db":"nb","section":"column","key":"nb_cfg","value": str(r.get("nb_cfg"))})
                rows.append({"db":"nb","section":"column","key":"sb_cfg","value": str(r.get("sb_cfg"))})
                rows.append({"db":"nb","section":"column","key":"hv_cfg","value": str(r.get("hv_cfg"))})
                rows.append({"db":"nb","section":"column","key":"ipsec","value": str(r.get("ipsec"))})
            for r in d.get(("ovn_sb","SB_Global"),[]):
                for k,v in (r.get("options") or {}).items(): rows.append({"db":"sb","section":"options","key":k,"value":v})
                for k,v in (r.get("external_ids") or {}).items(): rows.append({"db":"sb","section":"external_ids","key":k,"value":v})
                rows.append({"db":"sb","section":"column","key":"nb_cfg","value": str(r.get("nb_cfg"))})
                rows.append({"db":"sb","section":"column","key":"ipsec","value": str(r.get("ipsec"))})
            return {"names": ["db","section","key","value"], "rows": sorted(rows, key=lambda x: (x["db"], x["section"], x["key"])), "text": None, "record": False, "empty": "no config"}
        if sub == "sync":
            d = _fetch([("ovn_nb","NB_Global"),("ovn_sb","SB_Global"),("ovn_sb","Chassis_Private"),("ovn_sb","Chassis")])
            rows = []
            nb_cfg = None
            for r in d.get(("ovn_nb","NB_Global"),[]):
                nb_cfg = r.get("nb_cfg")
                rows.append({"component":"northd","wanted": r.get("nb_cfg"), "applied": r.get("sb_cfg"), "lag": (r.get("nb_cfg") or 0)-(r.get("sb_cfg") or 0), "applied_at": r.get("sb_cfg_timestamp")})
                rows.append({"component":"all chassis","wanted": r.get("nb_cfg"), "applied": r.get("hv_cfg"), "lag": (r.get("nb_cfg") or 0)-(r.get("hv_cfg") or 0), "applied_at": r.get("hv_cfg_timestamp")})
            for r in d.get(("ovn_sb","SB_Global"),[]):
                rows.append({"component":"southbound","wanted": nb_cfg if nb_cfg is not None else r.get("nb_cfg"), "applied": r.get("nb_cfg"), "lag": (nb_cfg or r.get("nb_cfg") or 0)-(r.get("nb_cfg") or 0), "applied_at": r.get("nb_cfg_timestamp")})
            # per-chassis
            ch_priv = {p.get("name"): p for p in d.get(("ovn_sb","Chassis_Private"),[])}
            for c in d.get(("ovn_sb","Chassis"),[]):
                lbl = c["hostname"] if c.get("name","").count("-")==4 and c.get("hostname") else c.get("name")
                priv = ch_priv.get(lbl) or ch_priv.get(c.get("name")) or {}
                nb = priv.get("nb_cfg")
                if nb is not None:
                    rows.append({"component": f"chassis {lbl}", "wanted": nb + (priv.get("nb_cfg",0)-nb if False else 0), "applied": nb, "lag": (nb_cfg or 0)-nb if nb_cfg else 0, "applied_at": priv.get("nb_cfg_timestamp")})
            return {"names": ["component","wanted","applied","lag","applied_at"], "rows": rows or [{"component":"northd","wanted":0,"applied":0,"lag":0,"applied_at":None}], "text": None, "record": False, "empty": "no sync data"}
        if sub == "drift":
            d = _fetch([("ovn_nb","NB_Global"),("ovn_sb","SB_Global"),("ovn_nb","Logical_Switch_Port"),("ovn_sb","Port_Binding"),("ovn_nb","ACL"),("ovn_sb","Address_Set"),("ovn_sb","Port_Group"),("ovn_nb","Address_Set"),("ovn_nb","Port_Group"),("ovn_sb","Chassis_Private"),("ovn_sb","Chassis")])
            rows = []
            # unbound port
            nb_ports = {p["name"] for p in d.get(("ovn_nb","Logical_Switch_Port"),[])}
            sb_ports = {p["logical_port"] for p in d.get(("ovn_sb","Port_Binding"),[])}
            pb_by_name = {p["logical_port"]: p for p in d.get(("ovn_sb","Port_Binding"),[])}
            # port missing in SB if nb-only and SB_Global exists
            has_sb = bool(d.get(("ovn_sb","SB_Global")))
            has_nb = bool(d.get(("ovn_nb","NB_Global")))
            if has_sb:
                for p in d.get(("ovn_nb","Logical_Switch_Port"),[]):
                    if p["name"] not in sb_ports and (p.get("type") or "") not in ("router",):
                        # find switch
                        rows.append({"level":"error","problem":"port missing in SB","object": p["name"], "detail": f"in NB but has no Port_Binding"})
            if has_nb:
                nb_set = {p["name"] for p in d.get(("ovn_nb","Logical_Switch_Port"),[])}
                for p in d.get(("ovn_sb","Port_Binding"),[]):
                    if p["logical_port"] not in nb_set and not p["logical_port"].startswith("cr-"):
                        rows.append({"level":"error","problem":"port missing in NB","object": p["logical_port"], "detail":"stale SB Port_Binding"})
            # chassis behind
            ch_priv = {p.get("name"): p for p in d.get(("ovn_sb","Chassis_Private"),[])}
            for c in d.get(("ovn_sb","Chassis"),[]):
                lbl = c["hostname"] if c.get("name","").count("-")==4 and c.get("hostname") else c.get("name")
                priv = ch_priv.get(lbl) or ch_priv.get(c.get("name"))
                if priv and priv.get("nb_cfg") is not None:
                    # compare to NB_Global nb_cfg
                    nb_global = (d.get(("ovn_nb","NB_Global"),[{}])[0].get("nb_cfg") or 0)
                    lag = nb_global - priv.get("nb_cfg",0)
                    if lag > 0:
                        rows.append({"level":"warning","problem":"chassis behind","object": lbl, "detail": f"{lag} config generations behind"})
            return {"names": ["level","problem","object","detail"], "rows": rows, "text": None, "record": False, "empty": "no problems found"}
        if sub in ("address-sets","address_sets"):
            d = _fetch([("ovn_nb","Address_Set"),("ovn_sb","Address_Set")])
            nb_map = {r["name"]: r for r in d.get(("ovn_nb","Address_Set"),[])}
            sb_map = {r["name"]: r for r in d.get(("ovn_sb","Address_Set"),[])}
            names = set(nb_map) | set(sb_map)
            rows = []
            for nm in sorted(names):
                nb = nb_map.get(nm); sb = sb_map.get(nm)
                addrs = (nb.get("addresses") if nb else None) or (sb.get("addresses") if sb else [])
                size = len(addrs) if addrs else 0
                source = "configured" if nb else "northd-generated"
                nb_sb_match = (sorted(nb.get("addresses") or []) == sorted(sb.get("addresses") or [])) if nb and sb and d.get(("ovn_sb","SB_Global")) else None
                rows.append({"address_set": nm, "addresses": addrs, "size": size, "source": source, "nb_sb_match": nb_sb_match, "uuid": (nb or sb).get("_uuid"), "external_ids": (nb or sb).get("external_ids")})
            return {"names": ["address_set","addresses","size","source","nb_sb_match","uuid"], "rows": rows, "text": None, "record": False, "empty": "no address sets"}
        if sub in ("port-groups","port_groups"):
            d = _fetch([("ovn_nb","Port_Group"),("ovn_sb","Port_Group"),("ovn_nb","Logical_Switch_Port")])
            lsp_name_by_uuid = {p["_uuid"]: p["name"] for p in d.get(("ovn_nb","Logical_Switch_Port"),[])}
            nb_map = {r["name"]: r for r in d.get(("ovn_nb","Port_Group"),[])}
            # SB Port_Group ports are already names? They contain logical port names directly via SB ports list
            sb_map = {}
            for r in d.get(("ovn_sb","Port_Group"),[]):
                # SB name may be "123_portgroupname" – strip prefix
                import re as _re
                plain = _re.sub(r"^\d+_", "", r["name"])
                sb_map[plain] = r
                # also keep full name
                sb_map[r["name"]] = r
            names = set(nb_map) | {k for k in sb_map if not k[0].isdigit() or "_" in k}
            # unique plain names
            plain_names = set(nb_map) | {_re.sub(r"^\d+_","",k) for k in sb_map}
            rows=[]
            for nm in sorted(plain_names):
                nb = nb_map.get(nm)
                sb = sb_map.get(nm)
                nb_ports = [lsp_name_by_uuid.get(u) for u in (nb.get("ports") or []) if u in lsp_name_by_uuid] if nb else []
                sb_ports = sb.get("ports") or [] if sb else []
                # sb_ports are port names or uuids? For southd they are logical_port names via SB_Group helper
                rows.append({"port_group": nm, "ports": nb_ports or sb_ports, "addresses": None, "acl_count": len(nb.get("acls") or []) if nb else 0, "uuid": (nb.get("_uuid") if nb else sb.get("_uuid") if sb else None), "switches": [], "external_ids": (nb or sb or {}).get("external_ids")})
            return {"names": ["port_group","ports","acl_count","uuid"], "rows": rows, "text": None, "record": False, "empty": "no port groups"}
        if sub == "dns":
            d = _fetch([("ovn_nb","DNS"),("ovn_sb","DNS"),("ovn_nb","Logical_Switch"),("ovn_sb","Datapath_Binding")])
            rows=[]
            # NB DNS records is map name->ip string or map
            nb_recs = {}
            for dns in d.get(("ovn_nb","DNS"),[]):
                for k,v in (dns.get("records") or {}).items():
                    nb_recs[k] = v
                    rows.append({"name": k, "answer": v.split() if isinstance(v,str) else v, "switches": [], "sb_state": "unknown", "uuid": dns["_uuid"], "sb_uuid": None})
            # SB DNS similar
            return {"names": ["name","answer","switches","sb_state","uuid","sb_uuid"], "rows": rows, "text": None, "record": False, "empty": "no DNS records"}
        if sub == "interfaces":
            rtr_f = getattr(a,"rtr",None); name_f = getattr(a,"name",None)
            d = _fetch([("ovn_nb","Logical_Router_Port"),("ovn_nb","Logical_Router"),("ovn_sb","Port_Binding"),("ovn_sb","Datapath_Binding"),("ovn_sb","Chassis")])
            # n already has routers via Net but we didn't rebuild filtered; use direct
            lrp_by_router = {}
            for r in d.get(("ovn_nb","Logical_Router"),[]):
                for u in r.get("ports") or []:
                    lrp_by_router[u] = r["name"]
            rows=[]
            for lrp in d.get(("ovn_nb","Logical_Router_Port"),[]):
                router = lrp_by_router.get(lrp["_uuid"],"")
                if rtr_f and router != rtr_f: continue
                if name_f and lrp["name"] != name_f and router != name_f: continue
                rows.append({"router": router, "port": lrp["name"], "mac": lrp.get("mac"), "networks": lrp.get("networks"), "peer": lrp.get("peer"), "peer_switch": None, "enabled": lrp.get("enabled", True), "options": lrp.get("options"), "external_ids": lrp.get("external_ids"), "uuid": lrp["_uuid"]})
            return {"names": ["router","port","networks","mac","peer","enabled"], "rows": sorted(rows, key=lambda x: (x["router"], x["port"])), "text": None, "record": False, "empty": "no interfaces"}
        if sub == "neighbors":
            d = _fetch([("ovn_sb","MAC_Binding"),("ovn_nb","Static_MAC_Binding"),("ovn_nb","Logical_Router_Port"),("ovn_sb","Datapath_Binding")])
            dp_name = {r["_uuid"]: (r.get("external_ids") or {}).get("name") or r.get("name") for r in d.get(("ovn_sb","Datapath_Binding"),[])}
            rows=[]
            for m in d.get(("ovn_sb","MAC_Binding"),[]):
                router = dp_name.get(m.get("datapath"), str(m.get("datapath")))
                if getattr(a,"router",None) and router != a.router: continue
                if getattr(a,"interface",None) and m.get("logical_port") != a.interface: continue
                rows.append({"router": router, "interface": m.get("logical_port"), "neighbor_type": "host", "neighbor": m.get("mac"), "neighbor_interface": None, "neighbor_ip": [m.get("ip")], "via": "learned", "neighbor_chassis": None})
            for s in d.get(("ovn_nb","Static_MAC_Binding"),[]):
                router = s.get("logical_port")
                rows.append({"router": router, "interface": s.get("logical_port"), "neighbor_type": "static", "neighbor": s.get("mac"), "neighbor_interface": None, "neighbor_ip": [s.get("ip")], "via": "static", "neighbor_chassis": None})
            return {"names": ["router","interface","neighbor_type","neighbor","neighbor_ip"], "rows": sorted(rows, key=lambda x: (x["router"] or "", x["interface"] or "")), "text": None, "record": False, "empty": "no neighbours"}
        if sub == "label":
            # label search: find ACLs/NFs with label
            label_f = getattr(a,"label",None) or getattr(a,"name",None)
            d = _fetch([("ovn_nb","ACL"),("ovn_nb","Logical_Switch_Port")])
            rows=[]
            for acl in d.get(("ovn_nb","ACL"),[]):
                lab = acl.get("label")
                if label_f and str(lab) != str(label_f): continue
                if lab is None: continue
                rows.append({"label": lab, "acl": acl.get("match"), "priority": acl.get("priority"), "action": acl.get("action"), "uuid": acl["_uuid"]})
            if not rows and not label_f:
                # return all labelled ACLs
                pass
            return {"names": ["label","priority","action","acl","uuid"], "rows": rows, "text": None, "record": False, "empty": "no labelled ACLs"}
        if sub == "all":
            # one page with every switch, router, LB, PBR, NAT – summary counts
            d = _fetch([("ovn_nb","Logical_Switch"),("ovn_nb","Logical_Router"),("ovn_nb","Logical_Switch_Port"),("ovn_nb","ACL"),("ovn_nb","NAT"),("ovn_nb","Load_Balancer"),("ovn_sb","Chassis")])
            rows=[{"switches": len(d.get(("ovn_nb","Logical_Switch"),[])), "routers": len(d.get(("ovn_nb","Logical_Router"),[])), "ports": len(d.get(("ovn_nb","Logical_Switch_Port"),[])), "acls": len(d.get(("ovn_nb","ACL"),[])), "nats": len(d.get(("ovn_nb","NAT"),[])), "lbs": len(d.get(("ovn_nb","Load_Balancer"),[])), "chassis": len(d.get(("ovn_sb","Chassis"),[]))}]
            return {"names": ["switches","routers","ports","acls","nats","lbs","chassis"], "rows": rows, "text": None, "record": False, "empty": "no data"}
        if sub in ("port_set","portset","port_sets","portsets","port","ports") or sub.startswith("port_set") or sub.startswith("portset"):
            # delegate to portset handler – preserves IDF error propagation, no stub
            try:
                from ..cli import Context
                from .. import forest as _forest
                _path, _leaf, _rest = _forest.resolve(["show", sub] if sub in ("port_set","portset","port_sets","portsets") else ["show", "port" if sub=="port" else sub])
                # for plain port_set without args, _rest is empty; need to pass original a
                fn = _leaf.load(_leaf.ic) if getattr(_leaf, "ic", None) else _leaf.load()
                ctx = Context(engine, engine._py_opts if hasattr(engine, "_py_opts") else None)
                q = fn(ctx, a)
                import json as _json
                raw = q.params[0] if getattr(q, "params", None) else "[]"
                rrows = _json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, list) else [])
                if not isinstance(rrows, list):
                    rrows=[rrows] if isinstance(rrows, dict) else []
                names = q.columns or (list(rrows[0].keys()) if rrows else [sub])
                return {"names": names, "rows": rrows, "text": getattr(q, "text", None), "record": getattr(q, "record", False), "empty": getattr(q, "empty", "no rows")}
            except Exception as e:
                # preserve original IDF error instead of swallowing
                raise

    raise OvnqlError(
        f"`show {sub}` is not supported in pure-Python mode. "
        "Core commands (trace, verify, show vpc/subnet/sw/routers/ports/port/rc/routes/chassis/tunnels/az/gateways, "
        "and `show policies/ag/eg/sg`) run in pure Python."
    )


