"""Command line: parse shared flags, walk the forest, run one handler."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shlex
import sys
from pathlib import Path

from . import __version__, dump, forest, regs
from .engine import MODES, Engine, OvnqlError, ident
from .ovsdb import OvsdbError, Remote, Snapshot, load_snapshot, take_snapshot
from .render import register_notes, render, to_json

FORMATS = ("table", "json", "ndjson", "csv")
DEMO = Path(__file__).parent / "data/demo.json.gz"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise OvnqlError(f"{message}\n{self.format_usage().strip()}")


def shared():
    p = Parser(prog="ovnql", add_help=False, allow_abbrev=False)
    c = p.add_argument_group("connection")
    c.add_argument("--nb", metavar="REMOTE|FILE", help="NB remote (unix:/tcp:/ssl:) or ovsdb-client dump file; default $OVN_NB_DB")
    c.add_argument("--sb", metavar="REMOTE|FILE", help="SB remote or ovsdb-client dump file; default $OVN_SB_DB")
    c.add_argument("--nb-dump", metavar="FILE", help="NB `ovsdb-client dump` text file (standard OVN or OVN-IC)")
    c.add_argument("--sb-dump", metavar="FILE", help="SB `ovsdb-client dump` text file (standard OVN or OVN-IC)")
    c.add_argument("--ic", action="store_true", help="prefer OVN-IC databases ($OVN_IC_NB_DB / $OVN_IC_SB_DB, default unix sockets)")
    c.add_argument("--demo", action="store_true", help="use the bundled snapshot instead of a live OVN")
    c.add_argument("--snapshot", metavar="FILE", help="use a file written by `ovnql snapshot FILE`")
    c.add_argument("--timeout", type=float, metavar="SEC")
    c.add_argument("--private-key")
    c.add_argument("--certificate")
    c.add_argument("--ca-cert")
    o = p.add_argument_group("output (works with every command)")
    o.add_argument("--mode", choices=MODES, help="both (default), nb or sb; the other database is never contacted")
    o.add_argument("--format", choices=FORMATS)
    o.add_argument("--json", dest="format", action="store_const", const="json", help="same as --format json")
    o.add_argument("--fields", metavar="A,B", help="columns to show")
    o.add_argument("--match", metavar="EXPR", help="SQL condition on the output columns, e.g. \"priority > 500\"")
    o.add_argument("--sort", metavar="COL[:desc]")
    o.add_argument("--limit", type=int, metavar="N")
    o.add_argument("--raw", action="store_true", help="also show raw OVN match expressions")
    o.add_argument("--wide", action="store_true", help="all columns")
    o.add_argument("--full", action="store_true", help="do not shorten long cells")
    o.add_argument("--regs", action="store_true", help="show registers even for very long lists")
    o.add_argument("--no-regs", action="store_true", help="leave registers out (faster)")
    o.add_argument("--show-sql", action="store_true", help="print the SQL behind the command instead of running it")
    o.add_argument("--prompt", action="store_true", help="show hash function / copy-paste hash snippets (show/verify port_set, verify, trace)")
    o.add_argument("--fail", action="store_true", help="only show failed items (show port_set/verify port_set)")
    o.add_argument("--pager", action="store_true", help="page long output through $PAGER (less/more); same as piping to `| less`")
    o.add_argument("--no-pager", dest="no_pager", action="store_true", help="disable pager even for long output")
    o.add_argument("--ahv-dump", dest="ahv_dump", metavar="DIR", help="AHV Gateway dump dir (flow_pc_dump /home/nutanix/pc_dump_mini) for tap/ofport; only source – no SSH (also via $OVNQL_AHV_DUMP)")
    o.add_argument("-h", "--help", action="store_true")
    # IDF enrichment – auto on PC when probe/idfcli present, explicit opt-in/out available
    o.add_argument("--with-idf", dest="with_idf", action="store_true", help="enable IDF enrichment (VM names, DHCP IPs, VPC categories)")
    o.add_argument("--no-idf", dest="no_idf", action="store_true", help="disable IDF enrichment (default for demo/snapshot; auto on PC)")
    return p


IDF_ELIGIBLE = {("show","vpc"),("show","vpcs"),("show","routers"),("show","router"),("show","subnet"),("show","subnets"),("show","sw"),("show","switches"),("show","switch"),("show","ports"),("show","port"),("show","dhcp"),("show","sfc"),("show","bgp"),("show","stretched"),("show","vpn"),("show","macs"),("show","arp"),("show","routes"),("show","route-chassis"),("show","tunnels"),("show","chassis")}

def _snapshot_idf_data(opts, engine):
    # snapshot IDF is stored on engine when loaded from file; also check opts._snapshot_idf
    for src in (getattr(engine, "_snapshot_idf", None), getattr(opts, "_snapshot_idf", None) if opts else None):
        if isinstance(src, dict) and src:
            return src
    return None

def _should_enrich(path, opts, engine):
    p = tuple(path) if isinstance(path, list) else path
    # OVN-IC has no IDF mapping
    if engine and getattr(engine, "is_ic", False):
        return False
    if p not in IDF_ELIGIBLE and not (p and p[0]=="show" and p[1]=="sfc"):
        return False
    if opts and getattr(opts, "show_sql", False):
        return False
    if opts and getattr(opts, "no_idf", False):
        return False
    snap_idf = _snapshot_idf_data(opts, engine)
    if opts and getattr(opts, "with_idf", False):
        # if snapshot has IDF, it's valid; otherwise need live source
        if snap_idf:
            return True
        try:
            from .idf import IdfSource
            return IdfSource().available()
        except Exception:
            return False
    # auto: demo never auto-enrich; snapshot only enriches when it carries IDF
    if opts and getattr(opts, "demo", False):
        return False
    if opts and getattr(opts, "snapshot", None):
        # snapshot without explicit --with-idf never auto-enriches
        return False
    # auto: always attempt enrichment for eligible live commands; _enrich_idf will warn if IDF unavailable but continue (no bail)
    return True

def _enrich_idf(path, rows, names, opts=None, engine=None):
    if not rows:
        return
    # gate before any I/O
    p = tuple(path) if isinstance(path, list) else path
    if p not in IDF_ELIGIBLE and not (p and p[0]=="show" and p[1]=="sfc"):
        return
    # respect caller gating if provided, otherwise fall back to legacy check
    if opts is not None and engine is not None:
        if not _should_enrich(path, opts, engine):
            return
    try:
        from .idf import IdfSource, vm_name_for_port, dhcp_ips_for_port, vm_categories_for_uuid, subnet_info, vpc_info, hostname_for_port, port_sets_for_port, vpc_info_for_port
    except Exception:
        return
    # per-request source – no global cache; prefer snapshot IDF when present
    try:
        snap_idf = _snapshot_idf_data(opts, engine)
        idf = IdfSource(snapshot_data=snap_idf).load() if snap_idf else IdfSource().load()
    except Exception:
        return
    if not idf or (not idf.get("virtual_network_by_uuid") and not idf.get("atlas_port_by_uuid")):
        # IDF unavailable – mention in early line but never bail; show OVN data as-is
        if engine is not None:
            # only warn for eligible live views (not --no-idf, not demo/snapshot already filtered)
            try:
                if opts and getattr(opts, "no_idf", False):
                    pass
                elif opts and getattr(opts, "with_idf", False):
                    engine.warnings.append("IDF requested but unavailable (no probe/idfcli at /home/nutanix/ovnql-probe)")
                else:
                    # auto mode: warn once when on live PC (endpoints look live)
                    live = getattr(engine, "endpoints", None)
                    is_live = bool(live and any("ssl:" in str(v) or "tcp:" in str(v) for v in live.values()))
                    if is_live:
                        engine.warnings.append("IDF unavailable (no probe/idfcli) – showing OVN names")
            except: pass
        # still expose project/shared/owner columns with Global defaults so table has them even without IDF
        if p in (("show", "vpc"), ("show", "vpcs"), ("show", "routers"), ("show", "router"), ("show", "subnet"), ("show", "subnets"), ("show", "sw"), ("show", "switches"), ("show", "switch"), ("show", "ports"), ("show", "port")):
            for r in rows:
                r.setdefault("project", "Global")
                r.setdefault("owner", "Global")
                r.setdefault("owner_project", "Global")
                r.setdefault("shared", "True")
                r.setdefault("shared_with", "All")
                r.setdefault("visible_projects", "All")
                # also ensure vpc/subnet specific defaults
                if p in (("show", "vpc"), ("show", "vpcs"), ("show", "routers"), ("show", "router")):
                    r.setdefault("vpc_uuid", None)
                    r.setdefault("vpc_categories", [])
                    r.setdefault("router_id", None)
                elif p in (("show", "subnet"), ("show", "subnets"), ("show", "sw"), ("show", "switches"), ("show", "switch")):
                    r.setdefault("switch_uuid", None)
                    r.setdefault("subnet_categories", [])
                elif p in (("show", "ports"), ("show", "port")):
                    for kk in ("vm","hostname","dhcp_ips","vm_categories","subnet_categories","vpc","vpc_uuid","vpc_categories","port_sets"):
                        r.setdefault(kk, None)
            for col in ("project", "owner", "owner_project", "shared", "shared_with", "visible_projects"):
                if col not in names and any(r.get(col) for r in rows):
                    names.append(col)
            # also promote vpc/switch specific if needed
            if p in (("show", "vpc"), ("show", "vpcs"), ("show", "routers"), ("show", "router")):
                for col in ("vpc_uuid", "vpc_categories", "router_id", "overlay_uuid"):
                    if col not in names and any(r.get(col) for r in rows):
                        names.append(col)
            elif p in (("show", "subnet"), ("show", "subnets"), ("show", "sw"), ("show", "switches"), ("show", "switch")):
                for col in ("switch_uuid", "subnet_categories"):
                    if col not in names and any(r.get(col) for r in rows):
                        names.append(col)
        return
    # show vpc / routers
    if p in (("show", "vpc"), ("show", "vpcs"), ("show", "routers"), ("show", "router")):
        # defaults so table/json render doesn't KeyError
        for r in rows:
            r.setdefault("vpc_uuid", None)
            r.setdefault("vpc_categories", [])
            r.setdefault("router_id", None)
            r.setdefault("project", None)
            r.setdefault("owner", None)
            r.setdefault("owner_project", None)
            r.setdefault("shared", None)
            r.setdefault("shared_with", None)
            r.setdefault("visible_projects", None)
        # build project name map once
        try:
            from .handlers.flow import _project_map as _pm, _shared_str as _ss, _owner_project_str as _ops, _visible_projects_str as _vps
            _pmap = _pm(idf)
        except Exception:
            _pmap = {}
            _ss = lambda row: "True" if not (row.get("project_uuid") or row.get("project_id")) or (row.get("project_uuid") or row.get("project_id") or "").lower() == "00000000-0000-0000-0000-000000000000" else "False"
            _ops = lambda row, pmap: (lambda puuid: "Global" if not puuid or puuid.lower()=="00000000-0000-0000-0000-000000000000" else pmap.get(puuid.lower(), puuid))(str(row.get("project_uuid") or row.get("project_id") or "").strip())
            _vps = lambda row, pmap: "All" if _ss(row)=="True" else _ops(row, pmap)
        has_any=False
        for r in rows:
            raw = r.get("vpc") or r.get("router")
            if not raw:
                continue
            overlay = raw[7:] if isinstance(raw, str) and raw.startswith("router_") else raw
            try:
                vi = vpc_info(overlay, idf)
                human = vi.get("human")
                cats = vi.get("categories") or []
                # always record id/categories so text report can show them
                r["vpc_uuid"] = overlay
                if raw.startswith("router_"):
                    r["router_id"] = raw
                    r["overlay_uuid"] = overlay
                # only replace display name if we have a better human than raw id
                if human and human != overlay:
                    if "vpc" in r:
                        r["vpc"] = human
                    if "router" in r:
                        r["router"] = human
                if cats:
                    r["vpc_categories"] = cats
                if human and human != overlay or cats:
                    has_any=True
                # enrich subnets list if present
                subs = r.get("subnets")
                if isinstance(subs, list) and subs:
                    new_subs=[]
                    for s in subs:
                        m = s.split(" ")[0] if isinstance(s, str) else s
                        if isinstance(m, str) and m.startswith("network_"):
                            uuid=m[8:]
                            si=subnet_info(uuid, idf)
                            if si.get("name"):
                                suffix = s[len(m):] if s.startswith(m) else ""
                                new_subs.append(si["name"]+suffix)
                            else:
                                new_subs.append(s)
                        elif isinstance(m, str) and m.startswith("router_"):
                            new_subs.append(s)
                        else:
                            new_subs.append(s)
                    r["subnets"]=new_subs
                # project / shared / owner enrichment via IDF atlas_virtual_network
                avn = idf.get("atlas_virtual_network_by_uuid", {}).get(overlay) or idf.get("atlas_virtual_network_by_uuid", {}).get(overlay.lower()) or {}
                if avn:
                    try:
                        r["shared"] = _ss(avn)
                        r["owner_project"] = _ops(avn, _pmap)
                        r["visible_projects"] = _vps(avn, _pmap)
                        r["project"] = r["owner_project"]
                        r["owner"] = r["owner_project"]
                        r["shared_with"] = r["visible_projects"]
                    except Exception:
                        pass
                else:
                    # fallback: global defaults when IDF has no project info
                    r.setdefault("shared", "True")
                    r.setdefault("owner_project", "Global")
                    r.setdefault("visible_projects", "All")
                    r.setdefault("project", "Global")
                    r.setdefault("owner", "Global")
                    r.setdefault("shared_with", "All")
            except Exception:
                continue
        if has_any or any(r.get("vpc_uuid") for r in rows):
            for col in ("vpc_uuid", "vpc_categories", "router_id", "overlay_uuid"):
                if col not in names and any(r.get(col) for r in rows):
                    names.append(col)
        # always expose project/shared/owner columns when IDF available (or defaults)
        for col in ("project", "owner", "owner_project", "shared", "shared_with", "visible_projects"):
            if col not in names and any(r.get(col) for r in rows):
                names.append(col)
        return
    # show subnet / switches
    if p in (("show", "subnet"), ("show", "subnets"), ("show", "sw"), ("show", "switches"), ("show", "switch")):
        for r in rows:
            r.setdefault("switch_uuid", None)
            r.setdefault("subnet_categories", [])
            r.setdefault("subnet", r.get("subnet"))
            r.setdefault("project", None)
            r.setdefault("owner", None)
            r.setdefault("owner_project", None)
            r.setdefault("shared", None)
            r.setdefault("shared_with", None)
            r.setdefault("visible_projects", None)
        try:
            from .handlers.flow import _project_map as _pm2, _shared_str as _ss2, _owner_project_str as _ops2, _visible_projects_str as _vps2
            _pmap2 = _pm2(idf)
        except Exception:
            _pmap2 = {}
            _ss2 = lambda row: "True" if not (row.get("project_uuid") or row.get("project_id")) or (row.get("project_uuid") or row.get("project_id") or "").lower() == "00000000-0000-0000-0000-000000000000" else "False"
            _ops2 = lambda row, pmap: (lambda puuid: "Global" if not puuid or puuid.lower()=="00000000-0000-0000-0000-000000000000" else pmap.get(puuid.lower(), puuid))(str(row.get("project_uuid") or row.get("project_id") or "").strip())
            _vps2 = lambda row, pmap: "All" if _ss2(row)=="True" else _ops2(row, pmap)
        has_human=False
        has_cats=False
        for r in rows:
            raw_sw = r.get("switch")
            sw_uuid = None
            if isinstance(raw_sw, str) and raw_sw.startswith("network_"):
                uuid=raw_sw[8:]
                sw_uuid = uuid
                try:
                    si=subnet_info(uuid, idf)
                    if si.get("name"):
                        r["switch_uuid"]=uuid
                        r["switch"]=si["name"]
                        has_human=True
                    if si.get("categories"):
                        r["subnet_categories"]=si["categories"]
                        has_cats=True
                    if si.get("cidr") and not r.get("subnet"):
                        r["subnet"]=si["cidr"]
                except Exception:
                    pass
            # project/shared/owner via virtual_network entity
            if sw_uuid:
                vn = idf.get("virtual_network_by_uuid", {}).get(sw_uuid) or idf.get("virtual_network_by_uuid", {}).get(sw_uuid.lower()) or {}
                if vn:
                    try:
                        r["shared"] = _ss2(vn)
                        r["owner_project"] = _ops2(vn, _pmap2)
                        r["visible_projects"] = _vps2(vn, _pmap2)
                        r["project"] = r["owner_project"]
                        r["owner"] = r["owner_project"]
                        r["shared_with"] = r["visible_projects"]
                    except Exception:
                        pass
                else:
                    r.setdefault("shared", "True")
                    r.setdefault("owner_project", "Global")
                    r.setdefault("visible_projects", "All")
                    r.setdefault("project", "Global")
                    r.setdefault("owner", "Global")
                    r.setdefault("shared_with", "All")
            vpcs = r.get("vpcs") or r.get("vpc")
            if isinstance(vpcs, list):
                new=[]
                for v in vpcs:
                    ov=v[7:] if isinstance(v, str) and v.startswith("router_") else v
                    try:
                        vi=vpc_info(ov, idf)
                        new.append(vi.get("human") or v)
                    except Exception:
                        new.append(v)
                r["vpcs"]=new
                if isinstance(r.get("vpc"), list):
                    r["vpc"]=new
                elif isinstance(r.get("vpc"), str) and r.get("vpc"):
                    try:
                        vi=vpc_info(r["vpc"][7:] if r["vpc"].startswith("router_") else r["vpc"], idf)
                        r["vpc"]=vi.get("human") or r["vpc"]
                    except Exception:
                        pass
        if has_human and "switch_uuid" not in names:
            names.append("switch_uuid")
        if has_cats and "subnet_categories" not in names:
            names.append("subnet_categories")
        for col in ("project", "owner", "owner_project", "shared", "shared_with", "visible_projects"):
            if col not in names and any(r.get(col) for r in rows):
                names.append(col)
        return
    # show ports / port
    if p in (("show", "ports"), ("show", "port")):
        # ensure columns exist so table render doesn't KeyError even if not all rows have cats
        for _col in ("vm", "dhcp_ips", "vm_categories", "subnet_categories", "vpc", "vpc_categories", "port_sets"):
            if _col not in names:
                # will be added lazily if any row has it; but ensure rows have defaults
                pass
        try:
            from .handlers.flow import _project_map as _pm3, _shared_str as _ss3, _owner_project_str as _ops3, _visible_projects_str as _vps3
            _pmap3 = _pm3(idf)
        except Exception:
            _pmap3 = {}
            _ss3 = lambda row: "True" if not (row.get("project_uuid") or row.get("project_id")) or (row.get("project_uuid") or row.get("project_id") or "").lower() == "00000000-0000-0000-0000-000000000000" else "False"
            _ops3 = lambda row, pmap: (lambda puuid: "Global" if not puuid or puuid.lower()=="00000000-0000-0000-0000-000000000000" else pmap.get(puuid.lower(), puuid))(str(row.get("project_uuid") or row.get("project_id") or "").strip())
            _vps3 = lambda row, pmap: "All" if _ss3(row)=="True" else _ops3(row, pmap)
        for r in rows:
            pname=r.get("port")
            # defaults so every row has consistent keys (override None from DB)
            for k, dflt in (("vm", None), ("hostname", None), ("dhcp_ips", []), ("vm_categories", []), ("subnet_categories", []), ("vpc", None), ("vpc_uuid", None), ("vpc_categories", []), ("port_sets", []), ("project", None), ("owner", None), ("owner_project", None), ("shared", None), ("shared_with", None), ("visible_projects", None)):
                if r.get(k) is None:
                    r[k] = dflt
                else:
                    r.setdefault(k, dflt)
            # normalize None lists to []
            for kk in ("dhcp_ips","vm_categories","subnet_categories","vpc_categories","port_sets","plain_ips","ips"):
                if r.get(kk) is None:
                    r[kk]=[]
            if not pname or not isinstance(pname, str) or not pname.startswith("port_"):
                # still humanize switch if possible via r[switch] itself
                sw=r.get("switch")
                if isinstance(sw, str) and sw.startswith("network_"):
                    try:
                        si2=subnet_info(sw[8:], idf)
                        if si2.get("name"):
                            r["switch"]=si2["name"]
                    except Exception:
                        pass
                # project fallback for non-port rows (e.g. router ports) so columns not empty
                try:
                    r.setdefault("shared", "True")
                    r.setdefault("owner_project", "Global")
                    r.setdefault("visible_projects", "All")
                    r.setdefault("project", "Global")
                    r.setdefault("owner", "Global")
                    r.setdefault("shared_with", "All")
                except Exception:
                    pass
                continue
            try:
                vmn=vm_name_for_port(pname, idf)
                if vmn:
                    r["vm"]=vmn
                # hostname from IDF (authoritative) – fixes OVN dash vs IDF underscore mismatch
                hn=hostname_for_port(pname, idf)
                if hn:
                    r["hostname"]=hn
                dips=dhcp_ips_for_port(pname, idf)
                # merge into plain_ips / ips
                for col in ("plain_ips","ips"):
                    if col in r and isinstance(r[col], list):
                        for dip in dips:
                            if dip not in r[col]:
                                r[col].append(dip)
                r["dhcp_ips"]=dips if isinstance(dips, list) else []
                # categories
                uuid=pname[5:]
                ap=idf.get("atlas_port_by_uuid",{}).get(uuid) or {}
                if ap.get("vm_uuid"):
                    cats=vm_categories_for_uuid(ap["vm_uuid"], idf)
                    if cats:
                        r["vm_categories"]=cats
                # subnet categories
                if ap.get("subnet_uuid"):
                    si=subnet_info(ap["subnet_uuid"], idf)
                    if si.get("categories"):
                        r["subnet_categories"]=si["categories"]
                elif ap.get("virtual_network_uuid"):
                    si=subnet_info(ap["virtual_network_uuid"], idf)
                    if si.get("categories"):
                        r["subnet_categories"]=si["categories"]
                # vpc + vpc categories
                try:
                    vi=vpc_info_for_port(pname, idf)
                    if vi.get("human"):
                        r["vpc"]=vi["human"]
                    elif vi.get("categories"):
                        # still need vpc_uuid for display
                        pass
                    if vi.get("categories"):
                        r["vpc_categories"]=vi["categories"]
                    # vpc_uuid
                    # derive vpc_uuid for completeness
                    if ap.get("virtual_network_uuid") and ap["virtual_network_uuid"] in idf.get("atlas_virtual_network_by_uuid",{}):
                        r["vpc_uuid"]=ap["virtual_network_uuid"]
                    elif ap.get("subnet_uuid"):
                        si_tmp=subnet_info(ap["subnet_uuid"], idf)
                        if si_tmp.get("overlay"):
                            r["vpc_uuid"]=si_tmp["overlay"]
                except Exception:
                    pass
                # port sets (IDF policy groups) – strict NIC membership; store [] when not member so JSON is not None
                try:
                    ps=port_sets_for_port(pname, idf)
                    # always set: [] means NA (no policy), non-empty list means strict membership UUIDs
                    r["port_sets"]=ps if isinstance(ps, list) else []
                except Exception:
                    r["port_sets"]=[]  # never leave as None
                # host details from chassis/tunnel_ip via IDF node→cluster
                try:
                    if r.get("chassis"):
                        from .idf import host_details_for_chassis as _hdfc
                        det = _hdfc(r.get("chassis") or r.get("hostname"), r.get("tunnel_ip"), idf)
                        if det:
                            for kk in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","cluster_uuid","hypervisor","node_status"):
                                if det.get(kk):
                                    r[kk] = det[kk]
                except Exception:
                    pass
                # project / shared / owner for port (prefer atlas_port project; fallback to vm; fallback to subnet VN)
                try:
                    proj_row = ap if ap.get("project_uuid") or ap.get("project_id") else None
                    if not proj_row and ap.get("vm_uuid"):
                        vm_raw2 = idf.get("vm_by_uuid", {}).get(ap["vm_uuid"]) or idf.get("vm_by_uuid", {}).get(ap["vm_uuid"].lower()) if ap.get("vm_uuid") else None
                        if vm_raw2 and (vm_raw2.get("project_uuid") or vm_raw2.get("project_id")):
                            proj_row = vm_raw2
                    if not proj_row and ap.get("subnet_uuid"):
                        vn2 = idf.get("virtual_network_by_uuid", {}).get(ap["subnet_uuid"]) or idf.get("virtual_network_by_uuid", {}).get(ap["subnet_uuid"].lower()) if ap.get("subnet_uuid") else None
                        if vn2:
                            proj_row = vn2
                    if proj_row:
                        r["shared"] = _ss3(proj_row)
                        r["owner_project"] = _ops3(proj_row, _pmap3)
                        r["visible_projects"] = _vps3(proj_row, _pmap3)
                        r["project"] = r["owner_project"]
                        r["owner"] = r["owner_project"]
                        r["shared_with"] = r["visible_projects"]
                    else:
                        # global fallback when no project info
                        r.setdefault("shared", "True")
                        r.setdefault("owner_project", "Global")
                        r.setdefault("visible_projects", "All")
                        r.setdefault("project", "Global")
                        r.setdefault("owner", "Global")
                        r.setdefault("shared_with", "All")
                except Exception:
                    pass
                # human switch
                sw=r.get("switch")
                if isinstance(sw, str) and sw.startswith("network_"):
                    si2=subnet_info(sw[8:], idf)
                    if si2.get("name"):
                        r["switch"]=si2["name"]
            except Exception:
                continue
        # promote names if any row actually has non-empty values
        if any(r.get("vm") for r in rows) and "vm" not in names:
            names.append("vm")
        if any(r.get("dhcp_ips") for r in rows) and "dhcp_ips" not in names:
            names.append("dhcp_ips")
        if any(r.get("vm_categories") for r in rows) and "vm_categories" not in names:
            names.append("vm_categories")
        if any(r.get("subnet_categories") for r in rows) and "subnet_categories" not in names:
            names.append("subnet_categories")
        if any(r.get("vpc") for r in rows) and "vpc" not in names:
            names.append("vpc")
        if any(r.get("vpc_uuid") for r in rows) and "vpc_uuid" not in names:
            names.append("vpc_uuid")
        if any(r.get("vpc_categories") for r in rows) and "vpc_categories" not in names:
            names.append("vpc_categories")
        # port_sets must always be visible on show port (single) so single record gets JSON field even when NA
        # for show ports, only add if at least one row actually has membership (non-empty), but keep default [] in row
        if p == ("show", "port"):
            if "port_sets" not in names:
                names.append("port_sets")
        else:
            if any(r.get("port_sets") for r in rows) and "port_sets" not in names:
                names.append("port_sets")
        for col in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","cluster_uuid","hypervisor"):
            if any(r.get(col) for r in rows) and col not in names:
                names.append(col)
        for col in ("project", "owner", "owner_project", "shared", "shared_with", "visible_projects"):
            if any(r.get(col) for r in rows) and col not in names:
                names.append(col)
        # ensure all rows have keys for newly promoted names (already defaulted)
        for r in rows:
            for kk in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","cluster_uuid","project","owner","owner_project","shared","shared_with","visible_projects"):
                r.setdefault(kk, None)
        return
    # show dhcp – human subnet name + VPC
    if p == ("show", "dhcp"):
        for r in rows:
            r.setdefault("subnet_name", None)
            r.setdefault("vpc", None)
            r.setdefault("vpc_uuid", None)
            r.setdefault("vpc_categories", [])
            r.setdefault("subnet_categories", [])
        has_any=False
        for r in rows:
            uuid=None
            ext=r.get("external_ids") or {}
            if isinstance(ext, dict):
                sid=ext.get("subnet_id")
                if isinstance(sid, str) and sid.startswith("subnet_"):
                    uuid=sid[7:]
            if not uuid:
                switches=r.get("switches")
                if isinstance(switches, list) and switches:
                    for s in switches:
                        if isinstance(s, str) and s.startswith("network_"):
                            uuid=s[8:]; break
                elif isinstance(switches, str) and isinstance(switches, str) and switches.startswith("network_"):
                    uuid=switches[8:]
            if not uuid:
                continue
            try:
                si=subnet_info(uuid, idf)
                if si.get("name"):
                    r["subnet_name"]=si["name"]
                    cidr=r.get("subnet")
                    # show as "name (cidr)" for readability
                    if cidr and si["name"] not in str(cidr):
                        r["subnet"]=f"{si['name']} ({cidr})"
                    has_any=True
                if si.get("categories"):
                    r["subnet_categories"]=si["categories"]
                overlay=si.get("overlay")
                if overlay:
                    r["vpc_uuid"]=overlay
                    try:
                        vi=vpc_info(overlay, idf)
                        human=vi.get("human")
                        if human and human != overlay:
                            r["vpc"]=human
                        elif human:
                            r["vpc"]=human
                        cats=vi.get("categories") or []
                        if cats:
                            r["vpc_categories"]=cats
                        if human or cats:
                            has_any=True
                    except Exception:
                        pass
                # humanize switches
                switches=r.get("switches")
                if isinstance(switches, list) and switches:
                    new_sw=[]
                    for s in switches:
                        if isinstance(s, str) and s.startswith("network_"):
                            try:
                                si2=subnet_info(s[8:], idf)
                                if si2.get("name"):
                                    new_sw.append(si2["name"])
                                else:
                                    new_sw.append(s)
                            except:
                                new_sw.append(s)
                        else:
                            new_sw.append(s)
                    r["switches"]=new_sw
                # humanize ports with VM names
                ports=r.get("ports")
                if isinstance(ports, list) and ports:
                    new_ports=[]
                    for pp in ports:
                        if isinstance(pp, str) and pp.startswith("port_"):
                            try:
                                vmn=vm_name_for_port(pp, idf)
                                if vmn:
                                    new_ports.append(f"{pp} ({vmn})")
                                else:
                                    new_ports.append(pp)
                            except:
                                new_ports.append(pp)
                        else:
                            new_ports.append(pp)
                    r["ports"]=new_ports
            except Exception:
                continue
        # promote new columns if any row enriched
        for col in ("subnet_name","vpc","vpc_uuid","vpc_categories","subnet_categories"):
            if any(r.get(col) for r in rows) and col not in names:
                names.append(col)
        return
    # bgp – enrich with VPC human name / categories and IDF bgp_session linkage
    if p == ("show", "bgp"):
        for r in rows:
            # router column is VPC router name (router_<uuid>)
            raw = r.get("router") or ""
            overlay = raw[7:] if isinstance(raw, str) and raw.startswith("router_") else raw
            try:
                vi = vpc_info(overlay, idf)
                if vi.get("human") and vi["human"] != overlay:
                    r["vpc"] = vi["human"]
                    r["router_human"] = vi["human"]
                if vi.get("categories"):
                    r["vpc_categories"] = vi["categories"]
                if overlay:
                    r["vpc_uuid"] = overlay
            except Exception:
                pass
            # mark learnt vs static-ic-learned for display
            try:
                ext = r.get("external_ids")
                if isinstance(ext, dict) and any("ic-learned-route" in str(k) or "ic-learned-route" in str(v) for k,v in ext.items()):
                    r["learnt_via"] = "ic-learned-route"
                    # surface IC route uuid
                    for k,v in ext.items():
                        if "ic-learned" in str(k) or "ic-learned" in str(v):
                            r["ic_route_uuid"] = str(v) if isinstance(v, str) and "-" in str(v) else str(k)
                elif isinstance(ext, str) and "ic-learned-route" in ext:
                    r["learnt_via"] = "ic-learned-route"
            except Exception:
                pass
        # promote new columns
        for col in ("vpc","vpc_uuid","vpc_categories","router_human","learnt_via","ic_route_uuid"):
            if any(r.get(col) for r in rows) and col not in names:
                names.append(col)
        return
    # stretched (l2 stretch) – enrich with IDF layer2_stretch, learned MACs via SB FDB already in view, plus VPC human
    if p == ("show", "stretched"):
        for r in rows:
            sw = r.get("switch") or r.get("port")
            # switch is network_<uuid> logical switch name
            overlay = None
            if isinstance(sw, str) and sw.startswith("network_"):
                try:
                    si = subnet_info(sw[8:], idf)
                    if si.get("overlay"):
                        overlay = si["overlay"]
                    if si.get("name"):
                        r["switch_human"] = si["name"]
                    if si.get("categories"):
                        r["subnet_categories"] = si["categories"]
                except Exception:
                    pass
            if overlay:
                try:
                    vi = vpc_info(overlay, idf)
                    if vi.get("human"):
                        r["vpc"] = vi["human"]
                        r["vpc_uuid"] = overlay
                    if vi.get("categories"):
                        r["vpc_categories"] = vi["categories"]
                except Exception:
                    pass
            # surface IDF layer2_stretch gateway hostname (options hostname) if available
            # the view already has transit_switch etc; add IDF learned_mac_addresses if present
            try:
                # find matching layer2_stretch by subnet uuid
                if isinstance(sw, str) and sw.startswith("network_"):
                    sub_uuid = sw[8:]
                    for ls in idf.get("layer2_stretch_by_uuid", {}).values():
                        # layer2_stretch likely stores local_subnet_uuid or similar
                        cand = ls.get("local_subnet_uuid") or ls.get("subnet_uuid") or ""
                        if cand.lower() == sub_uuid.lower():
                            vtep_status = ls.get("vtep_status") or ls.get("status") or {}
                            if isinstance(vtep_status, dict):
                                learned = vtep_status.get("learned_mac_addresses") or vtep_status.get("learned_macs")
                                if learned:
                                    r["idf_learned_macs"] = learned
                                    r["idf_vtep_status"] = vtep_status
                            break
            except Exception:
                pass
        for col in ("vpc","vpc_uuid","vpc_categories","switch_human","subnet_categories","idf_learned_macs"):
            if any(r.get(col) for r in rows) and col not in names:
                names.append(col)
        return
    # vpn – enrich with IDF vpn_gateway VM + chassis correlation; view already has chassis tunnels
    if p == ("show", "vpn"):
        for r in rows:
            # r has local_chassis, remote_chassis, router, local_cidrs etc from vpn_tunnels view
            # try to attach IDF vpn_gateway name/IP if matches chassis IP
            try:
                lip = r.get("local_ip") or ""
                rip = r.get("remote_ip") or ""
                for vg in idf.get("vpn_gateway_by_uuid", {}).values():
                    pub = vg.get("public_ip") or vg.get("public_ipv4") or vg.get("local_gateway_ip") or ""
                    if pub and (pub == lip or pub == rip):
                        r["idf_vpn_name"] = vg.get("name") or vg.get("local_gateway_name")
                        r["idf_vpn_uuid"] = vg.get("uuid")
                        if vg.get("vpn_connection_list"):
                            r["idf_vpn_connections"] = vg.get("vpn_connection_list")
                        break
            except Exception:
                pass
        for col in ("idf_vpn_name","idf_vpn_uuid"):
            if any(r.get(col) for r in rows) and col not in names:
                names.append(col)
        return
    # chassis – enrich with IDF host details (Domain/Cluster/Host IP)
    if p == ("show", "chassis"):
        try:
            from .idf import host_details_for_chassis
        except Exception:
            return
        for r in rows:
            # ensure columns exist even if IDF missing
            for col in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","host","node_status","hypervisor","cluster_uuid"):
                r.setdefault(col, None)
            chassis_name=r.get("chassis") or r.get("hostname") or ""
            tunnel_ip=r.get("tunnel_ip")
            try:
                det=host_details_for_chassis(chassis_name, tunnel_ip, idf)
                if det:
                    # IDF authoritative for Host IP / Cluster / Domain
                    # keep chassis/hostname as-is, add new columns
                    if det.get("domain"): r["domain"]=det["domain"]
                    if det.get("cluster"): r["cluster"]=det["cluster"]
                    if det.get("host"): r["host"]=det["host"]
                    if det.get("host_ip"): r["host_ip"]=det["host_ip"]
                    if det.get("cvm_ip"): r["cvm_ip"]=det["cvm_ip"]
                    if det.get("bmc_ip"): r["bmc_ip"]=det["bmc_ip"]
                    if det.get("node_status"): r["node_status"]=det["node_status"]
                    if det.get("hypervisor"): r["hypervisor"]=det["hypervisor"]
                    # also keep cluster_uuid for debugging
                    if det.get("cluster_uuid"): r["cluster_uuid"]=det["cluster_uuid"]
            except Exception:
                continue
        # promote new columns if any row enriched; reorder so host details are visible even without --wide
        for col in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid"):
            if any(r.get(col) for r in rows) and col not in names:
                names.append(col)
        # bring Domain/Cluster/Host details near front for default table visibility
        desired = ["chassis","hostname","domain","cluster","host","host_ip","tunnel_ip","encap_type","cvm_ip","bmc_ip","node_status","hypervisor","cluster_uuid"]
        ordered = [c for c in desired if c in names] + [c for c in names if c not in desired]
        names[:] = ordered
        return
    # sfc
    if p and p[0]=="show" and p[1]=="sfc":
        for r in rows:
            for k in ("inport","outport","network_function"):
                r.setdefault(k+"_vm", None)
            # human SF name: VM hint + short uuid, decoded from ports
            nf = r.get("network_function")
            if isinstance(nf, str) and nf.startswith("network-function_"):
                # derive VM from inport/outport
                vm_hint = None
                for k in ("inport","outport"):
                    v=r.get(k)
                    if isinstance(v, str) and v.startswith("port_"):
                        try:
                            vmn=vm_name_for_port(v, idf)
                            if vmn:
                                vm_hint=vmn
                                break
                        except Exception:
                            pass
                if vm_hint:
                    r["network_function_human"] = f"{vm_hint} ({nf[17:25]}…)"
                else:
                    r["network_function_human"] = nf
                r.setdefault("sf_vm", vm_hint)
            for k in ("inport","outport"):
                v=r.get(k)
                if isinstance(v, str) and v.startswith("port_"):
                    try:
                        vmn=vm_name_for_port(v, idf)
                        if vmn:
                            r[k+"_vm"]=vmn
                    except Exception:
                        pass
        # promote names if any non-empty
        for k in ("inport_vm","outport_vm","network_function_human","sf_vm"):
            if any(r.get(k) for r in rows) and k not in names:
                names.append(k)
        return


class Context:
    def __init__(self, engine, opts):
        self.engine, self.opts, self.limit, self.user_sql = engine, opts, opts.limit, False


def literal(v):
    return str(v) if isinstance(v, (int, float)) else "'" + str(v).replace("'", "''") + "'"


def inline(sql, params):
    """SQL with its parameters written in, ready to paste into `ovnql sql`."""
    it = iter(params)
    return re.sub(r"'(?:[^']|'')*'|\?", lambda m: literal(next(it)) if m[0] == "?" else m[0], sql)


def make_engine(o):
    path = DEMO if o.demo else o.snapshot
    if path:
        try:
            snap = load_snapshot(path)
        except (OSError, ValueError) as e:
            raise OvnqlError(f"cannot read snapshot: {e}") from e
        e = Engine(Snapshot(snap["nb"]), Snapshot(snap["sb"]), o.mode or "both")
        e.endpoints = {"NB": "demo snapshot" if o.demo else str(path), "SB": "demo snapshot" if o.demo else str(path)}
        # carry snapshot IDF if present (from `snapshot --with-idf`)
        idf_blob = snap.get("idf")
        if isinstance(idf_blob, dict) and isinstance(idf_blob.get("entities"), dict):
            e._snapshot_idf = idf_blob["entities"]
            if o is not None:
                o._snapshot_idf = idf_blob["entities"]
        elif isinstance(snap.get("idf"), dict) and not snap.get("idf", {}).get("entities"):
            # legacy direct form: {idf: {virtual_network: [...]}}
            cand = snap["idf"]
            if any(k in cand for k in ("virtual_network","vm","atlas_port","category","abac_entity_capability")):
                e._snapshot_idf = cand
                if o is not None:
                    o._snapshot_idf = cand
        return e
    tls = {"private_key": o.private_key, "certificate": o.certificate, "ca_cert": o.ca_cert}
    # Auto-discover on PC (CMSP/SMSP) when no explicit NB/SB/TLS/env given
    if not o.demo and not getattr(o, "snapshot", None) and not tls["ca_cert"] and not o.nb and not getattr(o, "nb_dump", None) and not o.sb and not getattr(o, "sb_dump", None):
        if not os.environ.get("OVN_NB_DB") and not os.environ.get("OVN_SB_DB") and not os.environ.get("OVN_IC_NB_DB") and not os.environ.get("OVN_IC_SB_DB"):
            try:
                from .autodiscover import autodiscover
                auto = autodiscover()
                if auto:
                    nb_auto, sb_auto, tls_auto, platform = auto
                    tls = {k: v for k, v in tls_auto.items() if v}
                    # stash for engine metadata / debugging
                    o._auto_platform = platform
                    o._auto_nb = nb_auto
                    o._auto_sb = sb_auto
                    # inject into tls for this call only
                    tls = tls_auto
                    # set specs below via injected vars
                    o._auto_tls = tls_auto
            except Exception:
                pass
    # if auto filled, use it as env-like defaults
    auto_nb = getattr(o, "_auto_nb", None)
    auto_sb = getattr(o, "_auto_sb", None)
    auto_tls = getattr(o, "_auto_tls", None)
    if auto_tls:
        tls = auto_tls
    ic_flag = bool(getattr(o, "ic", False))
    nb_env = os.environ.get("OVN_IC_NB_DB") if ic_flag else os.environ.get("OVN_NB_DB")
    sb_env = os.environ.get("OVN_IC_SB_DB") if ic_flag else os.environ.get("OVN_SB_DB")
    if not nb_env and auto_nb:
        nb_env = auto_nb
    if not sb_env and auto_sb:
        sb_env = auto_sb
    nb_arg = getattr(o, "nb_dump", None) or o.nb
    sb_arg = getattr(o, "sb_dump", None) or o.sb
    # A one-sided offline dump is self-contained.  Do not let an ambient
    # remote for the other side turn it into a half-live, half-offline query.
    if (getattr(o, "nb_dump", None) or dump.is_dump_path(o.nb)) and not sb_arg:
        sb_env = None
    if (getattr(o, "sb_dump", None) or dump.is_dump_path(o.sb)) and not nb_arg:
        nb_env = None
    nb_spec = nb_arg or nb_env
    sb_spec = sb_arg or sb_env
    nb_is_dump = bool(getattr(o, "nb_dump", None)) or dump.is_dump_path(nb_spec)
    sb_is_dump = bool(getattr(o, "sb_dump", None)) or dump.is_dump_path(sb_spec)
    mode = o.mode
    if not mode:
        if nb_is_dump and not sb_spec:
            mode = "nb"
        elif sb_is_dump and not nb_spec:
            mode = "sb"
        else:
            mode = "both"
    t = o.timeout or 30
    nb = nb_spec or ("unix:/var/run/ovn/ovn_ic_nb_db.sock" if ic_flag else "unix:/var/run/ovn/ovnnb_db.sock")
    sb = sb_spec or ("unix:/var/run/ovn/ovn_ic_sb_db.sock" if ic_flag else "unix:/var/run/ovn/ovnsb_db.sock")
    nb_primary, nb_fallback = ("OVN_IC_Northbound", ("OVN_Northbound",)) if ic_flag else ("OVN_Northbound", ("OVN_IC_Northbound",))
    sb_primary, sb_fallback = ("OVN_IC_Southbound", ("OVN_Southbound",)) if ic_flag else ("OVN_Southbound", ("OVN_IC_Southbound",))
    nb_db = dump.load_dump(nb, "ovn_nb") if (nb_is_dump and mode in ("both", "nb")) else (None if nb_is_dump else Remote(nb, nb_primary, t, tls, fallbacks=nb_fallback))
    sb_db = dump.load_dump(sb, "ovn_sb") if (sb_is_dump and mode in ("both", "sb")) else (None if sb_is_dump else Remote(sb, sb_primary, t, tls, fallbacks=sb_fallback))
    e = Engine(nb_db, sb_db, mode)
    e.endpoints = {"NB": nb if mode in ("both", "nb") else "(not read)", "SB": sb if mode in ("both", "sb") else "(not read)"}
    return e


def leaf_parser(path, leaf, fn):
    p = Parser(prog="ovnql " + " ".join(path), description=leaf.help, add_help=False, allow_abbrev=False)
    for names, kw in fn.args:
        p.add_argument(*names, **kw)
    return p


def _is_verify_port_set(words):
    if len(words) >= 2 and words[0] == "verify" and words[1] in ("port_set", "port-set", "portset", "port-sets", "port_sets"):
        return True
    # also allow legacy verify port alias -> redirect to port_set
    if len(words) >= 2 and words[0] == "verify" and words[1] in ("port", "ports"):
        return True
    return False

def _is_show_portset_align(words):
    if len(words) >= 3 and words[0] == "show" and words[1] in ("port_set", "port-set", "portset", "port-sets", "port_sets", "port-sets") and words[2] in ("align", "line", "lines", "classify"):
        return True
    return False

def _is_show_port_align(words):
    if len(words) >= 3 and words[0] == "show" and words[1] in ("port", "ports", "nic", "nics") and words[2] in ("align", "line", "lines", "classify"):
        return True
    return False

def _run_show_portset_align(words, opts, engine):
    from .handlers.portset_align import align as _fn
    from .forest import Leaf
    leaf = Leaf("portset_align:align", "align/classify port_sets into lines/groups (try --by vpc|category|policy|none)")
    # words = ["show","port_set","align", ...]
    rest = words[3:] if len(words) > 3 else []
    parser = leaf_parser(words[:3], leaf, _fn)
    args = parser.parse_args(rest)
    ctx = Context(engine, opts)
    return _fn(ctx, args)

def _run_show_port_align(words, opts, engine):
    from .handlers.port_align import align as _fn
    from .forest import Leaf
    leaf = Leaf("port_align:align", "align/classify NICs into lines/groups (try --by port_set|vpc|category|none)")
    rest = words[3:] if len(words) > 3 else []
    parser = leaf_parser(words[:3], leaf, _fn)
    args = parser.parse_args(rest)
    ctx = Context(engine, opts)
    return _fn(ctx, args)

_FLOW_TOP = {"policies","policy","service_groups","service-groups","service_group","service-group","address_groups","address-groups","address_group","address-group","entity_groups","entity-groups","entity_group","entity-group","network_functions","network-functions","network_function","network-function","service_chains","service-chains","service_chain","service-chain","groups","ag","ags","address_group","eg","egs","sg","sgs","categories","category","cat","cats"}
def _is_flow(words):
    # legacy top-level `flow` removed; now flow NS lives under `show`
    return False

def _is_show_flow(words):
    return bool(len(words) >= 2 and words[0] == "show" and words[1] in _FLOW_TOP)


def _run_flow(words, opts, engine):
    """Flow security policies – IDF only.

    `show <entity>` (bare) lists, `show <entity> get <id>` shows full JSON.
    Handler returns a Query with embedded JSON rows.
    """
    import json

    # Normalize: show <entity> [get <id>] [filter-as-positional] – only `get` is advertised.
    # Bare `show policies` lists; `show policies test` filters list; `show policy get <id>` gets details.
    _FLOW_LIST_FN = {
        "policies": "policies_list",
        "policy": "policies_list",
        "service_groups": "service_groups_list",
        "service-groups": "service_groups_list",
        "service_group": "service_groups_list",
        "service-group": "service_groups_list",
        "groups": "service_groups_list",
        "address_groups": "address_groups_list",
        "address-groups": "address_groups_list",
        "address_group": "address_groups_list",
        "address-group": "address_groups_list",
        "ag": "address_groups_list",
        "ags": "address_groups_list",
        "entity_groups": "entity_groups_list",
        "entity-groups": "entity_groups_list",
        "entity_group": "entity_groups_list",
        "entity-group": "entity_groups_list",
        "eg": "entity_groups_list",
        "egs": "entity_groups_list",
        "network_functions": "network_functions_list",
        "network-functions": "network_functions_list",
        "network_function": "network_functions_list",
        "network-function": "network_functions_list",
        "service_chains": "network_functions_list",
        "service-chains": "network_functions_list",
        "service_chain": "network_functions_list",
        "service-chain": "network_functions_list",
        "sg": "service_groups_list",
        "sgs": "service_groups_list",
        "categories": "categories_list",
        "category": "categories_list",
        "cat": "categories_list",
        "cats": "categories_list",
    }
    # allow bare `policy` (without dashes) as alias for `--policy`
    def _norm_policy_rest(_rest):
        return ["--policy" if t == "policy" else t for t in _rest]

    if len(words) >= 2 and words[0] == "show" and words[1] in _FLOW_TOP:
        # `show <entity> get <id>` -> delegate via forest (has `get` leaf)
        if len(words) >= 4 and words[2] == "get":
            path, leaf, rest = forest.resolve(words)
            rest = _norm_policy_rest(rest)
            fn = leaf.load()
            args = leaf_parser(path, leaf, fn).parse_args(rest)
            ctx = Context(engine, opts)
            q = fn(ctx, args)
        elif len(words) >= 3 and words[2] in ("list", "ls"):
            # legacy `list` still works but not advertised – treat as bare list
            fn_name = _FLOW_LIST_FN.get(words[1])
            if not fn_name:
                raise OvnqlError(f"unknown flow entity {words[1]!r}")
            import importlib as _il
            fn = getattr(_il.import_module("ovnql.handlers.flow"), fn_name)
            from .forest import Leaf as _Leaf
            leaf = _Leaf(f"flow:{fn_name}", "")
            path = ["show", words[1], "list"]
            rest = _norm_policy_rest(words[3:])  # filter + policy etc.
            args = leaf_parser(path, leaf, fn).parse_args(rest)
            ctx = Context(engine, opts)
            q = fn(ctx, args)
        else:
            # Bare list: `show <entity>` or `show <entity> <filter>` or `show <entity> policy [X]`
            fn_name = _FLOW_LIST_FN.get(words[1])
            if not fn_name:
                raise OvnqlError(f"unknown flow entity {words[1]!r}")
            import importlib as _il
            fn = getattr(_il.import_module("ovnql.handlers.flow"), fn_name)
            from .forest import Leaf as _Leaf
            leaf = _Leaf(f"flow:{fn_name}", "")
            path = ["show", words[1]]
            rest = _norm_policy_rest(words[2:])  # filter positional + policy
            args = leaf_parser(path, leaf, fn).parse_args(rest)
            ctx = Context(engine, opts)
            q = fn(ctx, args)
    else:
        path, leaf, rest = forest.resolve(words)
        fn = leaf.load()
        args = leaf_parser(path, leaf, fn).parse_args(rest)
        ctx = Context(engine, opts)
        q = fn(ctx, args)
    # already a pure dict (future) ?
    if isinstance(q, dict) and "rows" in q and "names" in q:
        return q
    # Query -> decode rows from params (pure-Python)
    try:
        raw = q.params[0] if q.params else "[]"
        rows = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, list) else [])
        if not isinstance(rows, list):
            rows = [rows] if isinstance(rows, dict) else []
    except Exception:
        rows = []
    names = q.columns or (list(rows[0].keys()) if rows else [])
    # honour --sort / --limit / --match client-side when we are the pure path
    # --match: in pure mode we do substring via handler's needle,
    # but also apply generic opts.match if present
    if opts.match:
        # very small fallback: textual filter over JSON repr
        import re as _re
        pat = opts.match
        try:
            rx = _re.compile(pat, _re.I)
            rows = [r for r in rows if rx.search(json.dumps(r, default=str))]
        except Exception:
            pass
    if opts.sort:
        col, _, way = opts.sort.partition(":")
        rows = sorted(rows, key=lambda r: (r.get(col) is None, str(r.get(col) or "")), reverse=(way == "desc"))
    if opts.limit is not None:
        rows = rows[: opts.limit]
    if opts.fields:
        want = [f.strip() for f in opts.fields.split(",")]
        names = want
    return {
        "names": names,
        "rows": rows,
        "sql": q.sql,
        "warnings": getattr(engine, "warnings", []),
        "mode": getattr(engine, "mode", "both"),
        "inline_regs": getattr(q, "inline_regs", False),
        "record": getattr(q, "record", False) and not opts.fields,
        "empty": getattr(q, "empty", "no rows"),
        "text": getattr(q, "text", None) if not (opts.fields or opts.wide or opts.raw) else None,
    }


def _is_show_host(words):
    if len(words) >= 2 and words[0] == "show" and words[1] in (
        "host", "hosts",
        "host-ovs", "host_ovs", "ovs",
        "host-bridges", "host_bridges", "bridges", "bridge",
        "host-lacp", "host_lacp", "lacp", "bond", "bonds",
        "tap", "taps", "tap-interfaces", "tap_interfaces", "interfaces-phys", "nic", "nics",
    ):
        return True
    if len(words) >= 2 and words[0] == "show" and words[1].replace("_","-") in (
        "host-ovs","host-bridges","host-lacp","tap-interfaces","interfaces-phys",
    ):
        return True
    return False

def _run_show_host(words, opts, engine):
    # delegate to Python-only builder (works in both live and demo, no SQL)
    sub = words[1].replace("_","-") if len(words) > 1 else ""
    rest = words[2:] if len(words) > 2 else []
    # resolve via forest to parse args correctly
    from . import forest as _forest
    from .cli import leaf_parser, Context
    path, leaf, _ = _forest.resolve(words[:2] if sub in ("host","hosts") else words[:2])
    # for host-ovs etc, resolve full prefix (show host-ovs)
    try:
        path2, leaf2, rest2 = _forest.resolve(words)
        path, leaf, rest = path2, leaf2, rest2
    except Exception:
        pass
    fn = leaf.load()
    args = leaf_parser(path, leaf, fn).parse_args(rest)
    ctx = Context(engine, opts)
    # Build rows purely via Python using engine.fetch / Net
    # Use helpers from host handler module if present, else inline
    try:
        from .handlers.host import _build_host_rows, _build_host_ovs_rows, _build_bridges_rows, _build_lacp_rows, _build_taps_rows
        if sub in ("host","hosts"):
            return _build_host_rows(ctx, args)
        elif sub in ("host-bridges","bridges","bridge"):
            return _build_bridges_rows(ctx, args)
        elif sub in ("host-lacp","lacp","bond","bonds"):
            return _build_lacp_rows(ctx, args)
        elif sub in ("tap","taps","tap-interfaces","tap-interfaces","tap_interfaces","interfaces-phys","nic","nics","interfaces-phys"):
            return _build_taps_rows(ctx, args)
        elif sub in ("host-ovs", "ovs"):
            return _build_host_ovs_rows(ctx, args)
        else:
            # fallback to generic handler (its dict path)
            q = fn(ctx, args)
            if isinstance(q, dict) and "rows" in q:
                return q
            import json as _j
            raw = q.params[0] if getattr(q, "params", None) else "[]"
            rrows = _j.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, list) else [])
            if not isinstance(rrows, list):
                rrows=[rrows] if isinstance(rrows, dict) else []
            names = q.columns or (list(rrows[0].keys()) if rrows else [])
            return {"names": names, "rows": rrows, "sql": getattr(q, "sql", ""), "warnings": getattr(engine,"warnings",[]), "mode": getattr(engine,"mode","both"), "inline_regs": False, "record": getattr(q,"record",False), "empty": getattr(q,"empty","no rows"), "text": getattr(q,"text",None)}
    except Exception as e:
        # fallback: try handler directly (it returns Query requiring SQL) – convert via _run_flow style
        q = fn(ctx, args)
        import json as _json
        raw = q.params[0] if getattr(q, "params", None) else "[]"
        rrows = _json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, list) else [])
        if not isinstance(rrows, list):
            rrows=[rrows] if isinstance(rrows, dict) else []
        names = q.columns or (list(rrows[0].keys()) if rrows else [])
        return {"names": names, "rows": rrows, "sql": getattr(q, "sql", ""), "warnings": getattr(engine,"warnings",[]), "mode": getattr(engine,"mode","both"), "inline_regs": False, "record": getattr(q,"record",False), "empty": getattr(q,"empty","no rows"), "text": getattr(q,"text",None)}

def _is_show_port_set(words):
    if len(words) >= 2 and words[0] == "show" and words[1] in ("port_set", "port-set", "portset", "port-sets", "port_sets", "port-sets"):
        return True
    return False

def _run_show_port_set(words, opts, engine):
    # pure-Python – delegate to portset handler directly
    from .handlers.portset import portset as _ps_fn
    from .forest import Leaf
    leaf = Leaf("portset:portset", "port-sets")
    # parse shared flags already in opts, now parse handler-specific args
    # words = ["show","port_set", ...args]
    rest = words[2:] if len(words) > 2 else []
    # reuse leaf_parser to handle --fail/--prompt and optional name
    parser = leaf_parser(words[:2], leaf, _ps_fn)
    args = parser.parse_args(rest)
    ctx = Context(engine, opts)
    return _ps_fn(ctx, args)

def _is_show_sar(words):
    if len(words) >= 3 and words[0] == "show" and words[1] in ("link", "links") and words[2] == "saturation":
        return True
    if len(words) >= 2 and words[0] == "show" and words[1] in ("saturation",):
        return True
    return False

def _run_show_sar(words, opts, engine):
    # pure SAR – no SQL, dump-only, OOM-safe
    from . import forest as _forest
    from .cli import leaf_parser, Context
    import re as _re2
    _wre = _re2.compile(r"^-(\d+[smhd])$", _re2.I)
    # 1) merge `--since -1h` family before sugar-normalize (so -1h is not turned into --window)
    try:
        merged_w = []
        i = 0
        while i < len(words):
            if words[i] in ("--since","--window","--from","--range") and i+1 < len(words) and _wre.match(words[i+1]):
                merged_w.append(f"{words[i]}={words[i+1].lstrip('-')}")
                i += 2
                continue
            merged_w.append(words[i])
            i += 1
        words = merged_w
    except Exception:
        pass
    # 2) sugar: bare -1h -> --window 1h (positional window)
    try:
        from .pyengine import _normalize_window_tokens as _nwt
        words = [words[0]] + _nwt(words[1:]) if len(words) > 1 else words
    except Exception:
        pass
    path, leaf, rest = _forest.resolve(words)
    fn = leaf.load()
    try:
        from .pyengine import _normalize_window_tokens as _nwt2
        rest = _nwt2(rest)
    except Exception:
        pass
    # 3) also merge in rest (--since -1h that was after leaf)
    try:
        fixed = []
        i = 0
        while i < len(rest):
            if rest[i] in ("--since","--window","--from","--range") and i+1 < len(rest) and _wre.match(rest[i+1]):
                fixed.append(f"{rest[i]}={rest[i+1].lstrip('-')}")
                i += 2
                continue
            fixed.append(rest[i])
            i += 1
        rest = fixed
    except Exception:
        pass
    args = leaf_parser(path, leaf, fn).parse_args(rest)
    ctx = Context(engine, opts)
    out = fn(ctx, args)
    if isinstance(out, dict) and "rows" in out:
        return out
    # fallback if handler returned Query
    import json as _j
    raw = out.params[0] if getattr(out, "params", None) else "[]"
    rrows = _j.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, list) else [])
    if not isinstance(rrows, list):
        rrows = [rrows] if isinstance(rrows, dict) else []
    names = out.columns or (list(rrows[0].keys()) if rrows else [])
    return {"names": names, "rows": rrows, "sql": getattr(out, "sql", ""), "warnings": getattr(engine, "warnings", []), "mode": getattr(engine, "mode", "both"), "inline_regs": False, "record": False, "empty": getattr(out, "empty", "no rows"), "text": getattr(out, "text", None)}

def _resolve_pname_for_verify(pname, engine):
    if not pname:
        return pname
    if not engine or getattr(engine, "is_ic", False):
        return pname
    try:
        from .handlers.routing import load_net
        n = load_net(engine, [("ovn_nb", "Logical_Switch"), ("ovn_nb", "Logical_Switch_Port")])
        import re as _re
        _uuid_re = _re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        if _uuid_re.fullmatch(pname):
            cand = "port_" + pname
            if cand in getattr(n, "lsp", {}):
                return cand
            cand2 = "port_" + pname.lower()
            if cand2 in getattr(n, "lsp", {}):
                return cand2
            return cand
        # short prefix like d603bfdf -> find unique match
        for full in getattr(n, "lsp", {}):
            if full.startswith("port_" + pname) or full == pname:
                return full
        try:
            from .handlers.security import _resolve_port as _rp
            rp, _ = _rp(n, pname, allow_ip=False)
            return rp
        except:
            pass
    except:
        pass
    return pname

def _run_verify_port_set(words, opts, engine):
    # words = ["verify","port_set","<port_name>", ...]
    pname = words[2] if len(words) > 2 else None
    if not pname or pname.startswith("-"):
        raise OvnqlError("usage: ovnql verify port_set <port_name>   (also: port-set, portset, port)")
    pname = _resolve_pname_for_verify(pname, engine)
    from .idf import IdfSource, host_details_for_chassis, vm_name_for_port, dhcp_ips_for_port
    from .verify_portsets import verify_port_set
    snap_idf = _snapshot_idf_data(opts, engine)
    try:
        if snap_idf:
            idf_src = IdfSource(snapshot_data=snap_idf).load()
        else:
            idf_src = IdfSource().load()
    except Exception:
        idf_src = {}
    if not idf_src:
        idf_src = {}
    result = verify_port_set(pname, idf_src, engine)
    # enrich with OVN chassis + IDF host details
    chassis = tunnel_ip = None
    vm_name = None
    dhcp_ips = []
    try:
        from .handlers.routing import load_net
        n = load_net(engine, [("ovn_nb","Logical_Switch"),("ovn_nb","Logical_Switch_Port"),("ovn_sb","Chassis"),("ovn_sb","Encap")])
        try:
            from .handlers.security import _resolve_port as _rp
            rp, _ = _rp(n, pname, allow_ip=False)
            pname = rp
            result["port"] = pname
        except:
            pass
        if pname in getattr(n, "lsp", {}):
            chassis = n.chassis(pname)
            tunnel_ip = n.encap.get(chassis, (None, None))[1] if chassis else None
            try:
                vm_name = vm_name_for_port(pname, idf_src)
            except:
                pass
            try:
                dhcp_ips = dhcp_ips_for_port(pname, idf_src)
            except:
                dhcp_ips = []
    except:
        pass
    host_det = {}
    if chassis:
        try:
            host_det = host_details_for_chassis(chassis, tunnel_ip, idf_src) or {}
        except:
            host_det = {}
    # build row for render – keep flat columns plus nested where_member for json
    row = {
        "port": pname,
        "vm": vm_name or "-",
        "chassis": chassis or "no chassis",
        "tunnel_ip": tunnel_ip,
        "verdict": result.get("verdict"),
        "reason": result.get("reason"),
        "vnic": result.get("vnic") or "",
        "port_sets": result.get("actual") or [],
        "expected": result.get("expected") or [],
        "missing": result.get("missing") or [],
        "extra": result.get("extra") or [],
        "domain": host_det.get("domain"),
        "cluster": host_det.get("cluster"),
        "host": host_det.get("host"),
        "host_ip": host_det.get("host_ip"),
        "cvm_ip": host_det.get("cvm_ip"),
        "bmc_ip": host_det.get("bmc_ip"),
        "dhcp_ips": dhcp_ips,
        "where_member": result.get("where_member") or [],
        "vlan_uuid": result.get("vlan_uuid"),
        "global_uuid": result.get("global_uuid"),
    }
    def _fmt_eg(eg, entity_type=""):
        if not eg or not eg.get("uuid"): return ""
        if entity_type in ("VM","SUBNET","VPC","kVM","kSubnet","kVPC") or eg.get("is_category"):
            return f"        category: {eg.get('name') or eg.get('uuid')} ({eg.get('uuid')})  type={entity_type}"
        parts = []
        parts.append(f"        EG: {eg.get('name')} ({eg.get('uuid')})")
        if eg.get("description"): parts.append(f"          desc: {eg['description']}")
        if eg.get("allowed_names") or eg.get("allowed_refs"):
            an = eg.get("allowed_names") or eg.get("allowed_refs")
            parts.append(f"          allowed: {an}  enums={eg.get('allowed_enums')}")
        if eg.get("except_names") or eg.get("except_refs"):
            en = eg.get("except_names") or eg.get("except_refs")
            parts.append(f"          except: {en}  enums={eg.get('except_enums')}")
        for ab in eg.get("address_blocks") or []:
            parts.append(f"          address_group: {ab.get('name')} ({ab.get('uuid')}) blocks={ab.get('blocks')}")
        return "\n".join(parts) if parts else ""

    def _text(rows, full=False):
        from .render import cell
        r = rows[0]
        vm_det = result.get("vm_detail") or {}
        lines = []
        lines.append(f"verify port_set {r['port']}: {r['verdict']}")
        if r.get("reason"):
            lines.append(f"  reason: {r['reason']}")
        # --- VM details ---
        if vm_det:
            lines.append(f"  --- VM details ---")
            lines.append(f"  vm: {cell(vm_det.get('vm_name') or r.get('vm') or '-', True)}  vm_uuid: {cell(vm_det.get('vm_uuid') or '-', True)}  vnic: {cell(vm_det.get('vnic_uuid') or r.get('vnic') or '-', True)}")
            if vm_det.get("mac"): lines.append(f"    mac: {cell(vm_det['mac'], True)}  ips: {cell(vm_det.get('ips') or r.get('dhcp_ips') or [], True)}")
            elif r.get("dhcp_ips"): lines.append(f"    dhcp ips: {cell(r['dhcp_ips'], True)}")
            # Categories: VM_cat / subnet_cat / VPC_cat
            if vm_det.get("vm_categories"): lines.append(f"    VM_cat: {cell(vm_det['vm_categories'], True)}")
            else: lines.append(f"    VM_cat: []")
            if vm_det.get("subnet_name") or vm_det.get("subnet_categories") is not None:
                lines.append(f"    subnet: {cell(vm_det.get('subnet_name') or '-', True)}  cidr: {cell(vm_det.get('subnet_cidr') or '-', True)}  uuid: {cell(vm_det.get('subnet_uuid') or '-', True)}")
                lines.append(f"    subnet_cat: {cell(vm_det.get('subnet_categories') or [], True)}")
            if vm_det.get("vpc_name") or vm_det.get("vpc_categories") is not None:
                lines.append(f"    VPC: {cell(vm_det.get('vpc_name') or '-', True)}  uuid: {cell(vm_det.get('vpc_uuid') or '-', True)}")
                lines.append(f"    VPC_cat: {cell(vm_det.get('vpc_categories') or [], True)}")
        else:
            if r.get("vm") and r["vm"] != "-": lines.append(f"  vm: {cell(r['vm'], True)}")
            if r.get("dhcp_ips"): lines.append(f"  dhcp ips: {cell(r['dhcp_ips'], True)}")
        lines.append(f"  chassis: {cell(r['chassis'], True)}  tunnel_ip: {cell(r['tunnel_ip'], True)}")
        for k in ("domain","cluster","host","host_ip","cvm_ip","bmc_ip"):
            if r.get(k):
                lines.append(f"  {k}: {cell(r[k], True)}")
        vlan_u = r.get("vlan_uuid") or result.get("vlan_uuid") or "-"
        global_u = r.get("global_uuid") or result.get("global_uuid") or "-"
        lines.append(f"  ZK scope IDs: vlan_unique_uuid={cell(vlan_u, True)}  global_unique_uuid={cell(global_u, True)}")
        if r.get("port_sets"):
            lines.append(f"  port_sets (actual, NIC member): {cell(r['port_sets'], True)}")
        else:
            lines.append(f"  port_sets (actual): NA  (vnic {cell(r.get('vnic') or 'NA', True)})")

        # combination details for where port is member
        wm = r.get("where_member") or []
        all_provs = result.get("provenance_map") or {}
        if wm:
            lines.append(f"  --- combinations that produced actual port_sets where port is member ({len(wm)}) ---")
            for entry in wm:
                ps = entry.get("port_set") or ""
                provs = entry.get("provenance") or []
                det = entry.get("detail") or {}
                lines.append(f"    port_set {ps}" + (f"  vpc {det.get('vpc')}" if det.get("vpc") else ""))
                if not provs:
                    lines.append(f"      (no policy provenance – orphan/stale port_set not matching current policy hashes; ZK vlan={r.get('vlan_uuid') or 'NA'} global={r.get('global_uuid') or 'NA'})")
                    lines.append(f"      hint: this port_set exists in IDF atlas_port_set but no current policy+rule hashes to it – may be from a deleted/updated policy or a flex ALLOW_ANY that hashes per-VPC (check 'show port' port_sets for this VM vs policy scope).")
                # dedupe identical combinations (same policy+refs+body produce same hash across multiple rules)
                seen_keys = set()
                uniq_provs = []
                for _pr in provs:
                    _k = (_pr.get("policy_uuid"), tuple(_pr.get("refs") or []), _pr.get("body"), _pr.get("component_role"))
                    if _k not in seen_keys:
                        seen_keys.add(_k); uniq_provs.append(_pr)
                for prov in uniq_provs:
                    sd = prov.get("scope_detail") or {}
                    scope_label = sd.get("label") or prov.get("scope")
                    flavor = "FLEX" if prov.get("is_flex") else "APP"
                    hash_path = "FLEX: MD5(Salus+unique_uuid+body)" if prov.get("is_flex") else "APP: uuid5(unique_uuid, body)"
                    lines.append(f"      policy: {prov.get('policy_name')} ({prov.get('policy_uuid')})  [{flavor} policy -> {hash_path}]")
                    uniq = prov.get('unique_uuid') or sd.get('unique_uuid') or ""
                    lines.append(f"        scope: {prov.get('scope')} -> {scope_label}  unique_uuid={cell(uniq, True)}  type={prov.get('policy_type')}  mode={prov.get('mode')}  project={prov.get('project_uuid')}")
                    if sd.get("vpc_names"): lines.append(f"        scope VPCs: {sd['vpc_names']}")
                    if sd.get("scope_ref_names"): lines.append(f"        scope category refs: {sd['scope_ref_names']}")
                    lines.append(f"        rule: {prov.get('rule_kind')} {prov.get('rule_uuid')}  is_flex={prov.get('is_flex')} ({flavor} -> {hash_path})  unique_uuid={prov.get('unique_uuid')}")
                    filt = prov.get("filter") or prov.get("kind") or "port_set"
                    lines.append(f"        filter: {filt}  ->  role={prov.get('component_role')}  entity_type={prov.get('entity_type')}  refs={prov.get('refs')}")
                    # EG full detail
                    for eg in prov.get("eg_details") or []:
                        eg_block = _fmt_eg(eg, prov.get("entity_type") or "")
                        if eg_block: lines.append(eg_block)
                    show_hash = bool(getattr(opts, "prompt", False))
                    if show_hash and prov.get("body"):
                        b = prov["body"]
                        if len(b) > 240: b = b[:240] + "…"
                        lines.append(f"        hash body: {b}")
                    if show_hash:
                        # copy-paste hash function (per-provenance)
                        _uniq = prov.get("unique_uuid") or sd.get("unique_uuid") or ""
                        _refs = prov.get("refs") or []
                        _etype = prov.get("entity_type") or ""
                        _proj = prov.get("project_uuid") or ""
                        _is_flex = bool(prov.get("is_flex"))
                        lines.append(f"        hash fn: generate_port_set_id({repr(_etype)}, {repr(_refs)}, {repr(_uniq)}, {repr(_proj)}, is_flex={_is_flex})")
                        lines.append("          verify (copy-paste):")
                        lines.append(f"            refs={repr(_refs)}; uniq={repr(_uniq)}; et={repr(_etype)}; proj={repr(_proj)}; is_flex={_is_flex}")
                        _pat_repr = repr("'[a-z0-9A-Z\\-]+'")
                        if _is_flex:
                            lines.append("            import uuid as U,hashlib,re; SALUS='Salus'; ZERO='00000000-0000-0000-0000-000000000000'")
                            lines.append(f"            body='['+' '.join(sorted(refs))+']'; body=re.sub(r{_pat_repr}, lambda m: 'u'+m.group(0), body)")
                        else:
                            lines.append("            import uuid,re; ZERO='00000000-0000-0000-0000-000000000000'")
                            lines.append(f"            body=str(sorted(refs)); body=re.sub(r{_pat_repr}, lambda m: 'u'+m.group(0), body)")
                        lines.append("            s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(et); body=body+':'+s if et and et not in ('VM','EG') and s else body")
                        lines.append("            body=body+':project:'+proj if proj and proj!=ZERO else body")
                        if _is_flex:
                            lines.append("            print(str(U.UUID(bytes=hashlib.md5((SALUS+uniq+body).encode()).digest())))  # -> port_set")
                        else:
                            lines.append("            print(str(uuid.uuid5(uuid.UUID(uniq), body)))  # -> port_set")



        else:
            if r.get("port_sets"):
                lines.append(f"  combinations: (port is member but no provenance – check ZK scope UUIDs)")
        if getattr(opts, "prompt", False):
            # Full hash function for copy-paste (matches ovnql/verify_portsets.py & neo4j_db_insert.py)
            lines.append("  --- hash function (copy-paste to verify) ---")
            lines.append("  import uuid as uuid_lib, hashlib, re")
            lines.append("  ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
            lines.append("  def generate_port_set_id(entity_type, refs, unique_uuid, project_uuid=None, is_flex=False):")
            lines.append("      import uuid as uuid_lib, hashlib, re")
            lines.append("      ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
            lines.append("      refs=list(refs or [])")
            lines.append("      if not unique_uuid: return '', ''")
            lines.append("      if is_flex:")
            lines.append("          body='['+' '.join(sorted(refs))+']'")
            lines.append("          body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m: 'u'+m.group(0), body)")
            lines.append("          s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type)")
            lines.append("          if entity_type and entity_type not in ('VM','EG') and s: body=body+':'+s")
            lines.append("          if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
            lines.append("          d=hashlib.md5((SALUS+unique_uuid+body).encode()).digest()")
            lines.append("          return str(uuid_lib.UUID(bytes=d)), body")
            lines.append("      body=str(sorted(list(refs)))")
            lines.append("      body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m: 'u'+m.group(0), body)")
            lines.append("      s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type)")
            lines.append("      if entity_type and entity_type not in ('VM','EG') and s: body=body+':'+s")
            lines.append("      if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
            lines.append("      return str(uuid_lib.uuid5(uuid_lib.UUID(str(unique_uuid)), body)), body")
            lines.append("  # example: generate_port_set_id(etype, refs, uniq, proj, is_flex)")
            lines.append("")
        return "\n".join(lines)
    cols = ["port","verdict","reason","vm","chassis","tunnel_ip","domain","cluster","host","host_ip","cvm_ip","bmc_ip","port_sets","expected","missing","extra","dhcp_ips","vnic","where_member","vlan_uuid","global_uuid","vm_detail"]
    return {"names": cols, "rows": [row], "text": _text, "record": False, "empty": "no port", "warnings": getattr(engine,"warnings",[])}

def run(words, opts, engine):
    """Run one command. Returns a dict with names, rows, sql, warnings, record, empty."""
    # `show flows` is OVN logical flows (SB) – hint to use show policies/ag/eg/sg for Flow IDF
    if len(words) >= 2 and words[0] == "show" and words[1] == "flows":
        raise OvnqlError(
            "`show flows` is OVN logical flows (SB Logical_Flow) – use pure `show policies`, "
            "`show ag`, `show eg`, `show sg` for Flow Security Policies (IDF); "
            "e.g. `show policies | grep test`, `show policy get <uuid|name>`."
        )
    # `flow` top-level removed – route `show <flow-entity> ...` via flow handler
    # Bare `show <entity>` lists; `show <entity> get <id>` shows details (no `list` keyword).
    if _is_show_flow(words):
        return _run_flow(words, opts, engine)
    if _is_verify_port_set(words):
        return _run_verify_port_set(words, opts, engine)
    if _is_show_portset_align(words):
        return _run_show_portset_align(words, opts, engine)
    if _is_show_port_align(words):
        return _run_show_port_align(words, opts, engine)
    if _is_show_port_set(words):
        return _run_show_port_set(words, opts, engine)
    if _is_show_host(words):
        return _run_show_host(words, opts, engine)
    if _is_show_sar(words):
        return _run_show_sar(words, opts, engine)
    path, leaf, rest = forest.resolve(words)
    # normalize sugar: -24h -> --window 24h, bare fail/discovered -> --fail/--discovered
    try:
        from .pyengine import _normalize_window_tokens as _nwt
        rest = _nwt(rest)
    except Exception:
        pass
    if engine.is_ic:
        if not leaf.ic:
            raise OvnqlError(
                f"`{' '.join(path)}` is for standard OVN NB/SB, not OVN-IC databases. "
                "Try: show sw, show az, show gateways, show ports, show port, show routes, show tunnels, show address-sets, show config, show sync, show drift, show find, show label, show all, show tables, show schema, or sql."
            )
        fn = leaf.load() if leaf.ic == "same" else leaf.load(leaf.ic)
    else:
        fn = leaf.load()
    args = leaf_parser(path, leaf, fn).parse_args(rest)
    missing = [s for s in leaf.needs if not engine.active("ovn_" + s)]
    if missing and not engine.is_ic and leaf.sb and engine.mode == "sb":
        fn = leaf.load(leaf.sb)
    elif missing:
        raise OvnqlError(f"`{' '.join(path)}` needs the {missing[0].upper()} database, which --mode {engine.mode} does not read. Use --mode both" + ("" if len(leaf.needs) > 1 else f" or {missing[0]}"))
    ctx = Context(engine, opts)
    # pure-Python path handles all show/verify/trace/show path/sql
    try:
        from . import pyengine
        _pure = pyengine.run_pure(path, args, opts, engine)
        if _pure is not None:
            return _pure
    except Exception:
        pass
    q = fn(ctx, args)
    if isinstance(q, dict) and "rows" in q and "names" in q:
        return q
    sql, params = q.sql, q.params
    if opts.match or opts.sort or (opts.limit is not None):
        sql = f"SELECT * FROM ({sql})"
        if opts.match:
            sql += f" WHERE ({opts.match})"
        if opts.sort:
            col, _, way = opts.sort.partition(":")
            sql += f" ORDER BY {ident(col)}" + (" DESC" if way == "desc" else "")
        if opts.limit is not None:
            sql += f" LIMIT {opts.limit}"
        if opts.match:  # user text: hold it to the same rules as `sql`
            engine._check(inline(sql, params) if params else sql)
    if opts.show_sql:
        return {"sql_only": inline(sql, params)}
    names, rows = engine.query(sql, params, q.flows, user=ctx.user_sql)
    # IDF enrichment – only for eligible commands, lazy, per-request
    # Preserve engine warnings reset semantics: append after query
    pre_warnings = list(engine.warnings)
    try:
        _enrich_idf(path, rows, names, opts, engine)
    except Exception:
        pass
    # if IDF added a warning, keep it after any pre-existing
    if engine.warnings != pre_warnings:
        pass
    if engine.mode == "both" and not engine.is_ic and not ctx.user_sql and not opts.no_regs and regs.attach(engine, rows, opts.regs) and any("registers" in r for r in rows):
        names = [*names, "registers"]
        for r in rows:
            r.setdefault("registers", [])
    if q.record and not rows:
        raise OvnqlError(f"nothing found for {' '.join(rest)!r}")
    if opts.fields:
        want = [f.strip() for f in opts.fields.split(",")]
        bad = [f for f in want if f not in names]
        if bad:
            raise OvnqlError(f"no column {', '.join(bad)}. Columns: {', '.join(names)}")
        shown = want
    elif (opts.format or "table") == "table" and q.columns and not q.record and not opts.wide:
        shown = [c for c in q.columns if c in names]
        # IDF human columns: always show vm next to port if we have it
        if "port" in shown and "vm" in names and "vm" not in shown and any(r.get("vm") for r in rows):
            shown.insert(shown.index("port") + 1, "vm")
        if "port" in shown and "hostname" in names and "hostname" not in shown and any(r["hostname"] for r in rows):
            shown.insert(shown.index("port") + 1, "hostname")
        if "port" in shown and "src_port" in names and any(r["src_port"] not in (None, [], ["any"]) for r in rows):
            shown.insert(shown.index("port"), "src_port")  # never hide a source-port condition
        if "external_ids" in names and "external_ids" not in shown and any(r["external_ids"] for r in rows):
            shown.append("external_ids")  # the tags people put on objects
        # show DHCP IPs if distinct from plain_ips
        if "dhcp_ips" in names and "dhcp_ips" not in shown and any(r.get("dhcp_ips") for r in rows):
            # merge into plain_ips already, but also show if useful
            pass
        if "vm_categories" in names and "vm_categories" not in shown and any(r.get("vm_categories") for r in rows):
            shown.append("vm_categories")
        if "subnet_categories" in names and "subnet_categories" not in shown and any(r.get("subnet_categories") for r in rows):
            shown.append("subnet_categories")
        if "vpc" in names and "vpc" not in shown and any(r.get("vpc") for r in rows):
            if "subnet" in shown:
                shown.insert(shown.index("subnet")+1, "vpc")
            else:
                shown.append("vpc")
        if "vpc_categories" in names and "vpc_categories" not in shown and any(r.get("vpc_categories") for r in rows):
            shown.append("vpc_categories")
        # SFC: show VM next to inport/outport by default
        if "inport" in shown and "inport_vm" in names and "inport_vm" not in shown and any(r.get("inport_vm") for r in rows):
            shown.insert(shown.index("inport") + 1, "inport_vm")
        if "outport" in shown and "outport_vm" in names and "outport_vm" not in shown and any(r.get("outport_vm") for r in rows):
            shown.insert(shown.index("outport") + 1, "outport_vm")
        if "network_function" in shown and "network_function_human" in names and "network_function_human" not in shown and any(r.get("network_function_human") for r in rows):
            shown.insert(shown.index("network_function") + 1, "network_function_human")
        if "vpc" in names and "vpc" not in shown and any(r.get("vpc") for r in rows):
            # ensure VPC human name is shown (e.g. for show vpc / show dhcp)
            if "subnet" in shown:
                # for dhcp, vpc column was already inserted above; for vpc table ensure it's in shown
                pass
            elif "vpc" not in shown:
                shown.append("vpc")
        if "vpc_uuid" in names and "vpc_uuid" not in shown and any(r.get("vpc_uuid") for r in rows):
            if "vpc" in shown:
                shown.insert(shown.index("vpc")+1, "vpc_uuid")
            else:
                shown.append("vpc_uuid")
        if opts.raw:
            shown += [c for c in ("match", "raw_match") if c in names]
    else:
        shown = [n for n in names if not (n == "registers" and (opts.format or "table") == "table")]
        # for record mode or wide, ensure vm/human columns visible
        if "vm" in names and "vm" not in shown:
            # insert after port if present
            if "port" in shown:
                shown.insert(shown.index("port")+1, "vm")
            else:
                shown.append("vm")
    return {"names": shown, "rows": rows, "sql": inline(sql, params), "warnings": engine.warnings, "mode": engine.mode, "inline_regs": q.inline_regs, "record": q.record and not opts.fields, "empty": q.empty,
            "text": q.text if not (opts.fields or opts.wide or opts.raw) else None}


def usage(words=(), ic=False):
    if words:
        w = [x for x in words if not x.startswith("-")]
        if len(w) >= 3 and w[0] == "show" and w[1] in ("port_set", "port-set", "portset", "port-sets", "port_sets") and w[2] in ("align", "line", "lines", "classify"):
            from .handlers.portset_align import align as _afn
            from .forest import Leaf as _Leaf
            _aleaf = _Leaf("portset_align:align", "align/classify port_sets into lines/groups")
            return leaf_parser(w[:3], _aleaf, _afn).format_help() + "\nShared flags: run `ovnql --help`."
        if len(w) >= 3 and w[0] == "show" and w[1] in ("port", "ports", "nic", "nics") and w[2] in ("align", "line", "lines", "classify"):
            from .handlers.port_align import align as _afn
            from .forest import Leaf as _Leaf
            _aleaf = _Leaf("port_align:align", "align/classify NICs into lines/groups")
            return leaf_parser(w[:3], _aleaf, _afn).format_help() + "\nShared flags: run `ovnql --help`."
        path, leaf, _ = forest.resolve([w for w in words if not w.startswith("-")])
        fn = leaf.load(leaf.ic) if ic and leaf.ic and leaf.ic != "same" else leaf.load()
        return leaf_parser(path, leaf, fn).format_help() + "\nShared flags: run `ovnql --help`."
    out = [f"ovnql {__version__}: read-only SQL and show commands over live OVN or dump files", "",
           "usage: ovnql [flags]                 interactive shell", "       ovnql show <noun> [flags]", "       ovnql verify acl <from> <to> [flags]", "       ovnql verify port_set <port|uuid>  verify port is member of expected port-sets and show combination (policy/rule/component) that generated each", "       ovnql trace <from> <to> [flags]", "       ovnql sql \"SELECT ...\" [flags]",
           "       ovnql mcp                     MCP server on stdio", "       ovnql snapshot FILE           save NB+SB for offline use", "       ovnql handlers                print the handler forest", ""]
    items = [(p, l) for p, l in forest.leaves() if (l.ic if ic else p not in (("show", "az"), ("show", "gateways")))]
    out += [f"  {' '.join(p):24} {l.help}" for p, l in items]
    return "\n".join(out) + "\n\n" + shared().format_help().split("\n\n", 1)[1]


def execute(words, opts, engine, out=print):
    r = run(words, opts, engine)
    if "sql_only" in r:
        out(r["sql_only"])
        return
    fmt = opts.format or "table"
    if fmt == "table" and r["rows"] and r.get("text"):
        text = r["text"](r["rows"], opts.full)
    else:
        text = r["empty"] if fmt == "table" and not r["rows"] and r["empty"] else render(fmt, r["names"], r["rows"], r["record"], opts.full)
    if fmt == "table" and r["rows"] and not opts.fields and not r.get("inline_regs"):
        text += register_notes(r["rows"], opts.full)
    if text:
        # pager: only when caller is real terminal output (out is print), not when collecting into buffer for pipes
        if out is print:
            # JSON/CSV should not auto-page; only table text benefits – but honour explicit --pager even for JSON
            is_json = fmt in ("json", "ndjson", "csv")
            try:
                from .pager import should_page, page as _page_fn, get_pager
                pager_opt = getattr(opts, "pager", None)
                no_pager = getattr(opts, "no_pager", False)
                force = bool(pager_opt) and not no_pager
                auto = should_page(text, opts) if not is_json else force
                if force or auto:
                    cmd = get_pager(None)
                    if _page_fn(text, cmd):
                        # paged – warnings still to stderr
                        for w in r.get("warnings") or []:
                            print("note: " + w, file=sys.stderr)
                        return
            except Exception:
                pass
        out(text)
    for w in r.get("warnings") or []:
        print("note: " + w, file=sys.stderr)


def fail(e, fmt):
    print(to_json({"error": str(e)}, None) if fmt in ("json", "ndjson") else f"error: {e}", file=sys.stderr)
    return 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # one-shot pipe support:  ovnql "show ports | grep foo | tee /tmp/out.text"
    # (shell pipe `|` inside a single ovnql argument or spread across argv)
    _pipe_stages = None
    if argv:
        _raw_for_pipe = None
        if len(argv) == 1 and "|" in argv[0]:
            _raw_for_pipe = argv[0]
        elif "|" in argv or any("|" in a for a in argv):
            _raw_for_pipe = " ".join(argv)
        if _raw_for_pipe and "|" in _raw_for_pipe:
            try:
                from .pipes import _split_pipes as _pipe_split
                _cand = _pipe_split(_raw_for_pipe)
                if len(_cand) > 1:
                    _pipe_stages = _cand
                    # re-parse only the first stage for opts/words; rest are pipe filters
                    argv = split(_cand[0])
            except Exception:
                _pipe_stages = None
    # single quoted command like ovnql "flow policies list" -> split it (pipe case already handled)
    if len(argv) == 1 and " " in argv[0] and "|" not in argv[0]:
        argv = split(argv[0])
    # also handle `ovnql --demo "show host hv1"` style where one arg contains spaces after flags
    # Only split if the arg looks like an ovnql command, not a SQL query string
    _cmd_prefixes = ("show ", "verify ", "trace ", "sql ", "discovered", "observed", "flow", "handlers")
    for _i, _a in enumerate(list(argv)):
        if " " in _a and not _a.startswith("-") and "|" not in _a and _a.lstrip().startswith(_cmd_prefixes):
            argv = argv[:_i] + split(_a) + argv[_i+1:]
            break
    opts = argparse.Namespace(format="json" if "--json" in argv else None)
    try:
        opts, words = shared().parse_known_args(argv)
        if words[:1] == ["--version"]:
            print(__version__)
            return 0
        if words[:1] == ["help"]:
            opts.help, words = True, words[1:]
        if opts.help:
            print(usage(words))
            return 0
        if words[:1] == ["handlers"]:
            print("\n".join(forest.tree()))
            return 0
        if words[:1] == ["man"]:
            from .man import run_man
            return run_man(words, opts)
        # `show <flow-entity>` bare lists; `show <entity> get <id>` details – handled in run()
        # align must be checked before generic port_set to keep help/typo guard correct
        if words and words[0] not in ("snapshot", "mcp", "man") and not _is_show_flow(words) and not _is_verify_port_set(words) and not _is_show_portset_align(words) and not _is_show_port_align(words) and not _is_show_port_set(words):
            # also consider: show port align should not hit forest typo guard
            forest.resolve(words)  # reject typos before connecting
        engine = make_engine(opts)
        try:
            if not words:
                from .shell import Shell
                return Shell(engine, opts).loop()
            if words[0] == "mcp":
                from .mcp import serve
                return serve(engine)
            if words[0] == "snapshot":
                if len(words) != 2:
                    raise OvnqlError("usage: ovnql snapshot FILE.json.gz")
                data = {k: take_snapshot(engine.db["ovn_" + k]) for k in ("nb", "sb")}
                # optionally embed IDF when --with-idf (opt-in; snapshots otherwise stay NB/SB-only)
                if getattr(opts, "with_idf", False):
                    try:
                        from .idf import IdfSource
                        live_idx = IdfSource().load()
                        if live_idx and live_idx.get("_raw"):
                            data["idf"] = {"version": 1, "entities": live_idx["_raw"]}
                        elif live_idx:
                            entities = {}
                            key_map = {"virtual_network":"virtual_network_by_uuid","virtual_nic":"virtual_nic_by_uuid","vm":"vm_by_uuid","atlas_port":"atlas_port_by_uuid","category":"category_by_uuid"}
                            for k, by_key in key_map.items():
                                if live_idx.get(by_key):
                                    entities[k]=list(live_idx[by_key].values())
                            if live_idx.get("abac_by_kind_id") is not None:
                                # preserve abac raw if we have it via _raw
                                pass
                            if entities:
                                data["idf"] = {"version": 1, "entities": entities}
                    except Exception:
                        pass
                with gzip.open(words[1], "wt") as f:
                    json.dump(data, f, separators=(",", ":"))
                extra = " + IDF" if "idf" in data else ""
                print(f"saved {sum(len(r) for d in data.values() if isinstance(d, dict) and 'rows' in d for r in d['rows'].values())} rows{extra} to {words[1]}")
                return 0
            if _pipe_stages and len(_pipe_stages) > 1:
                from .pipes import _apply_pipe as _pipe_apply, _is_xargs_stage, _parse_xargs, _should_skip_header
                buf: list[str] = []
                execute(words, opts, engine, out=buf.append)
                out = "\n".join(buf)
                for st in _pipe_stages[1:]:
                    if _is_xargs_stage(st):
                        placeholder, cmd_template = _parse_xargs(st)
                        lines = out.splitlines() if out else []
                        # skip header if present (uuid/name table)
                        if lines and _should_skip_header(lines):
                            lines = lines[1:]
                        # drop empty
                        items = [ln.strip() for ln in lines if ln.strip()]
                        if not items:
                            out = ""
                            continue
                        collected: list[str] = []
                        for item in items:
                            # for placeholder mode, item may be full line; if table with uuid+name, take first token (uuid) when placeholder and line has spaces?
                            # keep raw item for now; caller can grep to isolate column first if needed
                            # But for flow list -> xargs convenience: if line looks like "uuid  name", use first whitespace token as uuid
                            rep_item = item
                            # If placeholder and line contains uuid-like token, keep full line? The cmd_template may expect uuid only; we leave full item – user can pre-filter with grep/include
                            if placeholder:
                                cmd_words = [tok.replace(placeholder, rep_item) for tok in cmd_template]
                                # if placeholder not in any token, fallback to append
                                if all(placeholder not in tok for tok in cmd_template):
                                    cmd_words = cmd_template + [rep_item]
                            else:
                                # no placeholder: append item as extra arg(s); split item into words? Keep as single token for uuid/name
                                # If item is "uuid name", append just uuid (first token) to mimic xargs word splitting? Keep simple: append first token
                                first_tok = item.split()[0] if item.split() else item
                                cmd_words = cmd_template + [first_tok]
                            xbuf: list[str] = []
                            try:
                                # xargs sub-command may itself need its own opts/words parsing; reuse same opts (format etc.)
                                # We need to run through execute with same opts (allow per-command overrides? keep outer opts)
                                execute(cmd_words, opts, engine, out=xbuf.append)
                            except Exception as e:
                                # record error as line in output rather than aborting whole xargs
                                xbuf.append(f"error: {e}")
                            if xbuf:
                                collected.append("\n".join(xbuf))
                        out = "\n\n".join(collected)
                    else:
                        out = _pipe_apply(out, st)
                        if out == "__ovnql_paged__":
                            for w in getattr(engine, "warnings", []) or []:
                                print("note: " + w, file=sys.stderr)
                            return 0
                if out and out != "__ovnql_paged__":
                    # honour explicit --pager / auto-pager even after pipe filters (unless already paged)
                    try:
                        from .pager import should_page as _sp, page as _pg, get_pager as _gp
                        pager_opt = getattr(opts, "pager", None)
                        no_pager = getattr(opts, "no_pager", False)
                        if pager_opt or (not no_pager and _sp(out, opts)):
                            cmd = _gp(None)
                            if _pg(out, cmd):
                                for w in getattr(engine, "warnings", []) or []:
                                    print("note: " + w, file=sys.stderr)
                                return 0
                    except Exception:
                        pass
                    print(out)
                for w in getattr(engine, "warnings", []) or []:
                    print("note: " + w, file=sys.stderr)
                return 0
            execute(words, opts, engine)
            return 0
        finally:
            for db in engine.db.values():
                if db is not None:
                    db.close()
    except (OvnqlError, OvsdbError) as e:
        return fail(e, opts.format)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        return 0
    except KeyboardInterrupt:
        return 130


def split(line):
    try:
        return shlex.split(line)
    except ValueError as e:
        raise OvnqlError(str(e)) from e
