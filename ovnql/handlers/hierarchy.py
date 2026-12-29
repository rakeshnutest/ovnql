"""verify hierarchy/host — experimental: PC → policy → router(lrp) → switch(lsp) → host(SB) → VM → port + tree with counts
Host from SB only (Chassis + Port_Binding.chassis). IDF only for policy enrichment/VM name.
"""
from __future__ import annotations
import gzip, json, os, re, textwrap
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter, defaultdict
from . import arg, handler, rows_query

def _parse_uuid(v):
    if isinstance(v, list) and len(v)==2 and v[0]=='uuid': return v[1]
    if isinstance(v, dict) and '_uuid' in v: return v['_uuid'][1] if isinstance(v['_uuid'], list) else str(v['_uuid'])
    if isinstance(v, str): return v
    return None
def _parse_uuid_set(v):
    if not v: return []
    if isinstance(v, list) and len(v)==2 and v[0]=='set': elems=v[1]
    elif isinstance(v, list) and len(v)==2 and v[0]=='uuid': return [v[1]]
    elif isinstance(v, list): elems=v
    else: return []
    out=[]
    for e in elems:
        if isinstance(e, list) and len(e)==2 and e[0]=='uuid': out.append(e[1])
        elif isinstance(e, dict) and '_uuid' in e: out.append(e['_uuid'][1] if isinstance(e['_uuid'], list) else str(e['_uuid']))
        elif isinstance(e, str): out.append(e)
    return out
def _map_get(m):
    if not m or not isinstance(m, list) or m[0]!='map': return {}
    return {k: v for k, v in m[1]}

def _build_tree(pc_vip, pc_ip, nb, sb, idf, pg_map, pg_acls, acl_by_uuid):
    # Chassis
    chassis_by_uuid={}
    chassis_by_name={}
    for ch in (sb.get('Chassis') or []):
        uid=_parse_uuid(ch.get('_uuid')); name=ch.get('name') or uid; hostname=ch.get('hostname') or name
        rec={'name':name,'hostname':hostname,'chassis_uuid':uid,'tunnel_ip':None}
        if uid: chassis_by_uuid[uid]=rec
        if name: chassis_by_name[name]=rec
    for ec in (sb.get('Encap') or []):
        cname=ec.get('chassis_name'); ip=ec.get('ip')
        if cname and ip and cname in chassis_by_name: chassis_by_name[cname]['tunnel_ip']=ip
    port_to_host={}
    for pb in (sb.get('Port_Binding') or []):
        lp=pb.get('logical_port') or ''
        cid=_parse_uuid(pb.get('chassis'))
        if lp and cid and cid in chassis_by_uuid: port_to_host[lp]=chassis_by_uuid[cid]['name']
    # LSP/LS/LR indexing
    lsp_by_name={}
    lsp_uuid_to_name={}
    lsp_name_to_uuid={}
    for lsp in (nb.get('Logical_Switch_Port') or []):
        name=lsp.get('name'); uid=_parse_uuid(lsp.get('_uuid'))
        if name:
            lsp_by_name[name]=lsp
            if uid: lsp_name_to_uuid[name]=uid
        if uid and name: lsp_uuid_to_name[uid]=name
    ls_by_name={ls.get('name'):ls for ls in (nb.get('Logical_Switch') or []) if ls.get('name')}
    ls_ports={}
    lsp_uuid_to_ls={}
    for ls in (nb.get('Logical_Switch') or []):
        name=ls.get('name')
        if name:
            puuids=set(_parse_uuid_set(ls.get('ports')))
            ls_ports[name]=puuids
            for pu in puuids: lsp_uuid_to_ls[pu]=name
    lr_by_uuid={_parse_uuid(lr.get('_uuid')):lr for lr in (nb.get('Logical_Router') or []) if _parse_uuid(lr.get('_uuid'))}
    lr_by_name={lr.get('name'):lr for lr in (nb.get('Logical_Router') or []) if lr.get('name')}
    lrp_by_uuid={_parse_uuid(p.get('_uuid')):p for p in (nb.get('Logical_Router_Port') or []) if _parse_uuid(p.get('_uuid'))}
    lrp_uuid_to_lr={}
    for lr in (nb.get('Logical_Router') or []):
        uid=_parse_uuid(lr.get('_uuid'))
        for pu in _parse_uuid_set(lr.get('ports')): lrp_uuid_to_lr[pu]=uid
    # LSP router-port -> LRP name
    lsp_by_router_port={}
    for lsp in (nb.get('Logical_Switch_Port') or []):
        rp=_map_get(lsp.get('options')).get('router-port')
        if rp: lsp_by_router_port[rp]=lsp.get('name')
    lr_uuid_to_switches=defaultdict(set)
    lr_to_switches=defaultdict(set)
    for lrp_uuid, lr_uuid in lrp_uuid_to_lr.items():
        lrp=lrp_by_uuid.get(lrp_uuid)
        if not lrp: continue
        lrp_name=lrp.get('name')
        if not lrp_name: continue
        lsp_name=lsp_by_router_port.get(lrp_name)
        if not lsp_name: continue
        lsp_uuid=lsp_name_to_uuid.get(lsp_name)
        if lsp_uuid and lsp_uuid in lsp_uuid_to_ls:
            sw=lsp_uuid_to_ls[lsp_uuid]
            lr_uuid_to_switches[lr_uuid].add(sw)
            lr_name=lr_by_uuid.get(lr_uuid,{}).get('name') or lr_uuid
            lr_to_switches[lr_name].add(sw)
    switch_to_lrs=defaultdict(set)
    for lr_name, sws in lr_to_switches.items():
        for sw in sws: switch_to_lrs[sw].add(lr_name)
    # Port -> PGs
    port_to_pgs=defaultdict(set)
    for pg_name, pg in pg_map.items():
        for pu in _parse_uuid_set(pg.get('ports')):
            lsp_name=lsp_uuid_to_name.get(pu)
            if lsp_name: port_to_pgs[lsp_name].add(pg_name)
    # PG -> policies (IDF provenance)
    pg_to_policies=defaultdict(set)
    try:
        from ..verify_portsets import collect_all_port_sets
        prov_map=(collect_all_port_sets(idf).get('provenance_map') or {}) if idf else {}
        for raw_pg, provs in prov_map.items():
            pg_name="port_group_"+raw_pg.replace("-","_")
            for key in (raw_pg, pg_name):
                for pr in provs: pg_to_policies[key].add((pr.get('policy_uuid') or '', pr.get('policy_name') or ''))
    except: pass
    # Switch -> hosts via SB binding
    switch_to_hosts=defaultdict(set)
    for sw, puuids in ls_ports.items():
        for pu in puuids:
            lsp_name=lsp_uuid_to_name.get(pu)
            if not lsp_name: continue
            h=port_to_host.get(lsp_name)
            if h: switch_to_hosts[sw].add(h)
            for child in [lsp.get('name') for lsp in (nb.get('Logical_Switch_Port') or []) if lsp.get('parent_name')==lsp_name]:
                h2=port_to_host.get(child)
                if h2: switch_to_hosts[sw].add(h2)
    # Build leaf rows: PC -> router -> switch -> host -> VM -> port -> PG
    rows=[]
    all_switches=sorted(set(ls_by_name.keys()) | set(switch_to_hosts.keys()))
    for sw in all_switches:
        lrs=list(switch_to_lrs.get(sw) or [])
        if not lrs:
            for lr_uuid, sws in lr_uuid_to_switches.items():
                if sw in sws:
                    n=lr_by_uuid.get(lr_uuid,{}).get('name')
                    if n and n not in lrs: lrs.append(n)
        if not lrs: lrs=[None]
        for lr_name in lrs:
            lr=lr_by_name.get(lr_name) if lr_name else None
            lrp_names=[]
            if lr:
                for pu in _parse_uuid_set(lr.get('ports')):
                    lrp=lrp_by_uuid.get(pu)
                    if lrp and lrp.get('name'): lrp_names.append(lrp.get('name'))
            lrp_disp=", ".join(n for n in lrp_names[:2])
            hosts_here=switch_to_hosts.get(sw) or {None}
            for host_name in sorted(list(hosts_here), key=lambda x: str(x)):
                host_rec=chassis_by_name.get(host_name, {}) if host_name else {}
                hostname=host_rec.get('hostname') or (host_name or '-')
                tunnel_ip=host_rec.get('tunnel_ip') or '-'
                chassis_id=host_name or '-'
                ports_on_switch=[]
                for pu in (ls_ports.get(sw) or []):
                    lsp_name=lsp_uuid_to_name.get(pu)
                    if not lsp_name: continue
                    h_for_port=port_to_host.get(lsp_name)
                    if host_name is None:
                        if not h_for_port: ports_on_switch.append(lsp_name)
                    else:
                        if h_for_port==host_name: ports_on_switch.append(lsp_name)
                        else:
                            for child in [lsp.get('name') for lsp in (nb.get('Logical_Switch_Port') or []) if lsp.get('parent_name')==lsp_name and port_to_host.get(lsp.get('name'))==host_name]:
                                ports_on_switch.append(child)
                if not ports_on_switch:
                    if host_name is None: ports_on_switch=[f'(no-bound)']
                    else:
                        rows.append({'pc':pc_vip,'pc_ip':pc_ip,'policy':'','policy_uuid':'','router':lr_name or '(no-router)','router_uuid':_parse_uuid(lr.get('_uuid')) if lr else '','lrp':lrp_disp,'switch':sw,'host':hostname,'chassis':chassis_id,'tunnel_ip':tunnel_ip,'vm':'','port':'','pg':'','acls_on_pg':0,'peer':''})
                        continue
                for port_name in sorted(ports_on_switch):
                    pgs=list(port_to_pgs.get(port_name) or [])
                    if not pgs:
                        parent=lsp_by_name.get(port_name,{}).get('parent_name')
                        if isinstance(parent,str) and parent: pgs=list(port_to_pgs.get(parent) or [])
                    if not pgs: pgs=['(no-pg)']
                    for pg_name in pgs:
                        acl_cnt=len(pg_acls.get(pg_name) or []) if pg_name!='(no-pg)' else 0
                        policies=list(pg_to_policies.get(pg_name) or [])
                        pol_disp=", ".join([p[1] or p[0][:8] for p in policies[:1]]) if policies else ''
                        pol_uuid=", ".join([p[0][:8] for p in policies[:1]]) if policies else ''
                        peer=''
                        if pg_name!='(no-pg)' and acl_cnt:
                            for aid in (pg_acls.get(pg_name) or [])[:1]:
                                ac=acl_by_uuid.get(aid) or {}
                                toks=re.findall(r'\$[A-Za-z0-9_]+', ac.get('match') or '')
                                if toks: peer=toks[0].lstrip('$')
                        vm_name=''
                        try:
                            from ..idf import vm_name_for_port
                            vm_name=vm_name_for_port(port_name, idf) or ''
                        except: pass
                        if not vm_name:
                            vm_name=_map_get(lsp_by_name.get(port_name,{}).get('external_ids')).get('neutron:port_name') or port_name
                        rows.append({'pc':pc_vip,'pc_ip':pc_ip,'policy':pol_disp,'policy_uuid':pol_uuid,'router':lr_name or '(no-router)','router_uuid':_parse_uuid(lr.get('_uuid')) if lr else '','lrp':lrp_disp,'switch':sw,'host':hostname,'chassis':chassis_id,'tunnel_ip':tunnel_ip,'vm':vm_name if isinstance(vm_name,str) else str(vm_name)[:48],'port':port_name,'pg':pg_name,'acls_on_pg':acl_cnt,'peer':peer})
    return rows, chassis_by_name, lr_to_switches, lr_by_name, lrp_by_uuid, switch_to_hosts

@handler(arg('--log-dir', dest='log_dir', metavar='DIR', help='log dir'), arg('--tree', dest='tree', action='store_true', help='also print PC→policy→router→switch→host→VM→port tree with counts'))
def hierarchy(ctx,a):
    snap={}
    try: snap=json.loads(gzip.open('/tmp/live.snap','rt').read())
    except: pass
    nb=snap.get('nb',{}).get('rows',{}) if isinstance(snap.get('nb'), dict) else snap.get('nb',{})
    sb=snap.get('sb',{}).get('rows',{}) if isinstance(snap.get('sb'), dict) else {}
    idf={}
    try:
        from ..idf import IdfSource
        from ..cli import _snapshot_idf_data
        snap_idf=_snapshot_idf_data(ctx.opts, ctx.engine) if hasattr(ctx,'opts') and ctx.opts else None
        idf=IdfSource(snapshot_data=snap_idf).load() if snap_idf else IdfSource().load()
    except: idf={}
    # PG/ACL index
    pg_map={}
    pg_acls={}
    for pg in (nb.get('Port_Group') or []):
        name=pg.get('name')
        if name: pg_map[name]=pg
        raw=pg.get('acls'); acls=[]
        if isinstance(raw, list) and len(raw)==2 and raw[0]=='set':
            for it in raw[1]:
                if isinstance(it, list) and it[0]=='uuid': acls.append(it[1])
        elif isinstance(raw, list) and len(raw)==2 and raw[0]=='uuid': acls=[raw[1]]
        if name: pg_acls[name]=acls
    acl_by_uuid={_parse_uuid(ac.get('_uuid')):ac for ac in (nb.get('ACL') or []) if _parse_uuid(ac.get('_uuid'))}
    pc_vip=os.environ.get('OVNQL_PC_VIP','10.35.138.217')
    pc_ip=os.environ.get('OVNQL_PC_IP','10.35.138.216')
    rows, chassis_by_name, lr_to_switches, lr_by_name, lrp_by_uuid, switch_to_hosts = _build_tree(pc_vip, pc_ip, nb, sb, idf, pg_map, pg_acls, acl_by_uuid)
    # Build human tree text with counts at each level
    tree_lines=[]
    try:
        n_policies=len(set(r['policy'] for r in rows if r['policy']))
        n_routers=len([k for k in lr_to_switches.keys() if k and k!='(no-router)'])
        n_switches=len(set(r['switch'] for r in rows if r['switch']))
        n_hosts=len(chassis_by_name)
        n_vms=len(set(r['vm'] for r in rows if r['vm'] and not r['vm'].startswith('port_')))
        n_ports=len(set(r['port'] for r in rows if r['port'] and not r['port'].startswith('(no-')))
        n_pgs=len(set(r['pg'] for r in rows if r['pg']!='(no-pg)'))
        n_acls=len(set(aid for ids in pg_acls.values() for aid in ids))  # distinct ACLs
        n_pbr=sum(len(_parse_uuid_set(lr_by_name.get(k,{}).get('policies'))) for k in lr_to_switches.keys() if k in lr_by_name)
        tree_lines.append(f"PC {pc_vip} ({pc_ip})  policies {n_policies}  routers {n_routers}  switches {n_switches}  hosts {n_hosts}  VMs {n_vms}  ports {n_ports}  PGs {n_pgs}  ACLs {n_acls}  PBR {n_pbr}")
        tree_lines.append("  counting: ACL=distinct per level (switch/VM/port) — no double-count; PBR at router/switch")
        tree_lines.append(f"└─ PC {pc_vip}")
        # PC -> policy grouping
        by_policy=defaultdict(list)
        for r in rows:
            by_policy[r['policy'] or '(no-policy)'].append(r)
        for pi,(pol, prs) in enumerate(sorted(by_policy.items())):
            is_last_pol = pi==len(by_policy)-1
            pol_prefix = "   " if is_last_pol else "│  "
            pol_uuid = prs[0]['policy_uuid'] if prs[0]['policy_uuid'] else ''
            # policy ACLs = distinct ACLs of all its PGs (sum at higher level = union)
            pol_acls=len(set(aid for x in prs for aid in (pg_acls.get(x['pg']) or [])))
            pol_pbr=len(set(_parse_uuid_set(lr_by_name.get(x['router'],{}).get('policies'))) for x in prs if x['router'] in lr_by_name)
            tree_lines.append(f"   {'└─' if is_last_pol else '├─'} policy {pol} {pol_uuid}  rules {len(prs)} PGs {len(set(x['pg'] for x in prs))} ACLs {pol_acls}  ← sum of routers/switches below (distinct)")
            by_router=defaultdict(list)
            for r in prs: by_router[r['router']].append(r)
            for ri,(rname, rrs) in enumerate(sorted(by_router.items())):
                is_last_r = ri==len(by_router)-1
                r_lrp = rrs[0]['lrp'] or ''
                r_prefix = pol_prefix + ("   " if is_last_r else "│  ")
                router_acls=len(set(aid for x in rrs for aid in (pg_acls.get(x['pg']) or [])))
                router_pbr=len(_parse_uuid_set(lr_by_name.get(rname,{}).get('policies'))) if rname in lr_by_name else 0
                tree_lines.append(f"   {pol_prefix}{'└─' if is_last_r else '├─'} router {rname}  lrp [{r_lrp[:60]}] PBR {router_pbr} ACLs {router_acls}  switches {len(set(x['switch'] for x in rrs))} ← sum of switches")
                by_sw=defaultdict(list)
                for r in rrs: by_sw[r['switch']].append(r)
                for si,(sw, swrs) in enumerate(sorted(by_sw.items())):
                    is_last_sw = si==len(by_sw)-1
                    sw_prefix = r_prefix + ("   " if is_last_sw else "│  ")
                    sw_acls=len(set(aid for x in swrs for aid in (pg_acls.get(x['pg']) or [])))
                    sw_pbr=router_pbr  # PBR at switch inherited from router (same LR)
                    tree_lines.append(f"   {r_prefix}{'└─' if is_last_sw else '├─'} switch {sw}  PBR {sw_pbr} ACLs {sw_acls}  hosts {len(set(x['host'] for x in swrs))} ports {len(set(x['port'] for x in swrs))} PGs {len(set(x['pg'] for x in swrs))} ← sum of hosts")
                    by_host=defaultdict(list)
                    for r in swrs: by_host[(r['host'],r['chassis'],r['tunnel_ip'])].append(r)
                    for hi,((host, chassis, tun), hrs) in enumerate(sorted(by_host.items(), key=lambda x: str(x[0][0]))):
                        is_last_host = hi==len(by_host)-1
                        host_prefix = sw_prefix + ("   " if is_last_host else "│  ")
                        host_acls=len(set(aid for x in hrs for aid in (pg_acls.get(x['pg']) or [])))
                        tree_lines.append(f"   {sw_prefix}{'└─' if is_last_host else '├─'} host {host} chassis {chassis[:8]} tunnel {tun}  ACLs {host_acls} (from PBR {sw_pbr} + ACLs on this host) VMs {len(set(x['vm'] for x in hrs if x['vm']))} PGs {len(set(x['pg'] for x in hrs if x['pg']!='(no-pg)'))} ← sum of VMs")
                        by_vm=defaultdict(list)
                        for r in hrs: by_vm[r['vm'] or '(no-vm)'].append(r)
                        for vi,(vm, vrs) in enumerate(sorted(by_vm.items())):
                            is_last_vm = vi==len(by_vm)-1
                            vm_acls=len(set(aid for x in vrs for aid in (pg_acls.get(x['pg']) or [])))
                            vm_prefix = host_prefix + ("   " if is_last_vm else "│  ")
                            tree_lines.append(f"   {host_prefix}{'└─' if is_last_vm else '├─'} VM {vm[:40]}  ACLs {vm_acls} ports {len(set(x['port'] for x in vrs))} PGs {len(set(x['pg'] for x in vrs))} ← sum of ports (2 ports → 1 VM)")
                            for pj,(port, prs2) in enumerate(sorted({r['port']: [] for r in vrs}.items())):
                                port_rows=[x for x in vrs if x['port']==port]
                                for r in port_rows:
                                    is_last_port = pj==len(by_vm)-1 and r==port_rows[-1]
                                    pol_tag = f"policy {r['policy']} " if r['policy'] else ""
                                    tree_lines.append(f"   {vm_prefix}{'└─' if is_last_port else '├─'} port {port[:40]}  PG {r['pg']} ACLs {r['acls_on_pg']} peer {r['peer']} {pol_tag}  [ACL lives here; VM/switch count is distinct union ↑]")
    except Exception as e:
        tree_lines.append(f"[tree build error {e}]")
    # Precompute L2/L3 per-router/switch for tree
    # L2 per switch: LSP counts by type
    sw_l2={}
    for ls in (nb.get('Logical_Switch') or []):
        name=ls.get('name')
        if not name: continue
        lsps=[lsp_by_name.get(lsp_uuid_to_name.get(pu,'')) for pu in (ls_ports.get(name) or [])]
        lsps=[x for x in lsps if x]
        vif=sum(1 for x in lsps if not x.get('type'))
        router=sum(1 for x in lsps if x.get('type')=='router')
        localnet=sum(1 for x in lsps if x.get('type')=='localnet')
        sw_l2[name]={'total':len(lsps),'vif':vif,'router':router,'localnet':localnet}
    # L3 per router
    lr_l3={}
    for lr in (nb.get('Logical_Router') or []):
        name=lr.get('name')
        if not name: continue
        lr_l3[name]={'lrp':len(_parse_uuid_set(lr.get('ports'))),'pbr':len(_parse_uuid_set(lr.get('policies'))),'static':len(_parse_uuid_set(lr.get('static_routes'))),'nat':len(_parse_uuid_set(lr.get('nat')))}
    # Inject L2/L3 into tree line generation: rebuild tree with extra stats (overwrite tree_lines tail)
    # Rebuild policy→router→switch section with L2/L3 stats
    try:
        extra=[]
        extra.append(f" L2: switches already above; per-switch L2 vif/router/localnet and per-router L3 lrp/PBR/static/NAT as below")
        tree_lines=tree_lines[:3]  # keep PC header + PC node + counting line
        by_policy=defaultdict(list)
        for r in rows: by_policy[r['policy'] or '(no-policy)'].append(r)
        for pi,(pol, prs) in enumerate(sorted(by_policy.items())):
            is_last_pol = pi==len(by_policy)-1
            pol_prefix = "   " if is_last_pol else "│  "
            pol_uuid = prs[0]['policy_uuid'] if prs[0]['policy_uuid'] else ''
            pol_acls=len(set(aid for x in prs for aid in (pg_acls.get(x['pg']) or [])))
            tree_lines.append(f"   {'└─' if is_last_pol else '├─'} policy {pol} {pol_uuid}  rules {len(prs)} PGs {len(set(x['pg'] for x in prs))} ACLs {pol_acls}  ← union of routers")
            by_router=defaultdict(list)
            for r in prs: by_router[r['router']].append(r)
            for ri,(rname, rrs) in enumerate(sorted(by_router.items())):
                is_last_r = ri==len(by_router)-1
                r_lrp = rrs[0]['lrp'] or ''
                r_prefix = pol_prefix + ("   " if is_last_r else "│  ")
                l3=lr_l3.get(rname,{})
                router_acls=len(set(aid for x in rrs for aid in (pg_acls.get(x['pg']) or [])))
                tree_lines.append(f"   {pol_prefix}{'└─' if is_last_r else '├─'} router {rname}  lrp {l3.get('lrp',0)} PBR {l3.get('pbr',0)} static {l3.get('static',0)} NAT {l3.get('nat',0)} ACLs {router_acls} lrp [{r_lrp[:40]}] switches {len(set(x['switch'] for x in rrs))} ← union of switches")
                by_sw=defaultdict(list)
                for r in rrs: by_sw[r['switch']].append(r)
                for si,(sw, swrs) in enumerate(sorted(by_sw.items())):
                    is_last_sw = si==len(by_sw)-1
                    sw_prefix = r_prefix + ("   " if is_last_sw else "│  ")
                    sw_acls=len(set(aid for x in swrs for aid in (pg_acls.get(x['pg']) or [])))
                    l2=sw_l2.get(sw,{})
                    tree_lines.append(f"   {r_prefix}{'└─' if is_last_sw else '├─'} switch {sw}  L2 vif {l2.get('vif',0)}/router {l2.get('router',0)}/localnet {l2.get('localnet',0)} PBR {l3.get('pbr',0)} ACLs {sw_acls} hosts {len(set(x['host'] for x in swrs))} ← union of hosts")
                    by_host=defaultdict(list)
                    for r in swrs: by_host[(r['host'],r['chassis'],r['tunnel_ip'])].append(r)
                    for hi,((host, chassis, tun), hrs) in enumerate(sorted(by_host.items(), key=lambda x: str(x[0][0]))):
                        is_last_host = hi==len(by_host)-1
                        host_prefix = sw_prefix + ("   " if is_last_host else "│  ")
                        host_acls=len(set(aid for x in hrs for aid in (pg_acls.get(x['pg']) or [])))
                        tree_lines.append(f"   {sw_prefix}{'└─' if is_last_host else '├─'} host {host} chassis {chassis[:8]} tunnel {tun}  ACLs {host_acls} L2 switches {l2.get('total',0)} VMs {len(set(x['vm'] for x in hrs if x['vm']))} ← union of VMs")
                        by_vm=defaultdict(list)
                        for r in hrs: by_vm[r['vm'] or '(no-vm)'].append(r)
                        for vi,(vm, vrs) in enumerate(sorted(by_vm.items())):
                            is_last_vm = vi==len(by_vm)-1
                            vm_acls=len(set(aid for x in vrs for aid in (pg_acls.get(x['pg']) or [])))
                            vm_prefix = host_prefix + ("   " if is_last_vm else "│  ")
                            tree_lines.append(f"   {host_prefix}{'└─' if is_last_vm else '├─'} VM {vm[:40]}  ACLs {vm_acls} ports {len(set(x['port'] for x in vrs))} PGs {len(set(x['pg'] for x in vrs))} ← union of ports (ACL per PG/switch, not double-counted)")
                            for pj,(port, prs2) in enumerate(sorted({r['port']: [] for r in vrs}.items())):
                                port_rows=[x for x in vrs if x['port']==port]
                                for r in port_rows:
                                    is_last_port = pj==len(by_vm)-1 and r==port_rows[-1]
                                    pol_tag = f"policy {r['policy']} " if r['policy'] else ""
                                    tree_lines.append(f"   {vm_prefix}{'└─' if is_last_port else '├─'} port {port[:40]}  PG {r['pg']} ACLs {r['acls_on_pg']} peer {r['peer']} {pol_tag}[ACL lives at switch+port; VM/host/switch is distinct union ↑]")
    except Exception as e:
        tree_lines.append(f"[L2/L3 rebuild error {e}]")
    # Logging
    log_dir=getattr(a,'log_dir',None) or os.environ.get('OVNQL_RULE_LOG_DIR') or '/tmp/rule_match_logs'
    try:
        if log_dir:
            pp=Path(log_dir); pp.mkdir(parents=True, exist_ok=True)
            ts=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            hdr=[f'# PC {pc_vip} ({pc_ip}) hierarchy {ts} [SB host] L2=Logical_Switch/LSP L3=LR/LRP/PBR/static/NAT', f'PC → policy → router(lrp/PBR) → switch(L2 vif/router/localnet) → host(Chassis SB) → VM → port  (summing = distinct union ↑)', '']
            pp.joinpath('hierarchy.log').write_text("\n".join(hdr + tree_lines))
            dlines=[f'# hierarchy detail {ts} PC {pc_vip}']
            for r in rows[:800]:
                dlines.append(f"{r['pc']} | policy {r['policy'] or '-'} {r['policy_uuid']} | router {r['router']} | switch {r['switch']} | host {r['host']} {r['chassis'][:8]} {r['tunnel_ip']} | VM {r['vm'][:32]} | port {r['port'][:40]} | PG {r['pg']} ACLs {r['acls_on_pg']} peer {r['peer']}")
            pp.joinpath('hierarchy_detail.log').write_text("\n".join(dlines))
    except: pass
    cols={'pc':'VARCHAR','pc_ip':'VARCHAR','policy':'VARCHAR','policy_uuid':'VARCHAR','router':'VARCHAR','router_uuid':'VARCHAR','lrp':'VARCHAR','switch':'VARCHAR','host':'VARCHAR','chassis':'VARCHAR','tunnel_ip':'VARCHAR','vm':'VARCHAR','port':'VARCHAR','pg':'VARCHAR','acls_on_pg':'INTEGER','peer':'VARCHAR'}
    q=rows_query(cols, rows)
    if getattr(a,'tree', False):
        q.text="\n".join(tree_lines)
    return q
