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
    chassis_by_hostname={}
    for ch in (sb.get('Chassis') or []):
        uid=_parse_uuid(ch.get('_uuid')); name=ch.get('name') or uid; hostname=ch.get('hostname') or name
        rec={'name':name,'hostname':hostname,'chassis_uuid':uid,'tunnel_ip':None}
        if uid: chassis_by_uuid[uid]=rec
        if name: chassis_by_name[name]=rec
        if hostname: chassis_by_hostname[hostname]=rec
    for ec in (sb.get('Encap') or []):
        cname=ec.get('chassis_name'); ip=ec.get('ip')
        # cname is chassis _uuid in NB notation (e.g. chassis name field which is UUID-like)
        if cname and ip and cname in chassis_by_name: chassis_by_name[cname]['tunnel_ip']=ip
        # also check uuid direct
        if cname and ip and cname in chassis_by_uuid: chassis_by_uuid[cname]['tunnel_ip']=ip
    port_to_host={}
    port_to_hostname={}
    for pb in (sb.get('Port_Binding') or []):
        lp=pb.get('logical_port') or ''
        cid=_parse_uuid(pb.get('chassis'))
        if lp and cid and cid in chassis_by_uuid:
            rec=chassis_by_uuid[cid]
            port_to_host[lp]=rec['name']
            port_to_hostname[lp]=rec['hostname']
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
    # Switch -> hosts via SB binding (store hostname for display, plus chassis name for tunnel lookup)
    switch_to_hosts=defaultdict(set)
    switch_to_hostnames=defaultdict(set)
    for sw, puuids in ls_ports.items():
        for pu in puuids:
            lsp_name=lsp_uuid_to_name.get(pu)
            if not lsp_name: continue
            h=port_to_host.get(lsp_name)
            hn=port_to_hostname.get(lsp_name)
            if h: switch_to_hosts[sw].add(h)
            if hn: switch_to_hostnames[sw].add(hn)
            for child in [lsp.get('name') for lsp in (nb.get('Logical_Switch_Port') or []) if lsp.get('parent_name')==lsp_name]:
                h2=port_to_host.get(child)
                if h2: switch_to_hosts[sw].add(h2)
                hn2=port_to_hostname.get(child)
                if hn2: switch_to_hostnames[sw].add(hn2)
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
                # host_name is chassis name (UUID-like c24c4cd4...); resolve via chassis_by_name or chassis_by_hostname
                host_rec=chassis_by_name.get(host_name, {}) if host_name else {}
                if not host_rec and host_name:
                    host_rec=chassis_by_hostname.get(host_name, {})
                hostname=host_rec.get('hostname') or (host_name or '-')
                tunnel_ip=host_rec.get('tunnel_ip') or '-'
                chassis_id=host_rec.get('name') or host_name or '-'
                # for display keep hostname, but store chassis uuid as chassis_id for short id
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
    return rows, chassis_by_name, chassis_by_hostname, lr_to_switches, lr_by_name, lrp_by_uuid, switch_to_hosts, switch_to_hostnames

def _load_nb_sb(ctx):
    snap={}
    try: snap=json.loads(gzip.open('/tmp/live.snap','rt').read())
    except: pass
    nb=snap.get('nb',{}).get('rows',{}) if isinstance(snap.get('nb'), dict) else snap.get('nb',{})
    sb=snap.get('sb',{}).get('rows',{}) if isinstance(snap.get('sb'), dict) else {}
    if nb or sb: return nb, sb
    # live engine fallback (no snapshot file)
    eng=getattr(ctx,'engine',None)
    if eng and hasattr(eng,'fetch'):
        try:
            need=[('ovn_nb','Logical_Switch'),('ovn_nb','Logical_Switch_Port'),('ovn_nb','Logical_Router'),('ovn_nb','Logical_Router_Port'),('ovn_nb','Port_Group'),('ovn_nb','ACL'),('ovn_nb','Address_Set'),('ovn_nb','NAT'),('ovn_nb','Load_Balancer'),('ovn_nb','HA_Chassis_Group'),('ovn_nb','DNS'),('ovn_nb','DHCP_Options'),('ovn_nb','QoS'),('ovn_nb','Gateway_Chassis')]
            data=eng.fetch(need)
            nb2={}
            for (db,tbl), rows in data.items():
                if db=='ovn_nb': nb2[tbl]=rows
            # SB
            try:
                sb_need=[('ovn_sb','Chassis'),('ovn_sb','Encap'),('ovn_sb','Port_Binding'),('ovn_sb','Datapath_Binding'),('ovn_sb','FDB'),('ovn_sb','MAC_Binding')]
                sb_data=eng.fetch(sb_need)
                sb2={}
                for (db,tbl), rows in sb_data.items():
                    if db=='ovn_sb': sb2[tbl]=rows
                return nb2, sb2
            except: return nb2, sb
        except: pass
    return nb, sb

@handler(arg('--log-dir', dest='log_dir', metavar='DIR', help='log dir'), arg('--tree', dest='tree', action='store_true', help='also print PC→policy→router→switch→host→VM→port tree with counts'))
def hierarchy(ctx,a):
    nb, sb = _load_nb_sb(ctx)
    idf={}
    try:
        from ..idf import IdfSource
        from ..cli import _snapshot_idf_data
        snap_idf=_snapshot_idf_data(ctx.opts, ctx.engine) if hasattr(ctx,'opts') and ctx.opts else None
        idf=IdfSource(snapshot_data=snap_idf).load() if snap_idf else IdfSource().load()
    except: idf={}
    # PG/ACL index — handle both OVSDB set/uuid and plain engine list (share code with rulecount)
    pg_map={}
    pg_acls={}
    for pg in (nb.get('Port_Group') or []):
        name=pg.get('name')
        if name: pg_map[name]=pg
        acls=_parse_uuid_set(pg.get('acls'))
        if name: pg_acls[name]=acls
    acl_by_uuid={_parse_uuid(ac.get('_uuid')):ac for ac in (nb.get('ACL') or []) if _parse_uuid(ac.get('_uuid'))}
    pc_vip=os.environ.get('OVNQL_PC_VIP','10.35.138.217')
    pc_ip=os.environ.get('OVNQL_PC_IP','10.35.138.216')
    rows, chassis_by_name, chassis_by_hostname2, lr_to_switches, lr_by_name, lrp_by_uuid, switch_to_hosts, switch_to_hostnames = _build_tree(pc_vip, pc_ip, nb, sb, idf, pg_map, pg_acls, acl_by_uuid)
    # chassis_by_hostname already built inside _build_tree; keep it
    chassis_by_hostname=chassis_by_hostname2
    sw_l2={}
    # Build helper maps for L2 if not already
    _lsp_by_uuid={}
    for lsp in (nb.get('Logical_Switch_Port') or []):
        uid=_parse_uuid(lsp.get('_uuid'))
        if uid: _lsp_by_uuid[uid]=lsp
    _ls_ports={}
    for ls in (nb.get('Logical_Switch') or []):
        name=ls.get('name')
        if not name: continue
        puuids=set(_parse_uuid_set(ls.get('ports')))
        _ls_ports[name]=puuids
        lsps=[_lsp_by_uuid.get(pu) for pu in puuids]
        lsps=[x for x in lsps if x]
        vif=sum(1 for x in lsps if not x.get('type'))
        router=sum(1 for x in lsps if x.get('type')=='router')
        localnet=sum(1 for x in lsps if x.get('type')=='localnet')
        sw_l2[name]={'total':len(lsps),'vif':vif,'router':router,'localnet':localnet}
    lr_l3={}
    for lr in (nb.get('Logical_Router') or []):
        name=lr.get('name')
        if not name: continue
        lr_l3[name]={'lrp':len(_parse_uuid_set(lr.get('ports'))),'pbr':len(_parse_uuid_set(lr.get('policies'))),'static':len(_parse_uuid_set(lr.get('static_routes'))),'nat':len(_parse_uuid_set(lr.get('nat'))),'lb':len(_parse_uuid_set(lr.get('load_balancer'))),'ha':lr.get('ha_chassis_group')}
    # per-switch exhaustive: ACL (direct + PG), L2 stretch, DNS, DHCP, LB, QoS, Meter, FDB
    sw_extra={}
    # LSPs already counted; now add per-switch DNS/DHCP/LB/QoS
    for ls in (nb.get('Logical_Switch') or []):
        name=ls.get('name')
        if not name: continue
        sw_extra[name]={
            'dns': len(_parse_uuid_set(ls.get('dns_records'))),
            'lb': len(_parse_uuid_set(ls.get('load_balancer'))),
            'qos': len(_parse_uuid_set(ls.get('qos_rules'))),
            'acl_direct': len(_parse_uuid_set(ls.get('acls'))),
            'other_config': _map_get(ls.get('other_config')),
        }
    # SB FDB per datapath via tunnel_key (Datapath_Binding.tunnel_key == FDB.dp_key)
    tunnel_key_by_ls={}
    dp_uuid_by_ls={}
    for dpb in (sb.get('Datapath_Binding') or []):
        tk=dpb.get('tunnel_key')
        ls_name=_map_get(dpb.get('external_ids')).get('logical-switch') or _map_get(dpb.get('external_ids')).get('name') or dpb.get('external_ids_logical_switch')
        # fallback: use external_ids name if logical-switch missing for LS type
        if not ls_name:
            # try name2
            ls_name=_map_get(dpb.get('external_ids')).get('name2')
        if ls_name and tk is not None:
            # map logical-switch UUID to LS name via ls_by_name reverse? Instead use DPB name field
            # DPB external_ids name is LS name already (e.g. network_046c...)
            # but also store tunnel_key
            # The FDB dp_key is tunnel_key, so we can map FDB.dp_key -> LS name via tunnel_key
            # Keep both maps
            dpb_name=_map_get(dpb.get('external_ids')).get('name') or ls_name
            if dpb_name:
                tunnel_key_by_ls[dpb_name]=tk
                dp_uuid_by_ls[dpb_name]=_parse_uuid(dpb.get('_uuid'))
    # FDB counts per LS via tunnel_key
    fdb_by_ls=defaultdict(int)
    fdb_by_dp=defaultdict(int)
    for fdb in (sb.get('FDB') or []):
        dp_key=fdb.get('dp_key')
        if dp_key is not None:
            fdb_by_dp[str(dp_key)]+=1
            # find LS by tunnel_key
            for ls_name, tk in tunnel_key_by_ls.items():
                if tk==dp_key:
                    fdb_by_ls[ls_name]+=1
                    break
    mac_by_dp=defaultdict(int)
    for mb in (sb.get('MAC_Binding') or []):
        dp=_parse_uuid(mb.get('datapath')) or mb.get('dp_key')
        mac_by_dp[str(dp)]+=1
    # legacy dp_by_ls for compatibility (uuid)
    dp_by_ls=dp_uuid_by_ls
    # Build human tree text with counts at each level (distinct union = no double-count)
    tree_lines=[]
    try:
        n_policies=len(set(r['policy'] for r in rows if r['policy']))
        n_routers=len([k for k in lr_to_switches.keys() if k and k!='(no-router)'])
        n_switches=len(set(r['switch'] for r in rows if r['switch']))
        n_hosts=len(chassis_by_name)
        n_vms=len(set(r['vm'] for r in rows if r['vm'] and not r['vm'].startswith('port_')))
        n_ports=len(set(r['port'] for r in rows if r['port'] and not r['port'].startswith('(no-')))
        n_pgs=len(set(r['pg'] for r in rows if r['pg']!='(no-pg)'))
        n_acls=len(set(aid for ids in pg_acls.values() for aid in ids))
        n_pbr=sum(v['pbr'] for v in lr_l3.values())
        n_static=sum(v['static'] for v in lr_l3.values())
        n_nat=sum(v['nat'] for v in lr_l3.values())
        n_rules=len(rows)
        n_lbs=sum(v.get('lb',0) for v in lr_l3.values()) + sum(v.get('lb',0) for v in sw_extra.values())
        n_dns=sum(v.get('dns',0) for v in sw_extra.values())
        n_fdb=sum(fdb_by_dp.values())
        n_mac=len(sb.get('MAC_Binding') or [])
        n_ha=len(nb.get('HA_Chassis_Group') or [])
        n_as=len(nb.get('Address_Set') or [])
        n_lb_nb=len(nb.get('Load_Balancer') or [])
        n_nat_nb=len(nb.get('NAT') or [])
        tree_lines.append(f"Overall before PC — Policy {n_policies} | overall ACLs {n_acls} (PGs {n_pgs} rules {n_rules} AS {n_as}) | overall L2 {n_switches} switches LSP {sum(v['total'] for v in sw_l2.values())} (vif {sum(v['vif'] for v in sw_l2.values())}/router {sum(v['router'] for v in sw_l2.values())}/localnet {sum(v['localnet'] for v in sw_l2.values())} DNS {n_dns} FDB {n_fdb} MAC {n_mac}) | overall L3 Router {n_routers} (lrp {sum(v['lrp'] for v in lr_l3.values())} PBR {n_pbr} static {n_static} NAT {n_nat_nb} LB {n_lb_nb} HA {n_ha}) | Hosts {n_hosts} VMs {n_vms} Ports {n_ports}")
        tree_lines.append(f"PC {pc_vip} ({pc_ip})  overall ACLs {n_acls} | overall L2 {n_switches} switches LSP {sum(v['total'] for v in sw_l2.values())} | overall L3 Router {n_routers} NAT {n_nat_nb} LB {n_lb_nb} rules {n_rules}  [2nd time at PC level — same overall totals]  policies {n_policies} AS {n_as} DNS {n_dns} HA {n_ha} hosts {n_hosts} VMs {n_vms} ports {n_ports}")
        tree_lines.append("  counting: distinct union per level — port ACLs → VM → host → switch → router → policy (no double-count); PBR at router/switch, ACL at switch+VM/port; host routes via switch→router")
        tree_lines.append(f"└─ PC {pc_vip}")
        # Requested order: PC -> router (ACL, switch) -> host -> router(all switch, PBR, ACL, BGP) -> switch(ACL, L2, stretch) -> VM(ACL, L2 learning) -> port(ACL, L2 learning)
        # Top-level router grouping (distinct, router has multiple switches)
        by_router_top=defaultdict(list)
        for r in rows:
            by_router_top[r['router']].append(r)
        # also include routers with zero rows but exist in NB (to show multiple switches even without ACLs)
        for rname in sorted(lr_to_switches.keys()):
            if rname not in by_router_top:
                by_router_top[rname]=[]
        for ri,rname in enumerate(sorted(by_router_top.keys())):
            rrs=by_router_top[rname]
            is_last_r = ri==len(by_router_top)-1
            r_lrp = rrs[0]['lrp'] if rrs else ''
            r_prefix = "   " if is_last_r else "│  "
            l3=lr_l3.get(rname,{})
            router_acls=len(set(aid for x in rrs for aid in (pg_acls.get(x['pg']) or []))) if rrs else 0
            nb_switches=sorted(lr_to_switches.get(rname, set())) or sorted(set(x['switch'] for x in rrs)) if rrs else []
            bgp = l3.get('static',0)
            ha = l3.get('ha') or '-'
            lb = l3.get('lb',0)
            tree_lines.append(f"   {'└─' if is_last_r else '├─'} router {rname}  ACL {router_acls} LB {lb} NAT {l3.get('nat',0)} HA {str(ha)[:12]} switch {len(nb_switches)} [{', '.join(nb_switches[:6])}{'...' if len(nb_switches)>6 else ''}]  rules {len(rrs)} ← PC->router (router has multiple switches, exhaustive: PBR/static/BGP/NAT/LB/HA)")
            # Requested: PC -> router -> host -> router(all switch,PBR,ACL,BGP) -> switch(ACL,L2,stretch) -> VM(ACL,L2 learning) -> port(ACL,L2 learning)
            # hosts under this top router: union of hosts on its nb_switches that have rows for this router
            hosts_for_router=set()
            for sw in nb_switches:
                hosts_for_router.update(switch_to_hosts.get(sw,set()))
            filtered_hosts=set(x['host'] for x in rrs if x['host'])
            hosts_ordered=sorted(filtered_hosts) if filtered_hosts else sorted(hosts_for_router)
            if not hosts_ordered:
                hosts_ordered=sorted(hosts_for_router)
            for hi,host_name in enumerate(hosts_ordered):
                    is_last_host = hi==len(hosts_ordered)-1
                    host_prefix = r_prefix + ("   " if is_last_host else "│  ")
                    # host_name in rows is hostname (Caesars11-1), resolve via chassis_by_hostname then fallback to name
                    host_rec=chassis_by_hostname.get(host_name,{}) or chassis_by_name.get(host_name,{})
                    hostname=host_rec.get('hostname') or host_name or '-'
                    chassis_id=host_rec.get('name') or host_name or '-'
                    tun=host_rec.get('tunnel_ip') or '-'
                    hrs_host = [x for x in rrs if x['host']==host_name]
                    host_acls=len(set(aid for x in hrs_host for aid in (pg_acls.get(x['pg']) or []))) if hrs_host else 0
                    host_rules=len(hrs_host)
                    tree_lines.append(f"   {r_prefix}{'└─' if is_last_host else '├─'} host {hostname} chassis {chassis_id[:8]} tunnel {tun}  rules {host_rules} ACLs {host_acls} ← PC->router->host (host gets routes via switch->router)")
                    # router detail under host — skip redundant second router if L2-only
                    r_detail_prefix = host_prefix
                    host_switches=[sw for sw in nb_switches if host_name in (switch_to_hostnames.get(sw,set()) or switch_to_hosts.get(sw,set()))]
                    if not host_switches:
                        host_switches=nb_switches
                    bgp = l3.get('static',0)
                    ha2 = l3.get('ha') or '-'
                    if rname=='(no-router)':
                        tree_lines.append(f"   {host_prefix}├─ L2-only (no L3 gateway)  switches {len(host_switches)} PBR 0 BGP 0 NAT 0 LB 0 ← host L2 stretch")
                    else:
                        tree_lines.append(f"   {host_prefix}├─ router {rname} [detail]  all switch {len(nb_switches)} [{', '.join(nb_switches[:4])}{'...' if len(nb_switches)>4 else ''}] host switches {len(host_switches)} PBR {l3.get('pbr',0)} ACL {router_acls} BGP(static {bgp}) NAT {l3.get('nat',0)} LB {l3.get('lb',0)} HA {str(ha2)[:12]} lrp {l3.get('lrp',0)} ← router(all switch, PBR, ACL, BGP, NAT, LB, HA)")
                    for si,sw in enumerate(sorted(host_switches)):
                        is_last_sw = si==len(host_switches)-1
                        sw_prefix2 = r_detail_prefix + "│  " if not is_last_host else r_detail_prefix + "   "
                        # actual rows for this host+router+switch
                        swrs=[x for x in hrs_host if x['switch']==sw] if hrs_host else []
                        l2=sw_l2.get(sw,{})
                        extra=sw_extra.get(sw,{})
                        stretch = "stretched" if len(switch_to_hosts.get(sw,set()))>1 else "local"
                        sw_acls=len(set(aid for x in swrs for aid in (pg_acls.get(x['pg']) or []))) if swrs else 0
                        sw_rules=len(swrs)
                        # FDB per LS via tunnel_key mapping
                        fdb_cnt_ls=fdb_by_ls.get(sw,0)
                        # stretch: count distinct hosts across SB that have bindings on this switch
                        hosts_on_sw=len(switch_to_hostnames.get(sw,set()) or switch_to_hosts.get(sw,set()))
                        stretch = "stretched" if hosts_on_sw>1 else "local" if hosts_on_sw==1 else "unbound"
                        tree_lines.append(f"   {r_detail_prefix}   {'└─' if is_last_sw else '├─'} switch {sw}  ACL {sw_acls} (direct {extra.get('acl_direct',0)}) L2 vif {l2.get('vif',0)}/router {l2.get('router',0)}/localnet {l2.get('localnet',0)} total {l2.get('total',0)} stretch {stretch} ({hosts_on_sw} hosts) DNS {extra.get('dns',0)} DHCP 0 LB {extra.get('lb',0)} QoS {extra.get('qos',0)} FDB {fdb_cnt_ls} rules {sw_rules} ← switch(ACL, L2, L2 stretch, LB, DNS, DHCP, QoS, FDB)")
                        if not swrs:
                            continue
                        by_vm=defaultdict(list)
                        for r in swrs: by_vm[r['vm'] or '(no-vm)'].append(r)
                        for vi,(vm, vrs) in enumerate(sorted(by_vm.items())):
                            is_last_vm = vi==len(by_vm)-1
                            vm_acls=len(set(aid for x in vrs for aid in (pg_acls.get(x['pg']) or [])))
                            # VM FDB is per-switch LS FDB (L2 learning domain is the switch)
                            tree_lines.append(f"   {r_detail_prefix}   {'   ' if is_last_sw else '│  '}{'└─' if is_last_vm else '├─'} VM {vm[:40]}  ACL {vm_acls} L2 learning FDB {fdb_cnt_ls} ports {len(set(x['port'] for x in vrs))} rules {len(vrs)} ← VM(ACL, L2 learning)")
                            for pj,(port, prs2) in enumerate(sorted({r['port']: [] for r in vrs}.items())):
                                port_rows=[x for x in vrs if x['port']==port]
                                for r in port_rows:
                                    is_last_port = pj==len(by_vm)-1 and r==port_rows[-1]
                                    pol_tag = f"policy {r['policy']} " if r['policy'] else ""
                                    tree_lines.append(f"   {r_detail_prefix}   {'   ' if is_last_sw else '│  '}{'   ' if is_last_vm else '│  '}{'└─' if is_last_port else '├─'} port {port[:40]}  ACL {r['acls_on_pg']} L2 learning FDB {fdb_cnt_ls} peer {r['peer']} PG {r['pg']} {pol_tag}[port ACL + L2 learning]")
    except Exception as e:
        import traceback; tree_lines.append(f"[tree build error {e} {traceback.format_exc()[:500]}]")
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
    _tree_text="\n".join(tree_lines)
    _tree_copy=list(tree_lines)
    def _text(rows, full):
        # verify host/hierarchy always show tree, even without --tree flag
        return _tree_text
    q=rows_query(cols, rows, text=_text)
    q._tree_text=_tree_copy
    return q

@handler(arg('--log-dir', dest='log_dir', metavar='DIR', help='log dir'))
def rulecount(ctx,a):
    """show rulecount — distinct-union counts per hierarchy level (overall ACLs/L2/L3 2× + breakdown)."""
    nb, sb = _load_nb_sb(ctx)
    idf={}
    try:
        from ..idf import IdfSource
        from ..cli import _snapshot_idf_data
        snap_idf=_snapshot_idf_data(ctx.opts, ctx.engine) if hasattr(ctx,'opts') and ctx.opts else None
        idf=IdfSource(snapshot_data=snap_idf).load() if snap_idf else IdfSource().load()
    except: idf={}
    pg_map={}; pg_acls={}
    for pg in (nb.get('Port_Group') or []):
        name=pg.get('name')
        if name: pg_map[name]=pg
        acls=_parse_uuid_set(pg.get('acls'))
        if name: pg_acls[name]=acls
    acl_by_uuid={_parse_uuid(ac.get('_uuid')):ac for ac in (nb.get('ACL') or []) if _parse_uuid(ac.get('_uuid'))}
    pc_vip=os.environ.get('OVNQL_PC_VIP','10.35.138.217')
    pc_ip=os.environ.get('OVNQL_PC_IP','10.35.138.216')
    rows, chassis_by_name, chassis_by_hostname, lr_to_switches, lr_by_name, lrp_by_uuid, switch_to_hosts, switch_to_hostnames = _build_tree(pc_vip, pc_ip, nb, sb, idf, pg_map, pg_acls, acl_by_uuid)
    # L2/L3 aggregates
    _lsp_by_uuid={_parse_uuid(lsp.get('_uuid')):lsp for lsp in (nb.get('Logical_Switch_Port') or []) if _parse_uuid(lsp.get('_uuid'))}
    sw_l2={}
    for ls in (nb.get('Logical_Switch') or []):
        name=ls.get('name')
        if not name: continue
        puuids=set(_parse_uuid_set(ls.get('ports')))
        lsps=[_lsp_by_uuid.get(pu) for pu in puuids]
        lsps=[x for x in lsps if x]
        sw_l2[name]={'total':len(lsps),'vif':sum(1 for x in lsps if not x.get('type')),'router':sum(1 for x in lsps if x.get('type')=='router'),'localnet':sum(1 for x in lsps if x.get('type')=='localnet')}
    lr_l3={}
    for lr in (nb.get('Logical_Router') or []):
        name=lr.get('name')
        if not name: continue
        lr_l3[name]={'lrp':len(_parse_uuid_set(lr.get('ports'))),'pbr':len(_parse_uuid_set(lr.get('policies'))),'static':len(_parse_uuid_set(lr.get('static_routes'))),'nat':len(_parse_uuid_set(lr.get('nat'))),'lb':len(_parse_uuid_set(lr.get('load_balancer'))),'ha':lr.get('ha_chassis_group')}
    sw_extra={}
    for ls in (nb.get('Logical_Switch') or []):
        name=ls.get('name')
        if not name: continue
        sw_extra[name]={'dns':len(_parse_uuid_set(ls.get('dns_records'))),'lb':len(_parse_uuid_set(ls.get('load_balancer'))),'qos':len(_parse_uuid_set(ls.get('qos_rules'))),'acl_direct':len(_parse_uuid_set(ls.get('acls')))}
    # FDB
    tunnel_key_by_ls={}; dp_uuid_by_ls={}
    for dpb in (sb.get('Datapath_Binding') or []):
        tk=dpb.get('tunnel_key')
        ls_name=_map_get(dpb.get('external_ids')).get('logical-switch') or _map_get(dpb.get('external_ids')).get('name')
        if not ls_name: ls_name=_map_get(dpb.get('external_ids')).get('name2')
        if ls_name and tk is not None:
            dpb_name=_map_get(dpb.get('external_ids')).get('name') or ls_name
            if dpb_name: tunnel_key_by_ls[dpb_name]=tk; dp_uuid_by_ls[dpb_name]=_parse_uuid(dpb.get('_uuid'))
    fdb_by_ls=defaultdict(int); fdb_by_dp=defaultdict(int)
    for fdb in (sb.get('FDB') or []):
        dp_key=fdb.get('dp_key')
        if dp_key is not None:
            fdb_by_dp[str(dp_key)]+=1
            for ls_name, tk in tunnel_key_by_ls.items():
                if tk==dp_key: fdb_by_ls[ls_name]+=1; break
    n_policies=len(set(r['policy'] for r in rows if r['policy']))
    n_routers=len([k for k in lr_to_switches.keys() if k and k!='(no-router)'])
    n_switches=len(set(r['switch'] for r in rows if r['switch']))
    n_hosts=len(chassis_by_name)
    n_vms=len(set(r['vm'] for r in rows if r['vm'] and not r['vm'].startswith('port_')))
    n_ports=len(set(r['port'] for r in rows if r['port'] and not r['port'].startswith('(no-')))
    n_pgs=len(set(r['pg'] for r in rows if r['pg']!='(no-pg)'))
    n_acls=len(set(aid for ids in pg_acls.values() for aid in ids))
    n_pbr=sum(v['pbr'] for v in lr_l3.values())
    n_static=sum(v['static'] for v in lr_l3.values())
    n_nat_nb=len(nb.get('NAT') or [])
    n_lb_nb=len(nb.get('Load_Balancer') or [])
    n_rules=len(rows)
    n_lbs=sum(v.get('lb',0) for v in lr_l3.values()) + sum(v.get('lb',0) for v in sw_extra.values())
    n_dns=sum(v.get('dns',0) for v in sw_extra.values())
    n_fdb=sum(fdb_by_dp.values())
    n_mac=len(sb.get('MAC_Binding') or [])
    n_ha=len(nb.get('HA_Chassis_Group') or [])
    n_as=len(nb.get('Address_Set') or [])
    # show rulecount is display-only (counts + tree, no verify)
    lines=[]
    lines.append(f"Overall before PC — Policy {n_policies} | overall ACLs {n_acls} (PGs {n_pgs} rules {n_rules} AS {n_as}) | overall L2 {n_switches} switches LSP {sum(v['total'] for v in sw_l2.values())} (vif {sum(v['vif'] for v in sw_l2.values())}/router {sum(v['router'] for v in sw_l2.values())}/localnet {sum(v['localnet'] for v in sw_l2.values())} DNS {n_dns} FDB {n_fdb} MAC {n_mac}) | overall L3 Router {n_routers} (lrp {sum(v['lrp'] for v in lr_l3.values())} PBR {n_pbr} static {n_static} NAT {n_nat_nb} LB {n_lb_nb} HA {n_ha}) | Hosts {n_hosts} VMs {n_vms} Ports {n_ports}")
    lines.append(f"PC {pc_vip} ({pc_ip})  overall ACLs {n_acls} | overall L2 {n_switches} switches LSP {sum(v['total'] for v in sw_l2.values())} | overall L3 Router {n_routers} NAT {n_nat_nb} LB {n_lb_nb} rules {n_rules}  [2nd time at PC level — same overall totals]  policies {n_policies} AS {n_as} DNS {n_dns} HA {n_ha} hosts {n_hosts} VMs {n_vms} ports {n_ports}")
    lines.append("  counting: distinct union per level — port ACLs → VM → host → switch → router → policy (no double-count); PBR at router/switch, ACL at switch+VM/port; host routes via switch→router")
    lines.append(f"└─ PC {pc_vip}")
    # tree: PC -> router -> host -> router[detail] -> switch -> VM -> port
    try:
        by_router_top=defaultdict(list)
        for r in rows: by_router_top[r['router']].append(r)
        for rname in sorted(lr_to_switches.keys()):
            if rname not in by_router_top: by_router_top[rname]=[]
        for ri,rname in enumerate(sorted(by_router_top.keys())):
            rrs=by_router_top[rname]
            is_last_r = ri==len(by_router_top)-1
            r_prefix = "   " if is_last_r else "│  "
            l3=lr_l3.get(rname,{})
            router_acls=len(set(aid for x in rrs for aid in (pg_acls.get(x['pg']) or []))) if rrs else 0
            nb_switches=sorted(lr_to_switches.get(rname, set())) or sorted(set(x['switch'] for x in rrs)) if rrs else []
            bgp = l3.get('static',0); ha = l3.get('ha') or '-'; lb = l3.get('lb',0)
            lines.append(f"   {'└─' if is_last_r else '├─'} router {rname}  ACL {router_acls} LB {lb} NAT {l3.get('nat',0)} HA {str(ha)[:12]} switch {len(nb_switches)} [{', '.join(nb_switches[:6])}{'...' if len(nb_switches)>6 else ''}]  rules {len(rrs)} ← PC->router")
            hosts_for_router=set()
            for sw in nb_switches: hosts_for_router.update(switch_to_hosts.get(sw,set()))
            filtered_hosts=set(x['host'] for x in rrs if x['host'])
            hosts_ordered=sorted(filtered_hosts) if filtered_hosts else sorted(hosts_for_router)
            if not hosts_ordered: hosts_ordered=sorted(hosts_for_router)
            for hi,host_name in enumerate(hosts_ordered):
                is_last_host = hi==len(hosts_ordered)-1
                host_prefix = r_prefix + ("   " if is_last_host else "│  ")
                host_rec=chassis_by_hostname.get(host_name,{}) or chassis_by_name.get(host_name,{})
                hostname=host_rec.get('hostname') or host_name or '-'
                chassis_id=host_rec.get('name') or host_name or '-'
                tun=host_rec.get('tunnel_ip') or '-'
                hrs_host = [x for x in rrs if x['host']==host_name]
                host_acls=len(set(aid for x in hrs_host for aid in (pg_acls.get(x['pg']) or []))) if hrs_host else 0
                host_rules=len(hrs_host)
                lines.append(f"   {r_prefix}{'└─' if is_last_host else '├─'} host {hostname} chassis {chassis_id[:8]} tunnel {tun}  rules {host_rules} ACLs {host_acls} ← PC->router->host")
                host_switches=[sw for sw in nb_switches if host_name in (switch_to_hostnames.get(sw,set()) or switch_to_hosts.get(sw,set()))]
                if not host_switches: host_switches=nb_switches
                bgp = l3.get('static',0); ha2 = l3.get('ha') or '-'
                if rname=='(no-router)':
                    lines.append(f"   {host_prefix}├─ L2-only (no L3 gateway)  switches {len(host_switches)} PBR 0 BGP 0 NAT 0 LB 0 ← host L2 stretch")
                else:
                    lines.append(f"   {host_prefix}├─ router {rname} [detail]  all switch {len(nb_switches)} [{', '.join(nb_switches[:4])}{'...' if len(nb_switches)>4 else ''}] host switches {len(host_switches)} PBR {l3.get('pbr',0)} ACL {router_acls} BGP(static {bgp}) NAT {l3.get('nat',0)} LB {l3.get('lb',0)} HA {str(ha2)[:12]} lrp {l3.get('lrp',0)} ← router(all switch, PBR, ACL, BGP, NAT, LB, HA)")
                for si,sw in enumerate(sorted(host_switches)):
                    is_last_sw = si==len(host_switches)-1
                    swrs=[x for x in hrs_host if x['switch']==sw] if hrs_host else []
                    l2=sw_l2.get(sw,{}); extra=sw_extra.get(sw,{})
                    sw_acls=len(set(aid for x in swrs for aid in (pg_acls.get(x['pg']) or []))) if swrs else 0
                    fdb_cnt_ls=fdb_by_ls.get(sw,0)
                    hosts_on_sw=len(switch_to_hostnames.get(sw,set()) or switch_to_hosts.get(sw,set()))
                    stretch = "stretched" if hosts_on_sw>1 else "local" if hosts_on_sw==1 else "unbound"
                    lines.append(f"   {host_prefix}   {'└─' if is_last_sw else '├─'} switch {sw}  ACL {sw_acls} (direct {extra.get('acl_direct',0)}) L2 vif {l2.get('vif',0)}/router {l2.get('router',0)}/localnet {l2.get('localnet',0)} total {l2.get('total',0)} stretch {stretch} ({hosts_on_sw} hosts) DNS {extra.get('dns',0)} DHCP 0 LB {extra.get('lb',0)} QoS {extra.get('qos',0)} FDB {fdb_cnt_ls} rules {len(swrs)} ← switch(ACL, L2, L2 stretch)")
                    if not swrs: continue
                    by_vm=defaultdict(list)
                    for r in swrs: by_vm[r['vm'] or '(no-vm)'].append(r)
                    for vi,(vm, vrs) in enumerate(sorted(by_vm.items())):
                        is_last_vm = vi==len(by_vm)-1
                        vm_acls=len(set(aid for x in vrs for aid in (pg_acls.get(x['pg']) or [])))
                        lines.append(f"   {host_prefix}   {'   ' if is_last_sw else '│  '}{'└─' if is_last_vm else '├─'} VM {vm[:40]}  ACL {vm_acls} L2 learning FDB {fdb_cnt_ls} ports {len(set(x['port'] for x in vrs))} rules {len(vrs)} ← VM(ACL, L2 learning)")
                        for pj,(port, prs2) in enumerate(sorted({r['port']: [] for r in vrs}.items())):
                            port_rows=[x for x in vrs if x['port']==port]
                            for r in port_rows:
                                is_last_port = pj==len(by_vm)-1 and r==port_rows[-1]
                                pol_tag = f"policy {r['policy']} " if r['policy'] else ""
                                lines.append(f"   {host_prefix}   {'   ' if is_last_sw else '│  '}{'   ' if is_last_vm else '│  '}{'└─' if is_last_port else '├─'} port {port[:40]}  ACL {r['acls_on_pg']} L2 learning FDB {fdb_cnt_ls} peer {r['peer']} PG {r['pg']} {pol_tag}[port ACL + L2 learning]")
    except Exception as e:
        import traceback; lines.append(f"[tree build error {e} {traceback.format_exc()[:400]}]")
    # log
    log_dir=getattr(a,'log_dir',None) or os.environ.get('OVNQL_RULE_LOG_DIR') or '/tmp/rule_match_logs'
    try:
        if log_dir:
            pp=Path(log_dir); pp.mkdir(parents=True, exist_ok=True)
            ts=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            pp.joinpath('rulecount.log').write_text("\n".join(lines))
    except: pass
    cols={'level':'VARCHAR','name':'VARCHAR','count':'INTEGER','detail':'VARCHAR'}
    qrows=[{'level':'PC','name':pc_vip,'count':n_rules,'detail':f'policies {n_policies} routers {n_routers} switches {n_switches} hosts {n_hosts} VMs {n_vms} ports {n_ports} PGs {n_pgs} ACLs {n_acls}'}]
    _text_str="\n".join(lines)
    def _text(rows, full=False): return _text_str
    q=rows_query(cols, qrows, text=_text, empty='no rulecount')
    q._text_str=_text_str
    return q
