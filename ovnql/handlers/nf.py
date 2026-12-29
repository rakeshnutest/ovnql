"""verify nf - IDF 4 chains -> OVN NFG wiring: 2 VMs Active/Standby, inline/vtap, FailClose/Open"""
from __future__ import annotations
from . import arg, handler, rows_query
import gzip, json, os

def _load_nb_from_snap():
    try:
        snap=json.loads(gzip.open('/tmp/live.snap','rt').read())
        nb=snap.get('nb',{}).get('rows',{}) if isinstance(snap.get('nb'), dict) else snap.get('nb',{})
        if nb: return nb
    except: pass
    return {}

def _fetch_nb_table(ctx, table):
    nb=_load_nb_from_snap()
    if nb and table in nb and nb[table]:
        return nb[table]
    eng=ctx.engine
    if not eng or not eng.active('ovn_nb'):
        return []
    try:
        data=eng.fetch({('ovn_nb', table)})
        r=data.get(('ovn_nb', table), [])
        if r: return r
    except: pass
    try:
        db=eng.db.get('ovn_nb')
        if db and hasattr(db,'dump'):
            return db.dump.get('rows',{}).get(table,[]) or []
    except: pass
    return []

def _parse_set(v):
    if isinstance(v, list) and len(v)==2 and v[0]=='set':
        return v[1]
    if isinstance(v, list):
        return v
    return []

def _parse_uuid_set(v):
    elems=_parse_set(v)
    out=[]
    for e in elems:
        if isinstance(e, list) and len(e)==2 and e[0]=='uuid':
            out.append(e[1])
        elif isinstance(e, dict) and '_uuid' in e:
            uid=e.get('_uuid')
            out.append(uid[1] if isinstance(uid, list) else str(uid))
        elif isinstance(e, str):
            out.append(e)
    return out

def _parse_uuid_val(v):
    if isinstance(v, list) and len(v)==2 and v[0]=='uuid':
        return v[1]
    if isinstance(v, dict) and '_uuid' in v:
        uid=v.get('_uuid')
        return uid[1] if isinstance(uid, list) else str(uid)
    if isinstance(v, str):
        return v
    return None

@handler(arg('--detail', action='store_true'), arg('--json-out', dest='json_out', action='store_true'), arg('--csv-out', dest='csv_out', action='store_true'), arg('--log-dir', dest='log_dir', metavar='DIR', help='log dir (default /tmp/rule_match_logs)'))
def verify(ctx,a):
    from ..idf import IdfSource
    from ..cli import _snapshot_idf_data
    opts=ctx.opts
    try:
        if getattr(a,'json_out',False): opts.format='json'
        elif getattr(a,'csv_out',False): opts.format='csv'
    except: pass
    snap=_snapshot_idf_data(opts, ctx.engine)
    try: idf=IdfSource(snapshot_data=snap).load() if snap else IdfSource().load()
    except: idf={}
    if not idf: idf={}
    pols_with_nf=[p for p in (idf.get('network_security_policy_by_uuid') or {}).values() if p.get('network_function_uuid_list')]
    idf_rules=len(pols_with_nf)
    idf_nfg_uuids=set()
    for p in pols_with_nf:
        for u in (p.get('network_function_uuid_list') or []): idf_nfg_uuids.add(str(u).lower())
    ovn_nf=_fetch_nb_table(ctx,'Network_Function')
    ovn_nfg=_fetch_nb_table(ctx,'Network_Function_Group')
    ovn_lsp=_fetch_nb_table(ctx,'Logical_Switch_Port')
    all_acls=_fetch_nb_table(ctx,'ACL')
    steering=[]
    for ac in all_acls:
        nfg=ac.get('network_function_group')
        if isinstance(nfg, list) and len(nfg)==2:
            if nfg[0]=='set' and nfg[1]: steering.append(ac)
            elif nfg[0]=='uuid': steering.append(ac)
    lsp_by_uuid={}
    for lsp in ovn_lsp:
        uid=_parse_uuid_val(lsp.get('_uuid'))
        if uid: lsp_by_uuid[uid]=lsp
    inline=sum(1 for g in ovn_nfg if g.get('mode')=='inline')
    vtap=sum(1 for g in ovn_nfg if g.get('mode')=='vtap')
    per_nf_counts={}
    for u in idf_nfg_uuids:
        per_nf_counts[u]=sum(1 for p in pols_with_nf if u in [str(x).lower() for x in (p.get('network_function_uuid_list') or [])])
    assoc_ok=all(c==3 for c in per_nf_counts.values()) if per_nf_counts else False
    wiring_ok=True
    wiring_reasons=[]
    if len(ovn_nfg)!=len(idf_nfg_uuids): wiring_ok=False; wiring_reasons.append(f'NFG {len(ovn_nfg)} != N_ref {len(idf_nfg_uuids)}')
    if len(ovn_nf)!=2*len(ovn_nfg): wiring_ok=False; wiring_reasons.append(f'NF {len(ovn_nf)} !=2*N_ref {2*len(ovn_nfg)}')
    if inline+vtap!=len(ovn_nfg): wiring_ok=False; wiring_reasons.append(f'inline {inline} vtap {vtap} != N_ref')
    for g in ovn_nfg:
        cnt=len(_parse_uuid_set(g.get('network_function')))
        if cnt!=2: wiring_ok=False; wiring_reasons.append(f"{g.get('name','')[:22]} has {cnt} NF !=2")
        ha=g.get('ha')
        if ha!='active-standby': wiring_ok=False; wiring_reasons.append(f"{g.get('name','')[:22]} ha {ha}")
        active=_parse_uuid_val(g.get('network_function_active'))
        if not active: wiring_ok=False; wiring_reasons.append(f"{g.get('name','')[:22]} no active")
    nf_to_mode={}
    for g in ovn_nfg:
        mode=g.get('mode')
        for nid in _parse_uuid_set(g.get('network_function')):
            nf_to_mode[nid]=mode
    for nf in ovn_nf:
        in_uuid=_parse_uuid_val(nf.get('inport'))
        out_uuid=_parse_uuid_val(nf.get('outport'))
        nf_uuid=_parse_uuid_val(nf.get('_uuid'))
        in_lsp=lsp_by_uuid.get(in_uuid, {})
        if not in_lsp or not in_lsp.get('up'):
            wiring_ok=False; wiring_reasons.append(f"{nf.get('name','')[:22]} inport not up")
        parent_mode=nf_to_mode.get(nf_uuid)
        if parent_mode=='inline':
            if not out_uuid: wiring_ok=False; wiring_reasons.append(f"{nf.get('name','')[:22]} inline missing outport")
        elif parent_mode=='vtap':
            if out_uuid: wiring_ok=False; wiring_reasons.append(f"{nf.get('name','')[:22]} vtap should have no outport")
    math_ok = (len(idf_nfg_uuids)==len(ovn_nfg) and len(ovn_nf)==2*len(ovn_nfg) and inline+vtap==len(ovn_nfg))
    if math_ok and assoc_ok and wiring_ok:
        verdict='PASS'
        reason=f'IDF P={idf_rules} N_ref={len(idf_nfg_uuids)} each in {list(per_nf_counts.values())[0] if per_nf_counts else 0} policies -> OVN NFG={len(ovn_nfg)} (inline {inline} vtap {vtap}) NF={len(ovn_nf)}=2*N_ref wiring PASS; S={len(steering)} steering'
    elif assoc_ok and wiring_ok and math_ok:
        verdict='PASS'; reason=f'IDF {len(idf_nfg_uuids)} NFG via {idf_rules} policies each in {list(per_nf_counts.values())[0] if per_nf_counts else 0} -> OVN {len(ovn_nfg)} NFG wiring PASS math OK'
    else:
        verdict='FAIL'; reason=f'IDF {len(idf_nfg_uuids)} NFG via {idf_rules} policies -> OVN NFG {len(ovn_nfg)} NF {len(ovn_nf)} wiring FAIL: '+'; '.join(wiring_reasons[:4]) + f'; each NFG in 3 policies? {assoc_ok}'
        if not assoc_ok: reason+=f' per-NFG {per_nf_counts}'
    rows=[]
    rows.append({'component':'nf_wiring','idf_policies':idf_rules,'idf_nfg':len(idf_nfg_uuids),'ovn_nfg':len(ovn_nfg),'ovn_nf':len(ovn_nf),'wiring':'Active/Standby 2 per','verdict':verdict,'reason':reason,'expected':'4 NFG 3 inline FailClose/Open +1 vtap each in 3 policies 8 NF 2 per','ovn':f'inline {inline} vtap {vtap} steering={len(steering)}=no of rules with NF','detail':'; '.join([p.get('name','') for p in pols_with_nf])})
    if getattr(a,'detail',False):
        for g in ovn_nfg:
            fb=g.get('fallback'); fb_s=fb if isinstance(fb,str) else ('Null' if isinstance(fb, list) and fb[0]=='set' else str(fb))
            cnt=len(_parse_uuid_set(g.get('network_function')))
            rows.append({'component':'nfg','idf_policies':'','idf_nfg':g.get('name','')[:32],'ovn_nfg':g.get('mode'),'ovn_nf':cnt,'wiring':g.get('ha'),'verdict':'PASS' if cnt==2 and g.get('ha')=='active-standby' else 'FAIL','reason':f"mode {g.get('mode')} fallback {fb_s} active {str(_parse_uuid_val(g.get('network_function_active')))[:8]}",'expected':'2 NF Active/Standby','ovn':str(_parse_uuid_val(g.get('_uuid')))[:8],'detail':fb_s})
        for nf in ovn_nf:
            in_uuid=_parse_uuid_val(nf.get('inport')); out_uuid=_parse_uuid_val(nf.get('outport'))
            in_lsp=lsp_by_uuid.get(in_uuid, {})
            rows.append({'component':'nf','idf_policies':'','idf_nfg':'','ovn_nfg':nf.get('name','')[:32],'ovn_nf':f"in {in_lsp.get('name','')[:16]} up={in_lsp.get('up')}",'wiring':f"out {str(out_uuid)[:8] if out_uuid else 'none'}",'verdict':'PASS' if in_lsp.get('up') else 'FAIL','reason':f"health {str(_parse_uuid_val(nf.get('health_check')))[:8] if _parse_uuid_val(nf.get('health_check')) else 'none'}",'expected':'wired','ovn':in_uuid[:8] if in_uuid else '','detail':nf_to_mode.get(_parse_uuid_val(nf.get('_uuid')),'')})
    # --- logging when enabled ---
    _log_dir = getattr(a, 'log_dir', None)
    if _log_dir is None:
        _env_ld = os.environ.get('OVNQL_RULE_LOG_DIR', '')
        if _env_ld.lower() in ('0','false','no',''):
            _log_dir = '/tmp/rule_match_logs'
        else:
            _log_dir = _env_ld if _env_ld else '/tmp/rule_match_logs'
    if _log_dir and _log_dir != '':
        try:
            from pathlib import Path
            from datetime import datetime, timezone
            pp = Path(_log_dir)
            pp.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            lines=[]
            lines.append(f'# verify nf log {ts}')
            lines.append(f'P={idf_rules} policies with NF')
            lines.append(f'N_ref={len(idf_nfg_uuids)} distinct NFG: {sorted(list(idf_nfg_uuids))}')
            lines.append(f'OVN_NFG={len(ovn_nfg)} OVN_NF={len(ovn_nf)}=2*N_ref inline {inline} vtap {vtap} steering={len(steering)}=no of rules with NF')
            lines.append('')
            lines.append('No of ports per NFG:')
            for g in ovn_nfg:
                fb=g.get('fallback')
                fb_s=fb if isinstance(fb,str) else ('Null' if isinstance(fb,list) and fb[0]=='set' else str(fb))
                cnt=len(_parse_uuid_set(g.get('network_function')))
                vms=cnt
                ports_per_vm=2 if g.get('mode')=='inline' else 1
                ports=vms*ports_per_vm
                active=_parse_uuid_val(g.get('network_function_active'))
                lines.append(f"  {g.get('name')} mode={g.get('mode')} fb={fb_s} HA={g.get('ha')} VMs={vms} ports={ports} ({ports_per_vm} per VM) active={active[:8] if active else 'none'}")
            lines.append('')
            total_ports=sum(2 if nf_to_mode.get(_parse_uuid_val(nf.get('_uuid')))=="inline" else 1 for nf in ovn_nf)
            lines.append(f'Total VMs={len(ovn_nf)} Total ports={total_ports} (inline 2/vtap 1)')
                        lines.append('Logic: IDF P N_ref -> OVN NFG/NF wiring Active/Standby + steering S')
                        lines.append('')
            lines.append(f'Verified: {verdict} - {reason}')
            (pp / 'nf_summary.log').write_text(chr(10).join(lines))
            dlines=[]
            dlines.append('NF wiring detail:')
            for g in ovn_nfg:
                dlines.append(f"NFG {g.get('name')} {g.get('mode')} {g.get('ha')}")
                for nid in _parse_uuid_set(g.get('network_function')):
                    nf=next((x for x in ovn_nf if _parse_uuid_val(x.get('_uuid'))==nid), None)
                    if nf:
                        in_u=_parse_uuid_val(nf.get('inport'))
                        out_u=_parse_uuid_val(nf.get('outport'))
                        dlines.append(f"  NF {nf.get('name')} in {lsp_by_uuid.get(in_u,{}).get('name','')} up={lsp_by_uuid.get(in_u,{}).get('up')} out {lsp_by_uuid.get(out_u,{}).get('name','-') if out_u else 'none'}")
            (pp / 'nf_detail.log').write_text(chr(10).join(dlines))
        except Exception:
            pass
    cols={'component':'VARCHAR','idf_policies':'VARCHAR','idf_nfg':'VARCHAR','ovn_nfg':'VARCHAR','ovn_nf':'VARCHAR','wiring':'VARCHAR','verdict':'VARCHAR','reason':'VARCHAR','expected':'VARCHAR','ovn':'VARCHAR','detail':'VARCHAR'}
    return rows_query(cols, rows)
