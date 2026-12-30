#!/usr/bin/env python3
"""Generate traffic.enriched.csv from live OVN NB/SB — Key=({A,B},family) with any/none slices.
Everything from OVN NB/SB via make_engine, no traffic.csv assumptions.
"""
import csv, re, json, os, sys, collections
from pathlib import Path

# run on PC via PYTHONPATH=/home/nutanix/ovnql:/tmp OVNQL_PURE=1
def fetch():
    import sys
    sys.path.insert(0,'/home/nutanix/ovnql')
    from ovnql.cli import make_engine, shared
    opts,_ = shared().parse_known_args(['show','rule-count'])
    eng = make_engine(opts)
    data = eng.fetch([
        ('ovn_nb','ACL'), ('ovn_nb','Port_Group'), ('ovn_nb','Logical_Switch_Port'),
        ('ovn_nb','Address_Set'), ('ovn_nb','NB_Global'), ('ovn_sb','Chassis'), ('ovn_sb','Port_Binding')
    ])
    return data, eng

def main():
    data,_ = fetch()
    acls = data[('ovn_nb','ACL')]
    pgs = data[('ovn_nb','Port_Group')]
    lsps = data[('ovn_nb','Logical_Switch_Port')]
    ass = data[('ovn_nb','Address_Set')]
    # build indices
    pg_by_uuid = {p['_uuid']: p for p in pgs}
    acl_by_uuid = {a['_uuid']: a for a in acls}
    lsp_by_uuid = {l['_uuid']: l for l in lsps}
    # LSPs that are VMs: type == '' and not router/localnet, has addresses with MAC
    vm_lsps = [l for l in lsps if (l.get('type') in ('', None)) and not l.get('name','').startswith('child-port')]
    # PG membership
    pg_by_lsp = collections.defaultdict(list)
    for pg in pgs:
        for pid in (pg.get('ports') or []):
            pg_by_lsp[pid].append(pg['_uuid'])
    # Address_Set family
    as_family = {}
    for aset in ass:
        name = aset.get('name','')
        addrs = aset.get('addresses') or []
        has_v4 = any('.' in a for a in addrs)
        has_v6 = any(':' in a for a in addrs)
        if has_v6 and not has_v4:
            as_family[name] = 'ip6'
        elif has_v4 and not has_v6:
            as_family[name] = 'ip4'
        elif has_v4 and has_v6:
            as_family[name] = 'both'
        else:
            as_family[name] = 'unknown'
    # quick: build key = (frozenset({lspA,lspB}), family) -> acl list
    # For demo, take hottest host's VMs: pick PG with max ACLs -> its LSPs
    # hottest PG from live: port_group_00ced450 nACL12, but pick top 2 VM LSPs by ACL count
    # Count ACLs per LSP via PG membership
    lsp_acl_count = {}
    for lsp in vm_lsps:
        uuid = lsp['_uuid']
        cnt = 0
        for pg_uuid in pg_by_lsp.get(uuid, []):
            pg = pg_by_uuid[pg_uuid]
            cnt += len(pg.get('acls') or [])
        lsp_acl_count[uuid] = cnt
    top = sorted(lsp_acl_count.items(), key=lambda x: x[1], reverse=True)[:8]
    print(f"top LSPs by ACL count: {[(lsp_by_uuid[u]['name'][:20],c) for u,c in top]}", file=sys.stderr)
    # generate keys for top N=4 VMs pairwise (6 pairs) x 2 families = 12 keys
    top_uuids = [u for u,_ in top[:4]]
    # port regex
    port_re = re.compile(r'tcp\.dst\s*==\s*(\d+)|udp\.dst\s*==\s*(\d+)', re.I)
    ip4_re = re.compile(r'ip4')
    ip6_re = re.compile(r'ip6')
    out_path = Path("tools/traffic/traffic.enriched.csv")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(["key","family","src","dst","slice","direction","acl_uuid","priority","action","label","rule_description","match","dest_port","proto","any_none","connected","both_secured","p_level"])
        for i,a_uuid in enumerate(top_uuids):
            for b_uuid in top_uuids[i+1:]:
                a_name = lsp_by_uuid[a_uuid].get('name','')
                b_name = lsp_by_uuid[b_uuid].get('name','')
                key_str = f"{{{a_name}<->{b_name}}}"
                for family in ('ip4','ip6'):
                    # collect ACLs for this pair+family
                    for pg_uuid in set(pg_by_lsp.get(a_uuid,[]) + pg_by_lsp.get(b_uuid,[])):
                        pg = pg_by_uuid[pg_uuid]
                        for acl_uuid in (pg.get('acls') or []):
                            acl = acl_by_uuid.get(acl_uuid)
                            if not acl: continue
                            match = acl.get('match','') or ''
                            # family filter: match must contain ip4 or ip6 accordingly; '1 && outport' is any -> include both
                            is_v4 = 'ip4' in match
                            is_v6 = 'ip6' in match
                            is_any = '1 &&' in match and not is_v4 and not is_v6
                            if family=='ip4' and is_v6 and not is_any:
                                continue
                            if family=='ip6' and is_v4 and not is_any:
                                continue
                            # slice
                            has_dst = 'ip4.dst' in match or 'ip6.dst' in match or 'tcp.dst' in match
                            has_src = 'ip4.src' in match or 'ip6.src' in match
                            if has_dst and has_src:
                                slice_ = 'src->dst'
                            elif not has_dst and not has_src:
                                slice_ = 'src->any' if acl.get('direction')=='from-lport' else 'any->dst'
                            elif has_dst:
                                slice_ = 'src->dst'
                            else:
                                slice_ = 'src->any'
                            # port
                            m = port_re.search(match)
                            dest_port = m.group(1) or m.group(2) if m else ''
                            proto = 'tcp' if 'tcp' in match else 'udp' if 'udp' in match else 'icmp' if 'icmp' in match else ''
                            # both secured?
                            both_secured = 'yes' if (pg_by_lsp.get(a_uuid) and pg_by_lsp.get(b_uuid)) else 'no'
                            # connected = same PG?
                            connected = 'yes' if set(pg_by_lsp.get(a_uuid,[])) & set(pg_by_lsp.get(b_uuid,[])) else 'no'
                            label = (acl.get('external_ids') or {}).get('security_group_rule','') or pg.get('name','')
                            w.writerow([key_str, family, a_name, b_name, slice_, acl.get('direction',''), acl_uuid[:8], acl.get('priority',''), acl.get('action',''), label, match[:120], match[:200], dest_port, proto, slice_, connected, both_secured, ''])
                    # add src->none / none->dst rows (default drop) if no specific
                    w.writerow([key_str, family, a_name, b_name, 'src->none', 'from-lport', '', '', 'drop', 'default', 'NB_Global default drop', '', '', '', 'none', connected, both_secured, ''])
    print(f"wrote {out_path}", file=sys.stderr)
    # also print sample
    with open(out_path) as f:
        rows=list(csv.reader(f))
        print(f"rows {len(rows)-1} keys ~ {len(top_uuids)*(len(top_uuids)-1)//2*2}", file=sys.stderr)
        for r in rows[1:6]:
            print(r[:8], file=sys.stderr)

if __name__ == '__main__':
    main()
