#!/usr/bin/env python3
"""enrich_v3 — live OVN NB/SB + IDF provenance, exhaustive port combos per {A,B,family}
with elaborate why: which policies involved, what without overriding, what changed with it.
Label grammar: <high>_overriding_<second>__<final> e.g. quarant_overriding_app__allow, isol_overriding_app__deny
"""
import argparse
import csv
import re
import sys
from pathlib import Path
from collections import defaultdict

# CLI for exhaustive vs hottest subset
_parser = argparse.ArgumentParser(add_help=False)
_parser.add_argument('--all', action='store_true', help='generate all VM pairs')
_parser.add_argument('--top', type=int, default=None, help='top N hottest VMs by ACL count')
_parser.add_argument('--limit-pairs', type=int, default=None, help='cap pairs for testing')
_parser.add_argument('--shard', type=int, default=None, help='shard index 0..num-shards-1')
_parser.add_argument('--num-shards', type=int, default=None, help='total shards')
_args, _unknown = _parser.parse_known_args()
# default: --all unless top specified; for backward compat if neither, generate all per user request
_GENERATE_ALL = _args.all or (_args.top is None)
_TOP_N = _args.top
_LIMIT_PAIRS = _args.limit_pairs
_SHARD = _args.shard
_NUM_SHARDS = _args.num_shards

# ------------------------------------------------------------------ adaptive imports (PC vs local layout)
def get_engine():
    for base in ('/home/nutanix', '/home/nutanix/ovnql', '/home/rakeshkumar.r', '/home/rakeshkumar.r/ovnql'):
        try:
            if base not in sys.path:
                sys.path.insert(0, base)
            import ovnql.cli as c  # type: ignore
            from ovnql.handlers.hierarchy import _parse_uuid, _parse_uuid_set, _map_get  # type: ignore
            # verify hierarchy exists
            return c, _parse_uuid, _parse_uuid_set, _map_get
        except Exception as e:
            # print for debug on failure
            # print(f"try base {base} fail {e}", file=sys.stderr)
            continue
    # fallback flat (should not happen)
    try:
        import cli as c  # type: ignore
        from handlers.hierarchy import _parse_uuid, _parse_uuid_set, _map_get  # type: ignore
        return c, _parse_uuid, _parse_uuid_set, _map_get
    except Exception as e:
        print(f"engine import failed: {e}", file=sys.stderr)
        raise

c, _parse_uuid, _parse_uuid_set, _map_get = get_engine()

opts, _ = c.shared().parse_known_args(['show', 'rule-count'])
eng = c.make_engine(opts)
data = eng.fetch([('ovn_nb', 'ACL'), ('ovn_nb', 'Port_Group'), ('ovn_nb', 'Logical_Switch_Port'),
                  ('ovn_nb', 'Logical_Switch'), ('ovn_nb', 'Address_Set'), ('ovn_nb', 'NB_Global'),
                  ('ovn_nb', 'Logical_Router')])
acls = data[('ovn_nb', 'ACL')]
pgs = data[('ovn_nb', 'Port_Group')]
lsps = data[('ovn_nb', 'Logical_Switch_Port')]
ass = data[('ovn_nb', 'Address_Set')]

# IDF provenance for PG->policy short name (best effort)
prov = {}
idf = {}
_has_enforce_policy = True
_has_monitor_policy = False
try:
    try:
        from ovnql.idf import IdfSource  # packaged
        from ovnql.verify_portsets import collect_all_port_sets, POLICY_MODE_NAME
    except Exception:
        from idf import IdfSource  # flat
        from verify_portsets import collect_all_port_sets, POLICY_MODE_NAME
    idf = IdfSource().load()
    res = collect_all_port_sets(idf)
    prov = res.get('provenance_map') or {}
    # IDF mode-aware: determine which enforcement bands are actually present
    # mode 0=kSave 1=kMonitor 2=kApply(enforce) 3=kSave
    try:
        _mode_counts = {}
        for _row in (idf.get("_raw") or {}).get("network_security_policy") or []:
            _m = _row.get("mode")
            _mode_name = POLICY_MODE_NAME.get(int(str(_m).strip()) if str(_m).strip().isdigit() else -1, str(_m))
            _mode_counts[_mode_name] = _mode_counts.get(_mode_name, 0) + 1
        _has_enforce_policy = _mode_counts.get("kApply", 0) > 0
        _has_monitor_policy = _mode_counts.get("kMonitor", 0) > 0
        print(f"IDF mode counts {_mode_counts} enforce={_has_enforce_policy} monitor={_has_monitor_policy}", file=sys.stderr)
        # safety: if no policies at all, keep both (demo mode)
        if not _mode_counts:
            _has_enforce_policy = True
            _has_monitor_policy = True
    except Exception as _e:
        print(f"IDF mode detection fail {_e}", file=sys.stderr)
        _has_enforce_policy = True
        _has_monitor_policy = False
    print(f"IDF provenance PGs {len(prov)}", file=sys.stderr)
except Exception as e:
    print(f"IDF load fail {e} — continuing without policy names", file=sys.stderr)
    prov = {}
    idf = {}
    _has_enforce_policy = True
    _has_monitor_policy = False


pg_map = {}
pg_acls = {}
for pg in pgs:
    n = pg.get('name')
    if n:
        pg_map[n] = pg
        pg_acls[n] = _parse_uuid_set(pg.get('acls'))

acl_by_uuid = { _parse_uuid(a['_uuid']): a for a in acls if _parse_uuid(a['_uuid']) }
as_by_name = { a['name']: a for a in ass }

RANK_TABLE = [
    (14, "DHCP/DNS system", [31500]),
    (13, "QS Enforce", [1097, 1095]),
    (12, "QF intra Enforce", [1092, 1090]),
    (11, "QF inter Enforce", [1080]),
    (10, "SS intra Enforce", [1077]),
    (9, "SS inter Enforce", [1075, 1074]),
    (8, "Isolation Enforce", [1073, 1071]),
    (7, "Flex intra Enforce", [1065]),
    (6, "Flex inter Enforce", [1064, 1060]),
    (5, "App intra Enforce", [1055, 1052, 1050]),
    (4, "App inter Enforce", [1047, 1045]),
    (3, "QF intra Monitor", [1005]),
    (2, "QF inter Monitor", [1004]),
    (1, "SS intra Monitor", [1001]),
    (0, "SS inter/App Monitor", [1000]),
]
PRIO_TO_TIER = {}
for _, tier_name, prios in RANK_TABLE:
    for p in prios:
        PRIO_TO_TIER[p] = tier_name
def tier_of(prio): return PRIO_TO_TIER.get(int(prio), f"prio {prio}")
# short code per priority: user asked ss_inter_e, qf_intra_e etc
PRIO_TO_CODE = {
    31500: "sys",
    1097: "qs_e", 1095: "qs_e",
    1092: "qf_intra_e", 1090: "qf_intra_e",
    1080: "qf_inter_e",
    1077: "ss_intra_e",
    1075: "ss_inter_e", 1074: "ss_inter_e",
    1073: "isol_e", 1071: "isol_e",
    1065: "flex_intra_e",
    1064: "flex_inter_e", 1060: "flex_inter_e",
    1055: "app_intra_e", 1052: "app_intra_e", 1050: "app_intra_e",
    1047: "app_inter_e", 1045: "app_inter_e",
    1005: "qf_intra_m",
    1004: "qf_inter_m",
    1001: "ss_intra_m",
    1000: "ss_inter_m",
}
def prio_code(prio):
    try: return PRIO_TO_CODE.get(int(prio), f"p{int(prio)}")
    except: return str(prio)

# rank lookup for shortlisting (14 sys .. 0 monitor)
PRIO_TO_RANK = {}
for _rank, _label, _prios in RANK_TABLE:
    for _p in _prios:
        PRIO_TO_RANK[_p] = _rank
def rank_of(prio):
    try: return PRIO_TO_RANK.get(int(prio), -1)
    except: return -1

# P-level weights for bug-weighted send order: P0 NF 100 > P1 same-port multi-prio 90 > P2 cross-port override 80 > P3 single 10 > default_drop 0
P_WEIGHT = {"P0": 100, "P1": 90, "P2": 80, "P3": 10, "P3-default": 0}

def short_name(long_name: str) -> str:
    ln = (long_name or '').lower()
    if 'quarantine' in ln:
        if 'strict' in ln:
            return 'quarant_strict'
        if 'forensic' in ln:
            return 'quarant_forensic'
        return 'quarant'
    if 'isolation' in ln or ln.startswith('isol') or '_isol' in ln:
        if 'global_multi' in ln:
            return 'isol_global'
        if 'vlan_two' in ln or 'two_env' in ln:
            return 'isol_vlan'
        if 'vpc2_multi' in ln:
            return 'isol_vpc2'
        return 'isol'
    if 'shared_service' in ln:
        if 'global' in ln:
            return 'ss_global'
        if 'vlan' in ln:
            return 'ss_vlan'
        if 'vpc2' in ln or 'vpc1_vpc2' in ln:
            return 'ss_vpc2'
        if 'vpc1' in ln:
            return 'ss_vpc'
        return 'ss'
    if 'app_policy' in ln:
        if 'global' in ln:
            if 'app_policy_2' in ln:
                return 'app_global2'
            return 'app_global'
        if 'vlan' in ln:
            if '_with_nf' in ln:
                return 'app_vlan_nf'
            if 'without_nf' in ln:
                return 'app_vlan'
            return 'app_vlan'
        if 'vpc1_vpc2' in ln:
            return 'app_vpc2'
        if 'vpc1' in ln:
            return 'app_vpc'
        return 'app'
    if 'vdi' in ln:
        if 'global' in ln:
            return 'app_global_vdi'
        if 'vlan' in ln:
            return 'app_vlan_vdi'
        return 'app_vdi'
    return ln.replace('pc1_', '').replace('pc_', '').replace(' ', '_')[:28] or 'unknown'

pg_to_pols_short = {}
pg_to_pols_long = {}
for low, plist in prov.items():
    pg_name = 'port_group_' + low.replace('-', '_')
    for pr in plist:
        nm = pr.get('policy_name') or ''
        pu = pr.get('policy_uuid') or ''
        ptype = pr.get('policy_type') or ''
        sh = short_name(nm)
        pg_to_pols_short.setdefault(pg_name, set()).add(sh)
        pg_to_pols_long.setdefault(pg_name, set()).add((nm, pu, ptype))

# LSP -> PGs
port_to_pgs = defaultdict(set)
lsp_uuid_to_name = {}
for l in lsps:
    uid = _parse_uuid(l['_uuid'])
    if uid:
        lsp_uuid_to_name[uid] = l['name']
for pg in pgs:
    n = pg.get('name')
    for pu in _parse_uuid_set(pg.get('ports')):
        lname = lsp_uuid_to_name.get(pu)
        if lname:
            port_to_pgs[lname].add(n)

vm_lsps = [l for l in lsps if (l.get('type') in ('', None)) and not l.get('name', '').startswith('child-port')]

lsp_acl_count = {}
for l in vm_lsps:
    name = l.get('name')
    cnt = sum(len(pg_acls.get(pg, [])) for pg in port_to_pgs.get(name, []))
    lsp_acl_count[name] = cnt
# select which LSPs to generate: --all or --top N
if _GENERATE_ALL and _TOP_N is None:
    # all VM LSPs sorted hottest first for deterministic pair order + shortlisting
    sorted_all = sorted(lsp_acl_count.items(), key=lambda x: -x[1])
    top_names = sorted_all
    print(f"mode=all LSPs {len(top_names)} hottest: {top_names[:8]}...", file=sys.stderr)
elif _TOP_N is not None:
    top_names = sorted(lsp_acl_count.items(), key=lambda x: -x[1])[:_TOP_N]
    print(f"mode=top{_TOP_N} LSPs {top_names}", file=sys.stderr)
else:
    top_names = sorted(lsp_acl_count.items(), key=lambda x: -x[1])[:4]
    print(f"mode=top4 default LSPs {top_names}", file=sys.stderr)

top_uuids = []
name_to_uuid = {}
for name, _ in top_names:
    for l in vm_lsps:
        if l['name'] == name:
            uid = _parse_uuid(l['_uuid'])
            top_uuids.append(uid)
            name_to_uuid[name] = uid
            break
# also build uuid->name for fast lookup
uuid_to_name = { _parse_uuid(l['_uuid']): l['name'] for l in vm_lsps }

# collect IPs per LSP
lsp_ips = defaultdict(list)
for l in vm_lsps:
    for addr in (l.get('addresses') or []):
        for tok in str(addr).split():
            if re.match(r'^\d+\.\d+\.\d+\.\d+(/\d+)?$', tok) or (':' in tok and tok.count(':') >= 2 and len(tok) > 6):
                if tok.count(':') == 5 and len(tok) == 17:
                    continue
                lsp_ips[l['name']].append(tok)
as_ref_re = re.compile(r'\$([a-zA-Z0-9_]+)')
for pg in pgs:
    n = pg.get('name')
    for aid in _parse_uuid_set(pg.get('acls')):
        acl = acl_by_uuid.get(aid)
        if not acl:
            continue
        m = acl.get('match') or ''
        for as_name in as_ref_re.findall(m):
            aset = as_by_name.get(as_name)
            if not aset:
                continue
            for ip in (aset.get('addresses') or []):
                for lsp_name in [k for k, v in port_to_pgs.items() if n in v]:
                    if ip not in lsp_ips[lsp_name]:
                        lsp_ips[lsp_name].append(ip)

def ip_for_lsp(lsp_name, family):
    for ip in lsp_ips.get(lsp_name, []):
        clean = ip.split('/')[0]
        if family == 'ip4' and '.' in clean and ':' not in clean:
            return clean
        if family == 'ip6' and ':' in clean:
            return clean
    for ip in lsp_ips.get(lsp_name, []):
        if family == 'ip4' and '.' in ip:
            return ip.split('/')[0]
        if family == 'ip6' and ':' in ip:
            return ip.split('/')[0]
    return 'unknown'

range_re = re.compile(r'tcp\.dst\s*>=\s*(\d+)\s*&&\s*tcp\.dst\s*<=\s*(\d+)|udp\.dst\s*>=\s*(\d+)\s*&&\s*udp\.dst\s*<=\s*(\d+)', re.I)
single_re = re.compile(r'tcp\.dst\s*==\s*(\d+)|udp\.dst\s*==\s*(\d+)', re.I)

def expand_ports(match: str):
    pts = set()
    for m in range_re.finditer(match):
        g = m.groups()
        if g[0] and g[1]:
            lo, hi = int(g[0]), int(g[1])
            # treat 0-65535 or any range >100 ports as wildcard (any)
            if lo == 0 and hi == 65535:
                continue
            if hi - lo > 100:
                continue
            for p in range(lo, hi+1):
                if 1 <= p <= 65535:
                    pts.add(p)
        if g[2] and g[3]:
            lo, hi = int(g[2]), int(g[3])
            if lo == 0 and hi == 65535:
                continue
            if hi - lo > 100:
                continue
            for p in range(lo, hi+1):
                if 1 <= p <= 65535:
                    pts.add(p)
    for m in single_re.finditer(match):
        if m.group(1):
            pts.add(int(m.group(1)))
        if m.group(2):
            pts.add(int(m.group(2)))
    return pts

# global distinct ports for fallback when no small-range ports on a key (large-range wildcard only)
# mode-aware: only ports from allowed enforcement bands
global_ports = set()
for _a in acls:
    _pr = _a.get('priority')
    if _pr in (1000, 1001, 1004, 1005) and not _has_monitor_policy:
        continue
    if _pr in (1097, 1095, 1092, 1090, 1080, 1077, 1075, 1074, 1073, 1071, 1055, 1052, 1050, 1047, 1045) and not _has_enforce_policy:
        continue
    _m = _a.get('match') or ''
    _pts = expand_ports(_m)
    if _pts:
        global_ports.update(_pts)
global_ports = sorted(global_ports) if global_ports else [9001, 9002, 9003]
if len(global_ports) > 30:
    global_ports = sorted(global_ports)[:30]
print(f"global_ports {len(global_ports)} {global_ports[:10]}...", file=sys.stderr)

# output path: prefer PC path if exists, else local repo path
base_candidates = [Path("/home/nutanix/ovnql/tools/traffic/traffic.enriched.csv"),
              Path("/home/rakeshkumar.r/ovnql/tools/traffic/traffic.enriched.csv")]
out = None
for p in base_candidates:
    if p.parent.exists():
        out = p
        break
if out is None:
    out = Path("traffic.enriched.csv")
if _SHARD is not None and _NUM_SHARDS:
    out = out.with_name(f"traffic.enriched.shard{_SHARD}.csv")
    print(f"shard {_SHARD}/{_NUM_SHARDS} -> {out}", file=sys.stderr)
out.parent.mkdir(parents=True, exist_ok=True)

cols = ["key","family","src","dst","slice","direction","priority","priority_code","action","label","multi_card","dest_port","proto","src_ip","dst_ip","scenario_label","simple_reason","p_level","overriding_chain",
        "combo","action_chain","top_action","rank","pair_heat","traffic_prio","verdict","send_order"]
all_rows = []
with open(out, 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(cols)
    total = 0
    pair_cnt = 0
    all_pairs = [(top_uuids[i], top_uuids[j]) for i in range(len(top_uuids)) for j in range(i+1, len(top_uuids))]
    if _LIMIT_PAIRS:
        all_pairs = all_pairs[:_LIMIT_PAIRS]
    if _SHARD is not None and _NUM_SHARDS:
        _chunk = (len(all_pairs) + _NUM_SHARDS - 1) // _NUM_SHARDS
        _s, _e = _SHARD * _chunk, min((_SHARD+1)*_chunk, len(all_pairs))
        print(f"shard slice {_s}:{_e} of {len(all_pairs)} ({_e-_s} pairs)", file=sys.stderr)
        all_pairs = all_pairs[_s:_e]
    for a_uuid, b_uuid in all_pairs:
        pair_cnt += 1
        a_lsp_name = uuid_to_name.get(a_uuid) or next((l['name'] for l in vm_lsps if _parse_uuid(l['_uuid']) == a_uuid), a_uuid)
        b_lsp_name = uuid_to_name.get(b_uuid) or next((l['name'] for l in vm_lsps if _parse_uuid(l['_uuid']) == b_uuid), b_uuid)
        # pair heat for shortlisting: sum ACL counts of both VMs (hottest pairs first)
        pair_heat = lsp_acl_count.get(a_lsp_name, 0) + lsp_acl_count.get(b_lsp_name, 0)
        key_str = f"{{{a_lsp_name}<->{b_lsp_name}}}"
        pgsA = port_to_pgs.get(a_lsp_name, set())
        pgsB = port_to_pgs.get(b_lsp_name, set())
        union_pgs = pgsA | pgsB
        both_secured = 'yes' if pgsA and pgsB else 'no'
        connected = 'yes' if pgsA & pgsB else 'no'
        for family in ('ip4', 'ip6'):
                sip = ip_for_lsp(a_lsp_name, family)
                dip = ip_for_lsp(b_lsp_name, family)
                vm_src_ips = ";".join(lsp_ips.get(a_lsp_name, [])[:6]) or "unknown"
                vm_dst_ips = ";".join(lsp_ips.get(b_lsp_name, [])[:6]) or "unknown"
                cand = []
                for pg in union_pgs:
                    pols_short = pg_to_pols_short.get(pg, set())
                    pols_long = pg_to_pols_long.get(pg, set())
                    for aid in pg_acls.get(pg, []):
                        acl = acl_by_uuid.get(aid)
                        if not acl:
                            continue
                        # fix: flex vs ss together was mixing src and dst PGs for same direction
                        # from-lport ACLs only matter on src's PGs, to-lport only on dst's PGs
                        dirc = acl.get('direction')
                        if dirc == 'from-lport' and pg not in pgsA:
                            continue
                        if dirc == 'to-lport' and pg not in pgsB:
                            continue
                        # PC is in app mode (qs,qf,ss,iso,app) — flex is mutually exclusive, drop it
                        pr = acl.get('priority')
                        # PC is in app mode — flex mutually exclusive
                        if pr in (1065, 1064, 1060):
                            continue
                        # IDF mode-aware: skip monitor prios when no monitor policy, skip enforce when no enforce
                        if pr in (1000, 1001, 1004, 1005) and not _has_monitor_policy:
                            continue
                        if pr in (1097, 1095, 1092, 1090, 1080, 1077, 1075, 1074, 1073, 1071, 1055, 1052, 1050, 1047, 1045) and not _has_enforce_policy:
                            continue
                        m = acl.get('match') or ''
                        is_v4 = 'ip4' in m
                        is_v6 = 'ip6' in m
                        is_any = '1 &&' in m and not is_v4 and not is_v6
                        if family == 'ip4' and is_v6 and not is_v4 and not is_any:
                            continue
                        if family == 'ip6' and is_v4 and not is_v6 and not is_any:
                            continue
                        pts = expand_ports(m)
                        proto = 'tcp' if 'tcp' in m else 'udp' if 'udp' in m else 'icmp' if 'icmp' in m.lower() else 'ip'
                        if not pts:
                            cand.append((aid, acl, m, None, proto, pg, pols_short, pols_long))
                        else:
                            for pt in pts:
                                cand.append((aid, acl, m, pt, proto, pg, pols_short, pols_long))
                distinct_ports = sorted({pt for _, _, _, pt, _, _, _, _ in cand if pt is not None})
                any_entries = [(aid, acl, m, pt, proto, pg, shorts, lng) for aid, acl, m, pt, proto, pg, shorts, lng in cand if pt is None]
                spec_entries = [(aid, acl, m, pt, proto, pg, shorts, lng) for aid, acl, m, pt, proto, pg, shorts, lng in cand if pt is not None]
                group_map = defaultdict(list)
                if distinct_ports:
                    # per-port groups: specific port ACLs + any ACLs that match same direction/proto (or ip wildcard)
                    for pt in distinct_ports:
                        for aid, acl, m, pt2, proto, pg, shorts, lng in spec_entries:
                            if pt2 == pt:
                                gkey = (acl.get('direction') or 'unknown', proto, pt)
                                group_map[gkey].append((aid, acl, m, pt2, proto, pg, shorts, lng))
                        for aid, acl, m, _, proto_a, pg, shorts, lng in any_entries:
                            dirc = acl.get('direction') or 'unknown'
                            # any ip matches every proto, otherwise proto must match
                            for gkey in list(group_map.keys()):
                                if gkey[0] == dirc and gkey[2] == pt and (proto_a == 'ip' or proto_a == gkey[1]):
                                    group_map[gkey].append((aid, acl, m, None, proto_a, pg, shorts, lng))
                            # also create group if no specific for that proto/dir yet but any exists
                            # e.g. any tcp with no specific tcp ports — will be handled in else branch below if distinct_ports empty for that proto
                    # any that still have no specific for their proto/dir -> keep as any (won't be merged)
                    # handled below
                else:
                    # no specific ports — be very specific: use global concrete ports, not 'any'
                    fallback_ports = global_ports if global_ports else ([9001, 9002, 9003] if family == 'ip4' else [9001])
                    # for ip6, filter to ports that make sense but keep representative
                    if family == 'ip6' and len(fallback_ports) > 10:
                        fallback_ports = fallback_ports[:10]
                    for aid, acl, m, pt, proto, pg, shorts, lng in cand:
                        dirc = acl.get('direction') or 'unknown'
                        pproto = proto if proto != 'ip' else 'tcp'
                        for fp in fallback_ports:
                            gkey = (dirc, pproto, fp)
                            group_map[gkey].append((aid, acl, m, fp, pproto, pg, shorts, lng))
                for gkey, lst in group_map.items():
                    direction, proto_g, port_g = gkey
                    # tie-breaker: OVN northd sorts ACLs by priority desc, then by _uuid asc for determinism
                    # previously only priority — caused nondeterministic winner on same-prio ties (e.g. 1050 allows)
                    sorted_lst = sorted(lst, key=lambda x: (-int(x[1].get('priority') or 0), str(x[1].get('_uuid') or x[0])))
                    top_acl = sorted_lst[0][1]
                    top_pg = sorted_lst[0][5]
                    second_acl = sorted_lst[1][1] if len(sorted_lst) > 1 else None
                    second_pg = sorted_lst[1][5] if len(sorted_lst) > 1 else None
                    # build single aligned chain: one entry per distinct prio in verdict order, with policy label
                    prio_chain = []
                    chain_shorts = []
                    prio_vals = []
                    seen_prio = set()
                    has_enforce = any((ac2.get('priority') or 0) >= 1045 for _, ac2, _, _, _, _, _, _ in sorted_lst)
                    for _, ac2, _, _, _, pg2, sh2, _ in sorted_lst:
                        pr = ac2.get('priority') or 0
                        if has_enforce and pr < 1045 and pr in (1000,1001,1004,1005):
                            continue
                        if pr == 0:
                            continue
                        pc = prio_code(pr)
                        if pc in seen_prio:
                            continue
                        seen_prio.add(pc)
                        prio_chain.append(pc)
                        prio_vals.append(pr)
                        sh_str = "/".join(sorted(sh2)) if sh2 else pg2.replace('port_group_', '')[:16]
                        chain_shorts.append(sh_str)
                    label_shorts = prio_chain[:3]
                    final_action = top_acl.get('action') or 'unknown'
                    if 'allow' in final_action:
                        final_norm = 'allow'
                    elif 'drop' in final_action:
                        final_norm = 'deny'
                    else:
                        final_norm = final_action
                    if len(prio_chain) > 1:
                        scenario_label = "_over_".join(prio_chain) + f"__{final_norm}"
                    else:
                        scenario_label = f"{prio_chain[0]}__{final_norm}" if prio_chain else f"__{final_norm}"
                    # keep full policy chain for overriding_chain too + prio list
                    overriding_chain = " > ".join([f"{chain_shorts[i]}({prio_chain[i]}={prio_vals[i]})" for i in range(len(prio_chain))])
                    prio_list_str = " > ".join([f"{prio_code(a.get('priority'))}={a.get('priority')}({tier_of(a.get('priority'))})" for _,a,_,_,_,_,_,_ in sorted_lst])
                    policies_involved = ";".join(sorted({",".join(sorted(s)) for _, _, _, _, _, _, s, _ in sorted_lst if s}))
                    # precompute per-pair policy sets for reason
                    a_set = set()
                    for pg in pgsA:
                        s = pg_to_pols_long.get(pg)
                        if s:
                            a_set.add(short_name(next(iter(s))[0]))
                        else:
                            a_set.add(pg[:18])
                    b_set = set()
                    for pg in pgsB:
                        s = pg_to_pols_long.get(pg)
                        if s:
                            b_set.add(short_name(next(iter(s))[0]))
                        else:
                            b_set.add(pg[:18])
                    a_shorts_str = ",".join(sorted(a_set)[:4])
                    b_shorts_str = ",".join(sorted(b_set)[:4])
                    for aid, acl, m, pt, proto, pg, shorts, lng in sorted_lst:
                        prio = acl.get('priority')
                        act = acl.get('action')
                        dirn = acl.get('direction')
                        label_orig = (acl.get('external_ids') and _map_get(acl.get('external_ids')).get('security_group_rule')) or pg
                        # 2-place + connected elaboration
                        if both_secured == 'yes':
                            place_expl = (f"Both VMs secured — A {a_lsp_name} has {len(pgsA)} PGs [{a_shorts_str}] and B {b_lsp_name} has {len(pgsB)} PGs [{b_shorts_str}]. "
                                          f"Why 2-place: OVN enforces in two HVs. First, sender HV must pass ls_in_acl (from-lport): inport==@PG(A) && {family} && match. "
                                          f"Second, receiver HV must pass ls_out_acl (to-lport): outport==@PG(B) && {family} && match. "
                                          f"Packet ALLOW only if BOTH HVs have an allow that matches this 5-tuple. One HV deny = packet DENY even if other allows. ")
                        else:
                            place_expl = f"Only one VM secured (PGs A={len(pgsA)} B={len(pgsB)}) — single-sided check; other side has no SG so any->none default applies. "
                        if connected == 'yes':
                            shared = pgsA & pgsB
                            conn_expl = (f"VMs are Connected via shared PG(s) {shared}. Why it matters: same policy covers both VMs, so the same ACL priority must be present on both HVs for ALLOW. "
                                         f"If shared PG has prio 1050 allow on port {port_g}, both sender and receiver will see it; if one HV lacks it, 2-place fails. "
                                         f"This is 'both VMs secured AND connected' — test must verify ls_in_acl AND ls_out_acl both allow. ")
                        else:
                            conn_expl = (f"VMs are NOT connected (PG(A)∩PG(B)=∅, no shared Address_Set). Why it matters: no single policy covers both, so each VM is governed by its own PGs. "
                                         f"A->B goes through A PGs at sender and B PGs at receiver, which may have different prio chains. "
                                         f"Decision falls to any/none slices if no allow matches; default is NB_Global default drop (prio 0) plus explicit drop 1045/1001. "
                                         f"Must test both connected and not-connected to prove OVN correctly isolates cross-policy. ")
                        if len(sorted_lst) > 1:
                            if acl == top_acl:
                                sec_prio = second_acl.get('priority')
                                sec_act = second_acl.get('action')
                                sec_pg = second_pg
                                sec_shorts = "/".join(sorted(pg_to_pols_short.get(sec_pg, set()))) or sec_pg[:16]
                                top_shorts_str = "/".join(sorted(shorts)) or pg[:16]
                                override_story = (f"Which policies involved: this 5-tuple ({family} {proto_g} port {port_g} dir {dirn}) is contested by {len(chain_shorts)} policies in prio order: {overriding_chain}. "
                                                  f"Highest priority wins — this ACL prio {prio} {act} at PG {pg} [{top_shorts_str}] overrides prio {sec_prio} {sec_act} at PG {sec_pg} [{sec_shorts}]. "
                                                  f"Without overriding policy: remove this top ACL, next winner is prio {sec_prio} {sec_act} from {sec_pg} [{sec_shorts}] via match `{second_acl.get('match','')[:160]}` — that rule alone would decide, so packet would be {'ALLOW' if 'allow' in (sec_act or '') else 'DENY'}. "
                                                  f"With overriding policy: top prio {prio} outranks {sec_prio} (OVN higher number wins within tier; 1077>1073, 1050>1045, etc.), so packet is {'ALLOW' if 'allow' in (act or '') else 'DENY'} at {dirn}. "
                                                  f"Why test both: to prove priority arbiter and shadowing is per-port. Same key tested on complementary port where overriding PG has no ACL proves complement override — e.g., isol covers 9002 but not 9001, so 9001 must still allow to prove isol scope. "
                                                  f"Plain: App says both VMs should talk on selected port {port_g}, Quarantine/Isol tells not to talk — here Quarantine prio {prio} wins over App prio {sec_prio}, so talk is blocked. ")
                            else:
                                top_prio = top_acl.get('priority')
                                top_act = top_acl.get('action')
                                top_pg_sh = "/".join(sorted(pg_to_pols_short.get(top_pg, set()))) or top_pg[:16]
                                override_story = (f"Shadowed — higher prio {top_prio} {top_act} at PG {top_pg} [{top_pg_sh}] wins over this ACL prio {prio} {act} at PG {pg}. "
                                                  f"Without overriding: this prio {prio} {act} would be winner and packet would be {'ALLOW' if 'allow' in (act or '') else 'DENY'}. "
                                                  f"With overriding: this row loses, packet follows top {top_prio} {top_act} = {'ALLOW' if 'allow' in (top_act or '') else 'DENY'}. "
                                                  f"Why keep shadowed row: proves per-port isolation — same VMs different port at same prio {prio} could be tie-break (OVN insertion order), so we keep both rows in same {{A,B,{family}}} key to force exhaustive port coverage. ")
                        else:
                            override_story = (f"No competing ACL at same (dir={dirn} proto={proto_g} port={port_g}) — this ACL prio {prio} {act} is sole decider for that 5-tuple. "
                                              f"Without it: packet would hit any/none slice (1 && outport==@PG) then NB_Global default drop (prio 0 + explicit drop 1045/1001) = DENY. "
                                              f"With it: prio {prio} {act} decides, packet is {'ALLOW' if 'allow' in (act or '') else 'DENY'}. "
                                              f"Tests straight-through P3 and single-ACL correctness. ")
                        if port_g != 'any':
                            slice_expl = (f"Slice: dest_port {port_g} {proto_g} is one of {len(distinct_ports)} distinct ports on this key — exhaustive per {{A,B,{family}}}. "
                                          f"Mutual-exclusive: port 9002 vs 9001 can have different verdicts (different ACLs, different prio chains). "
                                          f"Complement override: if isol/quarant ACL covers 9002 but not 9001, we must also test 9001 where App allow wins to prove isolation scope. "
                                          f"Direction slice: src->dst covers this exact dst; src->any covers 1 && outport==@PG (no dst filter); src->none is default drop. ")
                        else:
                            slice_expl = "Slice: any-port (match 1 && outport==@PG or no tcp.dst) — covers any destination; tests src->any/dst->any inside same key. "
                        # NF reason
                        nf_val = None
                        try:
                            nf_val = acl.get('network_function_group')
                        except Exception:
                            nf_val = None
                        if not nf_val:
                            try:
                                nf_val = _map_get(acl.get('external_ids')).get('network_function_group')
                            except Exception:
                                pass
                        if nf_val:
                            nf_reason = f"NF steering via network_function_group {nf_val} — packet redirected to service chain before ACL verdict; P0 proves NF bypass vs fallback."
                        else:
                            nf_reason = f"Native allow/deny (no NF) — App says talk on port {port_g}, Quarantine/Isol says do not talk; higher prio decides (see overriding story)."
                        # ----- simple human-readable reason (what user asked) -----
                        def _policy_name_for_pg(pg_name):
                            s = pg_to_pols_long.get(pg_name)
                            if s:
                                return next(iter(s))[0]
                            return pg_name
                        def _tier_expl(tier):
                            glos={
                                "QS Enforce":"Quarantine Strict Enforce — global block-all (highest, emergency quarantine)",
                                "QF intra Enforce":"Quarantine Forensic intra-VPC Enforce — quarantine inside same VPC",
                                "QF inter Enforce":"Quarantine Forensic inter-VPC Enforce — quarantine across different VPCs",
                                "SS intra Enforce":"Shared Service intra-VPC Enforce — shared service allowed inside same VPC (SS intra)",
                                "SS inter Enforce":"Shared Service inter-VPC Enforce — shared service allowed across different VPCs (SS inter)",
                                "Isolation Enforce":"Isolation — deny between isolated groups (blocks both VMs)",
                                "Flex intra Enforce":"Flex intra-VPC Enforce",
                                "Flex inter Enforce":"Flex inter-VPC Enforce",
                                "App intra Enforce":"App intra-VPC Enforce — app policy inside same VPC",
                                "App inter Enforce":"App inter-VPC Enforce — app policy across different VPCs",
                                "QF intra Monitor":"QF intra Monitor — observe only",
                                "QF inter Monitor":"QF inter Monitor — observe only",
                                "SS intra Monitor":"SS intra Monitor — observe only",
                                "SS inter/App Monitor":"SS inter / App Monitor — observe only",
                            }
                            return glos.get(tier, tier)
                        # intra vs inter helper
                        def _intra_inter_note(tier):
                            if 'intra' in tier.lower(): return "intra = same VPC, inter = different VPCs (derived from src VPC == dst VPC via atlas_port virtual_network_uuid)"
                            if 'inter' in tier.lower(): return "inter = different VPCs, intra = same VPC"
                            return "intra=same VPC, inter=different VPCs"
                        top_policy_name = _policy_name_for_pg(top_pg)
                        top_prio = top_acl.get('priority')
                        top_act_simple = 'ALLOW' if 'allow' in (top_acl.get('action') or '') else 'DENY'
                        top_tier = tier_of(top_prio) if top_prio is not None else "unknown"
                        second_policy_name = _policy_name_for_pg(second_pg) if second_pg else ''
                        second_prio = second_acl.get('priority') if second_acl else None
                        second_act_simple = ('ALLOW' if 'allow' in (second_acl.get('action') or '') else 'DENY') if second_acl else ''
                        second_tier = tier_of(second_prio) if second_prio is not None else ""
                        port_str = str(port_g) if port_g != 'any' else 'any port'
                        proto_str = proto_g.upper() if proto_g else 'IP'
                        if len(sorted_lst) == 1:
                            prio_tier = tier_of(prio)
                            simple_reason = (f"Traffic sent from {sip} (VM {a_lsp_name}) to {dip} (VM {b_lsp_name}) on {proto_str} port {port_str} "
                                           f"matches only one rule: priority {prio} ({prio_code(prio)} = {prio_tier}) ({_tier_expl(prio_tier)}; {_intra_inter_note(prio_tier)}) "
                                           f"policy '{_policy_name_for_pg(pg)}' ({'/'.join(sorted(shorts)) if shorts else pg[:16]}) action {act}. "
                                           f"No higher priority rule overrides it. Final result is {top_act_simple}.")
                        else:
                            if acl == top_acl:
                                simple_reason = (f"Traffic sent from {sip} (VM {a_lsp_name}) to {dip} (VM {b_lsp_name}) on {proto_str} port {port_str} "
                                               f"was evaluated against {len(chain_shorts)} matching policies in priority order: {overriding_chain}. "
                                               f"Highest priority {top_prio} ({prio_code(top_prio)} = {top_tier}) ({_tier_expl(top_tier)}) policy '{top_policy_name}' ({'/'.join(sorted(pg_to_pols_short.get(top_pg,set()))) or top_pg[:16]}) action {top_act_simple} "
                                               f"overrides lower priority {second_prio} ({prio_code(second_prio)} = {second_tier}) ({_tier_expl(second_tier)}) policy '{second_policy_name}' ({'/'.join(sorted(pg_to_pols_short.get(second_pg,set()))) or second_pg[:16]}) action {second_act_simple}. "
                                               f"Final result is {top_act_simple}. What is {top_prio}? {top_prio} is {prio_code(top_prio)} ({top_tier}) — {_tier_expl(top_tier)} ({_intra_inter_note(top_tier)}). "
                                               f"Without the overriding rule at priority {top_prio} ({prio_code(top_prio)}), the result would have been {second_act_simple} from priority {second_prio} ({prio_code(second_prio)}={second_tier}).")
                            else:
                                simple_reason = (f"Traffic sent from {sip} (VM {a_lsp_name}) to {dip} (VM {b_lsp_name}) on {proto_str} port {port_str} "
                                               f"also matches priority {prio} ({prio_code(prio)} = {tier_of(prio)}) ({_tier_expl(tier_of(prio))}) policy '{_policy_name_for_pg(pg)}' ({'/'.join(sorted(shorts)) if shorts else pg[:16]}) action {act}, "
                                               f"but it is overridden by higher priority {top_prio} ({prio_code(top_prio)} = {top_tier}) ({_tier_expl(top_tier)}) policy '{top_policy_name}' action {top_act_simple}. "
                                               f"So this lower rule does NOT decide — final remains {top_act_simple} from the higher priority. "
                                               f"What is {prio}? {prio} is {prio_code(prio)} ({tier_of(prio)}) ({_tier_expl(tier_of(prio))}). Without priority {top_prio} ({prio_code(top_prio)}={top_tier}), this rule at {prio} ({prio_code(prio)}={tier_of(prio)}) would have decided {('ALLOW' if 'allow' in (act or '') else 'DENY')}.")
                        reason = place_expl + conn_expl + slice_expl + override_story
                        reason += f" Family {family} separate key (ip4 10.35.136.x via AS vs ip6 fe80:: via AS, never merged). Direction {dirn} is {'sender HV from-lport' if 'from' in (dirn or '') else 'receiver HV to-lport' if 'to' in (dirn or '') else dirn} — 2-place check requires both HVs pass."
                        reason = reason.replace('\n', ' ').strip()
                        allow_deny_reason = f"{'ALLOW' if 'allow' in (act or '') else 'DENY'} by prio {prio} {dirn} final={final_norm} (top {top_acl.get('priority')} {top_acl.get('action')}) {'shadowed' if acl != top_acl else 'winner'}"
                        rule_desc = f"Prio {prio} {act} {dirn} via PG {pg} ({'/'.join(sorted(shorts)) if shorts else 'no-provenance'}) policy {';'.join([x[0] for x in lng]) if lng else ''} : {m[:280]}"
                        dest_port = str(port_g)  # now always specific, never 'any'
                        # bug-weighted P-level: P0 NF > P1 same-port multi-prio > P2 cross-port override > P3 single
                        is_nf = (nf_reason and 'NF steering' in nf_reason)
                        if is_nf:
                            p_level = 'P0'
                        elif len(sorted_lst) > 1:
                            p_level = 'P1'
                        elif len(chain_shorts) > 1:
                            p_level = 'P2'
                        else:
                            p_level = 'P3'
                        if prio == 0:
                            p_level = 'P3-default'
                        # winner's OVN label (ACL.external_ids:security_group_rule or PG name) — user asked OVN, not alias
                        top_ext = _map_get(top_acl.get('external_ids')) if top_acl.get('external_ids') else {}
                        label_val = top_ext.get('security_group_rule') or top_ext.get('label') or top_pg
                        multi_card_val = " > ".join(prio_chain)  # full prio chain ss_inter_e > isol_e > app_intra_e
                        rank_val = rank_of(prio)
                        verdict_val = 'DENY' if 'drop' in (act or '').lower() or 'deny' in final_norm.lower() else 'ALLOW' if 'allow' in (act or '').lower() or final_norm=='allow' else final_norm.upper()
                        # combo taxonomy for shortlisting: allow_before_deny / only_allow / only_deny etc.
                        # build distinct by priority (not every ACL duplicate) for readable chain
                        prio_to_action = {}
                        for _, a2, _, _, _, _, _, _ in sorted_lst:
                            pr = a2.get('priority') or 0
                            if pr not in prio_to_action:
                                av = a2.get('action') or ''
                                prio_to_action[pr] = 'ALLOW' if 'allow' in av.lower() else 'DENY'
                        # order by priority desc (same as sorted_lst priority order)
                        seen_pr = set()
                        actions_chain = []
                        for pr in sorted(prio_to_action.keys(), reverse=True):
                            if pr not in seen_pr:
                                seen_pr.add(pr)
                                actions_chain.append(prio_to_action[pr])
                        action_chain_val = '>'.join(actions_chain) if actions_chain else verdict_val
                        top_action_val = actions_chain[0] if actions_chain else verdict_val
                        has_allow = 'ALLOW' in actions_chain
                        has_deny = 'DENY' in actions_chain
                        if len(actions_chain) == 1:
                            combo_val = 'only_allow' if has_allow else 'only_deny'
                        else:
                            if top_action_val == 'ALLOW' and has_deny:
                                combo_val = 'allow_over_deny'
                            elif top_action_val == 'DENY' and has_allow:
                                combo_val = 'deny_over_allow'
                            elif all(a == 'ALLOW' for a in actions_chain):
                                combo_val = 'allow_over_allow'
                            elif all(a == 'DENY' for a in actions_chain):
                                combo_val = 'deny_over_deny'
                            else:
                                combo_val = 'mixed'
                            # 3-way specific requested by user: allow before deny allow etc.
                            if actions_chain == ['ALLOW','DENY','ALLOW']:
                                combo_val = 'allow_before_deny_allow'
                            elif actions_chain == ['DENY','ALLOW','DENY']:
                                combo_val = 'deny_before_allow_deny'
                            elif actions_chain == ['ALLOW','ALLOW','DENY']:
                                combo_val = 'allow_allow_before_deny'
                            elif actions_chain == ['DENY','DENY','ALLOW']:
                                combo_val = 'deny_deny_before_allow'
                        # for shortlisting: traffic_prio placeholder, will be ranked globally after sort
                        all_rows.append([key_str, family, a_lsp_name, b_lsp_name, ('src->dst' if pt is not None else 'src->any'), dirn, prio, prio_code(prio), act, label_val, multi_card_val, dest_port, proto_g, sip, dip, scenario_label, simple_reason, p_level, overriding_chain, combo_val, action_chain_val, top_action_val, rank_val, pair_heat, '', verdict_val, '', 0 if not is_nf else 1])
                        total += 1
                # simple reasons for the synthetic none rows — mode-aware default drop
                _drop_prios = []
                if _has_enforce_policy:
                    _drop_prios.append("1045")
                if _has_monitor_policy:
                    _drop_prios.append("1001")
                _drop_str = "/".join(_drop_prios) if _drop_prios else "0"
                simple_none = f"Traffic sent from {sip} to {dip} on {family} has no matching ALLOW rule in any policy. Default deny applies (OVN NB_Global default drop priority 0 plus explicit drop {_drop_str}). Final DENY."
                simple_none_rev = f"Traffic sent from {dip} to {sip} on {family} (reverse direction) has no matching ALLOW rule. Default DENY."
                all_rows.append([key_str, family, a_lsp_name, b_lsp_name, 'src->none', 'from-lport', 0, 'default_drop', 'drop', '', '', '9001', 'tcp', sip, dip, 'default__deny', simple_none, 'P3-default', '', 'only_deny', 'DENY', 'DENY', -1, pair_heat, '', 'DENY', '', 0])
                all_rows.append([key_str, family, b_lsp_name, a_lsp_name, 'src->none', 'from-lport', 0, 'default_drop', 'drop', '', '', '9001', 'tcp', dip, sip, 'default__deny', simple_none_rev, 'P3-default', '', 'only_deny', 'DENY', 'DENY', -1, pair_heat, '', 'DENY', '', 0])
    # ---- merge rows with same decision / same priority breaker / same winner label ----
    # user: udp 9001 + tcp 9001,9002 with same prio breaker + same winner -> one row
    merged_dict = {}
    for r in all_rows:
        # group by everything except dest_port/proto/sip/dip/simple_reason — i.e. same winner decides same way
        # include combo/action_chain/top_action/rank/pair_heat/verdict for shortlisting but not in merge key beyond p_level+priority
        gk = (r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[15], r[17], r[18], r[19], r[20], r[21], r[22], r[25])
        if gk not in merged_dict:
            merged_dict[gk] = {'row': r[:], 'ports': set(), 'protos': set(), 'sips': set(), 'dips': set()}
        if r[11]:
            for pp in str(r[11]).split(','):
                if pp.strip(): merged_dict[gk]['ports'].add(pp.strip())
        if r[12]:
            for pp in str(r[12]).split(','):
                if pp.strip(): merged_dict[gk]['protos'].add(pp.strip())
        if r[13]:
            merged_dict[gk]['sips'].add(str(r[13]))
        if r[14]:
            merged_dict[gk]['dips'].add(str(r[14]))
    new_rows = []
    for gk, v in merged_dict.items():
        nr = v['row']
        if v['ports']:
            # sort numeric ports
            try:
                nr[11] = ",".join(sorted(v['ports'], key=lambda x: int(x) if x.isdigit() else x))
            except:
                nr[11] = ",".join(sorted(v['ports']))
        if v['protos']:
            nr[12] = ",".join(sorted(v['protos']))
        # update simple_reason to reflect merged ports/protos
        if len(v['ports']) > 1 or len(v['protos']) > 1:
            # replace port/proto fragment in simple_reason with merged list
            ports_str = nr[11] or "any"
            protos_str = nr[12].upper() if nr[12] else "IP"
            # keep original reason but prefix merged note
            nr[16] = nr[16].replace(f"on {nr[12].upper() if len(v['protos'])==1 else ''} port", f"on {protos_str} ports {ports_str} (merged)")
            if "ports" not in nr[16].lower():
                nr[16] = f"[Merged {len(v['ports'])} ports {ports_str} / {protos_str}] " + nr[16]
        new_rows.append(nr)
    all_rows = new_rows
    total = len(all_rows)
    # sort: bug-weighted P0(100) > P1(90) > P2(80) > P3(10) > default(0), then rank desc, then pair_heat desc, then DENY before ALLOW (60% DENY target), then priority desc
    def _sort_key(r):
        plev = r[17]  # p_level
        w = P_WEIGHT.get(plev, 5)
        rank = r[22] if isinstance(r[22], int) else -1
        heat = r[23] if isinstance(r[23], int) else 0
        verdict_order = 0 if r[25] == 'DENY' else 1  # DENY first for 60% coverage proof
        prio = r[6] if isinstance(r[6], int) else 0
        is_nf = r[27] if len(r) > 27 else 0
        # NF first within same weight already via P0, but also boost
        return (-w, -is_nf, -rank, -heat, verdict_order, -prio, r[0])
    all_rows.sort(key=_sort_key)
    # assign traffic_prio (1..N) and send_order for shortlisting while sending traffic
    for idx, r in enumerate(all_rows):
        r[24] = idx + 1  # traffic_prio 1 = send first (hottest bug-weighted)
        r[26] = idx + 1  # send_order same as traffic_prio
        # also fill traffic_prio string for readability: P1-0001 etc.
        # keep numeric for filtering
    for row in all_rows:
        # drop internal NF flag at -1 position before write (keep rank..send_order)
        w.writerow(row[:-1])
    # summary for shortlisting: counts per P-level/verdict/combo
    from collections import Counter
    cnt_plev = Counter(r[17] for r in all_rows)
    cnt_verdict = Counter(r[25] for r in all_rows)
    cnt_combo = Counter(r[19] for r in all_rows)
    cnt_rank = Counter(r[22] for r in all_rows)
    print(f"wrote {out} total rows {total} sorted bug-weighted P0>P1>P2>P3 DENY-first pair_heat {dict(cnt_plev)} {dict(cnt_verdict)} combo {dict(cnt_combo)} rank_top {cnt_rank.most_common(5)} traffic_prio 1..{total}", file=sys.stderr)

