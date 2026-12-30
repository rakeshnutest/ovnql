#!/usr/bin/env python3
"""merge_shards — combine 16 sharded enriched csvs into global sorted traffic.enriched.csv"""
import csv, sys
from pathlib import Path
from collections import Counter

P_WEIGHT = {"P0": 100, "P1": 90, "P2": 80, "P3": 10, "P3-default": 0}

def sort_key(r):
    plev = r[17]
    w = P_WEIGHT.get(plev, 5)
    rank = int(r[22]) if str(r[22]).lstrip('-').isdigit() else -1
    heat = int(r[23]) if str(r[23]).lstrip('-').isdigit() else 0
    verdict_order = 0 if r[25] == 'DENY' else 1
    prio = int(r[6]) if str(r[6]).lstrip('-').isdigit() else 0
    is_nf = int(r[27]) if len(r)>27 and str(r[27]).isdigit() else 0
    return (-w, -is_nf, -rank, -heat, verdict_order, -prio, r[0])

base = Path("/home/nutanix/ovnql/tools/traffic")
if not base.exists():
    base = Path("/home/rakeshkumar.r/ovnql/tools/traffic")
    if not base.exists():
        base = Path(".")

shards = sorted(base.glob("traffic.enriched.shard*.csv"))
if not shards:
    print("no shards found", file=sys.stderr); sys.exit(1)
print(f"merging {len(shards)} shards", file=sys.stderr)
rows=[]
header=None
for p in shards:
    with open(p, newline='', encoding='utf-8') as f:
        r=csv.reader(f)
        h=next(r)
        if header is None: header=h
        for row in r:
            rows.append(row)
print(f"total rows from shards: {len(rows)}", file=sys.stderr)
rows.sort(key=sort_key)
for idx,r in enumerate(rows):
    r[24]=str(idx+1)
    r[26]=str(idx+1)
out = base / "traffic.enriched.csv"
with open(out,'w',newline='',encoding='utf-8') as f:
    w=csv.writer(f)
    w.writerow(header)
    w.writerows(rows)
print(f"wrote {out} {len(rows)} rows", file=sys.stderr)
cnt_plev=Counter(r[17] for r in rows)
cnt_verdict=Counter(r[25] for r in rows)
cnt_combo=Counter(r[19] for r in rows)
print(f"plev {dict(cnt_plev)} verdict {dict(cnt_verdict)} combo {dict(cnt_combo)}", file=sys.stderr)
