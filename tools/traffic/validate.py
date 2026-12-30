#!/usr/bin/env python3
"""Validate traffic.csv against the spec table — fail fast before any packet."""
import csv, sys, collections

SPEC = {
    "P0": {"setups": 35, "flows": 143, "deny": 85, "allow": 58},  # inc 2 record-only in ALLOW
    "W0": {"setups": 56, "flows": 66, "deny": 31, "allow": 35},
    "W1": {"setups": 30, "flows": 72, "deny": 58, "allow": 14},
    "W2": {"setups": 10, "flows": 24, "deny": 0, "allow": 24},
    "W3": {"setups": 25, "flows": 109, "deny": 65, "allow": 44},
    "W4": {"setups": 204, "flows": 547, "deny": 328, "allow": 219},
    "W5": {"setups": 30, "flows": 900, "deny": 540, "allow": 360},
}
path = sys.argv[1] if len(sys.argv) > 1 else "tools/traffic/traffic.csv"
rows = list(csv.DictReader(open(path, encoding="utf-8")))
ok = True
def chk(cond, msg):
    global ok
    if not cond:
        print(f"FAIL: {msg}")
        ok = False
    else:
        print(f"OK: {msg}")

chk(len(rows) == 1861, f"1861 rows (got {len(rows)})")
chk(len(set(r["setup_id"] for r in rows)) == 390, f"390 setups (got {len(set(r['setup_id'] for r in rows))})")
chk(sum(1 for r in rows if r["expected"] == "DENY") == 1107, "1107 DENY")
chk(sum(1 for r in rows if r["expected"] == "ALLOW") == 754, "754 ALLOW (752 +2 record-only)")
chk(sum(1 for r in rows if r["score"] == "record only") == 2, "2 record only")
distinct = set((r["send_from"], r["send_to"], r["family"], r["protocol"], r["port"]) for r in rows)
chk(len(distinct) == 730, f"730 distinct (from,to,family,proto,port) got {len(distinct)}")
for w, exp in SPEC.items():
    fr = [r for r in rows if r["wave"] == w]
    chk(len(set(r["setup_id"] for r in fr)) == exp["setups"], f"{w} {exp['setups']} setups")
    chk(len(fr) == exp["flows"], f"{w} {exp['flows']} flows (got {len(fr)})")
    chk(sum(1 for r in fr if r["expected"] == "DENY") == exp["deny"], f"{w} {exp['deny']} DENY")
    chk(sum(1 for r in fr if r["expected"] == "ALLOW") == exp["allow"], f"{w} {exp['allow']} ALLOW")
# W1+W2 combined
w1w2 = [r for r in rows if r["wave"] in ("W1", "W2")]
chk(len(set(r["setup_id"] for r in w1w2)) == 40, "W1+W2 40 setups")
chk(len(w1w2) == 96, "W1+W2 96 flows")
sys.exit(0 if ok else 1)
