# tools/traffic — real-traffic OVN proof harness (experimental)

`traffic.csv` is canonical (1,861 rows, 390 setups). Do not reorder.

## Quick checks
```
python3 tools/traffic/validate.py tools/traffic/traffic.csv
python3 tools/traffic/harness.py --dry-run --wave P0 --setup P0-S001
```

## Layout
- `traffic.csv` — 1,861 flows, file order is execution order
- `traffic.schema.json` — wave/setups/deny:allow + enums
- `validate.py` — counts vs spec (P0 35/143/85/58 inc 2 record, W0 56/66 …, W1+W2 40/96/58/38, W3 25/109/65/44, W4 204/547/328/219, W5 30/900/540/360, 730 distinct)
- `harness.py` — per-setup: show policies→apply→poll NB ACLs→tcpdump check→send (new src port, 2s, connections×)→OVN prove (ovn-trace→ACL first8→LF cookie→ovs-ofctl counter delta)→results.csv
- `listeners.py`, `send.py`, `ovn_prove.py`, `nf_prove.py`, `verify_order.py` — section 4-8 impls (TODO, gated)

## Gates
No packet until Section 4 baseline (730 distinct ALLOW + NF fwd) passes. Stop on wrongly-open / NF-bypassed / NF-leak. Stop after W3 for confirm before W4 and again before W5.
