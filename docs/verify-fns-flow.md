# Verify FNS Flow — Complete Guide

> **One command to verify every observed flow against OVN ACLs.**
> Zero-OOM, duplicate-IP aware, offline + live + demo, all windows, paginated, pure Python.
> **When to use:** after collecting flows (Cadmus/IDF or any `network_flow_info`-shaped JSON), to prove OVN ACLs allow what was observed — without touching the collector.

---

## Table of Contents
1. [What It Does](#what-it-does)
2. [Concepts](#concepts)
3. [Quick Start](#quick-start)
4. [All Command Variants](#all-command-variants)
5. [Windows & Time](#windows--time)
6. [Filters](#filters)
7. [Duplicate-IP Handling](#duplicate-ip-handling)
8. [Offline Mode (Dumps)](#offline-mode-dumps)
9. [Live Mode (Auto-discover)](#live-mode-auto-discover)
10. [Output Reference](#output-reference)
11. [Pagination & Sorting](#pagination--sorting)
12. [Examples Matrix](#examples-matrix)
13. [Per-Port & Bare-Word Sugar](#per-port--bare-word-sugar)
14. [JSON & Automation](#json--automation)
15. [Troubleshooting](#troubleshooting)
16. [Performance & OOM Guards](#performance--oom-guards)
17. [See Also](#see-also)

---

## What It Does

```
Cadmus (PC IDF network_flow_info)  →  OVN NB ACL  →  PASS / MISMATCH
      all observed L4 5-tuples             logical switches, port_groups, address_sets
```

- Reads **every** Cadmus `network_flow_info` row (discovered `rule_uuid` set + undiscovered empty).
- Deduplicates on `(src_ip, dst_ip, proto, dport, rule_uuid, direction)` ignoring ephemeral `src_port`.
- For each distinct flow, walks OVN NB ACLs (`out` on src switch + `in` on dst switch via `paths.Walk.acl_eval`) and reports `PASS` (`ALLOW`) vs `MISMATCH` (`DROP/REJECT/UNKNOWN`).
- Duplicate IPs (one IP → many LSPs) are fanned out `src_ports × dst_ports` with LSP labels `port@switch neutron:port_name` for disambiguation.
- Works **offline** (`--nb-dump/--sb-dump`), **live** (PCVM `ssl:` or `anc-ovn-0` sock), and **demo** (`--demo`).

Typical result (example dataset): `12 distinct flows (1h) / 13 (24h/30d)`, all `discovered`, `MISMATCH 0` – all allowed.

---

## Concepts

| Term | Meaning |
|---|---|
| **Cadmus** | PC `insights_server` service that observes L4 flows, writes `network_flow_info` to IDF (`:2027/:6820`). Not OVN `Logical_Flow`. |
| **discovered** | `rule_uuid != ""` – FNS matched flow to a `network_security_policy_rule` (e.g. `747dc3cb-...`). |
| **undiscovered** | `rule_uuid == ""` – observed but no rule claimed it (still verified, detail says `undiscovered`). |
| **dedupe key** | `(src_ip,dst_ip,proto,dport,rule_uuid,direction)` – ignores `src_port` so 1000 ephemeral ports collapse to 1 row with `dup_count=1000`, `first_us/last_us`. |
| **window** | Relative to `max(_modified_us)` in data, not wall clock. Default `last 1h` if you omit `--window`. Bounds `1m..30d`. |
| **PASS / MISMATCH** | `PASS` = OVN `ALLOW`, `MISMATCH` = `DROP`/`REJECT`/`UNKNOWN` (cross-site or no LSP). |
| **page** | After `dedupe→verify→sort`, sliced for display (`--page 2 --page-size 100`). OOM-safe. |
| **page_size clamp** | `1..1000`, default `100`. |

Bundled snapshot `ovnql/data/cadmus_117.json.gz`: 13 rows, all `discovered` (`747dc3cb-...`, `src_ip 192.168.2.88 → 13 dst`). A different site has different IPs → cross-site verify gives `UNKNOWN` (expected, proves isolation).

---

## Quick Start

**Prerequisites:** Python 3.10+, `ovnql` cloned (no pip needed), optional NB/SB dumps or live node access.

```bash
# On any OVN/Prism node – auto-discovers NB/SB (no args needed)
ovnql verify fns flow
ovnql verify fns flow --window 30d
ovnql verify fns flow --window 30d --json | python3 -m json.tool | head -n 40
ovnql verify fns flow 192.168.2.88 --window 30d

# dev/offline – no PC needed
python3 -m ovnql --demo verify fns flow --window 1h
python3 -m ovnql --nb-dump tests/fixtures/nb-117.dump.gz --sb-dump tests/fixtures/sb-117.dump.gz verify fns flow --window 30d
```

Output (example, `1h`):
```
verify fns flow window 3600s (default last 1h, deduped on 5-tuple ignoring src port) – 12 distinct flows (12 raw, limit 10000, chunk 1000) deduped on (src_ip,dst_ip,proto,dport,rule) ignoring src port; all flows – 12 discovered + 0 undiscovered; page 1/1 size 100
MISMATCH 0/12 – all vs ACL PASS
PASS      192.168.2.88->185.125.190.81 TCP/80 rule 747dc3cb ACL ALLOW (ACL ALLOW matches discovered [no out ACL matched, default allow [src:port_d603bf…]])
...
```

---

## All Command Variants

Defaults: `window = last 1h`, `all flows` (discovered+undiscovered), `page 1 size 100`, `limit 10k`.

```bash
# base – default 1h, all flows, page 1 size 100
verify fns flow
verify fns flow --window 1h
verify fns flow --window 2m
verify fns flow --window 24h
verify fns flow --window 7d
verify fns flow --window 30d

# sugar: -24h is --window 24h, no -- needed
verify fns flow -24h
verify fns flow -30d
verify fns flow -600m
verify fns flow -7d

# filters
verify fns flow --discovered          # only rule_uuid set
verify fns flow --undiscovered        # only rule_uuid empty
verify fns flow --fail                # only MISMATCH (DROP/UNKNOWN)
verify fns flow --discovered --fail   # discovered MISMATCH only
verify fns flow --undiscovered --fail # undiscovered MISMATCH only

# bare words – -- optional (same as above)
verify fns flow discovered
verify fns flow undiscovered
verify fns flow fail
verify fns flow discovered fail
verify fns flow -30d fail
verify fns flow -30d discovered

# per-port (LSP name, IP, substring) + window
verify fns flow 192.168.2.88 --window 30d
verify fns flow port_d603bfdf --window 24h
verify fns flow fns --window 7d   # substring match on src_ip/dst_ip/proto

# pagination & sorting (after dedupe+verify+sort, so OOM-safe)
verify fns flow --window 30d --page 2 --page-size 50
verify fns flow --window 30d --sort dup_count:desc
verify fns flow --window 30d --sort src_ip
verify fns flow --window 30d --sort status

# limits
verify fns flow --window 30d --limit 5000
verify fns flow --window 30d --all   # hard cap 100k, no 10k default
verify fns flow --window 30d --limit 100000 --page-size 1000

# format
verify fns flow --window 30d --json
verify fns flow --window 30d --json --fail --discovered --page 2 --page-size 20

# offline / demo
ovnql --demo verify fns flow --window 1h
ovnql --nb-dump tests/fixtures/nb-117.dump.gz --sb-dump tests/fixtures/sb-117.dump.gz verify fns flow --window 1h
ovnql --nb-dump /tmp/nb-live.dump.gz --sb-dump /tmp/sb-live.dump.gz verify fns flow -30d --fail
```

Help:
```bash
ovnql verify fns --help
ovnql verify fns flow --help
ovnql --help
```

---

## Windows & Time

| Aspect | Value |
|---|---|
| Syntax | `24h`, `600m`, `30s`, `7d` – optional leading `-` stripped (`-24h` == `24h`) |
| Bounds | `60s (1m)` min, `2592000s (30d)` max – outside raises `OvnqlError` |
| Default | `3600s (1h)` when omitted – prevents unbounded scan (OOM-safe) |
| `now` | `max(_modified_us / _db_modified_us)` in data, not wall clock – snapshot with recent rows yields `13/13` even with `30d` |

Examples (dataset has 12 in `1h`, 13 in `24h/30d` – one flow is >1h old):
```bash
verify fns flow --window 2m   # 12 deduped, 12 raw (tiny window, still 12 due to recent)
verify fns flow --window 1h   # 12/12
verify fns flow --window 24h  # 13/13
verify fns flow --window 30d  # 13/13
verify fns flow -24h          # sugar, same as --window 24h
```

---

## Filters

| Flag | Bare word | Meaning |
|---|---|---|
| `--discovered` | `discovered` | `rule_uuid` set (FNS matched) |
| `--undiscovered` | `undiscovered`/`unknown`/`undisc` | `rule_uuid` empty |
| `--fail` | `fail`/`failed`/`mismatch` | `status == MISMATCH` (`acl_verdict` not `ALLOW`) |

Default (no flag) = **all**: discovered + undiscovered. Banner shows `all flows – N discovered + M undiscovered`:

```
verify fns flow window 3600s … – 12 distinct (12 raw) … ; all flows – 12 discovered + 0 undiscovered
```

Combinations:
```bash
verify fns flow --discovered --fail   # discovered MISMATCH only
verify fns flow --undiscovered --fail # undiscovered MISMATCH only
verify fns flow -30d fail             # 30d MISMATCH (any discovered state)
verify fns flow -30d discovered fail  # 30d discovered MISMATCH
```

Example: `--undiscovered` → `no cadmus flows …` when 0 exist, `--fail` → `no cadmus flows …` when 0 MISMATCH, `--discovered` → `12/12 PASS`.

---

## Duplicate-IP Handling

```
IP 192.168.1.166 ──maps to──► LSP port_f7bb...@ls-075 (vm-a)
                    └──────► LSP port_a692...@ls-076 (vm-b)   10 such groups in large fixture
```

Every flow with that IP fans out `src_ports × dst_ports`; first `ALLOW` wins.

One IP → many LSPs (e.g. `tests/fixtures/nb-163.dump.gz` has `192.168.1.166 → port_f7bb99… + port_a6924d…`, 10 such dups; `965 LS` total).

Built at start:
```python
ip_to_ports = defaultdict(list)  # ip -> [pname@LS tag, ...]
port_labels[pname] = f"{pname}@{switch} {ext['neutron:port_name']}"
```

Per flow `src_ip→dst_ip`, fan-out `src_ports × dst_ports`, try each candidate via `Walk.acl_eval`:
```python
for src_port in ip_to_ports.get(src_ip) or [None]:
  for dst_port in ip_to_ports.get(dst_ip) or [None]:
    Walk(n, src_port or src_ip, dst_ip, proto, dport).acl_eval(switch, port, "in"/"out")
    # short-circuit on first ALLOW, else keep best DROP
```

Detail is annotated `[src:port@LS tag dst:port@LS tag]` so you see which VM/LSP won. Both ends external (`None`) → generic `Walk.run()` → `arrived/DROP`.

Example (if `192.168.1.166` had 2 LSPs, dest `10.0.0.5` 1 LSP → 2 walks, first `ALLOW` wins):
```
PASS 192.168.1.166->10.0.0.5 TCP/443 rule - ACL ALLOW (ACL ALLOW matches discovered [src:port_f7bb@net075 neutron-port-1 dst:port_abc@net123 ])
```

---

## Offline Mode (Dumps)

No live cluster needed – same `verify fns flow` code path via `dump.load` → `Snapshot` → `Engine`.

**Steps:**
1. Obtain dumps: `ovsdb-client dump unix:/var/run/ovn/ovnnb_db.sock | gzip > nb.dump.gz` (and SB).
2. Copy to any host with `ovnql`.
3. Run `ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz verify fns flow --window 30d`.

```bash
# demo DB (synthetic, small)
python3 -m ovnql --demo verify fns flow --window 1h
python3 -m ovnql --demo verify fns flow --window 30d --json | jq '.[] | {src_ip,dst_ip,proto,dport,status}'

# committed fixtures (117: 34 LS/80 LSPs, 163: 965 LS/1400 LSPs)
python3 -m ovnql --nb-dump tests/fixtures/nb-117.dump.gz --sb-dump tests/fixtures/sb-117.dump.gz verify fns flow --window 30d
python3 -m ovnql --nb-dump tests/fixtures/nb-163.dump.gz --sb-dump tests/fixtures/sb-163.dump.gz verify fns flow --window 30d

# ad-hoc live dump (on PCVM)
sudo kubectl exec -n default anc-ovn-0 -- ovsdb-client dump unix:/var/run/ovn/ovnnb_db.sock | gzip > /tmp/nb-live.dump.gz
sudo kubectl exec -n default anc-ovn-0 -- ovsdb-client dump unix:/var/run/ovn/ovnsb_db.sock | gzip > /tmp/sb-live.dump.gz
python3 -m ovnql --nb-dump /tmp/nb-live.dump.gz --sb-dump /tmp/sb-live.dump.gz verify fns flow -30d --fail
```

Cross-site note: `cadmus_117.json.gz` (src `192.168.2.88` from one site) verified against `nb-163.dump.gz` → `13/13 MISMATCH UNKNOWN ('192.168.2.88')` – that IP not in the other NB, so `UNKNOWN` is correct (not a real failure, proves isolation).

---

## Live Mode (Auto-discover)

On a Prism Central / OVN central node, `ovnql` auto-discovers NB/SB endpoints (no args needed):

- Unix socket: `unix:/var/run/ovn/ovnnb_db.sock` (direct).
- TLS: `ssl:ovn-host:6641` via env/CMSP discovery.
- TCP: `tcp:ovn-host:6641` (lab/dev).

```bash
ovnql verify fns flow
ovnql verify fns flow --window 30d
ovnql verify fns flow --window 30d --json | python3 -m json.tool | head -n 60
ovnql verify fns flow 192.168.2.88 --window 30d --fail

# explicit TLS (when auto-discover not available)
ovnql --nb ssl:<ovn-nb-host>:6641 --sb ssl:<ovn-sb-host>:6642 verify fns flow --window 30d
ovnql --nb tcp:<ovn-host>:6641 --sb tcp:<ovn-host>:6642 verify fns flow -24h --fail
```

---

## Output Reference

### Text (default, paginated, 20 rows preview)

```
verify fns flow window 3600s (default last 1h, deduped on 5-tuple ignoring src port) – 12 distinct flows (12 raw, limit 10000, chunk 1000) deduped on (src_ip,dst_ip,proto,dport,rule) ignoring src port; all flows – 12 discovered + 0 undiscovered; page 1/1 size 100
MISMATCH 0/12 – all vs ACL PASS
PASS      192.168.2.88->185.125.190.81 TCP/80 rule 747dc3cb ACL ALLOW (ACL ALLOW matches discovered [no out ACL matched, default allow [src:port_d603bf…]])
...
... page 1 of 1 (use --page 2 --page-size 100)
# or: ... 8 more in page (use --json)
```

| Part | Example |
|---|---|
| Header | `window 3600s … – 12 distinct (12 raw, limit 10000, chunk 1000) … ; all flows – 12 discovered + 0 undiscovered; page 1/1 size 100` |
| Summary | `MISMATCH m/N` + `all vs ACL PASS` when `m==0` |
| Row | `STATUS  src_ip->dst_ip PROTO/DPORT [ xN] rule RRRR ACL VERDICT (detail[:60])` – `xN` when `dup_count>1` |
| Hint | `page X of Y` / `N more in page (use --json)` |

### JSON (`--json`, full page)

```json
[
  {
    "uuid": "3069d2cd-45ed-5b25-8dbe-99b7f17f1cb4",
    "src_ip": "192.168.2.88",
    "dst_ip": "185.125.190.81",
    "proto": "TCP",
    "dport": "80",
    "rule_uuid": "747dc3cb-f9e6-529e-861b-e72b6fb80f70",
    "discovered": true,
    "dup_count": 1,
    "acl_verdict": "ALLOW",
    "acl_rule": "",
    "status": "PASS",
    "detail": "ACL ALLOW matches discovered [no out ACL matched, default allow [src:port_d603bfdf-...@network_e2b7... ]]",
    "first_us": 1234567890123456,
    "last_us": 1234567890123456,
    "modified_us": 1234567890123456
  }
]
```

| Field | Type | Notes |
|---|---|---|
| `uuid` | str | Cadmus `network_flow_info.uuid` |
| `src_ip/dst_ip` | str | from Cadmus |
| `proto` | str | `TCP/UDP/ICMP/SCTP` |
| `dport` | str | `dst_port`, empty for ICMP |
| `rule_uuid` | str | empty = undiscovered |
| `discovered` | bool | `bool(rule_uuid)` |
| `dup_count` | int | how many raw rows collapsed into this distinct key |
| `acl_verdict` | str | `ALLOW`/`DROP`/`UNKNOWN` (from `acl_eval` or `Walk.run`) |
| `acl_rule` | str | matching ACL `_uuid[:8]` if any |
| `status` | str | `PASS` if `ALLOW*`, else `MISMATCH` |
| `detail` | str | `ACL ALLOW matches discovered [...]` or `ACL ALLOW undiscovered [...]` or `undiscovered [...]` on fail |
| `first_us/last_us/modified_us` | int | dedupe window timestamps (`_first_us/_last_us/_modified_us`) |

`--fail` keeps only `MISMATCH`, `--discovered` keeps only `discovered==true`, `--undiscovered` only `false`.

---

## Pagination & Sorting

- Output is **bounded**: `dedupe→verify→sort→paginate`. Streaming input, sorted output, sliced last – even `100k` flows stay OOM-safe.
- Defaults: `--page 1 --page-size 100`, `--sort` = `MISMATCH first, -dup_count, src_ip, dst_ip`.
- Clamps: `page ≥1`, `1≤page_size≤1000`, `limit` default `10k` hard `100k` (error with hint). Examples:

```bash
verify fns flow --window 30d --page 2 --page-size 50
verify fns flow --window 30d --sort dup_count:desc
verify fns flow --window 30d --sort src_ip
verify fns flow --window 30d --sort status:desc
verify fns flow --window 30d --limit 50000 --page-size 200 --json | jq length
```

---

## Examples Matrix

### Bundled Fixtures (`nb-117.dump.gz` – 34 LS, `nb-163.dump.gz` – 965 LS)

| Command | Result |
|---|---|
| `verify fns flow --window 2m` | `12/12 PASS` (tiny window, still 12) |
| `verify fns flow --window 1h` | `12/12 PASS` (default) |
| `verify fns flow --window 24h` | `13/13 PASS` (+1 older flow) |
| `verify fns flow --window 30d` | `13/13 PASS` |
| `verify fns flow -30d` | sugar for `--window 30d` |
| `verify fns flow --window 1h --undiscovered` | `no cadmus flows` (0 exist) |
| `verify fns flow --window 1h --fail` | `no cadmus flows` (0 MISMATCH) |
| `verify fns flow 192.168.2.88 --window 30d` | `13/13` filtered |
| `verify fns flow --window 30d --page 2 --page-size 5 --json \| jq length` | `5` |

Full list:
```bash
verify fns flow --window 2m    # 12/12 PASS, 12+0 split
verify fns flow --window 1h    # 12/12 PASS (default when no --window, same)
verify fns flow --window 24h   # 13/13 PASS
verify fns flow --window 7d    # 13/13 PASS
verify fns flow --window 30d   # 13/13 PASS
verify fns flow -2m            # sugar
verify fns flow -24h           # sugar
verify fns flow -30d           # sugar

verify fns flow --window 1h --discovered     # 12/12 (same, all discovered)
verify fns flow --window 1h --undiscovered   # no cadmus flows (0)
verify fns flow --window 1h --fail           # no cadmus flows (0 MISMATCH)
verify fns flow -30d fail                    # sugar bare word

verify fns flow 192.168.2.88 --window 30d                 # 13/13, filtered to that IP
verify fns flow 192.168.2.88 --window 30d --json | jq .
verify fns flow 185.125.190.81 --window 1h --fail --json  # port filter + fail

verify fns flow --window 30d --page 2 --page-size 5 --json | jq length  # 5
verify fns flow --window 30d --sort dup_count:desc --json | jq '.[0].dup_count'
verify fns flow --window 30d --sort status --json | jq '.[0].status'  # MISMATCH first
```

### Offline `nb-163.dump.gz` (965 LS, 1400 LSPs, 10 duplicate-IP groups)

```bash
ovnql --nb-dump tests/fixtures/nb-163.dump.gz --sb-dump tests/fixtures/sb-163.dump.gz verify fns flow --window 1h
# → same 12/12 cadmus rows but MISMATCH 12/12 UNKNOWN ('192.168.2.88') – that IP not in 163 NB (cross-site, expected)

# duplicate-IP group in 163 (192.168.1.166 x2) – verify fns flow fans out correctly
ovnql --nb-dump tests/fixtures/nb-163.dump.gz --sb-dump tests/fixtures/sb-163.dump.gz show find 192.168.1.166
# → 2 ports share IP
```

### Demo (`--demo`, synthetic)

```bash
ovnql --demo verify fns flow --window 1h              # same 12/12 shape, MISMATCH UNKNOWN (demo has no 192.168.2.88 LSP)
ovnql --demo verify fns flow --window 30d --json | jq '.[0] | {src_ip,dst_ip,proto,dport,discovered,status}'
```

---

## Per-Port & Bare-Word Sugar

Decision tree for `port` positional:

```
verify fns flow <arg> → is <arg> window-like (-24h)? → --window
                     → is bare fail/discovered/undiscovered? → filter flag
                     → else → IP/substring port filter
```

`port` positional arg is overloaded (window or filter) and resolved as:

1. If it looks like `-24h`/`600m`/`7d` → treated as `--window` (via `parse_window`), not a port filter.
2. Else if bare `fail`/`discovered`/`undiscovered` → sets `fail_only`/`discovered_only`/`undiscovered_only`, not a port filter. `--` is **optional**:
   ```bash
   verify fns flow fail
   verify fns flow discovered
   verify fns flow undiscovered fail
   verify fns flow -30d fail
   verify fns flow -30d discovered
   ```
3. Else → `port_filter` substring match on `src_ip/dst_ip/proto/dport/rule_uuid` in `iter_flows_deduped`.

```bash
verify fns flow 192.168.2.88              # port filter
verify fns flow -30d                      # window sugar
verify fns flow 192.168.2.88 -30d         # INVALID – port before window not supported; use `192.168.2.88 --window 30d`
verify fns flow --window 30d 192.168.2.88 # INVALID – port must be first positional before flags; use `192.168.2.88 --window 30d`
```

Correct:
```bash
verify fns flow 192.168.2.88 --window 30d
verify fns flow 192.168.2.88 -30d   # NO – use --window; bare -30d only as sole positional
verify fns flow -30d               # OK
verify fns flow fail --window 1h   # OK (bare fail)
```

---

## JSON & Automation

| Recipe | Command |
|---|---|
| Count PASS | `ovnql verify fns flow --window 30d --json \| python3 -c "import json,sys; d=json.load(sys.stdin); print(len(d), sum(1 for r in d if r['status']=='PASS'))"` |
| Mismatch export | `ovnql verify fns flow --window 30d --fail --json > /tmp/mismatch.json` |
| Discovered only | `ovnql verify fns flow --window 24h --json \| jq '[select(.discovered)] \| length'` |
| Paginate | `ovnql verify fns flow --window 30d --limit 50000 --page-size 1000 --page 1 --json > /tmp/page1.json` |

```bash
# count
ovnql verify fns flow --window 30d --json | python3 -c "import json,sys; d=json.load(sys.stdin); print(len(d), sum(1 for r in d if r['status']=='PASS'))"

# all MISMATCH only
ovnql verify fns flow --window 30d --fail --json > /tmp/mismatch.json

# discovered PASS rate
ovnql verify fns flow --window 24h --json | jq '[select(.discovered)] | length'
ovnql verify fns flow --window 24h --json | jq '[select(.status=="PASS")] | length'

# paginate large window
ovnql verify fns flow --window 30d --limit 50000 --page-size 1000 --page 1 --json > /tmp/page1.json
ovnql verify fns flow --window 30d --limit 50000 --page-size 1000 --page 2 --json > /tmp/page2.json

# Prometheus-style: alert if mismatch
ovnql verify fns flow --window 1h --fail --json | jq length | xargs -I{} test {} -eq 0 || echo "ALERT: mismatches found"
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `no cadmus flows window Xs …` | No observed rows in window (or `--discovered/--undiscovered/--fail` filtered all) | Widen `--window`, drop filter, compare `verify fns flow --json | jq length` vs `--discovered` |
| `MISMATCH UNKNOWN ('IP')` | IP not in this OVN NB's `Logical_Switch_Port.addresses` (wrong site/dump) | Use matching NB dump for the site that produced the flows |
| `deduped flow count exceeds --limit` | `1h` window has >10k distinct flows | Narrow with IP filter, or raise `--limit 50000` / `--all` (hard 100k) |
| `window 1m..30d` error | `--window 30s` or `31d` | Use `1m..30d` |
| `IP not in OVN` repeated | Wrong dump/site for flow source | Use `show find <IP>` to confirm LSP exists in that NB |
| Large `dup_count` | Normal – ephemeral `src_port` collapse | Check `dup_count`/`first_us`/`last_us` in JSON |
| `ovnql: command not found` | `PATH` or `.venv` missing | `export PATH=$PATH:<ovnql-bin>` or `python3 -m ovnql` |
| `unknown command 'cadmus'` | `cadmus check` hidden (by design) | Use `verify fns flow` — it covers all flows |
| `--all` still hits hard cap | `>100k` distinct in window | Must narrow window or filter by IP/port |

---

## Performance & OOM Guards

| Guard | Value | Where |
|---|---|---|
| Default window | `last 1h (3600s)` if you pass nothing | `fns_flow.py` |
| Bounds | `1m..30d` | `idf/cadmus.py:parse_window` |
| Streaming | `CHUNK 1000` rows/chunk | `idf/cadmus.py:CHUNK` |
| Dedupe key | `(src_ip,dst_ip,proto,dport,rule_uuid,direction)` ignores `src_port` | `flow_compress_key` |
| Caps | `MAX_DEFAULT 10k`, `MAX_HARD 100k`, `page_size 1..1000` | `cadmus.py`, `fns_flow.py` |
| RSS guard | soft `_rss_ok(800 MB)` + hard `RLIMIT_AS 800 MB` local-only | `install_local_oom_guard()` – kills only `ovnql` process, never `insights_server`/OVN |
| Sort/paginate | dedupe→verify→sort→`paginate_sorted(page, page_size)` | `cadmus.py:paginate_sorted` – no extra memory |

**Rationale:** Cadmus can hold months of flows; default `1h` prevents unbounded scans. Even `verify fns flow --window 2m` dedupes (1000 raw same 5-tuple → 1 distinct + `dup_count=1000`), so window never bypasses dedupe.

---

## See Also

- `docs/cli-reference.md` — full `ovnql` CLI: `show`/`verify`/`trace`/`sql`, connection, modes, output, shell
- `docs/design-cadmus-verification.md` — architecture, data model, zero-OOM, fan-out, ACL eval
- `README.md` — install, quickstart, OVN-IC, MCP

