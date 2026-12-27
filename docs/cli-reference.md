# ovnql — Full CLI Reference

> **One tool for every OVN question:** show what's where, verify ACLs, trace packets, query SQL, check FNS flows. Works live, offline, and demo — pure Python, no deps.
> **Version:** matches `ovnql --version` · **Python:** 3.10+ · **Deps:** zero for `python3 -m ovnql`.

---

## Table of Contents
1. [How It Works](#how-it-works)
2. [Installation](#installation)
3. [Connecting to OVN](#connecting-to-ovn)
4. [Modes & Databases](#modes--databases)
5. [Output & Filters Everywhere](#output--filters-everywhere)
6. [Interactive Shell](#interactive-shell)
7. [`show` — What's Where](#show--whats-where)
8. [`verify` — ACL Checks](#verify--acl-checks)
9. [`trace` — Hop-by-Hop Forensics](#trace--hop-by-hop-forensics)
10. [`sql` — Raw Queries](#sql--raw-queries)
11. [`verify fns flow` — Deep Dive](#verify-fns-flow--deep-dive)
12. [IDF Enrichment](#idf-enrichment)
13. [Offline Workflow](#offline-workflow)
14. [Common Recipes](#common-recipes)
15. [Troubleshooting](#troubleshooting)

---

## How It Works

```
                  ┌─────────────────┐
                  │  OVSDB dumps    │  ovsdb-client dump → nb.dump.gz / sb.dump.gz
                  │  or live remotes│  tcp:/ssl:/unix: (auto-discovered on node)
                  └───────┬─────────┘
                          ▼ load
                  ┌─────────────────┐
                  │  Snapshot /     │  ovnql/ovsdb.py → Snapshot(nb, sb)
                  │  Remote (live)  │
                  └───────┬─────────┘
                          ▼ query
                  ┌─────────────────┐
                  │  Engine + Views │  ovnql/engine.py + ovnql/views/*.sql
                  │  ovn_views.*    │  ports, acls, routes, chassis, tunnels...
                  └───────┬─────────┘
                          ▼ handler
                  ┌─────────────────┐
                  │  Forest leaves  │  ovnql/forest.py → handlers/*.py (lazy import)
                  │  show/verify/   │  reports, switching, routing, security, overlay,
                  │  trace/sql      │  sfc, flows, system, flow (IDF policies)
                  └───────┬─────────┘
                          ▼ render
                  ┌─────────────────┐
                  │  Table / JSON / │  ovnql/render.py — --json, --fields, --match,
                  │  CSV / NDJSON   │  --sort, --limit, --wide, pipes (| grep etc)
                  └─────────────────┘
                          ▲
                  ┌───────┴─────────┐
                  │  IDF (optional) │  vm names, DHCP IPs, VPC categories, host details
                  │  insights_server│  --with-idf / --no-idf / auto on live eligible cmds
                  └─────────────────┘
```

**Pure mode:** `OVNQL_PURE=1` or `python3 -m ovnql` uses only `ovnql/pyengine.py` — no DuckDB/sqlite, no third-party deps. `ovnql/ovnshim.py` is just `from .engine import Engine`. Works on air-gapped hosts.

**Forest:** `ovnql/forest.py` defines every command as `Leaf("module:func", help, needs, sb, ic)`. Adding a command = one leaf + one `@handler` function. `ALIASES` allow `sh→show`, `check→verify`, `vpcs→vpc`, etc. All `show`/`verify`/`trace`/`sql`/`observed_flows` leaves are listed below.

---

## Installation

### Zero-dep (copy anywhere)

```bash
git clone https://github.com/<org>/ovnql.git
cd ovnql
python3 -m ovnql --demo show vpc      # no OVN needed, proves it works
python3 -m ovnql --demo verify acl web1 db1
```

No pip. Python 3.10+ only. Air-gapped:

```bash
git archive --format=tar.gz -o ovnql.tar.gz HEAD ovnql
# on target: tar xzf ovnql.tar.gz && python3 -m ovnql --demo show vpc
```

### With installer

```bash
./install.sh              # → .venv, ovnql in PATH
source .venv/bin/activate
ovnql --demo show sw
./install.sh --dev        # + pytest, pandas, mcp
./install.sh --editable   # dev mode
PYTHON=/opt/python3.12/bin/python3 ./install.sh
```

### Pip

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install .             # or pip install -e ".[dev]"
ovnql --demo trace web1 db1 --proto tcp --dport 5432
```

---

## Connecting to OVN

| Source | Command | When |
|---|---|---|
| Demo (bundled) | `ovnql --demo show vpc` | No OVN needed – try it now |
| Live (auto) | `ovnql show vpc` | On OVN central – discovers `unix:/var/run/ovn/ovn*_db.sock` or `ssl:` via env |
| Live TCP | `ovnql --nb tcp:ovn-host:6641 --sb tcp:ovn-host:6642 show vpc` | Lab / dev |
| Live TLS | `ovnql --nb ssl:ovn.example.com:6641 --ca-cert ca.pem --cert cert.pem --key key.pem show vpc` | Prod |
| Env vars | `export OVN_NB_DB=tcp:ovn-host:6641 OVN_SB_DB=tcp:ovn-host:6642` | Persistent |
| OVN-IC | `ovnql --ic show az` | Interconnect DBs |
| Dump files | `ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz show vpc` | Offline audit |
| Snapshot | `ovnql snapshot out.json.gz` then `ovnql --snapshot out.json.gz show vpc` | With IDF |

**Dumps:**

```bash
# on OVN central (or via kubectl/exec if containerized)
ovsdb-client dump unix:/var/run/ovn/ovnnb_db.sock | gzip > nb.dump.gz
ovsdb-client dump unix:/var/run/ovn/ovnsb_db.sock | gzip > sb.dump.gz
ovsdb-client dump tcp:<host>:6641 OVN_Northbound | gzip > nb.dump.gz
# then anywhere:
ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz show vpc
ovnql --nb-dump nb.dump.gz verify acl web1 db1
```

One-side is fine: `ovnql --nb-dump nb.dump.gz show acl` (mode `nb`), `ovnql --sb-dump sb.dump.gz show chassis` (mode `sb`).

---

## Modes & Databases

- Default `--mode both` reads NB+SB in parallel, one txn each (consistent per DB, moment apart across DBs).
- `NB_Global`/`SB_Global` → `show config`, chassis sync → `show sync`, drift → `show drift`.
- `--mode nb` sees ACLs/PBR/NAT/LB/QoS as authored; `--mode sb` sees them as compiled + flows/tunnels/chassis.
- In shell: `mode nb|sb|both`.

OVN-IC: auto-detected when DB name is `OVN_IC_*`. `show az|gateways` split NB (configured transit) vs SB (advertised AZs). `show tables` lists `ovn_views.*` for that kind.

---

## Output & Filters Everywhere

Every command respects:

```
ovnql [connection] <command> [--format json|table|csv|ndjson] [--json]
  [--fields A,B] [--match "priority > 500"] [--sort col[:desc]] [--limit N]
  [--wide] [--full] [--raw] [--no-regs] [--show-sql] [--prompt]
```

| Flag | Effect | Example |
|---|---|---|
| `--json` | JSON array | `ovnql --demo --json show ports` |
| `--fields a,b` | Only those columns | `--fields switch,port,ips` |
| `--match "x > 5"` | SQL WHERE on output cols | `--match "priority > 500"` |
| `--sort col:desc` | Sort | `--sort priority:desc` |
| `--limit 20` | Cap rows | `--limit 100` |
| `--wide` | All columns | `show port web1 --wide` |
| `--full` | Full UUIDs (not 8-char) | `show vpc --full` |
| `--raw` | OVN raw match exprs | `show acl --raw` |
| `--prompt` | Hash/copy-paste hints | `verify acl web1 db1 --prompt` |
| `--ahv-dump DIR` | AHV GW dump dir for tap/ofport in `trace`/`show host-ovs` and SAR `show link saturation` (also `$OVNQL_AHV_DUMP`/`$OVNQL_SAR_DUMP`) | `ovnql --ahv-dump /home/nutanix/pc_dump_mini trace web1 db1` |
| `--pager` | Page long output (`$PAGER`/`less`/`more`) | `show port_set --pager` or `show port_set \| more` |
| `--no-pager` | Disable auto-pager | `show port_set --no-pager` |
| `--show-sql` | Print SQL, don't run | `show vpc --show-sql` |
| `-1h` / `--since -1h` | Time window for `verify fns flow` + `show link saturation` (1m..30d sugar, also `--window`/`--from`/`--range`) | `show link saturation -1h` or `show link saturation --since -1h` |

Pipes also work in shell: `| grep/-i/-v/-E/-w/-n/-c/-A/-B/-C | head | tail | wc | sort | include | exclude | more | less | pager` (and `ovnql show port_set --pager` / `--no-pager`, respects `$PAGER`).

Examples:
```bash
ovnql --demo show ports --json | jq '.[].ips'
ovnql --demo show acl --sw web --format json | jq 'map(select(.action=="drop"))'
ovnql --demo verify fns flow --window 1h --json | jq '[select(.status=="MISMATCH")]'
```

---

## Interactive Shell

```bash
ovnql --demo
ovnql[both]> show vpc
ovnql[both]> show ports | grep hv1
ovnql[both]> show acl --sw db | grep -i drop | head 20
ovnql[both]> verify acl web1 db1 --proto tcp --dport 5432
ovnql[both]> trace web1 db1 --proto tcp --dport 443
ovnql[both]> mode sb
ovnql[both]> format json
ovnql[both]> help
ovnql[both]> sql SELECT switch, count(*) FROM ovn_views.ports GROUP BY 1
```

- History (`.ovnql_history`), tab-complete, `mode nb|sb|both`, `format table|json|csv`, `help` built-in.
- Every `show`/`verify`/`trace`/`sql` leaf is reachable.
- Tip: `mode sb` then `show chassis` to inspect SB-only views without re-typing `--mode sb`.

---

## `show` — What's Where

### Discovery: "what is this thing?"

```bash
ovnql --demo show find 10.0.1.11        # IP → port/LSP/switch/router
ovnql --demo show find 00:00:00:01:00:11 # MAC
ovnql --demo show find web1              # name → port/switch/ACLs
ovnql --demo show find fd00:1::11/64     # subnet
ovnql --demo show find 3f4a9c             # UUID prefix
ovnql --nb-dump nb.dump.gz show find 192.168.1.166  # duplicate IP → 2 ports
```

### Cloud-style: VPCs & Subnets

```bash
ovnql --demo show vpc                    # routers + subnets, port counts, GW, NAT/LB
ovnql --demo show vpc lr1                # one VPC: neighbors, routes, PBR, NAT, LB
ovnql --demo show subnet                 # switches: CIDR, VPC, GW, ports
ovnql --demo show subnet --ip 10.0.1.11  # which subnet owns this IP
ovnql --demo show subnet --az az1        # (OVN-IC) per-AZ
```

### Switching

```bash
ovnql --demo show sw                     # all switches
ovnql --demo show sw web                 # one switch: ports, routers, ACLs, PGs, AS, LB, DHCP, SFC
ovnql --demo show ports                  # all ports: IPs, MAC, chassis, state
ovnql --demo show ports --ip 10.0.1.0/24 # filter by IP/subnet/range
ovnql --demo show port web1              # one port: switch, chassis, GW, groups, ACLs, NAT, LB (+vm/dhcp if IDF)
ovnql --demo show port 3f4a9c             # UUID prefix works
ovnql --demo show lineage                # port-group → port → IP → switch → chassis
ovnql --demo show port-groups            # PGs: members, ACLs, SB copies
ovnql --demo show port-groups pg_db      # one PG
ovnql --demo show address-sets           # AS: ports, rules, NB/SB diff
ovnql --demo show all                    # everything on one page (switches, routers, LB, PBR, NAT, DNS...)
ovnql --demo show dns                    # DNS names OVN answers
ovnql --demo show dhcp                   # DHCP subnets, GW, DNS, MTU
```

### Routing

```bash
ovnql --demo show routers                # all routers
ovnql --demo show routers lr1            # neighbors, routes, PBR, NAT, LB
ovnql --demo show interfaces             # router IFs: networks, who behind them
ovnql --demo show neighbors              # who sits on each IF
ovnql --demo show route-chassis          # gateway chassis HA
ovnql --demo show routes lr1             # routing table + next-hop device
ovnql --demo show routes lr1 --ip 10.8.1.1 # longest-prefix lookup
ovnql --demo show path --from web1 --to 10.0.2.21 --proto tcp --dport 5432
ovnql --demo show bgp                    # dynamic routes (SB)
ovnql --demo show pbr                    # policy routing
ovnql --demo show nat                    # SNAT/DNAT/FIP
ovnql --demo show lb                     # LB VIPs → backends
ovnql --demo show bfd                    # BFD sessions
```

### Security

```bash
ovnql --demo show acl --sw web           # ACLs on switch (own + via PGs)
ovnql --demo show acl --port web1 --dir incoming
ovnql --demo show acl --group pg_db --compiled  # SB compiled
ovnql --demo show acl --sw web --from-ip 10.0.1.0/24 --port-number 5432 --proto tcp
ovnql --demo show qos
ovnql --demo show label                  # all labels/tags
ovnql --demo show label 1234             # label → ACL/function
ovnql --demo show label owner=team-a     # external_ids tag
```

### Service Chains

```bash
ovnql --demo show sfc groups
ovnql --demo show sfc functions
ovnql --demo show sfc path --from web1 --to db1 --proto tcp --dport 80
ovnql --demo show sfc flows
```

### Flows, Cookies, Labels

```bash
ovnql --demo show flows                  # SB Logical_Flow (needs --all >20k)
ovnql --demo show cookie 0x7f97          # cookie → NB rule + ovs-ofctl
ovnql --demo show label 0x1a2b           # label → ACL
ovnql --demo show trace                  # NB rule vs SB flow vs chassis
```

### Overlay / Physical

```bash
ovnql --demo show macs                   # FDB
ovnql --demo show arp                    # IP→MAC
ovnql --demo show stretched              # localnet/vtep/remote/external ports
ovnql --demo show physical-switches
ovnql --demo show vpn                    # chassis ↔ chassis + IPsec
ovnql --demo show tunnels                # VNI ↔ switch/router, tunnel EPs
ovnql --demo show chassis                # hypervisors, tunnels, lag
ovnql --ahv-dump /home/nutanix/pc_dump_mini show host-ovs  # per-host OVS: OVN port → tap/ofport (dump-only; needs AHV GW dump)
ovnql --ahv-dump /home/nutanix/pc_dump_mini show host-ovs --host Caesars11-4 --host 10.35.140.65  # filter by chassis/IP
```

### Man pages & Info manual

Per-command man pages (troff) live in `docs/man/`: `man -l docs/man/ovnql.1`, `man -l docs/man/ovnql-show-link-saturation.1`, etc. Installed: `sudo cp docs/man/*.1 /usr/local/share/man/man1/ && mandb`. Long-form manual: [`docs/info/manual.md`](info/manual.md) (architecture, data flows, per-option deep dive, troubleshooting, FAQ). Every option cross-table: [`docs/info/options-reference.md`](info/options-reference.md).

### Link Saturation (SAR, AHV+PC, dump-only, OOM-safe)

```bash
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation -1h --limit 20
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation --host 10.35.140.65 --iface eth3 --detail --limit 50
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation --threshold 80 --anomalies-only --limit 20
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation --since -1h --format json | jq .
```

Source: AHV `ahv_gateway/<host>/files/var/log/sa/sa*` (binary 10s, 56–163M) via `sar -n DEV/EDEV` + PC `/var/log/sa/sa*` + text `sar*` (dump or live auto-discovered; `DEFAULT_DUMP_CANDIDATES` includes `/home/nutanix/pc_dump_mini`). Needs `sysstat` `sar` to decode + `pip install ovnql[sar]` (`pandas`/`numpy`) for table; without deps shows raw slice.

Columns (summary, 1 row/NIC): `host`, `nic`/`iface`, `time_range` + `peak_time`, `%ifutil_peak`/`%ifutil_avg` (kernel `%ifutil` else Garuda `util_comb%`), `pps_peak`/`rxpps`/`txpps`, `rxkB/txkB`, `anomaly` inline (`warning: Interface Saturation 87% (3×)`) + footer `anomalies: N (Garuda warn=80 crit=90)`. Detail (`--detail`): per-interval `timestamp`/`time`, `%ifutil`, `pps`, `rxkB/s`/`txkB/s`/`rxpck/s`/`txpck/s`/`rxcmp/s`/`txcmp/s`/`rxmcst/s` + computed `util_rx/tx/comb%` + EDEV `rxerr/txerr/rxdrop/txdrop/coll/txcarr/rxfram/rxfifo/txfifo` when present + `host_file`. `--anomalies-only` lists detector rows: `host/type/severity/iface/metric/peak/start/end/duration_min/desc`.

Flags: positional `-1h` sugar + `--since/--window/--from/--range WINDOW` (`1m..30d`, `parse_window` shared with `verify fns flow`), `--host HOST[,HOST]` substring/IP (scales to 100s hosts), `--iface IFACE`, `--speed {1,10,25,40,100} Gbps` (default 1 Gbps for `util%`), `--threshold PCT` (`%ifutil or bandwidth util >= PCT`), `--anomalies-only`, `--detail`, `--limit` (default 1000 hard 5000, summary caps `showing N/M — use --host` hint), `--ahv-dump/--sar-dump/--dump` + env `OVNQL_AHV_DUMP`/`OVNQL_SAR_DUMP`. Table rendered via `render("table")`; JSON/CSV/NDJSON keep full rows + `anomalies` list.


### TCP / Ping Loss / Latency (filtered SAR views)

Filtered views over the same SAR table — same options as link saturation plus an anomaly-type filter:

| Command | Shows | `--fail` variant |
|---------|-------|------------------|
| `show tcp loss` | `Packet Drops` + `Error Spike` + `Packet Flood` (EDEV rxdrop/txdrop/rxerr/txerr) | `show tcp loss fail` / `show tcp loss --fail` |
| `show ping loss` | `Packet Drops` + `Error Spike` | `show ping loss fail` |
| `show latency` | `Sudden Traffic Drop` + `Traffic Asymmetry` + `Bandwidth Saturation` + `Interface Saturation` | `show latency fail` |

Examples:
```bash
ovnql --demo show tcp loss --threshold 80
ovnql --ahv-dump /home/nutanix/pc_dump_mini show tcp loss fail --threshold 80 --host 10.35.140.65
ovnql --demo show ping loss --threshold 80
ovnql --demo show latency --threshold 80
ovnql --ahv-dump /home/nutanix/pc_dump_mini show latency fail --host 10.35.140.65 --json | jq .
```

Man pages: [`docs/man/ovnql-show-tcp-loss.1`](man/ovnql-show-tcp-loss.1), [`docs/man/ovnql-show-ping-loss.1`](man/ovnql-show-ping-loss.1), [`docs/man/ovnql-show-latency.1`](man/ovnql-show-latency.1), [`docs/man/ovnql-show-latency-fail.1`](man/ovnql-show-latency-fail.1).

Overshadowed threshold behavior for filtered views: `--threshold PCT` still gates `%ifutil`/bandwidth util; drop/error anomalies hide if `peak_value < PCT` when PCT≥80.

OOM-safe: per-host streaming (never concat all hosts), pick 1 file/host (2 if window>6h), per-chunk `tail 3000` / detail `tail 2000/nic hard 5000`, text `header + tail 30k` + `filter_text_by_window` caps, RSS guard 900 MB, `--host` narrows before parse. Threshold uses `max(%ifutil, util_comb, util_rx, util_tx)` so `Bandwidth Saturation` 80% counts even if `%ifutil` low.

### OVN-IC & System

```bash
ovnql --ic show az
ovnql --ic show gateways
ovnql --demo show port_set               # port-sets: Flex MD5 vs App uuid5
ovnql --demo show config                 # NB_Global/SB_Global
ovnql --demo show sync                   # northd + chassis lag
ovnql --demo show drift                  # unbound ports, dangling refs
ovnql --demo show tables                 # list queriable tables/views
ovnql --demo show schema ovn_views.acls
```

### Flow Policies (IDF, `show` NS)

```bash
ovnql --demo show policies               # list (uuid+name)
ovnql --demo show policies get <name>    # full JSON
ovnql --demo show service_groups
ovnql --demo show address_groups
ovnql --demo show entity_groups
ovnql --demo show network_functions
ovnql --demo show categories
```

Short aliases: `show ag/sg/eg/cat`, `show groups→service_groups`, `sh→show`.

---

## `verify` — ACL Checks

### 1. Two-port verify (any endpoint type)

```bash
ovnql --demo verify acl web1 db1
ovnql --demo verify acl web1 db1 --proto tcp --dport 5432 --one-way
ovnql --demo verify acl 10.0.1.11 10.0.2.21 --proto tcp --dport 22
ovnql --demo verify acl 8.8.8.8 db1 --proto tcp --dport 443   # external ↔ VM
ovnql --demo verify acl web1 db1 --proto udp --dport 53
```

Outputs both IPv4+IPv6 and both directions by default, with per-direction `ALLOW/DROP/REJECT`, host/VNI/metadata, rule, cookies, `ovs-ofctl`, and Mermaid diagram.

### 2. FNS flow verify (Cadmus vs OVN)

```bash
ovnql verify fns flow                         # all, last 1h
ovnql verify fns flow --window 24h            # last 24h
ovnql verify fns flow -24h --fail             # sugar: -24h = --window 24h, fail = --fail
ovnql verify fns flow 192.168.1.10 --window 7d
ovnql verify fns flow --discovered --fail
ovnql --demo verify fns flow --window 1h --json | jq '.[] | {src_ip,dst_ip,status}'
ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz verify fns flow --window 30d --limit 50000 --page 2 --page-size 100
```

See dedicated guide: `docs/verify-fns-flow.md` (windows, filters, duplicate-IP, pagination, OOM guards, examples).

---

## `trace` — Hop-by-Hop Forensics

```bash
ovnql --demo trace web1 db1 --proto tcp --dport 5432             # cross-host IPv4+IPv6
ovnql --demo trace web1 db1 --proto tcp --dport 5432 --one-way   # one direction
ovnql --demo trace 8.8.8.8 db1 --proto tcp --dport 5432          # external → VM (multi-RC)
ovnql --demo trace web1 10.8.1.1 --proto tcp --dport 443         # ECMP multi-path
ovnql --demo trace web1 10.96.0.10 --proto tcp --dport 5432      # LB VIP → backends
```

Each hop: switch/router/chassis, in/out interface (type, IP, MAC, key, peer), ACL verdict, route selection (winner + losers, PBR, L2 mangle, ARP), tunnel (GENEVE VNI, keys, `geneve_opt`), tcpdump plan (VM ingress, tunnel, VM egress), Mermaid.

**AHV tap/ofport (dump-only):** OVN knows logical port `port_xxx → chassis/tunnel_ip`, but the Linux tap device (`tapN`) and datapath `ofport` live only in AHV's OVSDB `conf.db` (`Interface name/ofport`). PC→AHV SSH is firewalled, so `ovnql` gets this exclusively from a `panacea_cli` AHV Gateway mTLS dump — no SSH fallback.

```bash
# 1. On Prism Central (PCVM 10.35.138.217), collect the dump via AHV GW (port 7030, ClusterHealthService cert):
panacea_cli --panacea-host 127.0.0.1 flow_pc_dump.py --output_dir /home/nutanix/pc_dump_mini
# → writes /home/nutanix/pc_dump_mini/ahv_gateway/<ahv_ip>/files/etc/openvswitch/conf.db

# 2. Use the dump for tap/ofport:
ovnql --ahv-dump /home/nutanix/pc_dump_mini trace web1 db1 --proto tcp --dport 5432
ovnql --ahv-dump /home/nutanix/pc_dump_mini show host-ovs
# env-var form:
export OVNQL_AHV_DUMP=/home/nutanix/pc_dump_mini
ovnql trace web1 db1

# Effect: `trace` hops show `tap=tap37 ofport=112` on the owning chassis and the
# tcpdump plan becomes `tcpdump -i tap37` (not placeholder `<vm-iface>`);
# `show host-ovs` fills the TAP/OFPORT columns. Without --ahv-dump they stay
# placeholder / `<--ahv-dump to fetch>` by design.
```

Pass `--ahv-dump DIR` globally (`--ahv-dump` in `ovnql trace|show host-ovs`, also `OVNQL_AHV_DUMP` env). `trace` honors both the handler flag and the global `ovnql --ahv-dump DIR trace ...`; `handlers/trace.py` and `trace/core.py` (pure-Python `python3 -m ovnql`) share the same dump wiring.

---

## `sql` — Raw Queries

```bash
ovnql --demo sql "SELECT switch, count(*) AS ports FROM ovn_views.ports GROUP BY 1 ORDER BY 2 DESC"
ovnql --demo show vpc --show-sql               # see SQL, paste into sql
ovnql --demo --json show ports | jq .
# helpers:
ovnql --demo sql "SELECT * FROM ovn_views.acls WHERE switch='web' AND action='drop'"
```

Tables: `ovn_nb.*` (OVSDB names), `ovn_sb.*`, `ovn_views.*` (ready-made), `ovn_links.*` (joins). `show tables` / `show schema <table>`.

---

## `verify fns flow` — Deep Dive

> Zero-OOM stream + dedupe on `(src_ip,dst_ip,proto,dport,rule_uuid,direction)` ignoring `src_port`; windows `1m..30d` default `1h`; `MAX 10k/100k`, chunk 1k, RSS guard 800 MB local-only.

```
Cadmus network_flow_info → iter_flows_deduped (window, dedupe) → ip_to_ports fan-out → Walk.acl_eval (out+in) → PASS/MISMATCH
```

- **Discovered** = `rule_uuid != ""` (FNS matched), **undiscovered** = empty (still verified).
- **Duplicate IP:** `192.168.1.10` on 2 LSPs → `ip_to_ports[ip] = [p1, p2]`, fan-out `src_ports × dst_ports`, labels `port@switch neutron:name`, short-circuit on `ALLOW`.
- **Window:** `now = max(_modified_us)` in data, not wall clock; `-24h` sugar via `_normalize_window_tokens`.
- **Output:** header with `distinct/raw/limit/chunk/dedupe/page + discovered+undiscovered`, `MISMATCH m/N`, rows `STATUS src->dst PROTO/DPORT xN rule VERDICT (detail)`. JSON adds `uuid,discovered,dup_count,acl_rule,first/last/modified_us`.

Full reference with all variants, per-port & bare-word rules, offline/live parity, pagination, troubleshooting: **`docs/verify-fns-flow.md`**.

---

## IDF Enrichment

VM names, DHCP IPs, categories, VPC human names, host details (domain/cluster/host IP) come from IDF.

| Flag | When |
|---|---|
| Auto (default) | Eligible `show vpc/routers/subnet/sw/ports/dhcp/bgp/...` on live — tries IDF, warns but continues if missing |
| `--with-idf` | Force on (snapshot with embedded IDF, or live with probe) |
| `--no-idf` | Force off |
| Never | `demo`, `snapshot` without `--with-idf`, OVN-IC, `show sync|drift|acl|flows` |

Eligible set: `show vpc/routers/subnet/sw/ports/port/dhcp/sfc/bgp/stretched/vpn/macs/arp/routes/route-chassis/tunnels/chassis`.

---

## Offline Workflow

```bash
# 1. Dump at OVN central
ovsdb-client dump unix:/var/run/ovn/ovnnb_db.sock | gzip > nb.dump.gz
ovsdb-client dump unix:/var/run/ovn/ovnsb_db.sock | gzip > sb.dump.gz

# 2. Use anywhere, no OVN needed
ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz show vpc
ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz verify acl web1 db1 --proto tcp --dport 5432
ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz verify fns flow --window 30d
ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz trace web1 db1 --proto tcp --dport 80

# 3. Bundled fixtures (no dump step)
ovnql --nb-dump tests/fixtures/nb-117.dump.gz --sb-dump tests/fixtures/sb-117.dump.gz show vpc
ovnql --nb-dump tests/fixtures/nb-163.dump.gz --sb-dump tests/fixtures/sb-163.dump.gz show ports | grep 192.168.1.166

# 4. Demo (synthetic, no files)
python3 -m ovnql --demo show sw
python3 -m ovnql --demo verify fns flow --window 1h
```

Snapshot with IDF: `ovnql --nb tcp:host:6641 snapshot --with-idf out.json.gz` → `ovnql --snapshot out.json.gz show vpc`.

---

## Common Recipes

### "What is this IP and what can it reach?"

```bash
ovnql --demo show find 10.0.1.11
ovnql --demo show port web1
ovnql --demo verify acl web1 db1
ovnql --demo trace web1 db1 --proto tcp --dport 5432
```

### "Which ACL blocks this?"

```bash
ovnql --demo show acl --sw web --from-ip 10.0.1.0/24 --port-number 5432 --proto tcp
ovnql --demo verify acl web1 db1 --proto tcp --dport 5432 --prompt
ovnql --demo sql "SELECT * FROM ovn_views.acls WHERE switch='web' AND action='drop'"
```

### "Verify all FNS observed flows"

```bash
ovnql verify fns flow --window 30d
ovnql verify fns flow --window 30d --fail --json > mismatches.json
ovnql verify fns flow --discovered --window 24h --sort dup_count:desc
```

### "Cross-site / offline audit"

```bash
ovnql --nb-dump siteA-nb.dump.gz --sb-dump siteA-sb.dump.gz verify fns flow --window 7d --fail
ovnql --nb-dump siteB-nb.dump.gz verify fns flow --window 7d  # UNKNOWN means IP not in this site (expected)
```

### "Link saturation from SAR"

```bash
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation -1h --limit 20
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation --host 10.35.140.65 --iface eth3 --detail --limit 50
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation --threshold 80 --anomalies-only
ovnql --ahv-dump /home/nutanix/pc_dump_mini show link saturation --host 10.35.140.65,10.35.140.66 --since -6h --format json | jq .
```

### "OVN-IC"

```bash
ovnql --ic --nb-dump ic-nb.dump --sb-dump ic-sb.dump show az
ovnql --ic show gateways --az az1
ovnql --ic show routes --ip 172.17.0.10
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `no cadmus flows window Xs…` | Widen `--window`, drop `--discovered/--fail/--port` filters |
| `MISMATCH UNKNOWN ('10.x.x.x')` | IP not in this NB's LSPs — use correct dump for that site |
| `deduped flow count exceeds --limit` | `--limit 50000` or `--all` (hard 100k) or narrow `--port` |
| `window 1m..30d` | Use `1m..30d`, e.g. `--window 2m` not `30s` |
| `OVN_NB_DB not set` / timeout | Pass `--nb`/`--sb` or run on node (auto) or use `--demo`/dumps |
| `cadmus: command not found` | `cadmus check` is hidden — use `verify fns flow` |
| `python: annotations` error on node | Use `python3` (system `python` may be 2.6) |

---

## See Also

- `docs/verify-fns-flow.md` — all `verify fns flow` variants, windows, filters, duplicate-IP, offline/live, JSON, pagination
- `docs/design-cadmus-verification.md` — architecture, data model, zero-OOM, fan-out, ACL eval, testing
- `README.md` — install, connection, cloud-style `show`/`verify`/`trace` intro, MCP, OVN-IC
- `ovnql --help`, `ovnql <cmd> --help`, `ovnql handlers`, `show tables`

