# ovnql — Info Manual

> Comprehensive reference for the read-only OVN diagnostic CLI `ovnql`.
> Covers architecture, data flows, SAR pipeline, per-option deep dives, and FAQ.
> Companion: `options-reference.md` (tabular option matrix).

---

## 1. Overview

**ovnql** is a read-only `show` / `verify` / `trace` / `sql` CLI over OVN
Northbound and Southbound OVSDB. It answers:

- What exists and where (VPCs, subnets, switches, ports, port-groups, address-sets, routers, ACLs, …)
- Which ACL path is taken between two endpoints (IPv4+IPv6, both directions)
- Where a packet hops (switch, router, chassis, tunnel, NAT/PBR, tcpdump)
- Which host/interface is saturated or dropping (SAR link-health: `show link saturation` + filtered views `tcp loss` / `ping loss` / `latency`)

It works:

| Source | How |
|---|---|
| Live OVN | `tcp:` / `ssl:` / `unix:` OVSDB remotes (auto-discovered on OVN central) |
| Live OVN-IC | `tcp:` / `ssl:` / `unix:` for `OVN_IC_*` DBs, or `--ic` |
| Dump files | `ovsdb-client dump` text files (`.gz` too), standard OVN or OVN-IC |
| Snapshot | `ovnql snapshot FILE` then `ovnql --snapshot FILE` |
| Demo | `ovnql --demo` (bundled snapshot, no OVN) |

Python 3.10+ only. Pure mode (`python3 -m ovnql` or `OVNQL_PURE=1`) has **zero** third-party deps.

---

## 2. Architecture Diagram

```
                    OVSDB dumps or live remotes
                    (ovsdb-client dump | tcp:/ssl:/unix:)
                              |
                              v
                    ovnql/ovsdb.py  Snapshot(nb, sb)
                    - parses dump layout (version-agnostic)
                    - one txn per DB when live (consistent per DB, moment apart across DBs)
                              |
                              v
                    ovnql/engine.py + ovnql/views/*.sql
                    - ovn_views.* : ports, acls, routes, chassis, tunnels, ...
                    - pyengine.py is the pure-Python engine (OVNQL_PURE)
                    - ovnshim.py = from .engine import Engine
                              |
                              v
                    ovnql/forest.py  Leaf("module:func", help, needs, sb, ic)
                    - every command is one Leaf; Adding a command = one leaf + one @handler
                    - ALIASES: sh->show, check->verify, vpcs->vpc, rc->route-chassis, ...
                    - lazy import: handler module loaded only when invoked
                              |
                              v
                    ovnql/handlers/*.py  (Forest leaves)
                    - reports / switching / routing / security / overlay
                    - system / flows / sfc / host / sar / portset / ...
                    - cadmus_check / observed / fns_flow / trace / query / ...
                              |
                              v
                    ovnql/render.py
                    - table / json / csv / ndjson
                    - --fields / --match / --sort / --limit / --wide / --full / --raw / --show-sql
                    - interactive shell pipes: | grep -i/-v/-E/-F/-w/-c/-n/-A/-B/-C/-e | head | tail | wc | sort | more | less
                              ^
                              |
                    IDF (optional, --with-idf / --no-idf / auto on PC)
                    - VM names, DHCP IPs, VPC categories, host_ip/cvm_ip/bmc_ip
                    - idf.cadmus parse_window(), health scoring, window helpers
```

---

## 3. Data Flow

### 3.1 Normal (OVN) path

```
OVSDB dump text (NB+SB) or live remote
  -> ovsdb.py: Snapshot(nb_text, sb_text)  [or Remote with one txn/DB]
  -> engine.py: Engine(Snapshot) + views/*.sql  [materialize ovn_views.*]
  -> forest.py: resolve(words) -> Leaf -> load() -> handler func
  -> handlers/<family>.py: handler(ctx, args) -> Query(sql, params, cols)
        ctx = Context(engine, opts, idf_snapshot)
        Query may carry sb Query for --mode both union, or Flows() for chassis
  -> engine.query(Query.sql, Query.params) -> rows
  -> render.py: format rows as table/json/csv/ndjson, apply --fields/--match/--sort/--limit
```

### 3.2 SAR pipeline

```
find SA files
  sar/dump.py: autodiscover_dump_dir(explicit) -> DEFAULT_DUMP_CANDIDATES
               /home/nutanix/pc_dump_mini, /tmp/pc_dump_mini, pc_dump_mini, ./pc_dump_mini
               + $OVNQL_AHV_DUMP / $AHV_DUMP / $OVNQL_SAR_DUMP / $SAR_DUMP
               validate: files/var/log/sa/sa* layout (ahv_gateway/<host>/files/var/log/sa/saNN)

per host, streamed:
  sar/dump.py: sar_text_from_sa_path(sa_path, window_secs)
               runs `sar -f <SA> -n DEV -n EDEV` -> text; window pre-filter on timestamps
               never reads whole binary SA into Python lists without limit

  sar/parser.py: parse_sar_text(content, source_name)
               bulk line classification in one pass
               pandas read_csv (C engine) for columns
               vectorized pd.to_datetime
               -> ParsedSAR(hostname, date_str, sections: {network, network_errors, ...})
               MD5 cache per content

  sar/network_analyzer.py: ParsedSAR.network_for_nic(nic) -> DEV slice (rxkB/s, txkB/s, rxpck/s, txpck/s, %ifutil, rxcmp/s, txcmp/s, rxmcst/s)
                           ParsedSAR.network_errors_for_nic(nic) -> EDEV slice (rxerr/s, txerr/s, rxdrop/s, txdrop/s)
                           compute_utilization(df, capacity_kbps) -> util_combined_pct / util_rx_pct / util_tx_pct / headroom
                           link_capacity_kbps(speed_label) from LINK_SPEEDS: 1G=125k, 10G=1.25M, 25G=3.125M, 40G=5M, 100G=12.5M kB/s
                           compute_asymmetry() / compute_packet_sizes() helpers

  sar/anomaly_detector.py: detect_anomalies(parsed, speed_label, thresholds=DEFAULT_THRESHOLDS, nics)
                           per NIC: network_for_nic + network_errors_for_nic
                           _detect_multicast_storm / _bandwidth_saturation / _packet_flood
                           / _traffic_asymmetry / _sudden_drop / _ifutil_saturation
                           + _error_spike / _packet_drops (from EDEV)
                           -> List[Anomaly] sorted by severity (critical > warning > info) then time
                           thresholds: multicast_spike 3x + abs 100, bandwidth 80%, flood 500k pps,
                                       error 1.0, drop 1.0, asymmetry 0.8, drop zscore 2.5, ifutil 80/90

  handlers/sar.py: _build_summary_pandas(parsed_by_host, window_secs, speed, threshold, fail_only)
                   1 row per host/NIC: peak %ifutil (from %ifutil col or computed), avg rxkB/s/txkB/s/rxcmp/txcmp/rxmcst,
                                   status via _status_from_util(peak, warn 80, crit 90),
                                   optional anomaly join, threshold / fail filtering
                   LLDP join: _lldp_lookup(dump_dir) via host_ovs_dump.dump_lacp() -> {(host_ip, iface): "tor:port"}
                   saturation() vs tcp_loss() / ping_loss() / latency():
                     saturation = unfiltered + %ifutil grading
                     tcp_loss   = keep Packet Drops + Error Spike + Packet Flood
                     ping_loss  = keep Packet Drops + Error Spike
                     latency    = keep Sudden Traffic Drop + Traffic Asymmetry + Bandwidth Saturation + Interface Saturation

  render: table / json / csv / ndjson; --detail adds per-interval rows (tail 2000/nic, hard 5000)

OOM safety throughout:
  - cap text lines before pandas (tail 30k)
  - per-NIC summary: 1 row per host/NIC (scales to 100s hosts)
  - detail per-interval only with --detail (tail 2000/nic, hard 5000)
  - RSS soft guard from idf.cadmus
  - stream per host, never concat all hosts into one huge DF without filter
  - zero-dep fallback: if pandas/numpy missing, return raw sar slice
```

---

## 4. Connecting

```bash
# Demo (no OVN)
ovnql --demo show vpc
ovnql --demo trace web1 db1 --proto tcp --dport 5432

# Live on OVN central (auto-discovers unix:/var/run/ovn/ovn*_db.sock)
ovnql show vpc

# Live TCP
ovnql --nb tcp:10.0.0.5:6641 --sb tcp:10.0.0.5:6642 show vpc

# TLS
ovnql --nb ssl:ovn.example.com:6641 --ca-cert ca.pem --cert cert.pem --key key.pem show vpc

# Dump files
ovsdb-client dump unix:/var/run/ovn/ovnnb_db.sock | gzip > nb.dump.gz
ovsdb-client dump unix:/var/run/ovn/ovnsb_db.sock | gzip > sb.dump.gz
ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz show vpc

# One side only
ovnql --nb-dump nb.dump.gz show acl
ovnql --sb-dump sb.dump.gz show chassis

# Snapshot (with IDF if live)
ovnql snapshot out.json.gz
ovnql --snapshot out.json.gz show vpc

# AHV dump for host/SAR enrichment
export OVNQL_AHV_DUMP=/home/nutanix/pc_dump_mini
ovnql show link saturation -1h --host 10.35.140.65
```

---

## 5. Global Options — Deep Dive

### `--mode both|nb|sb`

Controls which DBs are contacted. `both` (default) reads NB+SB in parallel, one transaction each — consistent per DB, moment apart across DBs. `nb` sees authored state (ACLs/PBR/NAT/LB/QoS as written); `sb` sees compiled state (flows, tunnels, chassis). Handlers declare `needs` (e.g. `needs="nb"`); `forest.Leaf(sb=...)` points to SB fallback.

**Why:** Isolate authored vs compiled, or skip contacting the other DB.

**Example:** `ovnql --mode sb show chassis` or in shell `mode sb`.

### `--format` / `--json` / `--fields` / `--match` / `--sort` / `--limit` / `--wide` / `--full` / `--raw` / `--show-sql`

Every command respects these. `--match "priority > 500"` is a SQL WHERE on output columns. `--show-sql` prints the underlying SQL without running it (audit). `--raw` includes raw OVN match expressions. `--fields` narrows columns; `--wide` expands to all.

**Examples:**

```bash
ovnql --demo show ports --json | jq '.[].ips'
ovnql --demo show acl --sw web --match "priority > 500"
ovnql --demo show vpc --show-sql
```

### `--ahv-dump` / `--sar-dump` / `--dump` + autodiscovery

Dump dir for host-OVS enrichment and SAR. Probes in order: explicit arg → `$OVNQL_AHV_DUMP` / `$AHV_DUMP` / `$OVNQL_SAR_DUMP` / `$SAR_DUMP` → `DEFAULT_DUMP_CANDIDATES` (`/home/nutanix/pc_dump_mini`, `/tmp/pc_dump_mini`, `pc_dump_mini`, `./pc_dump_mini`). Validated by `files/var/log/sa/sa*` layout.

**Why:** Dump-only (no SSH) enrichment for trace/host-ovs and SAR. Autodiscovery means most users don't pass the flag at all.

**Example:** `ovnql --ahv-dump ./pc_dump_mini show link saturation -1h --host 10.35.140.65`

### `--with-idf` / `--no-idf`

IDF enrichment (VM names, DHCP IPs, VPC categories, host_ip/cvm_ip/bmc_ip). Auto-enabled on PC for eligible commands.

### `--pager` / `--no-pager` + shell pipes

`--pager` pages through `$PAGER` (less/more); `--no-pager` disables. In shell, pipes `| grep -i/-v/-E/-F/-w/-c/-n/-A/-B/-C/-e | head | tail | wc | sort | more | less | pager` are built-in.

---

## 6. SAR Commands — Per-Option Deep Dive

All four SAR commands share the same option set; they differ only in which anomaly types are kept.

| Command | Kept anomaly types |
|---|---|
| `show link saturation` | All + %ifutil grading (Garuda warn 80 / crit 90) — **unfiltered** |
| `show tcp loss` | Packet Drops + Error Spike + Packet Flood |
| `show ping loss` | Packet Drops + Error Spike |
| `show latency` | Sudden Traffic Drop + Traffic Asymmetry + Bandwidth Saturation + Interface Saturation |

### Window options

**`WINDOW` positional / `--since` / `--window` / `--from` / `--range`**

Sugar forms like `-1h`, `-30m`, `-2d`, `-7d` (range 1m..30d). Bare positional `-1h` is shorthand for `--since -1h`. All aliases map to the same `parse_window()` → seconds → `sar_text_from_sa_path` window filter.

- **What:** Time window to analyze (SAR timestamps filtered to window before pandas).
- **Why:** Limit to incident window; peaks otherwise diluted.
- **Example:** `ovnql show link saturation -1h --host 10.35.140.65` or `ovnql show link saturation --since -30m`
- **Logic:** `handlers/sar.py _resolve_window_secs()` tries `--since`/`--window`/`--from`/`--range`/positional in order; `idf.cadmus.parse_window()` → seconds; SAR text sliced to window before parsing.

### `--host HOST` / positional `HOST`

Filter to one AHV host IP/hostname. Comma-separated list supported (100s hosts: `10.35.140.65,10.35.140.66,10.35.140.68`).

- **What:** Only that host's SA files are read.
- **Why:** Isolate suspect, compare a pair, or keep the table short.
- **Example:** `ovnql show link saturation -1h --host 10.35.140.65` or `ovnql show link saturation -1h 10.35.140.65`
- **Logic:** `_host_matches()` case-insensitive substring + exact-IP per comma part; non-matching hosts never parsed (stream per host, never concat all).

### `--iface IFACE` / `--interface IFACE` / positional `IFACE`

Filter to one interface (eth0, br0, bond0, tap*, …). `lo` excluded by default.

- **What:** Only that NIC's DEV/EDEV slices are analyzed.
- **Why:** Separate uplink vs bridge vs tap signals.
- **Example:** `ovnql show link saturation -1h --host 10.35.140.65 --iface eth0`
- **Logic:** Post-filter on `ParsedSAR.nic_list()` / `network_for_nic(nic)`; `EXCLUDED_IFACES_DEFAULT={"lo"}` in `sar_config.py`.

### `--speed SPEED`

Link speed for util% denominator. One of `1 Gbps` (default), `10 Gbps`, `25 Gbps`, `40 Gbps`, `100 Gbps`; custom Mbps via engine.

- **What:** Capacity used for `%ifutil` and `headroom`.
- **Why:** Wrong speed skews the grade (Garuda warn 80 / crit 90).
- **Example:** `ovnql show link saturation -1h --speed "25 Gbps" --threshold 80`
- **Logic:** `LINK_SPEEDS` maps label → kB/s (1 Gbps = 125_000 kB/s); `link_capacity_kbps()` + `compute_utilization()` add `util_combined_pct` / `util_rx_pct` / `util_tx_pct` / `headroom_rx_kBps`.

### `--threshold PCT`

Only show rows where peak %ifutil (link saturation) or anomaly peak (filtered views) >= PCT. Garuda thresholds: warn 80, crit 90.

- **What:** Noise gate.
- **Why:** Surface only saturated/significant rows.
- **Example:** `ovnql show link saturation -1h --threshold 80 --host 10.35.140.65`
- **Logic:** `_status_from_util(peak, th_warn=80, th_crit=90)` → OK/WARNING/CRITICAL; post-filter on peak; distinct from `--fail` which filters by status and adds LLDP.

### `--fail` / bare `fail`

Only failed (critical/warning) rows. Adds an LLDP neighbor column (`tor:port`) when dump contains lldpctl state.

- **What:** Incident view — degraded links with ToR peer for escalation.
- **Why:** During an outage, only failing links matter.
- **Example:** `ovnql show link saturation -1h --fail` or `ovnql show link saturation -1h fail`
- **Logic:** Filter summary to `status in (WARNING, CRITICAL)`; then `_lldp_lookup(dump_dir)` via `host_ovs_dump.dump_lacp()` joins `{(host_ip, iface): "tor:tor_port"}` as extra column. Separate man pages: `ovnql-show-link-saturation-fail(1)`, `ovnql-show-latency-fail(1)`.

### `--anomalies-only` / bare `anomalies-only`

Only rows that triggered any detector (any anomaly, not just util).

- **What:** Narrow to NICs with ≥1 anomaly.
- **Why:** See only anomalous NICs alongside saturation.
- **Example:** `ovnql show link saturation -1h --anomalies-only --threshold 80`
- **Logic:** `anomalies_to_dataframe(detect_anomalies(parsed))` → filter summary to NICs present in anomalies.

### `--detail` / bare `detail`

Per-interval detail: one row per SAR interval with time, %ifutil, pps (or rxdrop/txdrop, etc depending on view).

- **What:** Time-series within the window, not just the summary.
- **Why:** Find the exact minute of the spike.
- **Example:** `ovnql show link saturation -1h --host 10.35.140.65 --iface eth0 --detail`
- **Logic:** `network_for_nic` slice with tail 2000/NIC (hard 5000); OOM guard — detail never materialized for all NICs at once.

### `--ahv-dump` / `--sar-dump` / `--dump` (SAR-specific)

Same as global `--ahv-dump`, but also valid as a per-command flag. Autodiscovered from `DEFAULT_DUMP_CANDIDATES`: `/home/nutanix/pc_dump_mini`, `/tmp/pc_dump_mini`, `pc_dump_mini`, `./pc_dump_mini` plus env vars.

- **What:** Where to find `ahv_gateway/<host>/files/var/log/sa/sa*`.
- **Why:** Non-default dump locations.
- **Example:** `ovnql show link saturation -1h --ahv-dump /home/nutanix/pc_dump_mini --host 10.35.140.65`
- **Logic:** `sar/dump.py autodiscover_dump_dir(explicit)` probes explicit → env → candidates; validates with `_is_valid_dump_dir()` checking `ahv_gateway` children and `files/var/log/sa` layout.

---

## 7. verify acl — Per-Option Deep Dive

`ovnql verify acl FROM TO [--proto PROTO] [--port-number N|A-B] [--from-port N|A-B] [--both|--one-way]`

Checks **both IP families** and **both ACL directions** (src outbound from-lport + dst inbound to-lport) by default.

| Option | What | Why | Example | Logic |
|---|---|---|---|---|
| `FROM` / `--from PORT\|IP` | Source endpoint | Identify flow source | `ovnql verify acl web1 db1 --proto tcp --dport 5432` or `ovnql verify acl --from 10.0.1.11 --to 10.0.2.21` | `_resolve_port()` tries `switch_of` membership, then LSP `hostname == text`, `port_` prefix, `_uuid` exact/prefix; falls back to IDF IP→port mapping |
| `TO` / `--to PORT\|IP` | Destination endpoint | Identify flow dest | same | same |
| `--proto tcp\|udp\|sctp\|icmp\|icmp4\|icmp6` | IP protocol | ACLs are proto-specific | `ovnql verify acl web1 db1 --proto tcp --dport 5432 --one-way` | mapped to OVN ACL `proto` column; `icmp` vs `icmp4`/`icmp6` via view |
| `--port-number` / `--dport` | Dst port or range | Narrow to one dport | `ovnql verify acl web1 db1 --proto tcp --port-number 5432` | range-aware match in report |
| `--from-port` / `--sport` | Src port or range | Rare, for ephemeral filtering | `ovnql verify acl web1 db1 --from-port 10000-20000` | same |
| `--both` / `both` | Both directions (default) | Check forward + reverse | `ovnql verify acl web1 db1 --both` | evaluates both dirs |
| `--one-way` / `one-way` | Only forward | When only one direction matters | `ovnql verify acl web1 db1 --proto tcp --dport 5432 --one-way` | skips reverse |

**External IP example:** `ovnql verify acl 8.8.8.8 db1 --proto tcp --dport 443` (checks out→in and in→out for external↔VM).

**Output:** Per-IP-family verdict (ALLOWED / ALLOW-RELATED / DROP / REJECT), per-host/switch detail: host (hv), switch (metadata, reg14/reg15), matched ACL (priority, action, label), cookies + `ovs-ofctl dump-flows br-int cookie=...` hint, Mermaid diagram.

---

## 8. show port_set — Per-Option Deep Dive

`ovnql show port_set [NAME|UUID|port_<uuid>] [--fail] [--prompt]`

| Option | What | Why | Example | Logic |
|---|---|---|---|---|
| `NAME\|UUID\|port_<uuid>` (positional) | Which set or port to inspect | Drill from overview to one failing set/port | `ovnql show port_set abc12345` or `ovnql show port_set port_3f4a9c12-...` | `verify_portsets.collect_all_port_sets()` + `_build_eg_map()` + `fetch_unique_uuids()`; `generate_port_set_id()` hashes per provenance: Flex MD5(Salus+unique_uuid+body) vs App uuid5 |
| `--fail` | Only failed (FAIL) | Focus on broken sets | `ovnql show port_set --fail` | filter where expected ≠ atlas |
| `--prompt` | Hash snippets for LLM | Reproduce hash outside ovnql | `ovnql show port_set --fail --prompt` | header with hash function source + per-combination MD5/uuid5 snippet |

Global flags also apply: `--mode`, `--format`, `--fields/--match/--sort/--limit`, `--show-sql`.

---

## 9. Troubleshooting

### SAR: "No dump found" / empty output

- Ensure the dump contains `ahv_gateway/<ip>/files/var/log/sa/sa*` (binary SA). PC-only SAR at `/var/log/sa/sa*` + `sar*` text is also tried live.
- Set `OVNQL_AHV_DUMP=/path/to/dump` or pass `--ahv-dump DIR`. Autodiscovery probes `/home/nutanix/pc_dump_mini`, `/tmp/pc_dump_mini`, `pc_dump_mini`, `./pc_dump_mini`.

### SAR: "pandas not available" / raw slice only

Install `pandas` (`pip install -e ".[sar]"` or `pip install pandas numpy`) for full summaries. Without it, a raw sar text slice is returned (zero-dep friendly).

### SAR: Wrong %ifutil (always OK or always CRITICAL)

Pass `--speed` matching the actual link (default is 1 Gbps). Example: 25 Gbps uplink at 1 Gbps default inflates util% 25×.

### SAR: Missing LLDP column with --fail

LLDP join requires the dump to contain lldpctl state (via `host_ovs_dump.dump_lacp()`). Without it, the column is omitted (not an error).

### OVN: "no such switch/port"

Names are case-sensitive. Try `show find <text>` to discover what an IP/MAC/name/UUID prefix resolves to, then use the exact name.

### OVN: Dump from different OVN version

Dumps are version-agnostic — table layout is taken from the dump itself; unknown columns are typed from values. If a view column is missing, the handler degrades gracefully.

---

## 10. FAQ

**Q: What is %ifutil vs pps?**

`%ifutil` is utilization percent per direction from SAR `DEV` (or computed as `(rxkB/s+txkB/s)/capacity`). `pps` (packets/s) signals flood-type anomalies independent of byte throughput. ovnql shows both.

**Q: Why does `tcp loss` show flood but `ping loss` does not?**

By design: `tcp loss = drops + errors + flood` (flood → queue overflow → TCP loss); `ping loss = drops + errors` (ICMP loss is direct drops/errors; flood is a separate signal).

**Q: Is latency measured via RTT?**

No — latency anomalies are inferred from traffic shape: sudden rxkB/s collapse (z-score), persistent rx/tx asymmetry, and saturation. Pair with actual RTT tooling for confirmation.

**Q: Why dump-only for SAR (no SSH)?**

Consistency with `host_ovs_dump`: all host enrichment comes from the dump, never live SSH. This avoids credential, firewall, and scale issues for 100s hosts.

**Q: How are thresholds chosen?**

From `sar/sar_config.py` `DEFAULT_THRESHOLDS` (ported from Garuda): `ifutil warn 80 / crit 90`, `bandwidth 80%`, `flood 500k pps`, `error 1.0`, `drop 1.0`, `asymmetry 0.8`, `drop zscore 2.5`. `LINK_SPEEDS` and `HEALTH_WEIGHT_*` match the same source.

**Q: How to script SAR checks?**

Use `--format json` + `jq` + `--threshold`/`--fail`:

```bash
ovnql show link saturation -1h --threshold 80 --format json | jq '.[] | select(.status=="CRITICAL")'
ovnql show tcp loss -1h --fail --format json | jq .
```

---

## See Also

- `ovnql(1)` — top-level man
- `ovnql-show-link-saturation(1)`, `ovnql-show-tcp-loss(1)`, `ovnql-show-ping-loss(1)`, `ovnql-show-latency(1)`
- `ovnql-show-link-saturation-fail(1)`, `ovnql-show-latency-fail(1)`
- `ovnql-verify-acl(1)`, `ovnql-show-port-set(1)`
- `docs/cli-reference.md` (full CLI), `docs/verify-fns-flow.md` (FNS), `docs/design-cadmus-verification.md` (architecture)
