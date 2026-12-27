# ovnql — Options Reference

> Every global and per-command option: Type, Default, Why, Example, Internals.
> Narrative version: `manual.md`. Man pages: `docs/man/*.1`.

## Global Options (ovnql itself)

| Option | Type | Default | Why | Example | Internals |
|---|---|---|---|---|---|
| `--nb REMOTE\|FILE` | remote or path | `$OVN_NB_DB` | choose NB remote/dump | `ovnql --nb nb.dump show vpc` | `ovnql/ovsdb.py Snapshot` vs `Remote` |
| `--sb REMOTE\|FILE` | remote or path | `$OVN_SB_DB` | choose SB remote/dump | `ovnql --sb sb.dump show chassis` | same |
| `--nb-dump FILE` | path | — | explicit NB dump (alias for --nb when file) | `ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz show vpc` | `cli.py` dump detection |
| `--sb-dump FILE` | path | — | explicit SB dump | same | same |
| `--ic` | flag | off | prefer OVN-IC DBs | `ovnql --ic show az` | `$OVN_IC_NB_DB/$OVN_IC_SB_DB`, `forest.Leaf(ic=...)` |
| `--demo` | flag | off | bundled snapshot, no OVN | `ovnql --demo show vpc` | `ovnql/demo.py` snapshot |
| `--snapshot FILE` | path | — | file from `ovnql snapshot FILE` | `ovnql --snapshot out.json.gz show vpc` | `cli._snapshot_idf_data()` |
| `--timeout SEC` | int | engine default | OVSDB timeout | `ovnql --timeout 10 show vpc` | `engine.py` connect timeout |
| `--mode both\|nb\|sb` | enum | `both` | authored vs compiled view | `ovnql --mode sb show chassis` | `engine.mode`, `Leaf(sb=...)` fallback |
| `--format table\|json\|ndjson\|csv` | enum | `table` | scripting vs human | `ovnql --demo show ports --format json \| jq .` | `render.py` |
| `--json` | flag | off | alias for --format json | `ovnql --demo show ports --json` | same |
| `--fields A,B` | csv | all | narrow columns | `ovnql --demo show ports --fields switch,port,ips` | `render.py` column filter |
| `--match EXPR` | string | — | SQL WHERE on output cols | `ovnql --demo show acl --sw web --match "priority > 500"` | pushed as WHERE on rendered cols |
| `--sort COL[:desc]` | string | — | sort output | `ovnql --demo show acl --sw web --sort priority:desc` | `render.py` ORDER BY |
| `--limit N` | int | — | cap rows | `ovnql --demo show flows --limit 20` | LIMIT |
| `--wide` | flag | off | all columns | `ovnql --demo show port web1 --wide` | full col set |
| `--full` | flag | off | don't shorten cells | `ovnql --demo show vpc --full` | disable truncation |
| `--raw` | flag | off | raw OVN match exprs | `ovnql --demo show acl --sw web --raw` | adds raw column |
| `--regs` / `--no-regs` | flag | auto | registers for long lists | `ovnql --demo trace web1 db1 --regs` | register columns |
| `--show-sql` | flag | off | print SQL, don't run | `ovnql --demo show vpc --show-sql` | `engine.query` skipped |
| `--prompt` | flag | off | hash/copy-paste hints | `ovnql --demo show port_set --prompt` | `verify_portsets` snippets |
| `--fail` | flag | off | only failed items | `ovnql --demo show port_set --fail` | filter to FAIL |
| `--pager` / `--no-pager` | flag | auto | page via $PAGER | `ovnql --demo show all --pager` | `render.py` + $PAGER |
| `--ahv-dump DIR` | path | autodiscover | dump dir for host/SAR (no SSH) | `ovnql --ahv-dump ./pc_dump_mini show link saturation -1h --host 10.35.140.65` | `sar/dump.py autodiscover_dump_dir()`, `DEFAULT_DUMP_CANDIDATES` |
| `--sar-dump DIR` | path | — | alias for --ahv-dump | `ovnql --sar-dump ./pc_dump_mini show link saturation -1h` | same |
| `--dump DIR` | path | — | alias for --ahv-dump | same | same |
| `--with-idf` / `--no-idf` | flag | auto on PC | IDF enrichment (VM names, etc) | `ovnql --with-idf show hosts` | `idf.IdfSource` |
| `--private-key FILE` | path | — | TLS client key | `ovnql --nb ssl:... --private-key key.pem --certificate cert.pem --ca-cert ca.pem` | TLS context |
| `--certificate FILE` | path | — | TLS client cert | same | same |
| `--ca-cert FILE` | path | — | CA cert | same | same |
| `-h, --help` | flag | — | help | `ovnql --help`, `ovnql show link saturation --help` | `argparse` + `forest.tree()` |

**Dump autodiscovery (`DEFAULT_DUMP_CANDIDATES` in `sar/dump.py`):** `/home/nutanix/pc_dump_mini`, `/tmp/pc_dump_mini`, `pc_dump_mini`, `./pc_dump_mini` + env `$OVNQL_AHV_DUMP`/`$AHV_DUMP`/`$OVNQL_SAR_DUMP`/`$SAR_DUMP`. Validated by `ahv_gateway/<ip>/files/var/log/sa/sa*` layout.

---

## SAR Shared Options (link saturation / tcp loss / ping loss / latency)

Same option set for all four; semantics are command-specific where noted.

| Option | Type | Default | Why | Example | Internals |
|---|---|---|---|---|---|
| `WINDOW` (pos) / `--since` / `--window` / `--from` / `--range` | window sugar (`-1h`, `-30m`, `-2d`, 1m..30d) | full dump range | limit to incident window | `ovnql show link saturation -1h --host 10.35.140.65` | `handlers/sar.py _resolve_window_secs()` → `idf.cadmus.parse_window()` → `sar_text_from_sa_path` window slice before pandas |
| `--host HOST` / pos HOST | IP/hostname, comma list | all | isolate host / compare pair | `ovnql show link saturation -1h --host 10.35.140.65,10.35.140.66` | `_host_matches()` substring+exact per comma part; non-matching hosts never parsed |
| `--iface IFACE` / `--interface` / pos IFACE | iface name | all (minus `lo`) | uplink vs bridge vs tap | `ovnql show link saturation -1h --host 10.35.140.65 --iface eth0` | `ParsedSAR.nic_list()` / `network_for_nic(nic)`; `EXCLUDED_IFACES_DEFAULT={"lo"}` |
| `--speed SPEED` | enum `1 Gbps` / `10 Gbps` / `25 Gbps` / `40 Gbps` / `100 Gbps` (custom Mbps via engine) | `1 Gbps` | correct %ifutil headroom | `ovnql show link saturation -1h --speed "25 Gbps" --threshold 80` | `sar_config.LINK_SPEEDS` → `link_capacity_kbps()` → `compute_utilization()` (util_combined/rx/tx + headroom) |
| `--threshold PCT` | float 0..100 | — | noise gate (peak %ifutil or anomaly peak ≥ PCT) | `ovnql show link saturation -1h --threshold 80` | `_status_from_util(peak, 80, 90)` grades OK/WARNING/CRITICAL; post-filter |
| `--fail` / `fail` bare | flag | off | incident view + LLDP column | `ovnql show link saturation -1h --fail` | filter status ∈ {WARNING,CRITICAL} + `_lldp_lookup()` via `host_ovs_dump.dump_lacp()` {(host,iface): "tor:port"} |
| `--anomalies-only` / bare | flag | off | only anomalous NICs | `ovnql show link saturation -1h --anomalies-only` | filter to NICs present in `anomalies_to_dataframe(detect_anomalies(...))` |
| `--detail` / `detail` bare | flag | off | per-interval time series | `ovnql show link saturation -1h --host 10.35.140.65 --iface eth0 --detail` | `network_for_nic` slice tail 2000/NIC hard 5000; never for all NICs at once |
| `--ahv-dump DIR` / `--sar-dump` / `--dump` | path | autodiscover | non-default dump | `ovnql --ahv-dump ./pc_dump_mini show link saturation -1h` | `sar/dump.py autodiscover_dump_dir(explicit)` validates `files/var/log/sa/sa*` |

**Filtered anomaly mapping (handled in `handlers/sar.py` per command):**

| Command | Kept `Anomaly.anomaly_type` values |
|---|---|
| `show link saturation` (unfiltered) | all 8 + %ifutil grading (Garuda warn 80 / crit 90) |
| `show tcp loss` | Packet Drops, Error Spike, Packet Flood |
| `show ping loss` | Packet Drops, Error Spike |
| `show latency` | Sudden Traffic Drop, Traffic Asymmetry, Bandwidth Saturation, Interface Saturation |

**SAR pipeline recap:** `sar_text_from_sa_path` → `parse_sar_text` → `network_for_nic` / `network_errors_for_nic` → `detect_anomalies` → `health_score` (weights util 0.35 / errors 0.25 / drops 0.25 / asymmetry 0.15) → `_build_summary_pandas` → render (+ LLDP join on --fail). OOM guards: tail 30k before pandas, 1 row/host-NIC summary, detail tail 2000/5000, RSS guard, stream per host, zero-dep fallback to raw slice.

---

## verify acl Options

`ovnql verify acl FROM TO [--proto PROTO] [--port-number N|A-B] [--from-port N|A-B] [--both|--one-way]`

| Option | Type | Default | Why | Example | Internals |
|---|---|---|---|---|---|
| `FROM` / `--from PORT\|IP` | endpoint (port name, hostname, UUID, prefix, IP) | required | flow source | `ovnql verify acl web1 db1 --proto tcp --dport 5432` / `ovnql verify acl --from 10.0.1.11 --to 10.0.2.21` / `ovnql verify acl 8.8.8.8 db1` | `handlers/security.py _resolve_port()` via engine.lsp/switch_of + IDF IP→port |
| `TO` / `--to PORT\|IP` | endpoint | required | flow dest | same | same |
| `--proto tcp\|udp\|sctp\|icmp\|icmp4\|icmp6` | enum | all (scan) | proto-specific ACL | `ovnql verify acl web1 db1 --proto tcp --dport 5432 --one-way` | OVN ACL proto column |
| `--port-number` / `--dport` | port N or range A-B | — | narrow dport | `ovnql verify acl web1 db1 --proto tcp --port-number 5432` | range-aware match |
| `--from-port` / `--sport` | port N or range | — | narrow sport | `ovnql verify acl web1 db1 --from-port 10000-20000` | same |
| `--both` / `both` bare | flag | **on** (default) | both directions | `ovnql verify acl web1 db1 --both` | evaluate forward + reverse |
| `--one-way` / `one-way` bare | flag | off | forward only | `ovnql verify acl web1 db1 --proto tcp --dport 5432 --one-way` | skip reverse |
| Global output flags | — | — | JSON, wide, etc | `ovnql verify acl web1 db1 --json \| jq .` | `--mode nb|sb|both` picks NB effective vs SB compiled |

Per-IP-family verdict + per-host/switch detail (host hv, switch metadata/reg14/15, ACL priority/action/label, cookies + `ovs-ofctl dump-flows br-int cookie=...` hint, Mermaid).

---

## show port_set Options

`ovnql show port_set [NAME|UUID|port_<uuid>] [--fail] [--prompt]`

| Option | Type | Default | Why | Example | Internals |
|---|---|---|---|---|---|
| `NAME\|UUID\|port_<uuid>` pos | string | all | drill to one set/port | `ovnql show port_set port_3f4a9c12-...` | `verify_portsets.collect_all_port_sets()` + `_build_eg_map()` + `generate_port_set_id()` (Flex MD5 vs App uuid5) |
| `--fail` | flag | off | only FAIL | `ovnql show port_set --fail` | expected ≠ atlas |
| `--prompt` | flag | off | LLM hash snippets | `ovnql show port_set --fail --prompt` | MD5/uuid5 function + per-combination snippet |

Global flags (`--mode`, `--format`, `--fields/--match/--sort/--limit`, `--show-sql`) also apply; IDF auto-loaded for VM-name enrichment.

---

## Real IPs / Hosts Used in Examples

- `10.35.140.65`, `10.35.140.66`, `10.35.140.68` — AHV hosts in `Networking-reg-Caesars11` cluster (SA under `ahv_gateway/<ip>/files/var/log/sa/sa*`).
- `Networking-reg-Caesars11` — cluster name (host filter still by IP/hostname substring).

```bash
# Link saturation incident triage
ovnql show link saturation -1h --host 10.35.140.65
ovnql show link saturation -1h --fail --threshold 80
ovnql show link saturation -1h --host 10.35.140.65 --iface eth0 --detail --speed "25 Gbps"

# Filtered SAR views
ovnql show tcp loss -1h --host 10.35.140.65 --fail
ovnql show ping loss -1h --host 10.35.140.65 --threshold 80
ovnql show latency  -1h --host 10.35.140.65 --fail

# ACL
ovnql --demo verify acl web1 db1 --proto tcp --dport 5432 --one-way

# Port sets
ovnql --demo show port_set --fail --prompt
```
