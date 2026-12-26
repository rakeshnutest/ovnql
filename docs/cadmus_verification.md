# Cadmus Verification — `verify fns flow` & `cadmus check`

> TL;DR — Cadmus is **PC IDF `network_flow_info`** (observed L4 5-tuple). Ovnql verifies it **offline** against **OVN NB ACLs** without touching live `insights_server`/`ovn-nb`. Duplicate IPs, 100k+ flows, and tiny windows are all safe.

## 1. What Cadmus is (and isn’t)

| Layer | Table | Where |
|---|---|---|
| **OVN** | `Logical_Switch_Port`, `ACL`, `Port_Group`, `Address_Set`, `Logical_Switch/Router` | OVSDB NB/SB dumps (`ovsdb-client dump` from `anc-ovn-0`) |
| **Cadmus / FNS** | `network_flow_info` | PC IDF — `insights_server` (`:2027/:6820`), entity type `network_flow_info` |
| **Not OVN** | `Logical_Flow` (SB) | Compile-time OpenFlow — different from Cadmus |

Cadmus row (IDF flat):

```
uuid, src_ip, dst_ip, protocol (TCP/UDP/ICMP), dst_port, direction,
rule_uuid, src_fqdn/dst_fqdn, src/dst_namespace/pod_name,
_modified_us / _db_modified_us / _created_us, kube_cluster_uuid
```

* **`rule_uuid` set → discovered** (FNS matched a `network_security_policy_rule`).
* **`rule_uuid == ""` → undiscovered / non-discovered** (observed but unclaimed).

**Current fixture** `ovnql/data/cadmus_117.json.gz` (PC `10.19.244.117` snapshot) — 13 rows, all discovered (`rule_uuid=747dc3cb-...`, `src_ip=192.168.2.88`). `cadmus check` shows:

```
raw total 12 discovered 12 undiscovered 0 deduped 12 DISCOVERED_ONLY
```

Production may hold **both**; code handles both.

## 2. Why IP→VM is ambiguous

One IP can sit on **many VMs**: same subnet, cloned NICs, NAT pool. Example `nb-163.dump.gz` (965 LS):

```
192.168.1.166 → port_f7bb9924... @ network_075f... + port_a6924d6a... @ same LS
192.168.1.56  → 2 ports, 10 duplicate IPs total
```

`nb-117.dump.gz` (34 LS) has no dups — but we still handle dups uniformly.

### How we disambiguate

1. **IP → candidate LSP(s)** — `ovnql/handlers/fns_flow.py:ip_to_ports`
   ```py
   # built from n.switch_of (LSP → LS) + n.ips(pname) (LSP addresses)
   ip_to_ports = defaultdict(list)  # ip -> [pname, ...]
   port_labels[pname] = f"{pname}@{switch} {ext['neutron:port_name']}"
   # ext = lsp.external_ids (normalized dict by dump.load)
   ```
   No last-write-wins — every LSP sharing the IP is kept.

2. **LSP → VM** — `ovnql/engine.py:port_addresses()` + `ovnql/handlers/routing.py:load_net()` + IDF `atlas_port/vm_by_uuid` enrichment (`ovnql/pyengine.py:_idf_for`). Display label = LSP name + switch + `neutron:port_name`.

3. **Flow → ACL verdict** — per flow we fan out `src_ports × dst_ports`:
   ```py
   for src_port in ip_to_ports.get(src_ip) or [None]:  # None = external
     for dst_port in ip_to_ports.get(dst_ip) or [None]:
       Walk(n, src_port or src_ip, dst_ip, proto, dport).acl_eval(switch, port, "in"/"out")
       # short-circuit on first ALLOW; else keep first DROP as best
   ```
   `Walk.acl_eval` checks `out` on src switch + `in` on dst switch + `arrived` fallback (`ovnql/paths.py`). Detail is annotated `[src:label dst:label]` so you see which VM/LSP won.

`rule_uuid` is **never** used for IP→VM mapping — only to set `discovered = bool(rule_uuid)` and to optionally filter.

## 3. Zero-OOM, streaming, pagination

| Guard | Value | Where |
|---|---|---|
| Default window | `last 1h` (`3600s`) — even if you pass nothing | `fns_flow.py:71`, `cadmus_check.py:33` |
| Window sugar | `-24h`, `-1h`, `-600m`, `-30s`, `-7d` → `--window` | `ovnql/pyengine.py:_normalize_window_tokens()` |
| Bounds | `1m .. 30d` (`MIN 60s`, `MAX 30d`) | `idf/cadmus.py:parse_window()` |
| Chunk | `1000` rows / chunk | `idf/cadmus.py:CHUNK` |
| Dedupe key | `(src_ip,dst_ip,proto,dport,rule_uuid,direction)` **ignores `src_port`** (and ephemeral equivalents) | `idf/cadmus.py:flow_compress_key()` |
| Dedupe | always, every window — even `2m` | `idf/cadmus.py:iter_flows_deduped()` (`_dup_count/_first_us/_last_us`) |
| Caps | `MAX_FLOWS_DEFAULT 10k`, `MAX_FLOWS_HARD 100k`, `page_size 1..1000` | `idf/cadmus.py`, `fns_flow.py:75-84` |
| RSS guard | soft `_rss_ok(800 MB)` + hard `RLIMIT_AS 800 MB` in-process only | `idf/cadmus.py:install_local_oom_guard()` — OOM kills only local `ovnql` CLI, never `insights_server`/OVN |
| Sort/paginate | dedupe → verify → sort → `paginate_sorted(page, page_size)` | `idf/cadmus.py:paginate_sorted()`, `fns_flow.py:230-235` |

## 4. Commands (offline + live)

### `cadmus check` — all vs discovered census

```bash
# default last 1h, deduped, offline demo
python3 -m ovnql --demo cadmus check
python3 -m ovnql --demo cadmus check --window 2m
python3 -m ovnql --demo cadmus check --window 2m --page 2 --page-size 100

# offline dumps (no PC)
python3 -m ovnql --nb-dump tests/fixtures/nb-163.dump.gz --sb-dump tests/fixtures/sb-163.dump.gz cadmus check --window 2m
python3 -m ovnql --nb-dump tests/fixtures/nb-117.dump.gz --sb-dump tests/fixtures/sb-117.dump.gz cadmus check --window 1h

# live PC 117 / 163 (VIP 10.125.20.162)
python3 -m ovnql --nb ssl:10.19.244.117:6641 --sb ssl:10.19.244.117:6642 cadmus check -24h
python3 -m ovnql --nb ssl:10.125.20.163:6641 --sb ssl:10.125.20.163:6642 cadmus check --window 7d --port 192.168.1.166
```

Output: `check, total, discovered, undiscovered, deduped_flows, verdict, page, page_size` + text `raw total ... deduped ...`.

### `verify fns flow` — Cadmus vs OVN ACL

```bash
python3 -m ovnql --demo verify fns flow --window 2m            # all (discovered+undiscovered), last 1h default
python3 -m ovnql --demo verify fns flow --window 2m --fail       # only MISMATCH  (bare 'fail' also works)
python3 -m ovnql --demo verify fns flow --window 2m --discovered # only rule_uuid set (bare 'discovered')
python3 -m ovnql --demo verify fns flow 192.168.2.88 --window 1h  # per-port filter
python3 -m ovnql --demo verify fns flow -24h                     # window as positional
python3 -m ovnql --demo verify fns flow --window 2m --json | jq .

# offline
python3 -m ovnql --nb-dump tests/fixtures/nb-117.dump.gz --sb-dump tests/fixtures/sb-117.dump.gz verify fns flow --window 2m --json | jq .
python3 -m ovnql --nb-dump tests/fixtures/nb-163.dump.gz --sb-dump tests/fixtures/sb-163.dump.gz verify fns flow --window 2m --fail

# live (same SSL endpoints as above)
python3 -m ovnql --nb ssl:10.19.244.117:6641 --sb ssl:10.19.244.117:6642 verify fns flow -24h --fail
```

* `// --` is **optional**: bare `fail` / `failed` / `mismatch` → `--fail`; bare `discovered` → `--discovered`; bare `-24h` → `--window 24h`. Normal form keeps `--`.
* Requires NB (for ACL eval); SB optional. Needs IDF (`network_flow_info`) — offline falls back to `cadmus_117.json.gz`; live needs `idfcli`/probe on `:2027/:6820`.
* Per-flow row: `uuid src_ip dst_ip proto dport rule_uuid discovered dup_count acl_verdict acl_rule status detail first_us/last_us/modified_us`. `status = PASS (ALLOW)` vs `MISMATCH (DROP/UNKNOWN)`. Undiscovered `detail` is `ACL ALLOW undiscovered [...]`.

### Other related commands

```bash
python3 -m ovnql --demo discovered_flows        # raw IDF list, --policy filter
python3 -m ovnql --demo show policies           # Flow Security Policies (IDF)
python3 -m ovnql --demo verify web1 db1 --proto tcp --dport 5432  # classic ACL verify
python3 -m ovnql --demo trace web1 db1 --proto tcp --dport 80
```

## 5. Fixtures & how to refresh them

| Fixture | Content |
|---|---|
| `tests/fixtures/nb-117.dump.gz` (44K, 34 LS/33 LR) | PC `10.19.244.117` |
| `tests/fixtures/sb-117.dump.gz` (98K, 24 chassis) | same |
| `tests/fixtures/nb-163.dump.gz` (1.1M, 965 LS) | PC `10.125.20.163` |
| `tests/fixtures/sb-163.dump.gz` (4.2M, 60k LF) | same |
| `ovnql/data/cadmus_117.json.gz` (13 rows) | IDF snapshot from 117 |
| `ovnql/data/demo.json.gz` + `demo_idf.json` | demo DB |

Re-dump (needs `sshpass -e`, PC creds `nutanix/nutanix/4u`):

```bash
PC=10.19.244.117
sshpass -e ssh nutanix@$PC "sudo kubectl exec -n default anc-ovn-0 -- ovsdb-client dump unix:/var/run/ovn/ovnnb_db.sock" | gzip > tests/fixtures/nb-117.dump.gz
sshpass -e ssh nutanix@$PC "sudo kubectl exec -n default anc-ovn-0 -- ovsdb-client dump unix:/var/run/ovn/ovnsb_db.sock" | gzip > tests/fixtures/sb-117.dump.gz
# IDF: idfcli -e network_flow_info --all on :2027/:6820, or ovnql probe
python3 -m ovnql --nb ssl:$PC:6641 --sb ssl:$PC:6642 cadmus check --window 7d --json > /tmp/live.json
```

## 6. Implementation split (why `verify`/`show`/`trace` are separate)

* `ovnql/pyengine.py` — pure-Python engine (`OVNQL_PURE=1` works, no `duck`/`sqlite`); `ovnshim` just `from ..engine import Engine`.
* `ovnql/idf/cadmus.py` — streaming, window, RSS guard, dedupe, pagination, `RLIMIT_AS` isolation.
* `ovnql/handlers/fns_flow.py` + `cadmus_check.py` — Cadmus handlers; forest leaves `verify fns{flow}` / `cadmus{check}`.
* `ovnql/labels.py` / `ovnql/paths.py` — ACL `label`/`ct_label` + `Walk.acl_eval` topology.

See `tests/test_dumps.py` (13 offline tests) and `tests/conftest.py` deselect for lab-only tests.

## 7. Gotchas

* **VPC ≠ VRF** — OVN term is VPC (`Logical_Router`); don’t mix with VRF.
* **Demo IDF is synthetic** — offline ACL verdicts can be `UNKNOWN` vs live `ALLOW/PASS`; that’s expected.
* **Window is relative to data** — `now = max(_modified_us)` from the dump/snapshot, not wall clock.
* **Live needs certs** — `python` on PC is `2.6` (annotations break); use `python3`.
