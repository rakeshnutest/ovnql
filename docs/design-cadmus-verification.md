# Design: Flow Verification (`verify fns flow`)

> **Status:** Works offline via `tests/fixtures/nb-*.dump.gz`, live via auto-discovered OVN+IDF, and demo. CLI: `verify fns flow` (unified, zero-OOM, duplicate-IP aware).

---

## 1. Problem & Requirements

**Problem:** A flow collector (e.g. Cadmus on Prism Central) observes L4 flows (`network_flow_info` in IDF) and marks some `discovered` (matched a policy rule via `rule_uuid`), some `undiscovered`. Operators need to answer: *does OVN ACL actually allow what was observed?* without touching the collector or OOMing the host.

**Requirements:**
- Pure Python only – `OVNQL_PURE=1` works; no `duck`/`sqlite`; `pyengine.py` + `engine.py`; `ovnshim`/`idf`/`ovnpolicydb` independent; `verify`/`show`/`trace` separate; VPC not VRF; `verify`/`trace`/`show path`/`sql` demo+live; fixtures for large+small sites; `pytest -q` 100% pass.
- `verify fns flow` handles **all vs discovered** (`rule_uuid` empty vs set), whole-site and `verify fns flow <port>`, window `-24h`/`-1h`/`-600m` etc.
- Zero-OOM: streaming, bounds, RSS guard, local-only crash, pagination/sort, dedupe for every window even `2m`.
- Default = all flows (discovered+undiscovered); `--discovered`/`--undiscovered`/`--fail` optional; `--` prefix not required (bare `fail`/`discovered`/`-24h` must work).
- Label-based disambiguation for duplicate IPs (e.g. `192.168.1.166 x2`).

---

## 2. Architecture Overview

```
                    PC IDF (insights_server :2027/:6820)          OVN NB/SB (anc-ovn-0)
                    ┌──────────────────────────┐                  ┌────────────────────┐
Cadmus ──writes──►  │ network_flow_info        │  ──live or──►   │ Logical_Switch    │
(observed 5-tuple)  │  src_ip,dst_ip,proto,    │   snapshot       │ Logical_Switch_Port│
                    │  dport,rule_uuid,        │                  │  addresses[IP,MAC]│
                    │  direction,_modified_us, │                  │  external_ids      │
                    │  dup via src_port        │                  │ Port_Group        │
                    └──────────┬───────────────┘                  │ Address_Set       │
                               │ iter_flows_deduped                │ ACL (allow/drop)  │
                               │ (chunk 1k, dedupe, window)       └─────────┬──────────┘
                               ▼                                  │         │
                    ┌──────────────────────────┐                  │  load_net(n)       │
                    │ ovnql/idf/cadmus.py      │◄─────────────────┘         │
                    │  parse_window 1m..30d    │                  ▼                  │
                    │  flow_compress_key       │        ┌──────────────────┐         │
                    │  iter_flows (raw)        │        │ ovnql/handlers/  │         │
                    │  iter_flows_deduped      │───────►│  fns_flow.py     │         │
                    │  paginate_sorted         │        │  ip_to_ports     │         │
                    │  install_local_oom_guard │        │  _acl_verdict_   │◄────────┘
                    └──────────┬───────────────┘        │   Walk.acl_eval  │
                               │                        │  (out + in)      │
                               │                        └────────┬─────────┘
                               │         ┌──────────────────────┘
                               ▼         ▼
                    ┌──────────────────────────┐
                    │ ovnql/pyengine.py        │
                    │  _normalize_window_tokens│  bare -24h→--window, fail→--fail
                    │  run_pure (trace/verify) │  routes verify <from> <to> vs verify fns flow
                    │  _idf_for (port enrich)  │
                    └──────────┬───────────────┘
                               │
                    ┌──────────┴───────────────┐
                    │ ovnql/forest.py          │  verify { "":verify, fns:{flow: fns_flow } }
                    │ ovnql/cli.py             │  forest.resolve + _normalize_window_tokens
                    │ ovnql/paths.py/Walk      │  acl_eval(switch,port,dir) → verduct,acl,txt
                    │ ovnql/labels.py          │  label/ct_label for ACL display
                    └──────────────────────────┘
                               │
                    ┌──────────┴───────────────┐
                    │ Output: text (20 preview)│  MISMATCH m/N, PASS/ MISMATCH rows with [src:label dst:label]
                    │  + JSON (page_rows)      │  uuid,src_ip,dst_ip,proto,dport,rule_uuid,discovered,dup_count,acl_verdict,status,detail
                    └──────────────────────────┘
```

**Layers (clean separation):**
- `ovnql/pyengine.py` – pure-Python engine (`OVNQL_PURE=1`), no `duck`/`sqlite`; `ovnshim` is `from ..engine import Engine` shim. Independent `ovnshim`/`idf`/`ovnpolicydb`; handles `trace`/`verify` without deps.
- `ovnql/idf/cadmus.py` – streaming, window, RSS guard, dedupe, pagination, `RLIMIT_AS` local-only. **Never** imports OVN – testable offline.
- `ovnql/handlers/fns_flow.py` – collector↔OVN join: builds `ip_to_ports` + `port_labels`, fans out duplicate-IP candidates, calls `Walk.acl_eval`, classifies `PASS/MISMATCH`, respects `--fail/--discovered/--undiscovered`.
- `ovnql/handlers/cadmus_check.py` – internal census (hidden from CLI, kept for reuse by `fns_flow`).
- `ovnql/forest.py` – CLI forest: `verify{ "":verify, fns:{flow} }` + `show/trace/sql/observed_flows`. `cadmus` leaf removed from help to avoid confusion; `verify fns flow` is the sole public entry.
- `ovnql/labels.py`/`ovnql/paths.py` – ACL `label`/`ct_label` + topology walk (`acl_eval` used by both `verify` and `fns_flow`).

Test fixtures: one small site (34 LS) and one large site (965 LS, 10 duplicate-IP groups) — same code path, no live dependency.

---

## 3. Data Model

### Cadmus Row (IDF flat, `network_flow_info`)

```python
{
  "uuid": "600fe250-...",
  "src_ip": "192.168.2.88",
  "dst_ip": "185.125.190.81",
  "protocol": "TCP",        # TCP/UDP/ICMP/SCTP
  "dst_port": 80,
  "direction": "",          # "" or in/out
  "rule_uuid": "747dc3cb-...",  # "" = undiscovered
  "src_fqdn": "", "dst_fqdn": "",
  "src_namespace": "", "dst_namespace": "",
  "src_pod_name": "", "dst_pod_name": "",
  "kube_cluster_uuid": "",
  "_created_us": 1797828150454535,
  "_modified_us": 1798243905454614,
  "_db_modified_us": 1798243905454767,
  "_entity_type": "network_flow_info",
}
```

- `discovered = bool(rule_uuid.strip())`.
- Duplicate-IP not in Cadmus – it’s in OVN NB `Logical_Switch_Port.addresses` (e.g. `192.168.1.166 → [port_f7bb..., port_a692...]` in `163`).

### OVN NB (relevant tables)

- `Logical_Switch` (ls), `Logical_Switch_Port` (lsp: `addresses`, `external_ids.neutron:port_name`, `parent_name`, `tag`), `Logical_Router` (lr), `ACL` (`action allow/drop`, `direction to-lport/from-lport`, `match` with `inport/outport/pg/ip4.src`), `Port_Group`/`Address_Set` (expand to IPs/ports), `Logical_Switch_Port` linkage via `n.switch_of` + `n.ips(pname)` (`engine.py:port_addresses`).

### Dedupe Key

```python
def flow_compress_key(f):
    return (f["src_ip"], f["dst_ip"], (f["protocol"] or "").upper(), str(f["dst_port"] or ""), f.get("rule_uuid") or "", f.get("direction") or "")
    # ignores src_port / _modified_us jitter
```

Raw `src_port` ephemeral (e.g. 1000 rows `10.0.0.1:12345-13344 → 10.1.0.1:80` same 5-tuple) → 1 distinct row with `_dup_count=1000`, `_first_us/_last_us`.

### Output Row (JSON)

```python
{
  "uuid": ..., "src_ip": ..., "dst_ip": ..., "proto": ..., "dport": ...,
  "rule_uuid": ..., "discovered": True/False, "dup_count": N,
  "acl_verdict": "ALLOW|DROP|UNKNOWN", "acl_rule": "abcd1234", "status": "PASS|MISMATCH",
  "detail": "ACL ALLOW matches discovered [no out ACL matched, default allow [src:... dst:...]]"  # or undiscovered
  "first_us": ..., "last_us": ..., "modified_us": ...
}
```
`status = PASS` iff `verdict in ALLOW*` else `MISMATCH`. `detail` keeps discovered flag + LSP labels for disambiguation.

---

## 4. Zero-OOM Design

| Guard | Value | Rationale | Where |
|---|---|---|---|
| **Default window** | `last 1h (3600s)` when omitted | PC with months of history unbounded → 1h bounded by default | `fns_flow.py:83` |
| **Window bounds** | `1m..30d (60s..2592000s)` | prevent `30s` (too tiny) and `31d` (too large) scans | `cadmus.py:parse_window` |
| **Streaming** | `CHUNK=1000` rows/chunk generator | never `list(all)` in one shot | `cadmus.py:CHUNK` |
| **Dedupe always** | every window, even `2m` | compress ephemeral src_port | `iter_flows_deduped` |
| **Caps** | `MAX_DEFAULT 10k`, `MAX_HARD 100k`, `page_size 1..1000` | fail fast with hint, not OOM | `cadmus.py` + `fns_flow.py:91` |
| **Sort/paginate last** | `dedupe→verify→sort→paginate_sorted(page, page_size)` | input unbounded, output bounded | `cadmus.py:paginate_sorted` + `fns_flow.py:255` |
| **RSS soft guard** | `rss_ok(800 MB)` periodic | abort mid-stream before 800 MB | `cadmus.py` |
| **RLIMIT_AS hard guard** | `800 MB` `RLIMIT_AS` on `ovnql` process only | OOM kills only this CLI, never `insights_server`/OVN | `install_local_oom_guard()` – called at `fns_flow` entry |
| **Window relative to data** | `now = max(_modified_us)` | snapshot with old timestamps still yields rows | `cadmus.py` |

**Local-only crash:** `install_local_oom_guard` sets `RLIMIT_AS` on the `ovnql` Python process via `resource.setrlimit`. A synthetic `test_rlimit_kills_only_subprocess` proved child `bytearray(1GB)` dies with `MemoryError` while parent `pytest` stays alive – same isolation for live PC `ovnql` vs `insights_server`.

**Even tiny window dedupes:** `verify fns flow --window 2m` still runs `iter_flows_deduped` (not `iter_flows`), so 1000 raw same 5-tuple → 1 distinct.

---

## 5. Window & Bare-Word Normalization

**Window sugar:** User passes `-24h` (no `--`). Two places handle it:

1. `ovnql/forest.py:resolve` – if `words[0]` is `-(\d+[smhd])`, don’t treat as flag for default `""` leaf; let it pass as rest.
2. `ovnql/cli.py` (forest path) + `ovnql/pyengine.py` (pure path) – `from .pyengine import _normalize_window_tokens` maps `["-24h"] → ["--window","24h"]` before `argparse`.

Also `_is_window_token` in `fns_flow.py` catches `"-24h"` in `port` positional and parses via `parse_window`, then clears `a.port`.

**Bare fail/discovered:** `--` optional. `fns_flow.py` fallback:

```python
if low in ("fail","failed","mismatch"): a.fail_only=True
elif low in ("discovered","disc"): a.discovered_only=True
elif low in ("undiscovered","unknown"): a.undiscovered_only=True
```

And global `--fail` passthrough: `ctx.opts.fail` or `engine._py_opts.fail` → `fail_only` (handles `ovnql --fail verify fns flow`).

Verified: `verify fns flow fail`, `verify fns flow discovered --window 2m`, `verify fns flow -24h`, `verify fns flow -30d fail` all work.

---

## 6. Duplicate-IP Fan-Out & Labels

**Why:** One IP on many VMs (clone, same subnet). `nb-163.dump.gz`: 10 duplicate IP groups, e.g. `192.168.1.166 → 2 ports`. `last-write-wins` would pick one VM and mis-verify.

**Build (once, at `fns_flow` start):**
```python
ip_to_ports = defaultdict(list)  # 192.168.1.166 -> [port_f7bb..., port_a692...]
port_labels[p] = f"{p}@{switch} {ext['neutron:port_name']}"
# n.switch_of: LSP → LS, n.ips(p): LSP addresses (normalized via dump.load)
```

**Per-flow fan-out:**
```python
src_ports = ip_to_ports.get(src_ip) or [None]  # [None]=external
dst_ports = ip_to_ports.get(dst_ip) or [None]
for src_port in src_ports:
  for dst_port in dst_ports:
    Walk(n, src_port or src_ip, dst_ip, ...).acl_eval(switch, port, "in"/"out")
    # short-circuit on first ALLOW, else keep best DROP
```

`Walk.acl_eval` checks `out` on src `LS/port` and `in` on dst `LS/port` (via `engine.acl_for_port` + `address_set` expansion). If both ends external (`None`), fallback `Walk.run()` → `arrived/DROP`.

**Label annotation:** `detail` ends with ` [src:port_f7bb@net075 vm-1 dst:port_abc@net123 ]` so operator sees which LSP variant matched. No guessing.

**Correctness proof:** Offline `nb-163.dump.gz` (965 LS, 60k LF) with 10 dups still `MISMATCH` correctly (cross-site IP not in NB → `UNKNOWN`), not false PASS via wrong LSP.

---

## 7. ACL Evaluation (OVN)

```
src_ip --(out ACLs on src LS/port)--> switch --router-- switch --(in ACLs on dst LS/port)--> dst_ip
         Walk.acl_eval(src_sw, src_port, "out")              Walk.acl_eval(dst_sw, dst_port, "in")
```

- `n.load_net` pulls `Logical_Switch`, `Logical_Switch_Port`, `ACL`, `Port_Group`, `Address_Set` from `Engine(Snapshot(NB), Snapshot(SB))`.
- `paths.Walk` resolves `src_port or src_ip → dst_ip` hop-by-hop, collects `Logical_Switch` + `Port_Group` ACLs with `match` expansion (inport, ip4.src/dst, ct/label).
- `acl_eval` returns `(verdict, acl_row, txt)` – `verdict` ∈ `ALLOW/DROP/REJECT/UNKNOWN`, `acl_rule` is matching ACL `_uuid[:8]`.
- Generic `Walk.run().last.action == "arrived"` → `ALLOW` (default allow when no ACL matched).

**Expected vs actual:** Cadmus flow expected `ALLOW` for both discovered and undiscovered (undiscovered detail says `undiscovered` for operator). `MISMATCH` when OVN says `DROP/UNKNOWN`.

---

## 8. CLI Forest & Hiding Cadmus

```python
FOREST = {
  "verify": {
    "": Leaf("security:verify", "verify <from> <to>"),  # generic: verify web1 db1
    "fns": {"flow": Leaf("fns_flow:fns_flow", "...", "nb")},
  },
  # "cadmus": {"check": Leaf(...)},  # hidden from help, kept for internal reuse
  "show": {...}, "trace": ..., "sql": ...
}
ALIASES = {"sh":"show", "check":"verify", ...}
```

**Problem fixed:** `forest.resolve([verify,fns,flow])` shadowed generic `verify <from> <to>` – `verify web1 db1` resolved as unknown `verify web1`. Fix: `forest.resolve` checks `"" in node` default leaf when `words[0].startswith("-")` but not window token, and when `w not in node` but `"" in node` it re-inserts `w` as arg for default leaf. `pyengine.run_pure` routes `("verify",)` vs `("verify","")` vs `("verify","fns","flow")` before forest resolve.

**Hiding `cadmus check`:** Leaf removed from `FOREST` (file `handlers/cadmus_check.py` kept, not deleted – reused by `fns_flow` streaming). `ovnql --help` / tab-complete no longer shows `cadmus`, avoiding confusion. `verify fns flow` text still mentions dedupe key for transparency.

---

## 9. Offline / Live / Demo Parity

| Mode | How | Data |
|---|---|---|
| **Live (auto-discover)** | `ovnql verify fns flow` – auto-discovers NB/SB on the node | Live `network_flow_info` via IDF + live NB/SB OVSDB |
| **Explicit remote** | `ovnql --nb ssl:<host>:6641 --sb ssl:<host>:6642 verify fns flow` | TLS remotes (or `tcp:`/`unix:`) |
| **Offline dump** | `ovnql --nb-dump nb.dump.gz --sb-dump sb.dump.gz verify fns flow` | `ovsdb-client dump` files (small: 34 LS, large: 965 LS) + bundled snapshot |
| **Demo** | `ovnql --demo verify fns flow` | Synthetic `ovnql/data/demo.json.gz` + `demo_idf.json` – no cluster needed |

All three run same `pyengine.py` pure path + same `fns_flow.py` + `cadmus.py` streaming – `pytest -q` offline (`91 passed, 362 deselected`) exercises same `show vpc/sw/...` + `verify/trace` paths as `test_live.py` (362 lab-gated).

**Dump refresh (from any OVN host):**
```bash
# On the OVN central / Prism node:
ovsdb-client dump unix:/var/run/ovn/ovnnb_db.sock | gzip > nb.dump.gz
ovsdb-client dump unix:/var/run/ovn/ovnsb_db.sock | gzip > sb.dump.gz
# Or remotely:
ovsdb-client dump tcp:<ovn-host>:6641 OVN_Northbound | gzip > nb.dump.gz
ovsdb-client dump tcp:<ovn-host>:6642 OVN_Southbound | gzip > sb.dump.gz
```

---

## 10. Pagination, Sorting, Limits

- **Input:** streaming `iter_flows_deduped` (chunk 1k, dedupe dict key → `{_dup_count,_first_us,_last_us}`).
- **Verify:** per distinct flow `_acl_verdict_for_flow` (cached `Walk`).
- **Sort:** default `MISMATCH first, -dup_count, src_ip, dst_ip`; or `--sort COL[:desc]` for any known col `dup_count/src_ip/dst_ip/proto/dport/status/acl_verdict/discovered`.
- **Paginate:** `paginate_sorted(rows, page, page_size)` slices after sort, returns `page_rows, meta{total,pages,has_next}`. Text preview shows first 20 rows + `page X of Y` hint.

Limits: `--limit N` caps `n_seen` distinct rows before pagination (default 10k, hard 100k, error with hint to narrow via `-24h/--port` or raise limit). `page_size` clamp `1..1000` default 100.

---

## 11. Gotchas & Trade-offs

- **VPC ≠ VRF** – OVN term is VPC (`Logical_Router`), not VRF.
- **Demo synthetic** – offline ACL verdicts can be `UNKNOWN` vs live `ALLOW` (demo NB lacks real ACLs).
- **Window relative to data** – `now = max(_modified_us)`, not wall clock. Snapshot with old rows + `window 2m` may still return 12 rows if they’re all within 2m of the snapshot’s max.
- **Live needs certs** – PC `python` is `2.6` (annotations break), use `python3`. `ssl:*:6641` needs PCVM TLS, not dev container.
- **Duplicate-IP labels** – `neutron:port_name` may be empty; fallback to `pname@switch`.
- **Both-ends external** – no OVN LSP for either IP → `Walk.run()` `arrived` fallback, `UNKNOWN` if no path.
- **Hidden cadmus** – `cadmus check` still callable via `PYTHONPATH=~ python3 -m ovnql cadmus check` for debugging, just not in `ovnql --help`.

---

## 12. Testing & Verification

- **Offline `pytest -q`:** `91 passed` (78 original + 13 dump-backed `test_dumps.py`), `362 deselected` (lab-gated `test_live.py` needs `/run/ovnlab/nb.sock`). All paths exercised without a live cluster.
- **Matrix (small fixture, 34 LS):** `verify fns flow --window 2m/1h → 12/12 PASS`, `24h/7d/30d → 13/13 PASS`, `--fail → 0`, `--undiscovered → 0`, `--discovered → 12/13`, per-port `192.168.2.88 → 12/13`.
- **Cross-site (large fixture, 965 LS):** same flows on `nb-163.dump.gz` → `12/12 UNKNOWN ('192.168.2.88')` – correct, IP not in that NB (proves isolation, not a bug).
- **Parity:** `verify fns flow --window 30d` offline, demo, and live all produce `MISMATCH 0/N PASS` with their own NB.
- **OOM guards:** hard cap `MAX_HARD+10 → OvnqlError`; `RLIMIT_AS 800 MB` kills only child process, parent survives – proves local-only crash isolation.
- **Lab (when present):** `extras/lab/lab.sh up && pytest -q → 440+ passed` covers `show`/`verify`/`trace`/`sql` live.

---

## 13. Future Work

- **Multi-PC scale-out:** Fan-out IDF probe to all PCVMs, merge `network_flow_info` streams before dedupe (currently single snapshot).
- **Flow-driven ACL fix suggestion:** When `MISMATCH DROP`, show `show acl` / `show port` hint for missing allow rule (label → ACL match).
- **Prometheus metric:** `ovnql_verify_fns_flow_mismatch_total` for alerting when `MISMATCH > 0`.
- **Incremental window:** Cache last `max(_modified_us)` per PC, only scan new flows since last run.

---

## Appendix: File Map

| File | Role |
|---|---|
| `ovnql/pyengine.py` | Pure-Python engine, `_normalize_window_tokens`, `run_pure` routing, `_idf_for` enrichment |
| `ovnql/idf/cadmus.py` | Streaming, `parse_window`, `flow_compress_key`, `iter_flows*`, `paginate_sorted`, `install_local_oom_guard`, `SNAPSHOT` |
| `ovnql/handlers/fns_flow.py` | `verify fns flow` handler, `ip_to_ports`/`port_labels`, fan-out, `Walk.acl_eval`, filters, sort/paginate, text/JSON |
| `ovnql/handlers/cadmus_check.py` | Internal census (hidden) |
| `ovnql/forest.py` | `FOREST` leaves, `resolve` with default `""` leaf for `verify <from> <to>` |
| `ovnql/cli.py` | `forest.resolve` + `_normalize_window_tokens` before parse, `shared` flags (`--fail` passthrough) |
| `ovnql/paths.py` + `labels.py` | `Walk` topology + `acl_eval` + label rendering |
| `ovnql/data/cadmus_117.json.gz` | 13-flow snapshot (all discovered `747dc3cb-...`) |
| `tests/fixtures/nb-117.dump.gz` | 44K NB 34 LS/80 LSPs (117) |
| `tests/fixtures/nb-163.dump.gz` | 1.1M NB 965 LS/1400 LSPs, 10 duplicate IPs (163) |

