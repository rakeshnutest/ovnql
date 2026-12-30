# Experimental: Bug-Weighted Traffic Plan — P0 NF → P1/P2 Risk → P3 Simple (a1↔b1)

> Branch `experimental` only. **Everything derived from live OVN NB/SB** — P0, P1, P2, P3 all from `ACL/PG/AS/NB_Global/SB Chassis`, never from traffic.csv. Every flow copies verbatim: label, rule description, priority, source, dest, port, allow/deny reason.

## Key (unordered, family-split) — the only index for all traffic

```
key = (frozenset({vmA, vmB}), family)   # family = ip4 | ip6  →  {[A→B, B→A]}v4 and {[A→B, B→A]}v6 are different keys
```

| key example | ordered slices inside same key (OVN match) | how derived from OVN | what we test |
|---|---|---|---|
| `{vmA,vmB} ip4` | `vmA→vmB` specific `inport==@PG(vmA) && ip4.dst==$AS(vmB)` + `outport==@PG(vmB) && ip4.src==$AS(vmA)` | `PG(A).acls ∪ PG(B).acls` filtered `ip4` | specific allow vs deny |
| same key | `vmA→any` `inport==@PG(vmA) && ip4` (no dst filter, live `1 && outport==@PG`) | `match` has no `ip.dst` | any covers vmB |
| same key | `any→vmB` `outport==@PG(vmB)` (no src filter) | `match` has no `ip.src` | any source to vmB |
| same key | `vmA→none` / `none→vmB` | no allow in above => `NB_Global default drop` + explicit `drop prio 1001/1045` | default deny |
| same key mirrored | `vmB→vmA`, `vmB→any`, `any→vmA`, `vmB→none` | same swapped | reverse direction |
| `{vmA,vmB} ip6` | same 6 slices but `ip6` + `fe80::` AS (`address_set_26ad3f44`) | `AS` with `fe80::` vs `10.35.136.x` split | IPv6 separate key, never merged with v4 |
| `{vmA,vmC} ip4` | different unordered pair → different key | different `PG` membership | no cross-key mixing |

Source→any, source→none, dest→any, dest→none are **not new keys** — they are slices inside the same `{A,B,family}`. `traffic.csv` is only validation baseline (730 distinct), never used to build keys.

## 0. Why this split (all from OVN)

| Level | What we pull from OVN | Why it finds bugs |
|-------|------------------------|-------------------|
| **P0** | `ACL.network_function_group`, `Port_Group → ACL` where `match` overlaps 443/8443/9443 | NF is outside tier order — wrong group/fallback leaks/bypasses |
| **P1** | **Same `(Logical_Switch_Port, port=443)` appears in ≥2 ACLs with different `priority` on the union of `a1 outbound PG + b1 inbound PG`, and both VMs' PGs contribute** | One packet hits `ls_in_acl` (sender HV, `from-lport`) **and** `ls_out_acl` (receiver HV, `to-lport`) with `tier ASC → priority DESC`; off-by-one priority or missing bidirectional AND flips verdict |
| **P2** | Override/complement (`W1+W2`, `W3`, `W4 Saved/Monitor/Enforce`) where winner is at **different port** or different tier | Tests tier shadowing + union semantics without same-port knife-edge |
| **P3** | Single ACL decides, no conflicting priority on that port | Regression/sanity |

P1 is smallest/highest-signal → run before P2/P3; a tier/priority bug stops early.

## 1. Pre-P1.1: Pick the hottest pair — from `show rule-count`

From live `10.35.138.216` (`show rule-count` on `experimental` — **host via SB `Chassis`+`Encap.tunnel_ip`**, never IDF):

```
Overall before PC — Policy 33 | overall ACLs 1567 (PGs 121 rules 666 AS 536) | … | Hosts 3 VMs 120 Ports 263
└─ PC 10.35.138.217
   └─ router … switch 33 [gw-scale-out-network_…, network_…] rules 666
      ├─ host <hottest> chassis … tunnel … rules 10 ACLs …
      │  ├─ switch network_… ACL N L2 vif … FDB …
      │  │  ├─ VM pc1_vpc1_quarantine_strict_vm ACL 130 rules 19
      │  │  ├─ VM … ACL 27 …
```

1. **Hottest host** = `host` line with max `rules N` (max distinct port-rules). **Place a1 and b1 on that host** first — max host-local eval (both `ls_in_acl` and `ls_out_acl` on one HV, best `ovs-ofctl` counter fidelity + FDB stretch).
2. **Hottest VMs on that host's switches** = `VM` lines with max `ACL N` (e.g. `ACL 130` vs `ACL 9`) that share **≥1 Logical_Switch** (so same-port tests hit overlapping `Port_Group` ACL sets). These become a1/b1 for P1.
3. Record host `Chassis.name/hostname/tunnel_ip`, switch `Logical_Switch.name`, `VM→Logical_Switch_Port` counts. P1 uses this pair; P2/P3 may rotate but still start here for baseline.

**Why hottest first:** bugs correlate with rule count — more ACLs ⇒ more tier/priority overlaps ⇒ more shadowing; host-local maximizes counter proof.

## 2. Derive P1/P2 entirely from OVN — unordered key with any/none

**Key** per your ask:

```
key = (frozenset({src_lsp, dst_lsp}), family)   # family = ip4 OR ip6 — IPv6 is separate key per your ask
# e.g. key {A,B,ip4} = {[A->B, B->A] v4}, key {A,B,ip6} = {[A->B, B->A] v6} — never merged
key.value = {
  "src->dst": specific ACLs where inport==@PG(src) (from-lport, ls_in_acl on sender HV)
              + outport==@PG(dst) (to-lport, ls_out_acl on receiver HV) with ip.dst/src==$AS(other) matching family (ip4 vs ip6)
  "src->any":  inport==@PG(src) with NO dst filter  (live: `1 && outport==@PG` / `inport==@PG && ip4/ip6`) — any destination, B is an instance; split by family
              + outport==@PG(dst) with NO src filter — any source to B
  "src->none": no allow in src->dst nor src->any for that family => NB_Global default drop + explicit drop 1001/1045 for that family
  "dst->src", "dst->any", "dst->none" — mirrored
}
# source->any/none + dest->any/none are slices INSIDE same {A,B,family} key; IPv6 is a different key (live ip6 AS fe80:: in address_set_26ad3f44 vs ip4 AS 10.35.136.x).
```

For each `Port_Group` containing `a1` or `b1`:

- Fetch `PG.acls → ACL {_uuid, priority, direction, match, action, external_ids:{label,tier}, network_function_group}`. Parse `match` for `tcp.dst/udp.dst`, `icmp/icmp6`, `ip4/6.src/dst==$AS`, `inport==@PG / outport==@PG`. `1 && outport==@PG` = any slice.
- **Same-port multi-priority (P1):** for fixed `A→B port 443`, collect ACLs in `PG(A)out ∪ PG(B)in` overlapping that 5-tuple across `specific + any` slices. If `|{priority}|>=2` with differing `action` (live PG `port_group_00ced450 nACL 12 prios [1004,1005,1064,1065]`), mark P1. Prove via `ovn-trace --ct=new → stage-hint first8(ACL) → LF cookie → ovs-ofctl br-int delta` on sender HV `ls_in_acl` vs receiver HV `ls_out_acl` (SB Chassis+Encap).
- **Same VM set, different port — different priority:** same `{A,B,family}` both VMs secured (`from-lport` AND `to-lport` PGs present), e.g. `A→B 443 @ prio 1005 allow` vs `A→B 8443 @ prio 1065 drop` — one key, two ports at different priorities. Tests priority arbiter across ports.
- **Same VM set, different port — same priority:** same `{A,B,family}` both secured, e.g. `A→B 443 @ prio 1050 allow` vs `A→B 9443 @ prio 1050 drop` — same priority tie-break (ovn insertion order / hash) must still pick correct per-port ACL. Proves per-port isolation at equal priority.
- **Both-VMs-secured AND connected:** same secured `{A,B,family}` where `A` and `B` ever appear together in at least one `Port_Group.acls` / `Address_Set` policy — i.e. they share a policy (same `PG` contains both LSPs or `match ip.dst==$AS(other)` references the other). Tests joint policy; **ACL verified at 2 places** — `ls_in_acl` (sender HV, `from-lport` via `PG(A)`) AND `ls_out_acl` (receiver HV, `to-lport` via `PG(B)`), both must allow. Prove each side via `stage-hint → LF cookie → ovs-ofctl delta` on its HV.
- **Both-VMs-secured NOT connected:** same secured `{A,B,family}` where `A` and `B` never appear in same policy — `PG(A) ∩ PG(B) = ∅` and no `AS`/`match` references the other (`Port_Group.ports` disjoint, no shared `ACL.match`). Still **ACL verified at 2 places** — sender's `any/none` slice on sender HV + receiver's `any/none` slice on receiver HV decide. Separate P1 sub-case per your ask.
- **Override still P1 if same port:** `31500 allow-stateless` (dhcp any) shadowing `1000 drop` on same port — winner proven by removing winner (Saved) and resending. IPv6 is separate key: `ip6` Address_Sets `fe80::` (live `address_set_26ad3f44`) never share `ip4` key.

Score each key `3×distinct_priorities_on_same_port(specific+any) + 2×both_VM_decisive + 2×different-port different-priority(same secured pair) + 2×different-port same-priority(same secured pair) + 1×intra-deny + 1×overlapping AS` → P1 (~120/40), next P2, rest P3. Low-level then expands per key to `family v4/v6 × proto tcp/udp/icmp × port (443/8443/9443 + every tcp.dst in ACLs + 67/68)` both directions but same key tag.

## 3. Row we record for every flow — copied verbatim from OVN

`traffic.enriched.csv` + `results.csv` add these **live-copied, never invented** columns:

| Column | OVN source (verbatim) |
|--------|-----------------------|
| `label` | `ACL.external_ids:policy-label` or `Port_Group.external_ids:label` (e.g. `Quarantine Strict Policy`, `pc1_vpc1_app_policy_1`) |
| `rule_description` | `ACL.external_ids:rule-description` + `ACL.match` + `Port_Group.name` |
| `acl_priority` | `ACL.priority` (e.g. `1090` vs `1001` vs `31500` — higher wins within tier) |
| `acl_tier` | `Port_Group.external_ids:tier` / `ACL.external_ids:tier` (live priorities: `1000/1001 allow`, `1004/1005`, `1045 drop`, `1050 allow`, `31500 allow-stateless` …) |
| `direction` | `ACL.direction` (`from-lport` = a1 outbound `ls_in_acl`, `to-lport` = b1 inbound `ls_out_acl`) |
| `source` | `Logical_Switch_Port.name` (a1) + `Address_Set` category |
| `dest` | other `Logical_Switch_Port.name` + category/address_group |
| `dest_port` | `match` dst `443/8443/9443/ping` |
| `expected/real` | `ALLOW/DENY` + live connect/trace/counter |
| `allow_deny_reason` | `ACL.action` + `blocked_by` (`src-out/dst-in/both` from `direction`) + `default drop` (`NB_Global.options:default_acl_drop` if no ACL) |
| `nf_group/nf_state` | `ACL.network_function_group` UUID |

**Example P1 row (OVN-verbatim):**

```
label="App-1"  rule="inport==@port_group_… && ip4 && (ip4.dst==$address_set_… ) [priority 1050 tier App Enforce direction from-lport action allow-related]"
priority=1050  source=a1(port_…) dest=b1(port_…) port=443 expected=ALLOW reason="a1 outbound ALLOW priority 1050"
vs same-port DENY: priority=1000 drop on dst-in
→ same port, one-priority-apart decides → P1, both-VM
```

Every report line cites `acl_uuid` + `acl_priority` + `match` so counter check is unambiguous.

## 4. Levels mapped to OVN (all derived — not traffic.csv)

All levels from same `{A,B,family} ip4/ip6` keys — no wave assumption:

- **P0 NF** — from OVN: `ACL.network_function_group != null` on 443 in `PG(A)∪PG(B)` + port 2 no NF + 9443 no ACL; `mode inline/vTap`, `fail-close/open`, `nf1→nf2` HA, MTU. Every row label/priority copied from `ACL.match`.
- **P1** — **Bug surface** from OVN: same `{A,B,family}` **both-VMs-secured** (`from-lport` + `to-lport` present) where `|{priority}|>=2` at same port OR same VMs different port @ different priority OR same VMs different port @ same priority. **ACL checked at 2 places** (`ls_in_acl` sender HV + `ls_out_acl` receiver HV). Split `connected` (share policy: `PG(A)∩PG(B)≠∅` or `match $AS(other)`) vs `not-connected` (never same policy: `PG` disjoint) — both from `PG.ports` + `AS`.
- **P2** — **Remaining overriding/complementing** from OVN: same keys where P1 not hit — different port/tier shadowing, `Saved/Monitor/Enforce` state, but still `specific+any+none` slices. Still derived from `PG.acls` + `Address_Set`.
- **P3** — **Straight-through** from OVN: single ACL (single priority, single direction) per `{A,B,family,port}` with no `|{priority}|>=2` and no 2-place AND conflict. Still OVN `match` proven.

Totals stay `1,861/390` only as validation count; we reorder `P0→P1→P2→P3` and tag `p_level + why_P1="same-port … / different-port … / connected …"` all from OVN.

## 5. Execution (OVN-proven)

1. `show rule-count` → pick hottest host/VMs (Pre-P1.1).
2. Run `tools/traffic/enrich.py` (fetches `ACL/Port_Group/Address_Set/NB_Global` via `make_engine`) → `traffic.enriched.csv` with `label/description/priority/tier/direction` from OVN.
3. `tools/traffic/select_p1.py` → `p1.csv/p2.csv/p3.csv` with `why_P1` from OVN.
4. **P0** → **P1** (stop gate + ACK) → **P2** → **P3**, each flow: `real send → ovn-trace --ct=new → stage-hint → LF cookie → ovs-ofctl delta` + NF `tcpdump` on both NICs.

## 6. Tooling (experimental only)

- `enrich.py` — `ovn-nbctl list ACL/Port_Group` → `traffic.enriched.csv`
- `select_p1.py` — OVN-derived scoring → `p1/p2/p3.csv` + `why_P1`

Next: I generate `traffic.enriched.csv` from live `10.35.138.216` and push `p1` list for your ACK before any packet.
