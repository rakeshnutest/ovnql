# Experimental: Bug-Weighted Traffic Plan — P0 NF → P1/P2 Risk → P3 Simple (a1↔b1)

> Branch `experimental` only. All P-levels derived from **live OVN NB/SB** (never from traffic.csv assumptions). Every chosen flow copies verbatim: label, rule description, priority, source, dest, port, allow/deny reason. File order preserved inside each level; totals remain 1,861/390.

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

## 2. Derive P1/P2 entirely from OVN (not traffic.csv text)

For each `Port_Group` that contains `a1` or `b1` (via `Logical_Switch_Port → Port_Group.ports`):

- Fetch `Port_Group.acls` → `ACL { _uuid, priority, direction (to-lport/from-lport), match, action (allow-related/drop), external_ids:{policy, rule, label, tier}, network_function_group }`.
- Parse `ACL.match` for `tcp.dst==443|8443|9443`, `udp.dst==…`, `icmp`, `ip4.src/dst == $Address_Set`, `inport==@PG`, `outport==@PG`.
- **Same-port multi-priority (P1 signal):** for fixed `a1→b1, port=443, proto=tcp`, collect all ACLs in `PG(a1 outbound) ∪ PG(b1 inbound)` whose `match` overlaps that 5-tuple (same `port` + `family` + `proto`). If `|{ priority }| ≥2` with differing `action` or `tier`, mark P1. We prove which `priority` won via `ovn-trace → stage-hint (first8 ACL UUID) → Logical_Flow cookie → ovs-ofctl delta`.
- **Both-VM interplay (P1 signal):** collect `direction=from-lport` ACLs (sender must ALLOW) **and** `direction=to-lport` ACLs (receiver must ALLOW). If both sets non-empty for the same flow, P1 requires bidirectional AND test (`a1→b1` and `b1→a1` on same port).
- **Override still P1 if same port:** `W1+W2` where higher-tier ACL (e.g. `priority 31500 allow-stateless DHCP` vs `priority 1000 drop`) shadows lower on **same port** — winner proven by removing winner (`Saved`/de-quarantine) and resending.

Score each `Logical_Switch_Port` pair by `score = 3×distinct_priorities_on_same_port + 2×both_VM_decisive + 1×intra-deny_in_PG + 1×Address_Set overlapping category`. Top score = **P1** (~120 flows/40 setups), next = **P2**.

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

## 4. Levels mapped to OVN (not to traffic.csv waves)

- **P0 NF** — 35 setups/143 flows: `ACL.network_function_group != null` on 443, port 2 without NF, 9443 no ACL. Mode `inline/vTap`, `fail-close/open`, `nf1→nf2` HA, MTU 100 MB.
- **P1** — Same-port multi-priority + both-VM (~120 flows, ~40 setups): live-confirmed ≥2 priorities on `a1→b1:443` (e.g. `priorities {1005,1050,1065,31500}` on hottest PG `port_group_00ced450… nACL 12`). Both PGs contribute. Includes `QS/QF/Iso over redirect` + `same-port redirect` where same port sees ALLOW vs DENY.
- **P2** — Interplay without same-port clash (~300 flows): `W1+W2 override` where winner at different port/tier, `W3 complement`, `W4 Saved/Monitor/Enforce` state transitions.
- **P3** — Straight-through (~1,300 flows): single ACL decides, single direction.

Totals stay `1,861/390`; we only **reorder P0→P1→P2→P3** and tag `p_level + why_P1="same-port priorities {…} + both-VM {from-lport 1050 + to-lport 1001} + label …"` derived from OVN.

## 5. Execution (OVN-proven)

1. `show rule-count` → pick hottest host/VMs (Pre-P1.1).
2. Run `tools/traffic/enrich.py` (fetches `ACL/Port_Group/Address_Set/NB_Global` via `make_engine`) → `traffic.enriched.csv` with `label/description/priority/tier/direction` from OVN.
3. `tools/traffic/select_p1.py` → `p1.csv/p2.csv/p3.csv` with `why_P1` from OVN.
4. **P0** → **P1** (stop gate + ACK) → **P2** → **P3**, each flow: `real send → ovn-trace --ct=new → stage-hint → LF cookie → ovs-ofctl delta` + NF `tcpdump` on both NICs.

## 6. Tooling (experimental only)

- `enrich.py` — `ovn-nbctl list ACL/Port_Group` → `traffic.enriched.csv`
- `select_p1.py` — OVN-derived scoring → `p1/p2/p3.csv` + `why_P1`

Next: I generate `traffic.enriched.csv` from live `10.35.138.216` and push `p1` list for your ACK before any packet.
