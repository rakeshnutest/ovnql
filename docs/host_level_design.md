# Host-Level Rule Mapping — Experimental Design

Goal: understand how many ACLs/rules route to each host, which policy pushes them.

## Concepts (plain terms)
- **Host** = AHV node (chassis = hostname + tunnel_ip).
- **Port_Group (PG)** = `where rule applied` = secured group. Lives on a host iff at least one VM/NIC in that PG is scheduled on that host.
- **Address_Set ($…)** = `set of peer IPs` ($b1a2ece4 v4 + $d0166a6e v6 CVM pair = one logical peer `$PEER`).
- **ACL** = OVN enforcement on a PG (priority 31500 system, 1097 QS, 1090 QF, 1050 App, 1000 drop).
- **Routing** = `Logical_Router` / `Logical_Router_Port` / `Logical_Router_Policy` / `NAT` / `Static_Route` + `Logical_Switch` that are bound to host via gateway_chassis / chassis.

## Data sources (live-only OVNQL_PURE=1, host from SB)
- OVN SB (authoritative for host placement): `Chassis` / `Chassis_Private` (chassis id → hostname + tunnel_ip + nb_cfg), `Port_Binding.chassis` (logical port → host where its datapath is bound). A PG lives on host H iff at least one `Port_Group.ports` logical port has `Port_Binding.chassis == H` (or via tunnel_key/dp key).
- OVN NB: `Port_Group` (acls + ports), `ACL` (priority/dir/match + $PEER), `Logical_Router`, `Logical_Switch`, `Logical_Router_Policy`, `Logical_Router_Static_Route`, `NAT`, `Gateway_Chassis`, `HA_Chassis_Group`.
- IDF (enrichment only, not placement): `atlas_port_by_uuid` (ip_address_list + discovered_ipv6 for peer IP display), `atlas_port_set_by_uuid`, `verify_portsets` provenance_map (PG→policy/rule for which-policy attribution). VM `node` is NOT used for host mapping.

## Per-host derivation
For each SB chassis `H` (hostname + tunnel_ip from `Chassis`):
1. **Ports on H**: `Port_Binding.chassis == H` → set `ports_on_H`. Also map `Logical_Switch_Port ↔ Port_Binding` via name.
2. **PGs on H**: `Port_Group.ports ∩ ports_on_H ≠ ∅` → PG is present on H. Count distinct PGs. (A PG with ports on 2 hosts appears on both.)
3. **ACLs on H**: union of `pg_map[pg].acls` for PGs on H. Split by `priority band` (RANK_TABLE) and by `policy family` (QS/QF/App/Isolation/SS/system) via provenance_map.
4. **Rules on H**: IDF provenance rows where `verify_pg_name` in PGs-on-H. One rule → one OVN ACL verification (from-lport on src PG + to-lport on dst PG) but host sees only the side it hosts. Show **rule-level break**: each rule that contributed at least one ACL to H, with policy_type/scope/priority/peer.
5. **Routing on H**: LR/LRP that are gateway-chassis active on H (via `Gateway_Chassis.chassis` + `HA_Chassis_Group` priority), plus LS that contains a port on H. Count LRP + NAT + static_routes on those LRs.

## Output — `verify host` (experimental)
Columns: `host chassis hostname tunnel_ip PGs ACLs hosts_rule_count hosts_routing_count policies`
Detail lines (per-host, rule-level break):
- `PG port_group_… (VMs: pc1_… on H, peer: …)` → `ACLs prio 1090 dir from-lport tcp 9001 $PEER (b1a2ece4 v4 + d0166a6e v6)` → `Policy pc1_vlan_vdi_policy_1_without_nf (59757938) scope kAllVlan rank 5`
- `Routing LR lr-… (gateway on H) policies 2 nat 3 static 5`

## Logging
`--log-dir /tmp/rule_match_logs` writes `host_summary.log` (one line per host: PGs, ACLs, rules, routing, policies) + `host_detail.log` (rule-level break per host).

## Rank mapping (already in verify rule)
14:31500 13:1097/1095 12:1092/1090 11:1080 10:1077 9:1075/1074 8:1073/1071 7:1065 6:1064/1060 5:1055/1052/1050 4:1047/1045 3:1005 2:1004 1:1001 0:1000

## Notes
- IPv6 dual AS counted as one logical peer ($PEER).
- QF both-sides (kQuarantine) PGs appear on both hosts that hold either side.
- `experimental` branch only; docs stay generic, no `ovnql` in customer Jira.
