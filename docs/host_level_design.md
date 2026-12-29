# Host-Level Rule Mapping — Experimental Design

Goal: understand how many ACLs/rules route to each host, which policy pushes them, plus L2 and routing at each level without double-counting.

## Concepts (plain terms)
- **Host** = AHV node (chassis = hostname + tunnel_ip).
- **Port_Group (PG)** = `where rule applied` = secured group. Lives on a host iff at least one VM/NIC in that PG is scheduled on that host (via SB Port_Binding.chassis).
- **Address_Set ($…)** = `set of peer IPs` ($b1a2ece4 v4 + $d0166a6e v6 CVM pair = one logical peer `$PEER`).
- **ACL** = OVN enforcement on a PG (priority 31500 system, 1097 QS, 1090 QF, 1050 App, 1000 drop).
- **L2** = `Logical_Switch` + `Logical_Switch_Port` (vif/router/localnet) + FDB/MAC_Binding.
- **Routing (L3)** = `Logical_Router` / `Logical_Router_Port` / `Logical_Router_Static_Route` / `Logical_Router_Policy (PBR)` / `NAT` / `HA_Chassis_Group`.

## Data sources (live-only OVNQL_PURE=1, host from SB)
- SB (authoritative for host): `Chassis` / `Chassis_Private` + `Encap.ip`, `Port_Binding.chassis` → host. PG lives on H iff `Port_Group.ports ∩ ports_on_H ≠ ∅`.
- NB: `Port_Group` (acls+ports), `ACL` (+$PEER), `Logical_Switch`, `Logical_Switch_Port` (type vif/router/localnet), `Logical_Router` (ports/policies/static_routes/nat), `Logical_Router_Port`, `Logical_Router_Static_Route`, `Logical_Router_Policy` (PBR), `NAT`, `HA_Chassis_Group`, `FDB`, `MAC_Binding`.
- IDF enrichment only: `atlas_port` for VM name, `verify_portsets` provenance_map PG→policy.

## Per-level derivation (bottom-up distinct union — no double count)
- **Port**: 1 PG (or 0) → ACLs = len(PG.acls); PBR = 0.
- **VM**: ports (usually 1-2 via tag) → ACLs = ∪ ports' ACLs; PBR = 0 (inherited).
- **Host (chassis via SB)**: VMs on that chassis (Port_Binding.chassis == H) → ACLs = ∪ VMs' ACLs; L2 = {switches that have a PB on H}.
- **Switch (LS)**: hosts on it → ACLs = ∪ hosts' ACLs; L2 = vif/router/localnet counts + FDB; PBR = router's PBR if attached.
- **Router (LR)**: switches via LRP→LSP router-port → PBR = len(LR.policies), static = len(LR.static_routes), nat = len(LR.nat), LRP = len(LR.ports); ACLs = ∪ switches' ACLs; L2 = Σ switches' LSP.
- **Policy**: routers that contain a PG owned by policy → ACLs = ∪ routers' ACLs for that policy; L2/L3 roll up similarly.
- **PC**: totals distinct: policies, routers, switches, LSP (vif/router/localnet), hosts, VMs, ports, PGs, ACLs, PBR, static.

Higher level = distinct union of children's sets, not sum of child counts. Example: ACL on 2 ports of same VM counts once at VM; ACL on 2 VMs of same switch counts once at switch.

## Output — `verify host|hierarchy` tree
```
PC 10.35.138.217 policies 14 routers 5 switches 33 LSP 290(vif 253/router 28/localnet 9) hosts 3 VMs 56 ports 325 PGs 121 ACLs 1567 PBR 12 static 16 NAT 0
 └─ policy ... rules 61 PGs 8 ACLs 89 ← union of routers below
     └─ router router_fdc... lrp 7 PBR 3 static 4 ACLs 312 switches 7 ← union of switches
         └─ switch network_... PBR 3 ACLs 45 L2 vif 12/router 2/localnet 1 FDB 18 hosts 2 ← union of hosts
             └─ host Caesars11-1 tunnel 10.35.140.65 ACLs 89 L2 switches 5 VMs 27 ← union of VMs
                 └─ VM pc1... ACLs 12 ports 2 PGs 2 ← union of ports
                     └─ port port_... PG ... ACLs 12 peer $PEER
```
All numbers shown at each level plus `← sum of X below (distinct)` annotation to prove rollup.

## Logging
`--log-dir /tmp/rule_match_logs` → `hierarchy.log` (tree) + `hierarchy_detail.log` (flat rows).

## Rank mapping
14:31500 13:1097/1095 12:1092/1090 11:1080 10:1077 9:1075/1074 8:1073/1071 7:1065 6:1064/1060 5:1055/1052/1050 4:1047/1045 3:1005 2:1004 1:1001 0:1000
