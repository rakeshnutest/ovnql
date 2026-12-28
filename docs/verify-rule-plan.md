# Plan — What Should OVN Be, According to Policy? (Reverse ACL→Policy, + Cadmus + Verify Rule)

> **Local only** — `/tmp/plan.md` (and `.../opencode-harness/tmp/opencode/plan.md`) — not committed. Generic names, no customer IPs. `OVNQL_PURE=1`, zero deps, OOM-safe. Uses prior traffic plans for other decisions. Logic mirrors `PolicyRuleEvaluator.java` you shared.

---

## 0. Objective

One question: **is OVN fact == policy intent == hit on wire?**

- **Fact:** what OVN actually enforces on wire (ACLs).
- **Proof 1:** which policy *should* produce it (IDF `network_security_policy`).
- **Proof 2:** did Cadmus see traffic hit it.

We do **reverse**: ACL → Policy (and ACL → Cadmus), not Policy → ACL. Forward `Policy × VNIC × 65k ports` explodes and re-builds PC's compiler. Reverse starts from OVN's already-compiled, deduped ACLs.

---

## 1. Pieces We Have (no new deps)

| What | Where | Gives |
|---|---|---|
| **ACL fact** | `ovn_views.acls / effective_acls` per LSP (`switch,lport,dir,tier,priority,action,match,label,nb_hint`) → `Walk.acl_eval(lport,"out")` + `acl_eval(lport,"in")` | Winner `rank DESC → priority DESC → nb_hint` per half. `intra` not a stored column — encoded as `priority` delta per family (`intra` band > `inter` band); see §2. Rank+priority numbers **reverse-engineered** from git code + live dump: `12 DHCP/DNS > 10 QS > 9 QF intra > 8 QF inter > 7 SS intra > 6 SS inter > 5 Isolation > 4 Flex intra > 3 Flex inter > 2 App intra > 1 App inter` with actual prio ranges (DHCP/DNS 31500, QS 1097/1095, etc. §2) filled from live. |
| **Policy proof** | IDF `network_security_policy` + `__zprotobuf__` → `verify_portsets.policy_from_idf_row()` → `scope/project/direction(kIn/kOut/kBoth)/action(allow/deny)/services(FQDN→IP)/description/unique_uuid` + flags `ipv4_only, ipv6_only, is_ipv6_traffic_allowed, link_local` + `applied_to_*`. `policy_scope.filter_vnics_with_trace()` → per-VNIC scope/project/FQDN trace (mirrors `PolicyRuleEvaluator.java`) | Does this VNIC belong to this policy *now*? |
| **Port-set link** | `portset.collect_all_port_sets(idf).provenance_map` → `port_set hash → [policy/rule/component]` + `how calculated: uuid5/flex MD5` + ZK vlan/global scope | ACL `label/nb_hint` ↔ `port_set` ↔ policy uuid join key |
| **Cadmus fact** | IDF `network_flow_info` → `verify fns flow --window 1h --fail` deduped `(src_ip,dst_ip,proto,dport,rule_uuid)` (1m-30d, 1k chunk, RSS guard) → per-flow `verify acl` → `PASS/MISMATCH` | Did wire traffic hit the ACL? `rule description` = hitlog join key |

---

## 2. Policy Types (Isolation ≠ Secured, Intra/Inter, Quarantine family)

- **Priority (your exact chain + Flex + DHCP/DNS on top, strict): QS > QF intra Enforce > QF inter Enforce > SS intra Enforce > SS inter Enforce > Isolation > App intra Enforce > App inter Enforce > QF intra Monitor > QF inter Monitor > SS intra Monitor > SS inter Monitor > Isolation Monitor > App intra Monitor > App inter Monitor** — `intra > inter` embedded per family; Enforce > Monitor per family; Flex + DHCP/DNS on top. Effective descending (live 10.35.138.217 NB ACLs 2026-12-28, 1567 ACLs, all tier 0):
  0. `DHCP (udp 67-68) / DNS (udp 53) — system, highest of all` — live `prio 31500` allow-stateless 58 ACLs, `tier 0`, always wins even under QS deny
  1. `QS` (quarantine strict — `intra` outranks `inter` within, but both > 3) — live `prio 1097` (8 ACLs drop from-lport) + `1095` (24 ACLs ip6 drop)
  2. `QF intra Enforce` (quarantine forensic intra enforce) — live `prio 1092` (8) + `1090` (100 allow-related quarantine_forensic)
  3. `QF inter Enforce` (quarantine forensic inter enforce) — live `prio 1080` (16)
  4. `SS intra Enforce` (shared service intra enforce) — live `prio 1077` (10 drop from-lport ip6.dst)
  5. `SS inter Enforce` (shared service inter enforce) — live `prio 1075` (10 allow) / `1074` (20 drop to-lport)
  6. `Isolation` (drop only within group; no intra/inter split) — live `prio 1073` (147) + `1071` (40 drop inport ip4)
  7. `Flex intra` (flex policy **with rules** — per-rule `intra` outranks `inter` within Flex) — live `prio 1065` (96 drop)
  8. `Flex inter` (flex policy rule `inter`) — live `prio 1064` (48) + `1060` (12)
  9. `App intra Enforce` (app policy intra enforce) — live `prio 1055` (40) + `1052` (52) + `1050` (496 allow-related bulk)
  10. `App inter Enforce` (app policy inter enforce) — live `prio 1047` (2) + `1045` (100 default-deny per PG)
  11. `QF intra Monitor` — live `prio 1005` (96 allow inport ip4/ip6)
  12. `QF inter Monitor` — live `prio 1004` (48)
  13. `SS intra Monitor` — live `prio 1001` (102)
  14. `SS inter Monitor` — live `prio 1000` (34 catch-all `1 && outport == @pg`)
  **Numbers not guessed — reverse-engineered from live 10.35.138.217 (1567 ACLs, 536 Address_Sets).**
  - **(A) Live OVN snapshot (ground truth, dumped 2026-12-28 via `ovn-nbctl --format=json list ACL` on anc-ovn-0):** `tier` always `0` on this cluster; `priority` histogram is `31500:58, 1097:8, 1095:24, 1092:8, 1090:100, 1080:16, 1077:10, 1075:10, 1074:20, 1073:147, 1071:40, 1065:96, 1064:48, 1060:12, 1055:40, 1052:52, 1050:496, 1047:2, 1045:100, 1005:96, 1004:48, 1001:102, 1000:34` with 121 port_sets / 40 policies (`kQuarantine 8, kSharedServices 10, kIsolation 9, kApplication 13`). These are the exact `priority` bands used on wire.
  - **(B) Code reverse-engineer (git):** locate PC translator that builds OVN ACLs (`ovn_views.acls` / `effective_acls` builder, `RULE_KEYS` → `tier` → `priority` assignment). Read the exact `priority = base + offset + intra_flag*delta` constants for QS/QF/SS/Isolation/Flex/App (e.g. `quarantine_strict_rule`, `shared_service_rule`, `flex_policy_rule` in PC Java/Go → `AclPriorityCalculator.java`). Confirm (B) produces same bands as (A) within delta; record commit SHA + snapshot SHA in `RANK_TABLE`.
  Then map to `tier+priority` → `rank 14..0` (`rank 14 = DHCP/DNS 31500, rank 13 = QS 1097-1095 … rank 0 = SS inter Monitor 1000`) + `RANK_TABLE` = `priority → rank` lookup. `verify rule` checks **both**: rank order **and** numeric `priority` falls in expected band for that bucket. Mismatch → `FAIL priority out of range: got 2800 expected QS 1097±`. No invented numbers. DHCP/DNS top means even QS deny can't block udp 67-68/53. Table copied to `/tmp/traffic-plan-local.md §2` for audit.
- **Flex policy comes with rules (your ask):** unlike QS/QF/SS/Isolation (single intent), `Flex policy` = ordered list of `rules` (`flex_policy_rule[0..n-1]`). Each rule has its own `entity_group` + `address_group` + `service_group` + `action` + `direction` + own `priority` within Flex tier. `verify rule` expands **per-rule** (not per-policy): `Flex policy X → rule Y` generates its own `port_set` + `ACL(s)` with `rank = 7 or 8` + `priority = rule_order` (higher rule index = higher priority within Flex, or `priority` field if present). Rule-to-ACL check in §5B is per Flex rule — every Flex rule must have ≥1 ACL; extra Flex ACLs → `reason=system`. First-match inside Flex still obeys global `rank → priority`.
- **Intra vs Inter — no `--intra` flag, derived IDF-first (your ask §4):** same family `QS/QF/SS/App` + `scope=kVpcList/kVpcAsCategory/kGlobal/kAllVlan`. **Intra > Inter always within each family** — if both match a 5-tuple, intra ACL wins by `+delta` priority. `intra` is **not in IDF** and has **no CLI flag** — per expected ACL classify `intra = (src_vnic VPC == dst VPC)` where VPC from `port.ip → vnic_vpc_uuid(vnic,idf) → atlas_virtual_network_by_uuid[vpc].virtual_network_uuid`; VLAN `is_vlan_vnic` = separate domain. Same VPC → `intra=True` else `inter=False`; honors `scope` gate. Verified OVN `QF intra 1092/1090 vs inter 1080 (Δ12)`, `SS intra 1077 vs 1075/1074 (Δ3)`, `Flex intra 1065 vs inter 1064 (Δ1)`, `App intra 1055/1052/1050 vs inter 1047/1045 (Δ8)`, `QS 1097 vs 1095 (Δ2)`; no OVN `intra_flag` column — encoded as `priority` delta by `AclPriorityCalculator.java` (`base + intra*delta`). `--detail` auto-shows `intra ✓ (src VPC accf3739 == dst VPC accf3739)` without filter flag. This keeps `verify rule` correct when IDF creates same ACL set regardless of `intra` — we verify what OVN actually has, not a missing IDF field.
- **Isolation:** drop *only* between VNICs in that isolation entity group. No default block to world. Two VMs outside group → `ALLOW`.
- **Secured (`secured_group`):** VNIC joins policy `Port_Group` + gets **default `deny` (drop)**. Secured entity should deny by default — any VNIC in secured list denies all traffic (in + out) unless explicitly allowed by a higher-priority allow rule. Everything not whitelisted → `DENIED` at `acl_eval`. Must use `effective_acls` per LSP, not switch-wide. Isolation ≠ secured: isolation only drops within group, secured drops to world.
- **Same VM in many policies:** like `ed76d5dd-aab1-...` with 5 port_sets — winner per 5-tuple is highest `tier/priority` ACL that matches. `verify acl` already does this.

---

## 3. 6 Gates Before Any Check — mirrors `PolicyRuleEvaluator` flags (scope + monitor/enforce + rule-disable included)

For each IDF `network_security_policy` row before it can explain an ACL:

1. **Saved?** `deployment_status != deployed` (saved draft) → skip whole policy. PC never pushed ACLs.
2. **Scope?** Every policy has `scope` (`kGlobal`, `kVpcList`, `kAllVlan`, `kVpcAsCategory`, `kVlanAsCategory`). Must check first — determines which VNICs are even eligible.
   - `kGlobal` → all VNICs cluster-wide (if project also allows).
   - `kVpcList` → only VNICs whose `vpc_uuid` ∈ `policy.vpc_list` (or `scope_vpc_uuids`).
   - `kAllVlan` → only VLAN-backed VNICs (non-overlay).
   - `kVpcAsCategory` / `kVlanAsCategory` → VNIC's VPC/VLAN categories must be subset of policy's scope categories (`isSubsetOf`).
   - Scope failure → `reason=scope mismatch: policy VPCs [accf…] but VNIC VPC pc1_vpc2` — not FAIL, rule simply doesn't apply to that VNIC. Uses `policy_scope.scope_allows_vnic()` with trace.
3. **Rule disabled?** **Not supported today** — rule disable flag does not exist in current PC/IDF schema. Future-proof with opt-in: `verify rule` checks `rule.get("enabled", True)` and `rule.get("rule_status") != "disabled"` and `rule.get("is_enabled") != False` (covers all future key names). Today gate is **no-op (always passes)**. When PC adds disable, CLI flag controls it: `--include-disabled` (default: skip disabled rules as `SKIP` with `note=rule disabled`); without flag disabled rules are skipped, not FAIL. No code change needed — new key auto-detected. See §3f for config file `rule_disable_keys`.
4. **IPv6 vs IPv4 — exact Java logic with mutual-exclusive priority:** secured node has 4 flags: `ipv4_only, ipv6_only, is_ipv6_traffic_allowed, link_local` (from `PolicyRuleEvaluator.java`). Priority is strict, top wins — do not combine:
   - **Gate 3a `link_local` (independent, first):** if `link_local=false` → drop `169.254.0.0/16` and `fe80::/10` (`fe8/fe9/fea/feb`) via `isLinkLocal()` before any other check. `link_local=true` keeps them.
   - **Gate 3b mutual-exclusive IP family (priority order, only one fires):**
     1. `ipv4_only=true && ipv6_only=true` → **dual-stack allow-all** (legacy) → keep all IPs (both families). This is the only case both true is valid.
     2. `ipv4_only=true && ipv6_only=false` → **IPv4-only** → keep only `isIPv4(ip)` (InetAddress length 4, not hostname); all IPv6 → dropped (not counted as allowed).
     3. `ipv4_only=false && ipv6_only=true` → **IPv6-only** → keep only IPv6; all IPv4 → dropped.
     4. `ipv4_only=false && ipv6_only=false` → **neither flag** → then `is_ipv6_traffic_allowed` decides IPv6:
        - `is_ipv6_traffic_allowed=true` → IPv6 kept as `ipv6_address_allowed`; IPv4 simultaneously goes to `ipv4_address_denied` in subnet/category blocks.
        - `is_ipv6_traffic_allowed=false` → IPv6 → `ipv6_address_denied` (FAIL reason); IPv4 → `ipv4_address_denied`.
     **Mutual-exclusive rule:** `ipv4_only` and `ipv6_only` never both intended true except case 1; `is_ipv6_traffic_allowed` is **ignored** unless case 4 (both flags false). Code must check in this exact if-else chain — not as independent booleans.
   - Hostnames (`isHostname()` via `HOSTNAME_PATTERN` + not IP) bypass IP family entirely → `hostname_vm_category` path.
   - Result: every VNIC's `learned_ips ∪ virtual_ips` splits into `matchedIps / ipv4_address_denied / ipv6_address_allowed / ipv6_address_denied / exception_matching_ips / subnetandexceptionNotMatchingIps` — same names as Java `resultMap`. `verify rule` uses `matchedIps` (+ `ipv6_allowed` if allowed) as ACL IP set; denied buckets are FAIL reasons with explicit `ipv4_only/ipv6_only/is_ipv6_traffic_allowed` trace.
5. **Monitor vs Enforce?** Every policy/rule has `mode` / `enforcement` (`kApply`/`kEnforce` = enforce vs `kMonitor`/`kMonitorOnly` = monitor). **Both derive expected ACLs, but verdict differs:**
   - `Enforce` → expected OVN `action=allow-related` (or `drop` for deny) with real priority rank (e.g., `QF intra Enforce prio 1092/1090` > `QF intra Monitor prio 1005`). Missing ACL → `FAIL`; priority must be in enforce band.
   - `Monitor` → expected OVN `action=allow-related` still (wire allows, not drop — monitor never blocks), but with **lower rank/priority** (e.g., `QF intra Monitor prio 1005` vs enforce `1092`). Expected ACL still must exist; monitor ACL losing to enforce is correct. Tag row `enforcement=monitor` in CSV; `--enforce-only` / `--monitor-only` filters. Hitlog still records hits even though wire allowed.
   - `verify rule` checks both bands separately: enforce expected ACLs vs enforce OVN prio band, monitor expected vs monitor band. `FAIL priority out of range: got 1092 expected monitor 1005` catches enforce/monitor swap.
   - CLI: `verify rule --enforce` (enforce only), `verify rule --monitor` (monitor only), default both with `enforcement` column.

**Extra:** `port_set not created` (disabled policy, or scope/project yields 0 VNICs after scope+project gates) → skip — no ACL to check. This is `show port_set` skipping disabled; scope gate (§3.2) is what zeros it.
**Exceptions:** higher `tier` Port_Group (e.g. quarantine-exception > quarantine) — no branch, higher priority wins. Mirrors `exception_list` + `isIpInSubnetList(ip, exceptionList)` → `exception_matching_ips` in Java, but evaluated as higher-tier ACL on wire.
**DHCP/DNS:** `udp 67-68` / `udp 53` system ACLs, `is_extra=True` with `reason=system dhcp/dns` — `ACLs can be more` than rules and that's PASS. Same as Java allowing `link_local` when flag true.
**FQDN:** `fqdn_mapping: "fqdn.com:[10.1.1.1,10.1.1.2]"` via `matchFqdnByIp(fqdnMapping, vmIps)` → `matched_fqdn` list, same as `policy_scope` FQDN `fqdn:[ip]` expansion.
**Scope in §4-5:** every derived expected ACL carries `scope` (`kGlobal/kVpcList/kAllVlan/kVpcAsCategory`) and `scope_trace` (which VPCs allowed, which VNICs passed/failed scope). `verify rule --scope kGlobal` filters; `verify rule --detail` shows per-VNIC `scope ✓/scope mismatch`.
**Monitor/Enforce in §4-5:** every expected ACL carries `enforcement=enforce|monitor` and `mode`. OVN priority band must match (§2 `enforce 1097-1045` vs `monitor 1005-1000`). `verify rule --fail --detail` shows `enforcement` per row.

After 4 gates, remaining rules = *what PC actually pushed*.

### 3b. Service Group matching — generic, future-proof (UDP/TCP today, anything tomorrow)

From `PolicyRuleEvaluator.isServiceGroupMatchWithDetails(serviceGroupNode, tcpPorts, udpPorts, icmpTypes)` — but **design is protocol-agnostic**:

- **Do not hardcode `tcp/udp/icmp`.** SG is `Map<protocol, List<portSpec>>` — keys are protocol names (`tcp`, `udp`, `icmp`, `sctp`, `esp`, `ah`, future `quic`, `geneve`, etc.). `verify rule` reads SG as `dict[proto_lower] -> specs` dynamically; unknown proto tomorrow = new key, same code path.
- **Port specs generic:** each value is list of `"80"`, `"1000-2000"`, `"all"`, or for icmp-like `"type:code"` / `"any:any"`. `expandPorts(spec)` → `Set<Integer>` + `portToMatchReason` (`exact_match:X` / `range_match:X`) works for any numeric range proto. `all` means `all_match` for that proto. For non-port protos (icmp/esp style `type:code`), reuse same `exact vs type:any / any:code wildcard` → `wildcard_match:`.
- **Matching is containment, not equality:** user requested `proto+ports` expanded → `retainAll` vs SG expanded → `matchingPorts` vs `nonMatchingPorts`. Range needs full containment: `user 1000-2000` in `sg 1-65535` → `contained_in_range:1-65535` via `findBestContainingRange()`, else `partial_match` → FAIL. This applies to any proto that carries ranges.
- **New proto tomorrow:** no code change — add entry `sg["newproto"] = ["..."]`, evaluator loops `for proto in sg.keys()`. OVN ACL `match` already carries proto string; `verify rule` derives `services = expand network_service_group → [{proto, port_range, icmpTypes, description}]` generically. If proto has no ports (e.g., `esp`), treat as `proto-only` match.

### 3c. Category / ext_id / regex matching — same gates as Java

Per `evaluateSecurityRule` order, before IP gates:

- **Project gate:** `resolved_project_ext_id_list ∩ vpc.project_ext_id_list ∩ subnet.project_ext_id_list ∩ vm.project_ext_id_list` via `findCommonProjects()` → `commonProjects`. `projectMatch = !empty`. No common project → `reason=no common project`, FAIL. This is our `project_allows_vnic` but with 4-way intersection, not just VM.
- **AppliedTo:** if `applied_to_entity_group_reference` exists, check `applied_to_subnet_category_names / vm_category_names / vm_ext_ids / subnet_ext_ids / subnet_list / exception_list` → `appliedTo_matchedIps / appliedTo_unmatchedIps / appliedTo_exception_matching_ips` + `applied_to_nic_uuid/subnet_uuid`. Missing all refs + has `applied_hash_value` → default `0.0.0.0`. No `applied_to` → default `0.0.0.0` or `::` depending on ipv4/ipv6 flags. `verify rule` must emit `applied_to` trace same way.
- **VM/subnet regex:** `VM_regex / subnet_regex` with `isRegexPattern()` (metachars `*+?^$[](){}|\\.` ) → `vmName.matches(regex)` else exact. If `vmRegexMatch || subnetRegexMatch` → `matches=true` with `matchedIps = filterIpsByProtocol(...)`. This is an early return in Java — `verify rule` must honor it before subnet_list.
- **vm_ext_ids / subnet_ext_ids:** `securedVmExtIds.contains(vmUuid) || securedSubnetExtIds.contains(subnetUuid)` → `ext_id_match` with `matchedIps = filterIpsByProtocol(...)`.
- **Hostname:** `allIps.any(isHostname)` → `hostname_vm_category` with `isSubsetOf(securedVmCategories, vmCategories)` only — subnet ignored.
- **subnet_list:** `subnet_list` non-empty → IP-in-subnet check `isIpInSubnetList(ip, subnetList)` (SubnetUtils for IPv4 `/`, byte+mask for IPv6 `/`) → buckets `matchedIps` (`inSubnet && !inException && includeIp`), `exception_matching_ips` (`inSubnet && inException`), `subnetandexceptionNotMatchingIps`, plus `ipv4_denied/ipv6_allowed/ipv6_denied` per flags. `verify rule` VM→VM combos filtered exactly by `matchedIps` here, not raw VNIC IPs.
- **Category only:** `subnet_category_only` / `vm_category_only` / `subnet_and_vm_category` / `any_any_match` via `isSubsetOf(securedXxxCategories, actualXxxCategories)`. `verify rule` must use same `isSubsetOf(containsAll)` semantics, not overlap.

### 3e. Protocols — separate file, no hardcode (your ask)

All services come from `network_service_group → Map<protocol, List<portSpec>>`. **Do not hardcode `tcp/udp/icmp` in code.** Create **separate file `ovnql/protocols.yaml`** (committed, generic, no customer IPs):

```yaml
# ovnql/protocols.yaml — add new protocol by adding one entry, no code change
protocols:
  tcp:  {ovn_proto: "tcp",  port_field: "tcp.dst",  port_type: "range", type_code: false, aliases: [kTCP, TCP], example: "80, 1000-2000, all"}
  udp:  {ovn_proto: "udp",  port_field: "udp.dst",  port_type: "range", type_code: false, aliases: [kUDP, UDP], example: "53, 67-68"}
  icmp: {ovn_proto: "icmp4", port_field: "icmp",   port_type: "type_code", type_code: true,  aliases: [kICMP, ICMP], example: "8:0, any:any"}
  icmp6:{ovn_proto: "icmp6", port_field: "icmp6",  port_type: "type_code", type_code: true,  aliases: [kICMPv6]}
  sctp: {ovn_proto: "sctp", port_field: "sctp.dst", port_type: "range", type_code: false, aliases: [kSCTP]}
  esp:  {ovn_proto: "esp",  port_field: null,       port_type: "none", type_code: false, aliases: [kESP]}  # no ports, proto-only match
  ah:   {ovn_proto: "ah",   port_field: null,       port_type: "none", type_code: false, aliases: [kAH]}
  # future: quic, geneve, etc. — add entry here, verify rule auto-picks it
```

`verify rule` loads this YAML once → `PROTOCOLS: Dict[proto_lower] -> {ovn_proto, port_field, port_type}`. OVN `match` parsing uses `PROTOCOLS` to find `port_field` generically; service expansion loops `for proto in sg.keys(): proto_norm = proto.lower()` with lookup fallback to `proto-only` if unknown. Adding new protocol tomorrow = add 1 YAML entry + IDF will use it, no Python change. `ovnql verify rule --protocol tcp` tab-completes from YAML.

### 3f. Rule disable — future-proof with opt-in flag (your ask)

PC IDF today has no `enabled`/`rule_status`/`is_enabled` on rule, but may add it. Handle future without recompile:

- **Config:** `ovnql/protocols.yaml` also holds `rule_disable_keys: [enabled, rule_status, is_enabled, disabled, state]` — any key whose value `in [false, "disabled", "inactive", 0]` means disabled. Adding new key = edit YAML.
- **Gate:** `is_rule_disabled(rule)` checks all keys in `rule_disable_keys`; if none present → `enabled=true` (today's case, always passes). If any indicates disabled → mark `SKIP` with `note=rule disabled (key=enabled value=false)`.
- **CLI:** `verify rule --include-disabled` includes disabled rules as `FAIL` if missing ACL (audit mode); default `verify rule` skips them with `SKIP` (not FAIL). `verify rule --only-disabled` lists only disabled. `show port_set` already skips disabled scope-zero VNICs.
- **Future:** when PC adds `rule {enabled:false}`, existing `verify rule` will auto-skip it; if customer wants to audit disabled leakage, run `--include-disabled` to ensure disabled rules have no OVN ACL.

### 3d. Address Group & Entity Group — everything taken care (your ask)

**Entity Group = who is the VM/VNIC (subject of rule).** Every rule's Entity Group resolves to a VNIC set via the gates in §3c, no separate code:

- `vm_category_names` + `subnet_category_names` → category subset check
- `vm_ext_ids` / `subnet_ext_ids` → explicit UUID match
- `VM_regex` / `subnet_regex` → regex vs exact name match
- `subnet_list` + `exception_list` → IP-in-subnet containment
- plus project 4-way, FQDN, hostname, AppliedTo, ipv4/ipv6/link_local — all §3/3c

`verify rule` expands Entity Group → `allowed_src_vnics`/`allowed_dst_vnics` via `filter_vnics_with_trace()` (mirrors `evaluateSecurityRule`); empty group = `any` handled as `any_any_match` (see §3c default `0.0.0.0`/`::`).

**Address Group = IP peer (object side).** Separate from Entity Group — expands to **IP set, not VNIC set**:

- Types: `IP` (`10.1.1.5`), `SUBNET` (`10.1.0.0/16`), `RANGE` (`10.1.1.10-10.1.1.20`), `FQDN` (`fqdn:[ip1,ip2]` via `matchFqdnByIp`).
- Resolution: `subnet_list` path (§3c) with `isIpInSubnetList()` (SubnetUtils for IPv4, byte+mask for IPv6) + `filterIpsByProtocol` (ipv4_only/ipv6_only/is_ipv6_traffic_allowed) + `link_local` drop + `exception_list` → `matchedIps` / `exception_matching_ips`. FQDN via `fqdn_mapping` entry `fqdn.com:[ip,ip]`.
- In `verify rule` §5B, if rule peer is Address Group, combos are `src_vnic.matchedIps × address_group_ips` (or `dst`) instead of `VM×VM`; ACL table (§5A) already expanded `Address_Set` → `src_ip_set/dst_ip_set` via `ovn_views.acls`, so match is IP-set containment, not name.
- System address groups (DHCP `67-68`, DNS `53`, `link_local`) → marked `is_extra` with `reason=system` per §5C — ACLs can be more.
- Future-proof: Address Group may gain new type (e.g., `GEO`, `TAG`) — handler reads `address_group.type` generically; unknown type → treat as IP set via same `isIpInSubnetList` fallback, no hardcode.

---

## 4. Derive ACLs from IDF (expected fact)

**Direction is IDF-first (your ask):** first derive *all* ACLs that *should* exist from IDF policies, then check if each is present in OVN. No reverse ACL→policy for main pass; reverse only for extra-system ACL classification.

**Derivation per policy rule (after §3 four gates + §3b/3c/3d):**

1. **Filter VNICs with trace (mirrors PolicyRuleEvaluator.java gate-for-gate):** for the rule's Entity Group(s) run `policy_scope.filter_vnics_with_trace()` — project 4-way intersection (`vm × vpc × subnet × resolved_project`), `applied_to`, `vm_ext_ids/subnet_ext_ids`, `VM_regex/subnet_regex`, `hostname`, `subnet_list+exception_list` via `isIpInSubnetList`, `category isSubsetOf`, FQDN `fqdn:[ip]` via `matchFqdnByIp`, plus `ipv4_only/ipv6_only/is_ipv6_traffic_allowed/link_local` mutual-exclusive chain (dual→IPv4-only→IPv6-only→is_ipv6_traffic_allowed) → per-VNIC `matchedIps / ipv4_denied / ipv6_allowed / ipv6_denied / exception_matching_ips`. VNICs with `0 matchedIps` → not in expected set, listed as `denied bucket` for diagnosis. Disabled/saved/no-port_set → skip rule entirely (not FAIL).

2. **Resolve peer IPs:** if peer is Entity Group → same VNIC filter on opposite side (kIn vs kOut); if peer is Address Group → expand to IP set via `IP/SUBNET/RANGE/FQDN` types with same `isIpInSubnetList` + `filterIpsByProtocol` + `exception_list` (AGs have no VNIC). System peers DHCP `67-68` / DNS `53` / `link_local` → mark `is_extra=True` with `reason=system`.

3. **Resolve services generically:** `network_service_group → Map<protocol, List<portSpec>>` (e.g. `tcp:["80","1000-2000","all"]`, `udp:["53"]`, `icmp:["type:code"]`). Protocol not hardcoded; new proto tomorrow = new map key, same `expandPorts`/`findBestContainingRange` containment logic.

4. **Combine to expected ACLs:** `src_vnic.matchedIps × dst_ips × service_spec × direction(kIn/kOut/kBoth) × action(allow=allow-related, deny=drop) × scope × enforcement × intra` with dedupe per-VPC class (`hash(port_sets+address_sets)→1 rep`). Each expected ACL carries: `src_ip_set, dst_ip_set, proto, port_spec, action, direction, tier=0, priority (from RANK_TABLE via scope+enforcement+intra+proto), rank, label=rule_info.unique_id, nb_hint=port_set hash, policy_rule_uuid, scope (kGlobal/kVpcList/kAllVlan/kVpcAsCategory), scope_trace, enforcement (enforce/monitor), intra (intra=True if src VPC == dst VPC else inter), intra_trace (src VPC accf3739 == dst VPC accf3739 ? intra : inter), tier label, proto_trace (from protocols.yaml)`. Scope gate (§3.2) filtered VNICs; monitor vs enforce (§3.5) decides enforce vs monitor band; intra vs inter (§2 RE) decides `+delta` within band (e.g., `QF intra 1092/1090` vs `QF inter 1080`).

   **Priority assignment (live 2026-12-28, 1567 ACLs, tier 0):** `RANK_TABLE: priority→rank` where `rank 14 DHCP/DNS 31500 > 13 QS 1097/1095 > 12 QF intra Enf 1092/1090 > 11 QF inter Enf 1080 > 10 SS intra Enf 1077 > 9 SS inter Enf 1075/1074 > 8 Isolation 1073/1071 > 7 Flex intra 1065 > 6 Flex inter 1064/1060 > 5 App intra Enf 1055/1052/1050 > 4 App inter Enf 1047/1045 > 3 QF intra Mon 1005 > 2 QF inter Mon 1004 > 1 SS intra Mon 1001 > 0 SS inter/App Mon 1000`. Within rank, `priority DESC` then `nb_hint` breaks ties, matching `Walk.acl_eval` order `tier DESC priority DESC nb_hint`. Flex per-rule `rule_index DESC` if `priority` absent. DHCP/DNS always highest.

Then proceed to §5 to check presence in OVN.

---

## 5. Verify Presence in OVN + Conclusion

**Build OVN ACL table once:** `load_net(WALK_TABLES)` → `ovn_views.effective_acls` expanded to `(src_ip_set, dst_ip_set, proto, port_range, action, direction, tier, priority, rank, label, nb_hint, match)` via `address_sets + port_groups` with same `expandPorts` semantics. 536 Address_Sets, 121 port_sets on live.

**Check each expected ACL (from §4) in OVN:**

- **Match criteria (all must hold for PASS):**
  - `IP sets overlap`: expected `src_ip_set ⊆ OVN src_ip_set` (or AG IP ∈ Address_Set) and `dst_ip_set` via `outport == @port_group_<hash>` membership (OVN port_group hash = uuid5 from port_set). For AG peer, OVN `ip4.src == $address_set_<uuid>` contains expected IPs.
  - `Proto+ports overlap`: expected `proto` in OVN `match` and `port_spec` contained in OVN `dst port` range (`findBestContainingRange`), or `all_match` for `kAll`. Generic: `icmp type:code` → `wildcard_match` handled same way.
  - `Action match`: `allow→allow-related`, `deny→drop`.
  - `Direction match`: `kOut`→`from-lport`, `kIn`→`to-lport`, `kBoth`→both halves (emits `outgoing src→dst` + `incoming dst→src`).
  - `Priority/rank match`: OVN `priority` in expected band (`got 1090 expected QF intra Enf 1092-1090`) and `rank` order preserved; if OVN winner for that 5-tuple has different `priority` → `FAIL priority out of range`.

- **Classification:**
  - All criteria pass → **PASS** (IDF rule has ACL in OVN). Emit `reason=rule present prio=1090 rank=12 label=<unique_id>`.
  - Any criteria fail → **FAIL** with explicit `reason=missing ACL / action mismatch (expected allow got drop) / proto not in SG / ip not in Address_Set (isIpInSubnet fail) / priority out of range got X expected Y / no common project / ipv6_denied / exception_matching_ips / (future) disabled`. Include per-VNIC denied buckets and `applied_to_nic_uuid/matched_fqdn` for diagnosis.
  - Policy `port_set not created` (0 VNICs after filter) → **SKIP** not FAIL, `note: no port_set, no ACL to check`.
  - DHCP/DNS `is_extra` → **for every VNIC/LSP** verify OVN has `rank 14 prio 31500` system `allow-stateless` for `udp 67-68` DHCP + `udp 53` DNS + `link_local 169.254/fe80` and it wins `acl_eval` over QS `drop` (live `31500:58` vs `1097` QS); missing for that VNIC after add → `FAIL system dhcp acl missing for vm <vm> lsp <lsp>`, stale after policy remove but ACL remains → `FAIL stale dhcp acl`. System ACLs are `is_extra` but still `PASS` bucket only if present; `ACLs can be more` does not hide missing system ACLs.

**Extra OVN ACLs (ACLs in OVN but no expected IDF ACL):** classify as **PASS extra** with `reason=system/dhcp 67-68/dns 53/link_local 169.254/fe80/default-allow/proto-unknown`. Counted PASS, not FAIL — ACLs can be more than rules. Reverse check (OVN→IDF) only for this bucket: `label/nb_hint → port_set → provenance_map`; none found → `reason=orphan system acl`.

**Secured default deny (negative check):** for **every secured VNIC** (every `secured_group` VNIC in every policy), probe `secured VNIC × non-allowed IP` (every IP outside all allow expected ACLs for that VNIC) → OVN **must return `DENIED`** via Port_Group default `drop` at lowest priority (`prio 1000 catch-all 1 && outport == @pg`, live `1000:34` ACLs). This is the explicit deny you asked — not inherited, explicit `drop` per secured VNIC. If `ALLOWED` → `FAIL secured entity allowed extra for vm <vm> lsp <lsp> dst <ip>:<port>` with winner `prio/tier` trace.

**Conclusion per run:**

```
verify rule: N policies, R rules (R_skip skipped, R_extra system), E expected ACLs derived from IDF
  PASS: E_pass present in OVN (with prio/rank match)
  FAIL: E_fail missing/mismatch (list with reason)
  EXTRA PASS: O_extra ACLs in OVN with no IDF rule (system/dhcp/dns)
  SKIP: R_skip no port_set
  Overall: PASS iff E_fail == 0
```

Loop till `E_fail == 0`: fix IDF policy (category/project/subnet/service) or re-push PC → `show port_set` + `verify rule` converge. `verify acl <src> <dst>` remains single-pair oracle; `verify rule` is the full matrix derived IDF-first.

---

## 6. Verify Rule CLI + Options (what you asked)

```
ovnql verify rule [--fail] [--detail] [--limit N] [--match EXPR] [--sort COL] [--json|--csv]
              [--scope kGlobal|kVpcList|kAllVlan|kVpcAsCategory] [--enforce|--monitor] [--include-disabled|--only-disabled]
              [--protocol tcp|udp|icmp|sctp|esp|...]  # from protocols.yaml, extensible
ovnql --demo verify rule
ovnql --demo verify rule --fail --detail          # only FAIL with vm/VM_cat/subnet/VPC/project/shared + scope/tier/prio + ipv6 buckets + scope/enforcement trace
ovnql verify rule --fail                          # failed rules only, short table
ovnql verify rule --priority 1000                 # filter by priority (derived from git)
ovnql verify rule --scope kVpcList --enforce      # only VPC-scoped enforce rules (scope gate §3.2)
ovnql verify rule --include-disabled --detail    # audit disabled rules (future PC feature, §3f)
ovnql --snapshot snap.json.gz --with-idf verify rule --fail --detail
```

- `--fail` = only FAIL rows (like `show port_set --fail`), `--fail --detail` = full per-VNIC `vm/vm_uuid/port/mac/ips→matchedIps/ipv6_allowed/ipv4_denied/VM_cat/subnet/cidr/uuid/subnet_cat/VPC/uuid/VPC_cat/address_group/project_common/scope/enforcement/proto → present ✓` + `conclusion` per rule. Include `applied_to_nic_uuid/subnet_uuid` + `matched_fqdn` when present.
- `is_extra` ACLs: `reason=dhcp 67-68 / dns 53 / link_local 169.254/fe80 / system default-allow` → counted PASS, shown but not FAIL.
- Disabled policy / port_set not created → skipped with `note: skipped — disabled/saved, no port_set` (not FAIL). Scope mismatch → `note: skipped — scope kVpcList VPCs [accf…] no VNIC passed` (not FAIL).
- Disabled rule (future) → default skip with `note: rule disabled (enabled=false)`; `--include-disabled` forces check.
- `--scope` / `--enforce` / `--monitor` / `--protocol` filters slice expected ACLs before OVN check (scope §3.2, enforcement §3.5, protocol §3e).
- DHCP/DNS/link_local rows auto-taken care (system ACLs), still verified but marked `is_extra`.

Text per rule (like your `ed76d5dd-aab1...` example):

```
rule: <policy uuid> <rule uuid> intra/quarantine/shared  action=allow prio=1001 tier=2  enforcement=enforce  ipv4_only=false ipv6_only=false is_ipv6_traffic_allowed=true link_local=true  description="..."
  how calculated: [APP -> APP: uuid5(...)]  scope VPCs: X  inbound/outbound: outbound (kOut)  services: kTCP/kUDP 58...
  project common: [proj-uuid] (name)  applied_to: nic_uuid=X subnet_uuid=Y  matched_fqdn: [foo.com]
  expected VM→VM combos (5): [(src_vm,src_port,matchedIps/ipv6_allowed) → (dst_vm,dst_port,matchedIps) proto/port icmpType]
  per-VNIC: vm/.../project/common_project/shared/owner → project ✓ / subnet_list ✓ (inSubnet !inException) / category ✓ / FQDN → ACL present ✓ prio 1001 tier 2  service: exact_match:80
  per-VNIC denied buckets: ipv4_denied=[...] ipv6_denied=[...] exception_matching=[...] (for FAIL diagnosis)
  conclusion: PASS (all combos have ACL, priority matches) or FAIL: missing ACL for vmA→vmB tcp/5432 (is_ipv6_traffic_allowed=false so ipv6_denied), OVN got prio 900 (reason)
```

---

## 7. Cadmus (third fact)

Reuse `verify fns flow` (1h default, 1m-30d chunked). For each Cadmus flow in window: `verify acl` → OVN verdict, vs same policy winner per §4f. Mismatch types: Cadmus ALLOW but OVN DENIED → stale rule_uuid in hitlog; Cadmus DENY but OVN ALLOW → monitor vs enforce (description has monitor); rule_uuid vs winning label mismatch → hitlog points wrong policy. `rule description` carried end-to-end as join key. For IPv6 flows, Cadmus `src_ip/dst_ip` must be filtered by same ipv4_only/ipv6_only/is_ipv6_traffic_allowed gates before comparing.

---

## 8. What You Get (streamed, OOM-safe)

| Artifact | Row |
|---|---|
| `verify rule` table / `rule-drift.json/csv` | per rule × VM→VM combo `PASS/FAIL + reason + prio/tier + matchedIps/ipv6_allowed/denied + projectCommon + ovs cookie + service match reason` |
| `acl-extra.json` | ACLs with no rule, `PASS` with `reason=dhcp/dns/link_local/system` |
| `cadmus-drift.json/csv` | Cadmus vs OVN vs policy mismatch (with ipv6_allowed/denied split) |
| `verify-commands.sh` | `verify acl <src> <dst> --proto tcp --dport 5432 [--one-way]` per failure |

Streamed writers, dedupe `hash(port_sets+address_sets)` per VNIC, `--max-pairs` cap, header `kept/considered/deduped`. `OVNQL_PURE=1` honored.

---

## 9. Acceptance

- `show acl` exists; `verify rule` closure: every non-skipped rule has ≥1 ACL with matching prio/tier+service, otherwise FAIL listed with ipv4/ipv6 bucket reason.
- Extra ACLs → `PASS` with `reason=dhcp/dns/link_local/system` specified.
- Disabled/saved/no-port_set → skipped, not FAIL (with link_local/ipv6 flags shown for audit).
- `verify rule --fail --detail` shows per-VNIC matchedIps/ipv6 buckets + applied_to + projectCommon + conclusion; `--limit/--match/--sort` work.
- `pytest -q` 91 passed, `--demo verify rule` and `verify acl` reproduce same winner priority/tier+service match.
- **Rule disable future-proof:** today no rule has `enabled=false` — gate passes; tomorrow disabled rules will be correctly skipped without breaking existing logic.
- **Secured default deny verified:** every secured entity not explicitly allowed → `DENIED` by Port_Group default drop; `verify rule --fail --detail` lists any secured VNIC that incorrectly allows.
- **Mirrors `PolicyRuleEvaluator.java` gate-for-gate (no drift):**
  - `isIPv4(ip)` / `isLinkLocal(ip)` / `isHostname(ip)` → family and link-local detection (`169.254.0.0/16`, `fe80::/10`) before any project/category check.
  - `filterIpsByProtocol(ips, ipv4_only, ipv6_only, is_ipv6_traffic_allowed, link_local)` → mutual-exclusive priority chain §3 Gate 3b (dual→IPv4-only→IPv6-only→is_ipv6_traffic_allowed fallback). Produces `matchedIps` vs `ipv6_allowed/denied` vs `ipv4_denied`.
  - `isIpInSubnetList(ip, subnetList)` → IPv4 via `SubnetUtils` CIDR, IPv6 via byte+mask prefix (`/prefix` split), exact IP when no `/`; used for `subnet_list`/`exception_list` → `matchedIps` / `exception_matching_ips` / `subnetandexceptionNotMatchingIps`.
  - `isSubsetOf(securedCats, actualCats)` → `containsAll` for all category checks (subnet/vm/both/any); not overlap.
  - `findCommonProjects(resolved, vpc, subnet, vm)` → 4-way intersection `retainAll` → `projectMatch`; empty → `reason=no common project`.
  - `matchFqdnByIp(fqdnMapping "fqdn:[ip,ip]", vmIps)` → `matched_fqdn` for FQDN address groups.
  - `expandPorts(specs)` + `findBestContainingRange()` → generic proto port/range containment (`exact_match`/`range_match`/`contained_in_range`/`partial_match`/`all_match`); `isServiceGroupMatchWithDetails` loops `proto` keys generically for UDP/TCP today, any proto tomorrow.

---

## 10. Next Step After Sign-off

Implement as **local** `extras/traffic_reverse/verify_rule.py` (not committed) + handler `ovnql/handlers/rule.py` for `verify rule` — one `load_net(WALK_TABLES)` + streaming, reusing `security._eval_one/_eval_sweep`, `policy_scope.filter_vnics_with_trace` (extended to mirror Java's full gate list), `verify_portsets.provenance_map`. Sample live 5k first, loop till 0 FAIL.

