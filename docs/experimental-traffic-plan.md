# Experimental: Real Traffic OVN Policy Verification Plan — a1↔b1 (1,861 flows)

> Branch: `experimental` only. Live-only. `main` untouched until this plan is approved.
> Goal: Prove OVN enforces security policies with real packets + OVN/OVS counters, not timeouts.

## 0. Summary

- **2 test VMs**: a1, b1 + **2 NF VMs**: nf1/nf2 (inline / vTap, fail-close / fail-open, HA failover).
- **traffic.csv**: 1,861 rows in 390 setups (1,107 DENY, 752 ALLOW, 2 record-only), fixed order, must not be reordered/invented/dropped.
- **Priority**: P0 NF (143+2) → W0 order (66) → W1+W2 override (96) → W3 complement (109) → W4 states (547) → stop/summarise → W4 confirm → W5 random seed 1 (900).
- **Mix**: 60% DENY / 40% ALLOW — DENY proven by OVN ACL counter delta on blocking hypervisor + ovn-trace + ovs-ofctl.
- **Output**: `results.csv` + per-wave summaries + stop-gates on wrongly-open / NF-bypassed / NF-leak.

## 1. Open Questions — Need From You Before Run

Answer inline; plan proceeds only after Section 4 gate passes.

1. **a1**: SSH `user@host:port` + key, IPv4, IPv6, MAC, hypervisor hostname/tunnel_ip, `port` name (`Logical_Switch_Port`), switch (`Logical_Switch`), project/VPC.
2. **b1**: same as a1.
3. **nf1 / nf2**: SSH, hypervisor, 2 NF ports + NICs each (names/MACs/IPs), Logical_Switch, `network_function_group` UUID, mode: `inline | vTap`, fallback: `fail-close | fail-open`, HA group.
4. **Control plane access**:
   - `ovn-nbctl` / `ovn-sbctl` / `ovn-trace` — which PCVM / container, creds, `OVN_NB_DB`/`OVN_SB_DB` URIs, `ovn-trace --ct=new` support confirm.
   - `ovs-ofctl dump-flows br-int` on each AHV — SSH `root@hv`, sudo, br-int vs br0/br1 mapping, how to map chassis→HV.
   - `tcpdump` on HV/a1/b1/NF NICs — allowed, iface names.
5. **Policy mutation path**: Atlas API (endpoint+auth) vs `nutanix` CLI vs "you will do by hand" — who applies/removes setups, how to confirm NB ACLs committed (poll `Port_Group`/`ACL` count, `ovn-nbctl list ACL`).
6. **IPs for test**: define `A1_V4`, `A1_V6`, `B1_V4`, `B1_V6` shell vars injected before every flow; confirm dual-stack on both.
7. **Ports**: 443=port 1, 8443=port 2, 9443 unlisted — TCP+UDP+ICMP per flow, UDP `connections` repeats.
8. **traffic.csv** location: path on PCVM/local, checksum. Confirm 390 setups, 1,861 rows, per-wave table matches spec — else STOP.
9. **Gates**: explicit ACK needed before P0 T12/13, before each NF-off in T14, before W4, before W5.
10. **Cleanup scope**: names of test policies/groups allowed to delete; original VM groups to restore.

## 2. Policy Model (from spec — do not re-interpret)

```
Tier low→high, priority high→low inside tier. First matching ACL decides.
QS Enforce (tier 0, deny-all) > QF Enforce > SS Enforce > Iso Enforce > App Enforce
  > QF Monitor > SS Monitor > Iso Monitor > App Monitor
QS: no allow, always enforce.
QF/App: allow-own + default-drop per direction; inbound/outbound categories separate.
Intra-deny: same-group deny at same level beats allow.
Same level: rules union (port 1 allowed + port 2 allowed → both).
Flow a→b needs a outbound AND b inbound.
Saved: no effect. Monitor: allow+log. Enforce: allow+drop.
NF redirect: not a tier; only on App/SS allow via ACL.network_function_group; uses ACL match already.
SS: assumed no default drop. Iso: blocks both VMs.
```

## 3. Repo Layout (experimental only)

```
tools/traffic/
  harness.py            # setup apply, ACL poll, send+score, OVN proof, results.csv
  send.py               # one flow: new src port, 2s timeout, n× connections
  listeners.py          # TCP echo + UDP reply listeners on a1/b1, health check
  ovn_prove.py          # ovn-trace → ACL UUID → LF cookie → ovs-ofctl counter delta
  nf_prove.py           # tcpdump on a1/b1 + NF ingress/egress, counter ls_in_network_function
  verify_order.py       # W0 ACL order dump: direction→tier→priority
  traffic.csv           # committed, immutable; validate counts on load
  traffic.schema.json   # columns + enums
experimental-traffic-plan.md  # this doc (generic for review; live IPs redacted)
```

`main` docs stay generic — no live IPs, no ovnql internals in customer Jira.

## 4. Pre-Policy Gate — Section 4 (must pass before any setup)

1. **Validate traffic.csv**: 1,861 rows, 390 `setup_id`, wave table matches P0 35/143/85/56+2 … W5 30/900/540/360; distinct 730 flows; columns present; enums (`nf_should_see`, `nf_state`, `expected`).
2. **Listeners**: on a1+b1 start `socat TCP-LISTEN:443,fork EXEC:cat` + `8443/9443`, UDP echo `socat UDP-RECVFROM:443,fork EXEC:cat` (reply required for ALLOW), same for IPv6. Verify `ss -tlnp` + `ss -unlp` + firewall `iptables -L | firewalld` allows 443/8443/9443 TCP/UDP.
3. **No-policy baseline**: with a1/b1 uncategorized / no test policies, send 730 distinct flows (family × proto × port). All must ALLOW (TCP connect + UDP reply, ICMP echo). On fail: fix listener/guest FW/routing/ND — do not proceed.
4. **NF forwarding check** (inline only): on nf1/nf2 `cat /proc/sys/net/ipv4/ip_forward==1`, `ip link` up, `tcpdump -i any` shows forward between 2 NICs; static routes/NAT if needed. Record `nf forwarding OK`.

Gate failure → STOP, report, fix.

## 5. Per-Setup Loop — Section 5 (every setup, 390×)

For each `setup_id` in file order:

1. **Display**: policies ( tiers+priority), flows (send_from→send_to family/proto/port/connections/command), expected + decided_by + deny_reason + blocked_by + sender_side/receiver_side + nf_should_see + nf_state.
2. **Apply**: via API/CLI or ask you; poll NB: `Port_Group.acls` + `ACL {tier,priority,match,action,network_function_group}` until expected ACLs present (timeout 60s → SETUP REFUSED if policy system rejects).
3. **Listeners+tcpdump check**: `dst` listeners up, `tcpdump -i any port {443,8443,9443} or icmp` on dst HV/VM (filter by src_ip) + rotation.
4. **Send**: each flow as new TCP connection with ephemeral src port (`nc -w2 -p $EPHEMERAL` or `curl --local-port` / `socat`), `connections` repeats, 2 s timeout. Set `A1_V4/A1_V6/B1_V4/B1_V6` env first. UDP ALLOW needs reply bytes, not exit 0.
5. **Classify**:
   - ALLOW: connect/read/reply OK → score pending OVN trace (W5+).
   - Timeout/no-arrive → go Section 6 OVN proof; do not guess.
   - Refuse/RST → REJECT path.
   - Else → CHECK.

Per-setup `intra-deny` / `saved` notes respected; `depends_on_assumption` fail → suspect spec rule 10, not OVN, and flag.

## 6. Prove Each DENY in OVN — Section 6 (core)

"Where blocked": `src-out` = `from-lport ACL`, `ls_in_acl` on sender HV; `dst-in` = `to-lport ACL`, `ls_out_acl` on receiver HV; tier asc then priority desc.

For each denied flow (one at a time):

1. **Find expected ACL**: by `blocked_by` + `decided_by` + tier/priority/match/action in NB `Port_Group → ACL`; if none → check `NB_Global.options:default_acl_drop`, else MISSING ACL.
2. **Predict**: `ovn-trace --ct=new --ct=new <switch> 'inport=="<sender port>" && eth.src==<sender mac> && eth.dst==<receiver mac or router mac if different subnet> && ip4.src==<sender ip> && ip4.dst==<receiver ip> && ip.ttl==64 && tcp && tcp.dst==<port>'` (swap `ip6.src/dst`, `udp`, `icmp4/icmp6`). Record `trace_verdict` + blocking `stage-hint`.
3. **Map to flow cookie**: `Logical_Flow where external_ids:stage-hint == first8(ACL UUID)`. Cookie = `first8(LF UUID)` → `ovs-ofctl dump-flows br-int cookie=0x<cookie>/-1` on blocking HV (Chassis→Encap→tunnel_ip→HV, never IDF).
4. **Counter delta**: `n_packets` before, send flow, sleep 3 s, after. Need monotonic increase (not exact). Look one flow at a time.
5. **Score**:
   - **DENY PROVEN**: timeout, nothing in dst tcpdump, expected ACL counter ↑.
   - **WRONG ACL**: blocked but different ACL ↑ — name both UUIDs/tiers.
   - **NOT AN ACL DROP**: timeout but no ACL ↑ → probe ARP/ND (`ip neigh`), `port_security`, routing, listener; not a pass.
   - **MASKED**: both halves should block — sender drops first (prove its counter ↑) + prove receiver's ACL exists (no counter expected).
   - **REJECT**: refused + reject ACL ↑.
   - **WRONGLY OPEN**: connected or pkt arrived → STOP, dump evidence (trace, flows, tcpdump).

Disagreement among `ovn-trace / counter / real pkt` → report all three.

## 7. Prove Winner — Section 7 (P0 T4, W1, W2)

For each "winning policy" flow (no `added` note):

1. Remove winner: `Saved` (or for QS: VM out of quarantine).
2. Resend — expect flip (DENY↔ALLOW). If still blocked, name blocking policy/VM/ACL.
3. If nothing explains no-flip → `winner not proven`.
4. Restore setup.

## 8. P0 — Network Function (run first, 35 setups, 143 flows +2 record-only)

- **ACL check**: `ACL.network_function_group` set only on port 1 (redirected), port 2 allowed w/o redirect, 9443 not allowed. VLAN-scoped App/SS.
- **Moves**: "NF on …" rows → migrate NF to host (via Prism API or ask), plus one 100 MB transfer (MTU) measured.
- **T13**: record switch time + already-open connections behavior.
- **T10**: record if NF saw request.
- **Path proof** (every P0 flow + any W5 with `nf_should_see != no`):
  - Read ACL + `network_function_group {mode, fallback, active NF}`.
  - `tcpdump` on a1 + b1 + both NF NICs (`-nn -tt src port $SPORT or dst port $DPORT`), correlate by `source_port`.
  - Inline: req in NIC1→out NIC2 and reply through NF. Counters: `ls_in_network_function` / egress NF stage before/after; if `ovn-trace` ends at one NF port, trace again from the other.
- **NF score** (severity):
  1. `NF BYPASSED`: allowed+should-redirect but NF saw nothing → STOP.
  2. `NF LEAK`: stronger policy DENY but pkt reached NF → STOP.
  3. `ONE-WAY`: only req or only reply via NF.
  4. `NF DROP`: entered NF not left — pass only in T11.
  5. `NF PROVEN`: both dirs via NF + ALLOW OK.

## 9. W0 — Policy Order (56 setups, 66 flows)

- **Static check**: dump test policies' ACLs on a1/b1 sorted `direction → tier asc → priority desc`; assert order `QS Enf > QF Enf > SS Enf > Iso Enf > App Enf > QF Mon > SS Mon > Iso Mon > App Mon`; report any level out of place.
- **Steps 1-10**: start with all policies, remove strongest each step; step 5 port 8443 must DENY via `App Enforce` even with `QF Monitor` present.
- **Pairs**: 36 level pairs; `sender_side`/`receiver_side` name winning policy; where verdict unchanged, only ACL counter proves order. First failure → STOP (later depends on it).

## 10. W1-W2 Overrides (40 setups, 96 flows) + W3 Complement (25, 109)

- **W1/W2**: overriding — Section 7 applies to every flow without `added` in note; winner must be proven by removal+flip.
- **W3**: complementing — setup passes only if all flows match including DENY.

## 11. W4 — Policy States (204 setups, 547 flows)

- States in `policies` column `[]`: `Saved / Monitor / Enforce`; Saved=ignorable, Monitor=allow+log, Enforce=allow+drop.
- **Existing connections** (report, not score): for QS/QF/intra-deny open conn while ALLOW, keep sending, enforce deny → record if/when it stops (seconds) + whether new conns blocked.

## 12. W5 — Random, seed 1 (30 setups, 900 flows; file-order shuffled)

- Send in file order; `ovn-trace` every flow.
- **Failure handling** per `flow_id`:
  1. Resend 3×; differing results → `FLAKY`.
  2. Always fails → strip one policy/rule at a time → smallest failing setup; report `setup, flow_id, seed, ACL hit`.
  3. Same-cause failures coalesced once.
- Note: `QS / Iso / intra-deny` setups naturally all-DENY with 2 VMs.

## 13. Results + Reporting — Section 12

- **Append live** to `results.csv`: `flow_id,setup_id,source_port,expected,real,score,winner_proven,blocked_by_real,acl_uuid,acl_tier,acl_priority,trace_verdict,counter_before,counter_after,nf_group,nf_active,nf_in_seen,nf_out_seen,nf_reply_seen,nf_score,utc_time`. On restart skip recorded `flow_id`.
- **Per-wave footer**: `planned vs sent DENY/ALLOW`, `DENY by reason` (QS,QF,Iso,intra-deny,App default drop,a1 outbound,b1 inbound), discrepancy if trace≠counter≠real.
- **Problem list** in order: `wrongly open, NF bypassed, NF leak, missing ACL, wrong ACL, wrongly blocked, one-way NF, not an ACL drop, flaky, CHECK` with `flow + policies + likely cause`.

## 14. Limits — Section 13 (hard)

- Traffic only a1↔b1 and via nf1/nf2.
- OVN/OVS read-only — never hand-edit `ACL/Port_Group/Address_Set/flows`.
- Only create/edit test policies/groups/NFs; never edit existing prod policy.
- Ask before P0 T12/13 and each NF-off in T14.
- Never flip `expected` to match observed; never invent API/command; ask if unknown.
- Stop on wrongly-open / NF-bypassed / NF-leak; stop after W3 for summary+confirm before W4 and again before W5.
- End: remove test policies, restore VM groups, stop listeners.

## 15. Milestones & Gates

1. **M0 Setup gate (§4)**: listeners + 730-flow baseline + NF fwd — you answer §1.
2. **M1 P0**: 35 setups, NF proof, 100 MB MTU, T10/T13 records.
3. **M2 W0**: order dump + steps 1-10 + 36 pairs.
4. **M3 W1-W3**: 65 setups; pause, summarise, ask before W4.
5. **M4 W4**: 204 setups + existing-conn report; ask before W5.
6. **M5 W5**: 30 setups randomized, flaky/minimization.
7. **M6 Close**: `results.csv` + wave reports + cleanup.

## 16. Risks & Mitigations

- **No traffic.csv yet**: done — `tools/traffic/traffic.csv` committed from `/home/rakeshkumar.r/traffic.csv` (SHA256 `2feaa1b798e8d70cd056a28dba60808cebcdc0eedf0d64e0652b184016423c4b`).
- **HV mapping drift**: cache `Chassis._uuid → hostname → tunnel_ip (Encap.ip)` per SB poll; no IDF for host.
- **ovs-ofctl flaps**: retry with backoff, assert cookie exists before delta.
- **UDP/ICMP ambiguity**: UDP ALLOW requires reply payload; ICMP code matters per `protocol` col.

---
Next: paste the 10 answers from §1 (`a1/b1/nf1/nf2 SSH+IP/MAC/HV`, `ovn-nbctl/sb/trace` + `ovs-ofctl br-int` + `tcpdump` access, policy mutation API vs hand, cleanup scope). No packet until §4 gate (730 distinct ALLOW + NF fwd) passes and you ACK gates before P0 T12/13, each NF-off, W4, W5.

