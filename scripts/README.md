# AHV host health scripts — drops, active interfaces, bridges, LACP, ping

All scripts work **offline from the AHV Gateway dump** collected via `panacea_cli`
on Prism Central — no SSH to AHV/CVM needed. They also support `--live` on the
AHV host itself.

## 1. Collect the dump (once, on PCVM 10.35.138.217)

```bash
panacea_cli --panacea-host 127.0.0.1 flow_pc_dump.py --output_dir /home/nutanix/pc_dump_mini
# → /home/nutanix/pc_dump_mini/ahv_gateway/<ahv_ip>/files/etc/openvswitch/conf.db
#   /home/nutanix/pc_dump_mini/ahv_gateway/<ahv_ip>/commands/{ip_-s_link,ovs-*,ethtool_*,lldpctl}.stdout
```

## 2. TX/RX drops — `check_host_drops.py`

Parses `ip -s link` (kernel) + `ovs-dpctl -s show` (OVS datapath) + `ethtool -S` (NIC ring).

```bash
# all hosts, table
PYTHONPATH=/tmp /home/nutanix/ncc/panacea/.venv/bin/python /tmp/ovnql/scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini

# only hosts with drops, or JSON for jq
PYTHONPATH=/tmp /home/nutanix/ncc/panacea/.venv/bin/python /tmp/ovnql/scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini --problems-only
PYTHONPATH=/tmp /home/nutanix/ncc/panacea/.venv/bin/python /tmp/ovnql/scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini --json | jq '.[] | {host_ip, summary}'

# live on AHV host
sudo python3 scripts/check_host_drops.py --live --verbose --warn-drops 1 --fail-drops 100
```

What it shows (real data, Caesars11-1/2/4):
- `ip -s link`: per-iface `RX_dropped/TX_dropped/RX_err/TX_err` + LEVEL (OK/WARN/FAIL)
- `ovs-dpctl -s show`: per-datapath-port dropped (cross-check)
- `ethtool -S`: NIC `rx_dropped:2` on eth2/eth3, `rx_missed_errors:13347` on eth3 (investigate)

## 3. Bridges + active interfaces + vs0/vs1 — `check_bridges.py`

Counts OVS bridges from `ovs-vsctl show`; classifies roles; shows active vs inactive.

```bash
PYTHONPATH=/tmp /home/nutanix/ncc/panacea/.venv/bin/python /tmp/ovnql/scripts/check_bridges.py --ahv-dump /home/nutanix/pc_dump_mini --verbose
PYTHONPATH=/tmp /home/nutanix/ncc/panacea/.venv/bin/python /tmp/ovnql/scripts/check_bridges.py --ahv-dump /home/nutanix/pc_dump_mini --json | jq
```

Current cluster (3 AHVs):
- **8 bridges** per host: `br0, br0.local, br.dmx, br.mx, br.nf, br.microseg, brAtlas, brSpan`
- **`vs0` = `br0` (+ `br0-up` bond, `br0.local`, vxlan `br0-arp/dhcp`)** — present on all hosts
- **`vs1` = `br1` (+ `br1-up`)** — **absent** → single-vSwitch cluster (create `br1` for vs1)
- `brAtlas`: 64-72 tap ports (VMs), `br0`: 2 vnets (CVM + host), `conf.db iface-id: 63-70` VM taps

## 4. Physical NICs + LACP/bond — `check_lacp.py`

```bash
PYTHONPATH=/tmp /home/nutanix/ncc/panacea/.venv/bin/python /tmp/ovnql/scripts/check_lacp.py --ahv-dump /home/nutanix/pc_dump_mini --verbose
PYTHONPATH=/tmp /home/nutanix/ncc/panacea/.venv/bin/python /tmp/ovnql/scripts/check_lacp.py --ahv-dump /home/nutanix/pc_dump_mini --host 10.35.140.65 --verbose
```

Shows per `br0-up` bond:
- `mode=active-backup` (not LACP), `lacp=off`, `primary=eth3/eth2` (flaps per host)
- Members: `eth0,eth1 disabled (NO-CARRIER)`, `eth2,eth3 enabled` (one `● active`)
- Per-NIC: `Link detected`, `Speed 10000Mb/s Full`, `TOR via LLDP` (e.g. `phx-r12r5-xidev-tor-sw1:Ethernet15/1 vlan 205`), `drops`

Live example (10.35.140.65):
- `eth0/eth1: disabled, Unknown! Twisted Pair, no carrier` → empty slots
- `eth2: enabled → tor-sw1 Eth15/1, eth3: enabled ● active → tor-sw2 Eth15/1` — dual-ToR, active-backup as designed

## 5. Ping matrix — `ahv_ping_matrix.py` (NEW, AHV Gateway only)

**Question:** can we get AHV↔AHV ping via Garuda/AHV Gateway (no bundle, no CVM sysstats)?

**Answer (proven 2026-12-27 on 10.35.138.217): NO — not today.** The 3 bugtool classes exposed on 7030 are:

| Class | Files | Has ping? | Content |
|-------|-------|-----------|---------|
| `networking` | 189 | No | OVSDB + ip/ethtool/lldpctl/ovs-* |
| `metrics` | 12 | No | `files/var/log/sa/sa*` (AHV SAR + pcp, 594 MB, 10 s) — `sar -n DEV` gives %ifutil but no LOST_PKT |
| `network-stats` | 56 | No | `policy_hitlog/hitCount*.log` + conntrack — no ping |

Checked by streaming all 3 tars on 10.35.140.65 — **0 ping members**. `sar_analyzer/parser.py` confirms SA is DEV/EDEV only; Garuda `templates/roadmap.html` lists **Ping Matrix as Planned** (not shipped). CVM `ping_all.INFO` (LOST_PKT) lives on CVM `/home/nutanix/data/logs/sysstats/` and is ingested to ClickHouse `nu_metrics_sysstats.ping_all_*` via bundle/CH — excluded by your “AHV Gateway only” rule.

**What this script does instead (still AHV Gateway only):**

```bash
# Prove the gap (offline, no network — reads dump index only)
python3 scripts/ahv_ping_matrix.py --check-availability --dump-dir /home/nutanix/pc_dump_mini
# → {"ping_available_via_ahv_gateway": false, "reason": "no ping in metrics/networking/network-stats"}

# Live star from PC → all AHVs (no AHV SSH, uses PC's fping/ping)
python3 scripts/ahv_ping_matrix.py --live-star --dump-dir /home/nutanix/pc_dump_mini --count 3 --json | jq .matrix
python3 scripts/ahv_ping_matrix.py --live-star --targets 10.35.140.65,10.35.140.66,10.35.140.68 --csv

# Future: when AHV adds a ping-matrix bugtool class, ingest it (no code change)
python3 scripts/ahv_ping_matrix.py --from-dump --dump-dir /home/nutanix/pc_dump_mini --json
```

**Why a PC star is not an AHV mesh:** `fping` must run *on* the AHV to measure AHV↔AHV loss/latency. PC→AHV measures a different path (PC sits on vlan 205 via br0; AHVs peer on the underlay). For a true NxN you need AHV-side execution. The cheapest way that respects your transport is:

1. On each AHV: cron `fping -c 3 -q $(ncli host list | awk '/Hypervisor IP/ {print $3}') → /tmp/ping_matrix.json`
2. Expose `/tmp/ping_matrix.json` via a new bugtool class `ping-matrix` (one-line change in `ahv-gateway` allowlist)
3. PC dump then contains `ahv_gateway/<ip>/files/tmp/ping_matrix.json` — this script's `--from-dump` already handles it, and Garuda can heatmap it.

Output is Garuda-ready: `[{src, dst, loss_pct, avg_ms, min_ms, max_ms, reachable}]`.

Real output on Caesars11 (2026-12-27):
```
PC star ping from 10.35.138.216 → 3 AHVs (count=2 timeout=1000ms)
DST               LOSS   AVG ms      MIN      MAX   OK
10.35.140.65         0%     0.48     0.12     0.83 true
10.35.140.66         0%     0.55     0.15     0.96 true
10.35.140.68         0%     0.58     0.13     1.02 true
```
All 3 AHVs reachable from PC at <1 ms — underlay healthy at this layer (SAR %ifutil on eth2/eth3 was <2% at the same window).

## 6. Extending to a full AHV↔AHV mesh (spec for AHV team)

To get `show link saturation` ↔ `show ping loss` correlation via the same AHV Gateway transport, add:

```bash
# On AHV host-agent (once) — new bugtool class "ping-matrix":
cat > /etc/nutanix/ahv-gateway/bugtool.d/ping-matrix.json <<'JSON'
{"name": "ping-matrix", "description": "AHV↔AHV ping mesh (fping)", "collect": "cat /tmp/ping_matrix.json"}
JSON
# Cron on each AHV (or host-agent timer):
*/2 * * * * root fping -c 3 -q $(ncli host list | awk '/Hypervisor IP/{print $3}') 2>&1 | python3 -c "import sys,json,re; ... ; print(json.dumps(...))" > /tmp/ping_matrix.json
```

Then `flow_pc_dump --output_dir` will contain `ahv_gateway/<ip>/files/tmp/ping_matrix.json` and this script plus `ovnql/sar/dump.py` will correlate it with SA %ifutil (threshold 80/90) for `ovnql show link saturation --anomalies-only` + `show ping loss` parity.
