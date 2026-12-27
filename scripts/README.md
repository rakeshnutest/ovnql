# AHV host health scripts — drops, active interfaces, bridges, LACP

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

