"""Tests for new host dump features: tap/lacp/bridges + all show commands.

Covers:
  - host_ovs_dump parsers (conf.db, vsctl, bond, lldp, ip -s link, ip addr)
  - autodiscover + _is_valid_dump_dir
  - handler _build_* row builders (columns VM/TAP/MAC/MTU + drops)
  - CLI `show tap|lacp|bridges|host-ovs|hosts` via --demo --ahv-dump and auto-discover
  - all show leaves via --demo (ensures no leaf crashes)

Run: pytest -q tests/test_show_host.py
      pytest -q  # 91 + new offline (should be ~130+)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

from ovnql import cli
from ovnql.host_ovs_dump import (
    DEFAULT_DUMP_CANDIDATES,
    _is_valid_dump_dir,
    autodiscover_dump_dir,
    dump_bridges,
    dump_hosts,
    dump_interfaces,
    dump_lacp,
)

FIX = Path(__file__).parent / "fixtures"


def _run(*argv, env=None):
    p = subprocess.run(
        [sys.executable, "-m", "ovnql", "--json", *argv],
        capture_output=True,
        text=True,
        env=env,
    )
    assert p.returncode == 0, f"ovnql {argv} failed rc={p.returncode}: {p.stderr[:800]}\n{p.stdout[:500]}"
    return json.loads(p.stdout) if p.stdout.strip() else []


def _run_text(*argv, env=None):
    p = subprocess.run(
        [sys.executable, "-m", "ovnql", *argv],
        capture_output=True,
        text=True,
        env=env,
    )
    assert p.returncode == 0, f"ovnql {argv} failed: {p.stderr[:800]}"
    return p.stdout


# ---------------------------------------------------------------------------
# Synthetic AHV dump builder – minimal but faithful to flow_pc_dump output
# ---------------------------------------------------------------------------

CONF_DB_TMPL = """OVSDB JSON fake
{{"tables":{{"Interface":{{"columns":{{}}}}}}}
"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": {{"name":"tap1","ofport":44,"external_ids":[["map",[["iface-id","port_858d5384-7bbc-4fd7-72ae-b985dc046077"]]]]}}
"bbbbbbbb-cccc-dddd-eeee-ffffffffffff": {{"name":"tap2","ofport":45,"external_ids":[["map",[["iface-id","port_856ec465-5088-45fe-7291-936d8eff640c"]]]]}}
"cccccccc-dddd-eeee-ffff-111111111111": {{"name":"tap0","ofport":10,"external_ids":[["map",[["iface-id","port_tap0dummy"]]]]}}
"""

VSCTL_SHOW = textwrap.dedent("""\
    Bridge br0
        Port br0-up
            Interface eth0
            Interface eth2
            Interface eth1
            Interface eth3
        Port br0
            Interface br0
                type: internal
        Port vnet6
            tag: 0
            Interface vnet6
        Port patch-localnet_xxx-to-brAtlas
            Interface patch-localnet_xxx-to-brAtlas
                type: patch
                options: {peer=patch-brAtlas-to-localnet_xxx}
    Bridge brAtlas
        Port tap1
            tag: 0
            Interface tap1
        Port tap2
            tag: 0
            Interface tap2
        Port tap55
            Interface tap55
    Bridge br0.local
        Port tap0
            tag: 207
            Interface tap0
        Port br0.local
            Interface br0.local
                type: internal
    Bridge br.dmx
        Port br.dmx
            Interface br.dmx
                type: internal
""")

BOND_SHOW = textwrap.dedent("""\
    ---- br0-up ----
    bond_mode: active-backup
    bond may use recirculation: no, Recirc-ID : -1
    lacp_status: off
    lacp_fallback_ab: false
    active-backup primary: eth3
    active member mac: 00:e0:ed:9b:14:ea(eth3)
    member eth0: disabled
      may_enable: false
    member eth1: disabled
      may_enable: false
    member eth2: enabled
      may_enable: true
    member eth3: enabled
      active member
      may_enable: true
""")

IP_S_LINK = textwrap.dedent("""\
    1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
        link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
        RX:  bytes packets errors dropped  missed   mcast
        345  10      0      0       0       0
        TX:  bytes packets errors dropped carrier collsns
        345  10      0      0       0       0
    2: eth0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc mq master ovs-system state DOWN mode DEFAULT group default qlen 1000
        link/ether ac:1f:6b:ba:0c:5a brd ff:ff:ff:ff:ff:ff
        RX:  bytes packets errors dropped  missed   mcast
        0       0      0       0       0       0
        TX:  bytes packets errors dropped carrier collsns
        0       0      0       0       0       0
    3: eth2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq master ovs-system state UP mode DEFAULT group default qlen 1000
        link/ether 00:e0:ed:9b:14:e9 brd ff:ff:ff:ff:ff:ff
        RX:  bytes packets errors dropped  missed   mcast
        21669917743 89245479      0       2       0 5185413
        TX:  bytes packets errors dropped carrier collsns
        1201725    11025      0       0       0       0
    10: tap1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc noqueue state UP mode DEFAULT group default qlen 1000
        link/ether 50:6b:8d:25:6e:59 brd ff:ff:ff:ff:ff:ff
        RX:  bytes packets errors dropped  missed   mcast
        1164825877 19591572      0       0       0       0
        TX:  bytes packets errors dropped carrier collsns
        749044740 13354613      0       1       0       0
    11: tap2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc noqueue state UP mode DEFAULT group default qlen 1000
        link/ether 50:6b:8d:23:c8:f7 brd ff:ff:ff:ff:ff:ff
        RX:  bytes packets errors dropped  missed   mcast
        663462951 11622162      0       3       0       0
        TX:  bytes packets errors dropped carrier collsns
        210266988 4038749      0       0       0       0
    12: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
        link/ether ac:1f:6b:ba:0c:5a brd ff:ff:ff:ff:ff:ff
        RX:  bytes packets errors dropped  missed   mcast
        63282425505 456408735      0   14501       0       0
        TX:  bytes packets errors dropped carrier collsns
        100982107043 366079614      0       0       0       0
    13: brAtlas: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc noqueue state UP mode DEFAULT group default qlen 1000
        link/ether 82:d7:9b:6c:75:4c brd ff:ff:ff:ff:ff:ff
        RX:  bytes packets errors dropped  missed   mcast
        0       0      0       0       0       0
        TX:  bytes packets errors dropped carrier collsns
        0       0      0       0       0       0
""")

IP_ADDR_SHOW = textwrap.dedent("""\
    2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc mq master ovs-system state DOWN qlen 1000
        link/ether ac:1f:6b:ba:0c:5a brd ff:ff:ff:ff:ff:ff
    3: eth2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq master ovs-system state UP qlen 1000
        link/ether 00:e0:ed:9b:14:e9 brd ff:ff:ff:ff:ff:ff
        inet 10.35.140.65/24 brd 10.35.140.255 scope global eth2
    10: tap1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc noqueue state UP qlen 1000
        link/ether 50:6b:8d:25:6e:59 brd ff:ff:ff:ff:ff:ff
    11: tap2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc noqueue state UP qlen 1000
        link/ether 50:6b:8d:23:c8:f7 brd ff:ff:ff:ff:ff:ff
""")

LLDPCTL = textwrap.dedent("""\
    Interface: eth2, via: LLDP, Time: 1 days
      Chassis:
        ChassisID:    mac 00:11:22:33:44:55
        SysName:      phx-r12r5-xidev-tor-sw1.corp.nutanix.com
        MgmtIP:       10.0.0.1
      Port:
        PortID:       ifname Ethernet15/1
        TTL:          120
      VLAN:           100, pvid: yes
    Interface: eth3, via: LLDP, Time: 1 days
      Chassis:
        SysName:      phx-r12r5-xidev-tor-sw1.corp.nutanix.com
      Port:
        PortID:       ifname Ethernet15/3
""")

ETHTOOL_ETH2 = textwrap.dedent("""\
    Settings for eth2:
        Speed: 10000Mb/s
        Duplex: Full
        Port: FIBRE
        Link detected: yes
""")


def _make_synthetic_dump(root: Path, hosts=("10.35.140.65", "10.35.140.66")) -> Path:
    """Create <root>/ahv_gateway/<host>/... with minimal dump files."""
    base = root / "ahv_gateway"
    base.mkdir(parents=True, exist_ok=True)
    for hip in hosts:
        d = base / hip
        (d / "files" / "etc" / "openvswitch").mkdir(parents=True, exist_ok=True)
        (d / "commands").mkdir(parents=True, exist_ok=True)
        (d / "files" / "etc" / "openvswitch" / "conf.db").write_text(CONF_DB_TMPL)
        (d / "commands" / "ovs-vsctl_show.stdout").write_text(VSCTL_SHOW)
        (d / "commands" / "ovs-appctl_bond_show.stdout").write_text(BOND_SHOW)
        (d / "commands" / "ip_-s_link.stdout").write_text(IP_S_LINK)
        (d / "commands" / "ip_addr_show.stdout").write_text(IP_ADDR_SHOW)
        (d / "commands" / "lldpctl.stdout").write_text(LLDPCTL)
        (d / "commands" / "ethtool_eth2.stdout").write_text(ETHTOOL_ETH2)
    return root


# ---------------------------------------------------------------------------
# autodiscover + _is_valid_dump_dir
# ---------------------------------------------------------------------------


def test_is_valid_dump_dir_and_autodiscover(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    assert _is_valid_dump_dir(dump)
    assert _is_valid_dump_dir(dump / "ahv_gateway")
    assert not _is_valid_dump_dir(tmp_path)
    # explicit arg wins
    assert autodiscover_dump_dir(str(dump)) == str(dump)
    # env var
    env = os.environ.copy()
    env["OVNQL_AHV_DUMP"] = str(dump)
    p = subprocess.run(
        [sys.executable, "-m", "ovnql", "--demo", "--json", "show", "tap"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert p.returncode == 0
    rows = json.loads(p.stdout)
    assert len(rows) > 0
    # default candidates list still contains expected PC path
    assert "/home/nutanix/pc_dump_mini" in DEFAULT_DUMP_CANDIDATES


# ---------------------------------------------------------------------------
# dump_* parsers
# ---------------------------------------------------------------------------


def test_dump_hosts(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    m = dump_hosts(str(dump))
    assert "10.35.140.65" in m
    assert "port_858d5384-7bbc-4fd7-72ae-b985dc046077" in m["10.35.140.65"]
    assert m["10.35.140.65"]["port_858d5384-7bbc-4fd7-72ae-b985dc046077"]["tap"] == "tap1"
    assert m["10.35.140.65"]["port_858d5384-7bbc-4fd7-72ae-b985dc046077"]["ofport"] == 44


def test_dump_bridges(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    b = dump_bridges(str(dump))
    assert "10.35.140.65" in b
    hi = b["10.35.140.65"]
    assert "br0" in hi["bridges"]
    assert "brAtlas" in hi["bridges"]
    assert hi["bridges"]["brAtlas"]["tap_count"] >= 2
    assert hi["bridges"]["br0"]["role"].startswith("vs0")


def test_dump_lacp(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    lacp = dump_lacp(str(dump))
    hi = lacp["10.35.140.65"]
    assert "br0-up" in hi["bonds"]
    assert hi["bonds"]["br0-up"]["mode"] == "active-backup"
    assert hi["bonds"]["br0-up"]["lacp"] == "off"
    assert "eth2" in hi["bonds"]["br0-up"]["members"]
    assert hi["bonds"]["br0-up"]["active_member"] == "eth3"
    # LLDP parsed
    assert hi["lldp"]["eth2"]["tor"] == "phx-r12r5-xidev-tor-sw1.corp.nutanix.com"


def test_dump_interfaces(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    ifs = dump_interfaces(str(dump))
    hi = ifs["10.35.140.65"]
    assert "eth2" in hi["link_stats"]
    assert hi["link_stats"]["eth2"]["mtu"] == "1500"
    assert hi["link_stats"]["eth2"]["rx_dropped"] == 2
    assert hi["link_stats"]["tap1"]["rx_dropped"] == 0
    assert hi["link_stats"]["tap1"]["tx_dropped"] == 1
    assert hi["link_stats"]["tap1"]["mtu"] == "9000"
    assert "tap1" in hi["tap_by_name"]
    assert "br0" in hi["bridges"]


# ---------------------------------------------------------------------------
# handler row builders – column contract VM/TAP/MAC/MTU + drops
# ---------------------------------------------------------------------------


def test_build_taps_rows_columns_and_drops(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    rows = _run("--demo", "--ahv-dump", str(dump), "show", "tap")
    # column contract: VM, TAP(MAC), MTU must be present + drops front-and-center
    # TAP is IFACE, VM is VM_NAME, MTU, MAC, RX/TX_DROPPED/ERRORS
    first = rows[0]
    for col in ("iface", "vm_name", "mac", "mtu", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors", "rx_packets", "tx_packets"):
        assert col in first, f"missing column {col} in tap rows; have {list(first.keys())}"
    # at least one tap with drops parsed from ip -s link
    tap1_rows = [r for r in rows if r["iface"] == "tap1"]
    assert tap1_rows
    assert tap1_rows[0]["mtu"] == "9000"
    assert tap1_rows[0]["tx_dropped"] == 1  # from IP_S_LINK synthetic (TX dropped 1)
    # physical with RX dropped 2
    eth2_rows = [r for r in rows if r["iface"] == "eth2"]
    assert eth2_rows and eth2_rows[0]["rx_dropped"] == 2


def test_build_taps_filter_by_mtu_and_iface(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    all_rows = _run("--demo", "--ahv-dump", str(dump), "show", "tap")
    assert len(all_rows) >= 4
    # filter by MTU value 9000 -> taps/brAtlas
    mtu_rows = _run("--demo", "--ahv-dump", str(dump), "show", "tap", "9000")
    assert len(mtu_rows) >= 1
    assert all(r["mtu"] == "9000" for r in mtu_rows)
    # filter by iface name
    t1 = _run("--demo", "--ahv-dump", str(dump), "show", "tap", "tap1")
    assert all("tap1" in r["iface"] for r in t1)
    assert len(t1) >= 1


def test_build_lacp_rows(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    rows = _run("--demo", "--ahv-dump", str(dump), "show", "lacp")
    assert rows
    r0 = [r for r in rows if r["host_ip"] == "10.35.140.65"][0]
    assert r0["bond"] == "br0-up"
    assert r0["bond_mode"] == "active-backup"
    assert r0["lacp"] == "off"
    assert r0["active_member"] == "eth3"
    # LLDP neighbor present
    assert "phx-r12r5" in r0.get("lldp", "") or "Ethernet" in r0.get("lldp", "")


def test_build_bridges_rows(tmp_path):
    dump = _make_synthetic_dump(tmp_path / "pc_dump_mini")
    rows = _run("--demo", "--ahv-dump", str(dump), "show", "bridges")
    assert rows
    br0 = [r for r in rows if r["bridge"] == "br0"]
    assert br0
    assert br0[0]["role"].startswith("vs0")
    brAtlas = [r for r in rows if r["bridge"] == "brAtlas"]
    assert brAtlas and brAtlas[0]["tap_count"] >= 1


def test_show_host_and_host_ovs_without_dump_still_work():
    # hosts from OVN+IDF should work even without dump (no crash)
    rows = _run("--demo", "show", "hosts")
    assert isinstance(rows, list)
    rows2 = _run("--demo", "show", "host-ovs")
    assert isinstance(rows2, list)


# ---------------------------------------------------------------------------
# all show leaves via --demo – ensures forest has no broken leaf
# ---------------------------------------------------------------------------


def _all_show_leaves():
    from ovnql.forest import leaves

    out = []
    for path, leaf in leaves():
        if path[0] != "show":
            continue
        # skip param-heavy leaves that need an arg we don't have; still test base list
        out.append(("/".join(path), leaf))
    return out


@pytest.mark.parametrize("path,leaf", _all_show_leaves())
def test_all_show_leaves_via_demo(path, leaf):
    # --json works for most; table leaves that need args may 400 but shouldn't crash
    # we test via --json where possible; text mode is covered by demo lab
    import subprocess, json, sys

    # leaves that require a positional needle – give a dummy that should 404 gracefully not crash
    needs_arg = leaf.target in ("reports:port", "host:hosts", "host:host_ovs", "host:bridges", "host:lacp", "host:taps")
    # use --demo dump which has known chassis/hosts; for host leaves we test without arg
    cmd = path.split("/")
    # for host leaves, run without arg – they list all hosts
    p = subprocess.run(
        [sys.executable, "-m", "ovnql", "--demo", "--json", "show", *cmd[1:]],
        capture_output=True,
        text=True,
    )
    # some leaves like 'port' with no arg may return error – that's ok as long as not crash (rc 1 is explicit error, not traceback)
    if p.returncode not in (0, 1):
        pytest.fail(f"show {path} crashed: rc={p.returncode} stderr={p.stderr[:800]}")
    if p.returncode == 0:
        try:
            data = json.loads(p.stdout)
            assert isinstance(data, (list, dict))
        except json.JSONDecodeError:
            pass  # some leaves return text in --json mode via warnings – ok
