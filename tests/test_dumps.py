"""Offline smoke tests against committed NB/SB dumps (117 and 163).

117: Nutanix PC 10.19.244.117 – small lab-like (34 switches, 33 routers).
163: Nutanix PC 10.125.20.162/163 – large prod with BGP/VPN/stretch (965 switches, 127 routers, 58k flows).

These tests must pass without any live PC or lab – they exercise the same
`ovnql --nb-dump/--sb-dump --json show` paths that `test_live.py` uses against
a live OVN, but via dump-backed Engine.  Run: pytest -q tests/test_dumps.py
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from ovnql.dump import load_dump
from ovnql.engine import Engine
from ovnql.ovsdb import Snapshot

FIX = Path(__file__).parent / "fixtures"

DUMPS = {
    "117": (FIX / "nb-117.dump.gz", FIX / "sb-117.dump.gz"),
    "163": (FIX / "nb-163.dump.gz", FIX / "sb-163.dump.gz"),
}

# Backwards-compat small lab dumps (extras/lab)
if (FIX / "nb.dump").exists():
    DUMPS["lab"] = (FIX / "nb.dump", FIX / "sb.dump")


def engine_for(site: str) -> Engine:
    nb_path, sb_path = DUMPS[site]
    if not nb_path.exists() or not sb_path.exists():
        pytest.skip(f"fixture dumps for {site} not present: {nb_path}, {sb_path}")
    nb = load_dump(str(nb_path), "ovn_nb")
    sb = load_dump(str(sb_path), "ovn_sb")
    # Snapshot shape is {"schema":.., "rows":..}; Engine expects Remote|Snapshot
    return Engine(Snapshot(nb.dump), Snapshot(sb.dump), "both")


def ql_dump(site: str, *words):
    nb_path, sb_path = DUMPS[site]
    p = subprocess.run(
        [sys.executable, "-m", "ovnql", "--nb-dump", str(nb_path), "--sb-dump", str(sb_path), "--json", *words],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, f"ovnql {words} on {site} failed: {p.stderr[:500]}"
    return json.loads(p.stdout)


@pytest.mark.parametrize("site", ["117", "163"])
def test_dumps_load(site):
    nb_path, sb_path = DUMPS[site]
    assert nb_path.exists(), f"missing {nb_path}"
    assert sb_path.exists(), f"missing {sb_path}"
    nb = load_dump(str(nb_path), "ovn_nb")
    sb = load_dump(str(sb_path), "ovn_sb")
    assert "Logical_Switch" in nb.dump["rows"]
    assert "Port_Binding" in sb.dump["rows"]


@pytest.mark.parametrize("site", ["117", "163"])
def test_show_vpc_via_dump(site):
    rows = ql_dump(site, "show", "vpc")
    assert rows, f"no VPCs on {site}"
    # 117 has 33, 163 has 127
    assert len(rows) >= 10


@pytest.mark.parametrize("site", ["117", "163"])
def test_show_switches_via_dump(site):
    rows = ql_dump(site, "show", "sw")
    assert rows


@pytest.mark.parametrize("site", ["117", "163"])
def test_show_ports_via_dump(site):
    rows = ql_dump(site, "show", "ports")
    assert rows
    assert any("port" in r for r in rows)


def test_163_has_stretched_and_117_does_not_dominate():
    # 163 is the BGP/VPN/stretch site
    nb163 = load_dump(str(FIX / "nb-163.dump.gz"), "ovn_nb")
    assert len(nb163.dump["rows"].get("Logical_Switch", [])) > 900
    assert len(nb163.dump["rows"].get("Logical_Switch_Port", [])) > 1000
    nb117 = load_dump(str(FIX / "nb-117.dump.gz"), "ovn_nb")
    assert len(nb117.dump["rows"].get("Logical_Switch", [])) < 100


def test_163_show_chassis_via_dump():
    rows = ql_dump("163", "show", "chassis")
    assert len(rows) >= 1


def test_117_show_sfc_via_dump():
    # 117 has SFC chains in its NB; 163 may have none – just check it doesn't crash
    rows = ql_dump("117", "show", "sfc", "groups")
    # allow empty on sites without SFC, but must be a list
    assert isinstance(rows, list)


def test_engine_query_ports_directly(site="117"):
    e = engine_for("117")
    # fetch via Engine path (used by handlers)
    data = e.fetch({("ovn_nb", "Logical_Switch"), ("ovn_nb", "Logical_Switch_Port")})
    assert ("ovn_nb", "Logical_Switch") in data
    assert len(data[("ovn_nb", "Logical_Switch")]) >= 1


def test_bgp_vpn_stretched_do_not_crash_on_163():
    for cmd in [["show", "bgp"], ["show", "vpn"], ["show", "stretched"], ["show", "routes"], ["show", "acl"]]:
        rows = ql_dump("163", *cmd)
        assert isinstance(rows, list)
