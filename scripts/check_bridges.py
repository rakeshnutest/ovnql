#!/usr/bin/env python3
"""
check_bridges.py — active interfaces + vs0/vs1 bridge details + how many bridges.

Answers:
  - How many OVS bridges exist on each AHV? (br0, br1, brAtlas, br.microseg...)
  - Which are vs0 vs vs1?  (vs0 → br0/uplinks, vs1 → br1/uplinks; from ovs-vsctl show)
  - Which physical NICs are active / bond members? (ovs-appctl bond/show + ethtool link)
  - How many tap ports per bridge?  (VM taps → brAtlas, infra → br0 etc.)
  - Optional cross-check vs OVN: OVN Logical_Switch → bridge mapping + PC IDF virtual_switch.

Sources:
  - AHV dump: commands/ovs-vsctl_show.stdout, ovs-appctl_bond_show.stdout,
              ovs-appctl_lacp_show.stdout, ip_addr_show.stdout, files/etc/openvswitch/conf.db
  - Live AHV: ovs-vsctl show, ovs-appctl bond/show, ip link
  - OVN (optional): --with-ovn uses live OVSDB or dump to list OVN switches.

Usage:
  # offline from dump (recommended: no SSH needed, works from PC)
  python3 scripts/check_bridges.py --ahv-dump /home/nutanix/pc_dump_mini
  python3 scripts/check_bridges.py --ahv-dump /home/nutanix/pc_dump_mini --host 10.35.140.65 --verbose
  python3 scripts/check_bridges.py --ahv-dump /home/nutanix/pc_dump_mini --json | jq '.[].bridges'

  # live on AHV host
  sudo python3 scripts/check_bridges.py --live --verbose

  # plus OVN cross-check (needs OVN DB reachable or dump)
  python3 scripts/check_bridges.py --ahv-dump /home/nutanix/pc_dump_mini --with-ovn --demo
"""
from __future__ import annotations
import argparse
import json
import pathlib
import re
import subprocess
import sys

# ---------- ovs-vsctl show parser ----------

def parse_ovs_vsctl_show(text: str) -> dict:
    """
    Returns {bridges: {br_name: {ports: {port: {ifaces: [iface], opts: {}, tag: ...}}, ifaces: [...]}}, all_ports: [...]}
    """
    bridges: dict[str, dict] = {}
    cur_br = None
    cur_port = None
    cur_iface = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"Bridge\s+\"?(\S+)\"?", line)
        if m:
            cur_br = m.group(1).strip('"')
            bridges[cur_br] = {"name": cur_br, "ports": {}, "ifaces": []}
            cur_port = cur_iface = None
            continue
        m = re.match(r'Port\s+"?([^"]+)"?', line)
        if m and cur_br:
            cur_port = m.group(1).strip('"')
            bridges[cur_br]["ports"][cur_port] = {"name": cur_port, "ifaces": [], "opts": {}, "tag": None}
            cur_iface = None
            continue
        m = re.match(r"tag:\s*(\d+)", line)
        if m and cur_br and cur_port:
            bridges[cur_br]["ports"][cur_port]["tag"] = m.group(1)
            continue
        m = re.match(r'Interface\s+"?([^"]+)"?', line)
        if m and cur_br and cur_port:
            cur_iface = m.group(1).strip('"')
            bridges[cur_br]["ports"][cur_port]["ifaces"].append(cur_iface)
            bridges[cur_br]["ifaces"].append(cur_iface)
            continue
        # options: {key="val", ...}
        if "options:" in line and cur_br and cur_port:
            # crude: extract key="val"
            for km in re.finditer(r'(\w+)="([^"]*)"', line):
                bridges[cur_br]["ports"][cur_port]["opts"][km.group(1)] = km.group(2)
            for km in re.finditer(r"(\w+)=([^\s,}]+)", line):
                if km.group(1) not in bridges[cur_br]["ports"][cur_port]["opts"]:
                    bridges[cur_br]["ports"][cur_port]["opts"][km.group(1)] = km.group(2).strip('"')
    return {"bridges": bridges, "bridge_list": sorted(bridges.keys()), "count": len(bridges)}

def parse_bond_show(text: str) -> dict:
    """Parse `ovs-appctl bond/show` into {bond: {members, active, lacp, ...}}."""
    out = {}
    cur = None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"bond\s+(\S+):", line)
        if m:
            cur = m.group(1)
            out[cur] = {"raw": [], "members": []}
        if cur:
            out[cur]["raw"].append(line)
            # heuristic: lines with "slave ethX: ..." or "member"
            for mm in re.finditer(r"(eth\d+|ens\w+|enp\w+)", line):
                if mm.group(1) not in out[cur]["members"]:
                    out[cur]["members"].append(mm.group(1))
    return out

def parse_ip_addr_show(text: str) -> list[dict]:
    """Extract active interfaces (UP + has IP) from `ip addr show`."""
    out = []
    for m in re.finditer(r"^\d+:\s+(\S+):\s+<([^>]+)>(.*?)(?=^\d+:|\Z)", text, re.M | re.S):
        name = m.group(1).rstrip(":").split("@")[0]
        flags = m.group(2)
        block = m.group(3)
        ips = re.findall(r"inet6?\s+(\S+)", block)
        out.append({"iface": name, "flags": flags, "ips": ips, "up": "UP" in flags and "LOWER_UP" in flags})
    return out

def classify_bridges(bridges: dict) -> dict:
    """Heuristic: vs0 → br0 (or br0-up bond), vs1 → br1, brAtlas/NF/microseg are Flow."""
    roles = {}
    for br in bridges:
        if br == "br0":
            roles[br] = "vs0 (primary virtual switch — physical uplinks via br0-up, patches to brAtlas)"
        elif br == "br1":
            roles[br] = "vs1 (second virtual switch, if created)"
        elif br.startswith("br0"):
            roles[br] = "vs0 infra (br0.local, br0-up bond, br0-arp/dhcp vxlan)"
        elif br in ("brAtlas", "br.dmx", "br.mx", "br.nf", "br.microseg", "brSpan"):
            roles[br] = "Flow/overlay (Geneve/ACL chain, not vs0/vs1)"
        elif br.startswith("br"):
            roles[br] = "other OVS bridge"
        elif br == "virbr0":
            roles[br] = "libvirt NAT (CVM virbr0, not OVS vs0/vs1)"
        else:
            roles[br] = "unknown"
    return roles

def check_host_dir(host_dir: pathlib.Path) -> dict:
    ip = host_dir.name
    result = {"host_ip": ip, "path": str(host_dir), "bridges": {}, "bridge_list": [], "count": 0, "active_ifaces": [], "bond": {}, "roles": {}}

    p = host_dir / "commands" / "ovs-vsctl_show.stdout"
    if p.is_file():
        parsed = parse_ovs_vsctl_show(p.read_text(errors="replace"))
        result.update(parsed)
        result["roles"] = classify_bridges(parsed["bridges"])
        # per-bridge tap counts
        for br, info in parsed["bridges"].items():
            taps = [iface for iface in info["ifaces"] if iface.startswith("tap")]
            vnets = [iface for iface in info["ifaces"] if iface.startswith("vnet")]
            result["bridges"][br]["tap_count"] = len(taps)
            result["bridges"][br]["vnet_count"] = len(vnets)

    p = host_dir / "commands" / "ovs-appctl_bond_show.stdout"
    if p.is_file():
        result["bond"] = parse_bond_show(p.read_text(errors="replace"))

    p = host_dir / "commands" / "ip_addr_show.stdout"
    if p.is_file():
        result["active_ifaces"] = parse_ip_addr_show(p.read_text(errors="replace"))

    # also parse conf.db for exact iface-id mapping (complements show)
    # (already covered by host_ovs_dump.py, but we just note count)
    conf = host_dir / "files" / "etc" / "openvswitch" / "conf.db"
    if conf.is_file():
        try:
            txt = conf.read_text(errors="replace")
            cnt = len(re.findall(r'"iface-id"', txt))
            result["conf_db_iface_ids"] = cnt
        except Exception:
            pass

    return result

def live_collect() -> dict:
    result = {"host_ip": "live", "bridges": {}, "bridge_list": [], "count": 0}
    for cmd, parser in [
        (["ovs-vsctl", "show"], parse_ovs_vsctl_show),
        (["ovs-appctl", "bond/show"], parse_bond_show),
    ]:
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=5)
            result.update(parser(out))
        except Exception as e:
            result[parser.__name__] = {"error": str(e)}
    try:
        out = subprocess.check_output(["ip", "addr", "show"], text=True, timeout=5)
        result["active_ifaces"] = parse_ip_addr_show(out)
    except Exception:
        pass
    return result

def render(results: list[dict], verbose=False, with_ovn=None):
    for host in results:
        print(f"\n{'='*72}")
        print(f"Host: {host['host_ip']}  ({host.get('path','live')})")
        print(f"Bridges: {host['count']} total → {', '.join(host['bridge_list']) or '(none found)'}")
        if host.get("conf_db_iface_ids") is not None:
            print(f"conf.db iface-id entries: {host['conf_db_iface_ids']} (VM taps)")
        print()

        # table
        print(f"  {'BRIDGE':<16} {'ROLE':<58} {'PORTS':>5} {'TAPs':>5} {'VNets':>5}")
        print(f"  {'-'*16} {'-'*58} {'-'*5} {'-'*5} {'-'*5}")
        for br in host["bridge_list"]:
            info = host["bridges"][br]
            role = host.get("roles", {}).get(br, "")
            print(f"  {br:<16} {role:<58} {len(info['ports']):>5} {info.get('tap_count',0):>5} {info.get('vnet_count',0):>5}")
            if verbose:
                for p, pinf in info["ports"].items():
                    ifaces = ", ".join(pinf["ifaces"]) or "-"
                    tag = f" tag={pinf['tag']}" if pinf.get("tag") else ""
                    opts = f" opts={pinf['opts']}" if pinf.get("opts") else ""
                    print(f"    port {p:<28} → {ifaces}{tag}{opts}")

        # bond / active NICs
        if host.get("bond"):
            print("\n  Bonds (ovs-appctl bond/show):")
            for bond, info in host["bond"].items():
                members = ", ".join(info["members"]) if info["members"] else "(none parsed)"
                print(f"    {bond}: members={members}")
                if verbose:
                    for l in info["raw"]:
                        print(f"      {l}")
        else:
            print("\n  Bonds: (no ovs-appctl bond/show in dump — bond may be active-backup or not present)")

        # active interfaces
        if host.get("active_ifaces"):
            actives = [x for x in host["active_ifaces"] if x["up"]]
            print(f"\n  Active interfaces (UP+LOWER_UP): {len(actives)} / {len(host['active_ifaces'])} total")
            for iface in host["active_ifaces"]:
                mark = "UP" if iface["up"] else "DOWN"
                ips = ", ".join(iface["ips"]) if iface["ips"] else "-"
                if verbose or iface["up"]:
                    print(f"    {iface['iface']:<16} {mark:<4} flags={iface['flags']:<40} ips={ips}")

        # vs0 / vs1 summary
        has_br0 = "br0" in host["bridge_list"]
        has_br1 = "br1" in host["bridge_list"]
        print("\n  vs0/vs1 summary:")
        print(f"    vs0 (br0): {'present' if has_br0 else 'absent'} — primary virtual switch (always has br0 + br0-up bond)")
        print(f"    vs1 (br1): {'present' if has_br1 else 'absent'} — second virtual switch (only if admin created br1)")
        if not has_br1:
            print("    → This cluster is single-vSwitch (common). vs1 would add br1 + br1-up if needed.")
        # total counts
        total_taps = sum(host["bridges"][br].get("tap_count", 0) for br in host["bridge_list"])
        print(f"    Total VM-facing tap ports across all bridges: {total_taps}")

    if with_ovn:
        print(f"\n{'='*72}")
        print("OVN cross-check (Logical_Switch → bridge mapping):")
        for row in with_ovn[:20]:
            print(f"  switch={row.get('switch'):<32} vpc={row.get('vpc','-'):<20} ports={row.get('ports',0)}")
        if len(with_ovn) > 20:
            print(f"  ... and {len(with_ovn)-20} more")

def try_ovn_switches(demo=False, nb_dump=None, sb_dump=None) -> list[dict] | None:
    try:
        from ovnql.engine import Engine
        from ovnql.ovsdb import Remote, Snapshot
        import pathlib as _pl
        if demo:
            from ovnql.cli import DEMO as demo_path
            # load demo snapshot
            from ovnql.ovsdb import load_snapshot
            snap = load_snapshot(str(demo_path))
            eng = Engine(snap, snap, mode="both")
        elif nb_dump or sb_dump:
            from ovnql.ovsdb import Remote as _R
            # dumps not implemented here; skip
            return None
        else:
            # try live autodiscover
            from ovnql.autodiscover import autodiscover
            nb, sb, tls, plat = autodiscover()
            eng = Engine(Remote(nb, "OVN_Northbound", 30, tls), Remote(sb, "OVN_Southbound", 30, tls))
        # query OVN views
        data = eng.fetch([("ovn_nb", "Logical_Switch")])
        rows = []
        for ls in data.get(("ovn_nb", "Logical_Switch"), []):
            name = ls.get("name") or ls.get("_uuid", "")[:8]
            rows.append({"switch": name, "ports": len(ls.get("ports") or []), "vpc": (ls.get("external_ids") or {}).get("neutron:network_name","-")})
        return sorted(rows, key=lambda x: x["switch"])
    except Exception as e:
        return [{"error": str(e)}]

def main():
    ap = argparse.ArgumentParser(description="Check active interfaces + vs0/vs1 bridges (how many created)")
    ap.add_argument("--ahv-dump", metavar="DIR", help="AHV Gateway dump dir (e.g. /home/nutanix/pc_dump_mini)")
    ap.add_argument("--host", metavar="IP", help="filter to one host IP")
    ap.add_argument("--live", action="store_true", help="collect live on this AHV host (needs ovs-vsctl)")
    ap.add_argument("--json", action="store_true", help="output JSON")
    ap.add_argument("--verbose", action="store_true", help="show ports/ifaces per bridge")
    ap.add_argument("--with-ovn", action="store_true", help="also list OVN Logical_Switches")
    ap.add_argument("--demo", action="store_true", help="with --with-ovn, use bundled demo DB")
    args = ap.parse_args()

    if args.live:
        results = [live_collect()]
    elif args.ahv_dump:
        base = pathlib.Path(args.ahv_dump)
        gw = base / "ahv_gateway" if (base / "ahv_gateway").is_dir() else base
        if not gw.is_dir():
            print(f"error: not a dump dir: {base}", file=sys.stderr)
            sys.exit(2)
        dirs = [d for d in gw.iterdir() if d.is_dir()]
        if args.host:
            dirs = [d for d in dirs if args.host in d.name]
        results = [check_host_dir(d) for d in sorted(dirs)]
        if not results:
            print(f"error: no hosts in {gw}", file=sys.stderr)
            sys.exit(2)
    else:
        ap.print_help()
        print("\nexamples:\n  python3 scripts/check_bridges.py --ahv-dump /home/nutanix/pc_dump_mini --verbose\n  sudo python3 scripts/check_bridges.py --live --verbose", file=sys.stderr)
        sys.exit(2)

    ovn_rows = None
    if args.with_ovn:
        ovn_rows = try_ovn_switches(demo=args.demo)

    if args.json:
        out = {"hosts": results, "ovn_switches": ovn_rows}
        json.dump(out, sys.stdout, indent=2)
        print()
    else:
        render(results, verbose=args.verbose, with_ovn=ovn_rows)

if __name__ == "__main__":
    main()
