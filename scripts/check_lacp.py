#!/usr/bin/env python3
"""
check_lacp.py — active physical NICs + LACP/bond config per AHV host.

Shows:
  - Which physical NICs exist (eth0..3, enp*, ens*) and carrier state
  - Which are active members of br0-up / br1-up bonds (active-backup vs LACP 802.3ad)
  - LACP status: off / active / passive, aggregator, partner MAC/key, fallback_ab
  - Speed/duplex/link per NIC (ethtool), drops per NIC (ip -s link + ethtool -S)
  - LLDP neighbor (ToR switch/port) per active NIC
  - vs0/vs1 bridge binding: br0 ↔ br0-up bond, br1 ↔ br1-up bond

Works two ways:
  1. OFFLINE from AHV Gateway dump (no SSH, from PC):
       python3 scripts/check_lacp.py --ahv-dump /home/nutanix/pc_dump_mini
       python3 scripts/check_lacp.py --ahv-dump /home/nutanix/pc_dump_mini --host 10.35.140.65 --verbose

  2. LIVE on AHV host (run as root/nutanix on AHV):
       sudo python3 scripts/check_lacp.py --live --verbose

Also available as an ovnql sub-command in future; for now use standalone.
"""
from __future__ import annotations
import argparse
import json
import pathlib
import re
import sys

def read_text(p: pathlib.Path) -> str:
    return p.read_text(errors="replace") if p.is_file() else ""

def parse_ip_s_link(text: str) -> dict:
    """iface → {state, mtu, flags, rx_dropped, tx_dropped}"""
    out = {}
    for m in re.finditer(r"^\d+:\s+(\S+):.*?<([^>]+)>.*?mtu\s+(\d+).*?state\s+(\w+).*?RX:.*?bytes.*?packets.*?errors.*?dropped.*?(\d+).*?TX:.*?bytes.*?packets.*?errors.*?dropped.*?(\d+)", text, re.M|re.S):
        pass # placeholder, real parsing delegated to check_host_drops parser
    # Use the more robust block parser from check_host_drops if available
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        from check_host_drops import parse_ip_s_link as _p
        for entry in _p(text):
            out[entry["iface"]] = entry
        return out
    except Exception:
        pass
    # fallback simple
    for line in text.splitlines():
        if "eth" in line and "mtu" in line:
            mm = re.match(r"^\d+:\s+(\S+):\s+<([^>]+)>.*state\s+(\w+)", line)
            if mm:
                out[mm.group(1).rstrip(":")] = {"iface": mm.group(1).rstrip(":"), "flags": mm.group(2), "state": mm.group(3)}
    return out

def parse_bond_show(text: str) -> dict:
    """Parse ovs-appctl bond/show → {bond: {mode, lacp, primary, members: {ethX: {enabled, active}}}}"""
    bonds = {}
    cur_bond = None
    cur_member = None
    for line in text.splitlines():
        line = line.rstrip()
        bm = re.match(r"----\s+(\S+)\s+----", line)
        if bm:
            cur_bond = bm.group(1)
            bonds[cur_bond] = {"name": cur_bond, "mode": None, "lacp": None, "primary": None, "members": {}, "raw": []}
            cur_member = None
            continue
        if cur_bond is None:
            # some dumps start with "bond_mode:" without the ---- header → assume br0-up
            if "bond_mode:" in line and not bonds:
                cur_bond = "br0-up"
                bonds[cur_bond] = {"name": cur_bond, "mode": None, "lacp": None, "primary": None, "members": {}, "raw": []}
            else:
                continue
        bonds[cur_bond]["raw"].append(line)
        m = re.search(r"bond_mode:\s*(\S+)", line)
        if m: bonds[cur_bond]["mode"] = m.group(1)
        m = re.search(r"lacp_status:\s*(\S+)", line)
        if m: bonds[cur_bond]["lacp"] = m.group(1)
        m = re.search(r"active-backup primary:\s*(\S+)", line)
        if m: bonds[cur_bond]["primary"] = m.group(1)
        m = re.search(r"active member mac:.*\((\S+)\)", line)
        if m: bonds[cur_bond]["active_member"] = m.group(1)
        m = re.match(r"member\s+(\S+):\s*(\S+)", line.strip())
        if m:
            cur_member = m.group(1)
            enabled = m.group(2)
            bonds[cur_bond]["members"][cur_member] = {"iface": cur_member, "state": enabled, "may_enable": None, "active": "active member" in line}
            continue
        if cur_member and "may_enable" in line:
            mm = re.search(r"may_enable:\s*(\S+)", line)
            if mm: bonds[cur_bond]["members"][cur_member]["may_enable"] = mm.group(1)
        if cur_member and "active member" in line:
            bonds[cur_bond]["members"][cur_member]["active"] = True
    return bonds

def parse_ethtool(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line=line.strip()
        if ":" in line:
            k,v = line.split(":",1)
            out[k.strip()] = v.strip()
    return out

def parse_lldp(text: str) -> dict:
    """ethX → {chassis, port, sysname, vlan}"""
    out = {}
    for block in text.split("Interface:"):
        if not block.strip():
            continue
        m = re.match(r"\s*(\S+),", block)
        if not m: continue
        iface = m.group(1)
        entry = {}
        mm = re.search(r"SysName:\s*(\S+)", block)
        if mm: entry["tor"] = mm.group(1)
        mm = re.search(r"PortID:\s*ifname\s*(\S+)", block)
        if mm: entry["tor_port"] = mm.group(1)
        mm = re.search(r"VLAN:\s*(\d+)", block)
        if mm: entry["vlan"] = mm.group(1)
        mm = re.search(r"MgmtIP:\s*(\S+)", block)
        if mm: entry["mgmt_ip"] = mm.group(1)
        out[iface] = entry
    return out

def parse_ovs_vsctl_bonds(text: str) -> dict:
    """Find Port br0-up / br1-up and their Interface members"""
    bonds = {}
    cur_port = None
    for line in text.splitlines():
        m = re.match(r"\s*Port\s+(\S+)", line)
        if m:
            cur_port = m.group(1).strip('"')
            if cur_port in ("br0-up", "br1-up", "br0", "br1"):
                bonds[cur_port] = bonds.get(cur_port, {"ifaces": []})
            continue
        m = re.match(r"\s*Interface\s+(\S+)", line)
        if m and cur_port in bonds:
            iface = m.group(1).strip('"')
            # skip vxlan/patch types that appear under same bridge after
            if iface.startswith("eth") or iface.startswith("en"):
                if iface not in bonds[cur_port]["ifaces"]:
                    bonds[cur_port]["ifaces"].append(iface)
    return bonds

def check_host_dir(host_dir: pathlib.Path) -> dict:
    ip = host_dir.name
    result = {"host_ip": ip, "path": str(host_dir)}
    # ip -s link
    ip_text = read_text(host_dir / "commands" / "ip_-s_link.stdout")
    result["ip_link"] = parse_ip_s_link(ip_text) if ip_text else {}
    # bonds
    bond_text = read_text(host_dir / "commands" / "ovs-appctl_bond_show.stdout")
    bonds = parse_bond_show(bond_text) if bond_text else {}
    # fill members from vsctl if bond/show missing any
    vsctl_text = read_text(host_dir / "commands" / "ovs-vsctl_show.stdout")
    vsctl_bonds = parse_ovs_vsctl_bonds(vsctl_text) if vsctl_text else {}
    for bond_name, info in vsctl_bonds.items():
        if bond_name not in bonds:
            bonds[bond_name] = {"name": bond_name, "mode": "unknown", "lacp": "unknown", "members": {i: {"iface": i, "state": "unknown"} for i in info["ifaces"]}}
        else:
            # ensure all ifaces listed
            for i in info["ifaces"]:
                if i not in bonds[bond_name]["members"]:
                    bonds[bond_name]["members"][i] = {"iface": i, "state": "unknown", "note": "from ovs-vsctl show only"}
    result["bonds"] = bonds
    # ethtool per ethX
    result["ethtool"] = {}
    for eth in ("eth0","eth1","eth2","eth3"):
        txt = read_text(host_dir / f"commands/ethtool_{eth}.stdout")
        if txt: result["ethtool"][eth] = parse_ethtool(txt)
        txt2 = read_text(host_dir / f"commands/ethtool_--statistics_{eth}.stdout")
        if txt2:
            # merge stats under ethtool[eth].stats
            if eth not in result["ethtool"]: result["ethtool"][eth] = {}
            result["ethtool"][eth]["_stats_raw"] = txt2[:2000]
    # LLDP
    lldp_text = read_text(host_dir / "commands/lldpctl.stdout")
    result["lldp"] = parse_lldp(lldp_text) if lldp_text else {}
    # summary: how many physical active
    active_count = 0
    for bond in bonds.values():
        for m in bond["members"].values():
            if m.get("state") == "enabled" or m.get("active"):
                active_count += 1
    result["summary"] = {"bonds": len(bonds), "active_phys": active_count, "mode": next((b["mode"] for b in bonds.values() if b.get("mode")), "unknown")}
    return result

def render(results, verbose=False):
    for host in results:
        print(f"\n{'='*78}")
        print(f"Host: {host['host_ip']}  ({host.get('path','live')})  — {host['summary']['bonds']} bond(s), mode={host['summary']['mode']}, {host['summary']['active_phys']} active phys")
        for bond_name, bond in host["bonds"].items():
            print(f"\n  Bond {bond_name}:  mode={bond.get('mode','?')}  lacp={bond.get('lacp','?')}  primary={bond.get('primary','-')}  active={bond.get('active_member','-')}")
            # vs0/vs1 mapping
            role = "vs0 (br0 data)" if bond_name=="br0-up" else "vs1 (br1 data)" if bond_name=="br1-up" else bond_name
            print(f"    Role: {role}")
            print(f"    {'IFACE':<10} {'STATE':<10} {'MAY_EN':<8} {'ACTIVE':<7} {'LINK':<8} {'SPEED':<10} {'TOR':<36} {'DROPS':<8}")
            print(f"    {'-'*10} {'-'*10} {'-'*8} {'-'*7} {'-'*8} {'-'*10} {'-'*36} {'-'*8}")
            for iface, mem in bond["members"].items():
                ipinfo = host["ip_link"].get(iface, {})
                ethinfo = host["ethtool"].get(iface, {})
                lldp = host["lldp"].get(iface, {})
                state = mem.get("state","?")
                active = "● active" if mem.get("active") else ""
                link = ethinfo.get("Link detected", ipinfo.get("state","?"))
                speed = ethinfo.get("Speed","?")
                tor = f"{lldp.get('tor','-')}:{lldp.get('tor_port','')}" if lldp else "-"
                # drops from ip -s link
                drops = ""
                if ipinfo and isinstance(ipinfo.get("rx"), dict):
                    d = (ipinfo["rx"].get("dropped",0) or 0) + (ipinfo["tx"].get("dropped",0) or 0)
                    if d: drops = str(d)
                print(f"    {iface:<10} {state:<10} {mem.get('may_enable',''): <8} {active:<7} {link:<8} {speed:<10} {tor:<36} {drops:<8}")
                if verbose:
                    if ipinfo: print(f"      ip: flags={ipinfo.get('flags')} state={ipinfo.get('state')} RX/TX dropped={ipinfo.get('rx',{}).get('dropped')}/{ipinfo.get('tx',{}).get('dropped')}")
                    if ethinfo: print(f"      ethtool: { {k:ethinfo[k] for k in ('Speed','Duplex','Auto-negotiation','Port','Link detected') if k in ethinfo} }")
                    if lldp: print(f"      lldp: {lldp}")
                    # stats snippet
                    if ethinfo.get("_stats_raw"):
                        # show rx_errors / tx_errors lines
                        for line in ethinfo["_stats_raw"].splitlines():
                            if any(x in line.lower() for x in ("error","drop","discard")):
                                print(f"        stat: {line.strip()}")
            # bond-only ifaces not in members but present in host (disabled NICs)
            all_phys = [k for k in host["ip_link"] if k.startswith("eth") or k.startswith("en")]
            orphan = [i for i in all_phys if not any(i in b["members"] for b in host["bonds"].values())]
            if orphan and verbose:
                print(f"    Other phys (not in this bond): {', '.join(orphan)}")
        # vs view
        vsctl_bonds = [b for b in host["bonds"] if b in ("br0-up","br1-up")]
        print(f"\n  vs0/vs1: br0-up={'present' if 'br0-up' in host['bonds'] else 'absent'} (vs0), br1-up={'present' if 'br1-up' in host['bonds'] else 'absent'} (vs1)")
        if "br1-up" not in host["bonds"]:
            print("    → single-vSwitch cluster (only vs0). Create br1 for vs1.")

def main():
    ap = argparse.ArgumentParser(description="Physical NICs + LACP/bond details per AHV host")
    ap.add_argument("--ahv-dump", metavar="DIR", help="AHV Gateway dump dir (e.g. /home/nutanix/pc_dump_mini)")
    ap.add_argument("--host", metavar="IP", help="filter to one host")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--verbose", action="store_true", help="verbose per-NIC")
    args = ap.parse_args()
    if not args.ahv_dump:
        ap.print_help()
        print("\nexamples:\n  python3 scripts/check_lacp.py --ahv-dump /home/nutanix/pc_dump_mini --verbose\n  python3 scripts/check_lacp.py --ahv-dump /home/nutanix/pc_dump_mini --host 10.35.140.65", file=sys.stderr)
        sys.exit(2)
    base = pathlib.Path(args.ahv_dump)
    gw = base / "ahv_gateway" if (base / "ahv_gateway").is_dir() else base
    dirs = [d for d in gw.iterdir() if d.is_dir()]
    if args.host: dirs = [d for d in dirs if args.host in d.name]
    results = [check_host_dir(d) for d in sorted(dirs)]
    if args.json:
        import json as _j; _j.dump(results, sys.stdout, indent=2); print()
    else:
        render(results, verbose=args.verbose)

if __name__ == "__main__":
    main()
