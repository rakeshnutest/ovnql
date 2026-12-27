"""AHV GW dump reader – tap/ofport from panacea flow_pc_dump.

flow_pc_dump collects AHV OVSDB via mTLS port 7030 into
  <dump>/ahv_gateway/<host_ip>/files/etc/openvswitch/conf.db
Interface table there holds: external_ids:iface-id = logical port (port_xxx)
                           + name = Linux tap device (tapN)
                           + ofport = kernel datapath port number
This is the same data `ovs-vsctl --columns=name,ofport,external_ids` would show,
but reachable from PC even when SSH to AHV/CVM is firewalled.
"""
from __future__ import annotations

import json
import pathlib
import re


DEFAULT_DUMP_CANDIDATES = [
    "/home/nutanix/pc_dump_mini",
    "/tmp/pc_dump_mini",
    "pc_dump_mini",
    "./pc_dump_mini",
]

def _is_valid_dump_dir(p: pathlib.Path) -> bool:
    """True if p is a flow_pc_dump output (contains ahv_gateway/<host>/...)."""
    try:
        base = p / "ahv_gateway" if (p / "ahv_gateway").is_dir() else (p if p.name == "ahv_gateway" and p.is_dir() else None)
        if base is None or not base.is_dir():
            return False
        for child in base.iterdir():
            if not child.is_dir():
                continue
            if (child / "files" / "etc" / "openvswitch" / "conf.db").is_file():
                return True
            if (child / "commands" / "ip_-s_link.stdout").is_file():
                return True
            # fallback: any conf.db underneath
            try:
                if next(child.rglob("conf.db"), None):
                    return True
            except Exception:
                pass
        return False
    except Exception:
        return False


def autodiscover_dump_dir(explicit: str | pathlib.Path | None = None) -> str | None:
    """Return first valid dump dir without user having to pass --ahv-dump.
    Order: explicit arg > $OVNQL_AHV_DUMP/$AHV_DUMP > well-known defaults.
    """
    import os as _os
    cands: list[pathlib.Path] = []
    if explicit:
        cands.append(pathlib.Path(str(explicit)))
    for env in (_os.environ.get("OVNQL_AHV_DUMP"), _os.environ.get("AHV_DUMP")):
        if env:
            cands.append(pathlib.Path(env))
    for d in DEFAULT_DUMP_CANDIDATES:
        cands.append(pathlib.Path(d))
    # also try relative to repo / cwd
    for p in cands:
        if not p:
            continue
        try:
            if p.is_dir() and _is_valid_dump_dir(p):
                return str(p)
            # allow passing ahv_gateway directly
            if p.name == "ahv_gateway" and p.is_dir() and _is_valid_dump_dir(p):
                return str(p.parent) if (p.parent / "ahv_gateway").is_dir() else str(p)
        except Exception:
            continue
    return None


def _parse_conf_db(path: pathlib.Path) -> dict[str, dict]:
    """Extract iface-id → {tap/ofport} from OVSDB conf.db.
    Returns {iface-id: {name, tap, ofport, external_ids}}.
    """
    try:
        raw = path.read_bytes()
    except Exception:
        return {}
    txt = raw.decode("utf-8", "replace")
    # conf.db is OVSDB JSON: first line is header `OVSDB JSON X Y`, remainder is JSON object(s)
    # Find all Interface blocks via regex – robust against multi-object file
    out: dict[str, dict] = {}
    # Pattern for each Interface entry: "uuid":{...external_ids ... iface-id ...}
    # Use regex to extract name/ofport/external_ids per entry
    # Scan for occurences of: "iface-id","port_xxx"
    iface_re = re.compile(r'(port_[0-9a-fA-F-]{8,})')
    # Chunk by Interface entries: split on uuid-like keys inside Interface table
    # Simpler: find each entry with iface-id and capture surrounding name/ofport
    # Use finditer over the whole file to get iface-id positions, then look back/forward for name/ofport
    name_re = re.compile(r'"name"\s*:\s*"([^"]+)"')
    ofport_re = re.compile(r'"ofport"\s*:\s*(-?\d+)')
    # Extract all Interface sub-objects: they appear as "hex-uuid":{...}
    entry_re = re.compile(r'"[^"]+"\s*:\s*\{[^}]*"iface-id"[^}]+\}')
    for m in entry_re.finditer(txt):
        blob = m.group(0)
        im = iface_re.search(blob)
        if not im:
            continue
        iface_id = im.group(1)
        nm = name_re.search(blob)
        om = ofport_re.search(blob)
        tap = nm.group(1) if nm else None
        try:
            ofport = int(om.group(1)) if om else None
            if ofport is not None and ofport < 0:
                ofport = None  # -1 = not assigned
        except Exception:
            ofport = None
        out[iface_id] = {"name": tap, "tap": tap, "ofport": ofport, "external_ids": {"iface-id": iface_id}}
    return out


def dump_hosts(dump_dir: str | pathlib.Path) -> dict[str, dict]:
    """Scan <dump>/ahv_gateway/<ip>/files/etc/openvswitch/conf.db.
    Returns {host_ip: {iface-id: info}}.
    """
    base = pathlib.Path(dump_dir) / "ahv_gateway"
    if not base.is_dir():
        # also accept direct ahv_gateway path
        if pathlib.Path(dump_dir).name == "ahv_gateway" and pathlib.Path(dump_dir).is_dir():
            base = pathlib.Path(dump_dir)
        else:
            return {}
    result: dict[str, dict] = {}
    for child in base.iterdir():
        if not child.is_dir():
            continue
        # child name is typically host IP like 10.35.140.65
        conf = child / "files" / "etc" / "openvswitch" / "conf.db"
        if not conf.is_file():
            # fallback: any file named conf.db under child
            cands = list(child.rglob("conf.db"))
            conf = cands[0] if cands else None
            if not conf:
                continue
        mapping = _parse_conf_db(conf)
        if mapping:
            result[child.name] = mapping
    return result


def fetch_from_dump(chassis_hosts: list[dict], dump_dir: str | pathlib.Path) -> dict[str, dict]:
    """Build host_map compatible with fetch_all_hosts() but from dump.
    Returns {chassis: {host_ip, ok, interfaces: {iface-id: {tap,ofport}}}}.
    """
    host_ip_to_ifaces = dump_hosts(dump_dir)
    if not host_ip_to_ifaces:
        return {}
    out: dict[str, dict] = {}
    for h in chassis_hosts:
        hip = h.get("host_ip") or h.get("tunnel_ip")
        if isinstance(hip, list):
            hip = hip[0] if hip else None
        if isinstance(hip, str) and "," in hip:
            hip = hip.split(",")[0].strip()
        chassis = h.get("chassis") or hip
        if not hip:
            continue
        # dump keyed by host_ip string
        ifaces = host_ip_to_ifaces.get(hip)
        # also try matching via chassis if IP not found (some dumps use hostname)
        if not ifaces:
            # fallback: search any dump host that has this chassis's ports? skip
            continue
        out[chassis] = {
            "host_ip": hip,
            "cvm_ip": h.get("cvm_ip"),
            "ok": True,
            "error": None,
            "interfaces": ifaces,
            "source": f"dump:{dump_dir}/{hip}",
        }
    return out


# ---------------------------------------------------------------------------
# Bridge helpers – used by `show bridges` (OVS bridges per AHV host)
# ---------------------------------------------------------------------------

def _parse_vsctl_bridges(text: str) -> dict:
    """Parse `ovs-vsctl show` into {br: {ports: {port:{ifaces,tag,opts}}, ifaces:[...]}}"""
    bridges: dict[str, dict] = {}
    cur_br = None
    cur_port = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r'Bridge\s+\"?(\S+)\"?', line)
        if m:
            cur_br = m.group(1).strip('"')
            bridges[cur_br] = {"name": cur_br, "ports": {}, "ifaces": []}
            cur_port = None
            continue
        m = re.match(r'Port\s+\"?([^\"]+)\"?', line)
        if m and cur_br:
            cur_port = m.group(1).strip('"')
            bridges[cur_br]["ports"][cur_port] = {"name": cur_port, "ifaces": [], "opts": {}, "tag": None}
            continue
        m = re.match(r"tag:\s*(\d+)", line)
        if m and cur_br and cur_port:
            bridges[cur_br]["ports"][cur_port]["tag"] = m.group(1)
            continue
        m = re.match(r'Interface\s+\"?([^\"]+)\"?', line)
        if m and cur_br and cur_port:
            iface = m.group(1).strip('"')
            bridges[cur_br]["ports"][cur_port]["ifaces"].append(iface)
            bridges[cur_br]["ifaces"].append(iface)
            continue
        if "options:" in line and cur_br and cur_port:
            for km in re.finditer(r'(\w+)=\"([^\"]*)\"', line):
                bridges[cur_br]["ports"][cur_port]["opts"][km.group(1)] = km.group(2)
            for km in re.finditer(r"(\w+)=([^\s,}]+)", line):
                if km.group(1) not in bridges[cur_br]["ports"][cur_port]["opts"]:
                    bridges[cur_br]["ports"][cur_port]["opts"][km.group(1)] = km.group(2).strip('"')
    return bridges


_BRIDGE_ROLES = {
    "br0": "vs0 (primary virtual switch – uplinks via br0-up, patches to brAtlas)",
    "br1": "vs1 (second virtual switch, if created)",
    "br0.local": "vs0 infra (br0.local, br0-arp/dhcp vxlan)",
    "br1.local": "vs1 infra",
    "brAtlas": "Flow/overlay (Geneve/ACL chain, not vs0/vs1)",
    "br.dmx": "Flow/overlay (Geneve/ACL chain)",
    "br.mx": "Flow/overlay",
    "br.nf": "Flow/overlay (service-chain)",
    "br.microseg": "Flow/overlay (microseg)",
    "brSpan": "Flow/mirror (SPAN)",
    "virbr0": "libvirt NAT (CVM virbr0, not OVS vs0/vs1)",
}


def _classify_bridge(br: str) -> str:
    if br in _BRIDGE_ROLES:
        return _BRIDGE_ROLES[br]
    if br.startswith("br0"):
        return "vs0 infra"
    if br.startswith("br1"):
        return "vs1 infra"
    if br.startswith("br"):
        return "other OVS bridge"
    return "unknown"


def dump_bridges(dump_dir: str | pathlib.Path) -> dict[str, dict]:
    """Per-host OVS bridge inventory from dump.
    Returns {host_ip: {bridges:{br:{...}}, bridge_list:[...], count, roles, iface_ids, active_ifaces}}
    """
    base = pathlib.Path(dump_dir) / "ahv_gateway"
    if not base.is_dir():
        if pathlib.Path(dump_dir).name == "ahv_gateway" and pathlib.Path(dump_dir).is_dir():
            base = pathlib.Path(dump_dir)
        else:
            return {}
    out: dict[str, dict] = {}
    for child in base.iterdir():
        if not child.is_dir():
            continue
        hip = child.name
        vsctl_p = child / "commands" / "ovs-vsctl_show.stdout"
        bridges = _parse_vsctl_bridges(vsctl_p.read_text(errors="replace")) if vsctl_p.is_file() else {}
        # counts per bridge
        for br, info in bridges.items():
            info["tap_count"] = sum(1 for i in info["ifaces"] if i.startswith("tap"))
            info["vnet_count"] = sum(1 for i in info["ifaces"] if i.startswith("vnet"))
            info["role"] = _classify_bridge(br)
        # active interfaces from ip_addr_show
        ip_addr_p = child / "commands" / "ip_addr_show.stdout"
        active_ifaces = []
        if ip_addr_p.is_file():
            txt = ip_addr_p.read_text(errors="replace")
            for mm in re.finditer(r"^\d+:\s+(\S+):\s+<([^>]+)>(.*?)(?=^\d+:|\Z)", txt, re.M | re.S):
                name = mm.group(1).rstrip(":").split("@")[0]
                flags = mm.group(2)
                block = mm.group(3)
                ips = re.findall(r"inet6?\s+(\S+)", block)
                up = "UP" in flags and "LOWER_UP" in flags
                active_ifaces.append({"iface": name, "flags": flags, "ips": ips, "up": up})
        # conf.db iface-id count
        conf = child / "files" / "etc" / "openvswitch" / "conf.db"
        iface_ids = None
        if not conf.is_file():
            cands = list(child.rglob("conf.db"))
            conf = cands[0] if cands else None
        if conf and conf.is_file():
            try:
                iface_ids = len(re.findall(r'"iface-id"', conf.read_text(errors="replace")))
            except Exception:
                pass
        out[hip] = {
            "host_ip": hip,
            "bridges": bridges,
            "bridge_list": sorted(bridges.keys()),
            "count": len(bridges),
            "roles": {br: _classify_bridge(br) for br in bridges},
            "active_ifaces": active_ifaces,
            "conf_db_iface_ids": iface_ids,
            "path": str(child),
        }
    return out


# ---------------------------------------------------------------------------
# LACP / bond helpers – used by `show lacp`
# ---------------------------------------------------------------------------

def _parse_bond_show(text: str) -> dict:
    """Parse ovs-appctl bond/show → {bond:{mode,lacp,lacp_fallback_ab,primary,active_member,members:{ethX:{...}}}}"""
    bonds: dict[str, dict] = {}
    cur_bond = None
    cur_member = None
    for line in text.splitlines():
        line = line.rstrip()
        bm = re.match(r"----\s+(\S+)\s+----", line)
        if bm:
            cur_bond = bm.group(1)
            bonds[cur_bond] = {"name": cur_bond, "mode": None, "lacp": None, "lacp_fallback_ab": None, "primary": None, "active_member": None, "members": {}, "raw": []}
            cur_member = None
            continue
        if cur_bond is None:
            if "bond_mode:" in line and not bonds:
                cur_bond = "br0-up"
                bonds[cur_bond] = {"name": cur_bond, "mode": None, "lacp": None, "lacp_fallback_ab": None, "primary": None, "active_member": None, "members": {}, "raw": []}
            else:
                continue
        bonds[cur_bond]["raw"].append(line)
        m = re.search(r"bond_mode:\s*(\S+)", line)
        if m:
            bonds[cur_bond]["mode"] = m.group(1)
        m = re.search(r"lacp_status:\s*(\S+)", line)
        if m:
            bonds[cur_bond]["lacp"] = m.group(1)
        m = re.search(r"lacp_fallback_ab:\s*(\S+)", line)
        if m:
            bonds[cur_bond]["lacp_fallback_ab"] = m.group(1)
        m = re.search(r"active-backup primary:\s*(\S+)", line)
        if m:
            bonds[cur_bond]["primary"] = m.group(1)
        m = re.search(r"active member mac:.*\((\S+)\)", line)
        if m:
            bonds[cur_bond]["active_member"] = m.group(1)
        m = re.match(r"member\s+(\S+):\s*(\S+)", line.strip())
        if m:
            cur_member = m.group(1)
            enabled = m.group(2)
            bonds[cur_bond]["members"][cur_member] = {"iface": cur_member, "state": enabled, "may_enable": None, "active": "active member" in line}
            continue
        if cur_member and "may_enable" in line:
            mm = re.search(r"may_enable:\s*(\S+)", line)
            if mm:
                bonds[cur_bond]["members"][cur_member]["may_enable"] = mm.group(1)
        if cur_member and "active member" in line:
            bonds[cur_bond]["members"][cur_member]["active"] = True
    return bonds


def _parse_ethtool_simple(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _parse_lldp(text: str) -> dict:
    """ethX → {tor,tor_port,vlan,mgmt_ip}"""
    out = {}
    for block in text.split("Interface:"):
        if not block.strip():
            continue
        m = re.match(r"\s*(\S+),", block)
        if not m:
            continue
        iface = m.group(1)
        entry = {}
        mm = re.search(r"SysName:\s*(\S+)", block)
        if mm:
            entry["tor"] = mm.group(1)
        mm = re.search(r"PortID:\s*ifname\s*(\S+)", block)
        if mm:
            entry["tor_port"] = mm.group(1)
        mm = re.search(r"VLAN:\s*(\d+)", block)
        if mm:
            entry["vlan"] = mm.group(1)
        mm = re.search(r"MgmtIP:\s*(\S+)", block)
        if mm:
            entry["mgmt_ip"] = mm.group(1)
        out[iface] = entry
    return out


def _parse_lacp_show(text: str) -> dict:
    """Parse ovs-appctl lacp/show when bond is LACP.
    Returns {bond:{status,sys_id,aggregator, time, ports:{ethX:{actor,partner}}}}.
    Falls back gracefully when LACP is off (empty).
    """
    if not text or "lacp_status: off" in text:
        return {}
    bonds: dict[str, dict] = {}
    cur_bond = None
    cur_port = None
    for line in text.splitlines():
        bm = re.match(r"----\s+(\S+)\s+----", line)
        if bm:
            cur_bond = bm.group(1)
            bonds[cur_bond] = {"name": cur_bond, "raw": [line], "ports": {}}
            continue
        if cur_bond is None and line.strip().startswith("status:"):
            # header without bond marker – assume br0-up
            cur_bond = "br0-up"
            bonds[cur_bond] = {"name": cur_bond, "raw": [line], "ports": {}}
        if cur_bond:
            bonds[cur_bond]["raw"].append(line)
            m = re.match(r"\s*status:\s*(.+)", line)
            if m:
                bonds[cur_bond]["status"] = m.group(1).strip()
            m = re.match(r"\s*port:\s*(\S+):\s*(\S+)", line)
            if m:
                cur_port = m.group(1)
                bonds[cur_bond]["ports"][cur_port] = {"iface": cur_port, "state": m.group(2), "actor": {}, "partner": {}}
                continue
            if cur_port:
                m = re.match(r"\s*actor sys_id:\s*(\S+)", line)
                if m:
                    bonds[cur_bond]["ports"][cur_port]["actor"]["sys_id"] = m.group(1)
                m = re.match(r"\s*partner sys_id:\s*(\S+)", line)
                if m:
                    bonds[cur_bond]["ports"][cur_port]["partner"]["sys_id"] = m.group(1)
                m = re.match(r"\s*partner key:\s*(\S+)", line)
                if m:
                    bonds[cur_bond]["ports"][cur_port]["partner"]["key"] = m.group(1)
    return bonds


def dump_lacp(dump_dir: str | pathlib.Path) -> dict[str, dict]:
    """Per-host bond+LACP inventory from dump.
    Returns {host_ip:{host_ip,bonds:{br0-up:{...}},lacp:{...},lldp,ethtool,ip_link,path}}
    """
    base = pathlib.Path(dump_dir) / "ahv_gateway"
    if not base.is_dir():
        if pathlib.Path(dump_dir).name == "ahv_gateway" and pathlib.Path(dump_dir).is_dir():
            base = pathlib.Path(dump_dir)
        else:
            return {}
    out: dict[str, dict] = {}
    for child in base.iterdir():
        if not child.is_dir():
            continue
        hip = child.name
        bond_text = (child / "commands" / "ovs-appctl_bond_show.stdout").read_text(errors="replace") if (child / "commands" / "ovs-appctl_bond_show.stdout").is_file() else ""
        bonds = _parse_bond_show(bond_text) if bond_text else {}
        # enrich from ovs-vsctl show if bond/show missing members
        vsctl_text = (child / "commands" / "ovs-vsctl_show.stdout").read_text(errors="replace") if (child / "commands" / "ovs-vsctl_show.stdout").is_file() else ""
        if vsctl_text:
            # find Port br0-up / br1-up groups
            cur_port = None
            vsctl_bonds: dict[str, list] = {}
            for line in vsctl_text.splitlines():
                m = re.match(r"\s*Port\s+(\S+)", line)
                if m:
                    cur_port = m.group(1).strip('"')
                    if cur_port in ("br0-up", "br1-up"):
                        vsctl_bonds.setdefault(cur_port, [])
                    continue
                m = re.match(r"\s*Interface\s+(\S+)", line)
                if m and cur_port in vsctl_bonds:
                    iface = m.group(1).strip('"')
                    if iface.startswith("eth") or iface.startswith("en"):
                        if iface not in vsctl_bonds[cur_port]:
                            vsctl_bonds[cur_port].append(iface)
            for bond_name, ifaces in vsctl_bonds.items():
                if bond_name not in bonds:
                    bonds[bond_name] = {"name": bond_name, "mode": "unknown", "lacp": "unknown", "members": {i: {"iface": i, "state": "unknown"} for i in ifaces}}
                else:
                    for i in ifaces:
                        if i not in bonds[bond_name]["members"]:
                            bonds[bond_name]["members"][i] = {"iface": i, "state": "unknown", "note": "from ovs-vsctl show only"}
        # LACP detail (when bond is 802.3ad)
        lacp_text = (child / "commands" / "ovs-appctl_lacp_show.stdout").read_text(errors="replace") if (child / "commands" / "ovs-appctl_lacp_show.stdout").is_file() else ""
        lacp = _parse_lacp_show(lacp_text or bond_text) if lacp_text else {}
        # LLDP neighbor
        lldp_text = (child / "commands" / "lldpctl.stdout").read_text(errors="replace") if (child / "commands" / "lldpctl.stdout").is_file() else ""
        lldp = _parse_lldp(lldp_text) if lldp_text else {}
        # ethtool per ethX
        ethtool = {}
        for eth in ("eth0", "eth1", "eth2", "eth3"):
            p = child / "commands" / f"ethtool_{eth}.stdout"
            if p.is_file():
                ethtool[eth] = _parse_ethtool_simple(p.read_text(errors="replace"))
            # also grab statistics dropped if present for active interface flag
            stats_p = child / "commands" / f"ethtool_--statistics_{eth}.stdout"
            if stats_p.is_file():
                if eth not in ethtool:
                    ethtool[eth] = {}
                ethtool[eth]["_stats_raw"] = stats_p.read_text(errors="replace")[:4000]
        # ip -s link dropped (for extra column)
        ip_s_link_p = child / "commands" / "ip_-s_link.stdout"
        ip_link = {}
        if ip_s_link_p.is_file():
            try:
                from .host_ovs_dump import _parse_conf_db as _unused  # keep import scope
            except Exception:
                pass
            # reuse simple parser: extract state+flags via ip -s link lines
            # we parse RX_dropped at host handler level; here just capture state
            txt = ip_s_link_p.read_text(errors="replace")
            for line in txt.splitlines():
                m = re.match(r"^\d+:\s+(\S+):\s+<([^>]+)>.*state\s+(\w+)", line)
                if m:
                    ip_link[m.group(1).rstrip(":")] = {"iface": m.group(1).rstrip(":"), "flags": m.group(2), "state": m.group(3)}
        out[hip] = {"host_ip": hip, "bonds": bonds, "lacp": lacp, "lldp": lldp, "ethtool": ethtool, "ip_link": ip_link, "path": str(child)}
    return out


# ---------------------------------------------------------------------------
# TAP + physical interfaces – used by `show tap`
# ---------------------------------------------------------------------------

def _parse_ip_s_link_stats(text: str) -> dict[str, dict]:
    """Parse `ip -s link` into {iface: {state,flags,mtu, rx_*, tx_*, mac}}."""
    out: dict[str, dict] = {}
    # split by interface header: e.g. "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 ... state UP"
    # followed by link/ether + RX: header + values + TX: header + values
    iface_re = re.compile(r"^\d+:\s+(\S+):\s+<([^>]+)>\s+mtu\s+(\d+).*?state\s+(\w+)", re.M)
    headers = list(iface_re.finditer(text))
    for idx, m in enumerate(headers):
        iface = m.group(1).rstrip(":").split("@")[0]
        flags = m.group(2)
        mtu = m.group(3)
        state = m.group(4)
        start = m.end()
        end = headers[idx + 1].start() if idx + 1 < len(headers) else len(text)
        block = text[start:end]
        entry: dict = {"iface": iface, "flags": flags, "mtu": mtu, "state": state}
        # mac
        mm = re.search(r"link/ether\s+([0-9a-f:]+)", block, re.I)
        if mm:
            entry["mac"] = mm.group(1).lower()
        else:
            mm2 = re.search(r"link/loopback\s+([0-9a-f:]+)", block, re.I)
            if mm2:
                entry["mac"] = mm2.group(1).lower()
        # RX line: "RX: bytes  packets  errors  dropped  overrun mcast" then values line
        rx_m = re.search(r"RX:\s+bytes\s+packets\s+errors\s+dropped[^\n]*\n\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", block)
        if rx_m:
            entry["rx_bytes"] = int(rx_m.group(1))
            entry["rx_packets"] = int(rx_m.group(2))
            entry["rx_errors"] = int(rx_m.group(3))
            entry["rx_dropped"] = int(rx_m.group(4))
            # 5th col is missed/overrun if present
            # capture extra cols: after dropped there may be missed
            extra = re.search(r"RX:[^\n]*\n\s*\d+\s+\d+\s+\d+\s+\d+\s+(\d+)", block)
            if extra:
                try:
                    entry["rx_missed"] = int(extra.group(1))
                except Exception:
                    pass
        tx_m = re.search(r"TX:\s+bytes\s+packets\s+errors\s+dropped[^\n]*\n\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", block)
        if tx_m:
            entry["tx_bytes"] = int(tx_m.group(1))
            entry["tx_packets"] = int(tx_m.group(2))
            entry["tx_errors"] = int(tx_m.group(3))
            entry["tx_dropped"] = int(tx_m.group(4))
        out[iface] = entry
    return out


def _parse_ip_addr_show(text: str) -> dict[str, dict]:
    """Parse `ip addr show` into {iface: {mac, ips, state, flags}}."""
    out: dict[str, dict] = {}
    for mm in re.finditer(r"^\d+:\s+(\S+):\s+<([^>]+)>(.*?)(?=^\d+:|\Z)", text, re.M | re.S):
        name = mm.group(1).rstrip(":").split("@")[0]
        flags = mm.group(2)
        block = mm.group(3)
        ips = re.findall(r"inet6?\s+(\S+)", block)
        mac_m = re.search(r"link/ether\s+([0-9a-f:]+)", block, re.I)
        mac = mac_m.group(1).lower() if mac_m else None
        up = "UP" in flags and "LOWER_UP" in flags
        out[name] = {"iface": name, "flags": flags, "ips": ips, "mac": mac, "up": up, "state": "UP" if up else "DOWN"}
    return out


def dump_interfaces(dump_dir: str | pathlib.Path) -> dict[str, dict]:
    """Per-host interface inventory (tap + physical) from dump.
    Returns {host_ip: {
        host_ip, path,
        link_stats: {iface: {rx_dropped,tx_dropped,...}},
        addr_info:  {iface: {mac,ips,...}},
        bridges: {br: {ifaces,role}},   # from vsctl
        tap_map: {iface-id: {tap,ofport}},  # from conf.db
        tap_by_name: {tapN: iface-id},
        vsctl_text: str
    }}
    """
    base = pathlib.Path(dump_dir) / "ahv_gateway"
    if not base.is_dir():
        if pathlib.Path(dump_dir).name == "ahv_gateway" and pathlib.Path(dump_dir).is_dir():
            base = pathlib.Path(dump_dir)
        else:
            return {}
    out: dict[str, dict] = {}
    for child in base.iterdir():
        if not child.is_dir():
            continue
        hip = child.name
        # link stats
        link_p = child / "commands" / "ip_-s_link.stdout"
        link_stats = _parse_ip_s_link_stats(link_p.read_text(errors="replace")) if link_p.is_file() else {}
        # addr / mac / ips
        addr_p = child / "commands" / "ip_addr_show.stdout"
        addr_info = _parse_ip_addr_show(addr_p.read_text(errors="replace")) if addr_p.is_file() else {}
        # bridges
        vsctl_p = child / "commands" / "ovs-vsctl_show.stdout"
        vsctl_text = vsctl_p.read_text(errors="replace") if vsctl_p.is_file() else ""
        bridges = _parse_vsctl_bridges(vsctl_text) if vsctl_text else {}
        for br, info in bridges.items():
            info["role"] = _classify_bridge(br)
        # tap map from conf.db
        tap_map: dict[str, dict] = {}
        tap_by_name: dict[str, str] = {}
        conf = child / "files" / "etc" / "openvswitch" / "conf.db"
        if not conf.is_file():
            cands = list(child.rglob("conf.db"))
            conf = cands[0] if cands else None
        if conf and conf.is_file():
            tap_map = _parse_conf_db(conf)
            for port_id, info in tap_map.items():
                tap = info.get("tap")
                if tap:
                    tap_by_name[tap] = port_id
        # also include ethtool speed for phys
        ethtool: dict[str, dict] = {}
        for eth in ("eth0", "eth1", "eth2", "eth3"):
            p = child / "commands" / f"ethtool_{eth}.stdout"
            if p.is_file():
                ethtool[eth] = _parse_ethtool_simple(p.read_text(errors="replace"))
        out[hip] = {
            "host_ip": hip,
            "path": str(child),
            "link_stats": link_stats,
            "addr_info": addr_info,
            "bridges": bridges,
            "tap_map": tap_map,
            "tap_by_name": tap_by_name,
            "ethtool": ethtool,
            "vsctl_text": vsctl_text,
        }
    return out
