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
    iface_re = re.compile(r'"iface-id"\s*,\s*"(port_[0-9a-fA-F-]+)"')
    # Chunk by Interface entries: split on uuid-like keys inside Interface table
    # Simpler: find each entry with iface-id and capture surrounding name/ofport
    # Use finditer over the whole file to get iface-id positions, then look back/forward for name/ofport
    name_re = re.compile(r'"name"\s*:\s*"([^"]+)"')
    ofport_re = re.compile(r'"ofport"\s*:\s*(-?\d+)')
    # Extract all Interface sub-objects: they appear as "hex-uuid":{...}
    entry_re = re.compile(r'"[0-9a-f]{8}-[0-9a-f]{4}[^"]*"\s*:\s*\{[^}]*"iface-id"[^}]+\}')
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
