"""Host OVS fetch – resolve tap name + ofport for a logical port.

OVN NB/SB only knows logical_port (= iface-id) → chassis → tunnel_key.
The Linux tap device name (tapXYZ) and kernel ofport number live only in
the AHV host's local OVSDB (Open_vSwitch.Interface).

This module fetches them via SSH when available, otherwise falls back to
OVN-derived placeholders. It is intentionally stdlib-only and uses the
system `ssh` binary so no extra Python deps are required.

Typical Nutanix path: PC → CVM (10.35.140.69/70/72) → AHV (192.168.5.1)
Direct PC → AHV 10.35.140.65/66/68 port 22 is firewalled (Connection refused
in prod). The code tries direct first, then via CVM when cvm_ip is known.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

DEFAULT_TIMEOUT = 6
AHV_INTERNAL_IP = "192.168.5.1"  # AHV from CVM always at this IP


def _run_ssh(target: str, remote_cmd: str, timeout: int = DEFAULT_TIMEOUT, ssh_opts: str = "") -> tuple[int, str, str]:
    """Run `ssh <target> <remote_cmd>` and return (rc, stdout, stderr)."""
    # target is like "nutanix@10.35.140.65" or "nutanix@10.35.140.69"
    base = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=5",
            "-o", "BatchMode=yes"]
    if ssh_opts:
        base += shlex.split(ssh_opts)
    # Use double-hop via CVM when target is CVM + we need AHV internal IP
    argv = base + [target, remote_cmd]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout + 2)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired as e:
        return 124, "", f"timeout after {timeout}s: {e}"
    except Exception as e:
        return 1, "", str(e)


def _parse_ovs_vsctl_json(txt: str) -> list[dict]:
    """Parse `ovs-vsctl --format=json ...` output to list of row dicts.
    ovs-vsctl JSON is {data: [...], headings: [...] }.
    Each heading is column name, each data row is list of raw OVSDB values.
    """
    if not txt or not txt.strip():
        return []
    try:
        j = json.loads(txt.strip())
    except Exception:
        return []
    headings = j.get("headings") or []
    data = j.get("data") or []
    out = []
    for row in data:
        d = {}
        for h, v in zip(headings, row):
            # OVSDB wire: ["uuid", "xxx"] or ["set", [...]] or ["map", [...]] or scalar
            d[h] = _from_wire(v)
        out.append(d)
    return out


def _from_wire(v):
    if isinstance(v, list) and len(v) == 2 and isinstance(v[0], str):
        tag, body = v
        if tag in ("uuid", "named-uuid"):
            return body
        if tag == "set":
            return [_from_wire(x) for x in body]
        if tag == "map":
            return {str(_from_wire(k)): _from_wire(x) for k, x in body}
    return v


def _extract_iface_id(external_ids) -> str | None:
    if not isinstance(external_ids, dict):
        return None
    # OVN sets external_ids:iface-id = logical_port name
    return external_ids.get("iface-id") or external_ids.get("iface_id")


def fetch_host_interfaces(host_ip: str, cvm_ip: str | None = None,
                         user: str = "nutanix", ssh_opts: str = "",
                         timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Fetch OVS Interface → {tap, ofport, type, bridge} for one AHV host.

    Returns dict with keys:
      host_ip, cvm_ip, ok, error, interfaces: {iface-id: {name, ofport, type, bridge}}
      bridges: [{name, ports}]
    Tries direct host_ip first, then via CVM if provided.
    """
    # Commands to run on the AHV host itself
    # We want all VM-tied interfaces plus tunnel ports for context
    cmd_iface = "ovs-vsctl --format=json --columns=name,ofport,external_ids,type find Interface 'external_ids:iface-id!=\"\"' 2>&1; echo __SEP__; ovs-vsctl --format=json --columns=name,ofport,external_ids,type list Interface 2>&1 | head -c 200000"
    # Simpler: just get all interfaces with iface-id, and separately bridges
    cmd = "ovs-vsctl --format=json --columns=name,ofport,external_ids,type find Interface 2>&1 | head -c 300000"
    # For bridge mapping we also fetch Port → Interface linkage if needed
    # Keep it simple for now – Interface.name is the tap device for VM ports

    attempts = []
    # 1) direct to host_ip
    if host_ip:
        target = f"{user}@{host_ip}"
        rc, out, err = _run_ssh(target, cmd, timeout=timeout, ssh_opts=ssh_opts)
        attempts.append((target, rc, err))
        if rc == 0 and out.strip():
            return _build_result(host_ip, cvm_ip, out, err, rc, attempts)
        # if direct failed and cvm_ip available, try via CVM
    # 2) via CVM → AHV internal
    if cvm_ip:
        # ssh to CVM, then ssh to AHV internal
        # Use single ssh with ProxyJump style? Simpler: double ssh command
        via_cmd = f"ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 -o BatchMode=yes {user}@{AHV_INTERNAL_IP} {shlex.quote(cmd)} 2>&1"
        target = f"{user}@{cvm_ip}"
        rc, out, err = _run_ssh(target, via_cmd, timeout=timeout + 2, ssh_opts=ssh_opts)
        attempts.append((f"{target}→{AHV_INTERNAL_IP}", rc, err))
        if rc == 0 and out.strip():
            return _build_result(host_ip, cvm_ip, out, err, rc, attempts)
    # both failed – return diagnostic
    return {
        "host_ip": host_ip,
        "cvm_ip": cvm_ip,
        "ok": False,
        "error": f"ovs-vsctl unreachable (tried {attempts}) – OVN knows iface-id→chassis but tap/ofport lives only on AHV OVSDB",
        "interfaces": {},
        "raw_error": "; ".join(f"{t} rc={rc} {e[:120]}" for t, rc, e in attempts),
        "bridges": [],
    }


def _build_result(host_ip, cvm_ip, out, err, rc, attempts):
    # ovs-vsctl --format=json find returns JSON with data/headings; but stderr may be mixed
    # The echo __SEP__ trick not used in current cmd – just parse JSON from out
    # Find first JSON object in out (ovs-vsctl may prepend warnings)
    txt = out.strip()
    # ovs-vsctl JSON starts with {"data":
    start = txt.find('{"data"')
    if start > 0:
        txt = txt[start:]
    # Trim trailing non-JSON after }
    # Find matching closing brace for top-level object: just extract up to last } that still parses
    parsed = None
    interfaces = {}
    bridges = []
    # Try direct parse, then trim
    for end in range(len(txt), 0, -1):
        chunk = txt[:end].strip()
        if not chunk.endswith("}"):
            continue
        try:
            j = json.loads(chunk)
            if isinstance(j, dict) and "data" in j:
                parsed = chunk
                # parse rows
                rows = _parse_ovs_vsctl_json(chunk)
                for r in rows:
                    iface_id = _extract_iface_id(r.get("external_ids"))
                    if not iface_id:
                        continue
                    name = r.get("name")
                    ofport = r.get("ofport")
                    # ofport == -1 means not yet assigned (port down/unbound)
                    # Normalize: OVS returns -1 for no datapath port
                    try:
                        ofport = int(ofport) if ofport is not None else None
                    except Exception:
                        pass
                    interfaces[iface_id] = {
                        "name": name,
                        "tap": name,  # Interface.name is the Linux netdev for VM taps
                        "ofport": ofport,
                        "type": r.get("type") or "",
                        "external_ids": r.get("external_ids") or {},
                    }
                break
        except Exception:
            continue
    ok = bool(interfaces) or rc == 0
    return {
        "host_ip": host_ip,
        "cvm_ip": cvm_ip,
        "ok": ok,
        "error": None if ok else f"no iface-id interfaces found (ovn knows {host_ip} but host returned {len(interfaces)} rows)",
        "interfaces": interfaces,
        "raw_stdout": txt[:2000],
        "raw_error": err[:500],
        "bridges": bridges,
        "attempts": attempts,
    }


def fetch_all_hosts(chassis_hosts: list[dict], user: str = "nutanix",
                    ssh_opts: str = "", timeout: int = DEFAULT_TIMEOUT,
                    max_workers: int = 4) -> dict[str, dict]:
    """Fetch for many hosts in parallel.

    chassis_hosts: [{host_ip, cvm_ip, chassis, hostname}] – from show chassis / IDF.
    Returns {host_ip or chassis: result}
    """
    out = {}
    if not chassis_hosts:
        return out
    with ThreadPoolExecutor(max_workers=min(max_workers, len(chassis_hosts))) as ex:
        futs = {}
        for h in chassis_hosts:
            hip = h.get("host_ip") or h.get("tunnel_ip")
            # tunnel_ip may be list
            if isinstance(hip, list):
                hip = hip[0] if hip else None
            if isinstance(hip, str) and "," in hip:
                hip = hip.split(",")[0].strip()
            futs[ex.submit(fetch_host_interfaces, hip, h.get("cvm_ip"), user, ssh_opts, timeout)] = h
        for fut in as_completed(futs):
            h = futs[fut]
            key = h.get("chassis") or h.get("host_ip") or str(h)
            try:
                out[key] = fut.result()
            except Exception as e:
                out[key] = {"host_ip": h.get("host_ip"), "ok": False, "error": str(e), "interfaces": {}}
    return out


def enrich_trace_with_host(hops: list[dict], host_map: dict[str, dict]) -> list[dict]:
    """Annotate trace hops with live tap/ofport when host_map available.

    host_map: {chassis: {interfaces: {iface-id: {tap, ofport}}}}
    Mutates hops in place to add tap/ofport to in_iface/out_iface hints.
    """
    if not host_map or not hops:
        return hops
    # Build global iface-id → (tap, ofport, chassis) lookup
    global_map = {}
    for chassis, res in host_map.items():
        for iface_id, info in (res.get("interfaces") or {}).items():
            global_map[iface_id] = (info.get("tap"), info.get("ofport"), chassis)
    for h in hops:
        for side in ("in_port", "out_port"):
            port = h.get(side)
            if not port:
                continue
            if port in global_map:
                tap, ofport, ch = global_map[port]
                # Append live data to existing iface detail string later in trace render
                h[f"{side}_tap"] = tap
                h[f"{side}_ofport"] = ofport
                h[f"{side}_host"] = ch
    return hops
