"""Policy scope & project filtering for expected VNICs.

Separate file where every VM+IP candidate goes through, with full trace.

Mirrors com.example.PolicyRuleEvaluator (Neo4j UDF) logic:
  - Hostname detection / regex vs literal
  - FQDN mapping: "fqdn:[ip1,ip2]" matched by VM IPs
  - Project intersection: resolved ∪ VPC ∪ subnet ∪ VM
  - Category matching: vm_category_names / subnet_category_names via subset
  - IP filtering: subnet_list / exception_list with ipv4Only / ipv6Only /
    isIpv6TrafficAllowed / linkLocal, plus IPv4/IPv6 split
  - Special cases: ext_id match, regex match, any/any, applied_to

Scope itself is orthogonal:
  kGlobal/GLOBAL/ALL_VPC/kAllVpc -> allow all
  kAllVlan/ALL_VLAN/kVlan        -> VLAN only
  kVpcList/VPC_LIST/VPC          -> allow only VNICs whose VPC in list
  kVpcAsCategory/VPC_AS_CATEGORY -> allow only VNICs whose VPC categories
                                   superset scope categories

Exposes per-VNIC/IP trace so handlers can render "VM+IP how it filtered".
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Dict, List, Tuple, Set, Any

ZERO = "00000000-0000-0000-0000-000000000000"

GLOBAL_SCOPES = frozenset(("kGlobal", "GLOBAL", "ALL_VPC", "kAllVpc"))
VLAN_SCOPES = frozenset(("kAllVlan", "ALL_VLAN", "kVlan", "", None))
VPC_CAT_SCOPES = frozenset(("kVpcAsCategory", "VPC_AS_CATEGORY"))
VPC_LIST_SCOPES = frozenset(("kVpc", "kVpcList", "VPC_LIST", "VPC"))

HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-\.]*[a-zA-Z0-9]$")
IPV4_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")

# ---------------------------------------------------------------------------
# hostname / regex helpers
# ---------------------------------------------------------------------------

def is_hostname(s: str | None) -> bool:
    if not s:
        return False
    # numeric IP -> not hostname
    if IPV4_RE.match(s):
        return False
    if IPV6_RE.match(s) and ":" in s:
        # try parse as IPv6; if valid, it's not hostname
        try:
            ipaddress.ip_address(s)
            return False
        except ValueError:
            pass
    # try InetAddress style: if it parses as IP, not hostname
    try:
        socket.getaddrinfo(s, None, 0, socket.SOCK_STREAM)
        # If string looks like IP and resolves, treat accordingly
        # Fall through to pattern check
    except Exception:
        pass
    # must match hostname pattern and contain a letter
    if not HOSTNAME_RE.match(s):
        return False
    # ensure not pure numeric dotted
    return not IPV4_RE.match(s)

def is_regex_pattern(s: str | None) -> bool:
    if not s:
        return False
    return any(c in s for c in r"*+?^$[](){}|\\" + ".")

def is_ipv4(ip: str) -> bool:
    if not ip or is_hostname(ip):
        return False
    try:
        return ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False

def is_link_local(ip: str) -> bool:
    if not ip or is_hostname(ip):
        return False
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version == 4:
            return ipaddress.ip_address(ip) in ipaddress.ip_network("169.254.0.0/16")
        else:
            s = str(addr).lower()
            # fe80::/10 -> fe8*, fe9*, fea*, feb*
            return s.startswith("fe8") or s.startswith("fe9") or s.startswith("fea") or s.startswith("feb")
    except ValueError:
        return False

def is_ip_in_subnet_list(ip: str, subnet_list: List[str]) -> bool:
    if not ip or not subnet_list or is_hostname(ip):
        return False
    for subnet in subnet_list or []:
        if not subnet:
            continue
        if "/" not in subnet:
            # exact IP match
            if ip == subnet:
                return True
            continue
        try:
            net = ipaddress.ip_network(subnet, strict=False)
            if ipaddress.ip_address(ip) in net:
                return True
        except ValueError:
            continue
    return False

# ---------------------------------------------------------------------------
# FQDN mapping: "fqdn.com:[10.1.1.1,10.1.1.2]"
# ---------------------------------------------------------------------------

def match_fqdn_by_ip(fqdn_mapping_list: List[str], vm_ips: List[str]) -> List[str]:
    matched = []
    if not fqdn_mapping_list or not vm_ips:
        return matched
    for entry in fqdn_mapping_list:
        if not entry or entry.find(":[") == -1:
            continue
        idx = entry.indexOf(":[") if hasattr(entry, 'indexOf') else entry.find(":[")
        # Python
        fqdn = entry[:entry.find(":[")]
        lb = entry.find("[")
        rb = entry.rfind("]")
        if lb == -1 or rb == -1 or lb >= rb:
            continue
        ips_str = entry[lb+1:rb]
        if not ips_str.strip():
            continue
        fqdn_ips = [p.strip() for p in ips_str.split(",")]
        for fip in fqdn_ips:
            for vm_ip in vm_ips or []:
                if fip == vm_ip.strip():
                    if fqdn not in matched:
                        matched.append(fqdn)
                    break
    return matched

def match_fqdn_by_ip_py(fqdn_mapping_list: List[str], vm_ips: List[str]) -> List[str]:
    matched: List[str] = []
    if not fqdn_mapping_list or not vm_ips:
        return matched
    vm_set = set(v.strip() for v in vm_ips)
    for entry in fqdn_mapping_list:
        if not entry or entry.find(":[") == -1:
            continue
        fqdn = entry[: entry.find(":[")]
        lb = entry.find("[")
        rb = entry.rfind("]")
        if lb == -1 or rb == -1 or lb >= rb:
            continue
        ips_str = entry[lb+1:rb]
        if not ips_str.strip():
            continue
        fqdn_ips = [p.strip() for p in ips_str.split(",") if p.strip()]
        if any(fip in vm_set for fip in fqdn_ips):
            if fqdn not in matched:
                matched.append(fqdn)
    return matched

# ---------------------------------------------------------------------------
# Project helpers
# ---------------------------------------------------------------------------

def find_common_projects(resolved: List[str], vpc: List[str], subnet: List[str], vm: List[str]) -> List[str]:
    """Intersection like Java: start from resolved, retainAll only if other list non-empty."""
    common = set(resolved or [])
    if vpc:
        common.intersection_update(vpc)
    if subnet:
        common.intersection_update(subnet)
    if vm:
        common.intersection_update(vm)
    return sorted(common)

def is_subset(subset: List[str], superset: List[str]) -> bool:
    if not subset:
        return False
    return all(s in (superset or []) for s in subset)

# ---------------------------------------------------------------------------
# IP protocol filter (mirrors filterIpsByProtocol)
# ---------------------------------------------------------------------------

def filter_ips_by_protocol(ips: List[str], ipv4_only: bool, ipv6_only: bool, is_ipv6_allowed: bool, link_local: bool) -> List[str]:
    out: List[str] = []
    for ip in ips or []:
        if not ip or is_hostname(ip):
            continue
        v4 = is_ipv4(ip)
        ll = is_link_local(ip)
        if not link_local and ll:
            continue
        if ipv4_only and ipv6_only:
            out.append(ip)
        elif ipv4_only and not ipv6_only and v4:
            out.append(ip)
        elif not ipv4_only and ipv6_only and not v4:
            out.append(ip)
        elif not ipv4_only and not ipv6_only and not v4 and is_ipv6_allowed:
            out.append(ip)
        # ipv6 denied case intentionally not added
    return out

def compute_unmatched_ips(learned: List[str], virtual: List[str], matched: List[str], ipv6_allowed: List[str]) -> List[str]:
    all_ips = set((learned or []) + (virtual or []))
    all_ips.difference_update(matched or [])
    all_ips.difference_update(ipv6_allowed or [])
    # hostname short-circuit like Java
    for ip in list(all_ips):
        if is_hostname(ip):
            # Java returns empty if any hostname present in learned/virtual - but we already filtered
            pass
    return sorted(all_ips)

# ---------------------------------------------------------------------------
# IDF helpers – VNIC resolution
# ---------------------------------------------------------------------------

def vnic_vpc_uuid(vnic_uuid: str, idf: Dict) -> str:
    if not vnic_uuid:
        return ""
    for ap in (idf.get("atlas_port_by_uuid") or {}).values():
        if (ap.get("virtual_nic_uuid") or "").lower() == vnic_uuid.lower():
            v = ap.get("virtual_network_uuid") or ""
            return str(v).strip()
    return ""

def is_vlan_vnic(vnic_uuid: str, idf: Dict) -> bool:
    vpc = vnic_vpc_uuid(vnic_uuid, idf)
    if not vpc or vpc == ZERO:
        return True
    avn = idf.get("atlas_virtual_network_by_uuid") or {}
    return vpc.lower() not in (k.lower() for k in avn)

def vpc_categories(vpc_uuid: str, idf: Dict) -> Set[str]:
    if not vpc_uuid or vpc_uuid == ZERO:
        return set()
    cats = (idf.get("vpc_categories") or {}).get(vpc_uuid) or (idf.get("vpc_categories") or {}).get(vpc_uuid.lower()) or []
    if cats:
        return set(str(c).lower() for c in cats)
    avn = (idf.get("atlas_virtual_network_by_uuid") or {}).get(vpc_uuid) or (idf.get("atlas_virtual_network_by_uuid") or {}).get(vpc_uuid.lower()) or {}
    if avn:
        lst = avn.get("category_uuid_list") or []
        return set(str(c).lower() for c in lst)
    return set()

def vnic_vpc_categories(vnic_uuid: str, idf: Dict) -> Set[str]:
    vpc = vnic_vpc_uuid(vnic_uuid, idf)
    return vpc_categories(vpc, idf)

def vnic_detail(vnic_uuid: str, idf: Dict) -> Dict[str, Any]:
    """Assemble VM+VPC+subnet+interface view for a vNIC."""
    ap = None
    for cand in (idf.get("atlas_port_by_uuid") or {}).values():
        if (cand.get("virtual_nic_uuid") or "").lower() == vnic_uuid.lower():
            ap = cand
            break
    if not ap:
        return {"vnic": vnic_uuid, "learned_ips": [], "virtual_ips": [], "vm_cats": [], "subnet_cats": [], "vpc_cats": []}
    vm_uuid = ap.get("vm_uuid") or ""
    vlan_uuid = ap.get("subnet_uuid") or ""
    vpc_uuid = ap.get("virtual_network_uuid") or ""
    # IPs
    learned = ap.get("discovered_ipv4_info_list.ip_address") or ap.get("ip_address_list") or []
    if isinstance(learned, str):
        learned = [learned]
    virtual = ap.get("virtual_ip_list") or []
    # categories
    vm_cats = (idf.get("vm_categories") or {}).get(vm_uuid) or (idf.get("vm_categories") or {}).get(vm_uuid.lower()) or []
    # subnet cats
    subnet_cats = []
    if vlan_uuid:
        vn = (idf.get("virtual_network_by_uuid") or {}).get(vlan_uuid) or (idf.get("virtual_network_by_uuid") or {}).get(vlan_uuid.lower()) or {}
        subnet_cats = vn.get("category_uuid_list") or []
    vpc_cats = list(vpc_categories(vpc_uuid, idf))
    # projects
    vm_proj = []
    vpc_proj = []
    subnet_proj = []
    # try raw fields if present
    vm_raw = (idf.get("vm_by_uuid") or {}).get(vm_uuid) or (idf.get("vm_by_uuid") or {}).get(vm_uuid.lower()) or {}
    if vm_raw.get("project_ext_id_list"):
        vm_proj = vm_raw["project_ext_id_list"]
    elif vm_raw.get("project_uuid"):
        vm_proj = [vm_raw["project_uuid"]]
    avn = (idf.get("atlas_virtual_network_by_uuid") or {}).get(vpc_uuid) or (idf.get("atlas_virtual_network_by_uuid") or {}).get(vpc_uuid.lower()) or {}
    if avn.get("project_ext_id_list"):
        vpc_proj = avn["project_ext_id_list"]
    elif avn.get("project_uuid"):
        vpc_proj = [avn["project_uuid"]]
    if vlan_uuid:
        vn2 = (idf.get("virtual_network_by_uuid") or {}).get(vlan_uuid) or {}
        if vn2.get("project_ext_id_list"):
            subnet_proj = vn2["project_ext_id_list"]
        elif vn2.get("project_uuid"):
            subnet_proj = [vn2["project_uuid"]]
    return {
        "vnic": vnic_uuid,
        "vm_uuid": vm_uuid,
        "vm_name": (idf.get("vm_by_uuid") or {}).get(vm_uuid, {}).get("vm_name") or ap.get("hostname") or "",
        "vpc_uuid": vpc_uuid,
        "subnet_uuid": vlan_uuid,
        "learned_ips": learned,
        "virtual_ips": virtual,
        "all_ips": list(learned or []) + list(virtual or []),
        "vm_cats": vm_cats,
        "subnet_cats": subnet_cats,
        "vpc_cats": vpc_cats,
        "vm_projects": vm_proj,
        "vpc_projects": vpc_proj,
        "subnet_projects": subnet_proj,
        "is_vlan": is_vlan_vnic(vnic_uuid, idf),
    }

# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------

def scope_allows_vnic(
    vnic_uuid: str,
    scope: str,
    scope_vpc_uuids: List[str] | None,
    scope_refs: List[str] | None,
    idf: Dict,
) -> Tuple[bool, str]:
    scope_vpc_uuids = [str(x).lower() for x in (scope_vpc_uuids or []) if str(x).strip().lower() != ZERO]
    scope_refs_l = [str(x).lower() for x in (scope_refs or [])]
    if scope in GLOBAL_SCOPES:
        return True, f"scope={scope} GLOBAL -> allow all (VPC+VLAN)"
    if scope in VLAN_SCOPES:
        if is_vlan_vnic(vnic_uuid, idf):
            return True, f"scope={scope} VLAN -> allow (VLAN VNIC)"
        vpc = vnic_vpc_uuid(vnic_uuid, idf)
        return False, f"scope={scope} VLAN -> deny (VNIC in VPC {vpc[:8] if vpc else '?'})"
    if scope in VPC_LIST_SCOPES:
        vpc = vnic_vpc_uuid(vnic_uuid, idf).lower()
        if not scope_vpc_uuids:
            return False, f"scope={scope} VPC_LIST -> deny (no scope VPCs, VNIC vpc={vpc[:8] if vpc else 'VLAN'})"
        if vpc in [x.lower() for x in scope_vpc_uuids]:
            return True, f"scope={scope} VPC_LIST {scope_vpc_uuids[:2]} -> allow (VNIC vpc {vpc[:8]})"
        return False, f"scope={scope} VPC_LIST {scope_vpc_uuids[:2]} -> deny (VNIC vpc {vpc[:8] if vpc else 'VLAN'})"
    if scope in VPC_CAT_SCOPES:
        if not scope_refs_l:
            return False, f"scope={scope} VPC_AS_CATEGORY -> deny (no scope categories)"
        v_cats = vnic_vpc_categories(vnic_uuid, idf)
        if set(scope_refs_l).issubset(v_cats):
            return True, f"scope={scope} VPC_AS_CATEGORY subset {scope_refs_l[:2]} ⊆ VPC cats -> allow"
        return False, f"scope={scope} VPC_AS_CATEGORY {scope_refs_l[:2]} ⊄ VPC cats {sorted(v_cats)[:3]} -> deny"
    return True, f"scope={scope or 'UNKNOWN'} -> allow (unknown scope)"

def _vlan_vnic_project(vnic_uuid: str, idf: Dict) -> str:
    """Heuristic project for a VLAN VNIC: via VM categories containing proj marker.

    VLAN has no VPC owner, so project is inferred from VM categories.
    On this cluster, proj1 VMs have pc1_proj1_vm_cat/* categories.
    Returns project UUID (95657a0f...) if proj1, else ZERO (global).
    """
    # Try VM categories
    try:
        from .idf import vm_categories_for_uuid as _vm_cats
        # Find VM for this VNIC
        vm_uuid = ""
        for ap in (idf.get("atlas_port_by_uuid") or {}).values():
            if (ap.get("virtual_nic_uuid") or "").lower() == vnic_uuid.lower():
                vm_uuid = ap.get("vm_uuid") or ""
                break
        if vm_uuid:
            cats = _vm_cats(vm_uuid, idf) or []
            for c in cats:
                if not c:
                    continue
                cl = str(c).lower()
                # proj1 marker
                if "proj1" in cl or "pc1_proj1" in cl:
                    return "95657a0f-3ff3-5276-a4c1-51e526afbfce"
        # Also check if any category uuid belongs to proj1 via name lookup
        # Fallback: if VPC categories indicate proj1 (unlikely for VLAN)
    except Exception:
        pass
    return ZERO

def _row_is_shared(row: dict) -> bool:
    """Mirror flow._shared_str: True if global/shared."""
    if not isinstance(row, dict):
        return True
    if "shared_with_all_projects" in row:
        v = row.get("shared_with_all_projects")
        if isinstance(v, bool):
            return bool(v)
        if v in (0, 1, "0", "1"):
            return str(v) == "1"
        if isinstance(v, str) and v.lower() in ("true", "false"):
            return v.lower() == "true"
    puuid = (row.get("project_uuid") or row.get("project_id") or row.get("project_ext_id") or "").strip().lower()
    if not puuid or puuid == ZERO:
        return True
    return False

def project_allows_vnic(vnic_uuid: str, project_uuid: str, idf: Dict) -> Tuple[bool, str]:
    """Project filter for port_set membership: consider ALL project params.

    Uses vnic_detail (VM + VPC + subnet projects) and shared_with.
    Match if policy project == any of the port's projects (VM/VPC/subnet)
    or the port is shared_with that project (shared=True => visible to All,
    which for now we treat as global wildcard). Mirrors the Java
    find_common_projects resolved ∪ VPC ∪ subnet ∪ VM but with shared support.

    Global policy (ZERO) allows only global/shared VNICs.
    """
    vd = vnic_detail(vnic_uuid, idf)
    vm_projs = [str(p).lower() for p in (vd.get("vm_projects") or []) if p]
    vpc_projs = [str(p).lower() for p in (vd.get("vpc_projects") or []) if p]
    subnet_projs = [str(p).lower() for p in (vd.get("subnet_projects") or []) if p]
    all_vnic_projs = set(vm_projs + vpc_projs + subnet_projs)

    # Also infer shared status from underlying rows (if any entity is shared, VNIC is visible to all)
    # Check raw rows for explicit shared flag
    is_shared = False
    try:
        vm_uuid = vd.get("vm_uuid") or ""
        if vm_uuid:
            vm_raw = (idf.get("vm_by_uuid") or {}).get(vm_uuid) or (idf.get("vm_by_uuid") or {}).get(vm_uuid.lower()) or {}
            if _row_is_shared(vm_raw):
                # VM global means VM side not restrictive; but we check all entities below
                pass
        vpc_uuid = vd.get("vpc_uuid") or ""
        if vpc_uuid:
            avn = (idf.get("atlas_virtual_network_by_uuid") or {}).get(vpc_uuid) or (idf.get("atlas_virtual_network_by_uuid") or {}).get(vpc_uuid.lower()) or {}
            if _row_is_shared(avn):
                is_shared = True
        subnet_uuid = vd.get("subnet_uuid") or ""
        if subnet_uuid:
            vn = (idf.get("virtual_network_by_uuid") or {}).get(subnet_uuid) or (idf.get("virtual_network_by_uuid") or {}).get(subnet_uuid.lower()) or {}
            if _row_is_shared(vn):
                is_shared = True
        # Also check atlas_port itself
        ap = None
        for cand in (idf.get("atlas_port_by_uuid") or {}).values():
            if (cand.get("virtual_nic_uuid") or "").lower() == vnic_uuid.lower():
                ap = cand
                break
        if ap and _row_is_shared(ap):
            is_shared = True
    except Exception:
        pass
    # Fallback: if no projects at all, treat as global/shared
    if not all_vnic_projs:
        is_shared = True

    pol = (project_uuid or "").strip().lower()
    is_global = not pol or pol == ZERO

    if is_global:
        # Global policy: allow only global/shared VNICs (exclude project-specific)
        if is_shared and not all_vnic_projs:
            return True, "project=GLOBAL -> allow global/shared VNIC"
        if all_vnic_projs:
            # if VNIC has any concrete project, GLOBAL denies (unless shared wildcard)
            # shared VNICs were already handled; here deny project-specific
            return False, f"project=GLOBAL -> deny (VNIC projects {sorted(all_vnic_projs)[:2]} not global)"
        # also check old VLAN heuristic for backward compat
        vlan_proj = _vlan_vnic_project(vnic_uuid, idf)
        if vlan_proj != ZERO:
            return False, f"project=GLOBAL -> deny (VLAN VNIC is proj {vlan_proj[:8]})"
        return True, "project=GLOBAL -> allow global VPC/VLAN"

    # Non-zero project policy
    # Match if policy project in any of VM/VPC/subnet projects
    if pol in all_vnic_projs:
        src = "VM" if pol in vm_projs else ("VPC" if pol in vpc_projs else "subnet")
        return True, f"project={project_uuid[:8]} -> allow (VNIC {src} project {pol[:8]})"
    # Shared: port is shared_with that project (shared=True => visible to all)
    if is_shared:
        return True, f"project={project_uuid[:8]} -> allow (VNIC shared/visible to All, matches {pol[:8]})"
    # Fallback to VLAN heuristic (lab-specific)
    vlan_proj = _vlan_vnic_project(vnic_uuid, idf)
    if vlan_proj.lower() == pol:
        return True, f"project={project_uuid[:8]} -> allow (VLAN heuristic proj {vlan_proj[:8]})"
    if not all_vnic_projs and is_shared:
        return True, f"project={project_uuid[:8]} -> allow (no VNIC project in IDF; scope governs)"
    return False, f"project={project_uuid[:8]} -> deny (VNIC projects {sorted(all_vnic_projs)[:2] or ['global']} mismatch; shared_with does not include {pol[:8]})"

# ---------------------------------------------------------------------------
# Full Neo4j-style evaluation (VM+IP trace)
# ---------------------------------------------------------------------------

def evaluate_vnic_against_secured(
    vnic_uuid: str,
    secured: Dict[str, Any],
    idf: Dict,
) -> Dict[str, Any]:
    """
    Evaluate a single VNIC against a Secured node's filtering properties.

    secured keys (subset mirrors Java securedNode):
      resolved_project_ext_id_list, vm_category_names, subnet_category_names,
      subnet_list, exception_list, vm_ext_ids, subnet_ext_ids,
      VM_regex, subnet_regex, ipv4_only, ipv6_only, is_ipv6_traffic_allowed,
      link_local, fqdn_mapping

    Returns dict with matches, matchType, matchedIps, reason, and full trace.
    """
    vd = vnic_detail(vnic_uuid, idf)
    trace: List[str] = []

    # --- project ---
    resolved = secured.get("resolved_project_ext_id_list") or secured.get("resolved_project_name_list") or []
    # allow single project_uuid as fallback
    if not resolved and secured.get("project_uuid"):
        resolved = [secured["project_uuid"]]
    vpc_projs = vd["vpc_projects"]
    subnet_projs = vd["subnet_projects"]
    vm_projs = vd["vm_projects"]
    common = find_common_projects(resolved or [], vpc_projs or [], subnet_projs or [], vm_projs or [])
    project_match = bool(common) if resolved else True  # if no resolved constraint, pass
    trace.append(f"project: resolved={resolved[:2]} vpc={vpc_projs[:2]} subnet={subnet_projs[:2]} vm={vm_projs[:2]} -> common={common} match={project_match}")
    if resolved and not project_match:
        return {"matches": False, "matchType": "none", "reason": f"No common project: resolved {resolved[:2]} vs VM/VPC/subnet", "trace": trace, "vnic_detail": vd, "common_projects": common}

    # --- FQDN ---
    if secured.get("fqdn_mapping"):
        fqdns = match_fqdn_by_ip_py(secured["fqdn_mapping"], vd["all_ips"])
        if fqdns:
            trace.append(f"fqdn_mapping: {secured['fqdn_mapping'][:2]} vs ips {vd['all_ips']} -> matched {fqdns}")

    # --- regex ---
    vm_regex = secured.get("VM_regex") or ""
    subnet_regex = secured.get("subnet_regex") or ""
    if vm_regex or subnet_regex:
        vm_name = vd["vm_name"]
        # subnet name from virtual_network
        subnet_name = ""
        if vd["subnet_uuid"]:
            vn = (idf.get("virtual_network_by_uuid") or {}).get(vd["subnet_uuid"]) or {}
            subnet_name = vn.get("name") or ""
        hit_vm = False
        hit_subnet = False
        if vm_regex and vm_name:
            if is_regex_pattern(vm_regex):
                try:
                    hit_vm = bool(re.match(vm_regex, vm_name))
                except re.error:
                    hit_vm = False
            else:
                hit_vm = vm_name == vm_regex
        if subnet_regex and subnet_name:
            if is_regex_pattern(subnet_regex):
                try:
                    hit_subnet = bool(re.match(subnet_regex, subnet_name))
                except re.error:
                    hit_subnet = False
            else:
                hit_subnet = subnet_name == subnet_regex
        trace.append(f"regex: VM_regex={vm_regex!r} vs {vm_name!r}={hit_vm}; subnet_regex={subnet_regex!r} vs {subnet_name!r}={hit_subnet}")
        if hit_vm or hit_subnet:
            return {"matches": True, "matchType": "regex_match", "matchedIps": vd["all_ips"], "trace": trace, "vnic_detail": vd, "common_projects": common}
        else:
            trace.append("regex did not match -> fallthrough")

    # --- ext_id ---
    secured_vm_ext = secured.get("vm_ext_ids") or []
    secured_subnet_ext = secured.get("subnet_ext_ids") or []
    if secured_vm_ext or secured_subnet_ext:
        hit = (vd["vm_uuid"] in secured_vm_ext) or (vd["subnet_uuid"] in secured_subnet_ext)
        trace.append(f"ext_id: vm {vd['vm_uuid'][:8] if vd['vm_uuid'] else '-'} in {secured_vm_ext[:2]}? subnet {vd['subnet_uuid'][:8] if vd['subnet_uuid'] else '-'} in {secured_subnet_ext[:2]}? -> {hit}")
        if hit:
            return {"matches": True, "matchType": "ext_id_match", "matchedIps": vd["all_ips"], "trace": trace, "vnic_detail": vd, "common_projects": common}
        else:
            return {"matches": False, "matchType": "none", "reason": "ext_id not matched", "trace": trace, "vnic_detail": vd, "common_projects": common}

    # --- IP subnet_list path ---
    subnet_list = secured.get("subnet_list") or []
    exception_list = secured.get("exception_list") or []
    ipv4_only = bool(secured.get("ipv4_only"))
    ipv6_only = bool(secured.get("ipv6_only"))
    is_v6_allowed = bool(secured.get("is_ipv6_traffic_allowed"))
    link_local = secured.get("link_local", True)

    secured_subnet_cats = secured.get("subnet_category_names") or []
    secured_vm_cats = secured.get("vm_category_names") or []

    if subnet_list:
        # IP path
        matched: List[str] = []
        except_match: List[str] = []
        for ip in vd["all_ips"] or []:
            if not ip or is_hostname(ip):
                continue
            if not link_local and is_link_local(ip):
                continue
            in_sub = is_ip_in_subnet_list(ip, subnet_list)
            in_exc = is_ip_in_subnet_list(ip, exception_list)
            v4 = is_ipv4(ip)
            include = False
            if ipv4_only and ipv6_only:
                include = True
            elif ipv4_only and not ipv6_only and v4:
                include = True
            elif not ipv4_only and ipv6_only and not v4:
                include = True
            elif not ipv4_only and not ipv6_only and not v4 and is_v6_allowed:
                include = True
            if in_sub and not in_exc and include:
                matched.append(ip)
            if in_sub and in_exc and include:
                except_match.append(ip)
        trace.append(f"subnet_list={subnet_list[:3]} exception={exception_list[:3]} ipv4Only={ipv4_only} ipv6Only={ipv6_only} v6Allowed={is_v6_allowed} -> matched={matched} except={except_match} for ips {vd['all_ips']}")
        if matched:
            return {"matches": True, "matchType": "ip_subnet_match", "matchedIps": matched, "trace": trace, "vnic_detail": vd, "common_projects": common}
        if except_match:
            return {"matches": True, "matchType": "exception_IP_matched", "matchedIps": except_match, "trace": trace, "vnic_detail": vd, "common_projects": common}
        return {"matches": False, "matchType": "none", "reason": "IP not in subnet_list", "trace": trace, "vnic_detail": vd, "common_projects": common, "matchedIps": []}

    # --- category path ---
    # any/any
    if "any" in [c.lower() if isinstance(c, str) else c for c in secured_subnet_cats] and "any" in [c.lower() if isinstance(c, str) else c for c in secured_vm_cats]:
        trace.append("category any/any -> allow all")
        return {"matches": True, "matchType": "any_any_match", "matchedIps": vd["all_ips"], "trace": trace, "vnic_detail": vd, "common_projects": common}

    vm_match = is_subset(secured_vm_cats, vd["vm_cats"]) if secured_vm_cats else False
    subnet_match = is_subset(secured_subnet_cats, vd["subnet_cats"]) if secured_subnet_cats else False
    trace.append(f"category: secured VM cats {secured_vm_cats[:3]} ⊆ vm {vd['vm_cats'][:3]}? {vm_match}; secured subnet cats {secured_subnet_cats[:3]} ⊆ subnet {vd['subnet_cats'][:3]}? {subnet_match}")

    if secured_subnet_cats and not secured_vm_cats:
        if subnet_match:
            return {"matches": True, "matchType": "subnet_category_match", "matchedIps": vd["all_ips"], "trace": trace, "vnic_detail": vd, "common_projects": common}
        return {"matches": False, "matchType": "none", "reason": "subnet categories not matched", "trace": trace, "vnic_detail": vd, "common_projects": common}
    if secured_vm_cats and not secured_subnet_cats:
        if vm_match:
            return {"matches": True, "matchType": "vm_category_match", "matchedIps": vd["all_ips"], "trace": trace, "vnic_detail": vd, "common_projects": common}
        return {"matches": False, "matchType": "none", "reason": "VM categories not matched", "trace": trace, "vnic_detail": vd, "common_projects": common}
    if secured_vm_cats and secured_subnet_cats:
        if vm_match and subnet_match:
            return {"matches": True, "matchType": "subnet_and_vm_category_match", "matchedIps": vd["all_ips"], "trace": trace, "vnic_detail": vd, "common_projects": common}
        return {"matches": False, "matchType": "none", "reason": "VM or subnet category not matched", "trace": trace, "vnic_detail": vd, "common_projects": common}

    return {"matches": False, "matchType": "none", "reason": "no category/IP criteria matched", "trace": trace, "vnic_detail": vd, "common_projects": common}

# ---------------------------------------------------------------------------
# Combined filter with full trace (scope + project + VM/IP)
# ---------------------------------------------------------------------------

def filter_vnics_with_trace(
    vnic_uuids: List[str],
    scope: str,
    scope_vpc_uuids: List[str] | None,
    scope_refs: List[str] | None,
    project_uuid: str,
    idf: Dict,
    secured: Dict[str, Any] | None = None,
) -> Dict:
    """
    Apply scope+project (+ optional secured category/IP filter) to candidates.

    If `secured` is provided, each VNIC is additionally evaluated through
    evaluate_vnic_against_secured so VM+IP filtering is visible.

    Returns:
      allowed, denied [{vnic, stage, reason}], trace [{vnic, ...}]
    """
    allowed: List[str] = []
    denied: List[Dict] = []
    trace: List[Dict] = []
    for vnic in vnic_uuids or []:
        vpc = vnic_vpc_uuid(vnic, idf)
        is_vlan = is_vlan_vnic(vnic, idf)
        v_cats = vnic_vpc_categories(vnic, idf)
        s_ok, s_reason = scope_allows_vnic(vnic, scope, scope_vpc_uuids, scope_refs, idf)
        p_ok, p_reason = project_allows_vnic(vnic, project_uuid, idf)
        entry: Dict[str, Any] = {
            "vnic": vnic,
            "vpc": vpc,
            "is_vlan": is_vlan,
            "vpc_cats": sorted(v_cats),
            "scope_ok": s_ok,
            "scope_reason": s_reason,
            "project_ok": p_ok,
            "project_reason": p_reason,
        }
        # VM+IP detailed path
        if secured is not None:
            ev = evaluate_vnic_against_secured(vnic, secured, idf)
            entry["vm_ip_ok"] = bool(ev.get("matches"))
            entry["vm_ip_reason"] = ev.get("matchType") or ev.get("reason") or ""
            entry["vm_ip_trace"] = ev.get("trace") or []
            entry["matched_ips"] = ev.get("matchedIps") or []
            entry["vnic_detail"] = ev.get("vnic_detail") or {}

        trace.append(entry)
        if not s_ok:
            denied.append({"vnic": vnic, "stage": "scope", "reason": s_reason, "entry": entry})
            continue
        if not p_ok:
            denied.append({"vnic": vnic, "stage": "project", "reason": p_reason, "entry": entry})
            continue
        if secured is not None and not entry.get("vm_ip_ok"):
            denied.append({"vnic": vnic, "stage": "vm_ip", "reason": entry.get("vm_ip_reason") or "VM/IP not matched", "entry": entry})
            continue
        allowed.append(vnic)
    return {"allowed": allowed, "denied": denied, "trace": trace}
