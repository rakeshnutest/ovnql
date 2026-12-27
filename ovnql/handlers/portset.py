"""show port_set – IDF+OVN enriched port-set inspection (Flex + App policies).

Usage:
  show port_set [NAME|UUID|port_<uuid>] [--fail] [--prompt]

- Without NAME: table of all port_sets with pass/fail verdict.
- With NAME: detailed view for that port_set, or for a port's membership
  (port_<uuid> / plain uuid / short prefix).  For a port, each port_set
  where the NIC is member is expanded.
- Flex policies: hashed via FLEX MD5(Salus+unique_uuid+body) with
  vlan/global-scope-unique-id; App policies via uuid5(unique_uuid, body).
  Every provenance is labeled [FLEX -> FLEX: MD5(...)] vs [APP -> APP: uuid5(...)].
- --fail: only show failed port_sets (verdict FAIL).
- --prompt: include copy-paste hash function and per-combination snippets.
- Both flags combine:  show port_set --fail --prompt
"""
from __future__ import annotations

from ..engine import OvnqlError
from . import arg, handler, rows_query


def _fmt_policydb(prov, prefix="      "):
    """Return lines for PolicyDB CT_Mapping label alongside rule_uuid; empty if no data."""
    summ = prov.get("policydb_summary") or ""
    rows = prov.get("policydb_rows") or []
    if not summ and not rows:
        try:
            from ..policydb import ct_label_summary, get_ct_for_rule

            ru = prov.get("rule_uuid") or ""
            if ru:
                summ = ct_label_summary(ru)
                if summ:
                    prov["policydb_summary"] = summ
                    prov["policydb_rows"] = get_ct_for_rule(ru)
                    rows = prov["policydb_rows"]
        except Exception:
            pass
    if not summ and not rows:
        return []
    from ..render import cell as _cell

    lines = []
    if summ:
        lines.append(f"{prefix}policydb: {_cell(summ, True)}")
    elif rows:
        for r in rows[:3]:
            lines.append(
                f"{prefix}policydb: label={r.get('label')} rule_name={_cell(r.get('rule_name') or '', True)} dir={_cell(r.get('direction') or '', True)} desc={_cell((r.get('description') or '')[:80], True)}"
            )
    return lines


@handler(
    arg("name", nargs="?", help="port_set UUID/name/short-prefix or port_<uuid> (if omitted: list all port_sets)"),
    arg("--fail", action="store_true", help="only show failed port_sets (verdict FAIL)"),
    arg("--prompt", action="store_true", help="include hash function / copy-paste snippets for LLM"),
)
def portset(ctx, a):
    from ..verify_portsets import (
        UUID_RE,
        collect_all_port_sets,
        generate_port_set_id,
        verify_port_set,
        fetch_unique_uuids,
        _build_eg_map,
    )
    from ..idf import IdfSource, vm_name_for_port

    # opts overrides: forest args take precedence, but cli shared --prompt/--fail also honour
    opts = ctx.opts
    want_fail = bool(a.fail or getattr(opts, "fail", False))
    want_prompt = bool(a.prompt or getattr(opts, "prompt", False))

    # load IDF – snapshot preferred, else live
    from ..cli import _snapshot_idf_data
    snap = _snapshot_idf_data(opts, ctx.engine)
    try:
        idf = IdfSource(snapshot_data=snap).load() if snap else IdfSource().load()
    except Exception:
        idf = {}
    if not idf or not idf.get("atlas_port_set_by_uuid"):
        raise OvnqlError("no IDF atlas_port_set data – IDF unavailable or no port_sets on this cluster")

    # address_group membership cache: ip -> [ag summaries]
    _ag_cache = {}
    _ag_list = []
    try:
        for ag in (idf.get("network_address_group_by_uuid") or {}).values():
            name = ag.get("name") or ""
            blocks = ag.get("ip_address_block_list") or ag.get("address_group_string") or []
            if isinstance(blocks, str):
                try:
                    import json as _js
                    parsed = _js.loads(blocks)
                    blocks = [x.get("value") or f"{x.get('ip')}/{x.get('prefix_length')}" for x in parsed if isinstance(x, dict)]
                except Exception:
                    blocks = [blocks]
            _ag_list.append({"uuid": ag.get("uuid") or "", "name": name, "blocks": blocks})
        if not _ag_list:
            for r in (idf.get("_raw") or {}).get("network_address_group") or []:
                # _raw still flattened, use same keys
                name = r.get("name") or ""
                blocks = r.get("ip_address_block_list") or []
                _ag_list.append({"uuid": r.get("uuid") or "", "name": name, "blocks": blocks})
    except Exception:
        pass

    def _ip_to_int(ip):
        try:
            parts = ip.split(".")
            if len(parts) != 4:
                return None
            n = 0
            for p in parts:
                n = (n << 8) | int(p)
            return n
        except Exception:
            return None

    def _cidr_contains(cidr, ip):
        try:
            if "/" in cidr:
                net, pref = cidr.split("/", 1)
                pref = int(pref)
            else:
                net, pref = cidr, 32
            ip_n = _ip_to_int(ip)
            net_n = _ip_to_int(net)
            if ip_n is None or net_n is None:
                return False
            mask = (0xFFFFFFFF << (32 - pref)) & 0xFFFFFFFF if pref < 32 else 0xFFFFFFFF
            return (ip_n & mask) == (net_n & mask)
        except Exception:
            return False

    def _ags_for_ips(ips):
        out = []
        for ag in _ag_list:
            for blk in ag.get("blocks") or []:
                for ip in ips or []:
                    clean_ip = ip.split("/")[0] if "/" in ip else ip
                    if _cidr_contains(blk, clean_ip):
                        out.append(ag)
                        break
                else:
                    continue
                break
        return out

    # helpers
    def _full_vnic_detail(vnic_uuid):
        """Full VM details for a vnic: vm name, ip, vm_cat, subnet, subnet_cat, VPC, VPC_cat, address_group."""
        atlas_ports = idf.get("atlas_port_by_uuid") or {}
        ap = None
        for cand in atlas_ports.values():
            if cand.get("virtual_nic_uuid") == vnic_uuid:
                ap = cand
                break
        if not ap:
            return {"vnic": vnic_uuid, "vm": "-", "vm_uuid": "", "port": "-", "ips": [], "mac": "", "vm_categories": [], "subnet_name": "", "subnet_cidr": "", "subnet_uuid": "", "subnet_categories": [], "vpc_name": "", "vpc_uuid": "", "vpc_categories": [], "address_groups": []}
        vm_uuid = ap.get("vm_uuid") or ""
        vm = (idf.get("vm_by_uuid") or {}).get(vm_uuid) or {}
        vm_name = vm.get("vm_name") or ap.get("hostname") or "-"
        port_name = f"port_{ap.get('uuid')}" if ap.get("uuid") else "-"
        ips = ap.get("ip_address_list") or ap.get("discovered_ipv4_info_list.ip_address") or []
        mac = ap.get("mac_address") or ""
        # VM categories
        vm_cats = []
        try:
            from ..idf import vm_categories_for_uuid
            vm_cats = vm_categories_for_uuid(vm_uuid, idf) or []
        except Exception:
            pass
        # subnet
        subnet_uuid = ap.get("subnet_uuid") or ""
        subnet_name = ""
        subnet_cidr = ""
        subnet_cats = []
        if subnet_uuid:
            try:
                from ..idf import subnet_info as _si
                si = _si(subnet_uuid, idf) or {}
                subnet_name = si.get("name") or ""
                subnet_cidr = si.get("cidr") or ""
                subnet_cats = si.get("categories") or []
            except Exception:
                pass
        # VPC
        vpc_name = ""
        vpc_uuid = ""
        vpc_cats = []
        try:
            from ..idf import vpc_info_for_port as _vip
            if port_name and port_name.startswith("port_"):
                vi = _vip(port_name, idf) or {}
                vpc_name = vi.get("human") or ""
                vpc_cats = vi.get("categories") or []
            if ap.get("virtual_network_uuid") and ap["virtual_network_uuid"] in (idf.get("atlas_virtual_network_by_uuid") or {}):
                vpc_uuid = ap["virtual_network_uuid"]
            elif subnet_uuid:
                try:
                    from ..idf import subnet_info as _si2
                    si2 = _si2(subnet_uuid, idf) or {}
                    vpc_uuid = si2.get("overlay") or ""
                except Exception:
                    pass
            if not vpc_cats and vpc_uuid:
                try:
                    from ..idf import vpc_info as _vi
                    vi2 = _vi(vpc_uuid, idf) or {}
                    vpc_cats = vi2.get("categories") or []
                    if not vpc_name:
                        vpc_name = vi2.get("human") or ""
                except Exception:
                    pass
        except Exception:
            pass
        ags = _ags_for_ips(ips)
        return {"vnic": vnic_uuid, "vm": vm_name, "vm_uuid": vm_uuid, "port": port_name, "ips": ips, "mac": mac, "vm_categories": vm_cats, "subnet_name": subnet_name, "subnet_cidr": subnet_cidr, "subnet_uuid": subnet_uuid, "subnet_categories": subnet_cats, "vpc_name": vpc_name, "vpc_uuid": vpc_uuid, "vpc_categories": vpc_cats, "address_groups": ags}

    def _vnic_human(vnic_uuid):
        return _full_vnic_detail(vnic_uuid)

    def _fmt_full_vnic(d, prefix="        "):
        """One vnic -> multi-line full VM details."""
        from ..render import cell as _cell
        lines = []
        lines.append(f"{prefix}vnic {d['vnic']}")
        lines.append(f"{prefix}  vm: {_cell(d.get('vm') or '-', True)}  vm_uuid: {_cell(d.get('vm_uuid') or '-', True)}  port: {_cell(d.get('port') or '-', True)}")
        if d.get("mac"):
            lines.append(f"{prefix}  mac: {_cell(d['mac'], True)}  ips: {_cell(d.get('ips') or [], True)}")
        else:
            lines.append(f"{prefix}  ips: {_cell(d.get('ips') or [], True)}")
        lines.append(f"{prefix}  VM_cat: {_cell(d.get('vm_categories') or [], True)}")
        if d.get("subnet_name") or d.get("subnet_uuid"):
            lines.append(f"{prefix}  subnet: {_cell(d.get('subnet_name') or '-', True)}  cidr: {_cell(d.get('subnet_cidr') or '-', True)}  uuid: {_cell(d.get('subnet_uuid') or '-', True)}")
            lines.append(f"{prefix}  subnet_cat: {_cell(d.get('subnet_categories') or [], True)}")
        if d.get("vpc_name") or d.get("vpc_uuid"):
            lines.append(f"{prefix}  VPC: {_cell(d.get('vpc_name') or '-', True)}  uuid: {_cell(d.get('vpc_uuid') or '-', True)}")
            lines.append(f"{prefix}  VPC_cat: {_cell(d.get('vpc_categories') or [], True)}")
        if d.get("address_groups"):
            for ag in d["address_groups"]:
                lines.append(f"{prefix}  address_group: {_cell(ag.get('name') or ag.get('uuid') or '-', True)} blocks={_cell(ag.get('blocks') or [], True)}")
        return lines

    def _fmt_action(act):
        if act is True: return "allow"
        if act is False: return "deny"
        if act is None or act == "": return "-"
        return str(act)

    def _fmt_direction(d):
        if not d: return "-"
        if str(d) == "kIn": return "inbound (kIn)"
        if str(d) == "kOut": return "outbound (kOut)"
        return str(d)

    def _fmt_services(svcs):
        if not svcs: return "-"
        parts = []
        for s in svcs:
            if s.get("service_group_uuid"):
                parts.append(f"svc_group:{s['service_group_uuid'][:8]}")
            elif s.get("protocol"):
                parts.append(s["protocol"])
            else:
                parts.append(str(s))
        return ", ".join(parts) if parts else "-"

    def _fmt_eg_details(eg_details, prefix="      "):
        from ..render import cell as _cell
        lines = []
        for ed in eg_details or []:
            if ed.get("is_category"):
                lines.append(f"{prefix}EG category: {_cell(ed.get('name') or ed.get('uuid') or '-', True)} uuid={ed.get('uuid') or '-'}")
                continue
            name = ed.get("name") or ed.get("uuid") or "UNKNOWN"
            lines.append(f"{prefix}EG: {_cell(name, True)} uuid={ed.get('uuid') or '-'} desc={_cell(ed.get('description') or '-', True)}")
            if ed.get("allowed_names") or ed.get("allowed_refs"):
                an = ed.get("allowed_names") or ed.get("allowed_refs")
                lines.append(f"{prefix}  allowed: {_cell(an, True)} enums={_cell(ed.get('allowed_enums') or [], True)}")
                if ed.get("address_blocks"):
                    for ab in ed["address_blocks"]:
                        lines.append(f"{prefix}    address_group: {_cell(ab.get('name') or ab.get('uuid') or '-', True)} blocks={_cell(ab.get('blocks') or [], True)}")
            if ed.get("except_names") or ed.get("except_refs"):
                en = ed.get("except_names") or ed.get("except_refs")
                lines.append(f"{prefix}  except: {_cell(en, True)} enums={_cell(ed.get('except_enums') or [], True)}")
                for ab in ed.get("except_address_blocks") or []:
                    lines.append(f"{prefix}    address_group: {_cell(ab.get('name') or ab.get('uuid') or '-', True)} blocks={_cell(ab.get('blocks') or [], True)}")
            if not ed.get("allowed_refs") and not ed.get("except_refs") and not ed.get("address_blocks"):
                # pure VM direct case – refs are already shown at prov level
                pass
        return lines

    def _fmt_prov_extra(prov, prefix="    "):
        """Rich policy/rule/component details for one provenance."""
        from ..render import cell as _cell
        lines = []
        # VPC / scope filters
        sd = prov.get("scope_detail") or {}
        if sd:
            vpc_names = sd.get("vpc_names") or []
            scope_ref_names = sd.get("scope_ref_names") or []
            if vpc_names:
                lines.append(f"{prefix}  scope VPCs: {_cell(vpc_names, True)}")
            if scope_ref_names:
                lines.append(f"{prefix}  scope VPC_cat: {_cell(scope_ref_names, True)}")
            if prov.get("project_uuid") and prov["project_uuid"] != "00000000-0000-0000-0000-000000000000":
                lines.append(f"{prefix}  project: {_cell(prov.get('project_uuid'), True)}")
        # inbound/outbound + action + services + secured entity
        direction = prov.get("direction") or ""
        action = prov.get("action")
        services = prov.get("services") or []
        if direction or action is not None or services:
            lines.append(f"{prefix}  inbound/outbound: {_fmt_direction(direction)}  action: {_fmt_action(action)}  services: {_fmt_services(services)}")
        # all components in rule: secured entity vs peer
        all_comps = prov.get("all_rule_components") or []
        if all_comps:
            for c in all_comps:
                role = c.get("role") or "-"
                # label secured vs peer
                role_label = role
                if role in ("secured_group", "first_secured_group", "second_secured_group"):
                    role_label = f"{role} (secured entity)"
                elif role in ("endpoint", "src_endpoint", "dest_endpoint"):
                    # endpoint direction hint
                    if direction == "kIn":
                        role_label = f"{role} (inbound peer)"
                    elif direction == "kOut":
                        role_label = f"{role} (outbound peer)"
                    else:
                        role_label = f"{role} (peer)"
                elif role == "isolation_group":
                    role_label = f"{role} (isolation group)"
                lines.append(f"{prefix}  rule component role={_cell(role_label, True)} entity_type={_cell(c.get('entity_type') or '-', True)} kind={_cell(c.get('kind') or '-', True)} refs={_cell(c.get('refs') or [], True)}")
                if c.get("port_set"):
                    lines.append(f"{prefix}    -> port_set hash: {_cell(c.get('port_set'), True)}")
                # EG details per component if not the primary one already shown
                if c.get("eg_details"):
                    # avoid duplicating primary EG details that will be shown separately – but show anyway for clarity
                    for ed in c["eg_details"]:
                        if ed.get("is_category"):
                            lines.append(f"{prefix}    category: {_cell(ed.get('name') or ed.get('uuid'), True)}")
                        elif ed.get("name") and ed.get("name") != "UNKNOWN":
                            lines.append(f"{prefix}    EG: {_cell(ed.get('name'), True)} allowed={_cell(ed.get('allowed_names') or ed.get('allowed_refs') or [], True)} except={_cell(ed.get('except_names') or ed.get('except_refs') or [], True)}")
                            for ab in ed.get("allowed_address_blocks") or ed.get("address_blocks") or []:
                                lines.append(f"{prefix}      AG (allowed): {_cell(ab.get('name'), True)} blocks={_cell(ab.get('blocks'), True)}")
                            for ab in ed.get("except_address_blocks") or []:
                                lines.append(f"{prefix}      AG (except): {_cell(ab.get('name'), True)} blocks={_cell(ab.get('blocks'), True)}")
        # EG details for the hashing component itself (primary)
        eg_details = prov.get("eg_details") or []
        if eg_details:
            # if already covered via all_comps, skip duplicate header but still ensure visibility
            has_primary = any((c.get("refs") == prov.get("refs") and c.get("role") == prov.get("component_role")) for c in all_comps)
            if not has_primary or len(all_comps) <= 1:
                lines.extend(_fmt_eg_details(eg_details, prefix=prefix+"  "))
        return lines

    # helpers for expected NIC resolution
    def _ip_match(ips, include_blocks, exclude_blocks):
        """True if vnic has at least one IP that is in allowed AND not in denied.

        Previous version incorrectly excluded a vnic that had *any* excluded IP
        even when it also had an allowed+not-excluded IP.  A vnic with
        IPs [68,88] and allowed [68/32,88/32] except [68/32] should still
        match because 88 is allowed and not excluded.
        """
        for ip in ips or []:
            clean = ip.split("/")[0]
            in_allowed = False
            for blk in include_blocks:
                if _cidr_contains(blk, clean):
                    in_allowed = True
                    break
            if not in_allowed:
                continue
            # check this IP against exclude list – if it matches an except block, skip this IP
            excluded = False
            for blk in exclude_blocks:
                if _cidr_contains(blk, clean):
                    excluded = True
                    break
            if not excluded:
                return True
        return False

    # Cache for vnic -> combined category closure (vm + vpc + subnet cats)
    _vnic_cat_closure_cache = {}

    def _vnic_categories(vnic_uuid):
        """Combined category UUIDs for a vnic: VM categories + VPC categories + subnet categories."""
        if vnic_uuid in _vnic_cat_closure_cache:
            return _vnic_cat_closure_cache[vnic_uuid]
        atlas_ports = idf.get("atlas_port_by_uuid") or {}
        ap = None
        for cand in atlas_ports.values():
            if cand.get("virtual_nic_uuid") == vnic_uuid:
                ap = cand
                break
        if not ap:
            _vnic_cat_closure_cache[vnic_uuid] = set()
            return set()
        vm_uuid = ap.get("vm_uuid") or ""
        subnet_uuid = ap.get("subnet_uuid") or ""
        vpc_uuid = ap.get("virtual_network_uuid") or ""
        # vm cats
        vm_cats = set(str(c).lower() for c in ((idf.get("vm_categories") or {}).get(vm_uuid) or []))
        # also try subnet VPC via overlay if needed
        if not vpc_uuid and subnet_uuid:
            try:
                from ..idf import subnet_info as _si_tmp
                si_tmp = _si_tmp(subnet_uuid, idf) or {}
                vpc_uuid = si_tmp.get("overlay") or ""
            except Exception:
                pass
        vpc_cats = set()
        if vpc_uuid:
            for vpc in (idf.get("atlas_virtual_network_by_uuid") or {}).values():
                if vpc.get("uuid","").lower() == vpc_uuid.lower():
                    vpc_cats = set(str(c).lower() for c in (vpc.get("category_uuid_list") or []))
                    break
            if not vpc_cats:
                try:
                    from ..idf import vpc_info as _vi_tmp
                    vi_tmp = _vi_tmp(vpc_uuid, idf) or {}
                    vpc_cats = set(str(c).lower() for c in (vi_tmp.get("category_uuids") or vi_tmp.get("categories") or []))
                except Exception:
                    pass
        subnet_cats = set()
        if subnet_uuid:
            for sub in (idf.get("virtual_network_by_uuid") or {}).values():
                if sub.get("uuid","").lower() == subnet_uuid.lower():
                    subnet_cats = set(str(c).lower() for c in (sub.get("category_uuid_list") or []))
                    break
            if not subnet_cats:
                try:
                    from ..idf import subnet_info as _si2_tmp
                    si2_tmp = _si2_tmp(subnet_uuid, idf) or {}
                    subnet_cats = set(str(c).lower() for c in (si2_tmp.get("category_uuids") or si2_tmp.get("categories") or []))
                except Exception:
                    pass
        combined = vm_cats | vpc_cats | subnet_cats
        _vnic_cat_closure_cache[vnic_uuid] = combined
        return combined

    def _all_vnics():
        return [(ap.get("virtual_nic_uuid"), ap) for ap in (idf.get("atlas_port_by_uuid") or {}).values() if ap.get("virtual_nic_uuid")]

    def _expected_nics_for_prov(prov):
        """Best-effort expected vnics for a provenance (entity_type + refs).

        Correctly handles:
        - VM refs that are actually category UUIDs (quarantine) -> category matching
        - VM refs that are real VM UUIDs -> direct
        - EG refs that resolve to VM-category EGs
        - EG refs that resolve to address-group EGs (include/exclude IP blocks)
        - Empty entity_type ("" ) with EG refs (common for App secured_group)

        Scope/project filtering is delegated to ovnql.policy_scope (separate file).
        Returns (expected_nics, note, filter_detail) where filter_detail contains
        per-VNIC how-it-filtered traces for VM and IP paths separately so the
        caller can render \"VM+IP how it filtered\".
        """
        etype = (prov.get("entity_type") or "").upper()
        refs = prov.get("refs") or []
        if not refs:
            return [], "allow_any (empty refs – expected nics not enumerable, check flex per-VPC hashing)", {}

        def _is_category_uuid(cid):
            return bool((idf.get("category_by_uuid") or {}).get(cid) or (idf.get("category_by_uuid") or {}).get(str(cid).lower()))

        def _is_vm_uuid(cid):
            return bool((idf.get("vm_by_uuid") or {}).get(cid) or (idf.get("vm_by_uuid") or {}).get(str(cid).lower()))

        # Case 1: entity_type VM but refs are category UUIDs (quarantine) – resolve via combined category closure (VM+VPC+subnet)
        if etype in ("VM", "KVM", "K_VM"):
            # distinguish: if refs look like categories, do category matching; else direct VM
            any_category = any(_is_category_uuid(r) for r in refs)
            any_vm = any(_is_vm_uuid(r) for r in refs)
            if any_category and not any_vm:
                ref_set = set(str(r).lower() for r in refs)
                expected = set()
                for vnic_uuid, _ap in _all_vnics():
                    cats = _vnic_categories(vnic_uuid)
                    if ref_set.issubset(cats):
                        expected.add(vnic_uuid)
                if expected:
                    # Apply scope/project filtering (FQDN-first, then scope+project)
                    try:
                        from ..policy_scope import filter_vnics_with_trace
                        scope_str = prov.get("scope") or ""
                        vpc_uuids = prov.get("policy_vpc_uuids") or prov.get("scope_vpc_uuids") or []
                        scope_refs = prov.get("policy_scope_refs") or prov.get("scope_refs") or []
                        project = prov.get("project_uuid") or "00000000-0000-0000-0000-000000000000"
                        raw_sorted = sorted(expected)
                        filt = filter_vnics_with_trace(raw_sorted, scope_str, vpc_uuids, scope_refs, project, idf)
                        note = ""
                        if filt.get("denied"):
                            note = "; ".join(f"{d['vnic'][:8]}:{d['reason']}" for d in filt["denied"][:3])
                            if len(filt["denied"]) > 3:
                                note += f" (+{len(filt['denied'])-3} more filtered)"
                        detail = {"raw_candidates": raw_sorted, "filter_trace": filt.get("trace") or [], "filter_denied": filt.get("denied") or [], "vm_ip_path": "VM-category+scope+project"}
                        return filt.get("allowed") or [], note, detail
                    except Exception as e:
                        return sorted(expected), f"filter error: {e}", {"raw_candidates": sorted(expected)}
                return [], "no vnic matched category filter (check VM+VPC+subnet categories closure)", {}
            # direct VM UUIDs
            out = []
            for vm_uuid in refs:
                for ap in (idf.get("atlas_port_by_uuid") or {}).values():
                    if (ap.get("vm_uuid") or "").lower() == vm_uuid.lower():
                        v = ap.get("virtual_nic_uuid")
                        if v:
                            out.append(v)
            if out:
                try:
                    from ..policy_scope import filter_vnics_with_trace
                    scope_str = prov.get("scope") or ""
                    vpc_uuids = prov.get("policy_vpc_uuids") or prov.get("scope_vpc_uuids") or []
                    scope_refs = prov.get("policy_scope_refs") or prov.get("scope_refs") or []
                    project = prov.get("project_uuid") or "00000000-0000-0000-0000-000000000000"
                    raw_sorted = sorted(set(out))
                    filt = filter_vnics_with_trace(raw_sorted, scope_str, vpc_uuids, scope_refs, project, idf)
                    note = ""
                    if filt.get("denied"):
                        note = "; ".join(f"{d['vnic'][:8]}:{d['reason']}" for d in filt["denied"][:3])
                        if len(filt["denied"]) > 3:
                            note += f" (+{len(filt['denied'])-3} more filtered)"
                    detail = {"raw_candidates": raw_sorted, "filter_trace": filt.get("trace") or [], "filter_denied": filt.get("denied") or [], "vm_ip_path": "VM-direct+scope+project"}
                    return filt.get("allowed") or [], note, detail
                except Exception as e:
                    return sorted(set(out)), f"filter error: {e}", {"raw_candidates": sorted(set(out))}
            if any_category:
                return [], "no vnic matched category filter", {}
            return sorted(set(out)), "", {}

        # Case 2: EG or empty entity_type (common for App secured_group -> EG)
        if etype in ("EG", "K_EG", "", "ADDRESS_GROUP", "SUBNET", "VPC", "KSUBNET", "KVPC") or not etype:
            # refs are EG UUIDs – resolve each EG to its membership rule (category or address_group)
            expected = set()
            notes = []
            has_address_eg = False
            has_category_eg = False
            for eg_uuid in refs:
                eg_row = (idf.get("network_entity_group_by_uuid") or {}).get(eg_uuid.lower()) or (idf.get("network_entity_group_by_uuid") or {}).get(eg_uuid)
                if not eg_row:
                    for r in (idf.get("_raw") or {}).get("network_entity_group") or []:
                        if str(r.get("uuid", "")).lower() == eg_uuid.lower():
                            eg_row = r
                            break
                if not eg_row:
                    notes.append(f"EG {eg_uuid[:8]} not found")
                    continue
                allowed = eg_row.get("allowed_entity_reference_uuids") or []
                except_refs = eg_row.get("except_entity_reference_uuids") or []
                # Detect address-group EG by checking if allowed refs resolve to address_group
                allowed_ag_blocks = []
                allowed_cats = []
                except_ag_blocks = []
                except_cats = []
                for ref in allowed:
                    ag = (idf.get("network_address_group_by_uuid") or {}).get(str(ref).lower()) or (idf.get("network_address_group_by_uuid") or {}).get(ref)
                    if ag:
                        blocks = ag.get("ip_address_block_list") or ag.get("address_group_string") or []
                        if isinstance(blocks, str):
                            try:
                                import json as _js
                                parsed = _js.loads(blocks)
                                blocks = [x.get("value") or f"{x.get('ip')}/{x.get('prefix_length')}" for x in parsed if isinstance(x, dict)]
                            except Exception:
                                blocks = [blocks]
                        allowed_ag_blocks.extend(blocks)
                    elif _is_category_uuid(ref):
                        allowed_cats.append(ref.lower())
                    else:
                        # try raw category existence
                        # unknown type – treat as not resolvable
                        pass
                for ref in except_refs:
                    ag = (idf.get("network_address_group_by_uuid") or {}).get(str(ref).lower()) or (idf.get("network_address_group_by_uuid") or {}).get(ref)
                    if ag:
                        blocks = ag.get("ip_address_block_list") or ag.get("address_group_string") or []
                        if isinstance(blocks, str):
                            try:
                                import json as _js2
                                parsed = _js2.loads(blocks)
                                blocks = [x.get("value") or f"{x.get('ip')}/{x.get('prefix_length')}" for x in parsed if isinstance(x, dict)]
                            except Exception:
                                blocks = [blocks]
                        except_ag_blocks.extend(blocks)
                    elif _is_category_uuid(ref):
                        except_cats.append(ref.lower())

                if not allowed and not except_refs:
                    notes.append("EG wildcard (no allowed refs)")
                    continue
                if allowed_ag_blocks or except_ag_blocks:
                    has_address_eg = True
                    # IP-based membership: atlas ports whose IPs intersect include minus exclude
                    for ap in (idf.get("atlas_port_by_uuid") or {}).values():
                        ips = ap.get("ip_address_list") or ap.get("discovered_ipv4_info_list.ip_address") or []
                        if _ip_match(ips, allowed_ag_blocks or ["0.0.0.0/0"], except_ag_blocks):
                            # if allowed was empty but only except, include is 0.0.0.0/0 – already handled
                            # but if allowed was specific blocks, require match there
                            # For pure include case with no exclude, _ip_match above suffices
                            v = ap.get("virtual_nic_uuid")
                            if v:
                                expected.add(v)
                elif allowed_cats or except_cats:
                    has_category_eg = True
                    allowed_set = set(c.lower() for c in allowed_cats)
                    except_set = set(c.lower() for c in except_cats)
                    for vnic_uuid, _ap in _all_vnics():
                        cats = _vnic_categories(vnic_uuid)
                        if allowed_set and not allowed_set.issubset(cats):
                            continue
                        if cats.intersection(except_set):
                            continue
                        if allowed_set or except_set:
                            expected.add(vnic_uuid)
                        else:
                            notes.append("EG no allowed categories")
                else:
                    notes.append(f"EG {eg_uuid[:8]} refs not resolvable (neither AG nor category)")
            if expected:
                # Apply scope/project filtering via separate module; keep VM vs IP path visible
                try:
                    from ..policy_scope import filter_vnics_with_trace
                    scope_str = prov.get("scope") or ""
                    vpc_uuids = prov.get("policy_vpc_uuids") or prov.get("scope_vpc_uuids") or []
                    scope_refs = prov.get("policy_scope_refs") or prov.get("scope_refs") or []
                    project = prov.get("project_uuid") or "00000000-0000-0000-0000-000000000000"
                    # Tag candidates by path for visibility before filtering
                    raw_sorted = sorted(expected)
                    # Build path hints: which candidates came from VM-category vs IP path
                    # For now we tag all as EG-derived; caller can split via trace
                    filt = filter_vnics_with_trace(raw_sorted, scope_str, vpc_uuids, scope_refs, project, idf)
                    # filt has allowed/denied/trace – trace contains per-VNIC VM_IP how it filtered
                    if filt.get("denied"):
                        note = "; ".join(f"{d['vnic'][:8]}:{d['reason']}" for d in filt["denied"][:3])
                        if len(filt["denied"]) > 3:
                            note += f" (+{len(filt['denied'])-3} more filtered)"
                    else:
                        note = ""
                    detail = {"raw_candidates": raw_sorted, "filter_trace": filt.get("trace") or [], "filter_denied": filt.get("denied") or [], "vm_ip_path": "EG->VM/IP" + ("+scope+project" if scope_str or project else "")}
                    return filt.get("allowed") or [], note, detail
                except Exception as e:
                    return sorted(expected), f"filter error: {e}", {"raw_candidates": sorted(expected)}
            # distinguish address vs category empty
            if has_address_eg:
                return [], "no port matched address-group filter (check AG blocks vs atlas_port IPs)", {}
            if has_category_eg:
                return [], "no VM matched EG category filter (check allowed/except vs vm_categories)", {}
            if notes:
                return [], "; ".join(notes), {}
            return [], "EG filter not resolvable – expected nics not enumerable", {}
        return [], f"entity_type {etype} – expected nics not applicable (not VM)", {}

    # Determine mode: is `a.name` a port_set or a port?
    target = (a.name or "").strip()
    is_port_query = False
    if target:
        low = target.lower()
        atlas_ps = idf.get("atlas_port_set_by_uuid") or {}
        # exact port_set uuid match?
        if low in atlas_ps or any(k.lower() == low for k in atlas_ps):
            is_port_query = False
        elif target.startswith("port_") or (UUID_RE.fullmatch(target) and any((ap.get("virtual_nic_uuid") or "").lower() == low for ap in (idf.get("atlas_port_by_uuid") or {}).values()) is False and low not in atlas_ps):
            # Could be port uuid that also is a port_set uuid – disambiguate by checking atlas_port
            # If target is port_<uuid> or uuid that exists as atlas_port, treat as port
            atl_ports = idf.get("atlas_port_by_uuid") or {}
            stripped = target[5:] if target.startswith("port_") else target
            if stripped.lower() in (k.lower() for k in atl_ports):
                is_port_query = True
            else:
                # also allow short prefix matching port names via OVN LSP (handled later)
                is_port_query = target.startswith("port_") or UUID_RE.fullmatch(target)
        elif len(target) >= 4 and not UUID_RE.fullmatch(target):
            # short prefix – try as port_set prefix first, else port prefix
            matches_ps = [k for k in atlas_ps if k.lower().startswith(low)]
            if matches_ps:
                # could be both; prefer port_set if unambiguous
                is_port_query = False
            else:
                is_port_query = True

    if target and is_port_query:
        # Delegate to verify_port_set path but render as show port_set for port membership
        result = verify_port_set(target, idf, ctx.engine)
        # For each actual port_set where NIC is member, enrich with expected vs atlas diff
        enriched = []
        for entry in result.get("where_member") or []:
            ps_uuid = entry.get("port_set") or ""
            atlas_ps = (idf.get("atlas_port_set_by_uuid") or {}).get(ps_uuid) or (idf.get("atlas_port_set_by_uuid") or {}).get(ps_uuid.lower()) or {}
            atlas_nics = atlas_ps.get("virtual_nic_uuid_list") or []
            provs = entry.get("provenance") or []
            # pick first provenance for expected calc (they share same hash; union for multiple)
            # expected is union across all provenances that map to this port_set
            all_expected = set()
            notes = []
            for prov in provs:
                ret = _expected_nics_for_prov(prov)
                exp = ret[0] if ret else []
                note = ret[1] if len(ret) > 1 else ""
                if exp:
                    all_expected.update(exp)
                if note:
                    notes.append(note)
            expected_list = sorted(all_expected)
            # atlas vs expected diff
            atlas_set = set(atlas_nics)
            exp_set = set(expected_list) if expected_list else set()
            missing = sorted(exp_set - atlas_set) if expected_list else []
            extra = sorted(atlas_set - exp_set) if expected_list else []
            verdict = "PASS" if not expected_list or (not missing and not extra) else "FAIL"
            # if no expected computable, verdict from original result
            if not expected_list:
                verdict = result.get("verdict") or "PASS"
            enriched.append({
                "port_set": ps_uuid,
                "port_set_name": atlas_ps.get("name") or "",
                "atlas_nics": atlas_nics,
                "atlas_nics_human": [_vnic_human(v) for v in atlas_nics],
                "expected_nics": expected_list,
                "expected_nics_human": [_vnic_human(v) for v in expected_list],
                "expected_note": "; ".join(notes) if notes else "",
                "provenance": provs,
                "missing": missing,
                "missing_human": [_vnic_human(v) for v in missing],
                "extra": extra,
                "extra_human": [_vnic_human(v) for v in extra],
                "verdict": verdict,
            })
        if want_fail:
            enriched = [e for e in enriched if e["verdict"] == "FAIL"]
        # Build rows for --match/--sort filtering (each port_set is a row)
        rows = []
        for e in enriched:
            rows.append({
                "port": result.get("port"),
                "vnic": result.get("vnic"),
                "vm": (result.get("vm_detail") or {}).get("vm_name") or "-",
                "port_set": e["port_set"],
                "port_set_name": e["port_set_name"],
                "verdict": e["verdict"],
                "expected_nics": e["expected_nics"],
                "atlas_nics": e["atlas_nics"],
                "missing": e["missing"],
                "extra": e["extra"],
            })

        def _text(rows, full=False):
            from ..render import cell
            lines = []
            r0 = result
            vm_det = r0.get("vm_detail") or {}
            vlan_u = r0.get("vlan_uuid") or "-"
            global_u = r0.get("global_uuid") or "-"
            lines.append(f"show port_set for port {r0.get('port')}: {r0.get('verdict')}  (queried port NIC member of {len(result.get('actual') or [])} port_set(s))")
            lines.append(f"  vm: {cell(vm_det.get('vm_name') or '-', True)}  vm_uuid: {cell(vm_det.get('vm_uuid') or '-', True)}  vnic: {cell(r0.get('vnic') or '-', True)}")
            if vm_det.get("vm_categories") is not None:
                lines.append(f"  VM_cat: {cell(vm_det.get('vm_categories') or [], True)}")
            if vm_det.get("subnet_name") or vm_det.get("subnet_uuid"):
                lines.append(f"  subnet: {cell(vm_det.get('subnet_name') or '-', True)}  cidr: {cell(vm_det.get('subnet_cidr') or '-', True)}  uuid: {cell(vm_det.get('subnet_uuid') or '-', True)}")
                lines.append(f"  subnet_cat: {cell(vm_det.get('subnet_categories') or [], True)}")
            if vm_det.get("vpc_name") or vm_det.get("vpc_uuid"):
                lines.append(f"  VPC: {cell(vm_det.get('vpc_name') or '-', True)}  uuid: {cell(vm_det.get('vpc_uuid') or '-', True)}")
                lines.append(f"  VPC_cat: {cell(vm_det.get('vpc_categories') or [], True)}")
            lines.append(f"  ZK scope IDs: vlan_unique_uuid={cell(vlan_u, True)}  global_unique_uuid={cell(global_u, True)}")
            lines.append("")
            if not enriched:
                lines.append("  (no port_sets matched filter; try without --fail)")
                return "\n".join(lines)
            for e in enriched:
                lines.append(f"  port_set {e['port_set']} ({e['port_set_name'] or 'no name'}): {e['verdict']}")
                # how calculated
                for prov in e["provenance"][:2]:  # show first 2 provenances (deduped in verify layer)
                    flavor = "FLEX" if prov.get("is_flex") else "APP"
                    hash_path = "FLEX: MD5(Salus+unique_uuid+body)" if prov.get("is_flex") else "APP: uuid5(unique_uuid, body)"
                    sd = prov.get("scope_detail") or {}
                    scope_label = sd.get("label") or prov.get("scope")
                    lines.append(f"    how calculated: [{flavor} -> {hash_path}]")
                    lines.append(f"      policy: {prov.get('policy_name')} ({prov.get('policy_uuid')})  scope {prov.get('scope')} -> {scope_label}  unique_uuid={cell(prov.get('unique_uuid') or sd.get('unique_uuid') or '', True)}  project={prov.get('project_uuid')}")
                    lines.append(f"      rule: {prov.get('rule_kind')} {prov.get('rule_uuid')}  entity_type={prov.get('entity_type')}  refs={prov.get('refs')}")
                    lines.extend(_fmt_policydb(prov, prefix="      "))
                    lines.extend(_fmt_prov_extra(prov, prefix="      "))
                    if want_prompt and prov.get("body"):
                        b = prov["body"]
                        if len(b) > 300:
                            b = b[:300] + "…"
                        lines.append(f"      hash body: {b}")
                if len(e["provenance"]) > 2:
                    lines.append(f"    (+{len(e['provenance'])-2} more provenances)")
                lines.append(f"    expected nics ({len(e['expected_nics'])}): {cell(e['expected_nics'], True)}")
                if e["expected_note"]:
                    lines.append(f"      note: {e['expected_note']}")
                if e["expected_nics"]:
                    _a2 = set(e["atlas_nics"])
                    for h in e["expected_nics_human"]:
                        lines.extend(_fmt_full_vnic(h, prefix="      "))
                        v = h.get("vnic") if isinstance(h, dict) else ""
                        if v in _a2:
                            lines.append(f"        → present in expected and in atlas ✓")
                        else:
                            lines.append(f"        → present in expected, missing in atlas ✗")
                        lines.append("")
                if e["verdict"] == "FAIL":
                    if e["missing"]:
                        lines.append(f"    FAIL: missing in atlas ({len(e['missing'])}): {cell(e['missing'], True)}")
                        for h in e["missing_human"]:
                            lines.extend(_fmt_full_vnic(h, prefix="        "))
                            lines.append(f"          → present in expected, missing in atlas ✗")
                            lines.append("")
                    if e["extra"]:
                        lines.append(f"    FAIL: extra in atlas   ({len(e['extra'])}): {cell(e['extra'], True)}")
                        for h in e["extra_human"]:
                            lines.extend(_fmt_full_vnic(h, prefix="        "))
                            lines.append(f"          → present in atlas, missing in expected ✗")
                            lines.append("")
                    lines.append(f"    conclusion: FAIL – port_set membership drift (see missing/extra above)  atlas {len(e['atlas_nics'])} expected {len(e['expected_nics'])}")
                else:
                    lines.append(f"    conclusion: PASS  atlas {len(e['atlas_nics'])} expected {len(e['expected_nics'])}")
                # prompt snippet per port_set
                if want_prompt:
                    for prov in e["provenance"][:1]:
                        _uniq = prov.get("unique_uuid") or ""
                        _refs = prov.get("refs") or []
                        _etype = prov.get("entity_type") or ""
                        _proj = prov.get("project_uuid") or ""
                        _is_flex = bool(prov.get("is_flex"))
                        lines.append(f"    hash fn: generate_port_set_id({repr(_etype)}, {repr(_refs)}, {repr(_uniq)}, {repr(_proj)}, is_flex={_is_flex})")
                        lines.append(f"      refs={repr(_refs)}; uniq={repr(_uniq)}; et={repr(_etype)}; proj={repr(_proj)}; is_flex={_is_flex}")
                        pat = repr("'[a-z0-9A-Z\\-]+'")
                        if _is_flex:
                            lines.append(f"      import uuid as U,hashlib,re; SALUS='Salus'; body='['+' '.join(sorted(refs))+']'; body=re.sub(r{pat}, lambda m:'u'+m.group(0), body)")
                        else:
                            lines.append(f"      import uuid,re; body=str(sorted(refs)); body=re.sub(r{pat}, lambda m:'u'+m.group(0), body)")
                lines.append("")
            if want_prompt:
                lines.append("  --- hash function (copy-paste) ---")
                lines.append("  ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
                lines.append("  def generate_port_set_id(entity_type, refs, unique_uuid, project_uuid=None, is_flex=False):")
                lines.append("      import uuid as uuid_lib, hashlib, re; ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
                lines.append("      refs=list(refs or [])")
                lines.append("      if not unique_uuid: return '', ''")
                lines.append("      if is_flex:")
                lines.append("          body='['+' '.join(sorted(refs))+']'; body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m:'u'+m.group(0), body)")
                lines.append("          s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type); body=body+':'+s if entity_type and entity_type not in ('VM','EG') and s else body")
                lines.append("          if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
                lines.append("          return str(uuid_lib.UUID(bytes=hashlib.md5((SALUS+unique_uuid+body).encode()).digest())), body")
                lines.append("      body=str(sorted(list(refs))); body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m:'u'+m.group(0), body)")
                lines.append("      s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type); body=body+':'+s if entity_type and entity_type not in ('VM','EG') and s else body")
                lines.append("      if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
                lines.append("      return str(uuid_lib.uuid5(uuid_lib.UUID(str(unique_uuid)), body)), body")
            return "\n".join(lines)

        cols = "port vnic vm port_set port_set_name verdict expected_nics atlas_nics missing extra"
        return {"names": cols.split(), "rows": rows, "text": _text, "record": False, "empty": "no port_sets matched"}

    # --- Global or single port_set mode ---
    # collect all expected port_sets with provenance
    all_info = collect_all_port_sets(idf)
    prov_map = all_info.get("provenance_map") or {}
    atlas_ps = idf.get("atlas_port_set_by_uuid") or {}

    # Build per-port_set rows
    all_ps_rows = []
    seen_uuids = set()
    # Union of atlas + expected
    all_uuids = set(k.lower() for k in atlas_ps.keys()) | set(k.lower() for k in prov_map.keys())
    # If target is a port_set uuid/name, filter to that one
    if target:
        low = target.lower()
        # try exact uuid, prefix, or name
        matched = [k for k in atlas_ps if k.lower() == low or k.lower().startswith(low) or (atlas_ps[k].get("name") or "").lower() == low or (atlas_ps[k].get("name") or "").lower().startswith(low)]
        # also expected-only (not in atlas)
        exp_matched = [k for k in prov_map if k.lower() == low or k.lower().startswith(low)]
        if matched:
            all_uuids = set(k.lower() for k in matched)
        elif exp_matched:
            all_uuids = set(k.lower() for k in exp_matched)
        else:
            # no match -> error hint
            raise OvnqlError(f"no port_set matching {target!r} (try full UUID, short prefix, or atlas_port_set name; use without arg to list all)")

    for low in sorted(all_uuids):
        # find canonical uuid casing
        canon = next((k for k in atlas_ps if k.lower() == low), next((k for k in prov_map if k.lower() == low), low))
        ps_row = atlas_ps.get(canon) or atlas_ps.get(low) or {}
        atlas_nics = ps_row.get("virtual_nic_uuid_list") or []
        # provenance for this port_set
        provs = prov_map.get(low) or prov_map.get(canon.lower()) or []
        # expected nics: union across provenances
        all_expected = set()
        notes = []
        for prov in provs:
            ret = _expected_nics_for_prov(prov)
            exp = ret[0] if ret else []
            note = ret[1] if len(ret) > 1 else ""
            if exp:
                all_expected.update(exp)
            if note:
                notes.append(note)
        expected_list = sorted(all_expected)
        atlas_set = set(atlas_nics)
        exp_set = set(expected_list) if expected_list else set()
        if expected_list:
            missing = sorted(exp_set - atlas_set)
            extra = sorted(atlas_set - exp_set)
            verdict = "PASS" if not missing and not extra else "FAIL"
            reason = ""
        elif provs and atlas_nics:
            # expected not enumerable but atlas present – hash provenance exists
            verdict = "PASS"
            reason = "hash provenance exists; expected nics not enumerable (see EG note)"
        elif provs and not atlas_nics:
            # both 0: expected 0 (no members) + atlas 0 (no entry or empty) => PASS per user requirement
            # If expected is enumerable empty set, 0==0 is consistent PASS
            verdict = "PASS"
            reason = "PASS atlas 0 expected 0 – empty set consistent (no members)"
        elif atlas_nics and not provs:
            verdict = "FAIL"
            reason = "atlas port_set has no matching policy provenance (orphan/stale)"
        else:
            verdict = "PASS"
            reason = ""
        missing = sorted(exp_set - atlas_set) if expected_list else []
        extra = sorted(atlas_set - exp_set) if expected_list else []
        row = {
            "port_set": canon,
            "port_set_name": ps_row.get("name") or "",
            "vpc": ps_row.get("virtual_network_uuid") or "",
            "atlas_nics": atlas_nics,
            "expected_nics": expected_list,
            "expected_note": "; ".join(set(notes)) if notes else "",
            "missing": missing,
            "extra": extra,
            "verdict": verdict,
            "reason": reason,
            "provenance": provs,
            "atlas_row": ps_row,
        }
        all_ps_rows.append(row)
        seen_uuids.add(low)

    if want_fail:
        all_ps_rows = [r for r in all_ps_rows if r["verdict"] == "FAIL"]

    rows = []
    for r in all_ps_rows:
        rows.append({
            "port_set": r["port_set"],
            "port_set_name": r["port_set_name"],
            "vpc": r["vpc"],
            "verdict": r["verdict"],
            "atlas_nics": r["atlas_nics"],
            "expected_nics": r["expected_nics"],
            "missing": r["missing"],
            "extra": r["extra"],
        })

    # --- helpers for detailed single-port_set rendering (matches validate_port_sets spec) ---
    def _plain(v):
        if v is None:
            return "-"
        if isinstance(v, list):
            return ", ".join(str(x) for x in v) if v else "-"
        return str(v)

    def _fmt_single_prov(prov, prefix="    "):
        lines = []
        flavor = "FLEX" if prov.get("is_flex") else "APP"
        hash_path = "FLEX: MD5(Salus+unique_uuid+body)" if prov.get("is_flex") else "APP: uuid5(unique_uuid, body)"
        sd = prov.get("scope_detail") or {}
        scope_label = sd.get("label") or prov.get("scope") or ""
        # how calculated line
        lines.append(f"{prefix}how calculated: [{flavor} -> {flavor}: {hash_path.split(': ',1)[-1] if ': ' in hash_path else hash_path}] policy {prov.get('policy_name')} ({prov.get('policy_uuid')})  rule {prov.get('rule_kind')} {prov.get('rule_uuid')}  entity_type={prov.get('entity_type') or '-'} refs={prov.get('refs')}")
        # scope VPCs
        vpc_names = sd.get("vpc_names") or []
        if vpc_names:
            lines.append(f"{prefix}  scope VPCs: {', '.join(vpc_names)}")
        elif sd.get("scope_ref_names"):
            lines.append(f"{prefix}  scope VPCs: {', '.join(sd['scope_ref_names'])}  (VPC category)")
        # inbound/outbound + action + services
        direction = prov.get("direction") or ""
        dir_human = _fmt_direction(direction)
        action_s = _fmt_action(prov.get("action"))
        svc_s = _fmt_services(prov.get("services") or [])
        lines.append(f"{prefix}  inbound/outbound: {dir_human}  action: {action_s}  services: {svc_s}")
        # rule components
        for c in (prov.get("all_rule_components") or []):
            role = c.get("role") or "-"
            # human label for role
            if role in ("secured_group", "first_secured_group", "second_secured_group"):
                role_label = f"{role} (secured entity)"
            elif role in ("endpoint", "src_endpoint", "dest_endpoint"):
                if direction == "kIn":
                    role_label = f"{role} (inbound peer)"
                elif direction == "kOut":
                    role_label = f"{role} (outbound peer)"
                else:
                    role_label = f"{role} (peer)"
            elif role == "isolation_group":
                role_label = f"{role} (isolation group)"
            else:
                role_label = role
            lines.append(f"{prefix}  rule component role={role_label} entity_type={c.get('entity_type') or '-'} kind={c.get('kind') or '-'} refs={c.get('refs') or []}")
            if c.get("port_set"):
                lines.append(f"{prefix}    -> port_set hash: {c.get('port_set')}")
            for ed in (c.get("eg_details") or []):
                if ed.get("is_category"):
                    lines.append(f"{prefix}    category: {ed.get('name') or ed.get('uuid')}")
                else:
                    if ed.get("name") and ed.get("name") != "UNKNOWN":
                        lines.append(f"{prefix}    EG: {ed.get('name')} allowed={ed.get('allowed_names') or ed.get('allowed_refs') or '-'} except={ed.get('except_names') or ed.get('except_refs') or '-'}")
                        for ab in (ed.get("allowed_address_blocks") or ed.get("address_blocks") or []):
                            lines.append(f"{prefix}      AG (allowed): {ab.get('name') or ab.get('uuid')} blocks={ab.get('blocks')}")
                        for ab in (ed.get("except_address_blocks") or []):
                            lines.append(f"{prefix}      AG (except): {ab.get('name') or ab.get('uuid')} blocks={ab.get('blocks')}")
        # also show EG details for hashing component if not already covered
        # (kept for backward compat – primary eg_details already in all_rule_components)
        return lines

    def _fmt_vnic_block(vnic_uuid, atlas_set, expected_set):
        d = _full_vnic_detail(vnic_uuid)
        lines = []
        lines.append(f"      vnic {d['vnic']}")
        lines.append(f"        vm: {d.get('vm') or '-'}  vm_uuid: {d.get('vm_uuid') or '-'}  port: {d.get('port') or '-'}")
        mac = d.get("mac") or ""
        ips = d.get("ips") or []
        if mac:
            lines.append(f"        mac: {mac}  ips: {', '.join(ips) if ips else '-'}")
        else:
            lines.append(f"        ips: {', '.join(ips) if ips else '-'}")
        lines.append(f"        VM_cat: {', '.join(d.get('vm_categories') or []) or '-'}")
        if d.get("subnet_name") or d.get("subnet_uuid"):
            lines.append(f"        subnet: {d.get('subnet_name') or '-'}  cidr: {d.get('subnet_cidr') or '-'}  uuid: {d.get('subnet_uuid') or '-'}")
            lines.append(f"        subnet_cat: {', '.join(d.get('subnet_categories') or []) or '-'}")
        if d.get("vpc_name") or d.get("vpc_uuid"):
            lines.append(f"        VPC: {d.get('vpc_name') or '-'}  uuid: {d.get('vpc_uuid') or '-'}")
            lines.append(f"        VPC_cat: {', '.join(d.get('vpc_categories') or []) or '-'}")
        for ag in (d.get("address_groups") or []):
            lines.append(f"        address_group: {ag.get('name') or ag.get('uuid')} blocks={', '.join(ag.get('blocks') or [])}")
        # presence marker
        if vnic_uuid in expected_set and vnic_uuid in atlas_set:
            lines.append(f"        → present in expected and in atlas ✓")
        elif vnic_uuid in expected_set and vnic_uuid not in atlas_set:
            lines.append(f"        → present in expected, missing in atlas ✗")
        elif vnic_uuid in atlas_set and vnic_uuid not in expected_set:
            lines.append(f"        → present in atlas, missing in expected ✗")
        else:
            lines.append(f"        → not in expected nor atlas")
        return lines

    def _text_global(rows, full=False):
        from ..render import cell
        lines = []
        if target and len(all_ps_rows) == 1:
            r = all_ps_rows[0]
            lines.append(f"{r['port_set']} ({r['port_set_name'] or 'no name'}): {r['verdict']}  atlas {len(r['atlas_nics'])} nics  expected {len(r['expected_nics'])} nics")
            for prov in r["provenance"][:3]:
                lines.extend(_fmt_single_prov(prov, prefix="    "))
                if want_prompt and prov.get("body"):
                    b = prov["body"]
                    if len(b) > 400:
                        b = b[:400] + "…"
                    lines.append(f"      hash body: {b}")
                lines.extend(_fmt_policydb(prov, prefix="      "))
            if len(r["provenance"]) > 3:
                lines.append(f"    (+{len(r['provenance'])-3} more provenances)")
            lines.append(f"    expected nics ({len(r['expected_nics'])}): {r['expected_nics']}")
            if r["expected_note"]:
                lines.append(f"      note: {r['expected_note']}")
            if r["expected_nics"]:
                _atlas_set = set(r["atlas_nics"])
                _exp_set = set(r["expected_nics"])
                for v in r["expected_nics"]:
                    lines.extend(_fmt_vnic_block(v, _atlas_set, _exp_set))
                    lines.append("")
            if r["verdict"] == "FAIL":
                if r["missing"]:
                    lines.append(f"      FAIL: missing in atlas ({len(r['missing'])}): {r['missing']}")
                    for v in r["missing"]:
                        lines.extend(_fmt_vnic_block(v, set(r["atlas_nics"]), set(r["expected_nics"])))
                        lines.append("")
                if r["extra"]:
                    lines.append(f"      FAIL: extra in atlas   ({len(r['extra'])}): {r['extra']}")
                    for v in r["extra"]:
                        lines.extend(_fmt_vnic_block(v, set(r["atlas_nics"]), set(r["expected_nics"])))
                        lines.append("")
                if r["reason"]:
                    lines.append(f"      reason: {r['reason']}")
                lines.append(f"    conclusion: FAIL  atlas {len(r['atlas_nics'])} expected {len(r['expected_nics'])}")
            else:
                lines.append(f"    conclusion: PASS  atlas {len(r['atlas_nics'])} expected {len(r['expected_nics'])} for both atlas failure or idf failure")
            if want_prompt:
                for prov in r["provenance"][:1]:
                    _uniq = prov.get("unique_uuid") or ""
                    _refs = prov.get("refs") or []
                    _etype = prov.get("entity_type") or ""
                    _proj = prov.get("project_uuid") or ""
                    _is_flex = bool(prov.get("is_flex"))
                    lines.append(f"    hash fn: generate_port_set_id({repr(_etype)}, {repr(_refs)}, {repr(_uniq)}, {repr(_proj)}, is_flex={_is_flex})")
                lines.append("")
                lines.append("    --- hash function (copy-paste) ---")
                lines.append("    ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
                lines.append("    def generate_port_set_id(entity_type, refs, unique_uuid, project_uuid=None, is_flex=False):")
                lines.append("        import uuid as uuid_lib, hashlib, re; ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
                lines.append("        refs=list(refs or [])")
                lines.append("        if not unique_uuid: return '', ''")
                lines.append("        if is_flex:")
                lines.append("            body='['+' '.join(sorted(refs))+']'; body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m:'u'+m.group(0), body)")
                lines.append("            s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type); body=body+':'+s if entity_type and entity_type not in ('VM','EG') and s else body")
                lines.append("            if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
                lines.append("            return str(uuid_lib.UUID(bytes=hashlib.md5((SALUS+unique_uuid+body).encode()).digest())), body")
                lines.append("        body=str(sorted(list(refs))); body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m:'u'+m.group(0), body)")
                lines.append("        s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type); body=body+':'+s if entity_type and entity_type not in ('VM','EG') and s else body")
                lines.append("        if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
                lines.append("        return str(uuid_lib.uuid5(uuid_lib.UUID(str(unique_uuid)), body)), body")
            return "\n".join(lines)
        # table / summary for all
        lines.append(f"show port_set: {len(all_ps_rows)} port_set(s)" + (" [--fail filtered]" if want_fail else "") + ("  --prompt" if want_prompt else ""))
        if not all_ps_rows:
            lines.append("  (no port_sets matched)")
            return "\n".join(lines)
        for r in all_ps_rows:
            lines.append("─" * 88)
            name_part = f" ({r['port_set_name']})" if r["port_set_name"] else ""
            lines.append(f"{r['port_set']}{name_part}: {r['verdict']}  atlas {len(r['atlas_nics'])} nics  expected {len(r['expected_nics'])} nics" + (f"  reason: {r['reason']}" if r["reason"] else ""))
            provs = r["provenance"]
            if provs:
                for prov in provs[:1]:
                    flavor = "FLEX" if prov.get("is_flex") else "APP"
                    hash_path = "FLEX: MD5(Salus+unique_uuid+body)" if prov.get("is_flex") else "APP: uuid5(unique_uuid, body)"
                    lines.append(f"    how calculated: [{flavor} -> {hash_path}] policy {prov.get('policy_name')} ({prov.get('policy_uuid')})  rule {prov.get('rule_kind')} {prov.get('rule_uuid')}  entity_type={prov.get('entity_type')} refs={prov.get('refs')}")
                    lines.extend(_fmt_prov_extra(prov, prefix="    "))
                    if want_prompt and prov.get("body"):
                        b = prov["body"]
                        if len(b) > 200:
                            b = b[:200] + "…"
                        lines.append(f"      hash body: {b}")
            else:
                lines.append(f"    how calculated: (no policy provenance – orphan/atlas-only)")
            lines.append(f"    expected nics ({len(r['expected_nics'])}): {r['expected_nics']}")
            if r["expected_note"]:
                lines.append(f"      note: {r['expected_note']}")
            if r["expected_nics"]:
                _atlas_set2 = set(r["atlas_nics"])
                for v in r["expected_nics"]:
                    h = _full_vnic_detail(v)
                    lines.extend(_fmt_full_vnic(h, prefix="      "))
                    if v in _atlas_set2:
                        lines.append(f"        → present in expected and in atlas ✓")
                    else:
                        lines.append(f"        → present in expected, missing in atlas ✗")
                    lines.append("")
            if r["verdict"] == "FAIL":
                if r["missing"]:
                    lines.append(f"    missing in atlas ({len(r['missing'])}): {r['missing']}")
                    for v in r["missing"]:
                        h = _full_vnic_detail(v)
                        lines.extend(_fmt_full_vnic(h, prefix="      "))
                        lines.append(f"        → present in expected, missing in atlas ✗")
                        lines.append("")
                if r["extra"]:
                    lines.append(f"    extra in atlas   ({len(r['extra'])}): {r['extra']}")
                    for v in r["extra"]:
                        h = _full_vnic_detail(v)
                        lines.extend(_fmt_full_vnic(h, prefix="      "))
                        lines.append(f"        → present in atlas, missing in expected ✗")
                        lines.append("")
                lines.append(f"    conclusion: FAIL  atlas {len(r['atlas_nics'])} expected {len(r['expected_nics'])}")
            else:
                lines.append(f"    conclusion: PASS  atlas {len(r['atlas_nics'])} expected {len(r['expected_nics'])}")
            if want_prompt and provs:
                prov = provs[0]
                lines.append(f"    hash fn: generate_port_set_id({repr(prov.get('entity_type') or '')}, {repr(prov.get('refs') or [])}, {repr(prov.get('unique_uuid') or '')}, {repr(prov.get('project_uuid') or '')}, is_flex={bool(prov.get('is_flex'))})")
            lines.append("")
        if want_prompt:
            lines.append("  --- hash function (copy-paste) ---")
            lines.append("  ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
            lines.append("  def generate_port_set_id(entity_type, refs, unique_uuid, project_uuid=None, is_flex=False):")
            lines.append("      import uuid as uuid_lib, hashlib, re; ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
            lines.append("      refs=list(refs or [])")
            lines.append("      if not unique_uuid: return '', ''")
            lines.append("      if is_flex:")
            lines.append("          body='['+' '.join(sorted(refs))+']'; body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m:'u'+m.group(0), body)")
            lines.append("          s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type); body=body+':'+s if entity_type and entity_type not in ('VM','EG') and s else body")
            lines.append("          if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
            lines.append("          return str(uuid_lib.UUID(bytes=hashlib.md5((SALUS+unique_uuid+body).encode()).digest())), body")
            lines.append("      body=str(sorted(list(refs))); body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m:'u'+m.group(0), body)")
            lines.append("      s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type); body=body+':'+s if entity_type and entity_type not in ('VM','EG') and s else body")
            lines.append("      if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
            lines.append("      return str(uuid_lib.uuid5(uuid_lib.UUID(str(unique_uuid)), body)), body")
        return "\n".join(lines)

    cols = "port_set port_set_name vpc verdict atlas_nics expected_nics missing extra"
    return {"names": cols.split(), "rows": rows, "text": _text_global, "record": False, "empty": "no port_sets"}
