"""Rendering helper for port_set membership provenance (used by verify port_set, verify <>, trace <>)."""
from __future__ import annotations


def _fmt_eg(eg, entity_type=""):
    """Human EG block – mirrors cli._fmt_eg."""
    if not eg:
        return ""
    parts = [f"        EG: {eg.get('name')} ({eg.get('uuid')})"]
    if entity_type == "address_group":
        if eg.get("desc"):
            parts.append(f"          desc: {eg['desc']}")
        for ab in eg.get("address_blocks") or []:
            parts.append(f"          address_group: {ab.get('name')} ({ab.get('uuid')}) blocks={ab.get('blocks')}")
        return "\n".join(parts)
    if eg.get("desc"):
        parts.append(f"          desc: {eg['desc']}")
    # category-first is primary
    if eg.get("allowed_names") is not None or eg.get("allowed_refs") is not None:
        an = eg.get("allowed_names") or eg.get("allowed_refs")
        parts.append(f"          allowed: {an}  enums={eg.get('allowed_enums')}")
    if eg.get("except_names") or eg.get("except_refs"):
        en = eg.get("except_names") or eg.get("except_refs")
        parts.append(f"          except: {en}  enums={eg.get('except_enums')}")
    for ab in eg.get("address_blocks") or []:
        parts.append(f"          address_group: {ab.get('name')} ({ab.get('uuid')}) blocks={ab.get('blocks')}")
    return "\n".join(parts) if parts else ""


def portset_lines_for_port(port_name, idf, engine=None, show_hash=False):
    """Return list[str] describing all port_sets where port_name's NIC is member, with provenance.
    Shows VM_cat/subnet_cat/VPC_cat via verify_portsets._vm_full_detail, scope unique_uuid, EG details.
    If NIC is in multiple port_sets, all matching combinations are shown (deduped).
    Hash body / hash fn only when show_hash True (gated by --prompt).
    """
    if not port_name:
        return []
    try:
        from .verify_portsets import verify_port_set
        from .idf import vm_name_for_port  # noqa: F401
        result = verify_port_set(port_name, idf or {}, engine)
    except Exception as e:
        return [f"  [port_set lookup failed for {port_name}: {e}]"]
    r = {
        "port": result.get("port") or port_name,
        "port_sets": result.get("actual") or [],
        "where_member": result.get("where_member") or [],
        "vm_detail": result.get("vm_detail") or {},
        "vlan_uuid": result.get("vlan_uuid"),
        "global_uuid": result.get("global_uuid"),
        "actual": result.get("actual"),
        "verdict": result.get("verdict"),
        "reason": result.get("reason"),
    }
    lines = []
    vm_det = r.get("vm_detail") or {}
    from .render import cell
    lines.append(f"  port {r['port']}: {r.get('verdict') or ''}  member of {len(r.get('port_sets') or [])} port_set(s)")
    if vm_det:
        lines.append(f"    vm: {cell(vm_det.get('vm_name') or '-', True)}  vm_uuid: {cell(vm_det.get('vm_uuid') or '-', True)}  vnic: {cell(vm_det.get('vnic_uuid') or '-', True)}")
        if vm_det.get("vm_categories") is not None:
            lines.append(f"    VM_cat: {cell(vm_det.get('vm_categories') or [], True)}")
        if vm_det.get("subnet_name") or vm_det.get("subnet_uuid"):
            lines.append(f"    subnet: {cell(vm_det.get('subnet_name') or '-', True)}  uuid: {cell(vm_det.get('subnet_uuid') or '-', True)}")
            lines.append(f"    subnet_cat: {cell(vm_det.get('subnet_categories') or [], True)}")
        if vm_det.get("vpc_name") or vm_det.get("vpc_uuid"):
            lines.append(f"    VPC: {cell(vm_det.get('vpc_name') or '-', True)}  uuid: {cell(vm_det.get('vpc_uuid') or '-', True)}")
            lines.append(f"    VPC_cat: {cell(vm_det.get('vpc_categories') or [], True)}")
    if r.get("port_sets"):
        lines.append(f"    port_sets (actual): {cell(r['port_sets'], True)}")
    else:
        lines.append(f"    port_sets (actual): NA")
    vlan_u = r.get("vlan_uuid") or "-"
    global_u = r.get("global_uuid") or "-"
    lines.append(f"    ZK scope IDs: vlan_unique_uuid={cell(vlan_u, True)}  global_unique_uuid={cell(global_u, True)}")
    wm = r.get("where_member") or []
    if not wm:
        if r.get("port_sets"):
            lines.append(f"    combinations: (port is member but no provenance – check ZK scope UUIDs)")
        return lines
    lines.append(f"    --- combinations that produced actual port_sets where port is member ({len(wm)}) ---")
    for entry in wm:
        ps = entry.get("port_set") or ""
        provs = entry.get("provenance") or []
        det = entry.get("detail") or {}
        lines.append(f"      port_set {ps}" + (f"  vpc {det.get('vpc')}" if det.get("vpc") else ""))
        if not provs:
            lines.append(f"        (no policy provenance – orphan/stale; ZK vlan={vlan_u} global={global_u})")
            continue
        seen = set()
        uniq_provs = []
        for pr in provs:
            k = (pr.get("policy_uuid"), tuple(pr.get("refs") or []), pr.get("body"), pr.get("component_role"))
            if k not in seen:
                seen.add(k); uniq_provs.append(pr)
        for prov in uniq_provs:
            sd = prov.get("scope_detail") or {}
            scope_label = sd.get("label") or prov.get("scope")
            uniq = prov.get("unique_uuid") or sd.get("unique_uuid") or ""
            flavor = "FLEX" if prov.get("is_flex") else "APP"
            hash_path = "FLEX: MD5(Salus+unique_uuid+body)" if prov.get("is_flex") else "APP: uuid5(unique_uuid, body)"
            lines.append(f"        policy: {prov.get('policy_name')} ({prov.get('policy_uuid')})  [{flavor} policy -> {hash_path}]")
            lines.append(f"          scope: {prov.get('scope')} -> {scope_label}  unique_uuid={cell(uniq, True)}  type={prov.get('policy_type')}  mode={prov.get('mode')}  project={prov.get('project_uuid')}")
            if sd.get("vpc_names"):
                lines.append(f"          scope VPCs: {sd['vpc_names']}")
            if sd.get("scope_ref_names"):
                lines.append(f"          scope category refs: {sd['scope_ref_names']}")
            lines.append(f"          rule: {prov.get('rule_kind')} {prov.get('rule_uuid')}  is_flex={prov.get('is_flex')} ({flavor} -> {hash_path})  unique_uuid={prov.get('unique_uuid')}")
            filt = prov.get("filter") or prov.get("kind") or "port_set"
            lines.append(f"          filter: {filt}  ->  role={prov.get('component_role')}  entity_type={prov.get('entity_type')}  refs={prov.get('refs')}")
            for eg in prov.get("eg_details") or []:
                blk = _fmt_eg(eg, prov.get("entity_type") or "")
                if blk:
                    lines.append(blk)
            if show_hash and prov.get("body"):
                b = prov["body"]
                if len(b) > 240:
                    b = b[:240] + "…"
                lines.append(f"          hash body: {b}")
            if show_hash:
                _uniq = prov.get("unique_uuid") or sd.get("unique_uuid") or ""
                _refs = prov.get("refs") or []
                _etype = prov.get("entity_type") or ""
                _proj = prov.get("project_uuid") or ""
                _is_flex = bool(prov.get("is_flex"))
                lines.append(f"          hash fn: generate_port_set_id({repr(_etype)}, {repr(_refs)}, {repr(_uniq)}, {repr(_proj)}, is_flex={_is_flex})")
                lines.append("            verify (copy-paste):")
                lines.append(f"              refs={repr(_refs)}; uniq={repr(_uniq)}; et={repr(_etype)}; proj={repr(_proj)}; is_flex={_is_flex}")
                _pat_repr = repr("'[a-z0-9A-Z\\-]+'")
                if _is_flex:
                    lines.append("              import uuid as U,hashlib,re; SALUS='Salus'; ZERO='00000000-0000-0000-0000-000000000000'")
                    lines.append(f"              body='['+' '.join(sorted(refs))+']'; body=re.sub(r{_pat_repr}, lambda m: 'u'+m.group(0), body)")
                else:
                    lines.append("              import uuid,re; ZERO='00000000-0000-0000-0000-000000000000'")
                    lines.append(f"              body=str(sorted(refs)); body=re.sub(r{_pat_repr}, lambda m: 'u'+m.group(0), body)")
                lines.append("              s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(et); body=body+':'+s if et and et not in ('VM','EG') and s else body")
                lines.append("              body=body+':project:'+proj if proj and proj!=ZERO else body")
                if _is_flex:
                    lines.append("              print(str(U.UUID(bytes=hashlib.md5((SALUS+uniq+body).encode()).digest())))  # -> port_set")
                else:
                    lines.append("              print(str(uuid.uuid5(uuid.UUID(uniq), body)))  # -> port_set")
    return lines


def trace_verify_extra_block(src_port, dst_port, engine, opts, snapshot_idf=None):
    """Helper for handlers/security.verify and handlers/trace.trace to append port_set details for both endpoints.
    Returns list[str] to extend output; respects opts.prompt for hash details.
    """
    if not engine or getattr(engine, "is_ic", False):
        return []
    # load IDF
    idf = snapshot_idf
    if not idf:
        try:
            from .idf import IdfSource
            # try snapshot on opts/engine
            for src in (getattr(engine, "_snapshot_idf", None), getattr(opts, "_snapshot_idf", None) if opts else None):
                if isinstance(src, dict) and src:
                    idf = src
                    break
            if not idf or not isinstance(idf, dict) or not idf.get("virtual_network_by_uuid"):
                idf = IdfSource(snapshot_data=idf if isinstance(idf, dict) else None).load()
        except Exception:
            return []
    if not idf or not idf.get("atlas_port_by_uuid"):
        return []
    show_hash = bool(getattr(opts, "prompt", False))
    out = []
    out.append("")
    out.append("--- port_set membership (IDF, all matching combinations) ---")
    for label, pname in (("FROM", src_port), ("TO", dst_port)):
        if not pname:
            continue
        # only for real OVN ports (skip external IPs)
        try:
            out.append(f" {label} {pname}:")
            out.extend(portset_lines_for_port(pname, idf, engine, show_hash=show_hash))
        except Exception as e:
            out.append(f"  [port_set block failed for {pname}: {e}]")
    if show_hash:
        out.append("")
        out.append("  --- hash function (copy-paste to verify) ---")
        out.append("  import uuid as uuid_lib, hashlib, re")
        out.append("  ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
        out.append("  def generate_port_set_id(entity_type, refs, unique_uuid, project_uuid=None, is_flex=False):")
        out.append("      import uuid as uuid_lib, hashlib, re")
        out.append("      ZERO='00000000-0000-0000-0000-000000000000'; SALUS='Salus'")
        out.append("      refs=list(refs or [])")
        out.append("      if not unique_uuid: return '', ''")
        out.append("      if is_flex:")
        out.append("          body='['+' '.join(sorted(refs))+']'")
        out.append("          body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m: 'u'+m.group(0), body)")
        out.append("          s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type)")
        out.append("          if entity_type and entity_type not in ('VM','EG') and s: body=body+':'+s")
        out.append("          if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
        out.append("          d=hashlib.md5((SALUS+unique_uuid+body).encode()).digest()")
        out.append("          return str(uuid_lib.UUID(bytes=d)), body")
        out.append("      body=str(sorted(list(refs)))")
        out.append("      body=re.sub(r\"'[a-z0-9A-Z\\-]+'\", lambda m: 'u'+m.group(0), body)")
        out.append("      s={'VM':'kVM','SUBNET':'kSubnet','VPC':'kVPC'}.get(entity_type)")
        out.append("      if entity_type and entity_type not in ('VM','EG') and s: body=body+':'+s")
        out.append("      if project_uuid and project_uuid!=ZERO: body=body+':project:'+project_uuid")
        out.append("      return str(uuid_lib.uuid5(uuid_lib.UUID(str(unique_uuid)), body)), body")
    return out
