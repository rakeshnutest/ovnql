"""Flow namespace mirroring flow_cli – all from IDF.

IDs from IDF (no DB deps):
  policies          -> network_security_policy      (4)
  service_groups    -> network_service_group        (544)
  address_groups    -> network_address_group        (5)
  entity_groups     -> network_entity_group         (33)
  network_functions -> service_chain / network_function (often 0 on lab; handled gracefully)

Each entity exposes:
  list [FILTER] [--policy POLICY] – table minimal (uuid + name); --policy limits to groups used by that policy
  get  [UUID|NAME] [--policy POLICY] – JSON full + cross-refs (used_by_policies etc.)

All from IDF probe/idfcli/snapshot – no Flow service dependency.
Cross-refs are derived from flat fields + decoded __zprotobuf__ (zlib+base64) UUID scan.
"""
from __future__ import annotations

import base64
import json
import re
import zlib

from ..engine import OvnqlError
from ..idf import IdfSource
from . import Query, arg, handler, rows_query

FLOW_MAP = {
    "policies": "network_security_policy",
    "policy": "network_security_policy",
    "service_groups": "network_service_group",
    "service_group": "network_service_group",
    "service-groups": "network_service_group",
    "service-group": "network_service_group",
    "services": "network_service_group",
    "address_groups": "network_address_group",
    "address_group": "network_address_group",
    "address-groups": "network_address_group",
    "address-group": "network_address_group",
    "entity_groups": "network_entity_group",
    "entity_group": "network_entity_group",
    "entity-groups": "network_entity_group",
    "entity-group": "network_entity_group",
    "network_functions": "service_chain",
    "network_function": "service_chain",
    "network-functions": "service_chain",
    "network-function": "service_chain",
    "service_chains": "service_chain",
    "service_chain": "service_chain",
    "functions": "network_function",
    "categories": "category",
    "category": "category",
    "cat": "category",
    "cats": "category",
}

IDF_TO_FLOW_TITLE = {
    "network_security_policy": "policies",
    "network_service_group": "service_groups",
    "network_address_group": "address_groups",
    "network_entity_group": "entity_groups",
    "service_chain": "network_functions",
    "network_function": "network_functions",
    "category": "categories",
}

_ZERO_UUID = "00000000-0000-0000-0000-000000000000"

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def _project_map(idf: dict) -> dict[str, str]:
    """Try to resolve project_uuid -> project name from IDF.

    On lab PCs there may be no project entities (empty), so map is empty and
    callers fall back to raw uuid / Global label.
    """
    m: dict[str, str] = {}
    # Direct project table if snapshot ever includes it
    for key in ("project_by_uuid", "projects_by_uuid", "project", "projects"):
        by = idf.get(key) if isinstance(idf, dict) else None
        if isinstance(by, dict):
            for puuid, rec in by.items():
                if isinstance(rec, dict):
                    nm = rec.get("name") or rec.get("project_name") or rec.get("display_name") or ""
                    if nm:
                        m[puuid.lower()] = nm
    # Also scan abac_entity_capability-like side table injected by IdfSource if present
    raw = idf.get("_raw", {}) if isinstance(idf, dict) else {}
    for ek, rows in list(raw.items()):
        if "project" not in ek.lower():
            continue
        if not isinstance(rows, list):
            continue
        for rec in rows:
            if not isinstance(rec, dict):
                continue
            puuid = (rec.get("uuid") or rec.get("entity_id") or rec.get("project_uuid") or "").lower()
            nm = rec.get("name") or rec.get("project_name") or ""
            if puuid and nm and puuid not in m:
                m[puuid] = nm
    return m


def _shared_str(row: dict) -> str:
    # explicit flag (SG and category)
    if "shared_with_all_projects" in row:
        v = row.get("shared_with_all_projects")
        # IDF may store as bool or int
        if isinstance(v, bool):
            return "True" if v else "False"
        if v in (0, 1, "0", "1"):
            return "True" if str(v) == "1" or v is True else "False"
        if v is None:
            # fall through to infer
            pass
        else:
            # already bool-like string?
            s = str(v).lower()
            if s in ("true", "false"):
                return s.capitalize()
    # infer from project_uuid / project_id: Global (zero) means shared/visible to all
    puuid = (row.get("project_uuid") or row.get("project_id") or "").lower()
    if not puuid or puuid == _ZERO_UUID:
        return "True"
    return "False"


def _owner_project_str(row: dict, pmap: dict[str, str]) -> str:
    puuid = (row.get("project_uuid") or row.get("project_id") or "").strip()
    if not puuid or puuid.lower() == _ZERO_UUID:
        return "Global"
    pl = puuid.lower()
    if pl in pmap:
        return pmap[pl]
    # fallback: show uuid short if no name known
    return puuid


def _visible_projects_str(row: dict, pmap: dict[str, str]) -> str:
    s = _shared_str(row)
    if s == "True":
        return "All"
    return _owner_project_str(row, pmap)


def _system_defined_str(row: dict) -> str:
    # category: system-defined if immutable or internal (platform built-in)
    if row.get("_entity_type") == "category" or "key" in row or "fq_name" in row:
        if row.get("immutable") is True or row.get("internal") is True:
            return "True"
        # fallback: category_type 3 often system internal
        if row.get("category_type") == 3:
            return "True"
        return "False"
    # for flow policies/etc fallback to False unless marked
    v = row.get("is_system_defined") or row.get("system_defined")
    if isinstance(v, bool):
        return "True" if v else "False"
    if isinstance(v, str) and v.lower() in ("true","false"):
        return v.capitalize()
    return "False"


def _snapshot_idf_data(opts, engine):
    try:
        from ..cli import _snapshot_idf_data as _sd
        return _sd(opts, engine)
    except Exception:
        return getattr(opts, "_snapshot_idf", None) or getattr(engine, "_snapshot_idf", None)


def _idf_for(ctx=None, opts=None, engine=None):
    if ctx is not None:
        opts = getattr(ctx, "opts", opts)
        engine = getattr(ctx, "engine", engine)
    snap = _snapshot_idf_data(opts, engine) if opts is not None or engine is not None else None
    try:
        if snap:
            return IdfSource(snapshot_data=snap).load()
        # demo fallback: load bundled demo_idf.json when --demo
        try:
            if opts is not None and getattr(opts, "demo", False):
                import json as _js
                from pathlib import Path as _P
                demo_idf_p = _P(__file__).parent.parent / "data" / "demo_idf.json"
                if demo_idf_p.exists():
                    raw = _js.loads(demo_idf_p.read_text())
                    idx = IdfSource(snapshot_data=raw).load()
                    if idx:
                        return idx
                    # raw may be raw entities needing flatten via flat helper
                    from ..idf.source import flatten_idf_entity as _flat
                    flat = {}
                    for k, lst in raw.items():
                        fl = [f for f in (_flat(e) for e in lst) if f]
                        if fl:
                            flat[k] = fl
                    if flat:
                        return IdfSource(snapshot_data=flat).load()
        except Exception:
            pass
        return IdfSource().load()
    except Exception:
        return {}


def _rows_for(entity_type: str, idf: dict):
    key_map = {
        "network_security_policy": "network_security_policy",
        "network_service_group": "network_service_group",
        "network_address_group": "network_address_group",
        "network_entity_group": "network_entity_group",
        "service_chain": "service_chain",
        "network_function": "network_function",
        "network_function_chain": "network_function_chain",
        "category": "category",
    }
    raw_key = key_map.get(entity_type, entity_type)
    flats = idf.get(f"{raw_key}_by_uuid") if idf else None
    if flats:
        return list(flats.values())
    if idf and isinstance(idf.get("_raw"), dict):
        cand = idf["_raw"].get(raw_key) or idf["_raw"].get(entity_type)
        if cand:
            return [r for r in cand if isinstance(r, dict) and r.get("uuid")]
    return []


def _match(rows, needle: str | None):
    if not needle:
        return rows
    n = needle.strip()
    if not n:
        return rows
    lo = n.lower()
    m = _UUID_RE.search(lo)
    if m:
        want = m.group(0).lower()
        exact = [r for r in rows if (r.get("uuid") or "").lower() == want]
        if exact:
            return exact
    toks = lo.split()
    out = []
    for r in rows:
        u = (r.get("uuid") or "").lower()
        nm = (r.get("name") or "").lower()
        desc = (r.get("description") or "").lower()
        if lo == u or lo == nm:
            out.append(r)
            continue
        if lo in u or lo in nm or lo in desc:
            out.append(r)
            continue
        if u and u in lo:
            out.append(r)
            continue
        hit = False
        for tok in toks:
            if not tok:
                continue
            if tok == u or tok == nm:
                hit = True
                break
            if tok in u or tok in nm:
                if len(tok) >= 4:
                    hit = True
                    break
        if hit:
            out.append(r)
    return out


def _decode_uuids_from_zpb(b64: str) -> set[str]:
    if not b64 or not isinstance(b64, str):
        return set()
    try:
        raw = base64.b64decode(b64)
        try:
            data = zlib.decompress(raw, 15)
        except Exception:
            data = raw
    except Exception:
        return set()
    try:
        found = _UUID_RE.findall(data.decode(errors="ignore"))
    except Exception:
        found = []
    # also scan raw bytes as latin1 fallback
    if not found:
        try:
            found = _UUID_RE.findall(data.decode("latin1", errors="ignore"))
        except Exception:
            found = []
    return set(x.lower() for x in found)


def _label(uuid: str, idf: dict, type_hint: str | None = None) -> dict:
    """Return {uuid,name} for any known flow entity, with name lookup across all flow types."""
    if not uuid:
        return {"uuid": uuid, "name": ""}
    # try specific type first
    if type_hint:
        by = idf.get(f"{type_hint}_by_uuid", {})
        if uuid in by:
            rec = by[uuid]
            nm = rec.get("fq_name") or rec.get("name") or rec.get("user_specified_name") or ""
            return {"uuid": uuid, "name": nm}
    # search all flow maps
    for key in ("network_security_policy_by_uuid", "network_address_group_by_uuid", "network_entity_group_by_uuid", "network_service_group_by_uuid", "service_chain_by_uuid", "network_function_by_uuid", "category_by_uuid"):
        by = idf.get(key, {})
        if uuid in by:
            rec = by[uuid]
            nm = rec.get("fq_name") or rec.get("name") or rec.get("user_specified_name") or ""
            return {"uuid": uuid, "name": nm}
    return {"uuid": uuid, "name": ""}


def _vpc_label(uuid: str, idf: dict) -> dict:
    if not uuid:
        return {"uuid": uuid, "name": ""}
    avn = idf.get("atlas_virtual_network_by_uuid", {}).get(uuid.lower()) or idf.get("atlas_virtual_network_by_uuid", {}).get(uuid) or {}
    if avn:
        return {"uuid": uuid, "name": avn.get("name") or uuid}
    # fallback to virtual_network name
    vn = idf.get("virtual_network_by_uuid", {}).get(uuid.lower()) or {}
    if vn:
        return {"uuid": uuid, "name": vn.get("name") or uuid}
    return {"uuid": uuid, "name": uuid}


def _build_cross_refs(idf: dict) -> dict:
    """Build forward and reverse links between policies <-> groups and categories.

    Returns dict with:
      policy_to_addr, policy_to_entity, policy_to_service, policy_to_category,
      entity_to_addr (EG references AG),
      category_to_vpcs / vpc_to_categories,
      addr_to_policies, entity_to_policies, service_to_policies, category_to_policies,
      addr_to_entity_groups (AG <- EG)
    """
    addr_uuids = set(idf.get("network_address_group_by_uuid", {}).keys())
    lower_addr = {u.lower() for u in addr_uuids}
    entity_uuids = set(idf.get("network_entity_group_by_uuid", {}).keys())
    lower_entity = {u.lower() for u in entity_uuids}
    service_uuids = set(idf.get("network_service_group_by_uuid", {}).keys())
    policy_uuids = set(idf.get("network_security_policy_by_uuid", {}).keys())
    category_uuids = set(idf.get("category_by_uuid", {}).keys())
    lower_cat = {u.lower() for u in category_uuids}

    policy_to_addr: dict[str, set[str]] = {u: set() for u in policy_uuids}
    policy_to_entity: dict[str, set[str]] = {u: set() for u in policy_uuids}
    policy_to_service: dict[str, set[str]] = {u: set() for u in policy_uuids}
    policy_to_category: dict[str, set[str]] = {u: set() for u in policy_uuids}
    entity_to_addr: dict[str, set[str]] = {u: set() for u in entity_uuids}

    # Policy -> groups via flat fields + zpb
    for puuid, p in idf.get("network_security_policy_by_uuid", {}).items():
        # flat lists (may be None) – handle generic scan for categories
        for k in ("source_address_group_uuid_list", "destination_address_group_uuid_list"):
            for v in p.get(k) or []:
                if v and v.lower() in lower_addr:
                    policy_to_addr[puuid].add(v.lower())
        for k in ("source_entity_group_uuid_list", "destination_entity_group_uuid_list", "secured_group_entity_group_uuid_list", "secured_group_entity_uuid_list"):
            for v in p.get(k) or []:
                if v and v.lower() in lower_entity:
                    policy_to_entity[puuid].add(v.lower())
                if v and v.lower() in lower_addr:
                    policy_to_addr[puuid].add(v.lower())
        # categories on policy – known keys
        for k in ("secured_group_category_uuid_list", "category_uuid_list", "category_list", "secured_category_uuid_list"):
            for v in p.get(k) or []:
                if v and v.lower() in lower_cat:
                    policy_to_category[puuid].add(v.lower())
        # generic scan any list field that contains category uuids
        for k, v in p.items():
            if isinstance(v, list):
                for elem in v:
                    if isinstance(elem, str) and elem.lower() in lower_cat:
                        policy_to_category[puuid].add(elem.lower())
        # service_group flat if present
        for k in ("service_group_uuid_list", "service_group_list", "service_uuid_list"):
            for v in p.get(k) or []:
                if v and v.lower() in {s.lower() for s in service_uuids}:
                    policy_to_service[puuid].add(v.lower())
        # zpb scan for any missing refs
        b64 = p.get("__zprotobuf__") or ""
        decoded = _decode_uuids_from_zpb(b64)
        for u in decoded:
            if u in lower_addr:
                policy_to_addr[puuid].add(u)
            elif u in lower_entity:
                policy_to_entity[puuid].add(u)
            elif u in {s.lower() for s in service_uuids}:
                policy_to_service[puuid].add(u)
            elif u in lower_cat:
                policy_to_category[puuid].add(u)

    # EntityGroup -> AddressGroup via flat allowed/except + zpb
    for euuid, eg in idf.get("network_entity_group_by_uuid", {}).items():
        for k in ("allowed_entity_reference_uuids", "except_entity_reference_uuids"):
            for v in eg.get(k) or []:
                if v and v.lower() in lower_addr:
                    entity_to_addr[euuid].add(v.lower())
        b64 = eg.get("__zprotobuf__") or ""
        decoded = _decode_uuids_from_zpb(b64)
        for u in decoded:
            if u in lower_addr:
                entity_to_addr[euuid].add(u)

    # Category <-> Subnet/VPC via abac_entity_capability + direct entity lists
    vpc_to_categories: dict[str, set[str]] = {}
    subnet_to_categories: dict[str, set[str]] = {}
    category_to_vpcs: dict[str, set[str]] = {u.lower(): set() for u in category_uuids}
    category_to_subnets: dict[str, set[str]] = {u.lower(): set() for u in category_uuids}
    category_to_entities: dict[str, set[str]] = {u.lower(): set() for u in category_uuids}  # generic all kinds
    abac = idf.get("abac_by_kind_id", {}) or {}
    atlas_vn_set = {k.lower() for k in idf.get("atlas_virtual_network_by_uuid", {})}
    virt_vn_set = {k.lower() for k in idf.get("virtual_network_by_uuid", {})}
    for (kind, kind_id), cat_list in abac.items():
        if not cat_list:
            continue
        kid = kind_id.lower()
        for c in cat_list:
            if not c or c.lower() not in lower_cat:
                continue
            cl = c.lower()
            category_to_entities.setdefault(cl, set()).add(kid)
            if kind in ("virtual_network", "subnet"):
                if kid in atlas_vn_set:
                    vpc_to_categories.setdefault(kid, set()).add(cl)
                    category_to_vpcs.setdefault(cl, set()).add(kid)
                elif kid in virt_vn_set:
                    subnet_to_categories.setdefault(kid, set()).add(cl)
                    category_to_subnets.setdefault(cl, set()).add(kid)
                else:
                    category_to_subnets.setdefault(cl, set()).add(kid)
            elif kind == "vm":
                pass
    for vpc_id, cats in (idf.get("vpc_categories") or {}).items():
        for c in cats or []:
            if c and c.lower() in lower_cat:
                cl = c.lower()
                vl = vpc_id.lower()
                vpc_to_categories.setdefault(vl, set()).add(cl)
                category_to_vpcs.setdefault(cl, set()).add(vl)
                category_to_entities.setdefault(cl, set()).add(vl)
    # direct lists on entities (authoritative for subnet/VPC tagging)
    for avn_uuid, avn in idf.get("atlas_virtual_network_by_uuid", {}).items():
        for c in avn.get("category_uuid_list") or []:
            if c and c.lower() in lower_cat:
                cl = c.lower()
                category_to_vpcs.setdefault(cl, set()).add(avn_uuid.lower())
                vpc_to_categories.setdefault(avn_uuid.lower(), set()).add(cl)
                category_to_entities.setdefault(cl, set()).add(avn_uuid.lower())
    for vn_uuid, vn in idf.get("virtual_network_by_uuid", {}).items():
        overlay = (vn.get("overlay_network_uuid") or "").lower()
        for c in vn.get("category_uuid_list") or []:
            if c and c.lower() in lower_cat:
                cl = c.lower()
                category_to_subnets.setdefault(cl, set()).add(vn_uuid.lower())
                subnet_to_categories.setdefault(vn_uuid.lower(), set()).add(cl)
                category_to_entities.setdefault(cl, set()).add(vn_uuid.lower())
                # also propagate to VPC via overlay so category->VPC transitive via subnet
                if overlay and overlay in {k.lower() for k in idf.get("atlas_virtual_network_by_uuid", {})}:
                    category_to_vpcs.setdefault(cl, set()).add(overlay)
                    vpc_to_categories.setdefault(overlay, set()).add(cl)

    # VPC <-> Subnet link via overlay_network_uuid
    vpc_to_subnets: dict[str, set[str]] = {u.lower(): set() for u in idf.get("atlas_virtual_network_by_uuid", {})}
    subnet_to_vpc: dict[str, str] = {}
    for vn_uuid, vn in idf.get("virtual_network_by_uuid", {}).items():
        ov = (vn.get("overlay_network_uuid") or "").lower()
        if ov:
            vpc_to_subnets.setdefault(ov, set()).add(vn_uuid.lower())
            subnet_to_vpc[vn_uuid.lower()] = ov

    # Policy -> VPC scope (field vpc_uuid or list vpc_uuid_list)
    policy_to_vpc: dict[str, set[str]] = {u: set() for u in policy_uuids}
    vpc_to_policies: dict[str, set[str]] = {u.lower(): set() for u in idf.get("atlas_virtual_network_by_uuid", {})}
    for puuid, p in idf.get("network_security_policy_by_uuid", {}).items():
        # single vpc_uuid or list
        for k in ("vpc_uuid", "vpc_id", "overlay_network_uuid"):
            v = p.get(k)
            if isinstance(v, str) and v and v.lower() in {x.lower() for x in idf.get("atlas_virtual_network_by_uuid", {})}:
                policy_to_vpc[puuid].add(v.lower())
                vpc_to_policies.setdefault(v.lower(), set()).add(puuid)
            elif isinstance(v, list):
                for elem in v:
                    if isinstance(elem, str) and elem.lower() in {x.lower() for x in idf.get("atlas_virtual_network_by_uuid", {})}:
                        policy_to_vpc[puuid].add(elem.lower())
                        vpc_to_policies.setdefault(elem.lower(), set()).add(puuid)
        for k in ("vpc_uuid_list", "vpc_list", "vpc_ids"):
            for elem in p.get(k) or []:
                if isinstance(elem, str) and elem.lower() in {x.lower() for x in idf.get("atlas_virtual_network_by_uuid", {})}:
                    policy_to_vpc[puuid].add(elem.lower())
                    vpc_to_policies.setdefault(elem.lower(), set()).add(puuid)
        # generic scan any string field that looks like VPC uuid
        for k2, v2 in p.items():
            if isinstance(v2, str) and v2.lower() in {x.lower() for x in idf.get("atlas_virtual_network_by_uuid", {})} and k2 not in ("uuid",):
                # avoid false positives – only if key mentions vpc/overlay
                if "vpc" in k2.lower() or "overlay" in k2.lower():
                    policy_to_vpc[puuid].add(v2.lower())
                    vpc_to_policies.setdefault(v2.lower(), set()).add(puuid)

    # Reverse maps (address/entity/service -> policies)
    addr_to_policies: dict[str, set[str]] = {u.lower(): set() for u in addr_uuids}
    for puuid, addrs in policy_to_addr.items():
        for a in addrs:
            addr_to_policies.setdefault(a, set()).add(puuid)
    entity_to_policies: dict[str, set[str]] = {u.lower(): set() for u in entity_uuids}
    for puuid, ents in policy_to_entity.items():
        for e in ents:
            entity_to_policies.setdefault(e, set()).add(puuid)
    service_to_policies: dict[str, set[str]] = {u.lower(): set() for u in service_uuids}
    for puuid, svcs in policy_to_service.items():
        for s in svcs:
            service_to_policies.setdefault(s, set()).add(puuid)
    # category -> policies direct from policy refs
    category_to_policies: dict[str, set[str]] = {u.lower(): set() for u in category_uuids}
    for puuid, cats in policy_to_category.items():
        for c in cats:
            category_to_policies.setdefault(c, set()).add(puuid)
    # transitive: category tagged on subnet/VPC whose VPC is policy scope
    for cl in list(category_uuids):
        cll = cl.lower()
        related_vpcs = set(category_to_vpcs.get(cll, set()))
        for sub in category_to_subnets.get(cll, set()):
            ov = subnet_to_vpc.get(sub.lower())
            if ov:
                related_vpcs.add(ov.lower())
        for vpc in related_vpcs:
            for pol in vpc_to_policies.get(vpc.lower(), set()):
                category_to_policies.setdefault(cll, set()).add(pol)
    addr_to_entity_groups: dict[str, set[str]] = {u.lower(): set() for u in addr_uuids}
    for euuid, addrs in entity_to_addr.items():
        for a in addrs:
            addr_to_entity_groups.setdefault(a, set()).add(euuid)

    # Indirect: AG -> EG -> Policy (covers App and Flex where policy refs EG that refs AG)
    addr_to_policies_via_eg: dict[str, set[str]] = {u.lower(): set() for u in addr_uuids}
    for auuid, egs in addr_to_entity_groups.items():
        for eg in egs:
            for pol in entity_to_policies.get(eg, set()):
                addr_to_policies_via_eg.setdefault(auuid, set()).add(pol)
    # Combined AG -> Policy (direct + via EG) – this is what `policy` on AG should show
    addr_to_policies_all: dict[str, set[str]] = {}
    for auuid in addr_uuids:
        al = auuid.lower()
        s = set()
        s.update(addr_to_policies.get(al, set()))
        s.update(addr_to_policies_via_eg.get(al, set()))
        addr_to_policies_all[al] = s

    return {
        "policy_to_addr": policy_to_addr,
        "policy_to_entity": policy_to_entity,
        "policy_to_service": policy_to_service,
        "policy_to_category": policy_to_category,
        "policy_to_vpc": policy_to_vpc,
        "entity_to_addr": entity_to_addr,
        "vpc_to_categories": vpc_to_categories,
        "subnet_to_categories": subnet_to_categories,
        "category_to_vpcs": category_to_vpcs,
        "category_to_subnets": category_to_subnets,
        "category_to_entities": category_to_entities,
        "vpc_to_subnets": vpc_to_subnets,
        "subnet_to_vpc": subnet_to_vpc,
        "vpc_to_policies": vpc_to_policies,
        "addr_to_policies": addr_to_policies,
        "addr_to_policies_via_eg": addr_to_policies_via_eg,
        "addr_to_policies_all": addr_to_policies_all,
        "entity_to_policies": entity_to_policies,
        "service_to_policies": service_to_policies,
        "category_to_policies": category_to_policies,
        "addr_to_entity_groups": addr_to_entity_groups,
    }


def _policies_matching(filter_str: str | None, idf: dict) -> set[str]:
    if not filter_str:
        return set()
    rows = list(idf.get("network_security_policy_by_uuid", {}).values())
    matched = _match(rows, filter_str)
    return set(r.get("uuid", "").lower() for r in matched if r.get("uuid"))


def _attach_sharing(enriched: dict, idf: dict) -> dict:
    pmap = _project_map(idf)
    enriched["shared"] = _shared_str(enriched)
    enriched["owner_project"] = _owner_project_str(enriched, pmap)
    enriched["visible_projects"] = _visible_projects_str(enriched, pmap)
    return enriched


def _enrich_policy(row: dict, idf: dict, xref: dict) -> dict:
    puuid = (row.get("uuid") or "").lower()
    addrs = sorted(xref["policy_to_addr"].get(puuid, set()))
    ents = sorted(xref["policy_to_entity"].get(puuid, set()))
    svcs = sorted(xref["policy_to_service"].get(puuid, set()))
    cats = sorted(xref.get("policy_to_category", {}).get(puuid, set()))
    vpcs = sorted(xref.get("policy_to_vpc", {}).get(puuid, set()))
    enriched = dict(row)
    enriched["references_address_groups"] = [_label(a, idf, "network_address_group") for a in addrs]
    enriched["references_entity_groups"] = [_label(e, idf, "network_entity_group") for e in ents]
    enriched["references_service_groups"] = [_label(s, idf, "network_service_group") for s in svcs]
    enriched["references_categories"] = [_label(c, idf, "category") for c in cats]
    enriched["references_vpcs"] = [_vpc_label(v, idf) for v in vpcs]
    enriched["scope_vpcs"] = [_vpc_label(v, idf) for v in vpcs]
    # also expose subnets under scope VPCs for completeness
    subnets = []
    for vpc in vpcs:
        for sn in sorted(xref.get("vpc_to_subnets", {}).get(vpc.lower(), set())):
            subnets.append(_subnet_label(sn, idf))
    if subnets:
        enriched["scope_subnets"] = subnets
    return _attach_sharing(enriched, idf)


def _enrich_address_group(row: dict, idf: dict, xref: dict) -> dict:
    auuid = (row.get("uuid") or "").lower()
    # For AG, show all policies that use it – direct + via EG (covers App and Flex)
    pols = sorted(xref.get("addr_to_policies_all", xref["addr_to_policies"]).get(auuid, set()))
    # Also include via-EG breakdown for clarity (flex often goes AG->EG->Policy)
    pols_via_eg = sorted(xref.get("addr_to_policies_via_eg", {}).get(auuid, set()))
    egs = sorted(xref["addr_to_entity_groups"].get(auuid, set()))
    enriched = dict(row)
    enriched["used_by_policies"] = [_label(p, idf, "network_security_policy") for p in pols]
    if pols_via_eg:
        enriched["used_by_policies_via_eg"] = [_label(p, idf, "network_security_policy") for p in pols_via_eg]
    enriched["used_by_entity_groups"] = [_label(e, idf, "network_entity_group") for e in egs]
    return _attach_sharing(enriched, idf)


def _enrich_entity_group(row: dict, idf: dict, xref: dict) -> dict:
    euuid = (row.get("uuid") or "").lower()
    pols = sorted(xref["entity_to_policies"].get(euuid, set()))
    addrs = sorted(xref["entity_to_addr"].get(euuid, set()))
    enriched = dict(row)
    enriched["used_by_policies"] = [_label(p, idf, "network_security_policy") for p in pols]
    enriched["references_address_groups"] = [_label(a, idf, "network_address_group") for a in addrs]
    return _attach_sharing(enriched, idf)


def _enrich_service_group(row: dict, idf: dict, xref: dict) -> dict:
    suuid = (row.get("uuid") or "").lower()
    pols = sorted(xref["service_to_policies"].get(suuid, set()))
    enriched = dict(row)
    enriched["used_by_policies"] = [_label(p, idf, "network_security_policy") for p in pols]
    return _attach_sharing(enriched, idf)


def _subnet_label(uuid: str, idf: dict) -> dict:
    if not uuid:
        return {"uuid": uuid, "name": ""}
    vn = idf.get("virtual_network_by_uuid", {}).get(uuid.lower()) or idf.get("virtual_network_by_uuid", {}).get(uuid) or {}
    if vn:
        return {"uuid": uuid, "name": vn.get("name") or uuid}
    return {"uuid": uuid, "name": uuid}


def _enrich_category(row: dict, idf: dict, xref: dict) -> dict:
    cuuid = (row.get("uuid") or "").lower()
    pols = sorted(xref.get("category_to_policies", {}).get(cuuid, set()) or xref.get("category_to_policies", {}).get(cuuid.lower(), set()))
    vpcs = sorted(xref.get("category_to_vpcs", {}).get(cuuid, set()) or xref.get("category_to_vpcs", {}).get(cuuid.lower(), set()))
    subnets = sorted(xref.get("category_to_subnets", {}).get(cuuid, set()) or xref.get("category_to_subnets", {}).get(cuuid.lower(), set()))
    enriched = dict(row)
    enriched["used_by_policies"] = [_label(p, idf, "network_security_policy") for p in pols]
    enriched["used_by_vpcs"] = [_vpc_label(v, idf) for v in vpcs]
    enriched["used_by_subnets"] = [_subnet_label(s, idf) for s in subnets]
    # legacy alias for user request “subnet”
    enriched["used_by_subnet"] = enriched["used_by_subnets"]
    enriched["shared"] = _shared_str(enriched)
    enriched["owner_project"] = _owner_project_str(enriched, _project_map(idf))
    enriched["visible_projects"] = _visible_projects_str(enriched, _project_map(idf))
    enriched["system_defined"] = _system_defined_str(enriched)
    # keep fq_name friendly
    if not enriched.get("name") and enriched.get("fq_name"):
        enriched["name"] = enriched["fq_name"]
    return enriched


def _filter_by_policy(rows: list[dict], entity_type: str, policy_filter: str | None, idf: dict, xref: dict) -> list[dict]:
    if not policy_filter:
        return rows
    wanted_policies = _policies_matching(policy_filter, idf)
    if not wanted_policies:
        # policy filter matched nothing -> return empty (caller will show empty message)
        return []
    keep_uuids: set[str] = set()
    if entity_type == "network_address_group":
        for p in wanted_policies:
            keep_uuids.update(xref["policy_to_addr"].get(p, set()))
            # Also include AGs that are referenced via EGs of this policy (flex and app indirection)
            for eg_uuid in xref["policy_to_entity"].get(p, set()):
                keep_uuids.update(xref["entity_to_addr"].get(eg_uuid, set()))
    elif entity_type == "network_entity_group":
        for p in wanted_policies:
            keep_uuids.update(xref["policy_to_entity"].get(p, set()))
    elif entity_type == "network_service_group":
        for p in wanted_policies:
            keep_uuids.update(xref["policy_to_service"].get(p, set()))
    elif entity_type == "category":
        for p in wanted_policies:
            keep_uuids.update(xref.get("policy_to_category", {}).get(p, set()))
            # also categories that tag a subnet/VPC scoped by this policy
            for vpc in xref.get("policy_to_vpc", {}).get(p, set()):
                keep_uuids.update(xref.get("vpc_to_categories", {}).get(vpc.lower(), set()))
                for sub in xref.get("vpc_to_subnets", {}).get(vpc.lower(), set()):
                    keep_uuids.update(xref.get("subnet_to_categories", {}).get(sub.lower(), set()))
    else:
        return rows
    return [r for r in rows if (r.get("uuid") or "").lower() in keep_uuids]


# ---- generic factories with --policy support ----

def _make_list(entity_type: str):
    def _fn(ctx, a):
        idf = _idf_for(ctx)
        if not idf:
            raise OvnqlError(f"IDF not available – cannot show flow {IDF_TO_FLOW_TITLE.get(entity_type, entity_type)} (live idfcli/probe missing and no snapshot IDF)")
        rows = _rows_for(entity_type, idf)
        policy_filter = getattr(a, "policy", None) or getattr(a, "policy_filter", None)
        if policy_filter == "__BARE__":
            policy_filter = None
        # only apply --policy for group types + categories
        if policy_filter and entity_type in ("network_address_group", "network_entity_group", "network_service_group", "category"):
            xref = _build_cross_refs(idf)
            rows = _filter_by_policy(rows, entity_type, policy_filter, idf, xref)
        needle = getattr(a, "filter", None) or getattr(a, "name", None)
        if entity_type == "category" and needle:
            # category names are fq_name like "pc1_subnet_cat/inbound_sub_cat";
            # _match only checks name/uuid, so match fq_name/key/value explicitly
            lo = needle.strip().lower()
            want_uuid = _UUID_RE.search(lo)
            if want_uuid:
                want = want_uuid.group(0).lower()
                exact = [r for r in rows if (r.get("uuid") or "").lower() == want]
                if exact:
                    rows = exact
                else:
                    # fall through to fuzzy fq_name match
                    rows = [r for r in rows if lo in (r.get("fq_name") or "").lower() or lo in (r.get("name") or "").lower() or lo in (r.get("uuid") or "").lower()]
            else:
                # fuzzy substring on fq_name, name, key, uuid
                rows = [r for r in rows if lo == (r.get("fq_name") or "").lower() or lo == (r.get("name") or "").lower() or lo in (r.get("fq_name") or "").lower() or lo in (r.get("name") or "").lower() or lo in (r.get("key") or "").lower() or lo in (r.get("value") or "").lower() or lo in (r.get("uuid") or "").lower()]
        else:
            rows = _match(rows, needle)
        pmap = _project_map(idf)
        if entity_type == "category":
            xref = _build_cross_refs(idf)
            table_rows = []
            for r in sorted(rows, key=lambda x: (x.get("fq_name") or x.get("name") or "", x.get("uuid") or "")):
                fq = r.get("fq_name") or r.get("name") or ""
                cuuid = (r.get("uuid") or "").lower()
                pols = xref.get("category_to_policies", {}).get(cuuid, set())
                subnets = xref.get("category_to_subnets", {}).get(cuuid, set())
                vpcs = xref.get("category_to_vpcs", {}).get(cuuid, set())
                # friendly names for table (truncate)
                pol_names = ", ".join(_label(p, idf).get("name") or p[:8] for p in sorted(pols)[:3])
                if len(pols) > 3:
                    pol_names += f" +{len(pols)-3} more"
                subnet_names = ", ".join(_subnet_label(s, idf).get("name") or s[:8] for s in sorted(subnets)[:3])
                if len(subnets) > 3:
                    subnet_names += f" +{len(subnets)-3} more"
                vpc_names = ", ".join(_vpc_label(v, idf).get("name") or v[:8] for v in sorted(vpcs)[:2])
                if len(vpcs) > 2:
                    vpc_names += f" +{len(vpcs)-2} more"
                table_rows.append({
                    "uuid": r.get("uuid") or "",
                    "name": fq,
                    "shared": _shared_str(r),
                    "owner_project": _owner_project_str(r, pmap),
                    "visible_projects": _visible_projects_str(r, pmap),
                    "system_defined": _system_defined_str(r),
                    "subnets": subnet_names or "-",
                    "vpcs": vpc_names or "-",
                    "policies": pol_names or "-",
                })
            cols = "uuid name shared owner_project visible_projects system_defined subnets vpcs policies"
            spec = {"uuid": "TEXT", "name": "TEXT", "shared": "TEXT", "owner_project": "TEXT", "visible_projects": "TEXT", "system_defined": "TEXT", "subnets": "TEXT", "vpcs": "TEXT", "policies": "TEXT"}
            if not table_rows:
                title = IDF_TO_FLOW_TITLE.get(entity_type, entity_type)
                if policy_filter:
                    extra = f" (policy {policy_filter!r} matched none)"
                    return rows_query(spec, [], columns=cols, empty=f"no {title} used by policy {policy_filter!r}{extra if needle else ''}" if not needle else f"no {title} (IDF empty or filter {needle!r} matched none){extra}")
                return rows_query(spec, [], columns=cols, empty=f"no {title} (IDF empty or filter {needle!r} matched none)")
            return rows_query(spec, table_rows, columns=cols, empty="no rows")
        table_rows = []
        for r in sorted(rows, key=lambda x: (x.get("name") or "", x.get("uuid") or "")):
            table_rows.append({
                "uuid": r.get("uuid") or "",
                "name": r.get("name") or "",
                "shared": _shared_str(r),
                "owner_project": _owner_project_str(r, pmap),
                "visible_projects": _visible_projects_str(r, pmap),
            })
        cols = "uuid name shared owner_project visible_projects"
        spec = {"uuid": "TEXT", "name": "TEXT", "shared": "TEXT", "owner_project": "TEXT", "visible_projects": "TEXT"}
        if not table_rows:
            title = IDF_TO_FLOW_TITLE.get(entity_type, entity_type)
            if policy_filter:
                extra = f" (policy {policy_filter!r} matched none)"
                return rows_query(spec, [], columns=cols, empty=f"no {title} used by policy {policy_filter!r}{extra if needle else ''}" if not needle else f"no {title} (IDF empty or filter {needle!r} matched none){extra}")
            return rows_query(spec, [], columns=cols, empty=f"no {title} (IDF empty or filter {needle!r} matched none)")
        return rows_query(spec, table_rows, columns=cols, empty="no rows")
    if entity_type == "network_security_policy":
        _fn.args = [arg("filter", nargs="?", help="uuid, name or substring to filter")]
    else:
        _fn.args = [
            arg("filter", nargs="?", help="uuid, name or substring to filter"),
            arg("--policy", dest="policy", nargs="?", const="__BARE__", metavar="POLICY", help="only show groups used by this policy (name/uuid substring); bare 'policy' shows all linked policies/EGs – use 'policy' not '--policy'"),
        ]
    return _fn


def _make_get(entity_type: str):
    def _fn(ctx, a):
        idf = _idf_for(ctx)
        if not idf:
            raise OvnqlError(f"IDF not available – cannot get flow {IDF_TO_FLOW_TITLE.get(entity_type, entity_type)}")
        raw_policy = getattr(a, "policy", None) or getattr(a, "policy_filter", None)
        has_policy_flag = raw_policy is not None
        policy_filter = raw_policy
        # bare policy without value should not filter, just enrich (show used_by)
        if policy_filter == "__BARE__":
            policy_filter = None
        if policy_filter and entity_type in ("network_address_group", "network_entity_group", "network_service_group", "category"):
            xref_pf = _build_cross_refs(idf)
            rows = _rows_for(entity_type, idf)
            rows = _filter_by_policy(rows, entity_type, policy_filter, idf, xref_pf)
            if not rows:
                raise OvnqlError(f"no {IDF_TO_FLOW_TITLE.get(entity_type, entity_type)} used by policy matching {policy_filter!r}")
        else:
            rows = _rows_for(entity_type, idf)
        needle = getattr(a, "filter", None) or getattr(a, "name", None) or getattr(a, "uuid", None) or getattr(a, "id", None)
        if needle:
            exact = [r for r in rows if r.get("uuid") == needle or r.get("uuid","").lower() == needle.lower() or r.get("name") == needle or r.get("fq_name") == needle]
            if exact:
                rows = exact
            else:
                if entity_type == "category":
                    lo = needle.strip().lower()
                    rows = [r for r in rows if lo == (r.get("fq_name") or "").lower() or lo == (r.get("name") or "").lower() or lo in (r.get("fq_name") or "").lower() or lo in (r.get("name") or "").lower() or lo in (r.get("key") or "").lower() or lo in (r.get("value") or "").lower() or lo in (r.get("uuid") or "").lower()]
                else:
                    rows = _match(rows, needle)
            if not rows:
                # include policy hint in error
                hint = f" (and policy {policy_filter!r})" if policy_filter else ""
                raise OvnqlError(f"no {IDF_TO_FLOW_TITLE.get(entity_type, entity_type)} matching {needle!r}{hint}")
        # Enrich for JSON output – applies to all types
        xref = _build_cross_refs(idf)
        enriched_rows = []
        for r in rows:
            if entity_type == "network_security_policy":
                enriched_rows.append(_enrich_policy(r, idf, xref))
            elif entity_type == "network_address_group":
                enriched_rows.append(_enrich_address_group(r, idf, xref))
            elif entity_type == "network_entity_group":
                enriched_rows.append(_enrich_entity_group(r, idf, xref))
            elif entity_type == "network_service_group":
                enriched_rows.append(_enrich_service_group(r, idf, xref))
            elif entity_type == "category":
                enriched_rows.append(_enrich_category(r, idf, xref))
            elif entity_type in ("service_chain", "network_function"):
                # network functions: show which policies reference them if any (unlikely)
                enriched_rows.append(dict(r))
            else:
                enriched_rows.append(dict(r))
        rows = enriched_rows

        # Concise view when `policy` flag is used on get: just linked policies (+ EGs for AG)
        # Now also shows shared/owner/visible for queried entity and each listed entity.
        if has_policy_flag and needle and len(rows) == 1:
            single = rows[0]
            pmap = _project_map(idf)

            def _row_for_uuid(uuid: str, hint: str | None = None):
                if not uuid:
                    return None
                ul = uuid.lower()
                # search hinted map first
                if hint:
                    by = idf.get(f"{hint}_by_uuid", {})
                    if ul in by:
                        return by[ul]
                for k in ("network_security_policy_by_uuid", "network_entity_group_by_uuid", "network_address_group_by_uuid", "network_service_group_by_uuid", "service_chain_by_uuid", "network_function_by_uuid", "category_by_uuid", "atlas_virtual_network_by_uuid", "virtual_network_by_uuid"):
                    by = idf.get(k, {})
                    if ul in by:
                        return by[ul]
                return None

            def _detail_suffix(uuid: str, hint: str | None = None) -> str:
                row = _row_for_uuid(uuid, hint)
                if not row:
                    return ""
                return f" [shared={_shared_str(row)} owner={_owner_project_str(row, pmap)} visible={_visible_projects_str(row, pmap)}]"

            def _fmt_list(items, hint: str | None = None):
                if not items:
                    return "-"
                parts = []
                for x in items:
                    nm = x.get("name") or x.get("uuid") or ""
                    uu = x.get("uuid") or ""
                    parts.append(f"{nm}{_detail_suffix(uu, hint)}")
                return ", ".join(parts)

            # policy filter value: narrow displayed policies to matching ones
            if policy_filter:
                wanted = _policies_matching(policy_filter, idf)
                if wanted:
                    filt_pols = [p for p in single.get("used_by_policies") or [] if (p.get("uuid") or "").lower() in wanted]
                    single_disp_pols = filt_pols
                else:
                    single_disp_pols = single.get("used_by_policies") or []
            else:
                single_disp_pols = single.get("used_by_policies") or []

            # header for queried entity itself
            q_suffix = _detail_suffix(single.get("uuid") or "", entity_type if entity_type in ("network_address_group","network_entity_group","network_service_group","network_security_policy") else None)
            if not q_suffix:
                # fallback: compute from single dict directly
                q_suffix = f" [shared={_shared_str(single)} owner={_owner_project_str(single, pmap)} visible={_visible_projects_str(single, pmap)}]"

            if entity_type == "network_address_group":
                egs = single.get("used_by_entity_groups") or []
                def _concise_ag_text(rows_data, full=False):
                    lines = []
                    lines.append(f"{single.get('name') or ''}{q_suffix}")
                    lines.append(f"  Policies ({len(single_disp_pols)}): {_fmt_list(single_disp_pols, 'network_security_policy')}")
                    lines.append(f"  Entity Groups ({len(egs)}): {_fmt_list(egs, 'network_entity_group')}")
                    return "\n".join(lines)
                cols = ["name", "policies", "entity_groups"]
                slim = [{"name": f"{single.get('name')}{q_suffix}", "policies": _fmt_list(single_disp_pols, "network_security_policy"), "entity_groups": _fmt_list(egs, "network_entity_group")}]
                return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(slim), json.dumps([{"name": "TEXT", "policies": "TEXT", "entity_groups": "TEXT"}])], columns=cols, record=False, empty="no rows", text=_concise_ag_text)
            elif entity_type == "network_entity_group":
                def _concise_eg_text(rows_data, full=False):
                    lines = []
                    lines.append(f"{single.get('name') or ''}{q_suffix}")
                    lines.append(f"  Policies ({len(single_disp_pols)}): {_fmt_list(single_disp_pols, 'network_security_policy')}")
                    # also show AGs this EG references
                    ags = single.get("references_address_groups") or []
                    if ags:
                        lines.append(f"  Address Groups ({len(ags)}): {_fmt_list(ags, 'network_address_group')}")
                    return "\n".join(lines)
                cols = ["name", "policies"]
                slim = [{"name": f"{single.get('name')}{q_suffix}", "policies": _fmt_list(single_disp_pols, "network_security_policy")}]
                return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(slim), json.dumps([{"name": "TEXT", "policies": "TEXT"}])], columns=cols, record=False, empty="no rows", text=_concise_eg_text)
            elif entity_type == "network_service_group":
                def _concise_sg_text(rows_data, full=False):
                    lines = []
                    lines.append(f"{single.get('name') or ''}{q_suffix}")
                    lines.append(f"  Policies ({len(single_disp_pols)}): {_fmt_list(single_disp_pols, 'network_security_policy')}")
                    return "\n".join(lines)
                cols = ["name", "policies"]
                slim = [{"name": f"{single.get('name')}{q_suffix}", "policies": _fmt_list(single_disp_pols, "network_security_policy")}]
                return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(slim), json.dumps([{"name": "TEXT", "policies": "TEXT"}])], columns=cols, record=False, empty="no rows", text=_concise_sg_text)
            elif entity_type == "category":
                # category concise: show subnets, vpcs, policies
                vpcs = single.get("used_by_vpcs") or []
                subnets = single.get("used_by_subnets") or []
                def _fmt_vpcs(items):
                    if not items:
                        return "-"
                    parts = []
                    for x in items:
                        nm = x.get("name") or x.get("uuid") or ""
                        uu = x.get("uuid") or ""
                        parts.append(f"{nm}{_detail_suffix(uu, 'atlas_virtual_network') or _detail_suffix(uu, 'virtual_network')}")
                    return ", ".join(parts)
                def _fmt_subnets(items):
                    if not items:
                        return "-"
                    parts = []
                    for x in items:
                        nm = x.get("name") or x.get("uuid") or ""
                        uu = x.get("uuid") or ""
                        parts.append(f"{nm}{_detail_suffix(uu, 'virtual_network')}")
                    return ", ".join(parts)
                def _concise_cat_text(rows_data, full=False):
                    lines = []
                    nm = single.get("fq_name") or single.get("name") or ""
                    lines.append(f"{nm}{q_suffix} [system_defined={single.get('system_defined')}]")
                    lines.append(f"  Policies ({len(single_disp_pols)}): {_fmt_list(single_disp_pols, 'network_security_policy')}")
                    lines.append(f"  Subnets ({len(subnets)}): {_fmt_subnets(subnets)}")
                    lines.append(f"  VPCs ({len(vpcs)}): {_fmt_vpcs(vpcs)}")
                    return "\n".join(lines)
                cols = ["name", "policies", "subnets", "vpcs"]
                slim = [{"name": f"{single.get('fq_name') or single.get('name')}{q_suffix}", "policies": _fmt_list(single_disp_pols, "network_security_policy"), "subnets": _fmt_subnets(subnets), "vpcs": _fmt_vpcs(vpcs)}]
                return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(slim), json.dumps([{"name": "TEXT", "policies": "TEXT", "subnets": "TEXT", "vpcs": "TEXT"}])], columns=cols, record=False, empty="no rows", text=_concise_cat_text)

        if needle and len(rows) == 1:
            single = rows[0]
            def _single_text(rows_data, full=False):
                return json.dumps(single, indent=2, sort_keys=True, default=str)
            return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps([single]), json.dumps([{k: "TEXT" for k in single.keys()}])], columns=list(single.keys()), record=False, empty="no rows", text=_single_text)
        if len(rows) > 1 and not needle:
            all_keys = set()
            for r in rows:
                all_keys.update(r.keys())
            preferred = ["uuid", "name", "description", "owner_uuid", "project_uuid"] + sorted(k for k in all_keys if k not in ("uuid","name","description","owner_uuid","project_uuid"))
            slim = [{k: (r.get(k) if not isinstance(r.get(k), (dict, list)) else json.dumps(r.get(k), default=str)) for k in preferred} for r in rows]
            spec = {k: "TEXT" for k in preferred}
            def _multi_text(rows_data, full=False):
                return json.dumps(rows, indent=2, sort_keys=True, default=str)
            return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(slim), json.dumps([spec])], columns=preferred, empty="no rows", text=_multi_text)
        if len(rows) == 1:
            single = rows[0]
            def _single_text2(rows_data, full=False):
                return json.dumps(single, indent=2, sort_keys=True, default=str)
            return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps([single]), json.dumps([{k: "TEXT" for k in single.keys()}])], columns=list(single.keys()), record=False, empty="no rows", text=_single_text2)
        all_keys = set()
        for r in rows:
            all_keys.update(r.keys())
        preferred = ["uuid", "name"] + sorted(k for k in all_keys if k not in ("uuid","name"))
        slim = [{k: (r.get(k) if not isinstance(r.get(k), (dict, list)) else json.dumps(r.get(k), default=str)) for k in preferred} for r in rows]
        spec = {k: "TEXT" for k in preferred}
        def _multi_text2(rows_data, full=False):
            return json.dumps(rows, indent=2, sort_keys=True, default=str)
        return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(slim), json.dumps([spec])], columns=preferred, empty="no rows", text=_multi_text2)
    _fn.args = [
        arg("filter", nargs="?", help="uuid, name or substring (exact uuid/name wins, else substring)"),
        arg("--policy", dest="policy", nargs="?", const="__BARE__", metavar="POLICY", help="show where this group is used: bare 'policy' lists all linked policies (and for AG, linked EGs); with value filters – use 'policy' not '--policy'"),
    ]
    return _fn


# Expose concrete handlers – forest leaves point at these
policies_list = _make_list("network_security_policy")
policies_get = _make_get("network_security_policy")
policy_list = policies_list
policy_get = policies_get

service_groups_list = _make_list("network_service_group")
service_groups_get = _make_get("network_service_group")
service_group_list = service_groups_list
service_group_get = service_groups_get

address_groups_list = _make_list("network_address_group")
address_groups_get = _make_get("network_address_group")
address_group_list = address_groups_list
address_group_get = address_groups_get

entity_groups_list = _make_list("network_entity_group")
entity_groups_get = _make_get("network_entity_group")
entity_group_list = entity_groups_list
entity_group_get = entity_groups_get

network_functions_list = _make_list("service_chain")
network_functions_get = _make_get("service_chain")
network_function_list = network_functions_list
network_function_get = network_functions_get

categories_list = _make_list("category")
categories_get = _make_get("category")
category_list = categories_list
category_get = categories_get
cat_list = categories_list
cat_get = categories_get
cats_list = categories_list
cats_get = categories_get
