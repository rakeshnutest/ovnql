"""show port_set align – classify/align port_sets to each other.

- Groups port_sets by VPC / by top category / by policy
- Shows overlap matrix (common NICs) between every pair
- Use --by vpc|category|policy|none  (default: vpc)
"""
from __future__ import annotations
from ..engine import OvnqlError
from . import arg, handler

@handler(
    arg("--by", dest="by", choices=["vpc","category","policy","none"], default="vpc", help="group by: vpc (VPC name), category (top VM/VPC/subnet cat), policy (policy name), none (flat)"),
)
def align(ctx, a):
    from ..verify_portsets import collect_all_port_sets
    from ..idf import IdfSource
    from collections import defaultdict

    snap = None
    try:
        from ..cli import _snapshot_idf_data
        snap = _snapshot_idf_data(ctx.opts, ctx.engine)
    except: pass
    try:
        idf = IdfSource(snapshot_data=snap).load() if snap else IdfSource().load()
    except Exception as e:
        raise OvnqlError(f"IDF unavailable: {e}")

    all_info = collect_all_port_sets(idf)
    atlas_ps = idf.get("atlas_port_set_by_uuid") or {}
    prov_map = all_info.get("provenance_map") or {}

    # Build per-port_set summary
    summaries = []
    uuids = sorted(set(k.lower() for k in list(atlas_ps.keys()) + list(prov_map.keys())))
    for low in uuids:
        canon = next((k for k in atlas_ps if k.lower()==low), next((k for k in prov_map if k.lower()==low), low))
        ps_row = atlas_ps.get(canon) or atlas_ps.get(low) or {}
        atlas_nics = ps_row.get("virtual_nic_uuid_list") or []
        provs = prov_map.get(low) or prov_map.get(canon.lower()) or []
        # derive VPC via IdfSource helpers or ps_row
        vpc = ps_row.get("virtual_network_uuid") or ""
        vpc_name = ps_row.get("virtual_network_name") or ""
        if not vpc_name and vpc:
            try:
                from ..idf import vpc_info
                vpc_name = (vpc_info(vpc, idf) or {}).get("human") or vpc
            except: vpc_name = vpc
        # categories: union of VM/VPC/subnet cats from members, else from provenance EG cats
        cats = set()
        try:
            for vnic in atlas_nics:
                from ..idf import vm_categories_for_uuid, vpc_info, subnet_info
                # vm cat via atlas_port
                for ap in (idf.get("atlas_port_by_uuid") or {}).values():
                    if ap.get("virtual_nic_uuid")==vnic:
                        vm = ap.get("vm_uuid") or ""
                        cats.update(vm_categories_for_uuid(vm, idf) or [])
                        # vpc cats via vpc_name
                        if vpc:
                            vi = vpc_info(vpc, idf) or {}
                            cats.update(vi.get("category_uuids") or vi.get("categories") or [])
                        sub = ap.get("subnet_uuid") or ""
                        if sub:
                            si = subnet_info(sub, idf) or {}
                            cats.update(si.get("category_uuids") or si.get("categories") or [])
        except: pass
        # fallback: from prov EG cat names
        prov_cats = []
        for p in provs:
            for ed in p.get("eg_details") or []:
                if ed.get("is_category"):
                    prov_cats.append(ed.get("name") or ed.get("uuid"))
                for ag in ed.get("allowed_names") or []:
                    if "/" in ag: prov_cats.append(ag)
        cats.update(prov_cats)
        summaries.append({
            "low": low, "uuid": canon, "name": ps_row.get("name") or provs[0].get("policy_name") if provs else "",
            "policy": provs[0].get("policy_name") if provs else "",
            "atlas_nics": atlas_nics, "expected_nics": [], # filled via handler logic if needed; for align use atlas
            "vpc": vpc, "vpc_name": vpc_name or "-",
            "cats": sorted(cats),
            "provs": provs,
        })

    # Grouping
    by = (a.by or "vpc").lower()
    groups = defaultdict(list)
    if by == "none":
        groups["all"] = summaries
    elif by == "vpc":
        for s in summaries:
            groups[s["vpc_name"]].append(s)
    elif by == "category":
        for s in summaries:
            key = s["cats"][0] if s["cats"] else "-"
            groups[key].append(s)
    elif by == "policy":
        for s in summaries:
            groups[s["policy"] or "-"].append(s)

    # Build overlap matrix
    # For quick lookup: port_set low -> set(nics)
    ps_nics = {s["low"]: set(s["atlas_nics"]) for s in summaries}

    def _text(rows, full=False):
        lines = []
        lines.append(f"show port_set align --by {by}: {len(summaries)} port_set(s) in {len(groups)} group(s)")
        # Groups
        for gname, members in sorted(groups.items()):
            lines.append(f"\n  group {gname} ({len(members)}):")
            for s in members:
                nics = ", ".join(s["atlas_nics"][:4]) + (" …" if len(s["atlas_nics"])>4 else "")
                lines.append(f"    {s['uuid']}  {s['name'] or s['policy']}  atlas {len(s['atlas_nics'])} [{nics}]  cats={s['cats'][:2]}")
                # provenance one-liner
                if s["provs"]:
                    p = s["provs"][0]
                    flavor = "FLEX" if p.get("is_flex") else "APP"
                    lines.append(f"      {flavor} {p.get('policy_name')}/{p.get('rule_kind')} refs={p.get('refs')}")
        # Overlap matrix
        lines.append("\n  overlap matrix (common NICs count):")
        header = " " * 10 + "".join(f" {s['uuid'][:6]:>6}" for s in summaries)
        lines.append(header)
        for i, s1 in enumerate(summaries):
            row = f"  {s1['uuid'][:6]:>8} |"
            for s2 in summaries:
                common = len(ps_nics[s1["low"]] & ps_nics[s2["low"]])
                if s1["low"]==s2["low"]:
                    row += "    --"
                else:
                    row += f" {common:5d}" if common else "     ."
            lines.append(row)
        # Detailed pairwise where common>0
        pairs = []
        for i in range(len(summaries)):
            for j in range(i+1, len(summaries)):
                c = len(ps_nics[summaries[i]["low"]] & ps_nics[summaries[j]["low"]])
                if c:
                    pairs.append((summaries[i], summaries[j], c))
        if pairs:
            lines.append("\n  aligned pairs (shared NICs):")
            for a,b,c in pairs:
                common = sorted(ps_nics[a["low"]] & ps_nics[b["low"]])
                lines.append(f"    {a['uuid'][:8]} ↔ {b['uuid'][:8]}  common {c}: {common}")
        else:
            lines.append("\n  (no shared NICs — port_sets are disjoint; classify by VPC/category shows isolation)")
        # NIC-centric line view
        lines.append("\n  NIC → port_sets line:")
        # invert: nic -> port_sets
        nic_to_ps = defaultdict(list)
        for s in summaries:
            for n in s["atlas_nics"]:
                nic_to_ps[n].append(s["uuid"][:8])
        for nic, pss in sorted(nic_to_ps.items()):
            lines.append(f"    {nic[:12]} → {', '.join(pss)}")
            # also show vm name
            try:
                for ap in (idf.get("atlas_port_by_uuid") or {}).values():
                    if ap.get("virtual_nic_uuid")==nic:
                        vm = (idf.get("vm_by_uuid") or {}).get(ap.get("vm_uuid") or "") or {}
                        lines[-1] += f"  ({vm.get('vm_name') or ap.get('hostname') or ''})"
                        break
            except: pass
        return "\n".join(lines)

    return {"names": ["group","port_set","name","atlas_nics","vpc","cats"], "rows": summaries, "text": _text, "record": False, "empty": "no port_sets"}
