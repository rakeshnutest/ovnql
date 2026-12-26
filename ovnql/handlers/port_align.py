"""show port align – classify/align one NIC to next NIC.

- Shows NIC-to-NIC alignment via shared port_sets, shared VPC, shared categories
- Groups NICs by VPC / by port_set membership
"""
from __future__ import annotations
from ..engine import OvnqlError
from . import arg, handler

@handler(
    arg("--by", dest="by", choices=["port_set","vpc","category","none"], default="port_set", help="group NICs by: port_set (shared membership), vpc, category, none"),
)
def align(ctx, a):
    from ..idf import IdfSource, vm_categories_for_uuid, vpc_info, subnet_info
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

    atlas_ports = idf.get("atlas_port_by_uuid") or {}
    atlas_ps = idf.get("atlas_port_set_by_uuid") or {}

    # Build per-NIC summary
    nics = []
    nic_to_ps = defaultdict(list)
    for ps in atlas_ps.values():
        for v in ps.get("virtual_nic_uuid_list") or []:
            nic_to_ps[v].append(ps.get("uuid") or ps.get("name") or "")

    for ap in atlas_ports.values():
        vnic = ap.get("virtual_nic_uuid") or ""
        if not vnic: continue
        vm_uuid = ap.get("vm_uuid") or ""
        vm = (idf.get("vm_by_uuid") or {}).get(vm_uuid) or {}
        vm_name = vm.get("vm_name") or ap.get("hostname") or "-"
        ps_list = nic_to_ps.get(vnic, [])
        # VPC
        vpc_name = "-"
        vpc_uuid = ap.get("virtual_network_uuid") or ""
        if not vpc_uuid and ap.get("subnet_uuid"):
            try:
                si = subnet_info(ap.get("subnet_uuid"), idf) or {}
                vpc_uuid = si.get("overlay") or ""
            except: pass
        if vpc_uuid:
            try:
                vi = vpc_info(vpc_uuid, idf) or {}
                vpc_name = vi.get("human") or vpc_uuid
            except: vpc_name = vpc_uuid
        # categories closure
        cats = set(vm_categories_for_uuid(vm_uuid, idf) or [])
        if vpc_uuid:
            try:
                vi = vpc_info(vpc_uuid, idf) or {}
                cats.update(vi.get("category_uuids") or vi.get("categories") or [])
            except: pass
        if ap.get("subnet_uuid"):
            try:
                si = subnet_info(ap.get("subnet_uuid"), idf) or {}
                cats.update(si.get("category_uuids") or si.get("categories") or [])
            except: pass
        nics.append({
            "vnic": vnic, "port": ap.get("uuid") or "", "vm": vm_name, "vm_uuid": vm_uuid,
            "port_sets": ps_list, "vpc": vpc_name, "vpc_uuid": vpc_uuid,
            "cats": sorted(cats), "ips": ap.get("ip_address_list") or [],
        })

    # Grouping
    by = (a.by or "port_set").lower()
    groups = defaultdict(list)
    if by == "none":
        groups["all"] = nics
    elif by == "port_set":
        for n in nics:
            key = ",".join(sorted(p[:8] for p in n["port_sets"])) if n["port_sets"] else "- (no port_set)"
            groups[key].append(n)
    elif by == "vpc":
        for n in nics:
            groups[n["vpc"]].append(n)
    elif by == "category":
        for n in nics:
            key = n["cats"][0] if n["cats"] else "-"
            groups[key].append(n)

    # NIC-to-NIC alignment via shared port_sets
    # Build adjacency: two NICs are aligned if they share at least one port_set
    aligned_pairs = []
    for i in range(len(nics)):
        for j in range(i+1, len(nics)):
            a_ps = set(nics[i]["port_sets"])
            b_ps = set(nics[j]["port_sets"])
            common = a_ps & b_ps
            if common:
                aligned_pairs.append((nics[i], nics[j], sorted(common)))

    def _text(rows, full=False):
        lines = []
        lines.append(f"show port align --by {by}: {len(nics)} NIC(s) in {len(groups)} group(s)")
        for gname, members in sorted(groups.items()):
            lines.append(f"\n  group {gname} ({len(members)}):")
            for n in members:
                pss = ",".join(p[:8] for p in n["port_sets"]) if n["port_sets"] else "-"
                lines.append(f"    {n['vnic'][:12]}  vm={n['vm']}  ips={n['ips']}  port_sets=[{pss}]  VPC={n['vpc']}  cats={n['cats'][:2]}")
        # Pairwise alignment
        if aligned_pairs:
            lines.append("\n  NIC ↔ NIC aligned (shared port_set):")
            for a_nic, b_nic, common in aligned_pairs:
                lines.append(f"    {a_nic['vnic'][:8]} ({a_nic['vm']}) ↔ {b_nic['vnic'][:8]} ({b_nic['vm']})  shared {len(common)}: { [c[:8] for c in common]}")
        else:
            lines.append("\n  (no NICs share a port_set — each NIC in disjoint port_set; consider --by vpc or --by category)")
        # Line view: each port_set's NIC chain
        lines.append("\n  port_set → NICs line:")
        for ps in atlas_ps.values():
            pu = ps.get("uuid") or ""
            members = ps.get("virtual_nic_uuid_list") or []
            if not members:
                lines.append(f"    {pu[:8]} ({ps.get('name') or ''}) → (empty) — no NICs aligned")
            else:
                vm_names = []
                for v in members:
                    for ap in atlas_ports.values():
                        if ap.get("virtual_nic_uuid")==v:
                            vm = (idf.get("vm_by_uuid") or {}).get(ap.get("vm_uuid") or "") or {}
                            vm_names.append(vm.get("vm_name") or v[:8])
                            break
                    else:
                        vm_names.append(v[:8])
                lines.append(f"    {pu[:8]} ({ps.get('name') or ''}) → {' → '.join(members[:6])}  ({', '.join(vm_names[:6])})")
                if len(members)>6:
                    lines.append(f"      … +{len(members)-6} more")
        # Next-NIC suggestion: for each NIC, its nearest neighbor via most shared cats/VPC
        lines.append("\n  next-NIC (nearest by VPC/category):")
        for n in nics:
            best = None; best_score= -1
            for other in nics:
                if other["vnic"]==n["vnic"]: continue
                score = 0
                if other["vpc"]==n["vpc"]: score+=2
                score += len(set(other["cats"]) & set(n["cats"]))
                score += len(set(other["port_sets"]) & set(n["port_sets"])) * 3
                if score>best_score:
                    best=other; best_score=score
            if best:
                lines.append(f"    {n['vnic'][:8]} ({n['vm']}) → next {best['vnic'][:8]} ({best['vm']})  score {best_score}  VPC={best['vpc']} shared cats={len(set(best['cats']) & set(n['cats']))} shared ps={len(set(best['port_sets']) & set(n['port_sets']))}")
        return "\n".join(lines)

    return {"names": ["vnic","vm","port","port_sets","vpc","cats","ips"], "rows": nics, "text": _text, "record": False, "empty": "no NICs"}
