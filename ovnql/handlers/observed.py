"""Observed / discovered flows – Cadmus entries stored in IDF.

Source: Cadmus (flow collector on PC) writes via BatchInsightsReq/BatchInsightsRet
to insights_server (127.0.0.1:12345 / 0.0.0.0:2027, *:6820) which persists as IDF
entity `network_flow_info` – a dimension_fact_table with suppress_replication:true,
queryable via `idfcli get entity -e network_flow_info --all -o json`.

This is NOT OVN SB Logical_Flow (`show flows` – legacy SB). Use this handler for
`show discovered_flows` / `show observed_flows` / `show flow_info`.

See entity_attribute_config.proto for attributes:
  src_ip, dst_ip, protocol, dst_port, direction, rule_uuid, src_fqdn/dst_fqdn,
  src_namespace/dst_namespace, src_pod_name/dst_pod_name, kube_cluster_uuid,
  icmp_code/type  plus metrics in_bytes/in_packets (non-attribute).
"""
from __future__ import annotations
import json
import re
from ..engine import OvnqlError
from ..idf import IdfSource
from . import Query, arg, handler, rows_query

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)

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
        return IdfSource().load()
    except Exception:
        return {}

def _rows(idf: dict):
    # prefer indexed, fallback to _raw
    flats = idf.get("network_flow_info_by_uuid") if idf else None
    if flats:
        return list(flats.values())
    if idf and isinstance(idf.get("_raw"), dict):
        cand = idf["_raw"].get("network_flow_info")
        if cand:
            return [r for r in cand if isinstance(r, dict) and r.get("uuid")]
    return []

def _policy_name_for_rule(rule_uuid: str, idf: dict) -> str:
    if not rule_uuid:
        return ""
    # rule_uuid may be network_security_policy_rule or policy itself
    # try network_security_policy_rule -> parent policy via __zprotobuf__ reverse index
    # For now just map to policy name if rule_uuid matches a policy uuid
    p = idf.get("network_security_policy_by_uuid", {}).get(rule_uuid.lower()) if idf else None
    if p:
        return p.get("name") or rule_uuid
    # also check rule table
    r = idf.get("network_security_policy_rule_by_uuid", {}).get(rule_uuid.lower()) if idf else None
    if r and r.get("name"):
        return r.get("name")
    # fallback: search all policies whose zprotobuf contains this rule uuid
    if idf:
        for puuid, pol in idf.get("network_security_policy_by_uuid", {}).items():
            b64 = pol.get("__zprotobuf__") or ""
            if b64 and rule_uuid.lower() in b64.lower():
                return pol.get("name") or puuid
            # also scan raw fields for rule uuid
            for v in pol.values():
                if isinstance(v, str) and rule_uuid.lower() in v.lower():
                    return pol.get("name") or puuid
                if isinstance(v, list) and any(isinstance(x,str) and rule_uuid.lower()==x.lower() for x in v):
                    return pol.get("name") or puuid
    return ""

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
        exact = [r for r in rows if (r.get("uuid") or "").lower() == want or (r.get("rule_uuid") or "").lower() == want]
        if exact:
            return exact
    toks = lo.split()
    out=[]
    for r in rows:
        hay = " ".join(str(r.get(k) or "") for k in ("uuid","src_ip","dst_ip","protocol","dst_port","rule_uuid","src_fqdn","dst_fqdn","direction")).lower()
        if lo in hay:
            out.append(r); continue
        if lo in (r.get("uuid") or "").lower() or lo in (r.get("src_ip") or "").lower() or lo in (r.get("dst_ip") or "").lower():
            out.append(r); continue
        hit=False
        for tok in toks:
            if tok in hay and len(tok)>=2:
                hit=True; break
        if hit:
            out.append(r)
    return out

def _table_rows(rows, idf):
    out=[]
    for r in rows:
        rule = r.get("rule_uuid") or ""
        pol_name = _policy_name_for_rule(rule, idf) if rule else ""
        out.append({
            "uuid": r.get("uuid") or "",
            "src_ip": r.get("src_ip") or "",
            "dst_ip": r.get("dst_ip") or "",
            "protocol": r.get("protocol") or "",
            "dst_port": str(r.get("dst_port") or ""),
            "direction": r.get("direction") or "",
            "rule_uuid": rule,
            "policy": pol_name or "",
            "src_fqdn": r.get("src_fqdn") or "",
            "dst_fqdn": r.get("dst_fqdn") or "",
        })
    return out

def _list_fn(ctx, a):
    idf = _idf_for(ctx)
    if not idf:
        raise OvnqlError("IDF not available – cannot show discovered flows (live idfcli/probe missing and no snapshot IDF)")
    rows = _rows(idf)
    needle = getattr(a, "filter", None) or getattr(a, "name", None)
    rows = _match(rows, needle)
    policy_filter = getattr(a, "policy", None)
    if policy_filter and policy_filter != "__BARE__":
        # filter by policy name/uuid via rule_uuid -> policy
        lo = policy_filter.strip().lower()
        def _pol_match(r):
            rule = (r.get("rule_uuid") or "").lower()
            pol = _policy_name_for_rule(rule, idf).lower()
            return lo in rule or lo in pol
        rows = [r for r in rows if _pol_match(r)]
    # sort by src_ip dst_ip
    rows = sorted(rows, key=lambda x: (x.get("src_ip") or "", x.get("dst_ip") or "", str(x.get("dst_port") or "")))
    table = _table_rows(rows, idf)
    cols = "uuid src_ip dst_ip protocol dst_port direction rule_uuid policy"
    spec = {c: "TEXT" for c in cols.split()}
    if not table:
        hint = f" (filter {needle!r} matched none)" if needle else ""
        if policy_filter and policy_filter != "__BARE__":
            hint += f" policy {policy_filter!r}"
        return rows_query(spec, [], columns=cols, empty=f"no discovered flows (Cadmus network_flow_info in IDF){hint} – Cadmus writes 13 on lab via BatchInsights to insights_server; try `show policies` for Flow IDF policies")
    return rows_query(spec, table, columns=cols, empty="no rows")

def _get_fn(ctx, a):
    idf = _idf_for(ctx)
    if not idf:
        raise OvnqlError("IDF not available – cannot get discovered flow")
    rows = _rows(idf)
    needle = getattr(a, "filter", None) or getattr(a, "name", None) or getattr(a, "uuid", None)
    policy_filter = getattr(a, "policy", None)
    if policy_filter and policy_filter != "__BARE__":
        lo = policy_filter.strip().lower()
        def _pol_match(r):
            rule = (r.get("rule_uuid") or "").lower()
            pol = _policy_name_for_rule(rule, idf).lower()
            return lo in rule or lo in pol
        rows = [r for r in rows if _pol_match(r)]
    if needle:
        m_rows = _match(rows, needle)
        if m_rows:
            rows = m_rows
        else:
            raise OvnqlError(f"no discovered flow matching {needle!r}")
        if len(rows) > 1 and not _UUID_RE.search(needle or ""):
            # still multiple – return filtered list
            pass
    if len(rows) == 1:
        single = rows[0]
        # enrich single with policy name
        enriched = dict(single)
        rule = enriched.get("rule_uuid") or ""
        if rule:
            enriched["policy_name"] = _policy_name_for_rule(rule, idf)
            # also resolve policy object for reference
            pol = idf.get("network_security_policy_by_uuid", {}).get(rule.lower())
            if pol:
                enriched["policy"] = {"uuid": pol.get("uuid"), "name": pol.get("name")}
        # include IDF storage hint
        enriched["_stored_in"] = "IDF network_flow_info (insights_server dimension_fact_table, suppress_replication:true, Cadmus BatchInsightsReq)"
        enriched["_writer"] = "cadmus -> insights_interface BatchInsightsArg/BatchInsightsRet -> insights_server 0.0.0.0:2027/*:6820"
        def _single_text(rows_data, full=False):
            return json.dumps(enriched, indent=2, sort_keys=True, default=str)
        return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps([enriched]), json.dumps([{k: "TEXT" for k in enriched.keys()}])], columns=list(enriched.keys()), record=False, empty="no rows", text=_single_text)
    # multiple -> table + JSON on --json
    table = _table_rows(rows, idf)
    cols = "uuid src_ip dst_ip protocol dst_port direction rule_uuid policy"
    spec = {c: "TEXT" for c in cols.split()}
    def _multi_text(rows_data, full=False):
        return json.dumps(rows, indent=2, sort_keys=True, default=str)
    return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(table), json.dumps([spec])], columns=cols, empty="no rows", text=_multi_text)

discovered_flows_list = _list_fn
discovered_flows_get = _get_fn
observed_flows_list = _list_fn
observed_flows_get = _get_fn
flow_info_list = _list_fn
flow_info_get = _get_fn

# attach args – list takes optional filter + optional --policy
for _fn in (discovered_flows_list, observed_flows_list, flow_info_list):
    _fn.args = [
        arg("filter", nargs="?", help="uuid, IP, protocol or substring to filter"),
        arg("--policy", dest="policy", nargs="?", const="__BARE__", metavar="POLICY", help="only flows whose rule/policy matches this name/uuid"),
    ]
for _fn in (discovered_flows_get, observed_flows_get, flow_info_get):
    _fn.args = [
        arg("filter", nargs="?", help="uuid, IP or rule/pilot substring; exact uuid wins"),
        arg("--policy", dest="policy", nargs="?", const="__BARE__", metavar="POLICY", help="only flows whose rule/policy matches this"),
    ]
