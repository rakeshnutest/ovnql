"""PolicyDB CT_Mapping access – label + rule_name alongside rule_uuid.

Live source is ANC_PolicyConfig CT_Mapping inside anc-policydb-0 pod on PC.
ovnql fetches it via `kubectl -n default exec anc-policydb-0 -- ovsdb-client dump ... -f json`
and caches by nsr_uuid (rule UUID). Offline/snapshot fallback via file or env.

Public API:
  load_ct_mapping() -> dict[str, list[dict]]  # nsr_uuid.lower() -> rows
  get_ct_for_rule(nsr_uuid) -> list[dict]
  ct_label_summary(nsr_uuid) -> str  # human label line for port_set display

No third-party deps; stdlib only.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List

HEADINGS = ["_uuid", "address_scope", "description", "direction", "is_fqdn_present", "is_policy_hitlog_enabled", "label", "nsp_mode", "nsp_uuid", "nspr_action", "nsr_uuid", "project_uuid", "protected_entity_uuid", "rule_id", "rule_name", "rule_type", "uniqueid"]

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

_CACHE: Dict[str, List[dict]] | None = None
_CACHE_RAW_ROWS: List[dict] | None = None

# env/file overrides for offline testing
ENV_DUMP = "OVNQL_POLICYDB_DUMP"  # path to file containing ovsdb-client dump -f json output
ENV_JSON = "OVNQL_POLICYDB_JSON"  # path to pre-parsed JSON {nsr_uuid: [rows]}


def _unwrap_uuid(v):
    # _uuid in dump is ["uuid", "<uuid>"]
    if isinstance(v, list) and len(v) == 2 and v[0] == "uuid":
        return str(v[1])
    if isinstance(v, str):
        return v
    return str(v or "")


def _norm_value(v):
    # ["set", []] -> [] ; otherwise keep
    if isinstance(v, list) and len(v) == 2 and v[0] == "set":
        return v[1]
    return v


def parse_ct_json(txt: str) -> Dict[str, List[dict]]:
    """Parse `ovsdb-client dump -f json` text into nsr_uuid -> rows."""
    # kubectl exec prefixes log lines; extract JSON object (handle trailing log line)
    idx = txt.find("{")
    if idx < 0:
        return {}
    txt = txt[idx:]
    # Trim trailing log after JSON (e.g. "Defaulted container ..." after })
    end = txt.rfind("}")
    if end >= 0:
        txt = txt[: end + 1]
    try:
        j = json.loads(txt)
    except Exception:
        return {}
    headings = j.get("headings") or HEADINGS
    data = j.get("data") or []
    out: Dict[str, List[dict]] = {}
    for row in data:
        if not isinstance(row, list) or len(row) != len(headings):
            continue
        m = dict(zip(headings, row))
        # normalize
        m["_uuid"] = _unwrap_uuid(m.get("_uuid"))
        m["nsp_uuid"] = str(m.get("nsp_uuid") or "").strip().strip('"')
        m["nsr_uuid"] = str(m.get("nsr_uuid") or "").strip().strip('"')
        m["label"] = int(m.get("label") or 0) if str(m.get("label")).strip().lstrip("-").isdigit() else m.get("label")
        # _uuid already string, keep
        nsr = str(m.get("nsr_uuid") or "").strip().lower()
        if not nsr or not UUID_RE.fullmatch(nsr):
            continue
        out.setdefault(nsr, []).append(m)
    return out


def parse_ct_text(txt: str) -> Dict[str, List[dict]]:
    """Fallback parser for plain `ovsdb-client dump` text table (space-padded)."""
    # Plain table has header line with _uuid ... then separator, then rows.
    # Columns with spaces (description, rule_name) make whitespace split unreliable.
    # We do best-effort: extract UUIDs via regex and label via isolated integers.
    # For robustness, prefer JSON path; this parser is degraded.
    out: Dict[str, List[dict]] = {}
    for line in txt.splitlines():
        uuids = UUID_RE.findall(line)
        if len(uuids) < 3:
            continue
        # layout: _uuid, nsp_uuid, nsr_uuid are the 3 UUIDs in that order in CT_Mapping rows
        # But text may have more UUIDs; use positions: _uuid is first, nsp_uuid second, nsr_uuid third
        # For quarantine/test_app rows that's true.
        _u, nsp, nsr = uuids[0], uuids[1], uuids[2]
        # label is the isolated integer between is_policy_hitlog_enabled and nsp_mode
        # Hard to extract reliably without column offsets; default 0
        m = {"_uuid": _u, "nsp_uuid": nsp.lower(), "nsr_uuid": nsr.lower(), "label": 0, "description": "", "direction": "", "rule_name": "", "rule_type": ""}
        out.setdefault(nsr.lower(), []).append(m)
    return out


def _run_kubectl_dump() -> str:
    # Try kubectl via known paths
    candidates = [
        ["kubectl", "-n", "default", "exec", "anc-policydb-0", "--", "sh", "-c", "ovsdb-client dump unix:/var/run/ovs/ovs-policy-config.sock ANC_PolicyConfig CT_Mapping -f json > /tmp/ct.json 2>/dev/null; cat /tmp/ct.json"],
        ["kubectl", "-n", "default", "exec", "anc-policydb-0", "--", "ovsdb-client", "dump", "unix:/var/run/ovs/ovs-policy-config.sock", "ANC_PolicyConfig", "CT_Mapping", "-f", "json"],
        ["/usr/local/bin/kubectl", "-n", "default", "exec", "anc-policydb-0", "--", "sh", "-c", "ovsdb-client dump unix:/var/run/ovs/ovs-policy-config.sock ANC_PolicyConfig CT_Mapping -f json > /tmp/ct.json 2>/dev/null; cat /tmp/ct.json"],
    ]
    for cmd in candidates:
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=12, text=True)
            out = (proc.stdout or "") + (proc.stderr or "")
            if "CT_Mapping" in out or '"caption"' in out or '"headings"' in out:
                return out
        except Exception:
            continue
    return ""


def _load_from_file(path: str) -> Dict[str, List[dict]]:
    p = Path(path)
    if not p.exists():
        return {}
    try:
        txt = p.read_text()
        # Try JSON heading/data format first
        m = parse_ct_json(txt)
        if m:
            return m
        # Try pre-parsed nsr->rows JSON
        try:
            j = json.loads(txt)
            if isinstance(j, dict) and j and all(isinstance(v, list) for v in j.values()):
                # looks like nsr->rows
                return {str(k).lower(): v for k, v in j.items()}
        except Exception:
            pass
        # Fallback text table
        return parse_ct_text(txt)
    except Exception:
        return {}


def load_ct_mapping(force: bool = False) -> Dict[str, List[dict]]:
    global _CACHE, _CACHE_RAW_ROWS
    if _CACHE is not None and not force:
        return _CACHE
    # 1) explicit JSON file via env (pre-parsed)
    env_json = os.environ.get(ENV_JSON)
    if env_json:
        m = _load_from_file(env_json)
        if m:
            _CACHE = m
            return m
    # 2) explicit dump file via env
    env_dump = os.environ.get(ENV_DUMP)
    if env_dump:
        m = _load_from_file(env_dump)
        if m:
            _CACHE = m
            return m
    # 3) snapshot file sidecar (same dir as snapshot)
    # (handled by caller if needed; here just try common PC path)
    for p in ("/tmp/ct.json", "/home/nutanix/ovnql-probe/ct_mapping.json", "/home/nutanix/ct.json"):
        if Path(p).exists():
            m = _load_from_file(p)
            if m:
                _CACHE = m
                return m
    # 4) live kubectl
    txt = _run_kubectl_dump()
    if txt:
        m = parse_ct_json(txt)
        if m:
            _CACHE = m
            return m
        m2 = parse_ct_text(txt)
        if m2:
            _CACHE = m2
            return m2
    # 5) empty -> no policydb available (graceful degrade)
    _CACHE = {}
    return _CACHE


def get_ct_for_rule(nsr_uuid: str) -> List[dict]:
    if not nsr_uuid:
        return []
    m = load_ct_mapping()
    return m.get(str(nsr_uuid).strip().lower(), [])


def ct_label_summary(nsr_uuid: str) -> str:
    """Human one-liner for port_set display: label + rule_name + description + direction."""
    rows = get_ct_for_rule(nsr_uuid)
    if not rows:
        return ""
    # Deduplicate by direction; show each direction's label
    parts = []
    seen = set()
    for r in rows:
        label = r.get("label")
        rule_name = r.get("rule_name") or ""
        desc = r.get("description") or ""
        direction = r.get("direction") or ""
        rule_type = r.get("rule_type") or ""
        key = (label, rule_name, desc, direction)
        if key in seen:
            continue
        seen.add(key)
        seg = f"label={label}"
        if rule_name:
            seg += f" rule_name={rule_name!r}"
        if rule_type:
            seg += f" type={rule_type}"
        if direction:
            seg += f" dir={direction}"
        if desc:
            # truncate long desc
            d = desc.strip()
            if len(d) > 80:
                d = d[:77] + "..."
            seg += f" desc={d!r}"
        parts.append(seg)
    if len(parts) == 1:
        return parts[0]
    return " | ".join(parts)


def clear_cache():
    global _CACHE, _CACHE_RAW_ROWS
    _CACHE = None
    _CACHE_RAW_ROWS = None
