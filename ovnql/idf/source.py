"""IDF enrichment – VM names, DHCP IPs, categories, VPC human names.

IDF is an *optional* source. Callers must explicitly request it (e.g. via
--with-idf or via auto-detection on Prism Central). Loading is lazy and
per-request – no process-global cache that can leak between snapshots/demo.
"""
from __future__ import annotations
import json, os, subprocess, sys
from pathlib import Path

# Probe dirs are *only* the PC on-disk location and an env-overridable path.
# The developer-specific harness path is intentionally NOT a default; use
# OVNQL_IDF_PROBE_DIR=/path/to/probe to point tests or dev hosts at a fixture.
def _probe_dirs():
    dirs = []
    env = os.environ.get("OVNQL_IDF_PROBE_DIR")
    if env:
        dirs.append(Path(env))
    dirs.append(Path("/home/nutanix/ovnql-probe"))
    # legacy dev override – only if explicitly set
    extra = os.environ.get("OVNQL_IDF_EXTRA_PROBE_DIR")
    if extra:
        dirs.append(Path(extra))
    return dirs

IDFCLI_CANDIDATES = ["/home/nutanix/bin/idfcli", "/usr/local/nutanix/bin/idfcli", "/home/docker/msp_controller/bootstrap/msp_tools/cmsp-scripts/idfcli", "idfcli"]
ENTITY_TYPES = ["virtual_network", "virtual_nic", "vm", "atlas_port", "category", "abac_entity_capability", "atlas_virtual_network", "atlas_port_set", "atlas_subnet", "atlas_route_table", "layer2_stretch", "bgp_session", "vpn_gateway", "node", "cluster", "network_security_policy", "network_entity_group", "network_address_group", "network_service_group", "service_chain", "network_function", "network_function_chain", "network_security_policy_rule", "network_flow_info"]

def _idf_json_value(v):
    if not isinstance(v, dict):
        return v
    if "str_list" in v:
        inner = v.get("str_list") or {}
        if isinstance(inner, dict):
            lst = inner.get("value_list") or []
            return [str(x) for x in lst] if isinstance(lst, list) else [str(lst)]
        return []
    if "int64_list" in v:
        inner = v.get("int64_list") or {}
        items = inner.get("value_list") if isinstance(inner, dict) else inner
        out=[]
        for it in items or []:
            try: out.append(int(it))
            except: out.append(it)
        return out
    if "str_value" in v:
        return str(v.get("str_value") or "")
    if "bool_value" in v:
        return bool(v.get("bool_value"))
    if "int64_value" in v:
        try: return int(v["int64_value"])
        except: return v["int64_value"]
    if "uint64_value" in v:
        try: return int(v["uint64_value"])
        except: return v["uint64_value"]
    return v

def flatten_idf_entity(ent):
    if not isinstance(ent, dict):
        return None
    attrs={}
    guid=ent.get("entity_guid") or {}
    if isinstance(guid, dict):
        uid=str(guid.get("entity_id") or "").strip()
        if uid: attrs["uuid"]=uid
        attrs["_entity_type"]=guid.get("entity_type_name")
    adm=ent.get("attribute_data_map")
    items=adm if isinstance(adm, list) else []
    if isinstance(adm, dict):
        items=[{"name":k,"value":v} for k,v in adm.items()]
    for item in items:
        if not isinstance(item, dict): continue
        name=item.get("name") or ""
        if not name: continue
        if name=="__zprotobuf__":
            raw=item.get("value") or {}
            # bytes_value is base64; keep as base64 string so _zprotobuf_bytes can decode it
            bv=(raw.get("bytes_value") if isinstance(raw, dict) else None) or raw
            if isinstance(bv, str) and bv:
                attrs[name]=bv
            elif isinstance(bv, dict) and bv.get("bytes_value"):
                attrs[name]=bv["bytes_value"]
            continue
        attrs[name]=_idf_json_value(item.get("value"))
    return attrs or None

def _which(*candidates):
    import shutil
    for c in candidates:
        if not c: continue
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
        w=shutil.which(c)
        if w: return w
    return None

def _load_via_idfcli(types, timeout=10):
    bin_path=_which(*IDFCLI_CANDIDATES)
    if not bin_path:
        return None
    out={}
    for et in types:
        try:
            proc=subprocess.run([bin_path,"get","entity","-e",et,"--all","-o","json"], capture_output=True, timeout=timeout, text=True)
            if proc.returncode!=0:
                continue
            txt=proc.stdout.strip()
            if not txt: continue
            j=json.loads(txt)
            ents=j.get("entity") or j.get("entities") or []
            flats=[flatten_idf_entity(e) for e in ents]
            flats=[f for f in flats if f]
            out[et]=flats
        except Exception:
            continue
    return out if any(out.values()) else None

def _load_via_probe(types):
    probe_dirs = [d for d in _probe_dirs() if d.exists()]
    if not probe_dirs:
        return None
    out={}
    for et in types:
        flats_all=[]
        for pd in probe_dirs:
            p=pd/f"{et}.json"
            if not p.exists():
                continue
            try:
                j=json.loads(p.read_text())
                ents=j.get("entity") or j.get("entities") or []
                flats=[flatten_idf_entity(e) for e in ents]
                flats=[f for f in flats if f]
                if flats:
                    flats_all=flats
                    break
            except Exception:
                continue
        if flats_all:
            out[et]=flats_all
    return out if any(out.values()) else None

class IdfSource:
    """Per-request IDF source – no process-global state.

    Usage:
        src = IdfSource(); if src.available(): idx = src.load()
    or directly via convenience helpers vm_name_for_port(..., idf=idx).

    snapshot_data: optional dict from snapshot file ``idf.entities`` to use
    instead of live probe/idfcli (used when ``ovnql snapshot --with-idf`` was taken).
    """
    def __init__(self, probe_dirs=None, idfcli_candidates=None, snapshot_data=None):
        self.probe_dirs = probe_dirs  # None => use _probe_dirs()
        self.idfcli_candidates = idfcli_candidates
        self.snapshot_data = snapshot_data
        self._idx = None
        self._status = "unloaded"  # unloaded | ok | unavailable | error
        self._error = None

    def _probe(self):
        if self.probe_dirs is not None:
            return [d for d in self.probe_dirs if d.exists()]
        return [d for d in _probe_dirs() if d.exists()]

    def _snapshot_available(self):
        return isinstance(self.snapshot_data, dict) and any(self.snapshot_data.get(k) for k in ENTITY_TYPES)

    def _load_raw(self, types):
        # snapshot takes precedence when present
        if self._snapshot_available():
            # snapshot_data may be either {entity_type: [flats]} or {entity_type: [raw_entities]}
            # our snapshot stores flats directly (see cli.py snapshot)
            out={}
            for et in types:
                flats=self.snapshot_data.get(et)
                if flats:
                    # if already flattened (has uuid), use; else flatten
                    if isinstance(flats, list) and flats and isinstance(flats[0], dict) and "uuid" in flats[0]:
                        out[et]=flats
                    else:
                        # raw IDF entities need flattening
                        out[et]=[f for f in (flatten_idf_entity(e) for e in flats) if f]
            if out:
                return out
        # allow injection for tests
        # If caller explicitly supplied probe_dirs (e.g. test fixture),
        # honour that isolation and do NOT consult live idfcli – otherwise
        # a PC with a real IDF would shadow the fixture.
        if self.probe_dirs is None:
            if self.idfcli_candidates is not None:
                old = IDFCLI_CANDIDATES[:]
                try:
                    globals()["IDFCLI_CANDIDATES"] = self.idfcli_candidates
                    data = _load_via_idfcli(types)
                    if data: return data
                finally:
                    globals()["IDFCLI_CANDIDATES"] = old
            else:
                data = _load_via_idfcli(types)
                if data: return data
        else:
            # explicit probe_dirs – still respect an explicit empty idfcli_candidates
            # that a test may use to force probe-only, but by default skip idfcli
            if self.idfcli_candidates is not None and len(self.idfcli_candidates) == 0:
                pass
            elif self.idfcli_candidates is not None:
                old = IDFCLI_CANDIDATES[:]
                try:
                    globals()["IDFCLI_CANDIDATES"] = self.idfcli_candidates
                    data = _load_via_idfcli(types)
                    if data: return data
                finally:
                    globals()["IDFCLI_CANDIDATES"] = old
        # probe fallback
        probe_dirs = self._probe()
        if not probe_dirs:
            return None
        # inline probe load using our dirs
        out={}
        for et in types:
            flats_all=[]
            for pd in probe_dirs:
                p=pd/f"{et}.json"
                if not p.exists(): continue
                try:
                    j=json.loads(p.read_text())
                    ents=j.get("entity") or j.get("entities") or []
                    flats=[flatten_idf_entity(e) for e in ents]
                    flats=[f for f in flats if f]
                    if flats:
                        flats_all=flats; break
                except Exception:
                    continue
            if flats_all:
                out[et]=flats_all
        return out if any(out.values()) else None

    def load(self, types=None, force=False):
        if self._idx is not None and not force:
            return self._idx
        types = types or ENTITY_TYPES
        try:
            data = self._load_raw(types)
        except Exception as e:
            self._status = "error"; self._error = str(e); self._idx = {}
            return self._idx
        if not data:
            self._status = "unavailable"; self._idx = {}
            return self._idx
        idx={}
        idx["virtual_network_by_uuid"]={r["uuid"]:r for r in data.get("virtual_network",[]) if r.get("uuid")}
        idx["vm_by_uuid"]={r["uuid"]:r for r in data.get("vm",[]) if r.get("uuid")}
        idx["virtual_nic_by_uuid"]={r["uuid"]:r for r in data.get("virtual_nic",[]) if r.get("uuid")}
        idx["atlas_port_by_uuid"]={r["uuid"]:r for r in data.get("atlas_port",[]) if r.get("uuid")}
        idx["category_by_uuid"]={r["uuid"]:r for r in data.get("category",[]) if r.get("uuid")}
        idx["atlas_virtual_network_by_uuid"]={r["uuid"]:r for r in data.get("atlas_virtual_network",[]) if r.get("uuid")}
        idx["atlas_port_set_by_uuid"]={r["uuid"]:r for r in data.get("atlas_port_set",[]) if r.get("uuid")}
        idx["atlas_subnet_by_uuid"]={r["uuid"]:r for r in data.get("atlas_subnet",[]) if r.get("uuid")}
        idx["atlas_route_table_by_uuid"]={r["uuid"]:r for r in data.get("atlas_route_table",[]) if r.get("uuid")}
        idx["layer2_stretch_by_uuid"]={r["uuid"]:r for r in data.get("layer2_stretch",[]) if r.get("uuid")}
        idx["bgp_session_by_uuid"]={r["uuid"]:r for r in data.get("bgp_session",[]) if r.get("uuid")}
        idx["vpn_gateway_by_uuid"]={r["uuid"]:r for r in data.get("vpn_gateway",[]) if r.get("uuid")}
        idx["network_address_group_by_uuid"]={r["uuid"]:r for r in data.get("network_address_group",[]) if r.get("uuid")}
        idx["network_entity_group_by_uuid"]={r["uuid"]:r for r in data.get("network_entity_group",[]) if r.get("uuid")}
        idx["network_security_policy_by_uuid"]={r["uuid"]:r for r in data.get("network_security_policy",[]) if r.get("uuid")}
        idx["network_service_group_by_uuid"]={r["uuid"]:r for r in data.get("network_service_group",[]) if r.get("uuid")}
        idx["service_chain_by_uuid"]={r["uuid"]:r for r in data.get("service_chain",[]) if r.get("uuid")}
        idx["network_function_by_uuid"]={r["uuid"]:r for r in data.get("network_function",[]) if r.get("uuid")}
        idx["network_function_chain_by_uuid"]={r["uuid"]:r for r in data.get("network_function_chain",[]) if r.get("uuid")}
        idx["network_flow_info_by_uuid"]={r["uuid"]:r for r in data.get("network_flow_info",[]) if r.get("uuid")}
        # host / cluster enrichment for chassis -> node mapping
        idx["node_by_uuid"]={r["uuid"]:r for r in data.get("node",[]) if r.get("uuid")}
        idx["cluster_by_uuid"]={r["uuid"]:r for r in data.get("cluster",[]) if r.get("uuid")}
        # quick lookup: node_name -> node, host IP (strip /mask) -> node
        node_by_name={}
        node_by_ip={}
        for r in data.get("node",[]):
            nn=r.get("node_name")
            if nn: node_by_name[nn]=r
            # ipv4_addresses is list like ["10.19.225.161/255.255.255.0"] -> strip mask
            for ip_entry in r.get("ipv4_addresses") or []:
                if isinstance(ip_entry, str):
                    ip=ip_entry.split("/")[0].strip()
                    if ip: node_by_ip[ip]=r
            # service_vm_ipv4 is CVM IP
            cvm=r.get("service_vm_ipv4_address")
            if isinstance(cvm, str) and cvm:
                node_by_ip[cvm.strip()]=r
        idx["node_by_name"]=node_by_name
        idx["node_by_ip"]=node_by_ip
        # cluster helpers: name -> cluster, external_ip -> cluster
        cluster_by_name={r.get("cluster_name"):r for r in data.get("cluster",[]) if r.get("cluster_name")}
        cluster_by_ip={}
        for r in data.get("cluster",[]):
            eip=r.get("external_ip_address")
            if eip: cluster_by_ip[eip]=r
        idx["cluster_by_name"]=cluster_by_name
        idx["cluster_by_ip"]=cluster_by_ip
        abac_by_kind_id={}; vpc_categories={}; vm_categories={}
        for r in data.get("abac_entity_capability",[]):
            kind=r.get("kind"); kind_id=r.get("kind_id"); cat_list=r.get("category_id_list") or []
            if not kind_id: continue
            abac_by_kind_id[(kind,kind_id)]=cat_list
            if kind=="virtual_network": vpc_categories[kind_id]=cat_list
            elif kind=="vm": vm_categories[kind_id]=cat_list
        idx["abac_by_kind_id"]=abac_by_kind_id
        idx["vpc_categories"]=vpc_categories
        idx["vm_categories"]=vm_categories
        idx["_raw"]=data
        self._idx = idx; self._status = "ok"
        return idx

    def available(self):
        if self._idx is not None:
            return self._status == "ok" and bool(self._idx)
        if self._snapshot_available():
            return True
        # probe without caching
        probe_dirs = self._probe()
        if any((pd / f"{ENTITY_TYPES[0]}.json").exists() for pd in probe_dirs):
            return True
        if _which(*IDFCLI_CANDIDATES):
            return True
        return False

# Backward-compat global helpers – delegate to a per-call source when no idx given.
# Tests that previously patched idf_mod._cached should migrate to IdfSource injection,
# but we keep a minimal compat shim so existing call sites don't break.

def load_idf(types=None, force=False):
    # No global cache – each call probes anew unless caller holds an IdfSource.
    # For compat, we still cache within this call only if explicitly forced via env.
    src = IdfSource()
    return src.load(types=types, force=force)

def vm_name_for_port(port_name, idf=None):
    if not port_name or not port_name.startswith("port_"):
        return None
    uuid=port_name[5:]
    if idf is None:
        idf=load_idf()
    ap=idf.get("atlas_port_by_uuid",{}).get(uuid)
    if not ap: return None
    vm_uuid=ap.get("vm_uuid")
    if vm_uuid:
        vm=idf.get("vm_by_uuid",{}).get(vm_uuid)
        if vm: return vm.get("vm_name") or ap.get("hostname")
    return ap.get("hostname")

def dhcp_ips_for_port(port_name, idf=None):
    if not port_name or not port_name.startswith("port_"):
        return []
    uuid=port_name[5:]
    if idf is None:
        idf=load_idf()
    ap=idf.get("atlas_port_by_uuid",{}).get(uuid)
    if not ap: return []
    ips=[]
    for k in ("discovered_ipv4_info_list.ip_address","ip_address_list","discovered_ipv4_info_list","discovered_ipv4_info_list.ip_address"):
        v=ap.get(k)
        if isinstance(v, list): ips.extend(v)
        elif isinstance(v, str) and v: ips.append(v)
    seen=set(); out=[]
    for ip in ips:
        if ip and ip not in seen:
            seen.add(ip); out.append(ip)
    return out

def vm_categories_for_uuid(vm_uuid, idf=None):
    if idf is None: idf=load_idf()
    cat_ids=idf.get("vm_categories",{}).get(vm_uuid,[])
    cats=[]
    for cid in cat_ids:
        c=idf.get("category_by_uuid",{}).get(cid)
        if c: cats.append(c.get("fq_name") or c.get("name"))
    return cats

def subnet_info(subnet_uuid, idf=None):
    if idf is None: idf=load_idf()
    vn=idf.get("virtual_network_by_uuid",{}).get(subnet_uuid)
    if not vn: return {}
    cats=[]
    for cid in vn.get("category_uuid_list") or []:
        c=idf.get("category_by_uuid",{}).get(cid)
        if c: cats.append(c.get("fq_name") or c.get("name"))
    return {"name": vn.get("name"), "cidr": vn.get("ipv4_subnet"), "overlay": vn.get("overlay_network_uuid"), "categories": cats}

def hostname_for_port(port_name, idf=None):
    if not port_name or not port_name.startswith("port_"):
        return None
    uuid=port_name[5:]
    if idf is None:
        idf=load_idf()
    ap=idf.get("atlas_port_by_uuid",{}).get(uuid)
    if not ap: return None
    return ap.get("hostname") or None

def port_sets_for_port(port_name, idf=None):
    if not port_name or not port_name.startswith("port_"):
        return []
    uuid=port_name[5:]
    if idf is None:
        idf=load_idf()
    ap=idf.get("atlas_port_by_uuid",{}).get(uuid) or {}
    vnic=ap.get("virtual_nic_uuid")
    # vpc for this port (overlay)
    vpc_uuid=None
    if ap.get("virtual_network_uuid") and ap["virtual_network_uuid"] in idf.get("atlas_virtual_network_by_uuid",{}):
        vpc_uuid=ap["virtual_network_uuid"]
    elif ap.get("subnet_uuid"):
        si=subnet_info(ap["subnet_uuid"], idf)
        vpc_uuid=si.get("overlay")
    if not vpc_uuid and ap.get("virtual_network_uuid"):
        si2=subnet_info(ap["virtual_network_uuid"], idf)
        vpc_uuid=si2.get("overlay") or ap["virtual_network_uuid"]
    # Strict membership only: NIC must be listed in virtual_nic_uuid_list.
    # Never match on virtual_network_uuid == vpc_uuid – that is VPC-level, not
    # per-port membership, and previously caused false positives (e.g. Quarantine
    # Forensic showing for a port whose NIC was not actually in the set).
    out=[]
    for ps in idf.get("atlas_port_set_by_uuid",{}).values():
        lst=ps.get("virtual_nic_uuid_list") or []
        if vnic and vnic in lst:
            # Show UUID (with human name when available) so the caller can verify
            # strict membership: `uuid (name)` if nic is in the set.
            uuid = ps.get("uuid") or ps.get("name") or ""
            name = ps.get("name") or ""
            if uuid and name and uuid != name:
                out.append(f"{uuid} ({name})")
            else:
                out.append(uuid or name)
    # dedupe preserve order
    seen=set(); uniq=[]
    for x in out:
        if x and x not in seen:
            seen.add(x); uniq.append(x)
    return uniq

def vpc_info_for_port(port_name, idf=None):
    if not port_name or not port_name.startswith("port_"):
        return {}
    uuid=port_name[5:]
    if idf is None:
        idf=load_idf()
    ap=idf.get("atlas_port_by_uuid",{}).get(uuid) or {}
    vpc_uuid=None
    if ap.get("virtual_network_uuid") and ap["virtual_network_uuid"] in idf.get("atlas_virtual_network_by_uuid",{}):
        vpc_uuid=ap["virtual_network_uuid"]
    elif ap.get("subnet_uuid"):
        si=subnet_info(ap["subnet_uuid"], idf)
        vpc_uuid=si.get("overlay")
    if not vpc_uuid and ap.get("virtual_network_uuid"):
        si2=subnet_info(ap["virtual_network_uuid"], idf)
        vpc_uuid=si2.get("overlay") or ap["virtual_network_uuid"]
    if vpc_uuid:
        return vpc_info(vpc_uuid, idf)
    return {}

def vpc_info(overlay_uuid, idf=None):
    if idf is None: idf=load_idf()
    cat_ids=idf.get("vpc_categories",{}).get(overlay_uuid,[])
    cats=[]
    for cid in cat_ids:
        c=idf.get("category_by_uuid",{}).get(cid)
        if c:
            fq=c.get("fq_name")
            if fq: cats.append(fq)
            else: cats.append(c.get("name") or c.get("user_specified_name") or "")
            if not cats[-1]: cats.pop()
    # human VPC name: canonical source is atlas_virtual_network.name – exists for every
    # user VPC and uuid matches Logical_Router name suffix. Works uniformly.
    human=None
    avn=idf.get("atlas_virtual_network_by_uuid",{}).get(overlay_uuid)
    if avn and avn.get("name"):
        human=avn["name"].strip()
    # fallback: derive from subnet names sharing this overlay (generic, no hardcoding)
    if not human:
        subs=[v for v in idf.get("virtual_network_by_uuid",{}).values() if v.get("overlay_network_uuid")==overlay_uuid]
        if subs:
            names=[s.get("name") for s in subs if s.get("name")]
            if names:
                filtered=[n for n in names if not n.startswith("transit")]
                base_names=filtered if len(filtered)>=2 else names
                prefix=base_names[0]
                for n in base_names[1:]:
                    ml=min(len(prefix), len(n))
                    i=0
                    while i<ml and prefix[i]==n[i]:
                        i+=1
                    prefix=prefix[:i]
                    if not prefix: break
                prefix=prefix.rstrip("_-")
                for suffix in ("_inbound","_outbound","_secured","_jump","_no_cat","_cat"):
                    if prefix.endswith(suffix):
                        prefix=prefix[: -len(suffix)].rstrip("_-")
                if prefix and prefix.count("_") >= 3:
                    parts=prefix.split("_")
                    if len(parts) >= 3 and parts[1]=="vpc":
                        candidate="_".join(parts[:3])
                        if candidate and len(candidate) >= len("pc1_vpc_a"):
                            prefix=candidate
                if prefix: human=prefix
                else:
                    src=filtered[0] if filtered else names[0]
                    human=src.split("_sub")[0]
                    for suffix in ("_inbound_no_cat","_outbound_no_cat","_inbound_cat","_outbound_cat","_secured_cat","_secured_no_cat","_jump"):
                        if human.endswith(suffix):
                            human=human[: -len(suffix)]
                            break
                    if not human:
                        human=src.split("_sub")[0]
    return {"categories": cats, "human": human or overlay_uuid}


# --- host / chassis helpers -------------------------------------------------

def _strip_mask(ip):
    if not isinstance(ip, str): return ""
    return ip.split("/")[0].strip()

def node_for_chassis(chassis_name, tunnel_ip=None, idf=None):
    """Resolve IDF node for an OVN chassis (hostname or tunnel IP)."""
    if idf is None:
        idf=load_idf()
    # prefer exact chassis/hostname match (node_name == chassis)
    if chassis_name:
        n=idf.get("node_by_name",{}).get(chassis_name)
        if n: return n
        # also try IP map if chassis looks like IP (geneve chassis sometimes uses IP)
        if chassis_name in idf.get("node_by_ip",{}):
            return idf["node_by_ip"][chassis_name]
    if tunnel_ip:
        # tunnel_ip may be list (OVN chassis_ip view returns list/tunnel_ip)
        ips=[]
        if isinstance(tunnel_ip, list): ips=tunnel_ip
        elif isinstance(tunnel_ip, str): ips=[tunnel_ip]
        for ip in ips:
            ip=_strip_mask(ip)
            if ip and ip in idf.get("node_by_ip",{}):
                return idf["node_by_ip"][ip]
            # also check comma-separated
            if ip and "," in ip:
                for part in ip.split(","):
                    p=_strip_mask(part)
                    if p and p in idf.get("node_by_ip",{}):
                        return idf["node_by_ip"][p]
        # single string with CIDR already handled
    return None

def host_details_for_chassis(chassis_name, tunnel_ip=None, idf=None):
    """Return Infrastructure Domain/Cluster/Host dict for a chassis, or {}."""
    if idf is None:
        idf=load_idf()
    node=node_for_chassis(chassis_name, tunnel_ip, idf)
    if not node:
        return {}
    host_name=node.get("node_name") or chassis_name
    host_ip_list=node.get("ipv4_addresses") or []
    host_ip=_strip_mask(host_ip_list[0]) if host_ip_list else ""
    # fallback: if tunnel_ip looks like host IP, prefer it (tunnel_ip is geneve encap)
    # but IDF host_ip is authoritative for Host IP field the user asked for
    cvm_ip=node.get("service_vm_ipv4_address") or ""
    bmc_ip=node.get("bmc_ip") or ""
    cluster_uuid=node.get("_cluster_uuid_") or ""
    cluster=node.get("cluster_name") or ""
    if not cluster and cluster_uuid:
        cl=idf.get("cluster_by_uuid",{}).get(cluster_uuid)
        if cl: cluster=cl.get("cluster_name") or cluster
    # Domain is the PC cluster (hypervisor_types == kNull or name starts with PC_)
    domain=""
    # find PC cluster: the one not matching this node's cluster_uuid
    for cl in idf.get("cluster_by_uuid",{}).values():
        if cl.get("cluster_name","").startswith("PC_"):
            domain=cl.get("cluster_name")
            break
    if not domain:
        # fallback: pick cluster with kNull hypervisor
        for cl in idf.get("cluster_by_uuid",{}).values():
            hts=cl.get("hypervisor_types") or []
            if isinstance(hts, list) and "kNull" in hts:
                domain=cl.get("cluster_name") or ""
                break
    # if still no domain, use first cluster not equal to node's
    if not domain:
        for cid, cl in idf.get("cluster_by_uuid",{}).items():
            if cid != cluster_uuid:
                domain=cl.get("cluster_name") or ""
                break
    return {
        "domain": domain,
        "cluster": cluster,
        "cluster_uuid": cluster_uuid,
        "host": host_name,
        "host_ip": host_ip,
        "host_ips": [_strip_mask(x) for x in (host_ip_list or []) if _strip_mask(x)],
        "cvm_ip": cvm_ip,
        "bmc_ip": bmc_ip,
        "node_uuid": node.get("uuid") or node.get("_uuid") or "",
        "node_status": node.get("node_status") or "",
        "hypervisor": node.get("hypervisor_full_name") or node.get("hypervisor_type") or "",
        "is_compute_only": node.get("is_compute_only"),
    }
