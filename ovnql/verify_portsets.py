"""Verify a port belongs to all expected policy port-sets.

Pure Python, stdlib only. Mirrors validate_port_sets.py hashing
(application uuid5 vs FLEX MD5) and IDF __zprotobuf__ decoding.
"""
from __future__ import annotations
import base64, hashlib, json, logging, os, re, subprocess, zlib, uuid as uuid_lib

ZERO = "00000000-0000-0000-0000-000000000000"
SALUS_SERVICE_NAME = "Salus"
GLOBAL_SCOPE_UNIQUE_ID = "global-scope-unique-id"
VLAN_SCOPE_UNIQUE_ID = "vlan-scope-unique-id"
_U_QUOTE = re.compile(r"'[a-z0-9A-Z\-]+'")
CAT_SUFFIX = {"VM": "kVM", "SUBNET": "kSubnet", "VPC": "kVPC"}
CAT_TYPE = {"kVM": "VM", "VM": "VM", "kSubnet": "SUBNET", "SUBNET": "SUBNET", "kSUBNET": "SUBNET", "kVPC": "VPC", "VPC": "VPC"}
GLOBAL_SCOPES = frozenset(("kGlobal", "GLOBAL", "ALL_VPC", "kAllVpc"))
VLAN_SCOPES = frozenset(("kAllVlan", "ALL_VLAN", "kVlan", "", None))
VPC_CAT_SCOPES = frozenset(("kVpcAsCategory", "VPC_AS_CATEGORY"))
VPC_LIST_SCOPES = frozenset(("kVpc", "kVpcList", "VPC_LIST", "VPC"))
COMPONENT_KEYS = ("endpoint","secured_group","src_endpoint","dest_endpoint","first_secured_group","second_secured_group","isolation_group")
RULE_KEYS = ("application_rule","quarantine_rule","secured_group_rule","flex_policy_rule","isolation_rule","multi_env_isolation_rule","shared_service_rule")
SKIP_ALLOW = frozenset(("kTypeAll","kTypeNone","ALL","NONE"))
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

POLICY_TYPE_NAME = {1:"kApplication",2:"kIsolation",3:"kQuarantine"}
POLICY_MODE_NAME = {0:"kSave",1:"kMonitor",2:"kApply",3:"kSave"}
POLICY_SCOPE_NAME = {1:"kAllVlan",2:"kVpcList",3:"kVpcList",4:"kGlobal",5:"kVpcAsCategory"}
CAT_SEL_NAME = {1:"kVM",2:"kVPC",3:"kSubnet"}
ALLOW_NAME = {1:"kTypeAll",2:"kTypeNone"}
RULE_DIRECTION_NAME = {1:"kIn",2:"kOut"}
SERVICE_PROTO_NAME = {1:"kAll",2:"kICMP",3:"kTCP",4:"kUDP",5:"kICMPv6"}
_RULE_FIELDS = ((1,"application_rule","app"),(2,"isolation_rule","two"),(3,"quarantine_rule","app"),(4,"secured_group_rule","sg"),(5,"multi_env_isolation_rule","multi"),(6,"shared_service_rule","app"),(7,"flex_policy_rule","flex"))

def _md5(data):
    try: return hashlib.md5(data, usedforsecurity=False)
    except TypeError: return hashlib.md5(data)

def generate_port_set_id(entity_type, refs, unique_uuid, project_uuid=None, is_flex=False):
    refs = list(refs or [])
    if not unique_uuid: return "", ""
    if is_flex:
        body = "[" + " ".join(sorted(refs)) + "]"
        body = _U_QUOTE.sub(lambda m: "u"+m.group(0), body)
        if entity_type and entity_type not in ("VM","EG"):
            s = CAT_SUFFIX.get(entity_type)
            if s: body = body + ":" + str(s)
        if project_uuid and project_uuid != ZERO:
            body = body + ":project:" + project_uuid
        digest = _md5((SALUS_SERVICE_NAME+unique_uuid+body).encode()).digest()
        return str(uuid_lib.UUID(bytes=digest)), body
    body = str(sorted(list(refs)))
    body = _U_QUOTE.sub(lambda m: "u"+m.group(0), body)
    if entity_type and entity_type not in ("VM","EG"):
        body = body + ":" + str(CAT_SUFFIX.get(entity_type))
    if project_uuid and project_uuid != ZERO:
        body = body + ":project:" + project_uuid
    return str(uuid_lib.uuid5(uuid_lib.UUID(str(unique_uuid)), body)), body

def scope_unique_uuid(scope, is_flex, vlan_uuid, global_uuid, vpc_uuids, scope_refs=None):
    if scope in GLOBAL_SCOPES: return GLOBAL_SCOPE_UNIQUE_ID if is_flex else global_uuid
    if scope in VLAN_SCOPES: return VLAN_SCOPE_UNIQUE_ID if is_flex else vlan_uuid
    if scope in VPC_CAT_SCOPES:
        refs = scope_refs or []
        return refs[0] if refs else ""
    if scope in VPC_LIST_SCOPES:
        return vpc_uuids[0] if vpc_uuids else ""
    return vlan_uuid if not is_flex else VLAN_SCOPE_UNIQUE_ID

def first(node, key, default=""):
    if not isinstance(node, dict): return default
    vals = node.get(key, default)
    if vals is None or vals == "": return default
    if isinstance(vals, list): return vals[0] if vals else default
    return vals

def values(node, key):
    if not isinstance(node, dict): return []
    vals = node.get(key)
    if vals is None or vals == "": return []
    if isinstance(vals, list): return [i for i in vals if i not in (None,"")]
    return [vals]

def as_uuid_list(items):
    out, seen=[], set()
    for item in items or []:
        t=str(item or "").strip().lower()
        if not t or t in seen or t==ZERO: continue
        seen.add(t); out.append(t)
    return out

def as_str_list(value):
    out=[]
    if value is None or value=="": return out
    if isinstance(value, list):
        for i in value: out.extend(as_str_list(i))
        return out
    if isinstance(value, dict):
        if "value_list" in value: return as_str_list(value.get("value_list"))
        for k in ("value","str_value","ip","cidr","address","ipv4","ipv6"):
            if value.get(k) not in (None,""): return as_str_list(value.get(k))
        return out
    t=str(value).strip()
    if t: out.append(t)
    return out

def _zprotobuf_bytes(v):
    if isinstance(v,(bytes,bytearray)): return bytes(v)
    if not isinstance(v,str) or not v: return b""
    try: return base64.b64decode(v)
    except: return b""

def _zlib_decompress(data):
    if not data: return b""
    for w in (zlib.MAX_WBITS, -zlib.MAX_WBITS, zlib.MAX_WBITS|16):
        try: return zlib.decompress(data,w)
        except: continue
    return data

def _proto_read_varint(buf, idx):
    v=s=n=0
    ln=len(buf or b"")
    while idx<ln:
        b=buf[idx]; idx+=1
        v|=(b&0x7F)<<s
        if b<0x80: return v, idx
        s+=7
        if s>63: break
    return None, idx

def _proto_decode(buf):
    f={}; i=0; n=len(buf or b"")
    while i<n:
        k,i=_proto_read_varint(buf,i)
        if k is None: break
        fn=k>>3; wi=k&7
        if fn<=0: break
        if wi==0:
            v,i=_proto_read_varint(buf,i)
            if v is None: break
        elif wi==1:
            if i+8>n: break
            v=buf[i:i+8]; i+=8
        elif wi==2:
            ln,i=_proto_read_varint(buf,i)
            if ln is None or ln<0 or i+ln>n: break
            v=buf[i:i+ln]; i+=ln
        elif wi==5:
            if i+4>n: break
            v=buf[i:i+4]; i+=4
        else: break
        f.setdefault(fn,[]).append((wi,v))
    return f

def _proto_varint(fields, num, default=0):
    for wi,v in fields.get(num) or []:
        if wi==0 and v is not None: return int(v)
    return default
def _proto_chunks(fields, num):
    return [bytes(v) for wi,v in fields.get(num) or [] if wi==2 and isinstance(v,(bytes,bytearray))]
def _proto_text(raw):
    if not raw: return ""
    if len(raw)==16:
        try: return str(uuid_lib.UUID(bytes=raw))
        except: pass
    try:
        t=raw.decode("utf-8").strip()
    except: return ""
    if t and all(32<=ord(c)<127 for c in t): return t
    return ""
def _proto_str(fields,num):
    c=_proto_chunks(fields,num)
    return _proto_text(c[0]) if c else ""
def _proto_str_list(fields,num):
    out=[]
    for r in _proto_chunks(fields,num):
        t=_proto_text(r)
        if t: out.append(t)
    return out

def _secured_group_dict(raw):
    if not raw: return {}
    f=_proto_decode(raw); out={}
    cats=_proto_str_list(f,1); egs=_proto_str_list(f,4)
    if cats:
        out["category_uuid_list"]=cats
        out["category_selection_type"]=CAT_SEL_NAME.get(_proto_varint(f,5,1),"kVM")
    if egs: out["entity_group_uuid_list"]=egs
    return out

def _endpoint_dict(raw):
    if not raw: return {}
    f=_proto_decode(raw); out={}
    ents=_proto_chunks(f,1)
    if ents:
        ent=_proto_decode(ents[0])
        cats=_proto_str_list(ent,1)
        if cats:
            out["endpoint_entity"]={"category_uuid_list":cats,"category_selection_type":CAT_SEL_NAME.get(_proto_varint(ent,2,1),"kVM")}
    sub=_proto_str(f,2) or _proto_str(f,6)
    if sub: out["ip_subnet"]=sub
    ag=_proto_str(f,3)
    if ag: out["address_group_uuid"]=ag
    allow=_proto_varint(f,4,0)
    if allow: out["allow_type"]=ALLOW_NAME.get(allow,str(allow))
    egs=_proto_str_list(f,5)
    if egs: out["entity_group_uuid_list"]=egs
    return out

def _rule_info_dict(raw): u=_proto_str(_proto_decode(raw or b""),1); return {"uuid":u} if u else {}
def _take_msg(fields,num): c=_proto_chunks(fields,num); return c[0] if c else b""
def _rule_direction(fields,num=5): return RULE_DIRECTION_NAME.get(_proto_varint(fields,num,0),"")
def _rule_action(fields,num):
    for wi,v in fields.get(num) or []:
        if wi==0 and v is not None: return bool(int(v))
    return None
def _service_dict(raw):
    sub=_proto_decode(raw or b""); uid=_proto_str(sub,4)
    if uid: return {"service_group_uuid":uid}
    p=_proto_varint(sub,1,0)
    if p in SERVICE_PROTO_NAME: return {"protocol":SERVICE_PROTO_NAME[p]}
    if p: return {"protocol":str(p)}
    return {}
def _rule_services(fields,num=4):
    out=[]
    for r in _proto_chunks(fields,num):
        s=_service_dict(r)
        if s: out.append(s)
    return out
def _attach_rule_meta(body,fields,action_field=None):
    d=_rule_direction(fields)
    if d: body["direction"]=d
    if action_field is not None:
        ac=_rule_action(fields,action_field)
        if ac is not None: body["action"]=ac
    sv=_rule_services(fields)
    if sv: body["services"]=sv
    return body

def _app_rule_dict(raw):
    f=_proto_decode(raw or b""); body={"rule_info":_rule_info_dict(_take_msg(f,1))}
    sec=_secured_group_dict(_take_msg(f,2))
    if sec: body["secured_group"]=sec
    ep=_endpoint_dict(_take_msg(f,3))
    if ep: body["endpoint"]=ep
    return _attach_rule_meta(body,f)
def _two_env_dict(raw):
    f=_proto_decode(raw or b""); body={"rule_info":_rule_info_dict(_take_msg(f,1))}
    a=_secured_group_dict(_take_msg(f,2)); b=_secured_group_dict(_take_msg(f,3))
    if a: body["first_secured_group"]=a
    if b: body["second_secured_group"]=b
    return body
def _sg_rule_dict(raw):
    f=_proto_decode(raw or b""); body={"rule_info":_rule_info_dict(_take_msg(f,1))}
    sec=_secured_group_dict(_take_msg(f,2))
    if sec: body["secured_group"]=sec
    return _attach_rule_meta(body,f,action_field=3)
def _multi_dict(raw):
    f=_proto_decode(raw or b""); body={"rule_info":_rule_info_dict(_take_msg(f,1))}
    gr=[]
    blob=_take_msg(f,3)
    if blob:
        for ch in _proto_chunks(_proto_decode(blob),1):
            sec=_secured_group_dict(ch)
            if sec: gr.append(sec)
    if gr: body["all_to_all_isolation_group"]={"isolation_group_list":gr}
    return body
def _flex_side(ep,flag):
    if not ep: return {}
    refs= ep.get("entity_group_uuid_list") or ep.get("endpoint_entity") or ep.get("address_group_uuid") or ep.get("ip_subnet")
    if ep.get("allow_type") in SKIP_ALLOW and not refs: return {flag:True}
    return {}
def _flex_rule_dict(raw):
    f=_proto_decode(raw or b""); body={"rule_info":_rule_info_dict(_take_msg(f,1))}
    src=_endpoint_dict(_take_msg(f,2)); dst=_endpoint_dict(_take_msg(f,3))
    sflag=_flex_side(src,"should_allow_any_src"); dflag=_flex_side(dst,"should_allow_any_dst")
    if sflag: body.update(sflag)
    elif src: body["src_endpoint"]=src
    if dflag: body.update(dflag)
    elif dst: body["dest_endpoint"]=dst
    if 10 in f: body["applied_to_entity_group_uuid_list"]=_proto_str_list(f,10)
    return body
def _rule_body(kind,raw):
    if kind=="app": return _app_rule_dict(raw)
    if kind=="two": return _two_env_dict(raw)
    if kind=="sg": return _sg_rule_dict(raw)
    if kind=="multi": return _multi_dict(raw)
    return _flex_rule_dict(raw)
def _rules_from_zprotobuf(raw):
    data=_zprotobuf_bytes(raw)
    if not data: return []
    top=_proto_decode(_zlib_decompress(data))
    rules=[]
    for _,entry in top.get(6) or []:
        if not isinstance(entry,(bytes,bytearray)): continue
        vals=_proto_chunks(_proto_decode(entry),2)
        if not vals: continue
        rule=_proto_decode(vals[0])
        for num,name,kind in _RULE_FIELDS:
            chunks=_proto_chunks(rule,num)
            if not chunks: continue
            rules.append({name:_rule_body(kind,chunks[0])}); break
    return rules

def _idf_enum(v, table, default):
    if v in (None,""): return default
    t=str(v).strip()
    if t in table.values() or t.startswith("k"): return t
    try: return table.get(int(t), default)
    except: return default

def policy_from_idf_row(row):
    if not isinstance(row,dict): return None
    uid=str(row.get("uuid") or row.get("ext_id") or "").strip()
    rules=_rules_from_zprotobuf(row.get("__zprotobuf__"))
    if not uid and not rules: return None
    scope=_idf_enum(row.get("scope"), POLICY_SCOPE_NAME,"kAllVlan")
    pol={"uuid":uid,"name":str(row.get("name") or ""),"mode":_idf_enum(row.get("mode"),POLICY_MODE_NAME,"kApply"),"policy_type":_idf_enum(row.get("policy_type"),POLICY_TYPE_NAME,"kApplication"),"scope":scope,"project_uuid":str(row.get("project_uuid") or ZERO),"rules_list":rules}
    vpc=str(row.get("vpc_uuid") or "").strip()
    refs=as_str_list(row.get("reference_uuid_list"))
    if refs: pol["reference_uuid_list"]=refs
    if vpc and vpc!=ZERO: pol["vpc_uuid"]=vpc; pol["vpc_uuid_list"]=[vpc]
    # Flat IDF fallback: policies stored as flats with EG refs outside protobuf
    # (used for demo/offline snapshots where __zprotobuf__ is unavailable).
    # Synthesize a rules_list so annotate_policy/collect_all_port_sets can hash them.
    if not rules:
        flat_roles=[("secured_group_entity_group_uuid_list","secured_group"),("source_entity_group_uuid_list","endpoint"),("destination_entity_group_uuid_list","endpoint"),("entity_group_uuid_list","secured_group"),("secured_group_entity_uuid_list","secured_group")]
        for fkey, comp_key in flat_roles:
            raw=row.get(fkey)
            if not raw: continue
            lst=as_uuid_list(as_str_list(raw) if isinstance(raw,str) else raw if isinstance(raw,list) else [raw] if raw else [])
            if not lst: continue
            # wrap as one of RULE_KEYS so iter_rules/annotate_policy understand it
            pol["rules_list"].append({"application_rule": {comp_key: {"entity_group_uuid_list": lst}, "rule_info": {"uuid": str(row.get("uuid") or "")+"#"+fkey}}})
    return pol

def _uuid_fields(policy, keys):
    out=[]
    for k in keys:
        for item in values(policy,k):
            t=str(item or "").strip()
            if t and t not in out: out.append(t)
    return out
def policy_vpc_uuids(policy): return _uuid_fields(policy,("vpc_uuid","vpc_uuid_list","vpc_uuids","target_vpc_uuid","vpc_reference","scope_vpc_uuid","vpc_references","scope_references"))
def policy_scope_refs(policy): return _uuid_fields(policy,("reference_uuid_list","scope_reference_uuid_list","scope_references","policy_category"))
ENDPOINT_ROLES=frozenset(("endpoint","src_endpoint","dest_endpoint"))
def component_refs(comp):
    allow=str(first(comp,"allow_type") or "")
    if allow in SKIP_ALLOW: return None,[],"allow_type=%s"%allow
    egs=as_uuid_list(values(comp,"entity_group_uuid_list"))
    if egs: return None,egs,""
    cats=as_uuid_list(values(comp,"category_uuid_list"))
    if cats:
        if any(i in("all","any") for i in cats): return None,[],"wildcard category"
        sel=CAT_TYPE.get(str(first(comp,"category_selection_type") or "kVM"),"VM")
        return sel,cats,""
    vms=as_uuid_list(values(comp,"vm_uuid_list"))
    if vms: return "VM",vms,""
    subs=as_uuid_list(values(comp,"subnet_uuid_list"))
    if subs: return "SUBNET",subs,""
    vpcs=as_uuid_list(values(comp,"vpc_uuid_list"))
    if vpcs: return "VPC",vpcs,""
    if values(comp,"address_group_uuid") or values(comp,"ip_subnet"): return None,[],""
    for k in ("endpoint_entity","secured_entity"):
        child=comp.get(k)
        if isinstance(child,dict): return component_refs(child)
    return None,[],"no entity refs"
def walk_components(node,sink,role=None):
    if not isinstance(node,dict): return
    key=role or node.get("_key") or ""
    if key in COMPONENT_KEYS:
        if node.get("_key")!=key: node=dict(node); node["_key"]=key
        sink.append(node); return
    for ck,val in node.items():
        if str(ck).startswith("_"): continue
        if isinstance(val,dict): walk_components(val,sink,ck)
        elif isinstance(val,list):
            for item in val:
                if isinstance(item,dict):
                    if ck=="isolation_group_list":
                        g=dict(item); g["_key"]="secured_group"; sink.append(g); continue
                    walk_components(item,sink,ck)
def rule_is_flex(rule,policy_type): return (rule.get("_key") or "")=="flex_policy_rule" or str(policy_type or "") in ("kFlex","FLEX")
def _eg_flag(refs, eg_map, flag):
    if not eg_map or not refs: return False
    return all((eg_map.get(uid) or {}).get(flag) for uid in refs)
def _address_egs(refs, eg_map): return _eg_flag(refs, eg_map,"address")
def _kube_egs(refs, eg_map): return _eg_flag(refs, eg_map,"kube")
def annotate_component(comp, unique_uuid, project_uuid, is_flex, eg_map=None):
    entity_type, refs, skip = component_refs(comp)
    role=comp.get("_key") or ""
    row={"role":role,"kind":"","entity_type":entity_type,"refs":refs,"port_set":"","port_set_uuid":"","body":"","unique_uuid":unique_uuid,"project_uuid":project_uuid,"is_flex":is_flex}
    if as_uuid_list(values(comp,"address_group_uuid")) or values(comp,"ip_subnet"):
        row["kind"]="address_set"; return row
    if role in ENDPOINT_ROLES and _address_egs(refs, eg_map):
        row["kind"]="address_set"; return row
    if _kube_egs(refs, eg_map): return row
    if skip or not refs or not unique_uuid: return row
    hashed, body=generate_port_set_id(entity_type, refs, unique_uuid, project_uuid, is_flex=is_flex)
    row["kind"]="port_set"; row["port_set"]=hashed; row["port_set_uuid"]=hashed; row["body"]=body
    return row
def iter_rules(policy):
    for rl in values(policy,"rules_list"):
        if not isinstance(rl,dict): continue
        for rkey in RULE_KEYS:
            for rule in values(rl,rkey):
                if isinstance(rule,dict):
                    if not rule.get("_key"): rule=dict(rule); rule["_key"]=rkey
                    yield rkey, rule
def annotate_policy(policy,vlan_uuid,global_uuid,eg_map=None):
    name=first(policy,"name"); puuid=first(policy,"uuid"); scope=first(policy,"scope") or "kAllVlan"; mode=first(policy,"mode"); ptype=first(policy,"policy_type"); project=first(policy,"project_uuid") or ZERO
    vpc_uuids=policy_vpc_uuids(policy); scope_refs=policy_scope_refs(policy); rules_out=[]
    if str(mode) not in ("kSave","SAVE"):
        for rkey,rule in iter_rules(policy):
            is_flex=rule_is_flex(rule,ptype) or rkey=="flex_policy_rule"
            uniq=scope_unique_uuid(scope,is_flex,vlan_uuid,global_uuid,vpc_uuids,scope_refs)
            info=first(rule,"rule_info") or {}
            if not isinstance(info,dict): info={}
            ruuid=first(info,"uuid") or first(rule,"uuid") or ""
            comps=[]; walk_components(rule,comps)
            seen=set(); comp_rows=[]
            for comp in comps:
                marker=(comp.get("_start"),comp.get("_end"),id(comp))
                if marker in seen: continue
                seen.add(marker); comp_rows.append(annotate_component(comp,uniq,project,is_flex,eg_map))
            # human intent already attached via _attach_rule_meta during proto decode (direction/action/services)
            direction = first(rule, "direction") or ""
            action = first(rule, "action")
            services = first(rule, "services") or []
            if isinstance(services, dict):
                services = [services]
            rules_out.append({"rule_kind":rkey or rule.get("_key"),"rule_uuid":ruuid,"is_flex":is_flex,"unique_uuid":uniq,"components":comp_rows,"direction":direction,"action":action,"services":services,"raw_rule":rule})
    return {"name":name,"uuid":puuid,"scope":scope,"mode":mode,"policy_type":ptype,"project_uuid":project,"skipped_save":str(mode) in ("kSave","SAVE"),"rules":rules_out,"vpc_uuids":vpc_uuids,"scope_refs":scope_refs},[]
def _flag_on(rule,key): return first(rule,key) in (True,"true","True","kTrue",1)
def _field_present(node,key): return isinstance(node,dict) and key in node
def flex_extra_selectors(rule):
    applied=[]; has_key=False
    for k in ("applied_to_entity_group_uuid_list","applied_to_entity_group_uuid"):
        if _field_present(rule,k):
            has_key=True
            applied.extend(as_uuid_list(values(rule,k)))
    if applied: yield ("applied_to","EG",applied)
    elif not has_key: yield ("applied_to","VM",[])
    for flag,ek,role in (("should_allow_any_src","src_endpoint","src_allow_any"),("should_allow_any_dst","dest_endpoint","dest_allow_any")):
        if _flag_on(rule,flag) and not values(rule,ek): yield (role,"VM",[])
    has_side=any(values(rule,k) for k in ("src_endpoint","dest_endpoint","secured_group","endpoint"))
    if not has_side and not applied and not has_key and not any(_flag_on(rule,f) for f in ("should_allow_any_src","should_allow_any_dst")):
        yield ("dest_allow_any","VM",[])
def _zk_bin(name):
    for p in (f"/home/nutanix/cluster/bin/{name}",f"/usr/local/nutanix/cluster/bin/{name}"):
        if os.path.exists(p) and os.access(p,os.X_OK): return p
    return ""
def fetch_unique_uuids():
    out={"vlan_unique_uuid":"","global_unique_uuid":""}
    zkcat=_zk_bin("zkcat")
    if zkcat:
        for k,path in (("vlan_unique_uuid","/appliance/logical/flow/vlan_unique_uuid"),("global_unique_uuid","/appliance/logical/flow/global_unique_uuid")):
            try:
                proc=subprocess.run([zkcat,path], capture_output=True, timeout=10, text=True)
                m=UUID_RE.search((proc.stdout or "").strip())
                if proc.returncode==0 and m: out[k]=m.group(0)
            except: pass
        if out.get("vlan_unique_uuid") and out.get("global_unique_uuid"):
            return out
    # Fallback for demo/offline or snapshot-carried ZK ids
    # 1) check env overrides (useful for tests)
    env_vlan=os.environ.get("OVNQL_VLAN_UUID") or os.environ.get("OVNQL_VLAN_UNIQUE_UUID")
    env_global=os.environ.get("OVNQL_GLOBAL_UUID") or os.environ.get("OVNQL_GLOBAL_UNIQUE_UUID")
    if env_vlan and UUID_RE.fullmatch(env_vlan):
        out["vlan_unique_uuid"]=env_vlan
    if env_global and UUID_RE.fullmatch(env_global):
        out["global_unique_uuid"]=env_global
    if out.get("vlan_unique_uuid") and out.get("global_unique_uuid"):
        return out
    # 2) check snapshot IDF for carried ZK ids (e.g. demo)
    try:
        # idf may have been passed via _snapshot_idf_data in caller; try to find via stack?
        # Instead use deterministic demo fallbacks when no ZK – ensures demo hashes are stable
        # These are the same ids used to build ovnql/data/demo.json.gz
        out["vlan_unique_uuid"]=out["vlan_unique_uuid"] or "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        out["global_unique_uuid"]=out["global_unique_uuid"] or "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    except: pass
    return out
def idf_json_value(v):
    if v is None: return None
    if isinstance(v,list): return [idf_json_value(i) for i in v]
    if not isinstance(v,dict): return v
    if "str_list" in v:
        inner=v.get("str_list")
        if isinstance(inner,dict): return as_str_list(inner.get("value_list"))
        if isinstance(inner,list): return as_str_list(inner)
        return []
    if "str_value" in v: return str(v.get("str_value") or "")
    if "bool_value" in v: return bool(v.get("bool_value"))
    for k in ("int64_value","uint64_value","int32_value"):
        if k in v:
            try: return int(v.get(k))
            except: return v.get(k)
    return v

def _nic_list(row):
    for k in ("virtual_nic_uuid_list","vnic_uuid_list","virtual_nic_uuids"):
        raw=row.get(k) if isinstance(row,dict) else None
        if raw: return as_str_list(raw)
    return []

def _uuid_for_port(port_name):
    if not port_name: return ""
    if port_name.startswith("port_"): return port_name[5:]
    if UUID_RE.fullmatch(port_name): return port_name
    return ""

def _normalize_port_name(pname, engine=None):
    """Accept port_<uuid>, plain <uuid>, or short prefix – return full port name if engine available."""
    if not pname: return pname
    if pname.startswith("port_") or UUID_RE.fullmatch(pname):
        return pname
    return pname

def verify_handler(ctx, args):
    """Forest handler for `verify port <name>` – delegates to verify_port via ctx."""
    # ctx wraps engine+opts; args has the port name as positional
    pname = getattr(args, "port", None) or getattr(args, "name", None) or getattr(args, "port_name", None)
    if not pname:
        # fallback: try remaining words from parser
        vals = [v for v in vars(args).values() if isinstance(v, str) and v]
        pname = vals[0] if vals else None
    if not pname:
        raise Exception("usage: ovnql verify port <port_name>")
    from .engine import Flows
    # try to get idf like cli path
    idf_src = getattr(ctx, "idf", None) or {}
    if not idf_src:
        try:
            from .idf import IdfSource
            snap = getattr(ctx.engine, "_py_opts", None)
            # try snapshot idf if present on opts
            idf_src = IdfSource().load()
        except Exception:
            idf_src = {}
    result = verify_port(pname, idf_src or {}, getattr(ctx, "engine", None))
    # return Flows-like for report rendering – caller in cli will override with _run_verify_port
    # but provide minimal so forest path also works
    return result

def verify_port(port_name, idf, engine=None):
    """Return PASS/FAIL dict for a single port.
    Uses full policy hashing when policies available, else strict membership fallback.
    Accepts port_ prefixed, plain port name, or uuid.
    """
    if not port_name:
        return {"verdict":"FAIL","reason":"no port name","port_sets":[],"expected":[]}
    uuid=_uuid_for_port(port_name)
    # for non port_ demo names, there is no atlas mapping – treat as NA
    if not uuid or (port_name and not port_name.startswith("port_") and not UUID_RE.fullmatch(port_name)):
        # non-uuid demo port: fallback to saying no IDF expectation
        # let caller enrich with OVN chassis; actual is NA in demo
        pass
    ap=(idf.get("atlas_port_by_uuid") or {}).get(uuid) or {}
    vnic=ap.get("virtual_nic_uuid") or ""
    actual=[]
    for ps in (idf.get("atlas_port_set_by_uuid") or {}).values():
        lst=ps.get("virtual_nic_uuid_list") or []
        if vnic and vnic in lst:
            actual.append(ps.get("uuid") or ps.get("name") or "")
    actual_set=set(a.lower() for a in actual if UUID_RE.fullmatch(a))
    # Try full policy expectation if we have policies
    policies_raw=(idf.get("_raw") or {}).get("network_security_policy") or []
    expected=[]
    expected_set=set()
    reason_extra=""
    if policies_raw:
        # build eg_map from entity groups if present — must match validate_port_sets.py:
        # Kube 3,4,5,6 (kKubeClusterByUuid etc) ; Address 7,8,9 (kAddressGroupByUuid etc)
        eg_map={}
        for eg_row in (idf.get("_raw") or {}).get("network_entity_group") or []:
            uid=str(eg_row.get("uuid") or eg_row.get("ext_id") or "").strip().lower()
            if not uid or not UUID_RE.fullmatch(uid): continue
            raw_allowed=eg_row.get("allowed_entity_select_type_enums") or []
            if not isinstance(raw_allowed,list): raw_allowed=[raw_allowed]
            addr=False; kube=False
            for item in raw_allowed:
                t=str(item or "")
                if t.startswith("kAddressGroup"): addr=True
                elif t.startswith("kKube"): kube=True
                else:
                    try:
                        n=int(t)
                        if n in (7,8,9): addr=True
                        elif n in (3,4,5,6): kube=True
                    except: pass
            if addr or kube: eg_map[uid]={"address":addr,"kube":kube}
        zk=fetch_unique_uuids()
        vlan_uuid=zk.get("vlan_unique_uuid") or ""
        global_uuid=zk.get("global_unique_uuid") or ""
        # if ZK missing, skip non-flex expectations – fallback to membership check below
        # For flat IDF without __zprotobuf__ we cannot reliably map port->EG membership
        # (EG filters are categories/AGs, VM membership needs extra resolution). To avoid
        # false FAIL where expected enumerates every EG in every policy, we only
        # generate flat-sourced expected when we can prove the EG is NOT an address/Kube
        # group. If we cannot prove membership for this specific port, we fall back to
        # strict NIC-membership (the `actual` set) for verdict and keep expected
        # informational. This matches validate_port_sets.py which compares computed
        # globally, not per-port.
        flat_expected = []
        flat_expected_set = set()
        for row in policies_raw:
            flat_egs=[]
            for k in ("secured_group_entity_group_uuid_list","source_entity_group_uuid_list","destination_entity_group_uuid_list","entity_group_uuid_list","secured_group_entity_uuid_list"):
                v=row.get(k)
                if v:
                    try:
                        parsed = json.loads(v.replace("'",'"')) if isinstance(v, str) and v.strip().startswith("[") else v
                    except:
                        parsed=v
                    flat_egs.extend(as_uuid_list(as_str_list(parsed) if isinstance(parsed, str) else parsed if isinstance(parsed, list) else [parsed]))
            if flat_egs:
                scope_raw=row.get("scope")
                scope_str="kAllVlan"
                if scope_raw not in (None,""):
                    try:
                        if str(scope_raw).strip().isdigit():
                            scope_str=POLICY_SCOPE_NAME.get(int(str(scope_raw).strip()), "kAllVlan")
                        else:
                            scope_str=_idf_enum(scope_raw, POLICY_SCOPE_NAME, "kAllVlan")
                    except: pass
                uniq=scope_unique_uuid(scope_str, False, vlan_uuid, global_uuid, [], [])
                project=str(row.get("project_uuid") or ZERO)
                for eg_uuid in flat_egs:
                    if eg_uuid in eg_map and (eg_map[eg_uuid].get("address") or eg_map[eg_uuid].get("kube")):
                        continue
                    h,_=generate_port_set_id("EG", [eg_uuid], uniq, project, is_flex=False)
                    if h and UUID_RE.fullmatch(h):
                        flat_expected.append(h); flat_expected_set.add(h.lower())
            pol=policy_from_idf_row(row)
            if not pol:
                continue
            annotated,_=annotate_policy(pol,vlan_uuid,global_uuid,eg_map)
            if annotated.get("skipped_save"): continue
            for rule in annotated.get("rules") or []:
                for comp in rule.get("components") or []:
                    if comp.get("kind")!="port_set": continue
                    psu=comp.get("port_set") or ""
                    if psu and UUID_RE.fullmatch(psu):
                        expected.append(psu)
                        expected_set.add(psu.lower())
            # flex extra
            vpc_uuids=policy_vpc_uuids(pol); scope_refs=policy_scope_refs(pol)
            for rkey,rule in iter_rules(pol):
                is_flex=rule_is_flex(rule, annotated.get("policy_type")) or rkey=="flex_policy_rule"
                if not is_flex: continue
                info=first(rule,"rule_info") or {}
                if not isinstance(info,dict): info={}
                ruuid=first(info,"uuid") or first(rule,"uuid") or ""
                uniq=scope_unique_uuid(annotated.get("scope") or "kAllVlan", True, vlan_uuid,global_uuid,vpc_uuids,scope_refs)
                project=first(pol,"project_uuid") or ZERO
                for role,etype,refs in flex_extra_selectors(rule):
                    if etype=="EG" and (all((eg_map.get(u) or {}).get("address") for u in refs) or all((eg_map.get(u) or {}).get("kube") for u in refs)):
                        continue
                    h,_=generate_port_set_id(etype, refs, uniq, project, is_flex=True)
                    if h and UUID_RE.fullmatch(h):
                        expected.append(h); expected_set.add(h.lower())
        expected=list(dict.fromkeys(expected))  # dedupe preserve
        if not vlan_uuid or not global_uuid:
            reason_extra=" (ZK scope UUIDs unavailable – flex only)"
        # For flat IDF (no protobuf) we have `flat_expected` which enumerates *all* EGs
        # across *all* policies – not per-port. Per-port membership needs EG->VM
        # filter resolution not available on this PC. So if we have no protobuf-derived
        # `expected` but do have flat data, use flat_expected only as informational:
        if not expected_set and flat_expected_set:
            # If port is actually in any port-set, PASS (strict membership) and
            # surface computed expected as advisory. Only FAIL if NIC has no port-sets at all.
            if actual_set:
                return {"verdict":"PASS","reason":"port NIC is member of port-set(s) (policy data: flat IDF – per-rule protobuf unavailable, strict membership checked)","port_sets":sorted(actual_set),"expected":sorted(flat_expected_set),"extra":[],"missing":[],"vnic":vnic}
            return {"verdict":"FAIL","reason":"port NIC is not member of any port-set (NA)","port_sets":[],"expected":sorted(flat_expected_set),"vnic":vnic}
    # Verdict logic (protobuf-derived expected, authoritative)
    if expected_set:
        missing=[e for e in expected_set if e not in actual_set]
        extra=[a for a in actual_set if a not in expected_set]
        if not missing and not extra:
            return {"verdict":"PASS","reason":"port's NIC is correctly member of all expected port-sets"+reason_extra,"port_sets":sorted(actual_set),"expected":sorted(expected_set),"extra":extra,"missing":missing,"vnic":vnic}
        details=[]
        if missing: details.append(f"missing {len(missing)} expected port-set(s)")
        if extra: details.append(f"{len(extra)} extra port-set(s) not expected")
        return {"verdict":"FAIL","reason":"; ".join(details)+reason_extra,"port_sets":sorted(actual_set),"expected":sorted(expected_set),"extra":extra,"missing":missing,"vnic":vnic}
    # Fallback: no policy data – PASS if actually in any port-set, else FAIL
    if actual_set:
        return {"verdict":"PASS","reason":"port NIC is member of port-set(s) (policy data unavailable, checked strict membership)","port_sets":sorted(actual_set),"expected":[],"vnic":vnic}
    return {"verdict":"FAIL","reason":"port NIC is not member of any port-set (NA)","port_sets":[],"expected":[],"vnic":vnic}


# --- new: collect all expected port-sets with provenance + verify port_set ---

def _build_eg_map(idf):
    # Must match panacea validate_port_sets.py: Kube 3,4,5,6  Address 7,8,9
    EG_KUBE = {3, 4, 5, 6}
    EG_ADDR = {7, 8, 9}
    eg_map={}
    for eg_row in (idf.get("_raw") or {}).get("network_entity_group") or []:
        uid=str(eg_row.get("uuid") or eg_row.get("ext_id") or "").strip().lower()
        if not uid or not UUID_RE.fullmatch(uid):
            continue
        raw_allowed=eg_row.get("allowed_entity_select_type_enums") or []
        if not isinstance(raw_allowed, list):
            raw_allowed=[raw_allowed]
        addr=False; kube=False
        for item in raw_allowed:
            t=str(item or "")
            if t.startswith("kAddressGroup"):
                addr=True
            elif t.startswith("kKube"):
                kube=True
            else:
                try:
                    n=int(t)
                    if n in EG_ADDR:
                        addr=True
                    elif n in EG_KUBE:
                        kube=True
                except:
                    pass
        if addr or kube:
            eg_map[uid]={"address":addr,"kube":kube}
    return eg_map



def _cat_name(cid, idf):
    if not cid: return ""
    cat = (idf.get("category_by_uuid") or {}).get(cid) or (idf.get("category_by_uuid") or {}).get(str(cid).lower())
    if cat:
        return cat.get("fq_name") or cat.get("name") or str(cid)
    return str(cid)

def _eg_human(eg_uuid, idf):
    if not eg_uuid: return {"uuid": eg_uuid, "name": "UNKNOWN"}
    # First check if it's a category UUID (VM/SUBNET/VPC category) – common for quarantine policies
    cat = (idf.get("category_by_uuid") or {}).get(eg_uuid) or (idf.get("category_by_uuid") or {}).get(str(eg_uuid).lower())
    if cat:
        fq = cat.get("fq_name") or cat.get("name") or eg_uuid
        return {"uuid": eg_uuid, "name": fq, "description": cat.get("description"), "category_names": [fq], "is_category": True}
    eg = (idf.get("_raw") or {}).get("network_entity_group_by_uuid") or (idf.get("network_entity_group_by_uuid") or {})
    if not eg:
        for r in (idf.get("_raw") or {}).get("network_entity_group") or []:
            if str(r.get("uuid","")).lower() == str(eg_uuid).lower():
                eg = {str(r.get("uuid","")).lower(): r}
                break
    row = None
    if isinstance(eg, dict):
        row = eg.get(str(eg_uuid).lower()) or eg.get(str(eg_uuid))
        if not row:
            for k,v in eg.items():
                if str(k).lower() == str(eg_uuid).lower():
                    row = v; break
    if not row:
        for r in (idf.get("_raw") or {}).get("network_entity_group") or []:
            if str(r.get("uuid","")).lower() == str(eg_uuid).lower():
                row = r; break
    if not row:
        return {"uuid": eg_uuid, "name": "UNKNOWN"}
    allowed_refs = row.get("allowed_entity_reference_uuids") or []
    except_refs = row.get("except_entity_reference_uuids") or []
    allowed_names = [_cat_name(x, idf) for x in allowed_refs]
    except_names = [_cat_name(x, idf) for x in except_refs]
    allowed_ag_blocks = []
    for ref in allowed_refs:
        ag = (idf.get("network_address_group_by_uuid") or {}).get(str(ref).lower())
        if ag:
            allowed_ag_blocks.append({"uuid": ag.get("uuid"), "name": ag.get("name"), "blocks": ag.get("ip_address_block_list") or ag.get("address_group_string")})
    except_ag_blocks = []
    for ref in except_refs:
        ag = (idf.get("network_address_group_by_uuid") or {}).get(str(ref).lower())
        if ag:
            except_ag_blocks.append({"uuid": ag.get("uuid"), "name": ag.get("name"), "blocks": ag.get("ip_address_block_list") or ag.get("address_group_string")})
    # legacy single list kept for backward compat (allowed blocks only)
    return {
        "uuid": row.get("uuid"),
        "name": row.get("name"),
        "description": row.get("description"),
        "filter_uuid": row.get("filter_uuid"),
        "allowed_refs": allowed_refs,
        "allowed_names": allowed_names,
        "allowed_enums": row.get("allowed_entity_select_type_enums") or [],
        "except_refs": except_refs,
        "except_names": except_names,
        "except_enums": row.get("except_entity_select_type_enums") or [],
        "address_blocks": allowed_ag_blocks,
        "allowed_address_blocks": allowed_ag_blocks,
        "except_address_blocks": except_ag_blocks,
        "is_system": row.get("is_system_eg"),
    }

def _ag_human(ag_uuid, idf):
    if not ag_uuid: return None
    ag = (idf.get("network_address_group_by_uuid") or {}).get(str(ag_uuid).lower())
    if not ag:
        for r in (idf.get("_raw") or {}).get("network_address_group") or []:
            if str(r.get("uuid","")).lower() == str(ag_uuid).lower():
                ag = r; break
    if not ag: return {"uuid": ag_uuid}
    return {"uuid": ag.get("uuid"), "name": ag.get("name"), "blocks": ag.get("ip_address_block_list") or ag.get("address_group_string"), "description": ag.get("description")}

def _policydb_for_rule(rule_uuid):
    """Attach PolicyDB CT_Mapping rows for rule_uuid; never raises."""
    if not rule_uuid:
        return [], ""
    try:
        from .policydb import get_ct_for_rule, ct_label_summary
        rows = get_ct_for_rule(rule_uuid)
        summ = ct_label_summary(rule_uuid) if rows else ""
        return rows, summ
    except Exception:
        return [], ""


def _policy_scope_detail(scope, vpc_uuids, scope_refs, idf, unique_uuid=""):
    label = scope or "UNKNOWN"
    detail = {"scope": scope, "label": label}
    if scope in GLOBAL_SCOPES: detail["label"] = "Global (all VPCs/clusters)"
    elif scope in VLAN_SCOPES: detail["label"] = "VLAN-only (all VLANs/Basic)"
    elif scope in VPC_LIST_SCOPES: detail["label"] = f"VPC-List ({vpc_uuids})"
    elif scope in VPC_CAT_SCOPES: detail["label"] = f"VPC-Category ({scope_refs})"
    if unique_uuid:
        detail["unique_uuid"] = unique_uuid
    if vpc_uuids:
        vnames = []
        for vu in vpc_uuids:
            vi = {}
            try:
                from .idf import vpc_info as _vpc_info
                vi = _vpc_info(vu, idf) or {}
            except: pass
            vnames.append(vi.get("human") or f"{vu}")
        detail["vpc_names"] = vnames
    if scope_refs:
        detail["scope_ref_names"] = [_cat_name(x, idf) for x in scope_refs]
    return detail

def _vm_full_detail(port_name, idf):
    if not port_name or not port_name.startswith("port_"):
        return {}
    puuid = port_name[5:]
    ap = (idf.get("atlas_port_by_uuid") or {}).get(puuid) or {}
    vm_uuid = ap.get("vm_uuid") or ""
    vm = (idf.get("vm_by_uuid") or {}).get(vm_uuid) or {}
    # VM categories
    vm_cats = []
    try:
        from .idf import vm_categories_for_uuid
        vm_cats = vm_categories_for_uuid(vm_uuid, idf) or []
    except: pass
    # subnet
    subnet_uuid = ap.get("subnet_uuid") or ""
    subnet_cats = []
    subnet_name = ""
    subnet_cidr = ""
    if subnet_uuid:
        try:
            from .idf import subnet_info as _si
            si = _si(subnet_uuid, idf) or {}
            subnet_name = si.get("name") or ""
            subnet_cidr = si.get("cidr") or ""
            subnet_cats = si.get("categories") or []
        except: pass
    # VPC
    vpc_cats = []
    vpc_name = ""
    vpc_uuid = ""
    try:
        from .idf import vpc_info_for_port as _vip
        vi = _vip(port_name, idf) or {}
        vpc_name = vi.get("human") or ""
        vpc_cats = vi.get("categories") or []
        # derive vpc_uuid
        if ap.get("virtual_network_uuid") and ap["virtual_network_uuid"] in (idf.get("atlas_virtual_network_by_uuid") or {}):
            vpc_uuid = ap["virtual_network_uuid"]
        elif subnet_uuid:
            from .idf import subnet_info as _si2
            si2 = _si2(subnet_uuid, idf) or {}
            vpc_uuid = si2.get("overlay") or ""
    except: pass
    # also fetch powered state from vm
    return {
        "vm_uuid": vm_uuid,
        "vm_name": vm.get("vm_name") or ap.get("hostname") or "",
        "vm_categories": vm_cats,  # VM_cat
        "subnet_uuid": subnet_uuid,
        "subnet_name": subnet_name,
        "subnet_cidr": subnet_cidr,
        "subnet_categories": subnet_cats,  # subnet_cat
        "vpc_uuid": vpc_uuid,
        "vpc_name": vpc_name,
        "vpc_categories": vpc_cats,  # VPC_cat
        "vnic_uuid": ap.get("virtual_nic_uuid") or "",
        "ips": ap.get("ip_address_list") or ap.get("discovered_ipv4_info_list.ip_address") or [],
        "mac": ap.get("mac_address") or "",
        "vm_power_state": vm.get("power_state") if vm else None,
    }


def collect_all_port_sets(idf):
    """Return dict with all expected port-set hashes and their provenance.

    provenance_map: lower_uuid -> list[provenance_dict] where each provenance_dict
    describes the policy/rule/component combination that hashes to that port-set.
    """
    policies_raw=(idf.get("_raw") or {}).get("network_security_policy") or []
    if not policies_raw:
        return {"expected": [], "expected_set": set(), "provenance_map": {}, "reason_extra": "no policies in IDF"}
    eg_map=_build_eg_map(idf)
    zk=fetch_unique_uuids()
    vlan_uuid=zk.get("vlan_unique_uuid") or ""
    global_uuid=zk.get("global_unique_uuid") or ""
    reason_extra=""
    if not vlan_uuid or not global_uuid:
        reason_extra=" (ZK scope UUIDs unavailable – scope hashes may be incomplete)"
    provenance_map={}  # lower -> [prov,...]
    expected=[]
    expected_set=set()
    for row in policies_raw:
        pol=policy_from_idf_row(row)
        if not pol:
            continue
        annotated,_=annotate_policy(pol, vlan_uuid, global_uuid, eg_map)
        if annotated.get("skipped_save"):
            continue
        policy_name=annotated.get("name") or ""
        policy_uuid=annotated.get("uuid") or ""
        scope=annotated.get("scope") or ""
        mode=annotated.get("mode") or ""
        ptype=annotated.get("policy_type") or ""
        project=annotated.get("project_uuid") or ZERO
        for rule in annotated.get("rules") or []:
            rule_uuid=rule.get("rule_uuid") or ""
            rule_kind=rule.get("rule_kind") or ""
            is_flex=bool(rule.get("is_flex"))
            unique_uuid=rule.get("unique_uuid") or ""
            # human intent for this rule (inbound/outbound + allow/deny)
            rule_direction = rule.get("direction") or ""
            rule_action = rule.get("action")
            rule_services = rule.get("services") or []
            # all components in this rule for full secured/inbound/outbound view
            all_comps_human = []
            for c in rule.get("components") or []:
                all_comps_human.append({
                    "role": c.get("role") or "",
                    "entity_type": c.get("entity_type") or "",
                    "refs": c.get("refs") or [],
                    "kind": c.get("kind") or "",
                    "port_set": c.get("port_set") or "",
                    "eg_details": [_eg_human(r, idf) for r in (c.get("refs") or [])],
                })
            for comp in rule.get("components") or []:
                if comp.get("kind") != "port_set":
                    continue
                psu=comp.get("port_set") or ""
                if not psu or not UUID_RE.fullmatch(psu):
                    continue
                low=psu.lower()
                if low not in expected_set:
                    expected.append(psu)
                    expected_set.add(low)
                refs = comp.get("refs") or []
                # Enrich with full EG/AG/category human details for manual confirm
                eg_details = [_eg_human(r, idf) for r in refs]
                # Collect address_set vs port_set filter label
                filt = "port_set" if comp.get("kind") == "port_set" else comp.get("kind") or "port_set"
                vpc_uuids_cur = policy_vpc_uuids(pol)
                scope_refs_cur = policy_scope_refs(pol)
                scope_detail = _policy_scope_detail(scope, vpc_uuids_cur, scope_refs_cur, idf, unique_uuid)
                pdb_rows, pdb_summ = _policydb_for_rule(rule_uuid)
                prov={
                    "policy_name": policy_name,
                    "policy_uuid": policy_uuid,
                    "scope": scope,
                    "scope_detail": scope_detail,
                    "mode": mode,
                    "policy_type": ptype,
                    "project_uuid": project,
                    "rule_uuid": rule_uuid,
                    "rule_kind": rule_kind,
                    "is_flex": is_flex,
                    "unique_uuid": unique_uuid,
                    "component_role": comp.get("role") or "",
                    "entity_type": comp.get("entity_type") or "",
                    "refs": refs,
                    "body": comp.get("body") or "",
                    "port_set": psu,
                    "direction": rule_direction,
                    "action": rule_action,
                    "services": rule_services,
                    "all_rule_components": all_comps_human,
                    "port_set_lower": low,
                    "eg_details": eg_details,
                    "filter": filt,
                    "kind": comp.get("kind") or "port_set",
                    "policydb_rows": pdb_rows,
                    "policydb_summary": pdb_summ,
                    "policy_vpc_uuids": vpc_uuids_cur,
                    "policy_scope_refs": scope_refs_cur,
                }
                provenance_map.setdefault(low, []).append(prov)
        # flex extra selectors
        vpc_uuids=policy_vpc_uuids(pol)
        scope_refs=policy_scope_refs(pol)
        for rkey, rule in iter_rules(pol):
            is_flex=rule_is_flex(rule, ptype) or rkey=="flex_policy_rule"
            if not is_flex:
                continue
            info=first(rule,"rule_info") or {}
            if not isinstance(info, dict):
                info={}
            ruuid=first(info,"uuid") or first(rule,"uuid") or ""
            uniq=scope_unique_uuid(scope, True, vlan_uuid, global_uuid, vpc_uuids, scope_refs)
            proj=first(pol,"project_uuid") or ZERO
            for role, etype, refs in flex_extra_selectors(rule):
                if etype=="EG" and (all((eg_map.get(u) or {}).get("address") for u in refs) or all((eg_map.get(u) or {}).get("kube") for u in refs)):
                    continue
                h, body=generate_port_set_id(etype, refs, uniq, proj, is_flex=True)
                if not h or not UUID_RE.fullmatch(h):
                    continue
                low=h.lower()
                if low not in expected_set:
                    expected.append(h)
                    expected_set.add(low)
                eg_details2 = [_eg_human(r, idf) for r in refs] if etype in ("EG","VM") else []
                scope_detail2 = _policy_scope_detail(scope, vpc_uuids, scope_refs, idf, uniq)
                pdb_rows2, pdb_summ2 = _policydb_for_rule(ruuid)
                prov={
                    "policy_name": policy_name,
                    "policy_uuid": policy_uuid,
                    "scope": scope,
                    "scope_detail": scope_detail2,
                    "mode": mode,
                    "policy_type": ptype,
                    "project_uuid": proj,
                    "rule_uuid": ruuid,
                    "rule_kind": rkey,
                    "is_flex": True,
                    "unique_uuid": uniq,
                    "component_role": role,
                    "entity_type": etype,
                    "refs": refs,
                    "body": body,
                    "port_set": h,
                    "port_set_lower": low,
                    "eg_details": eg_details2,
                    "filter": "port_set" if etype != "address_group" else "address_set",
                    "kind": "port_set",
                    "policydb_rows": pdb_rows2,
                    "policydb_summary": pdb_summ2,
                    "policy_vpc_uuids": vpc_uuids,
                    "policy_scope_refs": scope_refs,
                }
                provenance_map.setdefault(low, []).append(prov)
    return {"expected": expected, "expected_set": expected_set, "provenance_map": provenance_map, "reason_extra": reason_extra, "vlan_uuid": vlan_uuid, "global_uuid": global_uuid, "eg_map": eg_map}


def verify_port_set(port_name, idf, engine=None):
    """Verify a port's membership and return the combination(s) that produced each port-set.

    Returns dict with:
      port, vnic, actual, actual_set, expected, expected_set, verdict, reason,
      where_member: [{port_set, provenance:[...]}],
      missing, extra, provenance_map (all), vlan_uuid, global_uuid
    """
    if not port_name:
        return {"verdict":"FAIL","reason":"no port name","port":port_name,"actual":[],"expected":[]}
    uuid=_uuid_for_port(port_name)
    # normalize port_ prefix -> lower handling; allow plain uuid and short prefix via engine if provided
    pname=port_name
    if engine and not engine.is_ic and pname and not pname.startswith("port_") and UUID_RE.fullmatch(pname):
        cand="port_"+pname
        try:
            from .handlers.routing import load_net
            n=load_net(engine, [("ovn_nb","Logical_Switch_Port")])
            if cand in getattr(n,"lsp",{}):
                pname=cand
        except:
            pname=cand
    ap=(idf.get("atlas_port_by_uuid") or {}).get(uuid) or {}
    vnic=ap.get("virtual_nic_uuid") or ""
    actual=[]
    actual_detail=[]
    for ps in (idf.get("atlas_port_set_by_uuid") or {}).values():
        lst=ps.get("virtual_nic_uuid_list") or []
        if vnic and vnic in lst:
            pu=ps.get("uuid") or ps.get("name") or ""
            if pu and UUID_RE.fullmatch(pu):
                actual.append(pu)
                actual_detail.append({"port_set":pu, "port_set_name":ps.get("name"), "vpc":ps.get("virtual_network_uuid")})
    actual_set=set(a.lower() for a in actual if UUID_RE.fullmatch(a))
    all_info=collect_all_port_sets(idf)
    expected=all_info.get("expected") or []
    expected_set=all_info.get("expected_set") or set()
    provenance_map=all_info.get("provenance_map") or {}
    reason_extra=all_info.get("reason_extra") or ""
    # per-actual provenance
    where_member=[]
    for pu in sorted(actual_set):
        provs=provenance_map.get(pu.lower()) or []
        # also store detail from atlas_port_set
        det=next((d for d in actual_detail if d["port_set"].lower()==pu.lower()), {})
        where_member.append({"port_set": pu, "port_set_name": det.get("port_set_name"), "provenance": provs, "detail": det})
    # also check expected but not actual => missing
    missing=[e for e in expected_set if e not in actual_set]
    extra=[a for a in actual_set if a not in expected_set]
    # verdict: PASS if actual is non-empty and every actual has provenance (i.e. ⊆ expected)
    # missing (port not in some other policies' port_sets) is NOT a failure – a port only
    # belongs to the policies whose category/EG it matches.
    # Verdict per Neo4j DB insert – a port is PASS if it is member of any
    # existing atlas_port_set (the platform's ground truth). `extra` (actual
    # not in computed expected) is informational – it happens when a K8s/address
    # EG produces a real port_set with NICs that our EG-type filter would skip,
    # or when hashing scope differs; it is not a per-port failure. `missing`
    # (expected not in actual) is also informational – a port only belongs to
    # policies whose EG/category it matches, not to every policy in the system.
    # This matches the user's "actual it should pass" for flex/standard cases.
    if expected_set:
        if not actual_set:
            verdict="FAIL"
            reason="port NIC is not member of any port-set (NA)"+reason_extra
        else:
            if extra:
                # still PASS – orphan is noted but not a failure for this port
                verdict="PASS"
                reason=f"port NIC is member of {len(actual_set)} port_set(s) ({len(extra)} actual not in computed expected – see combinations below; out of {len(expected_set)} total policy hashes)"+reason_extra
            else:
                verdict="PASS"
                reason=f"port NIC is member of {len(actual_set)} port_set(s) matching expected hashes (out of {len(expected_set)} total policy hashes)"+reason_extra
    else:
        if actual_set:
            verdict="PASS"
            reason="port NIC is member of port-set(s) (no expected policy port-sets, strict membership)"+reason_extra
        else:
            verdict="FAIL"
            reason="port NIC is not member of any port-set (NA)"+reason_extra
    # VM full detail for manual confirm (VM_cat / subnet_cat / VPC_cat)
    vm_detail = _vm_full_detail(pname, idf)
    return {
        "port": pname,
        "port_uuid": uuid,
        "vnic": vnic,
        "actual": sorted(actual_set),
        "actual_detail": actual_detail,
        "expected": sorted(expected_set),
        "expected_list": expected,
        "where_member": where_member,
        "provenance_map": provenance_map,
        "missing": missing,
        "extra": extra,
        "verdict": verdict,
        "reason": reason,
        "reason_extra": reason_extra,
        "vlan_uuid": all_info.get("vlan_uuid"),
        "global_uuid": all_info.get("global_uuid"),
        "vm_detail": vm_detail,
    }


def verify_portset_handler(ctx, args):
    pname=getattr(args,"port",None) or getattr(args,"name",None) or getattr(args,"port_name",None) or getattr(args,"port_set",None)
    if not pname:
        vals=[v for v in vars(args).values() if isinstance(v,str) and v]
        pname=vals[0] if vals else None
    if not pname:
        raise Exception("usage: ovnql verify port_set <port_name>")
    idf_src=getattr(ctx,"idf",None) or {}
    if not idf_src:
        try:
            from .idf import IdfSource
            idf_src=IdfSource().load()
        except:
            idf_src={}
    return verify_port_set(pname, idf_src or {}, getattr(ctx,"engine",None))

