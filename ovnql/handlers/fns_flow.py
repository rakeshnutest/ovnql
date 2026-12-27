"""verify fns flow – Cadmus (all flows) vs ACL allow/drop.

Live Cadmus can hold both discovered (rule_uuid set) and undiscovered (rule_uuid empty).
Default = all flows; use --discovered for discovered-only. Duplicate-IP aware via LSP labels.
Zero-OOM: streaming + deduped on (src_ip,dst_ip,proto,dport,rule) ignoring ephemeral src port,
windowed (default last 1h, 1m..30d), chunked. Dedupe runs for every window – even -2m.

Usage:
  verify fns flow [-1h] [--since -24h|--window 24h] [--port X] [--limit N] [--all] [--discovered] [--fail] [--json]
  verify fns flow <port> [-1h]   # port = LSP name, IP, hostname, or substring
"""
from __future__ import annotations
import json
import time
from ..engine import OvnqlError
from ..idf.cadmus import parse_window, iter_flows_deduped, MAX_FLOWS_DEFAULT, MAX_FLOWS_HARD, CHUNK, check_window_or_raise
from . import Query, arg, handler, rows_query

def _resolve_window(a) -> int | None:
    # positional window like "-24h" may land in port arg; detect
    for attr in ("window","since","window_arg"):
        v=getattr(a, attr, None)
        if v:
            return parse_window(v)
    # also check positional port that looks like window
    p=getattr(a, "port", None)
    if p and p.strip().startswith("-"):
        try:
            return parse_window(p.strip())
        except OvnqlError:
            pass
    return None

def _is_window_token(s: str) -> bool:
    if not s or not s.strip().startswith("-"):
        return False
    try:
        parse_window(s.strip())
        return True
    except Exception:
        return False

@handler(
    arg("port", nargs="?", help="port/LSP name, IP, hostname or substring; also accepts -24h as window, fail/discovered as bare words"),
    arg("--window", dest="window_arg", metavar="WINDOW", help="time window: 24h, 600m, 30s, 7d (1m..30d)"),
    arg("--since", dest="since", metavar="WINDOW", help="alias of --window"),
    arg("--limit", type=int, metavar="N", help=f"max deduped flows to verify (default {MAX_FLOWS_DEFAULT}, hard {MAX_FLOWS_HARD})"),
    arg("--all", dest="all_flag", action="store_true", help="allow up to hard cap without --limit"),
    arg("--page", type=int, default=1, help="page number (1-indexed, default 1) – paginates after dedupe+sort"),
    arg("--page-size", dest="page_size", type=int, default=100, help="rows per page (1..1000, default 100)"),
    arg("--sort", dest="sort_key", metavar="COL[:desc]", help="sort field, e.g. dup_count:desc, src_ip, status; default MISMATCH first"),
    arg("--fail", dest="fail_only", action="store_true", help="only failed flows (MISMATCH) vs ACL – also bare 'fail'"),
    arg("--discovered", dest="discovered_only", action="store_true", help="only discovered flows (rule_uuid set); also bare 'discovered' – default is all"),
    arg("--undiscovered", dest="undiscovered_only", action="store_true", help="only undiscovered flows (rule_uuid empty); also bare 'undiscovered'"),
)
def fns_flow(ctx, a):
    # Isolate OOM to this CLI process – never OOM the PC's shared insights_server/ovn dbs.
    try:
        from ..idf.cadmus import install_local_oom_guard
        install_local_oom_guard(limit_mb=800)
    except Exception:
        pass
    # parse window: positional "-..." or --window/--since (supports sugar -24h via pyengine normalization)
    # also handle bare 'fail'/'discovered' in port position (so -- is optional)
    # default = last 1h (OOM-safe); explicit --window overrides. Dedupe always – even for -2m.
    window_secs=None
    cand = getattr(a, "window_arg", None) or getattr(a, "since", None)
    if cand:
        window_secs=parse_window(cand)
    elif getattr(a, "port", None) and _is_window_token(a.port):
        window_secs=parse_window(a.port.strip())
        a.port=None
    # bare words without -- : 'fail'/'discovered'/'undiscovered'
    if getattr(a, "port", None) and isinstance(a.port, str):
        low = a.port.strip().lower().lstrip("-")
        if low in ("fail","failed","fails","failure","mismatch","mismatched"):
            a.fail_only = True
            a.port = None
        elif low in ("discovered","discover","disc"):
            a.discovered_only = True
            a.port = None
        elif low in ("undiscovered","undiscover","undisc","unknown","not-discovered"):
            a.undiscovered_only = True
            a.port = None
    if window_secs is None:
        # OOM guard: when no window given, default to last 1h so a PC with unbounded history stays bounded
        window_secs = 3600
    port_filter = getattr(a, "port", None)
    # OOM bound: limit applies to *deduped* rows (compressed) before pagination
    limit = getattr(a, "limit", None)
    if limit is not None:
        if limit <=0 or limit > MAX_FLOWS_HARD:
            raise OvnqlError(f"--limit must be 1..{MAX_FLOWS_HARD}")
    else:
        limit = MAX_FLOWS_DEFAULT if not getattr(a, "all_flag", False) else MAX_FLOWS_HARD
    # pagination + sort (bounded output)
    page = max(1, int(getattr(a, "page", 1) or 1))
    page_size = int(getattr(a, "page_size", 100) or 100)
    if page_size < 1: page_size = 1
    if page_size > 1000: page_size = 1000
    sort_raw = getattr(a, "sort_key", None)
    # need NB for ACL eval; SB optional
    try:
        from .routing import load_net
        from .. import paths
        n = load_net(ctx.engine, [("ovn_nb","Logical_Switch"),("ovn_nb","Logical_Switch_Port")])
    except Exception as e:
        raise OvnqlError(f"NB required for verify fns flow: {e}") from e
    # helper: map IP to port(s) – supports duplicate IPs (multiple VMs share same IP)
    # Use label (LSP external_ids/name/port) to disambiguate per candidate
    from collections import defaultdict
    try:
        ip_to_ports=defaultdict(list)  # ip -> [pname,...]
        port_labels={}  # pname -> label tag for display
        for pname in n.switch_of:
            for ip in n.ips(pname) or []:
                ip_to_ports[ip].append(pname)
            # build label: external_ids + LSP tags for dedup disambiguation
            lsp_row = n.lsp.get(pname) or {}
            ext = lsp_row.get("external_ids") or {}
            # ext is already parsed dict via dump.load; may be dict
            if isinstance(ext, dict):
                tag = ext.get("neutron:port_name") or ext.get("name") or ext.get("-associated_fip") or ""
            else:
                tag = ""
            # also include port name itself and its switch
            port_labels[pname] = f"{pname}@{n.switch_of.get(pname,'')} {tag}".strip()
        # fallback for reverse lookup when ext is list-form ['map',[[k,v]]]
        # already handled – engine normalizes to dict
    except Exception:
        ip_to_ports=defaultdict(list)
        port_labels={}
    # internal subnets from router ports (connected routes) – to detect stale private IPs
    try:
        internal_nets=[]
        for rname, rdata in n.routers.items():
            for pr in rdata.get("port_rows", []) or []:
                for net_str in pr.get("networks", []) or []:
                    net_obj = paths.net(net_str)
                    if net_obj:
                        internal_nets.append(net_obj)
    except Exception:
        internal_nets=[]
    def _is_stale(ip_str: str) -> bool:
        if not ip_str or ip_str.strip() == "*" or ip_str.strip() == "":
            return False
        if ip_str in ip_to_ports:
            return False
        try:
            ip = paths.addr(ip_str)
            if ip is None or ip.is_loopback or ip.is_link_local or ip.is_multicast:
                return False
            # if IP belongs to any internal subnet, missing = stale
            for net_obj in internal_nets:
                if paths.inside(ip, net_obj):
                    return True
            # fallback: RFC1918 private missing is likely stale (covers demo where OVN lacks 192.168.2.0/28)
            # public external missing is expected (internet), not stale
            if ip.is_private:
                return True
            return False
        except Exception:
            return False
    rows=[]
    n_seen=0
    cache={}
    def _acl_verdict_for_flow(src_ip, dst_ip, proto, dport):
        # duplicate-IP aware: one IP may map to many ports; try all labeled candidates
        src_ports = ip_to_ports.get(src_ip) or [None]  # [None] = external
        dst_ports = ip_to_ports.get(dst_ip) or [None]
        # dedup candidates, keep order
        # also label-aware scoring: prefer exact port name match from flow if present (port_filter)
        try:
            dport_i = int(dport) if str(dport).isdigit() else None
            proto_l = (proto or "").lower()
            if proto_l not in ("tcp","udp","icmp","sctp"):
                proto_l = proto_l or "tcp"
            best=None  # (verdict, acl, txt, src_cand, dst_cand)
            # try all src x dst combos; short-circuit on first ALLOW
            for src_port in src_ports:
                for dst_port in dst_ports:
                    # skip src=None,dst=None both external – nothing in OVN
                    if src_port is None and dst_port is None:
                        continue
                    # dst inbound check
                    if dst_port:
                        w=paths.Walk(n, src_port or src_ip, dst_ip, proto_l, dport_i, None, cache, src_ip=src_ip, dst_port=dst_port)
                        dst_sw=n.switch_of.get(dst_port)
                        if dst_sw:
                            v, acl, txt = w.acl_eval(dst_sw, dst_port, "in")
                            if v and v.upper() in ("ALLOW","ALLOW-RELATED","ALLOW-STATELESS","ALLOW_RELATED"):
                                # annotate with labels of both ends
                                lab = f"src:{port_labels.get(src_port,'?')} dst:{port_labels.get(dst_port,'')}"
                                return v.upper(), acl, f"{txt} [{lab}]"
                            if v:
                                best = best or (v.upper(), acl, f"{txt} [src:{port_labels.get(src_port,'?')} dst:{port_labels.get(dst_port,'')}]", src_port, dst_port)
                    if src_port:
                        w=paths.Walk(n, src_port, dst_ip, proto_l, dport_i, None, cache, src_ip=src_ip, dst_port=dst_port or dst_ip)
                        src_sw=n.switch_of.get(src_port)
                        if src_sw:
                            v, acl, txt = w.acl_eval(src_sw, src_port, "out")
                            if v and v.upper() in ("ALLOW","ALLOW-RELATED","ALLOW-STATELESS","ALLOW_RELATED"):
                                lab = f"src:{port_labels.get(src_port,'')} dst:{port_labels.get(dst_port,'?')}"
                                return v.upper(), acl, f"{txt} [{lab}]"
                            if v:
                                best = best or (v.upper(), acl, f"{txt} [src:{port_labels.get(src_port,'')} dst:{port_labels.get(dst_port,'?')}]", src_port, dst_port)
            if best:
                return best[0], best[1], best[2]
            # fallback generic walk with first candidate (or external)
            first_src = src_ports[0] if src_ports else src_ip
            first_dst = dst_ports[0] if dst_ports and dst_ports[0] else dst_ip
            w=paths.Walk(n, first_src or src_ip, dst_ip, proto_l, dport_i, None, cache, src_ip=src_ip, dst_port=first_dst or dst_ip).run()
            last=w[-1] if w else {}
            act=last.get("action") if isinstance(last, dict) else None
            lab = f"src:{port_labels.get(first_src,'ext')} dst:{port_labels.get(first_dst,'ext')}"
            return ("ALLOW" if act=="arrived" else "DROP"), None, (last.get("detail","") if isinstance(last, dict) else "") + f" [{lab}]"
        except Exception as ex:
            return "UNKNOWN", None, str(ex)
    # iterate streaming – deduped, all flows by default; --discovered filters to rule_uuid set
    # --fail can come as leaf --fail (fail_only), bare 'fail', or global --fail (opts.fail)
    fail_only = bool(getattr(a, "fail_only", False) or getattr(a, "fail", False))
    # also check global shared opts stored on engine._py_opts (cli.shared)
    try:
        if not fail_only:
            opts_fail = getattr(getattr(ctx, "opts", None) or getattr(getattr(ctx, "engine", None), "_py_opts", None), "fail", False)
            if opts_fail:
                fail_only = True
    except Exception:
        pass
    discovered_only = bool(getattr(a, "discovered_only", False) or getattr(a, "discovered", False))
    undiscovered_only = bool(getattr(a, "undiscovered_only", False))
    for f in iter_flows_deduped(window_secs=window_secs, port_filter=port_filter, live=True):
        rule=f.get("rule_uuid") or ""
        discovered = bool(rule.strip()) if isinstance(rule, str) else bool(rule)
        if discovered_only and not discovered:
            continue
        if undiscovered_only and discovered:
            continue
        n_seen+=1
        if n_seen > limit:
            raise OvnqlError(f"deduped flow count exceeds --limit {limit} (narrow with -24h/--window, --port, or raise --limit up to {MAX_FLOWS_HARD}); raw flows collapsed on (src_ip,dst_ip,proto,dport,rule)")
        src_ip=f.get("src_ip") or ""
        dst_ip=f.get("dst_ip") or ""
        proto=f.get("protocol") or ""
        dport=str(f.get("dst_port") or "")
        dup_cnt = int(f.get("_dup_count") or 1)
        verdict, acl, acl_txt = _acl_verdict_for_flow(src_ip, dst_ip, proto, dport)
        # stale-IP check: if IP should be in OVN (internal subnet / RFC1918) but not in ports → WARNING not MISMATCH
        src_stale = _is_stale(src_ip)
        dst_stale = _is_stale(dst_ip)
        if src_stale or dst_stale:
            stale_ip = src_ip if src_stale else dst_ip
            if src_stale and dst_stale:
                stale_ip = f"{src_ip},{dst_ip}"
            status = "WARNING"
            detail = f"port missing for IP '{stale_ip}' – stale flow (VM deleted/IP changed) [{acl_txt}]"
            if discovered:
                detail = f"stale {detail}"
            else:
                detail = f"stale undiscovered {detail}"
        else:
            # expected ALLOW for both discovered and undiscovered – mismatch when ACL says DROP/REJECT/UNKNOWN
            # undiscovered detail keeps discovered flag so operator can tell them apart
            passed = verdict in ("ALLOW","ALLOW-RELATED","ALLOW-STATELESS","ALLOW_RELATED")
            status = "PASS" if passed else "MISMATCH"
            if discovered:
                detail = (f"ACL {verdict} matches discovered [{acl_txt}]" if passed else acl_txt)
            else:
                detail = (f"ACL {verdict} undiscovered [{acl_txt}]" if passed else f"undiscovered {acl_txt}")
        if fail_only and status != "MISMATCH":
            continue
        rows.append({
            "uuid": f.get("uuid") or "",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "proto": proto,
            "dport": dport,
            "rule_uuid": rule,
            "discovered": discovered,
            "dup_count": dup_cnt,
            "acl_verdict": verdict,
            "acl_rule": (acl.get("_uuid")[:8] if isinstance(acl, dict) and acl.get("_uuid") else "") if acl else "",
            "status": status,
            "detail": detail,
            "first_us": f.get("_first_us") or 0,
            "last_us": f.get("_last_us") or 0,
            "modified_us": f.get("_modified_us") or f.get("_db_modified_us") or 0,
        })
        # chunk yield bound: if rows grows large, flush via early return? we cap by limit so ok
    if not rows and port_filter and window_secs:
        # no match in window – not error, just empty
        pass
    # sort: default MISMATCH first then dup_count desc; or --sort COL[:desc]
    if sort_raw:
        col, _, direction = sort_raw.partition(":")
        col = col.strip()
        rev = direction.lower() == "desc"
        # allow known cols only
        if col in ("dup_count","src_ip","dst_ip","proto","dport","status","acl_verdict","discovered"):
            rows.sort(key=lambda r: (r.get(col) is None, r.get(col)), reverse=rev)
        elif col == "mismatch_first":
            def _rank2(s):
                return 0 if s=="MISMATCH" else 1 if s=="WARNING" else 2
            rows.sort(key=lambda r: (_rank2(r["status"]), -r.get("dup_count",1), r["src_ip"], r["dst_ip"]))
        else:
            raise OvnqlError(f"unknown --sort {col!r}; use dup_count, src_ip, dst_ip, proto, dport, status, acl_verdict, dup_count:desc, etc.")
    else:
        # order: MISMATCH > WARNING > PASS, then dup_count desc
        def _status_rank(s):
            return 0 if s=="MISMATCH" else 1 if s=="WARNING" else 2
        rows.sort(key=lambda r: (_status_rank(r["status"]), -r.get("dup_count",1), r["src_ip"], r["dst_ip"]))
    # pagination – slice after dedupe+verify+sort so large windows stay bounded (OOM-safe)
    try:
        from ..idf.cadmus import paginate_sorted
        page_rows, meta = paginate_sorted(rows, page=page, page_size=page_size)
    except Exception:
        page_rows, meta = rows[(page-1)*page_size: page*page_size], {"total": len(rows), "page": page, "page_size": page_size, "pages": 1, "has_next": False, "has_prev": page>1}
    cols="uuid src_ip dst_ip proto dport rule_uuid discovered dup_count acl_verdict acl_rule status detail"
    spec={c:"TEXT" for c in cols.split()}
    # add window/port to empty hint
    hint=""
    if port_filter: hint+=f" port {port_filter!r}"
    if window_secs: hint+=f" window {window_secs}s (default last 1h, deduped on 5-tuple ignoring src port)"
    empty=f"no cadmus flows{hint} – IDF network_flow_info (live or snapshot cadmus_117.json.gz)"
    if not rows:
        if fail_only:
            # no MISMATCH – but there may have been WARNINGs filtered out; show friendly empty
            empty = f"no MISMATCH flows{hint} – all vs ACL PASS (warnings filtered, use without --fail to see WARNINGs)"
        return rows_query(spec, [], columns=cols, empty=empty)
    total_raw = sum(r.get("dup_count",1) for r in rows)
    # text report with OOM banner + dedupe + pagination note
    def _text(data, full=False):
        disc_cnt=sum(1 for r in rows if r["discovered"])
        undisc_cnt=len(rows)-disc_cnt
        mode="all flows" + (f" – {disc_cnt} discovered + {undisc_cnt} undiscovered" if len(rows) else "")
        if getattr(a, "discovered_only", False): mode="discovered-only"
        if getattr(a, "undiscovered_only", False): mode="undiscovered-only"
        out=[f"verify fns flow{hint} – {len(rows)} distinct flows ({total_raw} raw, limit {limit}, chunk {CHUNK}) deduped on (src_ip,dst_ip,proto,dport,rule) ignoring src port; {mode}; page {meta['page']}/{meta['pages']} size {meta['page_size']}"]
        mism=sum(1 for r in rows if r["status"]=="MISMATCH")
        warn=sum(1 for r in rows if r["status"]=="WARNING")
        # WARNING = stale port missing – not counted as MISMATCH
        if warn:
            out.append(f"MISMATCH {mism}/{len(rows)} WARNING {warn}/{len(rows)}" + (" – all vs ACL PASS" if mism==0 and len(rows) else "") + (f" – showing {len(data)} rows this page" if len(data)!=len(rows) else ""))
        else:
            out.append(f"MISMATCH {mism}/{len(rows)}" + (" – all vs ACL PASS" if mism==0 and len(rows) else "") + (f" – showing {len(data)} rows this page" if len(data)!=len(rows) else ""))
        # data is already the paginated slice when called via rows_query text
        for r in data[:20]:
            dup = f" x{r['dup_count']}" if r.get("dup_count",1)>1 else ""
            out.append(f"{r['status']:9} {r['src_ip']}->{r['dst_ip']} {r['proto']}/{r['dport']}{dup} rule {r['rule_uuid'][:8] or '-'} ACL {r['acl_verdict']} ({r['detail'][:60]})")
        if meta.get("has_next"):
            out.append(f"... page {meta['page']} of {meta['pages']} (use --page {meta['page']+1} --page-size {meta['page_size']})")
        elif len(data)>20:
            out.append(f"... {len(data)-20} more in page (use --json)")
        return "\n".join(out)
    # return only the requested page (local OOM crash stays in this process)
    return rows_query(spec, page_rows, columns=cols, empty=empty, text=_text)

# keep alias for forest
verify_fns_flow=fns_flow
