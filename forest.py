"""The command forest: each leaf names one handler, imported only when invoked.

Adding a command = one leaf here + one `@handler` function in ovnql/handlers/.
"""
from __future__ import annotations

import difflib
import importlib

from .engine import OvnqlError


class Leaf:
    def __init__(self, target, help, needs="", sb="", ic=""):
        # sb: handler to use in --mode sb when the main one needs NB
        # ic: handler to use for OVN-IC databases ("same" reuses target)
        self.target, self.help, self.needs, self.sb, self.ic = target, help, needs.split(), sb, ic

    def load(self, target=None):
        module, func = (target or self.target).split(":")
        return getattr(importlib.import_module(f"ovnql.handlers.{module}"), func)


FOREST = {
    "show": {
        "find": Leaf("reports:find", "what is this IP, subnet, IP range, MAC, name or UUID, and what is it connected to", ic="ic:find"),
        # cloud-style shortcuts
        "vpc": Leaf("reports:vpc", "VPCs (routers and their subnets in OVN; federated transit switches in OVN-IC)", ic="ic:vpc"),
        "subnet": Leaf("reports:subnet", "subnets (switches in OVN; connected routes per AZ in OVN-IC)", ic="ic:subnet"),
        # switching
        "sw": Leaf("reports:sw", "all switches; with a name: its ports, routers, ACLs, groups, address sets", ic="ic:sw"),
        "ports": Leaf("switching:ports", "ports with IPs, MAC, state and chassis", ic="ic:ports"),
        "port": Leaf("reports:port", "one port: switch, gateway, groups, ACLs, address sets, NAT, LB", ic="ic:port"),
        "lineage": Leaf("switching:lineage", "port group -> port -> IP -> switch -> chassis"),
        "port-groups": Leaf("reports:port_groups", "all port groups; with a name: members, ACLs, where used, SB copies"),
        "address-sets": Leaf("reports:address_sets", "all address sets; with a name: matching ports, where used, NB/SB difference", ic="ic:address_sets"),
        "all": Leaf("reports:everything", "one page with every switch, router, LB, PBR, NAT, DNS, DHCP, ACL, ...", ic="ic:everything"),
        "dns": Leaf("switching:dns", "DNS names OVN answers, and what they resolve to"),
        "dhcp": Leaf("switching:dhcp", "DHCP subnets, gateways, DNS, MTU", "nb", sb="sbonly:dhcp"),
        # routing
        "routers": Leaf("reports:routers", "all routers; with a name: neighbors, routes, PBR, NAT, LB", ic="ic:routers"),
        "interfaces": Leaf("routing:interfaces", "router interfaces, their networks and who is behind them", "nb", sb="sbonly:interfaces"),
        "neighbors": Leaf("routing:neighbors", "which router or host sits on each interface", "nb", sb="sbonly:neighbors"),
        "route-chassis": Leaf("routing:route_chassis", "which chassis hosts each gateway"),
        "routes": Leaf("routing:routes", "routing table with next-hop device; --ip does a lookup", ic="ic:routes"),
        "path": Leaf("routing:path", "hop-by-hop path between a port and an IP, with tunnels; a port range shows which ports get through", "nb"),
        "bgp": Leaf("routing:bgp", "routes learned or advertised by dynamic routing", "sb"),
        "pbr": Leaf("routing:pbr", "policy-based routing in plain IPs", "nb", sb="sbonly:pbr"),
        "nat": Leaf("routing:nat", "SNAT, DNAT and floating IPs", "nb", sb="sbonly:nat"),
        "no-nat": Leaf("routing:no_nat", "NAT exemptions and bypasses", "nb", sb="sbonly:nat"),
        "lb": Leaf("routing:lb", "load balancer VIPs and backends", "nb", sb="sbonly:lb"),
        "bfd": Leaf("routing:bfd", "BFD sessions"),
        # security
        "acl": Leaf("security:acl", "ACLs by switch, port, group or action; --compiled reads them from SB"),
        "qos": Leaf("security:qos", "QoS rules", "nb", sb="sbonly:qos"),
        # service function chaining
        "sfc": {
            "groups": Leaf("sfc:groups", "function groups, active function, fallback", "nb", sb="sbonly:sfc_flows"),
            "functions": Leaf("sfc:functions", "network functions, ports, chassis, health", "nb", sb="sbonly:sfc_monitors"),
            "path": Leaf("sfc:path", "which traffic goes through which function, hop by hop", "nb", sb="sbonly:sfc_flows"),
            "flows": Leaf("sfc:flows", "compiled SFC redirect flows", "sb"),
        },
        # flows
        "flows": Leaf("flows:flows", "logical flows with OpenFlow cookies", "sb"),
        "label": Leaf("reports:label", "ACL label, conntrack label or tag -> the ACL, function or object behind it", ic="ic:label"),
        "cookie": Leaf("flows:cookie", "br-int cookie -> flow -> originating NB rule", "sb"),
        "trace": Leaf("flows:trace", "NB rules for a port vs. compiled flows vs. chassis", "nb sb"),
        # overlay
        "macs": Leaf("overlay:macs", "learned MACs (FDB)", "sb"),
        "arp": Leaf("overlay:arp", "IP to MAC bindings"),
        "stretched": Leaf("overlay:stretched", "localnet, vtep, remote and external ports"),
        "physical-switches": Leaf("overlay:physical_switches", "physical networks, bridges, VTEPs"),
        "vpn": Leaf("overlay:vpn", "tunnels between chassis and IPsec state", "sb"),
        "tunnels": Leaf("overlay:tunnels", "VNI to switch/router map with tunnel endpoints", "sb", ic="ic:tunnels"),
        "chassis": Leaf("overlay:chassis", "hypervisors, tunnels, config lag", "sb", ic="ic:gateways"),
        "host": Leaf("host:hosts", "AHV hosts (chassis + host_ip/cvm_ip/bmc_ip via IDF)"),
        "hosts": Leaf("host:hosts", "AHV hosts (chassis + host_ip/cvm_ip/bmc_ip via IDF)"),
        "host-ovs": Leaf("host:host_ovs", "per-host OVS ports: OVN port → bridge/tap/ofport via --ahv-dump /home/nutanix/pc_dump_mini"),
        "host-bridges": Leaf("host:bridges", "per-host OVS bridges: count, vs0=br0 vs vs1=br1, ports/taps (all hosts; needs --ahv-dump)"),
        "ovs": Leaf("host:host_ovs", "per-host OVS ports (alias of host-ovs)"),
        "bridges": Leaf("host:bridges", "OVS bridges per AHV host: count, vs0=br0 vs1=br1, ports/taps, active interfaces (all hosts; needs --ahv-dump)"),
        "bridge": Leaf("host:bridges", "alias of bridges"),
        "lacp": Leaf("host:lacp", "LACP per host: bond mode, lacp active/passive/off, status, fallback, active member, neighbors via LLDP, drops (needs --ahv-dump)"),
        "host-lacp": Leaf("host:lacp", "alias of lacp"),
        "bond": Leaf("host:lacp", "alias of lacp (bond LACP)"),
        "bonds": Leaf("host:lacp", "alias of lacp"),
        "tap": Leaf("host:taps", "all tap + physical interfaces per AHV host: VM name, MAC, RX/TX drops (needs --ahv-dump)"),
        "taps": Leaf("host:taps", "alias of tap"),
        "tap-interfaces": Leaf("host:taps", "alias of tap"),
        "tap_interfaces": Leaf("host:taps", "alias of tap"),
        "interfaces-phys": Leaf("host:taps", "alias of tap (physical + tap)"),
        "nic": Leaf("host:taps", "alias of tap"),
        "nics": Leaf("host:taps", "alias of tap"),
        # SAR link saturation – AHV+PC SAR ifutil + DEV/EDEV (dump-only, OOM-safe)
        "link": {
            "saturation": Leaf("sar:saturation", "link saturation from SAR: %ifutil + rxkB/s/txkB/s/rxcmp/s/txcmp/s/rxmcst/s per host/iface, -1h/--since/--host/--iface/--threshold/--anomalies-only (AHV+PC SAR dump-only, OOM-safe)"),
        },
        "links": {
            "saturation": Leaf("sar:saturation", "alias of link saturation"),
        },
        "saturation": Leaf("sar:saturation", "alias of link saturation (SAR ifutil)"),
        # SAR filtered views – same dump, filtered anomaly types (OOM-safe, --host/--iface/--threshold/--fail)
        "tcp": {
            "loss": Leaf("sar:tcp_loss", "TCP retrans/loss from SAR EDEV drops: rxdrop/s + txdrop/s per host/iface, -1h/--host/--iface/--threshold/--fail (AHV+PC SAR dump-only, OOM-safe)"),
        },
        "ping": {
            "loss": Leaf("sar:ping_loss", "ping loss from SAR drops: rxdrop/s/txdrop/s + rxerr/txerr per host/iface, -1h/--host/--iface/--threshold/--fail (AHV+PC SAR dump-only, OOM-safe)"),
        },
        "latency": Leaf("sar:latency", "latency from SAR asymmetry + sudden drop per host/iface, -1h/--host/--iface/--threshold/--fail (AHV+PC SAR dump-only, OOM-safe)"),
        # OVN-IC
        "az": Leaf("ic:az", "OVN-IC availability zones, gateways, ports and routes", "sb", ic="ic:az"),
        "gateways": Leaf("ic:gateways", "OVN-IC gateways, availability zones and tunnel endpoints", "sb", ic="ic:gateways"),
        # system
        "port_set": Leaf("portset:portset", "port-sets: how calculated (Flex MD5 vs App uuid5), expected vs atlas nics, pass/fail (try --fail, --prompt)", ic="same"),
        "port_sets": Leaf("portset:portset", "port-sets: how calculated (Flex MD5 vs App uuid5), expected vs atlas nics, pass/fail (try --fail, --prompt)", ic="same"),
        "rule": {
            "": Leaf("rule:show_rule", "show one rule + its OVN ACL match (IDF-first) – per-rule PASS/FAIL with priority/extra/system; try --failed --detail or --log-dir /tmp/rule_match_logs", ic="same"),
            "logging": Leaf("rule:show_rule_logging", "show rule matching logs from --log-dir (default /tmp/rule_match_logs) – all PASS with OVN match (try --failed, --summary, --jsonl)", ic="same"),
            "failed": Leaf("rule:show_rule_failed", "show failed rule logs from --log-dir (default /tmp/rule_match_logs) – FAIL only (try --jsonl)", ic="same"),
        },
        "rules": {
            "": Leaf("rule:show_rule", "alias of show rule", ic="same"),
            "logging": Leaf("rule:show_rule_logging", "alias of show rule logging", ic="same"),
            "failed": Leaf("rule:show_rule_failed", "alias of show rule failed", ic="same"),
        },
        "rulecount": Leaf("hierarchy:rulecount", "show rule counts: overall ACLs/L2/L3 + per-level distinct-union counts (PC→router→switch→host→VM→port)", "nb sb"),
        "rulecounts": Leaf("hierarchy:rulecount", "alias of show rulecount", "nb sb"),
        "rule-count": Leaf("hierarchy:rulecount", "alias of show rulecount", "nb sb"),
        "config": Leaf("system:config", "NB_Global and SB_Global settings", ic="ic:config"),
        "sync": Leaf("system:sync", "how far northd and each chassis have caught up", ic="ic:sync"),
        "drift": Leaf("system:drift", "problems: unbound ports, dangling refs, dead SFC", ic="ic:drift"),
        "tables": Leaf("system:tables", "tables and views you can query", ic="same"),
        "schema": Leaf("system:schema", "columns of a table or view", ic="same"),
    },
    "verify": {
        "acl": Leaf("security:verify", "verify ACLs between two OVN ports/IPs; checks src outbound + dst inbound for IPv4/IPv6 with proto/ports — `verify acl <SRC> <DST> [--proto tcp --dport 443] [both|one-way]`", "nb"),
        "rule": Leaf("rule:rule", "verify OVN ACLs match policy intent (IDF-first derive → OVN presence + Cadmus) – per-rule PASS/FAIL with priority/extra/system handling; try --fail --detail", "nb"),
        "rules": Leaf("rule:rule", "alias of verify rule", "nb"),
        "nf": Leaf("nf:verify", "verify NF chains: IDF service_chain/network_function -> OVN Network_Function/Group + steering ACLs; IDF 0 -> 0 steering PASS (8 infra idle ok)", "nb"),
        "host": Leaf("hierarchy:hierarchy", "experimental: PC → policy → router(lrp) → switch(lsp) → host(SB chassis) → VM → port hierarchy; host from SB Port_Binding.chassis, with ACL/VM counts per host", "nb sb"),
        "hierarchy": Leaf("hierarchy:hierarchy", "experimental: full hierarchy PC→policy→router→switch→host→VM→port (SB host)", "nb sb"),
        "fns": {
            "flow": Leaf("fns_flow:fns_flow", "verify FNS – discovered Cadmus vs ACL allow/drop; deduped on (src_ip,dst_ip,proto,dport,rule), duplicate-IP via LSP label, --fail for MISMATCH only; default last 1h, window -24h/-2m, --limit OOM cap", "nb"),
        },
    },
    "trace": Leaf("trace:trace", "full hop-by-hop trace (switches, routers, hosts, tunnels, ACLs, ECMP/routes, RC HA, NAT, PBR, tcpdump)", "nb"),
    "sql": Leaf("query:sql", "run one SELECT over ovn_nb.*, ovn_sb.*, ovn_views.*", ic="same"),
    # cadmus observed flows – IDF network_flow_info (dimension_fact_table)
    "discovered_flows": Leaf("observed:discovered_flows_list", "Cadmus observed flows in IDF network_flow_info (src_ip/dst_ip/proto/port/rule – not OVN Logical_Flow; see also show flows, show policies)", ic="same"),
    "discovered-flows": Leaf("observed:discovered_flows_list", "Cadmus observed flows in IDF network_flow_info (not OVN Logical_Flow)", ic="same"),
    "observed_flows": Leaf("observed:observed_flows_list", "Cadmus observed flows in IDF network_flow_info (alias of discovered_flows)", ic="same"),
    "observed-flows": Leaf("observed:observed_flows_list", "Cadmus observed flows in IDF network_flow_info", ic="same"),
    "flow_info": Leaf("observed:flow_info_list", "Cadmus flow_info (IDF network_flow_info) – same as discovered_flows", ic="same"),
    "flow-info": Leaf("observed:flow_info_list", "Cadmus flow_info (IDF network_flow_info)", ic="same"),
}
# Flow security policies – IDF only, exposed as `show` (no top-level `flow`).
# Bare `show <entity>` lists (uuid+name); `show <entity> get <id>` shows full JSON.
# Only `get` is advertised for tab-complete; bare list is handled directly in cli._run_flow.
_FLOWNS = {
    "policies": {
        "get": Leaf("flow:policies_get", "one policy by uuid/name – JSON full; try `show policy get <uuid|name>`", ic="same"),
    },
    "service_groups": {
        "get": Leaf("flow:service_groups_get", "one service group by uuid/name – JSON full", ic="same"),
    },
    "address_groups": {
        "get": Leaf("flow:address_groups_get", "one address group by uuid/name – JSON full", ic="same"),
    },
    "entity_groups": {
        "get": Leaf("flow:entity_groups_get", "one entity group by uuid/name – JSON full", ic="same"),
    },
    "network_functions": {
        "get": Leaf("flow:network_functions_get", "one network function by uuid/name – JSON full", ic="same"),
    },
    "categories": {
        "get": Leaf("flow:categories_get", "one category by uuid/name – JSON full; try `show categories get <name>`", ic="same"),
    },
}
_FLOWNS["policy"] = _FLOWNS["policies"]
_FLOWNS["service-group"] = _FLOWNS["service_groups"]
_FLOWNS["service-groups"] = _FLOWNS["service_groups"]
_FLOWNS["service_group"] = _FLOWNS["service_groups"]
_FLOWNS["address-group"] = _FLOWNS["address_groups"]
_FLOWNS["address-groups"] = _FLOWNS["address_groups"]
_FLOWNS["address_group"] = _FLOWNS["address_groups"]
_FLOWNS["entity-group"] = _FLOWNS["entity_groups"]
_FLOWNS["entity-groups"] = _FLOWNS["entity_groups"]
_FLOWNS["entity_group"] = _FLOWNS["entity_groups"]
_FLOWNS["network-function"] = _FLOWNS["network_functions"]
_FLOWNS["network-functions"] = _FLOWNS["network_functions"]
_FLOWNS["network_function"] = _FLOWNS["network_functions"]
_FLOWNS["service_chain"] = _FLOWNS["network_functions"]
_FLOWNS["service_chains"] = _FLOWNS["network_functions"]
_FLOWNS["service-chain"] = _FLOWNS["network_functions"]
_FLOWNS["service-chains"] = _FLOWNS["network_functions"]
# no `list`/`ls` aliases – bare `show <entity>` handles listing; only `get` is advertised
# short aliases: show ag / sg / eg  (operator convenience)
_FLOWNS["ag"] = _FLOWNS["address_groups"]
_FLOWNS["sg"] = _FLOWNS["service_groups"]
_FLOWNS["eg"] = _FLOWNS["entity_groups"]
# category aliases
_FLOWNS["category"] = _FLOWNS["categories"]
# sg/ag/eg plural variants
for _a, _t in (("ags", "address_groups"), ("sgs", "service_groups"), ("egs", "entity_groups")):
    _FLOWNS[_a] = _FLOWNS[_t]
# cat short alias
_FLOWNS["cat"] = _FLOWNS["categories"]
_FLOWNS["cats"] = _FLOWNS["categories"]
# expose flow NS under `show`
for _k, _v in _FLOWNS.items():
    if _k not in FOREST["show"]:
        FOREST["show"][_k] = _v
# shorthand `show groups` -> service_groups
if "groups" not in FOREST["show"]:
    FOREST["show"]["groups"] = _FLOWNS.get("service_groups")
    # allow `show groups list` (common typo for service_groups)
    # also keep address_groups/entity_groups reachable via show groups -- operator can use full name


ALIASES = {"sh": "show", "rul": "rule", "discovered": "discovered_flows", "observed": "observed_flows", "check": "verify", "test": "verify", "acl-check": "verify", "verify-acl": "verify",
           "rc": "route-chassis", "phys": "physical-switches", "switches": "sw", "switch": "sw",
           "vpcs": "vpc", "subnets": "subnet",
           "transit-switches": "sw", "transit-switch": "sw", "ts": "sw",
           "router": "routers", "transit-routers": "routers", "transit-router": "routers", "tr": "routers",
           "acls": "acl", "port-group": "port-groups", "address-set": "address-sets", "address-groups": "address-sets", "address-group": "address-sets", "pg": "port-groups", "as": "address-sets", "labels": "label", "tags": "label", "tag": "label", "route": "routes", "interface": "interfaces", "neighbor": "neighbors",
           "azs": "az", "availability-zone": "az", "availability-zones": "az", "gateway": "gateways", "gw": "gateways"}


def resolve(words):
    """Walk the forest. Returns (path, leaf, remaining words)."""
    node, path, words = FOREST, [], list(words)
    while isinstance(node, dict):
        if not words or (words[0].startswith("-") and not __import__("re").match(r"^-(\d+[smhd])$", words[0], __import__("re").I)):
            # if this level has a default "" leaf (e.g. `verify <from> <to>`), use it
            if "" in node:
                path.append("")
                node = node[""]
                break
            raise OvnqlError(f"incomplete command {' '.join(path) or '(empty)'!r}. Next: {', '.join(k for k in node if k)}")
        w = words.pop(0)
        w = w if w in node else ALIASES.get(w, w)
        if w not in node:
            # default "" leaf consumes no keyword: treat remaining as args for it
            if "" in node:
                words.insert(0, w)  # put back the non-keyword for the leaf's parser
                path.append("")
                node = node[""]
                break
            hint = difflib.get_close_matches(w, node, 3)
            raise OvnqlError(f"unknown command {' '.join([*path, w])!r}. " +
                             (f"Did you mean: {', '.join(hint)}?" if hint else f"Choose from: {', '.join(k for k in node if k)}"))
        path.append(w)
        node = node[w]
    return path, node, words


def leaves(node=None, path=()):
    for k, v in (FOREST if node is None else node).items():
        if isinstance(v, dict):
            yield from leaves(v, (*path, k))
        else:
            yield (*path, k), v


def tree(node=None, pad=""):
    out, items = [], list((FOREST if node is None else node).items())
    for i, (k, v) in enumerate(items):
        last = i == len(items) - 1
        text = "" if isinstance(v, dict) else f"  {v.help}  [{v.target}]"
        out.append(f"{pad}{'└─ ' if last else '├─ '}{k}{text}")
        if isinstance(v, dict):
            out += tree(v, pad + ("   " if last else "│  "))
    return out
