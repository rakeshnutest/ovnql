#!/usr/bin/env python3
"""
check_host_drops.py — TX/RX drops from AHV host dump or live host.

Sources (in priority order):
  1. AHV Gateway dump dir  (--ahv-dump /home/nutanix/pc_dump_mini)
     - commands/ip_-s_link.stdout        → ip -s link (kernel counters)
     - commands/ovs-dpctl_-s_show.stdout → ovs-dpctl -s show (datapath counters)
     - commands/ethtool_--statistics_*.stdout → NIC ring / ethtool stats
  2. Live host (no args) → runs ip, ovs-dpctl, ethtool directly.

Usage:
  # offline from dump (works from PC, no SSH to AHV needed)
  python3 scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini
  python3 scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini --host 10.35.140.65
  python3 scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini --json | jq

  # live on AHV host itself
  sudo python3 scripts/check_host_drops.py --live

  # thresholds
  python3 scripts/check_host_drops.py --ahv-dump /path --warn-drops 1 --fail-drops 100
"""
from __future__ import annotations
import argparse
import json
import pathlib
import re
import subprocess
import sys

# ---------- parsers for dump files ----------

def parse_ip_s_link(text: str) -> list[dict]:
    """Parse `ip -s link` into per-iface RX/TX counters."""
    out = []
    # Each interface block starts with "N: name: <FLAGS>"
    # Next lines are "link/..." then RX: header + values, TX: header + values
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^\d+:\s+(\S+):\s+<([^>]+)>\s+mtu\s+(\d+).*state\s+(\w+)", lines[i])
        if not m:
            i += 1
            continue
        name, flags, mtu, state = m.group(1), m.group(2), m.group(3), m.group(4)
        # strip trailing colon variants like "eth0:" already handled
        name = name.rstrip(":")
        # look ahead for RX/TX blocks
        rx = tx = {}
        # scan next ~6 lines for RX: / TX:
        for j in range(i+1, min(i+8, len(lines))):
            if lines[j].strip().startswith("RX:"):
                # next line is values
                if j+1 < len(lines):
                    vals = lines[j+1].split()
                    # header is bytes packets errors dropped missed mcast
                    # values line may have 6 numbers
                    try:
                        rx = {
                            "bytes": int(vals[0]), "packets": int(vals[1]),
                            "errors": int(vals[2]), "dropped": int(vals[3]),
                            "missed": int(vals[4]) if len(vals) > 4 else 0,
                            "mcast": int(vals[5]) if len(vals) > 5 else 0,
                        }
                    except Exception:
                        rx = {"raw": lines[j+1].strip()}
            if lines[j].strip().startswith("TX:"):
                if j+1 < len(lines):
                    vals = lines[j+1].split()
                    try:
                        tx = {
                            "bytes": int(vals[0]), "packets": int(vals[1]),
                            "errors": int(vals[2]), "dropped": int(vals[3]),
                            "carrier": int(vals[4]) if len(vals) > 4 else 0,
                            "collsns": int(vals[5]) if len(vals) > 5 else 0,
                        }
                    except Exception:
                        tx = {"raw": lines[j+1].strip()}
        out.append({
            "iface": name, "flags": flags, "mtu": int(mtu), "state": state,
            "rx": rx, "tx": tx,
            "has_drops": (rx.get("dropped", 0) or tx.get("dropped", 0) or rx.get("errors", 0) or tx.get("errors", 0)),
        })
        i += 1
    return out

def parse_ovs_dpctl_s_show(text: str) -> list[dict]:
    """Parse `ovs-dpctl -s show` per-port RX/TX errors/dropped."""
    out = []
    # blocks like "  port N: name (type)" then RX/TX lines
    cur = None
    for line in text.splitlines():
        m = re.match(r"\s+port\s+(\d+):\s+(\S+)", line)
        if m:
            if cur:
                out.append(cur)
            cur = {"port_no": int(m.group(1)), "name": m.group(2), "rx": {}, "tx": {}, "lookups": {}}
            continue
        if cur is None:
            continue
        if "RX packets" in line:
            # RX packets:456404343 errors:0 dropped:14501 overruns:0 frame:0
            rx = {}
            for k in ("packets", "errors", "dropped", "overruns", "frame"):
                mm = re.search(rf"{k}:(\d+|\?)", line)
                if mm:
                    rx[k] = mm.group(1)
            cur["rx"].update(rx)
        if "TX packets" in line:
            tx = {}
            for k in ("packets", "errors", "dropped", "aborted", "carrier"):
                mm = re.search(rf"{k}:(\d+|\?)", line)
                if mm:
                    tx[k] = mm.group(1)
            cur["tx"].update(tx)
    if cur:
        out.append(cur)
    # add has_drops
    for c in out:
        try:
            c["has_drops"] = int(c["rx"].get("dropped", 0) or 0) > 0 or int(c["tx"].get("dropped", 0) or 0) > 0
        except Exception:
            c["has_drops"] = "?" in str(c["rx"].get("dropped")) or "?" in str(c["tx"].get("dropped"))
    return out

def parse_ethtool_stats(text: str) -> dict:
    """Return raw ethtool -S key→value dict (if available)."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out

def warn_level(iface_drops: int, warn: int, fail: int) -> str:
    if iface_drops >= fail:
        return "FAIL"
    if iface_drops >= warn:
        return "WARN"
    return "OK"

def check_host_dir(host_dir: pathlib.Path, warn_drops=1, fail_drops=100) -> dict:
    """Check one ahv_gateway/<ip> host dir."""
    ip = host_dir.name
    result = {"host_ip": ip, "path": str(host_dir), "ip_link": [], "ovs_dpctl": [], "ethtool": {}}

    # ip -s link
    p = host_dir / "commands" / "ip_-s_link.stdout"
    if p.is_file():
        result["ip_link"] = parse_ip_s_link(p.read_text(errors="replace"))
        for iface in result["ip_link"]:
            d = (iface["rx"].get("dropped", 0) or 0) + (iface["tx"].get("dropped", 0) or 0)
            iface["level"] = warn_level(d, warn_drops, fail_drops)
            iface["total_dropped"] = d

    # ovs-dpctl -s show
    p = host_dir / "commands" / "ovs-dpctl_-s_show.stdout"
    if p.is_file():
        result["ovs_dpctl"] = parse_ovs_dpctl_s_show(p.read_text(errors="replace"))
        for port in result["ovs_dpctl"]:
            try:
                d = int(port["rx"].get("dropped", 0) or 0) + int(port["tx"].get("dropped", 0) or 0)
                port["level"] = warn_level(d, warn_drops, fail_drops)
                port["total_dropped"] = d
            except Exception:
                port["level"] = "UNKNOWN"

    # ethtool stats per ethX
    for eth in ("eth0", "eth1", "eth2", "eth3"):
        p = host_dir / "commands" / f"ethtool_--statistics_{eth}.stdout"
        if p.is_file():
            result["ethtool"][eth] = parse_ethtool_stats(p.read_text(errors="replace"))

    # summary counts
    result["summary"] = {
        "ifaces_with_drops_ip": sum(1 for x in result["ip_link"] if x.get("total_dropped", 0) > 0),
        "ports_with_drops_ovs": sum(1 for x in result["ovs_dpctl"] if x.get("total_dropped", 0) > 0 if isinstance(x.get("total_dropped"), int)),
        "total_ifaces": len(result["ip_link"]),
        "total_ovs_ports": len(result["ovs_dpctl"]),
    }
    return result

def live_collect() -> dict:
    """Collect live on AHV host via subprocess."""
    result = {"host_ip": "live", "ip_link": [], "ovs_dpctl": []}
    for cmd, key in [
        (["ip", "-s", "link"], "ip_link"),
        (["ovs-dpctl", "-s", "show"], "ovs_dpctl"),
    ]:
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=5)
            if key == "ip_link":
                result[key] = parse_ip_s_link(out)
            else:
                result[key] = parse_ovs_dpctl_s_show(out)
        except Exception as e:
            result[key] = [{"error": str(e), "cmd": " ".join(cmd)}]
    return result

def render_table(results: list[dict], only_problems=False, verbose=False):
    for host in results:
        print(f"\n{'='*72}")
        print(f"Host: {host['host_ip']}  ({host['path'] if 'path' in host else 'live'})")
        print(f"Summary: {host['summary']['total_ifaces']} ip ifaces, "
              f"{host['summary']['ifaces_with_drops_ip']} with drops | "
              f"{host['summary']['total_ovs_ports']} ovs ports, "
              f"{host['summary']['ports_with_drops_ovs']} with drops")
        # ip -s link table
        print("\n  ip -s link  (RX dropped / TX dropped):")
        print(f"  {'IFACE':<16} {'STATE':<8} {'MTU':<6} {'RX_dropped':>11} {'TX_dropped':>11} {'RX_err':>7} {'TX_err':>7} {'LEVEL':<6}")
        print(f"  {'-'*16} {'-'*8} {'-'*6} {'-'*11} {'-'*11} {'-'*7} {'-'*7} {'-'*6}")
        for iface in host["ip_link"]:
            if only_problems and iface.get("total_dropped", 0) == 0 and iface.get("rx", {}).get("errors", 0) == 0:
                continue
            print(f"  {iface['iface']:<16} {iface['state']:<8} {iface['mtu']:<6} "
                  f"{iface['rx'].get('dropped', 0):>11} {iface['tx'].get('dropped', 0):>11} "
                  f"{iface['rx'].get('errors', 0):>7} {iface['tx'].get('errors', 0):>7} {iface.get('level',''): <6}")
            if verbose:
                print(f"    flags={iface['flags']}  RX={iface['rx']}  TX={iface['tx']}")

        # ovs-dpctl
        print("\n  ovs-dpctl -s show  (datapath dropped):")
        print(f"  {'PORT':<18} {'#':<3} {'RX_dropped':>11} {'TX_dropped':>11} {'RX_err':>7} {'LEVEL':<6}")
        print(f"  {'-'*18} {'-'*3} {'-'*11} {'-'*11} {'-'*7} {'-'*6}")
        for port in host["ovs_dpctl"]:
            if only_problems and port.get("total_dropped", 0) == 0:
                continue
            print(f"  {port['name']:<18} {port['port_no']:<3} {port['rx'].get('dropped','-'):>11} {port['tx'].get('dropped','-'):>11} {port['rx'].get('errors','-'):>7} {port.get('level',''): <6}")

        # ethtool hint
        if host.get("ethtool"):
            print("\n  ethtool -S  (NIC ring stats, sample keys):")
            for eth, stats in host["ethtool"].items():
                # show common drop/error keys if present
                keys = [k for k in stats if any(x in k.lower() for x in ("drop", "error", "discard", "overrun"))]
                if keys or verbose:
                    sample = ", ".join(f"{k}={stats[k]}" for k in (keys[:6] if keys else list(stats.keys())[:4]))
                    print(f"    {eth}: {sample or '(no drop keys)'}")
        if host["summary"]["ifaces_with_drops_ip"] == 0 and host["summary"]["ports_with_drops_ovs"] == 0:
            print("\n  -> No drops detected (OK)")
        else:
            print(f"\n  -> {host['summary']['ifaces_with_drops_ip']} iface(s) with drops — check physical NIC / OVS bridge")

def main():
    ap = argparse.ArgumentParser(description="Check TX/RX drops per host (dump or live)")
    ap.add_argument("--ahv-dump", metavar="DIR", help="AHV Gateway dump dir (e.g. /home/nutanix/pc_dump_mini)")
    ap.add_argument("--host", metavar="IP", help="check only this host IP (substring match)")
    ap.add_argument("--live", action="store_true", help="collect live via ip/ovs-dpctl on this AHV host")
    ap.add_argument("--json", action="store_true", help="output JSON instead of table")
    ap.add_argument("--problems-only", action="store_true", help="show only interfaces/ports with drops > 0")
    ap.add_argument("--verbose", action="store_true", help="show raw counters")
    ap.add_argument("--warn-drops", type=int, default=1, help="WARN threshold for total dropped (default 1)")
    ap.add_argument("--fail-drops", type=int, default=100, help="FAIL threshold (default 100)")
    args = ap.parse_args()

    if args.live:
        results = [check_host_dir(pathlib.Path("."), args.warn_drops, args.fail_drops) if False else live_collect()]
        # live_collect returns single host dict; wrap summary
        live = live_collect()
        live["summary"] = {"ifaces_with_drops_ip": 0, "ports_with_drops_ovs": 0, "total_ifaces": len(live["ip_link"]), "total_ovs_ports": len(live["ovs_dpctl"])}
        results = [live]
    elif args.ahv_dump:
        base = pathlib.Path(args.ahv_dump)
        # allow both <dump> and <dump>/ahv_gateway
        gw = base / "ahv_gateway" if (base / "ahv_gateway").is_dir() else base
        if not gw.is_dir():
            print(f"error: not a dump dir: {base} (expected <dump>/ahv_gateway/<ip>/commands/)", file=sys.stderr)
            sys.exit(2)
        host_dirs = [d for d in gw.iterdir() if d.is_dir()]
        if args.host:
            host_dirs = [d for d in host_dirs if args.host in d.name]
        if not host_dirs:
            print(f"error: no hosts matched in {gw}", file=sys.stderr)
            sys.exit(2)
        results = [check_host_dir(d, args.warn_drops, args.fail_drops) for d in sorted(host_dirs)]
    else:
        ap.print_help()
        print("\nexamples:\n  python3 scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini\n  python3 scripts/check_host_drops.py --ahv-dump /home/nutanix/pc_dump_mini --host 10.35.140.65 --problems-only\n  sudo python3 scripts/check_host_drops.py --live --json | jq", file=sys.stderr)
        sys.exit(2)

    if args.json:
        json.dump(results, sys.stdout, indent=2)
        print()
    else:
        render_table(results, only_problems=args.problems_only, verbose=args.verbose)
        # exit code: 0 OK, 1 WARN, 2 FAIL
        worst = "OK"
        for h in results:
            for iface in h.get("ip_link", []):
                if iface.get("level") == "FAIL":
                    worst = "FAIL"
                elif iface.get("level") == "WARN" and worst != "FAIL":
                    worst = "WARN"
        if worst == "FAIL":
            sys.exit(2)
        if worst == "WARN":
            sys.exit(1)

if __name__ == "__main__":
    main()
