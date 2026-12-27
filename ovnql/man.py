"""ovnql man – render docs/man/*.1 without needing the system man.

    ovnql man show              -> ovnql-show.1 (generic show family)
    ovnql man show ports        -> ovnql-show-ports.1 (OVN LSP table, distinct)
    ovnql man show sar          -> ovnql-show-sar.1  (SAR family, distinct, needs 2 vars)

At least two variables after `man` are required; fewer errors with a hint.
Supports --json for machine-readable routing and pipes via ovnql's filter layer.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

from .engine import OvnqlError

# map normalized topic tuple -> man page stem (without .1)
_TOPIC_MAP = {
    ("show",): "ovnql-show",
    ("show", "sar"): "ovnql-show-sar",
    ("show", "link", "saturation"): "ovnql-show-link-saturation",
    ("show", "link", "saturation", "fail"): "ovnql-show-link-saturation-fail",
    ("show", "links", "saturation"): "ovnql-show-link-saturation",
    ("show", "saturation"): "ovnql-show-link-saturation",
    ("show", "tcp", "loss"): "ovnql-show-tcp-loss",
    ("show", "tcp", "loss", "fail"): "ovnql-show-tcp-loss",
    ("show", "ping", "loss"): "ovnql-show-ping-loss",
    ("show", "ping", "loss", "fail"): "ovnql-show-ping-loss",
    ("show", "latency"): "ovnql-show-latency",
    ("show", "latency", "fail"): "ovnql-show-latency-fail",
    ("show", "ports",): "ovnql-show-ports",
    ("show", "port",): "ovnql-show-ports",
    ("show", "nics",): "ovnql-show-ports",
    ("show", "port_set",): "ovnql-show-port-set",
    ("show", "port-set",): "ovnql-show-port-set",
    ("show", "portset",): "ovnql-show-port-set",
    ("verify", "acl",): "ovnql-verify-acl",
    ("verify",): "ovnql-verify-acl",
    ("verify", "port_set",): "ovnql-show-port-set",
    ("verify", "port-set",): "ovnql-show-port-set",
}

# reverse: help line
_AVAILABLE = "  man show              generic show family\n  man show ports        OVN ports (distinct from man show)\n  man show sar          SAR link-health (distinct, >=2 vars e.g. --host IP --iface IFACE)\n  man show link saturation | tcp loss | ping loss | latency (and ... fail) SAR leaves\n  man verify acl        verify acl docs\n"

# variables that count for sar >=2 requirement
_SAR_VARS = {"--host", "--iface", "--interface", "-1h", "--since", "--window", "--from", "--range", "--threshold", "--speed", "--ahv-dump", "--sar-dump", "--dump", "--fail", "--anomalies-only", "--detail", "fail", "anomalies-only", "detail"}

def _page_for(topic_words: list[str]) -> str | None:
    key = tuple(topic_words)
    if key in _TOPIC_MAP:
        return _TOPIC_MAP[key]
    # prefix match: show + first token fallback
    if key and key[0] == "show" and len(key) == 2 and key[1] not in ("sar", "ports", "port", "nics", "port_set", "port-set", "portset"):
        return "ovnql-show"
    return None

def _render_man_file(stem: str) -> str:
    p = pathlib.Path(__file__).parent.parent / "docs" / "man" / f"{stem}.1"
    if not p.exists():
        # fallback: try sibling installed location
        alt = pathlib.Path("/usr/local/share/man/man1") / f"{stem}.1"
        if alt.exists():
            p = alt
        else:
            raise OvnqlError(f"man page not found: {stem}.1 (looked in {p} and {alt})")
    txt = p.read_text()
    # try to col -b via man if available, else return raw groff-ish text with readable headers
    try:
        out = subprocess.run(["man", "-l", str(p)], capture_output=True, text=True, timeout=2)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout
    except Exception:
        pass
    return txt

def run_man(words: list[str], opts) -> int:
    # words = ["man", <topic...>, <flags...>]
    raw = words[1:]
    # split topic tokens (words until first flag) vs flag vars after
    topic = []
    flag_vars = []
    for w in raw:
        if w.startswith("-"):
            flag_vars.append(w)
        elif w.startswith("--"):
            flag_vars.append(w)
        else:
            # if already seen flags, treat bare as flag var if it is a sar var
            if flag_vars and w in _SAR_VARS:
                flag_vars.append(w)
            elif not flag_vars:
                topic.append(w)
            else:
                flag_vars.append(w)

    # at least 2 variables after `man` (topic + var or two topic words)
    total_vars = len(topic) + len(flag_vars)
    # general: at least 2 tokens after `man`
    if total_vars < 2:
        raise OvnqlError(
            "man needs at least 2 variables (e.g. `man show sar --host IP --iface IFACE` or `man show ports --host IP`).\n"
            "Usage: ovnql man <topic> [VARS...]\n" + _AVAILABLE + "\n"
            f"Got: man {' '.join(raw) or '(nothing)'}"
        )
    # `man show sar` specifically needs filter variables beyond the topic itself
    if tuple(topic) == ("show", "sar") and not flag_vars:
        raise OvnqlError(
            "man show sar needs at least 2 variables besides the topic (e.g. `man show sar --host IP --iface IFACE`).\n"
            "Usage: ovnql man show sar --host HOST --iface IFACE [--threshold PCT] [--fail]\n" + _AVAILABLE
        )

    # --json: route to JSON without rendering
    if getattr(opts, "format", None) == "json":
        import json
        stem = _page_for(topic) or "ovnql"
        print(json.dumps({"topic": " ".join(topic), "page": stem, "vars": flag_vars, "renders": ["docs/man", "/usr/local/share/man/man1"]}))
        return 0

    # distinct rendering: show vs show ports vs show sar are different pages
    stem = _page_for(topic)
    if not stem:
        # generic: topic like show ports -> ovnql-show-ports, else fall back to ovnql
        if topic[:1] == ["show"]:
            stem = "ovnql-show"
        else:
            stem = "ovnql"

    txt = _render_man_file(stem)
    # if sar topic had vars, append a one-liner echoing the vars (so `man show sar --host X --iface Y` is visibly filtered)
    if flag_vars and "sar" in topic or any("sar" in t for t in topic) or stem == "ovnql-show-sar":
        txt = txt.rstrip() + "\n\n--\nRequested with: man " + " ".join(topic) + (" " + " ".join(flag_vars) if flag_vars else "") + "\n"
    print(txt)
    return 0
