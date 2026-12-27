"""Shared pipe filters for REPL and one-shot CLI (grep, tee, head, wc, …)."""
from __future__ import annotations

import re
from pathlib import Path

from .engine import OvnqlError
from .pager import get_pager as _get_pager, page as _page


def _split_pipes(line: str) -> list[str]:
    """Split shell command line on unquoted single `|` (preserving SQL `||`)."""
    parts, buf, quote = [], [], None
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                i += 1
                buf.append(line[i])
            elif c == quote:
                quote = None
        elif c in ("'", '"'):
            quote = c
            buf.append(c)
        elif c == "|":
            if i + 1 < n and line[i + 1] == "|":
                buf.append("||")
                i += 1
            else:
                parts.append("".join(buf).strip())
                buf = []
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf).strip())
    return parts


def _resolve_tee_path(raw: str) -> Path:
    # If user gives absolute or explicitly relative with /, honour it.
    # Bare filename -> /tmp/<name> as requested.
    p = Path(raw).expanduser()
    if p.is_absolute() or "/" in raw:
        return p
    return Path("/tmp") / p.name


def _apply_pipe(text: str, stage: str) -> str:
    from .cli import split as _split
    tokens = _split(stage)
    if not tokens:
        raise OvnqlError("empty pipe stage")
    cmd, args = tokens[0], tokens[1:]
    lines = text.splitlines() if text else []

    if cmd in ("grep", "include", "exclude"):
        flags = set()
        pat_parts = []
        before = after = 0
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                pat_parts.extend(args[i + 1:])
                break
            if a == "--exact":
                flags.add("X")
                i += 1
                continue
            if a in ("-A", "-B", "-C") and i + 1 < len(args) and args[i + 1].isdigit():
                n = int(args[i + 1])
                if a in ("-A", "-C"):
                    after = max(after, n)
                if a in ("-B", "-C"):
                    before = max(before, n)
                i += 2
                continue
            if len(a) > 2 and a[:2] in ("-A", "-B", "-C") and a[2:].isdigit():
                n = int(a[2:])
                if a[:2] in ("-A", "-C"):
                    after = max(after, n)
                if a[:2] in ("-B", "-C"):
                    before = max(before, n)
                i += 1
                continue
            if a == "-e" and i + 1 < len(args):
                pat_parts.append(args[i + 1])
                i += 2
                continue
            if a.startswith("-") and len(a) > 1 and not pat_parts and set(a[1:]) <= set("ivEFcnw"):
                flags.update(a[1:])
            else:
                pat_parts.append(a)
            i += 1
        if cmd == "exclude":
            flags.add("v")
        if not pat_parts:
            raise OvnqlError(f"usage: | {cmd} [-i] [-v] [-F] [-w] [--exact] [-c] [-n] [-A N] [-B N] [-C N] PATTERN")
        if "X" in flags:
            if len(pat_parts) > 1 and "-e" in args:
                raw_pat = "|".join(f"(?<![\\w.\\-:]){re.escape(p)}(?![\\w.\\-:])" for p in pat_parts)
            else:
                single = " ".join(pat_parts)
                raw_pat = rf"(?<![\w.\-:]){re.escape(single)}(?![\w.\-:])"
        else:
            pattern = "|".join(f"(?:{p})" for p in pat_parts) if len(pat_parts) > 1 and "-e" in args else " ".join(pat_parts)
            raw_pat = re.escape(pattern) if "F" in flags else pattern
        if "w" in flags and "X" not in flags:
            raw_pat = rf"\b(?:{raw_pat})\b"
        re_flags = re.IGNORECASE if "i" in flags else 0
        try:
            rx = re.compile(raw_pat, re_flags)
        except re.error as e:
            raise OvnqlError(f"invalid pattern {pattern!r}: {e}") from None
        invert = "v" in flags
        hit_idx = [idx for idx, ln in enumerate(lines) if bool(rx.search(ln)) != invert]
        if "c" in flags:
            return str(len(hit_idx))
        if not hit_idx:
            return ""
        header_idx = 0 if lines else None
        if header_idx is not None and lines:
            first = lines[0]
            known = ("PORT", "VPC", "ROUTER", "SWITCH", "SUBNET", "DHCP", "SFC", "GATEWAY", "AZ", "TUNNEL", "ACL")
            if not any(k in first for k in known) and "," not in first and "\t" not in first:
                header_idx = None
        if before or after:
            keep = set()
            for idx in hit_idx:
                for j in range(max(0, idx - before), min(len(lines), idx + after + 1)):
                    keep.add(j)
            if header_idx is not None:
                keep.add(header_idx)
            out_lines, prev = [], None
            for idx in sorted(keep):
                if prev is not None and idx > prev + 1:
                    out_lines.append("--")
                if header_idx is not None and idx == header_idx and idx not in hit_idx:
                    out_lines.append(f"{idx + 1}:{lines[idx]}" if "n" in flags else lines[idx])
                else:
                    sep = ":" if idx in hit_idx else "-"
                    out_lines.append(f"{idx + 1}{sep}{lines[idx]}" if "n" in flags else lines[idx])
                prev = idx
            return "\n".join(out_lines)
        if "n" in flags:
            if header_idx is not None and header_idx not in hit_idx:
                return "\n".join([f"{header_idx + 1}:{lines[header_idx]}"] + [f"{idx + 1}:{lines[idx]}" for idx in hit_idx])
            return "\n".join(f"{idx + 1}:{lines[idx]}" for idx in hit_idx)
        if header_idx is not None and header_idx not in hit_idx:
            return "\n".join([lines[header_idx]] + [lines[idx] for idx in hit_idx])
        return "\n".join(lines[idx] for idx in hit_idx)

    if cmd in ("head", "tail"):
        n = 10
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args):
                n = int(args[i + 1])
                i += 2
            elif a.startswith("-") and a[1:].isdigit():
                n = int(a[1:])
                i += 1
            elif a.isdigit():
                n = int(a)
                i += 1
            else:
                raise OvnqlError(f"usage: | {cmd} [-n N]")
        return "\n".join(lines[:n] if cmd == "head" else (lines[-n:] if n else []))

    if cmd in ("wc", "count"):
        if cmd == "count" or args == ["-l"]:
            return str(len(lines))
        if args == ["-w"]:
            return str(sum(len(ln.split()) for ln in lines))
        if args == ["-c"]:
            return str(len(text.encode()))
        if not args:
            return f"{len(lines)} {sum(len(ln.split()) for ln in lines)} {len(text.encode())}"
        raise OvnqlError("usage: | wc [-l|-w|-c]")

    if cmd == "sort":
        rev = "-r" in args
        uniq = "-u" in args
        bad = [a for a in args if a not in ("-r", "-u")]
        if bad:
            raise OvnqlError("usage: | sort [-r] [-u]")
        out = sorted(set(lines) if uniq else lines, reverse=rev)
        return "\n".join(out)

    if cmd == "tee":
        append = False
        file_parts: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-a", "--append"):
                append = True
                i += 1
                continue
            if a == "--":
                file_parts.extend(args[i + 1:])
                break
            if a.startswith("-") and len(a) > 1:
                # allow combined -a (e.g. -a)
                if set(a[1:]) <= {"a"}:
                    append = True
                    i += 1
                    continue
                raise OvnqlError(f"usage: | tee [-a] FILE [FILE ...]")
            file_parts.append(a)
            i += 1
        if not file_parts:
            raise OvnqlError("usage: | tee [-a] FILE [FILE ...]")
        mode = "a" if append else "w"
        # tee always writes to /tmp by default for bare names
        for raw in file_parts:
            p = _resolve_tee_path(raw)
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                with open(p, mode, encoding="utf-8") as f:
                    if text:
                        f.write(text)
                        if not text.endswith("\n"):
                            f.write("\n")
                    else:
                        # truncate/empty write already done by opening in w
                        pass
            except OSError as e:
                raise OvnqlError(f"tee: {p}: {e}") from e
        return text

    if cmd in ("more", "less", "pager", "page", "pg", "most"):
        # pager stage – e.g. `show port_set | more` or `| less -R`
        # paging only makes sense on a tty; otherwise just pass through
        pager_cmd = cmd if cmd in ("more", "less") else None
        if args:
            # allow flags like `| less -S` or `| more -n 20`
            pager_cmd = (pager_cmd + " " + " ".join(args)) if pager_cmd else " ".join([cmd] + args)
            # normalise pager names to resolved command
            if cmd in ("pager", "page", "pg", "most"):
                pager_cmd = _get_pager(pager_cmd) or pager_cmd
        else:
            pager_cmd = _get_pager(pager_cmd) if pager_cmd else _get_pager(None)
        # try to page; if pager unavailable or stdout not a tty, just return text unchanged
        try:
            import sys
            if sys.stdout.isatty():
                if _page(text, pager_cmd):
                    # paged – suppress duplicate print by returning sentinel
                    # caller checks for __paged__ marker; for pure pipes return "" to avoid double print
                    return "__ovnql_paged__"
        except Exception:
            pass
        return text

    if cmd == "xargs":
        # xargs needs engine – caller must handle via _is_xargs_stage; raise friendly hint if reached here
        raise OvnqlError("xargs requires engine context – use cli/shell pipe loop (handled internally)")

    raise OvnqlError(f"unsupported pipe filter {cmd!r}; supported: grep, include, exclude, head, tail, wc, count, sort, tee, xargs, more, less, pager")


def _is_xargs_stage(stage: str) -> bool:
    from .cli import split as _split
    try:
        toks = _split(stage)
    except Exception:
        return False
    return bool(toks) and toks[0] == "xargs"


def _parse_xargs(stage: str):
    """Parse `xargs [-I PLACEHOLDER] [-n N] [--] CMD [ARGS...]`.

    Returns (placeholder, cmd_template_words).
    placeholder is None if not -I, else the string to replace (e.g. "{}").
    """
    from .cli import split as _split
    toks = _split(stage)
    if not toks or toks[0] != "xargs":
        raise OvnqlError("not an xargs stage")
    args = toks[1:]
    placeholder = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-I" and i + 1 < len(args):
            placeholder = args[i + 1]
            i += 2
            continue
        if a.startswith("-I") and len(a) > 2:
            placeholder = a[2:]
            i += 1
            continue
        if a in ("-i", "--replace"):
            placeholder = "{}"
            i += 1
            continue
        if a in ("-n", "-L", "-P", "-s"):
            # skip value
            i += 2 if i + 1 < len(args) else 1
            continue
        if a.startswith("-n") or a.startswith("-L") or a.startswith("-P"):
            i += 1
            continue
        if a in ("-r", "--no-run-if-empty", "-t", "--verbose", "-p", "--interactive", "--max-args", "--max-procs"):
            i += 1 if not a.startswith("--max") else (2 if i + 1 < len(args) else 1)
            continue
        if a == "--":
            i += 1
            break
        if a.startswith("-"):
            i += 1
            continue
        break
    cmd_template = args[i:]
    if not cmd_template:
        raise OvnqlError("usage: | xargs [-I PLACEHOLDER] CMD [ARGS...]   (e.g. | xargs -I{} show port_set {})")
    return placeholder, cmd_template


def _should_skip_header(lines):
    if not lines:
        return False
    first = lines[0].strip()
    if not first:
        return False
    # header if first line contains uuid+name and no typical data pattern (uuid)
    low = first.lower()
    # header keywords
    if ("uuid" in low and "name" in low) or low.startswith("uuid ") or low.startswith("uuid\t"):
        return True
    # also skip if first line looks like column titles and not a UUID
    if first.upper().startswith("UUID") or first.upper().startswith("PORT ") or first.upper().startswith("VPC ") or first.upper().startswith("ROUTER ") or first.upper().startswith("SWITCH ") or first.upper().startswith("SUBNET "):
        return True
    return False
