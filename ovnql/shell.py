"""Interactive shell with history and tab completion."""
from __future__ import annotations

import os
import re

from . import forest
from .cli import FORMATS, execute, fail, shared, split, usage
from .engine import MODES, OvnqlError
from .ovsdb import OvsdbError
from .pipes import _apply_pipe, _split_pipes

try:
    import readline
except ImportError:
    readline = None
HISTORY = os.path.expanduser("~/.ovnql_history")





class Shell:
    def __init__(self, engine, opts):
        self.engine, self.format = engine, opts.format or "table"

    def complete(self, text, state):
        words = readline.get_line_buffer()[:readline.get_begidx()].split()
        return ([*self.options(words, text), None])[state]

    def _is_ic(self):
        try:
            return self.engine.is_ic
        except (OvnqlError, OvsdbError):
            return False

    def options(self, words, text):
        if words and words[0] == "man":
            # man <topic> completion: topics mirror show's nouns
            cands = ["show", "show ports", "show sar", "show link saturation", "show tcp loss", "show ping loss", "show latency", "show port_set", "verify acl"]
            return [c + " " for c in cands if c.startswith(" ".join(words[1:] + [text]) if text else " ".join(words[1:])) or text in c]
        ic = self._is_ic()
        node = {**forest.FOREST, "mode": None, "format": None, "help": None, "exit": None, "man": None}
        if words and words[0] in ("mode", "format"):
            opts = MODES if words[0] == "mode" else FORMATS
        else:
            for w in words:
                w = forest.ALIASES.get(w, w) if isinstance(node, dict) and w not in node else w
                if not isinstance(node, dict) or node.get(w) is None:
                    break
                node = node[w]
            if isinstance(node, dict):
                if node is forest.FOREST["show"]:
                    opts = [k for k, v in node.items() if (isinstance(v, forest.Leaf) and v.ic) if ic] if ic else [k for k in node if k not in ("az", "gateways")]
                else:
                    opts = node
            else:
                fn = node.load(node.ic) if ic and node.ic and node.ic != "same" else node.load()
                opts = [n for names, _ in fn.args for n in names if n.startswith("-")]
                opts += [s for a in shared()._actions for s in a.option_strings if s.startswith("--")]
        return [o + " " for o in opts if o.startswith(text)]

    def line(self, line):
        stages = _split_pipes(line)
        cmd_line, pipes = stages[0], stages[1:]
        words = split(cmd_line)
        if not words:
            return True
        if words[0] in ("exit", "quit"):
            return False
        if words[0] == "mode":
            if len(words) != 2 or words[1] not in MODES:
                raise OvnqlError("usage: mode both|nb|sb")
            self.engine.mode = words[1]
        elif words[0] == "format":
            if len(words) != 2 or words[1] not in FORMATS:
                raise OvnqlError("usage: format " + "|".join(FORMATS))
            self.format = words[1]
        elif words[0] == "help":
            out = usage(words[1:], ic=self._is_ic())
            for st in pipes:
                # help has no engine; xargs not applicable
                out = _apply_pipe(out, st)
            if out:
                print(out)
        else:
            if cmd_line.split()[0] == "sql" and len(words) > 2 and cmd_line.split(None, 1)[1][0] not in "\"'":
                words = ["sql", cmd_line.split(None, 1)[1]]  # allow unquoted SQL
                opts, rest = shared().parse_args([]), words
            else:
                opts, rest = shared().parse_known_args(words)
            if opts.help:
                out = usage(rest, ic=self._is_ic())
                for st in pipes:
                    out = _apply_pipe(out, st)
                if out:
                    print(out)
                return True
            # detect xargs in pipe chain – needs special handling
            from .pipes import _is_xargs_stage as _is_xargs
            has_xargs = any(_is_xargs(p) for p in pipes)
            # quick pager-stage check for terminal pipes like `| more` / `| less`
            _pager_stages = {"more", "less", "pager", "page", "pg", "most"}
            def _is_pager_stage(s):
                try:
                    from .cli import split as _split
                    toks = _split(s)
                    return bool(toks) and toks[0] in _pager_stages
                except Exception:
                    return False
            if any((opts.nb, opts.sb, opts.nb_dump, opts.sb_dump, opts.ic, opts.demo, opts.snapshot)):
                raise OvnqlError("connection flags only work when starting ovnql")
            opts.format = opts.format or self.format
            was = self.engine.mode
            self.engine.mode = opts.mode or was
            try:
                if pipes:
                    if has_xargs:
                        from .pipes import _parse_xargs as _px, _should_skip_header
                        buf = []
                        execute(rest, opts, self.engine, out=buf.append)
                        out = "\n".join(buf)
                        for st in pipes:
                            if _is_xargs(st):
                                placeholder, cmd_template = _px(st)
                                lines = out.splitlines() if out else []
                                if lines and _should_skip_header(lines):
                                    lines = lines[1:]
                                items = [ln.strip() for ln in lines if ln.strip()]
                                if not items:
                                    out = ""
                                    continue
                                collected: list[str] = []
                                for item in items:
                                    rep_item = item
                                    if placeholder:
                                        cmd_words = [tok.replace(placeholder, rep_item) for tok in cmd_template]
                                        if all(placeholder not in tok for tok in cmd_template):
                                            cmd_words = cmd_template + [rep_item]
                                    else:
                                        first_tok = item.split()[0] if item.split() else item
                                        cmd_words = cmd_template + [first_tok]
                                    xbuf: list[str] = []
                                    try:
                                        execute(cmd_words, opts, self.engine, out=xbuf.append)
                                    except Exception as e:
                                        xbuf.append(f"error: {e}")
                                    if xbuf:
                                        collected.append("\n".join(xbuf))
                                out = "\n\n".join(collected)
                            else:
                                out = _apply_pipe(out, st)
                                if out == "__ovnql_paged__":
                                    return True
                        if out and out != "__ovnql_paged__":
                            # auto-pager for filtered output even when user didn't type `| less`
                            try:
                                from .pager import should_page as _sp2, page as _pg2, get_pager as _gp2
                                if getattr(opts, "pager", None) or (not getattr(opts, "no_pager", False) and _sp2(out, opts)):
                                    if _pg2(out, _gp2(None)):
                                        return True
                            except Exception:
                                pass
                            print(out)
                    else:
                        buf = []
                        execute(rest, opts, self.engine, out=buf.append)
                        out = "\n".join(buf)
                        for st in pipes:
                            out = _apply_pipe(out, st)
                            if out == "__ovnql_paged__":
                                return True
                        if out and out != "__ovnql_paged__":
                            try:
                                from .pager import should_page as _sp3, page as _pg3, get_pager as _gp3
                                if getattr(opts, "pager", None) or (not getattr(opts, "no_pager", False) and _sp3(out, opts)):
                                    if _pg3(out, _gp3(None)):
                                        return True
                            except Exception:
                                pass
                            print(out)
                else:
                    execute(rest, opts, self.engine)
            finally:
                self.engine.mode = was
        return True

    def loop(self):
        from .ovsdb import Snapshot
        ic_tag = ""
        if any(isinstance(db, Snapshot) for db in self.engine.db.values()) and self._is_ic():
            ic_tag = ", OVN-IC"
        print("connected: " + "  ".join(f"{k}={v}" for k, v in self.engine.endpoints.items()) + f"  (mode {self.engine.mode}{ic_tag})")
        print("tab completes commands and options; Ctrl+R searches history; type help for the list, exit to quit")
        if readline:
            readline.set_completer(self.complete)
            readline.set_completer_delims(" ")
            readline.set_history_length(2000)
            if "libedit" in (readline.__doc__ or ""):  # macOS Python: libedit needs explicit bindings
                readline.parse_and_bind("bind -e")
                readline.parse_and_bind("bind ^I rl_complete")
                readline.parse_and_bind("bind ^R em-inc-search-prev")
                readline.parse_and_bind("bind ^S em-inc-search-next")
            else:
                readline.parse_and_bind("tab: complete")
                readline.parse_and_bind(r'"\C-r": reverse-search-history')
                readline.parse_and_bind(r'"\C-s": forward-search-history')
            try:
                readline.read_history_file(HISTORY)
            except OSError:
                pass
        while True:
            try:
                if not self.line(input(f"ovnql[{self.engine.mode}]> ")):
                    break
            except EOFError:
                print()
                break
            except KeyboardInterrupt:
                print()
            except (OvnqlError, OvsdbError) as e:
                fail(e, self.format)
        if readline:
            try:
                readline.write_history_file(HISTORY)
            except OSError:
                pass
        return 0
