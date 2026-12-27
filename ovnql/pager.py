"""Pager helper – $PAGER / less / more for long ovnql output."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys


def get_pager(pager_opt: str | None = None) -> str | None:
    """Resolve pager command. pager_opt can be 'less','more','auto' or a full command."""
    if pager_opt in ("less", "more"):
        # prefer the requested binary if available, else fall back
        if shutil.which(pager_opt):
            return f"{pager_opt} -R" if pager_opt == "less" else pager_opt
        # fall through to env/default
    if pager_opt and pager_opt not in ("auto", True):
        # user gave --pager="less -R" or similar raw command
        return str(pager_opt)
    env = os.environ.get("PAGER")
    if env:
        return env
    if shutil.which("less"):
        return "less -R"
    if shutil.which("more"):
        return "more"
    return None


def should_page(text: str, opts=None) -> bool:
    """True if we should page: forced via --pager, or auto when output > terminal height and tty."""
    if not text:
        return False
    if opts and getattr(opts, "no_pager", False):
        return False
    if opts and getattr(opts, "pager", None):
        return True
    # auto: only when stdout is a tty and output exceeds terminal height
    try:
        if not sys.stdout.isatty():
            return False
    except Exception:
        return False
    try:
        h = shutil.get_terminal_size().lines
    except Exception:
        h = 24
    # threshold: 75% of terminal, at least 20 lines
    thresh = max(20, h - 4)
    lines = text.count("\n") + 1
    return lines > thresh


def _pager_available(cmd: str | None) -> bool:
    if not cmd:
        return False
    try:
        bin_name = shlex.split(cmd)[0]
    except Exception:
        bin_name = cmd.split()[0] if cmd else ""
    return bool(shutil.which(bin_name) or os.path.isfile(bin_name))


def page(text: str, pager_cmd: str | None = None) -> bool:
    """Page text through $PAGER/less/more. Returns True if paged (caller should suppress extra print)."""
    if not text:
        return False
    # never page when output is redirected – let outer shell `| more` handle it
    try:
        if not sys.stdout.isatty():
            return False
    except Exception:
        pass
    cmd = pager_cmd or get_pager(pager_cmd)
    # pager_cmd may be bare "less"/"more" from pipe stage – resolve to full default
    if pager_cmd in ("less", "more"):
        cmd = get_pager(pager_cmd)
    if not cmd or not _pager_available(cmd):
        # no pager available – let caller print normally
        return False
    try:
        parts = shlex.split(cmd)
    except Exception:
        parts = [cmd]
    # honour LESS env for colours; ensure -R if less
    env = os.environ.copy()
    try:
        proc = subprocess.Popen(parts, stdin=subprocess.PIPE, text=True, env=env)
        try:
            proc.communicate(text)
        except BrokenPipeError:
            # user quit pager early (q) – suppress traceback
            try:
                proc.wait()
            except Exception:
                pass
        return True
    except FileNotFoundError:
        return False
    except BrokenPipeError:
        return True
    except OSError:
        return False
    except KeyboardInterrupt:
        return True
