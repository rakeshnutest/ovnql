"""Python handler API – isolated ovnql instances with lifecycle guarantees.

Usage:
    from ovnql.handler import OvnqlHandler, create_handler
    h = create_handler(demo=True)
    res = h.run("show vpc")
    res = h.run("show ports --json")
    h.close()

Guarantees:
    - Multiple concurrent handlers have independent Engine/OVSDB backends.
    - Backends persist for handler lifetime, not per-run.
    - All handlers closed only on destructor/finalization (del, context exit, atexit, SIGTERM).
    - No new pip installs; pure-python path respects OVNQL_PURE / OVNQL_NO_ env (pure).
"""
from __future__ import annotations

import argparse
import atexit
import os
import shlex
import signal
import threading
import weakref

from ..engine import OvnqlError

_REGISTRY: weakref.WeakSet = weakref.WeakSet()
_REG_LOCK = threading.Lock()
_ATEXIT = False


def _close_all():
    global _ATEXIT
    if _ATEXIT:
        return
    _ATEXIT = True
    with _REG_LOCK:
        handlers = list(_REGISTRY)
    for h in handlers:
        try:
            h.close()
        except Exception:
            pass


def _install_atexit():
    if getattr(_install_atexit, "_done", False):
        return
    _install_atexit._done = True  # type: ignore
    atexit.register(_close_all)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            orig = signal.getsignal(sig)

            def _h(signum, frame, _orig=orig):
                _close_all()
                if callable(_orig) and _orig not in (signal.SIG_DFL, signal.SIG_IGN):
                    try:
                        _orig(signum, frame)
                    except Exception:
                        pass
                if _orig == signal.SIG_DFL:
                    try:
                        signal.signal(signum, signal.SIG_DFL)
                    except Exception:
                        pass
                    try:
                        os.kill(os.getpid(), signum)
                    except Exception:
                        pass

            signal.signal(sig, _h)
        except Exception:
            pass


def _build_engine(demo=False, nb=None, sb=None, nb_dump=None, sb_dump=None, snapshot=None, mode="both", ic=False, timeout=None, private_key=None, certificate=None, ca_cert=None):
    """Build Engine reusing cli.make_engine logic."""
    from ..cli import make_engine as _make_engine

    ns = argparse.Namespace()
    ns.demo = bool(demo)
    ns.snapshot = snapshot
    ns.nb = nb
    ns.sb = sb
    ns.nb_dump = nb_dump
    ns.sb_dump = sb_dump
    ns.mode = mode
    ns.ic = bool(ic)
    ns.timeout = timeout
    ns.private_key = private_key
    ns.certificate = certificate
    ns.ca_cert = ca_cert
    # output opts defaults (used by _should_enrich etc)
    ns.format = None
    ns.fields = None
    ns.match = None
    ns.sort = None
    ns.limit = None
    ns.raw = False
    ns.wide = False
    ns.full = False
    ns.regs = False
    ns.no_regs = False
    ns.show_sql = False
    ns.prompt = False
    ns.fail = False
    ns.with_idf = False
    ns.no_idf = False
    return _make_engine(ns)


class OvnqlHandler:
    """Isolated handler – owns one Engine (NB/SB backends persist until close)."""

    def __init__(self, demo=False, nb=None, sb=None, nb_dump=None, sb_dump=None, snapshot=None, mode="both", ic=False, timeout=None, private_key=None, certificate=None, ca_cert=None):
        _install_atexit()
        self._closed = False
        self._lock = threading.RLock()
        self.mode = mode
        self.demo = demo
        # _py_opts is used by pyengine for IDF gating
        self._base_opts = argparse.Namespace(
            demo=bool(demo),
            snapshot=snapshot,
            with_idf=False,
            no_idf=False,
            show_sql=False,
            format=None,
            fields=None,
            match=None,
            sort=None,
            limit=None,
            raw=False,
            wide=False,
            full=False,
            regs=False,
            no_regs=False,
            prompt=False,
            fail=False,
        )
        self.engine = _build_engine(demo=demo, nb=nb, sb=sb, nb_dump=nb_dump, sb_dump=sb_dump, snapshot=snapshot, mode=mode, ic=ic, timeout=timeout, private_key=private_key, certificate=certificate, ca_cert=ca_cert)
        # expose opts for IDF
        try:
            self.engine._py_opts = self._base_opts
        except Exception:
            pass
        with _REG_LOCK:
            _REGISTRY.add(self)

    def run(self, cmd: str | list, timeout=None):
        """Run one ovnql command string (e.g. 'show vpc --json'). Returns dict with names/rows/warnings."""
        if self._closed:
            raise OvnqlError("handler closed")
        with self._lock:
            words = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
            # Parse per-run output flags via cli.shared() without recreating engine
            from ..cli import shared as _shared, run as _run

            # shared() includes connection flags; we only want output flags overrides
            # Use parse_known_args to separate shared opts from command words
            try:
                per_opts, remaining = _shared().parse_known_args(words)
            except SystemExit as e:
                raise OvnqlError(f"bad args {words}: {e}")
            # Merge per-run output flags into a copy of base opts
            opts = argparse.Namespace(**vars(self._base_opts))
            for k in ("format", "fields", "match", "sort", "limit", "raw", "wide", "full", "regs", "no_regs", "show_sql", "prompt", "fail", "with_idf", "no_idf"):
                v = getattr(per_opts, k, None)
                # only override if explicitly set (not None/False default ambiguity)
                # For flags like --json, format becomes "json"; for --with-idf, with_idf True
                if v is not None and v is not False:
                    setattr(opts, k, v)
                elif k in ("with_idf", "no_idf") and v:
                    setattr(opts, k, v)
            # remaining contains the actual command (e.g. ["show","vpc"])
            # But shared() consumes connection flags; remaining is the command
            # However shared() doesn't understand "show" subcommand, so remaining should be words after filtering
            # Simpler: if remaining is empty, use words that are not flag-like before first non-flag?
            # parse_known_args leaves unknown args (the command) in remaining
            # When we pass ["show","vpc","--json"], shared will parse --json into opts and remaining=["show","vpc"]
            # So use remaining if present, else words filtered of flags
            cmd_words = remaining if remaining else [w for w in words if not w.startswith("-")]
            if not cmd_words:
                cmd_words = [w for w in words if not w.startswith("-")]
            # sql needs query as single string; if shlex split produced multiple args, re-join
            if cmd_words and cmd_words[0] == "sql" and len(cmd_words) > 2:
                # preserve quoted query: join with space
                # detect if second token already looks like full query (contains space handled by shlex quote)
                # but shlex split already handled quotes; if >2 tokens, join them
                cmd_words = ["sql", " ".join(cmd_words[1:])]
                # also strip any trailing flags that were part of query? flags already removed
            try:
                old_py_opts = getattr(self.engine, "_py_opts", None)
                self.engine._py_opts = opts
                res = _run(cmd_words, opts, self.engine)
                return res
            except SystemExit as e:
                raise OvnqlError(f"command failed: {words}: exit {e.code}") from e
            finally:
                try:
                    self.engine._py_opts = old_py_opts if 'old_py_opts' in locals() else self._base_opts
                except Exception:
                    pass

    def close(self):
        if self._closed:
            return
        with self._lock:
            if self._closed:
                return
            self._closed = True
            eng = getattr(self, "engine", None)
            if eng is not None:
                for side in ("ovn_nb", "ovn_sb"):
                    db = getattr(eng, "db", {}).get(side)
                    if db is not None:
                        try:
                            db.close()
                        except Exception:
                            pass
                        try:
                            if hasattr(db, "sock") and getattr(db, "sock", None):
                                try:
                                    db.sock.close()
                                except Exception:
                                    pass
                        except Exception:
                            pass
            with _REG_LOCK:
                try:
                    _REGISTRY.discard(self)
                except Exception:
                    pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


def create_handler(*args, **kwargs) -> OvnqlHandler:
    """Factory for OvnqlHandler."""
    return OvnqlHandler(*args, **kwargs)


__all__ = ["OvnqlHandler", "create_handler"]
