"""verify – independent verify dispatch (never imports show or trace)."""
from __future__ import annotations

def dispatch(path, args, opts, engine):
    """Route verify commands."""
    from .core import _run_verify
    p = tuple(path)
    if p == ("verify",):
        return _run_verify(engine, args)
    if p and p[0] == "verify" and len(p) >= 2 and p[1] in ("port_set", "portset", "port_sets", "portsets"):
        return _run_verify(engine, args)
    return None

from .core import _run_verify
