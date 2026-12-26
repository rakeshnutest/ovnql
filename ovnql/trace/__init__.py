"""trace – independent trace dispatch (never imports show or verify)."""
from __future__ import annotations

def dispatch(path, args, opts, engine):
    """Route trace and show path."""
    from .core import _run_trace
    p = tuple(path)
    if p == ("trace",):
        return _run_trace(engine, args)
    if p == ("show", "path"):
        if not hasattr(args, "one_way") or args.one_way is None:
            args.one_way = True
        return _run_trace(engine, args)
    return None

from .core import _run_trace, _sb_cookie_maps, _attach_trace_cookies, _attach_verify_cookies, _cookie_hex
