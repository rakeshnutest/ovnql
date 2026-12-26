"""show – independent show dispatch (never imports verify or trace)."""
from __future__ import annotations

# Public API: dispatch(path, args, opts, engine) -> result or None
def dispatch(path, args, opts, engine):
    """Route show sub-commands to std/ic implementations."""
    from .std import _show_std
    from .ic import _show_ic
    p = tuple(path)
    if p and p[0] == "show" and p[1] == "path":
        return None  # path goes to trace
    if p and p[0] == "show":
        sub = p[1]
        # port_set is handled via std
        if engine and getattr(engine, "is_ic", False):
            return _show_ic(engine, sub, args)
        else:
            return _show_std(engine, sub, args)
    return None

# Re-export helpers for direct use
from .std import _show_std
from .ic import _show_ic
