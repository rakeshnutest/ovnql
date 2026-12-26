"""handler – lifecycle package (re-exports session)."""
from __future__ import annotations

from .session import OvnqlHandler, create_handler, _REGISTRY, _close_all

__all__ = ["OvnqlHandler", "create_handler"]
