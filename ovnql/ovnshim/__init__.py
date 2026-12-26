"""ovnshim – independent OVN fetch/plan transport.

This package owns only the OVSDB transport and fetch/plan logic.
It never imports idf or ovnpolicydb.

Public:
  Engine – from ovnql.engine (fetch, plan, columns, tables, datapath helpers)

Backwards-compat:
  from ovnql.ovnshim import Engine
  from ovnql.ovnshim.transport import Snapshot, Remote  (via ovsdb)
"""
from __future__ import annotations

from ..engine import Engine, Flows, OvnqlError, build_names, match_terms, port_addresses  # noqa: F401

__all__ = ["Engine", "Flows", "OvnqlError"]
