"""Compat stub – implementation lives in ovnql.ovnpolicydb.ctmapping."""
from __future__ import annotations

from .ovnpolicydb.ctmapping import *  # noqa: F401,F403
from .ovnpolicydb import load_ct_mapping, get_ct_for_rule, ct_label_summary  # noqa: F401
