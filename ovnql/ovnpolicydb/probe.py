"""ovnpolicydb.probe – k8s probe helpers for PolicyDB (optional, stdlib only)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

PROBE_ENV_DUMP = "OVNQL_POLICYDB_DUMP"
PROBE_ENV_JSON = "OVNQL_POLICYDB_JSON"
