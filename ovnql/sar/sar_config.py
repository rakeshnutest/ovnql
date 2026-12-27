"""
Configuration constants for the SAR Analyzer.
Ported from the Streamlit dashboard's config.py.
"""

from dataclasses import dataclass
from typing import Dict, List

LINK_SPEEDS: Dict[str, float] = {
    "1 Gbps": 125_000.0,
    "10 Gbps": 1_250_000.0,
    "25 Gbps": 3_125_000.0,
    "40 Gbps": 5_000_000.0,
    "100 Gbps": 12_500_000.0,
}

LINK_SPEED_LABELS: List[str] = list(LINK_SPEEDS.keys()) + ["Custom"]
DEFAULT_LINK_SPEED = "1 Gbps"

UTIL_BAND_GREEN = 50.0
UTIL_BAND_YELLOW = 80.0
UTIL_BAND_RED = 90.0


@dataclass
class AnomalyThresholds:
    multicast_spike_multiplier: float = 3.0
    multicast_abs_min: float = 100.0
    bandwidth_saturation_pct: float = 80.0
    packet_flood_pps: float = 500_000.0
    error_threshold: float = 1.0
    drop_threshold: float = 1.0
    asymmetry_ratio: float = 0.8
    traffic_drop_zscore: float = 2.5
    ifutil_warning: float = 80.0
    ifutil_critical: float = 90.0
    moving_avg_window: int = 5


DEFAULT_THRESHOLDS = AnomalyThresholds()

SEVERITY_INFO = "info"
SEVERITY_WARNING = "warning"
SEVERITY_CRITICAL = "critical"

SEVERITY_COLORS = {
    SEVERITY_INFO: "#3498db",
    SEVERITY_WARNING: "#f39c12",
    SEVERITY_CRITICAL: "#e74c3c",
}

NET_DEV_SECTION = "network"
NET_EDEV_SECTION = "network_errors"
NET_SOCK_SECTION = "sockets"
NET_TCP_SECTION = "tcp"
NET_UDP_SECTION = "udp"

EXCLUDED_IFACES_DEFAULT = {"lo"}

NIC_PRIORITY_PREFIXES = [
    "bond", "team", "eth", "ens", "enp", "eno", "em",
    "br", "virbr", "vnet", "docker", "veth", "tap", "wl",
]

MAX_PLOT_POINTS = 2000
PLOTLY_HEIGHT_DEFAULT = 450

HEALTH_WEIGHT_UTILIZATION = 0.35
HEALTH_WEIGHT_ERRORS = 0.25
HEALTH_WEIGHT_DROPS = 0.25
HEALTH_WEIGHT_ASYMMETRY = 0.15

MOVING_AVG_WINDOWS = {"5min": 5, "15min": 15, "1hr": 60}
PERCENTILES = [50, 90, 95, 99]

REPORT_TITLE = "SAR Network Analysis Report"
EXPORT_DPI = 150
