"""
Network-specific analysis engine.

Computes utilization, throughput summaries, packet-size estimates,
traffic asymmetry ratios, and per-NIC statistical profiles.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from ovnql.sar.sar_config import (
    HEALTH_WEIGHT_ASYMMETRY,
    HEALTH_WEIGHT_DROPS,
    HEALTH_WEIGHT_ERRORS,
    HEALTH_WEIGHT_UTILIZATION,
    LINK_SPEEDS,
    PERCENTILES,
)
from ovnql.sar.parser import ParsedSAR


# ---------------------------------------------------------------------------
# Utilization helpers
# ---------------------------------------------------------------------------
def link_capacity_kbps(speed_label: str, custom_mbps: float = 0.0) -> float:
    """Return link capacity in kB/s for a given speed label."""
    if speed_label == "Custom":
        return custom_mbps * 1000.0 / 8.0  # Mbps -> kB/s
    return LINK_SPEEDS.get(speed_label, 125_000.0)


def compute_utilization(
    df: pd.DataFrame,
    capacity_kbps: float,
    rx_col: str = "rxkB/s",
    tx_col: str = "txkB/s",
) -> pd.DataFrame:
    """
    Add utilization columns to a NIC DataFrame.

    For full-duplex links each direction has independent capacity, so we
    compute both combined and per-direction utilization.
    """
    out = df.copy()
    if rx_col not in out.columns or tx_col not in out.columns:
        return out

    out["total_kBps"] = out[rx_col] + out[tx_col]
    out["util_combined_pct"] = (out["total_kBps"] / (capacity_kbps * 2)) * 100
    out["util_rx_pct"] = (out[rx_col] / capacity_kbps) * 100
    out["util_tx_pct"] = (out[tx_col] / capacity_kbps) * 100
    out["headroom_rx_kBps"] = capacity_kbps - out[rx_col]
    out["headroom_tx_kBps"] = capacity_kbps - out[tx_col]
    return out


# ---------------------------------------------------------------------------
# Packet-size estimation
# ---------------------------------------------------------------------------
def compute_packet_sizes(
    df: pd.DataFrame,
    rx_kb: str = "rxkB/s",
    tx_kb: str = "txkB/s",
    rx_pck: str = "rxpck/s",
    tx_pck: str = "txpck/s",
) -> pd.DataFrame:
    """Add average packet size columns (bytes) for Rx and Tx."""
    out = df.copy()
    if rx_kb in out.columns and rx_pck in out.columns:
        with np.errstate(divide="ignore", invalid="ignore"):
            out["avg_rx_pkt_bytes"] = np.where(
                out[rx_pck] > 0,
                (out[rx_kb] * 1024) / out[rx_pck],
                0.0,
            )
    if tx_kb in out.columns and tx_pck in out.columns:
        with np.errstate(divide="ignore", invalid="ignore"):
            out["avg_tx_pkt_bytes"] = np.where(
                out[tx_pck] > 0,
                (out[tx_kb] * 1024) / out[tx_pck],
                0.0,
            )
    return out


# ---------------------------------------------------------------------------
# Traffic asymmetry
# ---------------------------------------------------------------------------
def compute_asymmetry(
    df: pd.DataFrame,
    rx_col: str = "rxkB/s",
    tx_col: str = "txkB/s",
) -> pd.DataFrame:
    """Add asymmetry ratio column: 0 = symmetric, 1 = fully one-directional."""
    out = df.copy()
    if rx_col in out.columns and tx_col in out.columns:
        total = out[rx_col] + out[tx_col]
        diff = (out[rx_col] - out[tx_col]).abs()
        with np.errstate(divide="ignore", invalid="ignore"):
            out["asymmetry_ratio"] = np.where(total > 0, diff / total, 0.0)
    return out


# ---------------------------------------------------------------------------
# Per-NIC statistical profile
# ---------------------------------------------------------------------------
@dataclass
class NICStats:
    nic: str
    metric: str
    min: float = 0.0
    max: float = 0.0
    mean: float = 0.0
    std: float = 0.0
    p50: float = 0.0
    p90: float = 0.0
    p95: float = 0.0
    p99: float = 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "NIC": self.nic,
            "Metric": self.metric,
            "Min": round(self.min, 2),
            "Max": round(self.max, 2),
            "Mean": round(self.mean, 2),
            "Std": round(self.std, 2),
            "P50": round(self.p50, 2),
            "P90": round(self.p90, 2),
            "P95": round(self.p95, 2),
            "P99": round(self.p99, 2),
        }


def nic_stats(df: pd.DataFrame, nic: str, metric: str) -> NICStats:
    """Compute descriptive statistics for a single NIC+metric."""
    if metric not in df.columns:
        return NICStats(nic=nic, metric=metric)
    s = df[metric].dropna()
    if s.empty:
        return NICStats(nic=nic, metric=metric)
    return NICStats(
        nic=nic,
        metric=metric,
        min=float(s.min()),
        max=float(s.max()),
        mean=float(s.mean()),
        std=float(s.std()),
        p50=float(np.percentile(s, 50)),
        p90=float(np.percentile(s, 90)),
        p95=float(np.percentile(s, 95)),
        p99=float(np.percentile(s, 99)),
    )


def nic_profile(parsed: ParsedSAR, nic: str) -> List[NICStats]:
    """Return full statistical profile for all numeric metrics on a NIC."""
    df = parsed.network_for_nic(nic)
    if df.empty:
        return []
    numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    return [nic_stats(df, nic, col) for col in numeric_cols]


def nic_profile_table(parsed: ParsedSAR, nic: str) -> pd.DataFrame:
    """Return a DataFrame table of the full NIC profile."""
    stats = nic_profile(parsed, nic)
    if not stats:
        return pd.DataFrame()
    return pd.DataFrame([s.as_dict() for s in stats])


# ---------------------------------------------------------------------------
# Summary across all NICs
# ---------------------------------------------------------------------------
def all_nics_summary(
    parsed: ParsedSAR,
    metric: str = "rxkB/s",
) -> pd.DataFrame:
    """
    Return a summary table with one row per NIC for the given metric.
    """
    rows = []
    for nic in parsed.nic_list():
        s = nic_stats(parsed.network_for_nic(nic), nic, metric)
        rows.append(s.as_dict())
    return pd.DataFrame(rows) if rows else pd.DataFrame()


# ---------------------------------------------------------------------------
# Time-at-risk calculation
# ---------------------------------------------------------------------------
def time_at_risk(
    df: pd.DataFrame,
    threshold_pct: float,
    util_col: str = "util_combined_pct",
) -> Dict[str, Any]:
    """
    Compute the fraction of time a NIC spent above *threshold_pct* utilization.
    """
    if util_col not in df.columns or df.empty:
        return {"above_pct": 0.0, "total_points": 0, "above_points": 0}
    total = len(df)
    above = int((df[util_col] >= threshold_pct).sum())
    return {
        "above_pct": (above / total * 100) if total else 0.0,
        "total_points": total,
        "above_points": above,
    }


# ---------------------------------------------------------------------------
# Health score  (0–100, higher is healthier)
# ---------------------------------------------------------------------------
def health_score(
    parsed: ParsedSAR,
    nic: str,
    capacity_kbps: float,
) -> float:
    """
    Quick NIC health score combining utilization, errors, drops, and asymmetry.
    """
    net_df = parsed.network_for_nic(nic)
    if net_df.empty:
        return 100.0

    # Utilization component
    util_df = compute_utilization(net_df, capacity_kbps)
    avg_util = util_df["util_combined_pct"].mean() if "util_combined_pct" in util_df.columns else 0.0
    util_score = max(0.0, 100.0 - avg_util)

    # Error component
    err_score = 100.0
    err_df = parsed.network_errors_for_nic(nic)
    if not err_df.empty:
        for col in ("rxerr/s", "txerr/s"):
            if col in err_df.columns:
                err_rate = err_df[col].mean()
                err_score -= min(50.0, err_rate * 10)
    err_score = max(0.0, err_score)

    # Drop component
    drop_score = 100.0
    if not err_df.empty:
        for col in ("rxdrop/s", "txdrop/s"):
            if col in err_df.columns:
                drop_rate = err_df[col].mean()
                drop_score -= min(50.0, drop_rate * 10)
    drop_score = max(0.0, drop_score)

    # Asymmetry component
    asym_df = compute_asymmetry(net_df)
    avg_asym = asym_df["asymmetry_ratio"].mean() if "asymmetry_ratio" in asym_df.columns else 0.0
    asym_score = max(0.0, 100.0 - avg_asym * 100)

    return (
        util_score * HEALTH_WEIGHT_UTILIZATION
        + err_score * HEALTH_WEIGHT_ERRORS
        + drop_score * HEALTH_WEIGHT_DROPS
        + asym_score * HEALTH_WEIGHT_ASYMMETRY
    )


def health_label(score: float) -> Tuple[str, str]:
    """Return (label, css_class) for a health score."""
    if score >= 80:
        return "Good", "health-good"
    elif score >= 50:
        return "Moderate", "health-moderate"
    else:
        return "Poor", "health-poor"
