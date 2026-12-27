"""
Anomaly detection engine for SAR network data.

Detects: multicast storms, bandwidth saturation, packet floods,
error spikes, packet drops, traffic asymmetry events, sudden traffic
drops, and interface saturation.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

from ovnql.sar.sar_config import (
    DEFAULT_THRESHOLDS,
    AnomalyThresholds,
    SEVERITY_CRITICAL,
    SEVERITY_INFO,
    SEVERITY_WARNING,
)
from ovnql.sar.network_analyzer import compute_utilization, link_capacity_kbps
from ovnql.sar.parser import ParsedSAR


# ---------------------------------------------------------------------------
# Anomaly record
# ---------------------------------------------------------------------------
@dataclass
class Anomaly:
    anomaly_type: str
    severity: str
    nic: str
    start_time: Any
    end_time: Any
    peak_value: float
    metric: str
    description: str
    duration_minutes: float = 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "Type": self.anomaly_type,
            "Severity": self.severity,
            "NIC": self.nic,
            "Start": self.start_time,
            "End": self.end_time,
            "Peak": round(self.peak_value, 2),
            "Metric": self.metric,
            "Duration (min)": round(self.duration_minutes, 1),
            "Description": self.description,
        }


# ---------------------------------------------------------------------------
# Main detection orchestrator
# ---------------------------------------------------------------------------
def detect_anomalies(
    parsed: ParsedSAR,
    speed_label: str = "1 Gbps",
    custom_mbps: float = 0.0,
    thresholds: AnomalyThresholds = DEFAULT_THRESHOLDS,
    nics: Optional[List[str]] = None,
) -> List[Anomaly]:
    """
    Run all anomaly detectors on the parsed SAR data.
    Returns a flat list of Anomaly objects, sorted by severity then time.
    """
    capacity = link_capacity_kbps(speed_label, custom_mbps)
    target_nics = nics if nics else parsed.nic_list()
    all_anomalies: List[Anomaly] = []

    for nic in target_nics:
        net_df = parsed.network_for_nic(nic)
        if net_df.empty:
            continue

        all_anomalies.extend(_detect_multicast_storm(net_df, nic, thresholds))
        all_anomalies.extend(_detect_bandwidth_saturation(net_df, nic, capacity, thresholds))
        all_anomalies.extend(_detect_packet_flood(net_df, nic, thresholds))
        all_anomalies.extend(_detect_traffic_asymmetry(net_df, nic, thresholds))
        all_anomalies.extend(_detect_sudden_drop(net_df, nic, thresholds))
        all_anomalies.extend(_detect_ifutil_saturation(net_df, nic, thresholds))

        err_df = parsed.network_errors_for_nic(nic)
        if not err_df.empty:
            all_anomalies.extend(_detect_error_spike(err_df, nic, thresholds))
            all_anomalies.extend(_detect_packet_drops(err_df, nic, thresholds))

    sev_order = {SEVERITY_CRITICAL: 0, SEVERITY_WARNING: 1, SEVERITY_INFO: 2}
    all_anomalies.sort(key=lambda a: (sev_order.get(a.severity, 9), a.start_time))
    return all_anomalies


def anomalies_to_dataframe(anomalies: List[Anomaly]) -> pd.DataFrame:
    if not anomalies:
        return pd.DataFrame(columns=[
            "Type", "Severity", "NIC", "Start", "End",
            "Peak", "Metric", "Duration (min)", "Description",
        ])
    return pd.DataFrame([a.as_dict() for a in anomalies])


def anomaly_summary(anomalies: List[Anomaly]) -> Dict[str, Any]:
    """Return counts by severity and by type."""
    by_severity: Dict[str, int] = {}
    by_type: Dict[str, int] = {}
    by_nic: Dict[str, int] = {}
    for a in anomalies:
        by_severity[a.severity] = by_severity.get(a.severity, 0) + 1
        by_type[a.anomaly_type] = by_type.get(a.anomaly_type, 0) + 1
        by_nic[a.nic] = by_nic.get(a.nic, 0) + 1
    return {
        "total": len(anomalies),
        "by_severity": by_severity,
        "by_type": by_type,
        "by_nic": by_nic,
    }


# ---------------------------------------------------------------------------
# Individual detectors
# ---------------------------------------------------------------------------

def _group_consecutive(mask: pd.Series, timestamps: pd.Series) -> List[dict]:
    """Group consecutive True values in a boolean mask into windows (vectorized)."""
    if mask.empty or not mask.any():
        return []

    arr = mask.values.astype(np.int8)
    ts = timestamps.values

    # Pad with 0 at both ends to detect edges cleanly
    padded = np.empty(len(arr) + 2, dtype=np.int8)
    padded[0] = 0
    padded[-1] = 0
    padded[1:-1] = arr

    diff = np.diff(padded)
    starts = np.where(diff == 1)[0]   # indices where window begins
    ends = np.where(diff == -1)[0] - 1  # indices where window ends

    return [{"start": ts[s], "end": ts[e]} for s, e in zip(starts, ends)]


def _window_duration_min(start, end) -> float:
    try:
        delta = pd.Timestamp(end) - pd.Timestamp(start)
        return max(delta.total_seconds() / 60.0, 0.0)
    except Exception:
        return 0.0


# -- Multicast storm --
def _detect_multicast_storm(
    df: pd.DataFrame, nic: str, th: AnomalyThresholds,
) -> List[Anomaly]:
    col = "rxmcst/s"
    if col not in df.columns:
        return []
    s = df[col].values
    # Fast path: skip NICs with no significant multicast traffic
    if np.nanmax(s) < th.multicast_abs_min:
        return []
    s_filled = np.nan_to_num(s, nan=0.0)
    ma = pd.Series(s_filled).rolling(window=th.moving_avg_window, min_periods=1).mean().values
    spike = pd.Series(
        (s_filled > ma * th.multicast_spike_multiplier) & (s_filled > th.multicast_abs_min),
        index=df.index,
    )
    windows = _group_consecutive(spike, df["timestamp"])
    if not windows:
        return []
    results = []
    ts_arr = df["timestamp"].values
    for w in windows:
        wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
        peak = float(np.max(s_filled[wmask])) if wmask.any() else 0.0
        severity = SEVERITY_CRITICAL if peak > th.multicast_abs_min * 10 else SEVERITY_WARNING
        results.append(Anomaly(
            anomaly_type="Multicast Storm",
            severity=severity,
            nic=nic,
            start_time=w["start"],
            end_time=w["end"],
            peak_value=peak,
            metric=col,
            description=f"Multicast rate peaked at {peak:.0f} pkt/s (>{th.multicast_spike_multiplier}x moving avg)",
            duration_minutes=_window_duration_min(w["start"], w["end"]),
        ))
    return results


# -- Bandwidth saturation --
def _detect_bandwidth_saturation(
    df: pd.DataFrame, nic: str, capacity: float, th: AnomalyThresholds,
) -> List[Anomaly]:
    results = []
    ts_arr = df["timestamp"].values
    for col, direction in [("rxkB/s", "Rx"), ("txkB/s", "Tx")]:
        if col not in df.columns:
            continue
        vals = df[col].values
        pct = (vals / capacity) * 100
        mask_arr = pct >= th.bandwidth_saturation_pct
        if not mask_arr.any():
            continue
        mask = pd.Series(mask_arr, index=df.index)
        for w in _group_consecutive(mask, df["timestamp"]):
            wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
            peak = float(np.max(vals[wmask])) if wmask.any() else 0.0
            peak_pct = (peak / capacity) * 100
            severity = SEVERITY_CRITICAL if peak_pct >= 95 else SEVERITY_WARNING
            results.append(Anomaly(
                anomaly_type="Bandwidth Saturation",
                severity=severity,
                nic=nic,
                start_time=w["start"],
                end_time=w["end"],
                peak_value=peak_pct,
                metric=f"{col} ({direction})",
                description=f"{direction} utilization peaked at {peak_pct:.1f}% of link capacity",
                duration_minutes=_window_duration_min(w["start"], w["end"]),
            ))
    return results


# -- Packet flood --
def _detect_packet_flood(
    df: pd.DataFrame, nic: str, th: AnomalyThresholds,
) -> List[Anomaly]:
    results = []
    ts_arr = df["timestamp"].values
    for col, direction in [("rxpck/s", "Rx"), ("txpck/s", "Tx")]:
        if col not in df.columns:
            continue
        vals = df[col].values
        mask_arr = vals >= th.packet_flood_pps
        if not mask_arr.any():
            continue
        mask = pd.Series(mask_arr, index=df.index)
        for w in _group_consecutive(mask, df["timestamp"]):
            wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
            peak = float(np.max(vals[wmask])) if wmask.any() else 0.0
            severity = SEVERITY_CRITICAL if peak >= th.packet_flood_pps * 2 else SEVERITY_WARNING
            results.append(Anomaly(
                anomaly_type="Packet Flood",
                severity=severity,
                nic=nic,
                start_time=w["start"],
                end_time=w["end"],
                peak_value=peak,
                metric=f"{col} ({direction})",
                description=f"{direction} packet rate peaked at {peak:,.0f} pkt/s",
                duration_minutes=_window_duration_min(w["start"], w["end"]),
            ))
    return results


# -- Error spike --
def _detect_error_spike(
    df: pd.DataFrame, nic: str, th: AnomalyThresholds,
) -> List[Anomaly]:
    results = []
    ts_arr = df["timestamp"].values
    for col, direction in [("rxerr/s", "Rx"), ("txerr/s", "Tx")]:
        if col not in df.columns:
            continue
        vals = df[col].values
        mask_arr = vals >= th.error_threshold
        if not mask_arr.any():
            continue
        mask = pd.Series(mask_arr, index=df.index)
        for w in _group_consecutive(mask, df["timestamp"]):
            wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
            peak = float(np.max(vals[wmask])) if wmask.any() else 0.0
            severity = SEVERITY_CRITICAL if peak >= th.error_threshold * 10 else SEVERITY_WARNING
            results.append(Anomaly(
                anomaly_type="Error Spike",
                severity=severity,
                nic=nic,
                start_time=w["start"],
                end_time=w["end"],
                peak_value=peak,
                metric=f"{col} ({direction})",
                description=f"{direction} errors peaked at {peak:.1f}/s",
                duration_minutes=_window_duration_min(w["start"], w["end"]),
            ))
    return results


# -- Packet drops --
def _detect_packet_drops(
    df: pd.DataFrame, nic: str, th: AnomalyThresholds,
) -> List[Anomaly]:
    results = []
    ts_arr = df["timestamp"].values
    for col, direction in [("rxdrop/s", "Rx"), ("txdrop/s", "Tx")]:
        if col not in df.columns:
            continue
        vals = df[col].values
        mask_arr = vals >= th.drop_threshold
        if not mask_arr.any():
            continue
        mask = pd.Series(mask_arr, index=df.index)
        for w in _group_consecutive(mask, df["timestamp"]):
            wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
            peak = float(np.max(vals[wmask])) if wmask.any() else 0.0
            severity = SEVERITY_CRITICAL if peak >= th.drop_threshold * 10 else SEVERITY_WARNING
            results.append(Anomaly(
                anomaly_type="Packet Drops",
                severity=severity,
                nic=nic,
                start_time=w["start"],
                end_time=w["end"],
                peak_value=peak,
                metric=f"{col} ({direction})",
                description=f"{direction} drops peaked at {peak:.1f}/s",
                duration_minutes=_window_duration_min(w["start"], w["end"]),
            ))
    return results


# -- Traffic asymmetry --
def _detect_traffic_asymmetry(
    df: pd.DataFrame, nic: str, th: AnomalyThresholds,
) -> List[Anomaly]:
    if "rxkB/s" not in df.columns or "txkB/s" not in df.columns:
        return []
    rx = df["rxkB/s"].values
    tx = df["txkB/s"].values
    total = rx + tx
    diff = np.abs(rx - tx)
    with np.errstate(divide="ignore", invalid="ignore"):
        ratio = np.where(total > 0, diff / total, 0.0)
    mask_arr = (ratio >= th.asymmetry_ratio) & (total > 1.0)
    if not mask_arr.any():
        return []
    mask = pd.Series(mask_arr, index=df.index)
    windows = _group_consecutive(mask, df["timestamp"])
    if not windows:
        return []
    # Limit to significant windows only (merge short blips, cap output)
    ts_arr = df["timestamp"].values
    results = []
    for w in windows:
        wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
        peak = float(np.max(ratio[wmask])) if wmask.any() else 0.0
        results.append(Anomaly(
            anomaly_type="Traffic Asymmetry",
            severity=SEVERITY_INFO,
            nic=nic,
            start_time=w["start"],
            end_time=w["end"],
            peak_value=peak,
            metric="asymmetry_ratio",
            description=f"Traffic asymmetry ratio peaked at {peak:.2f} (threshold {th.asymmetry_ratio})",
            duration_minutes=_window_duration_min(w["start"], w["end"]),
        ))
    return results


# -- Sudden traffic drop --
def _detect_sudden_drop(
    df: pd.DataFrame, nic: str, th: AnomalyThresholds,
) -> List[Anomaly]:
    results = []
    ts_arr = df["timestamp"].values
    for col, label in [("rxkB/s", "Rx throughput"), ("txkB/s", "Tx throughput")]:
        if col not in df.columns:
            continue
        vals = df[col].values
        std = np.nanstd(vals)
        if std == 0:
            continue
        z = (vals - np.nanmean(vals)) / std
        mask_arr = z <= -th.traffic_drop_zscore
        if not mask_arr.any():
            continue
        mask = pd.Series(mask_arr, index=df.index)
        for w in _group_consecutive(mask, df["timestamp"]):
            wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
            trough = float(np.min(vals[wmask])) if wmask.any() else 0.0
            results.append(Anomaly(
                anomaly_type="Sudden Traffic Drop",
                severity=SEVERITY_WARNING,
                nic=nic,
                start_time=w["start"],
                end_time=w["end"],
                peak_value=trough,
                metric=col,
                description=f"{label} dropped to {trough:.1f} kB/s (z-score below -{th.traffic_drop_zscore})",
                duration_minutes=_window_duration_min(w["start"], w["end"]),
            ))
    return results


# -- Interface saturation (%ifutil) --
def _detect_ifutil_saturation(
    df: pd.DataFrame, nic: str, th: AnomalyThresholds,
) -> List[Anomaly]:
    col = "%ifutil"
    if col not in df.columns:
        return []
    vals = df[col].values
    ts_arr = df["timestamp"].values
    results = []
    for level, threshold, severity in [
        ("Critical", th.ifutil_critical, SEVERITY_CRITICAL),
        ("Warning", th.ifutil_warning, SEVERITY_WARNING),
    ]:
        mask_arr = vals >= threshold
        if not mask_arr.any():
            continue
        mask = pd.Series(mask_arr, index=df.index)
        for w in _group_consecutive(mask, df["timestamp"]):
            wmask = (ts_arr >= w["start"]) & (ts_arr <= w["end"])
            peak = float(np.max(vals[wmask])) if wmask.any() else 0.0
            results.append(Anomaly(
                anomaly_type="Interface Saturation",
                severity=severity,
                nic=nic,
                start_time=w["start"],
                end_time=w["end"],
                peak_value=peak,
                metric=col,
                description=f"Interface utilization peaked at {peak:.1f}% ({level} threshold {threshold}%)",
                duration_minutes=_window_duration_min(w["start"], w["end"]),
            ))
    return results
