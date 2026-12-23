"""Detector estadístico de C2 Beaconing sobre telemetría NetFlow (MITRE ATT&CK T1071.001).

Analiza regularidad temporal (Coeficiente de Variación e IQR relativo de intervalos Δt)
y consistencia del tamaño de payload saliente (`bytes_cv`), incorporando soporte de
allowlist corporativa para evitar fatiga de alertas por tráfico periódico legítimo (NTP/monitoreo).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import numpy as np
import pandas as pd

MITRE_BEACON_TECHNIQUE = "T1071.001"
MITRE_BEACON_NAME = "Application Layer Protocol: Web Protocols"

DEFAULT_ALLOWLIST_IPS: frozenset[str] = frozenset({"192.0.2.250", "192.0.2.251"})
DEFAULT_ALLOWLIST_DOMAINS: frozenset[str] = frozenset(
    {"monitor.interno.example", "ntp.interno.example"}
)


def _classify_beacon_severity(score: float, is_flagged: bool) -> str:
    """Asigna severidad SOC según el Beacon Regularity Score."""
    if not is_flagged:
        return "LOW"
    if score >= 85.0:
        return "CRITICAL"
    if score >= 75.0:
        return "HIGH"
    return "MEDIUM"


def compute_pair_beacon_metrics(
    timestamps: Iterable[float],
    bytes_out: Iterable[float],
    score_threshold: float = 70.0,
    min_connections: int = 15,
) -> dict[str, Any]:
    """Calcula métricas estadísticas de periodicidad y el Beacon Regularity Score (0-100).

    Args:
        timestamps: Secuencia de timestamps (en segundos) de conexiones del par.
        bytes_out: Secuencia de bytes salientes por flujo.
        score_threshold: Umbral mínimo del score (0-100) para emitir alerta.
        min_connections: Número mínimo de conexiones para considerar persistencia C2.

    Returns:
        Diccionario con estadísticos de Δt, payload, `beacon_score`, `severity` e `is_beacon_alert`.
    """
    ts_arr = np.sort(np.asarray(list(timestamps), dtype=float))
    bytes_arr = np.asarray(list(bytes_out), dtype=float)
    connections = int(ts_arr.size)

    if connections < 2:
        return {
            "connections": connections,
            "mean_interval_s": 0.0,
            "median_interval_s": 0.0,
            "std_interval_s": 0.0,
            "interval_cv": 1.0,
            "iqr_interval_s": 0.0,
            "iqr_ratio": 1.0,
            "mean_bytes_out": float(bytes_arr.mean()) if bytes_arr.size else 0.0,
            "bytes_cv": 1.0,
            "span_hours": 0.0,
            "beacon_score": 0.0,
            "severity": "LOW",
            "is_beacon_alert": False,
        }

    deltas = np.diff(ts_arr)
    positive_deltas = deltas[deltas > 0]
    if positive_deltas.size == 0:
        positive_deltas = deltas

    mean_interval = float(np.mean(positive_deltas))
    median_interval = float(np.median(positive_deltas))
    std_interval = float(np.std(positive_deltas, ddof=1)) if positive_deltas.size > 1 else 0.0
    interval_cv = std_interval / mean_interval if mean_interval > 0 else 1.0

    q25, q75 = np.percentile(positive_deltas, [25, 75])
    iqr_interval = float(q75 - q25)
    iqr_ratio = iqr_interval / median_interval if median_interval > 0 else 1.0

    mean_bytes = float(np.mean(bytes_arr)) if bytes_arr.size else 0.0
    std_bytes = float(np.std(bytes_arr, ddof=1)) if bytes_arr.size > 1 else 0.0
    bytes_cv = std_bytes / mean_bytes if mean_bytes > 0 else 1.0

    span_hours = float(ts_arr[-1] - ts_arr[0]) / 3600.0

    # Componentes ponderados del Beacon Regularity Score (máximo = 100 pts):
    # 1. Baja dispersión relativa en intervalos (CV <= 0.50 -> hasta 35 pts)
    timing_cv_pts = 35.0 * float(np.clip(1.0 - (interval_cv / 0.50), 0.0, 1.0))
    # 2. Baja dispersión robusta por rango intercuartílico (IQR/mediana <= 0.60 -> hasta 30 pts)
    iqr_pts = 30.0 * float(np.clip(1.0 - (iqr_ratio / 0.60), 0.0, 1.0))
    # 3. Consistencia en el tamaño de payload saliente (bytes_cv <= 0.50 -> hasta 25 pts)
    payload_pts = 25.0 * float(np.clip(1.0 - (bytes_cv / 0.50), 0.0, 1.0))
    # 4. Volumen sostenido de conexiones (hasta 10 pts)
    persistence_pts = 10.0 * min(connections / 50.0, 1.0)

    beacon_score = round(timing_cv_pts + iqr_pts + payload_pts + persistence_pts, 2)
    is_flagged = bool(beacon_score >= score_threshold and connections >= min_connections)
    severity = _classify_beacon_severity(beacon_score, is_flagged)

    return {
        "connections": connections,
        "mean_interval_s": round(mean_interval, 2),
        "median_interval_s": round(median_interval, 2),
        "std_interval_s": round(std_interval, 2),
        "interval_cv": round(interval_cv, 4),
        "iqr_interval_s": round(iqr_interval, 2),
        "iqr_ratio": round(iqr_ratio, 4),
        "mean_bytes_out": round(mean_bytes, 1),
        "bytes_cv": round(bytes_cv, 4),
        "span_hours": round(span_hours, 2),
        "beacon_score": beacon_score,
        "severity": severity,
        "is_beacon_alert": is_flagged,
    }


def detect_beaconing(
    netflow_df: pd.DataFrame,
    score_threshold: float = 70.0,
    min_connections: int = 15,
    allowlist_ips: Iterable[str] | None = None,
    allowlist_domains: Iterable[str] | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Evalúa pares `(src_ip, dst_ip, dst_port)` para identificar C2 Beaconing.

    No utiliza etiquetas de ground truth durante el proceso de detección.

    Args:
        netflow_df: DataFrame con columnas `timestamp`, `src_ip`, `dst_ip`, `dst_port`, `bytes_out`
            (y opcionalmente `dst_domain`, `protocol`).
        score_threshold: Umbral del Beacon Regularity Score (por defecto 70.0).
        min_connections: Conexiones mínimas requeridas por par (por defecto 15).
        allowlist_ips: IPs internas legítimas excluidas de alertas.
        allowlist_domains: Dominios internos legítimos excluidos de alertas.

    Returns:
        Tupla `(evaluated_pairs_df, alerts_df, suppressed_df)`.
    """
    allowed_ips = DEFAULT_ALLOWLIST_IPS if allowlist_ips is None else frozenset(allowlist_ips)
    allowed_domains = (
        DEFAULT_ALLOWLIST_DOMAINS if allowlist_domains is None else frozenset(allowlist_domains)
    )

    evaluated_rows: list[dict[str, Any]] = []
    suppressed_rows: list[dict[str, Any]] = []

    has_domain = "dst_domain" in netflow_df.columns
    has_protocol = "protocol" in netflow_df.columns

    for (src_ip, dst_ip, dst_port), group in netflow_df.groupby(
        ["src_ip", "dst_ip", "dst_port"], sort=False
    ):
        domain = str(group["dst_domain"].iloc[0]) if has_domain else ""
        protocol = str(group["protocol"].iloc[0]) if has_protocol else "TCP"

        metrics = compute_pair_beacon_metrics(
            timestamps=group["timestamp"].to_numpy(dtype=float),
            bytes_out=group["bytes_out"].to_numpy(dtype=float),
            score_threshold=score_threshold,
            min_connections=min_connections,
        )

        is_allowlisted = (str(dst_ip) in allowed_ips) or (domain.lower() in allowed_domains)
        row: dict[str, Any] = {
            "src_ip": str(src_ip),
            "dst_ip": str(dst_ip),
            "dst_port": int(dst_port),
            "protocol": protocol,
            "dst_domain": domain,
            **metrics,
            "allowlisted": is_allowlisted,
            "mitre_technique": "",
            "mitre_tactic": "",
        }

        if is_allowlisted:
            row["is_beacon_alert"] = False
            row["severity"] = "ALLOWLISTED"
            suppressed_rows.append(row)
        else:
            if row["is_beacon_alert"]:
                row["mitre_technique"] = MITRE_BEACON_TECHNIQUE
                row["mitre_tactic"] = "Command and Control"
            evaluated_rows.append(row)

    columns = [
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "dst_domain",
        "connections",
        "mean_interval_s",
        "median_interval_s",
        "std_interval_s",
        "interval_cv",
        "iqr_interval_s",
        "iqr_ratio",
        "mean_bytes_out",
        "bytes_cv",
        "span_hours",
        "beacon_score",
        "severity",
        "is_beacon_alert",
        "allowlisted",
        "mitre_technique",
        "mitre_tactic",
    ]

    evaluated_df = pd.DataFrame(evaluated_rows, columns=columns)
    if not evaluated_df.empty:
        evaluated_df = evaluated_df.sort_values("beacon_score", ascending=False).reset_index(drop=True)

    alerts_df = (
        evaluated_df[evaluated_df["is_beacon_alert"]].copy().reset_index(drop=True)
        if not evaluated_df.empty
        else pd.DataFrame(columns=columns)
    )

    suppressed_df = pd.DataFrame(suppressed_rows, columns=columns)
    if not suppressed_df.empty:
        suppressed_df = suppressed_df.sort_values("beacon_score", ascending=False).reset_index(drop=True)

    return evaluated_df, alerts_df, suppressed_df
