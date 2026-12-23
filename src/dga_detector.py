"""Detector estadístico de dominios generados algorítmicamente - DGA (MITRE ATT&CK T1568.002).

Combina señales léxicas de dominio (Entropía de Shannon, proporción de vocales,
proporción de dígitos, racha máxima de consonantes y longitud de etiqueta) junto con
la tasa de respuestas NXDOMAIN a nivel de host para calcular el DGA Suspicion Score (0-100).
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable
from typing import Any

import numpy as np
import pandas as pd

MITRE_DGA_TECHNIQUE = "T1568.002"
MITRE_DGA_NAME = "Dynamic Resolution: Domain Generation Algorithms"

_VOWELS = frozenset("aeiou")
_CONSONANTS = frozenset("bcdfghjklmnpqrstvwxyz")


def shannon_entropy(text: str) -> float:
    """Calcula la entropía de Shannon (en bits/carácter) de una cadena."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((freq / length) * math.log2(freq / length) for freq in counts.values())


def extract_analysis_label(domain: str) -> str:
    """Extrae la etiqueta principal (sin TLD) más informativa para análisis léxico."""
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        return ""
    parts = [part for part in cleaned.split(".") if part]
    if len(parts) <= 1:
        return parts[0] if parts else ""
    candidates = parts[:-1]
    return max(candidates, key=lambda label: (shannon_entropy(label), len(label)))


def _max_consonant_streak(label: str) -> int:
    """Retorna la longitud de la racha consecutiva más larga de consonantes."""
    best = 0
    current = 0
    for ch in label:
        if ch in _CONSONANTS:
            current += 1
            if current > best:
                best = current
        else:
            current = 0
    return best


def extract_lexical_features(domain: str) -> dict[str, Any]:
    """Extrae métricas estadísticas léxicas de un nombre de dominio."""
    label = extract_analysis_label(domain)
    alnum = "".join(ch for ch in label if ch.isalnum())
    alpha = "".join(ch for ch in alnum if ch.isalpha())
    digits = sum(1 for ch in alnum if ch.isdigit())
    vowels = sum(1 for ch in alpha if ch in _VOWELS)

    entropy = shannon_entropy(alnum)
    vowel_ratio = (vowels / len(alpha)) if alpha else 0.0
    digit_ratio = (digits / len(alnum)) if alnum else 0.0
    consonant_streak = _max_consonant_streak(label)

    return {
        "domain": domain.strip().lower(),
        "label": label,
        "label_length": len(alnum),
        "shannon_entropy": round(entropy, 4),
        "vowel_ratio": round(vowel_ratio, 4),
        "digit_ratio": round(digit_ratio, 4),
        "max_consonant_streak": int(consonant_streak),
    }


def _classify_dga_severity(score: float, is_flagged: bool) -> str:
    """Asigna severidad SOC según el DGA Suspicion Score."""
    if not is_flagged:
        return "LOW"
    if score >= 80.0:
        return "CRITICAL"
    if score >= 70.0:
        return "HIGH"
    return "MEDIUM"


def score_domain(
    domain: str,
    host_nxdomain_ratio: float | None = None,
    score_threshold: float = 60.0,
) -> dict[str, Any]:
    """Calcula el DGA Suspicion Score (0-100) para un dominio.

    Args:
        domain: Nombre de dominio consultado (e.g. `xq7kmp9vz2rb.example`).
        host_nxdomain_ratio: Tasa opcional de respuestas NXDOMAIN del host origen (0.0 a 1.0).
        score_threshold: Umbral mínimo para clasificar como sospechoso de DGA.

    Returns:
        Diccionario con características léxicas, score y mapeo MITRE ATT&CK `T1568.002`.
    """
    features = extract_lexical_features(domain)

    # Puntaje léxico ponderado (0-100):
    entropy_pts = 30.0 * float(np.clip((features["shannon_entropy"] - 2.90) / 1.00, 0.0, 1.0))
    vowel_pts = 25.0 * float(np.clip((0.30 - features["vowel_ratio"]) / 0.25, 0.0, 1.0))
    consonant_pts = 20.0 * float(
        np.clip((features["max_consonant_streak"] - 2.0) / 4.0, 0.0, 1.0)
    )
    digit_pts = 15.0 * float(np.clip(features["digit_ratio"] / 0.20, 0.0, 1.0))
    length_pts = 10.0 * float(np.clip((features["label_length"] - 10.0) / 8.0, 0.0, 1.0))

    lexical_score = entropy_pts + vowel_pts + consonant_pts + digit_pts + length_pts

    if host_nxdomain_ratio is None:
        final_score = lexical_score
        nx_val = 0.0
    else:
        nx_val = float(np.clip(host_nxdomain_ratio, 0.0, 1.0))
        final_score = min(100.0, 0.85 * lexical_score + 20.0 * nx_val)

    final_score = round(final_score, 2)
    is_flagged = bool(final_score >= score_threshold)
    severity = _classify_dga_severity(final_score, is_flagged)

    return {
        **features,
        "lexical_score": round(lexical_score, 2),
        "host_nxdomain_ratio": round(nx_val, 4),
        "dga_score": final_score,
        "severity": severity,
        "is_dga_alert": is_flagged,
        "mitre_technique": MITRE_DGA_TECHNIQUE if is_flagged else "",
        "mitre_tactic": "Command and Control" if is_flagged else "",
    }


def detect_dga(
    dns_df: pd.DataFrame,
    score_threshold: float = 60.0,
    min_host_dga_domains: int = 5,
    allowlist_domains: Iterable[str] | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Analiza telemetría DNS para detectar dominios DGA y hosts infectados (T1568.002).

    No utiliza etiquetas de ground truth durante el análisis.

    Args:
        dns_df: DataFrame con columnas `src_ip`, `domain`, `response_code`.
        score_threshold: Umbral del DGA Suspicion Score (por defecto 60.0).
        min_host_dga_domains: Mínimo de dominios DGA distintos para marcar un host comprometido.
        allowlist_domains: Dominios internos permitidos que no deben evaluarse como DGA.

    Returns:
        Tupla `(scored_queries_df, dga_alerts_df, infected_hosts_df)`.
    """
    allowed = frozenset(d.lower() for d in (allowlist_domains or ()))

    # 1. Estadísticas NXDOMAIN por host origen
    host_stats = (
        dns_df.assign(is_nx=dns_df["response_code"].astype(str).str.upper() == "NXDOMAIN")
        .groupby("src_ip", as_index=False)
        .agg(
            total_queries=("domain", "count"),
            nxdomain_queries=("is_nx", "sum"),
        )
    )
    host_stats["nxdomain_ratio"] = host_stats["nxdomain_queries"] / host_stats["total_queries"].clip(
        lower=1
    )
    nx_lookup = dict(zip(host_stats["src_ip"], host_stats["nxdomain_ratio"]))

    # 2. Evalúa dominios únicos por host para evitar recalcular dominios repetidos
    pair_counts = (
        dns_df.assign(
            domain_clean=dns_df["domain"].astype(str).str.strip().str.lower(),
            is_nx=dns_df["response_code"].astype(str).str.upper() == "NXDOMAIN",
        )
        .groupby(["src_ip", "domain_clean"], as_index=False)
        .agg(query_count=("domain", "count"), nxdomain_count=("is_nx", "sum"))
    )

    # Cache léxico por dominio para velocidad
    lexical_cache: dict[str, dict[str, Any]] = {}
    scored_rows: list[dict[str, Any]] = []

    for row in pair_counts.itertuples(index=False):
        src_ip = str(row.src_ip)
        domain_clean = str(row.domain_clean)
        host_nx = float(nx_lookup.get(src_ip, 0.0))

        if domain_clean in allowed:
            base = extract_lexical_features(domain_clean)
            scored_rows.append(
                {
                    "src_ip": src_ip,
                    **base,
                    "query_count": int(row.query_count),
                    "nxdomain_count": int(row.nxdomain_count),
                    "lexical_score": 0.0,
                    "host_nxdomain_ratio": round(host_nx, 4),
                    "dga_score": 0.0,
                    "severity": "ALLOWLISTED",
                    "is_dga_alert": False,
                    "mitre_technique": "",
                    "mitre_tactic": "",
                }
            )
            continue

        if domain_clean not in lexical_cache:
            lexical_cache[domain_clean] = score_domain(domain_clean, host_nxdomain_ratio=None)

        cached = lexical_cache[domain_clean]
        final_score = round(min(100.0, 0.85 * cached["lexical_score"] + 20.0 * host_nx), 2)
        is_flagged = bool(final_score >= score_threshold)
        severity = _classify_dga_severity(final_score, is_flagged)

        scored_rows.append(
            {
                "src_ip": src_ip,
                "domain": cached["domain"],
                "label": cached["label"],
                "label_length": cached["label_length"],
                "shannon_entropy": cached["shannon_entropy"],
                "vowel_ratio": cached["vowel_ratio"],
                "digit_ratio": cached["digit_ratio"],
                "max_consonant_streak": cached["max_consonant_streak"],
                "query_count": int(row.query_count),
                "nxdomain_count": int(row.nxdomain_count),
                "lexical_score": cached["lexical_score"],
                "host_nxdomain_ratio": round(host_nx, 4),
                "dga_score": final_score,
                "severity": severity,
                "is_dga_alert": is_flagged,
                "mitre_technique": MITRE_DGA_TECHNIQUE if is_flagged else "",
                "mitre_tactic": "Command and Control" if is_flagged else "",
            }
        )

    scored_df = pd.DataFrame(scored_rows)
    if not scored_df.empty:
        scored_df = scored_df.sort_values("dga_score", ascending=False).reset_index(drop=True)

    alerts_df = (
        scored_df[scored_df["is_dga_alert"]].copy().reset_index(drop=True)
        if not scored_df.empty
        else pd.DataFrame(columns=scored_df.columns)
    )

    # 3. Agregación a nivel de host comprometido por DGA
    if alerts_df.empty:
        infected_hosts_df = pd.DataFrame(
            columns=[
                "src_ip",
                "total_queries",
                "nxdomain_queries",
                "nxdomain_ratio",
                "suspicious_domains",
                "suspicious_queries",
                "mean_dga_score",
                "max_dga_score",
                "severity",
                "mitre_technique",
            ]
        )
    else:
        host_dga = (
            alerts_df.groupby("src_ip", as_index=False)
            .agg(
                suspicious_domains=("domain", "nunique"),
                suspicious_queries=("query_count", "sum"),
                mean_dga_score=("dga_score", "mean"),
                max_dga_score=("dga_score", "max"),
            )
            .merge(host_stats, on="src_ip", how="left")
        )
        host_dga = host_dga[host_dga["suspicious_domains"] >= min_host_dga_domains].copy()
        host_dga["nxdomain_ratio"] = host_dga["nxdomain_ratio"].round(4)
        host_dga["mean_dga_score"] = host_dga["mean_dga_score"].round(2)
        host_dga["max_dga_score"] = host_dga["max_dga_score"].round(2)
        host_dga["severity"] = host_dga["mean_dga_score"].apply(
            lambda s: _classify_dga_severity(float(s), True)
        )
        host_dga["mitre_technique"] = MITRE_DGA_TECHNIQUE
        infected_hosts_df = (
            host_dga[
                [
                    "src_ip",
                    "total_queries",
                    "nxdomain_queries",
                    "nxdomain_ratio",
                    "suspicious_domains",
                    "suspicious_queries",
                    "mean_dga_score",
                    "max_dga_score",
                    "severity",
                    "mitre_technique",
                ]
            ]
            .sort_values("suspicious_domains", ascending=False)
            .reset_index(drop=True)
        )

    return scored_df, alerts_df, infected_hosts_df
