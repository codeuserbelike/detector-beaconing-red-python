"""Suite de pruebas unitarias e integración para el detector de Beaconing y DGA."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from main import evaluate_detections
from src.beaconing_detector import (
    DEFAULT_ALLOWLIST_DOMAINS,
    DEFAULT_ALLOWLIST_IPS,
    detect_beaconing,
)
from src.dga_detector import detect_dga, score_domain
from src.generate_traffic import SEED, generate_synthetic_telemetry
from src.html_report import generate_html_report


def test_periodic_beacon_with_jitter_detected() -> None:
    """Un beacon periódico con 10% de jitter y payload constante debe superar score >= 70."""
    rng = np.random.default_rng(101)
    n_conn = 60
    intervals = 120.0 * rng.uniform(0.90, 1.10, size=n_conn - 1)
    timestamps = np.concatenate(([1_700_000_000.0], 1_700_000_000.0 + np.cumsum(intervals)))
    bytes_out = np.clip(rng.normal(220.0, 14.0, size=n_conn), 100, 400).astype(int)

    df = pd.DataFrame(
        {
            "timestamp": timestamps,
            "src_ip": "192.0.2.41",
            "dst_ip": "198.51.100.201",
            "dst_port": 443,
            "protocol": "TCP",
            "dst_domain": "relay.example",
            "bytes_out": bytes_out,
        }
    )

    _, alerts_df, _ = detect_beaconing(df)
    assert len(alerts_df) == 1
    row = alerts_df.iloc[0]
    assert row["beacon_score"] >= 70.0
    assert row["interval_cv"] < 0.12
    assert row["mitre_technique"] == "T1071.001"
    assert row["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}


def test_random_human_poisson_traffic_not_flagged() -> None:
    """El tráfico humano irregular (Poisson/exponencial) debe puntuar bajo y no generar alertas."""
    rng = np.random.default_rng(202)
    n_conn = 80
    deltas = rng.exponential(scale=400.0, size=n_conn - 1)
    timestamps = np.concatenate(([1_700_000_000.0], 1_700_000_000.0 + np.cumsum(deltas)))
    bytes_out = np.clip(rng.lognormal(mean=7.5, sigma=1.2, size=n_conn), 120, 90000).astype(int)

    df = pd.DataFrame(
        {
            "timestamp": timestamps,
            "src_ip": "192.0.2.20",
            "dst_ip": "198.51.100.10",
            "dst_port": 443,
            "protocol": "TCP",
            "dst_domain": "portal.bancocaribe.example",
            "bytes_out": bytes_out,
        }
    )

    evaluated_df, alerts_df, _ = detect_beaconing(df)
    assert len(alerts_df) == 0
    assert len(evaluated_df) == 1
    assert evaluated_df.iloc[0]["beacon_score"] < 45.0


def test_allowlisted_internal_monitor_zero_false_positives() -> None:
    """Monitoreo/NTP periódico hacia servidores en allowlist debe suprimirse con 0 falsos positivos."""
    timestamps = 1_700_000_000.0 + np.arange(0, 100) * 60.0
    df = pd.DataFrame(
        {
            "timestamp": np.concatenate([timestamps, timestamps]),
            "src_ip": ["192.0.2.15"] * 100 + ["192.0.2.18"] * 100,
            "dst_ip": ["192.0.2.250"] * 100 + ["192.0.2.251"] * 100,
            "dst_port": [443] * 100 + [123] * 100,
            "protocol": ["TCP"] * 100 + ["UDP"] * 100,
            "dst_domain": ["monitor.interno.example"] * 100 + ["ntp.interno.example"] * 100,
            "bytes_out": [160] * 100 + [76] * 100,
        }
    )

    _, alerts_df, suppressed_df = detect_beaconing(
        df,
        allowlist_ips=DEFAULT_ALLOWLIST_IPS,
        allowlist_domains=DEFAULT_ALLOWLIST_DOMAINS,
    )
    assert len(alerts_df) == 0
    assert len(suppressed_df) == 2
    assert set(suppressed_df["severity"]) == {"ALLOWLISTED"}


def test_dga_scoring_separates_random_from_legit_domains() -> None:
    """Dominios DGA aleatorios deben puntuar alto y dominios legítimos en inglés/español bajo."""
    dga_domains = [
        "xq7kmp9vz2rb.example",
        "j4w8tc1qfn0h.example",
        "k9v2mz8qx4lpw.example",
        "zxqplmvrkbtfw.example",
    ]
    legit_domains = [
        "portal.bancocaribe.example",
        "cdn-static.example",
        "updates.cloud.example",
        "correo.bancocaribe.example",
        "nomina.bancocaribe.example",
    ]

    for dom in dga_domains:
        res = score_domain(dom)
        assert res["dga_score"] >= 65.0, f"DGA esperado alto: {dom} -> {res}"
        assert res["is_dga_alert"] is True
        assert res["mitre_technique"] == "T1568.002"

    for dom in legit_domains:
        res = score_domain(dom)
        assert res["dga_score"] < 30.0, f"Legítimo esperado bajo: {dom} -> {res}"
        assert res["is_dga_alert"] is False


def test_end_to_end_synthetic_precision_and_recall() -> None:
    """El pipeline sobre datos sintéticos debe lograr Precision >= 0.90 y Recall >= 0.90."""
    netflow_df, dns_df, _ = generate_synthetic_telemetry(seed=SEED, output_dir=None)
    _, beacon_alerts_df, suppressed_df = detect_beaconing(netflow_df)
    _, dga_alerts_df, dga_hosts_df = detect_dga(
        dns_df, allowlist_domains=DEFAULT_ALLOWLIST_DOMAINS
    )

    evaluation = evaluate_detections(
        netflow_df=netflow_df,
        beacon_alerts_df=beacon_alerts_df,
        dns_df=dns_df,
        dga_alerts_df=dga_alerts_df,
        dga_hosts_df=dga_hosts_df,
    )

    assert len(suppressed_df) >= 2
    assert evaluation["beaconing_pairs"]["precision"] >= 0.90
    assert evaluation["beaconing_pairs"]["recall"] >= 0.90
    assert evaluation["beaconing_pairs"]["fpr"] <= 0.05

    assert evaluation["dga_queries"]["precision"] >= 0.90
    assert evaluation["dga_queries"]["recall"] >= 0.90
    assert evaluation["dga_hosts"]["precision"] >= 0.90
    assert evaluation["dga_hosts"]["recall"] >= 0.90


def test_html_report_xss_escaping(tmp_path: Path) -> None:
    """El reporte HTML debe escapar cargas XSS en IPs, dominios y metadatos."""
    xss_script = '<script>alert("xss")</script>'
    xss_img = '<img src=x onerror=alert(1)>'

    summary = {
        "organization": f"Banco {xss_script}",
        "telemetry": {"total_netflow_records": 100, "total_dns_records": 50},
        "evaluation": {
            "beaconing_pairs": {"precision": 1.0, "recall": 1.0, "fpr": 0.0},
            "dga_queries": {"precision": 1.0, "recall": 1.0, "fpr": 0.0},
        },
    }
    beacon_alerts = pd.DataFrame(
        [
            {
                "src_ip": f"192.0.2.41{xss_img}",
                "dst_ip": "198.51.100.201",
                "dst_port": 443,
                "connections": 120,
                "mean_interval_s": 60.0,
                "interval_cv": 0.03,
                "iqr_interval_s": 3.0,
                "bytes_cv": 0.05,
                "beacon_score": 92.5,
                "severity": "CRITICAL",
                "mitre_technique": "T1071.001",
            }
        ]
    )
    dga_alerts = pd.DataFrame(
        [
            {
                "src_ip": "192.0.2.88",
                "domain": f"{xss_script}.example",
                "shannon_entropy": 3.8,
                "vowel_ratio": 0.0,
                "digit_ratio": 0.25,
                "max_consonant_streak": 5,
                "dga_score": 88.0,
                "severity": "CRITICAL",
            }
        ]
    )

    out_file = generate_html_report(
        summary=summary,
        beacon_alerts_df=beacon_alerts,
        suppressed_df=pd.DataFrame(),
        dga_hosts_df=pd.DataFrame(),
        dga_alerts_df=dga_alerts,
        output_path=tmp_path / "xss_test.html",
    )

    html_content = out_file.read_text(encoding="utf-8")
    assert xss_script not in html_content
    assert xss_img not in html_content
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_content
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_content
