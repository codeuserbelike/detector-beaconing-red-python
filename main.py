"""Pipeline principal de Network Threat Hunting: C2 Beaconing (T1071.001) y DGA (T1568.002).

Ejecuta secuencialmente:
    generate -> detect_beaconing -> detect_dga -> evaluate -> charts -> html_report
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from src.beaconing_detector import (
    DEFAULT_ALLOWLIST_DOMAINS,
    DEFAULT_ALLOWLIST_IPS,
    detect_beaconing,
)
from src.charts import generate_all_charts
from src.dga_detector import detect_dga
from src.generate_traffic import SEED, generate_synthetic_telemetry
from src.html_report import generate_html_report

PROJECT_ROOT = Path(__file__).resolve().parent


def _compute_classification_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    """Calcula Precision, Recall, F1-Score y False Positive Rate."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def evaluate_detections(
    netflow_df: pd.DataFrame,
    beacon_alerts_df: pd.DataFrame,
    dns_df: pd.DataFrame,
    dga_alerts_df: pd.DataFrame,
    dga_hosts_df: pd.DataFrame,
) -> dict[str, Any]:
    """Evalúa detecciones de Beaconing y DGA contra las etiquetas sintéticas de ground truth."""
    # 1. Evaluación C2 Beaconing a nivel de par (src_ip, dst_ip, dst_port)
    gt_pairs = (
        netflow_df.groupby(["src_ip", "dst_ip", "dst_port"], as_index=False)
        .agg(is_malicious=("is_malicious", "max"))
    )
    gt_positive_pairs = {
        (str(r.src_ip), str(r.dst_ip), int(r.dst_port))
        for r in gt_pairs[gt_pairs["is_malicious"] == 1].itertuples(index=False)
    }
    all_pairs = {
        (str(r.src_ip), str(r.dst_ip), int(r.dst_port))
        for r in gt_pairs.itertuples(index=False)
    }
    pred_beacon_pairs = {
        (str(r.src_ip), str(r.dst_ip), int(r.dst_port))
        for r in beacon_alerts_df.itertuples(index=False)
    }

    b_tp = len(pred_beacon_pairs & gt_positive_pairs)
    b_fp = len(pred_beacon_pairs - gt_positive_pairs)
    b_fn = len(gt_positive_pairs - pred_beacon_pairs)
    b_tn = len((all_pairs - gt_positive_pairs) - pred_beacon_pairs)

    # 2. Evaluación DGA a nivel de consulta DNS
    flagged_domain_pairs = {
        (str(r.src_ip), str(r.domain).lower())
        for r in dga_alerts_df.itertuples(index=False)
    }
    dns_keys = list(
        zip(
            dns_df["src_ip"].astype(str),
            dns_df["domain"].astype(str).str.strip().str.lower(),
        )
    )
    pred_dga_flags = [key in flagged_domain_pairs for key in dns_keys]
    gt_dga_flags = (dns_df["is_malicious"].to_numpy(dtype=int) == 1).tolist()

    d_tp = sum(1 for p, g in zip(pred_dga_flags, gt_dga_flags) if p and g)
    d_fp = sum(1 for p, g in zip(pred_dga_flags, gt_dga_flags) if p and not g)
    d_fn = sum(1 for p, g in zip(pred_dga_flags, gt_dga_flags) if (not p) and g)
    d_tn = sum(1 for p, g in zip(pred_dga_flags, gt_dga_flags) if (not p) and (not g))

    # 3. Evaluación DGA a nivel de host comprometido
    all_dns_hosts = set(dns_df["src_ip"].astype(str).unique())
    gt_dga_hosts = set(dns_df[dns_df["is_malicious"] == 1]["src_ip"].astype(str).unique())
    pred_dga_hosts = set(dga_hosts_df["src_ip"].astype(str).unique())

    h_tp = len(pred_dga_hosts & gt_dga_hosts)
    h_fp = len(pred_dga_hosts - gt_dga_hosts)
    h_fn = len(gt_dga_hosts - pred_dga_hosts)
    h_tn = len((all_dns_hosts - gt_dga_hosts) - pred_dga_hosts)

    return {
        "beaconing_pairs": _compute_classification_metrics(b_tp, b_fp, b_fn, b_tn),
        "dga_queries": _compute_classification_metrics(d_tp, d_fp, d_fn, d_tn),
        "dga_hosts": _compute_classification_metrics(h_tp, h_fp, h_fn, h_tn),
    }


def run_pipeline(
    project_root: Path = PROJECT_ROOT,
    seed: int = SEED,
) -> dict[str, Any]:
    """Ejecuta el pipeline completo de extremo a extremo y guarda todos los artefactos."""
    raw_dir = project_root / "data" / "raw"
    reports_dir = project_root / "reports"
    img_dir = project_root / "docs" / "img"
    output_dir = project_root / "output"

    # 1. Generar telemetría sintética
    netflow_df, dns_df, metadata = generate_synthetic_telemetry(seed=seed, output_dir=raw_dir)

    # 2. Detectar C2 Beaconing (MITRE T1071.001)
    evaluated_beacons_df, beacon_alerts_df, suppressed_beacons_df = detect_beaconing(
        netflow_df,
        score_threshold=70.0,
        min_connections=15,
        allowlist_ips=DEFAULT_ALLOWLIST_IPS,
        allowlist_domains=DEFAULT_ALLOWLIST_DOMAINS,
    )

    # 3. Detectar dominios DGA y hosts infectados (MITRE T1568.002)
    scored_dns_df, dga_alerts_df, dga_hosts_df = detect_dga(
        dns_df,
        score_threshold=60.0,
        min_host_dga_domains=5,
        allowlist_domains=DEFAULT_ALLOWLIST_DOMAINS,
    )

    # 4. Evaluar contra ground truth sintético
    evaluation = evaluate_detections(
        netflow_df=netflow_df,
        beacon_alerts_df=beacon_alerts_df,
        dns_df=dns_df,
        dga_alerts_df=dga_alerts_df,
        dga_hosts_df=dga_hosts_df,
    )

    summary: dict[str, Any] = {
        "organization": metadata["organization"],
        "seed": seed,
        "telemetry": {
            "total_netflow_records": metadata["total_netflow_records"],
            "normal_flows": metadata["normal_flows"],
            "benign_periodic_flows": metadata["benign_periodic_flows"],
            "c2_beacon_flows": metadata["c2_beacon_flows"],
            "total_dns_records": metadata["total_dns_records"],
            "evaluated_netflow_pairs": int(len(evaluated_beacons_df)),
            "allowlisted_periodic_pairs": int(len(suppressed_beacons_df)),
        },
        "detections": {
            "c2_beacons_flagged": int(len(beacon_alerts_df)),
            "c2_beacon_alerts": beacon_alerts_df[
                [
                    "src_ip",
                    "dst_ip",
                    "dst_port",
                    "connections",
                    "mean_interval_s",
                    "interval_cv",
                    "iqr_interval_s",
                    "bytes_cv",
                    "beacon_score",
                    "severity",
                    "mitre_technique",
                ]
            ].to_dict(orient="records"),
            "dga_hosts_flagged": int(len(dga_hosts_df)),
            "dga_unique_domains_flagged": int(dga_alerts_df["domain"].nunique())
            if not dga_alerts_df.empty
            else 0,
            "dga_infected_hosts": dga_hosts_df.to_dict(orient="records"),
        },
        "evaluation": evaluation,
    }

    reports_dir.mkdir(parents=True, exist_ok=True)
    summary_path = reports_dir / "resumen_beaconing.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # 5. Generar gráficos dark-mode en docs/img/
    chart_paths = generate_all_charts(
        netflow_df=netflow_df,
        evaluated_beacons_df=evaluated_beacons_df,
        suppressed_beacons_df=suppressed_beacons_df,
        dns_df=dns_df,
        scored_dns_df=scored_dns_df,
        img_dir=img_dir,
    )

    # 6. Generar reporte SOC HTML con escape anti-XSS
    html_path = generate_html_report(
        summary=summary,
        beacon_alerts_df=beacon_alerts_df,
        suppressed_df=suppressed_beacons_df,
        dga_hosts_df=dga_hosts_df,
        dga_alerts_df=dga_alerts_df,
        output_path=output_dir / "reporte_threat_hunting.html",
    )

    summary["artifacts"] = {
        "summary_json": str(summary_path),
        "charts": [str(p) for p in chart_paths],
        "html_report": str(html_path),
    }
    return summary


def main() -> None:
    """Punto de entrada CLI."""
    result = run_pipeline()
    tel = result["telemetry"]
    det = result["detections"]
    b_ev = result["evaluation"]["beaconing_pairs"]
    d_ev = result["evaluation"]["dga_queries"]

    print("=== Network Threat Hunting — Banco Caribe Digital (Sintético RFC 5737) ===")
    print(f"Flujos NetFlow: {tel['total_netflow_records']:,} | Consultas DNS: {tel['total_dns_records']:,}")
    print(
        f"Pares evaluados: {tel['evaluated_netflow_pairs']} | "
        f"Allowlist suprimidos (NTP/Monitor): {tel['allowlisted_periodic_pairs']}"
    )
    print(
        f"C2 Beaconing (T1071.001): {det['c2_beacons_flagged']} alertas | "
        f"Precision={b_ev['precision']:.2%}, Recall={b_ev['recall']:.2%}, "
        f"F1={b_ev['f1_score']:.2%}, FPR={b_ev['fpr']:.2%}"
    )
    print(
        f"DGA Domains  (T1568.002): {det['dga_hosts_flagged']} hosts ({det['dga_unique_domains_flagged']} dominios) | "
        f"Precision={d_ev['precision']:.2%}, Recall={d_ev['recall']:.2%}, "
        f"F1={d_ev['f1_score']:.2%}, FPR={d_ev['fpr']:.2%}"
    )
    print(f"Resumen JSON : {result['artifacts']['summary_json']}")
    print(f"Reporte HTML : {result['artifacts']['html_report']}")


if __name__ == "__main__":
    main()
