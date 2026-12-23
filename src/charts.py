"""Generación de gráficos en modo oscuro (SOC) para el análisis de Beaconing y DGA."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# Paleta SOC Dark Mode
BG_FIG = "#0d1117"
BG_AX = "#161b22"
GRID_COLOR = "#262c36"
TEXT_MAIN = "#e6edf3"
TEXT_MUTED = "#8b949e"
COLOR_C2 = "#ff4d6d"
COLOR_C2_ALT = "#f97316"
COLOR_NORMAL = "#38bdf8"
COLOR_ALLOW = "#22c55e"
COLOR_THRESH = "#facc15"


def _apply_dark_style(ax: plt.Axes) -> None:
    """Aplica estilo oscuro consistente a un eje de Matplotlib."""
    ax.set_facecolor(BG_AX)
    ax.tick_params(colors=TEXT_MUTED, labelsize=9.5)
    ax.xaxis.label.set_color(TEXT_MAIN)
    ax.yaxis.label.set_color(TEXT_MAIN)
    ax.title.set_color(TEXT_MAIN)
    ax.grid(True, linestyle="--", linewidth=0.6, color=GRID_COLOR, alpha=0.8)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color("#30363d")


def plot_intervals_beacon_vs_normal(
    netflow_df: pd.DataFrame,
    output_path: Path,
) -> Path:
    """Gráfico 1: Comparación de intervalos Δt entre C2 Beaconing y tráfico corporativo normal."""
    fig, (ax_hist, ax_seq) = plt.subplots(1, 2, figsize=(13.5, 5.4), dpi=160)
    fig.patch.set_facecolor(BG_FIG)

    # Extrae un beacon C2 representativo (60s ± 5% jitter) y un beacon 180s ± 12%
    beacon_60 = netflow_df[
        (netflow_df["src_ip"] == "192.0.2.41") & (netflow_df["dst_ip"] == "198.51.100.201")
    ].sort_values("timestamp")
    beacon_180 = netflow_df[
        (netflow_df["src_ip"] == "192.0.2.115") & (netflow_df["dst_ip"] == "198.51.100.233")
    ].sort_values("timestamp")

    # Selecciona el par normal con mayor número de conexiones para comparación justa
    normal_df = netflow_df[netflow_df["attack_type"] == "normal"]
    top_normal_key = (
        normal_df.groupby(["src_ip", "dst_ip", "dst_port"]).size().sort_values(ascending=False).index[0]
    )
    normal_pair = normal_df[
        (normal_df["src_ip"] == top_normal_key[0])
        & (normal_df["dst_ip"] == top_normal_key[1])
        & (normal_df["dst_port"] == top_normal_key[2])
    ].sort_values("timestamp")

    deltas_b60 = np.diff(beacon_60["timestamp"].to_numpy(dtype=float))
    deltas_b180 = np.diff(beacon_180["timestamp"].to_numpy(dtype=float))
    deltas_norm = np.diff(normal_pair["timestamp"].to_numpy(dtype=float))

    cv_b60 = float(np.std(deltas_b60, ddof=1) / np.mean(deltas_b60))
    cv_norm = float(np.std(deltas_norm, ddof=1) / np.mean(deltas_norm))

    # Panel izquierdo: histograma truncado a [0, 350] segundos para comparar forma
    _apply_dark_style(ax_hist)
    norm_clipped = deltas_norm[deltas_norm <= 350.0]
    bins = np.linspace(0, 350, 42)
    ax_hist.hist(
        norm_clipped,
        bins=bins,
        density=True,
        alpha=0.55,
        color=COLOR_NORMAL,
        edgecolor="#0d1117",
        label=f"Tráfico Humano Normal (CV = {cv_norm:.2f})",
    )
    ax_hist.hist(
        deltas_b60,
        bins=bins,
        density=True,
        alpha=0.88,
        color=COLOR_C2,
        edgecolor="#0d1117",
        label=f"C2 Beacon 60s ±5% (CV = {cv_b60:.3f})",
    )
    ax_hist.axvline(
        float(np.median(deltas_b60)),
        color=COLOR_THRESH,
        linestyle="--",
        linewidth=1.4,
        label=f"Mediana Beacon: {np.median(deltas_b60):.1f}s",
    )
    ax_hist.set_title("Distribución de Intervalos Inter-Arribo (Δt)", fontsize=11.5, fontweight="bold", pad=10)
    ax_hist.set_xlabel("Intervalo entre conexiones consecutivas Δt (segundos)", fontsize=10)
    ax_hist.set_ylabel("Densidad de probabilidad", fontsize=10)
    ax_hist.legend(facecolor=BG_FIG, edgecolor="#30363d", labelcolor=TEXT_MAIN, fontsize=8.8, loc="upper right")

    # Panel derecho: secuencia de Δt en las primeras 60 conexiones
    _apply_dark_style(ax_seq)
    n_pts = min(60, len(deltas_b60), len(deltas_b180), len(deltas_norm))
    idx = np.arange(1, n_pts + 1)
    ax_seq.plot(
        idx,
        np.clip(deltas_norm[:n_pts], 0, 900),
        color=COLOR_NORMAL,
        linewidth=1.3,
        alpha=0.75,
        marker="o",
        markersize=2.8,
        label=f"Humano ({top_normal_key[0]} → {top_normal_key[1]})",
    )
    ax_seq.plot(
        idx,
        deltas_b180[:n_pts],
        color=COLOR_C2_ALT,
        linewidth=1.8,
        marker="s",
        markersize=3.0,
        label="C2 Beacon 180s ±12% (192.0.2.115)",
    )
    ax_seq.plot(
        idx,
        deltas_b60[:n_pts],
        color=COLOR_C2,
        linewidth=2.0,
        marker="^",
        markersize=3.2,
        label="C2 Beacon 60s ±5% (192.0.2.41)",
    )
    ax_seq.set_title("Secuencia Temporal de Δt (Primeras 60 Conexiones)", fontsize=11.5, fontweight="bold", pad=10)
    ax_seq.set_xlabel("Número de transición de flujo", fontsize=10)
    ax_seq.set_ylabel("Intervalo Δt en segundos (tope visual 900s)", fontsize=10)
    ax_seq.set_ylim(0, 1140)
    ax_seq.legend(facecolor=BG_FIG, edgecolor="#30363d", labelcolor=TEXT_MAIN, fontsize=8.5, loc="upper right")

    fig.suptitle(
        "C2 Beaconing (MITRE T1071.001) vs. Navegación Humana — Firma de Regularidad Temporal",
        color=TEXT_MAIN,
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.93))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_FIG, dpi=160)
    plt.close(fig)
    return output_path


def plot_beaconing_scores(
    evaluated_df: pd.DataFrame,
    suppressed_df: pd.DataFrame,
    output_path: Path,
) -> Path:
    """Gráfico 2: Mapa CV de intervalos vs CV de payload + Ranking de Beacon Regularity Score."""
    fig, (ax_scatter, ax_bar) = plt.subplots(1, 2, figsize=(13.8, 5.5), dpi=160)
    fig.patch.set_facecolor(BG_FIG)

    # Panel izquierdo: Dispersión (interval_cv vs bytes_cv)
    _apply_dark_style(ax_scatter)
    normal_pairs = evaluated_df[~evaluated_df["is_beacon_alert"]]
    c2_pairs = evaluated_df[evaluated_df["is_beacon_alert"]]

    ax_scatter.scatter(
        normal_pairs["interval_cv"],
        normal_pairs["bytes_cv"],
        c=COLOR_NORMAL,
        s=34,
        alpha=0.65,
        edgecolors="#0d1117",
        linewidths=0.4,
        label=f"Pares Normales ({len(normal_pairs)})",
    )
    if not suppressed_df.empty:
        ax_scatter.scatter(
            suppressed_df["interval_cv"],
            suppressed_df["bytes_cv"],
            c=COLOR_ALLOW,
            marker="^",
            s=95,
            edgecolors="#ffffff",
            linewidths=0.7,
            zorder=4,
            label=f"Allowlist NTP/Monitor ({len(suppressed_df)} suprimidos)",
        )
    if not c2_pairs.empty:
        ax_scatter.scatter(
            c2_pairs["interval_cv"],
            c2_pairs["bytes_cv"],
            c=COLOR_C2,
            marker="*",
            s=230,
            edgecolors="#ffffff",
            linewidths=0.7,
            zorder=5,
            label=f"Alertas C2 T1071.001 ({len(c2_pairs)})",
        )

    # Zona de alta regularidad (esquina inferior izquierda)
    ax_scatter.axvline(0.50, color=COLOR_THRESH, linestyle=":", linewidth=1.2, alpha=0.85, zorder=2)
    ax_scatter.axhline(0.50, color=COLOR_THRESH, linestyle=":", linewidth=1.2, alpha=0.85, zorder=2)
    ax_scatter.annotate(
        "Zona Periódica (CV < 0.5)\nC2 + Allowlist NTP/Monitor",
        xy=(0.06, 0.14),
        xytext=(0.14, 0.72),
        color=COLOR_THRESH,
        fontsize=8.4,
        fontweight="bold",
        arrowprops={"arrowstyle": "->", "color": COLOR_THRESH, "lw": 1.2},
        bbox={"boxstyle": "round,pad=0.35", "facecolor": BG_FIG, "edgecolor": COLOR_THRESH, "alpha": 0.9},
        zorder=6,
    )

    ax_scatter.set_title("Espacio Estadístico: Dispersión Temporal vs. Payload", fontsize=11.5, fontweight="bold", pad=10)
    ax_scatter.set_xlabel("Coeficiente de Variación de Intervalos (interval_cv)", fontsize=10)
    ax_scatter.set_ylabel("Coeficiente de Variación de Bytes Salientes (bytes_cv)", fontsize=10)
    ax_scatter.set_xlim(-0.06, max(2.2, float(evaluated_df["interval_cv"].max()) + 0.18))
    ax_scatter.set_ylim(-0.10, min(3.5, float(evaluated_df["bytes_cv"].max()) + 0.55))
    ax_scatter.legend(facecolor=BG_FIG, edgecolor="#30363d", labelcolor=TEXT_MAIN, fontsize=8.5, loc="upper right")

    # Panel derecho: Top 10 pares evaluados (no allowlisted) por Beacon Score
    _apply_dark_style(ax_bar)
    top_df = evaluated_df.head(10).iloc[::-1].copy()
    labels = [
        f"{row.src_ip} → {row.dst_ip}:{row.dst_port}"
        for row in top_df.itertuples(index=False)
    ]
    colors = [COLOR_C2 if flag else COLOR_NORMAL for flag in top_df["is_beacon_alert"]]
    bars = ax_bar.barh(labels, top_df["beacon_score"], color=colors, edgecolor="#0d1117", height=0.65)
    ax_bar.axvline(70.0, color=COLOR_THRESH, linestyle="--", linewidth=1.6, label="Umbral Alerta (Score ≥ 70)")

    for bar, row in zip(bars, top_df.itertuples(index=False)):
        val = float(row.beacon_score)
        tag = f" {val:.1f} [{row.severity}]" if row.is_beacon_alert else f" {val:.1f}"
        ax_bar.text(
            val + 1.2,
            bar.get_y() + bar.get_height() / 2,
            tag,
            va="center",
            ha="left",
            color=COLOR_C2 if row.is_beacon_alert else TEXT_MUTED,
            fontsize=8.5,
            fontweight="bold" if row.is_beacon_alert else "normal",
        )

    ax_bar.set_title("Top 10 Pares Evaluados por Beacon Regularity Score", fontsize=11.5, fontweight="bold", pad=10)
    ax_bar.set_xlabel("Beacon Regularity Score (0 - 100)", fontsize=10)
    ax_bar.set_xlim(0, 118)
    ax_bar.legend(facecolor=BG_FIG, edgecolor="#30363d", labelcolor=TEXT_MAIN, fontsize=8.8, loc="lower right")

    fig.suptitle(
        "Detección de Beaconing y Control de Falsos Positivos con Allowlist Corporativa",
        color=TEXT_MAIN,
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.93))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_FIG, dpi=160)
    plt.close(fig)
    return output_path


def plot_dga_entropy_vs_legit(
    scored_dns_df: pd.DataFrame,
    dns_df: pd.DataFrame,
    output_path: Path,
) -> Path:
    """Gráfico 3: Entropía de Shannon vs proporción de vocales + tasa NXDOMAIN por host."""
    fig, (ax_lex, ax_hosts) = plt.subplots(1, 2, figsize=(13.8, 5.5), dpi=160)
    fig.patch.set_facecolor(BG_FIG)

    # Panel izquierdo: dispersión léxica de dominios únicos (usando ground truth para transparencia)
    _apply_dark_style(ax_lex)
    gt_domain_map = (
        dns_df.assign(domain_clean=dns_df["domain"].astype(str).str.strip().str.lower())
        .groupby("domain_clean")["attack_type"]
        .first()
        .to_dict()
        if "attack_type" in dns_df.columns
        else {}
    )
    unique_doms = scored_dns_df.drop_duplicates(subset=["domain"]).copy()
    unique_doms["gt_type"] = unique_doms["domain"].map(lambda d: gt_domain_map.get(d, "normal"))

    dga_detected = unique_doms[(unique_doms["gt_type"] == "dga") & (unique_doms["is_dga_alert"])]
    dga_missed = unique_doms[(unique_doms["gt_type"] == "dga") & (~unique_doms["is_dga_alert"])]
    legit_doms = unique_doms[unique_doms["gt_type"] != "dga"]

    ax_lex.scatter(
        dga_detected["shannon_entropy"],
        dga_detected["vowel_ratio"],
        c=COLOR_C2,
        s=26,
        alpha=0.58,
        edgecolors="none",
        zorder=3,
        label=f"DGA Detectados T1568.002 ({len(dga_detected)} únicos)",
    )
    if not dga_missed.empty:
        ax_lex.scatter(
            dga_missed["shannon_entropy"],
            dga_missed["vowel_ratio"],
            c=COLOR_C2_ALT,
            marker="x",
            s=36,
            alpha=0.80,
            linewidths=1.1,
            zorder=4,
            label=f"DGA Bajo Umbral / FN ({len(dga_missed)} únicos)",
        )
    ax_lex.scatter(
        legit_doms["shannon_entropy"],
        legit_doms["vowel_ratio"],
        c=COLOR_NORMAL,
        s=95,
        marker="D",
        edgecolors="#ffffff",
        linewidths=0.8,
        zorder=5,
        label=f"Dominios Legítimos .example ({len(legit_doms)} únicos)",
    )

    ax_lex.axvline(3.20, color=COLOR_THRESH, linestyle="--", linewidth=1.2, alpha=0.85, zorder=2)
    ax_lex.axhline(0.20, color=COLOR_THRESH, linestyle="--", linewidth=1.2, alpha=0.85, zorder=2)
    ax_lex.annotate(
        "Región DGA:\nAlta Entropía + Pocas Vocales",
        xy=(3.72, 0.14),
        xytext=(3.42, 0.41),
        color=COLOR_THRESH,
        fontsize=8.4,
        fontweight="bold",
        arrowprops={"arrowstyle": "->", "color": COLOR_THRESH, "lw": 1.2},
        bbox={"boxstyle": "round,pad=0.32", "facecolor": BG_FIG, "edgecolor": COLOR_THRESH, "alpha": 0.9},
        zorder=6,
    )

    ax_lex.set_title("Separación Léxica: Entropía de Shannon vs. Vocales", fontsize=11.5, fontweight="bold", pad=10)
    ax_lex.set_xlabel("Entropía de Shannon de la etiqueta principal (bits)", fontsize=10)
    ax_lex.set_ylabel("Proporción de vocales sobre letras", fontsize=10)
    ax_lex.set_xlim(2.05, 4.35)
    ax_lex.set_ylim(-0.04, 0.72)
    ax_lex.legend(facecolor=BG_FIG, edgecolor="#30363d", labelcolor=TEXT_MAIN, fontsize=8.3, loc="upper left")

    # Panel derecho: Top 8 hosts por tasa NXDOMAIN (%)
    _apply_dark_style(ax_hosts)
    host_summary = (
        dns_df.assign(is_nx=dns_df["response_code"].astype(str).str.upper() == "NXDOMAIN")
        .groupby("src_ip", as_index=False)
        .agg(total_queries=("domain", "count"), nx_queries=("is_nx", "sum"))
    )
    host_summary["nx_pct"] = 100.0 * host_summary["nx_queries"] / host_summary["total_queries"].clip(lower=1)

    dga_per_host = (
        scored_dns_df[scored_dns_df["is_dga_alert"]]
        .groupby("src_ip", as_index=False)
        .agg(dga_domains=("domain", "nunique"))
    )
    host_summary = host_summary.merge(dga_per_host, on="src_ip", how="left").fillna({"dga_domains": 0})
    host_summary["dga_domains"] = host_summary["dga_domains"].astype(int)

    top_hosts = host_summary.sort_values("nx_pct", ascending=False).head(8).iloc[::-1]
    colors_h = [COLOR_C2 if d > 0 else COLOR_NORMAL for d in top_hosts["dga_domains"]]
    bars_h = ax_hosts.barh(top_hosts["src_ip"], top_hosts["nx_pct"], color=colors_h, edgecolor="#0d1117", height=0.62, zorder=3)
    ax_hosts.axvline(25.0, color=COLOR_THRESH, linestyle="--", linewidth=1.4, zorder=2, label="Referencia Anomalía NXDOMAIN (25%)")

    for bar, row in zip(bars_h, top_hosts.itertuples(index=False)):
        pct = float(row.nx_pct)
        note = f" {pct:.1f}% ({row.dga_domains} DGA)" if row.dga_domains > 0 else f" {pct:.1f}% (0 DGA)"
        ax_hosts.text(
            pct + 1.2,
            bar.get_y() + bar.get_height() / 2,
            note,
            va="center",
            ha="left",
            color=COLOR_C2 if row.dga_domains > 0 else TEXT_MUTED,
            fontsize=8.5,
            fontweight="bold" if row.dga_domains > 0 else "normal",
            zorder=5,
        )

    ax_hosts.set_title("Top 8 Hosts por Tasa NXDOMAIN y Dominios DGA", fontsize=11.5, fontweight="bold", pad=10)
    ax_hosts.set_xlabel("Tasa de respuestas DNS NXDOMAIN (%)", fontsize=10)
    ax_hosts.set_xlim(0, 112)
    ax_hosts.legend(facecolor=BG_FIG, edgecolor="#30363d", labelcolor=TEXT_MAIN, fontsize=8.5, loc="lower right")

    fig.suptitle(
        "Caza de Dominios Algorítmicos DGA (MITRE T1568.002) — Entropía Léxica y Anomalías NXDOMAIN",
        color=TEXT_MAIN,
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.93))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_FIG, dpi=160)
    plt.close(fig)
    return output_path


def generate_all_charts(
    netflow_df: pd.DataFrame,
    evaluated_beacons_df: pd.DataFrame,
    suppressed_beacons_df: pd.DataFrame,
    dns_df: pd.DataFrame,
    scored_dns_df: pd.DataFrame,
    img_dir: Path,
) -> list[Path]:
    """Genera los 3 gráficos PNG en modo oscuro dentro de `docs/img/`."""
    paths = [
        plot_intervals_beacon_vs_normal(netflow_df, img_dir / "01_intervalos_beacon_vs_normal.png"),
        plot_beaconing_scores(
            evaluated_beacons_df, suppressed_beacons_df, img_dir / "02_score_beaconing_pares.png"
        ),
        plot_dga_entropy_vs_legit(
            scored_dns_df, dns_df, img_dir / "03_entropia_dga_vs_legitimo.png"
        ),
    ]
    return paths
