"""Generador de reporte SOC en HTML (modo oscuro) con escape estricto anti-XSS."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd


def _esc(value: Any) -> str:
    """Escapa cualquier valor dinámico para prevenir inyección HTML/XSS."""
    return html.escape(str(value), quote=True)


def _severity_badge(severity: str) -> str:
    """Devuelve una etiqueta HTML segura con color acorde a la severidad."""
    sev_clean = str(severity).upper().strip()
    css_map = {
        "CRITICAL": "sev-critical",
        "HIGH": "sev-high",
        "MEDIUM": "sev-medium",
        "ALLOWLISTED": "sev-allow",
        "LOW": "sev-low",
    }
    css_class = css_map.get(sev_clean, "sev-low")
    return f'<span class="badge {css_class}">{_esc(severity)}</span>'


def _build_beacon_rows(beacon_alerts_df: pd.DataFrame) -> str:
    if beacon_alerts_df.empty:
        return '<tr><td colspan="9" class="muted">No se detectaron alertas de C2 Beaconing.</td></tr>'
    rows: list[str] = []
    for row in beacon_alerts_df.itertuples(index=False):
        rows.append(
            "<tr>"
            f"<td><code>{_esc(row.src_ip)}</code></td>"
            f"<td><code>{_esc(row.dst_ip)}:{_esc(row.dst_port)}</code></td>"
            f"<td>{_esc(row.connections)}</td>"
            f"<td>{_esc(row.mean_interval_s)} s</td>"
            f"<td>{_esc(row.interval_cv)}</td>"
            f"<td>{_esc(row.iqr_interval_s)} s</td>"
            f"<td>{_esc(row.bytes_cv)}</td>"
            f"<td><strong>{_esc(row.beacon_score)}</strong></td>"
            f"<td>{_severity_badge(str(row.severity))} "
            f'<span class="mitre">{_esc(row.mitre_technique)}</span></td>'
            "</tr>"
        )
    return "\n".join(rows)


def _build_dga_host_rows(dga_hosts_df: pd.DataFrame) -> str:
    if dga_hosts_df.empty:
        return '<tr><td colspan="7" class="muted">No se detectaron hosts infectados por DGA.</td></tr>'
    rows: list[str] = []
    for row in dga_hosts_df.itertuples(index=False):
        nx_pct = round(float(row.nxdomain_ratio) * 100.0, 1)
        rows.append(
            "<tr>"
            f"<td><code>{_esc(row.src_ip)}</code></td>"
            f"<td>{_esc(row.total_queries)}</td>"
            f"<td>{_esc(row.nxdomain_queries)} ({_esc(nx_pct)}%)</td>"
            f"<td><strong>{_esc(row.suspicious_domains)}</strong></td>"
            f"<td>{_esc(row.mean_dga_score)}</td>"
            f"<td>{_esc(row.max_dga_score)}</td>"
            f"<td>{_severity_badge(str(row.severity))} "
            f'<span class="mitre">{_esc(row.mitre_technique)}</span></td>'
            "</tr>"
        )
    return "\n".join(rows)


def _build_dga_domain_sample_rows(dga_alerts_df: pd.DataFrame, limit: int = 12) -> str:
    if dga_alerts_df.empty:
        return '<tr><td colspan="8" class="muted">Sin dominios DGA sospechosos.</td></tr>'
    rows: list[str] = []
    for row in dga_alerts_df.head(limit).itertuples(index=False):
        rows.append(
            "<tr>"
            f"<td><code>{_esc(row.src_ip)}</code></td>"
            f"<td><code>{_esc(row.domain)}</code></td>"
            f"<td>{_esc(row.shannon_entropy)}</td>"
            f"<td>{_esc(row.vowel_ratio)}</td>"
            f"<td>{_esc(row.digit_ratio)}</td>"
            f"<td>{_esc(row.max_consonant_streak)}</td>"
            f"<td><strong>{_esc(row.dga_score)}</strong></td>"
            f"<td>{_severity_badge(str(row.severity))}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def _build_allowlist_rows(suppressed_df: pd.DataFrame) -> str:
    if suppressed_df.empty:
        return '<tr><td colspan="7" class="muted">Sin pares suprimidos por allowlist.</td></tr>'
    rows: list[str] = []
    for row in suppressed_df.itertuples(index=False):
        rows.append(
            "<tr>"
            f"<td><code>{_esc(row.src_ip)}</code></td>"
            f"<td><code>{_esc(row.dst_ip)}:{_esc(row.dst_port)}</code></td>"
            f"<td><code>{_esc(row.dst_domain)}</code></td>"
            f"<td>{_esc(row.connections)}</td>"
            f"<td>{_esc(row.mean_interval_s)} s (CV={_esc(row.interval_cv)})</td>"
            f"<td>{_esc(row.beacon_score)}</td>"
            f"<td>{_severity_badge('ALLOWLISTED')}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def generate_html_report(
    summary: dict[str, Any],
    beacon_alerts_df: pd.DataFrame,
    suppressed_df: pd.DataFrame,
    dga_hosts_df: pd.DataFrame,
    dga_alerts_df: pd.DataFrame,
    output_path: Path,
) -> Path:
    """Renderiza el reporte ejecutivo SOC en modo oscuro con escape anti-XSS."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    org = _esc(summary.get("organization", "Banco Caribe Digital"))
    telemetry = summary.get("telemetry", {})
    beacon_eval = summary.get("evaluation", {}).get("beaconing_pairs", {})
    dga_eval = summary.get("evaluation", {}).get("dga_queries", {})

    beacon_prec = round(float(beacon_eval.get("precision", 0.0)) * 100.0, 1)
    beacon_rec = round(float(beacon_eval.get("recall", 0.0)) * 100.0, 1)
    dga_prec = round(float(dga_eval.get("precision", 0.0)) * 100.0, 1)
    dga_rec = round(float(dga_eval.get("recall", 0.0)) * 100.0, 1)

    html_doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reporte Network Threat Hunting — {org}</title>
  <style>
    :root {{
      --bg: #0d1117;
      --card: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --red: #ff4d6d;
      --orange: #f97316;
      --yellow: #facc15;
      --cyan: #38bdf8;
      --green: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1220px; margin: 0 auto; }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 24px;
    }}
    h1 {{ margin: 0 0 6px 0; font-size: 1.75rem; }}
    h2 {{
      margin: 28px 0 12px 0;
      font-size: 1.2rem;
      border-left: 4px solid var(--cyan);
      padding-left: 10px;
    }}
    .subtitle {{ color: var(--muted); font-size: 0.95rem; margin: 0; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 14px;
      margin-bottom: 26px;
    }}
    .kpi {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-value {{ font-size: 1.65rem; font-weight: 700; margin-top: 6px; }}
    .kpi-sub {{ color: var(--muted); font-size: 0.8rem; margin-top: 2px; }}
    .accent-red {{ color: var(--red); }}
    .accent-cyan {{ color: var(--cyan); }}
    .accent-green {{ color: var(--green); }}
    .accent-yellow {{ color: var(--yellow); }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      overflow-x: auto;
      margin-bottom: 20px;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{
      padding: 10px 12px;
      text-align: left;
      border-bottom: 1px solid #21262d;
      white-space: nowrap;
    }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
    code {{
      background: #0d1117;
      border: 1px solid #262c36;
      padding: 2px 6px;
      border-radius: 5px;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 0.85rem;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
    }}
    .sev-critical {{ background: rgba(255, 77, 109, 0.2); color: var(--red); border: 1px solid var(--red); }}
    .sev-high {{ background: rgba(249, 115, 22, 0.2); color: var(--orange); border: 1px solid var(--orange); }}
    .sev-medium {{ background: rgba(250, 204, 21, 0.2); color: var(--yellow); border: 1px solid var(--yellow); }}
    .sev-allow {{ background: rgba(34, 197, 94, 0.18); color: var(--green); border: 1px solid var(--green); }}
    .sev-low {{ background: rgba(139, 148, 158, 0.15); color: var(--muted); border: 1px solid var(--muted); }}
    .mitre {{
      display: inline-block;
      margin-left: 6px;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 0.74rem;
      background: rgba(56, 189, 248, 0.15);
      color: var(--cyan);
      border: 1px solid rgba(56, 189, 248, 0.4);
    }}
    .muted {{ color: var(--muted); text-align: center; }}
    .disclaimer {{
      margin-top: 28px;
      padding: 14px 16px;
      border-radius: 8px;
      border: 1px solid #30363d;
      background: #11161d;
      color: var(--muted);
      font-size: 0.84rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Reporte SOC de Network Threat Hunting</h1>
      <p class="subtitle">Organización: <strong>{org}</strong> · Generado: {_esc(generated_at)} · Ventana: 24h · Datos sintéticos RFC 5737 / .example</p>
    </header>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Flujos NetFlow Analizados</div>
        <div class="kpi-value accent-cyan">{_esc(telemetry.get("total_netflow_records", 0))}</div>
        <div class="kpi-sub">Consultas DNS: {_esc(telemetry.get("total_dns_records", 0))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Alertas C2 Beaconing</div>
        <div class="kpi-value accent-red">{_esc(len(beacon_alerts_df))}</div>
        <div class="kpi-sub">MITRE ATT&amp;CK T1071.001</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Hosts con Tráfico DGA</div>
        <div class="kpi-value accent-red">{_esc(len(dga_hosts_df))}</div>
        <div class="kpi-sub">MITRE ATT&amp;CK T1568.002</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Precisión / Recall C2</div>
        <div class="kpi-value accent-green">{_esc(beacon_prec)}% / {_esc(beacon_rec)}%</div>
        <div class="kpi-sub">FPR: {_esc(round(float(beacon_eval.get("fpr", 0.0)) * 100.0, 2))}%</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Precisión / Recall DGA</div>
        <div class="kpi-value accent-green">{_esc(dga_prec)}% / {_esc(dga_rec)}%</div>
        <div class="kpi-sub">FPR: {_esc(round(float(dga_eval.get("fpr", 0.0)) * 100.0, 2))}%</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Allowlist Suprimidos</div>
        <div class="kpi-value accent-yellow">{_esc(len(suppressed_df))}</div>
        <div class="kpi-sub">0 falsos positivos NTP/Monitor</div>
      </div>
    </section>

    <h2>1. Alertas de C2 Beaconing Detectadas (MITRE ATT&amp;CK T1071.001)</h2>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>Host Origen</th>
            <th>Destino C2</th>
            <th>Conexiones</th>
            <th>Intervalo Medio</th>
            <th>CV (Δt)</th>
            <th>IQR (Δt)</th>
            <th>CV Bytes</th>
            <th>Beacon Score</th>
            <th>Severidad / MITRE</th>
          </tr>
        </thead>
        <tbody>
          {_build_beacon_rows(beacon_alerts_df)}
        </tbody>
      </table>
    </div>

    <h2>2. Hosts Comprometidos con Dominios DGA (MITRE ATT&amp;CK T1568.002)</h2>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>Host Origen</th>
            <th>Consultas Totales</th>
            <th>Respuestas NXDOMAIN</th>
            <th>Dominios DGA Únicos</th>
            <th>Score Medio</th>
            <th>Score Máximo</th>
            <th>Severidad / MITRE</th>
          </tr>
        </thead>
        <tbody>
          {_build_dga_host_rows(dga_hosts_df)}
        </tbody>
      </table>
    </div>

    <h2>3. Muestra de Dominios DGA con Mayor Puntaje de Sospecha</h2>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>Host Origen</th>
            <th>Dominio Consultado</th>
            <th>Entropía Shannon</th>
            <th>Ratio Vocales</th>
            <th>Ratio Dígitos</th>
            <th>Racha Consonantes</th>
            <th>DGA Score</th>
            <th>Severidad</th>
          </tr>
        </thead>
        <tbody>
          {_build_dga_domain_sample_rows(dga_alerts_df)}
        </tbody>
      </table>
    </div>

    <h2>4. Control de Falsos Positivos — Pares Periódicos en Allowlist Corporativa</h2>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>Host Origen</th>
            <th>Servicio Interno</th>
            <th>Dominio Permitido</th>
            <th>Conexiones</th>
            <th>Periodicidad Observada</th>
            <th>Score Bruto</th>
            <th>Estado SOC</th>
          </tr>
        </thead>
        <tbody>
          {_build_allowlist_rows(suppressed_df)}
        </tbody>
      </table>
    </div>

    <div class="disclaimer">
      <strong>Aviso de seguridad y alcance educativo:</strong> Toda la telemetría analizada en este reporte
      corresponde a datos 100% sintéticos generados offline con direcciones IP reservadas para documentación
      (<strong>RFC 5737</strong>: <code>192.0.2.0/24</code>, <code>198.51.100.0/24</code>, <code>203.0.113.0/24</code>)
      y dominios reservados <code>.example</code> (<strong>RFC 2606</strong>). No contiene capturas reales ni indicadores activos.
    </div>
  </div>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_doc, encoding="utf-8")
    return output_path
