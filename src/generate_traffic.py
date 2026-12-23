"""Generador de telemetría sintética de red (NetFlow y DNS) para *Banco Caribe Digital*.

Toda la telemetría es 100% sintética y segura para ejecución offline:
- Utiliza exclusivamente bloques IP de documentación RFC 5737:
  * 192.0.2.0/24    (TEST-NET-1: red corporativa interna)
  * 198.51.100.0/24 (TEST-NET-2: destinos externos y endpoints C2 simulados)
  * 203.0.113.0/24  (TEST-NET-3: destinos externos y endpoints C2 simulados)
- Utiliza exclusivamente dominios reservados `.example` (RFC 2606).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

SEED = 42
CAPTURE_START_EPOCH = 1776124800  # 2026-04-14T00:00:00Z
CAPTURE_DURATION_S = 86400  # Ventana de captura de 24 horas

# Infraestructura interna legítima (candidata a allowlist SOC)
ALLOWLIST_SERVERS: tuple[tuple[str, int, str, str], ...] = (
    ("192.0.2.250", 443, "TCP", "monitor.interno.example"),
    ("192.0.2.251", 123, "UDP", "ntp.interno.example"),
)

# Destinos externos legítimos de Banco Caribe Digital (RFC 5737 + .example)
LEGIT_EXTERNAL_DESTINATIONS: tuple[tuple[str, int, str, str], ...] = (
    ("198.51.100.10", 443, "TCP", "portal.bancocaribe.example"),
    ("198.51.100.15", 443, "TCP", "cdn-static.example"),
    ("198.51.100.22", 443, "TCP", "updates.cloud.example"),
    ("198.51.100.31", 443, "TCP", "correo.bancocaribe.example"),
    ("198.51.100.44", 443, "TCP", "api.pagos.example"),
    ("198.51.100.52", 443, "TCP", "docs.oficina.example"),
    ("198.51.100.63", 443, "TCP", "repositorio.codigo.example"),
    ("198.51.100.78", 443, "TCP", "servicios.nube.example"),
    ("203.0.113.12", 443, "TCP", "banca.movil.example"),
    ("203.0.113.25", 443, "TCP", "noticias.finanzas.example"),
    ("203.0.113.38", 443, "TCP", "soporte.ti.example"),
    ("203.0.113.49", 443, "TCP", "nomina.bancocaribe.example"),
    ("203.0.113.61", 443, "TCP", "seguridad.portal.example"),
    ("203.0.113.74", 443, "TCP", "analitica.datos.example"),
    ("203.0.113.85", 80, "TCP", "recursos.humanos.example"),
)


@dataclass(frozen=True)
class BeaconProfile:
    """Perfil de un host comprometido generando C2 Beaconing (MITRE T1071.001)."""

    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    dst_domain: str
    interval_s: float
    jitter_pct: float
    bytes_out_mean: float
    bytes_out_std: float
    bytes_in_mean: float
    bytes_in_std: float


C2_BEACON_PROFILES: tuple[BeaconProfile, ...] = (
    BeaconProfile(
        src_ip="192.0.2.41",
        dst_ip="198.51.100.201",
        dst_port=443,
        protocol="TCP",
        dst_domain="edge-sync-node.example",
        interval_s=60.0,
        jitter_pct=0.05,
        bytes_out_mean=240.0,
        bytes_out_std=14.0,
        bytes_in_mean=480.0,
        bytes_in_std=26.0,
    ),
    BeaconProfile(
        src_ip="192.0.2.88",
        dst_ip="203.0.113.144",
        dst_port=8443,
        protocol="TCP",
        dst_domain="telemetry-relay.example",
        interval_s=300.0,
        jitter_pct=0.10,
        bytes_out_mean=185.0,
        bytes_out_std=13.0,
        bytes_in_mean=340.0,
        bytes_in_std=22.0,
    ),
    BeaconProfile(
        src_ip="192.0.2.115",
        dst_ip="198.51.100.233",
        dst_port=80,
        protocol="TCP",
        dst_domain="static-assets-hub.example",
        interval_s=180.0,
        jitter_pct=0.12,
        bytes_out_mean=310.0,
        bytes_out_std=46.0,
        bytes_in_mean=520.0,
        bytes_in_std=60.0,
    ),
)

# Hosts infectados que generan consultas DNS algorítmicas DGA (MITRE T1568.002)
DGA_INFECTED_HOSTS: tuple[str, ...] = ("192.0.2.88", "192.0.2.132")

_CONSONANTS = list("bcdfghjklmnpqrstvwxyz")
_DIGITS = list("0123456789")
_VOWELS = list("aeiou")


def _epoch_to_iso(epoch_seconds: float) -> str:
    """Convierte un timestamp epoch a cadena ISO-8601 UTC."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _generate_dga_domain(rng: np.random.Generator) -> str:
    """Genera un dominio sintético DGA `.example` de alta entropía y bajas vocales."""
    length = int(rng.integers(12, 19))
    alphabet = _CONSONANTS + _DIGITS + _VOWELS
    weights = (
        [0.75 / len(_CONSONANTS)] * len(_CONSONANTS)
        + [0.21 / len(_DIGITS)] * len(_DIGITS)
        + [0.04 / len(_VOWELS)] * len(_VOWELS)
    )

    for _ in range(10):
        chars = rng.choice(alphabet, size=length, p=weights)
        label = "".join(str(c) for c in chars)
        # Asegura inicio alfabético (RFC 1123 compatible) y presencia de caracteres variados
        if not label[0].isalpha():
            label = str(rng.choice(_CONSONANTS)) + label[1:]
        if len(set(label)) >= 9:
            return f"{label}.example"
    return f"xq7kmp9vz2rb{int(rng.integers(10, 99))}.example"


def _build_corporate_hosts() -> list[str]:
    """Construye la lista de estaciones corporativas en 192.0.2.0/24."""
    base_hosts = [f"192.0.2.{octet}" for octet in range(10, 40)]
    extra_hosts = ["192.0.2.41", "192.0.2.55", "192.0.2.72", "192.0.2.88", "192.0.2.115", "192.0.2.132"]
    return sorted(set(base_hosts + extra_hosts), key=lambda ip: int(ip.split(".")[-1]))


def _generate_normal_flows(
    rng: np.random.Generator,
    hosts: list[str],
    target_flows: int = 13650,
) -> list[dict[str, Any]]:
    """Genera tráfico humano corporativo con intervalos exponenciales irregulares."""
    records: list[dict[str, Any]] = []
    # Cada host interactúa con un subconjunto de destinos legítimos para producir ~180 pares evaluables
    host_dest_pairs: list[tuple[str, tuple[str, int, str, str]]] = []
    for host in hosts:
        n_dests = int(rng.integers(4, 8))
        chosen_idx = rng.choice(len(LEGIT_EXTERNAL_DESTINATIONS), size=n_dests, replace=False)
        for idx in chosen_idx:
            host_dest_pairs.append((host, LEGIT_EXTERNAL_DESTINATIONS[int(idx)]))

    flows_per_pair = max(25, target_flows // len(host_dest_pairs))

    for src_ip, (dst_ip, dst_port, protocol, dst_domain) in host_dest_pairs:
        count = int(rng.integers(int(flows_per_pair * 0.55), int(flows_per_pair * 1.45)))
        # Proceso Poisson / exponencial heterogéneo (ráfagas humanas + pausas prolongadas)
        mean_gap = CAPTURE_DURATION_S / max(count, 1)
        deltas = rng.exponential(scale=mean_gap, size=count)
        # Inyecta pausas largas de inactividad humana (~10% de las transiciones)
        idle_mask = rng.random(count) < 0.12
        deltas[idle_mask] *= rng.uniform(2.5, 6.0, size=int(idle_mask.sum()))
        raw_ts = np.cumsum(deltas)
        if raw_ts[-1] > 0:
            scaled_ts = CAPTURE_START_EPOCH + (raw_ts / raw_ts[-1]) * (CAPTURE_DURATION_S - 60.0)
        else:
            scaled_ts = np.full(count, float(CAPTURE_START_EPOCH))

        # Payloads altamente variables (navegación web, descargas, APIs)
        bytes_out = np.clip(rng.lognormal(mean=7.4, sigma=1.15, size=count), 120, 95000).astype(int)
        bytes_in = np.clip(rng.lognormal(mean=9.1, sigma=1.30, size=count), 300, 650000).astype(int)

        for ts, b_out, b_in in zip(scaled_ts, bytes_out, bytes_in):
            records.append(
                {
                    "timestamp": round(float(ts), 3),
                    "timestamp_iso": _epoch_to_iso(float(ts)),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "dst_domain": dst_domain,
                    "bytes_out": int(b_out),
                    "bytes_in": int(b_in),
                    "is_malicious": 0,
                    "attack_type": "normal",
                }
            )

    return records


def _generate_benign_periodic_flows(rng: np.random.Generator) -> list[dict[str, Any]]:
    """Genera tráfico periódico legítimo (monitoreo y NTP) para control de falsos positivos."""
    records: list[dict[str, Any]] = []
    # 3 agentes de salud a monitor.interno.example (cada 180s) + 2 clientes NTP (cada 240s)
    schedules = [
        ("192.0.2.15", ALLOWLIST_SERVERS[0], 180.0, 0.015, 160.0, 6.0, 220.0, 8.0),
        ("192.0.2.22", ALLOWLIST_SERVERS[0], 180.0, 0.015, 165.0, 6.0, 225.0, 8.0),
        ("192.0.2.30", ALLOWLIST_SERVERS[0], 180.0, 0.015, 158.0, 5.0, 218.0, 7.0),
        ("192.0.2.18", ALLOWLIST_SERVERS[1], 240.0, 0.010, 76.0, 2.0, 76.0, 2.0),
        ("192.0.2.55", ALLOWLIST_SERVERS[1], 240.0, 0.010, 76.0, 2.0, 76.0, 2.0),
    ]

    for src_ip, server, interval_s, jitter_pct, b_out_m, b_out_s, b_in_m, b_in_s in schedules:
        dst_ip, dst_port, protocol, dst_domain = server
        current_ts = float(CAPTURE_START_EPOCH) + float(rng.uniform(5.0, interval_s))
        end_ts = float(CAPTURE_START_EPOCH + CAPTURE_DURATION_S)
        while current_ts < end_ts:
            b_out = int(max(48, rng.normal(b_out_m, b_out_s)))
            b_in = int(max(48, rng.normal(b_in_m, b_in_s)))
            records.append(
                {
                    "timestamp": round(current_ts, 3),
                    "timestamp_iso": _epoch_to_iso(current_ts),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "dst_domain": dst_domain,
                    "bytes_out": b_out,
                    "bytes_in": b_in,
                    "is_malicious": 0,
                    "attack_type": "benign_periodic",
                }
            )
            step = interval_s * float(rng.uniform(1.0 - jitter_pct, 1.0 + jitter_pct))
            current_ts += step

    return records


def _generate_c2_beacon_flows(rng: np.random.Generator) -> list[dict[str, Any]]:
    """Genera tráfico de C2 Beaconing con intervalos periódicos y jitter controlado (T1071.001)."""
    records: list[dict[str, Any]] = []
    end_ts = float(CAPTURE_START_EPOCH + CAPTURE_DURATION_S)

    for profile in C2_BEACON_PROFILES:
        current_ts = float(CAPTURE_START_EPOCH) + float(rng.uniform(10.0, profile.interval_s))
        while current_ts < end_ts:
            b_out = int(max(64, rng.normal(profile.bytes_out_mean, profile.bytes_out_std)))
            b_in = int(max(64, rng.normal(profile.bytes_in_mean, profile.bytes_in_std)))
            records.append(
                {
                    "timestamp": round(current_ts, 3),
                    "timestamp_iso": _epoch_to_iso(current_ts),
                    "src_ip": profile.src_ip,
                    "dst_ip": profile.dst_ip,
                    "dst_port": profile.dst_port,
                    "protocol": profile.protocol,
                    "dst_domain": profile.dst_domain,
                    "bytes_out": b_out,
                    "bytes_in": b_in,
                    "is_malicious": 1,
                    "attack_type": "c2_beacon",
                }
            )
            jitter = float(rng.uniform(-profile.jitter_pct, profile.jitter_pct))
            current_ts += profile.interval_s * (1.0 + jitter)

    return records


def _generate_dns_telemetry(
    rng: np.random.Generator,
    hosts: list[str],
    normal_queries: int = 5100,
    dga_queries_per_host: int = 450,
) -> pd.DataFrame:
    """Genera registros de consultas DNS normales y maliciosas (DGA T1568.002)."""
    records: list[dict[str, Any]] = []
    legit_domains = [item[3] for item in LEGIT_EXTERNAL_DESTINATIONS] + [item[3] for item in ALLOWLIST_SERVERS]

    # Consultas corporativas normales (~97.5% NOERROR, ~2.5% NXDOMAIN por errores tipográficos)
    normal_ts = np.sort(rng.uniform(CAPTURE_START_EPOCH, CAPTURE_START_EPOCH + CAPTURE_DURATION_S, size=normal_queries))
    chosen_hosts = rng.choice(hosts, size=normal_queries)
    chosen_domains = rng.choice(legit_domains, size=normal_queries)
    nx_flags = rng.random(normal_queries) < 0.025

    for ts, src_ip, domain, is_nx in zip(normal_ts, chosen_hosts, chosen_domains, nx_flags):
        records.append(
            {
                "timestamp": round(float(ts), 3),
                "timestamp_iso": _epoch_to_iso(float(ts)),
                "src_ip": str(src_ip),
                "domain": str(domain),
                "query_type": "A",
                "response_code": "NXDOMAIN" if bool(is_nx) else "NOERROR",
                "is_malicious": 0,
                "attack_type": "normal",
            }
        )

    # Consultas DGA inyectadas en 2 hosts infectados (~92% NXDOMAIN)
    seeded_examples = ["xq7kmp9vz2rb.example", "j4w8tc1qfn0h.example"]
    for host_idx, infected_host in enumerate(DGA_INFECTED_HOSTS):
        dga_ts = np.sort(
            rng.uniform(CAPTURE_START_EPOCH, CAPTURE_START_EPOCH + CAPTURE_DURATION_S, size=dga_queries_per_host)
        )
        for q_idx, ts in enumerate(dga_ts):
            if q_idx == 0 and host_idx < len(seeded_examples):
                domain = seeded_examples[host_idx]
            else:
                domain = _generate_dga_domain(rng)
            # La mayoría de dominios DGA no están registrados aún -> alta tasa NXDOMAIN
            response_code = "NXDOMAIN" if float(rng.random()) < 0.92 else "NOERROR"
            records.append(
                {
                    "timestamp": round(float(ts), 3),
                    "timestamp_iso": _epoch_to_iso(float(ts)),
                    "src_ip": infected_host,
                    "domain": domain,
                    "query_type": "A",
                    "response_code": response_code,
                    "is_malicious": 1,
                    "attack_type": "dga",
                }
            )

    dns_df = pd.DataFrame(records).sort_values("timestamp").reset_index(drop=True)
    return dns_df


def generate_synthetic_telemetry(
    seed: int = SEED,
    output_dir: Path | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Genera los datasets sintéticos de NetFlow (~18k) y DNS (~6k) de Banco Caribe Digital.

    Args:
        seed: Semilla determinística para reproducibilidad (`numpy.random.default_rng`).
        output_dir: Carpeta opcional donde guardar los CSV crudos.

    Returns:
        Tupla `(netflow_df, dns_df, metadata)`.
    """
    rng = np.random.default_rng(seed)
    hosts = _build_corporate_hosts()

    normal_flows = _generate_normal_flows(rng, hosts)
    benign_periodic_flows = _generate_benign_periodic_flows(rng)
    c2_flows = _generate_c2_beacon_flows(rng)

    netflow_df = (
        pd.DataFrame(normal_flows + benign_periodic_flows + c2_flows)
        .sort_values("timestamp")
        .reset_index(drop=True)
    )
    dns_df = _generate_dns_telemetry(rng, hosts)

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        netflow_df.to_csv(output_dir / "netflow_bancocaribe.csv", index=False)
        dns_df.to_csv(output_dir / "dns_bancocaribe.csv", index=False)

    metadata: dict[str, Any] = {
        "organization": "Banco Caribe Digital (Entorno Sintético RFC 5737)",
        "seed": seed,
        "capture_hours": CAPTURE_DURATION_S // 3600,
        "total_netflow_records": int(len(netflow_df)),
        "total_dns_records": int(len(dns_df)),
        "normal_flows": int(len(normal_flows)),
        "benign_periodic_flows": int(len(benign_periodic_flows)),
        "c2_beacon_flows": int(len(c2_flows)),
        "c2_beacon_pairs_ground_truth": [
            {
                "src_ip": p.src_ip,
                "dst_ip": p.dst_ip,
                "dst_port": p.dst_port,
                "interval_s": p.interval_s,
                "jitter_pct": p.jitter_pct,
            }
            for p in C2_BEACON_PROFILES
        ],
        "dga_hosts_ground_truth": list(DGA_INFECTED_HOSTS),
    }
    return netflow_df, dns_df, metadata
