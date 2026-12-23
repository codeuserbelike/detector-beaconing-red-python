# Detector Estadístico de C2 Beaconing y Dominios DGA (Network Threat Hunting)

[![CI](https://github.com/codeuserbelike/detector-beaconing-red-python/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/detector-beaconing-red-python/actions/workflows/ci.yml)
![Python 3.14](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1071.001%20%7C%20T1568.002-ff4d6d)
![License: MIT](https://img.shields.io/badge/License-MIT-22c55e)

Motor de **Network Threat Hunting** desarrollado en Python que aplica estadística descriptiva y teoría de la información para detectar comunicaciones encubiertas de **Comando y Control (C2 Beaconing)** y resolución dinámica de dominios maliciosos (**DGA**) sobre telemetría sintética de red (**NetFlow** y **DNS**) del escenario corporativo ficticio *Banco Caribe Digital*.

El proyecto combina técnicas de **Ciencia de Datos / Estadística** (Coeficiente de Variación, rango intercuartílico IQR, Entropía de Shannon) con criterios operativos de **Blue Team / SOC** (mapeo a **MITRE ATT&CK**, control de falsos positivos mediante *allowlists* internas, reporte HTML seguro contra XSS y verificación SAST con Bandit en CI).

---

## Arquitectura del Pipeline

```mermaid
flowchart LR
    A["Generador Sintético\nRFC 5737 + .example\n(17,878 NetFlow | 6,000 DNS)"] --> B["Detector C2 Beaconing\nCV(Δt), IQR, CV(Bytes)\n+ Allowlist NTP/Monitor"]
    A --> C["Detector DGA\nEntropía Shannon, Vocales,\nConsonantes + Tasa NXDOMAIN"]
    B --> D["Evaluación vs Ground Truth\nPrecision, Recall, F1, FPR"]
    C --> D
    D --> E["Resumen JSON\nreports/resumen_beaconing.json"]
    D --> F["Gráficos SOC Dark Mode\ndocs/img/*.png"]
    D --> G["Reporte SOC HTML Anti-XSS\noutput/reporte_threat_hunting.html"]
```

---

## Resultados de Detección y Cobertura MITRE ATT&CK

Resultados reproducibles ejecutando `python main.py` (`SEED = 42`, captura sintética de 24 horas):

### Métricas de Evaluación

| Módulo de Caza | Técnica MITRE ATT&CK | Unidad Evaluada | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **C2 Beaconing** | `T1071.001` (Web Protocols) | Pares `(src, dst, port)` | 3 | 0 | 0 | 199 | **100.00%** | **100.00%** | **100.00%** | **0.00%** |
| **DGA (Consultas)** | `T1568.002` (DGA) | Consultas DNS (6,000) | 836 | 0 | 64 | 5,100 | **100.00%** | **92.89%** | **96.31%** | **0.00%** |
| **DGA (Hosts)** | `T1568.002` (DGA) | Hosts internos (36) | 2 | 0 | 0 | 34 | **100.00%** | **100.00%** | **100.00%** | **0.00%** |

> **Control de fatiga de alertas (Allowlist):** 5 pares periódicos legítimos (2,159 flujos hacia `monitor.interno.example` en `192.0.2.250:443` y `ntp.interno.example` en `192.0.2.251:123`) fueron suprimidos automáticamente, logrando **0 falsos positivos**.

### Alertas Detectadas en *Banco Caribe Digital*

| Categoría | Host Comprometido | Indicador / Destino | Evidencia Estadística | Score | Severidad | MITRE |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **C2 Beacon** | `192.0.2.41` | `198.51.100.201:443` | 1,439 flujos · Δt=60.0s · CV=0.029 · Bytes CV=0.061 | **92.47** | `CRITICAL` | `T1071.001` |
| **C2 Beacon** | `192.0.2.88` | `203.0.113.144:8443` | 288 flujos · Δt=299.8s · CV=0.060 · Bytes CV=0.068 | **87.06** | `CRITICAL` | `T1071.001` |
| **C2 Beacon** | `192.0.2.115` | `198.51.100.233:80` | 479 flujos · Δt=180.1s · CV=0.065 · Bytes CV=0.143 | **83.16** | `HIGH` | `T1071.001` |
| **DGA Host** | `192.0.2.88` | 426 dominios DGA únicos | 71.5% NXDOMAIN · Score medio=78.06 (máx 98.23) | **78.06** | `HIGH` | `T1568.002` |
| **DGA Host** | `192.0.2.132` | 410 dominios DGA únicos | 70.6% NXDOMAIN · Score medio=78.50 (máx 99.11) | **78.50** | `HIGH` | `T1568.002` |

> Nótese la correlación multi-etapa: el host `192.0.2.88` presenta compromiso dual (beaconing activo hacia `203.0.113.144:8443` + consultas de respaldo DGA).

---

## Evidencia Visual (SOC Dark Mode)

### 1. Firma Temporal: C2 Beaconing vs. Tráfico Corporativo Humano
![Intervalos Beacon vs Normal](docs/img/01_intervalos_beacon_vs_normal.png)

### 2. Espacio Estadístico (`CV` Intervalos vs. `CV` Bytes) y Control por Allowlist
![Score Beaconing por Pares](docs/img/02_score_beaconing_pares.png)

### 3. Separación Léxica DGA (Entropía de Shannon vs. Vocales) y Tasa NXDOMAIN
![Entropia DGA vs Legitimo](docs/img/03_entropia_dga_vs_legitimo.png)

---

## Estructura del Proyecto

```text
detector-beaconing-red-python/
├── .github/
│   ├── dependabot.yml                # Actualizaciones automáticas de pip y Actions
│   └── workflows/
│       └── ci.yml                    # pytest + pipeline E2E + Bandit SAST en Python 3.14
├── docs/
│   └── img/                          # 3 gráficos SOC en modo oscuro
├── reports/
│   └── resumen_beaconing.json        # Resumen estructurado de hallazgos y métricas
├── src/
│   ├── generate_traffic.py           # Generador determinístico NetFlow + DNS (RFC 5737)
│   ├── beaconing_detector.py         # Detector estadístico C2 Beaconing (T1071.001)
│   ├── dga_detector.py               # Detector léxico/NXDOMAIN de DGA (T1568.002)
│   ├── charts.py                     # Visualizaciones Matplotlib en modo oscuro
│   └── html_report.py                # Reporte ejecutivo SOC HTML con escape anti-XSS
├── tests/
│   └── test_detector.py              # 6 pruebas unitarias e integración con pytest
├── main.py                           # Punto de entrada único del pipeline completo
├── requirements.txt                  # Dependencias fijadas (numpy, pandas, matplotlib, pytest)
├── GUIA_APRENDIZAJE.md               # Guía técnica de fundamentos y 9 Q&A de entrevista
└── LICENSE                           # Licencia MIT (2026 Orlando Mo Chen)
```

---

## Ejecución Local

```bash
# 1. Crear entorno virtual e instalar dependencias
python -m venv .venv
# Windows (PowerShell): .venv\Scripts\Activate.ps1
# Linux / macOS:        source .venv/bin/activate
pip install -r requirements.txt

# 2. Ejecutar el pipeline completo (generación, detección, evaluación, gráficos y reporte HTML)
python main.py

# 3. Ejecutar la suite de pruebas unitarias e integración
python -m pytest -v

# 4. (Opcional) Ejecutar análisis estático de seguridad SAST con Bandit
pip install bandit
bandit -r src main.py -ll
```

El reporte interactivo en modo oscuro se genera en `output/reporte_threat_hunting.html` (excluido de Git mediante `.gitignore`) y las métricas consolidadas en `reports/resumen_beaconing.json`.

---

## Documentación Técnica

Consulta [GUIA_APRENDIZAJE.md](GUIA_APRENDIZAJE.md) para profundizar en:
- Mecánica de C2 Beaconing con *jitter*, Coeficiente de Variación (`CV`) e `IQR`.
- Teoría de la información aplicada a DGA (Entropía de Shannon y tasa `NXDOMAIN`).
- Gestión de *allowlists* contra fatiga de alertas en el SOC.
- Comparativa técnica frente a **RITA**, **Zeek** y **Suricata**, más 9 preguntas frecuentes de entrevista Blue Team.

---

## Descargo de Responsabilidad (Datos Sintéticos RFC 5737)

Este proyecto tiene fines estrictamente educativos, defensivos y de portafolio profesional. **Toda la telemetría se genera 100% offline de forma sintética** utilizando exclusivamente rangos IP reservados para documentación según el **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) y dominios reservados `.example` según el **RFC 2606**. No incluye capturas de tráfico real, dominios C2 activos ni software malicioso.

---

**Autor:** Orlando Mo Chen — Estudiante de Ingeniería de Sistemas (Universidad de Cartagena, Colombia) · Enfoque en Estadística/Ciencia de Datos y Ciberseguridad Blue Team.
