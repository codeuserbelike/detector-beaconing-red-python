# Guía de Aprendizaje — Network Threat Hunting (C2 Beaconing y DGA)

Guía técnica de estudio para dominar los fundamentos estadísticos, de redes y de operaciones SOC implementados en **`detector-beaconing-red-python`** y defender el proyecto con solidez en entrevistas de **SOC Analyst**, **Threat Hunter**, **Blue Team** o **Security Data Analyst**.

---

## 1. ¿Qué es el C2 Beaconing y por qué usan Jitter? (`MITRE ATT&CK T1071.001`)

Cuando un equipo interno es comprometido por malware (por ejemplo, un implante como Cobalt Strike, Sliver o Mythic), el atacante necesita mantener comunicación saliente para recibir instrucciones y exfiltrar información sin ser bloqueado por el firewall perimetral. Para lograrlo, el implante realiza conexiones periódicas hacia un servidor de **Comando y Control (C2)** sobre protocolos web habituales (`HTTP/80`, `HTTPS/443`, `8443`), técnica catalogada en MITRE ATT&CK como **`T1071.001 — Application Layer Protocol: Web Protocols`**.

### El papel del *Jitter*
Si un malware se conectara exactamente cada `60.000` segundos, cualquier regla simple lo delataría de inmediato. Por eso los frameworks C2 introducen ***jitter*** (variación aleatoria controlada alrededor del intervalo base, p. ej., `60s ± 5%` o `180s ± 12%`).

Sin embargo, el *jitter* típico de un implante sigue siendo **dramáticamente más regular** que el comportamiento humano:
- **Navegación humana:** sigue un proceso cercano a Poisson/exponencial por ráfagas (clics rápidos seguidos de minutos leyendo o inactividad). La desviación estándar suele ser igual o mayor a la media.
- **Beacon C2 con jitter:** oscila dentro de una banda estrecha alrededor de un periodo fijo y transmite *heartbeats* ("¿tienes tareas nuevas?") de tamaño casi idéntico (pocos cientos de bytes).

---

## 2. Estadística detrás del Detector de Beaconing

En `src/beaconing_detector.py`, agrupamos los flujos NetFlow por tupla **`(src_ip, dst_ip, dst_port)`**, ordenamos los timestamps y calculamos la serie de intervalos inter-arribo:

$$\Delta t_i = t_{i+1} - t_i$$

Sobre cada par evaluamos cuatro señales complementarias para construir el **Beacon Regularity Score (0–100)**:

### a) Coeficiente de Variación de intervalos (`interval_cv`) — hasta 35 puntos
$$\text{CV}(\Delta t) = \frac{\sigma_{\Delta t}}{\mu_{\Delta t}}$$

- **¿Por qué CV y no desviación estándar pura?** Porque un beacon cada `300s ± 10%` tiene $\sigma \approx 18\text{s}$ y uno cada `60s ± 5%` tiene $\sigma \approx 1.7\text{s}$, pero ambos tienen un **CV muy bajo** (`0.060` y `0.029`). El CV es **adimensional** y permite comparar periodicidades de 30 segundos y de 10 minutos bajo la misma escala.
- En tráfico exponencial/humano, teóricamente $\sigma \approx \mu$, por lo que $\text{CV} \ge 1.0$ (en nuestros datos corporativos, el tráfico normal se concentra entre `0.85` y `2.30`).

### b) Dispersión robusta por Rango Intercuartílico (`iqr_ratio`) — hasta 30 puntos
$$\text{IQR} = Q_{75} - Q_{25}, \qquad \text{iqr\_ratio} = \frac{\text{IQR}}{\text{mediana}(\Delta t)}$$

- **¿Por qué complementar CV con IQR?** La media y la desviación estándar son sensibles a *outliers*. Si un equipo comprometido se suspende 3 horas durante el almuerzo y luego retoma su beacon cada 60 segundos, ese único hueco de 10,800s inflaría el CV, pero el **IQR/mediana** permanece casi intacto porque mide la dispersión del 50% central de los intervalos.

### c) Consistencia del tamaño de payload (`bytes_cv`) — hasta 25 puntos
$$\text{CV}(\text{bytes\_out}) = \frac{\sigma_{\text{bytes}}}{\mu_{\text{bytes}}}$$

- Los *check-ins* C2 sin tareas activas intercambian mensajes pequeños y repetitivos (`bytes_cv < 0.15`), mientras que la navegación web humana (HTML, imágenes, JSON, descargas) exhibe distribuciones de cola pesada (*log-normal*) con `bytes_cv > 0.90`.

### d) Persistencia de conexiones — hasta 10 puntos
- Exigimos un mínimo de `15` conexiones (`min_connections = 15`) y otorgamos hasta 10 puntos por volumen sostenido (saturando en 50 conexiones), evitando alertar sobre ráfagas cortas incidentales de 3 o 4 paquetes.

---

## 3. Dominios DGA y Entropía de Shannon (`MITRE ATT&CK T1568.002`)

Cuando los defensores bloquean la IP o dominio estático de un servidor C2, muchas familias de malware (como Conficker, Emotet o Necurs) recurren a un **Domain Generation Algorithm (DGA)** (`MITRE ATT&CK T1568.002`). El malware y el atacante comparten una semilla (por ejemplo, la fecha del día) y generan cientos de dominios pseudoaleatorios (`xq7kmp9vz2rb.example`, `j4w8tc1qfn0h.example`). El atacante solo registra uno o dos al día; el resto falla con respuesta DNS **`NXDOMAIN`**.

### Señales estadísticas combinadas en `src/dga_detector.py`

1. **Entropía de Shannon ($H$):** mide el grado de aleatoriedad o "sorpresa" de los caracteres en la etiqueta principal del dominio (sin el TLD `.example`):
   $$H(X) = -\sum_{i} p(x_i)\log_2 p(x_i)$$
   - Palabras humanas en español o inglés repiten vocales y letras frecuentes (`bancocaribe` → $H \approx 3.10$, `portal` → $H \approx 2.58$, `cloud` → $H \approx 2.32$).
   - Cadenas pseudoaleatorias distribuyen los caracteres casi uniformemente (`xq7kmp9vz2rb` → $H \approx 3.59$, etiquetas de 16 caracteres → $H \ge 3.80$).

2. **Proporción de vocales (`vowel_ratio`):** en español e inglés las vocales representan entre el 35% y 50% de las letras; en dominios DGA alfanuméricos suelen caer por debajo del 15% (a menudo 0%).
3. **Racha máxima de consonantes (`max_consonant_streak`):** rara vez una palabra legítima supera 3 consonantes seguidas (`cdn-static` tiene 3); un DGA genera secuencias impronunciables de 5 a 12 consonantes consecutivas.
4. **Proporción de dígitos (`digit_ratio`) y longitud de etiqueta:** los dominios corporativos legítimos rara vez mezclan más de 20% de dígitos en etiquetas largas de 12–18 caracteres.
5. **Tasa `NXDOMAIN` a nivel de host:** un usuario normal genera ~2–5% de respuestas `NXDOMAIN` (errores de escritura o dominios vencidos). Un host infectado con DGA dispara la tasa por encima del **70%**, lo que permite correlacionar evidencia léxica + evidencia conductual de red.

> **Matiz realista de nuestro detector:** En el dataset sintético, la detección alcanza **100% de precisión** y **92.89% de recall a nivel de consulta individual** (64 de 900 cadenas DGA generadas al azar resultaron cortas o con varias vocales y quedaron justo debajo del umbral 60), pero alcanza **100% de recall y 100% de precisión a nivel de host comprometido** (`192.0.2.88` y `192.0.2.132`). En la vida real de un SOC, el objetivo operativo es identificar el **host infectado** sin falsos positivos.

---

## 4. ¿Por qué las Allowlists son críticas contra la fatiga de alertas?

Una red empresarial **está llena de tráfico legítimo altamente periódico**:
- Sincronización horaria **NTP** (`UDP/123`).
- Agentes de monitoreo y *health-checks* (`monitor.interno.example` sobre `HTTPS/443`).
- Verificación de actualizaciones de antivirus, agentes EDR, telemetría de SIEM y balanceadores de carga.

Si ejecutas un detector puramente matemático sin contexto de infraestructura, esos 5 pares legítimos de `monitor.interno.example` y `ntp.interno.example` obtendrán un `Beacon Score > 90` (porque tienen `CV ≈ 0.01` y payload constante) y saturarán al equipo SOC con falsos positivos (**alert fatigue**).

En este proyecto:
1. Mantuvimos tráfico periódico legítimo a propósito en el dataset sintético (2,159 flujos en 5 pares).
2. Aplicamos una **allowlist explícita y auditable** por IP/dominio interno (`192.0.2.250`, `192.0.2.251`, `monitor.interno.example`, `ntp.interno.example`).
3. En lugar de descartarlos silenciosamente, los registramos en una tabla separada (`ALLOWLISTED`) dentro del reporte HTML para que un analista senior pueda auditar que ningún atacante esté abusando de la lista blanca.

---

## 5. Comparativa: Este Detector en Python vs. RITA, Zeek y Suricata

| Herramienta | Capa / Enfoque Principal | Fortaleza Clave | Limitación / Rol Complementario |
| :--- | :--- | :--- | :--- |
| **Suricata** | IDS/IPS por firmas (DPI) | Bloqueo/alerta en tiempo real sobre patrones conocidos (JA3, reglas ET, payloads en texto claro). | Ciego si el C2 cifra con TLS válido y no coincide con una firma conocida. |
| **Zeek (antes Bro)** | Sensor de telemetría estructurada | Transforma tráfico crudo (PCAP/TAP) en logs enriquecidos (`conn.log`, `dns.log`, `ssl.log`). | Es un generador de telemetría; necesita analítica aguas abajo para detectar beaconing lento. |
| **RITA (Active Countermeasures)** | Threat Hunting estadístico sobre logs de Zeek | Estándar open-source para scoring de beacons (usa Bowley skewness, dispersión de intervalos y tamaño de datos), DNS largos y listas negras. | Requiere stack Zeek + MongoDB/ClickHouse; menos flexible para prototipado rápido o integración personalizada en pipelines Python. |
| **`detector-beaconing-red-python` (Este proyecto)** | Analítica estadística modular en Python | Transparente, interpretable, liviano (solo `numpy`/`pandas`), reproducible con tests y enfocado en demostrar el fundamento matemático detrás de herramientas como RITA. | Diseñado como motor analítico offline/batch de portafolio; en producción se alimentaría directamente desde `conn.log` y `dns.log` de Zeek o un SIEM. |

---

## 6. Nueve Preguntas y Respuestas (Q&A) para Entrevistas Técnicas

### 1. ¿Cómo explicas la diferencia entre detectar un C2 por firma (IDS) y detectarlo por análisis estadístico de beaconing?
**Respuesta:** Un IDS basado en firmas (como Suricata) busca coincidencias exactas de IOCs, encabezados HTTP sospechosos o huellas TLS conocidas; si el atacante cambia de infraestructura o cifra el canal con un certificado legítimo, la firma falla. El análisis estadístico de beaconing es **agnóstico al cifrado**: solo inspecciona metadatos de flujo (timestamps y tamaño de bytes) para identificar la regularidad mecánica del implante frente a la aleatoriedad humana.

### 2. ¿Por qué usaste el Coeficiente de Variación (`CV`) en vez de solo la desviación estándar?
**Respuesta:** La desviación estándar depende de la escala del intervalo. Un beacon cada 300s con ±10% de jitter tiene $\sigma \approx 18\text{s}$, diez veces mayor que uno cada 60s con ±5% ($\sigma \approx 1.7\text{s}$). Al dividir $\sigma / \mu$, el **CV** normaliza la dispersión y hace que cualquier beacon con jitter moderado quede por debajo de `0.15`, mientras que el tráfico humano Poisson/exponencial ronda `1.0` o más.

### 3. ¿Cómo se comportaría tu detector si el atacante introduce un jitter muy alto (por ejemplo, 50%) o pausas de sueño (*sleep*) en horas no laborales?
**Respuesta:** Un jitter del 50% incrementaría el `interval_cv` hacia `~0.29`, reduciendo el componente temporal, aunque el componente de consistencia de payload (`bytes_cv`) y persistencia seguirían aportando señal. Frente a pausas largas nocturnas, el **IQR relativo (`iqr_ratio`)** protege contra *outliers* extremos porque ignora el 25% superior e inferior de los intervalos. En producción, además se puede analizar la periodicidad por ventanas horarias o mediante Transformada Rápida de Fourier (FFT) / autocorrelación.

### 4. ¿Qué ocurre si un malware disfraza su C2 usando un servicio legítimo como DNS-over-HTTPS (DoH) o un servidor interno comprometido?
**Respuesta:** Si usa DoH hacia un proveedor público, las consultas DNS tradicionales desaparecen de `dns.log`, pero el **tráfico HTTPS periódico** sigue siendo visible en NetFlow/Zeek `conn.log` hacia la IP del resolvedor DoH. Si el atacante compromete un servidor en la *allowlist* (por ejemplo, `monitor.interno.example`), confiar ciegamente en la IP generaría un punto ciego; por eso las allowlists deben ser granulares (`src_ip + dst_ip + dst_port + perfil de bytes`) y auditarse periódicamente.

### 5. ¿Por qué no basta solo con la Entropía de Shannon para detectar dominios DGA?
**Respuesta:** Porque existen dominios legítimos con entropía relativamente alta (por ejemplo, subdominios CDN con hashes o identificadores de sesión como `d1a2b3c4.cloudfront.example`) y existen DGA basados en diccionarios (*wordlist DGA*, que combinan palabras reales como `blue-tiger-cloud.example`). Combinar entropía con **ratio de vocales, racha de consonantes, ratio de dígitos y tasa NXDOMAIN por host** reduce drásticamente los falsos positivos frente a entropía aislada.

### 6. ¿Qué es la tasa `NXDOMAIN` y por qué la calculas a nivel de host y no solo por dominio?
**Respuesta:** `NXDOMAIN` (*Non-Existent Domain*) indica que el dominio consultado no existe en el DNS. Un dominio DGA individual suele consultarse una sola vez; si miraras únicamente el dominio, sería un evento binario. Al agregar a **nivel de host**, observas el patrón de barrido: una estación infectada falla cientos de resoluciones distintas en 24 horas (en nuestro escenario >70% `NXDOMAIN`), algo extremadamente anómalo frente al ~2–6% de un usuario corporativo.

### 7. En tus métricas de DGA el Recall por consulta fue 92.89%, pero el Recall por host fue 100%. ¿Es eso un problema o un buen resultado?
**Respuesta:** Es un excelente resultado desde el punto de vista operativo de un SOC. En caza de amenazas priorizamos **precisión muy alta (0% falsos positivos)** para no ahogar a los analistas. Aunque un 7% de cadenas DGA individuales queden justo por debajo del umbral por azar estadístico, cada host infectado consulta cientos de dominios al día, por lo que detectar >400 dominios sospechosos con 0 falsos positivos garantiza identificar el 100% de los endpoints comprometidos.

### 8. ¿Qué medidas de seguridad de código (DevSecOps) aplicaste en el propio detector?
**Respuesta:** Tres controles concretos: (1) **Escape estricto anti-XSS** (`html.escape(..., quote=True)`) en el generador de reportes HTML, validado por una prueba automatizada con payloads `<script>` e `<img>`, ya que un atacante podría inyectar código malicioso en un nombre de dominio DNS para atacar la consola del analista SOC; (2) uso de `numpy.random.default_rng` y cero `assert` en código de producción para pasar **Bandit SAST (`-ll`)** con cero hallazgos; y (3) ejecución automática en **GitHub Actions CI** con `permissions: contents: read` y **Dependabot**.

### 9. ¿Cómo llevarías este prototipo a un entorno empresarial real?
**Respuesta:** Reemplazaría el generador sintético por ingestión real de logs **Zeek (`conn.log`, `dns.log`)** o NetFlow/IPFIX desde un SIEM/Data Lake (Elastic, Sentinel o Splunk), ejecutando el scoring en ventanas móviles (p. ej. 24h y 7 días), enriqueciendo las alertas con reputación de IP/ASN, certificados JA3/JA4 y enviando hallazgos `CRITICAL`/`HIGH` mediante webhooks a una plataforma SOAR/ticketing (TheHive o Jira) con playbooks de contención EDR.
