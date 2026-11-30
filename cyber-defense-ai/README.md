# Cyber-Defense AI — Sistema Experto de Inferencia Heurística (SOC)

Proyecto de la materia **Inteligencia Artificial** — Tecnológico Nacional de México, Campus Monclova.

- **Alumno:** Juan Diego Almaguer Tolentino (`I22050319`)
- **Docente:** Homero Zertuche

## Estructura del Proyecto

- `server.py` — Servidor HTTP en Python (sin dependencias externas) que sirve la aplicación web y expone la API del Motor de Inferencia (`/api/analyze`, `/api/rules`, `/api/remediate`, `/api/logs`).
- `inference_engine.py` — Motor de inferencia con encadenamiento hacia adelante (*Forward Chaining*), memoria de trabajo (*Working Memory*), base de conocimientos con reglas `SI ... ENTONCES` y cálculo de Factores de Certeza estilo MYCIN.
- `static/index.html` — Interfaz gráfica del Centro de Operaciones (SOC) basada en el boceto de diseño.
- `static/styles.css` — Estilos oscuros de alta visibilidad para consola SOC y dashboard en tiempo real.
- `static/app.js` — Lógica interactiva del dashboard, gráficas SVG en tiempo real, consola del motor de inferencia, carga de logs y remediación en 1 clic.
- `sample_logs/` — Archivos de ejemplo (`auth_bruteforce.log`, `sqli_web.csv`, `portscan_zeek.log`) para probar el análisis de logs.

## Cómo ejecutar

```bash
python server.py
```

Luego abre en tu navegador: `http://localhost:8080`
