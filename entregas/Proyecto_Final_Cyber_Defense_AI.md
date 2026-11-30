# Tecnológico Nacional de México — Campus Monclova
**Materia:** Inteligencia Artificial  
**Alumno:** Juan Diego Almaguer Tolentino | **Matrícula:** I22050319  
**Docente:** Homero Zertuche  
**Documentación Completa del Proyecto (Avance 2 y Entrega Final)**

---

## 1. Datos Generales del Proyecto (Etapa 1 y 2)

### Nombre del Proyecto
**Cyber-Defense AI: Sistema Experto de Inferencia Heurística para Análisis de Amenazas en un SOC**

### Objetivo General
Desarrollar un Sistema Experto interactivo basado en reglas de producción (`SI ... ENTONCES`), encadenamiento hacia adelante (*Forward Chaining*) y factores de certeza estilo MYCIN, capaz de analizar eventos de red y archivos de registro (*logs*) en tiempo real para diagnosticar amenazas de ciberseguridad, explicar el razonamiento aplicado y sugerir acciones de remediación inmediata para analistas de un Centro de Operaciones de Seguridad (SOC).

### Introducción
En los entornos corporativos actuales, los Centros de Operaciones de Seguridad (SOC) procesan cientos de miles de eventos diarios provenientes de firewalls, sistemas de detección de intrusos (IDS/IPS) y servidores de autenticación. El volumen y la velocidad de estas alertas generan fatiga en los analistas y retrasan la respuesta ante incidentes críticos como ataques de fuerza bruta, escaneos de puertos o inyecciones SQL.

**Cyber-Defense AI** aplica los fundamentos de la Inteligencia Artificial Simbólica y los Sistemas Expertos para asistir al analista humano. A diferencia de una caja negra estadística, el sistema separa explícitamente la **Base de Conocimientos** (reglas heurísticas del dominio de ciberseguridad) del **Motor de Inferencia** (*Forward Chaining*), incorporando un **Subsistema de Explicación** que muestra la regla exacta disparada, la evidencia evaluada y el **Factor de Certeza MYCIN** del diagnóstico, garantizando transparencia y auditabilidad en cada decisión.

---

## 2. Explicación de la Interfaz Gráfica (Avance 1 y Diseño Final)

1. **Barra Superior:** Muestra el identificador del sistema (`Cyber-Defense AI`), el estado del motor (*Motor Forward Chaining Activo*), métricas en vivo (*Latencia*, *Reglas Activas*, *Nodos*), el botón **Simular Ataque** y el perfil del analista (`Juan Diego A. · SOC L2`).
2. **Menú Lateral (Izquierda):** Permite navegar por las 7 vistas del sistema: *Monitor e Inferencia*, *Centro de Mando*, *Base de Reglas*, *IA Híbrida (U3 + U4)*, *Historial de Amenazas*, *Telemetría y Logs* y *Nodos y Sensores*, además del resumen del núcleo experto y sincronización.
3. **Panel Superior Visual (Bento Grid):** Integra tres módulos clave de observación rápida:
   - **Postura de Seguridad:** Medidor radial (gauge SVG) del porcentaje de riesgo y contadores de amenazas (*Mitigadas*, *Alertas*, *Críticas*, *Eventos Hoy*).
   - **Topología de Red en Vivo:** Diagrama de nodos críticos (`Firewall Edge`, `WAF Web`, `SRV-SSH`, `DB-Core`) que resalta en rojo el nodo bajo ataque y en verde tras mitigarlo.
   - **Tráfico y Anomalías:** Gráfica SVG de ancho de banda con detección visual de picos anómalos.
4. **Panel de Reglas Aplicadas y Distribución por Vector (Centro-Izquierda):** Lista el estado de las reglas (`DISPARADA`, `SUPERADA`, `OBSERVANDO`) y barras porcentuales por vector de ataque (*Fuerza Bruta SSH*, *DDoS*, *Inyección SQL*, *Escaneo de Puertos*).
5. **Centro de Diagnóstico Heurístico (Derecha):** Muestra el diagnóstico en formato de **pipeline de 4 pasos** (`01 · Memoria de Trabajo`, `02 · Forward Chaining`, `03 · Clasificador MLP`, `04 · Remediación`), barras comparativas de **Certeza MYCIN** vs **Score Red MLP**, evidencia y fórmula `SI ... ENTONCES`, inspector JSON de Memoria de Trabajo, botones de mitigación y barra inferior con pruebas rápidas y carga de archivos (`Subir Log`).

---

## 3. Etapa de Codificación: Explicación General del Código (Segundo Avance — Unidad 3)

El proyecto fue desarrollado con arquitectura modular web (HTML5, CSS3 y JavaScript ES6+) sin dependencias externas obligatorias, lo que permite ejecutarlo directamente abriendo `index.html` en cualquier navegador moderno y probar el motor mediante Node.js (`node --test`).

### 3.1 `engine.js` — Motor de Inferencia y Base de Conocimientos
Es el núcleo de Inteligencia Artificial del proyecto. Contiene:
- **`DEFAULT_RULES` (Base de Conocimientos):** Arreglo de reglas de producción (`R-802`, `R-104`, `R-330`, `R-415`, `R-520`, `R-901`). Cada regla define su condición lógica, su fórmula legible `SI ... ENTONCES`, su Factor de Certeza (`cf`), severidad y acciones de remediación.
- **`extractFacts(rawInput)` (Memoria de Trabajo):** Analiza el texto o archivo de log ingresado mediante expresiones regulares para extraer hechos estructurados: IP origen/destino, puerto, protocolo, número de intentos fallidos, peticiones por segundo y firmas de ataque (`UNION SELECT`, `nmap`, `failed password`, etc.).
- **`runForwardChaining(rawInput, customRules)` (Motor de Inferencia):** Ejecuta un ciclo iterativo de **encadenamiento hacia adelante** en múltiples pasadas. En la primera pasada evalúa los hechos iniciales; si una regla se dispara, agrega nuevos hechos consecuentes a la Memoria de Trabajo (por ejemplo, `reconocimiento_activo = true` y `ataque_fuerza_bruta = true`), permitiendo que en la segunda pasada se dispare la regla de correlación multi-vector `R-901`.
- **`combineCertaintyFactors(cf1, cf2)`:** Implementa la fórmula clásica de MYCIN ($CF_{\text{comb}} = CF_1 + CF_2 \cdot (1 - CF_1)$) para calcular la certeza global cuando múltiples reglas convergen.

### 3.2 `index.html` — Estructura de la Aplicación SOC
Define la estructura semántica de la interfaz: la barra superior de estado, el menú lateral con las 7 secciones operativas, la vista principal (*Postura de Seguridad*, *Topología de Red*, *Gráfica de Tráfico*, *Reglas Aplicadas* y *Centro de Diagnóstico Heurístico*) y las vistas secundarias.

### 3.3 `styles.css` — Diseño Visual y Tema SOC
Implementa una interfaz oscura profesional de grafito neutro (estilo Datadog/Linear) usando variables CSS, CSS Grid y Flexbox, con sistema unificado de botones, iconos vectoriales SVG y contraste optimizado para lectura rápida.

### 3.4 `app.js` — Controlador de Interfaz y Tiempo Real
Conecta la interfaz gráfica con `engine.js` y `ai_modules.js`:
- Administra el estado de la sesión (contadores de eventos, amenazas neutralizadas, críticas, historial de incidentes y serie temporal de tráfico).
- Renderiza dinámicamente el medidor radial de riesgo, la topología de red interactiva, la gráfica SVG de picos de tráfico y el grafo SVG de la Red Neuronal MLP.
- Procesa la carga de archivos de logs mediante `FileReader`, ejecuta el motor de inferencia y construye las tarjetas de diagnóstico con pipeline de 4 pasos y botones de remediación funcionales.
- Permite crear y activar/desactivar reglas desde la pestaña *Base de Reglas*, alternar la depuración (*Forward Chaining*) y exportar la traza en JSON.

### 3.5 `ai_modules.js` — IA Híbrida Neuro-Simbólica (Unidades 3 y 4)
Integra los paradigmas de las Unidades 3 y 4 dentro del mismo proyecto:
- **`runGeneticOptimization(options)` (Unidad 3 — Algoritmo Genético):** Evoluciona una población de 24 cromosomas `[sshMaxFailures, ddosMaxRps, scanMinPorts]` durante 25 generaciones usando selección por torneo, cruce uniforme, mutación y elitismo para maximizar la precisión (*fitness*) frente a eventos etiquetados. Los umbrales óptimos encontrados pueden aplicarse en vivo al Motor de Inferencia.
- **`predictNeuralAnomaly(features)` (Unidad 4 — Red Neuronal MLP 4-4-1):** Perceptrón Multicapa con 4 entradas normalizadas, capa oculta de 4 neuronas con activación **ReLU** y neurona de salida **Sigmoide** que calcula la probabilidad de anomalía (`0% - 100%`) y se muestra junto al Factor de Certeza MYCIN en cada diagnóstico.

### 3.6 `engine.test.mjs` — Pruebas Unitarias Automatizadas
Archivo de pruebas con `node:test` que verifica el disparo de reglas individuales (`R-802`, `R-415`), el encadenamiento multi-pasada (`R-901`), la fórmula MYCIN, la creación de reglas personalizadas, la convergencia del Algoritmo Genético, la clasificación del MLP y la integridad de IDs del DOM (**8/8 pruebas aprobadas**).

---

## 4. Guía para la Presentación Final (1 y 2 de Diciembre de 2026)

Para la revisión presencial con el docente puedes seguir este orden (5–7 minutos):
1. **Contexto (1 min):** Explica qué problema resuelve *Cyber-Defense AI* (saturación de alertas en un SOC) y por qué usa un **Sistema Experto** (explicabilidad, auditoría de reglas `SI...ENTONCES` y Factor de Certeza MYCIN, sin alucinaciones).
2. **Arquitectura de IA (1 min):** Muestra en la pestaña **Base de Reglas** cómo están separadas las reglas de conocimiento del motor de inferencia y desactiva/activa una regla en vivo.
3. **Demo en vivo — Caso 1 (Fuerza Bruta SSH):** Muestra el diagnóstico inicial del puerto `22` en `192.168.1.15` (`R-802`, Certeza MYCIN `96.8%`), observa el nodo en rojo en la **Topología de Red** y haz clic en **"Aislar IP en Firewall"** para demostrar cómo baja el riesgo y cambia el nodo a mitigado.
4. **Demo en vivo — Caso 2 (Carga de Logs):** Haz clic en **Subir Log** y selecciona `sample_logs/auth_bruteforce.log` para demostrar la extracción automática de hechos desde un archivo real.
5. **Demo en vivo — Caso 3 (Encadenamiento Multi-Pasada + Memoria de Trabajo):** Haz clic en el botón rápido **Ataque Multi-Etapa** (o escribe `Escaneo de puertos nmap detectado y luego 30 intentos fallidos SSH puerto 22 hacia 192.168.1.15`), muestra en el pipeline cómo se disparan `R-330` y `R-802` en Pasada 1 y `R-901` en Pasada 2, y abre **Ver Memoria de Trabajo**.
6. **Demo en vivo — Caso 4 (Simulador de Ataques y Regla Personalizada):** Usa el botón **Simular Ataque** arriba a la derecha y crea una regla en vivo en **Base de Reglas** (ej. palabra clave `rdp`).
7. **Demo en vivo — Caso 5 (IA Híbrida U3 + U4):** Entra a la pestaña **IA Híbrida (U3 + U4)**, ejecuta **Evolucionar Población** para mostrar la gráfica de *fitness* del Algoritmo Genético, aplica los umbrales al motor y mueve los *sliders* para ver activarse el grafo de la Red Neuronal MLP.
