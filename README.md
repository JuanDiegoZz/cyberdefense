# Cyber-Defense AI (`cyberdefense`)

Proyecto de la materia **Inteligencia Artificial** — Tecnológico Nacional de México, Campus Monclova.

- **Alumno:** Juan Diego Almaguer Tolentino (`I22050319`)
- **Docente:** Homero Zertuche

## Contenido del Repositorio

- [`cyber-defense-ai/`](./cyber-defense-ai/index.html) — Aplicación web funcional del **Sistema Experto Neuro-Simbólico SOC**:
  - **Unidad 2:** Motor de Inferencia con Encadenamiento Hacia Adelante (*Forward Chaining*), Base de Reglas `SI ... ENTONCES` y Factor de Certeza MYCIN (`engine.js`).
  - **Unidad 3:** Optimizador de umbrales con **Algoritmo Genético** (`ai_modules.js`).
  - **Unidad 4:** Clasificador de anomalías mediante **Red Neuronal MLP 4-4-1** (`ai_modules.js`).
  - Interfaz visual con medidor de postura de riesgo, topología de red en vivo, gráfica de tráfico, simulador de ataques, carga de logs y pruebas unitarias (`engine.test.mjs`).
- [`entregas/`](./entregas/) — Investigaciones documentales en inglés (Unidades 3 y 4) y documentación completa del proyecto en Markdown y HTML imprimible a PDF.

## Cómo ejecutar

1. Abre `cyber-defense-ai/index.html` en cualquier navegador web moderno (o habilita GitHub Pages para abrir `/cyber-defense-ai/`).
2. Para correr las pruebas unitarias automatizadas (8/8):
   ```bash
   node --test cyber-defense-ai/engine.test.mjs
   ```
