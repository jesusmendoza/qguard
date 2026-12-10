# Roadmap de Ejecución — Startup PQC

Este documento define el camino práctico para pasar de **cero** a **primer producto terminado con usuarios reales**, respetando nuestras restricciones (sin equipo de ventas, sin red previa).

---

## Paso 0: Alineación con Roberto (Semana 1 — En paralelo al MVP)

Antes de lanzar públicamente o formar sociedad formal, dejar claros 3 puntos en una **Hoja de Intenciones** sencilla (documento interno firmado):
1. **Dedicación y roles:** Horas semanales reales de cada uno y quién toma decisiones de producto/código vs. dirección científica.
2. **Equity y *Vesting*:** Esquema estándar de 4 años con 1 año de *cliff* (evita conflictos si alguno cambia de planes al inicio).
3. **Propiedad Intelectual (IP) y marco UNAM:**
   * Todo el código y metodología se desarrollan **fuera de horario laboral universitario y sin usar recursos/equipos de la UNAM**.
   * Revisar compatibilidad con su plaza académica antes de constituir la empresa o aplicar a aceleradoras.

*(Nota: No constituir empresa todavía; primero validar el producto y tracción).*

---

## Fase 1: Construcción del MVP (Semanas 1–4)
**Objetivo:** Tener un escáner CLI + GitHub Action funcional, rápido y útil en < 5 minutos.

### Qué debe hacer el MVP (alcance estricto)
1. **Escaneo de Código y Dependencias (Static Analysis + CBOM básico):**
   * Detectar uso de algoritmos vulnerables a computación cuántica en repositorios (Python, JS/TS, Go, Java, archivos de configuración): `RSA`, `ECDSA`, `ECDH`, `DSA`, `DH`, curvas clásicas (`secp256r1`, `secp256k1`, etc.).
   * Detectar certificados y llaves locales (`.pem`, `.crt`, `.key`, `.p12`) y reportar algoritmo + tamaño de llave.
   * Detectar mal uso de aleatoriedad no criptográfica en contextos sensibles (`random` de Python, `Math.random`, etc.).
2. **Escaneo de Endpoints TLS Externos:**
   * Dado un dominio (`ejemplo.com`), inspeccionar versión de TLS, algoritmo de firma del certificado y grupos de intercambio de llaves soportados (verificar si soporta esquemas híbridos PQC como `X25519MLKEM768`).
3. **Motor de Reporte y Priorización:**
   * Salida en terminal clara (colores/tablas).
   * Exportación en **JSON (formato CBOM simplificado)** y **Markdown** (para comentar automáticamente en Pull Requests).
   * Nivel de riesgo justificado (Crítico / Alto / Medio / Bajo) + recomendación concreta de migración (ej. OpenSSL 3.5+, `liboqs`, esquemas híbridos).

### Stack sugerido para velocidad (tú + yo)
* **Lenguaje:** **Python** (máxima velocidad de desarrollo, ecosistema enorme en `cryptography`, `ast`, `tree-sitter`, `rich`, `typer` / `click`). *Alternativa si preferimos binario único sin dependencias: Go.*
* **Empaquetado:** `pip` / `uv` + imagen **Docker** ligera + `action.yml` para **GitHub Marketplace**.

### Entregables por semana
* **Semana 1:** Estructura del repo + módulo de escaneo de certificados/TLS + módulo AST/regex para código Python/JS.
* **Semana 2:** Módulo de entropía/PRNG + generador de reportes (CLI + Markdown + JSON CBOM) + suite de tests con repos de prueba.
* **Semana 3:** Empaquetado como **GitHub Action** + Docker + README impecable en inglés (con badge, GIF/captura de salida y guía de 3 pasos).
* **Semana 4:** Prueba en 10–20 repositorios *open-source* populares (para pulir falsos positivos y recolectar estadísticas reales para el lanzamiento).

---

## Fase 2: Lanzamiento y Tracción Orgánica — PLG (Mes 2)
**Objetivo:** Conseguir los primeros 100–500 usuarios/estrellas reales sin hacer llamadas en frío.

1. **Publicar en GitHub Marketplace y PyPI.**
2. **Post técnico con datos reales ("Benchmark de preparación cuántica"):**
   * Analizar 100 dominios o repositorios públicos conocidos (anonimizados o públicos) y publicar los hallazgos: *"Escaneamos X repos/dominios públicos: el Y% sigue expuesto a Harvest Now, Decrypt Later y menos del Z% soporta intercambio híbrido PQC"*.
3. **Canales de distribución:**
   * Hacker News (*Show HN*).
   * Reddit (`r/netsec`, `r/devops`, `r/cybersecurity`, `r/python`).
   * LinkedIn técnico (tú y Roberto publicando el análisis desde el ángulo científico + ingeniería).
4. **Capturar feedback:** Abrir GitHub Discussions/Issues y medir qué piden los usuarios (¿soporte para Java/C#? ¿escaneo de AWS/GCP? ¿integración con Jira?).

---

## Fase 3: Monetización y Escala (Mes 3+)
**Objetivo:** Convertir tracción técnica en negocio invertible.

1. **Capa Cloud / SaaS (*Open-Core*):**
   * Mientras el CLI es gratis para un repo, el Dashboard Cloud permite conectar toda una organización de GitHub/GitLab, monitorear cambios diarios, generar reportes de cumplimiento (NIST/PCI) para auditores y enviar alertas.
2. **Aplicar a Aceleradoras / *Venture Builders*:**
   * Con el producto vivo, usuarios activos y métricas de GitHub, aplicar a **Platanus Ventures**, **Techstars**, **Antler** o convocatorias *deep-tech* para resolver contactos corporativos y levantamiento de capital.
3. **Constitución legal:** Formalizar la sociedad (SAS o SAPI en México, o Delaware C-Corp si el foco es inversión global/EE. UU.) justo antes de cobrar o entrar a aceleradora.

---

## Siguiente paso inmediato
Definir el nombre provisional del proyecto/herramienta y empezar la **Semana 1 del MVP** creando la estructura base del código en esta misma carpeta.
