# Startup PQC — Estrategia y Conclusiones Iniciales

> **Fecha de inicio:** 9 de diciembre de 2026  
> **Ubicación del proyecto:** `/home/armando/Dropbox/personales/pqc-startup`

---

## 1. Perfil de Fundadores y Ventaja Competitiva

| Área | Armando | Dr. Roberto Zamora |
| :--- | :--- | :--- |
| **Base científica** | Físico estadístico (materia condensada blanda) | Físico e investigador en computación cuántica y sistemas de muchos cuerpos (UNAM / colab. Aalto) |
| **Experiencia aplicada** | ML, Data e Ingeniería de TI en producción | Optimización de circuitos y algoritmos cuánticos, dispositivos cuánticos reales |
| **Rol natural en la startup** | Producto, Arquitectura de Software/Datos, MVP, Distribución PLG | Dirección Científica, Modelos de Amenaza Cuántica, Estándares PQC y Validación Técnica |

### Ventaja injusta (*Unfair Advantage*)
En ciberseguridad y tecnologías cuánticas abunda el marketing sin sustento. Nuestro diferenciador es unir **rigor físico-matemático real** (entender las limitaciones físicas del hardware NISQ, profundidad de circuitos, y estadística de entropía) con **ingeniería de software moderna** lista para producción.

---

## 2. Conclusiones Estratégicas (Por qué elegimos este camino)

### Restricciones reales asumidas
1. **No sabemos vender (B2B corporativo tradicional).**
2. **No tenemos red de contactos en banca/CISOs.**

### Decisión clave: Product-Led Growth (PLG) / *Developer-First*
Descartamos iniciar como consultora tradicional B2B en LATAM (ciclos lentos, dependientes de relaciones y política corporativa). En su lugar, apostamos por construir un **producto de autoservicio escalable**, distribuido globalmente (inglés + español) donde los desarrolladores y equipos de DevSecOps lo prueben en menos de 5 minutos sin hablar con un vendedor.

### Modelo elegido para el primer producto: **Opción 1 — Herramienta *Open-Core* DevSecOps para Criptografía Post-Cuántica (PQC)**
* **Por qué gana como primer producto:**
  * **Urgencia real:** Los estándares del NIST ya están publicados (ML-KEM / FIPS 203, ML-DSA / FIPS 204, SLH-DSA / FIPS 205) y el riesgo *Harvest Now, Decrypt Later* obliga a migrar sistemas con datos de larga vida útil.
  * **Valor verificable en 60 segundos:** El usuario corre el CLI o GitHub Action en su repositorio/dominio y ve de inmediato dónde está expuesto (RSA, ECC, TLS sin soporte híbrido, librerías vulnerables).
  * **Distribución gratuita integrada:** GitHub Marketplace, PyPI, Docker Hub, Hacker News, Reddit y blogs técnicos.
  * **Modelo de monetización probado (*Open-Core*):** Motor CLI/Action gratuito y *open-source* $\rightarrow$ Plataforma Cloud/Enterprise de pago (dashboard multi-repositorio, historial de cumplimiento, alertas en Slack/Jira, reportes ejecutivos).

### Nuestro toque único dentro del escáner
Para no ser "otro escáner genérico de regex":
1. **Priorización realista de riesgo cuántico (Roberto):** Clasificar hallazgos según tamaño de llave, tipo de dato/exposición y estimación física real de recursos cuánticos necesarios para romperlo.
2. **Auditoría de entropía y aleatoriedad (Armando):** Detectar en el código uso de generadores pseudoaleatorios débiles o no criptográficos (`random`, `Math.random`, semillas fijas) en generación de tokens/llaves, con base en física estadística.

---

## 3. Visión a Mediano Plazo (Después del MVP)
* **Aceleradora / *Venture Builder*:** Con el primer producto terminado y métricas de adopción reales (estrellas en GitHub, descargas, instalaciones de la GitHub Action), aplicar a programas como **Platanus Ventures**, **Techstars**, **500 Global** o esquemas de *spin-off* para conseguir red de contactos, mentoría comercial y capital.
* **Expansión (Fase futura):** Con clientes corporativos adentro, abrir líneas de mayor margen como auditorías avanzadas de entropía (NIST SP 800-90B/800-22) o soluciones *Quantum-Inspired* (redes de tensores / Monte Carlo aplicado a ML y optimización).
