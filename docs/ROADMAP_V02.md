# `qguard-pqc` — Roadmap v0.2.0+ (Hardening, Entropía y Confianza)

**Objetivo:** Convertir `qguard-pqc` en el escáner PQC + Entropía más confiable y fácil de usar en CI/CD.

## Hito v0.2.0 — Estándares y Cobertura Backend
1. **Salida SARIF (`--format sarif`):** Integración nativa con la pestaña *Security → Code Scanning* de GitHub.
2. **Soporte Go y Java (`tree-sitter`):**
   * Go: `crypto/rsa`, `crypto/ecdsa`, `crypto/tls`, `math/rand` en contextos sensibles.
   * Java: `KeyPairGenerator`, `Signature`, `Cipher`, `java.util.Random`.
3. **Pulir `scan-tls`:**
   * Reintento automático con `www.<host>` cuando el dominio raíz no responde handshake TLS.
   * Reporte explícito de TLS Alerts y cipher suites débiles en TLS 1.2.

## Hito v0.3.0 — Diferenciador de Entropía (#3)
4. **Nuevo comando `qguard scan-entropy <archivo|stdin>`:**
   * Estimadores de *min-entropy* inspirados en **NIST SP 800-90B** (MCV, Collision, Compression/t-Tuple).
   * Detección de sesgos y correlaciones seriales en streams de tokens, llaves o RNGs.
   * Reporte en terminal + JSON.

## Hito v0.4.0 — Calibración en Producción
5. **Benchmark en 15–20 repositorios *open-source* reales** (FastAPI, Django, Express, Gin, Spring) para medir y reducir falsos positivos a <5%.
