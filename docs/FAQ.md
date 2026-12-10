# Preguntas Frecuentes (FAQ) — `qguard`

---

### 1. ¿Cómo funciona? ¿La instalo y ya?
**Sí, la instalas y listo.** No requiere crear cuentas, ni configurar servidores, ni llaves de API, ni enviar tu código a la nube.

En la práctica son dos pasos:
1. **Instalar** la herramienta en tu máquina o entorno de CI/CD.
2. **Ejecutar un solo comando:**
   * `qguard scan-path .` para revisar tu carpeta o repositorio (código, certificados, llaves y dependencias).
   * `qguard scan-tls tudominio.com` para revisar si tu servidor web ya soporta protección post-cuántica.

En segundos obtienes tu calificación de **0 a 100** y la lista priorizada de qué actualizar.

---

### 2. ¿Cómo se hacen esos reportes? ¿Usan IA?
**No, no usan IA.** Los reportes son **100% deterministas**:
1. El escáner inspecciona directamente los certificados reales, la conexión TLS en vivo, la estructura del código y las dependencias.
2. Un motor de reglas fijas basadas en estándares del NIST y modelos físicos (Shor/Grover) asigna el nivel de riesgo y la recomendación de migración.
3. Un formateador genera la tabla en pantalla, el reporte en Markdown o el JSON estructurado.

Esto garantiza **cero alucinaciones**, resultados idénticos y auditables en cada corrida, y privacidad total (tu código nunca sale de tu máquina).

---

### 3. ¿Esto ya existe en el mundo o es nuevo?
**La categoría ya existe, pero el enfoque es distinto.**
* **Lo que ya existe:** Plataformas empresariales pesadas y caras (pensadas para grandes bancos/gobiernos con contratos y consultores) o scripts básicos que buscan palabras clave y generan muchas falsas alarmas.
* **Lo que aporta `qguard`:** Una herramienta ligera, gratuita al inicio y pensada para desarrolladores (*Product-Led Growth*), que combina análisis estructural sin ruido, sonda TLS PQC independiente del sistema operativo, auditoría contextual de entropía/aleatoriedad y priorización basada en física cuántica real.

---

### 4. ¿A qué nicho se refiere y qué es exactamente lo que aporta frente a lo que ya existe?
* **El nicho:** Equipos de ingeniería y DevSecOps en **startups, SaaS y empresas medianas** (especialmente en fintech, healthtech y software B2B) que **no pueden ni quieren pagar decenas de miles de dólares al año** por plataformas Enterprise (como SandboxAQ, Keyfactor o Venafi), pero que ya necesitan responder a clientes, auditores o estándares (SOC2, ISO 27001, PCI) sobre su exposición post-cuántica.
* **Qué aporta exactamente:**
  1. **Autoservicio en 5 minutos (PLG):** Se instala y corre en un comando o en GitHub Actions sin hablar con ventas ni contratar consultores.
  2. **Señal limpia sin ruido:** Analiza la estructura real del código (AST) y separa producción de pruebas para no llenar al equipo de falsas alarmas.
  3. **Sonda TLS PQC propia:** Verifica si tus servidores ya soportan intercambio híbrido post-cuántico (`X25519MLKEM768`) sin depender de librerías modernas en tu sistema operativo.
  4. **Entropía + rigor físico:** Detecta generación predecible de llaves/tokens (`random` / `Math.random` en flujos sensibles) y prioriza riesgos según el costo cuántico real (Shor vs. Grover y *Harvest Now, Decrypt Later*).

---

### 5. ¿Esto es un "mashup" de otras herramientas?
**No.** Un *mashup* sería simplemente ejecutar herramientas externas (`openssl`, `grep`, etc.) por debajo y pegar sus resultados.
* **`qguard` tiene motor propio:**
  * La sonda TLS PQC construye y lee los paquetes de red (`ClientHello` / `ServerHello`) en código propio, sin depender de `openssl`.
  * Los analizadores de código recorren el árbol sintáctico (AST) para entender contexto y evitar falsas alarmas.
  * El motor de riesgo cuántico y el modelo de reporte CBOM son propios.
* Solo usa librerías base de la industria (como `cryptography` para leer certificados o `tree-sitter` para leer JavaScript/TypeScript), igual que cualquier producto de ciberseguridad profesional.

---

### 6. ¿Qué tan confiable es?
* **En lo que ya cubre hoy (v0.1), es altamente confiable y determinista:** No inventa ni adivina (cero IA); si detecta una llave RSA-2048, un `MD5` o que un servidor no negocia `X25519MLKEM768`, es un hecho verificable en el código, certificado o paquete de red.
* **Sus límites actuales (siendo transparentes):**
  1. **Lenguajes:** Hoy analiza código Python y JavaScript/TypeScript (aún no Go, Java o C#).
  2. **Alcance estático:** Revisa código, certificados, dependencias y TLS externo; no inspecciona tráfico interno ni módulos físicos (HSM).
  3. **Código de terceros dentro del repo:** Si un proyecto incluye un framework completo copiado en su carpeta (como `web2py` en `panque`), también lo escanea salvo que se excluya.

---

### 7. ¿Cómo se lo explicarías a un CTO?
Como CTO, el problema no es si vas a migrar a criptografía post-cuántica (NIST FIPS 203/204 ya están publicados), sino **dónde estás expuesto hoy** sin frenar a tus equipos con herramientas Enterprise pesadas:

* **Qué es `qguard` en tu stack:** Un CLI determinista (cero IA, tu código nunca sale de tu red/CI) que audita en segundos tus repositorios (Python AST + JS/TS `tree-sitter`), certificados (`.pem/.crt/.key`), manifiestos de dependencias y endpoints TLS en vivo.
* **Por qué tus ingenieros no lo van a odiar:**
  1. **Sin ruido de regex:** Entiende contexto sintáctico y degrada automáticamente hallazgos en `tests/`.
  2. **Sonda TLS independiente:** Construye su propio `ClientHello` para detectar `X25519MLKEM768` (`0x11ec`), así que funciona en cualquier runner de CI aunque no tenga OpenSSL 3.5+.
  3. **Listo para CI/CD:** Emite JSON alineado a CycloneDX 1.6 CBOM, Markdown para comentar Pull Requests y exit codes configurables (`--fail-on high`).
  4. **Bonus de seguridad clásica:** Detecta PRNGs no criptográficos (`random`, `Math.random`, semillas fijas) en flujos sensibles de tokens, sesiones o llaves.

---

### 8. Se oye muy completo y se construyó en minutos, ¿cómo es posible?
Porque aplicamos **alcance quirúrgico y buena arquitectura**:
1. **Recorte estricto:** No construimos todavía un dashboard web, ni 15 lenguajes, ni integraciones con Slack/Jira; solo el motor central (certificados, TLS, Python AST, JS/TS `tree-sitter`, dependencias y motor de riesgo).
2. **Piezas probadas:** Nos apoyamos en infraestructura estándar (`ast` nativo, `cryptography`, `tree-sitter`, `typer`, `rich`) en lugar de reinventar parsers.
3. **Esquema único:** Todos los escáneres hablan el mismo formato (`RawFinding` → `EvaluatedFinding`), así que agregar uno nuevo toma minutos.

*Lo que sí toma semanas (y es donde se gana el mercado) es calibrarlo contra decenas de repositorios reales, empaquetarlo en GitHub Marketplace/PyPI y construir la capa Cloud/Enterprise.*

---

### 9. ¿Cómo se lo explicarías a un Desarrollador Jr?
Piensa en `qguard` como un **linter de seguridad** (parecido a `ruff` o `eslint`), pero enfocado en cifrado y llaves:
* **Qué revisa:** Te avisa si en tu proyecto estás usando algoritmos viejos que en el futuro se podrán romper (como `RSA`, `MD5` o `SHA-1`) o si cometiste el error clásico de usar `random` / `Math.random()` para generar tokens, OTPs o contraseñas.
* **Cómo lo usas:** Corres `qguard scan-path .` en tu carpeta y te muestra la **línea exacta** donde está el problema y **con qué reemplazarlo** (por ejemplo: *"usa `secrets` en Python en lugar de `random`"*).
* **Por qué te sirve:** No necesitas saber física cuántica ni criptografía avanzada; te ayuda a detectar estos errores antes de abrir un Pull Request.

---

### 10. ¿Cómo se lo explicarías a un Desarrollador Sr (no experto en seguridad)?
Como Sr, seguramente ya viste herramientas de seguridad que llenan el CI de falsas alarmas con `grep`. `qguard` está diseñado para evitar eso:
* **AST real, no regex:** Parsea el árbol sintáctico (Python `ast`, JS/TS `tree-sitter`) y distingue contexto: por ejemplo, `random.choice()` en lógica de UI se ignora, pero en `generate_session_token()` se marca; y los certificados en `tests/` se degradan a `LOW` para no romper tu build.
* **Sonda TLS sin dependencias del sistema:** Envía su propio `ClientHello` en Python puro para verificar si tu endpoint ya negocia `X25519MLKEM768`, sin importar qué versión de OpenSSL tenga tu contenedor.
* **Integración limpia en CI:** Un comando (`qguard scan-path . --format markdown --fail-on high`) te da salida JSON (estilo CycloneDX CBOM) o tabla Markdown para PRs, con la remediación concreta sin que tengas que leer papers del NIST.

---

### 11. ¿Cómo se lo venderías a un experto en seguridad y criptografía?
Sin humo ni marketing:
* **CBOM determinista (CycloneDX 1.6-inspired):** Cero IA, 100% reproducible y auditable.
* **Taxonomía de amenaza correcta:** Separa quiebres polinomiales por **Shor** (RSA/ECC/DSA/DH + riesgo *Harvest Now, Decrypt Later*) de aceleración cuadrática por **Grover** (AES-128 vs. AES-256) y de fallos clásicos inmediatos (`MD5`, `SHA-1`, `MT19937`/`Math.random` o semillas fijas en generación de tokens/nonces/IVs).
* **Sonda TLS a nivel de *wire*:** Envía un `ClientHello` propio anunciando `X25519MLKEM768` (`0x11ec`) y `X25519Kyber768Draft00` (`0x6399`) e inspecciona `ServerHello`/`HelloRetryRequest` sin depender del OpenSSL del host.
* **Alcance honesto (v0.1):** No pretende reemplazar una auditoría formal de HSMs ni suites estadísticas NIST SP 800-90B; su valor es dar **inventario continuo y detección temprana en CI/CD** (Python AST, JS/TS `tree-sitter`, X.509, manifiestos y TLS) con baja tasa de falsos positivos.

---

### 12. ¿Cómo ganaríamos dinero luego?
Con un modelo **Open-Core (Product-Led Growth)**:
1. **Gratis para desarrolladores (el motor de distribución):** El CLI y la GitHub Action son gratuitos y *open-source* para uso individual o repositorios sueltos. Así consigues adopción sin equipo de ventas.
2. **Suscripción Cloud / SaaS (el negocio recurrente):**
   * **Team / Pro:** Dashboard centralizado para monitorear **toda la organización** (decenas/cientos de repositorios y dominios), historial de puntaje en el tiempo y alertas en Slack/Jira.
   * **Enterprise / Compliance:** Reportes listos para auditores (SOC2, ISO 27001, PCI-DSS, NIST), instalación en nube privada (*on-premise* / VPC) y soporte.
3. **Expansión de alto margen (con clientes ya adentro):** Auditorías avanzadas de entropía o acompañamiento en migración PQC.

---

### 13. Nosotros lo hicimos en un día, ¿por qué no lo podría hacer cualquiera?
**La verdad: el código de un MVP v0.1 sí lo puede replicar un buen ingeniero en días.** El código inicial nunca es la ventaja defensiva (*moat*). Lo que no se copia en un día es:
1. **El criterio científico:** Separar amenazas reales (Shor/Grover, HNDL, entropía) de puro marketing para no llenar de falsas alarmas.
2. **La calibración en el mundo real:** Hacer que funcione sin ruido en miles de repositorios reales y múltiples lenguajes.
3. **Distribución y marca:** Quien gana primero la adopción en GitHub Marketplace, PyPI y comunidad técnica se vuelve la herramienta por defecto.
4. **El SaaS de pago:** Las empresas no pagan por un script suelto; pagan por el panel centralizado, historial de cumplimiento, alertas y soporte que no quieren mantener ellas mismas.
