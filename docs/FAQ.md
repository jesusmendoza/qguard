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
