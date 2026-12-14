# Calibración inicial de `scan-entropy`

Fecha: 14 de diciembre de 2026. Esta evaluación es exploratoria y no certifica generadores criptográficos. Su objetivo es medir el comportamiento del MVP antes de añadir bloqueos automáticos adicionales.

## Entorno y método

- Ubuntu 24.04, kernel 6.11, Intel Core i9-13900HX, Python 3.12.4, `uv` 0.13.10.
- Se analizaron lotes sintéticos de tokens hex/base64 con el lector y las métricas implementados.
- Los tiempos son de una ejecución en la máquina indicada; incluyen lectura, decodificación y análisis, pero no la generación de los tokens.
- El experimento repetido usó 200 lotes de 4 096 tokens por combinación, es decir 819 200 tokens por combinación.
- El arnés reproducible está en [`scripts/calibrate_entropy.py`](../scripts/calibrate_entropy.py). La semilla del PRNG determinista es `20261214`; los casos CSPRNG usan entropía del sistema y varían entre ejecuciones.

Reproducir el experimento desde la raíz del repositorio:

```bash
uv run python scripts/calibrate_entropy.py
```

## Detección y falsas alarmas

| Generador | Bytes/token | Lotes | Tokens | Duplicados totales | Posiciones constantes | Incrementos totales | Lotes con incrementos |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `secrets.token_bytes` | 16 | 200 | 819 200 | 0 | 0 | 0 | 0 |
| `random.Random` | 16 | 200 | 819 200 | 0 | 0 | 0 | 0 |
| `secrets.token_bytes` | 1 | 200 | 819 200 | 768 000 | 0 | 3 087 | 200 |
| `random.Random` | 1 | 200 | 819 200 | 768 000 | 0 | 3 155 | 200 |

En los lotes de 16 bytes, el valor mínimo observado de Shannon por posición fue 7,9399 bits y el mínimo de MCV empírico fue 6,6781 bits. Los resultados de `random.Random` fueron prácticamente indistinguibles de los del CSPRNG en estas métricas. Por tanto, una salida con buena distribución marginal no demuestra que el generador sea criptográficamente seguro.

Con tokens de 1 byte, los duplicados son esperados: 4 096 extracciones sobre 256 valores posibles producen necesariamente muchas repeticiones. También aparecen incrementos consecutivos en todos los lotes, con una media entre 15,4 y 15,8 por lote, coherente con la probabilidad aleatoria de que dos valores consecutivos difieran en uno. Las reglas de CI deben interpretar el tamaño del espacio de tokens y no aplicar estos diagnósticos como fallos universales.

Los vectores deterministas sí separaron los casos previstos:

| Caso | Resultado |
| :--- | :--- |
| 4 096 tokens de ceros de 16 bytes | 4 095 duplicados, 16 posiciones constantes y métricas marginales de 0 bits |
| Contador big-endian de 4 096 tokens | 4 095 incrementos consecutivos |
| Contador con cruce modular | 4 095 incrementos consecutivos |
| Un byte repetido internamente 16 veces | Métricas marginales de 8 bits, pero dependencia interna y duplicados conocidos |

## Rendimiento

| Caso | Tokens | Bytes/token | Codificación | Lectura | Análisis | Total |
| :--- | ---: | ---: | :--- | ---: | ---: | ---: |
| CSPRNG | 4 096 | 16 | hex | 0,0012 s | 0,0030 s | 0,0042 s |
| CSPRNG | 10 000 | 16 | hex | 0,0028 s | 0,0069 s | 0,0096 s |
| CSPRNG | 100 000 | 16 | hex | 0,0282 s | 0,0712 s | 0,0994 s |
| CSPRNG | 100 000 | 256 | hex | 0,0510 s | 0,9185 s | 0,9694 s |
| CSPRNG | 4 096 | 32 | base64 | 0,0021 s | 0,0061 s | 0,0083 s |

La prueba de extremo a extremo del límite máximo —100 000 tokens de 256 bytes, 51 300 000 bytes de entrada hex— terminó en 1,02 segundos con un máximo residente de 84 532 KiB (aproximadamente 82,5 MiB). El proceso terminó con código 0. Para reproducir esa medición:

```bash
python - <<'PY'
from pathlib import Path
import secrets

path = Path('/tmp/qguard-entropy-max-100k-256b.hex')
with path.open('wb') as stream:
    for _ in range(100_000):
        stream.write(secrets.token_bytes(256).hex().encode())
        stream.write(b'\n')
PY
/usr/bin/time -v uv run qguard scan-entropy /tmp/qguard-entropy-max-100k-256b.hex \
  --encoding hex --format json > /dev/null
```

## Decisiones recomendadas

1. Mantener por ahora solo las políticas explícitas de duplicados y tamaño mínimo de muestra.
2. No añadir todavía un umbral genérico de Shannon o MCV para bloquear CI. Las distribuciones legítimas pueden no ser uniformes y el MCV empírico tiene variación por muestreo.
3. Si se añade una política de duplicados, documentar que puede ser inadecuada para espacios pequeños de tokens y permitir que el usuario decida según su longitud y dominio.
4. Conservar las advertencias de que las métricas marginales no detectan dependencias ni sustituyen la revisión del generador y sus fuentes de aleatoriedad.
5. Repetir la calibración con longitudes, formatos y generadores representativos del producto antes de ampliar las decisiones automáticas.
