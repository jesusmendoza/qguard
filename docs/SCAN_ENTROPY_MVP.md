# Especificación del MVP de `scan-entropy`

Contrato del MVP implementado. Fecha 14 de diciembre de 2026. La referencia de muestra y los límites operativos continúan sujetos a calibración.

## Objetivo

Ayudar a un equipo a encontrar duplicados, sesgos y patrones en lotes de tokens generados por su aplicación. El resultado debe permitir reproducir y corregir una anomalía del generador.

El primer usuario tiene un generador de tokens de sesión o recuperación y puede producir un lote de prueba en su entorno de desarrollo. Debe poder analizarlo localmente y guardar un informe agregado para CI.

Las métricas describen la muestra observada. La conclusión sobre la seguridad del generador requiere también revisar su implementación y sus fuentes de aleatoriedad. NIST describe los límites de la evaluación estadística de generadores. [NIST SP 800-22](https://www.nist.gov/publications/statistical-test-suite-random-and-pseudorandom-number-generators-cryptographic?pub_id=906762)

## Contrato de entrada

```bash
qguard scan-entropy tokens.hex --encoding hex
qguard scan-entropy tokens.b64 --encoding base64 --format json
qguard scan-entropy - --encoding hex --format json --fail-on-duplicates
```

- `-` selecciona `stdin`. `--encoding` es obligatorio, con valores `hex` o `base64`.
- Cada línea contiene un token completo. Se aceptan LF y CRLF y un salto final opcional.
- Hex admite mayúsculas y minúsculas, con una cantidad par de caracteres. Base64 usa el alfabeto estándar y padding canónico cuando corresponda.
- Se rechazan líneas vacías, espacios, comentarios, codificaciones inválidas y tokens vacíos. El mensaje identifica el número de línea.
- Todos los tokens del lote deben tener la misma longitud una vez decodificados. La validación ocurre antes de calcular métricas.
- Los duplicados se comparan sobre los bytes decodificados. La escritura en mayúsculas de un hex no crea un token distinto.
- Límites iniciales propuestos de 64 MiB de entrada codificada, 100 000 tokens y 256 bytes decodificados por token. Se rechaza el lote completo al superar cualquier límite, incluido en `stdin`.
- Los límites deben aplicarse durante la lectura, incluida la longitud de cada línea. El informe corresponde a una lectura completa y válida.

Estos límites son decisiones de ingeniería para acotar el uso de memoria. Se revisarán al medir rendimiento.

## Análisis y unidades

| Resultado | Definición | Interpretación |
| --- | --- | --- |
| Tamaño del lote | Cantidad de tokens y longitud decodificada en bytes | Contexto para interpretar todos los resultados |
| Tokens únicos | Cantidad de valores completos distintos | Diversidad observada del lote |
| Repeticiones adicionales | Cantidad total menos cantidad de únicos | Número de apariciones posteriores a la primera |
| Pares iguales | Suma de `c * (c - 1) / 2` para cada token con frecuencia `c` | Distingue un token repetido muchas veces de varios pares aislados |
| Posiciones constantes | Índices de byte con un único valor observado | Ayuda a localizar prefijos y campos fijos |
| Shannon por posición | `-sum(p * log2(p))`, sobre las frecuencias de los bytes de esa posición | Diversidad marginal empírica, en bits por byte |
| MCV por posición | `-log2(max(p))` | Min-entropía de la distribución empírica marginal, en bits por byte |
| Rényi-2 por posición | `-log2(sum(p * p))` | Métrica empírica de concentración, en bits por byte |
| Incrementos consecutivos | Pares consecutivos cuyo valor completo aumenta en uno, módulo `2^(8L)`, en orden big-endian | Conteo de un patrón de contador, con `L` bytes por token |

Los índices de posición comienzan en cero. Las métricas por posición se calculan entre tokens, preservando los límites de cada token. Para Shannon se omiten las frecuencias cero.

El informe incluye el conteo y la proporción de incrementos consecutivos. Con menos de dos tokens, la proporción es `null`. Con un único token, se omiten las métricas de distribución por posición porque carecen de soporte comparativo.

Los valores empíricos incluyen una advertencia sobre incertidumbre por muestreo y dependencias entre observaciones. La suma de métricas marginales puede sobreestimar la entropía conjunta de un token. El informe mantiene las unidades por byte y las posiciones individuales.

Rényi-2 se identifica con ese nombre. El estimador de colisión de SP 800-90B tiene un procedimiento específico y se aplica a entradas binarias. La evaluación MCV de ese estándar también incorpora un ajuste de confianza. [NIST SP 800-90B, secciones 6.3.1 y 6.3.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/nist.sp.800-90b.pdf)

## Tamaño de muestra y decisiones en CI

Se propone una referencia inicial de 4 096 tokens para el estado `insufficient_sample`. Es una referencia operativa provisional. Su elección permite aproximadamente 16 observaciones por valor posible en cada posición bajo una distribución uniforme de bytes. La calibración deberá evaluar otros tamaños, longitudes y distribuciones esperadas.

Un lote válido más pequeño conserva los conteos exactos de duplicados y las métricas descriptivas aplicables. El informe muestra la insuficiencia de muestra junto con esos resultados. Una cantidad mayor permite continuar el diagnóstico y mantiene las advertencias estadísticas.

| Código de salida | Condición |
| --- | --- |
| `0` | Análisis completado y políticas explícitas satisfechas |
| `1` | Se encontraron repeticiones con `--fail-on-duplicates` |
| `2` | Error de lectura, argumento inválido, entrada inválida o límite excedido |
| `3` | Lote válido menor que el mínimo exigido mediante `--require-samples N` |

La precedencia es `2`, `3`, `1`, `0`. `--require-samples` acepta enteros positivos dentro del máximo de tokens admitido. El informe conserva todos los resultados aplicables aunque fallen varias políticas. El estado `insufficient_sample` usa la referencia de 4 096 tokens y se comunica independientemente del mínimo elegido para CI.

Los bloqueos iniciales corresponden a duplicados y al tamaño mínimo que el usuario exige. Los umbrales estadísticos para sesgo y patrones se definirán después de medir falsas alarmas y sensibilidad. Un código `0` expresa cumplimiento de las políticas seleccionadas.

## Ejemplo verificable de entrada y salida

Todos los valores de este documento son datos sintéticos de demostración.

Archivo `tokens.hex` de ejemplo con cuatro tokens de dos bytes.

```text
0000
0001
0002
0000
```

```bash
qguard scan-entropy tokens.hex --encoding hex --fail-on-duplicates
```

Resumen semántico esperado; la salida terminal de Rich utiliza las etiquetas en inglés de `qguard`.

```text
Tokens analizados       4
Bytes por token         2
Tokens únicos           3
Repeticiones adicionales 1
Pares iguales           1
Posiciones constantes   [0]
Incrementos consecutivos 2 de 3
Muestra                 insuficiente para la referencia de 4096 tokens
Política de duplicados  incumplida
```

El JSON usa `schema_version: "1"`, `sample_status: "insufficient_sample"`, conteos enteros, métricas numéricas y listas de hallazgos y advertencias. Debe incluir los siguientes valores verificables.

```json
{
  "schema_version": "1",
  "sample_status": "insufficient_sample",
  "token_count": 4,
  "token_length_bytes": 2,
  "unique_token_count": 3,
  "duplicate_occurrences": 1,
  "equal_pairs": 1,
  "constant_positions": [0],
  "consecutive_increments": {"count": 2, "pair_count": 3, "proportion": 0.6666666666666666},
  "positions": [
    {"index": 0, "shannon_bits": 0.0, "mcv_empirical_bits": 0.0, "renyi2_bits": 0.0},
    {"index": 1, "shannon_bits": 1.5, "mcv_empirical_bits": 1.0, "renyi2_bits": 1.415037499278844}
  ],
  "findings": ["duplicate_tokens", "constant_positions", "consecutive_increments"],
  "warnings": ["insufficient_sample", "empirical_marginals_only"],
  "policy_failures": ["duplicates"]
}
```

El proceso termina con código `1`. Añadir `--require-samples 4096` produce código `3` y agrega `sample_count` a `policy_failures`. El orden de posiciones y códigos de hallazgo es determinista. Los cálculos conservan precisión numérica y la presentación en terminal puede redondear.

Los errores de entrada con `--format json` producen un objeto JSON con `schema_version`, `error.code` y, cuando corresponda, `error.line`. La salida estándar contiene un único documento JSON. En terminal los errores se escriben a stderr.

## Manejo de datos

Los reportes y mensajes de error contienen métricas agregadas, índices de byte y códigos de diagnóstico. Debe evitarse incluir tokens, fragmentos, valores de bytes, hashes de tokens o trazas con el contenido de una línea. El análisis se realiza localmente. Las pruebas deben comprobar que los errores de decodificación se conviertan en mensajes controlados.

## Criterios de validación

| Lote sintético | Resultado esperado |
| --- | --- |
| Un token de ceros repetido 4 096 veces | 4 095 repeticiones adicionales, todas las posiciones constantes y métricas marginales cero |
| Ejemplo de cuatro tokens de este documento | Coincidencia con los conteos y métricas anteriores |
| Los 256 valores de un byte, repetidos 16 veces en orden | Shannon, MCV y Rényi-2 empíricos iguales a 8 bits y muchos incrementos consecutivos observados |
| Tokens de varios bytes que repiten internamente un mismo byte, recorriendo 0 a 255 | Métricas marginales de 8 bits en todas las posiciones y dependencia interna conocida que debe constar como límite de cobertura |
| Contadores de varios bytes en big-endian | Incrementos consecutivos en todos los pares salvo discontinuidades introducidas deliberadamente |
| Tokens generados con una semilla fija y con un CSPRNG | Medir qué anomalías detectan las métricas y documentar los casos que obtienen resultados parecidos |
| Lotes CSPRNG de distintas cantidades y longitudes | Medir variación estadística y frecuencia de duplicados por longitud, conservando la procedencia de los datos de prueba |
| Base64 y hex que representan el mismo lote | Igualdad de todos los resultados estadísticos |
| Una línea inválida al final del archivo | Error de entrada con su número de línea y código `2` |
| Vacío, una línea, CRLF, longitudes mixtas y límites excedidos | Comportamiento conforme al contrato y salida sin contenido de los tokens |

Los vectores exactos permiten verificar las fórmulas con cálculos independientes. Los experimentos estocásticos deben usar varios lotes y registrar el número de ensayos. Las pruebas automatizadas sobre CSPRNG deben centrarse en invariantes y rangos justificados para evitar fallos aleatorios por un resultado estadístico aislado.

El informe de calibración deberá registrar tiempos, pico de memoria, tamaños de entrada, plataforma y tasas de detección y falsas alarmas para cada regla candidata. Los resultados de generadores con semillas fijas documentarán también los límites de detección del análisis de salida. La [calibración inicial](SCAN_ENTROPY_CALIBRATION.md) registra el primer experimento y recomienda mantener las decisiones automáticas actuales.

## Orden de implementación

1. Lector estricto, límites y comparación de tokens completos, con los vectores exactos.
2. Métricas marginales y conteo de incrementos consecutivos, con advertencias de interpretación.
3. Comando independiente `scan-entropy`, terminal, JSON y políticas explícitas de CI.
4. Calibración de reglas estadísticas y rendimiento antes de ampliar las decisiones automáticas.

El alcance de esta especificación cubre lotes hex y base64. El roadmap posterior podrá incorporar streams binarios, estimadores adicionales, intervalos de confianza bajo supuestos definidos y detección de dependencias más amplia.
