# Pilar 2 — Optimización *Quantum-Inspired* (Roadmap)

**Objetivo:** Validar si un solver *quantum-inspired* (QUBO / Ising / Parallel Tempering / Tensor Networks) resuelve problemas combinatorios reales mejor o más rápido que alternativas estándar en casos concretos.

## Paso 1: Investigación y Estado del Arte (Semana 1)
* Revisar qué están haciendo referentes y librerías abiertas actuales:
  * **Solvers clásicos:** Google `OR-Tools`, `HiGHS`, `Pyomo`, `Gurobi`.
  * **QUBO / Ising / Quantum-Inspired:** `dimod` / `dwave-neal`, `PyQUBO`, `qubovert`, `OpenJij`, `QTensor`, *Parallel Tempering* en GPU (`JAX` / `PyTorch` / `CuPy`).
* Identificar **1 problema concreto** donde los solvers lineales sufran (ej. ruteo con ventanas de tiempo, *job-shop scheduling*, o selección de portafolios con restricciones cuadráticas).

## Paso 2: Demo Reproducible y Benchmark (Semanas 2–3)
* Crear repositorio independiente (ej. `qopt-demo`).
* Implementar el problema en **2 enfoques**:
  1. Baseline clásico (`OR-Tools` / `scipy`).
  2. Solver *quantum-inspired* (QUBO + *Parallel Tempering* / *Simulated Annealing* vectorizado).
* Medir **calidad de solución vs. tiempo de cómputo** en instancias medianas/grandes.

## Paso 3: Validación Externa (Semana 4)
* Publicar el benchmark técnico (notebook + repo limpio) en LinkedIn/GitHub para medir interés de equipos de logística, energía o finanzas.
* **Criterio de corte:** Si no supera o iguala al baseline clásico en algún régimen claro, se archiva sin costo.
