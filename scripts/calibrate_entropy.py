"""Reproduce the initial scan-entropy calibration and benchmark.

Run from the repository root with:

    uv run python scripts/calibrate_entropy.py

CSPRNG cases use operating-system entropy and naturally vary between runs. The
Python PRNG cases use SEED so their generated batches are reproducible.
"""

from __future__ import annotations

import base64
import io
import json
import platform
import random
import secrets
import statistics
import time

from qguard.entropy import analyze_tokens, read_tokens

SEED = 20261214
TRIALS = 200
SAMPLE_SIZE = 4096


def benchmark_case(name: str, tokens: list[bytes], encoding: str = "hex") -> dict[str, object]:
    encoded = [token.hex().encode() if encoding == "hex" else base64.b64encode(token) for token in tokens]
    data = b"\n".join(encoded) + b"\n"
    started = time.perf_counter()
    parsed = read_tokens(io.BytesIO(data), encoding)
    read_finished = time.perf_counter()
    report = analyze_tokens(parsed)
    finished = time.perf_counter()
    shannon = [position.shannon_bits for position in report.positions]
    mcv = [position.mcv_empirical_bits for position in report.positions]
    return {
        "case": name,
        "tokens": len(tokens),
        "token_bytes": len(tokens[0]),
        "encoding": encoding,
        "read_s": round(read_finished - started, 4),
        "analyze_s": round(finished - read_finished, 4),
        "total_s": round(finished - started, 4),
        "duplicates": report.duplicate_occurrences,
        "constant_positions": len(report.constant_positions),
        "increments": report.consecutive_increments.count,
        "pairs": report.consecutive_increments.pair_count,
        "shannon_min": round(min(shannon), 4) if shannon else None,
        "shannon_max": round(max(shannon), 4) if shannon else None,
        "mcv_min": round(min(mcv), 4) if mcv else None,
        "mcv_max": round(max(mcv), 4) if mcv else None,
    }


def repeated_summary(kind: str, length: int) -> dict[str, object]:
    rng = random.Random(SEED)
    min_shannon: list[float] = []
    min_mcv: list[float] = []
    duplicates = 0
    constant_positions = 0
    increments = 0
    trials_with_increment = 0
    for _ in range(TRIALS):
        if kind == "csprng":
            tokens = [secrets.token_bytes(length) for _ in range(SAMPLE_SIZE)]
        else:
            tokens = [rng.randbytes(length) for _ in range(SAMPLE_SIZE)]
        report = analyze_tokens(tokens)
        duplicates += report.duplicate_occurrences
        constant_positions += len(report.constant_positions)
        increments += report.consecutive_increments.count
        trials_with_increment += bool(report.consecutive_increments.count)
        if report.positions:
            min_shannon.append(min(position.shannon_bits for position in report.positions))
            min_mcv.append(min(position.mcv_empirical_bits for position in report.positions))
    ordered_shannon = sorted(min_shannon)
    ordered_mcv = sorted(min_mcv)
    return {
        "kind": kind,
        "length": length,
        "trials": TRIALS,
        "tokens_per_trial": SAMPLE_SIZE,
        "duplicate_occurrences_total": duplicates,
        "constant_positions_total": constant_positions,
        "increment_total": increments,
        "trials_with_increment": trials_with_increment,
        "min_position_shannon": {
            "min": round(min(ordered_shannon), 4),
            "p05": round(ordered_shannon[int(0.05 * TRIALS)], 4),
            "median": round(statistics.median(ordered_shannon), 4),
        },
        "min_position_mcv": {
            "min": round(min(ordered_mcv), 4),
            "p05": round(ordered_mcv[int(0.05 * TRIALS)], 4),
            "median": round(statistics.median(ordered_mcv), 4),
        },
    }


def main() -> None:
    benchmarks = []
    for count in (SAMPLE_SIZE, 10_000, 100_000):
        benchmarks.append(benchmark_case(f"csprng-{count}", [secrets.token_bytes(16) for _ in range(count)]))
    for count in (SAMPLE_SIZE, 100_000):
        rng = random.Random(SEED)
        benchmarks.append(benchmark_case(f"python-random-{count}", [rng.randbytes(16) for _ in range(count)]))
    benchmarks.extend(
        [
            benchmark_case("zeros-4096", [bytes(16)] * SAMPLE_SIZE),
            benchmark_case("counter-4096", [index.to_bytes(16, "big") for index in range(SAMPLE_SIZE)]),
            benchmark_case(
                "counter-wrap-4096",
                [(((1 << 128) - 2048 + index) % (1 << 128)).to_bytes(16, "big") for index in range(SAMPLE_SIZE)],
            ),
            benchmark_case(
                "repeated-byte-pattern-4096",
                [bytes([index % 256]) * 16 for index in range(SAMPLE_SIZE)],
            ),
            benchmark_case("csprng-256b-100000", [secrets.token_bytes(256) for _ in range(100_000)]),
            benchmark_case("csprng-b64-4096", [secrets.token_bytes(32) for _ in range(SAMPLE_SIZE)], "base64"),
        ]
    )
    result = {
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "processor": platform.processor(),
            "seed": SEED,
            "trials": TRIALS,
            "sample_size": SAMPLE_SIZE,
        },
        "benchmarks": benchmarks,
        "repeated": [
            repeated_summary("csprng", 16),
            repeated_summary("python-random", 16),
            repeated_summary("csprng", 1),
            repeated_summary("python-random", 1),
        ],
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
