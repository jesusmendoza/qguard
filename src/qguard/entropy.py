"""Bounded token batch parsing and empirical entropy diagnostics."""

from __future__ import annotations

import base64
import binascii
import math
from collections import Counter
from typing import BinaryIO

from pydantic import BaseModel, Field

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_TOKENS = 100_000
MAX_TOKEN_BYTES = 256
SAMPLE_REFERENCE = 4096


class EntropyInputError(ValueError):
    """Safe diagnostic that never stores input contents."""

    def __init__(self, code: str, line: int | None = None):
        self.code = code
        self.line = line
        super().__init__(code)


class PositionMetrics(BaseModel):
    index: int
    shannon_bits: float
    mcv_empirical_bits: float
    renyi2_bits: float


class ConsecutiveIncrements(BaseModel):
    count: int
    pair_count: int
    proportion: float | None


class EntropyReport(BaseModel):
    schema_version: str = "1"
    sample_status: str
    token_count: int
    token_length_bytes: int
    unique_token_count: int
    duplicate_occurrences: int
    equal_pairs: int
    constant_positions: list[int]
    consecutive_increments: ConsecutiveIncrements
    positions: list[PositionMetrics]
    findings: list[str]
    warnings: list[str]
    policy_failures: list[str] = Field(default_factory=list)


def read_tokens(stream: BinaryIO, encoding: str) -> list[bytes]:
    """Read an entire valid batch with bounded lines and strict decoding."""
    if encoding not in ("hex", "base64"):
        raise EntropyInputError("invalid_encoding")
    tokens: list[bytes] = []
    total_bytes = 0
    max_encoded_length = 2 * MAX_TOKEN_BYTES if encoding == "hex" else 4 * ((MAX_TOKEN_BYTES + 2) // 3)
    while True:
        line = stream.readline(max_encoded_length + 3)
        if not line:
            break
        line_number = len(tokens) + 1
        total_bytes += len(line)
        if total_bytes > MAX_INPUT_BYTES:
            raise EntropyInputError("input_size_limit", line_number)
        if len(tokens) >= MAX_TOKENS:
            raise EntropyInputError("token_count_limit", line_number)
        # Strip only the supported line terminators, preserving other whitespace.
        if line.endswith(b"\n"):
            line = line[:-1]
            if line.endswith(b"\r"):
                line = line[:-1]
        if len(line) > max_encoded_length:
            raise EntropyInputError("token_size_limit", line_number)
        if not line:
            raise EntropyInputError("empty_token", line_number)
        try:
            if encoding == "hex":
                token = binascii.unhexlify(line)
            else:
                token = base64.b64decode(line, validate=True)
                if base64.b64encode(token) != line:
                    raise EntropyInputError("invalid_encoding", line_number)
        except (ValueError, binascii.Error):
            raise EntropyInputError("invalid_encoding", line_number) from None
        if not token:
            raise EntropyInputError("empty_token", line_number)
        if len(token) > MAX_TOKEN_BYTES:
            raise EntropyInputError("token_size_limit", line_number)
        if tokens and len(token) != len(tokens[0]):
            raise EntropyInputError("mixed_token_lengths", line_number)
        tokens.append(token)
    if not tokens:
        raise EntropyInputError("empty_input")
    return tokens


def analyze_tokens(tokens: list[bytes]) -> EntropyReport:
    """Describe a validated batch, preserving token boundaries and byte units."""
    if not tokens or not tokens[0]:
        raise EntropyInputError("empty_input")
    length = len(tokens[0])
    if any(len(token) != length for token in tokens):
        raise EntropyInputError("mixed_token_lengths")
    count = len(tokens)
    frequencies = Counter(tokens)
    constant_positions = []
    positions = []
    if count > 1:
        for index in range(length):
            byte_counts = Counter(token[index] for token in tokens)
            if len(byte_counts) == 1:
                constant_positions.append(index)
            probabilities = [frequency / count for frequency in byte_counts.values()]
            positions.append(
                PositionMetrics(
                    index=index,
                    shannon_bits=max(0.0, -sum(p * math.log2(p) for p in probabilities)),
                    mcv_empirical_bits=max(0.0, -math.log2(max(probabilities))),
                    renyi2_bits=max(0.0, -math.log2(sum(p * p for p in probabilities))),
                )
            )
    modulus = 1 << (8 * length)
    increments = sum(
        int.from_bytes(current, "big") == (int.from_bytes(previous, "big") + 1) % modulus
        for previous, current in zip(tokens, tokens[1:], strict=False)
    )
    duplicate_occurrences = count - len(frequencies)
    findings = []
    if duplicate_occurrences:
        findings.append("duplicate_tokens")
    if constant_positions:
        findings.append("constant_positions")
    if increments:
        findings.append("consecutive_increments")
    warnings = []
    if count < SAMPLE_REFERENCE:
        warnings.append("insufficient_sample")
    warnings.append("empirical_marginals_only")
    return EntropyReport(
        sample_status="insufficient_sample" if count < SAMPLE_REFERENCE else "reference_sample_met",
        token_count=count,
        token_length_bytes=length,
        unique_token_count=len(frequencies),
        duplicate_occurrences=duplicate_occurrences,
        equal_pairs=sum(frequency * (frequency - 1) // 2 for frequency in frequencies.values()),
        constant_positions=constant_positions,
        consecutive_increments=ConsecutiveIncrements(
            count=increments,
            pair_count=count - 1,
            proportion=increments / (count - 1) if count > 1 else None,
        ),
        positions=positions,
        findings=findings,
        warnings=warnings,
    )
