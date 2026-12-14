"""CLI and aggregate reports for token entropy diagnostics."""

from __future__ import annotations

import json
import sys
from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text
from typer.core import TyperCommand

try:
    # Recent Typer releases bundle Click. Older supported releases use Click directly.
    from typer._click.exceptions import UsageError
except ImportError:
    from click import UsageError

from qguard.entropy import MAX_TOKENS, EntropyInputError, EntropyReport, analyze_tokens, read_tokens


class TokenEncoding(StrEnum):
    HEX = "hex"
    BASE64 = "base64"


class EntropyFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


def _json_requested(args: list[str]) -> bool:
    """Return the last effective --format value before the end-of-options marker."""
    requested = False
    value_options = {"--format", "-f", "--encoding", "--require-samples"}
    index = 0
    while index < len(args):
        argument = args[index]
        if argument == "--":
            break
        if argument in value_options:
            if index + 1 < len(args):
                if argument in ("--format", "-f"):
                    requested = args[index + 1] == "json"
                index += 2
                continue
        elif argument.startswith("--format="):
            requested = argument.removeprefix("--format=") == "json"
        elif argument.startswith("-f="):
            requested = argument.removeprefix("-f=") == "json"
        elif argument.startswith("-f") and len(argument) > 2:
            requested = argument.removeprefix("-f") == "json"
        index += 1
    return requested


class EntropyCommand(TyperCommand):
    """Keep parser diagnostics machine-readable when JSON was requested."""

    def parse_args(self, ctx: typer.Context, args: list[str]) -> list[str]:
        json_requested = _json_requested(args)
        try:
            return super().parse_args(ctx, args)
        except UsageError:
            if not json_requested:
                raise
            typer.echo(json.dumps({"schema_version": "1", "error": {"code": "invalid_arguments"}}))
            raise typer.Exit(2) from None


def render_entropy_terminal(report: EntropyReport) -> None:
    out = Console()
    summary = Table(title="qguard — Token entropy diagnostics", show_header=False)
    for label, value in (
        ("Tokens analyzed", report.token_count),
        ("Bytes per token", report.token_length_bytes),
        ("Unique tokens", report.unique_token_count),
        ("Duplicate occurrences", report.duplicate_occurrences),
        ("Equal pairs", report.equal_pairs),
        ("Constant positions", str(report.constant_positions)),
        (
            "Consecutive increments",
            f"{report.consecutive_increments.count} / {report.consecutive_increments.pair_count}",
        ),
        ("Sample status", report.sample_status),
        ("Policy failures", ", ".join(report.policy_failures) or "None"),
    ):
        summary.add_row(label, Text(str(value)))
    out.print(summary)
    if report.positions:
        metrics = Table(title="Empirical bits per byte")
        for column in ("Position", "Shannon", "MCV", "Rényi-2"):
            metrics.add_column(column)
        for position in report.positions:
            metrics.add_row(
                str(position.index),
                f"{position.shannon_bits:.4f}",
                f"{position.mcv_empirical_bits:.4f}",
                f"{position.renyi2_bits:.4f}",
            )
        out.print(metrics)
    if "insufficient_sample" in report.warnings:
        out.print("Sample below the provisional reference of 4096 tokens.")
    out.print("Empirical marginal estimates have sampling uncertainty and may miss dependencies.")
    out.print("Generator security also requires reviewing its implementation and randomness sources.")


def scan_entropy(
    path: str = typer.Argument(..., help="Token batch file, or - for stdin. One encoded token per line."),
    encoding: TokenEncoding = typer.Option(..., "--encoding", help="Token encoding."),
    fmt: EntropyFormat = typer.Option(EntropyFormat.TERMINAL, "--format", "-f", help="Output format."),
    fail_on_duplicates: bool = typer.Option(False, "--fail-on-duplicates", help="Exit 1 for duplicate tokens."),
    require_samples: int | None = typer.Option(
        None, "--require-samples", min=1, max=MAX_TOKENS, help="Exit 3 below this token count."
    ),
) -> None:
    """Analyze token batches for duplicates, empirical entropy and counter patterns."""
    try:
        if path == "-":
            tokens = read_tokens(sys.stdin.buffer, encoding)
        else:
            with Path(path).open("rb") as stream:
                tokens = read_tokens(stream, encoding)
        report = analyze_tokens(tokens)
    except (EntropyInputError, OSError) as exc:
        error = {"code": exc.code if isinstance(exc, EntropyInputError) else "read_error"}
        if isinstance(exc, EntropyInputError) and exc.line is not None:
            error["line"] = exc.line
        if fmt == EntropyFormat.JSON:
            typer.echo(json.dumps({"schema_version": "1", "error": error}))
        else:
            Console(stderr=True).print(f"Token input error: {error}", markup=False)
        raise typer.Exit(2) from None
    exit_code = 0
    if fail_on_duplicates and report.duplicate_occurrences:
        report.policy_failures.append("duplicates")
        exit_code = 1
    if require_samples is not None and report.token_count < require_samples:
        report.policy_failures.append("sample_count")
        exit_code = 3
    if fmt == EntropyFormat.JSON:
        typer.echo(report.model_dump_json(indent=2))
    else:
        render_entropy_terminal(report)
    raise typer.Exit(exit_code)
