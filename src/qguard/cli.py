"""qguard CLI entrypoint."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console

from qguard import __version__
from qguard.entropy_cli import EntropyCommand, scan_entropy
from qguard.models import EvaluatedFinding, RiskLevel, ScanReport
from qguard.reporters import render_json, render_markdown, render_sarif, render_terminal
from qguard.risk import compute_readiness_score, count_by_severity, evaluate_all
from qguard.scanners.certs import scan_certificates
from qguard.scanners.deps import scan_dependencies
from qguard.scanners.go_ast import scan_go_ast
from qguard.scanners.java_ast import scan_java_ast
from qguard.scanners.js_ast import scan_js_ast
from qguard.scanners.python_ast import scan_python_ast
from qguard.scanners.tls import scan_tls_endpoint

app = typer.Typer(
    name="qguard",
    help="Post-Quantum Cryptography (PQC) readiness and entropy scanner.",
    no_args_is_help=True,
)
app.command("scan-entropy", cls=EntropyCommand)(scan_entropy)
err_console = Console(stderr=True)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"
    SARIF = "sarif"


_SEVERITY_RANK: dict[RiskLevel, int] = {
    RiskLevel.INFO: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


def _emit_report(
    target: str,
    evaluated: list[EvaluatedFinding],
    fmt: OutputFormat,
    fail_on: RiskLevel | None,
) -> None:
    report = ScanReport(
        tool_version=__version__,
        target=target,
        pqc_readiness_score=compute_readiness_score(evaluated),
        summary_counts=count_by_severity(evaluated),
        findings=evaluated,
    )

    if fmt == OutputFormat.JSON:
        typer.echo(render_json(report))
    elif fmt == OutputFormat.MARKDOWN:
        typer.echo(render_markdown(report))
    elif fmt == OutputFormat.SARIF:
        typer.echo(render_sarif(report))
    else:
        render_terminal(report)

    if fail_on is not None:
        threshold = _SEVERITY_RANK[fail_on]
        if any(_SEVERITY_RANK[f.risk_level] >= threshold for f in evaluated):
            raise typer.Exit(code=1)


@app.command("scan-path")
def scan_path(
    path: Path = typer.Argument(Path("."), help="File or directory to scan for certificates and keys."),
    fmt: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format", "-f", help="Output format."),
    fail_on: RiskLevel | None = typer.Option(
        None, "--fail-on", help="Exit with code 1 if any finding meets or exceeds this severity."
    ),
    exclude: list[str] = typer.Option(
        [], "--exclude", "-e", help="Path substring to exclude (can be passed multiple times)."
    ),
) -> None:
    """Scan local files/directories for cryptographic code, PRNG misuse, certs, keys, and dependencies."""
    if not path.exists():
        err_console.print(f"[red]Path not found:[/red] {path}")
        raise typer.Exit(code=2)

    excl = tuple(exclude)
    raw_findings = [
        *scan_certificates(path, exclude=excl),
        *scan_python_ast(path, exclude=excl),
        *scan_js_ast(path, exclude=excl),
        *scan_go_ast(path, exclude=excl),
        *scan_java_ast(path, exclude=excl),
        *scan_dependencies(path, exclude=excl),
    ]
    evaluated = evaluate_all(raw_findings)
    _emit_report(str(path), evaluated, fmt, fail_on)


@app.command("scan-tls")
def scan_tls(
    host: str = typer.Argument(..., help="Hostname to probe (e.g. cloudflare.com)."),
    port: int = typer.Option(443, "--port", "-p", help="TCP port for TLS connection."),
    timeout: float = typer.Option(5.0, "--timeout", "-t", help="Socket timeout in seconds."),
    fmt: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format", "-f", help="Output format."),
    fail_on: RiskLevel | None = typer.Option(
        None, "--fail-on", help="Exit with code 1 if any finding meets or exceeds this severity."
    ),
) -> None:
    """Probe an external TLS endpoint for PQC hybrid key exchange (X25519MLKEM768) and cert risk."""
    try:
        raw_findings = scan_tls_endpoint(host, port=port, timeout=timeout)
    except OSError as exc:
        err_console.print(f"[red]TLS connection failed for {host}:{port}:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    except ValueError as exc:
        err_console.print(f"[red]TLS probe parse error for {host}:{port}:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    evaluated = evaluate_all(raw_findings)
    _emit_report(f"{host}:{port}", evaluated, fmt, fail_on)


@app.command("version")
def version() -> None:
    """Print qguard version."""
    typer.echo(f"qguard {__version__}")
