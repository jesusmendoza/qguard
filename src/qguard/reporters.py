"""Output reporters for qguard (Terminal, JSON CBOM, Markdown)."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from qguard.models import RiskLevel, ScanReport

_LEVEL_STYLE: dict[RiskLevel, str] = {
    RiskLevel.CRITICAL: "bold red",
    RiskLevel.HIGH: "red",
    RiskLevel.MEDIUM: "yellow",
    RiskLevel.LOW: "cyan",
    RiskLevel.INFO: "green",
}


def render_terminal(report: ScanReport, console: Console | None = None) -> None:
    """Render a colorized Rich summary and findings table to the terminal."""
    out = console or Console()
    score = report.pqc_readiness_score
    score_color = "green" if score >= 80 else ("yellow" if score >= 50 else "red")

    counts = report.summary_counts
    summary_line = (
        f"[bold]Target:[/bold] {report.target}\n"
        f"[bold]PQC Readiness Score:[/bold] [{score_color}]{score}/100[/{score_color}]\n"
        f"[bold]Findings:[/bold] "
        f"CRITICAL={counts.get('CRITICAL', 0)}  "
        f"HIGH={counts.get('HIGH', 0)}  "
        f"MEDIUM={counts.get('MEDIUM', 0)}  "
        f"LOW={counts.get('LOW', 0)}  "
        f"INFO={counts.get('INFO', 0)}"
    )
    out.print(Panel(summary_line, title="qguard — Post-Quantum Readiness Report", expand=False))

    if not report.findings:
        out.print("[green]No cryptographic assets or vulnerabilities detected.[/green]")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("Risk", width=10)
    table.add_column("Asset", width=12)
    table.add_column("Algorithm", width=18)
    table.add_column("Location")
    table.add_column("Threat / Remediation")

    for f in report.findings:
        style = _LEVEL_STYLE[f.risk_level]
        loc = f"{f.location}:{f.line}" if f.line else f.location
        algo_label = f"{f.algorithm} ({f.key_size}b)" if f.key_size else f.algorithm
        detail = f"{f.summary}\n[dim]→ {f.remediation}[/dim]"
        table.add_row(
            f"[{style}]{f.risk_level.value}[/{style}]",
            f.asset_type.value,
            algo_label,
            loc,
            detail,
        )

    out.print(table)


def render_json(report: ScanReport) -> str:
    """Serialize ScanReport as pretty JSON."""
    return report.model_dump_json(indent=2)


def render_markdown(report: ScanReport) -> str:
    """Render ScanReport as Markdown suitable for GitHub PR comments."""
    lines = [
        "## qguard — Post-Quantum Readiness Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **PQC Readiness Score:** **{report.pqc_readiness_score}/100**",
        f"- **Summary:** CRITICAL: {report.summary_counts.get('CRITICAL', 0)} | "
        f"HIGH: {report.summary_counts.get('HIGH', 0)} | "
        f"MEDIUM: {report.summary_counts.get('MEDIUM', 0)} | "
        f"LOW: {report.summary_counts.get('LOW', 0)} | "
        f"INFO: {report.summary_counts.get('INFO', 0)}",
        "",
    ]
    if not report.findings:
        lines.append("_No cryptographic assets detected._")
        return "\n".join(lines)

    lines.extend([
        "| Risk | Asset | Algorithm | Location | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for f in report.findings:
        loc = f"`{f.location}:{f.line}`" if f.line else f"`{f.location}`"
        algo = f"{f.algorithm} ({f.key_size}b)" if f.key_size else f.algorithm
        lines.append(
            f"| **{f.risk_level.value}** | {f.asset_type.value} | `{algo}` | {loc} | {f.remediation} |"
        )
    return "\n".join(lines)
