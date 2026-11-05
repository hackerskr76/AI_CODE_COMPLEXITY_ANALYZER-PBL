"""Rich-formatted Typer CLI interface for AI Code Complexity & Security Analyzer."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# Add project root directory to sys.path
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# Ensure UTF-8 output on Windows consoles if available
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from src.analyzer.cache.manager import CacheManager
from src.analyzer.runner import AnalysisRunner
from src.config import DEFAULT_MIN_SCORE, DEFAULT_SECURITY_MIN_SCORE
from src.ui.utils import (
    generate_json_report,
    generate_markdown_report,
    generate_sarif_report,
)

app = typer.Typer(help="AI Code Complexity & Universal Polyglot SAST Analyzer CLI")
console = Console(legacy_windows=False)


@app.callback()
def main() -> None:
    """AI Polyglot Complexity & Security Analyzer CLI."""


@app.command()
def analyze(
    file_path: str = typer.Argument(..., help="Path to the source file to analyze"),
    sanitize: bool = typer.Option(True, "--sanitize/--no-sanitize", help="Redact secrets and PII"),
    use_ai: bool = typer.Option(False, "--ai", help="Enable AI LLM semantic evaluation"),
    language: str = typer.Option(None, "--language", "-l", help="Explicit language override"),
    min_score: int = typer.Option(DEFAULT_MIN_SCORE, "--min-score", "-m", help="CI/CD Quality Gate threshold"),
    export_json: str = typer.Option(None, "--export-json", help="Path to export structured JSON artifact"),
    export_md: str = typer.Option(None, "--export-md", help="Path to export Markdown report"),
    export_sarif: str = typer.Option(None, "--export-sarif", help="Path to export SARIF 2.1.0 security report"),
) -> None:
    """Analyze a single source file for AST/polyglot complexity, SAST vulnerabilities, and AI maintainability."""
    target_path = Path(file_path).resolve()
    if not target_path.exists():
        console.print(f"[bold red]Error:[/bold red] File '{file_path}' not found.")
        raise typer.Exit(code=1)

    runner = AnalysisRunner(use_ai=use_ai, sanitize=sanitize)

    try:
        result = runner.analyze_file(str(target_path), language=language)
    except Exception as exc:
        console.print(f"[bold red]Analysis failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Analysis Results: {target_path.name}")
    table.add_column("Metric", style="cyan", no_wrap=True)
    table.add_column("Value", style="magenta")

    table.add_row("Detected Language", result.language.capitalize())
    table.add_row("Total Lines (SLOC)", f"{result.total_lines} ({result.code_lines})")
    table.add_row("Comment Density", f"{result.comment_density:.1f}%")
    table.add_row("Max Nesting Depth", str(result.max_nesting_depth))
    table.add_row("McCabe Cyclomatic", str(result.cyclomatic_complexity))
    table.add_row("Cognitive Complexity", str(result.cognitive_complexity))
    if result.big_o:
        table.add_row("Big-O Time Complexity", f"[bold cyan]{result.big_o.time_complexity}[/bold cyan]")
    table.add_row("Sanitizer Active", "[green]YES[/green]" if sanitize else "[yellow]NO[/yellow]")

    if result.redaction_summary and result.redaction_summary.total_redacted > 0:
        table.add_row("Redacted Secrets", f"[bold yellow]{result.redaction_summary.total_redacted}[/bold yellow]")

    # Security SAST & Smells
    vuln_color = "red" if result.vulnerabilities else "green"
    table.add_row("SAST Vulnerabilities", f"[bold {vuln_color}]{len(result.vulnerabilities)} detected[/bold {vuln_color}]")
    table.add_row("Security Posture Score", f"[bold]{result.security_score:.1f}/100[/bold]")

    if result.io_bottlenecks:
        table.add_row("I/O & N+1 Bottlenecks", f"[bold red]{len(result.io_bottlenecks)} detected[/bold red]")
    if result.smells:
        table.add_row("SOLID Smells", f"[bold yellow]{len(result.smells)} detected[/bold yellow]")

    gate_passed = result.overall_score >= min_score
    gate_color = "green" if gate_passed else "red"
    table.add_row("Quality Gate Verdict", f"[{gate_color}]{'PASS' if gate_passed else 'FAIL'}[/{gate_color}] (Target: >={min_score})")
    table.add_row("Composite Health Score", f"[bold]{result.overall_score:.1f}/100[/bold]")
    table.add_row("Risk Tier", f"[{gate_color}]{result.risk_category}[/{gate_color}]")

    if result.autofix and result.autofix.score_delta > 0:
        table.add_row(
            "Auto-Fix Verified Boost",
            f"[bold green]+{result.autofix.score_delta:.1f}%[/bold green] (Projected: {result.autofix.projected_score:.1f}%)",
        )

    if use_ai and result.llm_response:
        cache_str = "[green]YES[/green]" if result.cache_hit else "[yellow]NO (Computed)[/yellow]"
        table.add_row("AI Cache Hit", cache_str)
        table.add_row("LLM Maintainability", f"{result.llm_response.maintainability_score}/100")

    console.print(table)

    # Vulnerability Table if any detected
    if result.vulnerabilities:
        v_table = Table(title="Detected SAST Vulnerabilities (OWASP / CWE)")
        v_table.add_column("Severity", style="bold red")
        v_table.add_column("Rule ID", style="cyan")
        v_table.add_column("CWE", style="yellow")
        v_table.add_column("Line", style="magenta")
        v_table.add_column("Title", style="white")

        for v in result.vulnerabilities:
            v_table.add_row(v.severity, v.rule_id, v.cwe_id, str(v.line), v.title)
        console.print(v_table)

    if use_ai and result.llm_response:
        console.print(
            Panel(
                f"[bold]Summary:[/bold] {result.llm_response.summary}\n\n"
                + "[bold]Suggestions:[/bold]\n"
                + "\n".join(f"- {s}" for s in result.llm_response.suggestions),
                title="[bold blue]AI Semantic Insights[/bold blue]",
                expand=False,
            )
        )

    # Export handlers
    if export_json:
        Path(export_json).write_text(generate_json_report([result], min_score=min_score), encoding="utf-8")
        console.print(f"[green]Exported JSON report to {export_json}[/green]")

    if export_md:
        Path(export_md).write_text(generate_markdown_report([result], min_score=min_score), encoding="utf-8")
        console.print(f"[green]Exported Markdown report to {export_md}[/green]")

    if export_sarif:
        Path(export_sarif).write_text(json.dumps(generate_sarif_report([result]), indent=2), encoding="utf-8")
        console.print(f"[green]Exported SARIF 2.1.0 security report to {export_sarif}[/green]")

    if not gate_passed:
        raise typer.Exit(code=2)


@app.command()
def scan(
    directory: str = typer.Argument(".", help="Target directory to scan"),
    recursive: bool = typer.Option(True, "--recursive/--no-recursive", "-r", help="Recursively scan subdirectories"),
    language: str = typer.Option(None, "--language", "-l", help="Filter by language name (e.g. python, typescript)"),
    min_score: int = typer.Option(DEFAULT_MIN_SCORE, "--min-score", "-m", help="CI/CD Quality Gate threshold"),
    sanitize: bool = typer.Option(True, "--sanitize/--no-sanitize", help="Redact secrets and PII"),
    use_ai: bool = typer.Option(False, "--ai", help="Enable AI LLM semantic evaluation"),
    export_json: str = typer.Option(None, "--export-json", help="Path to export structured JSON artifact"),
    export_md: str = typer.Option(None, "--export-md", help="Path to export Markdown report"),
    export_sarif: str = typer.Option(None, "--export-sarif", help="Path to export SARIF 2.1.0 security report"),
) -> None:
    """Recursively scan polyglot repositories and enforce CI/CD quality & security gates."""
    target_dir = Path(directory).resolve()
    if not target_dir.exists() or not target_dir.is_dir():
        console.print(f"[bold red]Error:[/bold red] Directory '{directory}' not found.")
        raise typer.Exit(code=1)

    runner = AnalysisRunner(use_ai=use_ai, sanitize=sanitize)

    with console.status(f"[bold green]Scanning directory {target_dir.name}...[/bold green]"):
        try:
            results = runner.analyze_directory(
                str(target_dir),
                recursive=recursive,
                language_filter=language,
            )
        except Exception as exc:
            console.print(f"[bold red]Directory scan failed:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc

    if not results:
        console.print("[yellow]No supported polyglot source files found.[/yellow]")
        raise typer.Exit(code=0)

    summary_table = Table(title=f"Scan Summary: {target_dir.name} ({len(results)} files)")
    summary_table.add_column("File", style="cyan")
    summary_table.add_column("Lang", style="blue")
    summary_table.add_column("SLOC", justify="right")
    summary_table.add_column("Cyclo", justify="right")
    summary_table.add_column("Cognitive", justify="right")
    summary_table.add_column("SAST Flaws", justify="right")
    summary_table.add_column("Security", justify="right")
    summary_table.add_column("Health Score", justify="right")
    summary_table.add_column("Gate", justify="center")

    total_failures = 0
    total_vulns = 0
    for r in results:
        gate_passed = r.overall_score >= min_score
        if not gate_passed:
            total_failures += 1
        total_vulns += len(r.vulnerabilities)

        gate_color = "green" if gate_passed else "red"
        gate_text = f"[{gate_color}]{'PASS' if gate_passed else 'FAIL'}[/{gate_color}]"

        summary_table.add_row(
            Path(r.file_path).name,
            r.language.capitalize(),
            str(r.total_lines),
            str(r.cyclomatic_complexity),
            str(r.cognitive_complexity),
            str(len(r.vulnerabilities)),
            f"{r.security_score:.1f}%",
            f"{r.overall_score:.1f}%",
            gate_text,
        )

    console.print(summary_table)

    avg_score = sum(r.overall_score for r in results) / len(results)
    console.print(f"\n[bold]Audited {len(results)} modules:[/bold] Average Score: {avg_score:.1f}% | Gate Failures: {total_failures} | Total SAST Flaws: {total_vulns}")

    if export_json:
        Path(export_json).write_text(generate_json_report(results, min_score=min_score), encoding="utf-8")
        console.print(f"[green]Exported JSON report to {export_json}[/green]")

    if export_md:
        Path(export_md).write_text(generate_markdown_report(results, min_score=min_score), encoding="utf-8")
        console.print(f"[green]Exported Markdown report to {export_md}[/green]")

    if export_sarif:
        Path(export_sarif).write_text(json.dumps(generate_sarif_report(results), indent=2), encoding="utf-8")
        console.print(f"[green]Exported SARIF 2.1.0 security report to {export_sarif}[/green]")

    if total_failures > 0:
        raise typer.Exit(code=2)


@app.command()
def cache_stats() -> None:
    """Display SQLite cache telemetry and hit rate statistics."""
    cache = CacheManager()
    stats = cache.get_telemetry()

    table = Table(title="SQLite Cache Telemetry")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="magenta")

    table.add_row("Cache Hits", str(stats.hits))
    table.add_row("Cache Misses", str(stats.misses))
    table.add_row("Cache Sets", str(stats.sets))
    table.add_row("Total Requests", str(stats.total_requests))
    table.add_row("Hit Rate", f"{stats.hit_rate_pct:.1f}%")
    table.add_row("Database Entries", str(stats.database_entries))

    console.print(table)


@app.command()
def cache_clear() -> None:
    """Purge all entries from the SQLite response cache."""
    cache = CacheManager()
    count = cache.clear()
    console.print(f"[bold green]Purged {count} entries from the cache database.[/bold green]")


if __name__ == "__main__":
    app()
