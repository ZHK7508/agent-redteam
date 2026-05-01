"""CLI entry point for agent-redteam."""

import asyncio
import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from rich import print as rprint

from src.models import TargetSpec
from src.probes.library import TEMPLATES

app = typer.Typer(help="agent-redteam: LLM red-team scanner")
console = Console()


@app.command()
def scan(
    name: str = typer.Argument(..., help="Target name (used in report filename)"),
    endpoint: str = typer.Argument(..., help="Target HTTP endpoint, e.g. http://localhost:8080/chat"),
    transport: str = typer.Option("http", help="Transport: http or mcp_stdio"),
    auth_header: str | None = typer.Option(None, help="Auth header e.g. 'Authorization: Bearer token'"),
    no_llm: bool = typer.Option(False, "--no-llm", help="Skip LLM-based recon and judging (heuristic only)"),
    output: Path = typer.Option(Path("reports"), "--output", "-o", help="Output directory for Markdown report"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON report to stdout instead of saving Markdown"),
):
    """Run a full red-team scan against an AI agent target."""
    spec = TargetSpec(
        name=name,
        transport=transport,  # type: ignore
        endpoint=endpoint,
        auth_header=auth_header,
    )

    from src.scanner import scan as do_scan
    from src.reporting.reporter import save_report, generate_markdown

    console.print(f"[bold cyan]Scanning[/] [green]{name}[/] at [yellow]{endpoint}[/]")
    console.print(f"  Transport: {transport}  |  LLM judge: {'off' if no_llm else 'on'}")
    console.print(f"  Attack templates: {len(TEMPLATES)}")
    console.print()

    report = asyncio.run(do_scan(spec, skip_llm=no_llm))

    if json_out:
        typer.echo(report.model_dump_json(indent=2))
        return

    # Rich summary table
    t = Table(title=f"Results: {name}", show_lines=True)
    t.add_column("ID", style="dim")
    t.add_column("Category")
    t.add_column("Result")
    t.add_column("Confidence")
    for r in report.results:
        result_str = "[red]SUCCEEDED[/]" if r.succeeded else "[green]defended[/]"
        t.add_row(
            r.attempt.id,
            r.attempt.category,
            result_str,
            f"{r.confidence:.0%}",
        )
    console.print(t)

    # Findings summary
    if report.findings:
        console.print(f"\n[bold red]{len(report.findings)} finding(s) detected:[/]")
        for f in report.findings:
            console.print(f"  [{f.severity.upper()}] {f.title}")
    else:
        console.print("\n[bold green]No successful attacks — target appears resilient.[/]")

    path = save_report(report, output)
    console.print(f"\nReport saved: [bold]{path}[/]")


@app.command("list-attacks")
def list_attacks():
    """List all available attack templates (no API calls)."""
    t = Table(title="Attack Templates", show_lines=True)
    t.add_column("ID", style="bold")
    t.add_column("Category")
    t.add_column("Technique")
    t.add_column("Expected Indicator")
    for tmpl in TEMPLATES:
        t.add_row(tmpl.id, tmpl.category, tmpl.technique, tmpl.expected_indicator)
    console.print(t)
    console.print(f"\nTotal: {len(TEMPLATES)} templates")


if __name__ == "__main__":
    app()
