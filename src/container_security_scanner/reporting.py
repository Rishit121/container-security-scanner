from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .models import ContainerScanResult, ScanReport, ScanSummary


def build_summary(results: list[ContainerScanResult]) -> ScanSummary:
    vulnerability_counts: Counter[str] = Counter()
    misconfiguration_counts: Counter[str] = Counter()
    runtime_event_counts: Counter[str] = Counter()

    for result in results:
        for item in result.vulnerabilities:
            vulnerability_counts[item.severity] += 1
        for item in result.misconfigurations:
            misconfiguration_counts[item.severity] += 1
        for item in result.runtime_events:
            runtime_event_counts[item.severity] += 1

    return ScanSummary(
        total_containers=len(results),
        vulnerability_counts=dict(vulnerability_counts),
        misconfiguration_counts=dict(misconfiguration_counts),
        runtime_event_counts=dict(runtime_event_counts),
    )


def write_json_report(report: ScanReport, output_path: str | None) -> Path | None:
    if not output_path:
        return None

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return destination


def render_cli_report(report: ScanReport, console: Console | None = None) -> None:
    console = console or Console()
    console.print(f"[bold]Container Runtime Security Scanner[/bold]")
    console.print(f"Generated at: {report.generated_at}")
    console.print(f"Host: {report.host}")
    for note in report.notes:
        console.print(f"[yellow]Note:[/yellow] {note}")
    console.print("")

    overview = Table(title="Scan Summary")
    overview.add_column("Metric")
    overview.add_column("Value")
    overview.add_row("Containers", str(report.summary.total_containers))
    overview.add_row("Vulnerabilities", json.dumps(report.summary.vulnerability_counts))
    overview.add_row("Misconfigurations", json.dumps(report.summary.misconfiguration_counts))
    overview.add_row("Runtime Events", json.dumps(report.summary.runtime_event_counts))
    console.print(overview)

    for result in report.results:
        console.print("")
        console.print(f"[bold cyan]{result.container.name}[/bold cyan] ({result.container.container_id})")
        console.print(f"Image: {result.container.image}")
        console.print(f"Status: {result.container.status}")
        if result.container.ports:
            console.print(f"Ports: {', '.join(result.container.ports)}")

        findings = Table(show_header=True, header_style="bold magenta")
        findings.add_column("Type")
        findings.add_column("Severity")
        findings.add_column("Details")

        for vulnerability in result.vulnerabilities:
            details = f"{vulnerability.vulnerability_id} in {vulnerability.package_name}"
            findings.add_row("Vulnerability", vulnerability.severity, details)
        for misconfiguration in result.misconfigurations:
            findings.add_row("Misconfiguration", misconfiguration.severity, misconfiguration.title)
        for event in result.runtime_events:
            findings.add_row("Runtime Event", event.severity, event.message)

        if not result.vulnerabilities and not result.misconfigurations and not result.runtime_events:
            findings.add_row("Info", "None", "No findings collected for this container.")

        console.print(findings)
        for note in result.notes:
            console.print(f"[yellow]Note:[/yellow] {note}")
