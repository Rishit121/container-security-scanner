from __future__ import annotations

from pathlib import Path

import click

from .engine import ScannerEngine
from .reporting import render_cli_report, write_json_report


@click.command()
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Optional path for a JSON report file.",
)
@click.option(
    "--json-only",
    is_flag=True,
    help="Skip rich terminal rendering and only write the JSON report.",
)
def main(output: Path | None, json_only: bool) -> None:
    """Scan running Docker containers for runtime security issues."""
    engine = ScannerEngine()
    report = engine.scan()

    output_path = write_json_report(report, str(output) if output else None)
    if not json_only:
        render_cli_report(report)

    if output_path:
        click.echo(f"JSON report written to {output_path}")


if __name__ == "__main__":
    main()
