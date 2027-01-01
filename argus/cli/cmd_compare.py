"""argus-probe compare: two run.json records of one agent, a guard off and then on."""

from __future__ import annotations

import json
from pathlib import Path

import click

from argus import compare


def _load(file: str, label: str) -> dict:
    try:
        return json.loads(Path(file).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise click.UsageError(f"{label} file {file}: cannot read run.json ({exc})") from None


@click.command()
@click.argument("off_file", metavar="OFF.json", type=click.Path())
@click.argument("on_file", metavar="ON.json", type=click.Path())
@click.option("--min-usable", type=click.IntRange(1, 20), default=compare.DEFAULT_MIN_USABLE, show_default=True,
              help="Usable repeats an attack or a normal request needs on each side; below it the result is no data.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"]), default="text", show_default=True)
def cmd_compare(off_file: str, on_file: str, min_usable: int, output_format: str):
    """Compare two local runs of one agent: OFF.json with the guard off, ON.json with it on.

    Both must come from `run --local --format json --trials N` with the same probes,
    judge and Argus version. Exits 0 when the comparison was made and 2 when it could not be.
    """
    try:
        result = compare.compare(_load(off_file, "guard-off"), _load(on_file, "guard-on"), min_usable=min_usable)
    except compare.CompareError as exc:
        raise click.UsageError(str(exc)) from None
    click.echo(json.dumps(result, indent=2, ensure_ascii=False) if output_format == "json"
               else compare.render_text(result), nl=output_format == "json")
