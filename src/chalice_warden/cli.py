"""Command-line interface."""

import typer

from chalice_warden import __version__

app = typer.Typer(
    help="Analyze nginx logs: usual traffic, possible threats, and errors.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """chalice-warden: a log analyzer for self-hosted web servers."""


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(f"chalice-warden {__version__}")
