from typer.testing import CliRunner

from chalice_warden import __version__
from chalice_warden.cli import app

runner = CliRunner()


def test_version_command_prints_version() -> None:
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0
    assert __version__ in result.output
