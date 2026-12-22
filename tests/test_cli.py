import json
import socket
import stat
import subprocess

import click
import pytest
import typer
from typer.testing import CliRunner

from lazypen import cli
from lazypen.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def no_network_or_process(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Pianificazione con effetti esterni")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)


@pytest.mark.parametrize("args", [[], ["--help"], ["plan", "--help"]])
def test_help(args):
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "plan" in result.output.lower()


def test_catalog_marks_availability():
    result = runner.invoke(app, ["catalog", "--json"])
    assert result.exit_code == 0, result.output
    catalog = json.loads(result.stdout)
    assert len(catalog) == 7
    assert {t["id"] for t in catalog if t["implemented"]} == {
        "http.headers",
        "http.cookies",
        "http.cors",
        "http.exposures",
    }


@pytest.mark.parametrize(
    "args",
    [
        ["--env", "examples/development.yaml"],
        ["--url", "https://example.org"],
        ["--network", "10.0.0.0/24"],
        ["--network", "::1"],
    ],
)
def test_plan_json_without_side_effects(args):
    result = runner.invoke(app, ["plan", *args, "--json"])
    assert result.exit_code == 0, result.output
    plan = json.loads(result.stdout)
    assert plan["schema_version"] == "1.0"
    assert len(plan["items"]) == 7
    assert all(i["status"] in {"eligible", "unavailable", "excluded"} for i in plan["items"])
    assert {i["test_id"] for i in plan["items"] if i["status"] == "eligible"} <= {
        "http.headers",
        "http.cookies",
        "http.cors",
        "http.exposures",
    }
    assert plan["registered"] is (args[0] == "--env")


def test_source_plan(tmp_path):
    result = runner.invoke(app, ["plan", "--source", str(tmp_path), "--json"])
    assert result.exit_code == 0, result.output
    source = next(i for i in json.loads(result.stdout)["items"] if i["test_id"] == "source.stack")
    assert source["status"] == "unavailable"


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--url", "https://localhost", "--network", "localhost"],
        ["--url", "https://localhost", "--test", "missing"],
        ["--url", "https://localhost", "--group", "missing"],
        ["--url", "http://user:sentinel-secret@localhost"],
        ["--url", "https://localhost/?token=sentinel-secret"],
        ["--network", "127.1"],
    ],
)
def test_invalid_usage_is_redacted(args):
    result = runner.invoke(app, ["plan", *args])
    assert result.exit_code == 2, result.output
    assert "sentinel-secret" not in result.output
    assert "Traceback" not in result.output


def test_single_test_selection():
    result = runner.invoke(
        app, ["plan", "--url", "https://localhost", "--test", "http.headers", "--json"]
    )
    assert result.exit_code == 0, result.output
    selected = [
        i["test_id"] for i in json.loads(result.stdout)["items"] if i["status"] != "excluded"
    ]
    assert selected == ["http.headers"]


def test_group_and_configured_exclusions(tmp_path):
    path = tmp_path / "env.yaml"
    text = open("examples/development.yaml").read()
    path.write_text(
        text.replace(
            "profile: application", "profile: application\n  exclude_tests: [http.headers]"
        )
    )
    result = runner.invoke(app, ["plan", "--env", str(path), "--group", "http", "--json"])
    assert result.exit_code == 0, result.output
    items = json.loads(result.stdout)["items"]
    headers = next(i for i in items if i["test_id"] == "http.headers")
    assert headers["reason"] == "explicitly_excluded"
    assert headers["status"] == "excluded"


def test_output_is_private_and_never_overwritten(tmp_path):
    path = tmp_path / "plan.json"
    args = ["plan", "--url", "https://localhost", "--json", "--output", str(path)]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert first.stdout == ""
    assert json.loads(path.read_text())["registered"] is False
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    content = path.read_bytes()
    second = runner.invoke(app, args)
    assert second.exit_code == 1
    assert path.read_bytes() == content


def test_symlink_output_not_followed(tmp_path):
    original = tmp_path / "original"
    original.write_text("keep")
    link = tmp_path / "link"
    link.symlink_to(original)
    result = runner.invoke(app, ["plan", "--network", "localhost", "--output", str(link)])
    assert result.exit_code == 1
    assert original.read_text() == "keep"


def test_file_errors_exit_one(tmp_path):
    result = runner.invoke(app, ["plan", "--env", str(tmp_path / "absent")])
    assert result.exit_code == 1
    result = runner.invoke(
        app, ["plan", "--network", "localhost", "--output", str(tmp_path / "missing" / "plan")]
    )
    assert result.exit_code == 1


def test_out_of_scope_configuration_exit_two(tmp_path):
    path = tmp_path / "env.yaml"
    text = open("examples/development.yaml").read()
    path.write_text(text.replace("allowed_ports: [8000]", "allowed_ports: [9000]"))
    result = runner.invoke(app, ["plan", "--env", str(path)])
    assert result.exit_code == 2
    assert "ambito" in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["plan", "--url", "https://localhost", "https://user:sentinel-secret@localhost"],
        ["plan", "--url", "https://localhost", "--sentinel-secret"],
        ["--sentinel-secret"],
        ["sentinel-secret"],
    ],
)
def test_parser_errors_never_echo_raw_arguments(args):
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert "sentinel-secret" not in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["plan", "--url"],
        ["plan", "--bogus-secret=abc"],
    ],
)
def test_parser_errors_use_safe_message_once(args):
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert result.output.count("Parametri non validi. Usa --help per la sintassi.") == 1
    assert "No such option" not in result.output
    assert "bogus-secret" not in result.output
    assert "abc" not in result.output
    assert "Traceback" not in result.output
    assert not isinstance(result.exception, TypeError)


@pytest.mark.parametrize(
    ("args", "target"),
    [
        (["run", "--url", "http://127.0.0.1:1/"], "_plan_for"),
        (["show", "20261218T101502Z-0000"], "RunStore"),
        (["retest", "20261218T101502Z-0000"], "RunStore"),
    ],
)
def test_ctrl_c_exits_130(args, target, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(f"lazypen.cli.{target}", interrupt)
    result = runner.invoke(app, args)
    assert result.exit_code == 130, result.output
    assert "Interrotto" in result.stderr
    assert result.stdout == ""
    assert "Traceback" not in result.output


def test_usage_error_families_pinned():
    # Se Typer rinomina o rimuove la copia privata di Click, questo test deve fallire:
    # altrimenti i messaggi del parser tornerebbero a mostrare gli argomenti grezzi.
    # Import locale: se manca, fallisce questo test e non la raccolta dell'intero modulo.
    from typer._click.exceptions import NoSuchOption, UsageError

    assert cli._TyperUsageError is UsageError
    assert set(cli._USAGE_ERRORS) == {click.UsageError, UsageError}
    assert issubclass(NoSuchOption, UsageError)
    assert not issubclass(UsageError, click.UsageError)
    command = typer.main.get_command(app)
    with pytest.raises(cli._USAGE_ERRORS) as raised:
        command.main(["plan", "--sentinel-secret"], standalone_mode=False)
    assert type(raised.value) is UsageError
    assert raised.value.message == "Parametri non validi. Usa --help per la sintassi."
