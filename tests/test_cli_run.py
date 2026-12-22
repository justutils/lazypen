import json
import re

import pytest
from lab import Lab, Reply
from typer.testing import CliRunner

from lazypen.cli import app

runner = CliRunner()
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{4}")
FILES = {"summary.md", "results.json", "manifest.json", "plan.json", "events.jsonl"}


@pytest.fixture(autouse=True)
def data_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    return tmp_path / "data" / "lazypen" / "runs"


@pytest.fixture
def lab():
    routes = {"/": Reply(200, [("Set-Cookie", "sid=sentinel-cookie-value")], b"sentinel-body")}
    with Lab(routes) as server:
        yield server


def run_lab(lab, *extra):
    return runner.invoke(app, ["run", "--url", lab.url + "/", *extra])


def test_run_creates_report(lab, data_home):
    result = run_lab(lab)
    assert result.exit_code == 0, result.output
    run_id = RUN_ID.search(result.stdout).group(0)
    folder = data_home / run_id
    assert str(folder / "summary.md") in result.stdout
    assert FILES <= {p.name for p in folder.iterdir()}
    for name in FILES:
        assert "sentinel-cookie-value" not in (folder / name).read_text()
        assert "sentinel-body" not in (folder / name).read_text()
    assert "sentinel" not in result.output


def test_run_json_is_clean(lab):
    result = run_lab(lab, "--json")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert set(payload) == {"manifest", "results", "path"}
    assert payload["manifest"]["status"] == "completed"
    assert "Avvio di" in result.stderr


def test_run_nothing():
    result = runner.invoke(app, ["run", "--network", "127.0.0.1"])
    assert result.exit_code == 2
    assert "Nessun controllo eseguibile" in result.output


def test_run_inconclusive_exits_three():
    with Lab({}, default=Reply(503)) as server:
        result = runner.invoke(app, ["run", "--url", server.url + "/"])
    assert result.exit_code == 3, result.output


def test_run_requires_single_origin():
    result = runner.invoke(app, ["run"])
    assert result.exit_code == 2


def test_show(lab):
    ran = run_lab(lab)
    run_id = RUN_ID.search(ran.stdout).group(0)
    shown = runner.invoke(app, ["show", run_id])
    assert shown.exit_code == 0, shown.output
    assert shown.stdout == ran.stdout
    as_json = runner.invoke(app, ["show", run_id, "--json"])
    assert json.loads(as_json.stdout)["manifest"]["run_id"] == run_id


@pytest.mark.parametrize("run_id", ["../../sentinel-id", "20261218T101502Z-0000", "sentinel-id"])
def test_show_invalid_or_missing(run_id):
    result = runner.invoke(app, ["show", run_id])
    assert result.exit_code == 1
    assert "sentinel-id" not in result.output
    assert run_id not in result.output
    assert "Traceback" not in result.output


def test_show_interrupted_without_results(data_home):
    folder = data_home / "20261218T101502Z-0000"
    folder.mkdir(parents=True)
    ran_manifest = {
        "run_id": folder.name,
        "status": "interrupted",
        "started_at": "2026-12-18T10:00:00Z",
        "lazypen_version": "0",
        "python_version": "3",
        "environment": {},
        "environment_path": None,
        "registered": False,
    }
    (folder / "manifest.json").write_text(json.dumps(ran_manifest))
    result = runner.invoke(app, ["show", folder.name])
    assert result.exit_code == 1
    assert "Risultati dell'esecuzione mancanti" in result.output


def test_run_recovers_interrupted_runs(lab, data_home):
    folder = data_home / "20261218T101502Z-0000"
    folder.mkdir(parents=True)
    manifest = {
        "run_id": folder.name,
        "status": "running",
        "started_at": "2026-12-18T10:00:00Z",
        "lazypen_version": "0",
        "python_version": "3",
        "environment": {"id": "old"},
        "environment_path": None,
        "registered": False,
    }
    (folder / "manifest.json").write_text(json.dumps(manifest))
    assert run_lab(lab).exit_code == 0
    assert json.loads((folder / "manifest.json").read_text())["status"] == "interrupted"
    assert (folder / "summary.md").is_file()


def test_catalog_status():
    result = runner.invoke(app, ["catalog"])
    rows = {line.split(" | ")[0]: line.split(" | ")[-1] for line in result.stdout.splitlines()}
    for test_id in ("http.headers", "http.cookies", "http.cors", "http.exposures"):
        assert rows[test_id] == "Disponibile"
    for test_id in ("tls.configuration", "network.services", "source.stack"):
        assert rows[test_id] == "Non ancora implementato"


def test_value_error_during_execution_is_operational(lab, monkeypatch):
    async def boom(*args, **kwargs):
        raise ValueError("sentinel-secret-detail")

    monkeypatch.setattr("lazypen.cli.execute", boom)
    result = run_lab(lab)
    assert result.exit_code == 1
    assert "sentinel-secret-detail" not in result.output


@pytest.mark.parametrize("error", [ValueError, OSError])
def test_show_operational_error_is_generic(lab, monkeypatch, error):
    ran = run_lab(lab)
    run_id = RUN_ID.search(ran.stdout).group(0)

    def broken(self, run_id):
        raise error("sentinel-secret-detail")

    monkeypatch.setattr("lazypen.cli.RunStore.load", broken)
    result = runner.invoke(app, ["show", run_id])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "sentinel-secret-detail" not in result.output
    assert "Traceback" not in result.output
    expected = "Errore operativo" if error is ValueError else "Impossibile leggere o scrivere"
    assert expected in result.stderr


@pytest.mark.parametrize("command", ["run", "show"])
def test_render_failure_is_generic(lab, monkeypatch, command):
    ran = run_lab(lab, "--json")
    run_id = json.loads(ran.stdout)["manifest"]["run_id"]

    def broken(*args, **kwargs):
        raise RuntimeError("sentinel-secret-detail")

    monkeypatch.setattr("lazypen.cli.render_terminal", broken)
    result = run_lab(lab) if command == "run" else runner.invoke(app, ["show", run_id])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Errore operativo" in result.stderr
    assert "sentinel-secret-detail" not in result.output
    assert "Traceback" not in result.output
