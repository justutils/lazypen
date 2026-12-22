import asyncio
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from lab import Lab, Reply, reserve_port
from typer.testing import CliRunner

from lazypen.checks import CHECKS
from lazypen.cli import app
from lazypen.config import load_environment
from lazypen.models import Target
from lazypen.results import CheckResult, Finding, RunManifest, RunResults
from lazypen.store import RunStore

runner = CliRunner()
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{4}")
HTTP_CHECKS = {"http.headers", "http.cookies", "http.cors", "http.exposures"}
EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "webapp.yaml"

SECRET_ENV = "sentinel-env-password"
SECRET_COOKIE = "sentinel-cookie-value"
SECRET_DEBUG = "sentinel-debug-token"
SECRET_QUERY = "sentinel-redirect-query"
SAFE_HEADERS = [
    ("Content-Type", "text/html"),
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
]
PAGE = b"<html><body>sentinel-body</body></html>"


@pytest.fixture(autouse=True)
def data_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    return tmp_path / "data" / "lazypen" / "runs"


def broken_page(request):
    headers = [
        ("Content-Type", "text/html"),
        ("Set-Cookie", f"sid={SECRET_COOKIE}"),
        ("X-Debug-Token", SECRET_DEBUG),
    ]
    if origin := request.header("Origin"):
        headers += [
            ("Access-Control-Allow-Origin", origin),
            ("Access-Control-Allow-Credentials", "true"),
        ]
    return Reply(200, headers, PAGE)


def broken_routes():
    """Almeno un problema per ciascun controllo HTTP."""
    return {
        "/": broken_page,
        "/.env": Reply(
            200,
            [("Content-Type", "text/plain")],
            f"APP_KEY=base64:abc\nDB_PASSWORD={SECRET_ENV}\n".encode(),
        ),
        "/telescope": Reply(302, [("Location", f"/login?token={SECRET_QUERY}#{SECRET_QUERY}")]),
    }


def fixed_routes(*extra_headers):
    cookie = ("Set-Cookie", "sid=fixed; HttpOnly; SameSite=Lax")
    return {"/": Reply(200, [*SAFE_HEADERS, cookie, *extra_headers], PAGE)}


def write_env(path, port, *, env_id="lab", ports=None, **limits):
    data = {
        "schema_version": "1.0",
        "id": env_id,
        "name": "Lab",
        "targets": [{"id": "web", "kind": "url", "value": f"http://127.0.0.1:{port}/"}],
        "scope": {"allowed_hosts": ["127.0.0.1"], "allowed_ports": ports or [port]},
        "limits": {
            "concurrency": 4,
            "requests_per_second": 20,
            "timeout_seconds": 5,
            "max_requests": 100,
            **limits,
        },
    }
    path.write_text(yaml.safe_dump(data))
    return path


def invoke(*args):
    return runner.invoke(app, [str(a) for a in args])


def first_run(env_file):
    result = invoke("run", "--env", env_file, "--json")
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def retest(run_id, *extra):
    return invoke("retest", run_id, "--json", *extra)


def problems(payload, include_info=False):
    return {
        f["fingerprint"]: f
        for check in payload["results"]["checks"]
        for f in check["findings"]
        if include_info or f["severity"] != "info"
    }


def states(payload):
    return {c["fingerprint"]: (c["state"], c["reason"]) for c in payload["results"]["changes"]}


def carried(payload):
    return {p["finding"]["fingerprint"]: p for p in payload["results"]["carried"]}


def run_ids(data_home):
    return sorted(p.name for p in data_home.iterdir()) if data_home.is_dir() else []


def test_fix_cycle(tmp_path):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        found = {f["check_id"] for f in problems(first).values()}
        assert found == HTTP_CHECKS
        lab.routes = fixed_routes()
        result = retest(first["manifest"]["run_id"])
    assert result.exit_code == 0, result.output
    second = json.loads(result.stdout)
    assert second["manifest"]["parent_run_id"] == first["manifest"]["run_id"]
    assert second["manifest"]["environment_path"] == str(env.resolve())
    changes = states(second)
    for fingerprint in problems(first, include_info=True):
        assert changes[fingerprint] == ("not_detected", None)
    assert second["results"]["carried"] == []


@pytest.mark.parametrize("failure", ["bad_gateway", "slow", "down", "budget"])
def test_never_resolved_on_error(failure, tmp_path):
    lab = Lab(broken_routes())
    lab.__enter__()
    port = lab.port
    env = write_env(tmp_path / "env.yaml", port)
    reserved = None
    try:
        first = first_run(env)
        # Il server non viene corretto: un "non più rilevato" sarebbe un falso risultato.
        if failure == "bad_gateway":
            lab.routes, lab.default = {}, Reply(502)
        elif failure == "slow":
            lab.routes, lab.default = {}, Reply(200, delay=3)
            write_env(env, port, timeout_seconds=0.5)
        elif failure == "down":
            lab.__exit__()
            # La porta resta occupata (connessioni rifiutate) fino al riavvio del server.
            reserved = reserve_port(port)
        else:
            write_env(env, port, max_requests=1)
        result = retest(first["manifest"]["run_id"])
        assert result.exit_code == 3, result.output
        error = json.loads(result.stdout)
        changes = states(error)
        assert all(state != "not_detected" for state, _ in changes.values())
        open_after = set(carried(error)) | set(problems(error))
        assert set(problems(first)) <= open_after

        if failure == "down":
            reserved.close()
            reserved = None
            lab = Lab(fixed_routes(), port=port)
            lab.__enter__()
        else:
            lab.routes, lab.default = fixed_routes(), Reply(404)
        write_env(env, port)
        result = retest(error["manifest"]["run_id"])
        assert result.exit_code == 0, result.output
        fixed = json.loads(result.stdout)
        changes = states(fixed)
        for fingerprint in problems(first):
            assert changes[fingerprint] == ("not_detected", None)
    finally:
        if reserved is not None:
            reserved.close()
        lab.__exit__()


def test_cancelled_retest_keeps_problems(tmp_path, monkeypatch):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)

        async def cancel_run(ctx):
            main = next(t for t in asyncio.all_tasks() if t.get_coro().__name__ == "execute")
            main.cancel()
            await asyncio.sleep(30)

        monkeypatch.setitem(CHECKS, "http.exposures", cancel_run)
        result = retest(first["manifest"]["run_id"])
    assert result.exit_code == 130, result.output
    payload = json.loads(result.stdout)
    assert payload["manifest"]["status"] == "cancelled"
    changes = states(payload)
    kept = carried(payload)
    for fingerprint, finding in problems(first).items():
        state, _ = changes[fingerprint]
        assert state != "not_detected"
        if state != "still_present":
            assert kept[fingerprint]["found_in"] == first["manifest"]["run_id"]
        if finding["check_id"] == "http.exposures":
            assert kept[fingerprint]["reason"] == "cancelled"


def test_only_checks_with_problems(tmp_path, data_home):
    routes = {"/": Reply(200, [*SAFE_HEADERS, ("Set-Cookie", "sid=x")], PAGE)}
    with Lab(routes) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        assert {f["check_id"] for f in problems(first, include_info=True).values()} == {
            "http.cookies"
        }
        run_id = first["manifest"]["run_id"]
        only = retest(run_id)
        everything = retest(run_id, "--all")
    assert only.exit_code == 0, only.output
    payload = json.loads(only.stdout)
    assert [c["check_id"] for c in payload["results"]["checks"]] == ["http.cookies"]
    plan = json.loads((data_home / payload["manifest"]["run_id"] / "plan.json").read_text())
    reasons = {i["test_id"]: i["reason"] for i in plan["items"]}
    for check_id in HTTP_CHECKS - {"http.cookies"}:
        assert reasons[check_id] == "not_selected_for_retest"
    assert everything.exit_code == 0, everything.output
    payload = json.loads(everything.stdout)
    assert {c["check_id"] for c in payload["results"]["checks"]} == HTTP_CHECKS


def test_only_info(tmp_path, data_home):
    with Lab(fixed_routes(("X-Powered-By", "PHP/8.3"))) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        findings = problems(first, include_info=True).values()
        assert findings and all(f["severity"] == "info" for f in findings)
        before = run_ids(data_home)
        result = invoke("retest", first["manifest"]["run_id"])
    assert result.exit_code == 0, result.output
    assert "--all" in result.stdout
    assert run_ids(data_home) == before


def test_current_permissions_win(tmp_path):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        sent = len(lab.requests)
        write_env(env, lab.port, ports=[lab.port + 1])
        result = retest(first["manifest"]["run_id"])
        assert result.exit_code == 2, result.output
        assert len(lab.requests) == sent


def test_environment_exclusion_kept(tmp_path):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        data = yaml.safe_load(env.read_text())
        data["tests"] = {"exclude_tests": ["http.cors"]}
        env.write_text(yaml.safe_dump(data))
        result = retest(first["manifest"]["run_id"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert "http.cors" not in {c["check_id"] for c in payload["results"]["checks"]}
    changes = states(payload)
    for fingerprint, finding in problems(first).items():
        if finding["check_id"] == "http.cors":
            assert changes[fingerprint] == ("unverifiable", "check_excluded")
            assert fingerprint in carried(payload)


def test_all_includes_carried_problems(tmp_path):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        data = yaml.safe_load(env.read_text())
        data["tests"] = {"exclude_tests": ["http.cors"]}
        env.write_text(yaml.safe_dump(data))
        second = json.loads(retest(first["manifest"]["run_id"]).stdout)
        assert "http.cors" not in {c["check_id"] for c in second["results"]["checks"]}
        write_env(env, lab.port)
        result = retest(second["manifest"]["run_id"], "--all")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert {c["check_id"] for c in payload["results"]["checks"]} == HTTP_CHECKS
    changes = states(payload)
    for fingerprint, finding in problems(first).items():
        if finding["check_id"] == "http.cors":
            assert changes[fingerprint] == ("still_present", None)


def test_cosmetic_url_edit_keeps_problems_comparable(tmp_path):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        data = yaml.safe_load(env.read_text())
        data["targets"][0]["value"] = f"HTTP://127.0.0.1:{lab.port}"
        env.write_text(yaml.safe_dump(data))
        lab.routes = {**broken_routes(), "/.env": Reply(404)}
        result = retest(first["manifest"]["run_id"])
    assert result.exit_code == 0, result.output
    changes = states(json.loads(result.stdout))
    for fingerprint, finding in problems(first).items():
        expected = "not_detected" if finding["location"] == "path:/.env" else "still_present"
        assert changes[fingerprint] == (expected, None)


def test_environment_file_missing(tmp_path):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        moved = env.rename(tmp_path / "moved.yaml")
        missing = retest(first["manifest"]["run_id"])
        assert missing.exit_code == 1
        assert "--env" in missing.output
        assert "Traceback" not in missing.output
        found = retest(first["manifest"]["run_id"], "--env", moved)
    assert found.exit_code == 0, found.output
    assert json.loads(found.stdout)["manifest"]["environment_path"] == str(moved.resolve())


def test_environment_target_changed(tmp_path):
    with Lab(broken_routes()) as old, Lab(fixed_routes()) as new:
        env = write_env(tmp_path / "env.yaml", old.port)
        first = first_run(env)
        write_env(env, new.port)
        result = retest(first["manifest"]["run_id"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    changes = states(payload)
    for fingerprint in problems(first, include_info=True):
        assert changes[fingerprint] == ("unverifiable", "not_comparable")
    assert all(state != "not_detected" for state, _ in changes.values())
    assert set(problems(first)) <= set(carried(payload))


def test_other_environment_rejected(tmp_path):
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        first = first_run(env)
        sent = len(lab.requests)
        other = write_env(tmp_path / "other.yaml", lab.port, env_id="other")
        result = retest(first["manifest"]["run_id"], "--env", other)
        assert result.exit_code == 2, result.output
        assert len(lab.requests) == sent


def test_retest_running():
    store = RunStore()
    writer = store.create()
    try:
        writer.save_manifest(
            RunManifest(
                run_id=writer.run_id,
                status="running",
                started_at=datetime.now(UTC),
                lazypen_version="0",
                python_version="3",
                environment={"id": "lab"},
                environment_path=None,
                registered=False,
            )
        )
        result = retest(writer.run_id)
    finally:
        writer.close()
    assert result.exit_code == 1
    assert "in corso" in result.output


@pytest.mark.parametrize("run_id", ["../../sentinel-id", "20261218T101502Z-0000"])
def test_retest_invalid_or_missing(run_id):
    result = invoke("retest", run_id)
    assert result.exit_code == 1
    assert run_id not in result.output
    assert "Traceback" not in result.output


def test_temporary_target():
    with Lab(broken_routes()) as lab:
        ran = invoke("run", "--url", lab.url + "/", "--json")
        assert ran.exit_code == 0, ran.output
        first = json.loads(ran.stdout)
        result = retest(first["manifest"]["run_id"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["manifest"]["registered"] is False
    assert payload["manifest"]["environment_path"] is None
    assert payload["manifest"]["parent_run_id"] == first["manifest"]["run_id"]
    changes = states(payload)
    for fingerprint in problems(first):
        assert changes[fingerprint] == ("still_present", None)


def test_temporary_target_rejects_env(tmp_path):
    with Lab(broken_routes()) as lab:
        ran = invoke("run", "--url", lab.url + "/", "--json")
        assert ran.exit_code == 0, ran.output
        sent = len(lab.requests)
        env = write_env(tmp_path / "adhoc.yaml", lab.port, env_id="adhoc")
        result = retest(json.loads(ran.stdout)["manifest"]["run_id"], "--env", env)
        assert result.exit_code == 2, result.output
        assert "temporaneo" in result.output
        assert len(lab.requests) == sent


def test_no_secret_on_disk_or_output(tmp_path, data_home):
    outputs = []
    with Lab(broken_routes()) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        ran = invoke("run", "--env", env)
        outputs.append(ran)
        run_id = RUN_ID.search(ran.stdout).group(0)
        outputs.append(invoke("show", run_id))
        outputs.append(invoke("show", run_id, "--json"))
        outputs.append(invoke("retest", run_id))
        again = retest(run_id)
        outputs.append(again)
        outputs.append(retest(json.loads(again.stdout)["manifest"]["run_id"]))
    files = [p for p in data_home.rglob("*") if p.is_file()]
    assert len(files) >= 15
    for path in files:
        assert "sentinel" not in path.read_text(encoding="utf-8", errors="replace")
    for result in outputs:
        assert result.exit_code == 0, result.output
        assert "sentinel" not in result.stdout
        assert "sentinel" not in result.stderr


def test_example_environment():
    environment = load_environment(EXAMPLE)
    assert [t.value for t in environment.targets] == [
        "http://127.0.0.1:8000/",
        "http://127.0.0.1:8000/api",
    ]
    assert environment.scope.allowed_ports == [8000]
    assert [p.path for p in environment.exposures.extra_paths] == ["/app/telescope"]


def _stored_temporary_run(kind, value):
    """Esecuzione conclusa su un bersaglio temporaneo, con un problema aperto."""
    target = Target(id="adhoc", kind=kind, value=value)
    store = RunStore()
    writer = store.create()
    try:
        found = Finding(
            fingerprint="f1",
            check_id="http.headers",
            revision="1",
            rule="r",
            subject=target.value,
            location="header:x",
            severity="medium",
            confidence="confirmed",
            title="T",
            explanation="E",
            recommendation="R",
        )
        check = CheckResult(
            check_id="http.headers",
            revision="1",
            target_id="adhoc",
            subject=target.value,
            status="completed",
            outcome="finding",
            findings=[found],
        )
        writer.save_results(RunResults(run_id=writer.run_id, checks=[check]))
        writer.save_manifest(
            RunManifest(
                run_id=writer.run_id,
                status="completed",
                started_at=datetime.now(UTC),
                ended_at=datetime.now(UTC),
                lazypen_version="0",
                python_version="3",
                environment={
                    "id": "adhoc",
                    "name": "Bersaglio temporaneo",
                    "targets": [target.model_dump(mode="json")],
                },
                environment_path=None,
                registered=False,
            )
        )
    finally:
        writer.close()
    return writer.run_id


@pytest.mark.parametrize("kind", ["source", "network"])
@pytest.mark.parametrize("extra", [[], ["--all"]])
def test_temporary_source_or_network_has_nothing_to_run(kind, extra, tmp_path, data_home):
    value = str(tmp_path) if kind == "source" else "127.0.0.1"
    run_id = _stored_temporary_run(kind, value)
    before = run_ids(data_home)
    result = invoke("retest", run_id, *extra)
    assert result.exit_code == 2, result.output
    assert "Nessun controllo eseguibile" in result.stderr
    assert "Traceback" not in result.output
    assert run_ids(data_home) == before


def test_path_parameters_never_stored(tmp_path, data_home):
    secret = "sentinel-jsessionid"
    login = Reply(200, [("Content-Type", "text/html")], b"<html><title>Horizon</title></html>")
    routes = {
        "/": Reply(302, [("Location", f"/login;jsessionid={secret}")]),
        "/horizon": Reply(302, [("Location", f"/admin;jsessionid={secret}/horizon")]),
        f"/login;jsessionid={secret}": login,
        f"/admin;jsessionid={secret}/horizon": login,
    }
    with Lab(routes) as lab:
        env = write_env(tmp_path / "env.yaml", lab.port)
        ran = invoke("run", "--env", env, "--json")
        shown = invoke("show", json.loads(ran.stdout)["manifest"]["run_id"])
    payload = json.loads(ran.stdout)
    finding = next(
        f
        for c in payload["results"]["checks"]
        for f in c["findings"]
        if f["rule"] == "horizon_exposed"
    )
    assert finding["evidence"]["redirected_to"] == "/admin/horizon"
    files = [p for p in data_home.rglob("*") if p.is_file()]
    assert files
    for path in files:
        assert secret not in path.read_text(encoding="utf-8", errors="replace")
    for result in (ran, shown):
        assert secret not in result.output
