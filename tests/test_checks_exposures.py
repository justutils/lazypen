import asyncio
import gzip

from lab import Lab, Reply

from lazypen.catalog import get_catalog
from lazypen.checks import CHECKS, CheckContext, PageCache
from lazypen.models import Exposures, ExtraPath, Limits, Scope
from lazypen.net import ScopedClient
from lazypen.results import Gap

FAST = Limits(concurrency=4, requests_per_second=20, timeout_seconds=5, max_requests=50)
DEFINITION = {d.id: d for d in get_catalog()}["http.exposures"]
HTML = ("Content-Type", "text/html; charset=utf-8")
TEXT = ("Content-Type", "text/plain")
JSON = ("Content-Type", "application/json")
PATHS = ["/.env", "/.git/HEAD", "/telescope", "/horizon", "/api/swagger"]

ENV = Reply(200, [TEXT], b"APP_ENV=production\nDB_PASSWORD=hunter2\n")
GIT = Reply(200, [TEXT], b"ref: refs/heads/main\n")
TELESCOPE = Reply(200, [HTML], b"<html><title>Telescope - Requests</title></html>")
HORIZON = Reply(200, [HTML], b"<html><title>Horizon</title></html>")
SWAGGER = Reply(200, [HTML], b'<div id="swagger-ui"></div>')
EXPOSED = {
    "/.env": ENV,
    "/.git/HEAD": GIT,
    "/telescope": TELESCOPE,
    "/horizon": HORIZON,
    "/api/swagger": SWAGGER,
}


async def _resolve(host, port):
    return ["127.0.0.1"]


def run(lab, extra=(), limits=FAST, port=None):
    port = port or lab.port
    scope = Scope(allowed_hosts=["127.0.0.1"], allowed_ports=[port])
    exposures = Exposures(extra_paths=[ExtraPath(path=p, kind=k) for p, k in extra])

    async def main():
        client = ScopedClient(scope, limits, _resolve)
        try:
            ctx = CheckContext(
                client, "t", f"http://127.0.0.1:{port}", DEFINITION, exposures, PageCache()
            )
            return await CHECKS["http.exposures"](ctx)
        finally:
            await client.aclose()

    return asyncio.run(main())


def by_rule(result):
    return {f.rule: f for f in result.findings}


def test_detects_each_exposure():
    with Lab(EXPOSED) as lab:
        result = run(lab)
    found = by_rule(result)
    assert {r: f.severity for r, f in found.items()} == {
        "env_exposed": "critical",
        "git_exposed": "high",
        "telescope_exposed": "high",
        "horizon_exposed": "high",
        "swagger_exposed": "info",
    }
    assert all(f.status_code == 200 and f.confidence == "confirmed" for f in found.values())
    assert found["env_exposed"].location == "path:/.env"
    assert found["env_exposed"].final_url.endswith("/.env")
    assert result.status == "completed" and result.outcome == "finding"
    assert set(result.verified) == {f"path:{p}" for p in PATHS}


def test_swagger_json():
    body = b'{"openapi": "3.0.0", "info": {}}'
    with Lab({"/api/swagger": Reply(200, [JSON], body)}) as lab:
        assert "swagger_exposed" in by_rule(run(lab))


def test_swagger_deeply_nested_json_not_recognised():
    body = b"[" * 200_000 + b"]" * 200_000
    with Lab({**EXPOSED, "/api/swagger": Reply(200, [JSON], body)}) as lab:
        result = run(lab)
    assert result.status == "completed"
    assert "swagger_exposed" not in by_rule(result)
    assert "env_exposed" in by_rule(result)
    assert "path:/api/swagger" in result.verified
    assert any(n.startswith("/api/swagger:") for n in result.notes)


def test_env_content_never_kept():
    with Lab({"/.env": ENV}) as lab:
        result = run(lab)
    assert by_rule(result)["env_exposed"].severity == "critical"
    dumped = result.model_dump_json()
    assert "hunter2" not in dumped and "DB_PASSWORD" not in dumped


def test_panel_title_before_large_assets():
    body = b"<html><title>Telescope</title><script>" + b"x" * (2 * 1024 * 1024) + b"</script>"
    with Lab({"/telescope": Reply(200, [HTML], body)}) as lab:
        assert "telescope_exposed" in by_rule(run(lab))


def test_catch_all_application():
    page = Reply(200, [HTML], b"<html><title>App</title></html>")
    with Lab({}, default=page) as lab:
        result = run(lab)
    assert result.findings == [] and result.outcome == "no_finding"
    assert len(result.notes) == 5
    assert set(result.verified) == {f"path:{p}" for p in PATHS}


def test_catch_all_matching_signature():
    with Lab({}, default=SWAGGER) as lab:
        result = run(lab)
    assert result.findings == []


def test_not_exposed():
    for reply in (
        Reply(401),
        Reply(403),
        Reply(404),
        Reply(405),
        Reply(302, [("Location", "/login")]),
    ):
        with Lab({"/login": Reply(200, [HTML], b"<html>login</html>")}, default=reply) as lab:
            result = run(lab)
        assert result.findings == [], reply
        assert set(result.verified) == {f"path:{p}" for p in PATHS}, reply
        assert result.gaps == []


def test_unhealthy_path():
    routes = {"/horizon": Reply(502), "/.env": ENV}
    with Lab(routes) as lab:
        result = run(lab)
    assert "env_exposed" in by_rule(result)
    assert Gap(location="path:/horizon", reason="unhealthy_response") in result.gaps
    assert "path:/horizon" not in result.verified
    assert result.status == "completed"


def test_compressed_response():
    body = gzip.compress(b"APP_ENV=production\nDB_PASSWORD=hunter2\n")
    with Lab({"/.env": Reply(200, [TEXT, ("Content-Encoding", "gzip")], body)}) as lab:
        result = run(lab)
    assert Gap(location="path:/.env", reason="encoded_response") in result.gaps
    assert result.findings == [] and "path:/.env" not in result.verified


def test_blocked_redirect():
    routes = {
        "/horizon": Reply(302, [("Location", "http://other.invalid:81/horizon")]),
        "/telescope": Reply(302, [("Location", "http://other.invalid:81/login")]),
    }
    with Lab(routes) as lab:
        result = run(lab)
    assert Gap(location="path:/horizon", reason="out_of_scope_redirect") in result.gaps
    assert "path:/telescope" in result.verified
    assert "path:/horizon" not in result.verified


def test_extra_path():
    with Lab({"/app/telescope": TELESCOPE}) as lab:
        result = run(lab, extra=[("/app/telescope", "telescope")])
        paths = [r.path for r in lab.requests]
    assert by_rule(result)["telescope_exposed"].location == "path:/app/telescope"
    assert "path:/app/telescope" in result.verified
    assert len(paths) == 7  # canary, cinque iniziali, un extra


def test_extra_path_same_as_initial():
    with Lab({"/telescope": TELESCOPE}) as lab:
        result = run(lab, extra=[("/telescope/", "telescope")])
        paths = [r.path for r in lab.requests]
    assert paths.count("/telescope") + paths.count("/telescope/") == 1
    assert len(result.findings) == 1


def test_canary_inconclusive_makes_findings_probable():
    with Lab({"/.env": ENV}, default=Reply(503)) as lab:
        result = run(lab)
    assert by_rule(result)["env_exposed"].confidence == "probable"


def test_budget_exhausted():
    limits = Limits(concurrency=1, requests_per_second=20, timeout_seconds=5, max_requests=2)
    with Lab({"/.env": ENV}) as lab:
        result = run(lab, limits=limits)
    assert result.status == "failed" and result.reason == "budget_exhausted"
    assert "env_exposed" in by_rule(result)


def test_unreachable():
    with Lab({}) as lab:
        port = lab.port
    result = run(lab, port=port)
    assert result.status == "failed" and result.reason == "connection_error"
    assert result.findings == []


def test_in_scope_redirect_to_swagger_page():
    routes = {
        "/api/swagger": Reply(302, [("Location", "/api/swagger/index.html")]),
        "/api/swagger/index.html": SWAGGER,
    }
    with Lab(routes) as lab:
        result = run(lab)
    found = by_rule(result)
    assert found["swagger_exposed"].location == "path:/api/swagger"
    assert found["swagger_exposed"].final_url.endswith("/api/swagger/index.html")


def test_redirect_to_login_not_exposed():
    routes = {
        "/horizon": Reply(302, [("Location", "/login")]),
        "/login": Reply(200, [HTML], b"<html><title>Login</title></html>"),
    }
    with Lab(routes) as lab:
        result = run(lab)
    assert result.findings == [] and "path:/horizon" in result.verified


def test_canary_redirected_to_login_is_conclusive():
    login = Reply(200, [HTML], b"<html><title>Login</title></html>")
    with Lab({"/.env": ENV, "/login": login}, default=Reply(302, [("Location", "/login")])) as lab:
        result = run(lab)
    assert by_rule(result)["env_exposed"].confidence == "confirmed"


def test_unrecognised_200_gets_one_note():
    with Lab({"/.env": Reply(200, [TEXT], b"just some text\n")}) as lab:
        result = run(lab)
    assert result.findings == []
    assert [n for n in result.notes if n.startswith("/.env:")] == [
        "/.env: risposta 200 con contenuto non riconosciuto"
    ]


def test_non_200_canary_never_suppresses():
    with Lab({"/.env": ENV}, default=Reply(404, [TEXT], ENV.body)) as lab:
        result = run(lab)
    assert by_rule(result)["env_exposed"].confidence == "confirmed"


def test_in_scope_redirect_to_other_panel_shows_destination():
    routes = {
        "/horizon": Reply(302, [("Location", "/admin/horizon?next=sentinel-query")]),
        "/admin/horizon": HORIZON,
    }
    with Lab(routes) as lab:
        result = run(lab)
    finding = by_rule(result)["horizon_exposed"]
    assert finding.location == "path:/horizon"
    assert finding.final_url.endswith("/admin/horizon")
    assert finding.evidence == {"path": "/horizon", "redirected_to": "/admin/horizon"}
    assert "reindirizzat" in finding.explanation and "/admin/horizon" in finding.explanation
    assert "sentinel" not in result.model_dump_json()


def test_no_redirect_keeps_plain_evidence():
    with Lab({"/horizon": HORIZON}) as lab:
        result = run(lab)
    finding = by_rule(result)["horizon_exposed"]
    assert finding.evidence == {"path": "/horizon"}
    assert "reindirizzat" not in finding.explanation
