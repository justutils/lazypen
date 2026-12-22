import asyncio
import gc

import pytest
from lab import Lab, Reply

from lazypen.catalog import get_catalog
from lazypen.checks import CHECKS, CheckContext, PageCache
from lazypen.checks.page import check_cookies, check_headers
from lazypen.models import Exposures, Limits, Scope
from lazypen.net import RequestFailure, ScopedClient
from lazypen.results import clean_text, fingerprint

FAST = Limits(concurrency=4, requests_per_second=20, timeout_seconds=5, max_requests=50)
DEFINITIONS = {d.id: d for d in get_catalog()}
HTML = ("Content-Type", "text/html; charset=utf-8")


async def _resolve(host, port):
    return ["127.0.0.1"]


def run_checks(lab, checks, path="/", host="127.0.0.1", scheme=None, pages=None):
    scheme = scheme or ("https" if lab.tls else "http")
    scope = Scope(allowed_hosts=[host], allowed_ports=[lab.port])
    subject = f"{scheme}://{host}:{lab.port}{path}"
    pages = pages or PageCache()

    async def main():
        client = ScopedClient(scope, FAST, _resolve)
        try:
            ctxs = [
                CheckContext(client, "t", subject, DEFINITIONS[name], Exposures(), pages)
                for name, _ in checks
            ]
            return await asyncio.gather(*(fn(c) for (_, fn), c in zip(checks, ctxs)))
        finally:
            await client.aclose()

    return asyncio.run(main())


def one(lab, name, **kwargs):
    return run_checks(lab, [(name, CHECKS[name])], **kwargs)[0]


def rules(result):
    return {f.rule for f in result.findings}


HARDENED = [
    HTML,
    ("STRICT-TRANSPORT-SECURITY", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'"),
    ("Content-Security-Policy", "img-src *; frame-ancestors 'none'"),
    ("REFERRER-POLICY", "no-referrer"),
    ("X-CONTENT-TYPE-OPTIONS", "nosniff"),
]


def test_registry():
    assert set(CHECKS) == {"http.headers", "http.cookies", "http.cors", "http.exposures"}


def test_headers_html_http():
    with Lab({"/": Reply(200, [HTML])}) as lab:
        result = one(lab, "http.headers")
    assert rules(result) == {
        "csp_missing",
        "framing_missing",
        "referrer_policy_missing",
        "nosniff_missing",
    }
    assert not any("hsts" in r for r in rules(result))
    assert "header:strict-transport-security" not in result.verified
    assert result.outcome == "finding" and result.status == "completed"
    assert result.status_code == 200 and result.final_url.endswith("/")
    assert all(f.status_code == 200 and f.final_url == result.final_url for f in result.findings)


def test_headers_https(server_tls):
    with Lab({"/": Reply(200, [HTML])}, tls=server_tls) as lab:
        assert "hsts_missing" in rules(one(lab, "http.headers", host="app.test"))
    short = [HTML, ("Strict-Transport-Security", "max-age=60")]
    with Lab({"/": Reply(200, short)}, tls=server_tls) as lab:
        result = one(lab, "http.headers", host="app.test")
    assert "hsts_short" in rules(result) and "hsts_missing" not in rules(result)
    assert "header:strict-transport-security" in result.verified
    zero = [HTML, ("Strict-Transport-Security", "max-age=0")]
    with Lab({"/": Reply(200, zero)}, tls=server_tls) as lab:
        assert "hsts_missing" in rules(one(lab, "http.headers", host="app.test"))


def test_headers_json_api():
    with Lab({"/": Reply(200, [("Content-Type", "application/json")])}) as lab:
        result = one(lab, "http.headers")
    assert rules(result) == {"nosniff_missing"}


def test_headers_hardened():
    with Lab({"/": Reply(200, HARDENED)}) as lab:
        result = one(lab, "http.headers")
    assert result.findings == []
    assert result.outcome == "no_finding"
    assert "header:content-security-policy" in result.verified


def test_hardened_https(server_tls):
    with Lab({"/": Reply(200, HARDENED)}, tls=server_tls) as lab:
        result = one(lab, "http.headers", host="app.test")
    assert result.findings == []
    assert "header:strict-transport-security" in result.verified


@pytest.mark.parametrize(
    ("policy", "protected"),
    [
        ("frame-ancestors 'none'", True),
        ("frame-ancestors 'self' https://app.test", True),
        ("frame-ancestors *", False),
        ("default-src 'self'; frame-ancestors https://app.test *", False),
        ("frame-ancestors https:", False),
        ("frame-ancestors HTTP:", False),
        ("frame-ancestors data:", False),
        ("frame-ancestors https://*", False),
        ("frame-ancestors 'self' http://*", False),
        ("frame-ancestors https://*:*", False),
        ("frame-ancestors https://*:443", False),
        ("frame-ancestors *:443", False),
        ("frame-ancestors https://*/", False),
        ("frame-ancestors http://*/x", False),
        ("frame-ancestors *.app.test", True),
        ("frame-ancestors https://*.app.test", True),
        ("frame-ancestors https://app.test:*", True),
    ],
)
def test_frame_ancestors_wildcard_is_not_protection(policy, protected):
    headers = [HTML, ("Content-Security-Policy", policy)]
    with Lab({"/": Reply(200, headers)}) as lab:
        result = one(lab, "http.headers")
    assert ("framing_missing" not in rules(result)) is protected


def test_disclosure_hides_value():
    headers = [
        ("Content-Type", "text/plain"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Debug-Token", "s3cret"),
        ("X-Cache-Key", "k3y"),
        ("X-Powered-By", "PHP/8.3"),
    ]
    with Lab({"/": Reply(200, headers)}) as lab:
        result = one(lab, "http.headers")
    assert rules(result) == {"header_disclosure"}
    assert {f.location for f in result.findings} == {
        "header:x-debug-token",
        "header:x-cache-key",
        "header:x-powered-by",
    }
    dumped = result.model_dump_json()
    assert "s3cret" not in dumped and "k3y" not in dumped and "PHP/8.3" in dumped
    assert all(f.severity == "info" for f in result.findings)


def test_multiple_cookies():
    cookies = [
        ("Set-Cookie", "good=v1; HttpOnly; SameSite=Lax"),
        ("Set-Cookie", "bare=secretvalue"),
        ("Set-Cookie", "XSRF-TOKEN=tokvalue; SameSite=Strict"),
    ]
    with Lab({"/": Reply(200, cookies)}) as lab:
        result = one(lab, "http.cookies")
    assert {f.location for f in result.findings} == {"cookie:bare"}
    assert rules(result) == {"cookie_httponly_missing", "cookie_samesite_missing"}
    dumped = result.model_dump_json()
    assert "secretvalue" not in dumped and "tokvalue" not in dumped and "v1" not in dumped


def test_cookie_secure_only_over_https(server_tls):
    cookies = [("Set-Cookie", "a=1; HttpOnly; SameSite=Lax"), ("Set-Cookie", "gone=; Max-Age=0")]
    with Lab({"/": Reply(200, cookies)}, tls=server_tls) as lab:
        result = one(lab, "http.cookies", host="app.test")
    assert rules(result) == {"cookie_secure_missing"}
    assert "cookie:*" in result.verified
    with Lab({"/": Reply(200, cookies)}) as lab:
        assert one(lab, "http.cookies").findings == []


def test_cookie_expired_is_deletion():
    cookies = [
        ("Set-Cookie", "gone=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
        ("Set-Cookie", "later=1; Expires=Fri, 01 Jan 2100 00:00:00 GMT"),
        ("Set-Cookie", "odd=1; Expires=not-a-date"),
        ("Set-Cookie", "kept=1; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
    ]
    with Lab({"/": Reply(200, cookies)}) as lab:
        result = one(lab, "http.cookies")
    assert {f.location for f in result.findings} == {"cookie:later", "cookie:odd", "cookie:kept"}


def test_cookie_on_redirect():
    routes = {
        "/": Reply(302, [("Location", "/next"), ("Set-Cookie", "bare=1")]),
        "/next": Reply(200, [("Set-Cookie", "bare=2")]),
    }
    with Lab(routes) as lab:
        result = one(lab, "http.cookies")
    assert [f.rule for f in result.findings].count("cookie_httponly_missing") == 1
    assert result.final_url.endswith("/next")


@pytest.mark.parametrize(
    ("headers", "expected", "severity"),
    [
        (
            [
                ("Access-Control-Allow-Origin", "https://lazypen.invalid"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
            "cors_reflected_credentials",
            "high",
        ),
        ([("Access-Control-Allow-Origin", "https://lazypen.invalid")], "cors_reflected", "low"),
        ([("Access-Control-Allow-Origin", "*")], "cors_wildcard", "info"),
        ([("Access-Control-Allow-Origin", "https://other.example")], None, None),
        ([], None, None),
    ],
)
def test_cors(headers, expected, severity):
    with Lab({"/": Reply(200, headers)}) as lab:
        result = one(lab, "http.cors")
        assert lab.requests[0].header("Origin") == "https://lazypen.invalid"
    if expected is None:
        assert result.findings == [] and result.verified == ["cors"]
    else:
        assert rules(result) == {expected}
        assert result.findings[0].severity == severity
        assert result.findings[0].location == "cors"
        assert "cors" in result.verified


@pytest.mark.parametrize("status", [500, 502, 503, 429])
@pytest.mark.parametrize("name", ["http.headers", "http.cookies", "http.cors"])
def test_unhealthy_status(status, name):
    reply = Reply(status, [("Set-Cookie", "late=1"), ("Access-Control-Allow-Origin", "*")])
    with Lab({"/": reply}) as lab:
        result = one(lab, name)
    assert result.status == "completed" and result.outcome == "inconclusive"
    assert [(g.location, g.reason) for g in result.gaps] == [("*", "unhealthy_response")]
    assert result.findings == []
    assert result.status_code == status


def test_unhealthy_keeps_earlier_cookies():
    routes = {
        "/": Reply(302, [("Location", "/next"), ("Set-Cookie", "early=1")]),
        "/next": Reply(503, [("Set-Cookie", "late=1")]),
    }
    with Lab(routes) as lab:
        result = one(lab, "http.cookies")
    assert {f.location for f in result.findings} == {"cookie:early"}
    assert result.outcome == "finding"
    assert result.gaps[0].reason == "unhealthy_response"


@pytest.mark.parametrize("status", [401, 403, 404, 405])
def test_auth_status(status):
    with Lab({"/": Reply(status, [HTML])}) as lab:
        result = one(lab, "http.headers")
    assert "csp_missing" in rules(result)
    assert result.status_code == status


def test_blocked_redirect():
    away = Reply(302, [("Location", "http://elsewhere.example/"), ("Set-Cookie", "bare=1")])
    with Lab({"/": away}) as lab:
        headers = one(lab, "http.headers")
        cors = one(lab, "http.cors")
        cookies = one(lab, "http.cookies")
    for result in (headers, cors):
        assert result.findings == [] and result.outcome == "inconclusive"
        assert [(g.location, g.reason) for g in result.gaps] == [("*", "out_of_scope_redirect")]
    assert {f.location for f in cookies.findings} == {"cookie:bare"}
    assert cookies.gaps[0].reason == "out_of_scope_redirect"
    assert cookies.status_code == 302


def test_page_is_requested_once():
    with Lab({"/": Reply(200, [HTML])}) as lab:
        results = run_checks(
            lab, [("http.headers", check_headers), ("http.cookies", check_cookies)]
        )
        assert len(lab.requests) == 1
    assert len(results) == 2


def test_page_cache_remembers_failure():
    with Lab({}) as lab:
        pages = PageCache()
        scope = Scope(allowed_hosts=["127.0.0.1"], allowed_ports=[lab.port + 1])

        async def main():
            client = ScopedClient(scope, FAST)
            try:
                for _ in range(2):
                    with pytest.raises(RequestFailure) as info:
                        await pages.get(client, lab.url + "/")
                    assert info.value.reason == "out_of_scope"
            finally:
                await client.aclose()

        asyncio.run(main())


def test_clean_text():
    assert clean_text("a\x1b[31mb\n\u202ec") == "a[31mbc"
    out = clean_text("x" * 300)
    assert out == "x" * 200 + "…"


def test_fingerprint_stable():
    value = fingerprint("c", "r", "s", "l")
    assert value == fingerprint("c", "r", "s", "l") and len(value) == 32
    assert value != fingerprint("c", "r", "s", "m")


def test_cors_wildcard_with_credentials():
    headers = [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]
    with Lab({"/": Reply(200, headers)}) as lab:
        result = one(lab, "http.cors")
    assert rules(result) == {"cors_wildcard"}
    assert result.findings[0].severity == "info"
    assert result.findings[0].evidence["access-control-allow-credentials"] == "true"


@pytest.mark.parametrize(
    "cookie",
    ["a=1; HttpOnly; SameSite=Lax; SameSite=bogus", "a=1; HttpOnly; SameSite=None"],
)
def test_cookie_samesite_invalid(cookie):
    with Lab({"/": Reply(200, [("Set-Cookie", cookie)])}) as lab:
        result = one(lab, "http.cookies")
    assert rules(result) == {"cookie_samesite_missing"}


def test_cookie_samesite_none_secure_ok(server_tls):
    cookie = "a=1; HttpOnly; Secure; SameSite=None"
    with Lab({"/": Reply(200, [("Set-Cookie", cookie)])}, tls=server_tls) as lab:
        assert one(lab, "http.cookies", host="app.test").findings == []


def test_cookie_invalid_max_age_falls_back_to_expires():
    # RFC 6265 §5.2.2: un Max-Age non valido si ignora e vale Expires.
    cookies = [
        ("Set-Cookie", "gone=; Max-Age=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
        ("Set-Cookie", "gone2=; Max-Age=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
        ("Set-Cookie", "neg=; Max-Age=-1"),
        ("Set-Cookie", "kept=1; Max-Age=1.5"),
    ]
    with Lab({"/": Reply(200, cookies)}) as lab:
        result = one(lab, "http.cookies")
    assert {f.location for f in result.findings} == {"cookie:kept"}


def test_page_cache_unexpected_error_is_internal_error():
    class Broken:
        async def fetch(self, url):
            raise RuntimeError("sentinel-secret-detail")

    async def main():
        cache = PageCache()
        with pytest.raises(RequestFailure) as raised:
            await cache.get(Broken(), "http://127.0.0.1:1/")
        return raised.value

    failure = asyncio.run(main())
    assert failure.reason == "internal_error"
    assert "sentinel" not in str(failure)


def test_page_cache_error_after_waiters_cancelled_is_not_logged():
    errors = []

    class Broken:
        def __init__(self):
            self.release = asyncio.Event()

        async def fetch(self, url):
            await self.release.wait()
            raise RuntimeError("sentinel-secret-detail")

    async def main():
        asyncio.get_running_loop().set_exception_handler(lambda loop, ctx: errors.append(ctx))
        client, cache = Broken(), PageCache()
        waiter = asyncio.ensure_future(cache.get(client, "http://127.0.0.1:1/"))
        await asyncio.sleep(0)
        waiter.cancel()
        await asyncio.gather(waiter, return_exceptions=True)
        client.release.set()
        loaded = next(iter(cache._tasks.values()))
        outcome = await loaded
        del loaded, waiter
        gc.collect()
        return outcome

    outcome = asyncio.run(main())
    assert isinstance(outcome, RequestFailure) and outcome.reason == "internal_error"
    assert errors == []
