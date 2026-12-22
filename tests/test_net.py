import asyncio
import socket
import ssl
import threading
import time

import pytest
import trustme
from lab import Lab, Reply

from lazypen.models import Limits, Scope
from lazypen.net import RequestFailure, ScopedClient, address_allowed

FAST = Limits(concurrency=4, requests_per_second=20, timeout_seconds=5, max_requests=50)


def loopback_resolver(calls=None):
    async def resolve(host, port):
        if calls is not None:
            calls.append(host)
        return ["127.0.0.1"]

    return resolve


def scope_for(*labs, hosts=("127.0.0.1",), cidrs=()):
    return Scope(
        allowed_hosts=list(hosts),
        allowed_cidrs=list(cidrs),
        allowed_ports=[lab.port for lab in labs],
    )


def run(coro):
    return asyncio.run(coro)


async def fetch_once(scope, url, limits=FAST, resolver=None, **kwargs):
    client = ScopedClient(scope, limits, resolver)
    try:
        return await client.fetch(url, **kwargs), client
    finally:
        await client.aclose()


def failure(scope, url, limits=FAST, resolver=None):
    with pytest.raises(RequestFailure) as info:
        run(fetch_once(scope, url, limits, resolver))
    return info.value.reason


def test_pins_address_and_keeps_host():
    calls = []
    with Lab({"/": Reply(200, body=b"ok")}) as lab:
        scope = scope_for(lab, hosts=["app.test"])

        async def main():
            client = ScopedClient(scope, FAST, loopback_resolver(calls))
            try:
                first = await client.fetch(f"http://app.test:{lab.port}/?q=1#f")
                await client.fetch(f"http://app.test:{lab.port}/")
                return first, client
            finally:
                await client.aclose()

        exchange, client = run(main())
    assert exchange.final.status == 200
    assert exchange.final.body == b"ok"
    assert exchange.final.url == f"http://app.test:{lab.port}/"
    assert lab.requests[0].header("Host") == f"app.test:{lab.port}"
    assert lab.requests[0].path == "/?q=1"
    assert lab.requests[0].header("User-Agent").startswith("lazypen/")
    assert lab.requests[0].header("Accept-Encoding") == "identity"
    assert calls == ["app.test"]
    assert client.resolved == {"app.test": ["127.0.0.1"]}
    assert client.requests_sent == 2


@pytest.mark.parametrize(
    "address", ["169.254.169.254", "224.0.0.1", "0.0.0.0", "fe80::1", "::ffff:169.254.169.254"]
)
def test_forbidden_addresses(address):
    scope = Scope(allowed_hosts=[address, "app.test"], allowed_ports=[80])
    authority = f"[{address}]" if ":" in address else address

    async def main(url, resolver=None):
        client = ScopedClient(scope, FAST, resolver)
        try:
            with pytest.raises(RequestFailure) as info:
                await client.fetch(url)
            return info.value.reason, client.requests_sent
        finally:
            await client.aclose()

    async def to_forbidden(host, port):
        return [address]

    assert run(main(f"http://{authority}/")) == ("forbidden_address", 0)
    assert run(main("http://app.test/", to_forbidden)) == ("forbidden_address", 0)
    assert not address_allowed(address, scope)


def test_forbidden_address_allowed_by_cidr():
    assert address_allowed("169.254.169.254", Scope(allowed_cidrs=["169.254.0.0/16"]))
    assert address_allowed("::ffff:169.254.169.254", Scope(allowed_cidrs=["169.254.0.0/16"]))
    assert address_allowed("127.0.0.1", Scope())
    assert address_allowed("10.1.2.3", Scope())
    assert not address_allowed("not-an-ip", Scope())
    assert not address_allowed("64:ff9b::a9fe:a9fe", Scope())
    assert not address_allowed("::169.254.169.254", Scope())
    assert not address_allowed("::", Scope())
    assert address_allowed("::1", Scope())
    assert address_allowed("64:ff9b::a9fe:a9fe", Scope(allowed_cidrs=["169.254.0.0/16"]))


def test_dns_failure_is_cached():
    calls = []

    async def broken(host, port):
        calls.append(host)
        raise OSError("no such host")

    scope = Scope(allowed_hosts=["app.test"], allowed_ports=[80])

    async def main():
        client = ScopedClient(scope, FAST, broken)
        reasons = []
        for _ in range(2):
            with pytest.raises(RequestFailure) as info:
                await client.fetch("http://app.test/")
            reasons.append(info.value.reason)
        await client.aclose()
        return reasons, client.requests_sent

    assert run(main()) == (["dns_error", "dns_error"], 0)
    assert calls == ["app.test"]


def test_resolver_timeout_is_cached():
    calls = []

    async def slow(host, port):
        calls.append(host)
        await asyncio.sleep(2)
        return ["127.0.0.1"]

    scope = Scope(allowed_hosts=["app.test"], allowed_ports=[80])
    limits = Limits(timeout_seconds=0.2, requests_per_second=20)

    async def main():
        client = ScopedClient(scope, limits, slow)
        results = []
        for _ in range(2):
            start = time.monotonic()
            with pytest.raises(RequestFailure) as info:
                await client.fetch("http://app.test/")
            results.append((info.value.reason, time.monotonic() - start))
        await client.aclose()
        return results

    (first, _), (second, elapsed) = run(main())
    assert first == second == "timeout"
    assert elapsed < 0.1
    assert calls == ["app.test"]


def test_out_of_scope_request():
    with Lab({}) as lab:
        assert failure(Scope(allowed_ports=[lab.port]), lab.url + "/") == "out_of_scope"
        assert lab.requests == []


def test_redirect_in_scope():
    routes = {"/a": Reply(302, [("Location", "/b")]), "/b": Reply(200, body=b"done")}
    with Lab(routes) as lab:
        exchange, _ = run(fetch_once(scope_for(lab), lab.url + "/a"))
    assert [hop.status for hop in exchange.hops] == [302, 200]
    assert exchange.final.status == 200
    assert exchange.final.url == lab.url + "/b"
    assert exchange.blocked_redirect is None


def test_redirect_out_of_scope_is_not_contacted():
    with Lab({}) as other:
        target = other.url + "/x?token=secret#frag"
        with Lab({"/": Reply(301, [("Location", target)])}) as lab:
            exchange, _ = run(fetch_once(scope_for(lab), lab.url + "/"))
        assert other.requests == []
    assert [hop.status for hop in exchange.hops] == [301]
    assert exchange.blocked_redirect == other.url + "/x"


def test_redirect_limit():
    with Lab({"/loop": Reply(302, [("Location", "/loop")])}) as lab:
        assert failure(scope_for(lab), lab.url + "/loop") == "too_many_redirects"
        assert len(lab.requests) == 6


@pytest.mark.parametrize("location", ["http://exa mple/", "https:///nohost", "/a\x01b"])
def test_unparsable_location(location):
    with Lab({"/": Reply(302, [("Location", location)])}) as lab:
        assert failure(scope_for(lab), lab.url + "/") == "protocol_error"


@pytest.mark.parametrize(
    ("location", "blocked"),
    [
        ("ftp://files.test:21/pub/x?k=v#f", "ftp://files.test:21/pub/x"),
        ("javascript:alert(1)", "javascript:"),
        ("mailto:a@b.test", "mailto:"),
        ("http://u:p@127.0.0.1:{port}/in?q=1", "http://127.0.0.1:{port}/in"),
    ],
)
def test_foreign_location_is_blocked_redirect(location, blocked):
    with Lab({}) as lab:
        with Lab({"/": Reply(302, [("Location", location.format(port=lab.port))])}) as start:
            scope = scope_for(start, lab)
            exchange, _ = run(fetch_once(scope, start.url + "/"))
        assert lab.requests == []
    assert [hop.status for hop in exchange.hops] == [302]
    assert exchange.blocked_redirect == blocked.format(port=lab.port)


def test_caller_headers_merge_case_insensitively():
    with Lab({"/": Reply(200)}) as lab:
        run(fetch_once(scope_for(lab), lab.url + "/", headers={"ACCEPT": "text/html", "X-A": "1"}))
        sent = lab.requests[0].headers
    assert [v for k, v in sent if k.lower() == "accept"] == ["text/html"]
    assert [v for k, v in sent if k.lower() == "x-a"] == ["1"]


@pytest.mark.parametrize("name", ["Cookie", "authorization", "Proxy-Authorization", "HOST"])
def test_caller_credentials_rejected(name):
    with Lab({}) as lab:
        with pytest.raises(ValueError):
            run(fetch_once(scope_for(lab), lab.url + "/", headers={name: "x"}))
        assert lab.requests == []


def test_cookies_are_not_sent_back():
    routes = {
        "/a": Reply(302, [("Set-Cookie", "sid=1; Path=/"), ("Location", "/b")]),
        "/b": Reply(200),
    }
    with Lab(routes) as lab:
        exchange, _ = run(fetch_once(scope_for(lab), lab.url + "/a"))
        assert lab.requests[1].header("Cookie") is None
    assert exchange.hops[0].values("set-cookie") == ["sid=1; Path=/"]


@pytest.mark.parametrize("reply", [Reply(200, delay=2), Reply(200, body=b"x" * 100, drip=0.05)])
def test_total_timeout(reply):
    limits = Limits(timeout_seconds=0.3, requests_per_second=20)
    with Lab({"/": reply}) as lab:
        start = time.monotonic()
        assert failure(scope_for(lab), lab.url + "/", limits) == "timeout"
        assert time.monotonic() - start < 1


def test_budget():
    limits = Limits(max_requests=2, requests_per_second=20)
    with Lab({"/": Reply(200)}) as lab:

        async def main():
            client = ScopedClient(scope_for(lab), limits)
            try:
                await client.fetch(lab.url + "/")
                await client.fetch(lab.url + "/")
                with pytest.raises(RequestFailure) as info:
                    await client.fetch(lab.url + "/")
                return info.value.reason
            finally:
                await client.aclose()

        assert run(main()) == "budget_exhausted"
        assert len(lab.requests) == 2


def test_rate_and_concurrency():
    with Lab({"/": Reply(200)}) as lab:

        async def burst(limits):
            client = ScopedClient(scope_for(lab), limits)
            try:
                start = time.monotonic()
                await asyncio.gather(*(client.fetch(lab.url + "/") for _ in range(4)))
                return time.monotonic() - start
            finally:
                await client.aclose()

        assert run(burst(Limits(concurrency=4, requests_per_second=10))) >= 0.3

    with Lab({"/": Reply(200, delay=0.2)}) as lab:
        run(burst(Limits(concurrency=4, requests_per_second=20)))
        assert lab.max_active > 1
        lab.max_active = 0
        run(burst(Limits(concurrency=1, requests_per_second=20)))
        assert lab.max_active == 1


def test_body_limit():
    with Lab({"/": Reply(200, body=b"y" * 100)}) as lab:
        exchange, _ = run(fetch_once(scope_for(lab), lab.url + "/", max_body=10))
    assert exchange.final.body == b"y" * 10
    assert exchange.final.truncated


def test_headers_keep_duplicates_lowercase():
    reply = Reply(200, [("X-A", "1"), ("x-a", "2"), ("Set-Cookie", "a=1"), ("SET-COOKIE", "b=2")])
    with Lab({"/": reply}) as lab:
        exchange, _ = run(fetch_once(scope_for(lab), lab.url + "/"))
    assert exchange.final.values("X-A") == ["1", "2"]
    assert exchange.final.values("set-cookie") == ["a=1", "b=2"]
    assert all(name == name.lower() for name, _ in exchange.final.headers)
    assert not exchange.final.truncated


def test_untrusted_certificate():
    ca = trustme.CA()
    server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ca.issue_cert("app.test").configure_cert(server)
    names = []
    server.sni_callback = lambda sock, name, ctx: names.append(name)
    with Lab({"/": Reply(200, body=b"tls")}, tls=server) as lab:
        url = f"https://app.test:{lab.port}/"
        exchange, client = run(
            fetch_once(scope_for(lab, hosts=["app.test"]), url, resolver=loopback_resolver())
        )
        assert len(lab.requests) == 1
    assert exchange.final.status == 200
    assert exchange.final.body == b"tls"
    assert client.unverified_origins == {f"https://app.test:{lab.port}"}
    assert client.requests_sent == 2
    assert names and set(names) == {"app.test"}


def test_tries_resolved_addresses_in_order():
    async def resolve(host, port):
        # Nulla ascolta su ::1 per questa porta: il Lab è solo su 127.0.0.1.
        return ["::1", "127.0.0.1"]

    with Lab({"/": Reply(200, body=b"second")}) as lab:
        url = f"http://app.test:{lab.port}/"
        scope = scope_for(lab, hosts=["app.test"])
        exchange, client = run(fetch_once(scope, url, resolver=resolve))
    assert exchange.final.body == b"second"
    assert client.resolved == {"app.test": ["::1", "127.0.0.1"]}
    assert client.requests_sent == 1


def test_proxy_variables_ignored(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{closed_port()}")
    with Lab({"/": Reply(200)}) as lab:
        exchange, _ = run(fetch_once(scope_for(lab), lab.url + "/"))
    assert exchange.final.status == 200


def closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_closed_port():
    port = closed_port()
    scope = Scope(allowed_hosts=["127.0.0.1"], allowed_ports=[port])
    assert failure(scope, f"http://127.0.0.1:{port}/") == "connection_error"


def test_conftest_blocks_external_network():
    with pytest.raises(AssertionError):
        socket.getaddrinfo("example.com", 80)
    sock = socket.socket()
    try:
        with pytest.raises(AssertionError):
            sock.connect(("192.0.2.1", 80))
    finally:
        sock.close()




def test_tls_error_on_plain_text_server():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def answer():
        conn, _ = listener.accept()
        with conn:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    try:
        scope = Scope(allowed_hosts=["127.0.0.1"], allowed_ports=[port])
        assert failure(scope, f"https://127.0.0.1:{port}/") == "tls_error"
    finally:
        thread.join(5)
        listener.close()
