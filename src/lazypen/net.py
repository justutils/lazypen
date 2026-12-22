"""Unico accesso alla rete: ambito, DNS fissato, limiti e redirect."""

import asyncio
import ipaddress
import socket
import ssl
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from urllib.parse import quote, urljoin, urlsplit

import httpcore

from lazypen import __version__
from lazypen.models import Limits, Scope
from lazypen.policy import validate_url_scope
from lazypen.urls import canonical_url, origin_of, parse_url, public_url

Resolver = Callable[[str, int], Awaitable[list[str]]]

MAX_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
FORBIDDEN_CALLER_HEADERS = {"cookie", "authorization", "proxy-authorization", "host"}
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_COMPATIBLE = ipaddress.ip_network("::/96")


class RequestFailure(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    truncated: bool

    def values(self, name: str) -> list[str]:
        name = name.lower()
        return [value for key, value in self.headers if key == name]


@dataclass(frozen=True)
class Exchange:
    hops: tuple[Response, ...]
    blocked_redirect: str | None

    @property
    def final(self) -> Response:
        return self.hops[-1]


def address_allowed(ip: str, scope: Scope) -> bool:
    """Rifiuta link-local, multicast e non specificati, salvo `allowed_cidrs`."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    candidates = [address, *_embedded_ipv4(address)]
    for entry in scope.allowed_cidrs:
        network = ipaddress.ip_network(entry)
        if any(c.version == network.version and c in network for c in candidates):
            return True
    return not any(c.is_link_local or c.is_multicast or c.is_unspecified for c in candidates)


def _embedded_ipv4(address) -> list[ipaddress.IPv4Address]:
    """IPv4 incapsulati: mappati, NAT64 e la vecchia forma compatibile."""
    if not isinstance(address, ipaddress.IPv6Address):
        return []
    if address.ipv4_mapped is not None:
        return [address.ipv4_mapped]
    low = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address in _NAT64:
        return [low]
    if address in _COMPATIBLE and int(address) > 1:
        return [low]
    return []


async def system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )
    return list(dict.fromkeys(info[4][0] for info in infos))


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    """Collega all'indirizzo già risolto; host e SNI restano quelli dell'URL."""

    def __init__(self, addresses: dict[str, list[str]]):
        self._addresses = addresses
        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        error: Exception = httpcore.ConnectError("nessun indirizzo")
        for address in self._addresses.get(host.strip("[]"), []):
            try:
                return await self._backend.connect_tcp(
                    address, port, timeout, local_address, socket_options
                )
            except httpcore.ConnectError as exc:
                error = exc
        raise error

    async def connect_unix_socket(self, *args, **kwargs):
        raise httpcore.ConnectError("socket unix non ammessi")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


def _verified_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def _unverified_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class ScopedClient:
    def __init__(self, scope: Scope, limits: Limits, resolver: Resolver | None = None):
        self.scope = scope
        self.limits = limits
        self.resolved: dict[str, list[str]] = {}
        self.unverified_origins: set[str] = set()
        self.requests_sent = 0
        self._resolver = resolver or system_resolver
        self._failures: dict[str, str] = {}
        self._interrupted: set[str] = set()
        self._resolving: dict[str, asyncio.Lock] = {}
        self._slots = asyncio.Semaphore(limits.concurrency)
        self._pace = asyncio.Lock()
        self._next_start = 0.0
        backend = _PinnedBackend(self.resolved)
        self._pools = {
            verified: httpcore.AsyncConnectionPool(
                ssl_context=_verified_context() if verified else _unverified_context(),
                max_connections=limits.concurrency,
                http1=True,
                http2=False,
                retries=0,
                network_backend=backend,
            )
            for verified in (True, False)
        }

    async def aclose(self) -> None:
        for pool in self._pools.values():
            await pool.aclose()

    async def fetch(
        self, url: str, *, headers: Mapping[str, str] = {}, max_body: int = 1_048_576
    ) -> Exchange:
        extra = {name.lower(): value for name, value in headers.items()}
        if forbidden := FORBIDDEN_CALLER_HEADERS & extra.keys():
            raise ValueError(f"Header non ammessi: {sorted(forbidden)}")
        hops: list[Response] = []
        current = url
        while True:
            if not validate_url_scope(current, self.scope).allowed:
                if hops:
                    return Exchange(tuple(hops), canonical_url(current))
                raise RequestFailure("out_of_scope")
            if len(hops) > MAX_REDIRECTS:
                raise RequestFailure("too_many_redirects")
            response = await self._request(current, extra, max_body)
            hops.append(response)
            location = response.values("location")
            if response.status not in REDIRECT_STATUSES or not location:
                return Exchange(tuple(hops), None)
            current = urljoin(current, location[0])
            blocked = _foreign_redirect(current)
            if blocked is not None:
                return Exchange(tuple(hops), blocked)

    async def _request(self, url: str, extra: Mapping[str, str], max_body: int) -> Response:
        host = parse_url(url)[1]
        async with self._slots:
            await self._wait_turn()
            try:
                async with asyncio.timeout(self.limits.timeout_seconds):
                    return await self._send(url, extra, max_body)
            except TimeoutError:
                if host in self._interrupted:
                    # Risoluzione scaduta: memorizzata come gli altri fallimenti DNS.
                    self._failures.setdefault(host, "timeout")
                raise RequestFailure("timeout") from None
            finally:
                self._interrupted.discard(host)

    async def _wait_turn(self) -> None:
        async with self._pace:
            now = time.monotonic()
            start = max(now, self._next_start)
            self._next_start = start + 1 / self.limits.requests_per_second
        await asyncio.sleep(start - now)

    async def _resolve(self, host: str, port: int) -> list[str]:
        lock = self._resolving.setdefault(host, asyncio.Lock())
        async with lock:
            if host not in self.resolved and host not in self._failures:
                try:
                    ipaddress.ip_address(host)
                    candidates = [host]
                except ValueError:
                    try:
                        candidates = await self._resolver(host, port)
                    except asyncio.CancelledError:
                        self._interrupted.add(host)
                        raise
                    except (OSError, UnicodeError):
                        candidates = []
                        self._failures[host] = "dns_error"
                allowed = [ip for ip in candidates if address_allowed(ip, self.scope)]
                if allowed:
                    self.resolved[host] = allowed
                elif host not in self._failures:
                    self._failures[host] = "forbidden_address" if candidates else "dns_error"
        if host in self._failures:
            raise RequestFailure(self._failures[host])
        return self.resolved[host]

    def _consume_budget(self) -> None:
        if self.requests_sent >= self.limits.max_requests:
            raise RequestFailure("budget_exhausted")
        self.requests_sent += 1

    async def _send(self, url: str, extra: Mapping[str, str], max_body: int) -> Response:
        scheme, host, port, path = parse_url(url)
        port = port or (443 if scheme == "https" else 80)
        await self._resolve(host, port)
        origin = origin_of(url)
        query = urlsplit(url).query
        target = quote(path + (f"?{query}" if query else ""), safe="/?&=%:@!$'()*+,;~-._")
        request_url = httpcore.URL(
            scheme=scheme.encode(), host=host.encode(), port=port, target=target.encode()
        )
        headers = {
            "host": origin.split("://", 1)[1],
            "user-agent": f"lazypen/{__version__}",
            "accept": "*/*",
            "accept-encoding": "identity",
            **extra,
        }
        verified = scheme == "https" and origin not in self.unverified_origins
        self._consume_budget()
        try:
            return await self._exchange(self._pools[verified], request_url, headers, url, max_body)
        except httpcore.ConnectError as exc:
            if not (verified and isinstance(_cause(exc), ssl.SSLCertVerificationError)):
                raise _failure(exc) from None
        # Il certificato è stato rifiutato prima di inviare la richiesta HTTP.
        self.unverified_origins.add(origin)
        self._consume_budget()
        try:
            return await self._exchange(self._pools[False], request_url, headers, url, max_body)
        except httpcore.ConnectError as exc:
            raise _failure(exc) from None

    async def _exchange(self, pool, request_url, headers, url, max_body) -> Response:
        try:
            async with pool.stream("GET", request_url, headers=list(headers.items())) as response:
                body = bytearray()
                truncated = False
                async for chunk in response.aiter_stream():
                    body += chunk
                    if len(body) > max_body:
                        del body[max_body:]
                        truncated = True
                        break
                return Response(
                    url=public_url(url),
                    status=response.status,
                    headers=tuple(
                        (k.decode("latin-1").lower(), v.decode("latin-1"))
                        for k, v in response.headers
                    ),
                    body=bytes(body),
                    truncated=truncated,
                )
        except httpcore.ConnectError:
            raise
        except (httpcore.ProtocolError, httpcore.UnsupportedProtocol, httpcore.LocalProtocolError):
            raise RequestFailure("protocol_error") from None
        except httpcore.TimeoutException:
            raise RequestFailure("timeout") from None
        except httpcore.NetworkError:
            raise RequestFailure("connection_error") from None


def _failure(exc: httpcore.ConnectError) -> RequestFailure:
    if isinstance(_cause(exc), ssl.SSLError):
        return RequestFailure("tls_error")
    return RequestFailure("connection_error")


def _cause(exc: httpcore.ConnectError) -> BaseException | None:
    # httpcore conserva l'errore originale come argomento e come contesto.
    for candidate in (exc.__cause__, *exc.args[:1], exc.__context__):
        if isinstance(candidate, BaseException):
            return candidate
    return None


def _foreign_redirect(url: str) -> str | None:
    """None se `url` è HTTP(S) senza credenziali; altrimenti la sua forma ripulita.

    Un URL che non si può interpretare affatto è un errore di protocollo.
    """
    if any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url:
        raise RequestFailure("protocol_error")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise RequestFailure("protocol_error") from None
    scheme = parts.scheme.lower()
    if not scheme:
        raise RequestFailure("protocol_error")
    if scheme in ("http", "https"):
        if not parts.hostname:
            raise RequestFailure("protocol_error")
        if parts.username is None and parts.password is None:
            try:
                parse_url(url)
            except ValueError:
                raise RequestFailure("protocol_error") from None
            return None
    if not parts.hostname:
        return f"{scheme}:"
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    authority = host if port is None else f"{host}:{port}"
    return f"{scheme}://{authority}{parts.path or '/'}"
