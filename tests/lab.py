"""Server HTTP di prova su loopback, con pause e invio lento."""

import errno
import socket
import socketserver
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass
class Reply:
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    delay: float = 0
    drip: float = 0


@dataclass(frozen=True)
class Request:
    path: str
    headers: tuple[tuple[str, str], ...]

    def header(self, name: str) -> str | None:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), None)


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass


def _bind(port: int, handler: type[socketserver.BaseRequestHandler]) -> _Server:
    """Una porta fissa può essere ancora occupata per poco dopo un riavvio: riprova."""
    deadline = time.monotonic() + 5
    while True:
        try:
            return _Server(("127.0.0.1", port), handler)
        except OSError as error:
            if port == 0 or error.errno != errno.EADDRINUSE or time.monotonic() > deadline:
                raise
            time.sleep(0.05)


def reserve_port(port: int) -> socket.socket:
    """Socket legato ma non in ascolto: le connessioni sono rifiutate e la porta resta libera
    solo per chi chiude questo socket (nessun altro processo o test può prenderla)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        _retry_bind(sock, port)
    except BaseException:
        sock.close()
        raise
    return sock


def _retry_bind(sock: socket.socket, port: int) -> None:
    deadline = time.monotonic() + 5
    while True:
        try:
            sock.bind(("127.0.0.1", port))
            return
        except OSError as error:
            if error.errno != errno.EADDRINUSE or time.monotonic() > deadline:
                raise
            time.sleep(0.05)


class Lab:
    def __init__(
        self,
        routes: dict[str, Reply | Callable[[Request], Reply]],
        default: Reply | None = None,
        tls: ssl.SSLContext | None = None,
        port: int = 0,
    ):
        self.routes = routes
        self.default = default if default is not None else Reply(404)
        self.tls = tls
        self.requests: list[Request] = []
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        lab = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                lab._handle(self.request)

        self._server = _bind(port, Handler)
        self.port: int = self._server.server_address[1]
        scheme = "https" if tls else "http"
        self.url = f"{scheme}://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    def __enter__(self) -> "Lab":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def _handle(self, sock: socket.socket) -> None:
        sock.settimeout(5)
        if self.tls:
            sock = self.tls.wrap_socket(sock, server_side=True)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        path = head[0].split(" ")[1]
        headers = tuple(
            (k.strip(), v.strip()) for k, v in (line.split(":", 1) for line in head[1:])
        )
        request = Request(path, headers)
        with self._lock:
            self.requests.append(request)
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            route = self.routes.get(path.split("?", 1)[0], self.default)
            reply = route(request) if callable(route) else route
            if reply.delay:
                self._stop.wait(reply.delay)
            names = {k.lower() for k, _ in reply.headers}
            lines = [f"HTTP/1.1 {reply.status} X", *(f"{k}: {v}" for k, v in reply.headers)]
            if "content-length" not in names:
                lines.append(f"Content-Length: {len(reply.body)}")
            lines.append("Connection: close")
            raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + reply.body
            if reply.drip:
                for i in range(len(raw)):
                    if self._stop.is_set():
                        return
                    sock.sendall(raw[i : i + 1])
                    time.sleep(reply.drip)
            else:
                sock.sendall(raw)
        finally:
            with self._lock:
                self.active -= 1
