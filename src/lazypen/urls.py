"""Forma canonica e origine degli URL, senza effetti di rete."""

from urllib.parse import urlsplit

from lazypen.models import normalize_host

_DEFAULT_PORTS = {"http": 80, "https": 443}


def parse_url(url: str) -> tuple[str, str, int | None, str]:
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url:
        raise ValueError("URL non valido")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        raise ValueError("URL HTTP/HTTPS assoluto richiesto")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Credenziali nell'URL non consentite")
    host = normalize_host(parts.hostname)
    port = parts.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Porta non valida")
    if port == _DEFAULT_PORTS[scheme]:
        port = None
    return scheme, host, port, parts.path or "/"


def _origin(scheme: str, host: str, port: int | None) -> str:
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    return f"{scheme}://{authority}"


def canonical_url(url: str) -> str:
    scheme, host, port, path = parse_url(url)
    return _origin(scheme, host, port) + path


def public_url(url: str) -> str:
    """URL canonico senza parametri di percorso (`;jsessionid=…`), da salvare nei report."""
    scheme, host, port, path = parse_url(url)
    path = "/".join(segment.split(";", 1)[0] for segment in path.split("/"))
    return _origin(scheme, host, port) + path


def origin_of(url: str) -> str:
    scheme, host, port, _ = parse_url(url)
    return _origin(scheme, host, port)
