import pytest
from pydantic import ValidationError

from lazypen.models import Exposures, ExtraPath, Scope
from lazypen.policy import validate_url_scope
from lazypen.urls import canonical_url, origin_of, public_url


@pytest.mark.parametrize(
    "url,expected",
    [
        ("HTTP://App.Test:80", "http://app.test/"),
        ("https://app.test:443/a?x=1#y", "https://app.test/a"),
        ("http://[::1]:8000/", "http://[::1]:8000/"),
    ],
)
def test_canonical_url(url, expected):
    assert canonical_url(url) == expected


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://App.test:443/a/b?x=1", "https://app.test"),
        ("https://app.test:8443/a", "https://app.test:8443"),
        ("http://[::1]:8000/x", "http://[::1]:8000"),
    ],
)
def test_origin_of(url, expected):
    assert origin_of(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "ftp://app.test/",
        "http://u:p@app.test/",
        "http://app.test:99999/",
        "http://app.test:0/",
        "/relative",
        "http://app test/",
        "",
    ],
)
def test_canonical_url_rejects_invalid(url):
    with pytest.raises(ValueError):
        canonical_url(url)


@pytest.mark.parametrize(
    "url,allowed",
    [
        ("http://app.test:8000/x?token=1", True),
        ("http://app.test:8001/", False),
        ("http://other.test:8000/", False),
        ("ftp://app.test:8000/", False),
        ("http://user:pw@app.test:8000/", False),
        ("http://app.test:99999/", False),
        ("http://app.test:0/", False),
        ("http://app.test:8000/a b", False),
        ("http://app.test:8000/a\\b", False),
    ],
)
def test_url_scope(url, allowed):
    scope = Scope(allowed_hosts=["app.test"], allowed_ports=[8000])
    decision = validate_url_scope(url, scope)
    assert decision.allowed is allowed
    if not allowed:
        assert decision.reason == "out_of_scope"


def test_url_scope_cidr():
    scope = Scope(allowed_cidrs=["127.0.0.0/8"], allowed_ports=[8000])
    assert validate_url_scope("http://127.0.0.1:8000/a", scope).allowed


@pytest.mark.parametrize(
    "path",
    [
        "x",
        "//evil.test",
        "/a?b",
        "/a#b",
        "/a/../b",
        "/a\\b",
        "/a b",
        "/" + "a" * 200,
    ],
)
def test_invalid_extra_paths(path):
    with pytest.raises(ValidationError):
        ExtraPath(path=path, kind="telescope")


@pytest.mark.parametrize(
    "path",
    [
        "/a\x7fb",
        "/a\x85b",
        "/a\u200bb",
        "/a/./b",
        "/a/.",
        "/%2e%2e/b",
        "/a/%2E/b",
        "/a/.%2e/b",
        "/a/%2E./b",
        "/a/%2e",
        "/a\u0378b",
    ],
)
def test_extra_path_rejects_controls_and_dot_segments(path):
    with pytest.raises(ValidationError):
        ExtraPath(path=path, kind="telescope")


@pytest.mark.parametrize("path", ["/foo%2ejson", "/a%2Eb", "/%2e%2e%2e", "/.well-known", "/a.b"])
def test_extra_path_accepts_encoded_dots_inside_segments(path):
    assert ExtraPath(path=path, kind="swagger").path == path


def test_public_url_strips_path_parameters():
    assert public_url("http://a.test/login;jsessionid=X/b;v=1") == "http://a.test/login/b"


def test_valid_extra_path_and_limits():
    assert ExtraPath(path="/telescope", kind="telescope").path == "/telescope"
    with pytest.raises(ValidationError):
        ExtraPath(path="/x", kind="other")
    paths = [{"path": f"/p{i}", "kind": "swagger"} for i in range(21)]
    with pytest.raises(ValidationError):
        Exposures(extra_paths=paths)
    with pytest.raises(ValidationError):
        Exposures(extra_paths=paths[:1] * 2)
    assert len(Exposures(extra_paths=paths[:20]).extra_paths) == 20
