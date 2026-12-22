import pytest
import yaml

from lazypen.config import ConfigurationError, load_environment


def base():
    return {
        "id": "dev",
        "name": "Sviluppo",
        "targets": [{"id": "web", "kind": "url", "value": "http://localhost:8000"}],
        "scope": {"allowed_hosts": ["localhost"], "allowed_ports": [8000]},
    }


def write(tmp_path, data):
    path = tmp_path / "env.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_load_relative_source(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "app").mkdir()
    data = base()
    data["targets"] = [{"id": "code", "kind": "source", "value": "../app"}]
    env = load_environment(write(tmp_path / "config", data))
    assert env.targets[0].value == str(tmp_path / "app")
    assert not env.destructive_enabled


@pytest.mark.parametrize(
    "patch",
    [
        {"unknown": "sentinel-secret"},
        {"registered": True},
        {"destructive_enabled": "false"},
        {"schema_version": "9.0"},
        {"targets": []},
        {"targets": base()["targets"] * 2},
        {"limits": {"concurrency": 0}},
        {"limits": {"max_requests": -1}},
        {"limits": {"timeout_seconds": None}},
        {"limits": {"requests_per_second": float("inf")}},
        {"permissions": {"extract_data": "true"}},
        {"components": {"features": {"upload": "false"}}},
    ],
)
def test_invalid_environment_redacted(tmp_path, patch):
    with pytest.raises(ConfigurationError) as exc:
        load_environment(write(tmp_path, base() | patch))
    assert "sentinel-secret" not in str(exc.value)


@pytest.mark.parametrize(
    "kind,value",
    [
        ("url", "http://user:sentinel-secret@localhost"),
        ("url", "https://localhost/?token=sentinel-secret"),
        ("url", "https://localhost/#sentinel-secret"),
        ("url", "ftp://localhost"),
        ("url", "http://127.1"),
        ("url", "http://0177.0.0.1"),
        ("url", "http://0x7f000001"),
        ("url", "http://２１３０７０６４３３"),
        ("url", "http://127。1"),
        ("url", "http://０x７f.１"),
        ("url", "http://localhost:99999"),
        ("url", "http://localhost\\@other"),
        ("network", "-sV"),
        ("network", "*.example.org"),
        ("network", "127.1"),
        ("source", "/does/not/exist/sentinel-secret"),
    ],
)
def test_invalid_targets_do_not_leak(tmp_path, kind, value):
    data = base() | {"targets": [{"id": "bad", "kind": kind, "value": value}]}
    with pytest.raises(ConfigurationError) as exc:
        load_environment(write(tmp_path, data))
    assert "sentinel-secret" not in str(exc.value)


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        "id: one\nid: two",
        "a: &x {}\nb: *x",
        "!unsafe value",
        "[broken",
        "id: sentinel-secret\npassword: sentinel-secret",
    ],
)
def test_invalid_yaml(tmp_path, text):
    path = tmp_path / "env.yaml"
    path.write_text(text)
    with pytest.raises(ConfigurationError) as exc:
        load_environment(path)
    assert "sentinel-secret" not in str(exc.value)


def test_large_and_missing_files(tmp_path):
    path = tmp_path / "large.yaml"
    path.write_bytes(b"x" * (1024 * 1024 + 1))
    with pytest.raises(ConfigurationError):
        load_environment(path)
    with pytest.raises(ConfigurationError):
        load_environment(tmp_path / "missing.yaml")


def test_ipv6_and_idna_normalization(tmp_path):
    data = base() | {
        "targets": [
            {"id": "v6", "kind": "url", "value": "https://[::1]/"},
            {"id": "net", "kind": "network", "value": "2001:db8::/64"},
            {"id": "dns", "kind": "network", "value": "BÜCHER.example."},
        ],
        "scope": {
            "allowed_hosts": ["::1", "BÜCHER.example."],
            "allowed_cidrs": ["2001:db8::/64"],
            "allowed_ports": [443],
        },
    }
    env = load_environment(write(tmp_path, data))
    assert env.targets[0].value == "https://[::1]/"
    assert env.targets[1].value == "2001:db8::/64"
    assert env.targets[2].value == "xn--bcher-kva.example"
    assert env.scope.allowed_hosts == ["::1", "xn--bcher-kva.example"]


def test_duplicate_selections_rejected(tmp_path):
    data = base() | {"tests": {"include_tests": ["http.headers", "http.headers"]}}
    with pytest.raises(ConfigurationError):
        load_environment(write(tmp_path, data))


def test_malformed_date_is_configuration_error(tmp_path):
    path = tmp_path / "env.yaml"
    path.write_text("name: 2026-99-99\n")
    with pytest.raises(ConfigurationError) as error:
        load_environment(path)
    assert str(error.value) == "Documento YAML non valido"
    assert error.value.__suppress_context__


def test_exposures_loaded_and_defaulted(tmp_path):
    assert load_environment(write(tmp_path, base())).exposures.extra_paths == []
    data = base() | {"exposures": {"extra_paths": [{"path": "/docs", "kind": "swagger"}]}}
    env = load_environment(write(tmp_path, data))
    assert env.exposures.extra_paths[0].path == "/docs"


def test_invalid_exposure_path_message_hides_value(tmp_path):
    bad = {"path": "/a?sentinel-secret", "kind": "swagger"}
    data = base() | {"exposures": {"extra_paths": [bad]}}
    with pytest.raises(ConfigurationError) as exc:
        load_environment(write(tmp_path, data))
    assert "sentinel-secret" not in str(exc.value)
    assert "exposures.extra_paths.0.path" in str(exc.value)


def test_duplicate_extra_path_rejected(tmp_path):
    extra = [{"path": "/docs", "kind": "swagger"}, {"path": "/docs", "kind": "telescope"}]
    data = base() | {"exposures": {"extra_paths": extra}}
    with pytest.raises(ConfigurationError) as exc:
        load_environment(write(tmp_path, data))
    assert "exposures.extra_paths" in str(exc.value)
