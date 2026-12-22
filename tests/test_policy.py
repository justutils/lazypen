import pytest

from lazypen.models import (
    Environment,
    Permissions,
    PlanningContext,
    Scope,
    Target,
    TestDefinition,
)
from lazypen.policy import evaluate_effects, validate_target_scope, validate_url_scope


def context(registered=True, enabled=False, permissions=None):
    env = Environment(
        id="dev",
        name="dev",
        targets=[Target(id="t", kind="network", value="localhost")],
        destructive_enabled=enabled,
        permissions=permissions or Permissions(),
    )
    return PlanningContext(environment=env, registered=registered)


def definition(effects):
    return TestDefinition(
        id="test", group="g", description="Test", effects=effects, target_kinds=["network"]
    )


@pytest.mark.parametrize(
    "effects,registered,enabled,perms,allowed,reason",
    [
        (["observe"], False, False, {}, True, "allowed"),
        (["low_impact"], False, False, {}, True, "allowed"),
        (
            ["create_test_data"],
            True,
            False,
            {"create_test_data": True},
            False,
            "destructive_disabled",
        ),
        (["create_test_data"], True, True, {}, False, "permission_denied"),
        (["create_test_data"], False, True, {"create_test_data": True}, False, "temporary_target"),
        (["create_test_data"], True, True, {"create_test_data": True}, True, "allowed"),
        (["unknown"], True, True, {}, False, "unknown_effect"),
        ([], True, True, {}, False, "unknown_effect"),
        (["observe", "extract_data"], True, True, {}, False, "permission_denied"),
    ],
)
def test_effects(effects, registered, enabled, perms, allowed, reason):
    decision = evaluate_effects(
        context(registered, enabled, Permissions(**perms)), definition(effects)
    )
    assert decision.allowed is allowed
    assert decision.reason == reason


@pytest.mark.parametrize("category", list(Permissions.model_fields))
def test_other_permissions_never_authorize_category(category):
    perms = {k: k != category for k in Permissions.model_fields}
    decision = evaluate_effects(context(True, True, Permissions(**perms)), definition([category]))
    assert not decision.allowed
    assert decision.reason == "permission_denied"


@pytest.mark.parametrize(
    "kind,value,scope,allowed",
    [
        (
            "url",
            "https://example.org",
            {"allowed_hosts": ["example.org"], "allowed_ports": [443]},
            True,
        ),
        (
            "url",
            "https://sub.example.org",
            {"allowed_hosts": ["example.org"], "allowed_ports": [443]},
            False,
        ),
        (
            "url",
            "https://example.org:8443",
            {"allowed_hosts": ["example.org"], "allowed_ports": [443]},
            False,
        ),
        ("network", "10.0.0.0/8", {"allowed_cidrs": ["10.1.0.0/16"]}, False),
        ("network", "10.1.0.0/16", {"allowed_cidrs": ["10.0.0.0/8"]}, True),
        ("network", "10.1.255.255", {"allowed_cidrs": ["10.1.0.0/16"]}, True),
        ("network", "10.2.0.0", {"allowed_cidrs": ["10.1.0.0/16"]}, False),
        ("network", "::1", {"allowed_cidrs": ["::/0"]}, True),
        ("network", "2001:db8::/64", {"allowed_cidrs": ["2001:db8::/32"]}, True),
        ("network", "localhost", {"allowed_cidrs": ["127.0.0.0/8"]}, False),
        ("network", "EXAMPLE.org.", {"allowed_hosts": ["example.org"]}, True),
        ("network", "127.0.0.1", {"allowed_hosts": ["localhost"]}, False),
    ],
)
def test_target_scope(kind, value, scope, allowed):
    decision = validate_target_scope(Target(id="t", kind=kind, value=value), Scope(**scope))
    assert decision.allowed is allowed


def test_local_source_needs_no_network_scope(tmp_path):
    target = Target(id="s", kind="source", value=str(tmp_path))
    assert validate_target_scope(target, Scope()).allowed


def test_zero_port_not_defaulted():
    scope = Scope(allowed_hosts=["app.test"], allowed_ports=[80])
    assert not validate_url_scope("http://app.test:0/", scope).allowed
    assert validate_url_scope("http://app.test/", scope).allowed
