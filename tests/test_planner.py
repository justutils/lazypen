import pytest

from lazypen import planner
from lazypen.catalog import get_catalog
from lazypen.config import ConfigurationError
from lazypen.models import (
    Decision,
    Environment,
    PlanningContext,
    Target,
    TestDefinition,
    TestSelection,
)
from lazypen.planner import build_plan, subject_of
from lazypen.render import REASONS


def context(**patch):
    data = {
        "id": "dev",
        "name": "dev",
        "targets": [{"id": "web", "kind": "url", "value": "https://localhost"}],
        "scope": {"allowed_hosts": ["localhost"], "allowed_ports": [443]},
    }
    return PlanningContext(environment=Environment(**(data | patch)), registered=True)


def test_builtin_availability_and_deterministic():
    plan = build_plan(context(), get_catalog())
    assert [item.test_id for item in plan.items] == [
        "http.cookies",
        "http.cors",
        "http.exposures",
        "http.headers",
        "network.services",
        "source.stack",
        "tls.configuration",
    ]
    assert [i.status for i in plan.items] == [
        "eligible",
        "eligible",
        "eligible",
        "eligible",
        "excluded",
        "excluded",
        "unavailable",
    ]
    assert len({(i.target_id, i.test_id) for i in plan.items}) == 7


def test_explicit_only_does_not_extend_profile():
    plan = build_plan(
        context(), get_catalog(), TestSelection(include_tests=["http.headers"]), explicit_only=True
    )
    by_id = {i.test_id: i.reason for i in plan.items}
    assert by_id.pop("http.headers") == "allowed"
    assert all(r == "profile_excluded" for r in by_id.values())


def test_exclusions_win_over_inclusions():
    plan = build_plan(
        context(),
        get_catalog(),
        TestSelection(
            include_tests=["http.headers"],
            exclude_tests=["http.headers"],
        ),
    )
    headers = next(i for i in plan.items if i.test_id == "http.headers")
    assert headers.reason == "explicitly_excluded"


@pytest.mark.parametrize(
    "selection",
    [
        TestSelection(include_tests=["absent"]),
        TestSelection(exclude_tests=["absent"]),
        TestSelection(include_groups=["absent"]),
    ],
)
def test_unknown_selection_rejected(selection):
    with pytest.raises(ConfigurationError):
        build_plan(context(), get_catalog(), selection)


def test_http_does_not_plan_tls():
    ctx = context(
        targets=[{"id": "web", "kind": "url", "value": "http://localhost"}],
        scope={"allowed_hosts": ["localhost"], "allowed_ports": [80]},
    )
    plan = build_plan(ctx, get_catalog())
    assert next(i for i in plan.items if i.test_id == "tls.configuration").reason == (
        "https_required"
    )


def synthetic(**patch):
    return (
        TestDefinition(
            **(
                {
                    "id": "check",
                    "group": "http",
                    "description": "fixture",
                    "effects": ["low_impact"],
                    "target_kinds": ["url"],
                    "implemented": True,
                }
                | patch
            )
        ),
    )


@pytest.mark.parametrize(
    "features,status,warning",
    [
        ({"upload": False}, "excluded", False),
        ({}, "eligible", True),
        ({"upload": True}, "eligible", False),
    ],
)
def test_missing_feature_is_not_assumed_false(features, status, warning):
    plan = build_plan(
        context(components={"features": features}), synthetic(required_features=["upload"])
    )
    assert plan.items[0].status == status
    assert bool(plan.items[0].warnings) is warning
    if status == "excluded":
        assert plan.items[0].reason == "missing_feature"


def test_policy_exclusion_and_unavailable():
    ctx = context()
    assert build_plan(ctx, synthetic(effects=["extract_data"])).items[0].reason == (
        "destructive_disabled"
    )
    assert build_plan(ctx, synthetic(implemented=False)).items[0].status == "unavailable"


def test_out_of_scope_target_rejected():
    with pytest.raises(ConfigurationError):
        build_plan(context(scope={}), get_catalog(), TestSelection(profile="source"))


def test_profile_and_group_selection():
    plan = build_plan(context(), get_catalog(), TestSelection(profile="network"))
    assert plan.items[0].reason == "profile_excluded"
    plan = build_plan(
        context(),
        get_catalog(),
        TestSelection(
            profile="network",
            include_groups=["http"],
        ),
    )
    assert {i.test_id for i in plan.items if i.reason == "allowed"} >= {"http.headers"}


def origin_context(**patch):
    return context(
        targets=[
            {"id": "root", "kind": "url", "value": "http://127.0.0.1:8000"},
            {"id": "api", "kind": "url", "value": "http://127.0.0.1:8000/api"},
        ],
        scope={"allowed_hosts": ["127.0.0.1"], "allowed_ports": [8000]},
    )


def test_per_origin_deduplicates_same_origin():
    plan = build_plan(origin_context(), synthetic(per="origin"))
    assert [(i.target_id, i.status, i.reason) for i in plan.items] == [
        ("root", "eligible", "allowed"),
        ("api", "excluded", "duplicate_origin"),
    ]


def test_per_target_keeps_all():
    plan = build_plan(origin_context(), synthetic())
    assert [i.status for i in plan.items] == ["eligible", "eligible"]


def test_environment_defaults_exposures():
    assert context().environment.exposures.extra_paths == []


@pytest.mark.parametrize("value", ["https://x.test", "https://x.test/", "https://X.test:443/"])
def test_subject_is_canonical_url(value):
    definitions = {d.id: d for d in get_catalog()}
    target = Target(id="web", kind="url", value=value)
    assert subject_of(definitions["http.headers"], target) == "https://x.test/"
    assert subject_of(definitions["http.exposures"], target) == "https://x.test"


def test_ineligible_first_same_origin_item_does_not_hide_second(monkeypatch):
    calls = []

    def first_denied(ctx, test):
        calls.append(test.id)
        allowed = len(calls) > 1
        return Decision(allowed=allowed, reason="allowed" if allowed else "permission_denied")

    monkeypatch.setattr(planner, "evaluate_effects", first_denied)
    plan = build_plan(origin_context(), synthetic(per="origin"))
    assert [(i.target_id, i.status, i.reason) for i in plan.items] == [
        ("root", "excluded", "permission_denied"),
        ("api", "eligible", "allowed"),
    ]


def test_different_port_or_scheme_not_deduplicated():
    ctx = context(
        targets=[
            {"id": "a", "kind": "url", "value": "http://127.0.0.1:8000"},
            {"id": "b", "kind": "url", "value": "http://127.0.0.1:8001"},
            {"id": "c", "kind": "url", "value": "https://127.0.0.1:8000"},
        ],
        scope={"allowed_hosts": ["127.0.0.1"], "allowed_ports": [8000, 8001]},
    )
    plan = build_plan(ctx, synthetic(per="origin"))
    assert [i.status for i in plan.items] == ["eligible"] * 3


def test_origin_dedupe_only_for_url_targets():
    ctx = context(
        targets=[
            {"id": "a", "kind": "network", "value": "127.0.0.1"},
            {"id": "b", "kind": "network", "value": "127.0.0.2"},
        ],
        scope={"allowed_hosts": ["127.0.0.1", "127.0.0.2"]},
    )
    plan = build_plan(ctx, synthetic(per="origin", target_kinds=["network"]))
    assert [(i.status, i.reason) for i in plan.items] == [("eligible", "allowed")] * 2


@pytest.mark.parametrize("per", ["target", "origin"])
def test_equivalent_url_targets_planned_once(per):
    ctx = context(
        targets=[
            {"id": "a", "kind": "url", "value": "http://127.0.0.1:8000"},
            {"id": "b", "kind": "url", "value": "HTTP://127.0.0.1:8000/"},
        ],
        scope={"allowed_hosts": ["127.0.0.1"], "allowed_ports": [8000]},
    )
    plan = build_plan(ctx, synthetic(per=per))
    reason = "duplicate_origin" if per == "origin" else "duplicate_target"
    assert [(i.target_id, i.status, i.reason) for i in plan.items] == [
        ("a", "eligible", "allowed"),
        ("b", "excluded", reason),
    ]


def test_duplicate_network_target_planned_once():
    ctx = context(
        targets=[
            {"id": "a", "kind": "network", "value": "127.0.0.1"},
            {"id": "b", "kind": "network", "value": "127.0.0.1"},
        ],
        scope={"allowed_hosts": ["127.0.0.1"]},
    )
    plan = build_plan(ctx, synthetic(target_kinds=["network"]))
    assert [i.reason for i in plan.items] == ["allowed", "duplicate_target"]


def test_plan_reasons_have_italian_text():
    for reason in ("duplicate_origin", "duplicate_target", "not_selected_for_retest"):
        assert reason in REASONS
