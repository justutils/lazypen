"""Selezione deterministica dei controlli; non esegue alcun controllo."""

from urllib.parse import urlsplit

from lazypen.config import ConfigurationError
from lazypen.models import Plan, PlanItem, PlanningContext, TestDefinition, TestSelection
from lazypen.policy import evaluate_effects, validate_target_scope
from lazypen.urls import origin_of

_PROFILES = {
    "application": {"http", "tls", "source"},
    "network": {"network"},
    "source": {"source"},
}


def build_plan(
    context: PlanningContext,
    catalog: tuple[TestDefinition, ...],
    selection: TestSelection | None = None,
    explicit_only: bool = False,
) -> Plan:
    env = context.environment
    selection = selection or env.tests
    ids = {t.id for t in catalog}
    groups = {t.group for t in catalog}
    if len(ids) != len(catalog):
        raise ConfigurationError("Catalogo con identificativi duplicati")
    if not set(selection.include_tests + selection.exclude_tests) <= ids:
        raise ConfigurationError("Identificativo test sconosciuto")
    if not set(selection.include_groups) <= groups:
        raise ConfigurationError("Gruppo test sconosciuto")
    for target in env.targets:
        if not validate_target_scope(target, env.scope).allowed:
            raise ConfigurationError("Un bersaglio è fuori dall'ambito autorizzato")

    items = []
    seen_origins = set()
    for target in env.targets:
        for test in sorted(catalog, key=lambda t: t.id):
            selected = (
                not explicit_only
                and (selection.profile == "auto" or test.group in _PROFILES[selection.profile])
            ) or test.id in selection.include_tests or test.group in selection.include_groups
            status = "excluded"
            warnings = []
            if test.id in selection.exclude_tests:
                reason = "explicitly_excluded"
            elif not selected:
                reason = "profile_excluded"
            elif target.kind not in test.target_kinds:
                reason = "incompatible_target"
            elif test.requires_https and urlsplit(target.value).scheme != "https":
                reason = "https_required"
            elif any(env.components.features.get(f) is False for f in test.required_features):
                reason = "missing_feature"
            else:
                warnings = [
                    f"feature_unverified:{f}" for f in test.required_features
                    if f not in env.components.features
                ]
                decision = evaluate_effects(context, test)
                if not decision.allowed:
                    reason = decision.reason
                elif not test.implemented:
                    status, reason = "unavailable", "not_implemented"
                elif test.per == "origin" and (test.id, origin_of(target.value)) in seen_origins:
                    reason = "duplicate_origin"
                else:
                    status, reason = "eligible", "allowed"
                    if test.per == "origin":
                        seen_origins.add((test.id, origin_of(target.value)))
            items.append(PlanItem(
                target_id=target.id, test_id=test.id, revision=test.revision,
                status=status, reason=reason, effects=test.effects, warnings=warnings,
            ))
    return Plan(environment_id=env.id, registered=context.registered, items=items)
