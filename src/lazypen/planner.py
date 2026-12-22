"""Selezione deterministica dei controlli; non esegue alcun controllo."""

from urllib.parse import urlsplit

from lazypen.config import ConfigurationError
from lazypen.models import (
    Plan,
    PlanItem,
    PlanningContext,
    Target,
    TestDefinition,
    TestSelection,
)
from lazypen.policy import evaluate_effects, validate_target_scope
from lazypen.urls import canonical_url, origin_of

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
    # Coppie (controllo, soggetto) già idonee: lo stesso soggetto non si esegue due volte.
    seen: set[tuple[str, str]] = set()
    for target in env.targets:
        for test in sorted(catalog, key=lambda t: t.id):
            selected = (
                (
                    not explicit_only
                    and (selection.profile == "auto" or test.group in _PROFILES[selection.profile])
                )
                or test.id in selection.include_tests
                or test.group in selection.include_groups
            )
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
                    f"feature_unverified:{f}"
                    for f in test.required_features
                    if f not in env.components.features
                ]
                decision = evaluate_effects(context, test)
                if not decision.allowed:
                    reason = decision.reason
                elif not test.implemented:
                    status, reason = "unavailable", "not_implemented"
                elif (test.id, subject_of(test, target)) in seen:
                    by_origin = target.kind == "url" and test.per == "origin"
                    reason = "duplicate_origin" if by_origin else "duplicate_target"
                else:
                    status, reason = "eligible", "allowed"
                    seen.add((test.id, subject_of(test, target)))
            items.append(
                PlanItem(
                    target_id=target.id,
                    test_id=test.id,
                    revision=test.revision,
                    status=status,
                    reason=reason,
                    effects=test.effects,
                    warnings=warnings,
                )
            )
    return Plan(environment_id=env.id, registered=context.registered, items=items)


def subject_of(definition: TestDefinition | None, target: Target) -> str:
    """Soggetto: per gli URL l'origine (controlli per origine) o l'URL canonico."""
    if target.kind == "url":
        if definition is not None and definition.per == "origin":
            return origin_of(target.value)
        return canonical_url(target.value)
    return target.value


def restrict_plan(
    plan: Plan,
    wanted: set[tuple[str, str]],
    context: PlanningContext,
    catalog: tuple[TestDefinition, ...],
) -> Plan:
    """Lascia idonee solo le coppie (controllo, soggetto) da ripetere.

    Se nessun elemento del piano corrisponde alle coppie di un controllo, il bersaglio
    è cambiato: quel controllo resta idoneo, così il confronto lo dichiara non confrontabile.
    """
    targets = {t.id: t for t in context.environment.targets}
    definitions = {d.id: d for d in catalog}

    def pair(item: PlanItem) -> tuple[str, str] | None:
        target = targets.get(item.target_id)
        if target is None:
            return None
        return item.test_id, subject_of(definitions.get(item.test_id), target)

    matched = {p[0] for p in map(pair, plan.items) if p in wanted}
    changed = {check_id for check_id, _ in wanted} - matched
    items = []
    for item in plan.items:
        if item.status == "eligible" and pair(item) not in wanted and item.test_id not in changed:
            item = item.model_copy(
                update={"status": "excluded", "reason": "not_selected_for_retest"}
            )
        items.append(item)
    return plan.model_copy(update={"items": items})
