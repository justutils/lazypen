"""Autorizzazioni sugli effetti e ambito statico, senza DNS o processi."""

import ipaddress
from urllib.parse import urlsplit

from lazypen.models import (
    Decision,
    Permissions,
    PlanningContext,
    Scope,
    Target,
    TestDefinition,
    normalize_host,
)


def evaluate_effects(context: PlanningContext, test: TestDefinition) -> Decision:
    env = context.environment
    if not test.effects or any(
        effect not in {"observe", "low_impact", *Permissions.model_fields}
        for effect in test.effects
    ):
        return Decision(allowed=False, reason="unknown_effect")
    for effect in test.effects:
        if effect in {"observe", "low_impact"}:
            continue
        if not context.registered:
            return Decision(allowed=False, reason="temporary_target")
        if not env.destructive_enabled:
            return Decision(allowed=False, reason="destructive_disabled")
        if not getattr(env.permissions, effect):
            return Decision(allowed=False, reason="permission_denied")
    return Decision(allowed=True, reason="allowed")


def validate_target_scope(target: Target, scope: Scope) -> Decision:
    if target.kind == "source":
        return Decision(allowed=True, reason="allowed")
    if target.kind == "url":
        return validate_url_scope(target.value, scope)
    return _validate_host(target.value, scope)


def validate_url_scope(url: str, scope: Scope) -> Decision:
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or parts.username is not None:
            raise ValueError
        if parts.password is not None or not parts.hostname:
            raise ValueError
        host = normalize_host(parts.hostname)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        return Decision(allowed=False, reason="out_of_scope")
    if port not in scope.allowed_ports:
        return Decision(allowed=False, reason="out_of_scope")
    return _validate_host(host, scope)


def _validate_host(value: str, scope: Scope) -> Decision:
    if value in scope.allowed_hosts:
        return Decision(allowed=True, reason="allowed")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        return Decision(allowed=False, reason="out_of_scope")
    for entry in scope.allowed_cidrs:
        parent = ipaddress.ip_network(entry)
        if network.version == parent.version and network.subnet_of(parent):
            return Decision(allowed=True, reason="allowed")
    return Decision(allowed=False, reason="out_of_scope")
