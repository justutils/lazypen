"""Contratti di configurazione e pianificazione, senza effetti di rete."""

import ipaddress
import re
import unicodedata
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    field_validator,
    model_validator,
)

Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")]
Kind = Literal["url", "source", "network"]


def normalize_host(value: str) -> str:
    if not value or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("Host non valido")
    if any(c in value for c in "/*\\@%?#[]") or value.startswith("-"):
        raise ValueError("Host non valido")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if ":" in value:
            raise ValueError("Indirizzo non valido") from None
    value = value.encode("idna").decode("ascii").rstrip(".").lower()
    # IDNA può trasformare cifre/punti Unicode in un indirizzo IPv4.
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    # Evita forme IPv4 abbreviate, ottali e intere interpretate da resolver OS.
    if re.fullmatch(r"[0-9.]+", value) or re.fullmatch(
        r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", value
    ):
        raise ValueError("Indirizzo ambiguo")
    if len(value) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in value.split(".")
    ):
        raise ValueError("Host non valido")
    return value


def normalize_network(value: str) -> str:
    if "/" in value:
        return str(ipaddress.ip_network(value, strict=True))
    return normalize_host(value)


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_default=True)


class Target(Model):
    id: Identifier
    kind: Kind
    value: str
    component_id: Identifier | None = None

    @model_validator(mode="after")
    def normalize(self):
        if self.kind == "source":
            path = Path(self.value).resolve()
            if not path.is_dir():
                raise ValueError("Cartella sorgente non disponibile")
            self.value = str(path)
        elif self.kind == "network":
            self.value = normalize_network(self.value)
        else:
            if any(c.isspace() or ord(c) < 32 for c in self.value):
                raise ValueError("URL non valido")
            if any(c in self.value for c in "\\?#"):
                raise ValueError("URL con query, fragment o backslash non consentito")
            parts = urlsplit(self.value)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("URL HTTP/HTTPS assoluto richiesto")
            if parts.username is not None or parts.password is not None:
                raise ValueError("Credenziali nell'URL non consentite")
            host = normalize_host(parts.hostname)
            port = parts.port
            if port is not None and not 1 <= port <= 65535:
                raise ValueError("Porta non valida")
            authority = f"[{host}]" if ":" in host else host
            if port is not None:
                authority += f":{port}"
            self.value = urlunsplit((parts.scheme, authority, parts.path, "", ""))
        return self


class Scope(Model):
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_ports: list[Annotated[StrictInt, Field(ge=1, le=65535)]] = Field(
        default_factory=list
    )

    @field_validator("allowed_hosts")
    @classmethod
    def hosts(cls, values):
        return [normalize_host(v) for v in values]

    @field_validator("allowed_cidrs")
    @classmethod
    def networks(cls, values):
        return [str(ipaddress.ip_network(v, strict=True)) for v in values]


class Components(Model):
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    features: dict[Identifier, StrictBool] = Field(default_factory=dict)


class Permissions(Model):
    create_test_data: StrictBool = False
    modify_test_data: StrictBool = False
    extract_data: StrictBool = False
    execute_commands: StrictBool = False
    delete_existing_data: StrictBool = False
    disrupt_services: StrictBool = False


class Limits(Model):
    concurrency: Annotated[StrictInt, Field(ge=1, le=16)] = 2
    requests_per_second: Annotated[float, Field(gt=0, le=20, allow_inf_nan=False)] = 2
    timeout_seconds: Annotated[float, Field(gt=0, le=120, allow_inf_nan=False)] = 10
    max_requests: Annotated[StrictInt, Field(ge=1, le=1000)] = 50
    max_extracted_records: Annotated[StrictInt, Field(ge=1, le=100)] = 10


class TestSelection(Model):
    __test__ = False
    profile: Literal["auto", "application", "network", "source"] = "auto"
    include_groups: list[Identifier] = Field(default_factory=list)
    include_tests: list[Identifier] = Field(default_factory=list)
    exclude_tests: list[Identifier] = Field(default_factory=list)

    @field_validator("include_groups", "include_tests", "exclude_tests")
    @classmethod
    def unique(cls, values):
        if len(set(values)) != len(values):
            raise ValueError("Selezione duplicata")
        return values


PanelKind = Literal["telescope", "horizon", "swagger"]


class ExtraPath(Model):
    path: Annotated[str, Field(max_length=128)]
    kind: PanelKind

    @field_validator("path")
    @classmethod
    def safe_path(cls, value):
        if (
            not value.startswith("/")
            or value.startswith("//")
            or any(
                c.isspace() or unicodedata.category(c).startswith("C") or c in "?#\\"
                for c in value
            )
            # Anche codificati (%2e): il server li normalizzerebbe uscendo dal percorso.
            or {".", ".."} & {s.lower().replace("%2e", ".") for s in value.split("/")}
        ):
            raise ValueError("Percorso non valido")
        return value


class Exposures(Model):
    extra_paths: Annotated[list[ExtraPath], Field(max_length=20)] = Field(default_factory=list)

    @field_validator("extra_paths")
    @classmethod
    def unique_paths(cls, values):
        paths = [v.path for v in values]
        if len(set(paths)) != len(paths):
            raise ValueError("Percorsi duplicati")
        return values


class Environment(Model):
    schema_version: Literal["1.0"] = "1.0"
    id: Identifier
    name: Annotated[str, Field(min_length=1, max_length=200)]
    targets: Annotated[list[Target], Field(min_length=1)]
    scope: Scope = Field(default_factory=Scope)
    components: Components = Field(default_factory=Components)
    tests: TestSelection = Field(default_factory=TestSelection)
    destructive_enabled: StrictBool = False
    permissions: Permissions = Field(default_factory=Permissions)
    limits: Limits = Field(default_factory=Limits)
    exposures: Exposures = Field(default_factory=Exposures)

    @field_validator("targets")
    @classmethod
    def unique_targets(cls, values):
        ids = [t.id for t in values]
        if len(set(ids)) != len(ids):
            raise ValueError("Identificativi target duplicati")
        return values


class PlanningContext(Model):
    environment: Environment
    registered: StrictBool


class TestDefinition(Model):
    __test__ = False
    id: Identifier
    revision: str = "1"
    group: Identifier
    description: str
    target_kinds: list[Kind]
    effects: list[str]
    required_features: list[Identifier] = Field(default_factory=list)
    required_tools: list[str] = Field(default_factory=list)
    estimated_seconds: int = 1
    implemented: StrictBool = False
    requires_https: StrictBool = False
    per: Literal["target", "origin"] = "target"


class Decision(Model):
    allowed: StrictBool
    reason: str


class PlanItem(Model):
    target_id: str
    test_id: str
    revision: str
    status: Literal["eligible", "excluded", "unavailable"]
    reason: str
    effects: list[str]
    warnings: list[str] = Field(default_factory=list)


class Plan(Model):
    schema_version: Literal["1.0"] = "1.0"
    environment_id: str
    registered: StrictBool
    items: list[PlanItem]
