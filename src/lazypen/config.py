"""Caricamento YAML limitato, senza espandere alias o mostrare valori."""

from pathlib import Path

import yaml
from pydantic import ValidationError

from lazypen.models import Environment


class ConfigurationError(ValueError):
    """Configurazione non accettabile; messaggio sicuro da presentare."""


class EnvironmentReadError(ConfigurationError):
    """Errore operativo nella lettura del file."""


class _Loader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ConfigurationError("Alias YAML non consentito")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        keys = set()
        for key, _ in node.value:
            value = self.construct_object(key, deep=deep)
            try:
                if value in keys:
                    raise ConfigurationError("Chiave YAML duplicata")
                keys.add(value)
            except TypeError:
                raise ConfigurationError("Chiave YAML non valida") from None
        return super().construct_mapping(node, deep=deep)


def validation_message(error: ValidationError) -> str:
    # Non mostrare input, messaggi custom o chiavi arbitrarie non validate.
    locations = []
    known = set(Environment.model_fields) | {
        "kind",
        "value",
        "component_id",
        "concurrency",
        "requests_per_second",
        "timeout_seconds",
        "max_requests",
        "max_extracted_records",
        "allowed_hosts",
        "allowed_ports",
        "allowed_cidrs",
        "profile",
        "include_tests",
        "include_groups",
        "exclude_tests",
        "extra_paths",
        "path",
    }
    for item in error.errors(include_input=False, include_context=False):
        locations.append(
            ".".join(str(x) if isinstance(x, int) or x in known else "campo" for x in item["loc"])
            or "ambiente"
        )
    return "Configurazione non valida: " + ", ".join(dict.fromkeys(locations))


def load_environment(path: Path) -> Environment:
    try:
        with path.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
    except OSError:
        raise EnvironmentReadError("Impossibile leggere il file ambiente") from None
    if len(raw) > 1024 * 1024:
        raise ConfigurationError("File ambiente oltre il limite di 1 MiB")
    try:
        data = yaml.load(raw.decode("utf-8"), Loader=_Loader)
        if not isinstance(data, dict):
            raise ConfigurationError("Il file ambiente deve essere una mappa YAML")
        for target in data.get("targets", []) if isinstance(data.get("targets"), list) else []:
            if isinstance(target, dict) and target.get("kind") == "source":
                value = target.get("value")
                if isinstance(value, str):
                    target["value"] = str((path.resolve().parent / value).resolve())
        return Environment.model_validate(data)
    except ConfigurationError:
        raise
    except ValidationError as exc:
        raise ConfigurationError(validation_message(exc)) from None
    except (yaml.YAMLError, UnicodeError, RecursionError, OSError, TypeError, ValueError):
        raise ConfigurationError("Documento YAML non valido") from None
