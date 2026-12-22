"""CLI di pianificazione: nessun accesso di rete e nessun avvio scanner."""

import json
import os
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import click
import typer
from pydantic import ValidationError
from typer.core import TyperGroup

from lazypen.catalog import get_catalog
from lazypen.config import ConfigurationError, EnvironmentReadError, load_environment
from lazypen.models import Environment, PlanningContext, Scope, Target, TestSelection
from lazypen.planner import build_plan
from lazypen.render import render_plan

_SAFE_USAGE_MESSAGE = "Parametri non validi. Usa --help per la sintassi."
# Typer recente include una copia propria di Click: le sue eccezioni non derivano da click.
try:
    from typer._click.exceptions import UsageError as _TyperUsageError
except ImportError:
    _TyperUsageError = None
    _USAGE_ERRORS: tuple[type[Exception], ...] = (click.UsageError,)
else:
    _USAGE_ERRORS = (click.UsageError, _TyperUsageError)


def _safe_usage_error(exc, ctx):
    """Errore generico della stessa famiglia, senza i parametri originali."""
    vendored = _TyperUsageError is not None and isinstance(exc, _TyperUsageError)
    base = _TyperUsageError if vendored else click.UsageError
    return base(_SAFE_USAGE_MESSAGE, ctx=ctx)


class _SafeErrorsGroup(TyperGroup):
    """Non ristampare argomenti non validati nei messaggi del parser."""

    def parse_args(self, ctx, args):
        try:
            return super().parse_args(ctx, args)
        except _USAGE_ERRORS as exc:
            raise _safe_usage_error(exc, ctx) from None

    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except _USAGE_ERRORS as exc:
            raise _safe_usage_error(exc, ctx) from None


app = typer.Typer(
    cls=_SafeErrorsGroup,
    help="lazypen: pianifica verifiche di sicurezza. Nessuna scansione in questa fase.",
    add_completion=False,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        typer.echo("La TUI sarà disponibile nella fase 4; usa plan per pianificare.")


@app.command()
def catalog(json_output: Annotated[bool, typer.Option("--json")] = False):
    """Elenca i controlli previsti e la loro disponibilità."""
    tests = get_catalog()
    if json_output:
        typer.echo(json.dumps([t.model_dump(mode="json") for t in tests], indent=2))
    else:
        for test in tests:
            typer.echo(f"{test.id} | {test.group} | {test.description} | Non ancora implementato")


def _temporary_context(kind: str, value: str) -> PlanningContext:
    target = Target(id="adhoc", kind=kind, value=value)
    if target.kind == "url":
        parts = urlsplit(target.value)
        scope = Scope(
            allowed_hosts=[parts.hostname],
            allowed_ports=[parts.port or (443 if parts.scheme == "https" else 80)],
        )
    elif target.kind == "network":
        scope = (
            Scope(allowed_cidrs=[target.value]) if "/" in target.value
            else Scope(allowed_hosts=[target.value])
        )
    else:
        scope = Scope()
    return PlanningContext(
        environment=Environment(
            id="adhoc", name="Bersaglio temporaneo", targets=[target], scope=scope
        ),
        registered=False,
    )


def _write_output(path: Path, content: str) -> None:
    # O_EXCL rifiuta anche symlink esistenti; non sovrascrive alcun file.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content + "\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise


@app.command()
def plan(
    env: Annotated[Path | None, typer.Option("--env", help="File ambiente YAML")] = None,
    url: Annotated[str | None, typer.Option("--url", help="URL HTTP/HTTPS temporaneo")] = None,
    source: Annotated[Path | None, typer.Option("--source", help="Cartella sorgente")] = None,
    network: Annotated[str | None, typer.Option("--network", help="Host, IP o CIDR")] = None,
    tests: Annotated[list[str] | None, typer.Option("--test", help="ID test, ripetibile")] = None,
    groups: Annotated[list[str] | None, typer.Option("--group", help="Gruppo, ripetibile")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
    output: Annotated[Path | None, typer.Option("--output", help="Nuovo file di output")] = None,
):
    """Genera un piano motivato; non invia richieste né esegue scanner."""
    try:
        if sum(value is not None for value in (env, url, source, network)) != 1:
            raise ConfigurationError(
                "Specificare una sola origine: --env, --url, --source o --network"
            )
        if env is not None:
            context = PlanningContext(environment=load_environment(env), registered=True)
        elif url is not None:
            context = _temporary_context("url", url)
        elif source is not None:
            context = _temporary_context("source", str(source))
        else:
            context = _temporary_context("network", network)
        explicit = tests is not None or groups is not None
        selection = None
        if explicit:
            selection = TestSelection(
                include_tests=tests or [], include_groups=groups or [],
                exclude_tests=context.environment.tests.exclude_tests,
            )
        result = build_plan(context, get_catalog(), selection, explicit_only=explicit)
        content = render_plan(result, json_output)
        if output is None:
            typer.echo(content)
        else:
            _write_output(output, content)
    except EnvironmentReadError:
        typer.echo("Impossibile leggere il file ambiente.", err=True)
        raise typer.Exit(1) from None
    except ConfigurationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
    except (ValidationError, ValueError):
        typer.echo("Configurazione o bersaglio non valido; verifica i parametri.", err=True)
        raise typer.Exit(2) from None
    except OSError:
        typer.echo(
            "Impossibile leggere o scrivere il file richiesto; verifica percorso e permessi.",
            err=True,
        )
        raise typer.Exit(1) from None
