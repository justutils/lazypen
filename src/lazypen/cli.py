"""CLI: pianificazione, esecuzione dei controlli e consultazione dei report."""

import asyncio
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

import click
import typer
from pydantic import ValidationError
from typer.core import TyperGroup

from lazypen.catalog import get_catalog
from lazypen.compare import open_problems
from lazypen.config import ConfigurationError, EnvironmentReadError, load_environment
from lazypen.engine import NothingToRun, execute
from lazypen.models import Environment, Plan, PlanningContext, Scope, Target, TestSelection
from lazypen.planner import build_plan, restrict_plan
from lazypen.render import render_plan
from lazypen.report import exit_code, render_summary, render_terminal
from lazypen.results import RunManifest, RunResults
from lazypen.store import RunStore, StoreError

_SAFE_USAGE_MESSAGE = "Parametri non validi. Usa --help per la sintassi."
# Typer recente include una copia propria di Click (modulo privato `typer._click`): le sue
# eccezioni non derivano da click.UsageError, quindi vanno intercettate entrambe le famiglie.
# `click` resta una dipendenza dichiarata perché è importato qui direttamente e copre le
# versioni di Typer senza copia interna. tests/test_cli.py fissa questo comportamento.
try:
    from typer._click.exceptions import UsageError as _TyperUsageError
except ImportError:
    _TyperUsageError = None
    _USAGE_ERRORS: tuple[type[Exception], ...] = (click.UsageError,)
else:
    _USAGE_ERRORS = (click.UsageError, _TyperUsageError)


def _safe_usage_error(exc: Exception, ctx: Any) -> Exception:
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
        except KeyboardInterrupt:
            # Gestito qui: altrimenti il codice di uscita dipende dalla versione di Typer.
            typer.echo("Interrotto dall'utente.", err=True)
            raise typer.Exit(130) from None


EnvOption = Annotated[Path | None, typer.Option("--env", help="File ambiente YAML")]
UrlOption = Annotated[str | None, typer.Option("--url", help="URL HTTP/HTTPS temporaneo")]
SourceOption = Annotated[Path | None, typer.Option("--source", help="Cartella sorgente")]
NetworkOption = Annotated[str | None, typer.Option("--network", help="Host, IP o CIDR")]
TestsOption = Annotated[list[str] | None, typer.Option("--test", help="ID test, ripetibile")]
GroupsOption = Annotated[list[str] | None, typer.Option("--group", help="Gruppo, ripetibile")]
JsonOption = Annotated[bool, typer.Option("--json")]

app = typer.Typer(
    cls=_SafeErrorsGroup,
    help="lazypen: pianifica ed esegue verifiche di sicurezza esterne su bersagli autorizzati.",
    add_completion=False,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        typer.echo("La TUI sarà disponibile nella fase 4; usa plan, run, show e retest dalla CLI.")


@app.command()
def catalog(json_output: JsonOption = False):
    """Elenca i controlli previsti e la loro disponibilità."""
    tests = get_catalog()
    if json_output:
        typer.echo(json.dumps([t.model_dump(mode="json") for t in tests], indent=2))
    else:
        for test in tests:
            status = "Disponibile" if test.implemented else "Non ancora implementato"
            typer.echo(f"{test.id} | {test.group} | {test.description} | {status}")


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
            Scope(allowed_cidrs=[target.value])
            if "/" in target.value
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


def _context_from_options(
    env: Path | None, url: str | None, source: Path | None, network: str | None
) -> tuple[PlanningContext, Path | None]:
    """Contesto di pianificazione e percorso assoluto dell'ambiente, se censito."""
    if sum(value is not None for value in (env, url, source, network)) != 1:
        raise ConfigurationError("Specificare una sola origine: --env, --url, --source o --network")
    if env is not None:
        return PlanningContext(environment=load_environment(env), registered=True), env.resolve()
    if url is not None:
        return _temporary_context("url", url), None
    if source is not None:
        return _temporary_context("source", str(source)), None
    return _temporary_context("network", network), None


def _plan_for(context: PlanningContext, tests: list[str] | None, groups: list[str] | None):
    explicit = tests is not None or groups is not None
    selection = None
    if explicit:
        selection = TestSelection(
            include_tests=tests or [],
            include_groups=groups or [],
            exclude_tests=context.environment.tests.exclude_tests,
        )
    return build_plan(context, get_catalog(), selection, explicit_only=explicit)


@contextmanager
def _operational_errors(configuration: bool = True):
    """Traduce le eccezioni attese in messaggi sicuri e codici di uscita.

    Con `configuration=False` ValueError e ValidationError sono errori operativi (1).
    """
    try:
        yield
    except EnvironmentReadError:
        typer.echo("Impossibile leggere il file ambiente.", err=True)
        raise typer.Exit(1) from None
    except ConfigurationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
    except NothingToRun:
        typer.echo("Nessun controllo eseguibile per i parametri indicati.", err=True)
        raise typer.Exit(2) from None
    except StoreError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None
    except (ValidationError, ValueError):
        if configuration:
            typer.echo("Configurazione o bersaglio non valido; verifica i parametri.", err=True)
            raise typer.Exit(2) from None
        typer.echo("Errore operativo durante l'esecuzione o la lettura del report.", err=True)
        raise typer.Exit(1) from None
    except OSError:
        typer.echo(
            "Impossibile leggere o scrivere il file richiesto; verifica percorso e permessi.",
            err=True,
        )
        raise typer.Exit(1) from None


@app.command()
def plan(
    env: EnvOption = None,
    url: UrlOption = None,
    source: SourceOption = None,
    network: NetworkOption = None,
    tests: TestsOption = None,
    groups: GroupsOption = None,
    json_output: JsonOption = False,
    output: Annotated[Path | None, typer.Option("--output", help="Nuovo file di output")] = None,
):
    """Genera un piano motivato; non invia richieste né esegue controlli."""
    with _operational_errors():
        context, _ = _context_from_options(env, url, source, network)
        content = render_plan(_plan_for(context, tests, groups), json_output)
        if output is None:
            typer.echo(content)
        else:
            _write_output(output, content)


def _emit(manifest: RunManifest, results: RunResults, path: Path, json_output: bool) -> None:
    try:
        if json_output:
            content = json.dumps(
                {
                    "manifest": manifest.model_dump(mode="json"),
                    "results": results.model_dump(mode="json"),
                    "path": str(path),
                },
                indent=2,
            )
        else:
            content = render_terminal(manifest, results, path)
    except Exception:
        # Un errore di presentazione non deve mostrare traceback né testo dell'eccezione.
        typer.echo("Errore operativo durante l'esecuzione o la lettura del report.", err=True)
        raise typer.Exit(1) from None
    typer.echo(content)


def _progress(message: str) -> None:
    typer.echo(message, err=True)


def _execute(
    context: PlanningContext,
    plan_result: Plan,
    store: RunStore,
    env_path: Path | None,
    json_output: bool,
    previous: RunResults | None = None,
) -> None:
    with _operational_errors(configuration=False):
        outcome = asyncio.run(
            execute(
                context,
                plan_result,
                get_catalog(),
                store,
                environment_path=env_path,
                previous=previous,
                progress=_progress,
                summarize=render_summary,
            )
        )
        _emit(outcome.manifest, outcome.results, outcome.path, json_output)
        code = exit_code(outcome.manifest, outcome.results)
    if code:
        raise typer.Exit(code)


@app.command()
def run(
    env: EnvOption = None,
    url: UrlOption = None,
    source: SourceOption = None,
    network: NetworkOption = None,
    tests: TestsOption = None,
    groups: GroupsOption = None,
    json_output: JsonOption = False,
):
    """Esegue i controlli pianificati e salva il report dell'esecuzione."""
    with _operational_errors():
        context, env_path = _context_from_options(env, url, source, network)
        plan_result = _plan_for(context, tests, groups)
    with _operational_errors(configuration=False):
        store = RunStore()
        store.recover(render_summary)
    _execute(context, plan_result, store, env_path, json_output)


@app.command()
def show(
    run_id: Annotated[str, typer.Argument(metavar="ID", help="Identificativo dell'esecuzione")],
    json_output: JsonOption = False,
):
    """Mostra un'esecuzione salvata."""
    with _operational_errors(configuration=False):
        store = RunStore()
        store.recover(render_summary)
        manifest, results = store.load(run_id)
        _emit(manifest, results, store.path_of(run_id), json_output)


class _MissingEnvironment(Exception):
    """Il file ambiente registrato nell'esecuzione non è più leggibile."""


def _retest_context(manifest: RunManifest, env: Path | None) -> tuple[PlanningContext, Path | None]:
    """Contesto attuale: i permessi vengono sempre dal file ambiente di oggi."""
    if not manifest.registered:
        if env is not None:
            raise ConfigurationError(
                "L'esecuzione usa un bersaglio temporaneo: --env non è ammesso"
            )
        try:
            target = Target.model_validate(manifest.environment["targets"][0])
        except (KeyError, IndexError, TypeError, ValidationError):
            raise StoreError("Ambiente dell'esecuzione non valido") from None
        return _temporary_context(target.kind, target.value), None
    path = env
    if path is None:
        if manifest.environment_path is None:
            raise _MissingEnvironment
        path = Path(manifest.environment_path)
    try:
        environment = load_environment(path)
    except EnvironmentReadError:
        if env is None:
            raise _MissingEnvironment from None
        raise
    if environment.id != manifest.environment.get("id"):
        raise ConfigurationError(
            "Il file ambiente descrive un altro ambiente: indica quello dell'esecuzione"
        )
    return PlanningContext(environment=environment, registered=True), path.resolve()


@app.command()
def retest(
    run_id: Annotated[str, typer.Argument(metavar="ID", help="Esecuzione da ricontrollare")],
    env: Annotated[
        Path | None, typer.Option("--env", help="File ambiente, se spostato o rinominato")
    ] = None,
    all_checks: Annotated[
        bool, typer.Option("--all", help="Ripete anche tutti i controlli eseguiti")
    ] = False,
    json_output: JsonOption = False,
):
    """Ripete i controlli con problemi aperti e confronta con l'esecuzione indicata."""
    with _operational_errors(configuration=False):
        store = RunStore()
        store.recover(render_summary)
        manifest, previous = store.load(run_id)
    if manifest.status in ("queued", "running"):
        typer.echo("Esecuzione ancora in corso: attendi che finisca.", err=True)
        raise typer.Exit(1)

    # Le sole informazioni non giustificano una nuova esecuzione.
    wanted = {
        (p.finding.check_id, p.finding.subject)
        for p in open_problems(previous)
        if p.finding.severity != "info"
    }
    if all_checks:
        # Anche i problemi riportati da esecuzioni precedenti, non solo i controlli eseguiti.
        wanted |= {(c.check_id, c.subject) for c in previous.checks}
    elif not wanted:
        typer.echo(
            "Nessun problema aperto da ricontrollare; usa --all per ripetere tutti i controlli.",
            err=json_output,
        )
        return

    with _operational_errors():
        try:
            context, env_path = _retest_context(manifest, env)
        except _MissingEnvironment:
            typer.echo(
                "Il file ambiente dell'esecuzione non è leggibile: "
                "indica la sua posizione attuale con --env.",
                err=True,
            )
            raise typer.Exit(1) from None
        catalog = get_catalog()
        known = {d.id for d in catalog}
        # Gli ID non più nel catalogo si ignorano: i loro problemi restano riportati.
        selection = context.environment.tests
        # Anche i controlli scelti con --test nell'esecuzione originale; le esclusioni valgono.
        included = ({check_id for check_id, _ in wanted} & known) | set(selection.include_tests)
        selection = selection.model_copy(update={"include_tests": sorted(included)})
        plan_result = restrict_plan(
            build_plan(context, catalog, selection), wanted, context, catalog
        )
    _execute(context, plan_result, store, env_path, json_output, previous)
