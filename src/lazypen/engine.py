"""Esecuzione dei controlli pianificati: un solo client, salvataggio progressivo, annullamento.

Nessun testo di eccezione finisce in file, eventi o messaggi: solo ID, stati e motivi.
"""

import asyncio
import platform
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from lazypen import __version__
from lazypen.checks import CHECKS, Check, CheckContext, PageCache
from lazypen.compare import compare
from lazypen.models import Plan, PlanItem, PlanningContext, Target, TestDefinition
from lazypen.net import RequestFailure, Resolver, ScopedClient
from lazypen.planner import subject_of
from lazypen.policy import evaluate_effects, validate_target_scope
from lazypen.results import CheckResult, RunManifest, RunResults
from lazypen.store import RunStore, RunWriter

# Motivi di esclusione che non rendono il problema "escluso" nel confronto.
_STILL_COMPARED = {"duplicate_origin", "duplicate_target", "not_selected_for_retest"}
_STATUS_TEXT = {
    "completed": "completato",
    "failed": "fallito",
    "skipped": "saltato",
    "cancelled": "annullato",
}


class NothingToRun(Exception):
    """Il piano non contiene controlli idonei."""


@dataclass(frozen=True)
class RunOutcome:
    manifest: RunManifest
    results: RunResults
    path: Path


@dataclass(frozen=True)
class _Job:
    item: PlanItem
    target: Target
    definition: TestDefinition
    subject: str


@dataclass(frozen=True)
class _Index:
    """Bersagli e definizioni del piano, verificati una sola volta."""

    targets: dict[str, Target]
    definitions: dict[str, TestDefinition]


def _index(plan: Plan, context: PlanningContext, catalog: tuple[TestDefinition, ...]) -> _Index:
    index = _Index(
        targets={t.id: t for t in context.environment.targets},
        definitions={d.id: d for d in catalog},
    )
    for item in plan.items:
        missing_definition = item.status == "eligible" and item.test_id not in index.definitions
        if item.target_id not in index.targets or missing_definition:
            raise ValueError("Piano non coerente con ambiente o catalogo")
    return index


def _jobs(plan: Plan, index: _Index) -> list[_Job]:
    jobs = []
    for item in plan.items:
        if item.status != "eligible":
            continue
        target = index.targets[item.target_id]
        definition = index.definitions[item.test_id]
        jobs.append(_Job(item, target, definition, subject_of(definition, target)))
    return jobs


def _excluded(plan: Plan, index: _Index) -> set[tuple[str, str]]:
    eligible: set[tuple[str, str]] = set()
    excluded: set[tuple[str, str]] = set()
    for item in plan.items:
        target = index.targets[item.target_id]
        pair = (item.test_id, subject_of(index.definitions.get(item.test_id), target))
        if item.status == "eligible":
            eligible.add(pair)
        elif item.reason not in _STILL_COMPARED:
            excluded.add(pair)
    # Una coppia eseguita per un altro bersaglio (stessa origine) non è esclusa.
    return excluded - eligible


def _closed(job: _Job, status: str, reason: str) -> CheckResult:
    return CheckResult(
        check_id=job.definition.id,
        revision=job.definition.revision,
        target_id=job.item.target_id,
        subject=job.subject,
        status=status,
        outcome="inconclusive",
        reason=reason,
    )


def _fallback_summary(manifest: RunManifest) -> str:
    return (
        f"# Esecuzione {manifest.run_id}\n\n"
        "Riepilogo non disponibile: errore interno durante la generazione. "
        "I risultati sono salvati in results.json.\n"
    )


def _now() -> datetime:
    return datetime.now(UTC)


class _Run:
    def __init__(
        self,
        context: PlanningContext,
        jobs: list[_Job],
        writer: RunWriter,
        client: ScopedClient,
        checks: Mapping[str, Check],
        previous: RunResults | None,
        excluded: set[tuple[str, str]],
        progress: Callable[[str], None],
    ):
        self.context = context
        self.jobs = jobs
        self.writer = writer
        self.client = client
        self.checks = checks
        self.previous = previous
        self.excluded = excluded
        self.progress = progress
        self.pages = PageCache()
        self.finished: list[CheckResult | None] = [None] * len(jobs)
        self.tasks: list[asyncio.Task[CheckResult]] = []

    def results(self) -> RunResults:
        checks = [r for r in self.finished if r is not None]  # ordine del piano
        run_id = self.writer.run_id
        if self.previous is None:
            return RunResults(run_id=run_id, checks=checks)
        changes, carried = compare(self.previous, checks, self.excluded)
        return RunResults(run_id=run_id, checks=checks, carried=carried, changes=changes)

    def _revalidate(self, job: _Job) -> str | None:
        env = self.context.environment
        scope = validate_target_scope(job.target, env.scope)
        if not scope.allowed:
            return scope.reason
        effects = evaluate_effects(self.context, job.definition)
        if not effects.allowed:
            return effects.reason
        if job.target.kind not in job.definition.target_kinds:
            return "incompatible_target"
        if not job.definition.implemented or job.definition.id not in self.checks:
            return "not_implemented"
        return None

    async def _run_one(self, job: _Job) -> CheckResult:
        if reason := self._revalidate(job):
            return _closed(job, "skipped", reason)
        ctx = CheckContext(
            client=self.client,
            target_id=job.item.target_id,
            subject=job.subject,
            definition=job.definition,
            exposures=self.context.environment.exposures,
            pages=self.pages,
        )
        try:
            result = await self.checks[job.definition.id](ctx)
        except RequestFailure as failure:
            return _closed(job, "failed", failure.reason)
        except Exception:
            # Il testo dell'eccezione può contenere dati del bersaglio: non si conserva.
            return _closed(job, "failed", "internal_error")
        if (
            not isinstance(result, CheckResult)
            or (result.check_id, result.target_id, result.subject)
            != (job.definition.id, job.item.target_id, job.subject)
            or result.status not in ("completed", "failed")
            or result.revision != job.definition.revision
        ):
            return _closed(job, "failed", "internal_error")
        return result

    def _settle(self, index: int, result: CheckResult) -> None:
        self.finished[index] = result
        fields: dict[str, str | int] = {
            "check_id": result.check_id,
            "target_id": result.target_id,
            "status": result.status,
            "outcome": result.outcome,
            "findings": len(result.findings),
        }
        if result.reason is not None:
            fields["reason"] = result.reason
        self.writer.event("check_finished", **fields)
        done = sum(r is not None for r in self.finished)
        message = (
            f"[{done}/{len(self.jobs)}] {result.check_id} ({result.target_id}): "
            f"{_STATUS_TEXT[result.status]}"
        )
        self.progress(message + (f" ({result.reason})" if result.reason else ""))

    async def stop(self) -> None:
        running = [t for t in self.tasks if not t.done()]
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
        await self.pages.close()

    async def drive(self) -> str:
        """Esegue i controlli; ritorna lo stato finale dell'esecuzione."""
        self.tasks = [asyncio.create_task(self._run_one(job)) for job in self.jobs]
        index = {task: i for i, task in enumerate(self.tasks)}
        pending = set(self.tasks)
        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for task in sorted(done, key=index.__getitem__):
                    i = index[task]
                    # Un controllo annullato da sé chiude solo il proprio lavoro, non l'esecuzione.
                    if task.cancelled():
                        self._settle(i, _closed(self.jobs[i], "cancelled", "cancelled"))
                    else:
                        self._settle(i, task.result())
                self.writer.save_results(self.results())
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None:
                current.uncancel()
        else:
            return "completed"
        await self.stop()
        for i, task in enumerate(self.tasks):
            if self.finished[i] is None:
                finished = task.done() and not task.cancelled()
                result = (
                    task.result() if finished else _closed(self.jobs[i], "cancelled", "cancelled")
                )
                self._settle(i, result)
        return "cancelled"


async def execute(
    context: PlanningContext,
    plan: Plan,
    catalog: tuple[TestDefinition, ...],
    store: RunStore,
    *,
    environment_path: Path | None = None,
    previous: RunResults | None = None,
    checks: Mapping[str, Check] = CHECKS,
    resolver: Resolver | None = None,
    progress: Callable[[str], None] = lambda message: None,
    summarize: Callable[[RunManifest, RunResults], str],
) -> RunOutcome:
    index = _index(plan, context, catalog)
    jobs = _jobs(plan, index)
    if not jobs:
        raise NothingToRun
    excluded = _excluded(plan, index)
    env = context.environment

    writer = store.create()
    try:
        client = ScopedClient(env.scope, env.limits, resolver)
        run = _Run(context, jobs, writer, client, checks, previous, excluded, progress)
        try:
            manifest = RunManifest(
                run_id=writer.run_id,
                status="queued",
                parent_run_id=previous.run_id if previous is not None else None,
                started_at=_now(),
                lazypen_version=__version__,
                python_version=platform.python_version(),
                environment=env.model_dump(mode="json"),
                environment_path=str(environment_path) if environment_path is not None else None,
                registered=context.registered,
            )
            writer.save_manifest(manifest)
            writer.save_plan(plan)
            # results.json (con i problemi riportati) esiste prima che il manifest dica running.
            writer.save_results(run.results())
            manifest = manifest.model_copy(update={"status": "running"})
            writer.save_manifest(manifest)
            writer.event("run_started", checks=len(jobs))
            progress(f"Avvio di {len(jobs)} controlli")

            status = await run.drive()

            manifest = manifest.model_copy(
                update={
                    "status": status,
                    "ended_at": _now(),
                    "resolved": {host: list(ips) for host, ips in client.resolved.items()},
                    "unverified_origins": sorted(client.unverified_origins),
                    "requests_sent": client.requests_sent,
                }
            )
            results = run.results()
            writer.save_results(results)
            try:
                summary = summarize(manifest, results)
            except Exception:
                # Il manifest non deve restare "running": riepilogo minimo, senza testo d'errore.
                writer.event("summary_failed")
                summary = _fallback_summary(manifest)
            writer.save_summary(summary)
            writer.save_manifest(manifest)
            writer.event("run_finished", status=status, requests=client.requests_sent)
            progress("Esecuzione annullata" if status == "cancelled" else "Esecuzione conclusa")
            return RunOutcome(manifest=manifest, results=results, path=writer.path)
        finally:
            await run.stop()
            await client.aclose()
    finally:
        writer.close()
