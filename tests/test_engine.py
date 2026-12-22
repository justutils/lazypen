import asyncio
import fcntl
import os

import pytest
from lab import Lab, Reply

from lazypen.catalog import get_catalog
from lazypen.engine import NothingToRun, execute
from lazypen.models import (
    Environment,
    Limits,
    Permissions,
    PlanningContext,
    Scope,
    Target,
    TestDefinition,
)
from lazypen.net import RequestFailure, ScopedClient
from lazypen.planner import build_plan
from lazypen.results import CheckResult, Finding, RunResults
from lazypen.store import RunStore, RunWriter, StoreError

FAST = Limits(concurrency=4, requests_per_second=20, timeout_seconds=5, max_requests=50)
URL = "http://127.0.0.1:8000/"


def definition(test_id: str, **extra) -> TestDefinition:
    extra.setdefault("effects", ["low_impact"])
    extra.setdefault("implemented", True)
    return TestDefinition(
        id=test_id, group="http", description="Prova", target_kinds=["url"], **extra
    )


CATALOG = (definition("fake.a"), definition("fake.b"), definition("fake.c"))


def context(url=URL, ports=(8000,), registered=False, **extra) -> PlanningContext:
    environment = Environment(
        id="lab",
        name="Lab",
        targets=[Target(id="t1", kind="url", value=url)],
        scope=Scope(allowed_hosts=["127.0.0.1"], allowed_ports=list(ports)),
        limits=FAST,
        **extra,
    )
    return PlanningContext(environment=environment, registered=registered)


def summarize(manifest, results) -> str:
    return f"# {manifest.status}\n"


def result(ctx, **extra) -> CheckResult:
    extra.setdefault("outcome", "no_finding")
    extra.setdefault("verified", ["*"])
    return CheckResult(
        check_id=ctx.definition.id,
        revision=ctx.definition.revision,
        target_id=ctx.target_id,
        subject=ctx.subject,
        status="completed",
        **extra,
    )


async def ok(ctx):
    return result(ctx)


def run(ctx, store, catalog=CATALOG, plan=None, **kwargs):
    plan = plan or build_plan(ctx, catalog)
    kwargs.setdefault("summarize", summarize)
    return asyncio.run(execute(ctx, plan, catalog, store, **kwargs))


def run_files(path) -> bytes:
    return b"".join(p.read_bytes() for p in sorted(path.iterdir()) if p.is_file())


def test_nothing_to_run(tmp_path):
    ctx = context()
    catalog = (definition("fake.a", implemented=False),)
    store = RunStore(tmp_path / "data")
    with pytest.raises(NothingToRun):
        run(ctx, store, catalog, checks={"fake.a": ok})
    assert not (tmp_path / "data").exists()


def test_failure_does_not_stop_others(tmp_path):
    async def timeout(ctx):
        raise RequestFailure("timeout")

    async def broken(ctx):
        raise RuntimeError("segreto")

    messages = []
    store = RunStore(tmp_path / "data")
    outcome = run(
        context(),
        store,
        checks={"fake.a": timeout, "fake.b": broken, "fake.c": ok},
        progress=messages.append,
    )
    checks = outcome.results.checks
    assert [(c.check_id, c.status, c.reason) for c in checks] == [
        ("fake.a", "failed", "timeout"),
        ("fake.b", "failed", "internal_error"),
        ("fake.c", "completed", None),
    ]
    assert outcome.manifest.status == "completed"
    assert outcome.manifest.ended_at is not None
    assert outcome.results.changes == [] and outcome.results.carried == []
    assert outcome.path == store.runs / outcome.manifest.run_id
    names = {p.name for p in outcome.path.iterdir()}
    assert {"manifest.json", "plan.json", "results.json", "events.jsonl", "summary.md"} <= names
    assert b"segreto" not in run_files(outcome.path)
    assert not any("segreto" in m for m in messages)
    loaded_manifest, loaded_results = store.load(outcome.manifest.run_id)
    assert loaded_manifest == outcome.manifest and loaded_results == outcome.results
    assert (outcome.path / "summary.md").read_text() == "# completed\n"


@pytest.mark.parametrize(
    ("planned", "current", "effects", "reason"),
    [
        (context(), context(ports=(9000,)), ["low_impact"], "out_of_scope"),
        (
            context(
                registered=True,
                destructive_enabled=True,
                permissions=Permissions(create_test_data=True),
            ),
            context(registered=True, destructive_enabled=True),
            ["create_test_data"],
            "permission_denied",
        ),
    ],
)
def test_revalidates_before_each_check(tmp_path, planned, current, effects, reason):
    called = []

    async def spy(ctx):
        called.append(ctx.definition.id)
        return result(ctx)

    catalog = (definition("fake.a", effects=effects),)
    plan = build_plan(planned, catalog)
    assert [i.status for i in plan.items] == ["eligible"]
    outcome = run(current, RunStore(tmp_path), catalog, plan=plan, checks={"fake.a": spy})
    [check] = outcome.results.checks
    assert (check.status, check.reason) == ("skipped", reason)
    assert called == []


def test_cancel(tmp_path):
    store = RunStore(tmp_path)
    stopped = []
    started = asyncio.Event()

    async def slow(ctx):
        started.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            stopped.append(ctx.definition.id)
            raise

    async def main():
        task = asyncio.create_task(
            execute(
                context(),
                build_plan(context(), CATALOG),
                CATALOG,
                store,
                checks={"fake.a": ok, "fake.b": slow, "fake.c": slow},
                summarize=summarize,
            )
        )
        await started.wait()
        for _ in range(200):
            await asyncio.sleep(0.01)
            [path] = store.runs.iterdir()
            saved = RunResults.model_validate_json((path / "results.json").read_text())
            if saved.checks:
                break
        task.cancel()
        return await task

    outcome = asyncio.run(main())
    assert outcome.manifest.status == "cancelled"
    assert [(c.check_id, c.status) for c in outcome.results.checks] == [
        ("fake.a", "completed"),
        ("fake.b", "cancelled"),
        ("fake.c", "cancelled"),
    ]
    assert sorted(stopped) == ["fake.b", "fake.c"]
    assert (outcome.path / "summary.md").read_text() == "# cancelled\n"
    manifest, results = store.load(outcome.manifest.run_id)
    assert manifest.status == "cancelled" and results == outcome.results


def previous_run() -> RunResults:
    subject = URL
    found = Finding(
        fingerprint="f1",
        check_id="fake.a",
        revision="1",
        rule="r",
        subject=subject,
        location="header:x",
        severity="medium",
        confidence="confirmed",
        title="T",
        explanation="E",
        recommendation="R",
    )
    check = CheckResult(
        check_id="fake.a",
        revision="1",
        target_id="t1",
        subject=subject,
        status="completed",
        outcome="finding",
        findings=[found],
        verified=["header:x"],
    )
    return RunResults(run_id="20260101T000000Z-abcd", checks=[check])


def test_saved_before_execution(tmp_path):
    store = RunStore(tmp_path)
    seen = {}

    async def first(ctx):
        [path] = store.runs.iterdir()
        seen["manifest"] = (path / "manifest.json").read_text()
        seen["results"] = RunResults.model_validate_json((path / "results.json").read_text())
        return result(ctx, verified=["header:x"])

    catalog = (definition("fake.a"),)
    outcome = run(
        context(),
        store,
        catalog,
        checks={"fake.a": first},
        previous=previous_run(),
    )
    assert '"status": "running"' in seen["manifest"]
    assert [p.finding.fingerprint for p in seen["results"].carried] == ["f1"]
    assert seen["results"].checks == []
    assert outcome.manifest.parent_run_id == "20260101T000000Z-abcd"
    assert [(c.fingerprint, c.state) for c in outcome.results.changes] == [("f1", "not_detected")]
    assert outcome.results.carried == []


def test_excluded_pairs_are_not_compared(tmp_path):
    # fake.a escluso dal file ambiente: il problema precedente resta aperto come escluso.
    ctx = context(tests={"exclude_tests": ["fake.a"]})
    outcome = run(
        ctx,
        RunStore(tmp_path),
        checks={"fake.b": ok, "fake.c": ok},
        previous=previous_run(),
    )
    [change] = outcome.results.changes
    assert (change.state, change.reason) == ("unverifiable", "check_excluded")
    assert [p.reason for p in outcome.results.carried] == ["check_excluded"]


def test_disk_error(tmp_path, monkeypatch):
    store = RunStore(tmp_path)
    stopped = []
    closed = []
    saves = []
    real_save = RunWriter.save_results

    def failing_save(self, results):
        saves.append(len(results.checks))
        if results.checks:
            raise StoreError("Impossibile scrivere i file dell'esecuzione")
        real_save(self, results)

    class Client(ScopedClient):
        async def aclose(self):
            closed.append(True)
            await super().aclose()

    async def slow(ctx):
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            stopped.append(ctx.definition.id)
            raise

    monkeypatch.setattr(RunWriter, "save_results", failing_save)
    monkeypatch.setattr("lazypen.engine.ScopedClient", Client)
    with pytest.raises(StoreError):
        run(context(), store, checks={"fake.a": ok, "fake.b": slow, "fake.c": slow})
    assert saves == [0, 1]
    assert sorted(stopped) == ["fake.b", "fake.c"]
    assert closed == [True]
    [path] = store.runs.iterdir()
    fd = os.open(path / "lock", os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # il blocco è stato rilasciato
    finally:
        os.close(fd)


def page(request):
    headers = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Set-Cookie", "session=abc123; Path=/"),
    ]
    origin = request.header("origin")
    if origin:
        headers += [
            ("Access-Control-Allow-Origin", origin),
            ("Access-Control-Allow-Credentials", "true"),
        ]
    return Reply(200, headers, b"<html><body>ok</body></html>")


def test_real_checks(tmp_path):
    catalog = tuple(d.model_copy(update={"implemented": True}) for d in get_catalog())
    with Lab({"/": page}) as lab:
        ctx = context(url=lab.url + "/", ports=(lab.port,))
        outcome = run(ctx, RunStore(tmp_path), catalog)
        plain = [r for r in lab.requests if r.path == "/" and r.header("origin") is None]
    checks = {c.check_id: c for c in outcome.results.checks}
    assert list(checks) == ["http.cookies", "http.cors", "http.exposures", "http.headers"]
    assert all(c.status == "completed" for c in checks.values())
    for check_id in ("http.cookies", "http.cors", "http.headers"):
        assert checks[check_id].findings, check_id
        assert checks[check_id].subject == lab.url + "/"
    assert checks["http.exposures"].subject == lab.url
    assert len(plain) == 1
    assert outcome.manifest.requests_sent == len(lab.requests)
    assert outcome.manifest.resolved == {"127.0.0.1": ["127.0.0.1"]}
    assert b"abc123" not in run_files(outcome.path)


def test_cancel_during_shared_page_request(tmp_path):
    catalog = tuple(d.model_copy(update={"implemented": True}) for d in get_catalog())
    store = RunStore(tmp_path)
    with Lab({"/": Reply(200, [], b"", delay=30)}) as lab:
        ctx = context(url=lab.url + "/", ports=(lab.port,))

        async def main():
            task = asyncio.create_task(
                execute(
                    ctx,
                    build_plan(ctx, catalog),
                    catalog,
                    store,
                    summarize=summarize,
                )
            )
            for _ in range(500):
                await asyncio.sleep(0.01)
                if lab.active >= 2:  # pagina condivisa e CORS in attesa
                    break
            loop = asyncio.get_running_loop()
            begun = loop.time()
            task.cancel()
            outcome = await task
            assert asyncio.all_tasks() == {asyncio.current_task()}  # nessun caricamento orfano
            return outcome, loop.time() - begun

        outcome, elapsed = asyncio.run(main())
    checks = {c.check_id: c for c in outcome.results.checks}
    assert outcome.manifest.status == "cancelled"
    for check_id in ("http.cookies", "http.cors", "http.headers"):
        assert (checks[check_id].status, checks[check_id].reason) == ("cancelled", "cancelled")
    assert elapsed < 2


def test_check_cancelled_on_its_own_settles_only_that_job(tmp_path):
    async def self_cancelled(ctx):
        raise asyncio.CancelledError

    outcome = run(
        context(),
        RunStore(tmp_path),
        checks={"fake.a": ok, "fake.b": self_cancelled, "fake.c": ok},
    )
    assert outcome.manifest.status == "completed"
    assert [(c.check_id, c.status, c.outcome, c.reason) for c in outcome.results.checks] == [
        ("fake.a", "completed", "no_finding", None),
        ("fake.b", "cancelled", "inconclusive", "cancelled"),
        ("fake.c", "completed", "no_finding", None),
    ]


@pytest.mark.parametrize(
    "patch",
    [{"status": "skipped"}, {"status": "cancelled"}, {"revision": "99"}],
)
def test_invalid_check_result_is_internal_error(tmp_path, patch):
    async def wrong(ctx):
        return result(ctx).model_copy(update=patch)

    catalog = (definition("fake.a"),)
    outcome = run(context(), RunStore(tmp_path), catalog, checks={"fake.a": wrong})
    [check] = outcome.results.checks
    assert (check.status, check.reason, check.revision) == ("failed", "internal_error", "1")


def test_summarize_failure_still_finishes_manifest(tmp_path):
    store = RunStore(tmp_path)

    def broken(manifest, results):
        raise RuntimeError("sentinel-secret-detail")

    outcome = run(
        context(), store, checks={"fake.a": ok, "fake.b": ok, "fake.c": ok}, summarize=broken
    )
    manifest, _ = store.load(outcome.manifest.run_id)
    assert manifest.status == "completed" and manifest.ended_at is not None
    summary = (outcome.path / "summary.md").read_text()
    assert "Riepilogo non disponibile" in summary
    assert b"sentinel" not in run_files(outcome.path)
    assert b"summary_failed" in (outcome.path / "events.jsonl").read_bytes()
    assert store.recover() == []


@pytest.mark.parametrize("status", ["eligible", "excluded"])
def test_plan_with_unknown_target_rejected(tmp_path, status):
    ctx = context()
    plan = build_plan(ctx, CATALOG)
    items = [plan.items[0].model_copy(update={"target_id": "ghost", "status": status})]
    items += plan.items[1:]
    with pytest.raises(ValueError):
        run(
            ctx,
            RunStore(tmp_path / "data"),
            plan=plan.model_copy(update={"items": items}),
            checks={"fake.a": ok, "fake.b": ok, "fake.c": ok},
        )
    assert not (tmp_path / "data").exists()


def two_targets_same_origin() -> PlanningContext:
    environment = Environment(
        id="lab",
        name="Lab",
        targets=[
            Target(id="t1", kind="url", value=URL),
            Target(id="t2", kind="url", value=URL + "api"),
        ],
        scope=Scope(allowed_hosts=["127.0.0.1"], allowed_ports=[8000]),
        limits=FAST,
    )
    return PlanningContext(environment=environment, registered=False)


def test_duplicate_origin_pair_is_compared_not_excluded(tmp_path):
    # Il secondo bersaglio è duplicate_origin: la coppia è eseguita dal primo, quindi il
    # problema precedente si confronta normalmente invece di risultare "escluso".
    catalog = (definition("fake.a", per="origin"),)
    ctx = two_targets_same_origin()
    plan = build_plan(ctx, catalog)
    assert [i.reason for i in plan.items] == ["allowed", "duplicate_origin"]
    previous = previous_run()
    origin = URL.rstrip("/")
    old = previous.checks[0]
    finding = old.findings[0].model_copy(update={"subject": origin})
    previous = previous.model_copy(
        update={"checks": [old.model_copy(update={"subject": origin, "findings": [finding]})]}
    )

    async def verified(ctx):
        return result(ctx, verified=["header:x"])

    outcome = run(ctx, RunStore(tmp_path), catalog, checks={"fake.a": verified}, previous=previous)
    assert [(c.state, c.reason) for c in outcome.results.changes] == [("not_detected", None)]


def test_not_selected_for_retest_pair_is_not_excluded(tmp_path):
    # Un controllo non scelto per il retest non rende "escluso" un problema: resta
    # non verificabile perché non eseguito.
    ctx = context()
    plan = build_plan(ctx, CATALOG)
    items = [
        i.model_copy(update={"status": "excluded", "reason": "not_selected_for_retest"})
        if i.test_id == "fake.a"
        else i
        for i in plan.items
    ]
    outcome = run(
        ctx,
        RunStore(tmp_path),
        plan=plan.model_copy(update={"items": items}),
        checks={"fake.b": ok, "fake.c": ok},
        previous=previous_run(),
    )
    [change] = outcome.results.changes
    assert (change.state, change.reason) == ("unverifiable", "not_executed")
