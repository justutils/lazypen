import json
import os
import re
import stat
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

import lazypen.store as store_module
from lazypen.models import Plan
from lazypen.results import RunManifest, RunResults
from lazypen.store import RunStore, StoreError, default_root


def manifest(run_id: str, status: str = "running", **extra) -> RunManifest:
    return RunManifest(
        run_id=run_id,
        status=status,
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        lazypen_version="0.1.0",
        python_version="3.12",
        environment={"id": "lab"},
        environment_path=None,
        registered=False,
        **extra,
    )


def status(store: RunStore, run_id: str) -> str:
    text = (store.path_of(run_id) / "manifest.json").read_text()
    return RunManifest.model_validate_json(text).status


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_private_files(tmp_path):
    old = os.umask(0)
    try:
        store = RunStore(tmp_path / "data")
        writer = store.create()
        writer.save_manifest(manifest(writer.run_id))
        writer.save_plan(Plan(environment_id="lab", registered=False, items=[]))
        writer.save_results(RunResults(run_id=writer.run_id))
        writer.save_summary("# ok")
        writer.event("started", n=1)
        writer.close()
    finally:
        os.umask(old)
    assert mode(store.runs) == 0o700
    assert mode(writer.path) == 0o700
    files = list(writer.path.iterdir())
    assert {f.name for f in files} >= {
        "manifest.json",
        "plan.json",
        "results.json",
        "summary.md",
        "events.jsonl",
        "lock",
    }
    for f in files:
        assert mode(f) == 0o600, f.name


def test_run_id(tmp_path):
    store = RunStore(tmp_path)
    a, b = store.create(), store.create()
    assert re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{4}", a.run_id)
    assert a.run_id != b.run_id and a.path != b.path
    a.close()
    b.close()


def test_round_trip(tmp_path):
    store = RunStore(tmp_path)
    writer = store.create()
    m = manifest(writer.run_id, resolved={"a.test": ["127.0.0.1"]}, requests_sent=3)
    r = RunResults(run_id=writer.run_id)
    writer.save_manifest(m)
    writer.save_results(r)
    writer.close()
    assert store.load(writer.run_id) == (m, r)


@pytest.mark.parametrize("run_id", ["../../x", "", "20260101T000000Z-abcd", "a/b"])
def test_invalid_or_missing_id(tmp_path, run_id):
    store = RunStore(tmp_path)
    with pytest.raises(StoreError):
        store.load(run_id)
    with pytest.raises(StoreError):
        store.path_of(run_id)


def test_corrupt_json(tmp_path):
    store = RunStore(tmp_path)
    writer = store.create()
    writer.save_manifest(manifest(writer.run_id))
    writer.close()
    results = writer.path / "results.json"
    for content in ('{"schema_version": "1.0", "run_i', '{"run_id": "x", "segreto": "SEGRETO"}'):
        results.write_text(content)
        with pytest.raises(StoreError) as exc:
            store.load(writer.run_id)
        assert "SEGRETO" not in str(exc.value) and "run_i" not in str(exc.value)


def test_atomic_write(tmp_path, monkeypatch):
    store = RunStore(tmp_path)
    writer = store.create()
    writer.save_summary("vecchio")

    def boom(*_):
        raise OSError("boom")

    monkeypatch.setattr("lazypen.store.os.replace", boom)
    with pytest.raises(StoreError):
        writer.save_summary("nuovo")
    monkeypatch.undo()
    assert (writer.path / "summary.md").read_text() == "vecchio"
    assert sorted(p.name for p in writer.path.iterdir()) == ["lock", "summary.md"]
    writer.close()


def _make_running(store: RunStore) -> str:
    writer = store.create()
    writer.save_manifest(manifest(writer.run_id))
    run_id = writer.run_id
    writer.close()  # chiusura senza stato finale: simula un processo morto
    return run_id


def test_recover(tmp_path):
    store = RunStore(tmp_path)
    run_id = _make_running(store)
    (store.runs / "20260101T000000Z-0000").mkdir()  # senza manifest: ignorata
    assert store.recover(lambda m, r: f"stato {m.status}") == [run_id]
    path = store.path_of(run_id)
    m = RunManifest.model_validate_json((path / "manifest.json").read_text())
    assert m.status == "interrupted" and m.ended_at is not None
    assert not (path / "results.json").exists()
    with pytest.raises(StoreError, match="mancanti"):
        store.load(run_id)
    assert (store.path_of(run_id) / "summary.md").read_text() == "stato interrupted"
    assert store.recover() == []


def test_recover_skips_locked_run(tmp_path):
    store = RunStore(tmp_path)
    run_id = _make_running(store)
    code = (
        "import fcntl,sys;f=open(sys.argv[1],'a');fcntl.flock(f,fcntl.LOCK_EX);"
        "print('ready',flush=True);sys.stdin.readline()"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code, str(store.path_of(run_id) / "lock")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout.readline().strip() == "ready"
        assert store.recover() == []
        assert store.load(run_id)[0].status == "running"
    finally:
        proc.communicate("\n", timeout=10)
    assert store.recover() == [run_id]


def test_finished_run_is_immutable(tmp_path):
    writer = RunStore(tmp_path).create()
    writer.close()
    writer.close()
    for call in (
        lambda: writer.save_manifest(manifest(writer.run_id)),
        lambda: writer.save_plan(Plan(environment_id="lab", registered=False, items=[])),
        lambda: writer.save_results(RunResults(run_id=writer.run_id)),
        lambda: writer.save_summary("x"),
        lambda: writer.event("x"),
    ):
        with pytest.raises(StoreError):
            call()


def test_events_are_json_lines(tmp_path):
    writer = RunStore(tmp_path).create()
    writer.event("check_done", check="headers", count=2)
    writer.event("end")
    writer.close()
    lines = [json.loads(x) for x in (writer.path / "events.jsonl").read_text().splitlines()]
    assert lines[0]["kind"] == "check_done" and lines[0]["count"] == 2
    assert lines[0]["ts"].endswith("+00:00")


def test_naive_datetime_rejected():
    with pytest.raises(ValidationError):
        RunManifest(
            run_id="x",
            status="running",
            started_at=datetime(2026, 1, 1),
            lazypen_version="0",
            python_version="3",
            environment={},
            environment_path=None,
            registered=False,
        )


def test_xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert default_root() == tmp_path / "lazypen"
    monkeypatch.setenv("XDG_DATA_HOME", "relativo/dir")
    assert default_root() == Path.home() / ".local" / "share" / "lazypen"
    monkeypatch.delenv("XDG_DATA_HOME")
    assert default_root() == Path.home() / ".local" / "share" / "lazypen"


def _finished(store: RunStore, status: str = "completed", results: bool = False) -> str:
    writer = store.create()
    writer.save_manifest(manifest(writer.run_id, status))
    if results:
        writer.save_results(RunResults(run_id=writer.run_id))
    writer.close()
    return writer.run_id


@pytest.mark.parametrize("status", ["completed", "failed", "cancelled", "interrupted"])
def test_missing_results_is_error_when_finished(tmp_path, status):
    store = RunStore(tmp_path)
    with pytest.raises(StoreError, match="mancanti"):
        store.load(_finished(store, status))


@pytest.mark.parametrize("status", ["queued", "running"])
def test_missing_results_allowed_when_active(tmp_path, status):
    store = RunStore(tmp_path)
    run_id = _finished(store, status)
    assert store.load(run_id)[1] == RunResults(run_id=run_id)


def test_recover_summarize_failure_leaves_run_running(tmp_path):
    store = RunStore(tmp_path)
    run_id = _make_running(store)

    def boom(*_):
        raise RuntimeError("x")

    assert store.recover(boom) == []
    assert store.load(run_id)[0].status == "running"
    assert store.recover() == [run_id]


def test_recover_summarize_failure_does_not_stop_other_runs(tmp_path):
    store = RunStore(tmp_path)
    first = _make_running(store)
    second = _make_running(store)

    def fail_first(m, r):
        if m.run_id == first:
            raise RuntimeError("sentinel-secret-detail")
        return "ok"

    assert store.recover(fail_first) == [second]
    assert status(store, first) == "running"
    assert status(store, second) == "interrupted"
    assert store.recover(fail_first) == []
    assert store.recover() == [first]


def test_recover_reads_only_active_runs(tmp_path, monkeypatch):
    store = RunStore(tmp_path)
    writer = store.create()
    writer.save_manifest(manifest(writer.run_id, status="completed"))
    finished = writer.run_id
    writer.close()
    (store.path_of(finished) / "results.json").write_text("{corrotto")
    running = _make_running(store)
    read = []
    real_read = store_module._read

    def spy(path, model):
        read.append(path)
        return real_read(path, model)

    monkeypatch.setattr("lazypen.store._read", spy)
    assert store.recover() == [running]
    assert store.path_of(finished) / "results.json" not in read


def test_atomic_write_syncs_directory(tmp_path, monkeypatch):
    store = RunStore(tmp_path)
    writer = store.create()
    synced = []
    real_fsync = os.fsync

    def spy(fd):
        synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        return real_fsync(fd)

    monkeypatch.setattr("lazypen.store.os.fsync", spy)
    writer.save_summary("testo")
    assert synced == [False, True]
    writer.close()


def test_atomic_write_ignores_directory_sync_refusal(tmp_path, monkeypatch):
    store = RunStore(tmp_path)
    writer = store.create()
    real_fsync = os.fsync

    def refuse_dirs(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("non supportato")
        return real_fsync(fd)

    monkeypatch.setattr("lazypen.store.os.fsync", refuse_dirs)
    writer.save_summary("testo")
    assert (writer.path / "summary.md").read_text() == "testo"
    writer.close()


def test_run_id_ascii_digits_only(tmp_path):
    with pytest.raises(StoreError):
        RunStore(tmp_path).path_of("٢٠٢٦٠١٠١T000000Z-abcd")


def test_mismatched_run_id(tmp_path):
    store = RunStore(tmp_path)
    run_id = _finished(store, "completed", results=True)
    path = store.path_of(run_id)
    for name in ("manifest.json", "results.json"):
        original = (path / name).read_text()
        (path / name).write_text(original.replace(run_id, "20260101T000000Z-ffff"))
        with pytest.raises(StoreError, match="incoerente"):
            store.load(run_id)
        (path / name).write_text(original)
    assert store.load(run_id)


def test_event_reserved_fields(tmp_path):
    writer = RunStore(tmp_path).create()
    with pytest.raises(ValueError):
        writer.event("a", **{"kind": "b"})
    with pytest.raises(ValueError):
        writer.event("a", ts=1)
    writer.close()


def test_open_writer_blocks_recover(tmp_path):
    store = RunStore(tmp_path)
    writer = store.create()
    writer.save_manifest(manifest(writer.run_id))
    assert store.recover() == []
    writer.close()
    assert store.recover() == [writer.run_id]


def test_corrupt_manifest(tmp_path):
    store = RunStore(tmp_path)
    run_id = _finished(store, "running")
    (store.path_of(run_id) / "manifest.json").write_text("{not json SEGRETO")
    with pytest.raises(StoreError) as exc:
        store.load(run_id)
    assert "SEGRETO" not in str(exc.value)
