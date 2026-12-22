"""Archivio su disco delle esecuzioni: cartelle private, blocco, scrittura atomica."""

import fcntl
import json
import os
import re
import secrets
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from lazypen.models import Model, Plan
from lazypen.results import RunManifest, RunResults

RUN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{4}$")
_ACTIVE = ("queued", "running")
_WRITE_FAILED = "Impossibile scrivere i file dell'esecuzione"


class StoreError(Exception):
    """Messaggio in italiano, già sicuro da mostrare."""


def default_root() -> Path:
    base = os.environ.get("XDG_DATA_HOME", "")
    if base and os.path.isabs(base):
        return Path(base) / "lazypen"
    return Path.home() / ".local" / "share" / "lazypen"


def _atomic_write(path: Path, data: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError:
        _remove(tmp)
        raise StoreError(_WRITE_FAILED) from None
    except BaseException:
        _remove(tmp)
        raise
    _fsync_dir(path.parent)


def _fsync_dir(path: Path) -> None:
    """Rende durevole la rinomina; alcune piattaforme non lo consentono: si ignora."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _remove(tmp: str) -> None:
    try:
        os.unlink(tmp)
    except OSError:
        pass


def _dump(model: Model) -> str:
    return model.model_dump_json(indent=2)


def _read(path: Path, model: type[Model]):
    try:
        return model.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, ValidationError):
        raise StoreError(f"File dell'esecuzione non leggibile o non valido: {path.name}") from None


def _lock(path: Path) -> int:
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


class RunWriter:
    def __init__(self, run_id: str, path: Path, lock_fd: int):
        self.run_id = run_id
        self.path = path
        self._lock_fd: int | None = lock_fd

    def _check_open(self) -> None:
        if self._lock_fd is None:
            raise StoreError("Esecuzione già conclusa: non può essere modificata")

    def _save(self, name: str, data: str) -> None:
        self._check_open()
        _atomic_write(self.path / name, data)

    def save_manifest(self, manifest: RunManifest) -> None:
        self._save("manifest.json", _dump(manifest))

    def save_plan(self, plan: Plan) -> None:
        self._save("plan.json", _dump(plan))

    def save_results(self, results: RunResults) -> None:
        self._save("results.json", _dump(results))

    def save_summary(self, markdown: str) -> None:
        self._save("summary.md", markdown)

    def event(self, kind: str, /, **fields: str | int) -> None:
        self._check_open()
        if "kind" in fields or "ts" in fields:
            raise ValueError("Campi riservati: kind, ts")
        record = {"ts": datetime.now(UTC).isoformat(), "kind": kind, **fields}
        line = json.dumps(record, ensure_ascii=False) + "\n"
        try:
            fd = os.open(self.path / "events.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, line.encode())
            finally:
                os.close(fd)
        except OSError:
            raise StoreError(_WRITE_FAILED) from None

    def close(self) -> None:
        if self._lock_fd is not None:
            os.close(self._lock_fd)  # rilascia anche il flock
            self._lock_fd = None


class RunStore:
    def __init__(self, root: Path | None = None):
        self.root = root if root is not None else default_root()
        self.runs = self.root / "runs"

    def _private_dir(self, path: Path, *, exclusive: bool = False) -> None:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            if exclusive:
                raise
        os.chmod(path, 0o700)

    def create(self) -> RunWriter:
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            self._private_dir(self.root)
            self._private_dir(self.runs)
            for _ in range(50):
                stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
                run_id = f"{stamp}-{secrets.token_hex(2)}"
                path = self.runs / run_id
                try:
                    self._private_dir(path, exclusive=True)
                except FileExistsError:
                    continue
                try:
                    fd = _lock(path / "lock")
                except OSError:
                    raise StoreError("Impossibile creare l'esecuzione") from None
                return RunWriter(run_id, path, fd)
        except OSError:
            raise StoreError("Impossibile creare la cartella delle esecuzioni") from None
        raise StoreError("Impossibile creare un identificativo di esecuzione unico")

    def path_of(self, run_id: str) -> Path:
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise StoreError("Identificativo di esecuzione non valido")
        path = self.runs / run_id
        if not path.is_dir():
            raise StoreError("Esecuzione non trovata")
        return path

    def load(self, run_id: str) -> tuple[RunManifest, RunResults]:
        path = self.path_of(run_id)
        manifest = _read(path / "manifest.json", RunManifest)
        results_path = path / "results.json"
        if results_path.exists():
            results = _read(results_path, RunResults)
        elif manifest.status in _ACTIVE:
            results = RunResults(run_id=manifest.run_id)
        else:
            raise StoreError("Risultati dell'esecuzione mancanti o danneggiati")
        if manifest.run_id != run_id or results.run_id != run_id:
            raise StoreError("Esecuzione incoerente: identificativo diverso da quello richiesto")
        return manifest, results

    def recover(
        self, summarize: Callable[[RunManifest, RunResults], str] | None = None
    ) -> list[str]:
        recovered: list[str] = []
        if not self.runs.is_dir():
            return recovered
        for path in sorted(self.runs.iterdir()):
            if not RUN_ID.fullmatch(path.name) or not (path / "manifest.json").is_file():
                continue
            # Prima il solo manifest: le esecuzioni concluse non si leggono oltre.
            try:
                if _read(path / "manifest.json", RunManifest).status not in _ACTIVE:
                    continue
            except StoreError:
                continue
            try:
                fd = _lock(path / "lock")
            except OSError:
                continue  # in uso da un altro processo
            try:
                manifest, results = self.load(path.name)
                if manifest.status not in _ACTIVE:
                    continue
                manifest = manifest.model_copy(
                    update={"status": "interrupted", "ended_at": datetime.now(UTC)}
                )
                summary = summarize(manifest, results) if summarize is not None else None
                if summary is not None:
                    _atomic_write(path / "summary.md", summary)
                _atomic_write(path / "manifest.json", _dump(manifest))
                recovered.append(path.name)
            except Exception:
                # Anche un errore del riepilogo: l'esecuzione resta attiva e si riprova la
                # prossima volta, senza fermare il recupero delle altre.
                continue
            finally:
                os.close(fd)
        return recovered
