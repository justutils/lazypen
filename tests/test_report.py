import inspect
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from lazypen.report import REASON_TEXT, exit_code, render_summary, render_terminal
from lazypen.results import (
    CheckResult,
    Finding,
    Gap,
    OpenProblem,
    ProblemChange,
    RunManifest,
    RunResults,
    fingerprint,
)

RUN = "20261218T101502Z-7f3a"


def manifest(status="completed", **patch):
    data = {
        "run_id": RUN,
        "status": status,
        "started_at": datetime(2026, 12, 18, tzinfo=UTC),
        "ended_at": datetime(2026, 12, 18, 0, 1, tzinfo=UTC),
        "lazypen_version": "0",
        "python_version": "3.12",
        "environment": {"id": "naxos"},
        "environment_path": None,
        "registered": True,
    }
    return RunManifest(**(data | patch))


def finding(title="Problema", severity="medium", location="header:csp", **patch):
    data = {
        "fingerprint": fingerprint("http.headers", title, "http://app.test/", location),
        "check_id": "http.headers",
        "revision": "1",
        "rule": "rule",
        "subject": "http://app.test/",
        "location": location,
        "severity": severity,
        "confidence": "confirmed",
        "title": title,
        "explanation": "Spiegazione",
        "recommendation": "Correggere",
    }
    return Finding(**(data | patch))


def check(check_id="http.headers", status="completed", outcome="no_finding", **patch):
    data = {
        "check_id": check_id,
        "revision": "1",
        "target_id": "web",
        "subject": "http://app.test/",
        "status": status,
        "outcome": outcome,
    }
    return CheckResult(**(data | patch))


def results(*checks, **patch):
    return RunResults(run_id=RUN, checks=list(checks), **patch)


def test_summary_sections():
    low = finding("Basso", "low", "header:b")
    critical = finding("Critico", "critical", "header:a")
    info = finding("Informativo", "info", "header:c")
    carried = OpenProblem(
        finding=finding("Aperto", "high", "header:d"), found_in="X", reason="timeout"
    )
    run = results(
        check(outcome="finding", findings=[low, critical, info], notes=["una nota"]),
        check("http.cors", status="failed", outcome="inconclusive", reason="timeout"),
        check("http.cookies", status="skipped", outcome="inconclusive", reason="not_implemented"),
        carried=[carried],
        changes=[
            ProblemChange(
                state="still_present",
                fingerprint="f",
                title="Ancora",
                severity="low",
                subject="s",
                location="header:z",
            )
        ],
    )
    text = render_summary(
        manifest(parent_run_id="20261217T101502Z-aaaa", unverified_origins=["https://app.test"]),
        run,
    )
    order = [
        "## Problemi",
        "### CRITICO",
        "### BASSO",
        "## Informazioni",
        "## Confronto con",
        "## Problemi ancora aperti",
        "## Controlli falliti o inconclusivi",
        "## Controlli non eseguiti",
        "## Note",
        "## Certificati non verificati",
    ]
    assert "tempo scaduto" in text
    positions = [text.index(item) for item in order]
    assert positions == sorted(positions)


def test_summary_omits_comparison_without_parent():
    text = render_summary(manifest(), results(check()))
    assert "Confronto" not in text
    assert "Nessun problema rilevato" in text


def test_hostile_text():
    hostile = "a|<script>[x](http://evil) user@evil.test\x1b[2J\n# titolo `x` *e* _f_ www.evil.test"
    bad = finding(hostile, "high", f"cookie:{hostile}", evidence={hostile: hostile})
    run = results(
        check(outcome="finding", findings=[bad], notes=[hostile]),
        check("http.cors", status="failed", outcome="inconclusive", reason=hostile),
    )
    md = render_summary(manifest(), run)
    assert "\x1b" not in md
    for raw in ("<script>", "](http", "[x]", "`x`", "|<", "www.evil"):
        assert raw not in md
    assert "a\\|\\<script\\>\\[x\\]\\(http:\\/\\/evil\\)" in md
    assert "user@evil" not in md
    assert "user\\@evil" in md
    assert "\n# titolo" not in md
    terminal = render_terminal(manifest(), run, Path("/tmp/run\x1b[2J"))
    assert "\x1b" not in terminal
    assert all(ord(c) >= 32 or c == "\n" for c in terminal)


def test_terminal_format():
    run = results(
        check(outcome="finding", findings=[finding("CSP assente")], final_url=None),
        check("http.cors"),
        check(
            "http.exposures", outcome="inconclusive", gaps=[Gap(location="/x", reason="timeout")]
        ),
    )
    text = render_terminal(manifest(), run, Path("/data/runs/x"))
    lines = text.splitlines()
    assert lines[0].startswith(f"Esecuzione {RUN}")
    assert any(line.startswith("http.headers") and "1 problema" in line for line in lines)
    assert any(
        line.startswith("http.cors") and "nessun problema rilevato" in line for line in lines
    )
    assert any(line.startswith("http.exposures") and "inconclusivo" in line for line in lines)
    assert any(line.startswith("MEDIO") and "CSP assente" in line for line in lines)
    assert lines[-1] == "Report: /data/runs/x/summary.md"


@pytest.mark.parametrize(
    "status,checks,expected",
    [
        ("completed", [check(outcome="finding", findings=[finding()])], 0),
        ("completed", [check()], 0),
        ("completed", [check(gaps=[Gap(location="*", reason="timeout")])], 3),
        ("completed", [check(outcome="inconclusive")], 3),
        ("completed", [check(status="failed", outcome="inconclusive", reason="timeout")], 3),
        ("completed", [check(status="skipped", outcome="inconclusive", reason="x")], 3),
        ("cancelled", [check()], 130),
        ("cancelled", [check(status="failed", outcome="inconclusive")], 130),
        ("completed", [check(status="cancelled", outcome="inconclusive")], 3),
        ("interrupted", [check()], 3),
    ],
)
def test_exit_code(status, checks, expected):
    assert exit_code(manifest(status), results(*checks)) == expected


def test_unknown_severity_label_is_separated_from_title():
    run = results(check(outcome="finding", findings=[finding("Titolo", "unknown")]))
    line = next(
        x for x in render_terminal(manifest(), run, Path("/r")).splitlines() if "Titolo" in x
    )
    assert line.startswith("SCONOSCIUTO Titolo")


def test_gap_summary_counts_locations():
    one = check(outcome="inconclusive", gaps=[Gap(location="/a", reason="timeout")])
    two = check(
        "http.cors",
        outcome="inconclusive",
        gaps=[Gap(location="/a", reason="timeout"), Gap(location="/b", reason="timeout")],
    )
    terminal = render_terminal(manifest(), results(one, two), Path("/r"))
    assert "tempo scaduto su 1 percorso" in terminal
    assert "tempo scaduto su 2 percorsi" in terminal
    assert "tempo scaduto su 2 percorsi" in render_summary(manifest(), results(one, two))


def test_terminal_change_shows_reason():
    change = ProblemChange(
        state="unverifiable",
        fingerprint="f",
        title="CSP assente",
        severity="medium",
        subject="s",
        location="header:csp",
        reason="timeout",
    )
    run = results(check(), changes=[change])
    terminal = render_terminal(manifest(parent_run_id="20261217T101502Z-aaaa"), run, Path("/r"))
    assert "non verificabile: CSP assente — tempo scaduto" in terminal


def test_gap_on_whole_check():
    whole = check(outcome="inconclusive", gaps=[Gap(location="*", reason="timeout")])
    terminal = render_terminal(manifest(), results(whole), Path("/r"))
    assert "tempo scaduto sull'intero controllo" in terminal
    assert "percorso" not in terminal
    summary = render_summary(manifest(), results(whole))
    assert "tempo scaduto sull'intero controllo" in summary


SRC = Path(__file__).resolve().parent.parent / "src" / "lazypen"


def _found(patterns: list[str], *texts: str) -> set[str]:
    return {m for text in texts for p in patterns for m in re.findall(p, text)}


def _returns(function) -> set[str]:
    return set(re.findall(r'return "([a-z_]+)"', inspect.getsource(function)))


def test_every_check_reason_has_italian_text():
    from lazypen import compare, engine
    from lazypen.checks import common

    texts = [
        (SRC / name).read_text()
        for name in (
            "net.py",
            "engine.py",
            "compare.py",
            "policy.py",
            "checks/common.py",
            "checks/exposures.py",
            "checks/page.py",
        )
    ]
    reasons = _found(
        [
            r'RequestFailure\("([a-z_]+)"\)',
            r'allowed=False, reason="([a-z_]+)"',
            r'OpenProblem\([^)]*reason="([a-z_]+)"',
            r'Gap\([^)]*reason="([a-z_]+)"',
            r'reason: str \| None = "([a-z_]+)"',
            r'_closed\([^,()]+, "[a-z]+", "([a-z_]+)"\)',
            r'_failures\[host\] = "([a-z_]+)"',
            r'_failures\[host\] = "[a-z_]+" if candidates else "([a-z_]+)"',
            r'setdefault\(host, "([a-z_]+)"\)',
            r'result\("failed", "([a-z_]+)"',
        ],
        *texts,
    )
    reasons |= _returns(compare._unverifiable_reason) | _returns(compare._gap_reason)
    reasons |= _returns(engine._Run._revalidate) | _returns(common.gap_reason)
    reasons |= {f"check_{status}" for status in ("failed", "skipped", "cancelled")}
    # Il controllo deve trovare davvero i motivi, non un insieme vuoto.
    assert {"timeout", "dns_error", "response_changed", "internal_error"} <= reasons
    missing = sorted(reasons - set(REASON_TEXT))
    assert missing == []
    assert REASON_TEXT["response_changed"] == "risposta diversa dalla precedente"


def test_every_plan_reason_has_italian_text():
    from lazypen.render import REASONS

    reasons = _found(
        [
            r'(?<!status, )reason = "([a-z_]+)"',
            r'status, reason = "[a-z]+", "([a-z_]+)"',
            r'reason = "[a-z_]+" if by_origin else "([a-z_]+)"',
            r'"reason": "([a-z_]+)"',
            r'reason="([a-z_]+)"',
        ],
        (SRC / "planner.py").read_text(),
        (SRC / "policy.py").read_text(),
    )
    assert {"duplicate_target", "not_selected_for_retest", "https_required"} <= reasons
    assert sorted(reasons - set(REASONS)) == []
