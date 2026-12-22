from datetime import UTC, datetime
from pathlib import Path

import pytest

from lazypen.report import exit_code, render_summary, render_terminal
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
    positions = [text.index(item) for item in order]
    assert positions == sorted(positions)


def test_summary_omits_comparison_without_parent():
    text = render_summary(manifest(), results(check()))
    assert "Confronto" not in text
    assert "Nessun problema rilevato" in text


def test_hostile_text():
    hostile = "a|<script>[x](http://evil)\x1b[2J\n# titolo `x` *e* _f_ www.evil.test"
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
        ("interrupted", [check()], 3),
    ],
)
def test_exit_code(status, checks, expected):
    assert exit_code(manifest(status), results(*checks)) == expected
