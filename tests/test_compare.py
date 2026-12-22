from lazypen.compare import compare, open_problems
from lazypen.results import CheckResult, Finding, Gap, OpenProblem, RunResults


def finding(
    location="header:x-frame-options",
    check_id="http.headers",
    subject="https://a.test",
    revision="1",
    severity="low",
    final_url="https://a.test/",
    status_code=200,
) -> Finding:
    return Finding(
        fingerprint=f"{check_id}|{subject}|{location}",
        check_id=check_id,
        revision=revision,
        rule="r",
        subject=subject,
        location=location,
        severity=severity,
        confidence="confirmed",
        title="t",
        explanation="e",
        recommendation="r",
        final_url=final_url,
        status_code=status_code,
    )


def check(
    check_id="http.headers",
    subject="https://a.test",
    revision="1",
    status="completed",
    reason=None,
    findings=(),
    verified=(),
    gaps=(),
    final_url="https://a.test/",
    status_code=200,
) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        revision=revision,
        target_id="t1",
        subject=subject,
        status=status,
        outcome="finding" if findings else "no_finding",
        reason=reason,
        findings=list(findings),
        verified=list(verified),
        gaps=list(gaps),
        final_url=final_url,
        status_code=status_code,
    )


def run(run_id, checks, carried=()) -> RunResults:
    return RunResults(run_id=run_id, checks=checks, carried=list(carried))


problem = finding()


def prev_run():
    return run("A", [check(findings=[problem], verified=[problem.location])])


def states(changes):
    return [(c.state, c.reason) for c in changes]


def test_open_problems_merges_run_and_carried():
    old = OpenProblem(finding=finding(location="x"), found_in="A", reason="timeout")
    result = open_problems(run("B", [check(findings=[problem])], carried=[old]))
    assert [(p.found_in, p.reason) for p in result] == [("B", "detected"), ("A", "timeout")]


def test_1_still_present():
    changes, carried = compare(prev_run(), [check(findings=[problem])], set())
    assert states(changes) == [("still_present", None)]
    assert carried == []


def test_2_excluded():
    changes, carried = compare(
        prev_run(), [check(verified=[problem.location])], {(problem.check_id, problem.subject)}
    )
    assert states(changes) == [("unverifiable", "check_excluded")]
    assert [p.found_in for p in carried] == ["A"]


def test_3_not_executed_and_not_comparable():
    changes, carried = compare(prev_run(), [], set())
    assert states(changes) == [("unverifiable", "not_executed")]
    assert len(carried) == 1
    other = check(subject="https://b.test", verified=[problem.location])
    changes, _ = compare(prev_run(), [other], set())
    assert states(changes) == [("unverifiable", "not_comparable")]


def test_3_info_not_executed_is_carried():
    info = finding(severity="info")
    prev = run("A", [check(findings=[info])])
    changes, carried = compare(prev, [], set())
    assert states(changes) == [("unverifiable", "not_executed")]
    assert [(p.finding.fingerprint, p.reason) for p in carried] == [
        (info.fingerprint, "not_executed")
    ]


def test_4_revision_differs():
    changes, _ = compare(prev_run(), [check(revision="2", verified=[problem.location])], set())
    assert states(changes) == [("unverifiable", "not_comparable")]


def test_5_check_not_completed():
    changes, _ = compare(prev_run(), [check(status="failed", reason="timeout")], set())
    assert states(changes) == [("unverifiable", "timeout")]


def test_6_position_not_verified_and_gap():
    changes, _ = compare(prev_run(), [check()], set())
    assert states(changes) == [("unverifiable", "position_not_verified")]
    gap = Gap(location=problem.location, reason="redirected_out_of_scope")
    changes, _ = compare(prev_run(), [check(gaps=[gap])], set())
    assert states(changes) == [("unverifiable", "redirected_out_of_scope")]
    changes, _ = compare(prev_run(), [check(gaps=[Gap(location="*", reason="blocked")])], set())
    assert states(changes) == [("unverifiable", "blocked")]


def test_7_response_changed():
    for kw in ({"status_code": 404}, {"final_url": "https://a.test/login"}):
        changes, _ = compare(prev_run(), [check(verified=[problem.location], **kw)], set())
        assert states(changes) == [("unverifiable", "response_changed")]


def test_8_not_detected_and_prefix_verified():
    changes, carried = compare(prev_run(), [check(verified=[problem.location])], set())
    assert states(changes) == [("not_detected", None)]
    assert carried == []
    changes, _ = compare(prev_run(), [check(verified=["header:*"])], set())
    assert states(changes) == [("not_detected", None)]


def test_new_when_previously_verified():
    fresh = finding(location="header:x-debug-a")
    prev = run("A", [check(verified=["header:x-debug-*"])])
    changes, _ = compare(prev, [check(findings=[fresh])], set())
    assert states(changes) == [("new", None)]


def test_not_previously_verified_variants():
    fresh = finding(location="header:x-debug-a")
    for old in (
        check(),
        check(status="failed", verified=["header:*"]),
        check(revision="0", verified=["header:*"]),
        check(verified=["header:*"], status_code=500),
    ):
        changes, _ = compare(run("A", [old]), [check(findings=[fresh])], set())
        assert states(changes) == [("not_previously_verified", None)]
    changes, _ = compare(run("A", []), [check(findings=[fresh])], set())
    assert states(changes) == [("not_previously_verified", None)]


def test_unverifiable_survives_two_retests():
    changes, carried = compare(prev_run(), [check(status="failed", reason="timeout")], set())
    assert [(c.state, c.reason) for c in changes] == [("unverifiable", "timeout")]
    second = run("B", [check(status="failed", reason="timeout")], carried=carried)
    assert [(p.found_in, p.finding.fingerprint) for p in open_problems(second)] == [
        ("A", problem.fingerprint)
    ]
    changes, carried = compare(second, [check(verified=[problem.location])], set())
    assert changes[0].state == "not_detected" and carried == []


def test_carried_reason_is_updated_and_found_in_kept():
    _, carried = compare(prev_run(), [check(status="failed", reason="timeout")], set())
    assert (carried[0].found_in, carried[0].reason) == ("A", "timeout")
    second = run("B", [], carried=carried)
    _, carried2 = compare(
        second, [check(verified=[problem.location])], {(problem.check_id, problem.subject)}
    )
    assert (carried2[0].found_in, carried2[0].reason) == ("A", "check_excluded")


def test_carried_then_resolved_is_not_carried_again():
    _, carried = compare(prev_run(), [check(status="failed", reason="timeout")], set())
    changes, carried2 = compare(
        run("B", [], carried=carried), [check(verified=[problem.location])], set()
    )
    assert [c.state for c in changes] == ["not_detected"] and carried2 == []


def test_gap_beats_verified():
    gap = Gap(location="header:*", reason="rate_limited")
    new = check(verified=[problem.location], gaps=[gap])
    changes, _ = compare(prev_run(), [new], set())
    assert states(changes) == [("unverifiable", "rate_limited")]


def test_exact_gap_beats_prefix_gap():
    gaps = [Gap(location="*", reason="general"), Gap(location=problem.location, reason="exact")]
    changes, _ = compare(prev_run(), [check(gaps=gaps)], set())
    assert states(changes) == [("unverifiable", "exact")]


def test_previous_gap_means_not_previously_verified():
    fresh = finding(location="header:x-debug-a")
    old = check(verified=["header:*"], gaps=[Gap(location="header:x-debug-*", reason="r")])
    changes, _ = compare(run("A", [old]), [check(findings=[fresh])], set())
    assert states(changes) == [("not_previously_verified", None)]


def test_duplicate_new_checks_first_wins():
    first = check(status="failed", reason="timeout")
    second = check(verified=[problem.location])
    changes, _ = compare(prev_run(), [first, second], set())
    assert states(changes) == [("unverifiable", "timeout")]


def test_exposure_fixed_by_404():
    exp = finding(check_id="http.exposures", location="path:/.env", status_code=200)
    prev = run(
        "A", [check(check_id="http.exposures", findings=[exp], status_code=None, final_url=None)]
    )
    new = check(
        check_id="http.exposures", verified=["path:/.env"], status_code=None, final_url=None
    )
    changes, _ = compare(prev, [new], set())
    assert [c.state for c in changes] == ["not_detected"]


def test_missing_cookie_with_same_response_is_not_detected():
    cookie = finding(check_id="http.cookies", location="cookie:foo")
    prev = run("A", [check(check_id="http.cookies", findings=[cookie])])
    new = check(check_id="http.cookies", verified=["cookie:*"])
    changes, _ = compare(prev, [new], set())
    assert [c.state for c in changes] == ["not_detected"]


def test_was_verified_uses_first_duplicate_previous_check():
    fresh = finding(location="header:x-debug-a")
    verified = check(verified=["header:*"])
    failed = check(status="failed", reason="timeout")
    changes, _ = compare(run("A", [failed, verified]), [check(findings=[fresh])], set())
    assert states(changes) == [("not_previously_verified", None)]
    changes, _ = compare(run("A", [verified, failed]), [check(findings=[fresh])], set())
    assert states(changes) == [("new", None)]
