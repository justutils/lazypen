"""Strumenti condivisi dai controlli: regole, costruttore del risultato, esiti inconcludenti."""

from dataclasses import dataclass

from lazypen.checks.context import CheckContext
from lazypen.net import Exchange, Response
from lazypen.results import CheckResult, Finding, Gap, fingerprint

HTML_TYPES = {"text/html", "application/xhtml+xml"}


@dataclass(frozen=True)
class Rule:
    severity: str
    title: str
    explanation: str
    recommendation: str
    references: tuple[str, ...] = ()


class Builder:
    def __init__(self, ctx: CheckContext, final: Response | None, rules: dict[str, Rule]):
        self.ctx = ctx
        self.final = final
        self.rules = rules
        self.findings: list[Finding] = []
        self.verified: list[str] = []
        self.gaps: list[Gap] = []
        self._seen: set[str] = set()

    def add(
        self,
        rule: str,
        location: str,
        evidence: dict[str, str],
        name: str = "",
        *,
        response: Response | None = None,
        confidence: str = "confirmed",
        detail: str = "",
    ) -> None:
        spec = self.rules[rule]
        shown = response or self.final
        check_id = self.ctx.definition.id
        key = fingerprint(check_id, rule, self.ctx.subject, location)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(
            Finding(
                fingerprint=key,
                check_id=check_id,
                revision=self.ctx.definition.revision,
                rule=rule,
                subject=self.ctx.subject,
                location=location,
                severity=spec.severity,
                confidence=confidence,
                title=spec.title.format(name=name),
                explanation=spec.explanation.format(name=name) + detail,
                recommendation=spec.recommendation,
                evidence=evidence,
                references=list(spec.references),
                final_url=shown.url if shown else None,
                status_code=shown.status if shown else None,
            )
        )

    def verify(self, *locations: str) -> None:
        self.verified.extend(locations)

    def result(
        self, status: str = "completed", reason: str | None = None, notes: list[str] | None = None
    ) -> CheckResult:
        outcome = "finding" if self.findings else "inconclusive" if self.gaps else "no_finding"
        return CheckResult(
            check_id=self.ctx.definition.id,
            revision=self.ctx.definition.revision,
            target_id=self.ctx.target_id,
            subject=self.ctx.subject,
            status=status,
            reason=reason,
            outcome=outcome,
            findings=self.findings,
            verified=self.verified,
            gaps=self.gaps,
            notes=notes or [],
            final_url=self.final.url if self.final else None,
            status_code=self.final.status if self.final else None,
        )


def unhealthy(response: Response) -> bool:
    return response.status >= 500 or response.status == 429


def gap_reason(exchange: Exchange) -> str | None:
    if exchange.blocked_redirect is not None:
        return "out_of_scope_redirect"
    if unhealthy(exchange.final):
        return "unhealthy_response"
    return None


def is_html(response: Response) -> bool:
    types = response.values("content-type")
    return bool(types) and types[0].split(";")[0].strip().lower() in HTML_TYPES


