"""Presentazione dei piani, distinta dai futuri report di esecuzione."""

from lazypen.models import Plan

REASONS = {
    "allowed": "Consentito dalla policy",
    "profile_excluded": "Fuori dalla selezione richiesta",
    "explicitly_excluded": "Escluso dalla configurazione",
    "incompatible_target": "Tipo di bersaglio non compatibile",
    "https_required": "Richiede un URL HTTPS",
    "missing_feature": "Funzionalità dichiarata assente",
    "not_implemented": "Controllo non ancora implementato",
    "temporary_target": "Bersaglio temporaneo: effetto non consentito",
    "destructive_disabled": "Test invasivi disabilitati nell'ambiente",
    "permission_denied": "Permesso specifico mancante",
    "unknown_effect": "Effetto sconosciuto o non dichiarato",
    "duplicate_origin": "Già verificato per la stessa origine",
    "duplicate_target": "Già verificato per un bersaglio equivalente",
    "not_selected_for_retest": "Non richiesto per questa nuova verifica",
    "out_of_scope": "Bersaglio fuori ambito",
}
STATUSES = {
    "eligible": "Idoneo alla pianificazione",
    "excluded": "Escluso",
    "unavailable": "Non disponibile",
}


def render_plan(plan: Plan, json_output: bool) -> str:
    if json_output:
        return plan.model_dump_json(indent=2)
    lines = [f"Piano per {plan.environment_id} — nessuna scansione eseguita."]
    for item in plan.items:
        lines.append(
            f"{item.target_id} | {item.test_id} | {STATUSES[item.status]} | "
            f"{REASONS.get(item.reason, 'Verifica non disponibile')}"
        )
        if item.warnings:
            lines.append("  Attenzione: prerequisiti non verificati: " + ", ".join(item.warnings))
    return "\n".join(lines)
