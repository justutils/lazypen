"""Catalogo dei controlli; `implemented` indica quelli eseguibili."""

from lazypen.models import TestDefinition


def get_catalog() -> tuple[TestDefinition, ...]:
    return (
        TestDefinition(
            id="http.headers",
            group="http",
            description="Configurazione header HTTP",
            implemented=True,
            target_kinds=["url"],
            effects=["low_impact"],
            estimated_seconds=10,
        ),
        TestDefinition(
            id="http.cookies",
            group="http",
            description="Attributi dei cookie",
            implemented=True,
            target_kinds=["url"],
            effects=["low_impact"],
            estimated_seconds=10,
        ),
        TestDefinition(
            id="http.cors",
            group="http",
            description="Configurazione CORS",
            implemented=True,
            target_kinds=["url"],
            effects=["low_impact"],
            estimated_seconds=10,
        ),
        TestDefinition(
            id="http.exposures",
            group="http",
            description="File e pannelli esposti",
            implemented=True,
            target_kinds=["url"],
            effects=["low_impact"],
            estimated_seconds=30,
            per="origin",
        ),
        TestDefinition(
            id="tls.configuration",
            group="tls",
            description="Configurazione TLS",
            target_kinds=["url"],
            effects=["low_impact"],
            requires_https=True,
            required_tools=["testssl.sh"],
            estimated_seconds=60,
        ),
        TestDefinition(
            id="network.services",
            group="network",
            description="Servizi di rete",
            target_kinds=["network"],
            effects=["low_impact"],
            required_tools=["nmap"],
            estimated_seconds=60,
        ),
        TestDefinition(
            id="source.stack",
            group="source",
            description="Stack dal sorgente locale",
            target_kinds=["source"],
            effects=["observe"],
            estimated_seconds=5,
        ),
    )
