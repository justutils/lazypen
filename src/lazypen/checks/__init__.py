"""Contesto comune e registro dei controlli."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from lazypen.models import Exposures, TestDefinition
from lazypen.net import Exchange, RequestFailure, ScopedClient
from lazypen.results import CheckResult


class PageCache:
    """Una sola richiesta per URL, anche in parallelo; ricorda anche i fallimenti."""

    def __init__(self) -> None:
        self._tasks: dict[str, asyncio.Task[Exchange | RequestFailure]] = {}

    async def get(self, client: ScopedClient, url: str) -> Exchange:
        task = self._tasks.get(url)
        if task is None:
            task = asyncio.ensure_future(self._load(client, url))
            self._tasks[url] = task
        outcome = await asyncio.shield(task)
        if isinstance(outcome, RequestFailure):
            raise outcome
        return outcome

    async def close(self) -> None:
        """Annulla i caricamenti ancora in corso e li attende."""
        pending = [task for task in self._tasks.values() if not task.done()]
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    @staticmethod
    async def _load(client: ScopedClient, url: str) -> Exchange | RequestFailure:
        try:
            return await client.fetch(url)
        except RequestFailure as failure:
            return failure


@dataclass
class CheckContext:
    client: ScopedClient
    target_id: str
    subject: str
    definition: TestDefinition
    exposures: Exposures
    pages: PageCache


Check = Callable[[CheckContext], Awaitable[CheckResult]]

from lazypen.checks.exposures import check_exposures  # noqa: E402
from lazypen.checks.page import check_cookies, check_cors, check_headers  # noqa: E402

CHECKS: dict[str, Check] = {
    "http.headers": check_headers,
    "http.cookies": check_cookies,
    "http.cors": check_cors,
    "http.exposures": check_exposures,
}
