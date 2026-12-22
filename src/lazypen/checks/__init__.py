"""Registro dei controlli."""

from lazypen.checks.context import Check, CheckContext, PageCache
from lazypen.checks.exposures import check_exposures
from lazypen.checks.page import check_cookies, check_cors, check_headers

__all__ = ["CHECKS", "Check", "CheckContext", "PageCache"]

CHECKS: dict[str, Check] = {
    "http.headers": check_headers,
    "http.cookies": check_cookies,
    "http.cors": check_cors,
    "http.exposures": check_exposures,
}
