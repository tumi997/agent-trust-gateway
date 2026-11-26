"""Executive CISO/CFO dashboard: a JSON stats API plus the single-file UI that renders it."""

import logging
import secrets
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import HTMLResponse
from sqlalchemy.exc import SQLAlchemyError

from app.core.audit import AuditLedger, get_ledger
from app.core.config import Settings, get_settings
from app.core.errors import AUDIT_UNAVAILABLE, GatewayError
from app.core.trust import authenticate_admin

logger = logging.getLogger("gateway.dashboard")
router = APIRouter(tags=["dashboard"])

_INDEX_HTML = Path(__file__).resolve().parent.parent / "static" / "index.html"
_RECENT_ENTRIES = 15


@router.get("/dashboard", include_in_schema=False, response_class=HTMLResponse)
async def dashboard_page() -> HTMLResponse:
    """Serve the UI. The page is public static HTML (it holds no data); everything sensitive
    comes from /v1/dashboard/stats and /v1/audit/verify, which require X-Admin-Key.

    The ledger contains client-controlled strings (e.g. the requested model name), so the
    page ships with a strict per-request-nonce CSP as defence in depth on top of the UI
    rendering everything via textContent.
    """
    nonce = secrets.token_urlsafe(16)
    html = _INDEX_HTML.read_text(encoding="utf-8").replace("__CSP_NONCE__", nonce)
    return HTMLResponse(
        html,
        headers={
            "Content-Security-Policy": (
                "default-src 'none'; "
                f"script-src 'nonce-{nonce}'; "
                f"style-src 'nonce-{nonce}'; "
                "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            ),
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


@router.get("/v1/dashboard/stats")
async def dashboard_stats(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    ledger: AuditLedger = Depends(get_ledger),
) -> dict[str, Any]:
    """Admin-only KPIs computed from the audit ledger."""
    authenticate_admin(request.headers.get("x-admin-key"), settings)
    try:
        stats = await ledger.get_stats(recent=_RECENT_ENTRIES)
    except SQLAlchemyError as exc:
        logger.error(
            "dashboard_stats_failed",
            extra={"fields": {"event": "dashboard_stats_failed", "error": type(exc).__name__}},
        )
        raise GatewayError(
            503, "Audit ledger is unavailable", "service_unavailable_error", AUDIT_UNAVAILABLE
        )
    response.headers["Cache-Control"] = "no-store"
    return stats