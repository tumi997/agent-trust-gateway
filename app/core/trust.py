"""Module 3: agent authentication and the deterministic policy firewall.

Everything here is synchronous and side-effect free apart from logging, so the same
input always produces the same verdict. No match is ever stored or logged in clear text.
"""

import hashlib
import hmac
import logging
import re
from dataclasses import dataclass
from typing import Any, Iterator

from app.core.config import Settings
from app.core.errors import (
    ADMIN_API_DISABLED,
    INVALID_ADMIN_CREDENTIALS,
    INVALID_AGENT_CREDENTIALS,
    MODEL_NOT_ALLOWED,
    PII_POLICY_VIOLATION,
    GatewayError,
)

logger = logging.getLogger("gateway.trust")


# --------------------------------------------------------------------------- #
# Credentials
# --------------------------------------------------------------------------- #
def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).digest()


def constant_time_equals(a: str, b: str) -> bool:
    """hmac.compare_digest over fixed-length SHA-256 digests.

    Hashing first means neither content nor length leaks through timing, and it avoids
    compare_digest's TypeError on non-ASCII `str` input (header values are client-controlled).
    """
    return hmac.compare_digest(_digest(a), _digest(b))


_UNKNOWN_AGENT_PLACEHOLDER = "\x00no-such-agent\x00"


def authenticate_agent(agent_id: str, provided_key: str | None, settings: Settings) -> None:
    """Raise 401 INVALID_AGENT_CREDENTIALS unless `provided_key` matches the agent's key.

    Unknown agent, missing key and wrong key are indistinguishable to the caller, and a
    comparison always runs so timing doesn't reveal which agent IDs exist.
    """
    expected = settings.agent_keys_json.get(agent_id)
    candidate = provided_key or ""
    key_matches = constant_time_equals(
        candidate, expected if expected is not None else _UNKNOWN_AGENT_PLACEHOLDER
    )
    if expected is None or not candidate or not key_matches:
        reason = "unknown_agent" if expected is None else ("missing_key" if not candidate else "bad_key")
        logger.warning(
            "agent_auth_failed",
            extra={"fields": {"event": "agent_auth_failed", "agent_id": agent_id, "reason": reason}},
        )
        raise GatewayError(
            401,
            "Invalid or missing agent credentials",
            "authentication_error",
            INVALID_AGENT_CREDENTIALS,
        )


def authenticate_admin(provided_key: str | None, settings: Settings) -> None:
    configured = settings.admin_api_key
    if configured is None:
        raise GatewayError(
            503,
            "Admin API is disabled: ADMIN_API_KEY is not configured",
            "service_unavailable_error",
            ADMIN_API_DISABLED,
        )
    candidate = provided_key or ""
    if not candidate or not constant_time_equals(candidate, configured.get_secret_value()):
        raise GatewayError(
            401,
            "Invalid or missing admin credentials",
            "authentication_error",
            INVALID_ADMIN_CREDENTIALS,
        )


# --------------------------------------------------------------------------- #
# Model allow-list
# --------------------------------------------------------------------------- #
def enforce_model_policy(agent_id: str, model: Any, settings: Settings) -> None:
    """Exact, case-sensitive allow-list match. A missing or non-string model is blocked too
    (fail closed). Dated snapshots such as 'gpt-4o-2024-08-06' must be listed explicitly."""
    if isinstance(model, str) and model in settings.allowed_models:
        return
    shown = model[:64] if isinstance(model, str) else None
    logger.warning(
        "model_not_allowed",
        extra={"fields": {"event": "model_not_allowed", "agent_id": agent_id, "model": shown}},
    )
    message = (
        f"Model {shown!r} is not permitted by gateway policy"
        if shown is not None
        else "A permitted 'model' string is required by gateway policy"
    )
    raise GatewayError(403, message, "policy_violation_error", MODEL_NOT_ALLOWED)


# --------------------------------------------------------------------------- #
# PII / secrets firewall
# --------------------------------------------------------------------------- #
# [0-9] rather than \d: in Python 3 `\d` also matches non-ASCII Unicode digits.
_CARD_RE = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")
_SSN_RE = re.compile(
    r"(?<![0-9])(?!000|666|9[0-9]{2})[0-9]{3}([- ])(?!00)[0-9]{2}\1(?!0000)[0-9]{4}(?![0-9])"
)
# sk- keys (legacy, sk-proj-, sk-svcacct-, ...): long, and containing at least one digit.
# The look-behind keeps words like "task-..." or "risk-..." from matching.
_SK_RE = re.compile(r"(?<![A-Za-z0-9])sk-(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{20,}")
_AKIA_RE = re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _plausible_card(digits: str) -> bool:
    """Luhn + length + major-issuer prefix. The prefix check keeps Luhn-valid look-alikes such
    as 13-digit epoch-millisecond timestamps (which pass Luhn ~10% of the time) from being flagged."""
    n = len(digits)
    if not 13 <= n <= 19 or not _luhn_ok(digits):
        return False
    p2, p3, p4 = int(digits[:2]), int(digits[:3]), int(digits[:4])
    if digits[0] == "4":  # Visa
        return n in (13, 16, 19)
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:  # Mastercard
        return n == 16
    if p2 in (34, 37):  # American Express
        return n == 15
    if p4 == 6011 or p2 == 65 or 644 <= p3 <= 649:  # Discover
        return 16 <= n <= 19
    if p2 == 62:  # UnionPay
        return 16 <= n <= 19
    if 300 <= p3 <= 305 or p2 in (36, 38, 39):  # Diners Club
        return 14 <= n <= 19
    if 3528 <= p4 <= 3589:  # JCB
        return 16 <= n <= 19
    return False


@dataclass(frozen=True)
class PIIFinding:
    """What was found and where. The matched text is deliberately never kept."""

    kind: str
    location: str

    @property
    def redacted(self) -> str:
        return f"[REDACTED:{self.kind}]"


def _kinds_in_text(text: str) -> Iterator[str]:
    """Yield each PII kind present in `text` (at most once per kind)."""
    if text.startswith("data:"):  # base64 data URIs: huge, and digit runs there are noise
        return
    for match in _CARD_RE.finditer(text):
        if _plausible_card(re.sub(r"[ -]", "", match.group())):
            yield "CREDIT_CARD"
            break
    if _SSN_RE.search(text):
        yield "US_SSN"
    if _SK_RE.search(text):
        yield "SECRET_KEY_SK"
    if _AKIA_RE.search(text):
        yield "AWS_ACCESS_KEY"


def _strings_in(node: Any) -> Iterator[str]:
    """Every string value in a JSON structure. Iterative, so hostile nesting can't blow the stack."""
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            yield current
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def scan_messages(messages: Any, max_findings: int = 10) -> list[PIIFinding]:
    """Scan every string inside `messages` (text parts, tool-call arguments, names, ...)."""
    items = list(enumerate(messages)) if isinstance(messages, list) else [(None, messages)]
    findings: list[PIIFinding] = []
    for index, message in items:
        location = "messages" if index is None else f"messages[{index}]"
        seen: set[str] = set()
        for text in _strings_in(message):
            for kind in _kinds_in_text(text):
                if kind not in seen:
                    seen.add(kind)
                    findings.append(PIIFinding(kind, location))
            if len(findings) >= max_findings:
                return findings
    return findings


def enforce_pii_policy(agent_id: str, messages: Any) -> None:
    """Raise 403 PII_POLICY_VIOLATION if the prompt contains cards, SSNs or secret keys."""
    findings = scan_messages(messages)
    if not findings:
        return
    logger.warning(
        "pii_policy_violation",
        extra={
            "fields": {
                "event": "pii_policy_violation",
                "agent_id": agent_id,
                "findings": [
                    {"type": f.kind, "location": f.location, "redacted": f.redacted}
                    for f in findings
                ],
            }
        },
    )
    kinds = ", ".join(sorted({f.kind for f in findings}))
    raise GatewayError(
        403,
        f"Request blocked by PII policy: prompt contains sensitive data ({kinds})",
        "policy_violation_error",
        PII_POLICY_VIOLATION,
    )