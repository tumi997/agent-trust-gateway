from fastapi import Request
from fastapi.responses import JSONResponse

# Error codes. Module 1 codes keep their original lowercase values for client
# compatibility; Module 2+ codes are UPPER_SNAKE_CASE.
MISSING_AGENT_ID = "missing_agent_id"
INVALID_JSON = "invalid_json"
UPSTREAM_TIMEOUT = "upstream_timeout"
UPSTREAM_UNREACHABLE = "upstream_unreachable"

# Module 2
INVALID_AGENT_ID = "INVALID_AGENT_ID"
PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
LOOP_CIRCUIT_BREAKER_TRIGGERED = "LOOP_CIRCUIT_BREAKER_TRIGGERED"
DAILY_BUDGET_EXCEEDED = "DAILY_BUDGET_EXCEEDED"
FINOPS_UNAVAILABLE = "FINOPS_UNAVAILABLE"

# Module 3
INVALID_AGENT_CREDENTIALS = "INVALID_AGENT_CREDENTIALS"
PII_POLICY_VIOLATION = "PII_POLICY_VIOLATION"
MODEL_NOT_ALLOWED = "MODEL_NOT_ALLOWED"
INVALID_ADMIN_CREDENTIALS = "INVALID_ADMIN_CREDENTIALS"
ADMIN_API_DISABLED = "ADMIN_API_DISABLED"
AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"


class GatewayError(Exception):
    """Gateway-originated error, rendered in OpenAI's error envelope."""

    def __init__(
        self,
        status_code: int,
        message: str,
        error_type: str,
        code: str | None = None,
        headers: dict[str, str] | None = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.error_type = error_type
        self.code = code
        self.headers = headers


async def gateway_error_handler(_: Request, exc: GatewayError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "message": exc.message,
                "type": exc.error_type,
                "param": None,
                "code": exc.code,
            }
        },
        headers=exc.headers,
    )