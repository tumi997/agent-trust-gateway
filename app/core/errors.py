from fastapi import Request
from fastapi.responses import JSONResponse


class GatewayError(Exception):
    """Gateway-originated error, rendered in OpenAI's error envelope."""

    def __init__(self, status_code: int, message: str, error_type: str, code: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.error_type = error_type
        self.code = code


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
    )