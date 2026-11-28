"""Create the gateway's tables once, before the web workers start.

Run by the Docker ENTRYPOINT. Idempotent, and it retries while the database is still starting
(Render and Railway can start the web service before Postgres accepts connections).
"""

import asyncio
import json
import sys
from typing import Any

from app.core.audit import AuditLedger
from app.core.config import get_settings
from app.core.registry import AgentRegistry

ATTEMPTS = 30
DELAY_SECONDS = 2.0


def _log(event: str, **fields: Any) -> None:
    print(json.dumps({"event": event, **fields}), flush=True)


async def _create_schema(database_url: str) -> None:
    ledger = AuditLedger(database_url)
    registry = AgentRegistry(database_url)
    try:
        await ledger.init()
        await registry.init()
    finally:
        await ledger.close()
        await registry.close()


async def main() -> int:
    database_url = get_settings().database_url
    for attempt in range(1, ATTEMPTS + 1):
        try:
            await _create_schema(database_url)
            _log("schema_ready", attempts=attempt)
            return 0
        except Exception as exc:  # database still booting, DNS not ready, ...
            _log(
                "schema_init_retry",
                attempt=attempt,
                of=ATTEMPTS,
                error=type(exc).__name__,
                detail=str(exc)[:200],
            )
            await asyncio.sleep(DELAY_SECONDS)
    _log("schema_init_failed")
    return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))