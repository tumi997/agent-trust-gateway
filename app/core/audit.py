"""Module 3: tamper-evident, hash-chained audit ledger (SQLAlchemy async).

entry_hash = SHA-256(prev_hash + canonical_json(record)); the first row's prev_hash is "GENESIS".
Editing, deleting or inserting any row other than the newest breaks the chain at that point.
"""

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import Request
from sqlalchemy import Float, Integer, String, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

logger = logging.getLogger("gateway.audit")

GENESIS = "GENESIS"
ACTION_ALLOWED = "ALLOWED"
ACTION_BLOCKED = "BLOCKED"
REASON_OK = "OK"

_MAX_APPEND_ATTEMPTS = 5
_MODEL_MAX_LEN = 128


class Base(DeclarativeBase):
    pass


class AuditEntry(Base):
    __tablename__ = "audit_ledger"
    __table_args__ = {"sqlite_autoincrement": True}  # ids never get reused on SQLite

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    # ISO-8601 UTC text, not DateTime: SQLite drops tzinfo, which would change the hashed bytes.
    timestamp: Mapped[str] = mapped_column(String(40))
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    model: Mapped[str | None] = mapped_column(String(_MODEL_MAX_LEN), nullable=True)
    action: Mapped[str] = mapped_column(String(16))
    reason_code: Mapped[str] = mapped_column(String(64))
    cost_usd: Mapped[float] = mapped_column(Float)
    # UNIQUE prev_hash = each entry can have exactly one successor, so two writers racing to
    # extend the same head (multiple workers / API instances) cannot fork the chain.
    prev_hash: Mapped[str] = mapped_column(String(64), unique=True)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def _normalise_cost(cost_usd: float) -> float:
    return round(float(cost_usd), 8) or 0.0  # `or 0.0` folds -0.0 into 0.0


def canonical_record_json(
    *,
    request_id: str,
    timestamp: str,
    agent_id: str,
    model: str | None,
    action: str,
    reason_code: str,
    cost_usd: float,
) -> str:
    """Deterministic serialisation: sorted keys, no whitespace, cost as a fixed 8-decimal string
    so the bytes don't depend on float repr or on the database's float round-trip."""
    return json.dumps(
        {
            "request_id": request_id,
            "timestamp": timestamp,
            "agent_id": agent_id,
            "model": model,
            "action": action,
            "reason_code": reason_code,
            "cost_usd": f"{cost_usd:.8f}",
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def compute_entry_hash(prev_hash: str, canonical_json: str) -> str:
    return hashlib.sha256((prev_hash + canonical_json).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Ledger
# --------------------------------------------------------------------------- #
class AuditLedger:
    def __init__(self, database_url: str):
        engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if database_url.startswith("sqlite"):
            engine_kwargs["connect_args"] = {"timeout": 30}
        self._engine: AsyncEngine = create_async_engine(database_url, **engine_kwargs)
        self._sessionmaker = async_sessionmaker(self._engine, expire_on_commit=False)
        # Serialises appends inside this process; the UNIQUE(prev_hash) constraint plus the
        # retry loop in record() covers other processes.
        self._lock = asyncio.Lock()

    async def init(self) -> None:
        """Create the table if it doesn't exist (fails fast if the database is unreachable)."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def close(self) -> None:
        await self._engine.dispose()

    async def record(
        self,
        *,
        request_id: str,
        timestamp: datetime,
        agent_id: str,
        model: str | None,
        action: str,
        reason_code: str,
        cost_usd: float = 0.0,
    ) -> AuditEntry:
        """Append one decision to the chain. Raises if the database write fails."""
        fields = dict(
            request_id=request_id,
            timestamp=timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            agent_id=agent_id,
            model=model[:_MODEL_MAX_LEN] if model else model,
            action=action,
            reason_code=reason_code,
            cost_usd=_normalise_cost(cost_usd),
        )
        canonical = canonical_record_json(**fields)

        last_error: IntegrityError | None = None
        for attempt in range(_MAX_APPEND_ATTEMPTS):
            try:
                async with self._lock:
                    async with self._sessionmaker() as session:
                        async with session.begin():
                            prev_hash = (
                                await session.scalar(
                                    select(AuditEntry.entry_hash)
                                    .order_by(AuditEntry.id.desc())
                                    .limit(1)
                                )
                            ) or GENESIS
                            entry = AuditEntry(
                                **fields,
                                prev_hash=prev_hash,
                                entry_hash=compute_entry_hash(prev_hash, canonical),
                            )
                            session.add(entry)
                return entry
            except IntegrityError as exc:  # another writer extended the chain first: re-read, retry
                last_error = exc
                await asyncio.sleep(0.005 * (2**attempt))
        assert last_error is not None
        raise last_error

    async def record_best_effort(self, **kwargs: Any) -> AuditEntry | None:
        """Gateway-facing wrapper: an audit failure must never turn into a 500 for the caller.
        The failure is logged at ERROR with the record's non-sensitive fields."""
        try:
            return await self.record(**kwargs)
        except Exception as exc:
            logger.error(
                "audit_write_failed",
                extra={
                    "fields": {
                        "event": "audit_write_failed",
                        "request_id": kwargs.get("request_id"),
                        "agent_id": kwargs.get("agent_id"),
                        "action": kwargs.get("action"),
                        "reason_code": kwargs.get("reason_code"),
                        "error": type(exc).__name__,
                    }
                },
            )
            return None

    async def verify_chain(self, batch_size: int = 1000) -> dict[str, Any]:
        """Walk every row in insertion order, recomputing each hash and checking each link."""
        expected_prev = GENESIS
        checked = 0
        last_id = 0

        def failure(row_id: int, reason: str) -> dict[str, Any]:
            return {
                "valid": False,
                "entries_checked": checked,
                "first_invalid_entry_id": row_id,
                "reason": reason,
            }

        async with self._sessionmaker() as session:
            while True:
                rows = (
                    (
                        await session.execute(
                            select(AuditEntry)
                            .where(AuditEntry.id > last_id)
                            .order_by(AuditEntry.id)
                            .limit(batch_size)
                        )
                    )
                    .scalars()
                    .all()
                )
                if not rows:
                    break
                for row in rows:
                    if row.prev_hash != expected_prev:
                        return failure(row.id, "PREV_HASH_MISMATCH: chain broken (row deleted, inserted or reordered)")
                    canonical = canonical_record_json(
                        request_id=row.request_id,
                        timestamp=row.timestamp,
                        agent_id=row.agent_id,
                        model=row.model,
                        action=row.action,
                        reason_code=row.reason_code,
                        cost_usd=row.cost_usd,
                    )
                    if compute_entry_hash(row.prev_hash, canonical) != row.entry_hash:
                        return failure(row.id, "ENTRY_HASH_MISMATCH: record contents were altered")
                    expected_prev = row.entry_hash
                    checked += 1
                    last_id = row.id
                session.expunge_all()  # keep the identity map from growing with the ledger

        # head_hash + entries_checked are what you'd anchor externally to also detect tail truncation.
        return {"valid": True, "entries_checked": checked, "head_hash": expected_prev}


def get_ledger(request: Request) -> AuditLedger:
    """FastAPI dependency: the shared ledger created in the app lifespan."""
    return request.app.state.audit_ledger