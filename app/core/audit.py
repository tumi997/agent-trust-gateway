"""Tamper-evident, hash-chained audit ledger (SQLAlchemy async) with a Redis head anchor.

entry_hash = SHA-256(prev_hash + canonical_json(record)); the first row's prev_hash is "GENESIS".
Editing, deleting or inserting any row other than the newest breaks the chain at that point.

Module 4 closes the "delete the newest rows" hole: after every committed write the newest
entry_hash is published to Redis (`audit:head_hash`), a second system the database admin
doesn't control. verify_chain() compares the two, and the write path refuses to overwrite the
anchor once it no longer matches the database, so a truncation can't be papered over by new traffic.
"""

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import Request
from redis.asyncio import Redis
from sqlalchemy import Float, Integer, String, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.core.errors import (
    DAILY_BUDGET_EXCEEDED,
    INVALID_AGENT_CREDENTIALS,
    LOOP_CIRCUIT_BREAKER_TRIGGERED,
    PII_POLICY_VIOLATION,
)
from app.core.finops import REDIS_ERRORS

logger = logging.getLogger("gateway.audit")

GENESIS = "GENESIS"
ACTION_ALLOWED = "ALLOWED"
ACTION_BLOCKED = "BLOCKED"
REASON_OK = "OK"

HEAD_HASH_KEY = "audit:head_hash"
LEDGER_TRUNCATION_DETECTED = "LEDGER_TRUNCATION_DETECTED"

# Always present in the dashboard's block breakdown (zero if unseen); other reasons appear as found.
HEADLINE_BLOCK_REASONS = (
    PII_POLICY_VIOLATION,
    LOOP_CIRCUIT_BREAKER_TRIGGERED,
    DAILY_BUDGET_EXCEEDED,
    INVALID_AGENT_CREDENTIALS,
)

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


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    return value.decode("utf-8") if isinstance(value, bytes) else str(value)


# --------------------------------------------------------------------------- #
# Ledger
# --------------------------------------------------------------------------- #
class AuditLedger:
    def __init__(self, database_url: str, redis: Redis | None = None):
        engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if database_url.startswith("sqlite"):
            engine_kwargs["connect_args"] = {"timeout": 30}
        self._engine: AsyncEngine = create_async_engine(database_url, **engine_kwargs)
        self._sessionmaker = async_sessionmaker(self._engine, expire_on_commit=False)
        self._redis = redis  # head anchor store; None disables truncation protection
        # Serialises appends inside this process; the UNIQUE(prev_hash) constraint plus the
        # retry loop in record() covers other processes.
        self._lock = asyncio.Lock()
        self._truncation_alerted = False

    async def init(self) -> None:
        """Create the table if it doesn't exist (fails fast if the database is unreachable)."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def close(self) -> None:
        await self._engine.dispose()

    # ----- writing ---------------------------------------------------------- #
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
                    # Committed. Only now is it safe to advertise this hash as the head.
                    await self._publish_head(entry.entry_hash, prev_hash)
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

    # ----- Redis head anchor ------------------------------------------------ #
    async def _hash_in_ledger(self, entry_hash: str) -> bool:
        async with self._sessionmaker() as session:
            found = await session.scalar(
                select(AuditEntry.id).where(AuditEntry.entry_hash == entry_hash).limit(1)
            )
        return found is not None

    async def _publish_head(self, entry_hash: str, prev_hash: str) -> None:
        """Advance `audit:head_hash` to the entry we just committed, unless the anchor shows the
        database has lost rows.

        Legitimate states when we arrive here, with `current` = the anchor's value:
          * missing / == prev_hash: normal, publish.
          * a hash that exists in the ledger: the anchor lagged (Redis blip, or another worker's
            publish landed late). Publish; this heals it.
          * a hash that is NOT in the ledger: rows were deleted. Do NOT overwrite the anchor:
            doing so would let the next ordinary request erase the evidence. Alert and leave it
            for verify_chain() to report.
        Never raises: the row is already committed.
        """
        if self._redis is None:
            return
        try:
            current = _as_text(await self._redis.get(HEAD_HASH_KEY))
            if current is not None and current != prev_hash and not await self._hash_in_ledger(current):
                if not self._truncation_alerted:
                    self._truncation_alerted = True
                    logger.critical(
                        "audit_ledger_truncation_detected",
                        extra={
                            "fields": {
                                "event": "audit_ledger_truncation_detected",
                                "code": LEDGER_TRUNCATION_DETECTED,
                                "redis_head_hash": current,
                                "db_prev_hash": prev_hash,
                            }
                        },
                    )
                return
            await self._redis.set(HEAD_HASH_KEY, entry_hash)
        except (*REDIS_ERRORS, SQLAlchemyError) as exc:
            logger.error(
                "audit_head_publish_failed",
                extra={"fields": {"event": "audit_head_publish_failed", "error": type(exc).__name__}},
            )

    async def _read_head_anchor(self) -> tuple[str | None, bool]:
        """(anchor_hash_or_None, anchor_checkable)."""
        if self._redis is None:
            return None, False
        try:
            return _as_text(await self._redis.get(HEAD_HASH_KEY)), True
        except REDIS_ERRORS as exc:
            logger.error(
                "audit_head_read_failed",
                extra={"fields": {"event": "audit_head_read_failed", "error": type(exc).__name__}},
            )
            return None, False

    # ----- verification ----------------------------------------------------- #
    async def verify_chain(self, batch_size: int = 1000) -> dict[str, Any]:
        """Walk every row in insertion order (hashes + links), then check the Redis head anchor."""
        # Read the anchor BEFORE walking the database. Writers commit to the DB first and publish
        # to Redis second, so every row the anchor names is already visible to our walk.
        anchor, anchor_checkable = await self._read_head_anchor()

        expected_prev = GENESIS
        checked = 0
        last_id = 0
        anchor_position: int | None = None  # 1-based position of the anchored row in the chain

        def failure(code: str, detail: str, row_id: int | None = None, **extra: Any) -> dict[str, Any]:
            result: dict[str, Any] = {
                "valid": False,
                "code": code,
                "reason": f"{code}: {detail}",
                "entries_checked": checked,
            }
            if row_id is not None:
                result["first_invalid_entry_id"] = row_id
            result.update(extra)
            return result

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
                        return failure(
                            "PREV_HASH_MISMATCH",
                            "chain broken (row deleted, inserted or reordered)",
                            row.id,
                        )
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
                        return failure("ENTRY_HASH_MISMATCH", "record contents were altered", row.id)
                    expected_prev = row.entry_hash
                    checked += 1
                    last_id = row.id
                    if anchor is not None and row.entry_hash == anchor:
                        anchor_position = checked
                session.expunge_all()  # keep the identity map from growing with the ledger

        result: dict[str, Any] = {"valid": True, "entries_checked": checked, "head_hash": expected_prev}
        if not anchor_checkable:
            result["head_anchor"] = "unavailable"  # Redis unreachable or not configured: check skipped
        elif anchor is None:
            result["head_anchor"] = "absent"  # nothing published yet (fresh install, or Redis lost its data)
        elif anchor == expected_prev:
            result["head_anchor"] = "verified"
            result["redis_head_hash"] = anchor
        elif anchor_position is not None:
            # The anchored row is in the chain but not the newest: Redis simply lags the database.
            result["head_anchor"] = "redis_behind"
            result["redis_head_hash"] = anchor
            result["rows_ahead_of_anchor"] = checked - anchor_position
        else:
            return failure(
                LEDGER_TRUNCATION_DETECTED,
                "the Redis head anchor is not in the database chain, so the newest audit rows "
                "were deleted or the ledger was replaced",
                db_head_hash=expected_prev,
                redis_head_hash=anchor,
            )
        return result

    # ----- dashboard -------------------------------------------------------- #
    async def get_stats(self, recent: int = 15) -> dict[str, Any]:
        """Aggregates for the executive dashboard. One GROUP BY scan plus a tiny LIMIT query."""
        async with self._sessionmaker() as session:
            grouped = (
                await session.execute(
                    select(
                        AuditEntry.action,
                        AuditEntry.reason_code,
                        func.count(AuditEntry.id),
                        func.coalesce(func.sum(AuditEntry.cost_usd), 0.0),
                    ).group_by(AuditEntry.action, AuditEntry.reason_code)
                )
            ).all()
            latest = (
                (
                    await session.execute(
                        select(AuditEntry).order_by(AuditEntry.id.desc()).limit(recent)
                    )
                )
                .scalars()
                .all()
            )

        total = allowed = blocked = 0
        spend = 0.0
        headline = {reason: 0 for reason in HEADLINE_BLOCK_REASONS}
        others: dict[str, int] = {}
        for action, reason, count, cost in grouped:
            total += count
            spend += float(cost or 0.0)
            if action == ACTION_ALLOWED:
                allowed += count
            elif action == ACTION_BLOCKED:
                blocked += count
                if reason in headline:
                    headline[reason] += count
                else:
                    others[reason] = others.get(reason, 0) + count

        blocked_by_reason = dict(headline)
        blocked_by_reason.update(sorted(others.items(), key=lambda kv: (-kv[1], kv[0])))

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "total_requests": total,
            "allowed": allowed,
            "blocked": blocked,
            "blocked_by_reason": blocked_by_reason,
            "total_spend_usd": round(spend, 8),
            "recent_entries": [
                {
                    "id": row.id,
                    "request_id": row.request_id,
                    "timestamp": row.timestamp,
                    "agent_id": row.agent_id,
                    "model": row.model,
                    "action": row.action,
                    "reason_code": row.reason_code,
                    "cost_usd": row.cost_usd,
                    "entry_hash": row.entry_hash,
                }
                for row in latest
            ],
        }


def get_ledger(request: Request) -> AuditLedger:
    """FastAPI dependency: the shared ledger created in the app lifespan."""
    return request.app.state.audit_ledger