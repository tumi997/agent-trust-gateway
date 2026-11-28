"""Module 5: database-backed agent registry, the source of truth for the self-serve control plane.

Agent secrets are 128-bit random values, shown to the admin exactly once and stored only as
SHA-256 digests. (A fast unsalted hash is appropriate here, unlike for human passwords: the input
is already 128 bits of entropy, so there is nothing to brute-force.)

Reads go straight to the database on every request (a primary-key lookup), deliberately uncached,
so a revocation takes effect on the very next request, on every gateway instance.
"""

import hashlib
import json
import logging
import math
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import Request
from sqlalchemy import Boolean, DateTime, Float, String, Text, select, true
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

logger = logging.getLogger("gateway.registry")

# Error codes owned by the registry / control plane.
AGENT_REVOKED = "AGENT_REVOKED"
AGENT_NOT_FOUND = "AGENT_NOT_FOUND"
AGENT_ALREADY_EXISTS = "AGENT_ALREADY_EXISTS"
REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE"

AGENT_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{3,64}$")
KEY_PREFIX_LEN = 12  # "sk-agent-a1b": enough to recognise a key in the UI, useless for guessing it
_NAME_MAX_LEN = 100
_MODEL_MAX_LEN = 128
_MAX_MODELS = 50


class Base(DeclarativeBase):
    pass


class RegisteredAgent(Base):
    __tablename__ = "registered_agents"

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(_NAME_MAX_LEN))
    key_hash: Mapped[str] = mapped_column(String(64))  # SHA-256 hex of the secret; never the secret
    key_prefix: Mapped[str] = mapped_column(String(16))
    daily_budget_usd: Mapped[float] = mapped_column(Float)
    allowed_models_json: Mapped[str] = mapped_column(Text)  # JSON list of model names
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


# --------------------------------------------------------------------------- #
# Pure helpers (no I/O)
# --------------------------------------------------------------------------- #
def generate_agent_key() -> str:
    """`sk-agent-` + 32 hex chars from the OS CSPRNG."""
    return "sk-agent-" + secrets.token_hex(16)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


def validate_agent_id(agent_id: Any) -> str:
    if not isinstance(agent_id, str) or not AGENT_ID_PATTERN.fullmatch(agent_id):
        raise ValueError("agent_id must match ^[a-zA-Z0-9_-]{3,64}$")
    return agent_id


def clean_name(name: Any) -> str:
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > _NAME_MAX_LEN:
        raise ValueError(f"name must be 1-{_NAME_MAX_LEN} characters")
    return name.strip()


def clean_budget(value: Any) -> float:
    try:
        budget = float(value)
    except (TypeError, ValueError):
        raise ValueError("daily_budget_usd must be a number")
    # NaN would make `spent >= budget` always False, i.e. an unlimited budget: reject it.
    if not math.isfinite(budget) or budget < 0:
        raise ValueError("daily_budget_usd must be a finite number >= 0")
    return budget


def clean_models(models: Any) -> list[str]:
    if not isinstance(models, (list, tuple)):
        raise ValueError("allowed_models must be a list of model names")
    cleaned: list[str] = []
    for model in models:
        if not isinstance(model, str) or not model.strip() or len(model.strip()) > _MODEL_MAX_LEN:
            raise ValueError(f"each model name must be 1-{_MODEL_MAX_LEN} characters")
        if model.strip() not in cleaned:
            cleaned.append(model.strip())
    if not cleaned:
        raise ValueError("allowed_models must contain at least one model")
    if len(cleaned) > _MAX_MODELS:
        raise ValueError(f"allowed_models may list at most {_MAX_MODELS} models")
    return cleaned


@dataclass(frozen=True)
class AgentRecord:
    """Detached snapshot of a registry row (safe to use after the session closes)."""

    agent_id: str
    name: str
    key_hash: str
    key_prefix: str
    daily_budget_usd: float
    allowed_models: list[str]
    is_active: bool
    created_at: datetime

    def public(self) -> dict[str, Any]:
        """The admin-facing view. Deliberately has no key_hash."""
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "key_prefix": self.key_prefix,
            "daily_budget_usd": self.daily_budget_usd,
            "allowed_models": list(self.allowed_models),
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat(timespec="seconds"),
        }


def record_from_row(row: Any) -> AgentRecord:
    try:
        models = json.loads(row.allowed_models_json)
        if not isinstance(models, list) or not all(isinstance(m, str) for m in models):
            raise ValueError("not a list of strings")
    except ValueError:
        # Corrupt value (e.g. hand-edited): fail closed, the agent can call no model.
        logger.error(
            "agent_models_corrupt",
            extra={"fields": {"event": "agent_models_corrupt", "agent_id": row.agent_id}},
        )
        models = []
    created = row.created_at
    if created.tzinfo is None:  # SQLite returns naive datetimes; they were stored as UTC
        created = created.replace(tzinfo=timezone.utc)
    return AgentRecord(
        agent_id=row.agent_id,
        name=row.name,
        key_hash=row.key_hash,
        key_prefix=row.key_prefix,
        daily_budget_usd=float(row.daily_budget_usd),
        allowed_models=models,
        is_active=bool(row.is_active),
        created_at=created,
    )


class AgentAlreadyExistsError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
class AgentRegistry:
    def __init__(self, database_url: str):
        engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if database_url.startswith("sqlite"):
            engine_kwargs["connect_args"] = {"timeout": 30}
        self._engine: AsyncEngine = create_async_engine(database_url, **engine_kwargs)
        self._sessionmaker = async_sessionmaker(self._engine, expire_on_commit=False)

    async def init(self) -> None:
        """Create the table if it doesn't exist (fails fast if the database is unreachable)."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def close(self) -> None:
        await self._engine.dispose()

    async def get(self, agent_id: str) -> AgentRecord | None:
        async with self._sessionmaker() as session:
            row = await session.get(RegisteredAgent, agent_id)
        return record_from_row(row) if row is not None else None

    async def list_agents(self) -> list[AgentRecord]:  # not `list`: that would shadow the builtin in later annotations
        async with self._sessionmaker() as session:
            rows = (
                (
                    await session.execute(
                        select(RegisteredAgent).order_by(
                            RegisteredAgent.created_at, RegisteredAgent.agent_id
                        )
                    )
                )
                .scalars()
                .all()
            )
        return [record_from_row(row) for row in rows]

    async def create(
        self,
        *,
        agent_id: str,
        name: str,
        daily_budget_usd: float,
        allowed_models: list[str],
    ) -> tuple[AgentRecord, str]:
        """Register an agent. Returns (record, plaintext_key): the key exists nowhere else, so the
        caller must hand it to the admin immediately. Raises AgentAlreadyExistsError / ValueError."""
        row_fields = dict(
            agent_id=validate_agent_id(agent_id),
            name=clean_name(name),
            daily_budget_usd=clean_budget(daily_budget_usd),
            allowed_models_json=json.dumps(clean_models(allowed_models)),
        )
        key = generate_agent_key()
        row = RegisteredAgent(
            **row_fields,
            key_hash=hash_key(key),
            key_prefix=key[:KEY_PREFIX_LEN],
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        try:
            async with self._sessionmaker() as session:
                async with session.begin():
                    session.add(row)
        except IntegrityError as exc:  # primary key: agent_id is taken
            raise AgentAlreadyExistsError(row_fields["agent_id"]) from exc
        return record_from_row(row), key

    async def update(
        self,
        agent_id: str,
        *,
        daily_budget_usd: float | None = None,
        allowed_models: list[str] | None = None,
        is_active: bool | None = None,
    ) -> AgentRecord | None:
        """Change an agent's limits or flip its kill switch. `None` means "leave as is".
        Returns the updated record, or None if the agent doesn't exist."""
        async with self._sessionmaker() as session:
            async with session.begin():
                row = await session.get(RegisteredAgent, agent_id)
                if row is None:
                    return None
                if daily_budget_usd is not None:
                    row.daily_budget_usd = clean_budget(daily_budget_usd)
                if allowed_models is not None:
                    row.allowed_models_json = json.dumps(clean_models(allowed_models))
                if is_active is not None:
                    row.is_active = bool(is_active)
        return record_from_row(row)


def get_registry(request: Request) -> AgentRegistry | None:
    """FastAPI dependency. None (no registry on app.state) means env-only authentication."""
    return getattr(request.app.state, "agent_registry", None)