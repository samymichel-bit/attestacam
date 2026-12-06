"""Authentification par clé API et contrôle d'accès par rôle (RBAC)."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from fastapi import Header

from app.core.config import get_settings
from app.core.errors import AppError


@dataclass(frozen=True)
class ActorContext:
    actor_id: str
    role: str
    issuer_id: str


def _hash_key(raw: str) -> bytes:
    return hashlib.sha256(raw.encode("utf-8")).digest()


def resolve_actor(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> ActorContext:
    if not x_api_key:
        raise AppError(401, "UNAUTHORIZED", "En-tête X-API-Key requis.")

    settings = get_settings()
    registry = settings.parsed_api_keys()
    incoming_hash = _hash_key(x_api_key.strip())

    for key_secret, meta in registry.items():
        if hmac.compare_digest(incoming_hash, _hash_key(key_secret)):
            return ActorContext(
                actor_id=meta["actor_id"],
                role=meta["role"],
                issuer_id=meta["issuer_id"],
            )

    raise AppError(401, "INVALID_API_KEY", "Clé API invalide.")


def require_roles(actor: ActorContext, allowed_roles: set[str], target_issuer_id: str | None = None) -> None:
    if actor.role not in allowed_roles:
        raise AppError(
            403,
            "FORBIDDEN_ROLE",
            f"Rôle '{actor.role}' insuffisant pour cette action.",
        )
    if (
        target_issuer_id is not None
        and actor.issuer_id != "*"
        and actor.issuer_id != target_issuer_id
    ):
        raise AppError(
            403,
            "FORBIDDEN_ISSUER_SCOPE",
            "Vous ne pouvez pas agir pour un autre établissement émetteur.",
        )
