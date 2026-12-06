"""Logique métier AttestaCam : émetteurs, circuit 4 yeux, scellement et vérification."""
from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.crypto import (
    decode_token,
    generate_ed25519_keypair,
    payload_sha256_hex,
    sign_credential_payload,
    verify_signature,
)
from app.core.errors import AppError
from app.core.security import ActorContext, require_roles
from app.repositories.db import get_conn
from app.schemas.models import (
    CredentialDraftCreate,
    IssuerCreate,
    VerifiedPayloadOut,
    VerifyResponse,
)
from app.services.pdf_service import render_credential_pdf, render_qr_svg


def _now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def create_issuer(db_path: Path, data: IssuerCreate, actor: ActorContext) -> dict[str, Any]:
    require_roles(actor, {"admin"})
    kp = generate_ed25519_keypair()
    key_id = f"k-{data.issuer_id}-1"
    created_at = _now_iso()

    with get_conn(db_path) as conn:
        try:
            conn.execute(
                """
                INSERT INTO issuers (
                    issuer_id, key_id, name, category, accreditation_ref,
                    academic_tutor, city, public_key_b64, private_key_b64, active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    data.issuer_id,
                    key_id,
                    data.name.strip(),
                    data.category,
                    data.accreditation_ref.strip(),
                    data.academic_tutor.strip(),
                    data.city.strip(),
                    kp.public_key_b64,
                    kp.private_b64,
                    created_at,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise AppError(409, "ISSUER_EXISTS", f"L'émetteur '{data.issuer_id}' existe déjà.") from exc

    return {
        "issuer_id": data.issuer_id,
        "key_id": key_id,
        "name": data.name.strip(),
        "category": data.category,
        "accreditation_ref": data.accreditation_ref.strip(),
        "academic_tutor": data.academic_tutor.strip(),
        "city": data.city.strip(),
        "public_key_b64": kp.public_key_b64,
        "active": True,
        "created_at": created_at,
    }


def list_issuers(db_path: Path, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    with get_conn(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM issuers").fetchone()[0]
        rows = conn.execute(
            """
            SELECT issuer_id, key_id, name, category, accreditation_ref,
                   academic_tutor, city, public_key_b64, active, created_at
            FROM issuers
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
    items = [{**dict(r), "active": bool(r["active"])} for r in rows]
    return items, total


def create_draft(db_path: Path, data: CredentialDraftCreate, actor: ActorContext) -> dict[str, Any]:
    require_roles(actor, {"scolarite", "admin"}, target_issuer_id=data.issuer_id)
    credential_id = f"ATC-{datetime.now(UTC).year}-{uuid.uuid4().hex[:8].upper()}"
    created_at = _now_iso()

    with get_conn(db_path) as conn:
        issuer = conn.execute(
            "SELECT issuer_id, active FROM issuers WHERE issuer_id = ?",
            (data.issuer_id,),
        ).fetchone()
        if not issuer:
            raise AppError(404, "ISSUER_NOT_FOUND", "Établissement émetteur introuvable.")
        if not issuer["active"]:
            raise AppError(409, "ISSUER_SUSPENDED", "Cet établissement est suspendu.")

        conn.execute(
            """
            INSERT INTO draft_credentials (
                credential_id, issuer_id, document_type, holder_name, birth_date,
                program, mention, graduation_year, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                credential_id,
                data.issuer_id,
                data.document_type,
                data.holder_name.strip(),
                data.birth_date,
                data.program.strip(),
                data.mention.strip(),
                data.graduation_year,
                actor.actor_id,
                created_at,
            ),
        )

    return {
        "credential_id": credential_id,
        "issuer_id": data.issuer_id,
        "document_type": data.document_type,
        "holder_name": data.holder_name.strip(),
        "birth_date": data.birth_date,
        "program": data.program.strip(),
        "mention": data.mention.strip(),
        "graduation_year": data.graduation_year,
        "created_by": actor.actor_id,
        "created_at": created_at,
    }


def list_drafts(
    db_path: Path, actor: ActorContext, limit: int, offset: int
) -> tuple[list[dict[str, Any]], int]:
    require_roles(actor, {"scolarite", "directeur", "admin"})
    with get_conn(db_path) as conn:
        if actor.issuer_id == "*":
            total = conn.execute("SELECT COUNT(*) FROM draft_credentials").fetchone()[0]
            rows = conn.execute(
                """
                SELECT * FROM draft_credentials
                ORDER BY created_at DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        else:
            total = conn.execute(
                "SELECT COUNT(*) FROM draft_credentials WHERE issuer_id = ?",
                (actor.issuer_id,),
            ).fetchone()[0]
            rows = conn.execute(
                """
                SELECT * FROM draft_credentials WHERE issuer_id = ?
                ORDER BY created_at DESC LIMIT ? OFFSET ?
                """,
                (actor.issuer_id, limit, offset),
            ).fetchall()
    return [dict(r) for r in rows], total


def approve_and_seal(
    db_path: Path, credential_id: str, actor: ActorContext, *, enforce_four_eyes: bool = True
) -> dict[str, Any]:
    require_roles(actor, {"directeur", "admin"})

    with get_conn(db_path) as conn:
        draft = conn.execute(
            "SELECT * FROM draft_credentials WHERE credential_id = ?",
            (credential_id,),
        ).fetchone()
        if not draft:
            raise AppError(404, "DRAFT_NOT_FOUND", "Brouillon introuvable ou déjà scellé.")

        require_roles(actor, {"directeur", "admin"}, target_issuer_id=draft["issuer_id"])

        if enforce_four_eyes and draft["created_by"] == actor.actor_id:
            raise AppError(
                403,
                "FOUR_EYES_VIOLATION",
                "Contrôle à 4 yeux : le créateur du brouillon ne peut pas l'approuver lui-même.",
            )

        issuer = conn.execute(
            "SELECT * FROM issuers WHERE issuer_id = ?",
            (draft["issuer_id"],),
        ).fetchone()
        if not issuer or not issuer["active"]:
            raise AppError(409, "ISSUER_SUSPENDED", "Établissement émetteur inactif.")

        issued_at = _now_iso()
        compact_payload = {
            "cid": draft["credential_id"],
            "iss": draft["issuer_id"],
            "dt": draft["document_type"],
            "hn": draft["holder_name"],
            "bd": draft["birth_date"],
            "pr": draft["program"],
            "mn": draft["mention"],
            "gy": int(draft["graduation_year"]),
            "iat": issued_at,
        }
        token = sign_credential_payload(
            key_id=issuer["key_id"],
            payload=compact_payload,
            private_b64=issuer["private_key_b64"],
        )
        p_hash = payload_sha256_hex(compact_payload)

        conn.execute(
            """
            INSERT INTO credential_audit (
                credential_id, issuer_id, key_id, document_type, payload_sha256,
                status, revocation_reason, created_by, approved_by, issued_at, revoked_at
            ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', NULL, ?, ?, ?, NULL)
            """,
            (
                draft["credential_id"],
                draft["issuer_id"],
                issuer["key_id"],
                draft["document_type"],
                p_hash,
                draft["created_by"],
                actor.actor_id,
                issued_at,
            ),
        )
        # Purge immédiate des données nominatives (Loi 2024/017)
        conn.execute(
            "DELETE FROM draft_credentials WHERE credential_id = ?",
            (credential_id,),
        )

    return {
        "credential_id": credential_id,
        "issuer_id": draft["issuer_id"],
        "key_id": issuer["key_id"],
        "payload_sha256": p_hash,
        "token": token,
        "qr_svg": render_qr_svg(token),
        "issued_at": issued_at,
        "approved_by": actor.actor_id,
        "privacy_notice": "Données nominatives purgées du serveur après scellement (Loi n° 2024/017).",
    }


def revoke_credential(
    db_path: Path, credential_id: str, reason: str, actor: ActorContext
) -> dict[str, Any]:
    require_roles(actor, {"directeur", "admin"})
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM credential_audit WHERE credential_id = ?",
            (credential_id,),
        ).fetchone()
        if not row:
            raise AppError(404, "CREDENTIAL_NOT_FOUND", "Titre introuvable dans le journal d'audit.")

        require_roles(actor, {"directeur", "admin"}, target_issuer_id=row["issuer_id"])
        if row["status"] == "REVOKED":
            raise AppError(409, "ALREADY_REVOKED", "Ce titre est déjà révoqué.")

        revoked_at = _now_iso()
        conn.execute(
            """
            UPDATE credential_audit
            SET status = 'REVOKED', revocation_reason = ?, revoked_at = ?
            WHERE credential_id = ?
            """,
            (reason.strip(), revoked_at, credential_id),
        )
    return {
        "credential_id": credential_id,
        "status": "REVOKED",
        "revocation_reason": reason.strip(),
        "revoked_at": revoked_at,
    }


def list_audit(db_path: Path, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    with get_conn(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM credential_audit").fetchone()[0]
        rows = conn.execute(
            """
            SELECT credential_id, issuer_id, key_id, document_type, payload_sha256,
                   status, revocation_reason, created_by, approved_by, issued_at, revoked_at
            FROM credential_audit
            ORDER BY issued_at DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
    return [dict(r) for r in rows], total


def get_crl_bundle(db_path: Path) -> dict[str, Any]:
    with get_conn(db_path) as conn:
        issuers = conn.execute(
            """
            SELECT issuer_id, key_id, name, category, accreditation_ref,
                   academic_tutor, city, public_key_b64, active
            FROM issuers
            """
        ).fetchall()
        revoked = conn.execute(
            """
            SELECT credential_id, issuer_id, revocation_reason, revoked_at
            FROM credential_audit
            WHERE status = 'REVOKED'
            ORDER BY revoked_at DESC
            """
        ).fetchall()
    return {
        "generated_at": _now_iso(),
        "public_keys": {
            r["key_id"]: {**dict(r), "active": bool(r["active"])} for r in issuers
        },
        "revoked_ids": {r["credential_id"]: dict(r) for r in revoked},
    }


def verify_token(db_path: Path, token: str) -> VerifyResponse:
    try:
        env = decode_token(token)
    except (ValueError, TypeError) as exc:
        return VerifyResponse(
            valid=False,
            status="INVALID_FORMAT",
            message=f"Sceau illisible ou corrompu : {exc}",
        )

    with get_conn(db_path) as conn:
        issuer = conn.execute(
            """
            SELECT issuer_id, key_id, name, category, accreditation_ref,
                   academic_tutor, city, public_key_b64, active
            FROM issuers WHERE key_id = ?
            """,
            (env.key_id,),
        ).fetchone()
        if not issuer:
            return VerifyResponse(
                valid=False,
                status="UNKNOWN_KEY",
                message=f"Clé émettrice '{env.key_id}' inconnue dans l'annuaire.",
            )

        if not verify_signature(env, issuer["public_key_b64"]):
            return VerifyResponse(
                valid=False,
                status="INVALID_SIGNATURE",
                message="ALERTE FALSIFICATION : la signature cryptographique Ed25519 est invalide.",
                issuer_name=issuer["name"],
            )

        if not issuer["active"]:
            return VerifyResponse(
                valid=False,
                status="ISSUER_SUSPENDED",
                message="L'agrément de cet établissement est actuellement suspendu.",
                issuer_name=issuer["name"],
                accreditation_ref=issuer["accreditation_ref"],
            )

        p = env.payload
        cid = str(p.get("cid", ""))
        audit = conn.execute(
            "SELECT status, revocation_reason FROM credential_audit WHERE credential_id = ?",
            (cid,),
        ).fetchone()

    payload_out = VerifiedPayloadOut(
        credential_id=cid,
        issuer_id=str(p.get("iss", "")),
        document_type=str(p.get("dt", "")),
        holder_name=str(p.get("hn", "")),
        birth_date=str(p.get("bd", "")),
        program=str(p.get("pr", "")),
        mention=str(p.get("mn", "")),
        graduation_year=int(p.get("gy", 0)),
        issued_at=str(p.get("iat", "")),
    )
    p_hash = payload_sha256_hex(p)

    if audit and audit["status"] == "REVOKED":
        return VerifyResponse(
            valid=False,
            status="REVOKED",
            message="Ce titre a été officiellement révoqué par l'établissement émetteur.",
            payload=payload_out,
            issuer_name=issuer["name"],
            accreditation_ref=issuer["accreditation_ref"],
            academic_tutor=issuer["academic_tutor"],
            revocation_reason=audit["revocation_reason"],
            payload_sha256=p_hash,
        )

    return VerifyResponse(
        valid=True,
        status="VALID",
        message="Titre authentique : signature Ed25519 valide, établissement habilité et non révoqué.",
        payload=payload_out,
        issuer_name=issuer["name"],
        accreditation_ref=issuer["accreditation_ref"],
        academic_tutor=issuer["academic_tutor"],
        payload_sha256=p_hash,
    )


def render_pdf_from_token(db_path: Path, token: str) -> tuple[bytes, str]:
    verification = verify_token(db_path, token)
    if not verification.valid or not verification.payload:
        raise AppError(
            400,
            verification.status,
            f"Impossible d'éditer le PDF : {verification.message}",
        )
    env = decode_token(token)
    with get_conn(db_path) as conn:
        issuer = conn.execute(
            "SELECT * FROM issuers WHERE key_id = ?",
            (env.key_id,),
        ).fetchone()
    if not issuer:
        raise AppError(404, "ISSUER_NOT_FOUND", "Émetteur introuvable.")
    pdf_bytes = render_credential_pdf(
        token=token,
        payload=env.payload,
        issuer=dict(issuer),
        payload_sha256=verification.payload_sha256 or "",
    )
    return pdf_bytes, verification.payload.credential_id
