"""Schémas Pydantic v2 pour l'API AttestaCam."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class IssuerCreate(BaseModel):
    issuer_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-z0-9-]+$")
    name: str = Field(..., min_length=3, max_length=160)
    category: Literal["IPES", "MINEFOP", "ORDRE", "ENTREPRISE"]
    accreditation_ref: str = Field(..., min_length=3, max_length=120)
    academic_tutor: str = Field(default="Non applicable", max_length=120)
    city: str = Field(default="Yaoundé", max_length=64)


class IssuerOut(BaseModel):
    issuer_id: str
    key_id: str
    name: str
    category: str
    accreditation_ref: str
    academic_tutor: str
    city: str
    public_key_b64: str
    active: bool
    created_at: str


class CredentialDraftCreate(BaseModel):
    issuer_id: str = Field(..., min_length=3, max_length=64)
    document_type: Literal["RELEVE_NOTES", "ATTESTATION_REUSSITE", "CERTIFICAT_PRO", "INSCRIPTION_ORDRE"]
    holder_name: str = Field(..., min_length=2, max_length=140)
    birth_date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    program: str = Field(..., min_length=2, max_length=160)
    mention: str = Field(default="Bien", min_length=2, max_length=60)
    graduation_year: int = Field(..., ge=1990, le=2050)


class DraftOut(BaseModel):
    credential_id: str
    issuer_id: str
    document_type: str
    holder_name: str
    birth_date: str
    program: str
    mention: str
    graduation_year: int
    created_by: str
    created_at: str


class SealedCredentialOut(BaseModel):
    credential_id: str
    issuer_id: str
    key_id: str
    payload_sha256: str
    token: str
    qr_svg: str
    issued_at: str
    approved_by: str
    privacy_notice: str


class RevokeRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=240)


class VerifyRequest(BaseModel):
    token: str = Field(..., min_length=10, max_length=4096)


class VerifiedPayloadOut(BaseModel):
    credential_id: str
    issuer_id: str
    document_type: str
    holder_name: str
    birth_date: str
    program: str
    mention: str
    graduation_year: int
    issued_at: str


class VerifyResponse(BaseModel):
    valid: bool
    status: Literal[
        "VALID",
        "INVALID_FORMAT",
        "UNKNOWN_KEY",
        "INVALID_SIGNATURE",
        "REVOKED",
        "ISSUER_SUSPENDED",
    ]
    message: str
    payload: VerifiedPayloadOut | None = None
    issuer_name: str | None = None
    accreditation_ref: str | None = None
    academic_tutor: str | None = None
    revocation_reason: str | None = None
    payload_sha256: str | None = None


class AuditItemOut(BaseModel):
    credential_id: str
    issuer_id: str
    key_id: str
    document_type: str
    payload_sha256: str
    status: str
    revocation_reason: str | None
    created_by: str
    approved_by: str
    issued_at: str
    revoked_at: str | None


class PaginatedResponse(BaseModel):
    items: list
    total: int
    limit: int
    offset: int
