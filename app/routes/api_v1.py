"""Routes REST versionnées /v1/ pour AttestaCam."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from app.core.config import get_settings
from app.core.security import ActorContext, resolve_actor
from app.schemas.models import (
    CredentialDraftCreate,
    DraftOut,
    IssuerCreate,
    IssuerOut,
    PaginatedResponse,
    RevokeRequest,
    SealedCredentialOut,
    VerifyRequest,
    VerifyResponse,
)
from app.services import credential_service
from app.services.seed import get_demo_tokens

router = APIRouter(prefix="/v1")
ActorDep = Annotated[ActorContext, Depends(resolve_actor)]


@router.get("/demo/samples")
def list_demo_samples() -> dict:
    settings = get_settings()
    if not settings.demo_mode:
        return {"demo_mode": False, "samples": []}
    return {"demo_mode": True, "samples": get_demo_tokens()}


@router.get("/issuers", response_model=PaginatedResponse)
def get_issuers(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse:
    db = get_settings().db_file
    items, total = credential_service.list_issuers(db, limit=limit, offset=offset)
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("/issuers", response_model=IssuerOut, status_code=201)
def post_issuer(
    payload: IssuerCreate,
    actor: ActorDep,
) -> IssuerOut:
    db = get_settings().db_file
    created = credential_service.create_issuer(db, payload, actor)
    return IssuerOut(**created)


@router.post("/credentials/draft", response_model=DraftOut, status_code=201)
def post_draft(
    payload: CredentialDraftCreate,
    actor: ActorDep,
) -> DraftOut:
    db = get_settings().db_file
    created = credential_service.create_draft(db, payload, actor)
    return DraftOut(**created)


@router.get("/credentials/drafts", response_model=PaginatedResponse)
def get_drafts(
    actor: ActorDep,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse:
    db = get_settings().db_file
    items, total = credential_service.list_drafts(db, actor, limit=limit, offset=offset)
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("/credentials/{credential_id}/approve", response_model=SealedCredentialOut)
def post_approve(
    credential_id: str,
    actor: ActorDep,
) -> SealedCredentialOut:
    db = get_settings().db_file
    sealed = credential_service.approve_and_seal(db, credential_id, actor)
    return SealedCredentialOut(**sealed)


@router.post("/credentials/{credential_id}/revoke")
def post_revoke(
    credential_id: str,
    payload: RevokeRequest,
    actor: ActorDep,
) -> dict:
    db = get_settings().db_file
    return credential_service.revoke_credential(db, credential_id, payload.reason, actor)


@router.post("/credentials/render-pdf")
def post_render_pdf(payload: VerifyRequest) -> Response:
    db = get_settings().db_file
    pdf_bytes, cid = credential_service.render_pdf_from_token(db, payload.token)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{cid}.pdf"'},
    )


@router.get("/credentials/audit", response_model=PaginatedResponse)
def get_audit(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse:
    db = get_settings().db_file
    items, total = credential_service.list_audit(db, limit=limit, offset=offset)
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/crl")
def get_crl() -> dict:
    db = get_settings().db_file
    return credential_service.get_crl_bundle(db)


@router.post("/verify", response_model=VerifyResponse)
def post_verify(payload: VerifyRequest) -> VerifyResponse:
    db = get_settings().db_file
    return credential_service.verify_token(db, payload.token)
