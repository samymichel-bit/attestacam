"""Données de démonstration réalistes pour AttestaCam (exécutées uniquement si la base est vide)."""
from __future__ import annotations

from pathlib import Path

from app.core.security import ActorContext
from app.repositories.db import get_conn
from app.schemas.models import CredentialDraftCreate, IssuerCreate
from app.services.credential_service import (
    approve_and_seal,
    create_draft,
    create_issuer,
    revoke_credential,
)

# Stockage en mémoire uniquement pour les jetons de démo générés au démarrage en mode démo
_DEMO_TOKENS: list[dict[str, str]] = []


def get_demo_tokens() -> list[dict[str, str]]:
    return list(_DEMO_TOKENS)


def ensure_demo_seed(db_path: Path) -> None:
    with get_conn(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM issuers").fetchone()[0]
    if count > 0:
        return

    admin = ActorContext(actor_id="seed-admin", role="admin", issuer_id="*")
    create_issuer(
        db_path,
        IssuerCreate(
            issuer_id="isp-yde-demo",
            name="Institut Supérieur Polytechnique de Yaoundé (Démo)",
            category="IPES",
            accreditation_ref="MINESUP/IPES/2021-0148",
            academic_tutor="Université de Yaoundé I",
            city="Yaoundé",
        ),
        admin,
    )
    create_issuer(
        db_path,
        IssuerCreate(
            issuer_id="cfp-dla-demo",
            name="Centre de Formation Professionnelle Littoral (Démo)",
            category="MINEFOP",
            accreditation_ref="MINEFOP/SG/DFOP/2022-089",
            academic_tutor="Non applicable (Agrément MINEFOP)",
            city="Douala",
        ),
        admin,
    )

    scol1 = ActorContext(actor_id="scol-isp-yde", role="scolarite", issuer_id="isp-yde-demo")
    dir1 = ActorContext(actor_id="dir-isp-yde", role="directeur", issuer_id="isp-yde-demo")

    d1 = create_draft(
        db_path,
        CredentialDraftCreate(
            issuer_id="isp-yde-demo",
            document_type="ATTESTATION_REUSSITE",
            holder_name="KAMGA TCHOUA Arnaud",
            birth_date="2002-04-19",
            program="Licence Professionnelle Génie Logiciel & Réseaux",
            mention="Très Bien",
            graduation_year=2026,
        ),
        scol1,
    )
    s1 = approve_and_seal(db_path, d1["credential_id"], dir1)

    d2 = create_draft(
        db_path,
        CredentialDraftCreate(
            issuer_id="isp-yde-demo",
            document_type="RELEVE_NOTES",
            holder_name="MBARGA NDONGO Clarisse",
            birth_date="2003-11-02",
            program="Master 1 Cybersécurité & Systèmes Distribués",
            mention="Bien",
            graduation_year=2026,
        ),
        scol1,
    )
    s2 = approve_and_seal(db_path, d2["credential_id"], dir1)
    revoke_credential(
        db_path,
        s2["credential_id"],
        "Erreur matérielle de moyenne détectée après jury rectificatif.",
        dir1,
    )

    _DEMO_TOKENS.clear()
    _DEMO_TOKENS.extend(
        [
            {
                "label": "Titre valide — KAMGA TCHOUA Arnaud (Licence Pro, IPES)",
                "credential_id": s1["credential_id"],
                "token": s1["token"],
            },
            {
                "label": "Titre révoqué — MBARGA NDONGO Clarisse (Jury rectificatif)",
                "credential_id": s2["credential_id"],
                "token": s2["token"],
            },
        ]
    )
