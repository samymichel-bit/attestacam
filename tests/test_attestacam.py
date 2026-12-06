"""Tests unitaires et d'intégration complets pour AttestaCam."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.crypto import (
    decode_token,
    generate_ed25519_keypair,
    sign_credential_payload,
    verify_signature,
)
from app.main import create_app
from app.repositories.db import init_db
from app.services.seed import ensure_demo_seed

SCOL_HEADERS = {"X-API-Key": "demo-scolarite-key"}
DIR_HEADERS = {"X-API-Key": "demo-directeur-key"}
OTHER_DIR_HEADERS = {"X-API-Key": "demo-cfp-dir-key"}
ADMIN_HEADERS = {"X-API-Key": "demo-admin-key"}


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_attestacam.db"
    monkeypatch.setenv("ATT_DB_PATH", str(db_file))
    monkeypatch.setenv("ATT_DEMO_MODE", "true")
    get_settings.cache_clear()

    init_db(db_file)
    ensure_demo_seed(db_file)
    app = create_app()
    with TestClient(app) as tc:
        yield tc, db_file
    get_settings.cache_clear()


def test_crypto_sign_verify_and_single_byte_tamper():
    kp1 = generate_ed25519_keypair()
    kp2 = generate_ed25519_keypair()
    payload = {
        "cid": "ATC-2026-TEST01",
        "iss": "isp-yde-demo",
        "dt": "ATTESTATION_REUSSITE",
        "hn": "FOTSO Eric",
        "bd": "2001-05-12",
        "pr": "Licence Info",
        "mn": "Bien",
        "gy": 2026,
        "iat": "2026-12-06T09:00:00+00:00",
    }
    token = sign_credential_payload("k-test-1", payload, kp1.private_b64)
    env = decode_token(token)
    assert verify_signature(env, kp1.public_key_b64) is True
    assert verify_signature(env, kp2.public_key_b64) is False

    # Altération d'un caractère au milieu du token
    mid = len(token) // 2
    flipped = "B" if token[mid] != "B" else "C"
    tampered = token[:mid] + flipped + token[mid + 1 :]
    try:
        env_bad = decode_token(tampered)
        assert verify_signature(env_bad, kp1.public_key_b64) is False
    except ValueError:
        pass


def test_health_and_paginated_issuers(client):
    tc, _ = client
    r = tc.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    ri = tc.get("/v1/issuers?limit=1&offset=0")
    assert ri.status_code == 200
    body = ri.json()
    assert body["total"] >= 2
    assert len(body["items"]) == 1


def test_four_eyes_and_privacy_purge_loi_2024_017(client):
    tc, db_file = client
    # 1. Scolarité crée un brouillon
    r_draft = tc.post(
        "/v1/credentials/draft",
        headers=SCOL_HEADERS,
        json={
            "issuer_id": "isp-yde-demo",
            "document_type": "ATTESTATION_REUSSITE",
            "holder_name": "NGAH ESSOMBA Mireille",
            "birth_date": "2003-02-14",
            "program": "Master Data Science",
            "mention": "Très Bien",
            "graduation_year": 2026,
        },
    )
    assert r_draft.status_code == 201
    cid = r_draft.json()["credential_id"]

    # 2. Scolarité ne peut pas approuver (403)
    r_forbidden = tc.post(f"/v1/credentials/{cid}/approve", headers=SCOL_HEADERS)
    assert r_forbidden.status_code == 403

    # 3. Directeur d'un autre IPES ne peut pas approuver (403 scope)
    r_other = tc.post(f"/v1/credentials/{cid}/approve", headers=OTHER_DIR_HEADERS)
    assert r_other.status_code == 403

    # 4. Directeur de l'établissement approuve
    r_seal = tc.post(f"/v1/credentials/{cid}/approve", headers=DIR_HEADERS)
    assert r_seal.status_code == 200
    sealed = r_seal.json()
    assert sealed["token"].startswith("ATC1:")
    assert "<svg" in sealed["qr_svg"]

    # 5. Vérifier que le nom et la date de naissance ont été purgés de SQLite (Loi 2024/017)
    with sqlite3.connect(db_file) as conn:
        drafts_count = conn.execute(
            "SELECT COUNT(*) FROM draft_credentials WHERE credential_id = ?", (cid,)
        ).fetchone()[0]
        assert drafts_count == 0
        audit_row = conn.execute(
            "SELECT * FROM credential_audit WHERE credential_id = ?", (cid,)
        ).fetchone()
        assert audit_row is not None
        assert "NGAH ESSOMBA" not in str(audit_row)

    # 6. Vérification publique gratuite
    r_ver = tc.post("/v1/verify", json={"token": sealed["token"]})
    assert r_ver.status_code == 200
    ver = r_ver.json()
    assert ver["valid"] is True
    assert ver["status"] == "VALID"
    assert ver["payload"]["holder_name"] == "NGAH ESSOMBA Mireille"

    # 7. Génération PDF avec QR code
    r_pdf = tc.post("/v1/credentials/render-pdf", json={"token": sealed["token"]})
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"] == "application/pdf"
    assert r_pdf.content.startswith(b"%PDF-")

    # 8. Révocation et re-vérification
    r_rev = tc.post(
        f"/v1/credentials/{cid}/revoke",
        headers=DIR_HEADERS,
        json={"reason": "Test de révocation après erreur de saisie."},
    )
    assert r_rev.status_code == 200

    r_ver2 = tc.post("/v1/verify", json={"token": sealed["token"]})
    assert r_ver2.status_code == 200
    assert r_ver2.json()["valid"] is False
    assert r_ver2.json()["status"] == "REVOKED"


def test_unauthorized_draft_rejected(client):
    tc, _ = client
    r = tc.post(
        "/v1/credentials/draft",
        json={
            "issuer_id": "isp-yde-demo",
            "document_type": "CERTIFICAT_PRO",
            "holder_name": "Test Anonyme",
            "birth_date": "2000-01-01",
            "program": "Test",
            "mention": "Bien",
            "graduation_year": 2026,
        },
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "UNAUTHORIZED"
