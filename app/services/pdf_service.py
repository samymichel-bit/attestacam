"""Génération d'attestation PDF A4 avec QR code cryptographique intégré."""
from __future__ import annotations

import io
from typing import Any

import segno
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

DOC_TYPE_LABELS = {
    "RELEVE_NOTES": "RELEVÉ OFFICIEL DE NOTES",
    "ATTESTATION_REUSSITE": "ATTESTATION DE RÉUSSITE ACADÉMIQUE",
    "CERTIFICAT_PRO": "CERTIFICAT DE FORMATION PROFESSIONNELLE",
    "INSCRIPTION_ORDRE": "ATTESTATION D'INSCRIPTION À L'ORDRE",
}


def render_qr_svg(token: str) -> str:
    qr = segno.make(token, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", xmldecl=False, scale=4, border=2, dark="#0F5132")
    return buf.getvalue().decode("utf-8")


def render_credential_pdf(
    token: str,
    payload: dict[str, Any],
    issuer: dict[str, Any],
    payload_sha256: str,
) -> bytes:
    buf = io.BytesIO()
    w, h = A4
    c = canvas.Canvas(buf, pagesize=A4)
    c.setTitle(f"AttestaCam - {payload['cid']}")

    # Bandeau tricolore camerounais discret en tete du certificat
    band_w = (w - 28 * mm) / 3.0
    c.setFillColor(colors.HexColor("#0B4F3A"))
    c.rect(14 * mm, h - 17 * mm, band_w, 3 * mm, stroke=0, fill=1)
    c.setFillColor(colors.HexColor("#A8201A"))
    c.rect(14 * mm + band_w, h - 17 * mm, band_w, 3 * mm, stroke=0, fill=1)
    c.setFillColor(colors.HexColor("#D4A017"))
    c.rect(14 * mm + 2 * band_w, h - 17 * mm, band_w, 3 * mm, stroke=0, fill=1)

    # Cadre sobre vert foret & or discret
    c.setStrokeColor(colors.HexColor("#0B4F3A"))
    c.setLineWidth(2.2)
    c.rect(14 * mm, 14 * mm, w - 28 * mm, h - 31 * mm)

    c.setStrokeColor(colors.HexColor("#D4A017"))
    c.setLineWidth(0.7)
    c.rect(17 * mm, 17 * mm, w - 34 * mm, h - 37 * mm)

    # En-tête établissement
    c.setFillColor(colors.HexColor("#0F5132"))
    c.setFont("Helvetica-Bold", 11)
    c.drawCentredString(w / 2, h - 30 * mm, "RÉPUBLIQUE DU CAMEROUN : DOCUMENT SCELLÉ ATTESTACAM")

    c.setFillColor(colors.HexColor("#111827"))
    c.setFont("Helvetica-Bold", 16)
    c.drawCentredString(w / 2, h - 42 * mm, issuer["name"])

    c.setFillColor(colors.HexColor("#4B5563"))
    c.setFont("Helvetica", 9.5)
    c.drawCentredString(
        w / 2,
        h - 49 * mm,
        f"Catégorie : {issuer['category']}  |  Agrément : {issuer['accreditation_ref']}  |  Tutelle : {issuer['academic_tutor']}",
    )

    c.setStrokeColor(colors.HexColor("#0F5132"))
    c.setLineWidth(1)
    c.line(30 * mm, h - 55 * mm, w - 30 * mm, h - 55 * mm)

    # Titre du document
    doc_label = DOC_TYPE_LABELS.get(payload["dt"], payload["dt"])
    c.setFillColor(colors.HexColor("#0F5132"))
    c.setFont("Helvetica-Bold", 18)
    c.drawCentredString(w / 2, h - 72 * mm, doc_label)

    # Corps nominatif
    c.setFillColor(colors.HexColor("#1F2937"))
    c.setFont("Helvetica", 11.5)
    c.drawCentredString(w / 2, h - 90 * mm, "Le présent document certifie que :")

    c.setFont("Helvetica-Bold", 20)
    c.setFillColor(colors.HexColor("#111827"))
    c.drawCentredString(w / 2, h - 103 * mm, payload["hn"].upper())

    c.setFont("Helvetica", 11)
    c.setFillColor(colors.HexColor("#374151"))
    c.drawCentredString(w / 2, h - 113 * mm, f"Né(e) le : {payload['bd']}")

    c.setFont("Helvetica", 11.5)
    c.drawCentredString(w / 2, h - 129 * mm, "a validé avec succès la formation / qualification suivante :")

    c.setFont("Helvetica-Bold", 13.5)
    c.setFillColor(colors.HexColor("#0F5132"))
    c.drawCentredString(w / 2, h - 139 * mm, payload["pr"])

    c.setFont("Helvetica", 11.5)
    c.setFillColor(colors.HexColor("#111827"))
    c.drawCentredString(
        w / 2,
        h - 150 * mm,
        f"Mention : {payload['mn']}   |   Promotion : {payload['gy']}   |   Émis le : {payload['iat'][:10]}",
    )

    # QR Code PNG haute résolution via segno
    qr = segno.make(token, error="m")
    qr_buf = io.BytesIO()
    qr.save(qr_buf, kind="png", scale=6, border=2, dark="#111827")
    qr_buf.seek(0)
    qr_img = ImageReader(qr_buf)
    qr_size = 48 * mm
    c.drawImage(qr_img, 26 * mm, 36 * mm, width=qr_size, height=qr_size)

    # Bloc cryptographique à droite du QR
    tx = 80 * mm
    c.setFillColor(colors.HexColor("#111827"))
    c.setFont("Helvetica-Bold", 10)
    c.drawString(tx, 78 * mm, "VÉRIFICATION CRYPTOGRAPHIQUE HORS-LIGNE (Ed25519 / CBOR)")

    c.setFont("Helvetica", 8.8)
    c.setFillColor(colors.HexColor("#374151"))
    c.drawString(tx, 70 * mm, f"Identifiant du titre : {payload['cid']}")
    c.drawString(tx, 64 * mm, f"Clé émetteur (kid)   : {issuer['key_id']}")
    c.drawString(tx, 58 * mm, f"Empreinte SHA-256    : {payload_sha256[:32]}...")
    c.drawString(tx, 50 * mm, "Scannez ce QR code sur le portail AttestaCam (même sans réseau)")
    c.drawString(tx, 44 * mm, "et vérifiez que le nom affiché à l'écran correspond exactement à ce titre.")

    c.setFont("Helvetica-Oblique", 7.8)
    c.setFillColor(colors.HexColor("#6B7280"))
    c.drawCentredString(
        w / 2,
        22 * mm,
        f"Sceau conforme Loi n° 2010/021 (art. 2) · Minimisation Loi n° 2024/017 · {issuer['city']}, Cameroun",
    )

    c.showPage()
    c.save()
    return buf.getvalue()
