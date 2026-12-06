"""Primaires cryptographiques AttestaCam : Ed25519 + CBOR canonique + Base64URL."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

TOKEN_PREFIX = "ATC1:"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


@dataclass(frozen=True)
class KeyPair:
    private_b64: str
    public_b64: str

    @property
    def public_key_b64(self) -> str:
        return self.public_b64


def generate_ed25519_keypair() -> KeyPair:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return KeyPair(private_b64=b64url_encode(priv_raw), public_b64=b64url_encode(pub_raw))


def canonical_payload_bytes(payload: dict[str, Any]) -> bytes:
    return cbor2.dumps(payload, canonical=True)


def payload_sha256_hex(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_payload_bytes(payload)).hexdigest()


def sign_credential_payload(
    key_id: str, payload: dict[str, Any], private_b64: str
) -> str:
    """Signe le payload CBOR canonique avec Ed25519 et produit un token ATC1:... compact."""
    priv = Ed25519PrivateKey.from_private_bytes(b64url_decode(private_b64))
    msg = canonical_payload_bytes(payload)
    signature = priv.sign(msg)
    envelope = {
        "v": 1,
        "kid": key_id,
        "p": payload,
        "s": signature,
    }
    raw_cbor = cbor2.dumps(envelope, canonical=True)
    return TOKEN_PREFIX + b64url_encode(raw_cbor)


@dataclass(frozen=True)
class DecodedEnvelope:
    version: int
    key_id: str
    payload: dict[str, Any]
    signature: bytes


def decode_token(token: str) -> DecodedEnvelope:
    cleaned = token.strip()
    if not cleaned.startswith(TOKEN_PREFIX):
        raise ValueError("Préfixe de sceau invalide (attendu ATC1:).")
    encoded = cleaned[len(TOKEN_PREFIX) :]
    if not encoded:
        raise ValueError("Sceau vide.")
    try:
        raw = b64url_decode(encoded)
        envelope = cbor2.loads(raw)
    except Exception as exc:
        raise ValueError("Encodage CBOR/Base64URL corrompu.") from exc

    if type(envelope) is not dict:
        raise TypeError("Structure d'enveloppe invalide.")
    if envelope.get("v") != 1:
        raise ValueError("Version de sceau non prise en charge.")
    kid = envelope.get("kid")
    payload = envelope.get("p")
    sig = envelope.get("s")
    if type(kid) is not str or type(payload) is not dict or type(sig) is not bytes:
        raise TypeError("Champs obligatoires manquants dans l'enveloppe.")
    if len(sig) != 64:
        raise ValueError("Longueur de signature Ed25519 invalide.")
    return DecodedEnvelope(version=1, key_id=kid, payload=payload, signature=sig)


def verify_signature(envelope: DecodedEnvelope, public_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64url_decode(public_b64))
        pub.verify(envelope.signature, canonical_payload_bytes(envelope.payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
