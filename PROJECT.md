# PROJECT.md — AttestaCam

- **Projet :** `attestacam` (Prototype #1 — Scellement cryptographique & vérification hors-ligne de diplômes/attestations au Cameroun)
- **Environnement cible :** Local Python 3.13 (`FastAPI` + `SQLite` + PWA vanilla HTML/CSS/JS) / Docker
- **Dossier :** `/home/kay/etude_projets_hacksam/prototypes/attestacam`

## Commandes usuelles
- Installer l'environnement : `/usr/bin/python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`
- Lancer en développement : `make dev` (port `8011`)
- Lancer les tests : `make test` (`.venv/bin/pytest -v`)
- Linter : `make lint` (`.venv/bin/ruff check app tests`)
- Docker : `docker compose up --build`

## Décisions d'architecture durables
1. **Pas de base nominative centrale permanente (Loi n° 2024/017) :** les brouillons nominatifs sont supprimés dès l'approbation ; seul `credential_audit` (hachage SHA-256 + IDs d'audit) reste en base.
2. **Ed25519 + CBOR canonique (`ATC1:...`) :** format binaire compact (~250–320 caractères) lisible dans un QR code imprimable sur papier standard.
3. **Validation 4 yeux obligatoire :** `created_by != approved_by` pour prévenir l'émission unilatérale frauduleuse.
4. **Clés API de démonstration uniquement en mode `ATT_DEMO_MODE=true` :** en production, `ATT_API_KEYS_JSON` doit être fourni explicitement par variables d'environnement et les clés privées des établissements doivent être conservées côté émetteur ou en KMS/HSM.
