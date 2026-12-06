# AttestaCam : Scellement cryptographique et vérification hors-ligne de diplômes

[![CI : AttestaCam](https://github.com/samymichel-bit/attestacam/actions/workflows/ci.yml/badge.svg)](https://github.com/samymichel-bit/attestacam/actions/workflows/ci.yml)
![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

Prototype d'ingénierie appliquée (Cameroun) permettant aux **Instituts Privés d'Enseignement Supérieur (IPES)**, centres de formation agréés **MINEFOP** et ordres professionnels de sceller leurs relevés et attestations via **Ed25519 + CBOR** dans un QR code vérifiable gratuitement et hors-ligne : **sans stocker de base de données nominative centrale** (minimisation conforme à la **Loi n° 2024/017**).

## Points forts techniques
- **Cryptographie asymétrique Ed25519 + CBOR canonique (`ATC1:...`)** : toute modification d'un seul octet du document ou du QR code est détectée immédiatement.
- **Zéro stockage nominatif permanent** : dès que la validation à 4 yeux (`scolarité` $\rightarrow$ `directeur`) scelle le titre, l'identité du titulaire est purgée de SQLite ; seul un journal d'audit anonymisé (SHA-256) est conservé.
- **Vérification publique gratuite** : aucune création de compte requise pour les recruteurs ; cache local Service Worker (`sw.js`) pour la liste de révocation (CRL) et les clés publiques.
- **Édition PDF A4 officielle** avec QR code haute densité (`segno` + `reportlab`), mention de l'agrément MINESUP/MINEFOP et tutelle académique.

## Prérequis
- Python 3.13+ (ou Docker + Docker Compose)

## Installation et lancement en local

```bash
git clone https://github.com/samymichel-bit/attestacam.git
cd attestacam
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
make dev
```

L'interface web et l'API OpenAPI sont accessibles sur :
- Interface Web / PWA : `http://127.0.0.1:8011/`
- Documentation Swagger : `http://127.0.0.1:8011/docs`
- Santé du service : `http://127.0.0.1:8011/health`

## Tests et qualité

```bash
make lint   # ruff check app tests
make test   # pytest -v
```

## Variables d'environnement principales (`.env`)
| Variable | Défaut | Description |
| :--- | :--- | :--- |
| `ATT_DEMO_MODE` | `true` | Pré-charge 2 établissements de démo et active les clés API de test |
| `ATT_DB_PATH` | `./data/attestacam.db` | Chemin de la base SQLite |
| `ATT_API_KEYS_JSON` | `""` | Obligatoire si `ATT_DEMO_MODE=false` (`{clé: {actor_id, role, issuer_id}}`) |
| `ATT_CORS_ORIGINS` | `http://localhost:8011,...` | Origines autorisées |

## Déploiement Docker

```bash
docker compose up --build -d
```

## Architecture
Voir [`docs/SPEC.md`](./docs/SPEC.md) et [`PROJECT.md`](./PROJECT.md).

## Licence
Distribué sous licence MIT. Voir [`LICENSE`](./LICENSE).
