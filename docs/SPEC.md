# Spécification Technique : AttestaCam (Prototype v1)

## 1. Problème résolu
Au Cameroun, la plateforme interministérielle MINESUP–MINFOPRA (lancée en octobre 2024) couvre l'authentification des diplômes publics pour la Fonction publique, mais laisse un vide opérationnel pour les **~350 Instituts Privés d'Enseignement Supérieur (IPES)**, les centres de formation professionnelle agréés **MINEFOP**, les ordres professionnels et les attestations intermédiaires (relevés de notes, attestations de scolarité ou de stage).

AttestaCam permet à un établissement d'émettre des titres scellés cryptographiquement dans un QR code compact, **vérifiables hors-ligne en 2 secondes**, sans stocker de base de données nominative permanente sur un serveur central (minimisation des données imposée par la **Loi n° 2024/017**).

## 2. Utilisateurs & Rôles
| Rôle | Permissions | Exemple d'acteur |
| :--- | :--- | :--- |
| `public` (anonyme) | Vérifier un token `ATC1:...`, télécharger le PDF d'un token valide, consulter l'annuaire des clés publiques et la CRL. | Recruteur, DRH, banque, ambassade |
| `scolarite` | Créer un brouillon d'attestation (`draft`). Ne peut pas approuver son propre brouillon. | Agent de scolarité IPES |
| `directeur` | Approuver un brouillon créé par un autre acteur (validation 4 yeux), révoquer un titre émis. | Directeur académique / Doyen |
| `admin` | Enregistrer de nouveaux établissements émetteurs, gérer les statuts d'habilitation. | Administrateur système |

## 3. Flux cryptographique & Règle de confidentialité
1. **Brouillon (`POST /v1/credentials/draft`) :** L'agent `scolarite` saisit les données du diplômé (`holder_name`, `birth_date`, `program`, `mention`, `graduation_year`, `document_type`). Le brouillon reste en attente.
2. **Validation à 4 yeux (`POST /v1/credentials/{id}/approve`) :** Un acteur distinct (`approved_by != created_by`) avec rôle `directeur` ou `admin` signe le payload canonique **CBOR** (`cbor2.dumps(..., canonical=True)`) avec la clé privée **Ed25519** de l'établissement.
3. **Purge immédiate des données nominatives :** Dès l'approbation, la ligne de brouillon contenant le nom et la date de naissance est **supprimée de la base SQLite**. Seule une trace d'audit anonyme (`credential_id`, `issuer_id`, `payload_sha256`, `created_by`, `approved_by`, `issued_at`, `status`) est conservée.
4. **Format du sceau (`ATC1:...`) :**
   - Enveloppe CBOR `{ "v": 1, "kid": "<issuer_key_id>", "p": <payload>, "s": <signature_64_octets> }` encodée en `base64url` sans padding, préfixée par `ATC1:`.
5. **Vérification (`POST /v1/verify` ou hors-ligne via CRL cachée) :**
   - Décodage CBOR, contrôle mathématique Ed25519 via la clé publique de l'émetteur, vérification du statut de révocation (CRL) et du statut d'agrément MINESUP/MINEFOP de l'établissement.
   - Toute modification d'un seul octet du token ou du nom échoue immédiatement (`INVALID_SIGNATURE`).

## 4. Critères d'acceptation vérifiables
- Un token valide retourne `valid=true` avec l'identité scellée et les métadonnées d'agrément.
- Toute altération d'un octet du token retourne `valid=false` (`INVALID_SIGNATURE`).
- Le même `actor_id` ne peut pas créer puis approuver le même brouillon (`403 FOUR_EYES_VIOLATION`).
- Après approbation, aucune table SQLite ne contient le nom ou la date de naissance du diplômé.
- La révocation d'un `credential_id` invalide immédiatement la vérification suivante (`REVOKED`).
- La génération PDF (`POST /v1/credentials/render-pdf`) produit un document PDF valide intégrant le QR code du token.
