# Astral Desk

Customer management and records where the server cannot read the records.
Gestion de la clientèle et des dossiers, sans que le serveur puisse lire les dossiers.

Open source, generalized, parameterized, free-tier or self-hosted only.
Canadian spelling. No em dashes.

Astral Desk is a full customer management and records suite where the server is blind:
Astral Key passkey identity, scoped capability tokens, predicate-only
proofs, client-side encrypted records, blind indexes for lookup, Twenty
CRM as the non-sensitive workflow surface, Postgres as the encrypted
record store, call centre consent and audit built in.

Status: design and scaffold, synthetic data only. No live client data.
Production cryptography must use a reviewed library (age or libsodium
XChaCha20-Poly1305, WebAuthn passkeys); the reference code here proves
the policy, token, consent, and audit shapes with the standard library.

## Quick start (dry run)
1. Copy config/example.env to config/local.env, fill from secret store.
2. python3 -m pytest tests -q
3. Read docs/PRODUCT.md (EN-CA and FR-CA), docs/ARCHITECTURE.md,
   docs/ZERO-KNOWLEDGE.md, docs/COMPLIANCE.md, docs/TWENTY-INTEGRATION.md,
   docs/ASTRAL-KEY-INTEGRATION.md, docs/CONVENTIONS.md, demo/index.html.

Astral Key proliferation: `services/astral_key/` is the shared module,
copied unchanged into sibling services and differentiated only by
parameterized configuration. Guardian invites, predicate presentations,
consent receipts, caller authentication, and scoped agent tokens, with
no personal information in any artefact and post-quantum hybrid
algorithm identifiers that fail closed. See
docs/ASTRAL-KEY-INTEGRATION.md, docs/CONVENTIONS.md, demo/index.html.

## Smarter than a dial
Convention packs per role, context rules that narrow automatically
with plain-language reasons, one keyboard-first menu, and work cards
(assigned, controlled, reviewed, approved, accepted, remembered)
with hash-chained receipts. Pick a pack, set your ceiling, approve
what matters. See docs/CONVENTIONS.md and demo/index.html.

## Licence
MIT. Contributions: CONTRIBUTING.md. Security: SECURITY.md.

## English (en-CA)
Astral Desk is part of the MapleSpike citizen-led accountability product
system, beside Quill and Astral Key. Identity proves predicates, not
identity documents. Records encrypt on the client. The operator stores
ciphertext, blind indexes, consent state, and a hash-chained audit log.
Metadata still exists, and a compromised client device defeats
client-side encryption. Status: design and scaffold, synthetic data only.

## Français (fr-CA)
Astral Desk fait partie du système de produits MapleSpike axé sur la
reddition de comptes citoyenne, aux côtés de Quill et d'Astral Key.
L'identité prouve des prédicats, pas des pièces d'identité. Les dossiers
sont chiffrés sur l'appareil de la personne. L'exploitant conserve du
texte chiffré, des index aveugles, l'état des consentements et un journal
d'audit chaîné par hachage. Les métadonnées existent toujours, et un
appareil compromis contourne le chiffrement côté client. État : conception
et squelette, données synthétiques seulement.
