# Astral Key zero-knowledge identity

## Passkey root
WebAuthn passkey is the root credential. No passwords, no shared
secrets, no identity documents stored. Recovery is a second passkey or
a printed recovery key held by the holder, never a support-desk reset.
Honest limit: the passkey root itself remains classical, because
authenticators sign with classical algorithms today. Hybrid
post-quantum protection applies where Astral controls the protocol,
token signing as ML-DSA-65+Ed25519 and key establishment as
ML-KEM-768+X25519 by default, fail closed on classical-only,
post-quantum-only, unknown, or missing identifiers. No quantum-proof
claim is made.

## Scoped capability tokens
Short-lived signed tokens carrying only: issuer, subject pseudonym
(pairwise per service), scopes, epoch, expiry, audience. No name,
email, phone, birthdate, document data, or selfie in token, schema,
logs, or backups. Epoch revocation invalidates every token minted
before the bump, per holder or per service.

## Predicate proofs
Prove a fact without revealing the input: over an age threshold,
member of a group, consent granted for a purpose, licence class held,
region is Manitoba. The birthdate or document stays on the holder
device or with the issuer. The signed token carries only the predicate
result, threshold, issuer, and expiry. Sequenced after identity
hardening and conservative legal and privacy review for regulated use.

## Client-side keys
Per-record data keys, wrapped to holder keys derived from passkey PRF
output or a holder passphrase through a memory-hard KDF. Server never
receives unwrapped keys. Key rotation on membership change. Backup is
encrypted export under holder control, restore tested, deletion
tombstones honoured on restore.

## Blind indexes
Lookup without plaintext: HMAC of normalized value under a client-held
index key, truncated, per-field salt. Server can match equality, cannot
read or enumerate values. Rate-limit lookups, pad result sizes where
traffic analysis matters, never index low-entropy fields alone.

## Honest limits
Metadata still exists: timing, record sizes, access patterns. A
compromised client device defeats client-side encryption. Zero
knowledge here means the server and operator cannot read records or
identity inputs, not that no one can infer anything. Claims in public
copy must say exactly that.
