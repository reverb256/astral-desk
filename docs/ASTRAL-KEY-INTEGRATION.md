# Astral Key integration

Astral Desk carries the shared Astral Key proliferation module at
`services/astral_key/astral_key.py`. The same file, unchanged, lives in
sibling services such as Call Centre in a Box. Services differ only by
parameterized configuration, so a fix or a new shape propagates by
copying one file and its tests, not by re-deriving policy per service.

Status: design and scaffold, synthetic data only. Signing in the
reference module is a standard-library HMAC shape for policy testing.
Production uses Astral Key keys with a reviewed JOSE or COSE library
and a reviewed hybrid combiner, and fails closed when the library does
not offer the configured algorithm identifier.

## Shapes

| Shape | Desk use | Key rules |
|---|---|---|
| Guardian invite | Holder invites guardians for recovery or approval under a quorum, for example 2 of 3 | Single use, expiring, scopes limited to `guardian:approve` and `guardian:recover`, pseudonyms only, replay and revocation deny |
| Predicate presentation | Prove over a threshold, group membership, licence class, or region before a record workflow opens | Result and threshold only, bound to verifier nonce and audience, unknown predicates deny, the input never leaves the holder device or issuer |
| Consent receipt | Record sharing, newsletter, and outbound contact consent | Signed, hash-chained, latest unexpired receipt is the state, revocation is a later receipt, unconfigured purposes deny |
| Caller authentication | Phone support without weakening identity | Challenge bound to one call pseudonym, passkey or guardian approval only, caller ID and knowledge questions are not authentication |
| Scoped agent token | One agent role, one record set, one job | Configured scopes only, no wildcards, no admin scope, numeric caps per action, short life, epoch revocation |

## Zero knowledge, no personal information

Every artefact carries pseudonyms, scopes, predicates, consent state,
and hashes. Names, email addresses, phone numbers, birthdates,
document data, selfies, and addresses are rejected recursively at mint
time and at verify time, so a correctly signed token that somehow
carries personal information still denies. Pairwise pseudonyms per
service keep desk records unlinkable from other services by identifier
alone. Metadata still exists, and a compromised holder device defeats
client-side protections. Public copy must say exactly that.

## Post-quantum hybrid algorithm identifiers

Signature identifiers: `ML-DSA-65+Ed25519` by default, with
`ML-DSA-65+ES256` and `ML-DSA-87+Ed25519` available. Key encapsulation
identifiers: `ML-KEM-768+X25519` by default, with `ML-KEM-1024+X25519`
available. Policy is fail closed:

1. An unknown identifier always denies, at mint time and verify time.
2. When `ASTRAL_KEY_REQUIRE_PQ_HYBRID=true` (the default), classical-only
   identifiers such as `Ed25519` or `X25519` deny, and
   post-quantum-only identifiers such as `ML-DSA-65` or `ML-KEM-768`
   deny. Hybrid means both components, so security holds if either holds.
3. Algorithm policy is checked before the signature, so a correctly
   signed downgrade token still denies.
4. Turning the hybrid requirement off is an explicit operator decision
   in configuration, never a silent fallback when a library is missing
   an algorithm. A missing algorithm is an outage, not a downgrade.
5. A missing, classical-only, post-quantum-only, or unknown identifier
   in a token header or key-wrapping record denies before any signature
   or unwrap is trusted.

Honest limit: the WebAuthn passkey root itself remains classical,
because authenticators sign with classical algorithms today. Hybrid
post-quantum protection applies where Astral controls the protocol:
token signing (`ML-DSA-65+Ed25519` by default) and key establishment
(`ML-KEM-768+X25519` by default) after that root. No quantum-proof
claim is made. Tokens, schema, logs, and backups carry no personal
information: pseudonym, scopes, epoch, expiry, and predicate results
only.

## Parameterized configuration

All values come from `config/local.env`, filled from a secret store.
See `config/example.env` for the full list: issuer, audience
(`astral-desk`), hybrid requirement, allowed signature and key
encapsulation identifiers, agent scopes, consent purposes, and
lifetimes for invites, presentations, receipts, caller authentication,
and agent tokens. No agent scopes and no consent purposes are enabled
until the operator configures them. Malformed values raise instead of
guessing.

Example agent scopes for the desk: `records:read`, `records:write`,
`consent:read`, `audit:read`. Example consent purposes:
`records_share`, `newsletter`, `outbound_call`.

## Verification

`python3 -m pytest tests -q` runs the policy tests plus
`tests/test_astral_key.py`, which covers the guardian invite lifecycle,
predicate binding, consent chain and revocation, caller binding,
agent scopes and caps, personal-information rejection, and
post-quantum hybrid fail-closed behaviour including signed downgrades.
Canadian spelling throughout. No em dashes.
