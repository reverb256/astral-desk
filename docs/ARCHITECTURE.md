# Architecture

## Principle
The operator runs the system without holding the keys to the records.
Identity proves predicates, not identity documents. Records encrypt on
the client. The server stores ciphertext, blind indexes, consent state,
and a hash-chained audit log with no personal information in it.

## Layers
| Layer | Component | Sees plaintext |
|---|---|---|
| Identity | Astral Key: passkey root, scoped tokens, epoch revocation | No |
| Client | Browser or desktop app, WebAuthn, local key wrapping | Yes, holder only |
| Records API | Stateless service, token verify, consent gate | No, ciphertext only |
| Store | Postgres: ciphertext, blind index, consent, audit | No |
| CRM | Twenty self-hosted: pipeline, tasks, non-sensitive fields | Workflow only |
| Call centre | FreeSWITCH, gated telephony MCP, local speech | Call audio in session only |
| Agents | Hermes profiles, scoped tokens per role | Only fields a token unlocks |

## Data classes
1. Public: product names, prices, status. Plaintext anywhere.
2. Workflow: pipeline stage, dates, amounts, owner role. Twenty, no
   names, emails, phones, or notes with personal content.
3. Personal: names, contact details, notes, documents, transcripts.
   Client-side encrypted, blind-indexed, never in Twenty, logs, tokens,
   analytics, or agent prompts by default.
4. Regulated: health information. Out of scope until the applicable
   agreement is signed (Manitoba PHIA information-manager agreement),
   then a separate vault, separate keys, separate retention.

## Record flow
Create: client generates a per-record data key, encrypts fields,
wraps the data key to each authorized holder key, sends ciphertext,
wrapped keys, blind indexes, and a signed consent reference.
Read: holder presents passkey-backed scoped token, server checks scope,
epoch, consent, and audit, returns ciphertext, client decrypts.
Share: holder re-wraps the data key to the recipient public key.
Revoke: epoch bump kills tokens, key rotation re-wraps, old wrapped
keys deleted, audit entry records the act, not the content.
Delete: ciphertext and wrapped keys destroyed, tombstone keeps only a
salted hash and date so backups can prove deletion on restore.

## Agent access
Agents get capability tokens scoped to one job, one record set, one
expiry. Default agent view is workflow data plus redacted summaries the
holder approved. Plaintext personal fields enter an agent session only
when a token scope names that field class, and the audit log records
scope, actor role, record pseudonym, and time, never content.
