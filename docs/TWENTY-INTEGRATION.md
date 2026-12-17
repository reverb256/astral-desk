# Twenty and Postgres integration

Twenty self-hosted is the workflow surface, Postgres is the record
store. Twenty never holds personal-class plaintext.

## Twenty objects (workflow only)
Person pseudonym, Company pseudonym, Opportunity, Task, plus custom
ConsentState, ServiceEngagement, CallSession. Fields: stage, dates,
amounts in CAD, owner role, consent status enum, record pseudonym
linking to the encrypted vault. No email, phone, free-text notes with
personal content, or attachments.

## Sync contract
Vault emits workflow events: record created, consent changed, stage
changed, call completed, each carrying pseudonym, enum values, and
timestamps only. Twenty consumes events, never queries ciphertext.
Stage changes in Twenty emit signed intents back; the vault applies
them only when token scope and consent allow.

## Postgres schema
See db/schema.sql: holders, wrapped_keys, records (ciphertext,
blind indexes), consent_ledger, suppression, audit_chain, tombstones.
Row-level security by holder pseudonym, service role cannot read
ciphertext without a valid token check in the API layer, backups
encrypted, restore test monthly, deletion tombstones replayed.

## Call centre binding
Inbound call: IVR consent prompt, session pseudonym, transcript
encrypted to the record, workflow event to Twenty, agent summary only
from holder-approved redacted text. Outbound and SMS denied by
default behind signed approval and caps, suppression checked first.
