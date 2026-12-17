# Compliance safeguards

Not legal advice. Conservative defaults, qualified review before
regulated use.

## CASL (Canada anti-spam)
Consent ledger per recipient and purpose: basis, source, date, exact
wording shown, expiry where applicable. Suppression checked before
every send, unsubscribe free, honoured without delay and no later
than 10 business days, sender identification and a valid non-home
mailing address in every commercial message. Conspicuous-publication
basis only with contemporaneous evidence and role relevance, and never
against a published refusal. Outbound denied by default, signed
approval, caps.

## PHIA (Manitoba health information)
Health content out of scope until an information-manager agreement is
signed. No personal health identification numbers in Astral Desk, ever,
in any field, log, transcript, or prompt. Regulated vault separate
keys, separate retention, access logging per record.

## Recording and calls
Recording announced, explicit consent captured as a signed consent
record, decline continues unrecorded. Synthetic voices disclosed.
Transcripts are personal-class records, encrypted, retention default
30 days, holder-configurable, deletion tombstoned.

## Privacy by design
Data minimization, purpose binding in token scopes, retention defaults
per class, export and deletion for the holder, breach playbook assumes
ciphertext-only exposure and still notifies on metadata risk. Canadian
data residency by self-hosting choice, stated plainly in client terms.

## Audit
Hash-chained append-only log: actor role, scope, record pseudonym,
action, result, time. No personal content, no tokens, no keys.
Verification job recomputes the chain and alerts on gaps.
