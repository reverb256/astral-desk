# Astral Desk conventions: smarter than a dial

Date: 2026-12-17. Canadian spelling, en-CA and fr-CA. No em dashes.
Status: design and scaffold, synthetic data only, nothing live.

## Why not just a dial

A dial asks every employee to configure every task from scratch.
That is a settings page, not empowerment. Astral Desk uses
conventions: opinionated packs that work on day one, context rules
that narrow automatically, and work cards that carry proof. The
employee still sets the ceiling and can turn anything down instantly,
without penalty or explanation. Nobody can raise it for them.

Short line: **Pick a pack. Set your ceiling. Approve what matters.**
FR-CA: **Choisissez un profil. Fixez votre plafond. Approuvez ce qui compte.**

## Borrowed conventions, credited honestly

From Omarchy, the opinionated Linux desktop: convention over
configuration, one universal menu, keyboard first, numbered
workspaces by context, complete themes that restyle everything at
once, plain text config with user overrides, hooks at defined
moments, conservative security defaults, no walled garden, data in
ordinary exportable form. We borrow the conventions, not the code
or the brand.

From nixfred and Cognition Mesh public work: work has an owner and
a scope, high-consequence steps are checked before they run, a
different reviewer checks the work, a person approves what matters,
the outcome is accepted with a verifiable history, and what was
learned carries forward. Least privilege, outbound needs an explicit
human word, evaluation before trust, running sanitized demos instead
of slideware. We borrow the governance shape, with our own core
rule on top: augment and empower employees, extra hands, never
replacement, headcount metrics, or individual surveillance.

## Convention packs

Choose one pack per role. It sets sane starting levels per task.
Override any line in plain text config; overrides are yours and
survive updates, defaults are ours and improve with releases.

| Pack | For | Posture |
|---|---|---|
| solo | One person business | Drafts and reminders staged, complaints prepared only |
| front_desk | Reception, intake | Sorting within bounds, replies drafted, outbound off |
| dispatcher | Trades, field service | Intake and records strong, customer words drafted |
| bookkeeper | Records, invoicing support | Preparation strong, money always approved |
| clinic_intake | Health-adjacent intake | Prepare only on records, reminders templated |
| owner | Owner operator | Wider bounds, outbound still off by default |

Outbound is level 0 in every pack. Turning it on is a deliberate,
separate, approved decision with consent ledger and caps first.

## Context rules narrow automatically

Effective level is the narrowest of pack, person ceiling, team
ceiling, organization limits, task risk, data class, and context:
first contact caps at draft, no consent means hands off, outside
business hours caps at draft, amount over cap needs approval,
regulated data caps at prepare. Every resolution returns its
reasons in plain language, so staff can see why the machine
stopped and what would change it. Reasons are shown, never hidden
behind a score.

## One menu, keyboard first

One command menu reaches packs, ceilings, queue, records, consent,
audit, and export. Approval queue keys: approve, edit, refuse,
next, with visible focus and full mouse and touch parity. Workspaces
by context: Intake, Approvals, Records, Consent, Audit. Themes
restyle the whole desk at once, including high contrast and
reduced motion, in both languages. Accessibility target WCAG 2.2 AA.

## Work cards

Every piece of AI work is a card: owner role, task, scope, level,
record pseudonym, parameter hash, epoch, expiry, algorithm.
Lifecycle: assigned, controlled, reviewed, approved, accepted,
remembered. Controlled means consent, suppression, and caps were
checked before anything ran. Reviewed means a different person or
system checked it. Approved means a person approved the exact
parameters; editing voids the approval. Accepted closes the work.
Remembered writes the receipt: hash-chained, exportable, no content,
no personal information. Refusals and edits are tuning data, never
a mark against the employee.

## Records, consent, bilingual, post-quantum, scale

Records encrypt on the client, server stores ciphertext, blind
indexes, consent state, and audit hashes. Consent and suppression
are checked before every send at every level; level 4 never
overrides consent. Every surface ships en-CA and fr-CA together,
same claims, numbers, status, and actions, or it does not ship.
Post-quantum hybrid defaults where Astral controls the protocol:
ML-DSA-65+Ed25519 signatures, ML-KEM-768+X25519 key establishment,
fail closed on classical-only, post-quantum-only, unknown, or
missing identifiers, checked before signature trust. The passkey
root remains classical and that limit is stated plainly. Scale
tiers solo, household, practice, organization, federation share
one trust model; no tier above solo claims production readiness
until tenancy, transactional state, asymmetric keys, audit
checkpointing, and HA blockers close with tests.

## Demo

demo/index.html is a self-contained sanitized demo: pack picker,
context rules with reasons, approval queue with keyboard actions,
work card lifecycle, consent block, bilingual toggle, no network
requests, synthetic records only. It is labelled design demo, not
a live product, with a last-checked date and honest status.
