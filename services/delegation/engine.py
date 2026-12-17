"""Smarter-than-a-dial delegation for Astral Desk.

Convention packs (opinionated defaults, text overrides), context rules,
and work cards with a verifiable lifecycle. Standard library only,
synthetic data only. Production signing uses Astral Key hybrid
post-quantum defaults and fails closed on downgrade; this reference
proves policy shapes, it is not production cryptography.

Core rule: augment and empower employees, extra hands, never
replacement, headcount metrics, or individual surveillance.
"""
import hashlib, hmac, json, time

LEVELS = {
    0: {"en-CA": "Hands off", "fr-CA": "Sans intervention"},
    1: {"en-CA": "Prepare", "fr-CA": "Préparer"},
    2: {"en-CA": "Draft", "fr-CA": "Rédiger"},
    3: {"en-CA": "Act with approval", "fr-CA": "Agir avec approbation"},
    4: {"en-CA": "Act within bounds", "fr-CA": "Agir dans les limites"},
}

# Risk ceilings: level 4 never for these classes, in code.
RISK_CEILINGS = {
    "money": 3, "legal": 2, "health": 1, "first_contact": 2,
    "irreversible": 2, "regulated": 1, "routine": 4,
    "customer_facing": 3, "internal": 4,
}
DATA_CLASS_CEILINGS = {"public": 4, "workflow": 3, "personal": 2, "regulated": 1}

# Opinionated convention packs: choose a pack, override in text config.
# A pack is a starting posture per role, never a productivity lever.
PACKS = {
    "solo": {"intake_sort": 3, "draft_reply": 2, "reminder_send": 3,
             "record_prepare": 2, "complaint_reply": 1, "outbound": 0},
    "front_desk": {"intake_sort": 4, "draft_reply": 2, "reminder_send": 3,
                   "record_prepare": 2, "complaint_reply": 1, "outbound": 0},
    "dispatcher": {"intake_sort": 4, "draft_reply": 2, "reminder_send": 3,
                   "record_prepare": 3, "complaint_reply": 1, "outbound": 0},
    "bookkeeper": {"intake_sort": 3, "draft_reply": 2, "reminder_send": 3,
                   "record_prepare": 2, "complaint_reply": 1, "outbound": 0},
    "clinic_intake": {"intake_sort": 2, "draft_reply": 1, "reminder_send": 3,
                      "record_prepare": 1, "complaint_reply": 1, "outbound": 0},
    "owner": {"intake_sort": 4, "draft_reply": 3, "reminder_send": 3,
              "record_prepare": 3, "complaint_reply": 2, "outbound": 0},
}

PQ_SIGNATURE = "ML-DSA-65+Ed25519"
PQ_KEM = "ML-KEM-768+X25519"
PII_KEYS = {"name", "email", "phone", "birthdate", "document", "selfie", "address"}


def resolve_level(task, pack="front_desk", person=None, team=None,
                  organization=None, risk="routine", data_class="workflow",
                  known_contact=True, amount_cad=0, amount_cap_cad=0,
                  within_hours=True, consent=True, overrides=None):
    """Effective level is the narrowest applicable rule, with reasons.

    Returns (level, reasons). Reducing is instant; nothing here can
    raise a level above the employee's own choice.
    """
    reasons = []
    base = (overrides or {}).get(task, PACKS[pack].get(task, 1))
    candidates = [("pack:" + pack, base)]
    if person is not None:
        candidates.append(("person", person))
    if team is not None:
        candidates.append(("team", team))
    if organization is not None:
        candidates.append(("organization", organization))
    candidates.append(("risk:" + risk, RISK_CEILINGS.get(risk, 1)))
    candidates.append(("data:" + data_class,
                       DATA_CLASS_CEILINGS.get(data_class, 1)))
    if not known_contact:
        candidates.append(("first_contact", RISK_CEILINGS["first_contact"]))
    if amount_cap_cad and amount_cad > amount_cap_cad:
        candidates.append(("amount_over_cap", 3))
    if not within_hours:
        candidates.append(("outside_hours", 2))
    if not consent:
        candidates.append(("no_consent", 0))
    level = min(v for _, v in candidates)
    reasons = [name for name, v in candidates if v == level]
    return level, reasons


class WorkCard:
    """One piece of AI work: owner, scope, review, approval, receipt.

    Lifecycle: assigned, controlled, reviewed, approved, accepted,
    remembered. Outbound or customer-facing work cannot skip approval.
    Content never enters the card, only pseudonyms and hashes.
    """
    STAGES = ("assigned", "controlled", "reviewed", "approved",
              "accepted", "remembered")

    def __init__(self, card_id, owner_role, task, record_pseudonym,
                 level, scope, params_hash, epoch, expires_at=None,
                 algorithm=PQ_SIGNATURE):
        if algorithm != PQ_SIGNATURE:
            raise PermissionError("PQ hybrid required, denied: " + str(algorithm))
        self.card_id, self.owner_role, self.task = card_id, owner_role, task
        self.record = record_pseudonym
        self.level, self.scope, self.params_hash = level, scope, params_hash
        self.epoch, self.algorithm = epoch, algorithm
        self.expires_at = expires_at or int(time.time()) + 3600
        self.stage = "assigned"
        self.history = [("assigned", owner_role)]

    def _advance(self, stage, actor_role):
        if self.STAGES.index(stage) != self.STAGES.index(self.stage) + 1:
            raise PermissionError(f"cannot move {self.stage} to {stage}")
        self.stage = stage
        self.history.append((stage, actor_role))

    def control_check(self, consent_ok, caps_ok):
        if not consent_ok:
            raise PermissionError("consent or suppression blocks this card")
        if not caps_ok:
            raise PermissionError("cap exhausted for this scope")
        self._advance("controlled", "policy")

    def review(self, reviewer_role):
        if reviewer_role == self.owner_role:
            raise PermissionError("reviewer must differ from owner")
        self._advance("reviewed", reviewer_role)

    def approve(self, approver_role, params_hash, epoch, now=None):
        now = int(now or time.time())
        if params_hash != self.params_hash:
            raise PermissionError("approval bound to exact parameters; edit voids it")
        if epoch != self.epoch:
            raise PermissionError("epoch revoked; approval denied")
        if now > self.expires_at:
            raise PermissionError("approval window expired")
        if self.level >= 3 and approver_role == "agent":
            raise PermissionError("a person approves what matters")
        self._advance("approved", approver_role)

    def accept(self, actor_role):
        self._advance("accepted", actor_role)

    def remember(self, actor_role):
        self._advance("remembered", actor_role)
        return self.receipt()

    def receipt(self):
        body = {"card": self.card_id, "task": self.task, "level": self.level,
                "scope": self.scope, "record": self.record,
                "stage": self.stage, "alg": self.algorithm,
                "history": self.history}
        assert not (PII_KEYS & body.keys())
        body["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()).hexdigest()
        return body


class ApprovalQueue:
    """Keyboard-first queue: approve, edit, refuse. Refusal is data."""
    def __init__(self, consent_gate=None):
        self.cards = {}
        self.consent_gate = consent_gate
        self.decisions = []

    def add(self, card):
        self.cards[card.card_id] = card
        return card

    def pending(self):
        return [c for c in self.cards.values() if c.stage == "reviewed"]

    def decide(self, card_id, decision, actor_role, params_hash=None,
               epoch=None):
        card = self.cards[card_id]
        if decision == "approve":
            card.approve(actor_role, params_hash or card.params_hash,
                         card.epoch if epoch is None else epoch)
        elif decision in ("edit", "refuse"):
            card.stage = "assigned"  # edit voids approval; refuse reassigns
            card.history.append((decision, actor_role))
        else:
            raise ValueError("unknown decision: " + decision)
        self.decisions.append({"card": card_id, "decision": decision,
                                "actor": actor_role, "task": card.task})
        return card

    def team_summary(self):
        """Team-level only. No per-person metrics, ever."""
        by_task = {}
        for d in self.decisions:
            by_task[d["task"]] = by_task.get(d["task"], 0) + 1
        return {"decisions_by_task": by_task,
                "pending": len(self.pending())}
