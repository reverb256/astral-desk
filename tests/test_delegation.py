import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "services" / "delegation"))
from engine import *

def card(level=3):
    return WorkCard("card-1", "front_desk", "reminder_send", "rec-1",
                    level, "reminder:send:level3", "hash-a", epoch=1)

def test_pack_defaults_and_narrowest_wins():
    level, why = resolve_level("intake_sort", pack="front_desk")
    assert level == 3 and "data:workflow" in why  # data class narrows pack 4
    level, _ = resolve_level("intake_sort", pack="front_desk",
                             data_class="public")
    assert level == 4
    level, why = resolve_level("intake_sort", pack="front_desk", person=0,
                               data_class="public")
    assert level == 0 and "person" in why

def test_risk_ceilings_and_context():
    assert resolve_level("draft_reply", risk="money")[0] <= 3
    assert resolve_level("record_prepare", risk="health")[0] == 1
    assert resolve_level("draft_reply", known_contact=False)[0] <= 2
    assert resolve_level("reminder_send", consent=False)[0] == 0
    assert resolve_level("reminder_send", within_hours=False)[0] <= 2
    assert resolve_level("record_prepare", data_class="regulated")[0] == 1

def test_employee_choice_never_raised_by_team():
    level, _ = resolve_level("intake_sort", person=1, team=4,
                             organization=4, data_class="public")
    assert level == 1

def test_work_card_lifecycle_and_receipt():
    c = card()
    c.control_check(consent_ok=True, caps_ok=True)
    c.review("reviewer")
    c.approve("front_desk", "hash-a", epoch=1)
    c.accept("front_desk")
    receipt = c.remember("system")
    assert receipt["stage"] == "remembered"
    assert receipt["alg"] == "ML-DSA-65+Ed25519"
    assert len(receipt["hash"]) == 64

def test_approval_binding_epoch_expiry_and_reviewer():
    c = card(); c.control_check(True, True)
    try:
        c.review("front_desk"); assert False
    except PermissionError: pass
    c.review("reviewer")
    for bad_hash, epoch in (("hash-b", 1), ("hash-a", 2)):
        try:
            c.approve("front_desk", bad_hash, epoch=epoch); assert False
        except PermissionError: pass
    try:
        c.approve("agent", "hash-a", epoch=1); assert False
    except PermissionError: pass

def test_consent_and_caps_block_control():
    for consent, caps in ((False, True), (True, False)):
        c = card()
        try:
            c.control_check(consent, caps); assert False
        except PermissionError: pass

def test_pq_downgrade_denied():
    try:
        WorkCard("c", "owner", "draft_reply", "rec-1", 2,
                 "reply:draft:level2", "h", 1, algorithm="Ed25519")
        assert False
    except PermissionError: pass

def test_queue_decisions_team_summary_only():
    q = ApprovalQueue()
    c = q.add(card()); c.control_check(True, True); c.review("reviewer")
    assert len(q.pending()) == 1
    q.decide("card-1", "refuse", "front_desk")
    summary = q.team_summary()
    assert summary["pending"] == 0
    assert summary["decisions_by_task"] == {"reminder_send": 1}
    assert "front_desk" not in str(summary)

def test_bilingual_level_names():
    for level in range(5):
        assert LEVELS[level]["en-CA"] and LEVELS[level]["fr-CA"]
