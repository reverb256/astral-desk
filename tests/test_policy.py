import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "services" / "records"))
from policy import *

SECRET = b"synthetic-test-secret"

def test_token_roundtrip_no_pii():
    t = mint_token(SECRET, "holder-123", ["records:read"], epoch=1)
    c = verify_token(SECRET, t, "records:read", current_epoch=1)
    assert c["sub"] == "holder-123"
    assert not (PII_CLAIMS & c.keys())

def test_epoch_revocation():
    t = mint_token(SECRET, "holder-123", ["records:read"], epoch=1)
    try:
        verify_token(SECRET, t, "records:read", current_epoch=2)
        assert False
    except PermissionError: pass

def test_predicate_only():
    t = predicate_token(SECRET, "holder-123", "over_threshold", True, epoch=1)
    c = verify_token(SECRET, t, "predicate:read", current_epoch=1)
    assert c["predicates"] == {"over_threshold": True}

def test_blind_index_matches_without_plaintext():
    a = blind_index(b"k", "email", " Person@Example.invalid ")
    b = blind_index(b"k", "email", "person@example.invalid")
    assert a == b and "person" not in a

def test_consent_and_suppression():
    g = ConsentGate(); g.grant("h1", "newsletter")
    assert g.may_send("h1", "newsletter", "blind1")
    g.suppress("blind1")
    assert not g.may_send("h1", "newsletter", "blind1")
    assert not g.may_send("h2", "newsletter", "blind2")

def test_audit_chain():
    a = AuditChain()
    a.append("agent", "records:read", "rec-1", "read", "ok")
    a.append("holder", "consent:revoke", "rec-1", "revoke", "ok")
    assert a.verify()
    a.entries[0]["action"] = "tampered"
    assert not a.verify()
