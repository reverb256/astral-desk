"""Reference policy shapes: tokens, predicates, consent, audit.

Standard library only, synthetic data only. Production signing uses
Astral Key keys and a reviewed JOSE or COSE library; production record
encryption uses age or libsodium. This module proves the shapes and
the deny-by-default rules, it is not production cryptography.
"""
import hashlib, hmac, json, time

PII_CLAIMS = {"name","email","phone","birthdate","document","selfie","address"}

def mint_token(secret: bytes, pseudonym: str, scopes, epoch: int,
               ttl: int = 900, predicates=None, now=None) -> str:
    now = int(now or time.time())
    claims = {"sub": pseudonym, "scopes": sorted(scopes), "epoch": epoch,
              "iat": now, "exp": now + ttl,
              "predicates": predicates or {}}
    assert not (PII_CLAIMS & claims.keys())
    body = json.dumps(claims, sort_keys=True).encode()
    sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return body.hex() + "." + sig

def verify_token(secret: bytes, token: str, required_scope: str,
                 current_epoch: int, now=None) -> dict:
    now = int(now or time.time())
    body_hex, sig = token.split(".", 1)
    body = bytes.fromhex(body_hex)
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise PermissionError("bad signature")
    claims = json.loads(body)
    if claims["exp"] < now: raise PermissionError("expired")
    if claims["epoch"] != current_epoch: raise PermissionError("revoked epoch")
    if required_scope not in claims["scopes"]:
        raise PermissionError("missing scope")
    if PII_CLAIMS & claims.keys(): raise PermissionError("pii in token")
    return claims

def predicate_token(secret, pseudonym, predicate, result: bool, epoch):
    """Predicate-only proof: result and threshold, never the input."""
    return mint_token(secret, pseudonym, ["predicate:read"], epoch,
                      predicates={predicate: bool(result)})

def blind_index(index_key: bytes, field: str, value: str) -> str:
    normalized = value.strip().casefold()
    return hmac.new(index_key, f"{field}:{normalized}".encode(),
                    hashlib.sha256).hexdigest()[:32]

class ConsentGate:
    def __init__(self): self.grants = {}; self.suppressed = set()
    def grant(self, pseudonym, purpose): self.grants[(pseudonym, purpose)] = True
    def revoke(self, pseudonym, purpose): self.grants.pop((pseudonym, purpose), None)
    def suppress(self, blind): self.suppressed.add(blind)
    def may_send(self, pseudonym, purpose, blind) -> bool:
        if blind in self.suppressed: return False
        return bool(self.grants.get((pseudonym, purpose)))

class AuditChain:
    def __init__(self): self.entries = []; self.prev = "genesis"
    def append(self, actor_role, scope, record_pseudonym, action, result):
        entry = {"actor": actor_role, "scope": scope,
                 "record": record_pseudonym, "action": action,
                 "result": result, "prev": self.prev}
        blob = json.dumps(entry, sort_keys=True).encode()
        entry["hash"] = hashlib.sha256(blob).hexdigest()
        self.prev = entry["hash"]; self.entries.append(entry)
        return entry
    def verify(self) -> bool:
        prev = "genesis"
        for e in self.entries:
            if e["prev"] != prev: return False
            blob = json.dumps({k: e[k] for k in
                ("actor","scope","record","action","result","prev")},
                sort_keys=True).encode()
            if hashlib.sha256(blob).hexdigest() != e["hash"]: return False
            prev = e["hash"]
        return True
