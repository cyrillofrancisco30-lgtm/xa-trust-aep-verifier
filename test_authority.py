import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from authority import verify_authority

def pub(k):
    return k.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw).hex()

root, subject = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
ROOT, SUBJ = pub(root), pub(subject)
AT = "2026-12-24T12:00:00Z"

def make(scope, signer=root, subj=SUBJ, after="2027-03-24T00:00:00Z"):
    d = {"version": "xa-trust/delegation/v1", "delegation_id": "dlg_test",
         "issuer": {"id": "root", "pubkey_ed25519": ROOT},
         "subject": {"id": "producer", "pubkey_ed25519": subj},
         "scope": scope, "not_before": "2026-12-24T00:00:00Z",
         "not_after": after, "issued_at": AT}
    b = json.dumps(d, sort_keys=True).encode()
    sig = signer.sign(b"XA-TRUST-DELEGATION-v1\n" + b).hex()
    return b, sig

def check(name, got, want):
    assert got == want, f"{name}: got {got} want {want}"
    print(name, "PASS", got)

b, s = make(["evidence_aep:sign"])
check("valid", verify_authority(b, s, ROOT, SUBJ, "evidence_aep:sign", AT), (True, "ok"))

b, s = make(["manifest:sign"])
check("out_of_scope", verify_authority(b, s, ROOT, SUBJ, "evidence_aep:sign", AT), (False, "out_of_scope"))

b, s = make(["evidence_aep:sign"], after="2026-12-24T06:00:00Z")
check("expired", verify_authority(b, s, ROOT, SUBJ, "evidence_aep:sign", AT), (False, "expired"))

b, s = make(["evidence_aep:sign"])
rev = json.dumps({"version": "xa-trust/revocation/v1", "revoked": [
    {"delegation_id": "dlg_test", "revoked_at": "2026-12-24T06:00:00Z",
     "reason": "test"}]}, sort_keys=True).encode()
rsig = root.sign(b"XA-TRUST-REVOCATION-v1\n" + rev).hex()
check("revoked", verify_authority(b, s, ROOT, SUBJ, "evidence_aep:sign", AT, rev, rsig), (False, "revoked"))

b, s = make(["evidence_aep:sign"], signer=subject, subj=ROOT)
check("self_delegation", verify_authority(b, s, ROOT, ROOT, "evidence_aep:sign", AT), (False, "self_delegation"))
print("ALL PASS")
