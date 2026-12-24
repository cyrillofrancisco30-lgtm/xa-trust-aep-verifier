import json
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

def _verify(pub_hex, sig_hex, prefix, data):
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    try:
        pub.verify(bytes.fromhex(sig_hex), prefix + data)
        return True
    except InvalidSignature:
        return False

def verify_authority(delegation_bytes, delegation_sig_hex, root_pub_hex,
                     subject_pub_hex, required_scope, signed_at,
                     revocations_bytes=None, revocations_sig_hex=None):
    d = json.loads(delegation_bytes)
    if d.get("version") != "xa-trust/delegation/v1":
        return False, "bad_version"
    if d["issuer"]["pubkey_ed25519"] != root_pub_hex:
        return False, "issuer_not_root"
    if d["subject"]["pubkey_ed25519"] == root_pub_hex:
        return False, "self_delegation"
    if not _verify(root_pub_hex, delegation_sig_hex,
                   b"XA-TRUST-DELEGATION-v1\n", delegation_bytes):
        return False, "bad_delegation_signature"
    if d["subject"]["pubkey_ed25519"] != subject_pub_hex:
        return False, "subject_key_mismatch"
    if required_scope not in d["scope"]:
        return False, "out_of_scope"
    t = _ts(signed_at)
    if t < _ts(d["not_before"]):
        return False, "not_yet_valid"
    if t > _ts(d["not_after"]):
        return False, "expired"
    if revocations_bytes is not None:
        if not _verify(root_pub_hex, revocations_sig_hex,
                       b"XA-TRUST-REVOCATION-v1\n", revocations_bytes):
            return False, "bad_revocation_signature"
        for r in json.loads(revocations_bytes)["revoked"]:
            if r["delegation_id"] == d["delegation_id"] and _ts(r["revoked_at"]) <= t:
                return False, "revoked"
    return True, "ok"
