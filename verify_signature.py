import os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(open("keys/ed25519.pub").read().strip()))
src, sigfile = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()
sig = bytes.fromhex(open(sigfile).read().strip())
msg = b"XA-TRUST-EVIDENCE-v1\n" + os.path.basename(src).encode() + b"\n" + data
try:
    pub.verify(sig, msg); print("OK assinatura valida:", src)
except InvalidSignature:
    print("FAIL assinatura invalida:", src); sys.exit(1)
