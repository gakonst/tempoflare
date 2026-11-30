#!/usr/bin/env python3
# Check of P256VERIFY (0x100, EIP-7951) in src-tl/exec against pyca
# cryptography. Usage: tests/evm/pc_p256_check.py <pctest binary>
import hashlib, os, random, subprocess, sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, Prehashed
from cryptography.hazmat.primitives import hashes
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
rng = random.Random(int(os.environ.get('PC_SEED', '7')))
def be(x): return x.to_bytes(32, 'big')
OK = be(1)
cases = []
def add(inp, want, gas=10**6): cases.append((gas, inp, want))
for i in range(int(os.environ.get('PC_N', '40'))):
    k = ec.generate_private_key(ec.SECP256R1())
    h = hashlib.sha256(bytes([i]) + os.urandom(8)).digest()
    r, s = decode_dss_signature(k.sign(h, ec.ECDSA(Prehashed(hashes.SHA256()))))
    pub = k.public_key().public_numbers()
    q = be(pub.x) + be(pub.y)
    add(h + be(r) + be(s) + q, OK)
    add(h + be(r) + be(N - s) + q, OK)
    bad = bytearray(h); bad[0] ^= 1
    add(bytes(bad) + be(r) + be(s) + q, b'')
    if i == 0:
        add(h + be(0) + be(s) + q, b'')
        add(h + be(r) + be(0) + q, b'')
        add(h + be(N) + be(s) + q, b'')
        add(h + be(r) + be(N) + q, b'')
        add(h + be(r + N if r + N < 2**256 else N + 1) + be(s) + q, b"")
        add(h + be(r) + be(s) + be(pub.x) + be((pub.y + 1) % P), b'')
        add(h + be(r) + be(s) + be(0) + be(0), b'')
        add(h + be(r) + be(s) + be(pub.x + P if pub.x + P < 2**256 else P) + be(pub.y), b'')
        add((h + be(r) + be(s) + q)[:159], b'')
        add(h + be(r) + be(s) + q + b'\0', b'')
        add(b'', b'')
        cases.append((6899, h + be(r) + be(s) + q, None))
inp = ''.join('256 %d %s\n' % (g, x.hex()) for g, x, _ in cases)
out = subprocess.run([sys.argv[1]], input=inp.encode(), capture_output=True, check=True).stdout.decode().split('\n')
bad = 0
for (g, x, e), line in zip(cases, out):
    st, gu, hx = (line.split(' ') + [''])[:3]
    want = (1, g, '') if e is None else (0, 6900, e.hex())
    if (int(st), int(gu), hx) != want:
        bad += 1
        if bad < 8: print('MISMATCH', x.hex()[:80], '->', line[:80], 'want', want)
print('p256: %d/%d match' % (len(cases) - bad, len(cases)))
sys.exit(1 if bad else 0)

