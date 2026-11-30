#!/usr/bin/env python3
# Differential check of the ecrecover (0x01) and bn254 (0x06-0x08) precompiles
# in src-tl/exec against py_ecc and coincurve.
# Usage: tests/evm/pc_bn_check.py <pctest binary>   (PC_N=cases per kind)
import os, random, subprocess, sys, time
from py_ecc import bn128 as B
from py_ecc import optimized_bn128 as O
def mul(p, k):
    if p is None or k % R == 0: return None
    return O.normalize(O.multiply((p[0], p[1], type(p[0]).one()), k % R))
from py_ecc.fields import bn128_FQ as FQ, bn128_FQ2 as FQ2
P = B.field_modulus; R = B.curve_order
rng = random.Random(int(os.environ.get('PC_SEED', '7')))
N = int(os.environ.get('PC_N', '20'))
def be(x): return int(x).to_bytes(32, "big") if isinstance(x, int) else int(x.n).to_bytes(32, "big")
def g1enc(p): return be(0)+be(0) if p is None else be(p[0].n)+be(p[1].n)
def g2enc(q): return b'\0'*128 if q is None else be(q[0].coeffs[1])+be(q[0].coeffs[0])+be(q[1].coeffs[1])+be(q[1].coeffs[0])
def rg1(): return mul(B.G1, rng.randrange(1, R))
def rg2(): return mul(B.G2, rng.randrange(1, R))
cases = []
def add(n, gas, inp, exp): cases.append((n, gas, inp, exp))
G = 10**8
# ecadd
for _ in range(N):
    a, b = rg1(), rg1()
    add(6, G, g1enc(a)+g1enc(b), (0, 150, g1enc(B.add(a, b))))
a = rg1()
add(6, G, g1enc(a)+g1enc(a), (0, 150, g1enc(B.double(a))))
add(6, G, g1enc(a)+g1enc(B.neg(a)), (0, 150, g1enc(None)))
add(6, G, g1enc(a)+g1enc(None), (0, 150, g1enc(a)))
add(6, G, b'', (0, 150, g1enc(None)))
add(6, G, g1enc(a)[:40], (1, G, b''))  # truncated point is (x, 0..): off curve
add(6, G, be(1)+be(3), (1, G, b''))
add(6, G, be(P)+be(0)+g1enc(a), (1, G, b''))
add(6, 149, g1enc(a)+g1enc(a), (1, 149, b''))
# ecmul
for _ in range(N):
    a = rg1(); k = rng.randrange(0, 1 << 256)
    add(7, G, g1enc(a)+be(k), (0, 6000, g1enc(mul(a, k % R) if k % R else None)))
add(7, G, g1enc(B.G1)+be(R), (0, 6000, g1enc(None)))
add(7, G, g1enc(B.G1)+be(2), (0, 6000, g1enc(B.double(B.G1))))
add(7, G, g1enc(None)+be(5), (0, 6000, g1enc(None)))
add(7, G, be(1)+be(2)+b'\x05', (0, 6000, g1enc(mul(B.G1, 5 << 248))))
add(7, G, be(1)+be(3)+be(1), (1, G, b''))
# pairing
one, zero = be(1), be(0)
add(8, G, b'', (0, 45000, one))
add(8, G, b'\0'*191, (1, G, b''))
for _ in range(max(2, N // 4)):
    x, y = rng.randrange(1, R), rng.randrange(1, R)
    p, q = rg1(), rg2()
    inp = g1enc(mul(p, x)) + g2enc(mul(q, y)) + g1enc(B.neg(mul(p, x * y % R))) + g2enc(q)
    add(8, G, inp, (0, 45000 + 2 * 34000, one))
    inp2 = g1enc(mul(p, x)) + g2enc(mul(q, y)) + g1enc(mul(p, x * y % R)) + g2enc(q)
    add(8, G, inp2, (0, 45000 + 2 * 34000, zero))
add(8, G, g1enc(B.G1) + g2enc(B.G2), (0, 79000, zero))
add(8, G, g1enc(None) + g2enc(B.G2), (0, 79000, one))
add(8, G, g1enc(B.G1) + g2enc(None), (0, 79000, one))
# G2 point on the twist but outside the r-torsion
def sqrt_fp(a):
    r_ = pow(a, (P + 1) // 4, P)
    return r_ if r_ * r_ % P == a % P else None
def twist_point():
    while True:
        x = FQ2([rng.randrange(P), rng.randrange(P)])
        y2 = x**3 + B.b2
        a0, a1 = y2.coeffs[0].n, y2.coeffs[1].n
        sn = sqrt_fp((a0 * a0 + a1 * a1) % P)
        if sn is None: continue
        for c in ((a0 + sn), (a0 - sn)):
            x0 = sqrt_fp(c * pow(2, P - 2, P) % P)
            if x0:
                x1 = a1 * pow(2 * x0, P - 2, P) % P
                y = FQ2([x0, x1])
                if y * y == y2: return (x, y)
bad_q = twist_point()
add(8, G, g1enc(B.G1) + g2enc(bad_q), (1, G, b''))
add(8, G, g1enc(B.G1) + be(0)+be(1)+be(0)+be(1), (1, G, b''))
add(8, 79000 - 1, g1enc(B.G1) + g2enc(B.G2), (1, 78999, b''))
# ecrecover
try:
    import coincurve
    for i in range(N):
        sk = coincurve.PrivateKey(bytes(rng.randrange(256) for _ in range(32)))
        h = bytes(rng.randrange(256) for _ in range(32))
        sig = sk.sign_recoverable(h, hasher=None)
        r_, s_, v_ = sig[:32], sig[32:64], sig[64]
        addr = __import__('eth_hash.auto', fromlist=['keccak']).keccak(sk.public_key.format(False)[1:])[12:] if False else None
        from Crypto.Hash import keccak as K
        kh = K.new(digest_bits=256); kh.update(sk.public_key.format(False)[1:]); addr = kh.digest()[12:]
        add(1, G, h + be(27 + v_) + r_ + s_, (0, 3000, b'\0' * 12 + addr))
        if i == 0:
            add(1, G, h + be(29) + r_ + s_, (0, 3000, b''))
            add(1, G, h + be(27 + v_) + be(0) + s_, (0, 3000, b''))
            add(1, G, h + be(27 + v_) + r_ + be(R - 1 + 2 ** 255 % 1), (0, 3000, None))
            add(1, 2999, h + be(27 + v_) + r_ + s_, (1, 2999, b''))
            add(1, G, (h + be(27 + v_) + r_ + s_)[:100], (0, 3000, None))
except ImportError as e:
    print('ecrecover skipped:', e)
inp = ''.join('%d %d %s\n' % (n, g, x.hex()) for n, g, x, _ in cases)
t = time.time()
out = subprocess.run([sys.argv[1]], input=inp.encode(), capture_output=True, check=True).stdout.decode().split('\n')
dt = time.time() - t
bad = 0
for (n, g, x, e), line in zip(cases, out):
    st, gu, hx = (line.split(' ') + [''])[:3]
    ok = int(st) == e[0] and int(gu) == e[1] and (e[2] is None or hx == e[2].hex())
    if not ok:
        bad += 1
        if bad < 8: print('MISMATCH', n, g, x.hex()[:64], '->', line[:140], 'want', e[0], e[1], e[2].hex() if e[2] is not None else '*')
print('bn254/ecrecover: %d/%d match in %.1fs' % (len(cases) - bad, len(cases), dt))
sys.exit(1 if bad else 0)

