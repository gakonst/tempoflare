#!/usr/bin/env python3
# Differential check of the modexp precompile (0x05) in src-tl/exec against
# Python's pow and the EIP-2565 gas formula, plus EIP-198 vectors.
# Usage: tests/evm/pc_modexp_check.py <pctest binary>
import os, random, subprocess, sys
rng = random.Random(int(os.environ.get('PC_SEED', '7')))
def w(x): return x.to_bytes(32, 'big')
def gas(bs, es, ms, inp):
    mx = max(bs, ms); mc = ((mx + 7) // 8) ** 2
    e = inp[96 + bs: 96 + bs + es] + b'\0' * es
    head = int.from_bytes(e[:min(32, es)], 'big') if es else 0
    if es <= 32: it = head.bit_length() - 1 if head else 0
    else: it = 8 * (es - 32) + (head.bit_length() - 1 if head else 0)
    return max(200, mc * max(it, 1) // 3)
def expect(inp, g):
    p = inp + b'\0' * 96
    bs, es, ms = (int.from_bytes(p[i:i + 32], 'big') for i in (0, 32, 64))
    c = gas(bs, es, ms, inp) if max(bs, ms, es) < 2**30 else (200 if bs == 0 and ms == 0 else 2**64)
    if c > g: return (1, g, b'')
    if ms == 0: return (0, c, b'')
    d = inp[96:] + b'\0' * (bs + es + ms)
    b = int.from_bytes(d[:bs], 'big'); e = int.from_bytes(d[bs:bs + es], 'big'); m = int.from_bytes(d[bs + es:bs + es + ms], 'big')
    r = 0 if m == 0 else pow(b, e, m)
    return (0, c, r.to_bytes(ms, 'big'))
cases = []
def case(bs, es, ms, b, e, m, g=10**9, trunc=None):
    inp = w(bs) + w(es) + w(ms) + b.to_bytes(bs, 'big') + e.to_bytes(es, 'big') + m.to_bytes(ms, 'big')
    if trunc is not None: inp = inp[:trunc]
    cases.append((inp, g))
for _ in range(300):
    bs, es, ms = rng.choice([0, 1, 2, 3, 4, 5, 8, 31, 32, 33, 64, 65, 100, 128, 256]), rng.choice([0, 1, 2, 4, 8, 32, 33, 40]), rng.choice([0, 1, 2, 3, 4, 5, 7, 8, 9, 16, 31, 32, 33, 64, 100, 128, 200, 256])
    b = rng.getrandbits(8 * bs); e = rng.getrandbits(8 * es); m = rng.getrandbits(8 * ms)
    if rng.random() < 0.2 and ms: m |= 1 << (8 * ms - 1)
    if rng.random() < 0.1 and ms: m = rng.getrandbits(8 * ms) >> rng.randrange(8 * ms)
    case(bs, es, ms, b, e, m, trunc=rng.choice([None, None, None, rng.randrange(0, 96 + bs + es + ms + 1)]))
# EIP-198 vectors
cases.append((bytes.fromhex('0000000000000000000000000000000000000000000000000000000000000001' '0000000000000000000000000000000000000000000000000000000000000020' '0000000000000000000000000000000000000000000000000000000000000020' '03' 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e' 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f'), 10**9))
cases.append((bytes.fromhex('0000000000000000000000000000000000000000000000000000000000000000' '0000000000000000000000000000000000000000000000000000000000000020' '0000000000000000000000000000000000000000000000000000000000000020' 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e' 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f'), 10**9))
cases.append((w(0) + w(2**255) + w(0), 10**9))
cases.append((w(2**255) + w(1) + w(1), 10**9))
cases.append((w(1) + w(1) + w(1) + b'\x03\x05\x07', 199))
cases.append((b'', 10**9))
# (max_len / 8)^2 at and past 2^64 (bs or ms of 2^35, 2^39): out of gas, not a wrapped cost
cases.append((w(0) + w(0) + w(2**35), 10**9))
cases.append((w(2**39) + w(0) + w(1), 10**9))
cases.append((w(2**35) + w(0) + w(2**35), 2**63))
inp = ''.join('5 %d %s\n' % (g, x.hex()) for x, g in cases)
out = subprocess.run([sys.argv[1]], input=inp.encode(), capture_output=True, check=True).stdout.decode().split('\n')
bad = 0
for (x, g), line in zip(cases, out):
    st, gu, hx = (line.split(' ') + [''])[:3]
    e = expect(x, g)
    if (int(st), int(gu), hx) != (e[0], e[1], e[2].hex()):
        bad += 1
        if bad < 6: print('MISMATCH', x.hex()[:200], '->', line[:120], 'want', e[0], e[1], e[2].hex()[:120])
print('modexp: %d/%d match' % (len(cases) - bad, len(cases)))
sys.exit(1 if bad else 0)

