#!/usr/bin/env python3
# Differential check of src-tl/exec/precompile.tl against Python's hashlib
# (sha256, ripemd160) and EIP-152's blake2f vectors plus a Python blake2b
# compression. Usage: tests/evm/pc_check.py <pctest binary>
import hashlib, os, random, subprocess, sys, struct

IV = [0x6a09e667f3bcc908,0xbb67ae8584caa73b,0x3c6ef372fe94f82b,0xa54ff53a5f1d36f1,0x510e527fade682d1,0x9b05688c2b3e6c1f,0x1f83d9abfb41bd6b,0x5be0cd19137e2179]
SIGMA = [[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],[11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],[9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],[12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],[6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]]
M = (1 << 64) - 1
def rotr(x, n): return ((x >> n) | (x << (64 - n))) & M
def blake2f(inp):
    if len(inp) != 213 or inp[212] > 1: return None
    rounds = struct.unpack('>I', inp[:4])[0]
    h = list(struct.unpack('<8Q', inp[4:68])); m = struct.unpack('<16Q', inp[68:196])
    t0, t1 = struct.unpack('<2Q', inp[196:212])
    v = h + IV[:]
    v[12] ^= t0; v[13] ^= t1
    if inp[212]: v[14] ^= M
    def g(a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & M; v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = (v[c] + v[d]) & M; v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = (v[a] + v[b] + y) & M; v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & M; v[b] = rotr(v[b] ^ v[c], 63)
    for r in range(rounds):
        s = SIGMA[r % 10]
        g(0,4,8,12,m[s[0]],m[s[1]]); g(1,5,9,13,m[s[2]],m[s[3]]); g(2,6,10,14,m[s[4]],m[s[5]]); g(3,7,11,15,m[s[6]],m[s[7]])
        g(0,5,10,15,m[s[8]],m[s[9]]); g(1,6,11,12,m[s[10]],m[s[11]]); g(2,7,8,13,m[s[12]],m[s[13]]); g(3,4,9,14,m[s[14]],m[s[15]])
    return rounds, struct.pack('<8Q', *[h[i] ^ v[i] ^ v[i + 8] for i in range(8)])

def expect(n, gas, inp):
    w = (len(inp) + 31) // 32
    if n in (2, 3, 4):
        cost = {2: 60 + 12 * w, 3: 600 + 120 * w, 4: 15 + 3 * w}[n]
        if cost > gas: return (1, gas, b'')
        out = {2: lambda: hashlib.sha256(inp).digest(), 3: lambda: b'\0' * 12 + hashlib.new('ripemd160', inp).digest(), 4: lambda: inp}[n]()
        return (0, cost, out)
    r = blake2f(inp)
    if r is None or r[0] > gas: return (1, gas, b'')
    return (0, r[0], r[1])

rng = random.Random(int(os.environ.get('PC_SEED', '7')))
cases = []
for n in (2, 3, 4):
    for L in list(range(0, 140)) + [rng.randrange(0, 3000) for _ in range(30)]:
        cases.append((n, 10**9, bytes(rng.randrange(256) for _ in range(L))))
    cases.append((n, 59, b''))
    cases.append((n, 15 + 3, b'x' * 32))
eip152 = bytes.fromhex('0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001')
cases.append((9, 10**9, eip152))
cases.append((9, 10**9, b'\0\0\0\0' + eip152[4:]))
cases.append((9, 10**9, eip152[:-1] + b'\0'))
cases.append((9, 10**9, eip152[:-1] + b'\2'))
cases.append((9, 10**9, eip152[:-1]))
cases.append((9, 11, eip152))
for rr in [10, 11, 19, 20, 21, 99, 100, 1000, 12345]:
    b = bytearray(rng.randrange(256) for _ in range(213)); b[0:4] = struct.pack('>I', rr); b[212] = rr & 1
    cases.append((9, 10**9, bytes(b)))
# the sha256 / ripemd160 memo: the same input twice, then one byte changed
mb = bytes(rng.randrange(256) for _ in range(5000))
for n in (2, 3, 2, 3):
    cases.append((n, 10**9, mb)); cases.append((n, 10**9, mb)); cases.append((n, 10**9, mb[:-1] + bytes([mb[-1] ^ 1]))); cases.append((n, 10**9, mb[:-1]))
for _ in range(50):
    b = bytearray(rng.randrange(256) for _ in range(213)); b[0:4] = struct.pack('>I', rng.randrange(0, 40)); b[212] = rng.randrange(2)
    cases.append((9, 10**9, bytes(b)))
inp = ''.join('%d %d %s\n' % (n, g, x.hex()) for n, g, x in cases)
out = subprocess.run([sys.argv[1]], input=inp.encode(), capture_output=True, check=True).stdout.decode().split('\n')
bad = 0
for (n, g, x), line in zip(cases, out):
    st, gu, hx = (line.split(' ') + [''])[:3]
    e = expect(n, g, x)
    if (int(st), int(gu), hx) != (e[0], e[1], e[2].hex()):
        bad += 1
        if bad < 5: print('MISMATCH', n, g, x.hex()[:80], line[:120], e[0], e[1], e[2].hex())
print('precompiles: %d/%d match' % (len(cases) - bad, len(cases)))
sys.exit(1 if bad else 0)
