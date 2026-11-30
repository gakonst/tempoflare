#!/usr/bin/env python3
"""Oracle for src-tl/exec/word.tl and keccak.tl.

Builds src-tl/exec/drivers/wordtest.tl with stage0 (or uses --bin), feeds
it random and edge-case lines for every op, and diffs its output with EVM
semantics computed here with Python ints and a pure-Python Keccak-256
(hashlib.sha3_256 is NIST SHA3, not Keccak). Exits 1 on any mismatch.

  python3 tests/evm/word_check.py [--tlc PATH] [--bin PATH] [--n N] [--seed S]
"""
import argparse
import os
import random
import subprocess
import sys
import time

M = 1 << 256
MASK = M - 1


# ---- Keccak-256 ----
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
M64 = (1 << 64) - 1


def rol(v, n):
    return ((v << n) | (v >> (64 - n))) & M64 if n else v


def keccak_f(a):
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], ROT[x + 5 * y])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) for i in range(25)]
        a[0] ^= RC[rnd]
    return a


def keccak256(data):
    rate = 136
    p = bytearray(data)
    p.append(0x01)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(p), rate):
        for i in range(17):
            a[i] ^= int.from_bytes(p[off + 8 * i: off + 8 * i + 8], "little")
        a = keccak_f(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
# keccak256("abc"), as given by Ethereum tooling (e.g. cast keccak abc).
assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


# ---- EVM word semantics ----
def s(x):
    return x - M if x >> 255 else x


def u(x):
    return x & MASK


def sdiv(a, b):
    if b == 0:
        return 0
    sa, sb = s(a), s(b)
    q = abs(sa) // abs(sb)
    return u(-q if (sa < 0) != (sb < 0) else q)


def smod(a, b):
    if b == 0:
        return 0
    sa, sb = s(a), s(b)
    r = abs(sa) % abs(sb)
    return u(-r if sa < 0 else r)


def signext(b, x):
    if b >= 31:
        return x
    bit = 8 * b + 7
    if (x >> bit) & 1:
        return x | (MASK ^ ((1 << (bit + 1)) - 1))
    return x & ((1 << (bit + 1)) - 1)


def sar(sh, v):
    if sh >= 256:
        return MASK if v >> 255 else 0
    return u(s(v) >> sh)


BIN = {
    "add": lambda a, b: (a + b) & MASK,
    "sub": lambda a, b: (a - b) & MASK,
    "mul": lambda a, b: (a * b) & MASK,
    "div": lambda a, b: a // b if b else 0,
    "sdiv": sdiv,
    "mod": lambda a, b: a % b if b else 0,
    "smod": smod,
    "exp": lambda a, b: pow(a, b, M),
    "signext": signext,
    "byte": lambda i, x: (x >> (8 * (31 - i))) & 0xFF if i < 32 else 0,
    "shl": lambda sh, v: (v << sh) & MASK if sh < 256 else 0,
    "shr": lambda sh, v: v >> sh if sh < 256 else 0,
    "sar": sar,
    "and": lambda a, b: a & b,
    "or": lambda a, b: a | b,
    "xor": lambda a, b: a ^ b,
    "lt": lambda a, b: int(a < b),
    "gt": lambda a, b: int(a > b),
    "slt": lambda a, b: int(s(a) < s(b)),
    "sgt": lambda a, b: int(s(a) > s(b)),
    "eq": lambda a, b: int(a == b),
}
UN = {
    "not": lambda a: a ^ MASK,
    "clz": lambda a: 256 - a.bit_length(),
    "iszero": lambda a: int(a == 0),
    "bytelen": lambda a: (a.bit_length() + 7) // 8,
    "low64": lambda a: a & M64,
    "fits64": lambda a: int(a < (1 << 64)),
    "set64": lambda a: a & M64,
}
TER = {
    "addmod": lambda a, b, n: (a + b) % n if n else 0,
    "mulmod": lambda a, b, n: (a * b) % n if n else 0,
}

EDGES = [0, 1, 2, 3, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 257,
         (1 << 32) - 1, 1 << 32, (1 << 63), M64, 1 << 64, (1 << 64) + 1, (1 << 128) - 1, 1 << 128,
         (1 << 192) - 1, 1 << 192, (1 << 255) - 1, 1 << 255, (1 << 255) + 1, MASK - 1, MASK]


def rnd_word(r):
    k = r.randrange(12)
    if k < 3:
        return r.choice(EDGES)
    if k == 3:
        return u(-r.choice(EDGES))
    if k == 4:
        return r.getrandbits(r.choice([8, 16, 32, 33, 63, 64, 65, 96, 128, 160, 192, 224]))
    if k == 5:  # few-limb values with sparse bits (stress Knuth D corrections)
        return sum(r.choice([0, M64, 1, 1 << 63, (1 << 32) - 1]) << (64 * j) for j in range(4))
    if k == 6:  # top-heavy 32-bit digits
        return sum(r.choice([0, 0xFFFFFFFF, 0x80000000, 1, 0x7FFFFFFF]) << (32 * j) for j in range(8))
    return r.getrandbits(256)


def rnd_shift(r):
    k = r.randrange(4)
    if k == 0:
        return r.randrange(300)
    if k == 1:
        return r.choice([0, 1, 63, 64, 65, 127, 128, 191, 192, 255, 256, 257, 1 << 64, MASK])
    return rnd_word(r) if k == 2 else r.randrange(256)


def rnd_small(r, lim):
    return r.randrange(lim) if r.randrange(3) else rnd_word(r)


def gen_cases(r, n):
    cases = []
    ops = list(BIN) + list(UN) + list(TER)
    # exhaustive edge pairs for binary ops
    for op in BIN:
        for a in EDGES:
            for b in EDGES:
                cases.append((op, [a, b], BIN[op](a, b)))
    for op in UN:
        for a in EDGES:
            cases.append((op, [a], UN[op](a)))
    for op in TER:
        for a in EDGES[::3]:
            for b in EDGES[::3]:
                for m in EDGES[::2]:
                    cases.append((op, [a, b, m], TER[op](a, b, m)))
    for _ in range(n):
        op = r.choice(ops)
        if op in BIN:
            if op in ("shl", "shr", "sar"):
                a, b = rnd_shift(r), rnd_word(r)
            elif op == "signext":
                a, b = rnd_small(r, 40), rnd_word(r)
            elif op == "byte":
                a, b = rnd_small(r, 40), rnd_word(r)
            elif op == "exp" and r.randrange(2):
                a, b = rnd_word(r), r.randrange(300)
            else:
                a, b = rnd_word(r), rnd_word(r)
                if op in ("div", "mod", "sdiv", "smod") and r.randrange(3) == 0:
                    b = r.getrandbits(r.randrange(1, 256)) | 1
                if r.randrange(10) == 0:
                    b = a
            cases.append((op, [a, b], BIN[op](a, b)))
        elif op in UN:
            a = rnd_word(r)
            cases.append((op, [a], UN[op](a)))
        else:
            a, b, m = rnd_word(r), rnd_word(r), rnd_word(r)
            if r.randrange(3) == 0:
                m = r.getrandbits(r.randrange(1, 256))
            cases.append((op, [a, b, m], TER[op](a, b, m)))
    return cases


def gen_bytes_cases(r, n):
    cases = []
    lens = [0, 1, 2, 7, 8, 9, 31, 32, 33, 55, 56, 64, 100, 134, 135, 136, 137, 200, 271, 272, 273,
            407, 408, 409, 1000, 1087, 1088, 1089, 4096]
    for ln in lens:
        for fill in (None, 0, 0xFF):
            data = bytes([fill] * ln) if fill is not None else bytes(r.getrandbits(8) for _ in range(ln))
            cases.append(("keccak", data, keccak256(data).hex()))
    for _ in range(n):
        ln = r.choice([r.randrange(300), r.randrange(3000)])
        data = bytes(r.getrandbits(8) for _ in range(ln))
        cases.append(("keccak", data, keccak256(data).hex()))
    for ln in range(33):
        for _ in range(4):
            data = bytes(r.getrandbits(8) for _ in range(ln))
            cases.append(("frombe", data, "%064x" % int.from_bytes(data, "big")))
    return cases


def run_batches(binary, lines):
    out = []
    batch, size = [], 0
    for ln in lines + [None]:
        if ln is None or size + len(ln) + 1 > 900000:
            if batch:
                inp = ("\n".join(batch) + "\n").encode()
                for attempt in range(5):
                    try:
                        p = subprocess.run([binary], input=inp, capture_output=True)
                        break
                    except OSError:  # Text file busy right after a build
                        time.sleep(0.2)
                if p.returncode != 0:
                    sys.exit("driver exited %d (stderr %r) on a batch starting %r" % (p.returncode, p.stderr[:200], batch[0][:100]))
                got = p.stdout.decode().split("\n")[:-1]
                if len(got) != len(batch):
                    sys.exit("driver printed %d lines for %d cases (crash after %r?)" % (len(got), len(batch), batch[len(got)][:120] if len(got) < len(batch) else ""))
                out += got
            batch, size = [], 0
            if ln is None:
                break
        batch.append(ln)
        size += len(ln) + 1
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tlc", default=os.environ.get("TLC", "tlc"))
    ap.add_argument("--bin")
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    binary = args.bin
    if not binary:
        binary = "/tmp/wordtest_%d" % os.getpid()
        files = subprocess.run([os.path.join(root, "tests/evm/files.sh"), "src-tl/exec/drivers/wordtest.tl"],
                               cwd=root, check=True, capture_output=True, text=True).stdout.split()
        subprocess.run([args.tlc, "build0"] + [os.path.join(root, f) for f in files] + ["-o", binary],
                       check=True, stdout=subprocess.DEVNULL)
    r = random.Random(args.seed)
    cases = gen_cases(r, args.n)
    bcases = gen_bytes_cases(r, max(50, args.n // 100))
    lines = ["%s %s" % (op, " ".join("%x" % v for v in vs)) for op, vs, _ in cases]
    lines += ["%s %s" % (op, data.hex() or "-") for op, data, _ in bcases]
    want = ["%064x" % w for _, _, w in cases] + [w for _, _, w in bcases]
    t0 = time.time()
    got = run_batches(binary, lines)
    dt = time.time() - t0
    bad = 0
    per_op = {}
    for ln, g, w in zip(lines, got, want):
        op = ln.split(" ", 1)[0]
        per_op.setdefault(op, [0, 0])[0] += 1
        if g != w:
            per_op[op][1] += 1
            bad += 1
            if bad <= 20:
                print("FAIL %s\n  got  %s\n  want %s" % (ln[:300], g, w))
    for op in sorted(per_op):
        print("%-8s %6d cases %d fail" % (op, per_op[op][0], per_op[op][1]))
    print("total %d cases, %d fail, driver %.2fs" % (len(lines), bad, dt))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

