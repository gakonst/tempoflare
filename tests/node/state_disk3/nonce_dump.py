#!/usr/bin/env python3
"""A TEMPOSB block for the expiring-nonce precompile (0x4e4f4e4345 00..):
ring[i] = h_i at keccak(i . 2) for i < K and seen[h_i] = an expiry at
keccak(h_i . 1), the pointer (slot 3) 0: a ring that came round, as the
chain's after a multiple of its capacity of expiring nonces (scaled down).
START > 0 puts h_i at ring[(START + i) mod 3,000,000] and the pointer at
START: the ring's own wrap within reach (START near 3,000,000).

  nonce_dump.py OUT K [SEED [JOBS [START]]]   (appends to OUT; JOBS processes hash)
"""
import random, struct, sys

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
M64 = (1 << 64) - 1

def rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & M64 if n else x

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
    p = bytearray(data) + b"\x01"
    while len(p) % 136:
        p.append(0)
    p[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(p), 136):
        for i in range(17):
            a[i] ^= int.from_bytes(p[off + 8 * i: off + 8 * i + 8], "little")
        a = keccak_f(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))

assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

def slots(ih):
    i, h = ih
    return (keccak256(i.to_bytes(32, "big") + (2).to_bytes(32, "big")),
            keccak256(h + (1).to_bytes(32, "big")))

def main():
    out, k = sys.argv[1], int(sys.argv[2])
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    addr = b"NONCE" + bytes(15)
    hs = [rng.randbytes(32) for _ in range(k)]
    jobs = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    start = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    cap = 3000000
    ix = [(start + i) % cap for i in range(k)]
    if jobs > 1:
        # the same bytes, hashed on several cores (pure-Python keccak is
        # ~0.5 ms a hash: tests/node/state_disk3/nonce_bench.sh's rings)
        import multiprocessing
        with multiprocessing.Pool(jobs) as p:
            ks = p.map(slots, list(zip(ix, hs)), chunksize=1024)
    else:
        ks = [slots(ih) for ih in zip(ix, hs)]
    pairs = []
    for i in range(k):
        pairs.append((ks[i][0], hs[i]))
        pairs.append((ks[i][1], (100 + i).to_bytes(32, "big")))
    if start > 0:
        pairs.append(((3).to_bytes(32, "big"), start.to_bytes(32, "big")))
    with open(out, "ab") as f:
        f.write(b"TEMPOSB\0" + struct.pack(">HH", 1, 0) + addr + struct.pack(">Q", len(pairs)))
        for s, v in pairs:
            f.write(s + v)

if __name__ == "__main__":
    main()
