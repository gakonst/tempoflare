#!/usr/bin/env python3
"""Synthetic TEMPOSB v1 state-bloat dumps for tests and benchmarks.

  temposb_gen.py OUT ADDR[,ADDR...] PAIRS_PER_BLOCK [--blocks-per-addr N]
      [--seed S] [--zero-every K] [--dup-every K] [--lines]

Format (tempo crates/state-bloat/src/format.rs): per block a 40-byte header
(magic "TEMPOSB\\0", u16 BE version 1, u16 flags 0, address 20, u64 BE pair
count) then pairs of slot32|value32 big-endian. Slots are random (seeded).
--zero-every K writes a zero value every K-th pair; --dup-every K repeats an
earlier slot of the same address with a new value every K-th pair. --lines
also prints, on stdout, the 'S addr slot value' lines in write order
(non-zero last value per key is what an import must hold).
"""
import os, random, struct, sys

def main():
    a = sys.argv[1:]
    out, addrs, ppb = a[0], a[1].split(","), int(a[2])
    opts = {"--blocks-per-addr": "1", "--seed": "1", "--zero-every": "0", "--dup-every": "0"}
    lines = "--lines" in a
    for i, x in enumerate(a):
        if x in opts:
            opts[x] = a[i + 1]
    bpa, seed = int(opts["--blocks-per-addr"]), int(opts["--seed"])
    zk, dk = int(opts["--zero-every"]), int(opts["--dup-every"])
    rng = random.Random(seed)
    w = sys.stdout.write
    with open(out, "wb", buffering=16 << 20) as f:
        for addr in addrs:
            ab = bytes.fromhex(addr[2:] if addr.startswith("0x") else addr)
            assert len(ab) == 20
            seen = []
            for _ in range(bpa):
                f.write(b"TEMPOSB\0" + struct.pack(">HH", 1, 0) + ab + struct.pack(">Q", ppb))
                chunk = []
                for k in range(1, ppb + 1):
                    if dk and seen and k % dk == 0:
                        s = seen[rng.randrange(len(seen))]
                    else:
                        s = rng.randbytes(32)
                        if len(seen) < 4096:
                            seen.append(s)
                    v = bytes(32) if (zk and k % zk == 0) else rng.randbytes(32)
                    chunk.append(s + v)
                    if lines:
                        w("S 0x%s %s %s\n" % (ab.hex(), s.hex(), v.hex()))
                    if len(chunk) >= 65536:
                        f.write(b"".join(chunk)); chunk = []
                f.write(b"".join(chunk))

if __name__ == "__main__":
    main()
