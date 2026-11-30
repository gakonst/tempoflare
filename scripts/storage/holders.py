#!/usr/bin/env python3
# The bloat holders a state-bloat dump funds, for scripts/storage/load.sh's
# WORKLOAD=cold (recipients drawn from them, so every transfer reads a cold
# balance slot).
#   holders.py <state_bloat.bin> [signable]   prints HOLDERS=<n> TOKENS=<t>
#   holders.py --selftest                     checks this script on a small
#                                             dump laid out as tempo's
# tempo's generate-state-bloat (crates/state-bloat/src/generate.rs at
# tempo/v1.19.0) gives holder i, for i in [0, accounts_per_token), a balance
# of every --token: the first --signable-count (default 10,000) are BIP-32
# children m/44'/60'/0'/0/i of its mnemonic (signable: txgen's users pool),
# the rest derive_address_fast: the last 20 bytes of keccak256(keccak256(
# mnemonic) || u64be(i)), which nobody can sign for. txgen's "fast" address
# pool derives the same (txgen-core accounts.rs at ca43732, its test
# test_fast_address_pool_matches_state_bloat_derivation), so a txgen
# recipient pool "fast: {seed: <mnemonic>, range: [signable, HOLDERS]}" names
# exactly the unsignable holders. The dump stores only each holder's slot
# (keccak256(pad32(holder) || pad32(9)): TIP-20 balances, slot 9), so the
# count is read from it and the derivation checked against it. Layout: per
# chunk of holders one block per token (40-byte header, then 64-byte
# slot|value pairs; the first chunk's first pair is totalSupply), then the
# nonce ring's block. HOLDERS is a token's pair count less totalSupply; the
# check recomputes the balance slots of 15 holders at and past "signable"
# (the first two, the last, a dozen spread between) and compares each with
# the pair the dump holds at that holder's position in every token. A wrong
# "signable" (a dump made with another --signable-count) or mnemonic fails
# it, before a load runs against recipients the dump does not hold.
import os, random, struct, sys, tempfile

MNEMONIC = b"test test test test test test test test test test test junk"
BAL_SLOT = 9
TIP20_PREFIX = bytes.fromhex("20c000000000000000000000")  # Address::new_tip20(id): these 12 bytes || u64be(id)
NONCE_ADDR = bytes.fromhex("4e4f4e4345000000000000000000000000000000")

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
M = (1 << 64) - 1


def keccak256(data):
    p = bytearray(data) + b"\x01"
    while len(p) % 136:
        p.append(0)
    p[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(p), 136):
        for i in range(17):
            a[i] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
        for rc in RC:
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & M) for x in range(5)]
            a = [a[i] ^ d[i % 5] for i in range(25)]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    v, r = a[x + 5 * y], ROT[x + 5 * y]
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = ((v << r) | (v >> (64 - r))) & M if r else v
            a = [b[i] ^ ((~b[(i % 5 + 1) % 5 + 5 * (i // 5)]) & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) for i in range(25)]
            a[0] ^= rc
    return b"".join(x.to_bytes(8, "little") for x in a[:4])


def fast_holder(seed, i):
    return keccak256(seed + struct.pack(">Q", i))[12:]


def bal_slot(addr20):
    return keccak256(bytes(12) + addr20 + BAL_SLOT.to_bytes(32, "big"))


def blocks(path):
    """(address, pairs, offset of the first pair) of every block, in file order."""
    out = []
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        off = 0
        while off < size:
            f.seek(off)
            h = f.read(40)
            if len(h) != 40 or h[:8] != b"TEMPOSB\0" or h[8:12] != b"\0\1\0\0":
                raise SystemExit("holders: %s: bad block header at %d" % (path, off))
            n = struct.unpack(">Q", h[32:40])[0]
            out.append((h[12:32], n, off + 40))
            off += 40 + 64 * n
        if off != size:
            raise SystemExit("holders: %s: truncated" % path)
    return out


def holders(path, signable, seed=None):
    seed = seed or keccak256(MNEMONIC)
    per = {}
    for addr, n, at in blocks(path):
        if addr[:12] == TIP20_PREFIX:
            per.setdefault(addr, []).append((n, at))
    if not per:
        raise SystemExit("holders: %s: no TIP-20 block" % path)
    counts = {a.hex(): sum(n for n, _ in b) - 1 for a, b in per.items()}
    if len(set(counts.values())) != 1:
        raise SystemExit("holders: %s: tokens hold different counts %s" % (path, counts))
    total = next(iter(counts.values()))
    if total <= signable + 1:
        raise SystemExit("holders: %s: %d holders per token, none past signable %d" % (path, total, signable))
    step = max(1, (total - signable) // 13)
    sample = sorted({signable, signable + 1, total - 1} | {signable + k * step for k in range(1, 13) if signable + k * step < total})
    with open(path, "rb") as f:
        for i in sample:
            want = bal_slot(fast_holder(seed, i))
            for addr, bl in per.items():
                e, got = i + 1, None  # the pair index past totalSupply
                for n, at in bl:
                    if e < n:
                        f.seek(at + 64 * e)
                        got = f.read(32)
                        break
                    e -= n
                if got != want:
                    raise SystemExit("holders: %s: holder %d's balance slot of token 0x%s is not the dump's "
                                     "(%s, want %s): a dump with another --signable-count or mnemonic?"
                                     % (path, i, addr.hex(), got.hex() if got else None, want.hex()))
    return total, len(per), len(sample)


def write_dump(path, tokens, total, signable, chunk, seed, ring):
    """A dump laid out as generate.rs writes one; the signable holders' slots
    are random stand-ins (holders() checks only the unsignable ones)."""
    rnd = random.Random(7)
    bal = (16777215).to_bytes(32, "big")
    with open(path, "wb") as f:
        for c0 in range(0, total, chunk):
            idx = range(c0, min(total, c0 + chunk))
            slots = [rnd.randbytes(32) if i < signable else bal_slot(fast_holder(seed, i)) for i in idx]
            for t in tokens:
                f.write(b"TEMPOSB\0\0\1\0\0" + TIP20_PREFIX + t.to_bytes(8, "big") + struct.pack(">Q", len(slots) + (c0 == 0)))
                if c0 == 0:
                    f.write(rnd.randbytes(32) + (16777215 * total).to_bytes(32, "big"))
                f.write(b"".join(s + bal for s in slots))
        f.write(b"TEMPOSB\0\0\1\0\0" + NONCE_ADDR + struct.pack(">Q", 2 * ring))
        f.write(rnd.randbytes(128 * ring))


def refused(f):
    try:
        f()
    except SystemExit:
        return True
    return False


def selftest():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    # txgen's own vector (accounts.rs test_fast_address_pool_matches_state_bloat_derivation)
    seed = keccak256(MNEMONIC)
    a = fast_holder(seed, 10000).hex()
    assert a == "8dd07b58a16a2f0fcb5e5814c3bd115870785683", a
    d = tempfile.mkdtemp()
    p = os.path.join(d, "state_bloat.bin")
    try:
        write_dump(p, [0, 1, 2, 3], 300, 10, 64, seed, 5)
        got = holders(p, 10)
        assert got[:2] == (300, 4), got
        # a larger signable count only skips holders; a smaller one names
        # BIP-32 holders as fast ones: refused, as are a wrong mnemonic and
        # a short dump
        assert holders(p, 12)[:2] == (300, 4)
        assert refused(lambda: holders(p, 9)), "a dump with more signable holders passed"
        assert refused(lambda: holders(p, 10, keccak256(b"other"))), "a wrong mnemonic passed"
        assert refused(lambda: holders(p, 299)), "a dump with no holder past signable passed"
        with open(p, "r+b") as f:
            f.truncate(os.path.getsize(p) - 64)
        assert refused(lambda: holders(p, 10)), "a truncated dump passed"
    finally:
        if os.path.exists(p):
            os.remove(p)
        os.rmdir(d)
    print("holders selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        n, t, k = holders(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 10000)
        print("HOLDERS=%d\nTOKENS=%d" % (n, t))
        print("holders: %d per token over %d tokens; %d sampled holders' balance slots match the dump" % (n, t, k), file=sys.stderr)
