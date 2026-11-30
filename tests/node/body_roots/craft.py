#!/usr/bin/env python3
# Crafted blocks for tests/node/body_roots/run.sh: copies a validator node
# input (B <n> <hash> <ntx> / R <block rlp> lines, as
# scripts/node-devnet/val-input.sh writes them) up to block <n>, whose block
# it rewrites by <case>, and stops there.
# usage: craft.py <input> <n> <case> > <out>
# Cases (the body changed, the header kept, so the block hash is the
# original's and only the body checks can tell):
#   base        the block as it is
#   tx_byte     one byte of the last transaction's signature flipped
#   tx_swap     the first two transactions swapped
#   tx_append   the last transaction appended again
#   tx_drop     the last transaction dropped
#   tx_empty    every transaction dropped
#   tx_add      a transaction (the next transaction-carrying block's first)
#               added to the block (meant for a block with none)
#   wd_add      a withdrawal in the body (the header's root is the empty one)
#   wd_missing  the body without its withdrawals list
# and with the header rewritten too (the B line's hash recomputed):
#   hdr_tx      the header's transactions root changed, the body kept
#   hdr_wd      the header's withdrawals root changed, the body kept
#   wd_match    a withdrawal in the body and its root in the header (a body
#               consistent with its header, which Tempo refuses: tempo
#               crates/evm/src/block.rs apply_pre_execution_changes,
#               "withdrawals are not permitted")
import sys

# ---- keccak-256 (the original padding, not SHA3's) ----
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M64 = (1 << 64) - 1


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def keccak_f(a):
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data):
    rate = 136
    p = bytearray(data) + b"\x01" + b"\x00" * ((-len(data) - 2) % rate) + b"\x80"
    if len(p) % rate:
        raise SystemExit("keccak padding")
    if (len(data) + 1) % rate == 0:
        p = bytearray(data) + b"\x81"
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        blk = p[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        a = keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


# ---- RLP: bytes for strings, lists for lists ----
def dec(b, i=0):
    p = b[i]
    if p < 0x80:
        return b[i:i + 1], i + 1
    if p < 0xb8:
        n = p - 0x80
        return b[i + 1:i + 1 + n], i + 1 + n
    if p < 0xc0:
        ll = p - 0xb7
        n = int.from_bytes(b[i + 1:i + 1 + ll], "big")
        s = i + 1 + ll
        return b[s:s + n], s + n
    if p < 0xf8:
        n = p - 0xc0
        s = i + 1
    else:
        ll = p - 0xf7
        n = int.from_bytes(b[i + 1:i + 1 + ll], "big")
        s = i + 1 + ll
    out, j = [], s
    while j < s + n:
        x, j = dec(b, j)
        out.append(x)
    if j != s + n:
        raise SystemExit("rlp: list overrun")
    return out, j


def enc_len(n, base):
    if n < 56:
        return bytes([base + n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(nb)]) + nb


def enc(x):
    if isinstance(x, list):
        body = b"".join(enc(y) for y in x)
        return enc_len(len(body), 0xc0) + body
    if len(x) == 1 and x[0] < 0x80:
        return bytes(x)
    return enc_len(len(x), 0x80) + bytes(x)


def full(b):
    x, j = dec(b)
    if j != len(b):
        raise SystemExit("rlp: trailing bytes")
    return x


# ---- ordered trie root (key rlp(i), value the item's encoding) ----
def hp(nib, leaf):
    f = 2 if leaf else 0
    if len(nib) % 2:
        return bytes([(f + 1) * 16 + nib[0]]) + bytes(nib[k] * 16 + nib[k + 1] for k in range(1, len(nib), 2))
    return bytes([f * 16]) + bytes(nib[k] * 16 + nib[k + 1] for k in range(0, len(nib), 2))


def node_ref(n):
    e = enc(n)
    return n if len(e) < 32 else keccak256(e)


def build(items, depth):
    # items: (nibbles, value) with distinct keys
    if len(items) == 1:
        k, v = items[0]
        return [hp(k[depth:], True), v]
    pre = 0
    while all(len(k) > depth + pre for k, _ in items) and len({k[depth + pre] for k, _ in items}) == 1:
        pre += 1
    if pre:
        child = build(items, depth + pre)
        return [hp(items[0][0][depth:depth + pre], False), node_ref(child)]
    br = [b""] * 17
    for nb in range(16):
        sub = [(k, v) for k, v in items if len(k) > depth and k[depth] == nb]
        if sub:
            br[nb] = node_ref(build(sub, depth + 1))
    for k, v in items:
        if len(k) == depth:
            br[16] = v
    return br


def list_root(vals):
    if not vals:
        return keccak256(b"\x80")
    items = []
    for i, v in enumerate(vals):
        k = enc(b"" if i == 0 else i.to_bytes((i.bit_length() + 7) // 8, "big"))
        items.append(([c for byte in k for c in (byte >> 4, byte & 15)], v))
    return keccak256(enc(build(items, 0)))


def tx_bytes(t):
    # the transaction's EIP-2718 encoding: a typed one is its string's bytes
    return enc(t) if isinstance(t, list) else bytes(t)


def flip_sig(t):
    # flips a byte inside the transaction's last string field of 2 bytes or
    # more (its signature's s, or a Tempo transaction's signature bytes):
    # the encoding stays well formed
    if isinstance(t, list):
        inner, typed = t, None
    else:
        typed, inner = t[0], full(bytes(t[1:]))
    for k in range(len(inner) - 1, -1, -1):
        if not isinstance(inner[k], list) and len(inner[k]) >= 2:
            s = bytearray(inner[k])
            s[len(s) // 2] ^= 0x01
            inner[k] = bytes(s)
            break
    else:
        raise SystemExit("no string field to flip")
    return inner if typed is None else bytes([typed]) + enc(inner)


def rlp_hex(ln):
    h = ln[2:].strip()
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def main():
    src, n, case = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    lines = open(src).read().split("\n")
    extra = None
    if case == "tx_add":
        num = None
        for ln in lines:
            if ln.startswith("B "):
                num = int(ln.split()[1])
            elif ln.startswith("R ") and num is not None and num > n:
                blk = full(rlp_hex(ln))
                if blk[1]:
                    extra = blk[1][0]
                    break
        if extra is None:
            raise SystemExit("no transaction after block %d" % n)
    out, cur, done, bi = [], None, False, None
    for ln in lines:
        if ln.startswith("B "):
            cur = int(ln.split()[1])
            if cur > n:
                break
            if cur == n:
                bi = len(out)
            out.append(ln)
            continue
        if ln.startswith("R ") and cur == n:
            blk = full(rlp_hex(ln))
            hdr, txs = blk[0], blk[1]
            inner = hdr[3]
            # the header's transactions and withdrawals roots must be what
            # this script computes for the unchanged body (checks the trie code)
            if list_root([tx_bytes(t) for t in txs]) != bytes(inner[4]) or list_root([enc(w) for w in blk[3]]) != bytes(inner[16]):
                raise SystemExit("craft.py: a root differs from the header's")
            if keccak256(enc(hdr)).hex() != out[bi].split()[2][2:]:
                raise SystemExit("craft.py: the header's hash differs from the B line's")
            wd = [b"\x07", b"\x01", bytes.fromhex("00" * 19 + "42"), b"\x0a"]
            if case == "tx_byte":
                txs[-1] = flip_sig(txs[-1])
            elif case == "tx_swap":
                if len(txs) < 2 or tx_bytes(txs[0]) == tx_bytes(txs[1]):
                    raise SystemExit("tx_swap needs two different transactions")
                txs[0], txs[1] = txs[1], txs[0]
            elif case == "tx_append":
                txs.append(txs[-1])
            elif case == "tx_drop":
                txs.pop()
            elif case == "tx_empty":
                blk[1] = []
            elif case == "tx_add":
                txs.append(extra)
            elif case == "wd_add":
                blk[3] = [wd]
            elif case == "wd_missing":
                blk = blk[:3]
            elif case == "hdr_tx":
                inner[4] = bytes(31) + b"\x01"
            elif case == "hdr_wd":
                inner[16] = bytes(31) + b"\x01"
            elif case == "wd_match":
                blk[3] = [wd]
                inner[16] = list_root([enc(wd)])
            elif case != "base":
                raise SystemExit("unknown case " + case)
            if case.startswith("hdr_") or case == "wd_match":
                b = out[bi].split()
                b[2] = "0x" + keccak256(enc(hdr)).hex()
                out[bi] = " ".join(b)
            out.append("R 0x" + enc(blk).hex())
            done = True
            continue
        if cur is None or cur <= n:
            out.append(ln)
    if not done:
        raise SystemExit("no block %d" % n)
    sys.stdout.write("\n".join(out) + "\n")


main()
