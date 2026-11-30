#!/usr/bin/env python3
# bs_tool.py: a validator block store (net/bstore.tl records) read and
# edited from outside the node, for scripts/engine/xe_box.sh verify and the
# verifier's regression test (tests/xe/vfy.sh).
#   bs_tool.py check STORE HEIGHT   why a stored block may not import: its
#                                   header's keccak against the record's
#                                   digest, its parent hash against the
#                                   digest stored at HEIGHT - 1; prints
#                                   "hash ok|bad parent ok|bad|none"
#   bs_tool.py flip STORE OUT HEIGHT [rehash]
#                                   OUT: STORE with one bit of the state
#                                   root of the block at HEIGHT flipped and
#                                   the record's checksum redone; with
#                                   rehash, the record's digest also becomes
#                                   the edited header's keccak, so the block
#                                   is self-consistent and only executing it
#                                   finds the wrong root
#   bs_tool.py sizes STORE          "height block-bytes" per record
# Record (little-endian): 0 u32 magic "TLBS", 4 u32 certlen, 8 u32
# blocklen, 16 u64 height, 24 digest[32], 56 u64 FNV-1a 64 of header[0..56)
# and the body; body = cert || block. The block holds the header's RLP
# list (parent hash, ommers hash, beneficiary, state root, ...) whose
# keccak256 is the digest.
import struct, sys

M = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & M if n else x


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


def keccak256(m):
    r = 136
    m = bytearray(m)
    m.append(1)
    while len(m) % r:
        m.append(0)
    m[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for o in range(0, len(m), r):
        for i in range(r // 8):
            a[i % 5][i // 5] ^= int.from_bytes(m[o + 8 * i:o + 8 * i + 8], 'little')
        a = keccak_f(a)
    return b''.join(a[i % 5][i // 5].to_bytes(8, 'little') for i in range(4))


assert keccak256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
OMMERS = bytes.fromhex('1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347')


def fnv(b):
    h = 14695981039346656037
    for x in b:
        h = ((h ^ x) * 1099511628211) & M
    return h


def records(d):
    off = 0
    while off + 64 <= len(d):
        magic, cl, bl, _z, h = struct.unpack_from('<IIIIQ', d, off)
        if magic != 1396855892:
            sys.exit('bs_tool: no record at byte %d' % off)
        yield off, cl, bl, h
        off += 64 + cl + bl


def rlp_end(d, i):
    b = d[i]
    if b < 0x80:
        return i + 1
    if b < 0xb8:
        return i + 1 + b - 0x80
    if b < 0xc0:
        n = b - 0xb7
        return i + 1 + n + int.from_bytes(d[i + 1:i + 1 + n], 'big')
    if b < 0xf8:
        return i + 1 + b - 0xc0
    n = b - 0xf7
    return i + 1 + n + int.from_bytes(d[i + 1:i + 1 + n], 'big')


def header(d, off, cl, bl):
    # (list start, list end, parent hash at, state root at): the header's
    # RLP list is the one just before its parent hash whose keccak is the
    # stored digest (the first one before it that ends past it otherwise)
    blk = off + 64 + cl
    i = d.find(OMMERS, blk, blk + bl)
    if i < 0 or d[i - 1] != 0xa0 or d[i - 34] != 0xa0 or d[i + 32] != 0x94 or d[i + 53] != 0xa0:
        return None
    p = i - 33
    dig = bytes(d[off + 24:off + 56])
    first = None
    for s in range(p - 2, max(blk, p - 40) - 1, -1):
        if d[s] >= 0xc0:
            e = rlp_end(d, s)
            if p < e <= blk + bl:
                if keccak256(bytes(d[s:e])) == dig:
                    return s, e, p, i + 54
                first = first or (s, e, p, i + 54)
    return first


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'sizes':
        d = open(sys.argv[2], 'rb').read()
        for off, cl, bl, h in records(d):
            print(h, bl)
        return 0
    if cmd == 'check':
        d = open(sys.argv[2], 'rb').read()
        want = int(sys.argv[3])
        by = {h: (off, cl, bl) for off, cl, bl, h in records(d)}
        if want not in by:
            print('none none')
            return 1
        off, cl, bl = by[want]
        hd = header(d, off, cl, bl)
        if hd is None:
            print('unknown unknown')
            return 1
        s, e, p, _r = hd
        ok = keccak256(bytes(d[s:e])) == bytes(d[off + 24:off + 56])
        par = 'none'
        if want - 1 in by:
            po = by[want - 1][0]
            par = 'ok' if bytes(d[p:p + 32]) == bytes(d[po + 24:po + 56]) else 'bad'
        print('hash %s parent %s' % ('ok' if ok else 'bad', par))
        return 0
    if cmd == 'flip':
        d = bytearray(open(sys.argv[2], 'rb').read())
        want = int(sys.argv[4])
        rehash = len(sys.argv) > 5 and sys.argv[5] == 'rehash'
        for off, cl, bl, h in records(d):
            if h != want:
                continue
            hd = header(d, off, cl, bl)
            if hd is None:
                sys.exit('bs_tool: no header layout in block %d' % h)
            s, e, _p, r = hd
            old = bytes(d[r:r + 32])
            d[r] ^= 0x01
            if rehash:
                d[off + 24:off + 56] = keccak256(bytes(d[s:e]))
            end = off + 64 + cl + bl
            struct.pack_into('<Q', d, off + 56, fnv(bytes(d[off:off + 56]) + bytes(d[off + 64:end])))
            open(sys.argv[3], 'wb').write(d)
            print('bs_tool: block %d: state root %s -> %s%s' % (h, old.hex(), bytes(d[r:r + 32]).hex(),
                                                              ', digest redone' if rehash else ''))
            return 0
        sys.exit('bs_tool: no block %d' % want)
    sys.exit('usage: bs_tool.py check STORE HEIGHT | flip STORE OUT HEIGHT [rehash] | sizes STORE')


if __name__ == '__main__':
    sys.exit(main())
