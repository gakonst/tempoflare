# A state-bloat dump v1 (tempo-xtask generate-state-bloat's format, zempo
# src/sync/bloat/dump.zig): per account a 40-byte header ("TEMPOSB\0",
# version u16 BE 1, flags u16 0, address, pairs u64 BE) and pairs of (slot,
# value), 32 bytes each, big-endian. n entries: TIP-20 balance slots
# (keccak(holder . 9)) of n distinct holders spread over tokens
# 0x20c0..0000-0003, 1 apiece, then each token's slot 2 at 1 (the alloc may
# set it larger: the merge keeps the larger) and one zero entry (skipped).
# A third argument breaks it (tests/node/bloat/run.sh).
# usage: dump.py <out> <n> [magic|version|flags|empty|trunc|trunchdr|account|nofile]
import hashlib, struct, sys

def k256(b):
    # keccak-256 (not sha3-256): pure Python, fine for small dumps
    RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
          0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
          0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
          0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
          0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    M = (1 << 64) - 1
    rot = lambda x, n: ((x << n) | (x >> (64 - n))) & M if n else x
    rate = 136
    p = bytearray(b) + b'\x01' + b'\x00' * ((-len(b) - 1) % rate)
    p[-1] |= 0x80
    s = [[0] * 5 for _ in range(5)]
    for o in range(0, len(p), rate):
        for i in range(rate // 8):
            s[i % 5][i // 5] ^= int.from_bytes(p[o + 8 * i:o + 8 * i + 8], 'little')
        for rc in RC:
            c = [s[x][0] ^ s[x][1] ^ s[x][2] ^ s[x][3] ^ s[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
            s = [[s[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            bb = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    bb[y][(2 * x + 3 * y) % 5] = rot(s[x][y], R[x][y])
            s = [[bb[x][y] ^ (~bb[(x + 1) % 5][y] & bb[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            s[0][0] ^= rc
    return b''.join(s[i % 5][i // 5].to_bytes(8, 'little') for i in range(4))

out, n = sys.argv[1], int(sys.argv[2])
mode = sys.argv[3] if len(sys.argv) > 3 else ''
assert k256(b'').hex().startswith('c5d2460186f7233c')
tok = [bytes.fromhex('20c0' + '00' * 17 + '%02x' % t) for t in range(4)]
per = [[] for _ in tok]
for i in range(n):
    holder = hashlib.sha256(b'bloat holder %d' % i).digest()[:20]
    per[i % 4].append((k256(b'\x00' * 12 + holder + (9).to_bytes(32, 'big')), (1).to_bytes(32, 'big')))
for t in range(4):
    per[t].append(((2).to_bytes(32, 'big'), (1).to_bytes(32, 'big')))
per[0].append(((12345).to_bytes(32, 'big'), bytes(32)))
b = bytearray()
for t in range(4):
    a = tok[t]
    if mode == 'account' and t == 3:
        a = bytes.fromhex('20c0' + '00' * 17 + 'ff')
    pairs = per[t]
    if mode == 'empty' and t == 1:
        pairs = []
    hdr = b'TEMPOSB\x00' + struct.pack('>HH', 1, 0) + a + struct.pack('>Q', len(pairs))
    if mode == 'magic' and t == 0:
        hdr = b'TEMPOSX\x00' + hdr[8:]
    if mode == 'version' and t == 2:
        hdr = hdr[:8] + struct.pack('>H', 2) + hdr[10:]
    if mode == 'flags' and t == 1:
        hdr = hdr[:10] + struct.pack('>H', 1) + hdr[12:]
    b += hdr
    for k, v in pairs:
        b += k + v
if mode == 'trunc':
    b = b[:-7]
if mode == 'trunchdr':
    b += b'TEMPOSB\x00\x00\x01'
if mode != 'nofile':
    open(out, 'wb').write(bytes(b))
