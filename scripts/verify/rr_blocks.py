#!/usr/bin/env python3
"""rr_blocks.py: a tempolang chain as one RLP file per block, for Rust
tempo's tempo-reth import (scripts/verify/rust_replay.sh).

  python3 -I rr_blocks.py split --store FILE | --br FILE  OUTDIR [--checksum]
      FILE: the validator's block store (xe_box.sh LOAD_STORE, net/bstore.tl
      TLBS records; a later record for a height supersedes an earlier one) or
      xe_chain.sh's <out>.br (B <n> <hash> 0 / R <raw block hex> lines).
      Writes OUTDIR/blocks/<n, 9 digits>.rlp for heights 1..N (contiguous from
      1, ending at the first missing height), and OUTDIR/index.tsv with, per
      block: n hash parent state_root receipts_root tx_root gas_used gas_limit
      timestamp txs bytes claimed_hash. hash is keccak256 of the header's RLP
      as stored (what Rust computes for a canonical encoding); claimed_hash is
      the hash the store or the export names the block by. Checks every
      block's number, hash against its claimed hash and every parent link, and
      prints a summary line:
        rr_blocks: blocks 1..N, T txs, genesis parent 0x.., tip 0x..
      --checksum: also check each store record's FNV-1a (slow in Python).
      Exit 1 on any check failure or no block.
  python3 -I rr_blocks.py tamper OUTDIR N FIELD OUT.br
      Blocks 1..N of a split chain as a .br, block N's FIELD (state_root,
      tx_root, receipts_root or logs_bloom) changed: a negative control.
  python3 -I rr_blocks.py tie OUTDIR/index.tsv BLOCKS.jsonl
      load_sum.py's RPC blocks (blocks-<phase>.jsonl) against the chain: same
      tx count and gas used at every height RPC served.
  python3 -I rr_blocks.py txs OUTDIR N
      Block N's transactions: index, type, tx hash, bytes (for a divergence).
Stdlib only (keccak256 in pure Python: header and tx hashes only).
"""
import os
import struct
import sys

# keccak256 (Keccak-f[1600], rate 136, pad 0x01)
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _f(A):
    for rc in _RC:
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ (((C[(x + 1) % 5] << 1) | (C[(x + 1) % 5] >> 63)) & _M) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _ROT[x][y]
                v = A[x][y]
                B[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & _M if r else v
        A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        A[0][0] ^= rc
    return A


def keccak256(data):
    rate = 136
    p = bytearray(data)
    p.append(0x01)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            A[i % 5][i // 5] ^= struct.unpack_from('<Q', p, off + 8 * i)[0]
        A = _f(A)
    return b''.join(struct.pack('<Q', A[i % 5][i // 5]) for i in range(4))


assert keccak256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'


def rlp_item(b, i):
    """(payload start, payload end, is list, item end) of the RLP item at b[i]."""
    c = b[i]
    if c < 0x80:
        return i, i + 1, False, i + 1
    if c < 0xb8:
        n = c - 0x80
        return i + 1, i + 1 + n, False, i + 1 + n
    if c < 0xc0:
        ll = c - 0xb7
        n = int.from_bytes(b[i + 1:i + 1 + ll], 'big')
        return i + 1 + ll, i + 1 + ll + n, False, i + 1 + ll + n
    if c < 0xf8:
        n = c - 0xc0
        return i + 1, i + 1 + n, True, i + 1 + n
    ll = c - 0xf7
    n = int.from_bytes(b[i + 1:i + 1 + ll], 'big')
    return i + 1 + ll, i + 1 + ll + n, True, i + 1 + ll + n


def rlp_list(b, s, e):
    """[(item start, item end, payload start, payload end, is list)] of the list payload b[s:e]."""
    out = []
    i = s
    while i < e:
        ps, pe, isl, ie = rlp_item(b, i)
        out.append((i, ie, ps, pe, isl))
        i = ie
    if i != e:
        raise ValueError('rlp: list overruns its payload')
    return out


def block_parts(raw):
    """(header bytes, header fields, tx items) of a raw RLP Tempo block:
    [TempoHeader, txs, ommers, withdrawals?], TempoHeader = [general_gas_limit,
    shared_gas_limit, timestamp_millis_part, inner eth header, consensus_context?]."""
    ps, pe, isl, ie = rlp_item(raw, 0)
    if not isl or ie != len(raw):
        raise ValueError('block: not one RLP list (%d of %d bytes)' % (ie, len(raw)))
    items = rlp_list(raw, ps, pe)
    hs, he, hps, hpe, _ = items[0]
    th = rlp_list(raw, hps, hpe)
    inner = rlp_list(raw, th[3][2], th[3][3])

    def f(k):
        return raw[inner[k][2]:inner[k][3]]
    fields = {
        'parent': f(0).hex(), 'state_root': f(3).hex(), 'tx_root': f(4).hex(), 'receipts_root': f(5).hex(),
        'number': int.from_bytes(f(8), 'big'), 'gas_limit': int.from_bytes(f(9), 'big'),
        'gas_used': int.from_bytes(f(10), 'big'), 'timestamp': int.from_bytes(f(11), 'big'),
    }
    txs = rlp_list(raw, items[1][2], items[1][3]) if len(items) > 1 else []
    return raw[hs:he], fields, txs


BS_HDR = 64
BS_MAGIC = 1396855892


def read_store(path, checksum):
    """{height: (digest hex, raw block)} of a TLBS block store (net/bstore.tl); later records supersede."""
    by_h = {}
    with open(path, 'rb') as fh:
        data = fh.read()
    off = 0
    while off + BS_HDR <= len(data):
        magic, cl, bl, _z, h = struct.unpack_from('<IIIIQ', data, off)
        if magic != BS_MAGIC:
            raise ValueError('store: bad magic at offset %d' % off)
        end = off + BS_HDR + cl + bl
        if end > len(data):
            print('rr_blocks: store: torn tail of %d bytes ignored' % (len(data) - off), file=sys.stderr)
            break
        if checksum:
            fnv = 14695981039346656037
            for c in data[off:off + 56]:
                fnv = ((fnv ^ c) * 1099511628211) & _M
            for c in data[off + BS_HDR:end]:
                fnv = ((fnv ^ c) * 1099511628211) & _M
            if fnv != struct.unpack_from('<Q', data, off + 56)[0]:
                raise ValueError('store: bad checksum at offset %d (height %d)' % (off, h))
        by_h[h] = (data[off + 24:off + 56].hex(), data[off + BS_HDR + cl:end])
        off = end
    return by_h


def read_br(path):
    by_h = {}
    pend = None
    with open(path) as fh:
        for line in fh:
            p = line.split()
            if not p:
                continue
            if p[0] == 'B':
                pend = (int(p[1]), p[2].lower().replace('0x', ''))
            elif p[0] == 'R' and pend is not None:
                hx = p[1][2:] if p[1].startswith('0x') else p[1]
                by_h[pend[0]] = (pend[1], bytes.fromhex(hx))
                pend = None
    return by_h


def split(kind, src, outdir, checksum):
    by_h = read_store(src, checksum) if kind == '--store' else read_br(src)
    os.makedirs(os.path.join(outdir, 'blocks'), exist_ok=True)
    n = 1
    prev = None
    txs_total = 0
    bad = []
    g_parent = None
    with open(os.path.join(outdir, 'index.tsv'), 'w') as ix:
        ix.write('n\thash\tparent\tstate_root\treceipts_root\ttx_root\tgas_used\tgas_limit\ttimestamp\ttxs\tbytes\tclaimed_hash\n')
        while n in by_h:
            claimed, raw = by_h[n]
            header, fl, txs = block_parts(raw)
            h = keccak256(header).hex()
            if fl['number'] != n:
                bad.append('block %d: header number %d' % (n, fl['number']))
            if h != claimed:
                bad.append('block %d: keccak(header) 0x%s, the store names it 0x%s' % (n, h, claimed))
            if n == 1:
                g_parent = fl['parent']
            elif fl['parent'] != prev:
                bad.append('block %d: parent 0x%s, block %d is 0x%s' % (n, fl['parent'], n - 1, prev))
            with open(os.path.join(outdir, 'blocks', '%09d.rlp' % n), 'wb') as bf:
                bf.write(raw)
            ix.write('%d\t0x%s\t0x%s\t0x%s\t0x%s\t0x%s\t%d\t%d\t%d\t%d\t%d\t0x%s\n' % (
                n, h, fl['parent'], fl['state_root'], fl['receipts_root'], fl['tx_root'], fl['gas_used'],
                fl['gas_limit'], fl['timestamp'], len(txs), len(raw), claimed))
            txs_total += len(txs)
            prev = h
            n += 1
    above = sorted(k for k in by_h if k > n)
    for b in bad:
        print('rr_blocks: ' + b, file=sys.stderr)
    print('rr_blocks: blocks 1..%d, %d txs, genesis parent 0x%s, tip 0x%s%s%s' % (
        n - 1, txs_total, g_parent or '', prev or '',
        (', %d stored heights past a gap at %d' % (len(above), n)) if above else '',
        (', %d CHECK FAILURES' % len(bad)) if bad else ''))
    return 1 if bad or n == 1 else 0


def txs(outdir, n):
    with open(os.path.join(outdir, 'blocks', '%09d.rlp' % n), 'rb') as bf:
        raw = bf.read()
    _, _, items = block_parts(raw)
    for k, (s, e, ps, pe, isl) in enumerate(items):
        enc = raw[s:e] if isl else raw[ps:pe]   # legacy: the list; typed: type || payload
        print('%d\t0x%02x\t0x%s\t%d' % (k, 0 if isl else enc[0], keccak256(enc).hex(), len(enc)))
    return 0


FIELDS = {'state_root': 3, 'tx_root': 4, 'receipts_root': 5, 'logs_bloom': 6}


def tamper(outdir, n, field, dst):
    """A .br of blocks 1..n of a split chain with block n's header FIELD (a
    root or the bloom) changed in place (its last byte flipped), named by its
    new hash: a negative control for the replay (Rust must refuse block n)."""
    with open(dst, 'w') as out:
        for k in range(1, n + 1):
            with open(os.path.join(outdir, 'blocks', '%09d.rlp' % k), 'rb') as bf:
                raw = bytearray(bf.read())
            if k == n:
                ps, pe, _, _ = rlp_item(raw, 0)
                items = rlp_list(raw, ps, pe)
                th = rlp_list(raw, items[0][2], items[0][3])
                inner = rlp_list(raw, th[3][2], th[3][3])
                e = inner[FIELDS[field]][3]
                raw[e - 1] ^= 0x01
            header, _, _ = block_parts(bytes(raw))
            out.write('B %d 0x%s 0\nR 0x%s\n' % (k, keccak256(header).hex(), bytes(raw).hex()))
    return 0


def tie(index, blocks):
    """The blocks load_sum.py counted over RPC (its blocks-<phase>.jsonl:
    number, txs, gas) against the split chain's index.tsv: every RPC height
    must be in the replayed chain with the same tx count and gas used."""
    ix = {}
    with open(index) as fh:
        next(fh)
        for line in fh:
            p = line.rstrip('\n').split('\t')
            ix[int(p[0])] = (int(p[9]), int(p[6]))
    import json
    n = bad = txs = 0
    first = None
    with open(blocks) as fh:
        for line in fh:
            if not line.strip():
                continue
            b = json.loads(line)
            k = int(b['number'])
            n += 1
            txs += int(b['txs'])
            got = ix.get(k)
            if got is None or got[0] != int(b['txs']) or got[1] != int(b['gas']):
                bad += 1
                if first is None:
                    first = (k, b['txs'], b['gas'], got)
    print('rr_blocks: tie: %d RPC blocks (%d txs), %d differ from the chain%s' % (
        n, txs, bad, '' if first is None else ' (first: height %d rpc txs %s gas %s, chain %s)' % first))
    return 1 if bad or n == 0 else 0


def main(a):
    if len(a) >= 4 and a[0] == 'split' and a[1] in ('--store', '--br'):
        return split(a[1], a[2], a[3], '--checksum' in a[4:])
    if len(a) == 5 and a[0] == 'tamper' and a[3] in FIELDS:
        return tamper(a[1], int(a[2]), a[3], a[4])
    if len(a) == 3 and a[0] == 'tie':
        return tie(a[1], a[2])
    if len(a) == 3 and a[0] == 'txs':
        return txs(a[1], int(a[2]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
