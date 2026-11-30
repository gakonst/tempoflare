#!/usr/bin/env python3
"""The bench workload's conflict graph per block, from a recorded chain.

  python3 -I scripts/engine/xe_conflicts.py RPC_URL FIRST LAST [--json OUT]

RPC_URL is a node serving the chain with its debug API (tempolang's
debug_traceBlockByNumber, node/rpc_trace.tl, or Rust tempo's): the replaying
validator xe_box.sh verify or tests/node/pipe_devnet start. Every block from
FIRST to LAST is read with its transactions and traced twice with
prestateTracer: plain (every account, balance, nonce, code and storage slot a
transaction touched) and diffMode (what it wrote). A state key is
(address, field) for balance, nonce and code, or (address, slot).

Per block, and summed over the range:
  shared     transactions that write a key another transaction of the block
             writes (write-write), and those that touch (read or write) a key
             another one writes (any conflict a parallel engine must order)
  keys       the shared keys, most transactions first, each labelled by what
             it is: a slot is matched against the balances-style mapping slot
             keccak(holder || i), i < 16, of the transaction's sender, its
             transfer recipients and the block's beneficiary; a key that
             matches none is global (a contract's counter, total supply, a fee
             accumulator)
  component  the largest connected component of the conflict graph
             (transactions joined by a key one writes and another touches),
             as transactions and as a share of the block
  shards     transactions partitioned by sender into P = 2, 4, 6, 8 shards
             (a hash of the sender, mod P): the share that touches a key a
             transaction of another shard writes, before and after the
             commutative keys (below) are taken out
  commutative  the keys a sharded engine would keep as per-shard deltas,
             merged at block end: global keys and the beneficiary's own keys
             written by more than one transaction (fee accrual, total supply,
             the fee recipient's balance)
"""
import hashlib, json, sys, urllib.request

# keccak-256 (Ethereum's), pure Python
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M64 = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def keccak256(m):
    m = bytearray(m)
    m.append(1)
    while len(m) % 136:
        m.append(0)
    m[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for o in range(0, len(m), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(m[o + 8 * i:o + 8 * i + 8], 'little')
        for rc in RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], ROT[x][y])
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b''.join(a[i % 5][i // 5].to_bytes(8, 'little') for i in range(4))


assert keccak256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'

URL = None


def rpc(method, params):
    req = urllib.request.Request(URL, json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode(),
                                 {'content-type': 'application/json'})
    with urllib.request.urlopen(req, timeout=600) as r:
        out = json.loads(r.read())
    if 'error' in out:
        raise RuntimeError('%s: %s' % (method, out['error']))
    return out['result']


def norm(a):
    return a.lower()


def slot_hex(s):
    return '0x' + s[2:].rjust(64, '0').lower()


def keys_of(state):
    """{address: {balance, nonce, code, storage}} -> set of keys"""
    ks = set()
    for addr, acct in (state or {}).items():
        a = norm(addr)
        for f in ('balance', 'nonce', 'code'):
            if f in acct:
                ks.add((a, f))
        for s in (acct.get('storage') or {}):
            ks.add((a, slot_hex(s)))
    return ks


SEL_TRANSFER = ('a9059cbb', '95777d59', '23b872dd')   # transfer, transferWithMemo, transferFrom


def recipients(tx):
    """addresses a transfer-like call names, from the tx's calls (0x76) or input"""
    calls = tx.get('calls') or [{'to': tx.get('to'), 'input': tx.get('input') or tx.get('data') or '0x'}]
    out = set()
    for c in calls:
        d = (c.get('input') or c.get('data') or '0x')[2:]
        if len(d) >= 8 + 64 and d[:8] in SEL_TRANSFER:
            w = d[8:8 + 64] if d[:8] != '23b872dd' else d[8 + 64:8 + 128]
            out.add('0x' + w[24:])
        if c.get('to'):
            out.add(norm(c['to']))
    return out


_mslot = {}


def map_slot(holder, i):
    k = (holder, i)
    if k not in _mslot:
        _mslot[k] = '0x' + keccak256(bytes.fromhex(holder[2:].rjust(64, '0')) + i.to_bytes(32, 'big')).hex()
    return _mslot[k]


class UF:
    def __init__(s, n):
        s.p = list(range(n))

    def f(s, x):
        while s.p[x] != x:
            s.p[x] = s.p[s.p[x]]
            x = s.p[x]
        return x

    def u(s, a, b):
        a, b = s.f(a), s.f(b)
        if a != b:
            s.p[a] = b


def label(key, holders, beneficiary):
    """holders: [(address, role)] of the transactions that touch the key"""
    addr, f = key
    if f in ('balance', 'nonce', 'code'):
        if addr == beneficiary:
            return 'beneficiary.' + f
        for h, who in holders:
            if h == addr:
                return '%s.%s' % (who, f)
        return 'account.' + f
    for holder, who in [(beneficiary, 'beneficiary')] + holders:
        for i in range(16):
            if map_slot(holder, i) == f:
                return 'map[%s][%d]' % (who, i)
    return 'global'


def block_stats(n):
    blk = rpc('eth_getBlockByNumber', [hex(n), True])
    txs = blk['transactions']
    if not txs:
        return None
    beneficiary = norm(blk.get('miner') or blk.get('beneficiary') or '0x0')
    opt = lambda d: {'tracer': 'prestateTracer', 'tracerConfig': {'diffMode': d}}
    pre = rpc('debug_traceBlockByNumber', [hex(n), opt(False)])
    dif = rpc('debug_traceBlockByNumber', [hex(n), opt(True)])
    T = len(txs)
    touch = [keys_of(p['result']) for p in pre]
    write = []
    for d in dif:
        r = d['result']
        # what diffMode lists in post was written; a key only in pre was
        # cleared (a storage slot set to zero, an account removed): written too
        w = keys_of(r.get('post')) | (keys_of(r.get('pre')) - keys_of(r.get('post')))
        write.append(w)
    for i in range(T):
        touch[i] |= write[i]
    senders = [norm(t['from']) for t in txs]
    wcount, tcount = {}, {}
    for i in range(T):
        for k in write[i]:
            wcount[k] = wcount.get(k, 0) + 1
        for k in touch[i]:
            tcount[k] = tcount.get(k, 0) + 1
    shared_w = {k for k, c in wcount.items() if c > 1}
    # a key one tx writes and another touches
    conflict_keys = {k for k, c in wcount.items() if c >= 1 and tcount.get(k, 0) > 1}
    ww = sum(1 for i in range(T) if write[i] & shared_w)
    anyc = sum(1 for i in range(T) if touch[i] & conflict_keys)
    # a key's holders: the sender and recipients of the first transactions
    # that touch it (labelling hashes their mapping slots, so only a few)
    first = {}
    for i in range(T):
        for k in touch[i] & conflict_keys:
            l = first.setdefault(k, [])
            if len(l) < 3:
                l.append(i)
    rcp = [recipients(t) for t in txs]
    labels = {}
    for k in conflict_keys:
        hs = []
        for i in first.get(k, []):
            hs.append((senders[i], 'sender'))
            hs += [(r, 'recipient') for r in rcp[i]]
        labels[k] = label(k, hs, beneficiary)
    commut = {k for k in shared_w if labels[k] == 'global' or labels[k].startswith('beneficiary') or labels[k].startswith('map[beneficiary]')}
    # components over conflict keys
    def comp(keys):
        uf = UF(T)
        first = {}
        for i in range(T):
            for k in touch[i] & keys:
                if k in first:
                    uf.u(i, first[k])
                else:
                    first[k] = i
        sz = {}
        for i in range(T):
            r = uf.f(i)
            sz[r] = sz.get(r, 0) + 1
        return max(sz.values())
    big = comp(conflict_keys)
    big_c = comp(conflict_keys - commut)
    shard = {}
    # the shard of a sender: a hash of its address, mod P
    sid = [int.from_bytes(hashlib.blake2b(bytes.fromhex(s[2:]), digest_size=8).digest(), 'big') for s in senders]
    for P in (2, 4, 6, 8):
        res = []
        for drop in (set(), commut):
            ks = conflict_keys - drop
            wsh = {}
            for i in range(T):
                for k in write[i] & ks:
                    wsh.setdefault(k, set()).add(sid[i] % P)
            tsh = {}
            for i in range(T):
                for k in touch[i] & ks:
                    tsh.setdefault(k, set()).add(sid[i] % P)
            cross = 0
            for i in range(T):
                me = sid[i] % P
                bad = False
                for k in touch[i] & ks:
                    ws = wsh.get(k, set())
                    if (ws - {me}) or (k in write[i] and (tsh.get(k, set()) - {me})):
                        bad = True
                        break
                cross += bad
            res.append(cross)
        shard[P] = res
    top = sorted(conflict_keys, key=lambda k: -tcount[k])[:12]
    return {'block': n, 'txs': T, 'ww': ww, 'any': anyc, 'largest': big, 'largest_after_commutative': big_c,
            'shards': shard, 'commutative_keys': len(commut),
            'top_keys': [{'key': '%s:%s' % k, 'label': labels[k], 'writers': wcount.get(k, 0), 'touchers': tcount[k],
                          'commutative': k in commut} for k in top]}


def main():
    global URL
    URL, a, b = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    jo = sys.argv[sys.argv.index('--json') + 1] if '--json' in sys.argv else None
    rows = []
    for n in range(a, b + 1):
        s = block_stats(n)
        if s is None:
            continue
        rows.append(s)
        T = s['txs']
        print('block %d txs %d: write-write %.1f%% any-conflict %.1f%% largest component %d (%.1f%%; %d after commutative) '
              'cross-shard P2/4/6/8 %s' % (n, T, 100 * s['ww'] / T, 100 * s['any'] / T, s['largest'], 100 * s['largest'] / T,
                                           s['largest_after_commutative'],
                                           ' '.join('%.1f%%->%.1f%%' % (100 * s['shards'][P][0] / T, 100 * s['shards'][P][1] / T) for P in (2, 4, 6, 8))))
        sys.stdout.flush()
    if not rows:
        print('no blocks with transactions in %d..%d' % (a, b))
        return 1
    T = sum(r['txs'] for r in rows)
    print('total %d blocks %d txs: write-write %.2f%%, any-conflict %.2f%%, largest component median %.1f%% of its block, '
          'after commutative %.1f%%' % (len(rows), T, 100 * sum(r['ww'] for r in rows) / T, 100 * sum(r['any'] for r in rows) / T,
                                        sorted(100 * r['largest'] / r['txs'] for r in rows)[len(rows) // 2],
                                        sorted(100 * r['largest_after_commutative'] / r['txs'] for r in rows)[len(rows) // 2]))
    for P in (2, 4, 6, 8):
        print('shards P=%d: cross-shard conflicting %.2f%% before, %.2f%% after commutative deltas' % (
            P, 100 * sum(r['shards'][P][0] for r in rows) / T, 100 * sum(r['shards'][P][1] for r in rows) / T))
    agg = {}
    for r in rows:
        for k in r['top_keys']:
            e = agg.setdefault(k['label'] + ' ' + k['key'][:20], [0, 0, k['commutative']])
            e[0] += k['touchers']
            e[1] += k['writers']
    print('hottest keys (touchers, writers over the range; label, address prefix):')
    for name, (t, w, c) in sorted(agg.items(), key=lambda x: -x[1][0])[:10]:
        print('  %8d %8d %s%s' % (t, w, name, ' (commutative)' if c else ''))
    if jo:
        json.dump(rows, open(jo, 'w'), indent=1)
    return 0


if __name__ == '__main__':
    sys.exit(main())
