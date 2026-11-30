#!/usr/bin/env python3
# xe_chain_check.py: ties a load's measured blocks to the chain a validator
# replayed (scripts/engine/xe_box.sh verify). The block store the replay
# executed (load.sh's LOAD_STORE, net/bstore.tl records: the last record of a
# height wins) gives each height's digest (the replay re-hashes every block
# and stops at one whose hash differs: node/voter.tl vt_node_block) and its
# transaction count (the block's RLP: [header, transactions, ...]). Every
# height 1..<m> (the blocks the replay executed) must be in the store, and
#   --chain FILE  every line "<n> <hash> <stateRoot> <receiptsRoot> <txs>" of
#                 the node's chain over RPC (scripts/engine/xe_chain.sh, load.sh
#                 LOAD_CHAIN) above block 0 is a replayed height with the
#                 store's hash and transaction count, and it holds every block
#                 of ROWS (it may end below <m>: the node finalizes blocks
#                 after load.sh reads its chain, until it stops)
#   --fin N HASH  the run's last finalized block (its node log's F line) is the
#                 store's block N
#   ROWS...       every row of load_sum.py's blocks-<phase>.jsonl (the blocks
#                 its tps counted are a subset) is a replayed height with the
#                 store's transaction count (and hash, when the row has one)
# Prints "chain_ok 0|1", "chain_rows <rows checked>", "chain_lines <chain
# lines checked>", "chain_top <its last block>" and, on a failure,
# "chain_bad <height> <why>" (the first).
#   xe_chain_check.py <store> <m> [--chain FILE] [--fin N HASH] [ROWS...]
import json, struct, sys


def rlp_item(b, i):
    """(payload start, payload length, is a list) of the RLP item at i"""
    c = b[i]
    if c < 0x80:
        return i, 1, False
    if c < 0xB8:
        return i + 1, c - 0x80, False
    if c < 0xC0:
        n = c - 0xB7
        return i + 1 + n, int.from_bytes(b[i + 1:i + 1 + n], "big"), False
    if c < 0xF8:
        return i + 1, c - 0xC0, True
    n = c - 0xF7
    return i + 1 + n, int.from_bytes(b[i + 1:i + 1 + n], "big"), True


def tx_count(blk):
    s, _, lst = rlp_item(blk, 0)
    if not lst:
        raise ValueError("block is not an RLP list")
    hs, hn, _ = rlp_item(blk, s)          # the header
    ts, tn, lst = rlp_item(blk, hs + hn)  # the transactions
    if not lst:
        raise ValueError("block's second item is not a list")
    k, i = 0, ts
    while i < ts + tn:
        ps, pn, _ = rlp_item(blk, i)
        i = ps + pn
        k += 1
    return k


def read_store(path):
    """height -> (digest hex, block bytes) of the last record of each height"""
    out = {}
    with open(path, "rb") as f:
        data = f.read()
    off = 0
    while off + 64 <= len(data):
        magic, cl, bl, _, h = struct.unpack_from("<IIIIQ", data, off)
        if magic != 1396855892 or off + 64 + cl + bl > len(data):
            break  # a torn tail: what the validator's bs_open cuts
        out[h] = (data[off + 24:off + 56].hex(), data[off + 64 + cl:off + 64 + cl + bl])
        off += 64 + cl + bl
    return out


def hx(s):
    s = s.lower()
    return s[2:] if s.startswith("0x") else s


def main(a):
    st, m = a[0], int(a[1])
    chain, fin, rows = None, None, []
    i = 2
    while i < len(a):
        if a[i] == "--chain":
            chain = a[i + 1]
            i += 2
        elif a[i] == "--fin":
            fin = (int(a[i + 1]), hx(a[i + 2]))
            i += 3
        else:
            rows.append(a[i])
            i += 1
    store = read_store(st)
    bad = []
    txs = {}

    def fail(h, why):
        if not bad:
            bad.append((h, why))

    for h in range(1, m + 1):
        if h not in store:
            fail(h, "not in the block store")
            break
        try:
            txs[h] = tx_count(store[h][1])
        except (IndexError, ValueError) as e:
            fail(h, "block does not decode (%s)" % e)
            break
    nl = nr = 0
    top = None
    if chain is not None and not bad:
        top = 0
        for ln in open(chain):
            f = ln.split()
            if len(f) < 5 or f[0] == "0":
                continue
            n = int(f[0])
            top = max(top, n)
            nl += 1
            if n > m:
                fail(n, "in the node's chain but not replayed")
                break
            if hx(f[1]) != store[n][0]:
                fail(n, "hash %s over RPC, 0x%s replayed" % (f[1], store[n][0]))
                break
            if int(f[4]) != txs[n]:
                fail(n, "%s transactions over RPC, %d replayed" % (f[4], txs[n]))
                break
    if fin is not None and not bad:
        n, h = fin
        if n > m:
            fail(n, "the run's last finalized block was not replayed")
        elif store[n][0] != h:
            fail(n, "finalized 0x%s, replayed 0x%s" % (h, store[n][0]))
    for r in rows:
        if bad:
            break
        for ln in open(r):
            b = json.loads(ln)
            n = b["number"]
            nr += 1
            if n < 1 or n > m:
                fail(n, "counted by load_sum (%s) but not replayed" % r)
                break
            if top is not None and n > top:
                fail(n, "counted by load_sum (%s) but not in the node's chain (it ends at %d)" % (r, top))
                break
            if b["txs"] != txs[n]:
                fail(n, "%d transactions in %s, %d replayed" % (b["txs"], r, txs[n]))
                break
            if "hash" in b and hx(b["hash"]) != store[n][0]:
                fail(n, "hash %s in %s, 0x%s replayed" % (b["hash"], r, store[n][0]))
                break
    print("chain_ok", 0 if bad else 1)
    print("chain_rows", nr)
    print("chain_lines", nl)
    print("chain_top", "" if top is None else top)
    if bad:
        print("chain_bad", bad[0][0], bad[0][1])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
