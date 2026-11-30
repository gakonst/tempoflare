// The JSON-RPC block store's writers and tx lookup, checked (no @legacy):
// the ring allocator (rs_alloc) and the open-addressed block and tx hash
// tables (rs_ht_put, rs_tx_put, rs_tx_by_hash) over node/rpc.tl's rs_*
// globals. rs_ht_key and rs_ht_num are span globals of RS_HTB bytes;
// rs_tx_key, rs_tx_num and rs_tx_idx of rs_txht words, fixed by rpc_init
// (@once) before it maps them. The readers are node/rpc_leaf.tl's.

@deterministic;

// Word e of the cap-word table tab (0 past it); its store (none past it).
@total @span(tab, cap * 8) fn rs_wget(tab: u64, cap: u64, e: u64) -> u64 {
    if e >= cap {
        return 0;
    }
    return load64(tab + e * 8);
}
@total @span(tab, cap * 8) fn rs_wset(tab: u64, cap: u64, e: u64, v: u64) -> u64 {
    if e < cap {
        store64(tab + e * 8, v);
    }
    return 0;
}

// Tx by hash: returns the slot and sets rs_found_idx, or RS_NONE.
var rs_found_idx: u64;
@total @span(h32, 32) fn rs_tx_by_hash(h32: u64) -> u64 {
    if rs_tx_key == 0 || rs_tx_num == 0 || rs_tx_idx == 0 || rs_txht == 0 {
        return RS_NONE;
    }
    let k = rs_key(h32);
    let i = (k >> 8) % rs_txht;
    let j = 0;
    while j < RS_PROBE fuel RS_PROBE {
        let e = wadd(i, j) % rs_txht;
        if rs_wget(rs_tx_key, rs_txht, e) == k {
            let s = rs_slot(rs_wget(rs_tx_num, rs_txht, e));
            let x = rs_wget(rs_tx_idx, rs_txht, e);
            if s != RS_NONE {
                let ntx = load64(rs_rec(s) + 8);
                if x < ntx && x < IMP_MAX_TX {
                    let o = RS_HDR + x * RS_TX + 32;
                    if mem_eq(rs_at(s, o, 32), h32, 32) == 1 {
                        rs_found_idx = x;
                        return s;
                    }
                }
            }
        }
        j = j + 1;
    }
    return RS_NONE;
}

// Insert into an open-addressed table: the first free or stale cell of the
// probe run, else the home cell.
@total @span(h32, 32) fn rs_ht_put(h32: u64, num: u64) -> u64 {
    if rs_ht_key == 0 || rs_ht_num == 0 {
        return 0;
    }
    let k = rs_key(h32);
    let i = (k >> 8) % RS_HT;
    let j = 0;
    let pick = i;
    while j < RS_PROBE fuel RS_PROBE {
        let e = (i + j) % RS_HT;
        let ek = load64(rs_ht_key + e * 8);
        if ek == 0 || ek == k || rs_slot(load64(rs_ht_num + e * 8)) == RS_NONE {
            pick = e;
            break;
        }
        j = j + 1;
    }
    store64(rs_ht_key + pick * 8, k);
    store64(rs_ht_num + pick * 8, num);
    return 0;
}

@total @span(h32, 32) fn rs_tx_put(h32: u64, num: u64, idx: u64) -> u64 {
    if rs_tx_key == 0 || rs_tx_num == 0 || rs_tx_idx == 0 || rs_txht == 0 {
        return 0;
    }
    let k = rs_key(h32);
    let i = (k >> 8) % rs_txht;
    let j = 0;
    let pick = i;
    while j < RS_PROBE fuel RS_PROBE {
        let e = wadd(i, j) % rs_txht;
        let ek = rs_wget(rs_tx_key, rs_txht, e);
        if ek == 0 || ek == k || rs_slot(rs_wget(rs_tx_num, rs_txht, e)) == RS_NONE {
            pick = e;
            break;
        }
        j = j + 1;
    }
    rs_wset(rs_tx_key, rs_txht, pick, k);
    rs_wset(rs_tx_num, rs_txht, pick, num);
    rs_wset(rs_tx_idx, rs_txht, pick, idx);
    return 0;
}

// Room for a record of n bytes: wraps the ring and evicts the oldest
// records it overlaps; returns the offset, or RS_NONE when n is too big.
// On a wrap the records left between the last write and the ring's end
// (the oldest) go first, so the eviction below meets the records at the
// ring's start in write order.
@total fn rs_alloc(n: u64) -> u64 {
    if n > rs_cap / 4 || rs_head_off > rs_cap {
        return RS_NONE;
    }
    let h = wadd(rs_head_off, 7) / 8 * 8;
    if wadd(h, n) > rs_cap {
        while rs_fifo_n > 0 fuel RS_SLOTS {
            let t = rs_fifo_t % RS_SLOTS;
            if rs_fifo_o[t] < h {
                break;
            }
            let s = rs_fifo_s[t];
            if s < RS_SLOTS {
                if rs_off[s] == rs_fifo_o[t] {
                    rs_num[s] = 0;
                }
            }
            rs_fifo_t = (t + 1) % RS_SLOTS;
            rs_fifo_n = rs_fifo_n - 1;
        }
        h = 0;
    }
    while rs_fifo_n > 0 fuel RS_SLOTS {
        let t = rs_fifo_t % RS_SLOTS;
        let s = rs_fifo_s[t];
        let o = rs_fifo_o[t];
        if s < RS_SLOTS {
            if rs_num[s] != 0 && rs_off[s] == o {
                if wadd(o, rs_len[s]) <= h || o >= wadd(h, n) {
                    break;
                }
                rs_num[s] = 0;
            }
        }
        rs_fifo_t = (t + 1) % RS_SLOTS;
        rs_fifo_n = rs_fifo_n - 1;
    }
    rs_head_off = wadd(h, n);
    return h;
}
