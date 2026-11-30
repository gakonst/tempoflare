// In-block parallel execution (TL_PAR): the drivers and the record walks
// over node/handler_par.tl's helpers. A record is walked by offset inside
// its n bytes (each walk takes @span(rec, n)): an entry's kind word and its
// fixed fields only once they lie inside, the next entry at px_rnext.

@deterministic;

const PX_RMAX = 140737488355328;   // 2^47: records lie below it (the arena and mmap)
const PX_NMAX = 1099511627776;     // 2^40: a record's length is below it
const PX_EMAX = 141836999983104;   // PX_RMAX + PX_NMAX: an entry of a record lies below it

// ---- in-block parallel execution (node/import.tl) ---------------------------
// exec_par_run (worker): runs tx on exec's emptied caches, recording every
// node read and write (exec/tempo.tl px_*) at rec, cap bytes: the record's
// length, or 0 when the tx must run on the committer instead (not
// recordable, not IfRes.Ok, or it changed a block-wide flag). Record: status
// (1: run on a speculated nonce, below), if_success, if_gas_used, the
// logs' offset, the ops to PxKind.End, the logs' length and bytes.
//
// Speculated nonces (TL_PARX workers, TL_PARX_SPEC=1, the default): a
// legacy-typed tx refused only for its nonce, the tx's nonce above the one
// this worker's state holds for its sender (an earlier tx of the sender ran
// on another worker or on the committer, so this worker never saw the
// increment), runs again with the sender's nonce set to the tx's in this
// worker's state first (journaled like its other writes, so the window's
// end drops it). In a valid block a tx's nonce is its sender's nonce at its
// place in the block, so the record then reads what the committer will
// have; its status 1 makes the committer check every read of it
// (exec_par_commit: px_full, no fast path, no window-owner skips), so a
// wrong guess is refused there and the tx runs on the committer as before.
// The Moderato replay had about 6% of all transactions refused on their
// worker this way (TxErr.Nonce), each then run on the committer.
@span(sender, 20, rec, cap) fn exec_par_run(tx: u64, sender: u64, env: u64, rec: u64, cap: u64) -> u64 {
    if cap < 8192 || cap >= PX_NMAX || rec >= PX_RMAX || tx >= POOL {
        return 0;
    }
    let bh = if_bh_miss;
    let nu = hd_nunsup;
    if_txquiet = 1;
    px_rok = 0;
    let sp = 0;
    let r = 0;
    let n = 0;
    let bc = cap - 4096;         // the recorder's room: cap >= 8192 above
    let att = 0;
    while att < 2 fuel 2 {
        att = att + 1;
        px_nw = 0;
        tp_miss = 0;
        sx_reset();
        tp_miss = 1;
        px_begin(mem_sl(rec, cap, 32, bc), bc);
        r = px_exec_tx(tx, sender, env);
        n = px_end();
        if att == 1 && r == IfRes.Invalid && px_spec_on == 1 && na_txerr == TxErr.Nonce && TxType(po[tx]) != TxType.Tempo && px_nonce_set(sender) == 1 {
            sp = 1;
        } else {
            break;
        }
    }
    px_lr = r;
    if r == IfRes.Ok || sp == 1 {
        px_rok = 1;              // its writes are in this worker's state, recorded or not
    }
    if n > bc {
        return 0;
    }
    if n == 0 || r != IfRes.Ok || if_bh_miss != bh || tp_bh_hit != 0 || hd_nunsup != nu || tp_cc_bad != 0 {
        return 0;
    }
    if px_hon == 1 {
        px_hints(rec, cap);
    }
    let lo = 32 + n;             // n <= cap - 4096: lo + 16 <= cap
    let ll = if_logs_len;
    if lo > cap {
        return 0;
    }
    let rm = cap - lo;
    if ll > rm || rm - ll < 16 {
        return 0;
    }
    px_rok = 0;
    store64(rec, sp);
    store64(rec + 8, if_success);
    store64(rec + 16, if_gas_used);
    store64(rec + 24, lo);
    let lg = mem_sl(rec, cap, lo, 8 + ll);
    store64(lg, ll);
    ev_move(lg + 8, if_logs, ll);
    return (lo + 15 + ll) & 18446744073709551608;
}

var px_lr: u64;               // the last exec_par_run's exec_tx status

// World seam (tl0c/det.tl): the TL_PAR_TIME clock read (timings only).
world handler_par_tail_os { clock: px_now; }
fn px_now() -> u64 {
    if px_tim == 0 {
        return 0;
    }
    syscall6(228, (px_tim / 2) * 2 + 1, bufaddr(px_clk), 0, 0, 0, 0);   // TL_PAR_TIME=2: thread CPU time
    return (load64(bufaddr(px_clk)) & 4294967295) * 1000000 + (load64(bufaddr(px_clk) + 8) & 4294967295) / 1000;
}

// The committer starts (on 1) or ends (0) a block run in parallel: from
// the workers' fork on it notes every node write (exec/tempo.tl px_wnote).
// The committer's scratch, on first use or at startup (node/handler.tl
// hd_static_init): arena blocks, untouched until a parallel block runs.
fn px_fd_alloc() -> u64 {
    if px_fd == 0 {
        px_fd = nd_alloc(PX_FDB);
    }
    return 0;
}

fn px_pn_alloc() -> u64 {
    if px_pn == 0 {
        px_pn = nd_alloc(PX_PNB);
    }
    return 0;
}

fn px_tf_alloc() -> u64 {
    if px_tf == 0 {
        px_tf = nd_alloc(PX_TFN);
    }
    return 0;
}

fn px_t_alloc() -> u64 {
    if px_t == 0 {
        px_t = nd_alloc(PX_TB);
    }
    return 0;
}

fn exec_par_begin(on: u64) -> u64 {
    px_fd_alloc();
    px_fdclr();
    px_pn_alloc();
    px_pnn = 0;
    px_bw_clear();
    px_tf_alloc();
    let tf = px_tfg();
    let z = 0;
    while z < 16384 fuel 16384 {   // PX_TFN / 8 words
        store64(tf + 8 * z, 0);
        z = z + 1;
    }
    px_tr_off = 0;
    return px_wbegin(on);
}

fn px_pn_flush() -> u64 {
    let j = 0;
    while j < px_pnn && j < PX_PNMAX fuel PX_PNMAX {
        if px_pn == 0 {
            exit(99);
        }
        let n = load64(px_pn + 16 * j + 8);
        px_pn_note(px_pn_rec(j, n), n);
        j = j + 1;
    }
    px_pnn = 0;
    return 0;
}

// px_pn's j-th record: px_pn_put stored it with its length n, from its
// @span(rec, n).
@trusted("px_pn pair j holds a record and its length n, stored together by px_pn_put from its @span(rec, n) (records stay mapped for the block); halts unless n matches") @span(return, n) fn px_pn_rec(j: u64, n: u64) -> u64 {
    if px_pn == 0 || j >= PX_PNMAX || load64(px_pn + 16 * j + 8) != n { rt_fatal(99); return 0; }
    return load64(px_pn + 16 * j);
}

@span(rec, n) fn px_pn_put(rec: u64, n: u64) -> u64 {
    if px_pn == 0 || px_pnn >= PX_PNMAX {
        return 1;
    }
    store64(px_pn + 16 * px_pnn, rec);
    store64(px_pn + 16 * px_pnn + 8, n);
    px_pnn = px_pnn + 1;
    return 0;
}

// Notes the record's writes (px_wnote) for the committer.
@span(rec, n) fn px_pn_note(rec: u64, n: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let off = 32;
    let it1 = 0;
    while it1 < PX_SCAN fuel PX_SCAN {
        it1 = it1 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            return 0;
        }
        if n - off < 40 {
            exit(70);
        }
        let p1 = rec + off;
        if k == PxKind.WDestroy {
            px_wnote(p1 + 8, 1);
        } else if k == PxKind.WCode || k == PxKind.WAcct {
            px_wnote(p1 + 8, 0);
        } else if k == PxKind.WCc {
            px_wnote(p1 + 8, 2);
        } else if k == PxKind.WSlot {
            if n - off < 104 {
                exit(70);
            }
            let q1 = rec + off;
            px_wnotek(q1 + 8, q1 + 32);
        }
        off = px_rnext(rec, n, off);
    }
    exit(70);
    return 0;
}

// The offset after the entry at off (not PxKind.End) of record rec's n bytes;
// halts unless the entry lies inside them.
@span(rec, n) fn px_rnext(rec: u64, n: u64, off: Off) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX || off > n || n - off < 40 {
        exit(70);
    }
    let l = px_oplen(rec + off);
    if l > n - off {
        exit(70);
    }
    return off + l;
}

// exec_tx (handler.tl) runs pool transaction tx on this worker's state.
@trusted("node interface: exec_tx (handler.tl) runs pool transaction tx from sender with env, its only effects the worker's state and the px record px_begin opened") fn px_exec_tx(tx: u64, sender: u64, env: u64) -> u64 {
    return exec_tx(tx, sender, env);
}

// px_bw and px_bwt are span globals (nd_alloc(PX_BWB), nd_alloc(PX_BWTB),
// their only assignments): px_bwe is entry j, px_bwtg the table.
@span(return, PX_BWE) fn px_bwe(j: u64) -> u64 {
    if px_bw == 0 || j >= PX_BWMAX {
        exit(99);
    }
    return px_bw + PX_BWE * j;
}

@span(return, PX_BWTB) fn px_bwtg() -> u64 {
    if px_bwt == 0 {
        exit(99);
    }
    return px_bwt;
}

// The entry a nonzero table word x names (its low half: index + 1).
@span(return, PX_BWE) fn px_bwx(x: u64) -> u64 {
    let ix = x & 4294967295;
    if ix == 0 {
        exit(99);
    }
    return px_bwe(ix - 1);
}

// The buffered writes and their table, on first use or at startup
// (node/handler.tl hd_static_init). nd_alloc's bytes are zeroed, so the table
// starts empty without a pass over its 4 MiB.
fn px_bw_alloc() -> u64 {
    if px_bw == 0 {
        px_bw = nd_alloc(PX_BWB);
        px_bwt = nd_alloc(PX_BWTB);
    }
    return 0;
}

fn px_bw_clear() -> u64 {
    px_bw_alloc();
    // empty the table through its entries, each at the slot px_bw_putw
    // recorded in it (at 136): no probe, so the order does not matter
    // (#432: probing again while emptying, an earlier entry's emptied slot
    // ended a later one's probe and left it in the table, which then
    // filled up; the probe is @effect(bwprobe), which this holds no grant of)
    let j = 0;
    while j < px_bwn && j < PX_BWMAX fuel PX_BWMAX {
        let e = px_bwe(j);
        store64(px_bwtg() + 8 * (load64(e + 136) & (PX_BWTAB - 1)), 0);
        j = j + 1;
    }
    px_bwn = 0;
    return 0;
}

@span(a20, 20, k32, 32) @pre(a20 < TP_ADDR_MAX) fn px_bw_hash(kind: PxKind, a20: u64, k32: u64) -> u64 {
    if kind == PxKind.WSlot {
        return px_whk(a20, k32, 3);
    }
    return px_wha(a20, 1);
}

// The table slot of the key (h its px_bw_hash): its entry's, or the empty
// one it would take. A table word is the hash's high half over the
// entry's index + 1, so a probe past another key rarely loads its entry.
// An account's key has k32 zero (px_zk).
@effect(bwprobe) @span(a20, 20, k32, 32) fn px_bw_sloth(h: u64, kind: PxKind, a20: u64, k32: u64) -> u64 {
    let t = px_bwtg();
    let i = h & (PX_BWTAB - 1);
    let tg = h >> 32;
    let n = 0;
    while n < PX_BWTAB fuel PX_BWTAB {
        let x = load64(t + 8 * i);
        if x == 0 {
            return i;
        }
        if (x >> 32) == tg && px_bw_same(px_bwx(x), kind, a20, k32) == 1 {
            return i;
        }
        i = (i + 1) & (PX_BWTAB - 1);
        n = n + 1;
    }
    exit(99);                    // full: px_bw_putw keeps it at most half full
    return 0;
}


// The key's entry index + 1 (h its px_bw_hash), 0 when it holds none.
@grant(bwprobe) @span(a20, 20, k32, 32) fn px_bw_findh(h: u64, kind: PxKind, a20: u64, k32: u64) -> u64 {
    if px_bwn == 0 {
        return 0;
    }
    return load64(px_bwtg() + 8 * (px_bw_sloth(h, kind, a20, k32) & (PX_BWTAB - 1))) & 4294967295;
}

// Keeps a write: the key's entry, where the caller puts a slot's value (at
// 64, 32 bytes) or an account's nonce, balance and code hash (px_bw_acput).
@span(a20, 20, k32, 32, return, PX_BWE) @pre(a20 < TP_ADDR_MAX) fn px_bw_put(kind: PxKind, a20: u64, k32: u64) -> u64 {
    return px_bw_putw(kind, a20, k32, PX_WR_ANY);
}

@grant(bwprobe) @span(a20, 20, k32, 32, return, PX_BWE) @pre(a20 < TP_ADDR_MAX) fn px_bw_putw(kind: PxKind, a20: u64, k32: u64, wr: u64) -> u64 {
    if px_bwn >= PX_BWMAX {
        px_bw_flush();
        px_bwn = 0;
        px_tr_off = 1;           // the writers are gone with the entries
    }
    let h = px_bw_hash(kind, a20, k32);
    let i = px_bw_sloth(h, kind, a20, k32) & (PX_BWTAB - 1);
    let x = load64(px_bwtg() + 8 * i);
    if x == 0 {
        if px_bwn >= PX_BWMAX {
            exit(99);
        }
        let e = px_bwe(px_bwn);
        px_bwn = px_bwn + 1;
        store64(px_bwtg() + 8 * i, ((h >> 32) << 32) | px_bwn);
        store64(e, kind);
        ev_move(e + 8, a20, 20);
        if kind == PxKind.WSlot {
            ev_move(e + 32, k32, 32);
        }
        store64(e + 128, wr);
        store64(e + 136, i);     // its table slot: px_bw_clear empties it without a probe
        px_tf_set(h);
        if kind == PxKind.WSlot {
            px_tf_set(px_wha(a20, 4));     // the account has storage written (px_wnote's tag 4)
        }
        return e;
    }
    let f = px_bwx(x);
    if load64(f + 128) != wr {
        store64(f + 128, PX_WR_MANY);
    }
    return f;
}

// An account entry's nonce, balance and code hash from a W_ACCT's 72 bytes.
@span(e, PX_BWE, v, 72) fn px_bw_acput(e: u64, v: u64) -> u64 {
    store64(e + 32, load64(v));
    ev_move(e + 64, v + 8, 32);
    ev_move(e + 96, v + 40, 32);
    return 0;
}

fn px_bw_flush() -> u64 {
    let oc = px_ocur;
    px_ocur = 0;                 // earlier records' writes: the committer's (exec_par_onote)
    let j = 0;
    while j < px_bwn && j < PX_BWMAX fuel PX_BWMAX {
        let e = px_bwe(j);
        if load64(e) == PxKind.WSlot {
            tp_if_sstore(e + 8, e + 32, e + 64);
        } else {
            tp_if_set_account(e + 8, load64(e + 32), e + 64, e + 96);
        }
        j = j + 1;
    }
    px_bw_clear();
    px_dirty = 1;
    px_ocur = oc;
    return 0;
}

fn px_fd_flush() -> u64 {
    let oc = px_ocur;
    px_ocur = 0;                 // delta-window sums: the committer's (exec_par_onote)
    let fd = px_fdg();
    let j = 0;
    while j < px_fdn && j < PX_FDMAX fuel PX_FDMAX {
        let e = fd + 96 * j;
        tp_if_sstore(e, e + 24, e + 56);
        j = j + 1;
    }
    px_fdclr();
    px_dirty = 1;
    px_ocur = oc;
    return 0;
}

// 1 when a writer other than wr wrote the key (kind, a20, k32).
@span(a20, 20, k32, 32) @pre(a20 < TP_ADDR_MAX) fn px_tr_other(kind: PxKind, a20: u64, k32: u64, wr: u64) -> u64 {
    if px_bwn == 0 || tcy_trust() == 1 {
        return 0;
    }
    let h = px_bw_hash(kind, a20, k32);
    if px_tf_has(h) == 0 {
        return 0;
    }
    let x = px_bw_findh(h, kind, a20, k32);
    if x == 0 || load64(px_bwe(x - 1) + 128) == wr {
        return 0;
    }
    return 1;
}

// 1 when (a20, k32) is the expiring-nonce ring pointer: the NONCE
// precompile's slot 3 (node/import.tl imp_px_xinit), the one read a
// TL_PAR_XPTR worker ran on a guess (exec_par_full(2)). Its literal key:
// no other slot takes exec_par_trust's value check in place of the
// other-worker check.
@total @span(a20, 20, k32, 32) fn px_tr_xkey(a20: u64, k32: u64) -> u64 {
    // "NONCE" then 15 zero bytes; slot 3, big-endian
    if load64(a20) != 297481949006 || load64(a20 + 8) != 0 || load64(a20 + 12) != 0 || load64(k32) != 0 || load64(k32 + 8) != 0 || load64(k32 + 16) != 0 || load64(k32 + 24) != 216172782113783808 {
        return 0;
    }
    return 1;
}

// 1 when slot (a20, k32) is one of the nd delta-window reads px_fxb lists
// for the record rec of n bytes.
@span(rec, n, a20, 20, k32, 32) fn px_tr_isd(rec: u64, n: u64, nd: u64, a20: u64, k32: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let j = 0;
    while j < nd && j < 16 fuel 16 {
        let o = px_fxw(2 + j);
        if o > n || n - o < 160 {
            exit(70);
        }
        let q = rec + o;
        if px_eq20(q + 16, a20) == 1 && w_eq(q + 40, k32) == 1 {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// px_t is a span global (nd_alloc(PX_TB), its only assignment).
@span(return, PX_TB) fn px_tg() -> u64 {
    if px_t == 0 {
        exit(99);
    }
    return px_t;
}

// The end of a taken record: its header's status, gas and logs (inside
// its n bytes, else the node halts) become the tx's.
@span(rec, n, env, 8) fn px_rdone(rec: u64, n: u64, env: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX || n < 32 {
        exit(70);
    }
    if_success = load64(rec + 8);
    if_gas_used = load64(rec + 16);
    let lo = load64(rec + 24);
    if lo > n || n - lo < 8 {
        exit(70);
    }
    let ln = load64(rec + lo);
    if ln > wsub(n - lo, 8) {           // n - lo >= 8 above
        exit(70);
    }
    if_logs_len = ln;
    if_logs = rec + lo + 8;
    hd_txg(env, IfRes.Ok);
    return IfRes.Ok;
}

// px_why of the read at off (its diagnostics read 120 bytes: a shorter
// entry near the record's end is refused without them).
@span(rec, n) fn px_whyr(rec: u64, n: u64, off: Off) -> u64 {
    if off > n || n - off < 120 {
        return IfRes.Invalid;
    }
    return px_why(rec + off);
}

// Notes the taken record for px_pn_flush.
@span(rec, n) fn px_pn_keep(rec: u64, n: u64) -> u64 {
    if px_pnn >= PX_PNMAX {
        px_pn_flush();
        px_pnn = 0;
    }
    px_pn_put(rec, n);
    return 0;
}

// Committer: the record at rec (n bytes) of worker wr - 1, with its
// fast-commit index at fx (fxn bytes, exec_par_index), taken as above:
// IfRes.Ok as exec_par_commit's; else IfRes.Invalid with nothing written and
// trust off for the rest of the block. After exec_par_full(2) (an
// expiring-nonce record on a guessed ring pointer) its read of the ring
// pointer (px_tr_xkey) is checked by value against the buffer or node
// instead (TL_PAR_TRUST=3, tests: not checked), and its plain slot writes
// are taken: every other read is checked as any record's.
@span(rec, n, env, 8, fx, fxn) fn exec_par_trust(rec: u64, n: u64, env: u64, wr: u64, fx: u64, fxn: u64) -> u64 {
    if px_tr_off == 1 || px_fdn != 0 || fxn == 0 || tcy_par() != 0 || px_full == 1 {
        return px_tr_no();
    }
    if rec >= PX_RMAX || n >= PX_NMAX || n < 32 {
        exit(70);
    }
    exec_par_fidx(fx, fxn);
    let ok = px_fidx;
    px_fidx = 0;
    if ok == 0 {
        return px_tr_no();
    }
    px_t_alloc();
    let t = px_tg();
    let dk = t + 128;
    let nd = px_fxw(0);
    let ow = px_fxw(1);
    let off = ow;
    let it2 = 0;
    while it2 < PX_SCAN fuel PX_SCAN {
        it2 = it2 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let p2 = rec + off;
        if k == PxKind.WAcct {
            if n - off < 112 {
                exit(70);
            }
            let q2 = rec + off;
            if px_bw_acct(q2) == 0 {
                return px_tr_no();
            }
        } else if k != PxKind.WSlot {
            return px_tr_no();
        } else {
            if n - off < 104 {
                exit(70);
            }
            let q3 = rec + off;
            if px_full != 2 && px_tr_isd(rec, n, nd, q3 + 8, q3 + 32) == 0 {
                return px_tr_no();       // a plain slot write: an expiring-nonce record's only
            }
        }
        off = px_rnext(rec, n, off);
    }
    off = 32;
    let itr = 0;
    while itr < PX_SCAN fuel PX_SCAN {
        itr = itr + 1;
        if off >= ow {
            break;
        }
        if off > n || n - off < 40 {
            exit(70);
        }
        let pr = rec + off;
        let k = PxKind(load64(pr));
        if k == PxKind.RSlot {
            if n - off < 160 {
                exit(70);
            }
            let q4 = rec + off;
            if (load64(q4 + 112) & 1) == 0 && px_full == 2 && px_tr_xkey(q4 + 16, q4 + 40) == 1 {
                // the guessed ring pointer, which every worker writes: its
                // value now (buffer, else node), whoever wrote it
                if tcy_trust() != 2 && px_rslot(q4, t, dk) != 0 {
                    return px_tr_no();
                }
            } else if (load64(q4 + 112) & 1) == 0 && px_tr_other(PxKind.WSlot, q4 + 16, q4 + 40, wr) == 1 {
                return px_tr_no();
            }
        } else if k == PxKind.RAcct || k == PxKind.RExists {
            // an account another worker wrote; a missing one any slot
            // write may have made
            let miss = 0;
            if (k == PxKind.RAcct && load64(pr + 32) != IfRes.Ok) || (k == PxKind.RExists && load64(pr + 32) != 1) {
                miss = 1;
            }
            if px_tr_other(PxKind.WAcct, pr + 8, bufaddr(px_zk), wr) == 1 || (miss == 1 && px_tf_has(px_wha(pr + 8, 4)) == 1) {
                return px_tr_no();
            }
        } else if k == PxKind.RHasst {
            if px_tf_has(px_wha(pr + 8, 4)) == 1 {
                return px_tr_no();
            }
        } else if k != PxKind.RCc {
            // a config commitment changes only by a W_CC, which ends the
            // trusted commit before it is written
            return px_tr_no();
        }
        off = px_rnext(rec, n, off);
    }
    px_dn = 0;
    let j = 0;
    while j < nd && j < 16 fuel 16 {
        let o = px_fxw(2 + j);
        if o > n || n - o < 160 {
            exit(70);
        }
        let q = rec + o;
        let x = 0;
        if px_bwn != 0 {
            let hq = px_bw_hash(PxKind.WSlot, q + 16, q + 40);
            if px_tf_has(hq) == 1 {
                x = px_bw_findh(hq, PxKind.WSlot, q + 16, q + 40);
            }
        }
        if x != 0 && tcy_trust() != 1 {
            let e = px_bwe(x - 1);
            if load64(e + 128) != wr {
                ev_move(t, e + 64, 32);
                if px_dchk(q, t, dk, IfRes.Ok) != 0 {
                    return px_tr_no();
                }
            }
        }
        j = j + 1;
    }
    off = ow;
    let it3 = 0;
    while it3 < PX_SCAN fuel PX_SCAN {
        it3 = it3 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let p3 = rec + off;
        if k == PxKind.WAcct {
            if n - off < 112 {
                exit(70);
            }
            let q5 = rec + off;
            px_bw_acput(px_bw_putw(PxKind.WAcct, q5 + 8, bufaddr(px_zk), wr), q5 + 32);
        } else {
            if n - off < 104 {
                exit(70);
            }
            let q6 = rec + off;
            let v = q6 + 64;
            j = 0;
            while j < px_dn && j < 16 fuel 16 {
                let d = dk + 96 * j;
                if px_eq20(d, q6 + 8) == 1 && w_eq(d + 32, q6 + 32) == 1 {
                    px_dadd(t, q6 + 64, d + 64, t + 64);
                    v = t;
                }
                j = j + 1;
            }
            ev_move(px_bw_putw(PxKind.WSlot, q6 + 8, q6 + 32, wr) + 64, v, 32);
        }
        off = px_rnext(rec, n, off);
    }
    // noted when a later record's reads are checked (px_pn_flush)
    px_pn_keep(rec, n);
    px_ntr = wadd(px_ntr, 1);
    px_dirty = 1;
    return px_rdone(rec, n, env);
}

// A record's storage-slot read at p checked against the node state (t: 128
// bytes of scratch): 0 when it still answers the same, a delta-window slot
// (an additive one) noted in dk with its difference; else IfRes.Invalid.
@span(p, 160, t, 128, dk, 1536) @pre(p < PX_EMAX) fn px_rslot(p: u64, t: u64, dk: u64) -> u64 {
    let st = IfRes.Ok;
    let e = px_fd_find(p + 16, p + 40);
    if e != 0 {
        ev_move(t, e + 56, 32);
    } else {
        let x = px_bw_findh(px_bw_hash(PxKind.WSlot, p + 16, p + 40), PxKind.WSlot, p + 16, p + 40);
        if x != 0 {
            ev_move(t, px_bwe(x - 1) + 64, 32);
        } else {
            if px_hon == 1 && load64(p + 152) != 0 {
                state_hint_set(load64(p + 152));
                px_hoff = wadd(px_hoff, 1);
            }
            st = IfRes(tp_if_sload(p + 16, p + 40, t));
        }
    }
    return px_dchk(p, t, dk, st);
}

// exec_par_commit (committer): replays the record at rec (n bytes) when
// every read still answers the same from the node state (an additive
// slot: any value below 2^192): IfRes.Ok with if_success, if_gas_used and
// if_logs set; else IfRes.Invalid with nothing written (run the tx here);
// IfRes.Unavailable when a write failed.
// A record run on a speculated nonce (status 1, exec_par_run) has every
// read checked, whatever the window's notes or the block's writes say.
@span(rec, n, env, 8) fn exec_par_commit(rec: u64, n: u64, env: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX || n < 32 {
        exit(70);
    }
    if load64(rec) != 1 {
        return exec_par_commit1(rec, n, env);
    }
    px_nspec = wadd(px_nspec, 1);
    if px_spec_nochk == 1 {
        return exec_par_commit1(rec, n, env);
    }
    let full0 = px_full;
    px_full = 1;
    px_fast = 0;
    px_fidx = 0;
    let r = exec_par_commit1(rec, n, env);
    px_full = full0;
    if r != IfRes.Ok {
        px_nspecbad = wadd(px_nspecbad, 1);
    }
    return r;
}

@span(rec, n, env, 8) fn exec_par_commit1(rec: u64, n: u64, env: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX || n < 32 {
        exit(70);
    }
    px_t_alloc();
    let t = px_tg();
    let dk = t + 128;
    let pt0 = px_now();
    px_dn = 0;
    let off = 32;
    if tcy_par() == 1 {
        off = px_skip_reads(rec, n, off);
    }
    let fast = px_fast;
    px_fast = 0;
    if tcy_par() == 3 {
        fast = 0;                // every read checked
    }
    if fast == 0 && px_pnn != 0 {
        px_pn_flush();
    }
    if fast == 0 && px_bwn != 0 {
        px_bw_flush();
    }
    let fx = px_fidx;
    px_fidx = 0;
    if fast == 1 && fx != 0 && tcy_par() == 0 {
        // the worker's index (exec_par_index, in px_fxb): only the
        // delta-window slot reads are checked, then straight to the writes
        let nd = px_fxw(0);
        let j = 0;
        while j < nd && j < 16 fuel 16 {
            let o = px_fxw(2 + j);
            if o > n || n - o < 160 {
                exit(70);
            }
            if px_rslot(rec + o, t, dk) != 0 {
                return IfRes.Invalid;
            }
            j = j + 1;
        }
        off = px_fxw(1);
    }
    let it4 = 0;
    while it4 < PX_SCAN fuel PX_SCAN {
        it4 = it4 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End || k >= PxKind.WDestroy {
            break;               // the writes: a record's reads all come first (exec/tempo.tl px_rhead)
        }
        let kk4 = k;             // its kind (k is cleared below for a read taken as seen)
        if n - off < 40 {
            exit(70);
        }
        let p4 = rec + off;
        let dw = 0;              // 1: a delta-window slot read
        if k == PxKind.RSlot {
            if n - off < 160 {
                exit(70);
            }
            let q7 = rec + off;
            dw = load64(q7 + 112) & 1;
        }
        if fast == 1 && k < PxKind.WDestroy && (k != PxKind.RSlot || dw != 1 || tcy_par() == 4) {
            // sharded commit: no other worker wrote the key (exec_par_cls;
            // TL_PAR_CANARY=4: its delta-window slots unchecked too, their
            // writes taken as recorded)
            k = PxKind.None;
            px_nfast = wadd(px_nfast, 1);
        } else if fast == 0 && k < PxKind.WDestroy && tcy_par() != 3 && px_full == 0 {
            // a key no tx of this block wrote reads as the workers saw it
            // (a fast record's delta-window slots are always checked: the
            // writes of the fast records before it are not noted yet)
            let kind = k;
            if k == PxKind.RAcct && load64(p4 + 32) != IfRes.Ok {
                kind = PxKind.RExists;      // a slot write may make a missing account
            }
            let wd = 1;
            let od = 1;          // px_oread's answer, asked as before only when wd != 0
            if kind == PxKind.RSlot {
                if n - off < 160 {
                    exit(70);
                }
                let q8 = rec + off;
                if px_wson == 1 {
                    wd = px_wreadk(q8 + 16, q8 + 40);   // block notes (off under TL_PARX: 1)
                }
                if wd != 0 && px_ow != 0 && dw != 1 {
                    od = px_oread(kind, q8 + 16, q8 + 40, px_ow, load64(q8 + 152));
                }
            } else {
                if px_wson == 1 {
                    wd = px_wread(kind, p4 + 8);
                }
                if wd != 0 && px_ow != 0 && dw != 1 {
                    od = px_oread(kind, p4 + 8, bufaddr(px_zk), px_ow, 0);
                }
            }
            if wd == 0 {
                k = PxKind.None;
                px_skip = wadd(px_skip, 1);
            } else if px_ow != 0 && dw != 1 && od == 0 {
                // TL_PARX: nothing but this record's worker wrote the key
                // since the window began (a delta-window slot read is
                // always checked)
                k = PxKind.None;
                px_oskip = wadd(px_oskip, 1);
            } else {
                px_nchk = wadd(px_nchk, 1);
                if px_ow != 0 {
                    px_ochk = wadd(px_ochk, 1);
                }
            }
        }
        if k == PxKind.RAcct {
            if n - off < 136 {
                exit(70);
            }
            let q9 = rec + off;
            tp_load_failed = 0;
            tp_live_empty = 0;
            if px_hon == 1 && load64(q9 + 128) != 0 {
                state_hint_set(load64(q9 + 128));
                px_hoff = wadd(px_hoff, 1);
            }
            let st = tp_if_account(q9 + 8, t, t + 32);
            if st != load64(q9 + 32) || tp_load_failed != load64(q9 + 112) || tp_live_empty != load64(q9 + 120) {
                return px_whyr(rec, n, off);
            }
            if st == IfRes.Ok && (if_nonce != load64(q9 + 40) || hd_eq(t, q9 + 48, 32) == 0 || hd_eq(t + 32, q9 + 80, 32) == 0) {
                return px_whyr(rec, n, off);
            }
        } else if k == PxKind.RSlot {
            if n - off < 160 {
                exit(70);
            }
            let q10 = rec + off;
            if px_rslot(q10, t, dk) != 0 {
                return IfRes.Invalid;
            }
        } else if k == PxKind.RExists {
            if px_fdn != 0 && px_fd_on(p4 + 8) == 1 {
                px_fd_flush();
            }
            if tp_if_exists(p4 + 8) != load64(p4 + 32) {
                return px_whyr(rec, n, off);
            }
        } else if k == PxKind.RHasst {
            if px_fdn != 0 && px_fd_on(p4 + 8) == 1 {
                px_fd_flush();
            }
            if tp_if_has_storage(p4 + 8) != load64(p4 + 32) {
                return px_whyr(rec, n, off);
            }
        } else if k == PxKind.RCc {
            if n - off < 72 {
                exit(70);
            }
            let q11 = rec + off;
            let st = tp_if_cc(q11 + 8, t);
            if st != load64(q11 + 32) || px_cmp_word(st == IfRes.Ok, t, q11 + 40) == 0 {
                return px_whyr(rec, n, off);
            }
        }
        // the common kinds' lengths (exec/tempo.tl px_klen) without its calls
        let rm4 = wsub(n, off);  // off <= n (checked at the top)
        if kk4 == PxKind.RSlot && rm4 >= 160 {
            off = wadd(off, 160);       // at most n (checked)
        } else if kk4 == PxKind.RAcct && rm4 >= 136 {
            off = wadd(off, 136);       // at most n (checked)
        } else {
            off = px_rnext(rec, n, off);
        }
    }
    let pt1 = px_now();
    px_c1 = wadd(px_c1, wsub(pt1, pt0));
    let note = 1;
    if fast == 1 {
        // noted when a later record's reads are checked (px_pn_flush)
        px_pn_keep(rec, n);
        note = 0;
    }
    px_ocur = px_ow;             // the node writes below are this record's worker's
    let it5 = 0;
    while it5 < PX_SCAN fuel PX_SCAN {
        it5 = it5 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let kk5 = k;
        let p5 = rec + off;
        let ka = 0;
        if k == PxKind.WAcct {
            if n - off < 112 {
                exit(70);
            }
            let q12 = rec + off;
            ka = px_bw_acct(q12);
        }
        if note == 0 && px_bwn != 0 && (k == PxKind.WDestroy || k == PxKind.WCode || k == PxKind.WCc || (k == PxKind.WAcct && ka == 0)) {
            px_bw_flush();       // written in order from here
        }
        if k == PxKind.WDestroy {
            if note == 1 {
                px_wnote(p5 + 8, 1);
            }
            if px_fdn != 0 {
                px_fd_flush();
            }
            if tp_if_destroy(p5 + 8) == IfRes.Unavailable {
                return IfRes.Unavailable;
            }
        } else if k == PxKind.WCode {
            if note == 1 {
                px_wnote(p5 + 8, 0);
            }
            let cl = load64(p5 + 32);
            if cl > wsub(n - off, 40) || cl >= PX_RMAX {   // n - off >= 40 above
                exit(70);
            }
            if tp_if_set_code(p5 + 8, mem_sl(rec, n, wadd(off, 40), cl), cl) == IfRes.Unavailable {
                return IfRes.Unavailable;
            }
        } else if k == PxKind.WAcct {
            if n - off < 112 {
                exit(70);
            }
            let q13 = rec + off;
            if note == 1 {
                px_wnote(q13 + 8, 0);
            }
            if note == 0 && ka == 1 {
                px_bw_acput(px_bw_put(PxKind.WAcct, q13 + 8, bufaddr(px_zk)), q13 + 32);
            } else {
                if px_hon == 1 && load64(q13 + 104) != 0 {
                    state_hint_set(load64(q13 + 104));
                    px_hoff = wadd(px_hoff, 1);
                }
                tp_if_set_account(q13 + 8, load64(q13 + 32), q13 + 40, q13 + 72);
            }
        } else if k == PxKind.WCc {
            if n - off < 64 {
                exit(70);
            }
            let q14 = rec + off;
            if note == 1 {
                px_wnote(q14 + 8, 2);
            }
            if tp_if_set_cc(q14 + 8, q14 + 32) == IfRes.Unavailable {
                return IfRes.Unavailable;
            }
        } else if k == PxKind.WSlot {
            if n - off < 104 {
                exit(70);
            }
            let q15 = rec + off;
            let v = q15 + 64;
            let dl = 0;
            let j = 0;
            while j < px_dn && j < 16 fuel 16 {
                let d = dk + 96 * j;
                if px_eq20(d, q15 + 8) == 1 && w_eq(d + 32, q15 + 32) == 1 {
                    px_dadd(t, q15 + 64, d + 64, t + 64);
                    v = t;
                    dl = 1;
                }
                j = j + 1;
            }
            if note == 1 {
                px_wnotek(q15 + 8, q15 + 32);
            }
            let e = px_fd_find(q15 + 8, q15 + 32);
            if e == 0 && dl == 1 && px_fdn < PX_FDMAX {
                // a delta-window slot (fee accounting every tx adds to):
                // kept here and written once, before exec next reads the
                // node (exec_par_sync)
                e = px_fdg() + 96 * px_fdn;
                ev_move(e, q15 + 8, 24);
                ev_move(e + 24, q15 + 32, 32);
                px_fdadd(q15 + 8, q15 + 32);
            }
            let ocs = px_ocur;
            if (e != 0 || dl == 1) && px_ocur != 0 {
                // a delta-window sum, or held back: the committer's value
                // from here, not the worker's (exec_par_onote)
                px_ocur = 0;
                exec_par_onote(q15 + 8, q15 + 32, px_srec(load64(q15 + 96), q15 + 8, q15 + 32));
            }
            if e != 0 {
                ev_move(e + 56, v, 32);
            } else if note == 0 {
                ev_move(px_bw_put(PxKind.WSlot, q15 + 8, q15 + 32) + 64, v, 32);
            } else {
                if px_hon == 1 && load64(q15 + 96) != 0 {
                    state_hint_set(load64(q15 + 96));
                    px_hoff = wadd(px_hoff, 1);
                }
                if dl == 1 {
                    tp_if_sstore(q15 + 8, q15 + 32, t);     // v is t
                } else {
                    tp_if_sstore(q15 + 8, q15 + 32, q15 + 64);
                }
            }
            px_ocur = ocs;
        }
        let rm5 = wsub(n, off);
        if kk5 == PxKind.WSlot && rm5 >= 104 {
            off = wadd(off, 104);       // at most n (checked)
        } else if kk5 == PxKind.WAcct && rm5 >= 112 {
            off = wadd(off, 112);       // at most n (checked)
        } else {
            off = px_rnext(rec, n, off);
        }
    }
    px_ocur = 0;
    px_dirty = 1;
    px_c2 = wadd(px_c2, wsub(px_now(), pt1));
    return px_rdone(rec, n, env);
}

// The canary's record walk: the offset of the first write from off.
@span(rec, n) fn px_skip_reads(rec: u64, n: u64, off: Off) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let o = off;
    let it6 = 0;
    while it6 < PX_SCAN fuel PX_SCAN {
        it6 = it6 + 1;
        if o > n || n - o < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + o));
        if k == PxKind.End || k >= PxKind.WDestroy {
            return o;
        }
        o = px_rnext(rec, n, o);
    }
    exit(70);
    return 0;
}


// Before exec runs on the committer: writes the deferred delta-window
// slots and drops exec's caches when a replay wrote the node state behind
// them.
fn exec_par_sync() -> u64 {
    if px_bwn != 0 {
        px_bw_flush();
    }
    if px_fdn != 0 {
        px_fd_flush();
    }
    if px_dirty == 1 {
        tp_miss = 0;
        sx_reset();
        tp_miss = 1;
        px_dirty = 0;
    }
    return 0;
}

@span(out, ob) fn px_kemit(out: u64, ob: u64, n: u64, x: u64) -> u64 {
    if n >= PX_NMAX {
        return n;
    }
    let o = 8 * n;
    if o < ob && ob - o >= 8 {
        store64(out + o, x);
    }
    return n + 1;
}

// The key words of the record's writes (rec, n bytes) appended at out (ob
// bytes, ob / 8 words): their count (above ob / 8 when they did not fit).
@span(rec, n, out, ob) fn exec_par_wkeys(rec: u64, n: u64, out: u64, ob: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let nd = 0;
    let off = 32;
    let it7 = 0;
    while it7 < PX_SCAN fuel PX_SCAN {
        it7 = it7 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let p7 = rec + off;
        if k == PxKind.RSlot && nd < 16 {
            if n - off < 160 {
                exit(70);
            }
            let q16 = rec + off;
            if (load64(q16 + 112) & 1) == 1 {
                px_kd[nd] = px_kkey(px_whk(q16 + 16, q16 + 40, 3));
                nd = nd + 1;
            }
        }
        off = px_rnext(rec, n, off);
    }
    let c = 0;
    off = 32;
    let it8 = 0;
    while it8 < PX_SCAN fuel PX_SCAN {
        it8 = it8 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let p8 = rec + off;
        if k == PxKind.WSlot {
            if n - off < 104 {
                exit(70);
            }
            let q17 = rec + off;
            let x = px_kkey(px_whk(q17 + 8, q17 + 32, 3));
            let d = 0;
            let j = 0;
            while j < nd && j < 16 fuel 16 {
                if px_kd[j] == x {
                    d = 1;
                }
                j = j + 1;
            }
            c = px_kemit(out, ob, c, x | d);
            c = px_kemit(out, ob, c, px_kkey(px_wha(q17 + 8, 4)));
        } else if k == PxKind.WCc {
            c = px_kemit(out, ob, c, px_kkey(px_wha(p8 + 8, 5)));
        } else if k == PxKind.WAcct || k == PxKind.WCode {
            c = px_kemit(out, ob, c, px_kkey(px_wha(p8 + 8, 1)));
        } else if k == PxKind.WDestroy {
            c = px_kemit(out, ob, c, px_kkey(px_wha(p8 + 8, 1)));
            c = px_kemit(out, ob, c, px_kkey(px_wha(p8 + 8, 2)));
            c = px_kemit(out, ob, c, px_kkey(px_wha(p8 + 8, 4)));
            c = px_kemit(out, ob, c, px_kkey(px_wha(p8 + 8, 5)));
        }
        off = px_rnext(rec, n, off);
    }
    return c;
}

// An owner table part at tab (PX_KPART bytes, node/import.tl's PX_KTB):
// word 0 its capacity (a power of 2, at most PX_KCAP), then from tab + 64
// 16-byte cells: key word, writers (bit w a plain write by worker w, bit
// 16 + w a delta-window one).
const PX_KPART = 33558528;    // 64 + 16 * PX_KCAP
const PX_KCAP = 2097152;

@span(tab, PX_KPART) fn exec_par_kinit(tab: u64, cap: u64) -> u64 {
    if cap > PX_KCAP {
        exit(70);
    }
    store64(tab, cap);
    let i = 0;
    let cw = 2 * cap;
    while i < cw fuel 4194304 {
        store64(tab + 64 + 8 * i, 0);
        i = i + 1;
    }
    return 0;
}

// The part's capacity - 1 (its probe mask); halts unless 1..PX_KCAP.
@span(tab, PX_KPART) fn px_kmsk(tab: u64) -> u64 {
    let cp = load64(tab);
    if cp == 0 || cp > PX_KCAP {
        exit(70);
    }
    return cp - 1;
}

@span(tab, PX_KPART) fn exec_par_kput(tab: u64, x: u64, w: u64) -> u64 {
    let key = x & 18446744073709551614;
    let bit = 1 << (w & 15);
    if (x & 1) == 1 {
        bit = 1 << (16 + (w & 15));
    }
    let m = px_kmsk(tab);
    let i = (key >> 1) & m;
    let it9 = 0;
    while it9 < PX_KCAP fuel PX_KCAP {
        it9 = it9 + 1;
        let c = tab + 64 + 16 * i;
        let e = load64(c);
        if e == 0 {
            store64(c, key);
            store64(c + 8, bit);
            return 0;
        }
        if e == key {
            store64(c + 8, load64(c + 8) | bit);
            return 0;
        }
        i = (i + 1) & m;
    }
    exit(70);                    // full: import.tl sizes it to twice its keys
    return 0;
}

// The writers of key word x: the part (x >> 40) % nw of the nw parts at
// tabs (tn bytes).
@span(tabs, tn) fn px_kmask(tabs: u64, tn: u64, nw: u64, x: u64) -> u64 {
    if nw == 0 || nw > 16 {
        exit(70);
    }
    let tab = mem_sl(tabs, tn, PX_KPART * ((x >> 40) % nw), PX_KPART);
    let m = px_kmsk(tab);
    let i = (x >> 1) & m;
    let it10 = 0;
    while it10 < PX_KCAP fuel PX_KCAP {
        it10 = it10 + 1;
        let c = tab + 64 + 16 * i;
        let e = load64(c);
        if e == 0 {
            return 0;
        }
        if e == x {
            return load64(c + 8);
        }
        i = (i + 1) & m;
    }
    exit(70);
    return 0;
}

// 1 when a worker other than those in om (as writer bits) wrote x, plainly
// or (any 1) as a delta-window slot as well.
@span(tabs, tn) fn px_kother(tabs: u64, tn: u64, nw: u64, x: u64, om: u64, any: u64) -> u64 {
    let m = px_kmask(tabs, tn, nw, x);
    if any == 1 {
        m = m | (m >> 16);
    }
    if (m & om) != 0 {
        return 1;
    }
    return 0;
}

// Worker w's record at rec (n bytes): 1 when no other worker wrote a key it
// reads (px_wread's tags; a delta-window slot read only against plain
// writes), else 2. The owner table: nw parts at tabs (tn bytes).
// TL_PAR_CANARY=4 marks every record 1 (and the committer leaves their
// delta-window reads unchecked).
@span(rec, n, tabs, tn) fn exec_par_cls(rec: u64, n: u64, tabs: u64, tn: u64, nw: u64, w: u64) -> u64 {
    if tcy_par() == 4 {
        return 1;
    }
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let om = 65535 ^ (1 << (w & 15));
    let off = 32;
    let it11 = 0;
    while it11 < PX_SCAN fuel PX_SCAN {
        it11 = it11 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let p11 = rec + off;
        let c = 0;
        if k == PxKind.RSlot {
            if n - off < 160 {
                exit(70);
            }
            let q18 = rec + off;
            c = px_kother(tabs, tn, nw, px_kkey(px_whk(q18 + 16, q18 + 40, 3)), om, 1 - (load64(q18 + 112) & 1));
            c = c | px_kother(tabs, tn, nw, px_kkey(px_wha(q18 + 16, 2)), om, 1);
        } else if k == PxKind.RAcct {
            c = px_kother(tabs, tn, nw, px_kkey(px_wha(p11 + 8, 1)), om, 1);
            if load64(p11 + 32) != IfRes.Ok {
                c = c | px_kother(tabs, tn, nw, px_kkey(px_wha(p11 + 8, 4)), om, 1);
            }
        } else if k == PxKind.RExists {
            c = px_kother(tabs, tn, nw, px_kkey(px_wha(p11 + 8, 1)), om, 1);
            c = c | px_kother(tabs, tn, nw, px_kkey(px_wha(p11 + 8, 4)), om, 1);
        } else if k == PxKind.RHasst {
            c = px_kother(tabs, tn, nw, px_kkey(px_wha(p11 + 8, 4)), om, 1);
        } else if k == PxKind.RCc {
            c = px_kother(tabs, tn, nw, px_kkey(px_wha(p11 + 8, 5)), om, 1);
        }
        if c != 0 {
            return 2;
        }
        off = px_rnext(rec, n, off);
    }
    return 1;
}

// Worker: the fast-commit index of the record at rec (n bytes), written at
// out (room bytes): the count of its delta-window slot reads, the offset of
// its first write, then the reads' offsets, so a fast commit goes straight
// to them; its size, 0 when it does not fit (the committer walks the
// record).
@span(rec, n, out, room) fn exec_par_index(rec: u64, n: u64, out: u64, room: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let c = 0;
    let w = 0;
    let off = 32;
    let it12 = 0;
    while it12 < PX_SCAN fuel PX_SCAN {
        it12 = it12 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let dw = 0;
        if k == PxKind.RSlot {
            if n - off < 160 {
                exit(70);
            }
            let q19 = rec + off;
            dw = load64(q19 + 112) & 1;
        }
        if k == PxKind.RSlot && dw == 1 {
            let o = 16 + 8 * c;
            if c >= 16 || o >= room || room - o < 8 {
                return 0;
            }
            store64(out + o, off);
            c = c + 1;
        } else if k >= PxKind.WDestroy && w == 0 {
            w = off;
        } else if k < PxKind.WDestroy && w != 0 {
            return 0;                // a read after a write
        }
        off = px_rnext(rec, n, off);
    }
    if room < 16 {
        return 0;
    }
    if w == 0 {
        w = off;
    }
    store64(out, c);
    store64(out + 8, w);
    return 16 + 8 * c;
}


// ---- record hints (store/state.tl state_hint_*) ----------------------------
// After a worker's tx, px_hints notes in each account and slot read of its
// record the address of the state record its own tables hold for the key
// (0: none). The committer offers it to the node state with the read's check
// (state_hint_set), which takes it only when it is the committer's own
// record of that key, so the check finds it without probing the tables.
// (Prefetching the hinted records a few records ahead lost 2.1% at 16
// cores once the owner table and delta-window mask cut the probes it hid.)
@total fn exec_par_hints(on: u64) -> u64 {
    px_hon = on;
    return 0;
}

// The node state's hint for a key (k32 0: the account).
@trusted("node state interface: the embedder's state_hint_find, reading the key's 20 (and 32) bytes") fn px_hint_find(a20: u64, k32: u64) -> u64 {
    return state_hint_find(a20, k32);
}

// The hints of the record at rec (n bytes), from its first entry to PxKind.End.
@span(rec, n) fn px_hints(rec: u64, n: u64) -> u64 {
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let off = 32;
    let it13 = 0;
    while it13 < PX_SCAN fuel PX_SCAN {
        it13 = it13 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            return 0;
        }
        if n - off < 40 {
            exit(70);
        }
        let p13 = rec + off;
        if k == PxKind.RAcct {
            if n - off < 136 {
                exit(70);
            }
            let q20 = rec + off;
            store64(q20 + 128, px_hint_find(q20 + 8, 0));
        } else if k == PxKind.RSlot {
            if n - off < 160 {
                exit(70);
            }
            let q21 = rec + off;
            store64(q21 + 152, px_hint_find(q21 + 16, q21 + 40));
        } else if k == PxKind.WAcct {
            if n - off < 112 {
                exit(70);
            }
            let q22 = rec + off;
            store64(q22 + 104, px_hint_find(q22 + 8, 0));
        } else if k == PxKind.WSlot {
            if n - off < 104 {
                exit(70);
            }
            let q23 = rec + off;
            store64(q23 + 96, px_hint_find(q23 + 8, q23 + 32));
        }
        off = px_rnext(rec, n, off);
    }
    exit(70);
    return 0;
}

// ---- window owners (TL_PARX_OWN, default 1; node/import.tl imp_px_exec) ----
// Under TL_PARX a worker runs window g's transactions over the committer's
// state at g's start (it followed g - 1's log to its end first, or forked
// there) plus its own records' writes, in order. So a record's read of a
// key nothing wrote since g started, or whose last write was a record of
// the same worker taken as recorded, answers what the worker saw, and its
// check can go. The committer notes the last writer of every key it writes
// in the window (exec/par_ahead.tl's log hooks see every node write): w + 1
// for a record of worker w, PX_OFOR for anything else (its own runs, system
// transactions, block writes, delta-window slots, the deferred writes). A
// record the committer refuses, and a late transaction a worker ran anyway,
// leave their writes in that worker's state only: their keys are noted
// PX_OFOR (exec_par_ofore); a worker that ran a transaction with writes and
// no record checks every read until the window ends (import.tl
// imp_po_taint). Keys are 56 bits of px_wh's hash (two keys sharing them
// would share a writer: about 1 in 10^5 windows of a million keys, and the
// roots verifier would still catch the block); a full table, or a window
// log that cannot be followed, turns the skips off until the next window.
// A window notes ~105k keys (128k most) on the synth replay, so 512K
// entries keep the table under a quarter full in 4 MB, which stays in
// cache where 16 MB did not (box 1d7b, 16 cores, synth 200 x 16000, N=3:
// +1.2%, and +1.8% with TL_PARX_WAIT=1).
const PX_ON = 524288;         // entries (a power of 2)
const PX_OMAX = 393216;       // 3/4: then every read is checked
const PX_OFOR = 255;          // writer: the committer
const PX_OKEY = 18446744073709551360;   // an entry's key bits: all but the low byte, its writer
var px_ot: u64;               // entries: key hash bits | last writer (0: empty)
const PX_OTB = 4194304;       // px_ot's bytes, 8 * PX_ON: a span global (nd_alloc, its only assignment)
const PX_OLOG = 262144;       // entries px_olg logs: a window that filled no more is cleared by its log
var px_olg: u64;              // the indices of px_ot's first PX_OLOG filled entries this window
// A bit per key hash (bits 32 to 51) of the keys px_ot holds: a clear bit
// is a key no one wrote this window, which px_oother answers without a
// probe of the 4 MB table (95% of its lookups on synth 200 x 16000); 128 KB
// stay in the committer's L2.
var px_obm: [u64; 16384];
// Slot owners by state record: a slot whose record was in the committer's
// slab when the workers forked (store/state.tl state_hint_info 1 to 2) has
// it at the same address in every worker, so an owner byte per record
// (one per 128 slab bytes: a record is 152) stands for the key, read by
// the hint (px_hints) a worker noted in its slot read without hashing the
// key, and 2 MB of them stay in the committer's L2 where px_ot's 4 MB did
// not. A slot made since the fork has no such record in either, so it
// stays in px_ot like the accounts' keys.
const PX_DSN = 2097152;       // px_dso's bytes: records of the first 256 MB of the slab
var px_dso: [u8; 2097152];    // writer + 1, or PX_OFOR (0: nobody this window)
const PX_DSL = 131072;
var px_dsl: [u64; 131072];    // indices set this window, the first PX_DSL of them
var px_dsn: u64;
var px_dsb: u64;              // the slab's base at the fork (0: no record owners)
var px_dse: u64;              // the end of its records then
// exec_par_onote's last account storage key put: the address's three
// words and its writer (px_omv 1: px_ot holds it so)
var px_om0: u64;
var px_om1: u64;
var px_om2: u64;
var px_omo: u64;
var px_omv: u64;
const PX_OLB = 2097152;       // px_olg's bytes, 8 * PX_OLOG: likewise
@capacity(PX_OMAX, drop) var px_onn: u64;
var px_odn: u64;              // 1: a destruction was noted this window (a slot read looks at it)
var px_oon: u64;              // 1: this window's notes hold
var px_ocur: u64;             // writer of the node writes now (0: the committer)
var px_ow: u64;               // the record being taken: its worker + 1 (0: check every read)
var px_omode: u64;            // TL_PARX_OWN: 0 off, 1 on (2, the test builds' canary, tests/canary.tl tcy_own: on too)
var px_oskip: u64;            // reads not checked (exec_par_ostat 0)
var px_ochk: u64;             // reads checked under TL_PARX (1)
var px_ooff: u64;             // windows whose notes went off (2)
var px_rok: u64;              // worker: the last exec_par_run ran with writes and gave no record

// The slot records the workers about to fork share: from b to e (0: none,
// as when no hints are noted).
@total fn exec_par_dspan(b: u64, e: u64) -> u64 {
    px_dsb = 0;
    px_dse = 0;
    if px_hon == 1 && b != 0 && e > b {
        px_dsb = b;
        px_dse = e;
        if e - b > 128 * PX_DSN {
            px_dse = wadd(b, 128 * PX_DSN);
        }
    }
    return 0;
}

// px_dso's index of state record r, PX_DSN when r is not a shared one.
@total fn px_dsi(r: u64) -> u64 {
    if px_dsb == 0 || r < px_dsb || r >= px_dse {
        return PX_DSN;
    }
    return (r - px_dsb) >> 7;
}

// The committer's record of a slot a worker's write entry names: its hint
// (a worker's record below px_dse is the committer's), else the probe's.
@span(a20, 20, k32, 32) fn px_srec(h: u64, a20: u64, k32: u64) -> u64 {
    if px_dsb == 0 {
        return 0;
    }
    if px_hon == 1 && h != 0 {
        return h;
    }
    return px_hint_find(a20, k32);
}

@total fn exec_par_omode(m: u64) -> u64 {
    px_omode = m;
    return 0;
}

// TL_PARX_SPEC (exec/par_ahead.tl): in its workers (pax_child, wk 1) any
// nonzero mode speculates a sender's nonce (exec_par_run); in the committer
// (pax_init, wk 0) mode 2 (diagnostics) takes speculated records like any
// other, with the block's and the window's skips: on the Moderato replay
// the reads that refuse them are refused that way too, so mode 1's full
// check is what keeps a wrong guess out in the case no skip covers (a
// sender's account no transaction of the window wrote).
var px_spec_on: u64;
var px_spec_nochk: u64;
var px_nspec: u64;            // committer: speculated-nonce records offered, refused
var px_nspecbad: u64;
var px_nsb: [u8; 64];         // px_nonce_set's scratch: balance 32, code hash 32

@total fn exec_par_smode(m: u64, wk: u64) -> u64 {
    if wk == 1 {
        px_spec_on = 0;
        if m != 0 {
            px_spec_on = 1;
        }
        return 0;
    }
    px_spec_nochk = 0;
    if m == 2 {
        px_spec_nochk = 1;
    }
    return 0;
}

// The sender's nonce in this worker's state set to the failed tx's (exec
// tx.tl left it at TX_NONCE) when that is above it: 1 when set.
@span(sender, 20) fn px_nonce_set(sender: u64) -> u64 {
    let tn = tz_f(TX_NONCE);
    if w_fits64(tn) == 0 {
        return 0;
    }
    let want = w_low64(tn);
    let b = bufaddr(px_nsb);
    if tp_if_account(sender, b, b + 32) != IfRes.Ok {
        return 0;
    }
    if if_nonce >= want {
        return 0;
    }
    if tp_if_set_account(sender, want, b, b + 32) != IfRes.Ok {
        return 0;
    }
    return 1;
}

@total fn exec_par_ostat(i: u64) -> u64 {
    if i == 0 {
        return px_oskip;
    }
    if i == 1 {
        return px_ochk;
    }
    if i == 3 {
        return px_nspec;
    }
    if i == 4 {
        return px_nspecbad;
    }
    return px_ooff;
}

@total fn exec_par_rok() -> u64 {
    return px_rok;
}

// px_ot and px_olg (span globals, exec_par_oclear's nd_alloc).
@span(return, PX_OTB) fn px_otg() -> u64 {
    if px_ot == 0 {
        exit(99);
    }
    return px_ot;
}

@span(return, PX_OLB) fn px_olgg() -> u64 {
    if px_olg == 0 {
        exit(99);
    }
    return px_olg;
}

// The committer starts a window's notes (on 1 with TL_PARX_OWN) or keeps
// none (0).
// A window that filled at most PX_OLOG entries zeroes just those (by
// px_olg), not the whole 16 MB table, so short windows (TL_PX_PERSIST)
// cost the committer next to nothing here.
// Empties px_ot: the entries px_olg logs, or all of them past PX_OLOG.
fn px_oempty() -> u64 {
    let ot = px_otg();
    let b = 0;
    while b < 16384 fuel 16384 {
        px_obm[b] = 0;
        b = b + 1;
    }
    if px_onn <= PX_OLOG && px_olg != 0 {
        let olg = px_olgg();
        let z = 0;
        while z < px_onn && z < PX_OLOG fuel PX_OLOG {
            let i = span_ld64(olg, PX_OLOG, z);
            if i < PX_ON {
                span_st64(ot, PX_ON, i, 0);
            }
            z = z + 1;
        }
        return 0;
    }
    let z = 0;
    while z < PX_ON fuel PX_ON {
        span_st64(ot, PX_ON, z, 0);
        z = z + 1;
    }
    return 0;
}

// Empties px_dso: the bytes px_dsl logs, or all of them past PX_DSL.
@total fn px_dempty() -> u64 {
    if px_dsn <= PX_DSL {
        let z = 0;
        while z < px_dsn && z < PX_DSL fuel PX_DSL {
            let i = px_dsl[z];
            if i < PX_DSN {
                px_dso[i] = 0;
            }
            z = z + 1;
        }
    } else {
        let i = 0;
        while i < PX_DSN fuel PX_DSN {
            px_dso[i] = 0;
            i = i + 1;
        }
    }
    px_dsn = 0;
    return 0;
}

fn exec_par_oclear(on: u64) -> u64 {
    if on == 1 && px_ot == 0 {
        px_ot = nd_alloc(PX_OTB);
        px_olg = nd_alloc(PX_OLB);
        px_onn = 0;
    }
    px_oqn = 0;                  // the last window's notes, gone with its table
    if px_onn != 0 {
        px_oempty();
    }
    if px_dsn != 0 {
        px_dempty();
    }
    px_onn = 0;
    px_odn = 0;
    px_omv = 0;
    px_oon = 0;
    if on == 1 && px_omode != 0 {
        px_oon = 1;
    }
    px_ocur = 0;
    px_ow = 0;
    px_hm_hk = 0;                // no block note's hashes kept across windows
    px_hm_h1 = 0;
    return 0;
}

// Notes off for the rest of the window (a full table, a log the workers
// cannot follow).
@total fn exec_par_ooff() -> u64 {
    if px_oon == 1 && px_ooff < 4294967296 {
        px_ooff = px_ooff + 1;
    }
    px_oon = 0;
    px_ow = 0;
    return 0;
}

// The TL_PARX committer (exec/par_ahead.tl pax_start sets px_oqon) puts a
// note's entry only at the next lookup (px_oread) or once PX_OQN wait,
// having asked for its px_ot cell when the note came (the prefetch
// intrinsic): a note's cell is mostly cold, and each put waited on it.
const PX_OQN = 32;
var px_oqon: u64;
var px_oqh: [u64; 32];
var px_oqo: [u64; 32];
var px_oqn: u64;
fn px_oq(h: u64, o: u64) -> u64 {
    if px_oqon == 0 || px_ot == 0 {
        return px_oput(h, o);
    }
    if px_oqn >= PX_OQN {
        px_oq_flush();
    }
    let n = px_oqn;
    if n >= PX_OQN {
        return px_oput(h, o);
    }
    px_oqh[n] = h;
    px_oqo[n] = o;
    px_oqn = n + 1;
    prefetch(wadd(px_ot, 8 * ((h >> 8) & (PX_ON - 1))));
    return 0;
}

// The waiting entries put, in order.
fn px_oq_flush() -> u64 {
    let n = px_oqn;
    px_oqn = 0;
    let i = 0;
    while i < n && i < PX_OQN fuel PX_OQN {
        px_oput(px_oqh[i], px_oqo[i]);
        i = i + 1;
    }
    return 0;
}

// One 8-byte entry per key (one cache line a probe): the hash's high 56
// bits, nonzero, and the writer in the low byte.
fn px_oput(h: u64, o: u64) -> u64 {
    let ot = px_otg();
    let kp = (h | 256) & PX_OKEY;
    let i = (h >> 8) & (PX_ON - 1);
    let n = 0;
    while n < PX_ON fuel PX_ON {
        let e = span_ld64(ot, PX_ON, i);
        if (e & PX_OKEY) == kp {
            span_st64(ot, PX_ON, i, kp | (o & 255));
            return 0;
        }
        if e == 0 {
            if px_onn >= PX_OMAX {
                return exec_par_ooff();
            }
            let bw = (h >> 38) & 16383;
            px_obm[bw] = px_obm[bw] | (1 << ((h >> 32) & 63));
            span_st64(ot, PX_ON, i, kp | (o & 255));
            if px_onn < PX_OLOG && px_olg != 0 {
                span_st64(px_olgg(), PX_OLOG, px_onn, i);
            }
            px_onn = px_onn + 1;
            return 0;
        }
        i = (i + 1) & (PX_ON - 1);
        n = n + 1;
    }
    return exec_par_ooff();
}

// 1 when the key hash h's last writer is neither nobody nor w1
fn px_oother(h: u64, w1: u64) -> u64 {
    if (px_obm[(h >> 38) & 16383] & (1 << ((h >> 32) & 63))) == 0 {
        return 0;                // no one wrote the key this window
    }
    let ot = px_otg();
    let kp = (h | 256) & PX_OKEY;
    let i = (h >> 8) & (PX_ON - 1);
    let n = 0;
    while n < PX_ON fuel PX_ON {
        let e = span_ld64(ot, PX_ON, i);
        if e == 0 {
            return 0;
        }
        if (e & PX_OKEY) == kp {
            if (e & 255) == w1 {
                return 0;
            }
            return 1;
        }
        i = (i + 1) & (PX_ON - 1);
        n = n + 1;
    }
    return 1;
}

// The committer's node write (par_ahead.tl pax_lg_*), tagged as px_wnote:
// a slot (k32 nonzero), else what 0 the account's fields or code, 1 its
// destruction, 2 its config commitment.
// (A slot's: an account's goes to px_onote_a; rec is the committer's
// state record of the slot, 0 when not known.)
@span(a20, 20, k32, 32) @pre(a20 < TP_ADDR_MAX) fn exec_par_onote(a20: u64, k32: u64, rec: u64) -> u64 {
    let hk = 0;                  // the block note's hashes of this write (exec/tempo.tl px_hm_*)
    let h4 = 0;
    if px_hm_hk != 0 && a20 == px_hm_a && k32 == px_hm_k {
        hk = px_hm_hk;
        h4 = px_hm_h4;
    }
    px_hm_hk = 0;
    if px_oon == 0 {
        return 0;
    }
    let o = px_ocur;
    if o == 0 {
        o = PX_OFOR;
    }
    let di = px_dsi(rec);
    if di < PX_DSN {
        if px_dso[di] == 0 {
            if px_dsn < PX_DSL {
                px_dsl[px_dsn] = di;
            }
            px_dsn = wadd(px_dsn, 1);
        }
        px_dso[di] = o & 255;
    } else {
        if hk == 0 {
            hk = px_whk(a20, k32, 3);
        }
        px_oq(hk, o);
    }
    // the account's storage key: once per run of one writer's slot writes
    // to one account (a token's balances, a record after a record)
    let a0 = load64(a20);
    let a1 = load64(a20 + 8);
    let a2 = load64(a20 + 12);
    if px_omv == 1 && a0 == px_om0 && a1 == px_om1 && a2 == px_om2 && o == px_omo {
        return 0;
    }
    if h4 == 0 {
        h4 = px_wha(a20, 4);
    }
    px_oq(h4, o);
    px_om0 = a0;
    px_om1 = a1;
    px_om2 = a2;
    px_omo = o;
    px_omv = px_oon;
    return 0;
}

// exec_par_onote of an account (k32 0).
@span(a20, 20) @pre(a20 < TP_ADDR_MAX) fn px_onote_a(a20: u64, what: u64) -> u64 {
    let h1 = 0;                  // px_wnote's hash of this account write (exec/tempo.tl px_hm_h1)
    if px_hm_h1 != 0 && a20 == px_hm_aa {
        h1 = px_hm_h1;
    }
    px_hm_h1 = 0;
    if px_oon == 0 {
        return 0;
    }
    let o = px_ocur;
    if o == 0 {
        o = PX_OFOR;
    }
    if what == 2 {
        px_oq(px_wha(a20, 5), o);
        return 0;
    }
    if h1 == 0 {
        h1 = px_wha(a20, 1);
    }
    px_oq(h1, o);
    if what == 1 {
        px_odn = 1;
        px_omv = 0;
        px_oq(px_wha(a20, 2), o);
        px_oq(px_wha(a20, 4), o);
        px_oq(px_wha(a20, 5), o);
    }
    return 0;
}

// 1 when a read of worker w1 - 1's record must be checked (px_wread's kinds;
// a slot read's hint h)
@span(a20, 20, k32, 32) @pre(a20 < TP_ADDR_MAX) fn px_oread(kind: PxKind, a20: u64, k32: u64, w1: u64, h: u64) -> u64 {
    if px_oon == 0 || w1 == 0 {
        return 1;
    }
    if tcy_own() == 1 {
        return 0;                // the canary: every plain read taken as seen
    }
    if px_oqn != 0 {
        px_oq_flush();
    }
    if kind == PxKind.RSlot {
        if px_hon == 0 {
            h = px_hint_find(a20, k32);
        }
        let di = px_dsi(h);      // a hint of 0 or past px_dse: no shared record, px_ot's key
        if di < PX_DSN {
            let ow = px_dso[di];
            if ow != 0 && ow != w1 {
                return 1;
            }
        } else if px_oother(px_whk(a20, k32, 3), w1) == 1 {
            return 1;
        }
        if px_odn == 0 {
            return 0;            // no account destroyed this window
        }
        return px_oother(px_wha(a20, 2), w1);
    }
    if kind == PxKind.RCc {
        return px_oother(px_wha(a20, 5), w1);
    }
    if kind == PxKind.RHasst {
        return px_oother(px_wha(a20, 4), w1);
    }
    if kind == PxKind.RExists {
        if px_oother(px_wha(a20, 1), w1) == 1 {
            return 1;
        }
        return px_oother(px_wha(a20, 4), w1);
    }
    return px_oother(px_wha(a20, 1), w1);
}

// The next record taken is worker w1 - 1's (0: none, every read checked).
@total fn exec_par_own(w1: u64) -> u64 {
    px_ow = 0;
    if px_oon == 1 {
        px_ow = w1;
    }
    px_ocur = 0;
    return 0;
}

// The writes of the record at rec stay in its worker's state only (refused,
// or run after the committer took the transaction itself): their keys are
// the committer's from here.
@span(rec, n) fn exec_par_ofore(rec: u64, n: u64) -> u64 {
    if px_oon == 0 {
        return 0;
    }
    if rec >= PX_RMAX || n >= PX_NMAX {
        exit(70);
    }
    let oc = px_ocur;
    px_ocur = 0;
    let off = 32;
    let it14 = 0;
    while it14 < PX_SCAN fuel PX_SCAN {
        it14 = it14 + 1;
        if off > n || n - off < 8 {
            exit(70);
        }
        let k = PxKind(load64(rec + off));
        if k == PxKind.End {
            break;
        }
        if n - off < 40 {
            exit(70);
        }
        let p14 = rec + off;
        if k == PxKind.WDestroy {
            px_onote_a(p14 + 8, 1);
        } else if k == PxKind.WCode || k == PxKind.WAcct {
            px_onote_a(p14 + 8, 0);
        } else if k == PxKind.WCc {
            px_onote_a(p14 + 8, 2);
        } else if k == PxKind.WSlot {
            if n - off < 104 {
                exit(70);
            }
            let q26 = rec + off;
            exec_par_onote(q26 + 8, q26 + 32, px_srec(load64(q26 + 96), q26 + 8, q26 + 32));
        }
        off = px_rnext(rec, n, off);
    }
    px_ocur = oc;
    return 0;
}
