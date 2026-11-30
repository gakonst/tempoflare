// xe_nst_d3.tl: xe_nst.tl's node-state accessors over disk3 (node/state_disk3.tl,
// the record table store/v3_rt.tl), linked in its place by STATE_FILES=xe
// XE_COLD=disk3 (docs/engine/state_iface.md section 7, phase 1). The same
// names and contracts; two differences:
//
//   handles  disk3 keeps no record handles (state_hint_find answers 0 and
//            state_sstore leaves if_rec 0): a successful write returns
//            XN_NOREC, never the refusal 0, and XN_NOREC is never offered
//            back as a hint.
//   journal  xn_jn / xn_jmark / xn_jent read the record table's journal of
//            the open block (v3t_jpush: one record per write in write order,
//            truncated by a revert), not store/state.tl's: an account write
//            or destroy is kind 1, a slot write kind 2 (its owner's address
//            and the raw slot key from the entries). Repeats are listed (one
//            record per write: a key's first write pushes two, its
//            version made and changed); a destroy is its account's kind 1,
//            like a balance or nonce write, its slots not one by one, which
//            TL_XE=3's x3_inv takes as the account's facts read again
//            (xn_jacct; it caches no storage of a holder account, and no
//            chain destroys a TIP-20, the registry or the fee manager).
//            xn_jval and xn_jacct read the entry's key as it is now (no
//            record in place, unlike store/state.tl's).
//   marks    a revert truncates the journal: a mark taken before a
//            checkpoint the open block later reverts to can lie past
//            xn_jn(), and writes after that revert then sit below the mark.
//            So a consumer takes its mark after every checkpoint it can be
//            reverted past (x3 marks after the hot segment, inside the
//            block; the general segment's reverts go no lower) and reads
//            mark >= xn_jn() as nothing new, never indexing from the mark.
//   owner    L only: the journal is the record table's owner's; a forked
//            process holds a stale copy, so the three halt there (93).
//
// Checked.

@deterministic;

// A successful write on a backend that keeps no record handles.
const XN_NOREC = 18446744073709551615;

// xn_wr of a slot whose trie key t32 is given (xe_nst.tl's): offered,
// then written.
@span(a20, 20, k32, 32, t32, 32, v32, 32) fn xn_wr_h(a20: u64, k32: u64, t32: u64, v32: u64) -> u64 {
    xn_offer(k32, t32);
    return xn_wr(a20, k32, 0, v32);
}

// Cache prefetches (xe_nst.tl's): none over disk3, whose reads go
// through its own prefetch seam (xn_pf).
@total @span(a20, 20, k32, 32) fn xn_spf(a20: u64, k32: u64, stage: u64) -> u64 {
    return 0;
}

@total @span(a20, 20, k32, 32) fn xn_spfb(a20: u64, k32: u64, stage: u64) -> u64 {
    return 0;
}

// xe_nst.tl's xn_seen_note: noted as the handler notes a seen slot it
// derives (node/handler.tl hd_seen_note), so disk3's record-table miss of
// it is answered from the nonce ring's tables (node/state_disk3_hot.tl
// d3h_noted: a seen slot the tables do not name is zero) instead of a
// store read on L.
@span(k32, 32) fn xn_seen_note(k32: u64) -> u64 {
    return hd_seen_note(k32);
}

// The XP line's store reads on L (xe/xe_glue.tl), since the last line:
//   l_sa= l_ss=   account and slot fills of the record table that read
//                 the store on L (no nonce-ring, side-table or prefetch
//                 answer: node/state_disk3.tl d3_stat 10, 11)
//   l_sus=        the µs those reads took (d3_stat 12)
// The prefetch-then-execute stage's measure: every one is a device or page
// read L waited for.
var xn_lr_a: u64;
var xn_lr_s: u64;
var xn_lr_ns: u64;
// " l_s" and the key's last letter, then "=" and the count
fn xn_lr_kv(c: u64, v: u64) -> u64 {
    put(' ');
    put('l');
    put('_');
    put('s');
    put(c);
    put('=');
    put_num(v);
    return 0;
}

fn xn_lreads() -> u64 {
    let a = d3_stat(10);
    let s = d3_stat(11);
    let ns = d3_stat(12);
    xn_lr_kv('a', wsub(a, xn_lr_a));
    xn_lr_kv('s', wsub(s, xn_lr_s));
    put(' ');
    put('l');
    put('_');
    put('s');
    put('u');
    put('s');
    put('=');
    put_num(wsub(ns, xn_lr_ns) / 1000);
    xn_lr_a = a;
    xn_lr_s = s;
    xn_lr_ns = ns;
    return 0;
}

// 1 when a20 is the expiring-nonce precompile and its ring and seen tables
// answer the record table's misses (node/state_disk3_hot.tl, held: d3h_st
// 1): its ring slots and seen entries are read from memory there, so a
// prefetch would only read their pages from the device.
// The tables are built by a forked builder (d3h_st 3) and adopted only by
// a poll on their owner: disk3's own miss path polls (d3h_answer1), but
// over disk3 x3 prefetches the precompile's keys while the tables are not
// held, so no miss reaches that path and, with xe's intake (TL_XE_SRC=1:
// no split mempool process), nothing else polls them. Polled here (once
// the builder has finished, not waiting).
@span(a20, 20) fn xn_d3h_holds(a20: u64) -> u64 {
    if d3h_st == 3 && d3h_me() == 1 {
        d3h_poll(0);
    }
    if d3h_st != 1 {
        return 0;
    }
    return mem_eq(a20, bufaddr(d3h_naddr), 20);
}

@total fn xn_hpf(h: u64) -> u64 {
    return 0;
}

// 1 when a record handle the caller guessed may be offered to a read
// (xn_rdh): the state checks it is that slot's record (store/state.tl
// st_hint_slot) and looks the slot up when it is not. Over disk3 handles are not records: never.
@total fn xn_guess_on() -> u64 {
    return 0;
}

@total fn xn_hpfw(h: u64) -> u64 {
    return 0;
}

// The value of slot k32 of a20 (32 big-endian bytes) into out32; h a
// handle, 0 or XN_NOREC. 1 when the state answered.
@span(a20, 20, k32, 32, out32, 32) fn xn_rd(a20: u64, k32: u64, h: u64, out32: u64) -> u64 {
    if h != 0 && h != XN_NOREC {
        state_hint_set(h);
    }
    if state_sload(a20, k32, out32) != IfRes.Ok {
        return 0;
    }
    return 1;
}

// xn_rdh (xe_nst.tl's): no record handles over disk3, xn_lrec stays 0.
var xn_lrec: u64;

@span(a20, 20, k32, 32, out32, 32) fn xn_rdh(a20: u64, k32: u64, h: u64, out32: u64) -> u64 {
    xn_lrec = 0;
    return xn_rd(a20, k32, h, out32);
}

// xe_nst.tl's xn_ring_rd: ring slot i read with its index offered, as
// the handler's fast lane offers it (node/handler_ft.tl hd_ftn_mark), so a
// record-table miss is answered from the nonce ring's tables
// (node/state_disk3_hot.tl d3h_ring_at) whatever block x3's fill is ahead
// of: the tables' own prediction knows only the committed pointer.
@span(a20, 20, k32, 32, out32, 32) fn xn_ring_rd(i: u64, a20: u64, k32: u64, h: u64, out32: u64) -> u64 {
    hd_copy(bufaddr(hd_ringk), k32, 32);
    hd_ringh = wadd(i, 1);
    let r = xn_rdh(a20, k32, h, out32);
    hd_ringh = 0;
    return r;
}

// Slot k32 of a20 takes v32; h a handle or 0. The record written (a handle
// for the next time), or 0 when the state refused.
@span(a20, 20, k32, 32, v32, 32) fn xn_wr(a20: u64, k32: u64, h: u64, v32: u64) -> u64 {
    if h != 0 && h != XN_NOREC {
        state_hint_set(h);
    }
    if state_sstore(a20, k32, v32) != IfRes.Ok {
        return 0;
    }
    if if_rec == 0 {
        return XN_NOREC;
    }
    return if_rec;
}

// Prefetch (xe_nst.tl's contract: xn_pf queues a slot, xn_pf_acct an
// account record, xn_pf_flush issues the queue, xn_pf_on 1 when the
// backend batches). Over disk3 the queue is the admission prefetch's key
// list (node/state_disk3_pf.tl v3k_add, deduped), and a flush is one
// d3_prefetch: the keys the record table lacks read in one io_uring batch
// and filled as committed entries (an account record holds its existence,
// nonce, code hash and configuration commitment), so the reads that follow
// find them resident. On only where disk3's prefetch is set up (TL_V3_PF
// not 0 or 3: its buffers and ring exist) and in the table's owner; else
// every call is a no-op and the reads go to the store one by one. Hints
// only: a key not prefetched is read as before.
var xn_pfq: u64;                   // keys queued since the last flush
var xn_pfz: [u8; 32];

fn xn_pf_on() -> u64 {
    if d3pf_on == 0 || d3pf_on == 3 || v3t_isown() != 1 {
        return 0;
    }
    return 1;
}

@span(a20, 20, k32, 32) fn xn_pf(a20: u64, k32: u64) -> u64 {
    if xn_pf_on() == 0 || xn_d3h_holds(a20) == 1 {
        return 0;
    }
    xn_pf_start();
    v3k_add(2, a20, k32);
    return xn_pf_more();
}

@span(a20, 20) fn xn_pf_acct(a20: u64) -> u64 {
    if xn_pf_on() == 0 {
        return 0;
    }
    xn_pf_start();
    v3k_add(1, a20, bufaddr(xn_pfz));
    return xn_pf_more();
}

fn xn_pf_flush() -> u64 {
    if xn_pfq == 0 || xn_pf_on() == 0 {
        xn_pfq = 0;
        return 0;
    }
    d3_prefetch();
    v3k_reset();
    xn_pfq = 0;
    return 0;
}

// A queue's first key starts the list afresh (admission's block batch may
// have left one).
fn xn_pf_start() -> u64 {
    if xn_pfq == 0 {
        v3k_reset();
    }
    return 0;
}

// One more key; a list near full is issued now (the batch reads at most
// D3PF_FLUSH keys, as d3_fill_ahead's).
fn xn_pf_more() -> u64 {
    xn_pfq = wadd(xn_pfq, 1);
    if xn_pfq >= D3PF_FLUSH {
        return xn_pf_flush();
    }
    return 0;
}

// The open block's journal (store/v3_rt.tl: one record per write, in
// write order, truncated by a revert): its length.
fn xn_jn() -> u64 {
    xn_d3_own();
    // state.tl's journal holds at most ST_J_CAP (4,194,304) records and its
    // consumers' walks are sized to it; disk3's open block may journal up
    // to V3T_JMAX (8,388,608): halt rather than hand them a longer one
    let n = v3t_jn;
    if n > 4194304 {
        exit(95);
        return 0;
    }
    return n;
}

// The journal is the owner's (L's): a forked process halts (93).
fn xn_d3_own() -> u64 {
    if v3t_isown() != 1 {
        exit(93);
    }
    return 0;
}

// A mark: every write after it is listed from the returned length on
// (disk3 journals every write, so no new epoch is needed).
fn xn_jmark() -> u64 {
    xn_d3_own();
    return v3t_checkpoint();
}

// Journal entry i: 1 for an account written or destroyed (its address into
// a20), 2 for a slot written (its owner's address into a20, the raw slot key
// into k32), 0 past the journal.
@span(a20, 20, k32, 32) fn xn_jent(i: u64, a20: u64, k32: u64) -> u64 {
    xn_d3_own();
    if i >= v3t_jn {
        return 0;
    }
    let j = v3t_j(i);
    let kind = v3t_r(j, V3T_JE, 0);
    let v = v3t_r(j, V3T_JE, 8);
    if kind == 1 || kind == 3 {
        let e = v3t_r(v3t_av(v), V3T_AV, 8);
        hd_copy(a20, mpt_sl(v3t_a(e), V3T_AE, 24, 20), 20);
        return 1;
    }
    if kind == 2 || kind == 4 {
        let s = v3t_r(v3t_sv(v), V3T_SV, 8);
        hd_copy(k32, v3t_sslot32(s), 32);
        hd_copy(a20, mpt_sl(v3t_a(v3t_sacct(s)), V3T_AE, 24, 20), 20);
        return 2;
    }
    return 0;
}

// Journal entry i's slot: its value now into out32 (1), else 0. disk3
// keeps no record to read in place: a read of the owner's slot.
var xn_d3_a: [u8; 32];
var xn_d3_k: [u8; 32];
var xn_d3_b: [u8; 64];
@span(out32, 32) fn xn_jval(i: u64, out32: u64) -> u64 {
    if xn_jent(i, bufaddr(xn_d3_a), bufaddr(xn_d3_k)) != 2 {
        return 0;
    }
    return xn_rd(bufaddr(xn_d3_a), bufaddr(xn_d3_k), 0, out32);
}

// Journal entry i's account as it is now (xe_nst.tl's xn_jacct): bit 0 it
// exists, 1 it has code, 2 its nonce is 0, 3 a configuration commitment; a
// destroyed or missing account reads as nonce 0 and no code. XE_U64 for
// another entry or when the state did not answer.
fn xn_jacct(i: u64) -> u64 {
    let a = bufaddr(xn_d3_a);
    if xn_jent(i, a, bufaddr(xn_d3_k)) != 1 {
        return 18446744073709551615;
    }
    if xn_exists(a) == 0 {
        return 4;
    }
    let cd = xn_acct(a, bufaddr(xn_d3_b));
    if cd == 18446744073709551615 {
        return cd;
    }
    let v = 1;
    if (cd & 1) != 0 {
        v = v | 2;
    }
    if (cd >> 1) == 0 {
        v = v | 4;
    }
    if xn_cc(a, bufaddr(xn_d3_k)) == 0 {
        return 18446744073709551615;
    }
    let k = bufaddr(xn_d3_k);
    if (load64(k) | load64(k + 8) | load64(k + 16) | load64(k + 24)) != 0 {
        v = v | 8;
    }
    return v;
}

// r3's counter k (xe_nst.tl's): disk3's roots are its pipeline's, not
// timed here.
@total fn xn_r3_us(k: u64) -> u64 {
    return 0;
}

// (xe_nst.tl's) disk3's writes reach its r3 as they are made.
@total fn xn_root_early() -> u64 {
    return 0;
}
