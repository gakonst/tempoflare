// xe_nst.tl: the only xe file that touches the node state (store/state.tl
// through node/state_api.tl and its record hints): reads and writes of
// one slot each, with the record handle xe_idx keeps for it, the trie-key
// offer for a slot whose key xe already hashed, and the account read. A
// later state backend replaces this file.
//
// A handle is what state_hint_find returned or the record a write left in
// if_rec; state_hint_set offers it to the next read or write, which checks
// that the record is this address's slot and looks the slot up when it is
// not (store/state.tl st_hint_slot), so a stale handle is only slower.

@deterministic;

// The value of slot k32 of a20 (32 big-endian bytes) into out32; h a
// handle or 0. 1 when the state answered.
@span(a20, 20, k32, 32, out32, 32) fn xn_rd(a20: u64, k32: u64, h: u64, out32: u64) -> u64 {
    if h != 0 {
        state_hint_set(h);
    }
    if state_sload(a20, k32, out32) != IfRes.Ok {
        return 0;
    }
    return 1;
}

// The record the last xn_rdh found (a handle for the slot's next read or
// write), 0 when the slot has none.
var xn_lrec: u64;

// xn_rd that leaves the slot's record in xn_lrec: h a handle or 0, taken
// when it is still this slot's record (st_hint_slot, as a read's hint),
// else the slot looked up (state_hint_find). 1 when the state answered.
@span(a20, 20, k32, 32, out32, 32) fn xn_rdh(a20: u64, k32: u64, h: u64, out32: u64) -> u64 {
    xn_lrec = 0;
    if st_ready == 0 {
        return 0;
    }
    let s = 0;
    if h != 0 && st_hint_slot(h, a20, k32) == 1 {
        s = h;
    } else {
        s = state_hint_find(a20, k32);
    }
    if s == 0 {
        st_zero32(out32);
        return 1;
    }
    hd_copy(out32, st_sr(s) + ST_S_VAL, 32);
    xn_lrec = s;
    return 1;
}

// Slot k32 of a20 takes v32; h a handle or 0. The record written (a handle
// for the next time), or 0 when the state refused.
@span(a20, 20, k32, 32, v32, 32) fn xn_wr(a20: u64, k32: u64, h: u64, v32: u64) -> u64 {
    if h != 0 {
        state_hint_set(h);
    }
    if state_sstore(a20, k32, v32) != IfRes.Ok {
        return 0;
    }
    return if_rec;
}

// xn_wr of a slot whose trie key t32 = keccak256(k32) is given (the record
// a new slot makes takes it instead of hashing k32), with no handle.
@span(a20, 20, k32, 32, t32, 32, v32, 32) fn xn_wr_h(a20: u64, k32: u64, t32: u64, v32: u64) -> u64 {
    if bk_state_sstore_h(a20, k32, v32, t32) != IfRes.Ok {
        return 0;
    }
    return if_rec;
}

// A cache prefetch ahead of a read or write of slot k32 of a20 (stage 0
// the slots table's cell, 1 the record it names: store/state.tl
// bk_state_sprefetch), and of a record handle h's record (xn_hpf), for
// x3's loops over a block's cold slots. Hints only.
@span(a20, 20, k32, 32) fn xn_spf(a20: u64, k32: u64, stage: u64) -> u64 {
    return bk_state_sprefetch(a20, k32, stage);
}

// xn_spf for a slot expected in the big slots table (a ring slot, the
// seen entry of a hash written before the block): its cell and records
// only, not the TL_NOCOW overlay's (whose cell a probe that finds the key
// in the big table never reads), so the prefetches in flight are those
// the reads use. Hints only.
@span(a20, 20, k32, 32) fn xn_spfb(a20: u64, k32: u64, stage: u64) -> u64 {
    if st_ready == 0 || st_stab == 0 || st_fetch != 0 || st_scap == 0 {
        return 0;
    }
    let a = st_aget(a20);
    if a == 0 {
        return 0;
    }
    let h = wmul(st_h4(a, load64(k32), load64(k32 + 8), load64(k32 + 16)) ^ load64(k32 + 24), 0x9E3779B97F4A7C15);
    h = st_hfold(h ^ (h >> 29));
    return st_spf_tab(st_stab, st_scap, h, stage);
}

// A seen slot x3 is about to read (the expiring-nonce precompile's seen[h]
// of a candidate; k32 its raw slot): over disk3 noted, so its record-table
// miss is answered from the nonce ring's tables (xe_nst_d3.tl); nothing
// here.
@total @span(k32, 32) fn xn_seen_note(k32: u64) -> u64 {
    return 0;
}

// x3's read of ring slot i (k32 its raw slot): xn_rdh's, the index given so
// a backend that answers ring misses from its own tables finds it at once
// (xe_nst_d3.tl); in memory, xn_rdh.
@span(a20, 20, k32, 32, out32, 32) fn xn_ring_rd(i: u64, a20: u64, k32: u64, h: u64, out32: u64) -> u64 {
    return xn_rdh(a20, k32, h, out32);
}

// The XP line's store reads on L since the last line (xe_nst_d3.tl over
// disk3); in memory there are none: nothing printed.
fn xn_lreads() -> u64 {
    return 0;
}

@total fn xn_hpf(h: u64) -> u64 {
    if h != 0 {
        prefetch(h);
        prefetch(wadd(h, 64));
    }
    return 0;
}

// xn_hpf ahead of a write of handle h's record: every line of it a write
// touches (its key, value, dirty mark and journal epoch: store/state.tl's
// ST_S_* up to ST_S_JEP), not the first two only. Hints only.
// 1 when a record handle the caller guessed may be offered to a read
// (xn_rdh): the state checks it is that slot's record (store/state.tl
// st_hint_slot) and looks the slot up when it is not.
@total fn xn_guess_on() -> u64 {
    return 1;
}

@total fn xn_hpfw(h: u64) -> u64 {
    if h != 0 {
        prefetch(h);
        prefetch(wadd(h, 64));
        prefetch(wadd(h, 128));
        prefetch(wadd(h, 151));
    }
    return 0;
}

// Prefetch, the batched cold fills' seam (TL_XE=3, src-tl/xe/xe_x3.tl
// x3_pf_block and x3_ring_sync): xn_pf(a20, k32) queues slot k32 of a20,
// xn_pf_acct(a20) the account at a20 (its record: nonce, code hash,
// existence and the configuration commitment), for reads that follow;
// xn_pf_flush() issues what is queued, so those reads then find their keys
// in place. Hints only: every read is right without them. xn_pf_on() is 1
// when the backend batches (the caller's pass that queues is worth its
// work), 0 when it reads in place, as here (the full state in memory:
// every one a no-op, and x3 skips its passes).
@total fn xn_pf_on() -> u64 {
    return 0;
}

@total @span(a20, 20, k32, 32) fn xn_pf(a20: u64, k32: u64) -> u64 {
    return 0;
}

@total @span(a20, 20) fn xn_pf_acct(a20: u64) -> u64 {
    return 0;
}

@total fn xn_pf_flush() -> u64 {
    return 0;
}

// The open block's journal (store/state.tl's undo journal: an entry per
// record written, once per checkpoint): its length.
fn xn_jn() -> u64 {
    return st_jn;
}

// A new journal epoch (state_checkpoint), so every later write of a record
// is journaled again, those written before included: the journal's length.
fn xn_jmark() -> u64 {
    return state_checkpoint();
}

// Journal entry i: 1 for an account record (its address into a20), 2 for
// a slot record (its account's address into a20, the slot key into k32),
// 0 past the journal.
@span(a20, 20, k32, 32) fn xn_jent(i: u64, a20: u64, k32: u64) -> u64 {
    if i >= st_jn {
        return 0;
    }
    let r = st_jent(i);
    let kind = load64(r);
    if kind == 1 {
        let a = st_ar(load64(r + 8));
        hd_copy(a20, a + ST_A_ADDR, 20);
        return 1;
    }
    if kind == 2 {
        let s = st_sr(load64(r + 8));
        let a2 = st_ar(load64(s + ST_S_ACCT));
        hd_copy(a20, a2 + ST_A_ADDR, 20);
        hd_copy(k32, s + ST_S_RAW, 32);
        return 2;
    }
    return 0;
}

// Journal entry i's slot record: its value now into out32 (1), else 0.
@span(out32, 32) fn xn_jval(i: u64, out32: u64) -> u64 {
    if i >= st_jn {
        return 0;
    }
    let r = st_jent(i);
    if load64(r) != 2 {
        return 0;
    }
    let s = st_sr(load64(r + 8));
    hd_copy(out32, s + ST_S_VAL, 32);
    return 1;
}

// Journal entry i's account record as it is now: bit 0 it exists, 1 it has
// code (a code hash other than keccak256 of nothing), 2 its nonce is 0, 3 a
// configuration commitment (TIP-1111); a record that does not exist reads
// as nonce 0 and no code (bk_state_account's). XE_U64 for another entry.
fn xn_jacct(i: u64) -> u64 {
    if i >= st_jn {
        return 18446744073709551615;
    }
    let r = st_jent(i);
    if load64(r) != 1 {
        return 18446744073709551615;
    }
    let a = st_ar(load64(r + 8));
    if load64(a + ST_A_EXISTS) == 0 {
        return 4;
    }
    let v = 1;
    if st_eq(a + ST_A_CH, bufaddr(st_keb), 32) == 0 {
        v = v | 2;
    }
    if load64(a + ST_A_NONCE) == 0 {
        v = v | 4;
    }
    if st_is_zero32(a + ST_A_CC) == 0 {
        v = v | 8;
    }
    return v;
}

// r3's counter k (store/state_r3.tl sr3_stat: 4 its streaming us, 5 its
// root wait us, running totals; 0 without the engine), for x3's XP line.
@total fn xn_r3_us(k: u64) -> u64 {
    return sr3_stat(k);
}

// The state's records written so far to its root engine now, mid-block
// (store/state_r3.tl sr3_early: r3's workers hash them while the block
// goes on); 1 when it streamed, 0 without r3.
fn xn_root_early() -> u64 {
    return sr3_early();
}
