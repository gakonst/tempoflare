// state_disk3_xe.tl: disk3's cold tier for the in-memory execution engine
// xe (docs/engine/xe_state_iface.md "The cold tier", docs/engine/disk3.md
// section 13): xe's xc_ seam over the record table and datadir v2, and the
// d3_* calls xe's leader L makes around it. Linked only into xe's builds
// (D3_XE=1 in node/sources.sh, with src-tl/xe/xe_st.tl); without it the
// stager's xe call is node/state_disk3_xestub.tl's.
//
// L is the record table's one owner (V3Own), r3's one producer (R3Prod) and
// the stager's one publisher; xe's shards touch none of them. xe's key table
// and write-set ring (xe_st.tl, mapped by xs_open before anything forks) are
// read through xe_st.tl's accessors by kid and ring index, here and in the
// forked stager.
//
//   keys      xc_fill / d3_fill_ahead: a key's committed value, its entry made
//             resident (admission's batch, or the miss path) and marked
//             xe-owned (store/v3_rt.tl v3t_xo_*: never evicted while marked,
//             a forked reader's miss); d3_release / d3_release_acct: the final
//             committed value back into the entry, the mark cleared, once the
//             key's last write is finalized. d3_read: the committed value at a
//             pinned epoch, never inserting.
//   r3        d3_r3_range streams entries as they become final (a slice),
//             xc_block the rest of a block's range, xc_undo a range's old
//             values last first (a fork switch; re-apply with xc_block): slots
//             as r3_slot by the key table's hashed keys, an account group
//             (ABAL, ANONCE, ACH, then ACC whenever its commitment is nonzero
//             or changed) as one r3_acct (ACH zero: r3_delacct), DEL as
//             r3_delacct. A group without ACC has commitment zero
//             (docs/engine/xe_state_iface.md "Kinds"), in r3 and in the
//             stager alike. An undone DEL rebuilds the account
//             (its storage from the store and the path). d3_xe_close /
//             d3_xe_root close r3's block and take its root, storage roots
//             and bucket records (kept for the commit).
//   blocks    d3_block_ws(d32, parent32, off, n): the block's range, digest,
//             parent and last close; bookkeeping only. d3_ws_of, d3_xe_drop,
//             d3_commit: the block's entry (its range with r3's root, storage
//             roots and records) to the stager, which stages the range from
//             xe's ring and key table itself (d3e_stx_stage); the table's
//             epoch moves; a destroy zeroes the account's resident slot
//             entries.
//   fv        d3_fv_open, d3_fv_post, d3_fv_take (L) and d3_fv_serve /
//             d3_fv_loop (a forked reader): the committed values of keys
//             L will fill read ahead in a forked process holding a reader
//             slot and handed to L in shared memory, so L only probes,
//             checks the epoch rule and inserts (no device read on L);
//             d3_fill_ahead takes them first, the old paths stay behind.
//   watermark d3_xe_committed: the newest block the stager finalized (each
//             was closed by r3 before its commit), for xs_set_committed. xe
//             keeps a committed block's ring range and its kids until then.
//
// Exits: 77 a call outside the contract (site in the message), 74 r3.
//
// Checked.

@deterministic;

const D3E_FE = 128;                // d3_fill_ahead's answer per key: v3t_rd_a's layout (exists @0 | nonce @8 | balance @16 | code hash @48 | cc @80) or a slot's value @0
const D3E_OV = 1040;               // pending blocks
const D3E_NONE = 18446744073709551615;
const D3E_E = 77;
const D3E_RR = 1024;               // roots taken (a ring by close)
const D3E_XA = 1073741824;         // their storage roots and records (a ring of bytes)
const D3E_DL = 65536;              // destroys noted (ring indexes)
const D3E_WMAX = 268435456;        // XS_CAPMAX
// v3t_own sites: D3Site.Fill..D3Site.Evall (node/state_disk3.tl)
const D3E_P_RANGE = 9;             // r3_prod sites

var d3e_on: u64;
var d3e_ready: u64;
// pending blocks (L)
var d3e_st: [u64; 1040];
var d3e_par: [u64; 1040];          // D3E_NONE: the committed head
// pending blocks by digest: node/state_disk3_dix.tl (d3d_*), O(1) both ways
var d3e_fs: [u64; 1040];           // free pending slots (a stack)
var d3e_fsn: u64;
var d3e_off: [Off; 1040];
var d3e_n: [Len; 1040];
var d3e_num: [BlockNum; 1040];
var d3e_bn: [R3Close; 1040];
var d3e_mk: [u64; 1040];
var d3e_pp: [u64; 1040];
var d3e_head: [u8; 32];
// where r3 stands below any range not registered yet: a pending block, or
// D3E_NONE - 1 the committed head (D3E_NONE: a block freed under it); the
// parent of a block L rejects (xc_undo of a range no pending block holds)
var d3e_r3pos: u64;
var d3e_rmax: u64;                 // the end of the newest registered range: a range at or past it is new
var d3e_hnum: BlockNum;
var d3e_lnum: BlockNum;                 // the last close's block number and close
var d3e_lbn: R3Close;
var d3e_lok: u64;
// roots taken, by close % D3E_RR
var d3e_rbn: [R3Close; 1024];
var d3e_rroot: [u8; 32768];
var d3e_rso: [u64; 1024];
var d3e_rsn: [u64; 1024];
var d3e_rbo: [u64; 1024];
var d3e_rbk: [u64; 1024];
var d3e_xa: u64;                   // D3E_XA (private)
var d3e_xh: u64;
// destroys the r3 stream met (ring indexes), for the commits
var d3e_dl: [u64; 65536];           // ring indexes past the last commit's range
var d3e_dln: u64;
var d3e_r3hw: u64;                 // the ring streamed up to (this block)
var d3e_r3part: u64;               // 1: d3_r3_range streamed part of the open block
var d3e_r3lo: u64;                 // where that block starts
var d3e_r3x: u64;                  // 1: r3 holds a range no pending block holds (streamed, not registered or undone yet)
var d3e_xrbn: u64;                 // r3's next close at the last restart (d3e_xrs)
var d3e_xp: [u64; 1040];           // d3e_xpath: the pending blocks from r3's position up
var d3e_rb: [u64; 4096];           // xc_undo: accounts to rebuild
var d3e_rbn2: u64;
// scratch
var d3e_b: [u8; 112];
var d3e_v: [u8; 32];
var d3e_k: [u8; 32];
var d3e_hs: [u8; 32];
var d3e_c32: [u8; 32];
var d3e_kempty: [u8; 32];
var d3e_z: [u8; 32];
var d3e_cput: [u64; 524288];       // the stager: codes it put (by the code cache's entry)
var d3e_sdel: [u64; 4096];         // the stager: kids a range destroyed
var d3e_sdn: u64;
// The seam's canaries live in the test builds only (tests/d3xe_canary.tl
// d3t_e_*; node/state_disk3_xe_canary_none.tl here).
var d3e_evall: u64;                // TL_D3E_EVALL=1 (tests): d3_xe_idle evicts every entry eviction may drop
var d3e_k_evall: [u8; 16] = "TL_D3E_EVALL=";
// counters
var d3e_n_fill: u64;
var d3e_n_filled: u64;
var d3e_n_rel: u64;
var d3e_n_read: u64;
var d3e_n_ws: u64;
var d3e_n_r3: u64;
var d3e_n_commit: u64;
var d3e_n_drop: u64;
var d3e_n_wipe: u64;
var d3e_n_rebuild: u64;
var d3e_n_undo: u64;
var d3e_m_bad: [u8; 48] = "\nstate_disk3: xe seam: a call outside it, site ";
var d3e_m_reuse: [u8; 64] = "\nstate_disk3: xe stager: a kid freed before its block, kid ";
var d3e_m_rblk: [u8; 8] = " block ";

@halts("halt primitive: stops the process") fn d3e_bad(site: u64) -> ! {
    flush();
    d3_say(bufaddr(d3e_m_bad), 48);
    put_num(site);
    put(10);
    flush();
    exit(D3E_E);
    return 0;
}

// --- attach ---------------------------------------------------------------------------

// L, after xs_open and before the store opens (its stager and r3's
// workers fork there and read xe's regions).
fn d3_xe_attach() -> u64 {
    if xs_isown() != 1 {
        return d3e_bad(1);
    }
    d3e_on = 1;
    d3e_init();
    let i = 0;
    while i < D3E_OV fuel D3E_OV {
        d3e_par[i] = D3E_NONE;
        d3e_st[i] = 0;
        // popped lowest first
        d3e_fs[i] = D3E_OV - 1 - i;
        i = i + 1;
    }
    d3e_fsn = D3E_OV;
    d3e_r3pos = D3E_NONE - 1;
    // the digest index's seed: this process's own, so no block's digest
    // picks its cell
    d3d_init(xo_now() ^ wmul(xo_getpid(), 0x9E3779B97F4A7C15), 0, 0);
    return 0;
}

@once fn d3e_init() -> u64 {
    if d3e_ready == 1 {
        return 0;
    }
    d3e_xa = mpt_block(D3E_XA, 1);
    st_keccak256(bufaddr(d3e_z), 0, bufaddr(d3e_kempty));
    d3t_e_env();
    d3e_evall = d3s_env(bufaddr(d3e_k_evall), 13, d3_env_read(), 0);
    d3e_fvchk = d3s_env(bufaddr(d3e_k_fvchk), 13, d3_env_read(), 0);
    d3e_ready = 1;
    return 0;
}

@total fn d3_xe_on() -> u64 {
    return d3e_on;
}

// L only: xe's owner handle and the record table's (one load each of their
// MADV_WIPEONFORK pages, zero in any forked child), in place of
// node/state_disk3.tl's d3_owner, whose getpid would be a system call on
// every fill and hand-back. Both, because a process can own xe's state
// interface without owning the table (xs_adopt, xs_open_as).
fn d3e_owner(site: u64) -> u64 {
    if d3e_on != 1 || xs_isown() != 1 || v3t_isown() != 1 {
        return d3e_bad(site);
    }
    return 0;
}

// The same for the calls that take the table's token (V3Own: v3t_own halts
// a process that does not own the table, 92) or r3's (R3Prod, 100) before
// they write either (what they read first, the index probes and xe's ring
// and key table, changes only this process's own globals), and for
// d3_block_ws, which writes only this process's own bookkeeping (which
// d3_commit, with the full check, reads): xe's handle only, one load.
fn d3e_owner_x(site: u64) -> u64 {
    if d3e_on != 1 || xs_isown() != 1 {
        return d3e_bad(site);
    }
    return 0;
}

// --- priced calls (@cost: tl0c's cost.tl takes N on trust for callers' @insns) ---------
// The record-table and r3 calls on L's per-key and per-entry paths. Each wraps
// one call so the price holds only here. "est." marks a figure not measured yet.
// d3e_rt_acct / d3e_rt_slot price a resident hit: a miss that reads the store
// is counted (d3_xe_stat 0, 1), not priced.

@cost(300, "record-table probe of a key admission prefetched: 265 instructions a hit, 274 a miss (disk3.md section 2); a fill that reads the store is a counted miss")
@span(a, 20) fn d3e_rt_acct(a: u64) -> u64 {
    return d3_acct(a);
}

@cost(300, "record-table probe of a key admission prefetched: 265 instructions a hit, 274 a miss (disk3.md section 2); a fill that reads the store is a counted miss")
@span(a, 20, s, 32) fn d3e_rt_slot(a: u64, s: u64) -> u64 {
    return d3_slot(a, s);
}

// est.: the entry's seqlock taken, its xe flag set, the seqlock put back
// (v3t_xo_set; v3t_spin is the DST's delay, off outside tests)
fn d3e_rt_mark(o: V3Own, kid: u64, e: u64) -> u64 {
    if d3e_isacct(kid) == 1 {
        return v3t_xo_mark_a(o, e);
    }
    return v3t_xo_mark_s(o, e);
}

// est.: the owner's handle is one load (v3t_own); its other path halts (92)
@cost(12, "one load of the record table's owner handle (est.); a child halts")
fn d3e_rt_own(site: D3Site) -> V3Own {
    return v3t_own(site);
}

// est.: one 72-byte record into r3's SPSC ring (~10 ns a record,
// docs/engine/xe_state_iface.md); a full ring waits for r3's workers
@span(h, 32, s, 32, v, 32) fn d3e_r3_slot(p: R3Prod, h: u64, s: u64, v: u64) -> u64 {
    return r3_slot(p, h, s, v);
}

@span(h, 32, bal, 32, ch, 32, cc, 32) fn d3e_r3_acct(p: R3Prod, h: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    return r3_acct(p, h, nonce, bal, ch, cc);
}

@span(h, 32) fn d3e_r3_del(p: R3Prod, h: u64) -> u64 {
    return r3_delacct(p, h);
}

// est.: the owner reads its own table, so no writer races the copy (the
// seqlock's retry loop never runs on L)
@cost(150, "the owner's copy of a resident account entry (est.)")
@span(out, 112) fn d3e_rt_aget(e: u64, out: u64) -> u64 {
    return v3t_aget(e, out);
}

@cost(150, "the owner's copy of a resident slot entry (est.)")
@span(out32, 32) fn d3e_rt_sget(e: u64, out32: u64) -> u64 {
    return v3t_sget(e, out32);
}

@cost(300, "record-table index probe: 265 instructions a hit, 274 a miss (disk3.md section 2)")
@span(a, 20) fn d3e_rt_afind(a: u64) -> u64 {
    return v3t_afind(a);
}

@cost(300, "record-table index probe: 265 instructions a hit, 274 a miss (disk3.md section 2)")
@span(a, 20, s, 32) fn d3e_rt_sfind(a: u64, s: u64) -> u64 {
    return v3t_sfind(a, s);
}

// est.: seqlock on, the final committed fields written, the mark cleared and
// the epoch stamped, seqlock off
@span(bal, 32, ch, 32, cc, 32) fn d3e_rt_rel_a(o: V3Own, e: u64, exists: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    return v3t_xo_rel_a(o, e, exists, nonce, bal, ch, cc);
}

@span(val, 32) fn d3e_rt_rel_s(o: V3Own, e: u64, val: u64) -> u64 {
    return v3t_xo_rel_s(o, e, val);
}

// --- keys -------------------------------------------------------------------------------

// 1 when kid is an account (interned as XsKind.ABal), 0 a slot.
fn d3e_isacct(kid: u64) -> u64 {
    if xk_kind(kid) == XsKind.Slot {
        return 0;
    }
    return 1;
}

// A code hash as disk3 keeps it: keccak("") for zero (of an existing account).
@span(ch, 32, return, 32) fn d3e_ch(ch: u64) -> u64 {
    if v3t_zero(ch) == 1 {
        return bufaddr(d3e_kempty);
    }
    return ch;
}

@span(v, 32) fn d3e_nonce(v: u64) -> Nonce {
    return bswap(load64(v + 24));
}

@span(v, 32) fn d3e_word(v: u64, x: u64) -> u64 {
    xs_cp32(v, bufaddr(d3e_z));
    store64(v + 24, bswap(x));
    return 0;
}

// Key kid's entry, resident after this (the miss path fills it).
fn d3e_entry(kid: u64) -> u64 {
    if d3e_isacct(kid) == 1 {
        return d3e_rt_acct(xk_addr(kid));
    }
    return d3e_rt_slot(xk_addr(kid), xk_slot(kid));
}

// Key kid's entry, resident and marked xe-owned (already marked: xe asks
// for another field of a key it loads).
fn d3e_hold(o: V3Own, kid: u64) -> u64 {
    let e = d3e_entry(kid);
    d3e_rt_mark(o, kid, e);
    return e;
}

// The n u32 kids at kids (kn bytes) read ahead into the record table, each
// entry marked xe-owned, each committed value into out (on bytes, D3E_FE a
// key). The keys the table lacks go through admission's batch
// (node/state_disk3_pfb.tl d3_prefetch: one v3p run) when it is set up,
// else the miss path one by one.
@span(kids, kn, out, on) fn d3_fill_ahead(kids: u64, kn: u64, out: u64, on: u64) -> u64 {
    d3e_owner_x(2);
    let n = kn / 4;
    if on / D3E_FE < n {
        return d3e_bad(2);
    }
    d3e_n_fill = wadd(d3e_n_fill, 1);
    // the forked reader's answers first (d3_fv_take: probes and inserts,
    // no device read here), then admission's batch or the miss path for
    // the keys still missing
    d3_fv_take();
    if d3pf_on != 0 && d3pf_on != 3 {
        let i0 = 0;
        while i0 < n fuel 18446744073709551615 {
            v3k_reset();
            let i = i0;
            let m = 0;
            while i < n && m < D3PF_FLUSH fuel D3PF_FLUSH {
                let kid = pf_r32(kids, kn, wmul(i, 4));
                if d3e_isacct(kid) == 1 {
                    v3k_add(1, xk_addr(kid), bufaddr(d3e_z));
                } else {
                    v3k_add(2, xk_addr(kid), xk_slot(kid));
                }
                i = i + 1;
                m = m + 1;
            }
            d3_prefetch();
            i0 = i;
        }
    }
    let o = v3t_own(D3Site.Fill);
    let k = 0;
    while k < n fuel 18446744073709551615 {
        d3e_fill1(o, pf_r32(kids, kn, wmul(k, 4)), mpt_sl(out, on, wmul(k, D3E_FE), D3E_FE));
        k = k + 1;
    }
    return 0;
}

// One key of d3_fill_ahead (budget: today's static bound, ratchets down): its entry resident and xe-owned, its committed
// value into q (D3E_FE bytes). The per-key cost of a fill once admission's
// batch made the keys resident (target ~400 est.: a probe 265, the mark, the
// copies).
@insns(1795)
@span(q, 128) fn d3e_fill1(o: V3Own, kid: u64, q: u64) -> u64 {
    let e = d3e_hold(o, kid);
    xs_cp32(q, bufaddr(d3e_z));
    xs_cp32(mpt_sl(q, 128, 32, 32), bufaddr(d3e_z));
    xs_cp32(mpt_sl(q, 128, 64, 32), bufaddr(d3e_z));
    xs_cp32(mpt_sl(q, 128, 96, 32), bufaddr(d3e_z));
    if d3e_isacct(kid) == 1 {
        let b = bufaddr(d3e_b);
        d3e_rt_aget(e, b);
        xs_cp32(q, b);
        xs_cp32(mpt_sl(q, 128, 32, 32), mpt_sl(b, 112, 32, 32));
        xs_cp32(mpt_sl(q, 128, 64, 32), mpt_sl(b, 112, 64, 32));
        pf_w64(q, 128, 96, v3t_r(b, 112, 96));
        pf_w64(q, 128, 104, v3t_r(b, 112, 104));
        v3t_w(q, 128, 112, v3t_asrne(e));
    } else {
        d3e_rt_sget(e, mpt_sl(q, 128, 0, 32));
    }
    d3e_n_filled = wadd(d3e_n_filled, 1);
    return 0;
}

// xe's cold-tier fill: key kid's committed value, a slot's word or account
// field k (ABAL, ANONCE as a word, ACH, ACC; all zero for an absent
// account, its code hash too), the entry resident and xe-owned.
// Budget: today's static bound, ratchets down; target ~450 (est.: the probe
// 265 of a resident key, the mark, one 32-byte copy).
@insns(1461)
@span(out32, 32) fn xc_fill(o: XsOwn, kid: u64, k: XsKind, out32: u64) -> u64 {
    d3e_owner_x(3);
    xs_cp32(out32, bufaddr(d3e_z));
    if (k == XsKind.Slot) != (d3e_isacct(kid) == 0) || k > XsKind.Acc {
        return IfRes.Invalid;
    }
    let e = d3e_hold(d3e_rt_own(D3Site.Fill), kid);
    d3e_n_filled = wadd(d3e_n_filled, 1);
    if k == XsKind.Slot {
        return d3e_rt_sget(e, out32);
    }
    let b = bufaddr(d3e_b);
    d3e_rt_aget(e, b);
    if v3t_r(b, 112, 0) == 0 {
        return IfRes.Ok;
    }
    if k == XsKind.ABal {
        xs_cp32(out32, mpt_sl(b, 112, 16, 32));
    } else if k == XsKind.ANonce {
        d3e_word(out32, v3t_r(b, 112, 8));
    } else if k == XsKind.ACh {
        xs_cp32(out32, mpt_sl(b, 112, 48, 32));
    } else {
        xs_cp32(out32, mpt_sl(b, 112, 80, 32));
    }
    return IfRes.Ok;
}

// Account key kid handed back with its final committed state (exists 0:
// absent): into the entry, the mark cleared. Its last write must be
// finalized (the watermark past it).
// Budget: today's static bound; target ~500 (est.: a probe and the hand-back).
@insns(982)
@span(bal, 32, ch, 32, cc, 32) fn d3_release_acct(kid: u64, exists: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    d3e_owner_x(4);
    if d3e_isacct(kid) != 1 {
        return d3e_bad(4);
    }
    let e = d3e_rt_afind(xk_addr(kid));
    if e == 0 || d3e_rt_rel_a(d3e_rt_own(D3Site.Rel), e, exists, nonce, bal, d3e_ch(ch), cc) != 0 {
        return d3e_bad(4);
    }
    d3e_n_rel = wadd(d3e_n_rel, 1);
    return 0;
}

// Slot key kid handed back with its final committed value.
// Budget: today's static bound; target ~400 (est.).
@insns(752)
@span(val, 32) fn d3_release(kid: u64, val: u64) -> u64 {
    d3e_owner_x(5);
    if d3e_isacct(kid) != 0 {
        return d3e_bad(5);
    }
    let e = d3e_rt_sfind(xk_addr(kid), xk_slot(kid));
    if e == 0 || d3e_rt_rel_s(d3e_rt_own(D3Site.Rel), e, val) != 0 {
        return d3e_bad(5);
    }
    d3e_n_rel = wadd(d3e_n_rel, 1);
    return 0;
}

// Key kid's committed value into out (D3E_FE bytes), never inserting. L: the
// entry's when resident and not xe-owned, else the store (a key xe holds:
// at the committed head, the stager drained first). A forked process
// holding a reader slot (d3_xe_reader): node/state_disk3_rd.tl's committed
// reads at its pinned epoch (an xe-owned entry is a miss there).
@span(out, on) fn d3_read(kid: u64, out: u64, on: u64) -> u64 {
    if on < D3E_FE {
        return d3e_bad(6);
    }
    d3e_n_read = wadd(d3e_n_read, 1);
    let q = mpt_sl(out, on, 0, D3E_FE);
    pf_zero(q, D3E_FE);
    let acct = d3e_isacct(kid);
    if v3t_isown() == 0 {
        if v3t_rdheld() == 0 {
            return d3_nord();
        }
        // the test builds' canary: a resident entry trusted (its answer + 1)
        let c3 = d3t_e_read(kid, q, acct);
        if c3 != 0 {
            return wsub(c3, 1);
        }
        if acct == 1 {
            return d3r_cacct(xk_addr(kid), mpt_sl(q, D3E_FE, 0, 128));
        }
        return d3r_cslot(xk_addr(kid), xk_slot(kid), mpt_sl(q, D3E_FE, 0, 32));
    }
    if acct == 1 {
        let e = v3t_afind(xk_addr(kid));
        if e != 0 && v3t_xo_a(e) == 0 {
            let b = bufaddr(d3e_b);
            v3t_aget(e, b);
            rlp_copy_from(q, D3E_FE, 0, b, 112, 0, 112);
            return v3t_w(q, D3E_FE, 112, v3t_asrne(e));
        }
        if e != 0 {
            d3x_sync();
        }
        let r = d3_v2rec();
        let f = d3_v2_account(xk_addr(kid), r);
        return d3r_arec(f, r, mpt_sl(q, D3E_FE, 0, 128));
    }
    let s = v3t_sfind(xk_addr(kid), xk_slot(kid));
    if s != 0 && v3t_xo_s(s) == 0 {
        return v3t_sget(s, mpt_sl(q, D3E_FE, 0, 32));
    }
    if s != 0 {
        d3x_sync();
    }
    return d3_v2_slot(xk_addr(kid), xk_slot(kid), mpt_sl(q, D3E_FE, 0, 32));
}

// L, before it forks a process that reads through d3_read: a v2 reader slot
// for it (0 when none is left).
fn d3_xe_reserve() -> u64 {
    d3e_owner(7);
    return v2e_reserve();
}

// In that forked process: it reads as a forked reader over the slot.
fn d3_xe_reader(slot: u64) -> u64 {
    if v3t_isown() == 1 || slot == 0 {
        return d3e_bad(7);
    }
    d3r_start(slot);
    v3t_rdhold_set();
    return 0;
}

// --- r3 (L) -------------------------------------------------------------------------------

// 1 when ring entries i .. i + 2 are one account's group (ABAL, ANONCE,
// ACH) inside [i, end).
fn d3e_group(i: u64, end: u64) -> u64 {
    if wadd(i, 3) > end {
        return 0;
    }
    let kid = xw_kid(i);
    if xw_kind(i) != XsKind.ABal || xw_kid(wadd(i, 1)) != kid || xw_kind(wadd(i, 1)) != XsKind.ANonce || xw_kid(wadd(i, 2)) != kid || xw_kind(wadd(i, 2)) != XsKind.ACh {
        return 0;
    }
    return 1;
}

// 1 when the group at i (inside [i, end)) is followed by its ACC.
fn d3e_gacc(i: u64, end: u64) -> u64 {
    if wadd(i, 3) < end && xw_kid(wadd(i, 3)) == xw_kid(i) && xw_kind(wadd(i, 3)) == XsKind.Acc {
        return 1;
    }
    return 0;
}

// Ring entry i's value (old 0) or old value (old 1).
@span(return, 32) fn d3e_vp(i: u64, old: u64) -> u64 {
    if old == 1 {
        return xw_oldp(i);
    }
    return xw_val(i);
}

// A destroy at ring index i noted for the commit of its block (d3e_wipes
// keeps only the notes past each commit's range; more notes than the list
// holds between two commits stop that commit, 77, rather than lose a wipe).
fn d3e_dl_note(i: u64) -> u64 {
    d3e_dl[d3e_dln % D3E_DL] = i;
    d3e_dln = wadd(d3e_dln, 1);
    return 0;
}

// The entry or account group at ring index i (inside [i, end)) streamed into
// r3 at its value (old 0) or old value (old 1), or at its value with its
// destroys not noted again (old 2: a restart's catch-up, d3e_xcatch): the
// entries it took.
// The per-entry cost of d3_r3_range, xc_block and xc_undo (each n times
// this, plus its own loop: unbounded until linear budgets; xc_undo's rebuilds
// of destroyed accounts read the store). Budget: today's static bound;
// target ~150 a slot entry (est.: two key-table loads and one r3 record).
@insns(2585)
fn d3e_r3_one(p: R3Prod, i: u64, end: u64, old: u64) -> u64 {
    let kid = xw_kid(i);
    let k = xw_kind(i);
    if k == XsKind.Slot {
        d3e_r3_slot(p, xk_hown(kid), xk_hslot(kid), d3e_vp(i, old));
        return 1;
    }
    if k == XsKind.Del {
        if old != 1 {
            d3e_r3_del(p, xk_hown(kid));
            if old == 0 {
                d3e_dl_note(i);
            }
        } else if d3e_rbn2 < 4096 {
            // undone: rebuilt once the range's old values are in
            d3e_rb[d3e_rbn2] = kid;
            d3e_rbn2 = d3e_rbn2 + 1;
        } else {
            // more destroys in one undone range than xc_undo rebuilds
            return d3e_bad(20);
        }
        return 1;
    }
    if d3e_group(i, end) == 0 {
        return d3e_bad(16);
    }
    let t = 3;
    // the commitment: the group's ACC, else zero (an account whose
    // commitment is nonzero always carries ACC)
    let c = bufaddr(d3e_c32);
    xs_cp32(c, bufaddr(d3e_z));
    if d3e_gacc(i, end) == 1 {
        xs_cp32(c, d3e_vp(wadd(i, 3), old));
        t = 4;
    }
    let ch = d3e_vp(wadd(i, 2), old);
    if v3t_zero(ch) == 1 {
        // absent (an undone creation, or a removal beside its DEL)
        d3e_r3_del(p, xk_hown(kid));
        if old == 0 {
            d3e_dl_note(i);
        }
        return t;
    }
    d3e_r3_acct(p, xk_hown(kid), d3e_nonce(d3e_vp(wadd(i, 1), old)), d3e_vp(i, old), ch, c);
    return t;
}

// L: ring entries [off, off + n) streamed into r3 at their values, as they
// become final (a slice, or L's own entries) while the block runs.
fn d3_r3_range(off: Off, n: Len) -> u64 {
    d3e_owner_x(18);
    if n > xs_wcap {
        return d3e_bad(18);
    }
    // a block's slices stream in order from its start, with no gap: the
    // first one marks where the block starts, each next one starts where
    // the last ended (xc_block checks the start)
    if d3e_r3part == 1 && off != d3e_r3hw {
        return d3e_bad(18);
    }
    if d3e_r3part == 0 {
        d3e_r3part = 1;
        d3e_r3lo = off;
        d3e_r3x = 1;
    }
    return d3e_r3_stream(off, n);
}

// Ring entries [off, off + n) into r3 at their values; the streamed mark
// moves to the range's end.
fn d3e_r3_stream(off: Off, n: Len) -> u64 {
    let p = r3_prod(D3E_P_RANGE);
    let end = wadd(off, n);
    let i = off;
    let g = 0;
    while i < end && g < D3E_WMAX fuel D3E_WMAX {
        i = wadd(i, d3e_r3_one(p, i, end, 0));
        g = g + 1;
    }
    d3e_n_r3 = wadd(d3e_n_r3, n);
    if end > d3e_r3hw {
        d3e_r3hw = end;
    }
    return 0;
}

// xe's cold tier: block range [off, off + n) handed over (a new block, or one
// re-applied after a fork switch): what d3_r3_range did not stream of it goes
// to r3. The block is registered by d3_block_ws once rooted, or L rejects
// it (its root, or a transaction, was wrong) and undoes it with xc_undo
// without registering it.
@refines(xsk_ref_do, xsk_abs) fn xc_block(o: XsOwn, off: Off, n: Len) -> u64 {
    d3e_owner_x(19);
    if n > xs_wcap {
        return d3e_bad(19);
    }
    // a new range until it is registered (d3_block_ws) or undone
    let x = D3E_NONE;
    if off < d3e_rmax {
        // a pending block's range re-applied (a fork switch, off the hot
        // path): r3 stands on that block after it
        x = d3e_of_range(off);
        if x < D3E_OV {
            d3e_r3pos = x;
        }
    }
    if x >= D3E_OV {
        d3e_r3x = 1;
    }
    // what d3_r3_range streamed of this block: a prefix from its start
    let from = off;
    if d3e_r3part == 1 {
        if d3e_r3lo != off || d3e_r3hw < off || d3e_r3hw > wadd(off, n) {
            return d3e_bad(19);
        }
        from = d3e_r3hw;
    }
    let rest = wsub(wadd(off, n), from);
    if rest > 0 {
        d3e_r3_stream(from, rest);
    }
    d3e_r3part = 0;
    d3e_r3hw = wadd(off, n);
    return IfRes.Ok;
}

// The ring index of account kid's group in [off, end), or D3E_NONE.
fn d3e_gfind(kid: u64, off: Off, end: Off) -> u64 {
    let i = off;
    let g = 0;
    while i < end && g < D3E_WMAX fuel D3E_WMAX {
        if xw_kid(i) == kid && xw_kind(i) == XsKind.ABal {
            return i;
        }
        i = wadd(i, 1);
        g = g + 1;
    }
    return D3E_NONE;
}

// The pending block whose range starts at off, or D3E_NONE.
fn d3e_of_range(off: Off) -> u64 {
    let x = 0;
    while x < D3E_OV fuel D3E_OV {
        if d3e_st[x] == 1 && d3e_off[x] == off {
            return x;
        }
        x = x + 1;
    }
    return D3E_NONE;
}

// xe's cold tier: a fork switch undoes range [off, off + n) (a pending
// block's; the blocks above it undone first), or L undoes a block it closed,
// rooted and rejected without registering it (on the block r3 stood on
// before it): its old values into r3, last entry first (an account group
// whole), then every account it destroyed rebuilt at its parent from the
// group's old fields (its storage from the store and the path). A range whose DEL has no group of its account (xe
// emits one beside every DEL, ACH zero when it stays absent) is refused with
// nothing streamed: the fields before it are not in the write set.
@refines(xsk_ref_do, xsk_abs) fn xc_undo(o: XsOwn, off: Off, n: Len) -> u64 {
    d3e_owner_x(20);
    if n > xs_wcap {
        return d3e_bad(20);
    }
    let end = wadd(off, n);
    let k = 0;
    while k < n fuel D3E_WMAX {
        let i = wadd(off, k);
        if xw_kind(i) == XsKind.Del && d3e_gfind(xw_kid(i), off, end) == D3E_NONE {
            return IfRes.Invalid;
        }
        k = k + 1;
    }
    d3e_n_undo = wadd(d3e_n_undo, 1);
    let p = r3_prod(D3E_P_RANGE);
    d3e_rbn2 = 0;
    // a pending block's range, or one never registered (a block L closed,
    // rooted and rejected)
    let x = d3e_of_range(off);
    let j = n;
    j = d3t_e_undo(j, x);
    let g = 0;
    while j > 0 && g < D3E_WMAX fuel D3E_WMAX {
        let i = j - 1;
        // a group's last entry (ACH, or its ACC): the group from its ABAL
        let at = wadd(off, i);
        let kind = xw_kind(at);
        if kind == XsKind.Acc && i >= 3 && d3e_group(wadd(off, i - 3), end) == 1 && xw_kid(wadd(off, i - 3)) == xw_kid(at) {
            i = i - 3;
        } else if kind == XsKind.ACh && i >= 2 {
            i = i - 2;
        }
        d3e_r3_one(p, wadd(off, i), end, 1);
        j = i;
        g = g + 1;
    }
    // its parent: where the rebuilt accounts stand, and r3 after this
    let tip = d3e_tipof(x);
    if tip == D3E_NONE {
        return d3e_bad(20);
    }
    d3e_r3pos = tip;
    if x >= D3E_OV {
        d3e_r3x = 0;
    }
    let r = 0;
    while r < d3e_rbn2 && r < 4096 fuel 4096 {
        let kid = d3e_rb[r];
        let gi = d3e_gfind(kid, off, end);
        if gi != D3E_NONE {
            let c = bufaddr(d3e_c32);
            xs_cp32(c, bufaddr(d3e_z));
            if d3e_gacc(gi, end) == 1 {
                xs_cp32(c, xw_oldp(wadd(gi, 3)));
            }
            let ex = 1;
            if v3t_zero(xw_oldp(wadd(gi, 2))) == 1 {
                ex = 0;
            }
            d3e_rebuild(kid, ex, d3e_nonce(xw_oldp(wadd(gi, 1))), xw_oldp(gi), xw_oldp(wadd(gi, 2)), c, tip);
        }
        r = r + 1;
    }
    // nothing of any block is streamed in part now: a block re-applied next
    // (xc_block) streams whole, even one that ends where this range began
    // (canary 2: the mark left at the range's start, so a sibling ending
    // there is re-applied with nothing streamed)
    d3e_r3hw = 0;
    d3e_r3part = 0;
    // the test builds' canary: the range's start left as a part mark
    d3t_e_mark(off);
    return IfRes.Ok;
}

// The parent of range x (a pending block's, or D3E_NONE: a range never
// registered, whose parent is where r3 stood before it): a pending block,
// D3E_NONE - 1 the committed head, or D3E_NONE unknown.
fn d3e_tipof(x: u64) -> u64 {
    if x >= D3E_OV {
        return d3e_r3pos;
    }
    if d3e_par[x] < D3E_OV {
        return d3e_par[x];
    }
    return D3E_NONE - 1;
}

// L, on a fork switch that undid a destroy of account kid outside xc_undo:
// r3's account rebuilt at tip32 (a pending block, or the committed head)
// with its fields there (exists 0: absent): gone, made again, then its
// storage: the store's slots unless the path destroys it, and every slot of
// it the path wrote after its last destroy, oldest first.
@span(bal, 32, ch, 32, cc, 32, tip32, 32) fn d3_r3_rebuild(kid: u64, exists: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64, tip32: u64) -> u64 {
    d3e_owner(21);
    return d3e_rebuild(kid, exists, nonce, bal, ch, cc, d3e_find(tip32));
}

// d3_r3_rebuild at t: a pending block, or D3E_NONE - 1 the committed head.
@span(bal, 32, ch, 32, cc, 32) fn d3e_rebuild(kid: u64, exists: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64, t: u64) -> u64 {
    if d3e_isacct(kid) != 1 {
        return d3e_bad(21);
    }
    if t == D3E_NONE {
        return d3e_bad(21);
    }
    d3e_n_rebuild = wadd(d3e_n_rebuild, 1);
    let p = r3_prod(D3E_P_RANGE);
    let hk = xk_hown(kid);
    r3_delacct(p, hk);
    if exists == 0 {
        return 0;
    }
    r3_acct(p, hk, nonce, bal, d3e_ch(ch), cc);
    // the path, newest first
    let np = 0;
    let c = t;
    while c < D3E_OV && np < D3E_OV fuel D3E_OV {
        d3e_pp[np] = c;
        np = np + 1;
        c = d3e_par[c];
    }
    // its last destroy on the path (block index from the oldest, + 1; entry)
    let lb = 0;
    let le = 0;
    let j = np;
    while j > 0 fuel D3E_OV {
        j = j - 1;
        let x = d3e_pp[j];
        let cnt = d3e_n[x];
        if cnt > D3E_WMAX {
            return d3e_bad(21);
        }
        let k = 0;
        while k < cnt fuel D3E_WMAX {
            let i = wadd(d3e_off[x], k);
            if xw_kid(i) == kid && (xw_kind(i) == XsKind.Del || (xw_kind(i) == XsKind.ACh && v3t_zero(xw_val(i)) == 1)) {
                lb = wsub(np, j);
                le = i;
            }
            k = k + 1;
        }
    }
    if lb == 0 {
        // the stager's store at the committed head (node/state_disk3_stx.tl)
        d3x_sync();
        v2_slots_iter(xk_addr(kid));
        let kb = bufaddr(d3e_k);
        let v = bufaddr(d3e_v);
        let hs = bufaddr(d3e_hs);
        let it = 0;
        while it < 4294967296 && v2_next(kb, v) == 1 fuel 4294967296 {
            v2_next_hs(hs);
            r3_slot(p, hk, hs, v);
            it = it + 1;
        }
    }
    j = np;
    while j > 0 fuel D3E_OV {
        j = j - 1;
        let x = d3e_pp[j];
        let cnt = d3e_n[x];
        if wsub(np, j) >= lb && cnt <= D3E_WMAX {
            let k = 0;
            while k < cnt fuel D3E_WMAX {
                let i = wadd(d3e_off[x], k);
                if xw_kind(i) == XsKind.Slot && (lb == 0 || wsub(np, j) > lb || i > le) {
                    let sk = xw_kid(i);
                    if v3t_eq32(xk_hown(sk), 32, 0, hk, 32, 0) == 1 {
                        r3_slot(p, hk, xk_hslot(sk), xw_val(i));
                    }
                }
                k = k + 1;
            }
        }
    }
    return 0;
}

// L: the entries streamed so far end block num in r3: r3's close.
fn d3_xe_close(num: BlockNum) -> R3Close {
    d3e_owner(22);
    let bn = d3s_bn;
    r3_close(r3_prod(D3sProd.Close), bn);
    d3s_bn = wadd(bn, 1);
    d3e_lnum = num;
    d3e_lbn = bn;
    d3e_lok = 1;
    return bn;
}

@span(return, n) fn d3e_xat(pos: u64, n: u64) -> u64 {
    if d3e_xa == 0 {
        exit(D3E_E);
    }
    let p = pos % D3E_XA;
    if n > D3E_XA - p {
        exit(D3E_E);
    }
    return mpt_sl(d3e_xa, D3E_XA, p, n);
}

fn d3e_xalloc(n: u64) -> u64 {
    if n > D3E_XA {
        exit(D3E_E);
    }
    let p = d3e_xh % D3E_XA;
    if n > D3E_XA - p {
        d3e_xh = wadd(d3e_xh, D3E_XA - p);
    }
    let at = d3e_xh;
    d3e_xh = wadd(d3e_xh, n);
    return at;
}

// L: close bn's root into out32 (waiting while r3's workers root it), its
// storage roots and bucket records kept for the block's commit (r3 keeps
// them only until block bn + 2 closes).
@span(out32, 32) fn d3_xe_root(bn: R3Close, out32: u64) -> u64 {
    d3e_owner(23);
    let e = r3_root(bn, out32);
    if e != 0 {
        return d3s_fail(e);
    }
    let r = bn % D3E_RR;
    d3e_rbn[r] = wadd(bn, 1);
    v3t_cp32(mpt_sl(bufaddr(d3e_rroot), 32768, r * 32, 32), 32, 0, out32, 32, 0);
    let srn = d3s_give(bn);
    d3e_rbo[r] = 0;
    d3e_rbk[r] = 0;
    if srn > 75497472 {
        d3e_rso[r] = 0;
        d3e_rsn[r] = D3E_NONE;
        return 0;
    }
    let so = d3e_xalloc(srn);
    if srn > 0 {
        rlp_copy_from(d3e_xat(so, srn), srn, 0, bufaddr(d3s_srs), 75497472, 0, srn);
    }
    d3e_rso[r] = so;
    d3e_rsn[r] = srn;
    let nb = r3_bk_n(bn);
    if nb != R3_SR_NONE && nb <= V2F_PCAP && d3x_norec == 0 {
        let bytes = wmul(nb, D3S_BKE);
        if bytes < D3E_XA / 4 {
            let bo = d3e_xalloc(bytes);
            let k = 0;
            while k < nb && k < V2F_PCAP fuel V2F_PCAP {
                r3_bk_get(bn, k, d3e_xat(wadd(bo, wmul(k, D3S_BKE)), D3S_BKE));
                k = k + 1;
            }
            d3e_rbo[r] = bo;
            d3e_rbk[r] = bytes;
        }
    }
    return 0;
}

// --- pending blocks (L) --------------------------------------------------------------------

// The pending block of digest d32: D3E_NONE - 1 the committed head's,
// D3E_NONE none (node/state_disk3_dix.tl's index: O(1)).
@span(d32, 32) fn d3e_find(d32: u64) -> u64 {
    if d3e_ishead(d32) == 1 {
        return D3E_NONE - 1;
    }
    let x = d3d_find(d32);
    if x >= D3E_OV {
        return D3E_NONE;
    }
    return x;
}

// 1 when d32 is the committed head's digest.
@span(d32, 32) fn d3e_ishead(d32: u64) -> u64 {
    let h = bufaddr(d3e_head);
    if (load64(h) ^ load64(d32)) | (load64(h + 8) ^ load64(d32 + 8)) | (load64(h + 16) ^ load64(d32 + 16)) | (load64(h + 24) ^ load64(d32 + 24)) == 0 {
        return 1;
    }
    return 0;
}

// Pending slot x freed: out of the digest index, onto the free stack.
fn d3e_free(x: u64) -> u64 {
    if x >= D3E_OV || d3e_st[x] != 1 {
        return 0;
    }
    if d3d_del(x) != 0 || d3e_fsn >= D3E_OV {
        return d3e_bad(15);
    }
    d3e_st[x] = 0;
    d3e_par[x] = D3E_NONE;
    if d3e_r3pos == x {
        d3e_r3pos = D3E_NONE;
    }
    d3e_fs[d3e_fsn] = x;
    d3e_fsn = wadd(d3e_fsn, 1);
    return 0;
}

// The committed head's digest and number (L, once the store is open).
@span(d32, 32) fn d3_xe_head(d32: u64, num: u64) -> u64 {
    d3e_owner(8);
    v3t_cp32(bufaddr(d3e_head), 32, 0, d32, 32, 0);
    d3e_hnum = num;
    d3e_r3pos = D3E_NONE - 1;
    return 0;
}

// Block d32 on parent32 (a pending block or the committed head), its range
// [off, off + n) of xe's ring, rooted by the last d3_xe_close (its number
// and close): bookkeeping only, no probe and no copy.
// Budget: today's static bound (the parent's lookup in the digest index,
// a free slot popped and one put, which refuses a digest already pending;
// it ratchets down).
@insns(725)
@refines(xsk_ref_do, xsk_abs) @span(d32, 32, parent32, 32) fn d3_block_ws(d32: u64, parent32: u64, off: Off, n: Len) -> u64 {
    d3e_owner_x(9);
    if n > xs_wcap || d3e_lok != 1 || d3e_ishead(d32) == 1 {
        return d3e_bad(9);
    }
    let p = d3e_find(parent32);
    if p == D3E_NONE {
        return d3e_bad(9);
    }
    if p == D3E_NONE - 1 {
        p = D3E_NONE;
    }
    let bn = d3e_lbn;
    if d3e_rbn[bn % D3E_RR] != wadd(bn, 1) {
        return d3e_bad(10);
    }
    if d3e_fsn == 0 || d3e_fsn > D3E_OV {
        return d3e_bad(11);
    }
    let x = d3e_fs[d3e_fsn - 1];
    if x >= D3E_OV || d3e_st[x] != 0 {
        return d3e_bad(11);
    }
    let pr = d3d_put(x, d32);
    if pr == 2 {
        // a block of that digest is pending
        return d3e_bad(9);
    }
    if pr != 0 {
        return d3e_bad(11);
    }
    d3e_fsn = wsub(d3e_fsn, 1);
    d3e_st[x] = 1;
    d3e_par[x] = p;
    d3e_off[x] = off;
    d3e_n[x] = n;
    d3e_num[x] = d3e_lnum;
    d3e_bn[x] = bn;
    d3e_lok = 0;
    d3e_r3pos = x;
    d3e_r3x = 0;
    if wadd(off, n) > d3e_rmax {
        d3e_rmax = wadd(off, n);
    }
    d3e_n_ws = wadd(d3e_n_ws, 1);
    return 0;
}

// Block d32's range into out (first entry @0, count @8): 0, or 1 when no
// pending block has that digest (xe's fork switch re-applies these).
@span(d32, 32, out, 16) fn d3_ws_of(d32: u64, out: u64) -> u64 {
    let x = d3e_find(d32);
    if x >= D3E_OV {
        return 1;
    }
    pf_w64(out, 16, 0, d3e_off[x]);
    pf_w64(out, 16, 8, d3e_n[x]);
    return 0;
}

fn d3e_under(i: u64, x: u64) -> u64 {
    let c = i;
    let n = 0;
    while c < D3E_OV && n < D3E_OV fuel D3E_OV {
        if c == x {
            return 1;
        }
        c = d3e_par[c];
        n = n + 1;
    }
    return 0;
}

fn d3e_free_marked() -> u64 {
    let i = 0;
    while i < D3E_OV fuel D3E_OV {
        if d3e_mk[i] == 1 {
            d3e_free(i);
            d3e_mk[i] = 0;
        }
        i = i + 1;
    }
    return 0;
}

// ovl_drop in xe mode: pending block d32 and its descendants forgotten (xe
// undoes them in r3 first when r3 stands on them).
@span(d32, 32) fn d3_xe_drop(d32: u64) -> u64 {
    d3e_owner(12);
    let x = d3e_find(d32);
    if x >= D3E_OV {
        return d3e_bad(12);
    }
    let i = 0;
    while i < D3E_OV fuel D3E_OV {
        d3e_mk[i] = 0;
        if d3e_st[i] == 1 && d3e_under(i, x) == 1 {
            d3e_mk[i] = 1;
        }
        i = i + 1;
    }
    d3e_free_marked();
    d3e_n_drop = wadd(d3e_n_drop, 1);
    return 0;
}

// The destroys the r3 stream noted inside ring range [off, off + n) (the
// committed block's): each account's resident slot entries zeroed with the
// commit that follows (store/v3_rt.tl v3t_xe_wipe). How many. Ring entries
// are read only inside that range (xe keeps it until the watermark passes
// the block). Notes at or below the range's end are dropped: every block
// still pending is under the committed one, so its range starts past it;
// the notes past it (pending blocks, or dropped siblings) stay.
fn d3e_wipes(o: V3Own, off: Off, n: Len) -> u64 {
    if d3e_dln > D3E_DL {
        // the list wrapped: a note was overwritten
        return d3e_bad(26);
    }
    let w = 0;
    let end = wadd(off, n);
    let k = 0;
    let j = 0;
    while j < d3e_dln && j < D3E_DL fuel D3E_DL {
        let i = d3e_dl[j];
        if i >= off && i < end {
            let kd = xw_kind(i);
            if kd == XsKind.Del || kd == XsKind.ABal {
                let a = v3t_afind(xk_addr(xw_kid(i)));
                if a != 0 {
                    v3t_xe_wipe(o, a);
                }
                w = wadd(w, 1);
            }
        } else if i >= end && k < D3E_DL {
            d3e_dl[k] = i;
            k = k + 1;
        }
        j = j + 1;
    }
    d3e_dln = k;
    d3e_n_wipe = wadd(d3e_n_wipe, w);
    return w;
}

// ovl_commit in xe mode: pending block d32, a child of the committed head,
// committed: its destroys zero their accounts' resident slot entries, its
// entry (the ring range, r3's root, storage roots and bucket records) goes
// to the stager, the table's epoch moves, every pending block not under it
// is dropped and its children become the head's.
@span(d32, 32) fn d3_commit(d32: u64) -> u64 {
    d3e_owner(13);
    let x = d3e_find(d32);
    if x >= D3E_OV || d3e_par[x] != D3E_NONE || d3x_on != 1 {
        return d3e_bad(13);
    }
    let o = v3t_own(D3Site.XeCommit);
    let wipes = d3e_wipes(o, d3e_off[x], d3e_n[x]);
    let bn = d3e_bn[x];
    let r = bn % D3E_RR;
    if d3e_rbn[r] != wadd(bn, 1) || d3e_rsn[r] == D3E_NONE || wadd(d3e_rso[r], D3E_XA) < d3e_xh {
        return d3e_bad(14);
    }
    let root = mpt_sl(bufaddr(d3e_rroot), 32768, r * 32, 32);
    let srn = d3e_rsn[r];
    let bkn = d3e_rbk[r];
    let srs = d3e_xat(d3e_rso[r], srn);
    let bk = d3e_xat(d3e_rbo[r], bkn);
    v3t_store_ahead(v3t_own(D3Site.Store));
    let q = d3x_build_xe(d3e_num[x], d3e_off[x], d3e_n[x], srs, srn, bk, bkn, root);
    d3x_publish(q, wadd(v3t_epoch, 1), root);
    v3t_xe_commit(o);
    let i = 0;
    while i < D3E_OV fuel D3E_OV {
        d3e_mk[i] = 0;
        if d3e_st[i] == 1 && d3e_under(i, x) == 0 {
            d3e_mk[i] = 1;
        }
        i = i + 1;
    }
    d3e_free_marked();
    i = 0;
    while i < D3E_OV fuel D3E_OV {
        if d3e_st[i] == 1 && d3e_par[i] == x {
            d3e_par[i] = D3E_NONE;
        }
        i = i + 1;
    }
    d3e_hnum = d3e_num[x];
    if d3e_r3pos == x {
        d3e_r3pos = D3E_NONE - 1;
    }
    d3e_free(x);
    v3t_cp32(bufaddr(d3e_head), 32, 0, d32, 32, 0);
    d3e_n_commit = wadd(d3e_n_commit, 1);
    if wipes != 0 {
        // a destroy changes slots the table never read: the view at the
        // committed head before any read after it
        d3x_sync();
    }
    return 0;
}

// The watermark xe publishes (xs_set_committed): the newest block the
// stager finalized; r3 closed each block before its commit.
fn d3_xe_committed() -> BlockNum {
    if d3x_on != 1 {
        return d3e_hnum;
    }
    return d3x_cr(D3X_DBLK);
}

// L, between blocks: the stager's view, the table's pages ahead, eviction
// (node/state_disk3.tl d3_idle; with TL_D3E_EVALL=1, tests, every entry
// eviction may drop).
fn d3_xe_idle() -> u64 {
    d3e_owner(24);
    d3e_xrs();
    d3_idle();
    if d3e_evall == 1 {
        d3_xe_evict_all();
    }
    return 0;
}

// L, between blocks: r3 restarted under the stager once a worker's resident
// tries pass the budget (node/state_disk3_r3.tl d3s_over, d3s_xrestart),
// when r3 stands on the committed head or a pending block (d3e_r3pos) with
// nothing else streamed, and every close rooted (a restart forgets r3's
// roots); else the restart waits for the next idle (counted). The workers'
// sizes are as of their last close, so none since the last restart: none.
fn d3e_xrs() -> u64 {
    if d3x_on != 1 || d3s_up != 1 || d3s_bn == d3e_xrbn || d3s_over() == 0 {
        return 0;
    }
    let ok = 1;
    if d3e_r3part != 0 || d3e_r3x != 0 || d3e_r3pos == D3E_NONE {
        ok = 0;
    }
    if d3s_bn > 0 && d3e_rbn[wsub(d3s_bn, 1) % D3E_RR] != d3s_bn {
        ok = 0;
    }
    if ok == 0 {
        d3s_n_xdefer = wadd(d3s_n_xdefer, 1);
        return 0;
    }
    d3s_xrestart();
    d3e_xrbn = d3s_bn;
    return 1;
}

// A restart's catch-up (d3s_xcatch): xe block entry [off, off + n) of the
// ring, which the new workers' pages lack, streamed in at its values (its
// destroys were noted when it ran): the entries, or D3E_NONE (nothing
// streamed) for a range wider than the ring, which the caller fails on.
fn d3e_xcatch(p: R3Prod, off: Off, n: Len) -> u64 {
    if n > xs_wcap {
        return D3E_NONE;
    }
    let end = wadd(off, n);
    let i = off;
    let g = 0;
    while i < end && g < D3E_WMAX fuel D3E_WMAX {
        i = wadd(i, d3e_r3_one(p, i, end, 2));
        g = g + 1;
    }
    return n;
}

// After a restart's catch-up (r3 at the committed head): the pending blocks
// from the head up to where r3 stood (d3e_r3pos) streamed in, oldest first:
// the entries, or D3E_NONE when their parents do not lead to the head or a
// range is wider than the ring (the caller fails on it).
fn d3e_xpath(p: R3Prod) -> u64 {
    if d3e_on != 1 || d3e_r3pos >= D3E_OV || d3t_e_xpath() == 1 {
        return 0;
    }
    let k = 0;
    let x = d3e_r3pos;
    while x < D3E_OV && k < D3E_OV fuel D3E_OV {
        d3e_xp[k] = x;
        k = k + 1;
        x = d3e_par[x];
    }
    if x != D3E_NONE {
        return D3E_NONE;
    }
    let m = 0;
    while k > 0 fuel D3E_OV {
        k = k - 1;
        let y = d3e_xp[k];
        if y < D3E_OV {
            let c = d3e_xcatch(p, d3e_off[y], d3e_n[y]);
            if c == D3E_NONE {
                return D3E_NONE;
            }
            m = wadd(m, c);
        }
    }
    return m;
}

// L (tests and the fill bench): every entry eviction may drop evicted now
// (not xe-owned, clean, stamped below eviction's limit): the entries
// evicted.
fn d3_xe_evict_all() -> u64 {
    d3e_owner(24);
    return v3t_evict(v3t_own(D3Site.Evall), 0, 0);
}

// --- fills fed by a forked reader (fv) ----------------------------------------------------
// L posts the kids it will fill (d3_fv_post: a request ring, L the one
// writer of it and of its head); a forked process holding a reader slot
// (d3_fv_reader: one L reserved before forking it, as d3_xe_reserve's)
// reads each key's committed value through node/state_disk3_rd.tl's reader
// protocol (d3r_cacct / d3r_cslot: the table under its seqlock rule, xe-owned
// entries and misses from the store at the pinned epoch exactly) and writes
// an answer (the kid, the key as it read it from xe's key table, the value,
// the epoch it holds at; a slot's owner account too) into the answer ring,
// the reader the one writer of it and of its head. L takes the answers
// (d3_fv_take, which d3_fill_ahead calls first): a kid whose key changed
// since, or a key resident now, is skipped; else the answer is inserted as
// the key's committed entry when the epoch rule holds, which is
// store/v3_rt.tl's lag rule (v3t_rd_lag_need) at L: every key a commit
// changes is resident while it changes (xe holds what it writes, and an
// xe-owned entry is never evicted), so a key not resident now last changed
// below eviction's limit, and the answer at ev still holds when ev is at
// least that limit - 1 (the table's epoch with no limit) and, for a slot, no
// wipe committed after ev (a destroy changes slots that were never
// resident). The fill then probes, finds the entry and marks it xe-owned
// as before; keys without a usable answer take the old paths.
const D3E_FVN = 16384;             // requests (and answers) in flight
const D3E_FVQB = 131072;           // the request ring: a kid a word
const D3E_FVE = 384;               // an answer: 0 kid | 8 ev | 16 the owner's ev | 24 flags (1 answered, 2 owner, 4 a slot) | 32 addr 20 | 56 slot 32 | 96 value (D3E_FE: an account in v3t_rd_a's layout, a slot's word) | 224 the owner account (128)
const D3E_FVB = 6291456;           // D3E_FVN * D3E_FVE
const D3E_FVC = 4096;              // control: 0 requests posted (L) | 64 answered (the reader) | 128 stop (L) | 192 posts and stops (L; the reader's futex word: every post and the stop change it)
var d3e_fvq: u64;                  // D3E_FVQB (shared)
var d3e_fva: u64;                  // D3E_FVB (shared)
var d3e_fvc: u64;                  // D3E_FVC (shared)
var d3e_fvp: u64;                  // L: requests posted
var d3e_fvt: u64;                  // L: answers taken
var d3e_fvr: u64;                  // 1: this process is the forked reader
var d3e_n_fvpost: u64;             // L: kids posted
var d3e_n_fvfull: u64;             //    not posted (the ring full of answers not taken)
var d3e_n_fvtake: u64;             //    answers inserted
var d3e_n_fvres: u64;              //    skipped: resident already
var d3e_n_fvstale: u64;            //    refused by the epoch rule
var d3e_n_fvkey: u64;              //    skipped: the kid's key changed since
var d3e_n_fvown: u64;              //    a slot skipped: its owner not resident and its answer refused
var d3e_n_fvserve: u64;            // the reader: answers written
var d3e_fvchk: u64;                // TL_D3E_FVCHK=1 (tests, L): every answer inserted is compared with the store at the committed head; a difference halts (75)
var d3e_k_fvchk: [u8; 16] = "TL_D3E_FVCHK=";
var d3e_fvo: [u8; 128];
var d3e_fvs: [u8; 32];
var d3e_m_fvchk: [u8; 48] = "\nstate_disk3: xe fv answer differs, kind ";

@span(return, D3E_FVC) fn d3e_fvcp() -> u64 {
    if d3e_fvc == 0 {
        exit(D3E_E);
    }
    return mpt_sl(d3e_fvc, D3E_FVC, 0, D3E_FVC);
}

@span(return, D3E_FVE) fn d3e_fvap(i: u64) -> u64 {
    if d3e_fva == 0 {
        exit(D3E_E);
    }
    return mpt_sl(d3e_fva, D3E_FVB, (i % D3E_FVN) * D3E_FVE, D3E_FVE);
}

fn d3e_fvq_at(i: u64) -> u64 {
    if d3e_fvq == 0 {
        exit(D3E_E);
    }
    return pf_r64(d3e_fvq, D3E_FVQB, (i % D3E_FVN) * 8);
}

// L, before it forks the reader: the rings and the control page, shared.
fn d3_fv_open() -> u64 {
    d3e_owner(26);
    if d3e_fvc != 0 {
        return 0;
    }
    d3e_fvq = v3t_shm(D3E_FVQB);
    d3e_fva = v3t_shm(D3E_FVB);
    d3e_fvc = v3t_shm(D3E_FVC);
    return 0;
}

// L: the n u32 kids at kids (kn bytes) asked of the reader: how many were
// posted (the rest would overwrite answers not taken yet: counted, and
// their fills take the old paths). Wakes the reader.
@span(kids, kn) fn d3_fv_post(kids: u64, kn: u64) -> u64 {
    d3e_owner(27);
    if d3e_fvc == 0 {
        return 0;
    }
    let n = kn / 4;
    let m = 0;
    let i = 0;
    while i < n fuel 18446744073709551615 {
        if wsub(d3e_fvp, d3e_fvt) >= D3E_FVN {
            d3e_n_fvfull = wadd(d3e_n_fvfull, wsub(n, i));
            break;
        }
        if d3e_fvq == 0 {
            exit(D3E_E);
        }
        pf_w64(d3e_fvq, D3E_FVQB, (d3e_fvp % D3E_FVN) * 8, pf_r32(kids, kn, wmul(i, 4)));
        d3e_fvp = wadd(d3e_fvp, 1);
        m = wadd(m, 1);
        i = i + 1;
    }
    if m > 0 {
        // the requests before the head (one writer, stores in order)
        let c = d3e_fvcp();
        pf_w64(c, D3E_FVC, 0, d3e_fvp);
        // then the reader's futex word, which the head's store precedes
        pf_w64(c, D3E_FVC, 192, wadd(pf_r64(c, D3E_FVC, 192), 1));
        xo_wake(mpt_sl(c, D3E_FVC, 192, 8), 1);
    }
    d3e_n_fvpost = wadd(d3e_n_fvpost, m);
    return m;
}

// The epoch rule: 1 when a committed value read at table epoch ev (a key's
// answer, slot 1 a slot's) is the key's committed value now, the key not
// being resident (see above).
fn d3e_fv_ok(ev: u64, slot: u64) -> u64 {
    if d3t_e_fv() == 1 {
        return 1;
    }
    let need = v3t_epoch;
    if ev > need {
        return 0;
    }
    if v3t_evlim != 0 && wsub(v3t_evlim, 1) < need {
        need = wsub(v3t_evlim, 1);
    }
    if slot == 1 && v3t_wep > need {
        need = v3t_wep;
    }
    if ev < need {
        return 0;
    }
    return 1;
}

// Account addr20's entry from an answer r (v3t_rd_a's layout), as the miss
// path fills one (node/state_disk3.tl d3_afill_rec: an unknown stored
// storage, the store's zero root, taken as not empty).
@span(a20, 20, r, 128) fn d3e_fv_afill(o: V3Own, a20: u64, r: u64) -> u64 {
    if pf_r64(r, 128, 0) == 1 {
        let m = pf_r64(r, 128, 112);
        if m > 2 {
            m = 2;
        }
        return v3t_afill(o, a20, 1, pf_r64(r, 128, 8), mpt_sl(r, 128, 16, 32), mpt_sl(r, 128, 48, 32), mpt_sl(r, 128, 80, 32), m);
    }
    let z = bufaddr(d3e_z);
    return v3t_afill(o, a20, 0, 0, z, bufaddr(d3e_kempty), z, 1);
}

// L: every answer the reader wrote since the last take, inserted when it
// holds (see above): the entries inserted.
fn d3_fv_take() -> u64 {
    d3e_owner(29);
    if d3e_fvc == 0 {
        return 0;
    }
    let ah = pf_r64(d3e_fvcp(), D3E_FVC, 64);
    if ah > d3e_fvp {
        return d3e_bad(29);
    }
    let o = v3t_own(D3Site.Fv);
    let m = 0;
    let g = 0;
    while d3e_fvt < ah && g < D3E_FVN fuel D3E_FVN {
        m = wadd(m, d3e_fv_take1(o, d3e_fvap(d3e_fvt)));
        d3e_fvt = wadd(d3e_fvt, 1);
        g = g + 1;
    }
    return m;
}

@span(e, D3E_FVE) fn d3e_fv_take1(o: V3Own, e: u64) -> u64 {
    let kid = pf_r64(e, D3E_FVE, 0);
    let fl = pf_r64(e, D3E_FVE, 24);
    if (fl & 1) == 0 || kid == 0 || kid >= xs_kcap {
        return 0;
    }
    let slot = (fl >> 2) & 1;
    let a20 = mpt_sl(e, D3E_FVE, 32, 20);
    let s32 = mpt_sl(e, D3E_FVE, 56, 32);
    if slot + d3e_isacct(kid) != 1 || v3t_aeq(e, D3E_FVE, 32, xk_addr(kid)) == 0 || (slot == 1 && v3t_eq32(s32, 32, 0, xk_slot(kid), 32, 0) == 0) {
        d3e_n_fvkey = wadd(d3e_n_fvkey, 1);
        return 0;
    }
    if slot == 0 {
        if v3t_afind(a20) != 0 {
            d3e_n_fvres = wadd(d3e_n_fvres, 1);
            return 0;
        }
        if d3e_fv_ok(pf_r64(e, D3E_FVE, 8), 0) == 0 {
            d3e_n_fvstale = wadd(d3e_n_fvstale, 1);
            return 0;
        }
        d3e_fv_afill(o, a20, mpt_sl(e, D3E_FVE, 96, 128));
        d3e_n_fvtake = wadd(d3e_n_fvtake, 1);
        if d3e_fvchk == 1 {
            d3e_fv_chka(a20, mpt_sl(e, D3E_FVE, 96, 128));
        }
        return 1;
    }
    if v3t_sfind(a20, s32) != 0 {
        d3e_n_fvres = wadd(d3e_n_fvres, 1);
        return 0;
    }
    if d3e_fv_ok(pf_r64(e, D3E_FVE, 8), 1) == 0 {
        d3e_n_fvstale = wadd(d3e_n_fvstale, 1);
        return 0;
    }
    let a = v3t_afind(a20);
    if a == 0 {
        if (fl & 2) == 0 || d3e_fv_ok(pf_r64(e, D3E_FVE, 16), 0) == 0 {
            d3e_n_fvown = wadd(d3e_n_fvown, 1);
            return 0;
        }
        a = d3e_fv_afill(o, a20, mpt_sl(e, D3E_FVE, 224, 128));
        if d3e_fvchk == 1 {
            d3e_fv_chka(a20, mpt_sl(e, D3E_FVE, 224, 128));
        }
    }
    v3t_sfill(o, a, a20, s32, mpt_sl(e, D3E_FVE, 96, 32));
    d3e_n_fvtake = wadd(d3e_n_fvtake, 1);
    if d3e_fvchk == 1 {
        d3x_sync();
        let v = bufaddr(d3e_fvs);
        pf_zero(v, 32);
        d3_v2_slot(a20, s32, v);
        if v3t_eq32(v, 32, 0, e, D3E_FVE, 96) == 0 {
            d3e_fv_chkbad(2);
        }
    }
    return 1;
}

// TL_D3E_FVCHK: account a20's inserted answer r against the store at the
// committed head (exists, nonce, balance, code hash and commitment).
@span(a20, 20, r, 128) fn d3e_fv_chka(a20: u64, r: u64) -> u64 {
    d3x_sync();
    let b = d3_v2rec();
    let q = bufaddr(d3e_fvo);
    d3r_arec(d3_v2_account(a20, b), b, q);
    if pf_r64(q, 128, 0) != pf_r64(r, 128, 0) {
        return d3e_fv_chkbad(1);
    }
    if pf_r64(q, 128, 0) == 1 && (pf_r64(q, 128, 8) != pf_r64(r, 128, 8) || v3t_eq32(q, 128, 16, r, 128, 16) == 0 || v3t_eq32(q, 128, 48, r, 128, 48) == 0 || v3t_eq32(q, 128, 80, r, 128, 80) == 0) {
        return d3e_fv_chkbad(1);
    }
    return 0;
}

fn d3e_fv_chkbad(kind: u64) -> ! {
    flush();
    d3_say(bufaddr(d3e_m_fvchk), 41);
    put_num(kind);
    put(10);
    flush();
    exit(75);
    return 0;
}

// L: the reader asked to stop (d3_fv_loop returns): the flag, then the
// reader's futex word changed, so a reader that read the flag 0 and is
// about to wait does not sleep out its timeout (tests/conc fv_stop).
fn d3_fv_stop() -> u64 {
    d3e_owner(30);
    if d3e_fvc == 0 {
        return 0;
    }
    let c = d3e_fvcp();
    pf_w64(c, D3E_FVC, 128, 1);
    pf_w64(c, D3E_FVC, 192, wadd(pf_r64(c, D3E_FVC, 192), 1));
    xo_wake(mpt_sl(c, D3E_FVC, 192, 8), 1);
    return 0;
}

// L (tests and the bench): until the reader answered every request posted
// (at most about tries x 20 us): 1, or 0 when it did not in time.
fn d3_fv_sync(tries: u64) -> u64 {
    d3e_owner(31);
    if d3e_fvc == 0 {
        return 0;
    }
    let t = 0;
    while t < tries fuel 18446744073709551615 {
        if pf_r64(d3e_fvcp(), D3E_FVC, 64) >= d3e_fvp {
            return 1;
        }
        v3t_rd_nap();
        t = t + 1;
    }
    return 0;
}

// In the forked reader, over the reader slot L reserved before forking it.
fn d3_fv_reader(slot: u64) -> u64 {
    if d3e_fvc == 0 {
        return d3e_bad(28);
    }
    d3_xe_reader(slot);
    d3e_fvr = 1;
    return 0;
}

// The reader: up to max requests answered: how many.
fn d3_fv_serve(max: u64) -> u64 {
    if d3e_fvr != 1 || v3t_isown() == 1 {
        return d3e_bad(28);
    }
    let c = d3e_fvcp();
    let h = pf_r64(c, D3E_FVC, 0);
    let a = pf_r64(c, D3E_FVC, 64);
    let m = 0;
    while a < h && m < max fuel 18446744073709551615 {
        d3e_fv_answer(d3e_fvq_at(a), d3e_fvap(a));
        a = wadd(a, 1);
        m = m + 1;
        if (m & 63) == 0 {
            // the answers before the head (one writer, stores in order)
            pf_w64(c, D3E_FVC, 64, a);
        }
    }
    pf_w64(c, D3E_FVC, 64, a);
    d3e_n_fvserve = wadd(d3e_n_fvserve, m);
    return m;
}

// The reader's answer for kid into e: its key as xe's key table holds it
// now, and the committed value of that key with the epoch it holds at
// (d3r_ev after the read: the reader protocol may move its view on).
@span(e, D3E_FVE) fn d3e_fv_answer(kid: u64, e: u64) -> u64 {
    pf_zero(e, D3E_FVE);
    pf_w64(e, D3E_FVE, 0, kid);
    if kid == 0 || kid >= xs_kcap {
        return 0;
    }
    rlp_copy_from(e, D3E_FVE, 32, xk_addr(kid), 20, 0, 20);
    let a20 = mpt_sl(e, D3E_FVE, 32, 20);
    if d3e_isacct(kid) == 1 {
        d3r_cacct(a20, mpt_sl(e, D3E_FVE, 96, 128));
        pf_w64(e, D3E_FVE, 8, d3r_ev);
        pf_w64(e, D3E_FVE, 24, 1);
        return 1;
    }
    rlp_copy_from(e, D3E_FVE, 56, xk_slot(kid), 32, 0, 32);
    d3r_cslot(a20, mpt_sl(e, D3E_FVE, 56, 32), mpt_sl(e, D3E_FVE, 96, 32));
    pf_w64(e, D3E_FVE, 8, d3r_ev);
    d3r_cacct(a20, mpt_sl(e, D3E_FVE, 224, 128));
    pf_w64(e, D3E_FVE, 16, d3r_ev);
    pf_w64(e, D3E_FVE, 24, 7);
    return 1;
}

// The reader's loop: answers until L asks it to stop, sleeping on word 192
// (read before the stop flag and the head, so a post or the stop after
// those reads changes it and the wait returns) when it has none, 2 ms at a
// time.
fn d3_fv_loop() -> u64 {
    let it = 0;
    while it < 4611686018427387904 fuel 4611686018427387904 {
        let c = d3e_fvcp();
        let g = pf_r64(c, D3E_FVC, 192);
        if pf_r64(c, D3E_FVC, 128) == 1 {
            return 0;
        }
        let h = pf_r64(c, D3E_FVC, 0);
        if pf_r64(c, D3E_FVC, 64) >= h {
            xo_wait(mpt_sl(c, D3E_FVC, 192, 8), g, 2000000);
        } else {
            d3_fv_serve(256);
        }
        it = it + 1;
    }
    return 0;
}

// L: a code xe's general tier set (hash, len bytes at p) into the shared
// code cache, where the stager finds it when a committed block names it.
@span(hash, 32, p, len) fn d3_xe_code(hash: CodeHash, p: u64, len: Len) -> u64 {
    d3e_owner(25);
    return d3_cadd(v3t_own(D3Site.Setcode), hash, p, len, 0);
}

// --- the stager ---------------------------------------------------------------------------

// 1 when the range being staged destroyed account kid (its DEL, or a group
// with ACH zero, before).
fn d3e_sdelp(kid: u64) -> u64 {
    let i = 0;
    while i < d3e_sdn && i < 4096 fuel 4096 {
        if d3e_sdel[i] == kid {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn d3e_sdeladd(kid: u64) -> u64 {
    if d3e_sdn >= 4096 {
        return 1;
    }
    d3e_sdel[d3e_sdn] = kid;
    d3e_sdn = d3e_sdn + 1;
    return 0;
}

// In the stager: ring range [off, off + n) staged into v2 as d3_stage_path
// stages a block: accounts first (DEL as a delete; a group as a put of its
// fields, or a delete when ACH is zero; its commitment the ACC after it,
// else zero), then slots with both hashed keys from xe's key table, which
// xe keeps until the watermark passes the block (num). 0, or a store call's
// code (95: entries outside the contract, or a kid xe freed in a block
// before num: the owner may give it to another key once the watermark
// reaches that block, which can happen before this block is staged; a kid
// freed in num itself keeps its keys until num is finalized).
fn d3e_stx_stage(off: Off, n: Len, num: BlockNum) -> u64 {
    if n > xs_wcap {
        return 95;
    }
    let end = wadd(off, n);
    d3e_sdn = 0;
    let i = off;
    let g = 0;
    while i < end && g < D3E_WMAX fuel D3E_WMAX {
        g = g + 1;
        let kid = xw_kid(i);
        let k = xw_kind(i);
        if num > 0 && xk_reusable(kid, num - 1) != 0 {
            return d3e_stx_reused(kid, num);
        }
        if k == XsKind.Slot {
            if d3e_isacct(kid) != 0 {
                return 95;
            }
            i = wadd(i, 1);
        } else if k == XsKind.Del {
            let rc = v2_del_account_h(xk_addr(kid), xk_hown(kid));
            if rc != 0 {
                return rc;
            }
            if d3e_sdeladd(kid) != 0 {
                return 95;
            }
            i = wadd(i, 1);
        } else if k == XsKind.ABal && d3e_group(i, end) == 1 {
            let rc2 = d3e_stx_acct(i, end, kid);
            if rc2 != 0 {
                return rc2;
            }
            i = wadd(i, 3);
            if d3e_gacc(wsub(i, 3), end) == 1 {
                i = wadd(i, 1);
            }
        } else {
            return 95;
        }
    }
    let k2 = 0;
    while k2 < n fuel D3E_WMAX {
        let j = wadd(off, k2);
        if xw_kind(j) == XsKind.Slot {
            let sk = xw_kid(j);
            // the test builds' canary: the next kid's key
            sk = d3t_e_sk(sk, k2);
            let rc3 = v2_put_slot_hh(xk_addr(sk), xk_hown(sk), xk_slot(sk), xk_hslot(sk), xw_val(j));
            if rc3 != 0 {
                return rc3;
            }
        }
        k2 = k2 + 1;
    }
    return 0;
}

// The stager met kid, freed before block num: named, then 95.
fn d3e_stx_reused(kid: u64, num: u64) -> u64 {
    flush();
    d3_say(bufaddr(d3e_m_reuse), 64);
    put_num(kid);
    d3_say(bufaddr(d3e_m_rblk), 8);
    put_num(num);
    put(' ');
    put('f');
    put(' ');
    put_num(xk_freed(kid));
    put(10);
    flush();
    return 95;
}

// The account group at ring index i (inside [i, end)) of kid staged.
fn d3e_stx_acct(i: u64, end: u64, kid: u64) -> u64 {
    let ch = xw_val(wadd(i, 2));
    if v3t_zero(ch) == 1 {
        if d3e_sdelp(kid) == 1 {
            return 0;
        }
        if d3e_sdeladd(kid) != 0 {
            return 95;
        }
        return v2_del_account_h(xk_addr(kid), xk_hown(kid));
    }
    // the commitment: the group's ACC, else zero
    let c = bufaddr(d3e_c32);
    pf_zero(c, 32);
    if d3e_gacc(i, end) == 1 {
        rlp_copy_from(c, 32, 0, xw_val(wadd(i, 3)), 32, 0, 32);
    }
    let rc = v2_put_account_h(xk_addr(kid), xk_hown(kid), d3e_nonce(xw_val(wadd(i, 1))), xw_val(i), ch, c);
    if rc != 0 {
        return rc;
    }
    return d3e_stx_code(ch);
}

// A code hash ch: its bytes put into v2 once, when the shared code cache
// holds a code the store does not (d3_xe_code).
@span(ch, 32) fn d3e_stx_code(ch: u64) -> u64 {
    if v3t_eq32(ch, 32, 0, bufaddr(d3e_kempty), 32, 0) == 1 {
        return 0;
    }
    let c = d3_cfind(ch);
    if c == 0 || c >= 524288 {
        return 0;
    }
    let ce = d3_ce(c);
    if (v3t_r(ce, D3_CE, 48) & 1) != 0 || d3e_cput[c] == 1 {
        return 0;
    }
    d3e_cput[c] = 1;
    let len = v3t_r(ce, D3_CE, 40);
    return v2_put_code(ch, d3_cbytes(v3t_r(ce, D3_CE, 32), len), len);
}

// Counters: 0 fills, 1 keys filled, 2 hand-backs, 3 reads, 4 blocks, 5
// entries streamed, 6 commits, 7 drops, 8 destroys, 9 rebuilds, 10 xe-owned
// entries now, 11 undos; the forked reader's fills: 12 kids posted, 13 not
// posted (full), 14 answers inserted, 15 skipped resident, 16 refused by the
// epoch rule, 17 skipped (key changed), 18 slots skipped (owner), 19
// answers written (in the reader).
@total fn d3_xe_stat(i: u64) -> u64 {
    if i == 0 { return d3e_n_fill; }
    if i == 1 { return d3e_n_filled; }
    if i == 2 { return d3e_n_rel; }
    if i == 3 { return d3e_n_read; }
    if i == 4 { return d3e_n_ws; }
    if i == 5 { return d3e_n_r3; }
    if i == 6 { return d3e_n_commit; }
    if i == 7 { return d3e_n_drop; }
    if i == 8 { return d3e_n_wipe; }
    if i == 9 { return d3e_n_rebuild; }
    if i == 11 { return d3e_n_undo; }
    if i == 12 { return d3e_n_fvpost; }
    if i == 13 { return d3e_n_fvfull; }
    if i == 14 { return d3e_n_fvtake; }
    if i == 15 { return d3e_n_fvres; }
    if i == 16 { return d3e_n_fvstale; }
    if i == 17 { return d3e_n_fvkey; }
    if i == 18 { return d3e_n_fvown; }
    if i == 19 { return d3e_n_fvserve; }
    return v3t_xo_n();
}
