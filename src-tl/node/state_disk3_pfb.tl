// state_disk3_pfb.tl: disk3's cold-read prefetch, the backend side
// (docs/ENGINE.md 3 item 2, docs/engine/disk3.md section 5), prefix d3pf_.
// Once a block's transactions are known (node/import.tl's imp_execute1
// publishes them, hd_hx_t0 / hd_hx_n, and its senders right before
// state_begin_block, for built and verified blocks alike), disk3's
// bk_state_begin_block calls d3pf_block (node/state_disk3_pftx.tl), and
// d3pf_txs derives the keys each will read (node/state_disk3_pf.tl's v3k_*, from the fields
// node/state_disk3_pftx.tl reads), drops the keys the record table
// (store/v3_rt.tl) already holds, adds each slot's owner account, reads the
// rest in one store/v3_pf.tl batch (one keccak256_many, delta layers
// without IO, each page once in one io_uring batch) and fills the table:
// accounts first (node/state_disk3.tl's d3_afill_rec, the miss path's own
// fill), then slots (d3_scold: the miss path's rule for when a slot is
// read from the store at all, then v3t_sfill).
// A prefetch never changes a result, only when a read happens: v3p_run
// answers each key as v2_account / v2_slot would at that moment, a key the
// table does not hold has no version on any path (every write makes an
// entry), and v2's committed state moves only at a commit, which updates
// the entries it wrote. tests/node/state_disk3/run.sh runs its workload
// with TL_V3_PF=1 (src-tl/tests/d3pf_front.tl prefetches before every
// block) and compares it with STATE_FILES=full.
// Knob: TL_V3_PF: 0 off (the default until a bench box measures it), 1
// on, 2 on with a stats line, 3 off with the stats line (the misses
// without it); 8 is tests/node/state_disk3's canary (prefetched slots
// filled zero), 9 its admission canary (the side table's rule not
// applied). With TL_SPLITVAL=1 admission reads ahead too (below:
// d3pf_admit). TL_V3_PF_BLK=0: no keys derived at block begin (the misses
// ask the side table). 4: the block-begin batch alone, with the stats
// line (admission's prefetch off: no side table); 10 and 11 are 4 with
// tests/node/state_disk3's stager checks (d3pf_run: a freed page met on
// each batch's first try, or on every try).
// Counters (d3pf_stat): blocks, keys derived, keys held, accounts and
// slots filled, keys over a batch's capacity, slots whose owner was not
// in the table; the execution-time misses are node/state_disk3.tl's
// d3_n_fills_a / d3_n_fills_s (d3_stat 3 and 4). TL_V3_PF=2 or 3 prints
// them after each of the first 16 blocks, then every 64 (stdout, as the
// backend's other lines): "state_disk3:
// pf blocks .. keys .. held .. filled a/s .. misses a/s .. pages .. ios ..
// over ..", over the keys a full list or batch dropped.

@deterministic;

const D3PF_FLUSH = 16128;          // V3K_CAP - 256: a batch is read before the list fills
const D3PF_EVERY = 64;             // blocks between two stats lines
const D3PF_KAB = 327680;           // V3K_CAP * 20: the list's addresses, packed
const D3PF_KSB = 851968;           // V3K_CAP * 52: its slot keys (addr | slot)
const D3PF_OB = 131072;            // V3K_CAP * 8: a probe's answer per key

var d3pf_ready: u64;
var d3pf_bready: u64;
var d3pf_ka: u64;                  // D3PF_KAB
var d3pf_ks: u64;                  // D3PF_KSB
var d3pf_oa: u64;                  // D3PF_OB
var d3pf_os: u64;                  // D3PF_OB
var d3pf_on: u64;
var d3pf_blocks: u64;
var d3pf_keys: u64;
var d3pf_held: u64;
var d3pf_fa: u64;
var d3pf_fs: u64;
var d3pf_over: u64;
var d3pf_noacct: u64;
var d3pf_v: [u8; 32];
var d3pf_w: [u8; 64];
var d3pf_h: [u8; 32];
var d3pf_key: [u8; 16] = "TL_V3_PF=";
var d3pf_m: [u8; 24] = "state_disk3: pf blocks ";
var d3pf_m1: [u8; 8] = " keys ";
var d3pf_m2: [u8; 8] = " held ";
var d3pf_m3: [u8; 16] = " filled a/s ";
var d3pf_m4: [u8; 16] = " misses a/s ";
var d3pf_m5: [u8; 8] = " pages ";
var d3pf_m6: [u8; 8] = " ios ";
var d3pf_m7: [u8; 8] = "/";
var d3pf_m8: [u8; 8] = "\n";
var d3pf_m9: [u8; 8] = " over ";
var d3pf_m10: [u8; 16] = " side a/s ";
var d3pf_m11: [u8; 16] = " side batch ";
var d3pf_m12: [u8; 32] = " refused miss/torn/stale/epoch ";
var d3pf_m13: [u8; 16] = " batch reads ";
var d3pf_m14: [u8; 16] = " store a/s ";
var d3pf_m15: [u8; 16] = " again/drop ";
// admission's prefetch (the split mempool process; d3pf_admit)
var d3pf_sd: u64;                  // 1 (the validator): the side table is up, misses and batches ask it first
var d3pf_blk: u64;                 // TL_V3_PF_BLK (default 1): 0 derives no keys at block begin
var d3pf_bkey: [u8; 16] = "TL_V3_PF_BLK=";
// TL_V3_PF_ADM (default 1): what the split mempool process's reads ahead feed.
// 1 the validator's side table (store/v3_pf.tl) and this process's epoch
// cache; 2 this process's epoch cache only (no side table: the validator
// reads its own misses, or its block-begin batch does). The block-begin
// batch alone, with no admission reads ahead, is TL_V3_PF=4.
var d3pf_adm: u64;
var d3pf_admk: [u8; 16] = "TL_V3_PF_ADM=";
var d3pf_xa: u64;                  // execution-time misses the side table answered
var d3pf_xs: u64;
var d3pf_hk: [u8; 32];
var d3pf_hs: [u8; 32];
var d3pf_z32: [u8; 32];
var d3pf_sv: [u8; 136];
var d3pf_ra: [u8; 128];            // a residency probe's copy
var d3pf_aready: u64;
var d3pf_atx: u64;                 // transactions admission read ahead for
var d3pf_akeys: u64;               // keys they derived
var d3pf_ares: u64;                // of them resident in the table (not read)
var d3pf_aread: u64;               // keys read (v3p batches)
var d3pf_abad: u64;                // batches that met a freed page (no entry put)
var d3pf_am: [u8; 32] = "state_disk3: adm pf txs ";
var d3pf_am1: [u8; 16] = " resident ";
var d3pf_am2: [u8; 8] = " read ";
var d3pf_am3: [u8; 8] = " puts ";
var d3pf_am4: [u8; 8] = " bad ";
var d3pf_inj: u64;                 // TL_V3_PF 10 / 11: tries of each batch that meet a freed page (tests)
var d3pf_bagain: u64;              // block-begin batches run again (the stager's view, d3pf_run)
var d3pf_bdrop: u64;               // of them dropped: nothing filled
// TL_D3_KPF (default 1): a forked child (the build child, a verifier
// worker) reads its block's keys ahead at begin (d3pf_rd_txs)
var d3pf_kpf: u64;
var d3pf_kkpf: [u8; 16] = "TL_D3_KPF=";
var d3pf_rready: u64;
var d3pf_kblk: u64;                // the child's: blocks read ahead
var d3pf_kkeys: u64;               // keys derived
var d3pf_kheld: u64;               // of them in its overlay or resident
var d3pf_kread: u64;               // keys read (v3p batches)

// Read once (the canary value 8 too).
@once fn d3pf_init() -> u64 {
    if d3pf_ready == 1 {
        return 0;
    }
    d3pf_on = d3_env_num(bufaddr(d3pf_key), 9, 0, 0);
    if d3pf_on == 10 || d3pf_on == 11 {
        d3pf_inj = 1;
        if d3pf_on == 11 {
            d3pf_inj = SD2R_TRIES;
        }
        d3pf_on = 4;
    }
    d3pf_blk = d3_env_num(bufaddr(d3pf_bkey), 13, 1, 0);
    d3pf_kpf = d3_env_num(bufaddr(d3pf_kkpf), 10, 1, 0);
    d3pf_adm = d3_env_num(bufaddr(d3pf_admk), 13, 1, 0);
    d3pf_ready = 1;
    return 0;
}

// The batched probes' buffers (store/v3_rt.tl's v3t_afind_many /
// v3t_sfind_many take packed keys).
@once fn d3pf_bufs() -> u64 {
    if d3pf_bready == 1 {
        return 0;
    }
    d3pf_ka = mpt_block(D3PF_KAB, 1);
    d3pf_ks = mpt_block(D3PF_KSB, 1);
    d3pf_oa = mpt_block(D3PF_OB, 1);
    d3pf_os = mpt_block(D3PF_OB, 1);
    d3pf_bready = 1;
    return 0;
}

@span(return, D3PF_KAB) fn d3pf_kap() -> u64 {
    if d3pf_ka == 0 {
        exit(V3K_HALT);
    }
    return mpt_sl(d3pf_ka, D3PF_KAB, 0, D3PF_KAB);
}

@span(return, D3PF_KSB) fn d3pf_ksp() -> u64 {
    if d3pf_ks == 0 {
        exit(V3K_HALT);
    }
    return mpt_sl(d3pf_ks, D3PF_KSB, 0, D3PF_KSB);
}

@span(return, D3PF_OB) fn d3pf_oap() -> u64 {
    if d3pf_oa == 0 {
        exit(V3K_HALT);
    }
    return mpt_sl(d3pf_oa, D3PF_OB, 0, D3PF_OB);
}

@span(return, D3PF_OB) fn d3pf_osp() -> u64 {
    if d3pf_os == 0 {
        exit(V3K_HALT);
    }
    return mpt_sl(d3pf_os, D3PF_OB, 0, D3PF_OB);
}

// The list's first n keys probed in two batches (accounts, slots): their
// entries into d3pf_oa / d3pf_os in list order, kind by kind.
fn d3pf_probe(n: u64) -> u64 {
    d3pf_bufs();
    let na = 0;
    let ns = 0;
    let i = 0;
    while i < n && i < V3K_CAP fuel V3K_CAP {
        let e = v3k_ep(i);
        if pf_r64(e, V3K_E, 0) == 1 {
            if na < V3K_CAP {
                rlp_copy_from(d3pf_kap(), D3PF_KAB, na * 20, e, V3K_E, 8, 20);
                na = na + 1;
            }
        } else if ns < V3K_CAP {
            rlp_copy_from(d3pf_ksp(), D3PF_KSB, ns * 52, e, V3K_E, 8, 20);
            rlp_copy_from(d3pf_ksp(), D3PF_KSB, ns * 52 + 20, e, V3K_E, 32, 32);
            ns = ns + 1;
        }
        i = i + 1;
    }
    if na > 0 {
        v3t_afind_many(d3pf_kap(), na * 20, d3pf_oap(), D3PF_OB);
    }
    if ns > 0 {
        v3t_sfind_many(d3pf_ksp(), ns * 52, d3pf_osp(), D3PF_OB);
    }
    return 0;
}

// 1 when this process may fill the table: the store's owner (the record
// table is shared memory, one writer), with a store open.
fn d3pf_may() -> u64 {
    if d3_store == 1 && d3_getpid() == d3_pid {
        return 1;
    }
    return 0;
}

// At store open (node/state_disk3.tl's sb_store_load, before the block
// path runs): with the prefetch on, this process's batched reads set up
// (store/v2_file_batch.tl's page list and io_uring ring), since the block
// path may not map memory (a @run path, tl0c error 61) and reads by pread
// without them.
fn d3pf_open() -> u64 {
    d3pf_init();
    if d3pf_on == 0 || d3pf_on == 3 {
        return 0;
    }
    v3p_init();
    v3k_init();
    d3pf_bufs();
    // the split mempool process admits (TL_SPLITVAL: its reader slot is
    // reserved): its prefetches reach this process through store/v3_pf.tl's
    // side table, mapped here before it forks, in a new epoch (unless
    // TL_V3_PF_ADM=2 asks for none)
    if st_fork_rd != 0 && d3pf_on != 8 && d3pf_on != 4 && d3pf_adm != 2 {
        v3p_side_init();
        v3p_open_epoch();
        v3p_sfirst = 1;
        d3pf_sd = 1;
        // tests/node/state_disk3's canary (TL_V3_PF=9 in the test builds,
        // tests/d3_canary.tl): the side table's rule not applied
        d3t_pf_side(d3pf_on);
    }
    return v2d_batch_open();
}

// v3k's list read and filled: the keys the table does not hold (each
// slot's owner account added), in one v3p batch; accounts filled first,
// then slots. Leaves the list as it was, owners appended.
fn d3_prefetch() -> u64 {
    d3_init();
    if d3pf_may() == 0 {
        return 0;
    }
    v3p_reset();
    let z = bufaddr(d3pf_v);
    // the list's keys probed in batches; owners appended below one by one
    let n0 = v3k_n;
    d3pf_probe(n0);
    let ia = 0;
    let is = 0;
    let i = 0;
    while i < v3k_n && i < V3K_CAP fuel V3K_CAP {
        let e = v3k_ep(i);
        let addr = mpt_sl(e, V3K_E, 8, 20);
        let got = V3P_NONE;
        d3pf_keys = wadd(d3pf_keys, 1);
        if pf_r64(e, V3K_E, 0) == 1 {
            let ha = 0;
            if i < n0 && ia < V3K_CAP {
                ha = pf_r64(d3pf_oap(), D3PF_OB, ia * 8);
                ia = ia + 1;
            } else {
                ha = v3t_afind(addr);
            }
            if ha != 0 {
                d3pf_held = wadd(d3pf_held, 1);
                got = 0;
            } else {
                got = v3p_acct(addr);
            }
        } else {
            let slot = mpt_sl(e, V3K_E, 32, 32);
            let hs = 0;
            if i < n0 && is < V3K_CAP {
                hs = pf_r64(d3pf_osp(), D3PF_OB, is * 8);
                is = is + 1;
            } else {
                hs = v3t_sfind(addr, slot);
            }
            if hs != 0 {
                d3pf_held = wadd(d3pf_held, 1);
                got = 0;
            } else {
                // the owner first, as d3_slot fills it (later in the list)
                v3t_z32(z, 32, 0);
                v3k_add(1, addr, z);
                got = v3p_slotk(addr, slot);
            }
        }
        if got == V3P_NONE {
            d3pf_over = wadd(d3pf_over, 1);
        }
        i = i + 1;
    }
    let m = v3p_count();
    if m == 0 || d3pf_run() == 0 {
        return 0;
    }
    let j = 0;
    while j < m && j < V3P_CAP fuel V3P_CAP {
        if v3p_kind(j) == V3pKey.Acct {
            let a20 = v3p_addrp(j);
            if v3t_afind(a20) == 0 {
                d3_afill_rec(v3t_own(D3Site.Pfa), a20, v3p_out_acct(j, d3_v2rec()));
                d3pf_fa = wadd(d3pf_fa, 1);
            }
        }
        j = j + 1;
    }
    j = 0;
    while j < m && j < V3P_CAP fuel V3P_CAP {
        if v3p_kind(j) == V3pKey.Slot {
            let s20 = v3p_addrp(j);
            let s32 = v3p_slotp(j);
            if v3t_sfind(s20, s32) == 0 {
                let a = v3t_afind(s20);
                if a == 0 {
                    // evicted since (a tiny budget): the miss path reads it
                    d3pf_noacct = wadd(d3pf_noacct, 1);
                } else {
                    v3t_z32(z, 32, 0);
                    // the canary (TL_V3_PF=8, tests/node/state_disk3) drops
                    // the store's value
                    if d3_scold(a) == 1 && d3pf_on != 8 {
                        // as d3_slot answers a miss: the expiring-nonce
                        // ring and seen set first (node/state_disk3_hot.tl)
                        if d3h_answer(s20, s32, z) == 0 {
                            v3p_out_slot(j, z);
                        }
                    }
                    v3t_sfill(v3t_own(D3Site.Pfs), a, s20, s32, z);
                    d3pf_fs = wadd(d3pf_fs, 1);
                }
            }
        }
        j = j + 1;
    }
    return m;
}

// d3_prefetch's batch run: 1 when its answers hold, 0 when it met a page
// freed under the view every try (nothing is filled from it; the misses
// read as before). With the stager (node/state_disk3_stx.tl) this process
// reads v2 as a forked reader at a view, so as d3_v2_slot's reads do
// (node/state_disk2_rd.tl sd2r_slot): the view moved on after an adoption
// first, and a batch that met a freed page (its keys read absent, V3P_BAD)
// runs again whole after an advance. The table's rule holds at any view
// read here: the table evicts no entry newer than the stager's view V
// (v3t_evict_lim), so a key it lacks last changed at or before V, and the
// view only moves past V.
fn d3pf_run() -> u64 {
    if d3x_on != 1 {
        v3p_run();
        return 1;
    }
    let t = 0;
    while t < SD2R_TRIES fuel SD2R_TRIES {
        if t > 0 {
            v3p_again();
        }
        sd2r_begin();
        v3p_run();
        if t < d3pf_inj {
            v2_corrupt(2);
        }
        if v2_rd_bad() == 0 {
            return 1;
        }
        d3pf_bagain = wadd(d3pf_bagain, 1);
        sd2r_advance();
        v2_rd_clear();
        t = t + 1;
    }
    d3pf_bdrop = wadd(d3pf_bdrop, 1);
    return 0;
}

@trusted("senders is node/import.tl's imp_senders (arena_alloc(IMP_MAX_TX * 32), 32 bytes a tx) the seam passes, and k < n <= IMP_MAX_TX its transaction, so senders + 32 * k maps 32 bytes (the address in its first 20)") @span(return, 20) fn d3pf_snd(senders: u64, k: u64) -> u64 {
    return senders + 32 * k;
}

@trusted("need is node/import.tl's imp_px_need (arena_alloc(IMP_MAX_TX), a byte a tx) the seam passes when nonzero, and k < n <= IMP_MAX_TX its transaction, so need + k maps a byte") @span(return, 1) fn d3pf_need(need: u64, k: u64) -> u64 {
    return need + k;
}

// The nonce precompile's ring pointer (slot 3) as the open block reads it.
fn d3pf_ring_ptr() -> u64 {
    let w = bufaddr(d3pf_w);
    pf_zero(w, 64);
    pf_w8(w, 64, 31, 3);
    let nn = bufaddr(v3k_a);
    pf_zero(nn, 32);
    rlp_copy_from(nn, 32, 0, v3k_nonce(), 20, 0, 20);
    bk_state_sload(mpt_sl(nn, 32, 0, 20), mpt_sl(w, 64, 0, 32), mpt_sl(w, 64, 32, 32));
    let ptr = 0;
    let j = 56;
    while j < 64 fuel 8 {
        ptr = (ptr << 8) | pf_r8(w, 64, j);
        j = j + 1;
    }
    return ptr;
}

fn d3pf_line() -> u64 {
    d3_say(bufaddr(d3pf_m), 24);
    put_num(d3pf_blocks);
    d3_say(bufaddr(d3pf_m1), 8);
    put_num(d3pf_keys);
    d3_say(bufaddr(d3pf_m2), 8);
    put_num(d3pf_held);
    d3_say(bufaddr(d3pf_m3), 16);
    put_num(d3pf_fa);
    d3_say(bufaddr(d3pf_m7), 8);
    put_num(d3pf_fs);
    d3_say(bufaddr(d3pf_m4), 16);
    put_num(d3_n_fills_a);
    d3_say(bufaddr(d3pf_m7), 8);
    put_num(d3_n_fills_s);
    d3_say(bufaddr(d3pf_m5), 8);
    put_num(v3p_pfstat(3));
    d3_say(bufaddr(d3pf_m6), 8);
    put_num(v3p_pfstat(6));
    d3_say(bufaddr(d3pf_m9), 8);
    put_num(wadd(d3pf_over, v3k_misses));
    // of the misses, those the store answered (not the side table, not
    // the resident nonce ring and seen set)
    d3_say(bufaddr(d3pf_m14), 16);
    put_num(d3_n_store_a);
    d3_say(bufaddr(d3pf_m7), 8);
    put_num(d3_n_store_s);
    if d3pf_sd == 1 {
        d3_say(bufaddr(d3pf_m10), 16);
        put_num(d3pf_xa);
        d3_say(bufaddr(d3pf_m7), 8);
        put_num(d3pf_xs);
        d3_say(bufaddr(d3pf_m11), 16);
        put_num(v3p_pfstat(9));
        d3_say(bufaddr(d3pf_m13), 16);
        put_num(wsub(v3p_pfstat(1), v3p_pfstat(9)));
        d3_say(bufaddr(d3pf_m12), 32);
        put_num(v3p_sstat(2));
        d3_say(bufaddr(d3pf_m7), 8);
        put_num(v3p_sstat(3));
        d3_say(bufaddr(d3pf_m7), 8);
        put_num(v3p_sstat(4));
        d3_say(bufaddr(d3pf_m7), 8);
        put_num(v3p_sstat(5));
    }
    if d3x_on == 1 {
        // with the stager: batches run again on a freed page, and dropped
        d3_say(bufaddr(d3pf_m15), 16);
        put_num(d3pf_bagain);
        d3_say(bufaddr(d3pf_m7), 8);
        put_num(d3pf_bdrop);
    }
    d3_say(bufaddr(d3pf_m8), 8);
    return 0;
}

// With TL_V3_PF 2 or 3 the stats line: after each of the first 16 blocks,
// then every D3PF_EVERY.
fn d3pf_tick() -> u64 {
    d3pf_blocks = wadd(d3pf_blocks, 1);
    if d3pf_on >= 2 && (d3pf_blocks <= 16 || d3pf_blocks % D3PF_EVERY == 0) {
        d3pf_line();
    }
    return 0;
}

// The block's n transactions from pool slot t0 (node/state_disk3_pftx.tl's
// d3pf_block, from bk_state_begin_block), their senders (32 bytes each),
// need (0, or a byte per tx, 1 while a worker still recovers its sender:
// no sender to derive from yet) and the block's beneficiary.
@span(coinbase, 20) fn d3pf_txs(t0: u64, n: u64, senders: u64, need: u64, coinbase: u64) -> u64 {
    d3_init();
    d3pf_init();
    if senders == 0 || n > 65536 {
        return 0;
    }
    if d3pf_may() == 0 && d3pf_kpf != 0 && d3r_on == 1 && d3c_kid == 1 {
        return d3pf_rd_txs(t0, 0, n, senders, need, coinbase);
    }
    if d3pf_on == 0 || d3pf_may() == 0 {
        return 0;
    }
    if d3pf_on == 3 || d3pf_blk == 0 {
        // TL_V3_PF_BLK=0: no keys derived here, the misses ask the side
        // table (d3pf_side_acct, d3pf_side_slot)
        return d3pf_tick();
    }
    // the ring and seen set held resident (node/state_disk3_hot.tl answers
    // their misses without IO): their keys are not read ahead
    v3k_nres = 0;
    if d3h_st == 1 {
        v3k_nres = 1;
    }
    v3k_reset();
    v3k_block_fees(coinbase, v3k_c20(0x20c00000, 0));
    let ne = 0;
    let k = 0;
    while k < n && k < 65536 fuel 65536 {
        if need == 0 || pf_r8(d3pf_need(need, k), 1, 0) == 0 {
            let tx = wadd(t0, k);
            if v3k_from_tx(tx, d3pf_snd(senders, k)) == 1 {
                ne = wadd(ne, 1);
                if v3k_nres == 0 {
                    if v3k_exph(tx, d3pf_snd(senders, k), bufaddr(d3pf_h)) == 1 {
                        v3k_expiring(bufaddr(d3pf_h));
                    }
                }
            }
        }
        if v3k_n >= D3PF_FLUSH {
            d3_prefetch();
            v3k_reset();
        }
        k = k + 1;
    }
    // the ring slots this block's expiring nonces take (one key each), in
    // chunks that leave the list room for the owners d3_prefetch adds
    if ne > 0 {
        let ptr = d3pf_ring_ptr();
        let done = 0;
        let it = 0;
        while done < ne && it < 64 fuel 64 {
            if v3k_n + 512 > V3K_CAP {
                d3_prefetch();
                v3k_reset();
            }
            let room = 0;
            if v3k_n + 512 <= V3K_CAP {
                room = V3K_CAP - 512 - v3k_n;
            }
            let c = ne - done;
            if c > room {
                c = room;
            }
            v3k_ring(wadd(ptr, done), c);
            done = wadd(done, c);
            it = it + 1;
        }
    }
    if v3k_n + 512 > V3K_CAP {
        d3_prefetch();
        v3k_reset();
    }
    v3k_block_accounts();
    d3_prefetch();
    v3k_reset();
    return d3pf_tick();
}

// Counters: 0 blocks, 1 keys, 2 held, 3 accounts filled, 4 slots filled,
// 5 over capacity, 6 owner missing.
@total fn d3pf_stat(i: u64) -> u64 {
    if i == 0 {
        return d3pf_blocks;
    }
    if i == 1 {
        return d3pf_keys;
    }
    if i == 2 {
        return d3pf_held;
    }
    if i == 3 {
        return d3pf_fa;
    }
    if i == 4 {
        return d3pf_fs;
    }
    if i == 5 {
        return d3pf_over;
    }
    return d3pf_noacct;
}

// --- admission's prefetch (docs/ENGINE.md 3 item 2) ----------------------------
// With TL_SPLITVAL=1 the split mempool process admits transactions
// (node/rpc_pool.tl pl_admit, node/state_disk3_rd.tl's reader). Once a
// transaction's sender is known, admission derives the keys it will read
// (node/state_disk3_pf.tl's v3k_*, as d3pf_txs does at block begin, the
// nonce ring and seen set aside: node/state_disk3_hot.tl holds them
// resident), drops the keys the record table holds (v3t_rd_a / v3t_rd_s:
// the validator will not miss them), reads the rest in one store/v3_pf.tl
// batch at this process's view of the store (its own io_uring ring; the
// pages warm v2's page cache here, so admission's own reads hit them) and
// puts every answer into the side table (v3p_side_put, tagged with the
// validator's epoch read before the view and the view's horizon). The
// validator takes an entry only by the side table's rule (store/v3_pf.tl:
// no layer since the view wrote the key or wiped its owner, nothing the
// view held popped), on an execution-time miss (d3pf_side_acct,
// d3pf_side_slot, before the store) and in its block-begin batch
// (v3p_sfirst: keys answered there need no read). A refusal reads the
// store as before, so a prefetch changes when a read happens, never what
// it answers.

// The side table's answer for account addr20 on an execution-time miss
// (the validator, node/state_disk3.tl's d3_acct): 0 none (read the store),
// 1 absent, 2 present (its record at out, v2_account's layout).
@span(addr20, 20, out, 136) fn d3pf_side_acct(addr20: u64, out: u64) -> u64 {
    if d3pf_sd == 0 {
        return 0;
    }
    let hk = bufaddr(d3pf_hk);
    st_keccak256(addr20, 20, hk);
    let r = v3p_side_get(V3pKey.Acct, hk, bufaddr(d3pf_z32), out);
    if r != 0 {
        d3pf_xa = wadd(d3pf_xa, 1);
    }
    return r;
}

// The same for slot (addr20, slot32) (d3_slot, a slot the store must
// answer): 1 with its value at v, else 0 (v untouched: read the store).
@span(addr20, 20, slot32, 32, v, 32) fn d3pf_side_slot(addr20: u64, slot32: u64, v: u64) -> u64 {
    if d3pf_sd == 0 {
        return 0;
    }
    let hk = bufaddr(d3pf_hk);
    let hs = bufaddr(d3pf_hs);
    st_keccak256(addr20, 20, hk);
    st_keccak256(slot32, 32, hs);
    let b = bufaddr(d3pf_sv);
    let r = v3p_side_get(V3pKey.Slot, hk, hs, b);
    if r == 0 {
        return 0;
    }
    if r == 2 {
        rlp_copy_from(v, 32, 0, b, 136, 0, 32);
    } else {
        v3t_z32(v, 32, 0);
    }
    d3pf_xs = wadd(d3pf_xs, 1);
    return 1;
}

// In the mempool process, once: its own ring (the validator's is not this
// process's: store/uring.tl's ur_on), batches that warm v2's page cache,
// and none of the validator's side of the table.
@once fn d3pf_ainit() -> u64 {
    if d3pf_aready == 1 {
        return 0;
    }
    v2d_batch_open();
    v3p_warm = 1;
    v3p_sfirst = 0;
    d3pf_sd = 0;
    d3pf_aready = 1;
    return 0;
}

// 1 in the split mempool process with admission's reads ahead on: the
// prefetch on, and the side table up unless they feed this process's epoch
// cache alone (TL_V3_PF_ADM=2).
fn d3pf_amay() -> u64 {
    d3_init();
    d3pf_init();
    if d3pf_on == 0 || d3pf_on == 3 || d3pf_on == 4 || d3pf_on == 8 {
        return 0;
    }
    if d3pf_adm != 2 && v3p_side == 0 {
        return 0;
    }
    return d3_rd();
}

// node/rpc_pool.tl's pl_admit, once transaction t's sender a20 is known
// (its rpc_acct_known, node/rpc_state_disk3.tl): its keys join the list of
// the transactions admitted since the last flush, read ahead into the side
// table together (d3pf_aflush: one view, one hash batch and one page read
// for up to D3PF_ATX transactions; a batch per transaction pinned a view,
// set up the delta layers' union and read a few keys each time: ~24 us of
// the mempool process's ~37 per transaction on the bench box). A prefetch
// never changes a result, only when a read happens, so it may land after
// the transaction reached the validator (its miss then reads, as before).
const D3PF_ATX = 256;              // transactions a flush reads ahead at most
var d3pf_apend: u64;               // transactions in the list since the last flush
@span(a20, 20) fn d3pf_admit(t: u64, a20: u64) -> u64 {
    if d3pf_amay() == 0 {
        return 0;
    }
    if v3k_n >= D3PF_FLUSH || d3pf_apend >= D3PF_ATX {
        d3pf_aflush();
    }
    v3k_nres = 1;
    if v3k_from_tx(t, a20) == 1 {
        // an expiring nonce: its seen[h] is new, so absent (the resident
        // seen set answers only hashes it holds, node/state_disk3_hot.tl):
        // read ahead too (the ring slots stay resident)
        let h = bufaddr(d3pf_h);
        if v3k_exph(t, a20, h) == 1 {
            v3k_map(v3k_nonce(), h, 32, V3K_NONCE_SEEN);
        }
    }
    d3pf_apend = wadd(d3pf_apend, 1);
    return 0;
}

// The transactions admitted since the last flush read ahead (node/spv.tl's
// mempool loop after each intake slice, and d3pf_admit when the list is
// full): the keys read.
fn d3pf_aflush() -> u64 {
    if d3pf_apend == 0 {
        return 0;
    }
    d3pf_apend = 0;
    let m = d3pf_admit_list();
    v3k_reset();
    return m;
}

// v3k's list read ahead in the mempool process: keys the table holds
// dropped, each slot's owner account added, one batch at this process's
// view, its answers into the side table. The keys read.
fn d3pf_admit_list() -> u64 {
    if d3pf_amay() == 0 {
        return 0;
    }
    d3pf_ainit();
    // the validator's epoch before the view (an entry never carries an
    // epoch newer than the view it was read at)
    let e0 = v3p_vepoch();
    if d3r_inblk == 0 {
        d3r_pin();
    }
    sd2r_begin();
    v3p_reset();
    d3pf_atx = wadd(d3pf_atx, 1);
    // eviction's sequence before the residency probes, for the miss rule
    // the batch's answers are put into the epoch's cache under
    // (node/state_disk3_rd.tl d3r_batch_fill)
    d3r_probe(1);
    let ra = bufaddr(d3pf_ra);
    let z = bufaddr(d3pf_v);
    let i = 0;
    while i < v3k_n && i < V3K_CAP fuel V3K_CAP {
        let e = v3k_ep(i);
        let addr = mpt_sl(e, V3K_E, 8, 20);
        d3pf_akeys = wadd(d3pf_akeys, 1);
        if pf_r64(e, V3K_E, 0) == 1 {
            if v3t_rd_a(addr, ra, d3r_ev) != 0 {
                d3pf_ares = wadd(d3pf_ares, 1);
            } else {
                v3p_acct(addr);
            }
        } else {
            let slot = mpt_sl(e, V3K_E, 32, 32);
            if v3t_rd_s(addr, slot, mpt_sl(ra, 128, 0, 32), d3r_ev) != 0 {
                d3pf_ares = wadd(d3pf_ares, 1);
            } else {
                // its owner too, as d3_slot fills it first (later in the list)
                v3t_z32(z, 32, 0);
                v3k_add(1, addr, z);
                v3p_slotk(addr, slot);
            }
        }
        i = i + 1;
    }
    let m = v3p_count();
    if m > 0 {
        v3p_run();
        d3pf_aread = wadd(d3pf_aread, m);
        // a page freed under the view (a merge the node adopted since):
        // its keys carry V3P_BAD and are not put
        if v2_rd_bad() != 0 {
            d3pf_abad = wadd(d3pf_abad, 1);
        }
        // this process's own reads of these keys: from the epoch's cache
        // (W4's admission reads a slice ahead before it validates it)
        d3r_batch_fill();
        v2_rd_clear();
        if d3pf_adm != 2 {
            v3p_side_put(e0, v3p_view_top());
        }
    }
    if d3pf_on >= 2 && (d3pf_atx <= 16 || d3pf_atx % 4096 == 0) {
        d3pf_aline();
    }
    return m;
}

fn d3pf_aline() -> u64 {
    d3_say(bufaddr(d3pf_am), 32);
    put_num(d3pf_atx);
    d3_say(bufaddr(d3pf_m1), 8);
    put_num(d3pf_akeys);
    d3_say(bufaddr(d3pf_am1), 16);
    put_num(d3pf_ares);
    d3_say(bufaddr(d3pf_am2), 8);
    put_num(d3pf_aread);
    d3_say(bufaddr(d3pf_m5), 8);
    put_num(v3p_pfstat(3));
    d3_say(bufaddr(d3pf_m6), 8);
    put_num(v3p_pfstat(6));
    d3_say(bufaddr(d3pf_am3), 8);
    put_num(v3p_sstat(0));
    d3_say(bufaddr(d3pf_am4), 8);
    put_num(d3pf_abad);
    d3_say(bufaddr(d3pf_m8), 8);
    // the mempool process writes little else (node/spv.tl flushes before
    // it forks, so nothing is written twice)
    return flush();
}

// Counters of the side table's use: 0 execution-time account misses it
// answered, 1 slots, 2 admission batches, 3 keys admission derived, 4 of
// them resident, 5 keys admission read.
@total fn d3pf_sstat(i: u64) -> u64 {
    if i == 0 {
        return d3pf_xa;
    }
    if i == 1 {
        return d3pf_xs;
    }
    if i == 2 {
        return d3pf_atx;
    }
    if i == 3 {
        return d3pf_akeys;
    }
    if i == 4 {
        return d3pf_ares;
    }
    return d3pf_aread;
}


// --- a forked child's block-begin read ahead (TL_D3_KPF) -------------------------
// The build child and the streamed verify's child (node/state_disk3_kid.tl;
// not a verifier worker, which runs a share of the block) is a forked reader: it never fills the table, and
// its block began with no read ahead (the validator's d3_prefetch fills the
// table, which a reader may not). So at its block's begin it derives the
// block's keys as d3pf_txs does (the nonce ring and seen keys aside: the
// table and node/state_disk3_rds.tl answer them), drops the ones its overlay
// (the path's base) answers or the table holds at its pinned epoch, reads
// the rest in one store/v3_pf.tl batch at its own view (its own io_uring
// ring: one keccak batch, each page once) and puts the answers into its
// epoch's cache when the miss rule holds for the batch (node/state_disk3_rd.tl
// d3r_batch_fill, admission's rule), each one logged for the validator's
// fold (d3c_lg_a / d3c_lg_s). A read ahead changes when a read happens,
// never what it answers.

@once fn d3pf_rinit() -> u64 {
    if d3pf_rready == 1 {
        return 0;
    }
    v3p_init();
    v3k_init();
    d3pf_bufs();
    v2d_batch_open();
    d3pf_rready = 1;
    return 0;
}

// Transactions k0..n of the block whose first pool slot is t0 (the build
// child: all at its begin; the streamed verify's child: each batch as its
// parts place it, d3pf_rd_grow).
@span(coinbase, 20) fn d3pf_rd_txs(t0: u64, k0: u64, n: u64, senders: u64, need: u64, coinbase: u64) -> u64 {
    d3pf_rinit();
    // its pages stay out of v2's page cache (the validator's pages, copied
    // on write here) and the side table is asked key by key at a miss
    v3p_warm = 0;
    v3p_sfirst = 0;
    d3pf_kblk = wadd(d3pf_kblk, 1);
    v3k_nres = 1;
    v3k_reset();
    v3k_block_fees(coinbase, v3k_c20(0x20c00000, 0));
    let k = k0;
    while k < n && k < 65536 fuel 65536 {
        if need == 0 || pf_r8(d3pf_need(need, k), 1, 0) == 0 {
            v3k_from_tx(wadd(t0, k), d3pf_snd(senders, k));
        }
        if v3k_n >= D3PF_FLUSH {
            d3pf_rd_list();
            v3k_reset();
        }
        k = k + 1;
    }
    if v3k_n + 512 > V3K_CAP {
        d3pf_rd_list();
        v3k_reset();
    }
    v3k_block_accounts();
    d3pf_rd_list();
    v3k_reset();
    return 0;
}

// The streamed verify's child (node/vt_sx.tl through its disk3 glue; W7's,
// not on main yet, so nothing calls this until it lands):
// transactions k0..k1 of its block (first pool slot t0) just placed by
// node/import.tl imp_sx_grow, their senders set, read ahead as the build
// child reads its block at begin (its block opens with none). 0 in any
// other process.
@span(coinbase, 20) fn d3pf_rd_grow(t0: u64, k0: u64, k1: u64, senders: u64, coinbase: u64) -> u64 {
    d3_init();
    d3pf_init();
    if d3pf_kpf == 0 || d3r_on != 1 || d3c_kid != 1 || senders == 0 || k1 > 65536 || k0 >= k1 {
        return 0;
    }
    return d3pf_rd_txs(t0, k0, k1, senders, 0, coinbase);
}

// v3k's list read ahead in a forked child (as d3pf_admit_list, inside its
// block, nothing put into the side table): the keys read.
fn d3pf_rd_list() -> u64 {
    if d3r_on == 0 || d3r_inblk == 0 {
        return 0;
    }
    sd2r_begin();
    v3p_reset();
    d3r_probe(1);
    let ra = bufaddr(d3pf_ra);
    let z = bufaddr(d3pf_v);
    v3t_z32(z, 32, 0);
    let i = 0;
    while i < v3k_n && i < V3K_CAP fuel V3K_CAP {
        let e = v3k_ep(i);
        let addr = mpt_sl(e, V3K_E, 8, 20);
        let slot = mpt_sl(e, V3K_E, 32, 32);
        d3pf_kkeys = wadd(d3pf_kkeys, 1);
        if pf_r64(e, V3K_E, 0) == 1 {
            if d3r_held(addr, slot, 0) == 1 || v3t_rd_a(addr, ra, d3r_ev) != 0 {
                d3pf_kheld = wadd(d3pf_kheld, 1);
            } else {
                v3p_acct(addr);
            }
        } else if d3r_held(addr, slot, 1) == 1 || v3t_rd_s(addr, slot, mpt_sl(ra, 128, 0, 32), d3r_ev) != 0 {
            d3pf_kheld = wadd(d3pf_kheld, 1);
        } else {
            v3t_z32(z, 32, 0);
            v3k_add(1, addr, z);
            v3p_slotk(addr, slot);
        }
        i = i + 1;
    }
    let m = v3p_count();
    if m > 0 {
        v3p_run();
        d3pf_kread = wadd(d3pf_kread, m);
        d3r_batch_fill();
        v2_rd_clear();
    }
    return m;
}

// The child's read-ahead counters: 0 blocks, 1 keys, 2 held, 3 read.
@total fn d3pf_kstat(i: u64) -> u64 {
    if i == 0 {
        return d3pf_kblk;
    }
    if i == 1 {
        return d3pf_kkeys;
    }
    if i == 2 {
        return d3pf_kheld;
    }
    return d3pf_kread;
}
