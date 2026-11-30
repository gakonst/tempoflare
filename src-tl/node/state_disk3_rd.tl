// state_disk3_rd.tl: STATE_FILES=disk3 in the split mempool process
// (TL_SPLITVAL, node/spv.tl: st_fork_rd 3 there), prefix d3r_
// (docs/engine/disk3.md 3.1). That process admits transactions on the
// finalized tip: it reads the record table's COMMITTED values through
// store/v3_rt.tl's forked-reader protocol (v3t_rd_a / v3t_rd_s: a seqlock
// per entry, a stamp per committed value, a pinned epoch), and what the
// table does not hold from the store through the v2 reader slot the node
// reserved at open (node/state_disk2_rd.tl's sd2r_*, a view of the
// finalized layers only, moved to the node's newest whenever the pinned
// epoch moves, so a miss reads the committed state at that epoch exactly).
// It never inserts into the table and never writes shared memory: the
// blocks it opens (node/rpc_pool.tl pl_exec, eth_call) write into a
// private overlay here (accounts, slots and codes, with a journal for
// checkpoints), which bk_state_abort clears. Committing one halts (93).
//
// So the mempool process replays nothing: node/spv.tl's state stream
// carries only the committed blocks (op 6, rpc_after_block; ovl_mirror2
// here), which the node posts after the table committed them
// (node/voter.tl vt_fin_ovl: ovl_commit, then vt_committed), so the pool
// sees each block's state. Views: each block (and each read outside one)
// pins the newest epoch; a read whose value is newer than the pinned view
// pins the newer one, so every value read is the committed value at the
// view it was read at, and views only move forward (a block's reads may
// straddle two finalized tips, as the Rust pool's validation reads the
// latest state).
//
// A store read is cached for the pinned epoch (d3r_ca, d3r_cs: direct
// mapped, private): a value read at epoch E is the committed value at E,
// so it answers again while the view is E (admission of a block's worth of
// transactions between two commits reads the same senders, fee tokens and
// balances); a newer view misses the tag and reads again. Resident values
// are not cached (the table is as cheap).
//
// has_storage over private writes that zeroed stored slots answers 1
// (storage left) without listing the store's slots (d3r_n_hs1 counts it):
// only admission's simulated CREATEs ask it. A forked build child
// (node/state_disk3_kid.tl) needs the exact answer (a wrong CREATE outcome
// is an invalid block), so it stops there instead (exit 82: the validator
// builds in its own process).
//
// The build child's base layer (d3r_base_*): the writes of the path from
// the committed head to the block it builds on, preloaded into the overlay
// before its block opens, without a journal. A record's written word is 1
// for the base's, 3 once the block wrote it (bit 1: ovl_dump's records);
// a block's end (abort, begin) undoes its journal and drops the records it
// made, so the base stays. Every record the base holds was made before any
// of the block's, so no probe chain of a base record runs through a cell a
// block's record took, and dropping those cells keeps the base findable.
//
// Read records and found-slot handles (a claimed child, d3c_kid, inside
// its block; TL_D3R_RREC=0 off): a read of a key the overlay does not hold
// makes its record there, unwritten, holding the committed value it read
// (written word bit 2, an account's stored-storage mark in bits 8-15), and
// a slot read leaves that record's handle in if_shint (store/v3_rt.tl
// V3T_HK_R, stamped with d3r_hg, the overlay's generation). exec keeps it
// with its own entry and hands it back at the write-back (exec/tempo.tl
// tp_bat_flush), so d3r_sstore writes the record with no probe of the
// overlay and no committed read (the table, the epoch's cache or the store
// again: the block's end is cold), and d3r_set_account reads an account the
// block read from its record. A handle is taken only when its record is
// still the overlay's record of the same key (a live index, the key
// compared), else the key is found as before. Why a cached committed value
// holds for the block: the child reads committed values only of keys its
// base does not hold, and while it is armed nothing but its path's slots
// commits (each of whose keys the base holds), so such a key has the same
// committed value at every epoch the child can pin (node/state_disk3_kid.tl
// "Soundness"). Reads make records only while the block keeps its room for
// writes (D3R_ARES accounts, D3R_SRES slots past them), so a block that fit
// before still fits.
//
// Exits: 93 a commit, a root or an overlay move here; 95 the overlay
// full; 98 no view after D3R_TRIES (node/state_disk2_rd.tl's).

@deterministic;

const D3R_AE = 160;          // account: addr (24) | 24 written | 32 exists | 40 nonce | 48 balance | 80 code hash | 112 cc | 144 wipe | 152 its cell
const D3R_SE = 112;          // slot: addr (24) | 24 slot | 56 written | 64 write position | 72 value | 104 its cell
const D3R_AN = 262144;       // records at most (a base sizes the index for itself: d3r_base_begin)
const D3R_SN = 1048576;
const D3R_AB = 41943040;     // D3R_AN * D3R_AE (private, touched only as far as used)
const D3R_SB = 117440512;    // D3R_SN * D3R_SE
const D3R_ACAP = 524288;     // index cells at most (powers of two; each page a base touches is a fault)
const D3R_SCAP = 2097152;
const D3R_AIXB = 4194304;
const D3R_SIXB = 16777216;
const D3R_ACAP0 = 131072;    // the index without a base (the mempool process): 65,536 accounts,
const D3R_SCAP0 = 524288;    // 262,144 slots, as before the base had its own room
const D3R_ARES = 32768;      // records a base leaves for the block: half of the old index's
const D3R_SRES = 131072;
const D3R_JE = 160;          // journal: kind (1 account, 2 slot) | record | its bytes from 24 (128)
const D3R_JN = 1048576;
const D3R_JB = 167772160;
const D3R_CC = 4096;         // codes set here: hash 32 | offset | length
const D3R_CE = 48;
const D3R_CEB = 196608;
const D3R_CBYTES = 268435456;
const D3R_CODE_CAP = 16777216;
const D3R_RB = 16777224;     // D3R_CODE_CAP + 8
const D3R_TRIES = 1000000;
const D3R_CAN = 16384;       // cached accounts: addr (24) | epoch + 1 | out (128) = 160
const D3R_CAE = 160;
const D3R_CAB = 2621440;
const D3R_CSN = 65536;       // cached slots: addr (24) | slot 32 | epoch + 1 | value 32 = 96
const D3R_CSE = 96;
const D3R_CSB = 6291456;

var d3r_on: u64;             // 1: this process reads as a forked reader
var d3r_ev: u64;             // the pinned epoch
var d3r_vev: u64;            // the epoch the store view was moved at, + 1 (0 none)
// TL_D3R_LAG=1 (with the stager): misses from a store view behind the table,
// no wait on the stager at a pin (store/v3_rt.tl v3t_rd_lag_ok)
var d3r_lag: u64;
var d3r_vd: u64;             // the view holds every block up to this epoch
var d3r_vu: u64;             // and none past this one (while no adoption moved it)
var d3r_vad: u64;            // v2e_adoptions() when it was taken (sd2r_begin moves it after one)
var d3r_s0: u64;             // eviction's sequence before the current probe
var d3r_kslot: u64;          // the current read: 1 a slot, 0 an account
var d3r_n_wait: u64;         // pins that waited for the stager
var d3r_n_lag: u64;          // misses answered from a view behind the pinned epoch
var d3r_k_lag: [u8; 16] = "TL_D3R_LAG=";
var d3r_n_pin: u64;          // pins (a line of the counters every 262144)
var d3r_m: [u8; 24] = "state_disk3: rd lag=";
var d3r_m1: [u8; 8] = " pins=";
var d3r_m2: [u8; 8] = " reads=";
var d3r_m3: [u8; 8] = " misses=";
var d3r_m4: [u8; 8] = " repins=";
var d3r_m5: [u8; 8] = " waits=";
var d3r_m6: [u8; 8] = " lagged=";
var d3r_m7: [u8; 8] = " ahead=";
var d3r_m8: [u8; 16] = " pinwait_ms=";
// Admission's batched reads ahead (node/state_disk3_pfb.tl d3pf_admit_list,
// d3r_batch_fill): keys whose answers went into the epoch's cache, and
// batches whose answers did not (the miss rule failed for the batch).
var d3r_n_bfill: u64;
var d3r_n_bfail: u64;
// TL_D3R_CCHK (tests): 1 every answer the epoch's cache gives is read from
// the store too, at the same pinned epoch under the miss rule, and a
// difference halts (75); 2 also the canary (d3r_batch_fill puts every
// slot's value with its low bit flipped).
var d3r_cchk: u64;
var d3r_k_cchk: [u8; 16] = "TL_D3R_CCHK=";
// Every forked reader (the split mempool process, node/state_disk3.tl d3_rd
// sets d3r_mp; the build child, state_disk3_kid.tl; verifier workers,
// state_disk3_par.tl; xe's readers): with TL_D3R_SCAN=1 (default; 0 off)
// its store view keeps no union of the layers (store/v2_delta.tl
// v2l_rd_scan): its misses search the layers one by one, and moving the
// view no longer merges each new layer's every entry into a union (13% of
// the mempool process's CPU at 150k offered). A child's claim took the
// view with the union rebuilt from every layer since the last merge
// (v2lu_rebuild: its finalized layers are fewer than the validator's
// view it inherited), quadratic in the layers: 0.2-463 ms a claim.
var d3r_mp: u64;
var d3r_scan: u64;
var d3r_k_scan: [u8; 16] = "TL_D3R_SCAN=";
var d3r_m_cchk: [u8; 48] = "state_disk3: rd cache answer differs, kind ";
var d3r_fo: [u8; 128];
var d3r_fv: [u8; 32];
var d3r_inblk: u64;
var d3r_bon: u64;            // 1: the overlay holds a base layer (the build child's preload)
var d3r_ban: u64;            // its account records
var d3r_bsn: u64;            // its slot records
var d3r_ixcap: [u64; 2];     // the index's cells in use, accounts and slots (powers of two, D3R_ACAP0 and D3R_SCAP0 until a base sizes them)
var d3r_wp: u64;
var d3r_ab: u64;
var d3r_sb: u64;
// The overlay's index and the store-read caches are homed by store/v3_rt.tl's
// keyed hash (v3t_ahash, v3t_shash), so their layout follows its key.
@keyed(v3t_k0) var d3r_aix: u64;
@keyed(v3t_k0) var d3r_six: u64;
var d3r_jb: u64;
var d3r_cent: u64;
var d3r_cb: u64;
var d3r_rb: u64;             // a store code read
@keyed(v3t_k0) var d3r_ca: u64;
@keyed(v3t_k0) var d3r_cs: u64;
var d3r_n_chit: u64;         // store reads the epoch's cache answered
var d3r_an: u64;
var d3r_sn: u64;
var d3r_jn: u64;
var d3r_cn: u64;
var d3r_cbn: u64;
var d3r_out: [u8; 128];
var d3r_out2: [u8; 128];
var d3r_v2a: [u8; 136];
var d3r_sv: [u8; 32];
var d3r_sv2: [u8; 32];
var d3r_ch: [u8; 32];
// counters
var d3r_n_reads: u64;
var d3r_n_miss: u64;
var d3r_n_repin: u64;
var d3r_n_torn: u64;
var d3r_n_hs1: u64;
var d3r_n_side: u64;         // a forked child's misses the side table answered (d3r_side)
var d3r_rrk: u64;            // TL_D3R_RREC: read records and handles (default 1)
var d3r_k_rrec: [u8; 16] = "TL_D3R_RREC=";
var d3r_hg: u64;             // the overlay's generation: one more whenever its block records are dropped
var d3r_n_hd: u64;           // handles a write took
var d3r_n_hm: u64;           // handles a write was given and refused
var d3r_n_rrs: u64;          // committed values a slot record took at a read
var d3r_n_rra: u64;          // and an account record

@total fn d3r_is() -> u64 {
    return d3r_on;
}

// Handle counters: 0 taken by a write, 1 refused, 2 slot reads cached in
// their record, 3 account reads.
@total fn d3r_hstat(i: u64) -> u64 {
    if i == 0 {
        return d3r_n_hd;
    }
    if i == 1 {
        return d3r_n_hm;
    }
    if i == 2 {
        return d3r_n_rrs;
    }
    return d3r_n_rra;
}

// Counters: 0 reads, 1 store reads, 2 views pinned again, 3 torn copies,
// 4 has_storage answered 1 over zeroed slots, 5 store reads the cache
// answered, 6 pins that waited for the stager, 7 misses answered from a
// view behind the pinned epoch (TL_D3R_LAG).
@total fn d3r_stat(i: u64) -> u64 {
    if i == 0 {
        return d3r_n_reads;
    }
    if i == 1 {
        return d3r_n_miss;
    }
    if i == 2 {
        return d3r_n_repin;
    }
    if i == 3 {
        return d3r_n_torn;
    }
    if i == 5 {
        return d3r_n_chit;
    }
    if i == 6 {
        return d3r_n_wait;
    }
    if i == 7 {
        return d3r_n_lag;
    }
    if i == 8 {
        return d3r_n_bfill;
    }
    if i == 9 {
        return d3r_n_bfail;
    }
    return d3r_n_hs1;
}

// --- the mode ---------------------------------------------------------------------

// The newest committed epoch pinned, the store view moved to it when it
// moved (after reading it, so the view holds every block it committed).
fn d3r_pin() -> u64 {
    let ev = v3t_rd_epoch();
    d3r_ev = ev;
    d3r_n_pin = wadd(d3r_n_pin, 1);
    if (d3r_n_pin & 262143) == 0 {
        d3r_line();
    }
    if d3r_lag == 1 {
        // no wait: the view moves on only to what the stager finalized
        d3r_lag_view(0);
        return ev;
    }
    if d3r_vev != wadd(ev, 1) {
        // the stager's store at ev before a view of it (node/state_disk3_stx.tl)
        if d3x_on == 1 && d3x_done() < ev {
            d3r_n_wait = wadd(d3r_n_wait, 1);
        }
        d3x_pin_wait(ev);
        sd2r_advance();
        d3r_vev = wadd(ev, 1);
    }
    return ev;
}

// "state_disk3: rd lag= pins= reads= misses= repins= waits= lagged=
// ahead= pinwait_ms=" (the mempool process's own line, every 262144 pins:
// waits are pins that waited for the stager, lagged the misses a view
// behind the pinned epoch answered, pinwait_ms the ms those waits took,
// node/state_disk3_stx.tl d3x_pin_wait).
fn d3r_line() -> u64 {
    d3_say(bufaddr(d3r_m), 24);
    put_num(d3r_lag);
    d3_say(bufaddr(d3r_m1), 8);
    put_num(d3r_n_pin);
    d3_say(bufaddr(d3r_m2), 8);
    put_num(d3r_n_reads);
    d3_say(bufaddr(d3r_m3), 8);
    put_num(d3r_n_miss);
    d3_say(bufaddr(d3r_m4), 8);
    put_num(d3r_n_repin);
    d3_say(bufaddr(d3r_m5), 8);
    put_num(d3r_n_wait);
    d3_say(bufaddr(d3r_m6), 8);
    put_num(d3r_n_lag);
    d3_say(bufaddr(d3r_m7), 8);
    put_num(d3r_n_bfill);
    d3_say(bufaddr(d3r_m8), 16);
    put_num(d3x_pwns / 1000000);
    put(10);
    return flush();
}

// TL_D3R_LAG: the store view moved on to the stager's newest when it
// finalized past the view (or a merge was adopted since), after waiting until
// it finalized need (0: never waits; a miss's rule asks for more only after
// eviction's limit passed the view or a wipe committed past it).
fn d3r_lag_view(need: u64) -> u64 {
    if d3x_done() < need {
        d3r_n_wait = wadd(d3r_n_wait, 1);
        d3x_pin_wait(need);
    }
    let d = d3x_done();
    if d3r_vev != 0 && d == d3r_vd && v2e_adoptions() == d3r_vad {
        return 0;
    }
    d3r_vad = v2e_adoptions();
    sd2r_advance();
    d3r_vd = d;
    d3r_vu = d3x_started();
    d3r_vev = 1;
    return 0;
}

// A store read at the view taken for ev holds: the store's epoch still ev
// (store/v3_rt.tl), or with the stager its started epoch
// (node/state_disk3_stx.tl).
// TL_D3R_SXOWN: the stager may rewrite any bank under this process, so
// a read through one must not hold (exit 98).
fn d3r_nobank() -> u64 {
    if d3_sxown == 1 && v2sx_inbank() == 1 {
        exit(98);
    }
    return 0;
}

fn d3r_miss_ok(ev: u64) -> u64 {
    d3r_nobank();
    if d3r_lag == 1 {
        let u = d3r_vu;
        if v2e_adoptions() != d3r_vad {
            // an adoption since the view: sd2r_begin may have moved it on
            u = d3x_started();
        }
        if v3t_rd_lag_ok(ev, d3r_vd, u, d3r_s0, d3r_kslot) == 1 {
            if d3r_vd < ev {
                d3r_n_lag = wadd(d3r_n_lag, 1);
            }
            return 1;
        }
        return 0;
    }
    if d3x_on == 1 {
        return d3x_miss_ok(ev);
    }
    return v3t_rd_miss_ok(ev);
}

// TL_D3R_LAG: before a probe whose miss the store may answer (eviction's
// sequence, store/v3_rt.tl v3t_rd_evseq), k 1 a slot, 0 an account.
fn d3r_probe(k: u64) -> u64 {
    if d3r_lag == 1 {
        d3r_kslot = k;
        d3r_s0 = v3t_rd_evseq();
    }
    return 0;
}

// TL_D3R_LAG: the view at the pinned epoch exactly (waits for the stager;
// pins newer when the view holds a block past it), for a store read no lag
// rule covers (has_storage's stored storage root).
fn d3r_exact() -> u64 {
    if d3r_lag != 1 {
        return 0;
    }
    let t = 0;
    while t < D3R_TRIES fuel D3R_TRIES {
        d3r_lag_view(d3r_ev);
        if d3r_vu <= d3r_ev && v2e_adoptions() == d3r_vad {
            return 0;
        }
        d3r_n_repin = wadd(d3r_n_repin, 1);
        d3r_ev = v3t_rd_epoch();
        t = t + 1;
    }
    exit(98);
    return 0;
}

// Its private overlay, mapped once (in this process only).
var d3r_ready: u64;

@once fn d3r_init() -> u64 {
    if d3r_ready == 1 {
        return 0;
    }
    d3r_ab = mpt_block(D3R_AB, 1);
    d3r_sb = mpt_block(D3R_SB, 1);
    d3r_aix = mpt_block(D3R_AIXB, 1);
    d3r_six = mpt_block(D3R_SIXB, 1);
    d3r_jb = mpt_block(D3R_JB, 1);
    d3r_cent = mpt_block(D3R_CEB, 1);
    d3r_cb = mpt_block(D3R_CBYTES, 1);
    d3r_rb = mpt_block(D3R_RB, 1);
    d3r_ca = mpt_block(D3R_CAB, 1);
    d3r_cs = mpt_block(D3R_CSB, 1);
    d3r_ixcap[0] = D3R_ACAP0;
    d3r_ixcap[1] = D3R_SCAP0;
    d3r_ready = 1;
    return 0;
}

// This process becomes a reader over the v2 slot the node reserved
// (slot: v2e_reserve's id + 1), at its first state call.
fn d3r_start(slot: u64) -> u64 {
    if d3r_on == 1 {
        return 0;
    }
    v2e_finonly = 1;
    if d3s_env(bufaddr(d3r_k_scan), 12, d3_env_read(), 1) != 0 {
        d3r_scan = v2l_rd_scan();
    }
    // TL_D3R_SXOWN=1: this slot reads no shared index bank, so the stager
    // leaves its pin out of the bank rule (node/state_disk3_stx.tl
    // d3x_sx_min) and an idle mempool process holding an old generation
    // no longer stops the banks from filling. An index inherited from the
    // node that is a bank's (the stager may have rewritten it since) is
    // loaded again here, before any read: nothing in this process read the
    // store before its first state call.
    if d3_sxown == 1 {
        v2sx_refuse();
    }
    sd2r_start(slot);
    if d3_sxown == 1 && v2sx_inbank() == 1 && v2sx_canary != 3 {
        v2e_rgen = V2_NONE;
        sd2r_advance();
        d3r_nobank();
    }
    d3r_init();
    d3r_on = 1;
    d3r_vev = 0;
    d3r_lag = 0;
    if d3x_on == 1 {
        d3r_lag = d3s_env(bufaddr(d3r_k_lag), 11, d3_env_read(), 0);
    }
    d3r_cchk = d3s_env(bufaddr(d3r_k_cchk), 12, d3_env_read(), 0);
    d3r_rrk = d3s_env(bufaddr(d3r_k_rrec), 12, d3_env_read(), 1);
    d3r_pin();
    return 0;
}

// --- private records --------------------------------------------------------------

@span(return, D3R_AE) fn d3r_a(i: u64) -> u64 {
    if d3r_ab == 0 || i == 0 || i > D3R_AN {
        exit(95);
    }
    return mpt_sl(d3r_ab, D3R_AB, (i - 1) * D3R_AE, D3R_AE);
}

@span(return, D3R_SE) fn d3r_s(i: u64) -> u64 {
    if d3r_sb == 0 || i == 0 || i > D3R_SN {
        exit(95);
    }
    return mpt_sl(d3r_sb, D3R_SB, (i - 1) * D3R_SE, D3R_SE);
}

@span(return, 8) fn d3r_aixc(h: u64) -> u64 {
    if d3r_aix == 0 {
        exit(95);
    }
    return mpt_sl(d3r_aix, D3R_AIXB, (h & wsub(d3r_ixcap[0], 1) & (D3R_ACAP - 1)) * 8, 8);
}

@span(return, 8) fn d3r_sixc(h: u64) -> u64 {
    if d3r_six == 0 {
        exit(95);
    }
    return mpt_sl(d3r_six, D3R_SIXB, (h & wsub(d3r_ixcap[1], 1) & (D3R_SCAP - 1)) * 8, 8);
}

@span(return, D3R_JE) fn d3r_j(i: u64) -> u64 {
    if d3r_jb == 0 || i >= D3R_JN {
        exit(95);
    }
    return mpt_sl(d3r_jb, D3R_JB, i * D3R_JE, D3R_JE);
}

// The record of addr, or 0 (with mk 1: made, unwritten, when missing).
@span(addr, 20) fn d3r_afind(addr: u64, mk: u64) -> u64 {
    let h = v3t_ahash(addr);
    let n = 0;
    while n < D3R_ACAP fuel D3R_ACAP {
        let c = d3r_aixc(wadd(h, n));
        let r = v3t_r(c, 8, 0);
        if r == 0 {
            if mk == 0 {
                return 0;
            }
            if d3r_an >= d3r_ixcap[0] / 2 || d3r_an >= D3R_AN {
                return d3_die(95);
            }
            d3r_an = wadd(d3r_an, 1);
            let p = d3r_a(d3r_an);
            pf_zero(p, D3R_AE);
            v3t_aset(p, D3R_AE, 0, addr);
            v3t_w(p, D3R_AE, 152, wadd(h, n) & wsub(d3r_ixcap[0], 1));
            v3t_w(c, 8, 0, d3r_an);
            return d3r_an;
        }
        if v3t_aeq(d3r_a(r), D3R_AE, 0, addr) == 1 {
            return r;
        }
        n = n + 1;
    }
    return d3_die(95);
}

@span(addr, 20, slot, 32) fn d3r_sfind(addr: u64, slot: u64, mk: u64) -> u64 {
    let h = v3t_shash(addr, slot);
    let n = 0;
    while n < D3R_SCAP fuel D3R_SCAP {
        let c = d3r_sixc(wadd(h, n));
        let r = v3t_r(c, 8, 0);
        if r == 0 {
            if mk == 0 {
                return 0;
            }
            if d3r_sn >= d3r_ixcap[1] / 2 || d3r_sn >= D3R_SN {
                return d3_die(95);
            }
            d3r_sn = wadd(d3r_sn, 1);
            let p = d3r_s(d3r_sn);
            pf_zero(p, D3R_SE);
            v3t_aset(p, D3R_SE, 0, addr);
            v3t_cp32(p, D3R_SE, 24, slot, 32, 0);
            v3t_w(p, D3R_SE, 104, wadd(h, n) & wsub(d3r_ixcap[1], 1));
            v3t_w(c, 8, 0, d3r_sn);
            return d3r_sn;
        }
        let q = d3r_s(r);
        if v3t_eq32(q, D3R_SE, 24, slot, 32, 0) == 1 && v3t_aeq(q, D3R_SE, 0, addr) == 1 {
            return r;
        }
        n = n + 1;
    }
    return d3_die(95);
}

// The overlay emptied (a block's end); with a base layer, back to the base.
// The codes set here go with it: only the block's records name them (a
// base's codes are in the node's shared cache, node/state_disk3_kid.tl).
fn d3r_clear() -> u64 {
    d3r_cn = 0;
    d3r_cbn = 0;
    d3r_hg = wadd(d3r_hg, 1);
    if d3r_bon == 1 {
        return d3r_to_base();
    }
    let i = 1;
    while i <= d3r_an && i <= D3R_AN fuel D3R_AN {
        v3t_w(d3r_aixc(v3t_r(d3r_a(i), D3R_AE, 152)), 8, 0, 0);
        i = i + 1;
    }
    i = 1;
    while i <= d3r_sn && i <= D3R_SN fuel D3R_SN {
        v3t_w(d3r_sixc(v3t_r(d3r_s(i), D3R_SE, 104)), 8, 0, 0);
        i = i + 1;
    }
    d3r_an = 0;
    d3r_sn = 0;
    d3r_jn = 0;
    return 0;
}

// The block's writes undone (its journal, newest first) down to cp.
fn d3r_undo_to(cp: u64) -> u64 {
    let n = 0;
    while d3r_jn > cp && n < D3R_JN fuel D3R_JN {
        d3r_jn = d3r_jn - 1;
        let j = d3r_j(d3r_jn);
        let r = v3t_r(j, D3R_JE, 8);
        if v3t_r(j, D3R_JE, 0) == 1 {
            rlp_copy_from(d3r_a(r), D3R_AE, 24, j, D3R_JE, 16, 128);
        } else {
            rlp_copy_from(d3r_s(r), D3R_SE, 24, j, D3R_JE, 16, 80);
        }
        n = n + 1;
    }
    return 0;
}

// The overlay back to its base layer: the block's writes undone, the records
// it made dropped (their cells: no base record's probe runs through them).
fn d3r_to_base() -> u64 {
    d3r_hg = wadd(d3r_hg, 1);
    d3r_undo_to(0);
    let k = 0;
    while k < D3R_AN fuel D3R_AN {
        let i = wadd(d3r_ban, wadd(k, 1));
        if i > d3r_an || i > D3R_AN {
            break;
        }
        v3t_w(d3r_aixc(v3t_r(d3r_a(i), D3R_AE, 152)), 8, 0, 0);
        k = k + 1;
    }
    let k2 = 0;
    while k2 < D3R_SN fuel D3R_SN {
        let i2 = wadd(d3r_bsn, wadd(k2, 1));
        if i2 > d3r_sn || i2 > D3R_SN {
            break;
        }
        v3t_w(d3r_sixc(v3t_r(d3r_s(i2), D3R_SE, 104)), 8, 0, 0);
        k2 = k2 + 1;
    }
    d3r_an = d3r_ban;
    d3r_sn = d3r_bsn;
    d3r_jn = 0;
    return 0;
}

// 1 when the overlay is read: a block is open, or a base layer is held.
@total fn d3r_ov() -> u64 {
    if d3r_inblk == 1 || d3r_bon == 1 {
        return 1;
    }
    return 0;
}

// --- a base layer (node/state_disk3_kid.tl d3c_preload, node/state_disk3_par.tl) -----

// The smallest power of two at least 2 * n, between lo and hi.
@total fn d3r_cap(n: u64, lo: u64, hi: u64) -> u64 {
    let c = lo;
    let i = 0;
    while c < hi && c / 2 < n && i < 64 fuel 64 {
        c = wmul(c, 2);
        i = i + 1;
    }
    return c;
}

// Started empty, outside any block, its index sized for a base of up to
// nops ops (each makes at most one record of each kind) plus the block's
// room (D3R_ARES accounts, D3R_SRES slots), at half load: the index the
// mempool process had for a base of up to 32,768 accounts and 131,072
// slots, up to 4 and 16 MiB of cells for a path of whole blocks
// (verifier workers: node/state_disk3_par.tl). The cells are cleared
// under the old size first (d3r_clear walks the records' own cells).
fn d3r_base_begin(nops: u64) -> u64 {
    d3r_bon = 0;
    d3r_inblk = 0;
    d3r_clear();
    d3r_ixcap[0] = d3r_cap(wadd(nops, D3R_ARES), D3R_ACAP0, D3R_ACAP);
    d3r_ixcap[1] = d3r_cap(wadd(nops, D3R_SRES), D3R_SCAP0, D3R_SCAP);
    return 0;
}

// Room for one more base record of each kind, the block's room left: 1,
// or 0 (the base does not fit: exit 84 in the build child or a worker).
@total fn d3r_base_room() -> u64 {
    let al = d3r_ixcap[0] / 2;
    let sl = d3r_ixcap[1] / 2;
    if al > D3R_AN {
        al = D3R_AN;
    }
    if sl > D3R_SN {
        sl = D3R_SN;
    }
    if wadd(d3r_an, D3R_ARES) >= al || wadd(d3r_sn, D3R_SRES) >= sl {
        return 0;
    }
    return 1;
}

// Account addr deleted (absent; with wipe 1 its storage wiped from here on).
@span(addr, 20) fn d3r_base_del(addr: u64, wipe: u64) -> u64 {
    let r = d3r_afind(addr, 1);
    let p = d3r_a(r);
    v3t_w(p, D3R_AE, 24, 1);
    v3t_w(p, D3R_AE, 32, 0);
    v3t_w(p, D3R_AE, 40, 0);
    v3t_z32(p, D3R_AE, 48);
    v3t_cp32(p, D3R_AE, 80, bufaddr(d3_kempty), 32, 0);
    v3t_z32(p, D3R_AE, 112);
    if wipe == 1 {
        d3r_wp = wadd(d3r_wp, 1);
        v3t_w(p, D3R_AE, 144, d3r_wp);
    }
    return r;
}

// Account addr as it exists after the path (its wipe mark stays).
@span(addr, 20, bal, 32, ch, 32, cc, 32) fn d3r_base_put(addr: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    let r = d3r_afind(addr, 1);
    let p = d3r_a(r);
    v3t_w(p, D3R_AE, 24, 1);
    v3t_w(p, D3R_AE, 32, 1);
    v3t_w(p, D3R_AE, 40, nonce);
    v3t_cp32(p, D3R_AE, 48, bal, 32, 0);
    v3t_cp32(p, D3R_AE, 80, ch, 32, 0);
    v3t_cp32(p, D3R_AE, 112, cc, 32, 0);
    return r;
}

// Slot (addr, slot) as the path left it, written after every base wipe so far.
@span(addr, 20, slot, 32, v, 32) fn d3r_base_slot(addr: u64, slot: u64, v: u64) -> u64 {
    let r = d3r_sfind(addr, slot, 1);
    let p = d3r_s(r);
    d3r_wp = wadd(d3r_wp, 1);
    v3t_w(p, D3R_SE, 56, 1);
    v3t_w(p, D3R_SE, 64, d3r_wp);
    v3t_cp32(p, D3R_SE, 72, v, 32, 0);
    return r;
}

// The base done: kept from here on. Its last write position (a later write
// position is the block's).
fn d3r_base_end() -> u64 {
    d3r_ban = d3r_an;
    d3r_bsn = d3r_sn;
    d3r_jn = 0;
    d3r_bon = 1;
    return d3r_wp;
}

// Counts of the base: 0 accounts, 1 slots.
@total fn d3r_base_n(i: u64) -> u64 {
    if i == 0 {
        return d3r_ban;
    }
    return d3r_bsn;
}

// The block's own writes (records whose written word has bit 1) at o (cap
// bytes) in node/state_full.tl's write-set records: kind 4 (8 kind | 24
// address: 32 bytes) for each account it destroyed (its wipe past wp0, the
// base's last write position), first; then kind 3 (8 kind | 32 hash | 8
// length | the code padded to 8 bytes) for a code it set that the shared
// cache does not hold, before kind 1 for each account it wrote that exists
// (144: 8 kind | 24 address | 8 nonce | 8 exists | 32 balance | 32 code hash
// | 32 commitment); then kind 2 for each slot it wrote that reads its value
// (96: 8 kind | 24 address | 32 slot | 32 value; a slot written before the
// block's own destroy of its account reads zero, which the kind 4 gives).
// The bytes, or 18446744073709551615 when they do not fit (or an account
// the block left absent without destroying it, which no write call makes).
@span(o, cap) fn d3r_dump(o: u64, cap: u64, wp0: u64) -> u64 {
    let w = 0;
    let r = 1;
    while r <= d3r_an && r <= D3R_AN fuel D3R_AN {
        let pw = d3r_a(r);
        if (v3t_r(pw, D3R_AE, 24) & 2) == 2 && v3t_r(pw, D3R_AE, 144) > wp0 {
            if w > cap || cap - w < 32 {
                return 18446744073709551615;
            }
            pf_w64(o, cap, w, 4);
            rlp_copy_from(o, cap, wadd(w, 8), pw, D3R_AE, 0, 24);
            w = wadd(w, 32);
        }
        r = r + 1;
    }
    r = 1;
    while r <= d3r_an && r <= D3R_AN fuel D3R_AN {
        let p = d3r_a(r);
        if (v3t_r(p, D3R_AE, 24) & 2) == 2 {
            if v3t_r(p, D3R_AE, 32) == 0 {
                if v3t_r(p, D3R_AE, 144) <= wp0 {
                    return 18446744073709551615;
                }
            } else {
                let ch = mpt_sl(p, D3R_AE, 80, 32);
                if v3t_eq32(ch, 32, 0, bufaddr(d3_kempty), 32, 0) == 0 && d3_cfind(ch) == 0 {
                    let m = d3r_cfind(ch);
                    if m != 0 {
                        let e = d3r_ce(m);
                        let len = v3t_r(e, D3R_CE, 40);
                        let pad = wmul(wadd(len, 7) / 8, 8);
                        if len > D3R_CODE_CAP || w > cap {
                            return 18446744073709551615;
                        }
                        let room = cap - w;
                        if room < 48 || room - 48 < pad {
                            return 18446744073709551615;
                        }
                        pf_w64(o, cap, w, 3);
                        v3t_cp32(o, cap, wadd(w, 8), ch, 32, 0);
                        pf_w64(o, cap, wadd(w, 40), len);
                        if pad > 0 {
                            pf_zero(mpt_sl(o, cap, wadd(w, 48), pad), pad);
                        }
                        rlp_copy_from(o, cap, wadd(w, 48), d3r_cbytes(v3t_r(e, D3R_CE, 32), len), len, 0, len);
                        w = wadd(w, wadd(48, pad));
                    }
                }
                if w > cap || cap - w < 144 {
                    return 18446744073709551615;
                }
                pf_w64(o, cap, w, 1);
                rlp_copy_from(o, cap, wadd(w, 8), p, D3R_AE, 0, 24);
                pf_w64(o, cap, wadd(w, 32), v3t_r(p, D3R_AE, 40));
                pf_w64(o, cap, wadd(w, 40), 1);
                v3t_cp32(o, cap, wadd(w, 48), p, D3R_AE, 48);
                v3t_cp32(o, cap, wadd(w, 80), p, D3R_AE, 80);
                v3t_cp32(o, cap, wadd(w, 112), p, D3R_AE, 112);
                w = wadd(w, 144);
            }
        }
        r = r + 1;
    }
    r = 1;
    while r <= d3r_sn && r <= D3R_SN fuel D3R_SN {
        let q = d3r_s(r);
        if (v3t_r(q, D3R_SE, 56) & 2) == 2 {
            let wipe = 0;
            let a = d3r_afind(mpt_sl(q, D3R_SE, 0, 20), 0);
            if a != 0 {
                wipe = v3t_r(d3r_a(a), D3R_AE, 144);
            }
            if wipe <= wp0 || v3t_r(q, D3R_SE, 64) > wipe {
                if w > cap || cap - w < 96 {
                    return 18446744073709551615;
                }
                pf_w64(o, cap, w, 2);
                rlp_copy_from(o, cap, wadd(w, 8), q, D3R_SE, 0, 24);
                v3t_cp32(o, cap, wadd(w, 32), q, D3R_SE, 24);
                v3t_cp32(o, cap, wadd(w, 64), q, D3R_SE, 72);
                w = wadd(w, 96);
            }
        }
        r = r + 1;
    }
    return w;
}

// Record r of kind (1 account, 2 slot) journaled before a write.
fn d3r_jpush(kind: u64, r: u64) -> u64 {
    if d3r_jn >= D3R_JN {
        return d3_die(95);
    }
    let j = d3r_j(d3r_jn);
    d3r_jn = wadd(d3r_jn, 1);
    v3t_w(j, D3R_JE, 0, kind);
    v3t_w(j, D3R_JE, 8, r);
    if kind == 1 {
        rlp_copy_from(j, D3R_JE, 16, d3r_a(r), D3R_AE, 24, 128);
    } else {
        rlp_copy_from(j, D3R_JE, 16, d3r_s(r), D3R_SE, 24, 80);
    }
    return 0;
}

// --- committed reads ----------------------------------------------------------------

@span(return, D3R_CAE) fn d3r_cae(h: u64) -> u64 {
    if d3r_ca == 0 {
        exit(95);
    }
    return mpt_sl(d3r_ca, D3R_CAB, (h % D3R_CAN) * D3R_CAE, D3R_CAE);
}

@span(return, D3R_CSE) fn d3r_cse(h: u64) -> u64 {
    if d3r_cs == 0 {
        exit(95);
    }
    return mpt_sl(d3r_cs, D3R_CSB, (h % D3R_CSN) * D3R_CSE, D3R_CSE);
}

// A view pinned for a read outside a block (inside one, the block's).
fn d3r_view() -> u64 {
    if d3r_inblk == 0 {
        return d3r_pin();
    }
    return d3r_ev;
}

// One more try of a read: pinned again when the view was too old or a
// block past it finalized, a nap when it keeps meeting changes.
fn d3r_again(r: u64, t: u64) -> u64 {
    if t >= D3R_TRIES - 1 {
        exit(98);
    }
    if r == 3 {
        d3r_n_torn = wadd(d3r_n_torn, 1);
    } else {
        d3r_n_repin = wadd(d3r_n_repin, 1);
        d3r_pin();
        if d3r_lag == 1 && r == 0 {
            // a miss the view could not answer: what it must hold now
            d3r_lag_view(v3t_rd_lag_need(d3r_ev, d3r_kslot));
        }
    }
    if t > 16 {
        v2wd_nap(20);
    }
    return 0;
}

// The store's account record b (v2_account's 136-byte layout; found 1 when
// it holds one) as v3t_rd_a's layout into out: exists @0, nonce @8,
// balance @16, code hash @48, cc @80, stored storage @112 (1 empty, 2 not,
// 3 unknown: a zero root, which has_storage takes as not empty).
@span(b, 136, out, 128) fn d3r_arec(found: u64, b: u64, out: u64) -> u64 {
    pf_zero(out, 128);
    if found == 1 {
        v3t_w(out, 128, 0, 1);
        v3t_w(out, 128, 8, v3t_r(b, 136, 0));
        v3t_cp32(out, 128, 16, b, 136, 8);
        v3t_cp32(out, 128, 48, b, 136, 40);
        if v3t_zero(mpt_sl(out, 128, 48, 32)) == 1 {
            v3t_cp32(out, 128, 48, bufaddr(d3_kempty), 32, 0);
        }
        v3t_cp32(out, 128, 80, b, 136, 104);
        v3t_w(out, 128, 112, 2);
        if v3t_eq32(b, 136, 72, bufaddr(d3_eroot), 32, 0) == 1 {
            v3t_w(out, 128, 112, 1);
        }
        if v3t_zero(mpt_sl(b, 136, 72, 32)) == 1 {
            // unknown (a given finalization's zero root): 3
            v3t_w(out, 128, 112, 3);
        }
    } else {
        v3t_w(out, 128, 112, 1);
    }
    return 0;
}

// Admission's batch (node/state_disk3_pfb.tl d3pf_admit_list: store/v3_pf.tl's
// v3p_run at this process's view, right after it probed each key not
// resident at d3r_ev, eviction's sequence taken before those probes by
// d3r_probe(1)) into the epoch's cache, when the miss rule holds for the
// batch as a whole: d3r_miss_ok after the last read, with the slot rule,
// which asks the view for at least what the account rule asks (store/v3_rt.tl
// v3t_rd_lag_need). Each answer is then what d3r_cacct / d3r_cslot would read
// from the store at that view, the committed value at d3r_ev, so admission's
// own reads of those keys take it from the cache (their probe still comes
// first: a key resident since is read from the table). Nothing put when a
// page was freed under the view (v2_rd_bad: those keys read absent) or the
// rule failed; the keys put.
fn d3r_batch_fill() -> u64 {
    if d3r_on == 0 {
        return 0;
    }
    if v2_rd_bad() != 0 || d3r_miss_ok(d3r_ev) == 0 {
        d3r_n_bfail = wadd(d3r_n_bfail, 1);
        return 0;
    }
    let n = v3p_count();
    let b = bufaddr(d3r_v2a);
    let o = bufaddr(d3r_fo);
    let v = bufaddr(d3r_fv);
    let m = 0;
    let i = 0;
    while i < n && i < V3P_CAP fuel V3P_CAP {
        if (v3p_status(i) & (V3P_BAD | V3P_NOSTORE | V3P_SIDE)) == 0 {
            if v3p_kind(i) == V3pKey.Acct {
                let f = v3p_out_acct(i, b);
                d3r_arec(f, b, o);
                d3r_cput_a(v3p_addrp(i), o);
                d3c_lg_a(v3p_addrp(i), o);
                m = wadd(m, 1);
            } else if v3p_kind(i) == V3pKey.Slot {
                v3t_z32(v, 32, 0);
                v3p_out_slot(i, v);
                if d3r_cchk == 2 {
                    v3t_w(v, 32, 24, v3t_r(v, 32, 24) ^ 1);
                }
                d3r_cput_s(v3p_addrp(i), v3p_slotp(i), v);
                d3c_lg_s(v3p_addrp(i), v3p_slotp(i), v);
                m = wadd(m, 1);
            }
        }
        i = i + 1;
    }
    d3r_n_bfill = wadd(d3r_n_bfill, m);
    return m;
}

// The epoch's cache entries: account addr's answer out (v3t_rd_a's layout),
// slot (addr, slot)'s value v, as the committed values at d3r_ev.
@span(addr, 20, out, 128) fn d3r_cput_a(addr: u64, out: u64) -> u64 {
    let ce = d3r_cae(v3t_ahash(addr));
    v3t_aset(ce, D3R_CAE, 0, addr);
    v3t_w(ce, D3R_CAE, 24, wadd(d3r_ev, 1));
    rlp_copy_from(ce, D3R_CAE, 32, out, 128, 0, 128);
    return 0;
}

@span(addr, 20, slot, 32, v, 32) fn d3r_cput_s(addr: u64, slot: u64, v: u64) -> u64 {
    let ce = d3r_cse(v3t_shash(addr, slot));
    v3t_aset(ce, D3R_CSE, 0, addr);
    v3t_cp32(ce, D3R_CSE, 24, slot, 32, 0);
    v3t_w(ce, D3R_CSE, 56, wadd(d3r_ev, 1));
    v3t_cp32(ce, D3R_CSE, 64, v, 32, 0);
    return 0;
}

// TL_D3R_CCHK: the cache's answer out for account addr against the store's
// at the same pinned epoch (a read the miss rule holds for, with the
// eviction sequence the caller's probe took, d3r_probe before v3t_rd_a;
// else nothing to compare): a difference halts (75).
@span(addr, 20, out, 128) fn d3r_cchk_a(addr: u64, out: u64) -> u64 {
    let b = bufaddr(d3r_v2a);
    let o = bufaddr(d3r_out2);
    let f = sd2r_account(addr, b);
    d3r_arec(f, b, o);
    if d3r_miss_ok(d3r_ev) == 1 {
        let same = v3t_eq32(out, 128, 0, o, 128, 0) & v3t_eq32(out, 128, 32, o, 128, 32);
        same = same & v3t_eq32(out, 128, 64, o, 128, 64) & v3t_eq32(out, 128, 96, o, 128, 96);
        if same == 0 {
            d3r_cchk_bad(1);
        }
    }
    return 0;
}

@span(addr, 20, slot, 32, out32, 32) fn d3r_cchk_s(addr: u64, slot: u64, out32: u64) -> u64 {
    let v = bufaddr(d3r_sv2);
    v3t_z32(v, 32, 0);
    sd2r_slot(addr, slot, v);
    if d3r_miss_ok(d3r_ev) == 1 && v3t_eq32(out32, 32, 0, v, 32, 0) == 0 {
        d3r_cchk_bad(2);
    }
    return 0;
}

fn d3r_cchk_bad(kind: u64) -> ! {
    d3_say(bufaddr(d3r_m_cchk), 43);
    put_num(kind);
    put(10);
    flush();
    exit(75);
    return 0;
}

// The committed account addr at the pinned view (or a newer one) into out
// (v3t_rd_a's layout: exists @0, nonce @8, balance @16, code hash @48, cc
// @80, stored storage @112).
@span(addr, 20, out, 128) fn d3r_cacct(addr: u64, out: u64) -> u64 {
    d3r_view();
    d3r_n_reads = wadd(d3r_n_reads, 1);
    let t = 0;
    while t < D3R_TRIES fuel D3R_TRIES {
        d3r_probe(0);
        let r = v3t_rd_a(addr, out, d3r_ev);
        if r == 1 {
            return 0;
        }
        if r == 0 {
            // the epoch's cache, else the store (then cached)
            let ce = d3r_cae(v3t_ahash(addr));
            if v3t_r(ce, D3R_CAE, 24) == wadd(d3r_ev, 1) && v3t_aeq(ce, D3R_CAE, 0, addr) == 1 {
                d3r_n_chit = wadd(d3r_n_chit, 1);
                rlp_copy_from(out, 128, 0, ce, D3R_CAE, 32, 128);
                if d3r_cchk != 0 {
                    d3r_cchk_a(addr, out);
                }
                return 0;
            }
            let b = bufaddr(d3r_v2a);
            if d3r_side_a(addr, b, out) == 1 {
                d3r_cput_a(addr, out);
                d3c_lg_a(addr, out);
                return 0;
            }
            d3r_n_miss = wadd(d3r_n_miss, 1);
            let f = sd2r_account(addr, b);
            d3r_arec(f, b, out);
            if d3r_miss_ok(d3r_ev) == 1 {
                v3t_aset(ce, D3R_CAE, 0, addr);
                v3t_w(ce, D3R_CAE, 24, wadd(d3r_ev, 1));
                rlp_copy_from(ce, D3R_CAE, 32, out, 128, 0, 128);
                d3c_lg_a(addr, out);
                return 0;
            }
        }
        d3r_again(r, t);
        t = t + 1;
    }
    exit(98);
    return 0;
}

@span(addr, 20, slot, 32, out32, 32) fn d3r_cslot(addr: u64, slot: u64, out32: u64) -> u64 {
    d3r_view();
    d3r_n_reads = wadd(d3r_n_reads, 1);
    // a noted seen slot: a miss answered from the owner's seen set
    // (node/state_disk3_rds.tl: its generation read before the probe)
    let nt = d3rs_pre(addr, slot);
    let t = 0;
    while t < D3R_TRIES fuel D3R_TRIES {
        d3r_probe(1);
        let g = d3rs_g0(nt);
        let r = v3t_rd_s(addr, slot, out32, d3r_ev);
        if r == 1 {
            return 0;
        }
        if r == 0 && nt == 1 {
            r = d3rs_try(addr, slot, out32, d3r_ev, g);
            if r == 1 {
                // the owner's seen set answered: its committed value at
                // d3r_ev, logged for the fold as a store read is (a seen
                // slot a child's block writes, one per expiring nonce, is
                // then resident at ovl_load instead of a store read)
                d3c_lg_s(addr, slot, out32);
                return 0;
            }
        }
        if r == 0 {
            let ce = d3r_cse(v3t_shash(addr, slot));
            if v3t_r(ce, D3R_CSE, 56) == wadd(d3r_ev, 1) && v3t_eq32(ce, D3R_CSE, 24, slot, 32, 0) == 1 && v3t_aeq(ce, D3R_CSE, 0, addr) == 1 {
                d3r_n_chit = wadd(d3r_n_chit, 1);
                v3t_cp32(out32, 32, 0, ce, D3R_CSE, 64);
                if d3r_cchk != 0 {
                    d3r_cchk_s(addr, slot, out32);
                }
                return 0;
            }
            if d3r_side_s(addr, slot, out32) == 1 {
                d3r_cput_s(addr, slot, out32);
                d3c_lg_s(addr, slot, out32);
                return 0;
            }
            d3r_n_miss = wadd(d3r_n_miss, 1);
            v3t_z32(out32, 32, 0);
            sd2r_slot(addr, slot, out32);
            if d3r_miss_ok(d3r_ev) == 1 {
                v3t_aset(ce, D3R_CSE, 0, addr);
                v3t_cp32(ce, D3R_CSE, 24, slot, 32, 0);
                v3t_w(ce, D3R_CSE, 56, wadd(d3r_ev, 1));
                v3t_cp32(ce, D3R_CSE, 64, out32, 32, 0);
                d3c_lg_s(addr, slot, out32);
                return 0;
            }
        }
        d3r_again(r, t);
        t = t + 1;
    }
    exit(98);
    return 0;
}

// 1 when the overlay answers the key (an account record, a slot record or
// its account's wipe): a read ahead of it would be wasted.
@span(addr, 20, slot, 32) fn d3r_held(addr: u64, slot: u64, isslot: u64) -> u64 {
    if d3r_ov() == 0 {
        return 0;
    }
    if isslot == 0 {
        if d3r_afind(addr, 0) != 0 {
            return 1;
        }
        return 0;
    }
    if d3r_wipe(addr) != 0 || d3r_sfind(addr, slot, 0) != 0 {
        return 1;
    }
    return 0;
}

// --- a forked child's misses from admission's side table ------------------------
// In the build child or a verifier worker (not the mempool process, which
// writes the table), a miss the epoch's cache did not answer asks
// store/v3_pf.tl's side table (node/state_disk3_pfb.tl d3pf_side_acct /
// d3pf_side_slot: up only with admission's prefetch, TL_V3_PF) before the
// store. Its rule (v3p_side_get) proves the entry is the store's value as
// of every layer whose keys were noted when it read them; that is the
// committed value at the pinned epoch ev once every commit up to the
// latest the key can have changed at was noted, which the reader makes
// sure of with the stager's done epoch d, read before the entry: no stager
// (the validator notes a block's keys before its commit moves the
// table's epoch), d >= ev, or, with a lagging view, the probe's miss rule
// (eviction's sequence unchanged since the probe, so the key last changed
// at or before v3t_rd_lag_need, at most d). Otherwise the store, as before.

fn d3r_side_on() -> u64 {
    if d3pf_sd == 0 || (d3c_kid != 1 && d3w_v[7] != 1) {
        return 0;
    }
    return 1;
}

fn d3r_side_held(d: u64, kslot: u64) -> u64 {
    if d3x_on == 0 || d >= d3r_ev {
        return 1;
    }
    if d3r_lag == 1 && v3t_rd_evseq() == d3r_s0 && v3t_rd_lag_need(d3r_ev, kslot) <= d {
        return 1;
    }
    return 0;
}

// Account addr's answer from the side table into out (and b, v2's layout):
// 1, else 0 (read the store).
@span(addr, 20, b, 136, out, 128) fn d3r_side_a(addr: u64, b: u64, out: u64) -> u64 {
    if d3r_side_on() == 0 {
        return 0;
    }
    let d = 0;
    if d3x_on == 1 {
        d = d3x_done();
    }
    let r = d3pf_side_acct(addr, b);
    if r == 0 || d3r_side_held(d, 0) == 0 {
        return 0;
    }
    d3r_arec(r - 1, b, out);
    d3r_n_side = wadd(d3r_n_side, 1);
    if d3r_cchk != 0 {
        d3r_cchk_a(addr, out);
    }
    return 1;
}

@span(addr, 20, slot, 32, out32, 32) fn d3r_side_s(addr: u64, slot: u64, out32: u64) -> u64 {
    if d3r_side_on() == 0 {
        return 0;
    }
    let d = 0;
    if d3x_on == 1 {
        d = d3x_done();
    }
    let v = bufaddr(d3r_sv2);
    if d3pf_side_slot(addr, slot, v) == 0 || d3r_side_held(d, 1) == 0 {
        return 0;
    }
    v3t_cp32(out32, 32, 0, v, 32, 0);
    d3r_n_side = wadd(d3r_n_side, 1);
    if d3r_cchk != 0 {
        d3r_cchk_s(addr, slot, out32);
    }
    return 1;
}

// --- visible state: the overlay over the committed one ---------------------------

// --- read records (see the top) ---------------------------------------------------

// 1 when reads make records and leave handles: a claimed child in its block.
fn d3r_rr_on() -> u64 {
    if d3r_rrk == 1 && d3c_kid == 1 && d3r_inblk == 1 {
        return 1;
    }
    return 0;
}

// 1 when a read may make a record of kind (0 an account, 1 a slot): read
// records on, and the block's room for writes left after it.
fn d3r_rr_mk(kind: u64) -> u64 {
    if d3r_rr_on() == 0 {
        return 0;
    }
    let l = d3r_ixcap[kind & 1] / 2;
    if kind == 0 {
        if l > D3R_AN {
            l = D3R_AN;
        }
        if wadd(d3r_an, D3R_ARES) >= l {
            return 0;
        }
        return 1;
    }
    if l > D3R_SN {
        l = D3R_SN;
    }
    if wadd(d3r_sn, D3R_SRES) >= l {
        return 0;
    }
    return 1;
}

// The handle of slot record r (store/v3_rt.tl V3T_HK_R at this generation).
fn d3r_hmake(r: u64) -> u64 {
    return v3t_hmake(V3T_HK_R, r, d3r_hg & V3T_HSTM);
}

// The slot record handle h names, when it is this generation's record of
// (addr, slot), else 0 (find it). h 0: none given.
@span(addr, 20, slot, 32) fn d3r_hrec(h: u64, addr: u64, slot: u64) -> u64 {
    if h == 0 {
        return 0;
    }
    let r = v3t_hent(h);
    if d3t_c_hrec() == 1 && d3r_rr_on() == 1 && r != 0 && r <= d3r_sn && r <= D3R_SN {
        // the canary: any handle naming a record taken, stale or another key's
        d3r_n_hd = wadd(d3r_n_hd, 1);
        return r;
    }
    if d3r_rr_on() == 1 && v3t_hok(h, V3T_HK_R, d3r_hg & V3T_HSTM) == 1 && r != 0 && r <= d3r_sn && r <= D3R_SN {
        let q = d3r_s(r);
        if v3t_eq32(q, D3R_SE, 24, slot, 32, 0) == 1 && v3t_aeq(q, D3R_SE, 0, addr) == 1 {
            d3r_n_hd = wadd(d3r_n_hd, 1);
            return r;
        }
    }
    d3r_n_hm = wadd(d3r_n_hm, 1);
    return 0;
}

// Account addr as this process's position sees it into out (as d3r_cacct;
// the stored storage mark 0 when the overlay wrote it). Its record, or 0
// when the overlay has none; with read records on, one made (room left)
// and holding the committed account read.
@span(addr, 20, out, 128) fn d3r_aget(addr: u64, out: u64) -> u64 {
    let r = 0;
    if d3r_ov() == 1 {
        r = d3r_afind(addr, d3r_rr_mk(0));
    }
    if r != 0 {
        let p = d3r_a(r);
        let wd = v3t_r(p, D3R_AE, 24);
        if (wd & 1) == 1 || (wd & 4) == 4 {
            v3t_w(out, 128, 0, v3t_r(p, D3R_AE, 32));
            v3t_w(out, 128, 8, v3t_r(p, D3R_AE, 40));
            v3t_cp32(out, 128, 16, p, D3R_AE, 48);
            v3t_cp32(out, 128, 48, p, D3R_AE, 80);
            v3t_cp32(out, 128, 80, p, D3R_AE, 112);
            v3t_w(out, 128, 112, 0);
            if (wd & 1) == 0 {
                // the committed account a read cached, its stored storage mark
                v3t_w(out, 128, 112, (wd >> 8) & 255);
            }
            return r;
        }
    }
    d3r_cacct(addr, out);
    if r != 0 && d3r_rr_on() == 1 {
        let q = d3r_a(r);
        v3t_w(q, D3R_AE, 32, v3t_r(out, 128, 0));
        v3t_w(q, D3R_AE, 40, v3t_r(out, 128, 8));
        v3t_cp32(q, D3R_AE, 48, out, 128, 16);
        v3t_cp32(q, D3R_AE, 80, out, 128, 48);
        v3t_cp32(q, D3R_AE, 112, out, 128, 80);
        v3t_w(q, D3R_AE, 24, 4 | ((v3t_r(out, 128, 112) & 255) << 8));
        d3r_n_rra = wadd(d3r_n_rra, 1);
    }
    return r;
}

// The wipe mark of addr in the overlay (0 none).
@span(addr, 20) fn d3r_wipe(addr: u64) -> u64 {
    if d3r_ov() == 0 {
        return 0;
    }
    let r = d3r_afind(addr, 0);
    if r == 0 {
        return 0;
    }
    return v3t_r(d3r_a(r), D3R_AE, 144);
}

@span(addr, 20, slot, 32, out32, 32) fn d3r_sget(addr: u64, slot: u64, out32: u64) -> u64 {
    let w = d3r_wipe(addr);
    let r = 0;
    if d3r_ov() == 1 {
        r = d3r_sfind(addr, slot, 0);
    }
    return d3r_sval(r, addr, slot, w, out32);
}

// Slot (addr, slot) as this process's position sees it into out32, from its
// record r (0 none) and its account's wipe mark w: the record's write when
// made after the wipe, zero under a wipe, else the committed value (the one
// a read cached in r, or read now, and cached in r with read records on).
@span(addr, 20, slot, 32, out32, 32) fn d3r_sval(r: u64, addr: u64, slot: u64, w: u64, out32: u64) -> u64 {
    let wd = 0;
    if r != 0 {
        let p = d3r_s(r);
        wd = v3t_r(p, D3R_SE, 56);
        if (wd & 1) == 1 && (w == 0 || v3t_r(p, D3R_SE, 64) > w) {
            return v3t_cp32(out32, 32, 0, p, D3R_SE, 72);
        }
    }
    if w != 0 {
        return v3t_z32(out32, 32, 0);
    }
    if r != 0 && (wd & 5) == 4 {
        return v3t_cp32(out32, 32, 0, d3r_s(r), D3R_SE, 72);
    }
    d3r_cslot(addr, slot, out32);
    if r != 0 && (wd & 1) == 0 && d3r_rr_on() == 1 {
        let q = d3r_s(r);
        v3t_cp32(q, D3R_SE, 72, out32, 32, 0);
        v3t_w(q, D3R_SE, 56, 4);
        d3r_n_rrs = wadd(d3r_n_rrs, 1);
    }
    return 0;
}

// Account addr written: exists, nonce, balance, code hash, cc (its wipe
// mark stays).
@span(addr, 20, bal, 32, ch, 32, cc, 32) fn d3r_aput(addr: u64, exists: u64, nonce: u64, bal: u64, ch: u64, cc: u64) -> u64 {
    return d3r_aput_r(d3r_afind(addr, 1), exists, nonce, bal, ch, cc);
}

// d3r_aput into record r (addr's, found or made).
@span(bal, 32, ch, 32, cc, 32) fn d3r_aput_r(r: u64, exists: u64, nonce: u64, bal: u64, ch: u64, cc: u64) -> u64 {
    d3r_jpush(1, r);
    let p = d3r_a(r);
    v3t_w(p, D3R_AE, 24, 3);
    v3t_w(p, D3R_AE, 32, exists);
    v3t_w(p, D3R_AE, 40, nonce);
    v3t_cp32(p, D3R_AE, 48, bal, 32, 0);
    v3t_cp32(p, D3R_AE, 80, ch, 32, 0);
    v3t_cp32(p, D3R_AE, 112, cc, 32, 0);
    return r;
}

// st_touch: an absent account made before a write that needs it.
@span(addr, 20) fn d3r_touch(addr: u64) -> u64 {
    let o = bufaddr(d3r_out2);
    d3r_aget(addr, o);
    if v3t_r(o, 128, 0) == 1 {
        return 0;
    }
    let z = bufaddr(d3r_sv2);
    v3t_z32(z, 32, 0);
    return d3r_aput(addr, 1, 0, z, bufaddr(d3_kempty), z);
}

// --- the iface in the mempool process --------------------------------------------

fn d3r_need_block() -> u64 {
    if d3r_inblk == 0 {
        return 1;
    }
    return 0;
}

fn d3r_begin_block(number: BlockNum) -> u64 {
    if d3r_inblk == 0 {
        d3r_clear();
        d3r_pin();
        d3r_inblk = 1;
    }
    return IfRes.Ok;
}

fn d3r_abort() -> u64 {
    if d3r_inblk == 1 {
        d3r_clear();
        d3r_inblk = 0;
    }
    return IfRes.Ok;
}

@unspecced("if_nonce is the nonce word of a disk3 account record: no term names a stored record") @span(addr20, 20, bal32, 32, codehash32, 32) fn d3r_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    let o = bufaddr(d3r_out);
    d3r_aget(addr20, o);
    if v3t_r(o, 128, 0) == 0 {
        if_nonce = 0;
        v3t_z32(bal32, 32, 0);
        v3t_cp32(codehash32, 32, 0, bufaddr(d3_kempty), 32, 0);
        return IfRes.Ok;
    }
    if_nonce = v3t_r(o, 128, 8);
    v3t_cp32(bal32, 32, 0, o, 128, 16);
    v3t_cp32(codehash32, 32, 0, o, 128, 48);
    return IfRes.Ok;
}

@span(addr20, 20, out32, 32) fn d3r_config_commitment(addr20: u64, out32: u64) -> u64 {
    let o = bufaddr(d3r_out);
    d3r_aget(addr20, o);
    if v3t_r(o, 128, 0) == 0 {
        return v3t_z32(out32, 32, 0);
    }
    v3t_cp32(out32, 32, 0, o, 128, 80);
    return IfRes.Ok;
}

@span(addr20, 20) fn d3r_exists(addr20: u64) -> u64 {
    let o = bufaddr(d3r_out);
    d3r_aget(addr20, o);
    return v3t_r(o, 128, 0);
}

@span(addr20, 20, slot32, 32, out32, 32) fn d3r_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    if d3r_rr_on() == 0 {
        d3r_sget(addr20, slot32, out32);
        return IfRes.Ok;
    }
    // its record (made, room left) and its handle for the write-back
    let w = d3r_wipe(addr20);
    let r = d3r_sfind(addr20, slot32, d3r_rr_mk(1));
    d3r_sval(r, addr20, slot32, w, out32);
    if r != 0 {
        if_shint = d3r_hmake(r);
    }
    return IfRes.Ok;
}

// EIP-7610 as bk_state_has_storage, over the overlay and the committed
// storage (its root's emptiness).
@span(addr20, 20) fn d3r_has_storage(addr20: u64) -> u64 {
    let o = bufaddr(d3r_out);
    d3r_aget(addr20, o);
    if v3t_r(o, 128, 0) == 0 {
        return 0;
    }
    let zeroed = 0;
    let v = bufaddr(d3r_sv);
    let i = 1;
    while d3r_ov() == 1 && i <= d3r_sn && i <= D3R_SN fuel D3R_SN {
        let p = d3r_s(i);
        if (v3t_r(p, D3R_SE, 56) & 1) == 1 && v3t_aeq(p, D3R_SE, 0, addr20) == 1 {
            d3r_sget(addr20, mpt_sl(p, D3R_SE, 24, 32), v);
            if v3t_zero(v) == 0 {
                return 1;
            }
            zeroed = 1;
        }
        i = i + 1;
    }
    if d3r_wipe(addr20) != 0 {
        return 0;
    }
    let c = bufaddr(d3r_out2);
    d3r_cacct(addr20, c);
    let st = v3t_r(c, 128, 112);
    if st == 0 {
        // unknown in the table: the store's storage root (at the pinned
        // epoch exactly: no lag rule covers a storage root)
        st = 1;
        d3r_exact();
        if sd2r_account(addr20, bufaddr(d3r_v2a)) == 1 && v3t_eq32(bufaddr(d3r_v2a), 136, 72, bufaddr(d3_eroot), 32, 0) == 0 {
            st = 2;
            if v3t_zero(mpt_sl(bufaddr(d3r_v2a), 136, 72, 32)) == 1 {
                st = 3;
            }
        }
    }
    if st == 3 {
        // a root a given finalization left unknown (zero): storage taken to
        // be left, which the build child cannot answer on
        d3c_inexact();
        st = 2;
    }
    if st == 1 {
        return 0;
    }
    if zeroed == 1 {
        d3r_n_hs1 = wadd(d3r_n_hs1, 1);
        // the build child cannot answer 1 on a guess (node/state_disk3_kid.tl)
        d3c_inexact();
    }
    return 1;
}

@span(addr20, 20, bal32, 32, codehash32, 32) fn d3r_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    if d3r_need_block() == 1 {
        return IfRes.Unavailable;
    }
    let o = bufaddr(d3r_out);
    let r = d3r_aget(addr20, o);
    if r == 0 {
        r = d3r_afind(addr20, 1);
    }
    d3r_aput_r(r, 1, nonce, bal32, codehash32, mpt_sl(o, 128, 80, 32));
    return IfRes.Ok;
}

// The slot's record from exec's handle (if_shint: the one its read left,
// d3r_sload) when it still holds, else found; the account read once.
@span(addr20, 20, slot32, 32, val32, 32) fn d3r_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    let h = if_shint;
    if_shint = 0;
    if d3r_need_block() == 1 {
        return IfRes.Unavailable;
    }
    let o = bufaddr(d3r_out);
    let ar = d3r_aget(addr20, o);
    let w = 0;
    if ar != 0 {
        w = v3t_r(d3r_a(ar), D3R_AE, 144);
    }
    let r = d3r_hrec(h, addr20, slot32);
    if r == 0 && d3r_ov() == 1 {
        r = d3r_sfind(addr20, slot32, 0);
    }
    let cur = bufaddr(d3r_sv);
    d3r_sval(r, addr20, slot32, w, cur);
    let ex = v3t_r(o, 128, 0);
    if ex == 1 && v3t_eq32(cur, 32, 0, val32, 32, 0) == 1 {
        return IfRes.Ok;
    }
    if ex != 1 {
        // st_touch: the absent account made
        let z = bufaddr(d3r_sv2);
        v3t_z32(z, 32, 0);
        if ar == 0 {
            ar = d3r_afind(addr20, 1);
        }
        d3r_aput_r(ar, 1, 0, z, bufaddr(d3_kempty), z);
    }
    if r == 0 {
        r = d3r_sfind(addr20, slot32, 1);
    }
    d3r_jpush(2, r);
    let p = d3r_s(r);
    d3r_wp = wadd(d3r_wp, 1);
    v3t_w(p, D3R_SE, 56, 3);
    v3t_w(p, D3R_SE, 64, d3r_wp);
    v3t_cp32(p, D3R_SE, 72, val32, 32, 0);
    return IfRes.Ok;
}

@span(addr20, 20) fn d3r_destroy(addr20: u64) -> u64 {
    if d3r_need_block() == 1 {
        return IfRes.Unavailable;
    }
    if d3r_exists(addr20) == 0 {
        return IfRes.Ok;
    }
    let z = bufaddr(d3r_sv2);
    v3t_z32(z, 32, 0);
    let r = d3r_aput(addr20, 0, 0, z, bufaddr(d3_kempty), z);
    d3r_wp = wadd(d3r_wp, 1);
    v3t_w(d3r_a(r), D3R_AE, 144, d3r_wp);
    return IfRes.Ok;
}

@span(addr20, 20, h32, 32) fn d3r_set_config_commitment(addr20: u64, h32: u64) -> u64 {
    if d3r_need_block() == 1 {
        return IfRes.Unavailable;
    }
    d3r_touch(addr20);
    let o = bufaddr(d3r_out);
    d3r_aget(addr20, o);
    d3r_aput(addr20, 1, v3t_r(o, 128, 8), mpt_sl(o, 128, 16, 32), mpt_sl(o, 128, 48, 32), h32);
    return IfRes.Ok;
}

// --- codes ------------------------------------------------------------------------

@span(return, D3R_CE) fn d3r_ce(i: u64) -> u64 {
    if d3r_cent == 0 || i == 0 || i > D3R_CC {
        exit(95);
    }
    return mpt_sl(d3r_cent, D3R_CEB, (i - 1) * D3R_CE, D3R_CE);
}

@span(return, D3R_CODE_CAP) fn d3r_rbuf() -> u64 {
    if d3r_rb == 0 {
        exit(95);
    }
    return mpt_sl(d3r_rb, D3R_RB, 0, D3R_CODE_CAP);
}

@span(return, len) fn d3r_cbytes(off: Off, len: Len) -> u64 {
    if d3r_cb == 0 {
        exit(95);
    }
    return mpt_sl(d3r_cb, D3R_CBYTES, off, len);
}

// A code set in this process, by hash: its entry or 0.
@span(hash, 32) fn d3r_cfind(hash: CodeHash) -> u64 {
    let i = 1;
    while i <= d3r_cn && i <= D3R_CC fuel D3R_CC {
        if v3t_eq32(d3r_ce(i), D3R_CE, 0, hash, 32, 0) == 1 {
            return i;
        }
        i = i + 1;
    }
    return 0;
}

@span(addr20, 20, code, code_len) fn d3r_set_code(addr20: u64, code: u64, code_len: Len) -> u64 {
    if d3r_need_block() == 1 {
        return IfRes.Unavailable;
    }
    // 96 a code past the cap, 95 the private area full (one halt for both)
    let dc = 0;
    let ch = bufaddr(d3r_ch);
    if code_len > D3R_CODE_CAP {
        dc = 96;
    } else {
        st_keccak256(code, code_len, ch);
        if code_len > 0 && d3r_cfind(ch) == 0 && d3_cfind(ch) == 0 {
            // codes set here live until the block's end (d3r_clear):
            // records of this block name them, so a full area is the
            // overlay full
            if d3r_cn >= D3R_CC || d3r_cbn > D3R_CBYTES - D3R_CODE_CAP {
                dc = 95;
            } else {
                d3r_cn = wadd(d3r_cn, 1);
                let e = d3r_ce(d3r_cn);
                v3t_cp32(e, D3R_CE, 0, ch, 32, 0);
                v3t_w(e, D3R_CE, 32, d3r_cbn);
                v3t_w(e, D3R_CE, 40, code_len);
                rlp_copy_from(d3r_cbytes(d3r_cbn, code_len), code_len, 0, code, code_len, 0, code_len);
                d3r_cbn = wadd(d3r_cbn, (code_len + 7) / 8 * 8);
            }
        }
    }
    if dc != 0 {
        return d3_die(dc);
    }
    d3r_touch(addr20);
    let o = bufaddr(d3r_out);
    d3r_aget(addr20, o);
    d3r_aput(addr20, 1, v3t_r(o, 128, 8), mpt_sl(o, 128, 16, 32), ch, mpt_sl(o, 128, 80, 32));
    return IfRes.Ok;
}

// The code with hash: the node's cache (shared; an entry is written before
// its index cell and never changes), codes set here, else the store (into
// this process's buffer).
@span(codehash32, 32) fn d3r_code(codehash32: CodeHash) -> u64 {
    if v3t_eq32(codehash32, 32, 0, bufaddr(d3_kempty), 32, 0) == 1 {
        if_code = bufaddr(d3_kempty);
        if_code_len = 0;
        return IfRes.Ok;
    }
    let c = d3_cfind(codehash32);
    if c != 0 {
        if_code = d3_cptr(c);
        if_code_len = v3t_r(d3_ce(c), D3_CE, 40);
        return IfRes.Ok;
    }
    let m = d3r_cfind(codehash32);
    if m != 0 {
        let e = d3r_ce(m);
        let len = v3t_r(e, D3R_CE, 40);
        if_code = d3r_cbytes(v3t_r(e, D3R_CE, 32), len);
        if_code_len = len;
        return IfRes.Ok;
    }
    let dst = d3r_rbuf();
    let n = sd2r_code(codehash32, dst, D3R_CODE_CAP);
    if n == 0 || n > D3R_CODE_CAP + 1 {
        if_code = 0;
        if_code_len = 0;
        return IfRes.Invalid;
    }
    if_code = dst;
    if_code_len = n - 1;
    return IfRes.Ok;
}

// --- checkpoints ---------------------------------------------------------------------

@total fn d3r_checkpoint() -> u64 {
    return d3r_jn;
}

fn d3r_revert(cp: u64) -> u64 {
    if d3r_inblk == 0 {
        return IfRes.Unavailable;
    }
    if cp > d3r_jn {
        return IfRes.Invalid;
    }
    d3r_undo_to(cp);
    return IfRes.Ok;
}

// --- the split mempool process's stream, in the node --------------------------------
// node/spv.tl's state ring (ovl_mirror2) carries only what
// ovl_mirror2_op posts: each committed block (op 6, node/val_rpc.tl
// spv_post_block), in node/state_full.tl's record format (len | op | d32 |
// par32 | num, then the payload padded to 8 bytes), so spv_replay reads it
// as it reads state_full's. No write set (op 5): the mempool process reads
// the table. Posted only by the process that named the ring.

const D3M_HE = 88;

var d3m_base: u64;
var d3m_cap: u64;
var d3m_w: u64;
var d3m_a: u64;
var d3m_pid: u64;
var d3m_n: u64;
var d3m_drop: u64;
var d3m_h: [u8; 88];

@trusted("p is node/spv.tl's state ring or one of its two cursor words as ovl_mirror2 was given them (spv_start's nd_shm mappings: SPV_M2 bytes and the 4096-byte control page, never unmapped), or a record ovl_mirror2_op's caller passes (node/val_rpc.tl spv_post_block: its SPV_OB-byte spv_ob holding wn bytes, and 32 bytes at d32 and par32 inside it)") @span(return, n) fn d3m_ext(p: u64, n: u64) -> u64 {
    return p;
}

fn ovl_mirror2(base: u64, cap: u64, w: u64, a: u64) -> u64 {
    d3m_base = base;
    d3m_cap = cap;
    d3m_w = w;
    d3m_a = a;
    d3m_pid = d3_getpid();
    return 0;
}

@total fn ovl_mirror2_bad() -> u64 {
    return 0;
}

@total fn ovl_mirror2_n() -> u64 {
    return d3m_n;
}

// n bytes at s (sn of them) onto the ring at position at (mod its size).
@span(s, sn) fn d3m_put(at: u64, s: u64, sn: u64, n: u64) -> u64 {
    let cap = d3m_cap;
    if cap == 0 || n > sn {
        return 0;
    }
    let ring = d3m_ext(d3m_base, cap);
    let o = at % cap;
    let k = n;
    if o < cap && k > cap - o {
        k = cap - o;
    }
    rlp_copy_from(ring, cap, o, s, sn, 0, k);
    if k < n {
        rlp_copy_from(ring, cap, 0, s, sn, k, n - k);
    }
    return 0;
}

// A record on the stream: 1 posted, 0 not (no ring, another process, or
// the ring full: the block is not announced; the pool reclassifies at the
// next one).
fn ovl_mirror2_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 {
    if d3m_base == 0 || d3m_cap < 4096 || d3m_w == 0 || d3m_a == 0 || d3_getpid() != d3m_pid || wn > d3m_cap {
        return 0;
    }
    let wp = d3m_ext(d3m_w, 8);
    let ap = d3m_ext(d3m_a, 8);
    let w = v3t_r(wp, 8, 0);
    let lo = v3t_r(ap, 8, 0);
    let pad = wmul(wadd(wn, 7) / 8, 8);
    let len = wadd(D3M_HE, pad);
    if w < lo || len > d3m_cap || w - lo > d3m_cap - len {
        d3m_drop = wadd(d3m_drop, 1);
        return 0;
    }
    let h = bufaddr(d3m_h);
    v3t_w(h, D3M_HE, 0, len);
    v3t_w(h, D3M_HE, 8, op);
    v3t_cp32(h, D3M_HE, 16, d3m_ext(d32, 32), 32, 0);
    v3t_cp32(h, D3M_HE, 48, d3m_ext(par32, 32), 32, 0);
    v3t_w(h, D3M_HE, 80, num);
    d3m_put(w, h, D3M_HE, D3M_HE);
    if wn > 0 {
        d3m_put(wadd(w, D3M_HE), d3m_ext(src, wn), wn, wn);
    }
    v3t_w(wp, 8, 0, wadd(w, len));
    d3m_n = wadd(d3m_n, 1);
    return 1;
}

unitless d3r_aput.nonce "the account nonce, kept u64: callers pass the literal 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
unitless d3r_aput_r.nonce "the account nonce, kept u64 as d3r_aput's: callers pass the literal 0, which the inliner binds only to a parameter spelled u64";

unitless d3r_lag_view "moves the reader's store view on (a v3_rt snapshot, not a consensus view) and returns 0";
unitless d3r_view "the v3_rt store epoch the reader pinned (v3t_rd_epoch), not a consensus view";
