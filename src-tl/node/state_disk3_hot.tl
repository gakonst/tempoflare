// state_disk3_hot.tl: the expiring-nonce precompile's ring and seen set as
// STATE_FILES=disk3's miss answer (prefix d3h_; docs/engine/disk3.md 9),
// over store/v2.tl's generic v2q_* tables, the store half of
// node/state_disk2_hot.tl (29247689) unchanged. Every transaction with an
// expiring nonce reads, under the Nonce precompile 0x4e4f4e4345 00..,
// seen[new hash], the ring slot at the pointer ring[ptr] and
// seen[ring[ptr]]: slots the record table has not held since the ring last
// came round (3,000,000 of them from T11), so store reads on the node's
// thread. Held here: ring[i] for every i below the capacity (by index) and
// seen[h] for every hash h in the ring (an open-addressing table of hashed
// slots naming value entries), read in two passes over the owner's pages
// (v2q_scan) by a builder forked at open over a v2 reader slot
// (node/state_disk2_rd.tl, finalized layers only) while the node runs;
// misses go to the store until it is adopted.
//
// The answer of a record-table MISS on the owner (node/state_disk3.tl
// d3_slot, before v2_slot), never a read of the state: a miss is a key no
// pending block wrote, whose answer must be the finalized value, and these
// tables hold the finalized values of
//   - every slot the seen table names (its value);
//   - ring[i], for i the pointer (predicted one past the last ring slot
//     answered, else the pointer slot as the position sees it);
//   - seen[ring[i]] of the ring slot just answered when the seen table
//     does not name it: zero (seen[h] is nonzero only while h is in the
//     ring, and the table names every nonzero one);
//   - seen[h] of a new hash h, a slot the seen table does not name that
//     the handler noted as a seen slot (node/handler.tl hd_seen_note, the
//     slots selection and the expiring-nonce mark hash): zero, likewise;
// anything else (2D nonces) goes to the store.
// The table's version chains, overlays and journal hold every pending
// write of those slots as they hold any slot's; the answer becomes the
// entry's committed value as any fill does.
//
// Sync: a committed value leaves the record table only at an eviction, so
// before each one (d3_idle) the ring slots committed since the last sync
// (the committed pointer then to the committed pointer now) and the seen
// slots of the hashes they held and hold are written into the tables from
// the entries' committed values; a key written since is resident until
// then (only eviction drops entries, and a version is never evicted). A
// ring that may have come round (as many slot entries on the owner as the
// ring holds) is read again after the eviction (in this process, its kept
// layers popped first). A committed destroy of the precompile (no chain
// makes one; the differential workload does) drops the tables (off 12). Only the store's owner process answers: the split
// mempool process and the builder read the store; the mempool process
// answers a noted seen slot from these tables under a generation word
// this file's owner publishes (node/state_disk3_rds.tl).
//
// Exits: 75 a table accessor outside the mapping.

@deterministic;

const D3H_CAP = 3000000;            // ring capacity (T11; 300,000 before, within it)
// Before T11 the precompile's pointer wraps at 300,000 (node/pc_lg_nonce.tl
// check_and_mark, its pre_t11 slot), from T11 at D3H_CAP. The tables hold
// every index below D3H_CAP either way (a pre-T11 ring's indices from
// 300,000 on stay zero in the store); what differs is where the pointer
// wraps, which the sync's walk and its lap rule follow. They tell the two
// apart from the committed pointer itself (d3h_fwd): one block moves it by
// fewer than 300,000 marks (each mark is a transaction of at least 21,000
// gas), so a block that takes it from below 300,000 to a smaller value
// wrapped there, and one at or past 300,000 is a T11 ring.
const D3H_CAP0 = 300000;
const D3H_QB = 201326592;           // seen table: 4,194,304 cells of V2Q_E (48)
const D3H_RB = 96000000;            // ring values: D3H_CAP * 32
const D3H_SB = 96000000;            // seen values: D3H_CAP entries * 32
const D3H_FB = 24000000;            // free seen entries: D3H_CAP * 8
const D3H_B = 417326592;            // all four
const D3H_M = 417330688;            // and a 4096-byte header (the builder's words)
const D3H_QMAX = 3565158;           // 85% of the cells: past this the set is not held

var d3h_mem: u64;                   // the mapping (shared with the builder), 0 before d3h_init
var d3h_pid: u64;                   // the process that answers from it
// 1 in d3h_pid's process, without a getpid per answer: once getpid has
// matched, a flag in the record table's private page (store/v3_rt.tl
// v3t_here: zero in every child forked after it was set) says so. A process
// without the flag asks getpid. d3h_pid's assignments clear nothing: they
// run in the process that already answers.
const D3H_HERE = 2;
fn d3h_me() -> u64 {
    if v3t_here(D3H_HERE) == 1 {
        return 1;
    }
    if d3_getpid() != d3h_pid {
        return 0;
    }
    v3t_here_set(D3H_HERE);
    return 1;
}
var d3h_st: u64;                    // 0 not built, 1 held, 2 not held, 3 a builder is reading it
var d3h_cpid: u64;
var d3h_slot: u64;                  // the builder's v2 reader slot
var d3h_polls: u64;
var d3h_wst: [u8; 16];
var d3h_p0: u64;                    // the committed ring pointer at the last build or sync
// The committed pointer's advance since d3h_p0, at full width (every
// commit's, d3h_track); 1 in d3h_wrap0 when one of those wrapped at the
// pre-T11 capacity; 1 in d3h_small while the ring is a pre-T11 one (it
// wrapped there and no pointer at or past it was seen since).
var d3h_adv: u64;
var d3h_wrap0: u64;
var d3h_small: u64;
var d3h_cap0: u64;                  // D3H_CAP0 (tests: TL_D3H_CAP0, a smaller pre-T11 capacity)
var d3h_nlap: u64;                  // syncs that walked a pre-T11 ring whole (it came round)
var d3h_ndrift: u64;                // syncs whose walk would not end at the pointer: rebuilt
var d3h_nq: u64;
var d3h_nj: u64;
var d3h_nf: u64;
var d3h_exp: u64;                   // the ring slot predicted next
var d3h_ev: u64;                    // 1: d3h_eraw is ring[d3h_exp]'s slot
var d3h_sv: u64;                    // 1: d3h_sraw is seen[the ring slot just answered]'s slot
var d3h_hr: u64;                    // answers: ring, seen, absent seen; to the store
var d3h_hs: u64;
var d3h_ha: u64;
var d3h_hn: u64;                    // of them: a new hash's, noted (d3h_noted)
var d3h_fall: u64;
var d3h_n_rhint: u64;              // ring misses answered at an offered index (d3h_ring_at)
var d3h_ms: Millis;
var d3h_syncs: u64;
var d3h_why: u64;
var d3h_naddr: [u8; 32] = "NONCE";
var d3h_ohk: [u8; 32];
var d3h_kb: [u8; 64];
var d3h_raw: [u8; 32];
var d3h_hk: [u8; 32];
var d3h_eraw: [u8; 32];
var d3h_sraw: [u8; 32];
var d3h_old: [u8; 32];
var d3h_w: [u8; 32];
var d3h_v: [u8; 32];
var d3h_hkv: u64;                   // 1: d3h_hk is keccak of d3h_raw2, the slot d3h_answer was last asked
var d3h_raw2: [u8; 32];
var d3h_check: u64;                 // 1 (tests, TL_D3H_CHECK=1): every answer read from the store too; a difference halts (75); 2 in the test builds also a canary (tests/d3_canary.tl d3t_h_noted)
var d3h_cmp: [u8; 32];
var d3h_m7: [u8; 48] = "state_disk3: nonce answer differs, path ";

// The tables' pages freed (state_disk3.tl d3_punch): they read as zeros in
// every process that maps them.
fn d3h_zero() -> u64 {
    if d3h_mem != 0 {
        d3_punch(d3h_tab(), D3H_M);
    }
    return 0;
}

// exit_group(2) of the builder (no memory argument; checked: tl0c/safety.tl
// sf_sys_ok).
@halts("halt primitive: stops the process") fn d3h_exit(code: u64) -> ! {
    syscall6(231, code, 0, 0, 0, 0, 0);
    return 0;
}

// the world seam: thin syscall wrappers a simulation world replaces
world state_disk3_hot_os { spawn: d3h_nice, d3h_wait; }

@trusted("raw syscall: setpriority(PRIO_PROCESS, this process, 10): the builder yields the cores to the node; no memory argument") fn d3h_nice() -> u64 {
    syscall6(141, 0, 0, 10, 0, 0, 0);
    return 0;
}

@trusted("raw syscall: wait4(pid, d3h_wst, WNOHANG when nohang, 0) on the builder this process forked, retried on EINTR; its own 16-byte status buffer") fn d3h_wait(pid: u64, nohang: u64) -> u64 {
    let r = syscall6(61, pid, bufaddr(d3h_wst), nohang, 0, 0, 0);
    while r == wsub(0, 4) fuel 1048576 {
        r = syscall6(61, pid, bufaddr(d3h_wst), nohang, 0, 0, 0);
    }
    return r;
}

// CLOCK_MONOTONIC in milliseconds (store/r3_sys.tl r3s_clock).
fn d3h_now() -> u64 {
    return r3s_clock(1) / 1000000;
}

@span(return, D3H_M) fn d3h_tab() -> u64 {
    if d3h_mem == 0 {
        exit(75);
    }
    return d3h_mem;
}

@span(return, D3H_QB) fn d3h_q() -> u64 {
    return mpt_sl(d3h_tab(), D3H_M, 0, D3H_QB);
}

@span(return, D3H_RB) fn d3h_ring() -> u64 {
    return mpt_sl(d3h_tab(), D3H_M, D3H_QB, D3H_RB);
}

@span(return, D3H_SB) fn d3h_svals() -> u64 {
    return mpt_sl(d3h_tab(), D3H_M, D3H_QB + D3H_RB, D3H_SB);
}

@span(return, D3H_FB) fn d3h_free() -> u64 {
    return mpt_sl(d3h_tab(), D3H_M, D3H_QB + D3H_RB + D3H_SB, D3H_FB);
}

@span(return, 64) fn d3h_hdr() -> u64 {
    return mpt_sl(d3h_tab(), D3H_M, D3H_B, 64);
}

@span(return, 32) fn d3h_rv(i: u64) -> u64 {
    if i >= D3H_CAP {
        exit(75);
    }
    return mpt_sl(d3h_ring(), D3H_RB, 32 * i, 32);
}

@span(return, 32) fn d3h_svv(j: u64) -> u64 {
    if j >= D3H_CAP {
        exit(75);
    }
    return mpt_sl(d3h_svals(), D3H_SB, 32 * j, 32);
}

@total @span(p, 8) fn d3h_put64be(p: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + i, (v >> (8 * (7 - i))) & 255);
        i = i + 1;
    }
    return 0;
}

// The low word of big-endian 32-byte p.
@total @span(p, 32) fn d3h_be64(p: u64) -> u64 {
    let v = 0;
    let i = 24;
    while i < 32 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// ring[i]'s raw slot: keccak(i . 2).
@span(out, 32) fn d3h_rslot(i: u64, out: u64) -> u64 {
    let b = bufaddr(d3h_kb);
    pf_zero(b, 64);
    d3h_put64be(mpt_sl(b, 64, 24, 8), i);
    d3h_put64be(mpt_sl(b, 64, 56, 8), 2);
    st_keccak256(b, 64, out);
    return 0;
}

// seen[h]'s raw slot: keccak(h . 1).
@span(h, 32, out, 32) fn d3h_sslot(h: u64, out: u64) -> u64 {
    let b = bufaddr(d3h_kb);
    pf_zero(b, 64);
    v3t_cp32(b, 64, 0, h, 32, 0);
    d3h_put64be(mpt_sl(b, 64, 56, 8), 1);
    st_keccak256(b, 64, out);
    return 0;
}

// The mapping, before anything forks (sb_store_load).
fn d3h_init() -> u64 {
    if d3h_mem == 0 {
        d3h_mem = nd_shm(D3H_M);
    }
    if d3hf_mem == 0 {
        d3hf_mem = nd_shm(D3HF_M);
    }
    d3h_pid = d3_getpid();
    d3h_st = 0;
    if d3h_cap0 == 0 || d3h_cap0 > D3H_CAP0 {
        d3h_cap0 = D3H_CAP0;
    }
    // the forked readers' words (node/state_disk3_rds.tl)
    return d3rs_init();
}

fn d3h_off(why: u64) -> u64 {
    d3rs_unheld();
    d3h_st = 2;
    d3h_why = why;
    d3hf_stop();
    d3h_zero();
    d3rs_repub();
    d3h_log(0);
    return 0;
}
unitless d3h_off "turns the hot lane off and returns 0; off is the verb, not an offset";

// Owner hk's slots the seen table names, from the store, into vals.
@span(oh, 32, vals, vb) fn d3h_scan(oh: u64, vals: u64, vb: u64) -> u64 {
    let t = 0;
    while t < SD2R_TRIES fuel SD2R_TRIES {
        sd2r_begin();
        let n = v2q_scan(oh, d3h_q(), D3H_QB, vals, vb);
        if sd2r_retry(t) == 0 {
            return n;
        }
        t = t + 1;
    }
    return V2_NONE;
}

// The tables read from the store (node/state_disk2_hot.tl's sd2h_build):
// every ring slot by index, then the seen slot of every hash the ring
// holds. 1 held, else 0 (not held: d3h_off).
fn d3h_build() -> u64 {
    if d3h_mem == 0 || v2_isopen == 0 {
        d3h_st = 2;
        return 0;
    }
    let t0 = d3h_now();
    d3h_ev = 0;
    d3h_sv = 0;
    let oh = bufaddr(d3h_ohk);
    st_keccak256(bufaddr(d3h_naddr), 20, oh);
    let raw = bufaddr(d3h_raw);
    let hk = bufaddr(d3h_hk);
    let i = 0;
    while i < D3H_CAP fuel D3H_CAP {
        d3h_rslot(i, raw);
        st_keccak256(raw, 32, hk);
        if v2q_put(d3h_q(), D3H_QB, hk, i) == 0 {
            return d3h_off(2);
        }
        i = i + 1;
    }
    let nr = d3h_scan(oh, d3h_ring(), D3H_RB);
    if nr == V2_NONE {
        return d3h_off(3);
    }
    pf_zero(d3h_q(), D3H_QB);
    d3h_nq = 0;
    d3h_nj = 0;
    d3h_nf = 0;
    i = 0;
    while i < D3H_CAP fuel D3H_CAP {
        let h = d3h_rv(i);
        if v3t_zero(h) == 0 {
            d3h_sslot(h, raw);
            st_keccak256(raw, 32, hk);
            if v2q_get(d3h_q(), D3H_QB, hk) == V2_NONE {
                if d3h_nq >= D3H_QMAX || d3h_nj >= D3H_CAP || v2q_put(d3h_q(), D3H_QB, hk, d3h_nj) == 0 {
                    return d3h_off(4);
                }
                d3h_nj = wadd(d3h_nj, 1);
                d3h_nq = wadd(d3h_nq, 1);
            }
        }
        i = i + 1;
    }
    let ns = d3h_scan(oh, d3h_svals(), D3H_SB);
    if ns == V2_NONE {
        return d3h_off(5);
    }
    d3h_exp = d3h_p0;
    d3h_st = 1;
    d3h_ms = wadd(d3h_ms, wsub(d3h_now(), t0));
    pf_w64(d3h_hdr(), 64, 32, nr);
    pf_w64(d3h_hdr(), 64, 40, d3h_ms);
    // held for the readers (in the owner only: a rebuild; the builder's
    // tables at their adoption)
    d3rs_held();
    return 1;
}

// The ring pointer (slot 3) as the store holds it, or D3H_CAP.
fn d3h_ptr_store() -> u64 {
    let w = bufaddr(d3h_w);
    v3t_z32(w, 32, 0);
    d3h_put64be(mpt_sl(w, 32, 24, 8), 3);
    let v = bufaddr(d3h_old);
    v3t_z32(v, 32, 0);
    sd2r_slot(bufaddr(d3h_naddr), w, v);
    let p = d3h_be64(v);
    if p >= D3H_CAP {
        return D3H_CAP;
    }
    return p;
}

// In the builder: the tables read over the reserved slot, its status in
// the header (1 held, 2 not), then exit.
fn d3h_child(slot: u64, ppid: u64) -> ! {
    // it dies with the node (store/v2_wal_file.tl v2wd_pdeath)
    v2wd_pdeath(ppid);
    d3h_nice();
    v2e_finonly = 1;
    sd2r_start(slot);
    let h = d3h_hdr();
    if d3h_build() == 1 {
        pf_w64(h, 64, 8, d3h_nq);
        pf_w64(h, 64, 16, d3h_nj);
        pf_w64(h, 64, 24, d3h_nf);
        pf_w64(h, 64, 0, 1);
        // its reader slot is the node's again from here (d3h_adopt
        // releases it): the feeder reads no store
        d3hf_feed();
    } else {
        pf_w64(h, 64, 0, 2);
    }
    d3h_exit(0);
    return 0;
}

fn d3h_start() -> u64 {
    let p = d3h_ptr_store();
    let slot = v2e_reserve();
    if p >= D3H_CAP || slot == 0 {
        if slot != 0 {
            v2e_release(slot);
        }
        return d3h_off(8);
    }
    d3h_p0 = p;
    d3h_track0();
    d3rs_unheld();
    d3h_zero();
    d3rs_repub();
    flush();
    let me = d3_getpid();
    let pid = nd_fork();
    if pid == 0 {
        d3h_child(slot, me);
        d3h_exit(0);
    }
    if pid >= 9223372036854775808 {
        v2e_release(slot);
        return d3h_off(9);
    }
    d3h_cpid = pid;
    d3h_slot = slot;
    d3h_pid = d3_getpid();
    d3h_st = 3;
    return 0;
}

fn d3h_adopt() -> u64 {
    let h = d3h_hdr();
    v2e_release(d3h_slot);
    d3h_slot = 0;
    if pf_r64(h, 64, 0) != 1 {
        return d3h_off(10);
    }
    d3h_nq = pf_r64(h, 64, 8);
    d3h_nj = pf_r64(h, 64, 16);
    d3h_nf = pf_r64(h, 64, 24);
    d3h_ms = pf_r64(h, 64, 40);
    d3h_exp = d3h_p0;
    d3h_ev = 0;
    d3h_sv = 0;
    d3h_st = 1;
    d3rs_held();
    d3h_log(pf_r64(h, 64, 32));
    return 1;
}

// The builder's tables adopted once it is done (wait 1: wait for it). Its
// status word is written after the tables; a builder that built them stays
// on as the feeder (d3hf_feed), so done is the word, not its exit; one
// that died without a status leaves the tables off (d3h_adopt).
fn d3h_poll(wait: u64) -> u64 {
    if d3h_st != 3 {
        return 0;
    }
    let s = pf_r64(d3h_hdr(), 64, 0);
    if s == 0 && wait == 0 {
        d3h_polls = wadd(d3h_polls, 1);
        if (d3h_polls & 4095) != 0 || d3h_wait(d3h_cpid, 1) != d3h_cpid {
            return 0;
        }
        return d3h_adopt();
    }
    let n = 0;
    while s == 0 && n < 600000 fuel 600000 {
        if d3h_wait(d3h_cpid, 1) == d3h_cpid {
            return d3h_adopt();
        }
        v2wd_nap(1000);
        s = pf_r64(d3h_hdr(), 64, 0);
        n = n + 1;
    }
    return d3h_adopt();
}

// At open: the builder forked when the store holds the owner's slots.
fn d3h_open() -> u64 {
    if d3h_mem == 0 || d3h_st == 3 {
        d3h_st = 2;
        return 0;
    }
    if d3_xe_on() == 1 {
        // xe's cold tier (node/state_disk3_xe.tl): xe holds the ring and
        // seen slots it writes in its arenas and keeps their entries
        // xe-owned, so a sync would take their stale committed values and a
        // forked reader's seen answer (state_disk3_rds.tl) would skip the
        // xe-owned miss rule: off, before the builder forks
        return d3h_off(13);
    }
    let oh = bufaddr(d3h_ohk);
    st_keccak256(bufaddr(d3h_naddr), 20, oh);
    let k1 = v2_k8(oh);
    let pos = v2x_find(V2Idx.Fs, k1, 0);
    if pos == V2X_NONE {
        pos = v2x_next(V2Idx.Fs, V2X_NONE);
    } else if v2x_k1(v2x_at(V2Idx.Fs, pos)) != k1 {
        pos = v2x_next(V2Idx.Fs, pos);
    }
    if pos == V2X_NONE || v2x_k1(v2x_at(V2Idx.Fs, pos)) != k1 {
        return d3h_off(6);
    }
    return d3h_start();
}

// 1 when addr20 is the Nonce precompile's.
@total @span(addr20, 20) fn d3h_is_owner(addr20: u64) -> u64 {
    if load64(addr20) != 0x45434e4f4e || load64(addr20 + 8) != 0 || pf_r32(addr20, 20, 16) != 0 {
        return 0;
    }
    return 1;
}

// Check mode (TL_D3H_CHECK): an index offered with a ring slot
// (hd_ringh) is the one whose raw slot it is, else halts (75); a wrong one
// would answer another slot's value, which a check of values alone misses
// when both hold the same hash (zero in a ring that has not come round).
var d3h_mrh: [u8; 48] = "state_disk3: ring hint differs ";
@span(raw, 32) fn d3h_hint_chk(raw: u64, i: u64) -> u64 {
    let x = bufaddr(d3h_cmp);
    d3h_rslot(i, x);
    return d3h_same(x, raw, bufaddr(d3h_mrh), wadd(i, 1));
}

// The ring index of raw slot raw, when it is ring[the predicted pointer]
// or ring[the pointer as the position sees it]; else D3H_CAP. A pointer
// the feeder's window covers (d3hf_covers: ring[p] was made resident
// between blocks) answers D3H_CAP at once: this miss is not ring[p], and
// no keccak is spent finding that out.
@span(raw, 32) fn d3h_ring_at(raw: u64) -> u64 {
    // the fast lane's own pointer for the slot it is looking up
    // (node/handler_ft.tl hd_ftn_mark: raw is hd_ringk, which it hashed
    // from hd_ringh - 1): within a block the pointer has moved past the
    // one the record table holds and the feeder's window
    // (and xe's ring fill, xe/xe_nst_d3.tl xn_ring_rd, the same way). The
    // index is taken as offered: check mode hashes it again
    if hd_ringh != 0 && hd_ringh <= D3H_CAP && v3t_eq32(raw, 32, 0, bufaddr(hd_ringk), 32, 0) == 1 {
        if d3h_check != 0 {
            d3h_hint_chk(raw, hd_ringh - 1);
        }
        d3h_n_rhint = wadd(d3h_n_rhint, 1);
        d3h_ev = 0;
        return hd_ringh - 1;
    }
    let er = bufaddr(d3h_eraw);
    if d3h_ev == 1 && v3t_eq32(raw, 32, 0, er, 32, 0) == 1 {
        return d3h_exp;
    }
    let w = bufaddr(d3h_w);
    v3t_z32(w, 32, 0);
    d3h_put64be(mpt_sl(w, 32, 24, 8), 3);
    let ep = v3t_sfind(bufaddr(d3h_naddr), w);
    let p = D3H_CAP;
    if ep != 0 {
        let v = bufaddr(d3h_v);
        v3t_sget(ep, v);
        p = d3h_be64(v);
        if p >= D3H_CAP {
            p = D3H_CAP;
        }
    }
    if p < D3H_CAP && d3hf_covers(p) == 1 {
        // the window's slots are resident, so this miss is no ring slot
        // in it, but it may be one past it: xe's ring fill (xe/xe_x3.tl
        // x3_ring_need) reads a whole block's ring slots ahead, well past
        // the feeder's window. Predicted: the next index after the last one
        // answered when that lies past the window, else the window's end
        // (one keccak, as an uncovered pointer's prediction costs; a miss
        // that is no ring slot then compares with it above, no keccak)
        let e = d3h_exp;
        if e >= D3H_CAP || d3hf_covers(e) == 1 {
            e = wadd(d3hf_cs, d3hf_cn);
            if e >= D3H_CAP {
                e = wsub(e, D3H_CAP);
            }
        }
        if d3h_ev == 1 && e == d3h_exp {
            return D3H_CAP;             // compared above
        }
        d3h_exp = e;
        d3h_rslot(e, er);
        d3h_ev = 1;
        if v3t_eq32(raw, 32, 0, er, 32, 0) == 1 {
            return e;
        }
        return D3H_CAP;
    }
    if d3h_ev == 0 {
        d3h_rslot(d3h_exp, er);
        d3h_ev = 1;
        if v3t_eq32(raw, 32, 0, er, 32, 0) == 1 {
            return d3h_exp;
        }
    }
    if p >= D3H_CAP || p == d3h_exp {
        return D3H_CAP;
    }
    d3h_exp = p;
    d3h_rslot(p, er);
    if v3t_eq32(raw, 32, 0, er, 32, 0) == 1 {
        return p;
    }
    return D3H_CAP;
}

// A record-table miss of (addr20, slot32): 1 with its finalized value in
// out32 when the tables answer it, else 0 (the store's).
@span(addr20, 20, slot32, 32, out32, 32) fn d3h_answer(addr20: u64, slot32: u64, out32: u64) -> u64 {
    let r = d3h_answer1(addr20, slot32, out32);
    if r != 0 && d3h_check != 0 {
        let v = bufaddr(d3h_cmp);
        v3t_z32(v, 32, 0);
        v2_slot(addr20, slot32, v);
        if v3t_eq32(v, 32, 0, out32, 32, 0) == 0 {
            d3h_puts(bufaddr(d3h_m7), 48);
            put_num(r);
            put(32);
            put_num(d3h_be64(out32));
            put(32);
            put_num(d3h_be64(v));
            put(10);
            flush();
            exit(75);
        }
    }
    if r == 0 {
        return 0;
    }
    return 1;
}

// 1 when slot32 is the seen slot the handler noted at its entry
// (node/handler.tl hd_seen_note; zero entries never match), else 0. The
// test builds' canary (tests/d3_canary.tl d3t_h_noted) takes every slot
// as noted, which the check must catch.
@span(slot32, 32) fn d3h_noted(slot32: u64) -> u64 {
    if d3t_h_noted() == 1 {
        return 1;
    }
    if v3t_zero(slot32) == 1 {
        return 0;
    }
    let k = mpt_sl(bufaddr(hd_snk), 2097152, 32 * (load64(slot32 + 24) & 65535), 32);
    return v3t_eq32(slot32, 32, 0, k, 32, 0);
}

// Check mode (TL_D3H_CHECK): a hinted hashed key (d3h_answer1) is
// st_keccak256 of the slot's bytes, else halts (75). The canary
// (the test builds', tests/d3_canary.tl d3t_h_hk) corrupts each first, which the
// check must catch.
var d3h_mhk: [u8; 48] = "state_disk3: hinted key differs";
@span(slot32, 32, hk, 32) fn d3h_hk_chk(slot32: u64, hk: u64) -> u64 {
    d3t_h_hk(hk);
    let x = bufaddr(d3h_cmp);
    st_keccak256(slot32, 32, x);
    return d3h_same(x, hk, bufaddr(d3h_mhk), 0);
}

// Check mode: x and y the same 32 bytes, else message m (48 bytes) and,
// when n is not 0, the number n - 1, and a halt (75). The checks of a
// hashed key (d3h_hk_chk) and of an offered ring index (d3h_hint_chk).
@span(x, 32, y, 32, m, 48) fn d3h_same(x: u64, y: u64, m: u64, n: u64) -> u64 {
    if v3t_eq32(x, 32, 0, y, 32, 0) == 0 {
        d3h_puts(m, 48);
        if n != 0 {
            put_num(n - 1);
        }
        put(10);
        flush();
        exit(75);
    }
    return 0;
}

// d3h_answer's: 0 not answered, else the path (1 seen, 2 absent seen, 3 ring).
@span(addr20, 20, slot32, 32, out32, 32) fn d3h_answer1(addr20: u64, slot32: u64, out32: u64) -> u64 {
    d3h_hkv = 0;
    if d3h_st == 3 && d3h_me() == 1 {
        d3h_poll(0);
    }
    if d3h_st != 1 || d3h_is_owner(addr20) == 0 || st_fork_rd == 3 || d3h_me() == 0 {
        return 0;
    }
    let hk = bufaddr(d3h_hk);
    // the hashed key selection's hint carries (store/mpt.tl st_hk_take)
    if st_hk_take(slot32, hk) == 0 {
        st_keccak256(slot32, 32, hk);
    } else if d3h_check != 0 {
        d3h_hk_chk(slot32, hk);
    }
    // the fill caches it, whoever answers (d3h_hk_of)
    v3t_cp32(bufaddr(d3h_raw2), 32, 0, slot32, 32, 0);
    d3h_hkv = 1;
    let j = v2q_get(d3h_q(), D3H_QB, hk);
    if j != V2_NONE && j < D3H_CAP {
        v3t_cp32(out32, 32, 0, d3h_svv(j), 32, 0);
        d3h_hs = wadd(d3h_hs, 1);
        return 1;
    }
    if d3h_sv == 1 && v3t_eq32(slot32, 32, 0, bufaddr(d3h_sraw), 32, 0) == 1 {
        v3t_z32(out32, 32, 0);
        d3h_ha = wadd(d3h_ha, 1);
        return 2;
    }
    if d3h_noted(slot32) == 1 {
        v3t_z32(out32, 32, 0);
        d3h_ha = wadd(d3h_ha, 1);
        d3h_hn = wadd(d3h_hn, 1);
        return 2;
    }
    let i = d3h_ring_at(slot32);
    if i >= D3H_CAP {
        d3h_fall = wadd(d3h_fall, 1);
        return 0;
    }
    let h = d3h_rv(i);
    v3t_cp32(out32, 32, 0, h, 32, 0);
    d3h_sv = 0;
    if v3t_zero(h) == 0 {
        d3h_sslot(h, bufaddr(d3h_sraw));
        d3h_sv = 1;
    }
    d3h_exp = i + 1;
    if d3h_exp >= D3H_CAP || (d3h_small == 1 && d3h_exp >= d3h_cap0) {
        d3h_exp = 0;
    }
    d3h_ev = 0;
    d3h_hr = wadd(d3h_hr, 1);
    return 3;
}

// seen[hs] := v in the tables: 1, or 0 when the set no longer fits;
// under the readers' generation (node/state_disk3_rds.tl).
@span(hs, 32, v, 32) fn d3h_seen_set(hs: u64, v: u64) -> u64 {
    d3rs_lock();
    let r = d3h_seen_set1(hs, v);
    d3rs_unlock();
    return r;
}

@span(hs, 32, v, 32) fn d3h_seen_set1(hs: u64, v: u64) -> u64 {
    let j = v2q_get(d3h_q(), D3H_QB, hs);
    if v3t_zero(v) == 1 {
        if j != V2_NONE && j < D3H_CAP {
            v2q_del(d3h_q(), D3H_QB, hs);
            v3t_z32(d3h_svv(j), 32, 0);
            if d3h_nf < D3H_CAP {
                pf_w64(d3h_free(), D3H_FB, 8 * d3h_nf, j);
                d3h_nf = wadd(d3h_nf, 1);
            }
            if d3h_nq > 0 {
                d3h_nq = d3h_nq - 1;
            }
        }
        return 1;
    }
    if j == V2_NONE {
        if d3h_nq >= D3H_QMAX {
            return 0;
        }
        if d3h_nf > 0 && d3h_nf <= D3H_CAP {
            d3h_nf = d3h_nf - 1;
            j = pf_r64(d3h_free(), D3H_FB, 8 * d3h_nf);
        } else if d3h_nj < D3H_CAP {
            j = d3h_nj;
            d3h_nj = wadd(d3h_nj, 1);
        } else {
            return 0;
        }
        if j >= D3H_CAP || v2q_put(d3h_q(), D3H_QB, hs, j) == 0 {
            return 0;
        }
        d3h_nq = wadd(d3h_nq, 1);
    }
    v3t_cp32(d3h_svv(j), 32, 0, v, 32, 0);
    return 1;
}

// seen[h]'s committed value, when the record table holds its entry, into
// the tables (an entry it does not hold was not written since the last
// sync: the tables have it). 1, or 0 when the set no longer fits.
@span(h, 32) fn d3h_sync_seen(h: u64) -> u64 {
    if v3t_zero(h) == 1 {
        return 1;
    }
    let raw = bufaddr(d3h_raw);
    d3h_sslot(h, raw);
    let e = v3t_sfind(bufaddr(d3h_naddr), raw);
    if e == 0 {
        return 1;
    }
    let v = bufaddr(d3h_v);
    v3t_scommitted(e, v);
    return d3h_seen_set(v3t_shs(e), v);
}

// ring[i] from its entry's committed value, and the seen slots of the hash
// it held and the one it holds.
fn d3h_sync_one(i: u64) -> u64 {
    let raw = bufaddr(d3h_raw);
    d3h_rslot(i, raw);
    let e = v3t_sfind(bufaddr(d3h_naddr), raw);
    if e == 0 {
        return 1;
    }
    let old = bufaddr(d3h_old);
    v3t_cp32(old, 32, 0, d3h_rv(i), 32, 0);
    v3t_scommitted(e, d3h_rv(i));
    if d3h_sync_seen(old) == 0 {
        return 0;
    }
    v3t_cp32(old, 32, 0, d3h_rv(i), 32, 0);
    return d3h_sync_seen(old);
}

// Before an eviction (between blocks, node/state_disk3.tl d3_idle): what
// commits wrote to the ring and the seen set since the last build or sync,
// into the tables.
fn d3h_sync() -> u64 {
    if d3h_st == 3 && d3h_pid == d3_getpid() {
        // the builder's tables are needed now: wait for it
        d3h_poll(1);
    }
    if d3h_st != 1 || d3h_pid != d3_getpid() {
        return 0;
    }
    // the readers' generation odd from here until after the eviction that
    // follows (d3h_after_evict; node/state_disk3_rds.tl)
    d3rs_lock();
    d3h_ev = 0;
    d3h_sv = 0;
    let a = v3t_afind(bufaddr(d3h_naddr));
    if a == 0 {
        return 0;
    }
    let w = bufaddr(d3h_w);
    v3t_z32(w, 32, 0);
    d3h_put64be(mpt_sl(w, 32, 24, 8), 3);
    let ep = v3t_sfind(bufaddr(d3h_naddr), w);
    if ep == 0 {
        return 0;
    }
    let v = bufaddr(d3h_v);
    v3t_scommitted(ep, v);
    let p1 = d3h_be64(v);
    if p1 >= D3H_CAP {
        return d3h_off(11);
    }
    // where the pointer wraps: the pre-T11 capacity when it wrapped there
    // since the last sync (a T11 wrap as well would be past a lap of it)
    let cap = D3H_CAP;
    if d3h_wrap0 == 1 {
        cap = d3h_cap0;
    }
    if v3t_anslots(a) >= D3H_CAP || d3h_adv >= D3H_CAP || d3h_p0 >= cap || d3h_ahead(cap) != p1 {
        // the ring may have come round since (or a walk would not end at
        // the pointer): read it all again after the eviction
        if d3h_adv < D3H_CAP && d3h_p0 < cap && d3h_ahead(cap) != p1 {
            d3h_ndrift = wadd(d3h_ndrift, 1);
        }
        d3h_st = 0;
        d3rs_unheld();
        return 0;
    }
    let t0 = d3h_now();
    let i = d3h_p0;
    let n = 0;
    let all = 0;
    if d3h_lap(cap) == 1 {
        // a pre-T11 ring came round since the last sync: any index of it
        // may have been written since, so every one is synced
        all = 1;
        d3h_nlap = wadd(d3h_nlap, 1);
    }
    while (all == 1 || i != p1) && n < cap && n < D3H_CAP fuel D3H_CAP {
        if d3h_sync_one(i) == 0 {
            return d3h_off(7);
        }
        i = wadd(i, 1);
        if i >= cap {
            i = 0;
        }
        n = n + 1;
    }
    d3h_adv = 0;
    d3h_wrap0 = 0;
    d3h_p0 = p1;
    d3h_exp = p1;
    d3h_syncs = wadd(d3h_syncs, 1);
    d3h_ms = wadd(d3h_ms, wsub(d3h_now(), t0));
    if d3_mib < 64 {
        // tests' tiny budgets: a line at every sync
        d3h_log(n);
    }
    return 0;
}

// The pointer's advance from a to b over one block (or the gap a build
// starts with): from below the pre-T11 capacity to a smaller value it
// wrapped there (d3h_wrap0, d3h_small); a pointer at or past that
// capacity is a T11 ring's (d3h_small 0). See D3H_CAP0.
fn d3h_fwd(a: u64, b: u64) -> u64 {
    if b >= a {
        if b >= d3h_cap0 {
            d3h_small = 0;
        }
        return wsub(b, a);
    }
    if a >= d3h_cap0 {
        d3h_small = 0;
        return wadd(wsub(D3H_CAP, a), b);
    }
    d3h_wrap0 = 1;
    d3h_small = 1;
    return wadd(wsub(d3h_cap0, a), b);
}

// 1 when the advance since the last sync is a lap of a ring of capacity cap.
fn d3h_lap(cap: u64) -> u64 {
    if d3h_adv >= cap {
        return 1;
    }
    return 0;
}

// Where a walk from d3h_p0 over the advance ends, the ring wrapping at cap.
fn d3h_ahead(cap: u64) -> u64 {
    if cap == 0 {
        return D3H_CAP;
    }
    let e = wadd(d3h_p0, d3h_adv % cap);
    if e >= cap {
        e = wsub(e, cap);
    }
    return e;
}

// The pointer slot's (slot 3) entry, or 0 when the record table holds none.
fn d3h_ptr_ent() -> u64 {
    let w = bufaddr(d3h_w);
    v3t_z32(w, 32, 0);
    d3h_put64be(mpt_sl(w, 32, 24, 8), 3);
    return v3t_sfind(bufaddr(d3h_naddr), w);
}

// At a build (d3h_p0 the store's pointer): the advance starts at the gap to
// the committed pointer the record table holds (none: 0).
fn d3h_track0() -> u64 {
    d3h_adv = 0;
    d3h_wrap0 = 0;
    let ep = d3h_ptr_ent();
    if ep == 0 {
        return 0;
    }
    let v = bufaddr(d3h_v);
    v3t_scommitted(ep, v);
    let pc = d3h_be64(v);
    if pc >= D3H_CAP || d3h_p0 >= D3H_CAP {
        d3h_adv = D3H_CAP;
        return 0;
    }
    d3h_adv = d3h_fwd(d3h_p0, pc);
    return 0;
}

// A commit of the slot the table is positioned at (d3h_commit, before
// v3t_commit1): its move of the pointer added to the advance. A slot that
// wrote the pointer holds its entry (an eviction drops no version), so no
// entry is no move.
fn d3h_track() -> u64 {
    let ep = d3h_ptr_ent();
    if ep == 0 {
        return 0;
    }
    let v = bufaddr(d3h_v);
    v3t_scommitted(ep, v);
    let a = d3h_be64(v);
    v3t_sget(ep, v);
    let b = d3h_be64(v);
    if a >= D3H_CAP || b >= D3H_CAP {
        d3h_adv = D3H_CAP;
        return 0;
    }
    d3h_adv = wadd(d3h_adv, d3h_fwd(a, b));
    return 0;
}

// After an eviction: a ring that may have come round is read again, here,
// over the finalized store (the kept layers popped first).
fn d3h_after_evict() -> u64 {
    if d3h_st == 0 && d3h_mem != 0 && d3h_pid == d3_getpid() {
        d3_kpop_to(0);
        let p = d3h_ptr_store();
        if p >= D3H_CAP {
            return d3h_off(1);
        }
        d3h_p0 = p;
        d3h_track0();
        d3h_zero();
        d3rs_repub();
        d3h_build();
        d3h_log(0);
    }
    // the sync's generation even again (when held)
    d3rs_unlock();
    return 0;
}

// A commit of overlay slot x (node/state_disk3.tl d3_commit1, before
// v3t_commit1): a destroy of the precompile in it would empty the store's
// slots of it under the tables, so they are dropped (no chain destroys a
// precompile; a workload may).
fn d3h_commit(x: u64) -> u64 {
    if d3h_st == 0 || d3h_st == 2 || d3h_me() == 0 {
        return 0;
    }
    d3h_track();
    if v3t_ov_wipes(x) == 0 {
        return 0;
    }
    let a = v3t_afind(bufaddr(d3h_naddr));
    if a != 0 && v3t_awipe_in(a, x) != 0 {
        if d3h_st == 3 {
            d3h_poll(1);
        }
        return d3h_off(12);
    }
    return 0;
}

// d3h_answer's hashed key of slot32, for the fill to cache (v3t_sfill_h):
// 1 when it computed one for this slot.
@span(slot32, 32) fn d3h_hk_of(slot32: u64) -> u64 {
    if d3h_hkv == 0 || v3t_eq32(slot32, 32, 0, bufaddr(d3h_raw2), 32, 0) == 0 {
        return 0;
    }
    return 1;
}

@span(return, 32) fn d3h_hkbuf() -> u64 {
    return mpt_sl(bufaddr(d3h_hk), 32, 0, 32);
}

// --- the feeder: ring and seen entries resident ahead of the pointer ---------
//
// Every expiring-nonce transaction reads ring[ptr] and seen[ring[ptr]]:
// slots the record table dropped since the ring last came round, so two
// misses each answered here (a keccak of the slot to find it, a v2q probe,
// the fill) on the validator's thread. Instead the builder, once its
// tables are adopted, stays on as the FEEDER: between blocks the node asks
// it (one request at a time, through a mapping of its own) for the next
// window of ring indices from the pointer, and it writes, per index i, the
// tuple (i + 1, ring[i]'s raw slot and its keccak, the hash h the table
// held, seen[h]'s raw slot and its keccak): pure functions of i and of the
// h it stores beside them. At the next block's end (d3_idle, after any
// eviction) the node inserts from that buffer, for every index from the
// pointer on, ring[i]'s entry with the table's value and seen[h]'s entry
// with the seen table's value when h is still what the table holds (each
// only when the record table has no entry: then the table's value is the
// finalized one, as for d3h_answer's misses), their hashed keys cached. The
// node writes the request words, the feeder the tuples and the done word,
// and the node reads a buffer only once the feeder said it is done and
// before it asks again (the next request takes the other buffer): one
// writer per word. The feeder's reads of the table may race the node's
// syncs; its h is stored with the hashes it computed from it and compared
// with the table's at insertion, so a torn or old read only skips a seen
// entry. TL_D3H_CHECK=1 recomputes every hash and reads every value from
// the store too (75 on a difference). TL_D3H_FEED=0: no feeder; 9 in the
// test builds: the canary (tests/d3_canary.tl d3t_h_feed).
const D3HF_N = 65536;               // ring indices one request covers at most
const D3HF_TE = 192;                // 0 i + 1 | 32 ring raw | 64 its keccak | 96 h | 128 seen raw | 160 its keccak
const D3HF_BB = 12582912;           // a buffer: D3HF_N * D3HF_TE
const D3HF_M = 25169920;            // a 4096-byte header and two buffers
// header: 0 request number (node) | 8 its first ring index | 16 its count |
// 24 stop (node) | 64 the last request done (feeder)

var d3hf_mem: u64;
var d3hf_on: u64;                   // the node uses the feeder unless 0 (TL_D3H_FEED, default 1; 9 in the test builds also a canary, tests/d3_canary.tl d3t_h_feed)
var d3hf_seq: u64;                  // the node's last request
var d3hf_p: u64;                    // its first index and count
var d3hf_n: u64;
var d3hf_prev: u64;                 // the pointer at the last request
var d3hf_cs: u64;                   // the window inserted: from cs, cn indices
var d3hf_cn: u64;
var d3hf_nr: u64;                   // entries inserted: ring, seen
var d3hf_ns: u64;
var d3hf_nx: u64;                   // tuples refused (index or hash changed)
var d3hf_nb: u64;                   // buffers adopted
// What the last adoption left resident (d3hf_adopt): every ring index from
// d3hf_rcs on, d3hf_rcn of them, with what the seen table named; it still
// is while no entry was evicted, no sync changed the tables and no wipe
// scan ran since (d3hf_rmark), so the next adoption starts past it.
var d3hf_rcs: u64;
var d3hf_rcn: u64;
var d3hf_rmk: u64;
// TL_D3HF_KEEP=1 (default 0): the window stays resident across evictions
// and syncs by the lap rule below; 0: any eviction, sync or wipe scan ends
// it (each adoption then probes the whole window again)
var d3hf_keep: u64;
var d3hf_rst: u64;                  // the slot hand's steps when the window's oldest referenced bit was set
var d3hf_rshw: u64;                 // and the slot slab's high-water mark then
var d3hf_nk: u64;                   // indices adoptions skipped as resident
var d3hf_wr: [u64; 16];             // a group's home cells: ring slots, seen slots
var d3hf_ws: [u64; 16];
var d3hf_t1: [u8; 32];
var d3hf_t2: [u8; 32];
var d3hf_m: [u8; 48] = "state_disk3: nonce feeder differs at";

@span(return, D3HF_M) fn d3hf_tab() -> u64 {
    if d3hf_mem == 0 {
        exit(75);
    }
    return d3hf_mem;
}

@span(return, 128) fn d3hf_hdr() -> u64 {
    return mpt_sl(d3hf_tab(), D3HF_M, 0, 128);
}

@span(return, D3HF_TE) fn d3hf_t(b: u64, j: u64) -> u64 {
    if b > 1 || j >= D3HF_N {
        exit(75);
    }
    return mpt_sl(d3hf_tab(), D3HF_M, 4096 + b * D3HF_BB + j * D3HF_TE, D3HF_TE);
}

// The feeder told to exit (d3h_off).
fn d3hf_stop() -> u64 {
    if d3hf_mem != 0 && d3hf_on != 0 {
        pf_w64(d3hf_hdr(), 128, 24, 1);
    }
    d3hf_cn = 0;
    return 0;
}

// 1 when ring index p is in the window the last adoption made resident.
@total fn d3hf_covers(p: u64) -> u64 {
    if d3hf_cn == 0 || p >= D3H_CAP || d3hf_cs >= D3H_CAP {
        return 0;
    }
    let k = wsub(wadd(p, D3H_CAP), d3hf_cs);
    if k >= D3H_CAP {
        k = wsub(k, D3H_CAP);
    }
    if k < d3hf_cn {
        return 1;
    }
    return 0;
}

// In the feeder: request b's n tuples from ring index p on.
fn d3hf_fill(b: u64, p: u64, n: u64) -> u64 {
    let i = p;
    let j = 0;
    while j < n && j < D3HF_N && i < D3H_CAP fuel D3HF_N {
        let t = d3hf_t(b, j);
        let rr = mpt_sl(t, D3HF_TE, 32, 32);
        d3h_rslot(i, rr);
        st_keccak256(rr, 32, mpt_sl(t, D3HF_TE, 64, 32));
        // the test builds' canary: a hashed key off by a bit
        d3t_h_feed(t, i);
        let h = mpt_sl(t, D3HF_TE, 96, 32);
        v3t_cp32(h, 32, 0, d3h_rv(i), 32, 0);
        if v3t_zero(h) == 1 {
            v3t_z32(t, D3HF_TE, 128);
            v3t_z32(t, D3HF_TE, 160);
        } else {
            let sr = mpt_sl(t, D3HF_TE, 128, 32);
            d3h_sslot(h, sr);
            st_keccak256(sr, 32, mpt_sl(t, D3HF_TE, 160, 32));
        }
        pf_w64(t, D3HF_TE, 0, i + 1);
        i = i + 1;
        if i >= D3H_CAP {
            i = 0;
        }
        j = j + 1;
    }
    return 0;
}

// The feeder's loop (the builder's process, once its tables were adopted):
// each new request filled, then its number published; it exits when told
// to, and dies with the node (v2wd_pdeath).
fn d3hf_feed() -> u64 {
    if d3hf_mem == 0 {
        return 0;
    }
    let h = d3hf_hdr();
    let done = pf_r64(h, 128, 64);
    let it = 0;
    while it < 4611686018427387904 fuel 4611686018427387904 {
        if pf_r64(h, 128, 24) != 0 {
            return 0;
        }
        let s = pf_r64(h, 128, 0);
        if s != 0 && s != done {
            d3hf_fill(s & 1, pf_r64(h, 128, 8), pf_r64(h, 128, 16));
            done = s;
            pf_w64(h, 128, 64, s);
        } else {
            v2wd_nap(1000);
        }
        it = it + 1;
    }
    return 0;
}

fn d3hf_poll() -> u64 {
    if d3h_st == 3 && d3h_pid == d3_getpid() {
        d3h_poll(0);
    }
    return 0;
}

// The pointer as the position sees it (D3H_CAP: not resident).
fn d3hf_ptr() -> u64 {
    let w = bufaddr(d3h_w);
    v3t_z32(w, 32, 0);
    d3h_put64be(mpt_sl(w, 32, 24, 8), 3);
    let ep = v3t_sfind(bufaddr(d3h_naddr), w);
    if ep == 0 {
        return D3H_CAP;
    }
    let v = bufaddr(d3h_v);
    v3t_sget(ep, v);
    let p = d3h_be64(v);
    if p >= D3H_CAP {
        return D3H_CAP;
    }
    return p;
}

// Check mode: the tuple's hash of raw (at off) recomputed, and the value
// val the store's.
@span(t, D3HF_TE, val, 32) fn d3hf_check(t: u64, off: u64, val: u64) -> u64 {
    if d3h_check != 1 || off > 160 {
        return 0;
    }
    let x = bufaddr(d3hf_t1);
    st_keccak256(mpt_sl(t, D3HF_TE, off, 32), 32, x);
    let y = bufaddr(d3hf_t2);
    v3t_z32(y, 32, 0);
    v2_slot(bufaddr(d3h_naddr), mpt_sl(t, D3HF_TE, off, 32), y);
    if v3t_eq32(x, 32, 0, t, D3HF_TE, off + 32) == 0 || v3t_eq32(y, 32, 0, val, 32, 0) == 0 {
        d3h_puts(bufaddr(d3hf_m), 48);
        put(32);
        put_num(off);
        put(10);
        flush();
        exit(75);
    }
    return 0;
}

// The table changes under which a resident window may not stay resident:
// evictions, the tables' syncs and wipe scans so far (0 never matches: the
// first adoption has nothing to keep).
//
// TL_D3HF_KEEP=1: wipe scans only. An adoption sets the
// referenced bit of every window entry it probes or inserts (v3t_sref; a
// fill sets it too), and CLOCK eviction drops an entry only at the slot
// hand's second pass over it after that, a whole lap of the slab (v3t_shw
// steps, which only grows) later at least. So no window entry was evicted
// while the hand moved fewer than the high-water mark's steps since the
// oldest bit was set (d3hf_rst, d3hf_rshw); past half of that the next
// adoption probes the whole window again, setting every bit anew. A sync
// writes only the ring indices committed since the last one (behind the
// pointer, the window starts at it) and the seen slots of the hashes they
// held and hold, which no index ahead of the pointer holds (a hash is in
// the ring once while seen names it), so it changes nothing an adoption
// inserted. Nothing here is needed for the answers' values: a window index
// wrongly taken as resident only sends its miss to the store
// (node/state_disk3.tl d3_slot), as before the feeder.
fn d3hf_rmark() -> u64 {
    if d3hf_keep == 0 {
        return wadd(wadd(wadd(v3t_stat(4), v3t_stat(5)), wadd(v3t_stat(6), d3h_syncs)), 1);
    }
    return wadd(v3t_stat(6), 1);
}

// 1 while the window's referenced bits still hold it resident (the lap
// rule above), with half a lap to spare.
fn d3hf_lap_ok() -> u64 {
    if d3hf_keep == 0 {
        return 1;
    }
    let shw = v3t_stat(20);
    if shw < d3hf_rshw {
        return 0;
    }
    if wsub(v3t_stat(19), d3hf_rst) >= d3hf_rshw / 2 {
        return 0;
    }
    return 1;
}

// Indices from p on the last adoption left resident (0 when it may not
// hold any more).
fn d3hf_kept(p: u64) -> u64 {
    if d3hf_rcn == 0 || d3hf_rmk != d3hf_rmark() || p >= D3H_CAP || d3hf_rcs >= D3H_CAP || d3hf_lap_ok() == 0 {
        return 0;
    }
    let d = wsub(wadd(p, D3H_CAP), d3hf_rcs);
    if d >= D3H_CAP {
        d = wsub(d, D3H_CAP);
    }
    if d > d3hf_rcn {
        return 0;
    }
    return d3hf_rcn - d;
}

// Tuples j0 .. j0 + m of buffer b warmed: the home buckets of their ring and
// seen slots (the other bucket too when a home spilled), then the entries
// they name (store/v3_rt.tl v3t_shome,
// v3t_swent), so the group's index misses overlap.
fn d3hf_warm(b: u64, j0: u64, m: u64) -> u64 {
    let own = bufaddr(d3h_naddr);
    let g = 0;
    while g < 16 fuel 16 {
        if g >= m || wadd(j0, g) >= D3HF_N {
            break;
        }
        let t = d3hf_t(b, wadd(j0, g));
        d3hf_wr[g] = v3t_shome(own, mpt_sl(t, D3HF_TE, 32, 32));
        d3hf_ws[g] = 0;
        if v3t_zero(mpt_sl(t, D3HF_TE, 96, 32)) == 0 {
            d3hf_ws[g] = v3t_shome(own, mpt_sl(t, D3HF_TE, 128, 32));
        }
        g = g + 1;
    }
    let q = 0;
    while q < 16 fuel 16 {
        if q >= g {
            break;
        }
        v3t_swent(d3hf_wr[q]);
        v3t_swent(d3hf_ws[q]);
        q = q + 1;
    }
    return 0;
}

// Buffer b (request d3hf_p, d3hf_n): every index from the pointer p on
// made resident; the window covered from p is what was (d3hf_covers).
// Indices the last adoption left resident are skipped (d3hf_kept): probing
// them again finds every entry it would insert.
fn d3hf_adopt(b: u64, p: u64) -> u64 {
    let kept = d3hf_kept(p);
    d3hf_rcn = 0;
    let own = bufaddr(d3h_naddr);
    let a = d3_acct(own);
    if d3_scold(a) != 1 {
        return 0;
    }
    let k = wsub(wadd(p, D3H_CAP), d3hf_p);
    if k >= D3H_CAP {
        k = wsub(k, D3H_CAP);
    }
    if k >= d3hf_n || wadd(v3t_stat(1), wadd(wmul(d3hf_n, 2), 4096)) >= v3t_smax() {
        return 0;
    }
    d3hf_nb = wadd(d3hf_nb, 1);
    if d3_mib < 64 && (d3hf_nb & 63) == 1 {
        // tests' small budgets: a line now and then (the last one counts)
        d3h_log(0);
    }
    let ok = 1;
    d3hf_cs = p;
    d3hf_cn = 0;
    let j = k;
    let i = p;
    if kept == 0 || kept >= D3H_CAP {
        // every index probed below: every referenced bit set from here
        d3hf_rst = v3t_stat(19);
        d3hf_rshw = v3t_stat(20);
    }
    if kept > 0 && kept < D3H_CAP {
        // the start of the window is resident already
        d3hf_cn = kept;
        d3hf_nk = wadd(d3hf_nk, kept);
        j = wadd(k, kept);
        i = wadd(p, kept) % D3H_CAP;
    }
    let wj = j;
    while j < d3hf_n && j < D3HF_N fuel D3HF_N {
        if j == wj {
            d3hf_warm(b, j, wsub(d3hf_n, j));
            wj = wadd(j, 16);
        }
        let t = d3hf_t(b, j);
        if pf_r64(t, D3HF_TE, 0) != i + 1 {
            d3hf_nx = wadd(d3hf_nx, 1);
            ok = 0;
        } else {
            let rr = mpt_sl(t, D3HF_TE, 32, 32);
            let fr = v3t_sfind(own, rr);
            if fr == 0 {
                d3hf_check(t, 32, d3h_rv(i));
                v3t_sfill_h(v3t_own(D3Site.Feed), a, own, rr, d3h_rv(i), mpt_sl(t, D3HF_TE, 64, 32));
                d3hf_nr = wadd(d3hf_nr, 1);
            } else if d3hf_keep == 1 {
                v3t_sref(fr);
            }
            let h = d3h_rv(i);
            if v3t_zero(h) == 0 {
                if v3t_eq32(h, 32, 0, t, D3HF_TE, 96) == 0 {
                    d3hf_nx = wadd(d3hf_nx, 1);
                } else {
                    let sr = mpt_sl(t, D3HF_TE, 128, 32);
                    let fs = v3t_sfind(own, sr);
                    if fs != 0 && d3hf_keep == 1 {
                        v3t_sref(fs);
                    }
                    if fs == 0 {
                        let q = v2q_get(d3h_q(), D3H_QB, mpt_sl(t, D3HF_TE, 160, 32));
                        if q != V2_NONE && q < D3H_CAP {
                            d3hf_check(t, 128, d3h_svv(q));
                            v3t_sfill_h(v3t_own(D3Site.Feed), a, own, sr, d3h_svv(q), mpt_sl(t, D3HF_TE, 160, 32));
                            d3hf_ns = wadd(d3hf_ns, 1);
                        }
                    }
                }
            }
            if ok == 1 {
                d3hf_cn = wadd(d3hf_cn, 1);
            }
        }
        i = i + 1;
        if i >= D3H_CAP {
            i = 0;
        }
        j = j + 1;
    }
    d3hf_rcs = d3hf_cs;
    d3hf_rcn = d3hf_cn;
    d3hf_rmk = d3hf_rmark();
    return 0;
}

// Between blocks (node/state_disk3.tl d3_idle, after any eviction), in the
// owner: the done buffer's entries inserted, and the next window asked
// for: from the pointer, three times the last block's advance and 1,024
// more (at most D3HF_N).
fn d3hf_step() -> u64 {
    let t0 = r3s_now();
    let rc = d3hf_step0();
    d3_lt(4, t0);
    return rc;
}

fn d3hf_step0() -> u64 {
    d3hf_cn = 0;
    // a builder that finished while no miss polled it, adopted here (a
    // table that holds the owner's slots never asks d3h_answer again)
    d3hf_poll();
    if d3hf_on == 0 || d3hf_mem == 0 || d3h_st != 1 || d3h_pid != d3_getpid() || st_fork_rd == 3 {
        return 0;
    }
    let p = d3hf_ptr();
    if p >= D3H_CAP {
        return 0;
    }
    let h = d3hf_hdr();
    let done = pf_r64(h, 128, 64);
    if d3hf_seq != 0 && done != d3hf_seq {
        // the feeder is still on the last request
        return 0;
    }
    if d3hf_seq != 0 {
        d3hf_adopt(d3hf_seq & 1, p);
    }
    let adv = wsub(wadd(p, D3H_CAP), d3hf_prev);
    if adv >= D3H_CAP {
        adv = wsub(adv, D3H_CAP);
    }
    if d3hf_seq == 0 {
        adv = 0;
    }
    let n = wadd(wmul(adv, 3), 1024);
    if n > D3HF_N {
        n = D3HF_N;
    }
    d3hf_prev = p;
    d3hf_p = p;
    d3hf_n = n;
    d3hf_seq = wadd(d3hf_seq, 1);
    pf_w64(h, 128, 8, p);
    pf_w64(h, 128, 16, n);
    pf_w64(h, 128, 0, d3hf_seq);
    return 0;
}

// Counters: 0 the state (0 not built, 1 held, 2 not held, 3 building),
// 1 ring answers, 2 seen answers, 3 absent-seen answers, 4 misses sent to
// the store, 5 syncs, 6 and 7 ring and seen entries the feeder's windows
// made resident, 8 absent-seen answers of noted new hashes.
@total fn d3h_stat(i: u64) -> u64 {
    if i == 0 {
        return d3h_st;
    }
    if i == 1 {
        return d3h_hr;
    }
    if i == 2 {
        return d3h_hs;
    }
    if i == 3 {
        return d3h_ha;
    }
    if i == 4 {
        return d3h_fall;
    }
    if i == 6 {
        return d3hf_nr;
    }
    if i == 7 {
        return d3hf_ns;
    }
    if i == 8 {
        return d3h_hn;
    }
    return d3h_syncs;
}

var d3h_m0: [u8; 48] = "state_disk3: nonce ring ";
var d3h_m1: [u8; 16] = " seen ";
var d3h_m2: [u8; 16] = " ms ";
var d3h_m3: [u8; 16] = " syncs ";
var d3h_m4: [u8; 32] = " answers ring/seen/absent ";
var d3h_m5: [u8; 16] = " to store ";
var d3h_m6: [u8; 16] = " off ";
var d3h_m8: [u8; 32] = " fed ring/seen/refused/bufs ";
var d3h_m9: [u8; 16] = " new ";
var d3h_m10: [u8; 16] = " kept ";
var d3h_m11: [u8; 16] = " laps ";
var d3h_m12: [u8; 16] = " drift ";
var d3h_m13: [u8; 16] = " hinted ";

@total @span(p, n) fn d3h_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let c = load8(p + i);
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

// "state_disk3: nonce ring <n> seen <s> ms <ms> syncs <k> answers
// ring/seen/absent <r> <s> <a> to store <f> fed ring/seen/refused/bufs
// <r> <s> <x> <b> new <a of them noted> kept <indices adoptions
// skipped> laps <pre-T11 laps synced whole> drift <rebuilds for a walk
// that would not end at the pointer> hinted <ring misses found at an
// offered index>[ off <why>]"
fn d3h_log(n: u64) -> u64 {
    d3h_puts(bufaddr(d3h_m0), 48);
    put_num(n);
    d3h_puts(bufaddr(d3h_m1), 16);
    put_num(d3h_nq);
    d3h_puts(bufaddr(d3h_m2), 16);
    put_num(d3h_ms);
    d3h_puts(bufaddr(d3h_m3), 16);
    put_num(d3h_syncs);
    d3h_puts(bufaddr(d3h_m4), 32);
    put_num(d3h_hr);
    put(32);
    put_num(d3h_hs);
    put(32);
    put_num(d3h_ha);
    d3h_puts(bufaddr(d3h_m5), 16);
    put_num(d3h_fall);
    d3h_puts(bufaddr(d3h_m8), 32);
    put_num(d3hf_nr);
    put(32);
    put_num(d3hf_ns);
    put(32);
    put_num(d3hf_nx);
    put(32);
    put_num(d3hf_nb);
    d3h_puts(bufaddr(d3h_m9), 16);
    put_num(d3h_hn);
    d3h_puts(bufaddr(d3h_m10), 16);
    put_num(d3hf_nk);
    d3h_puts(bufaddr(d3h_m11), 16);
    put_num(d3h_nlap);
    d3h_puts(bufaddr(d3h_m12), 16);
    put_num(d3h_ndrift);
    d3h_puts(bufaddr(d3h_m13), 16);
    put_num(d3h_n_rhint);
    if d3h_st == 2 {
        d3h_puts(bufaddr(d3h_m6), 16);
        put_num(d3h_why);
    }
    put(10);
    flush();
    return 0;
}

unitless d3hf_check.off "a byte offset in a tuple, kept u64: callers pass 32 and 128 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
