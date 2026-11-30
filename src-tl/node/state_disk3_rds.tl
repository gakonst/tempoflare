// state_disk3_rds.tl: the split mempool process (TL_SPLITVAL=1,
// node/state_disk3_rd.tl) and any other forked reader answer a noted seen
// slot of the expiring-nonce precompile from the store owner's resident
// seen set (node/state_disk3_hot.tl's d3h_* tables, in the shared mapping
// d3h_mem that d3h_init makes before anything forks) instead of the store
// (prefix d3rs_; docs/engine/disk3.md 9). Admission reads seen[R] of every
// expiring-nonce transaction's new replay hash R: always zero and never in
// the record table, so each was a store read through the v2 reader slot
// (keccak, layer lookups, page reads).
//
// Which slots: only (Nonce precompile, k) where k equals the entry the
// caller noted (node/handler.tl hd_seen_note: hd_snk holds only slots
// computed as keccak(h . 1) from some h, so k is seen[h]; node/adm_fast.tl
// af_admit notes its seen slot before the read, the handler's mark notes
// seen[new] and seen[ring[ptr]]). Never a slot by its value alone.
//
// The owner publishes, in the 4096-byte header page of d3h's mapping (at
// D3RS_OFF; the builder's words are its first 64 bytes), four words with
// one writer, the owner (d3rs_own: d3h_pid; the builder child writes none):
//   0 the generation: odd while the tables change or are not held (a
//     build, an off, the ring come round), even while held and still;
//     never 0 once published and never repeated (a private counter,
//     republished after d3h_zero's MADV_REMOVE zeroes the page: d3rs_repub)
//   8 held: 1 while the tables are held (d3h_st 1), else 0
//   16 S: the table's epoch (store/v3_rt.tl v3t_epoch, commits so far) when
//     they last became still (a sync's end, an adoption, a rebuild)
//   24 P: the committed ring pointer their ring table holds (d3h_p0)
// Every v2q_put/v2q_del of the seen table and every value or free-list
// change by the owner happens under an odd generation: d3h_seen_set locks
// around itself, d3h_sync locks from its start until after the eviction
// that follows it (d3h_after_evict unlocks), builds, adoptions and offs
// publish held 0 first (d3rs_unheld), and the tables are held again only
// once complete (d3rs_held). So held 1 is d3h_st 1 as the owner has it.
//
// The reader (d3r_cslot): g0 = the generation (d3rs_g0, at t0, BEFORE the
// record table's probe), then v3t_rd_s at the pinned epoch E finds no
// entry (t1), then d3rs_try: g0 even and nonzero, held 1, S <= E, the seen
// table probed (named: its value; not named: zero), the generation read
// again (t3) equal to g0; else the store, or when S > E a newer view.
//
// Why that answer is the committed value of x = seen[h] at E. In [t0, t3]
// (generation unchanged, even, held) the tables did not change: they are
// C, as of the last still point U before t0, S its epoch.
// (1) C(x) is the committed value of x at S, d3h's invariant (its file
// top): a build reads the finalized store at some F <= S and every write
// after F stays in the record table until the first sync (the first
// eviction waits for the builder, then syncs); each sync writes every ring
// and seen slot committed since the last one from the entries' committed
// values; a key not resident at a sync was not written since the last one
// (only eviction drops entries, and every eviction follows a sync:
// node/state_disk3.tl d3_evict_idle); a commit destroying the precompile
// drops the tables (held 0). A sync that returns early because the Nonce
// account or its ring-pointer slot is not resident still closes the window
// and moves S: that is right because any ring or seen write since the last
// sync would have kept those entries resident, so there was none to sync.
// (2) No write of x at an epoch in (S, E]: one would have committed after
// U (S was v3t_epoch at U) and before the pin, so before t0. Its entry
// stays in the record table until an eviction, and every eviction runs
// inside a sync's odd window, which began after U: so before t0 (then U
// was not the last still point) or overlapping [t0, t3] (the generation
// moved). So the entry was resident at t1, and no eviction's backward
// shift (store/v3_rt.tl's top: eviction is the only index deletion) ran
// during the probe, so the probe found it (1, or 2 for a stamp above E).
// So the value at E is the value at S: C(x). x is noted, so it is some
// seen[h], and C names it iff it is nonzero.
// (3) S > E: a write in (E, S] may have been synced into C and evicted
// (x cleared when the ring came round, or R committed after the pin), so C
// is not the value at E. The reader moves its view forward instead
// (d3r_again's re-pin, as for a stamp above E: views only move forward) to
// the newest epoch, which is >= S. No ring-distance bound: R's ring index
// is unknown, so how far the ring moved between E and S cannot rule out a
// clear.
// Racing reads are memory safe: probes are bounded and span checked, an
// entry index is checked below D3H_CAP, torn values die at the second
// generation read.
//
// TL_D3R_SEEN: 1 (default) on, 0 off, 2 also every answer read from the
// store at the same view (when it still holds E: d3r_miss_ok) and a
// difference halts (exit 75, "state_disk3: rd seen answer differs"), as
// TL_D3H_CHECK=1 does too (the owner's check, inherited); canaries, with
// the check: 3 (or TL_D3H_CHECK=2, the owner's canary's knob) the
// generation and held words ignored, 4 the epoch bound ignored
// (tests/node/state_disk3/run.sh catches both: the store check the first,
// src-tl/tests/d3rs_front.tl's oracle the second).

@deterministic;

const D3RS_OFF = 2048;              // the published words in d3h's header page

var d3rs_mode: u64;
var d3rs_g: u64;                    // the owner: its generation
var d3rs_h: u64;                    // the owner: 1 while held
var d3rs_d: u64;                    // the owner: lock depth
var d3rs_nt: u64;                   // the reader: 1 when this read is of a noted seen slot
var d3rs_hk: [u8; 32];
var d3rs_v: [u8; 32];
var d3rs_sv: [u8; 32];
// the reader's counters
var d3rs_n_ans: u64;                // answered
var d3rs_n_named: u64;              // of them, named (nonzero)
var d3rs_n_gen: u64;                // fell back: the generation odd or moved
var d3rs_n_ep: u64;                 // the tables newer than the view (S > E): re-pinned
var d3rs_n_unh: u64;                // fell back: not held, or no mapping in this process
var d3rs_n_chk: u64;                // check mode: equal to the store's
var d3rs_n_nck: u64;                // check mode: the view moved on, not compared
var d3rs_key: [u8; 16] = "TL_D3R_SEEN=";
var d3rs_m0: [u8; 32] = "state_disk3: rd seen answered ";
var d3rs_m1: [u8; 16] = " named ";
var d3rs_m2: [u8; 32] = " fell back gen/epoch/unheld ";
var d3rs_m3: [u8; 32] = " checked/unchecked ";
var d3rs_m4: [u8; 48] = "state_disk3: rd seen answer differs ";

@span(return, 64) fn d3rs_hd() -> u64 {
    return mpt_sl(d3h_tab(), D3H_M, D3H_B + D3RS_OFF, 64);
}

// --- the owner ------------------------------------------------------------------------

// 1 in the store's owner (not the builder or a reader), with the mapping.
fn d3rs_own() -> u64 {
    if d3h_mem == 0 || d3_getpid() != d3h_pid {
        return 0;
    }
    return 1;
}

// The words as the owner holds them, the generation last.
fn d3rs_repub() -> u64 {
    if d3rs_own() == 0 {
        return 0;
    }
    let p = d3rs_hd();
    pf_w64(p, 64, 24, d3h_p0);
    pf_w64(p, 64, 16, v3t_epoch);
    pf_w64(p, 64, 8, d3rs_h);
    pf_w64(p, 64, 0, d3rs_g);
    return 0;
}

// At d3h_init (before anything forks): the mode, and not held.
fn d3rs_init() -> u64 {
    d3rs_mode = d3_env_num(bufaddr(d3rs_key), 12, 1, 0);
    d3rs_g = 1;
    d3rs_h = 0;
    d3rs_d = 0;
    return d3rs_repub();
}

// Not held from here (a build, an off, the ring come round): the
// generation odd first, then held 0.
fn d3rs_unheld() -> u64 {
    if d3rs_own() == 0 {
        return 0;
    }
    d3rs_h = 0;
    d3rs_d = 0;
    if (d3rs_g & 1) == 0 {
        d3rs_g = wadd(d3rs_g, 1);
        pf_w64(d3rs_hd(), 64, 0, d3rs_g);
    }
    pf_w64(d3rs_hd(), 64, 8, 0);
    return 0;
}

// The tables complete and held: P, S, held 1, then the generation even
// (unless a lock is open: then at its unlock).
fn d3rs_held() -> u64 {
    if d3rs_own() == 0 {
        return 0;
    }
    d3rs_h = 1;
    let p = d3rs_hd();
    pf_w64(p, 64, 24, d3h_p0);
    pf_w64(p, 64, 16, v3t_epoch);
    pf_w64(p, 64, 8, 1);
    if d3rs_d == 0 && (d3rs_g & 1) == 1 {
        d3rs_g = wadd(d3rs_g, 1);
        pf_w64(p, 64, 0, d3rs_g);
    }
    return 0;
}

// Before a change of the tables (nested: only the outer one counts).
fn d3rs_lock() -> u64 {
    if d3rs_d > 0 {
        d3rs_d = wadd(d3rs_d, 1);
        return 0;
    }
    if d3rs_own() == 0 {
        return 0;
    }
    d3rs_d = 1;
    if (d3rs_g & 1) == 0 {
        d3rs_g = wadd(d3rs_g, 1);
        pf_w64(d3rs_hd(), 64, 0, d3rs_g);
    }
    return 0;
}

// After it: at the outer unlock of held tables, P and S, then even.
fn d3rs_unlock() -> u64 {
    if d3rs_d == 0 {
        return 0;
    }
    d3rs_d = d3rs_d - 1;
    if d3rs_d > 0 || d3rs_h != 1 {
        return 0;
    }
    let p = d3rs_hd();
    pf_w64(p, 64, 24, d3h_p0);
    pf_w64(p, 64, 16, v3t_epoch);
    if (d3rs_g & 1) == 1 {
        d3rs_g = wadd(d3rs_g, 1);
        pf_w64(p, 64, 0, d3rs_g);
    }
    return 0;
}

// --- the reader -----------------------------------------------------------------------

// 1 when slot32 is the seen slot the caller noted (hd_seen_note; zero
// entries never match).
@span(slot32, 32) fn d3rs_noted(slot32: u64) -> u64 {
    if v3t_zero(slot32) == 1 {
        return 0;
    }
    let k = mpt_sl(bufaddr(hd_snk), 2097152, 32 * (load64(slot32 + 24) & 65535), 32);
    return v3t_eq32(slot32, 32, 0, k, 32, 0);
}

// Before a committed read of (addr20, slot32): 1 when it is a noted seen
// slot of the Nonce precompile and the answer is on.
@span(addr20, 20, slot32, 32) fn d3rs_pre(addr20: u64, slot32: u64) -> u64 {
    d3rs_nt = 0;
    if d3rs_mode != 0 && d3h_is_owner(addr20) == 1 && d3rs_noted(slot32) == 1 {
        d3rs_nt = 1;
    }
    return d3rs_nt;
}

// The generation, read before the record table's probe (0: none to use).
fn d3rs_g0(nt: u64) -> u64 {
    if nt != 1 || d3h_mem == 0 {
        return 0;
    }
    return pf_r64(d3rs_hd(), 64, 0);
}

// A record-table miss at view ev of the noted seen slot (addr20, slot32),
// g the generation d3rs_g0 read before the probe: 1 answered into out32,
// 2 re-pin (the tables are newer than the view), else 0 (the store).
@span(addr20, 20, slot32, 32, out32, 32) fn d3rs_try(addr20: u64, slot32: u64, out32: u64, ev: u64, g: u64) -> u64 {
    if d3rs_nt != 1 {
        return 0;
    }
    if d3h_mem == 0 {
        d3rs_n_unh = wadd(d3rs_n_unh, 1);
        return 0;
    }
    let p = d3rs_hd();
    let cg = 0;
    if d3rs_mode == 3 || d3t_h_noted() == 1 {
        cg = 1;
    }
    if cg == 0 && (g == 0 || (g & 1) == 1 || pf_r64(p, 64, 8) != 1) {
        if pf_r64(p, 64, 8) != 1 {
            d3rs_n_unh = wadd(d3rs_n_unh, 1);
        } else {
            d3rs_n_gen = wadd(d3rs_n_gen, 1);
        }
        return 0;
    }
    let s = pf_r64(p, 64, 16);
    if s > ev && d3rs_mode != 4 {
        d3rs_n_ep = wadd(d3rs_n_ep, 1);
        if s <= v3t_rd_epoch() {
            return 2;
        }
        return 0;
    }
    let hk = bufaddr(d3rs_hk);
    st_keccak256(slot32, 32, hk);
    let v = bufaddr(d3rs_v);
    v3t_z32(v, 32, 0);
    let j = v2q_get(d3h_q(), D3H_QB, hk);
    if j != V2_NONE && j < D3H_CAP {
        v3t_cp32(v, 32, 0, d3h_svv(j), 32, 0);
    }
    if pf_r64(p, 64, 0) != g && cg == 0 {
        d3rs_n_gen = wadd(d3rs_n_gen, 1);
        return 0;
    }
    v3t_cp32(out32, 32, 0, v, 32, 0);
    d3rs_n_ans = wadd(d3rs_n_ans, 1);
    if v3t_zero(v) == 0 {
        d3rs_n_named = wadd(d3rs_n_named, 1);
    }
    if d3rs_mode >= 2 || d3h_check != 0 {
        d3rs_check(addr20, slot32, out32, ev);
    }
    let m = 65535;
    if d3_mib < 64 {
        m = 255;
    }
    if (d3rs_n_ans & m) == 1 {
        d3rs_log();
    }
    return 1;
}

// Check mode: the answer against the store at the same view, when that
// view still holds ev; a difference halts (75).
@span(addr20, 20, slot32, 32, out32, 32) fn d3rs_check(addr20: u64, slot32: u64, out32: u64, ev: u64) -> u64 {
    let s = bufaddr(d3rs_sv);
    v3t_z32(s, 32, 0);
    sd2r_slot(addr20, slot32, s);
    if d3r_miss_ok(ev) != 1 {
        d3rs_n_nck = wadd(d3rs_n_nck, 1);
        return 0;
    }
    if v3t_eq32(s, 32, 0, out32, 32, 0) == 1 {
        d3rs_n_chk = wadd(d3rs_n_chk, 1);
        return 0;
    }
    d3h_puts(bufaddr(d3rs_m4), 48);
    put_num(ev);
    put(32);
    put_num(d3h_be64(out32));
    put(32);
    put_num(d3h_be64(s));
    put(10);
    flush();
    exit(75);
    return 0;
}

// Counters: 0 answered, 1 named, 2 generation, 3 epoch, 4 not held, 5
// checked, 6 not compared.
@total fn d3rs_stat(i: u64) -> u64 {
    if i == 0 {
        return d3rs_n_ans;
    }
    if i == 1 {
        return d3rs_n_named;
    }
    if i == 2 {
        return d3rs_n_gen;
    }
    if i == 3 {
        return d3rs_n_ep;
    }
    if i == 4 {
        return d3rs_n_unh;
    }
    if i == 5 {
        return d3rs_n_chk;
    }
    return d3rs_n_nck;
}

// "state_disk3: rd seen answered <a> named <n> fell back gen/epoch/unheld
// <g> <e> <u> checked/unchecked <c> <k>": at the first answer and every
// 65,536th (256th under tests' small budgets).
fn d3rs_log() -> u64 {
    d3h_puts(bufaddr(d3rs_m0), 32);
    put_num(d3rs_n_ans);
    d3h_puts(bufaddr(d3rs_m1), 16);
    put_num(d3rs_n_named);
    d3h_puts(bufaddr(d3rs_m2), 32);
    put_num(d3rs_n_gen);
    put(32);
    put_num(d3rs_n_ep);
    put(32);
    put_num(d3rs_n_unh);
    d3h_puts(bufaddr(d3rs_m3), 32);
    put_num(d3rs_n_chk);
    put(32);
    put_num(d3rs_n_nck);
    put(10);
    flush();
    return 0;
}
