// v3_rt_dst.tl: the resident record table (store/v3_rt.tl, v3t_) against a
// reference model.
//
//   v3_rt_dst SEED STEPS [CANARY]
//
// Keys: 12 addresses x 24 slots (half small slot numbers, half random
// words), values small random words (often zero, often repeated), so
// destroys, rewrites, forks, reverts, commits and evictions keep meeting
// on the same records. The model is a full copy of the state per pending
// block (v3t_'s overlay slot x is model state x + 1, the committed state
// is state 0, open-block checkpoints are states 41..48): a block starts
// as a copy of its parent's state, a write changes it, a destroy clears
// the account and every slot of it, a commit makes it the committed
// state. That is the visible state by construction, with none of
// v3_rt.tl's versions, wipe marks or write positions.
//
// The committed state plays the store: whenever v3t_afind / v3t_sfind
// miss, the record is filled from it (v3t_afill, v3t_sfill) as the
// backend does, so evicted records come back from it. An sstore on an
// account the open block sees absent is preceded by the backend's touch
// (v3t_aput exists 1, nonce 0, balance 0, empty code hash, cc 0).
//
// Operations, with a block open: aput (fresh account, nonce bump, balance
// or cc change), akill, sput, reads, checkpoint, revert to a random
// checkpoint of the stack, seal, abort. Between blocks: begin on the
// current position (its slot must be the lowest free one), position at a
// random sealed slot or the head, commit1 of the head's child on the path
// (and probes: commit1 of any other slot must return 1 and change
// nothing), drop of a random sealed slot (and its descendants), evict
// with tiny budgets, reads. Every read (v3t_aget, v3t_aexists, v3t_sget)
// is compared with the model at the current position; the code hash only
// when the account exists (the backend substitutes keccak("") for an
// absent one). Every 400 steps every key is compared; at the end every
// key at the head and at 5 random positions, then every pending block is
// dropped (no version or wipe may stay live), everything is evicted and
// every key compared once more after the refill. The overlay lists
// (v3t_ov_alist / v3t_ov_slist and their walks, v3t_ov_count,
// v3t_ov_wipes) of the open block and every sealed one must name exactly
// the accounts and slots the model says that block wrote (after its
// reverts), once each, and its destroyed accounts; every account entry's
// storage mark (v3t_asrne) 1 only when the committed storage is empty;
// v3t_ahk / v3t_shs keccak of the raw keys (entries are reused after
// evictions). Even seeds shrink the
// indexes after v3t_init (16 account cells: two buckets of 7 lanes, 512
// slot cells: 64 buckets, for the 12 and 288 keys), so buckets fill, keys
// take their other bucket and fills move cells; odd seeds keep v3t_init's
// sizes.
//
// CANARY sets v3t_canary (1: a slot read ignores the wipe, 2: a revert
// keeps the versions it made, 3: eviction drops entries with versions,
// 4: a forked reader ignores the seqlock, 5: a forked reader trusts every
// miss, 6: a batched probe loses its group's first key; with READER 2: 7 a
// lagging reader ignores eviction's limit, 8 the index's move sequence, 9 the
// last committed wipe, 14 it probes while the move sequence is odd), which must
// make it fail at some seed; 4, 5, 7, 8, 9 and 14 at every seed with their
// directed READER 3 case; 15 a fill's move keeps the cell's bucket flag and
// its home's spill count (store/v3_rt.tl v3t_ix_mv), with 6 lanes a
// bucket, which a probe's wrong answer must catch; 16 a probe (the
// owner's or a reader's) skips the overflow, which a probe's wrong answer
// must catch at a LIMIT of 2; 17 found-slot handles ignore their stamp
// (store/v3_rt.tl v3t_hok), which the handle check (kind 33) must catch.
// LIMIT (a 7th argument) lowers the lanes a
// fill may use in each bucket (store/v3_rt.tl v3t_alim / v3t_slim), so
// fills move cells, and a fill both of whose buckets are refused takes an
// overflow cell (counted: "ovf="); every full check of the tiny indexes
// checks their structure (kind 31: store/v3_rt.tl v3t_ix_bad), and each
// overflow cell within 64 of its overflow home (kind 32).
// Every full check also compares the batched probes
// (v3t_afind_many, v3t_sfind_many) of every key and a few absent ones with
// the single probes (kinds 23, 24). A fill of a key a probe just found
// answers that key's entry, whether the probe found it in its buckets or
// the overflow (kind 35).
//
// READER (a 4th argument of 1): a reader process forked after the start
// state (store/v3_rt.tl's forked-reader protocol) hammers v3t_rd_a /
// v3t_rd_s on random keys while the run goes on, keeping each pinned view
// for up to 64 reads. Every commit first writes the committed state it
// makes into a shared ring of epochs (the store: a miss reads the newest
// one, which runs ahead of the table's published epoch as v2_finalize
// does), so every value the reader takes, resident or from the store,
// must be the ring's state at the epoch it pinned. The owner spins inside
// each change (v3t_slow) so the reader meets them. The reader's counts
// print as "rd reads= hits= misses= repins= torn= skipped= fails=" before
// the last line; its fails count in fail=. READER 2: the same reader with a
// store view that lags the table (see "READER 2" below). The owner waits for
// the reader's first read before the run goes on, so every run has one.
// READER 3: a directed read, its 6th argument the case: a reader and the
// owner meet at fixed points on every run (see "READER 3" below; STEPS
// unused).
//
// XE (a 5th argument of 1): xe-owned entries (store/v3_rt.tl v3t_xo_*,
// node/state_disk3_xe.tl). Between blocks the run marks random clean keys
// xe-owned (an account with no version, a slot whose entry and account
// have none), hands random marked ones back (v3t_xo_rel_a / v3t_xo_rel_s
// with the committed state's value, then read and compared), and commits
// xe-only blocks (v3t_xe_commit). Every commit, a block's or xe's, first
// writes about half of the marked keys in the committed state and every
// live block's state (xe holds their tip: the table's entries stay stale),
// and sometimes destroys a marked account (v3t_xe_wipe: its resident slot
// entries zeroed; the model clears it in every state) and makes it again.
// Blocks never write a marked key (nor destroy an account with a marked
// slot, nor write the slots of a marked account), as xe's keys are xe's
// alone. Owner reads skip marked keys; after every eviction every marked
// key must still be resident and marked (kind 25), and the marks counted
// as the model's (26); a hand-back of a marked key must succeed (27) and a
// mark of a clean unmarked one too (28). Readers (READER 1 and 2) read
// marked keys as misses: every value from the ring at the pinned epoch.
// Canaries 11 (eviction drops a marked entry), 12 (a reader trusts a
// marked entry's stale value) and 13 (a lagging reader answers a marked
// key from a view behind its epoch, READER 2) must fail. The run prints
// "xe marks= releases= writes= wipes= commits=" before the last line.
//
// The last line: "v3_rt_dst seed= steps= blocks= commits= drops= aborts=
// reverts= evicted= wscans= reads= fail=N"; the first 8 mismatches before it with
// their step and kind (1-6 account fields and aexists, 7 a slot, 11-12
// the position, 13-20 an operation's result, 21 live versions or wipes
// left after every block was dropped, 22 entries left after evicting
// everything, 33 an idle eviction pass right after one that ended over
// budget walked instead of skipping). Exit status 1 when N > 0.

const RD_NA = 12;
const RD_NS = 24;
const RD_AWD = 14;              // account words: exists, nonce, bal 4, ch 4, cc 4
const RD_SW0 = 168;             // slot words start (RD_NA * RD_AWD)
const RD_FL = 1320;             // flag words start: 12 accounts, then 288 slots
const RD_W = 1620;              // words per state (168 + 12 * 24 * 4 + 300 flags)
const RD_MB = 40;               // overlay slots the model follows
const RD_CPS = 41;              // first checkpoint state
const RD_LIVE = 24;             // pending blocks at most
const RD_NONE = 18446744073709551615;

const RD_NST = 49;              // model states
const RD_MN = 79380;            // RD_W * RD_NST

const RD_E_IDX = 75;            // exit: a model word index outside rd_m
var rd_m: [u64; 79380];         // 49 states of RD_W words
var rd_tst: [u64; 40];          // 0 free, 1 open, 2 sealed
var rd_tpar: [u64; 40];
var rd_mk: [u64; 40];
var rd_tip: u64;
var rd_open: u64;
var rd_cpn: u64;
var rd_cpv: [u64; 8];
var rd_rng: u64;
var rd_step: u64;
var rd_fail: u64;
var rd_blocks: u64;
var rd_commits: u64;
var rd_drops: u64;
var rd_aborts: u64;
var rd_reverts: u64;
var rd_evicted: u64;
var rd_reads: u64;
var rd_addr: [u8; 384];         // 12 addresses, 32 apart
var rd_slot: [u8; 768];         // 24 slot keys
var rd_bb: [u8; 128];           // bal @0, ch @32, cc @64, slot value @96
var rd_out: [u8; 112];
var rd_o32: [u8; 32];
var rd_che: [u8; 32];           // keccak of nothing
var rd_zero: [u8; 32];
var rd_hka: [u8; 384];          // keccak of each address
var rd_hks: [u8; 768];          // keccak of each slot key
var rd_seen: [u64; 288];
// XE mode: the marked keys (1), and counts
var rd_xe: u64;
var rd_xa: [u64; 12];
var rd_xs: [u64; 288];
var rd_xn: u64;                 // keys marked now
var rd_n_xmark: u64;
var rd_n_xrel: u64;
var rd_n_xw: u64;
var rd_n_xwipe: u64;
var rd_n_xc: u64;
var rd_xtext: [u8; 64] = "xe marks=| releases=| writes=| wipes=| commits=|";
var rd_text: [u8; 256] = "v3_rt_dst seed=| steps=| blocks=| commits=| drops=| aborts=| reverts=| evicted=| reads=| fail=|mismatch step=| kind=| acct=| slot=| got=| want=| tip=| open=| wscans=| ovf=| moved=| other=|";

fn rd_say(id: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 256 fuel 256 {
        let c = rd_text[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = seg + 1;
            if seg > id {
                break;
            }
        } else if seg == id {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

fn rd_saynum(id: u64, v: u64) -> u64 {
    rd_say(id);
    return put_num(v);
}

// Argument i's decimal digits (its first 32 bytes), d when there is none.
fn rd_argn(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = sys_argv_raw(i);
    if n > 32 {
        n = 32;
    }
    let v = 0;
    let j = 0;
    while j < n fuel 64 {
        let c = sys_arg[j];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
        }
        j = j + 1;
    }
    return v;
}

fn rd_rand() -> u64 {
    rd_rng = wadd(rd_rng, 0x9E3779B97F4A7C15);
    let z = rd_rng;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

fn rd_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return rd_rand() % n;
}

// --- the model ----------------------------------------------------------------------

// Model word k (halts outside rd_m).
fn rd_mg(k: u64) -> u64 {
    if k >= RD_MN {
        return pf_halt(RD_E_IDX);
    }
    return rd_m[k];
}

fn rd_ms(k: u64, v: u64) -> u64 {
    if k >= RD_MN {
        return pf_halt(RD_E_IDX);
    }
    rd_m[k] = v;
    return 0;
}

fn rd_aw(s: u64, i: u64) -> u64 {
    return wadd(wmul(s, RD_W), wmul(i, RD_AWD));
}

fn rd_sw(s: u64, i: u64, j: u64) -> u64 {
    return wadd(wadd(wmul(s, RD_W), RD_SW0), wmul(wadd(wmul(i, RD_NS), j), 4));
}

// The model state the current position sees.
fn rd_cur() -> u64 {
    if rd_open != RD_NONE {
        return rd_open + 1;
    }
    if rd_tip != RD_NONE {
        return rd_tip + 1;
    }
    return 0;
}

fn rd_copy(d: u64, s: u64) -> u64 {
    if d >= RD_NST || s >= RD_NST {
        return pf_halt(RD_E_IDX);
    }
    let dw = d * RD_W;
    let sw = s * RD_W;
    let k = 0;
    while k < RD_W fuel 1620 {
        rd_m[dw + k] = rd_m[sw + k];
        k = k + 1;
    }
    return 0;
}

// The flag words of state s: account i (1 written in this block, 2
// destroyed in it), slot (i, j) (1 written).
fn rd_fa(s: u64, i: u64) -> u64 {
    return wadd(wadd(wmul(s, RD_W), RD_FL), i);
}

fn rd_fs(s: u64, i: u64, j: u64) -> u64 {
    return wadd(wadd(wmul(s, RD_W), RD_FL + RD_NA), wadd(wmul(i, RD_NS), j));
}


fn rd_clrfl(s: u64) -> u64 {
    if s >= RD_NST {
        return pf_halt(RD_E_IDX);
    }
    let sw = s * RD_W;
    let k = RD_FL;
    while k < RD_W fuel 300 {
        rd_m[sw + k] = 0;
        k = k + 1;
    }
    return 0;
}

// A random value word at model words m..m+3: zero (3/8), a small one
// (3/8, few distinct), or random.
fn rd_rword(m: u64) -> u64 {
    let r = rd_below(8);
    rd_ms(m, 0);
    rd_ms(wadd(m, 1), 0);
    rd_ms(wadd(m, 2), 0);
    rd_ms(wadd(m, 3), 0);
    if r >= 3 && r < 6 {
        rd_ms(wadd(m, 3), 1 + rd_below(5));
    }
    if r >= 6 {
        rd_ms(m, rd_rand());
        rd_ms(wadd(m, 1), rd_rand());
        rd_ms(wadd(m, 2), rd_rand());
        rd_ms(wadd(m, 3), rd_rand());
    }
    return 0;
}

@span(p, 32) fn rd_setw(m: u64, p: u64) -> u64 {
    rd_ms(m, pf_r64(p, 32, 0));
    rd_ms(wadd(m, 1), pf_r64(p, 32, 8));
    rd_ms(wadd(m, 2), pf_r64(p, 32, 16));
    rd_ms(wadd(m, 3), pf_r64(p, 32, 24));
    return 0;
}

fn rd_zw(m: u64) -> u64 {
    rd_ms(m, 0);
    rd_ms(wadd(m, 1), 0);
    rd_ms(wadd(m, 2), 0);
    rd_ms(wadd(m, 3), 0);
    return 0;
}

// rd_bb + off := model words m..m+3
fn rd_tobb(off: Off, m: u64) -> u64 {
    let p = bufaddr(rd_bb);
    pf_w64(p, 128, off, rd_mg(m));
    pf_w64(p, 128, wadd(off, 8), rd_mg(wadd(m, 1)));
    pf_w64(p, 128, wadd(off, 16), rd_mg(wadd(m, 2)));
    pf_w64(p, 128, wadd(off, 24), rd_mg(wadd(m, 3)));
    return 0;
}

@span(p, 32) fn rd_eqw(p: u64, m: u64) -> u64 {
    if pf_r64(p, 32, 0) != rd_mg(m) || pf_r64(p, 32, 8) != rd_mg(wadd(m, 1)) {
        return 0;
    }
    if pf_r64(p, 32, 16) != rd_mg(wadd(m, 2)) || pf_r64(p, 32, 24) != rd_mg(wadd(m, 3)) {
        return 0;
    }
    return 1;
}

fn rd_under(i: u64, x: u64) -> u64 {
    let c = i;
    let n = 0;
    while c < RD_MB && n < 64 fuel 64 {
        if c == x {
            return 1;
        }
        c = rd_tpar[c];
        n = n + 1;
    }
    return 0;
}

fn rd_nsealed() -> u64 {
    let n = 0;
    let i = 0;
    while i < RD_MB fuel 40 {
        if rd_tst[i] == 2 {
            n = wadd(n, 1);
        }
        i = i + 1;
    }
    return n;
}

// A random sealed slot, or RD_NONE.
fn rd_pick() -> u64 {
    let n = rd_nsealed();
    if n == 0 {
        return RD_NONE;
    }
    let k = rd_below(n);
    let i = 0;
    while i < RD_MB fuel 40 {
        if rd_tst[i] == 2 {
            if k == 0 {
                return i;
            }
            k = k - 1;
        }
        i = i + 1;
    }
    return RD_NONE;
}

// --- mismatches ---------------------------------------------------------------------

fn rd_bad(kind: u64, a: u64, s: u64, got: u64, want: u64) -> u64 {
    rd_fail = wadd(rd_fail, 1);
    if rd_fail <= 8 {
        rd_saynum(10, rd_step);
        rd_saynum(11, kind);
        rd_saynum(12, a);
        rd_saynum(13, s);
        rd_saynum(14, got);
        rd_saynum(15, want);
        rd_saynum(16, rd_tip);
        rd_saynum(17, rd_open);
        put(10);
        flush();
    }
    return 0;
}

// --- the table, filled from the committed state (the store) --------------------------

@span(return, 32) fn rd_ap(i: u64) -> u64 {
    return mpt_sl(bufaddr(rd_addr), 384, wmul(32, i), 32);
}

@span(return, 32) fn rd_sp(j: u64) -> u64 {
    return mpt_sl(bufaddr(rd_slot), 768, wmul(32, j), 32);
}

// rd_bb[off..off + 32)
@span(return, 32) fn rd_bbp(off: Off) -> u64 {
    return mpt_sl(bufaddr(rd_bb), 128, off, 32);
}

fn rd_aentry(i: u64) -> u64 {
    let e = v3t_afind(rd_ap(i));
    if e != 0 {
        // a fill of a resident key answers its entry (kind 35): a probe
        // that found it (in the overflow too) leaves no miss for the fill
        let f = v3t_afill(v3t_own(0), rd_ap(i), 0, 0, rd_bbp(0), rd_bbp(32), rd_bbp(64), 0);
        if f != e {
            rd_bad(35, i, 0, f, e);
        }
        return e;
    }
    let b = rd_aw(0, i);
    rd_tobb(0, wadd(b, 2));
    rd_tobb(32, wadd(b, 6));
    rd_tobb(64, wadd(b, 10));
    let srne = 1;
    let j = 0;
    while j < RD_NS fuel 24 {
        let m = rd_sw(0, i, j);
        if (rd_mg(m) | rd_mg(wadd(m, 1)) | rd_mg(wadd(m, 2)) | rd_mg(wadd(m, 3))) != 0 {
            srne = 2;
        }
        j = j + 1;
    }
    return v3t_afill(v3t_own(0), rd_ap(i), rd_mg(b), rd_mg(wadd(b, 1)), rd_bbp(0), rd_bbp(32), rd_bbp(64), srne);
}

fn rd_sentry(i: u64, j: u64) -> u64 {
    let a = rd_aentry(i);
    let e = v3t_sfind(rd_ap(i), rd_sp(j));
    if e != 0 {
        let f = v3t_sfill(v3t_own(0), a, rd_ap(i), rd_sp(j), rd_bbp(96));
        if f != e {
            rd_bad(35, i, j, f, e);
        }
        return e;
    }
    if rd_rand2() % 4 == 0 {
        // between the miss and its fill another key is probed, so the
        // table's last miss is that key's: the fill must not take its cell
        // (canary 10). Its own generator: the run's draws stay the same.
        let i2 = rd_rand2() % RD_NA;
        let j2 = rd_rand2() % RD_NS;
        v3t_sfind(rd_ap(i2), rd_sp(j2));
    }
    rd_tobb(96, rd_sw(0, i, j));
    return v3t_sfill(v3t_own(0), a, rd_ap(i), rd_sp(j), rd_bbp(96));
}
var rd_rng2: u64;

fn rd_rand2() -> u64 {
    let x = rd_rng2;
    if x == 0 {
        x = 88172645463325252;
    }
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    rd_rng2 = x;
    return x;
}

// --- reads --------------------------------------------------------------------------

fn rd_chk_acct(i: u64) -> u64 {
    if rd_xe == 1 && i < RD_NA && rd_xa[i] == 1 {
        // xe holds its value (the entry is stale until the hand-back)
        return 0;
    }
    let s = rd_cur();
    let e = rd_aentry(i);
    let o = bufaddr(rd_out);
    v3t_aget(e, o);
    let b = rd_aw(s, i);
    let ex = rd_mg(b);
    rd_reads = wadd(rd_reads, 1);
    if pf_r64(o, 112, 0) != ex {
        rd_bad(1, i, 0, pf_r64(o, 112, 0), ex);
    }
    if pf_r64(o, 112, 8) != rd_mg(wadd(b, 1)) {
        rd_bad(2, i, 0, pf_r64(o, 112, 8), rd_mg(wadd(b, 1)));
    }
    if rd_eqw(mpt_sl(o, 112, 16, 32), wadd(b, 2)) == 0 {
        rd_bad(3, i, 0, pf_r64(o, 112, 40), rd_mg(wadd(b, 5)));
    }
    if ex == 1 && rd_eqw(mpt_sl(o, 112, 48, 32), wadd(b, 6)) == 0 {
        rd_bad(4, i, 0, pf_r64(o, 112, 72), rd_mg(wadd(b, 9)));
    }
    if rd_eqw(mpt_sl(o, 112, 80, 32), wadd(b, 10)) == 0 {
        rd_bad(5, i, 0, pf_r64(o, 112, 104), rd_mg(wadd(b, 13)));
    }
    let x = v3t_aexists(e);
    if x != ex {
        rd_bad(6, i, 0, x, ex);
    }
    let sr = v3t_asrne(e);
    if sr == 1 && rd_cempty(i) == 0 {
        rd_bad(8, i, 0, sr, 2);
    }
    if rd_below(6) == 0 && rd_eq32(v3t_ahk(e), mpt_sl(bufaddr(rd_hka), 384, wmul(32, i), 32)) == 0 {
        rd_bad(9, i, 0, 0, 1);
    }
    return 0;
}

// 1 when the committed storage of account i is empty.
fn rd_cempty(i: u64) -> u64 {
    let j = 0;
    while j < RD_NS fuel 24 {
        let m = rd_sw(0, i, j);
        if (rd_mg(m) | rd_mg(wadd(m, 1)) | rd_mg(wadd(m, 2)) | rd_mg(wadd(m, 3))) != 0 {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

@span(a, 32, b, 32) fn rd_eq32(a: u64, b: u64) -> u64 {
    return v3t_eq32(a, 32, 0, b, 32, 0);
}

// The account index of the 20 bytes at p, RD_NA when none.
@span(p, 20) fn rd_aidx(p: u64) -> u64 {
    let i = 0;
    while i < RD_NA fuel 12 {
        let a = rd_ap(i);
        if pf_r64(p, 20, 0) == pf_r64(a, 32, 0) && pf_r64(p, 20, 8) == pf_r64(a, 32, 8) && pf_r32(p, 20, 16) == pf_r32(a, 32, 16) {
            return i;
        }
        i = i + 1;
    }
    return RD_NA;
}

@span(p, 32) fn rd_sidx(p: u64) -> u64 {
    let j = 0;
    while j < RD_NS fuel 24 {
        if rd_eq32(p, rd_sp(j)) == 1 {
            return j;
        }
        j = j + 1;
    }
    return RD_NS;
}

// Slot x's overlay lists against its model state's flags.
fn rd_chk_lists(x: u64) -> u64 {
    let s = x + 1;
    let k = 0;
    while k < 288 fuel 288 {
        rd_seen[k] = 0;
        k = k + 1;
    }
    let na = 0;
    let v = v3t_ov_alist(x);
    while v != 0 && na < 100 fuel 100 {
        let i = rd_aidx(v3t_aaddr(v3t_av_ent(v)));
        if i >= RD_NA {
            rd_bad(23, x, 0, v, 0);
            return 0;
        }
        if rd_seen[i] != 0 {
            rd_bad(24, i, x, rd_seen[i], 0);
        }
        rd_seen[i] = 1;
        na = na + 1;
        v = v3t_av_next(v);
    }
    let nk = 0;
    let i2 = 0;
    while i2 < RD_NA fuel 12 {
        let fl = rd_mg(rd_fa(s, i2));
        if (fl & 1) != rd_seen[i2] {
            rd_bad(25, i2, x, rd_seen[i2], fl & 1);
        }
        if (fl & 2) == 2 {
            nk = wadd(nk, 1);
        }
        i2 = i2 + 1;
    }
    if v3t_ov_wipes(x) != nk {
        rd_bad(26, x, 0, v3t_ov_wipes(x), nk);
    }
    k = 0;
    while k < 288 fuel 288 {
        rd_seen[k] = 0;
        k = k + 1;
    }
    let ns = 0;
    let u = v3t_ov_slist(x);
    while u != 0 && ns < 400 fuel 400 {
        let e = v3t_sv_ent(u);
        let ia = rd_aidx(v3t_aaddr(v3t_sacct(e)));
        let j = rd_sidx(v3t_sslot32(e));
        if ia >= RD_NA || j >= RD_NS || rd_aidx(v3t_aaddr(v3t_sacct(e))) != rd_aidx(mpt_sl(v3t_s(e), V3T_SE, 32, 20)) {
            rd_bad(27, x, 0, u, 0);
            return 0;
        }
        if rd_seen[ia * RD_NS + j] != 0 {
            rd_bad(28, ia, j, x, 0);
        }
        rd_seen[ia * RD_NS + j] = 1;
        ns = ns + 1;
        u = v3t_sv_next(u);
    }
    k = 0;
    while k < 288 fuel 288 {
        let fs = rd_mg(wadd(wadd(wmul(s, RD_W), RD_FL + RD_NA), k));
        if fs != rd_seen[k] {
            rd_bad(29, k / RD_NS, k % RD_NS, rd_seen[k], fs);
        }
        k = k + 1;
    }
    if v3t_ov_count(x) != na + ns {
        rd_bad(30, x, 0, v3t_ov_count(x), na + ns);
    }
    return 0;
}

// The lists of the open block and every sealed one.
fn rd_chk_all_lists() -> u64 {
    let x = 0;
    while x < RD_MB fuel 40 {
        if rd_tst[x] != 0 {
            rd_chk_lists(x);
        }
        x = x + 1;
    }
    return 0;
}

fn rd_chk_slot(i: u64, j: u64) -> u64 {
    if rd_xe == 1 && rd_xsm(i, j) == 1 {
        return 0;
    }
    let s = rd_cur();
    let e = rd_sentry(i, j);
    let o = bufaddr(rd_o32);
    v3t_sget(e, o);
    let m = rd_sw(s, i, j);
    rd_reads = wadd(rd_reads, 1);
    if rd_eqw(o, m) == 0 {
        rd_bad(7, i, j, pf_r64(o, 32, 24) ^ pf_r64(o, 32, 0), rd_mg(wadd(m, 3)) ^ rd_mg(m));
    }
    if rd_below(6) == 0 && rd_eq32(v3t_shs(e), mpt_sl(bufaddr(rd_hks), 768, wmul(32, j), 32)) == 0 {
        rd_bad(10, i, j, 0, 1);
    }
    rd_hkeep(e, i, j);
    return 0;
}

// --- found-slot handles (store/v3_rt.tl v3t_h*) -----------------------------------------
// Every slot check keeps a handle of the entry it read (v3t_hs) in a ring
// of RD_HK, with its key and its index cell. After every step each kept
// handle v3t_hs_at still takes must name the entry a probe of its key finds
// (33: a stale handle taken). After an eviction pass (its count moved)
// v3t_hs_at must refuse every handle made before it (34), counted by what
// the pass did: the entry evicted (the key's entry another, or none), its
// index cell moved (a fill's cuckoo move, or the overflow's backward-shift
// delete), or neither. A handle whose cell moved is still taken before the
// pass (moves free no entry), counted as moved_taken. Canary 17
// (v3t_hok ignores the stamp): the refusals go unchecked and the handles
// stay, so 33 must catch one.
const RD_HK = 64;
var rd_hk_h: [u64; 64];
var rd_hk_i: [u64; 64];
var rd_hk_j: [u64; 64];
var rd_hk_c: [u64; 64];
var rd_hk_n: u64;
var rd_n_hmade: u64;
var rd_n_hev: u64;
var rd_n_hsh: u64;
var rd_n_hun: u64;
var rd_n_hmv: u64;
var rd_htext: [u8; 80] = "hd made=| evicted=| shifted=| untouched=| moved_taken=|";

fn rd_hsay(id: u64, v: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 80 fuel 80 {
        let c = rd_htext[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = seg + 1;
            if seg > id {
                break;
            }
        } else if seg == id {
            put(c);
        }
        i = i + 1;
    }
    return put_num(v);
}

// The slot index cell holding entry e of key (i, j): a lane of its home
// or other bucket, or its overflow cell (with V3T_STBIT); RD_NONE when no
// cell holds it.
fn rd_hcell(e: u64, i: u64, j: u64) -> u64 {
    if v3t_scap == 0 {
        return RD_NONE;
    }
    let h = v3t_shash(rd_ap(i), rd_sp(j));
    let bm = v3t_ixbm(1);
    let b1 = h & bm;
    let c = v3t_bfind_e(1, b1, e);
    if c != V3T_NONE {
        return c;
    }
    c = v3t_bfind_e(1, v3t_alt(b1, v3t_tag(h), bm), e);
    if c != V3T_NONE {
        return c;
    }
    let x = v3t_sth(h) & 4095;
    let n = 0;
    while n < V3T_STC fuel V3T_STC {
        let y = v3t_r(v3t_stc(1, x), 8, 0);
        if y == 0 {
            return RD_NONE;
        }
        if (y & V3T_IDX) == e {
            return x | V3T_STBIT;
        }
        x = (x + 1) & 4095;
        n = n + 1;
    }
    return RD_NONE;
}

fn rd_hkeep(e: u64, i: u64, j: u64) -> u64 {
    let k = rd_hk_n % RD_HK;
    rd_hk_n = wadd(rd_hk_n, 1);
    let h = v3t_hs(e);
    rd_hk_h[k] = h;
    rd_hk_i[k] = i % RD_NA;
    rd_hk_j[k] = j % RD_NS;
    rd_hk_c[k] = rd_hcell(e, i % RD_NA, j % RD_NS);
    if h != 0 {
        rd_n_hmade = wadd(rd_n_hmade, 1);
    }
    return 0;
}

fn rd_hchk() -> u64 {
    let k = 0;
    while k < RD_HK fuel 64 {
        let h = rd_hk_h[k];
        if h != 0 {
            let e = v3t_hs_at(h);
            let i = rd_hk_i[k] % RD_NA;
            let j = rd_hk_j[k] % RD_NS;
            if e != 0 {
                let f = v3t_sfind(rd_ap(i), rd_sp(j));
                if f != e || v3t_hs_key(h, rd_ap(i), rd_sp(j)) != e {
                    rd_bad(33, i, j, e, f);
                    rd_hk_h[k] = 0;
                } else if rd_hcell(e, i, j) != rd_hk_c[k] {
                    // taken after a fill's move or a shift moved its cell
                    rd_n_hmv = wadd(rd_n_hmv, 1);
                }
            }
        }
        k = k + 1;
    }
    return 0;
}

// An eviction pass ran: every handle made before it refused.
fn rd_hpass() -> u64 {
    let k = 0;
    while k < RD_HK fuel 64 {
        let h = rd_hk_h[k];
        if h != 0 {
            let e = v3t_hent(h);
            let i = rd_hk_i[k] % RD_NA;
            let j = rd_hk_j[k] % RD_NS;
            if v3t_sfind(rd_ap(i), rd_sp(j)) != e {
                rd_n_hev = wadd(rd_n_hev, 1);
            } else if rd_hcell(e, i, j) != rd_hk_c[k] {
                rd_n_hsh = wadd(rd_n_hsh, 1);
            } else {
                rd_n_hun = wadd(rd_n_hun, 1);
            }
            if v3t_canary != 17 {
                if v3t_hs_at(h) != 0 {
                    rd_bad(34, i, j, e, 0);
                }
                rd_hk_h[k] = 0;
            }
        }
        k = k + 1;
    }
    return 0;
}

// Batched probes (v3t_afind_many / v3t_sfind_many) of every key, and a few
// absent ones, against the single probes.
var rd_bk: [u8; 16384];
var rd_bo: [u8; 2560];
fn rd_chk_batch() -> u64 {
    let kb = bufaddr(rd_bk);
    let n = 0;
    while n < 16 fuel 16 {
        let o = 20 * n;
        if n < RD_NA {
            rlp_copy(mpt_sl(kb, 16384, o, 20), rd_ap(n), 20);
        } else {
            pf_w64(kb, 16384, o, rd_rand());
            pf_w64(kb, 16384, o + 8, rd_rand());
            pf_w64(kb, 16384, o + 12, rd_rand());
        }
        n = n + 1;
    }
    if n > 16 {
        return pf_halt(RD_E_IDX);
    }
    let got = v3t_afind_many(kb, 20 * n, bufaddr(rd_bo), 2560);
    let want = 0;
    let k = 0;
    while k < n fuel 16 {
        let e = v3t_afind(mpt_sl(kb, 16384, wmul(20, k), 20));
        if e != 0 {
            want = wadd(want, 1);
        }
        if pf_r64(bufaddr(rd_bo), 2560, wmul(8, k)) != e {
            rd_bad(23, k, 0, pf_r64(bufaddr(rd_bo), 2560, wmul(8, k)), e);
        }
        k = k + 1;
    }
    if got != want {
        rd_bad(23, 99, 0, got, want);
    }
    // slots: every key of a few accounts and some absent ones
    n = 0;
    let i = rd_below(RD_NA);
    let c = 0;
    while c < 10 fuel 10 {
        let j = 0;
        while j < RD_NS fuel 24 {
            let o = wmul(52, n);
            rlp_copy(mpt_sl(kb, 16384, o, 20), rd_ap(wadd(i, c) % RD_NA), 20);
            rlp_copy(mpt_sl(kb, 16384, wadd(o, 20), 32), rd_sp(j), 32);
            n = wadd(n, 1);
            j = j + 1;
        }
        c = c + 1;
    }
    k = 0;
    while k < 7 fuel 7 {
        let o = wmul(52, n);
        rlp_copy(mpt_sl(kb, 16384, o, 20), rd_ap(k), 20);
        pf_w64(kb, 16384, wadd(o, 20), rd_rand());
        pf_w64(kb, 16384, wadd(o, 28), 0);
        pf_w64(kb, 16384, wadd(o, 36), 0);
        pf_w64(kb, 16384, wadd(o, 44), rd_rand());
        n = wadd(n, 1);
        k = k + 1;
    }
    if n > 300 {
        return pf_halt(RD_E_IDX);
    }
    got = v3t_sfind_many(kb, 52 * n, bufaddr(rd_bo), 2560);
    want = 0;
    k = 0;
    while k < n && k < 320 fuel 320 {
        let o = wmul(52, k);
        let e = v3t_sfind(mpt_sl(kb, 16384, o, 20), mpt_sl(kb, 16384, wadd(o, 20), 32));
        if e != 0 {
            want = wadd(want, 1);
        }
        if pf_r64(bufaddr(rd_bo), 2560, wmul(8, k)) != e {
            rd_bad(24, k, 0, pf_r64(bufaddr(rd_bo), 2560, wmul(8, k)), e);
        }
        k = k + 1;
    }
    if got != want {
        rd_bad(24, 99, 0, got, want);
    }
    return 0;
}

fn rd_full() -> u64 {
    rd_chk_batch();
    rd_chk_all_lists();
    // the indexes' structure (tiny indexes only: a walk of all cells;
    // canary 15 leaves it to the probes)
    if v3t_canary != 15 && v3t_acap <= 4096 && v3t_scap <= 4096 {
        let da = v3t_ix_bad(0);
        if da != 0 {
            rd_bad(31, 0, 0, da, 0);
        }
        let ds = v3t_ix_bad(1);
        if ds != 0 {
            rd_bad(31, 1, 0, ds, 0);
        }
    }
    // every overflow cell within the overflow's probe limit of its home
    let oa = v3t_st_dmax(0);
    if oa >= 64 {
        rd_bad(32, 0, 0, oa, 64);
    }
    let os = v3t_st_dmax(1);
    if os >= 64 {
        rd_bad(32, 1, 0, os, 64);
    }
    let i = 0;
    while i < RD_NA fuel 12 {
        rd_chk_acct(i);
        let j = 0;
        while j < RD_NS fuel 24 {
            rd_chk_slot(i, j);
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

fn rd_read() -> u64 {
    let i = rd_below(RD_NA);
    if rd_below(3) == 0 {
        return rd_chk_acct(i);
    }
    return rd_chk_slot(i, rd_below(RD_NS));
}

fn rd_chk_pos() -> u64 {
    let t = v3t_tip_slot();
    if t != rd_tip {
        rd_bad(11, 0, 0, t, rd_tip);
    }
    let o = v3t_open_slot();
    if o != rd_open {
        rd_bad(12, 0, 0, o, rd_open);
    }
    return 0;
}

// --- the open block's writes ----------------------------------------------------------

fn rd_aput(i: u64) -> u64 {
    if rd_xe == 1 && i < RD_NA && rd_xa[i] == 1 {
        return 0;
    }
    let w = wadd(rd_open, 1);
    let b = rd_aw(w, i);
    let k = rd_below(4);
    if rd_mg(b) == 0 || k == 0 {
        rd_ms(wadd(b, 1), rd_below(4));
        rd_rword(wadd(b, 2));
        rd_rword(wadd(b, 6));
        rd_rword(wadd(b, 10));
    } else if k == 1 {
        rd_ms(wadd(b, 1), wadd(rd_mg(wadd(b, 1)), 1));
    } else if k == 2 {
        rd_rword(wadd(b, 2));
    } else {
        rd_rword(wadd(b, 10));
        if rd_below(2) == 0 {
            rd_rword(wadd(b, 6));
        }
    }
    rd_ms(b, 1);
    rd_ms(rd_fa(w, i), rd_mg(rd_fa(w, i)) | 1);
    let e = rd_aentry(i);
    rd_tobb(0, wadd(b, 2));
    rd_tobb(32, wadd(b, 6));
    rd_tobb(64, wadd(b, 10));
    return v3t_aput(v3t_own(0), e, 1, rd_mg(wadd(b, 1)), rd_bbp(0), rd_bbp(32), rd_bbp(64));
}

@pre(i < RD_NA) fn rd_akill(i: u64) -> u64 {
    if rd_xe == 1 && rd_xany(i) == 1 {
        return 0;
    }
    let w = wadd(rd_open, 1);
    let b = rd_aw(w, i);
    let e = rd_aentry(i);
    v3t_akill(v3t_own(0), e, bufaddr(rd_che));
    rd_ms(rd_fa(w, i), 3);
    rd_ms(b, 0);
    rd_ms(wadd(b, 1), 0);
    rd_zw(wadd(b, 2));
    rd_setw(wadd(b, 6), bufaddr(rd_che));
    rd_zw(wadd(b, 10));
    let j = 0;
    while j < RD_NS fuel 24 {
        rd_zw(rd_sw(w, i, j));
        j = j + 1;
    }
    return 0;
}

fn rd_sput(i: u64, j: u64) -> u64 {
    if rd_xe == 1 && i < RD_NA && (rd_xa[i] == 1 || rd_xsm(i, j) == 1) {
        return 0;
    }
    let w = wadd(rd_open, 1);
    let b = rd_aw(w, i);
    if rd_mg(b) == 0 {
        // the backend's touch before an sstore on an absent account
        let a = rd_aentry(i);
        v3t_aput(v3t_own(0), a, 1, 0, bufaddr(rd_zero), bufaddr(rd_che), bufaddr(rd_zero));
        rd_ms(rd_fa(w, i), rd_mg(rd_fa(w, i)) | 1);
        rd_ms(b, 1);
        rd_ms(wadd(b, 1), 0);
        rd_zw(wadd(b, 2));
        rd_setw(wadd(b, 6), bufaddr(rd_che));
        rd_zw(wadd(b, 10));
    }
    let m = rd_sw(w, i, j);
    rd_ms(rd_fs(w, i, j), 1);
    rd_rword(m);
    let e = rd_sentry(i, j);
    rd_tobb(96, m);
    return v3t_sput(v3t_own(0), e, rd_bbp(96));
}

fn rd_checkpoint() -> u64 {
    if rd_cpn >= 8 {
        return 0;
    }
    rd_cpv[rd_cpn] = v3t_checkpoint();
    rd_copy(RD_CPS + rd_cpn, wadd(rd_open, 1));
    rd_cpn = wadd(rd_cpn, 1);
    return 0;
}

fn rd_revert() -> u64 {
    if rd_cpn == 0 {
        return 0;
    }
    let k = rd_below(rd_cpn) % 8;      // rd_cpn <= 8: k unchanged
    let r = v3t_revert(v3t_own(0), rd_cpv[k]);
    if r != 0 {
        rd_bad(13, k, 0, r, 0);
    }
    rd_copy(wadd(rd_open, 1), RD_CPS + k);
    rd_cpn = k + 1;
    rd_reverts = wadd(rd_reverts, 1);
    return 0;
}

fn rd_seal() -> u64 {
    let o = rd_open;
    if o >= RD_MB {
        return pf_halt(RD_E_IDX);
    }
    if rd_below(4) == 0 {
        rd_chk_lists(o);
    }
    let x = v3t_seal();
    if x != o {
        rd_bad(14, 0, 0, x, o);
    }
    rd_tst[o] = 2;
    rd_tip = o;
    rd_open = RD_NONE;
    rd_cpn = 0;
    return 0;
}

fn rd_abort() -> u64 {
    v3t_abort(v3t_own(0));
    let o = rd_open;
    if o >= RD_MB {
        return pf_halt(RD_E_IDX);
    }
    rd_tst[o] = 0;
    rd_tpar[o] = RD_NONE;
    rd_open = RD_NONE;
    rd_cpn = 0;
    rd_aborts = wadd(rd_aborts, 1);
    return 0;
}

// --- between blocks -------------------------------------------------------------------

// The lowest free slot (RD_MB when none).
fn rd_lowfree() -> u64 {
    let q = RD_MB;
    let i = RD_MB;
    while i > 0 fuel 40 {
        i = i - 1;
        if rd_tst[i] == 0 {
            q = i;
        }
    }
    return q;
}

fn rd_begin() -> u64 {
    let want = rd_lowfree();
    let s = rd_cur();
    let x = v3t_begin();
    if x != want || x >= RD_MB {
        rd_bad(15, 0, 0, x, want);
    }
    if x >= RD_MB {
        return 0;
    }
    rd_tst[x] = 1;
    rd_tpar[x] = rd_tip;
    rd_copy(x + 1, s);
    rd_clrfl(x + 1);
    rd_open = x;
    rd_cpn = 0;
    rd_blocks = wadd(rd_blocks, 1);
    return 0;
}

fn rd_position(t: u64) -> u64 {
    v3t_position(t);
    rd_tip = t;
    return 0;
}

fn rd_drop(x: u64) -> u64 {
    let r = v3t_drop(v3t_own(0), x);
    if r != 0 {
        rd_bad(16, x, 0, r, 0);
    }
    if rd_tip != RD_NONE && x < RD_MB && rd_under(rd_tip, x) == 1 {
        rd_tip = rd_tpar[x];
    }
    let i = 0;
    while i < RD_MB fuel 40 {
        rd_mk[i] = 0;
        if rd_tst[i] == 2 && rd_under(i, x) == 1 {
            rd_mk[i] = 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < RD_MB fuel 40 {
        if rd_mk[i] == 1 {
            rd_tst[i] = 0;
            rd_tpar[i] = RD_NONE;
        }
        i = i + 1;
    }
    rd_drops = wadd(rd_drops, 1);
    return 0;
}

// commit1 of the head's child on the path (with probes of wrong ones).
fn rd_commit() -> u64 {
    let r = RD_NONE;
    if rd_tip != RD_NONE {
        r = rd_tip;
        let n = 0;
        while r < RD_MB && rd_tpar[r] != RD_NONE && n < 64 fuel 64 {
            r = rd_tpar[r];
            n = n + 1;
        }
    }
    if r == RD_NONE || rd_below(5) == 0 {
        let y = rd_pick();
        if y != RD_NONE && y != r {
            let q = v3t_commit1(v3t_own(0), y);
            if q != 1 {
                rd_bad(17, y, 0, q, 1);
            }
        }
        if rd_below(9) == 0 {
            // a free slot is not one either
            let f = rd_lowfree();
            if f < RD_MB && v3t_commit1(v3t_own(0), f) != 1 {
                rd_bad(18, f, 0, 0, 1);
            }
        }
        if r == RD_NONE {
            return 0;
        }
    }
    if r >= RD_MB {
        return pf_halt(RD_E_IDX);
    }
    // xe's writes of the block's marked keys (XE)
    rd_xe_writes();
    // the store first (as v2_finalize before the table's commit)
    // (the store's epoch moves first, as before v2_finalize)
    v3t_store_ahead(v3t_own(0));
    rr_snap(wadd(v3t_rd_epoch(), 1), r + 1);
    rr_lag_done();
    // the store's finalize takes a while (a WAL record, a delta layer)
    // before the table commits: readers meet that window
    if rr_on == 1 {
        let k = 0;
        while k < 200 fuel 200 {
            v3t_spin();
            k = k + 1;
        }
    }
    let res = v3t_commit1(v3t_own(0), r);
    if res != 0 {
        rd_bad(19, r, 0, res, 0);
        return 0;
    }
    rd_copy(0, r + 1);
    let i = 0;
    while i < RD_MB fuel 40 {
        rd_mk[i] = 0;
        if rd_tst[i] == 2 && rd_under(i, r) == 0 {
            rd_mk[i] = 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < RD_MB fuel 40 {
        if rd_mk[i] == 1 {
            rd_tst[i] = 0;
            rd_tpar[i] = RD_NONE;
        }
        i = i + 1;
    }
    rd_tst[r] = 0;
    rd_tpar[r] = RD_NONE;
    i = 0;
    while i < RD_MB fuel 40 {
        if rd_tst[i] != 0 && rd_tpar[i] == r {
            rd_tpar[i] = RD_NONE;
        }
        i = i + 1;
    }
    if rd_tip == r {
        rd_tip = RD_NONE;
    }
    rd_commits = wadd(rd_commits, 1);
    return 0;
}

fn rd_evict(abud: u64, sbud: u64) -> u64 {
    rr_lag_lim();
    let s0 = v3t_r(v3t_hd(), V3T_HDB, 64);
    rd_evicted = wadd(rd_evicted, v3t_evict(v3t_own(0), abud, sbud));
    if v3t_open == V3T_NONE && (v3t_stat(0) > abud || v3t_stat(1) > sbud) {
        // over budget: what is left is pinned or was referenced in the
        // pass's first round, so the idle pass at once skips (no walk)
        let k = v3t_stat(14);
        let g = v3t_evict_idle(v3t_own(0), abud, sbud);
        if g != 0 || v3t_stat(14) != wadd(k, 1) {
            rd_bad(36, abud, sbud, g, v3t_stat(14));
        }
    } else {
        rd_evicted = wadd(rd_evicted, v3t_evict_idle(v3t_own(0), abud, sbud));
    }
    if v3t_r(v3t_hd(), V3T_HDB, 64) != s0 {
        rd_hpass();
    }
    rd_xe_chk();
    return 0;
}

// --- XE: xe-owned keys ------------------------------------------------------------------

fn rd_xsm(i: u64, j: u64) -> u64 {
    return rd_xsq(wadd(wmul(i, RD_NS), j));
}

// Slot q's mark (q = i * 24 + j).
fn rd_xsq(q: u64) -> u64 {
    if q >= 288 {
        return pf_halt(RD_E_IDX);
    }
    return rd_xs[q];
}

fn rd_xsq_set(q: u64, v: u64) -> u64 {
    if q >= 288 {
        return pf_halt(RD_E_IDX);
    }
    rd_xs[q] = v;
    return 0;
}

@pre(i < RD_NA) fn rd_xa_set(i: u64, v: u64) -> u64 {
    rd_xa[i] = v;
    return 0;
}

// 1 when account i or a slot of it is marked.
@pre(i < RD_NA) fn rd_xany(i: u64) -> u64 {
    if rd_xa[i] == 1 {
        return 1;
    }
    let j = 0;
    while j < RD_NS fuel 24 {
        if rd_xsm(i, j) == 1 {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// Account words of (i) from model state 0 into rd_bb (bal @0, ch @32, cc @64).
fn rd_xe_acct_bb(i: u64) -> u64 {
    let b = rd_aw(0, i);
    rd_tobb(0, wadd(b, 2));
    rd_tobb(32, wadd(b, 6));
    rd_tobb(64, wadd(b, 10));
    return b;
}

// A random clean key marked xe-owned.
fn rd_xe_mark() -> u64 {
    // rd_below's answer is below RD_NA; the remainder says so to the checker
    let i = rd_below(RD_NA) % RD_NA;
    let a = rd_aentry(i);
    if v3t_r(v3t_a(a), V3T_AE, 8) != 0 {
        return 0;
    }
    if rd_below(3) == 0 {
        if rd_xa[i] == 1 {
            return 0;
        }
        if v3t_xo_mark_a(v3t_own(0), a) != 1 {
            rd_bad(28, i, 0, 0, 1);
        }
        rd_xa_set(i, 1);
    } else {
        let j = rd_below(RD_NS);
        if rd_xsm(i, j) == 1 {
            return 0;
        }
        let e = rd_sentry(i, j);
        if v3t_r(v3t_s(e), V3T_SE, 8) != 0 {
            return 0;
        }
        if v3t_xo_mark_s(v3t_own(0), e) != 1 {
            rd_bad(28, i, j, 0, 1);
        }
        rd_xsq_set(wadd(wmul(i, RD_NS), j), 1);
    }
    rd_xn = wadd(rd_xn, 1);
    rd_n_xmark = wadd(rd_n_xmark, 1);
    return 1;
}

// Marked key k (accounts 0..11, then slots) handed back with the committed
// state's value, then read.
fn rd_xe_rel1(k: u64) -> u64 {
    if k < RD_NA {
        if rd_xa[k] == 0 {
            return 0;
        }
        let e = v3t_afind(rd_ap(k));
        if e == 0 || v3t_xo_a(e) != 1 {
            rd_bad(25, k, 0, e, 1);
            return 0;
        }
        let b = rd_xe_acct_bb(k);
        if v3t_xo_rel_a(v3t_own(0), e, rd_mg(b), rd_mg(wadd(b, 1)), rd_bbp(0), rd_bbp(32), rd_bbp(64)) != 0 {
            rd_bad(27, k, 0, 1, 0);
        }
        rd_xa_set(k, 0);
        rd_xn = wsub(rd_xn, 1);
        rd_n_xrel = wadd(rd_n_xrel, 1);
        return rd_chk_acct(k);
    }
    let q = wsub(k, RD_NA);
    if q >= 288 || rd_xsq(q) == 0 {
        return 0;
    }
    let i = q / RD_NS;
    let j = q % RD_NS;
    let e = v3t_sfind(rd_ap(i), rd_sp(j));
    if e == 0 || v3t_xo_s(e) != 1 {
        rd_bad(25, i, j, e, 1);
        return 0;
    }
    rd_tobb(96, rd_sw(0, i, j));
    if v3t_xo_rel_s(v3t_own(0), e, rd_bbp(96)) != 0 {
        rd_bad(27, i, j, 1, 0);
    }
    rd_xsq_set(q, 0);
    rd_xn = wsub(rd_xn, 1);
    rd_n_xrel = wadd(rd_n_xrel, 1);
    return rd_chk_slot(i, j);
}

fn rd_xe_release() -> u64 {
    if rd_xn == 0 {
        return 0;
    }
    let k = rd_below(300);
    let n = 0;
    while n < 300 fuel 300 {
        let q = wadd(k, n) % 300;
        if q < RD_NA {
            if rd_xa[q] == 1 {
                return rd_xe_rel1(q);
            }
        } else if rd_xsq(wsub(q, RD_NA)) == 1 {
            return rd_xe_rel1(q);
        }
        n = n + 1;
    }
    return 0;
}

// Model word m (4 words) := src (4 words) in state 0 and every live block's.
fn rd_xe_set_all(m0: u64, src: u64) -> u64 {
    let v0 = rd_mg(src);
    let v1 = rd_mg(wadd(src, 1));
    let v2 = rd_mg(wadd(src, 2));
    let v3 = rd_mg(wadd(src, 3));
    let x = 0;
    while x < 41 fuel 41 {
        if x == 0 || rd_tst[x - 1] != 0 {
            let m = wadd(m0, wmul(x, RD_W));
            rd_ms(m, v0);
            rd_ms(wadd(m, 1), v1);
            rd_ms(wadd(m, 2), v2);
            rd_ms(wadd(m, 3), v3);
        }
        x = x + 1;
    }
    return 0;
}

fn rd_xe_set1_all(m0: u64, v: u64) -> u64 {
    let x = 0;
    while x < 41 fuel 41 {
        if x == 0 || rd_tst[x - 1] != 0 {
            rd_ms(wadd(m0, wmul(x, RD_W)), v);
        }
        x = x + 1;
    }
    return 0;
}

// 1 when no resident slot entry of account i has a version.
fn rd_xe_slots_clean(i: u64) -> u64 {
    let j = 0;
    while j < RD_NS fuel 24 {
        let e = v3t_sfind(rd_ap(i), rd_sp(j));
        if e != 0 && v3t_r(v3t_s(e), V3T_SE, 8) != 0 {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// xe's writes in the commit being made: about half of the marked keys
// changed in the committed state and every live block's (no block writes
// them), a marked account sometimes destroyed and made again.
fn rd_xe_writes() -> u64 {
    if rd_xe != 1 || rd_xn == 0 {
        return 0;
    }
    let i = 0;
    while i < RD_NA fuel 12 {
        if rd_xa[i] == 1 && rd_below(2) == 0 {
            let b = rd_aw(0, i);
            if rd_below(8) == 0 && rd_xe_slots_clean(i) == 1 {
                // a destroy: the account and its storage in every state
                let a = v3t_afind(rd_ap(i));
                if a != 0 {
                    v3t_xe_wipe(v3t_own(0), a);
                }
                rd_xe_set1_all(b, 0);
                rd_xe_set1_all(wadd(b, 1), 0);
                rd_zw(wadd(b, 2));
                rd_xe_set_all(wadd(b, 2), wadd(b, 2));
                rd_setw(wadd(b, 6), bufaddr(rd_che));
                rd_xe_set_all(wadd(b, 6), wadd(b, 6));
                rd_zw(wadd(b, 10));
                rd_xe_set_all(wadd(b, 10), wadd(b, 10));
                let j = 0;
                while j < RD_NS fuel 24 {
                    let m = rd_sw(0, i, j);
                    rd_zw(m);
                    rd_xe_set_all(m, m);
                    j = j + 1;
                }
                rd_n_xwipe = wadd(rd_n_xwipe, 1);
            }
            if rd_below(4) != 0 {
                if rd_mg(b) == 0 {
                    rd_setw(wadd(b, 6), bufaddr(rd_che));
                    rd_xe_set_all(wadd(b, 6), wadd(b, 6));
                }
                rd_xe_set1_all(b, 1);
                rd_xe_set1_all(wadd(b, 1), wadd(rd_mg(wadd(b, 1)), 1));
                rd_rword(wadd(b, 2));
                rd_xe_set_all(wadd(b, 2), wadd(b, 2));
                if rd_below(2) == 0 {
                    rd_rword(wadd(b, 10));
                    rd_xe_set_all(wadd(b, 10), wadd(b, 10));
                }
            }
            rd_n_xw = wadd(rd_n_xw, 1);
        }
        i = i + 1;
    }
    let q = 0;
    while q < 288 fuel 288 {
        if rd_xsq(q) == 1 && rd_below(2) == 0 {
            let ii = q / RD_NS;
            let m = rd_sw(0, ii, q % RD_NS);
            if rd_mg(rd_aw(0, ii)) == 1 {
                rd_rword(m);
            } else {
                rd_zw(m);
            }
            rd_xe_set_all(m, m);
            rd_n_xw = wadd(rd_n_xw, 1);
        }
        q = q + 1;
    }
    return 0;
}

// An xe-only commit between blocks: its writes, the store, the table's epoch.
fn rd_xe_commit() -> u64 {
    rd_xe_writes();
    v3t_store_ahead(v3t_own(0));
    rr_snap(wadd(v3t_rd_epoch(), 1), 0);
    rr_lag_done();
    v3t_xe_commit(v3t_own(0));
    rd_n_xc = wadd(rd_n_xc, 1);
    return 0;
}

// Every marked key resident and marked, and counted (after an eviction).
fn rd_xe_chk() -> u64 {
    if rd_xe != 1 {
        return 0;
    }
    let i = 0;
    while i < RD_NA fuel 12 {
        if rd_xa[i] == 1 {
            let e = v3t_afind(rd_ap(i));
            if e == 0 || v3t_xo_a(e) != 1 {
                rd_bad(25, i, 0, e, 1);
            }
        }
        let j = 0;
        while j < RD_NS fuel 24 {
            if rd_xsm(i, j) == 1 {
                let f = v3t_sfind(rd_ap(i), rd_sp(j));
                if f == 0 || v3t_xo_s(f) != 1 {
                    rd_bad(25, i, 100 + j, f, 1);
                }
            }
            j = j + 1;
        }
        i = i + 1;
    }
    if v3t_xo_n() != rd_xn {
        rd_bad(26, 0, 0, v3t_xo_n(), rd_xn);
    }
    return 0;
}

// Between blocks (XE): a mark, a hand-back or an xe-only commit.
fn rd_xe_step() -> u64 {
    let r = rd_below(10);
    if r < 5 {
        return rd_xe_mark();
    }
    if r < 8 {
        return rd_xe_release();
    }
    return rd_xe_commit();
}

fn rd_xe_say(id: u64, v: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 64 fuel 64 {
        let c = rd_xtext[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = seg + 1;
            if seg > id {
                break;
            }
        } else if seg == id {
            put(c);
        }
        i = i + 1;
    }
    return put_num(v);
}

fn rd_step1() -> u64 {
    if rd_open != RD_NONE {
        let r = rd_below(100);
        // below RD_NA (rd_below's answer); the remainder says so to the checker
        let i = rd_below(RD_NA) % RD_NA;
        if r < 24 {
            rd_aput(i);
        } else if r < 28 {
            rd_akill(i);
        } else if r < 54 {
            rd_sput(i, rd_below(RD_NS));
        } else if r < 74 {
            rd_read();
        } else if r < 80 {
            rd_checkpoint();
        } else if r < 85 {
            rd_revert();
        } else if r < 94 {
            rd_seal();
        } else if r < 96 {
            rd_abort();
        } else {
            rd_read();
        }
        rd_chk_pos();
        return 0;
    }
    if rd_xe == 1 && rd_below(8) == 0 {
        rd_xe_step();
        rd_chk_pos();
        return 0;
    }
    let ns = rd_nsealed();
    let r2 = rd_below(100);
    if ns >= 14 && r2 < 50 {
        if rd_below(3) == 0 {
            let x = rd_pick();
            if x != RD_NONE {
                rd_drop(x);
            }
        } else {
            if rd_tip == RD_NONE {
                rd_position(rd_pick());
            }
            rd_commit();
        }
    } else if r2 < 40 {
        if ns < RD_LIVE {
            rd_begin();
        }
    } else if r2 < 56 {
        if rd_below(4) == 0 {
            rd_position(RD_NONE);
        } else {
            rd_position(rd_pick());
        }
    } else if r2 < 68 {
        rd_commit();
    } else if r2 < 74 {
        let y = rd_pick();
        if y != RD_NONE {
            rd_drop(y);
        } else {
            // not a sealed slot: 1, nothing changes
            let q = v3t_drop(v3t_own(0), rd_below(RD_MB));
            if q != 1 {
                rd_bad(20, 0, 0, q, 1);
            }
        }
    } else if r2 < 86 {
        rd_evict(rd_below(4), rd_below(40));
    } else if r2 < 98 {
        rd_read();
    } else {
        rd_full();
    }
    rd_chk_pos();
    return 0;
}

// --- a forked reader (READER 1) ---------------------------------------------------

const RR = 1024;                 // epochs the ring keeps
const RR_W = 1320;               // RD_FL: a committed state's words
const RR_B = 10813440;           // the ring's bytes: RR * RR_W * 8
const RR_EB = 10560;             // an epoch's bytes: RR_W * 8

var rr_on: u64;
var rr_ring: u64;                // RR * RR_W words, shared
var rr_ctl: u64;                 // shared: 0 store epoch | 8 done | 16.. counts | 128.. first fail
var rr_pid: u64;
var rr_ppid: u64;                        // the owner's pid, for its reader (rr_lag_view)
var rr_path: u64;                // 0 a resident value, 100 the store's (a fail's kind adds it)
var rr_out: [u8; 128];
var rr_v: [u8; 32];
var rr_st: [u8; 16];
var rr_text: [u8; 128] = "rd reads=| hits=| misses=| repins=| torn=| skipped=| fails=|rd fail kind=| ev=| key=| got=| want=|";

fn rr_say(id: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 128 fuel 128 {
        let c = rr_text[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = seg + 1;
            if seg > id {
                break;
            }
        } else if seg == id {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

// The shared ring and control page (rr_start maps them; halts before).
@span(return, RR_B) fn rr_ringp() -> u64 {
    if rr_ring == 0 {
        exit(RD_E_IDX);
    }
    return mpt_sl(rr_ring, RR_B, 0, RR_B);
}

@span(return, 4096) fn rr_ctlp() -> u64 {
    if rr_ctl == 0 {
        exit(RD_E_IDX);
    }
    return mpt_sl(rr_ctl, 4096, 0, 4096);
}

// Control word i (< 512).
@pre(i < 512) fn rr_c(i: u64) -> u64 {
    return load64(rr_ctlp() + 8 * i);
}

@pre(i < 512) fn rr_cset(i: u64, v: u64) -> u64 {
    store64(rr_ctlp() + 8 * i, v);
    return 0;
}

@pre(i < 512) fn rr_cinc(i: u64) -> u64 {
    return rr_cset(i, wadd(rr_c(i), 1));
}

// The ring's word w of epoch ev.
fn rr_w(ev: u64, w: u64) -> u64 {
    return pf_r64(rr_ringp(), RR_B, wmul(8, wadd((ev % RR) * RR_W, w)));
}

// The ring word of slot (i, j)'s first value word.
fn rr_sm(i: u64, j: u64) -> u64 {
    return wadd(RD_SW0, wmul(wadd(wmul(i, RD_NS), j), 4));
}

// Model state st's committed words into the ring as epoch ev, the store's epoch
// moved to it (before the table commits it).
fn rr_snap(ev: u64, st: u64) -> u64 {
    if rr_on == 0 {
        return 0;
    }
    if st >= RD_NST {
        return pf_halt(RD_E_IDX);
    }
    let ring = rr_ringp();
    let base = (ev % RR) * RR_W;
    let sw = st * RD_W;
    let k = 0;
    while k < RR_W fuel 1320 {
        pf_w64(ring, RR_B, 8 * (base + k), rd_m[sw + k]);
        k = k + 1;
    }
    rr_cset(0, ev);
    return 0;
}

fn rr_fail(kind: u64, ev: u64, key: u64, got: u64, want: u64) -> u64 {
    if rr_c(8) == 0 {
        rr_cset(16, wadd(kind, rr_path));
        rr_cset(17, ev);
        rr_cset(18, key);
        rr_cset(19, got);
        rr_cset(20, want);
    }
    rr_cinc(8);
    return 0;
}

// 1 when the ring's epoch ev may have been overwritten since.
fn rr_gone(ev: u64) -> u64 {
    if rr_c(0) >= wadd(ev, RR - 2) {
        rr_cinc(7);
        return 1;
    }
    return 0;
}

// Account i as read (rr_out, v3t_rd_a's layout) against the ring at ev.
// Epoch ev's RR_W words of the ring.
@span(return, RR_EB) fn rr_ep(ev: u64) -> u64 {
    return mpt_sl(rr_ringp(), RR_B, (ev % RR) * RR_EB, RR_EB);
}

fn rr_chk_a(i: u64, ev: u64) -> u64 {
    if i >= RD_NA {
        return pf_halt(RD_E_IDX);
    }
    let o = bufaddr(rr_out);
    let ep = rr_ep(ev);
    let b = 8 * i * RD_AWD;
    let bad = 0;
    let ex = load64(ep + b);
    if load64(o) != ex {
        bad = 1;
    }
    if load64(o + 8) != load64(ep + b + 8) {
        bad = 2;
    }
    let k = 0;
    while k < 4 fuel 4 {
        if load64(o + 16 + 8 * k) != load64(ep + b + 16 + 8 * k) {
            bad = 3;
        }
        if ex == 1 && load64(o + 48 + 8 * k) != load64(ep + b + 48 + 8 * k) {
            bad = 4;
        }
        if load64(o + 80 + 8 * k) != load64(ep + b + 80 + 8 * k) {
            bad = 5;
        }
        k = k + 1;
    }
    if load64(o + 112) == 1 {
        let j = 0;
        while j < RD_NS fuel 24 {
            let m = 8 * (RD_SW0 + (i * RD_NS + j) * 4);
            if (load64(ep + m) | load64(ep + m + 8) | load64(ep + m + 16) | load64(ep + m + 24)) != 0 {
                bad = 6;
            }
            j = j + 1;
        }
    }
    if bad != 0 && rr_gone(ev) == 0 {
        rr_fail(bad, ev, i, load64(o + 8), load64(ep + b + 8));
    }
    return 0;
}

// The ring's account i at epoch d into rr_out (v3t_rd_a's layout, no
// storage mark).
fn rr_put_a(i: u64, d: u64) -> u64 {
    if i >= RD_NA {
        return pf_halt(RD_E_IDX);
    }
    let o = bufaddr(rr_out);
    let ep = rr_ep(d);
    let b = 8 * i * RD_AWD;
    store64(o, load64(ep + b));
    store64(o + 8, load64(ep + b + 8));
    let k = 0;
    while k < 4 fuel 4 {
        store64(o + 16 + 8 * k, load64(ep + b + 16 + 8 * k));
        store64(o + 48 + 8 * k, load64(ep + b + 48 + 8 * k));
        store64(o + 80 + 8 * k, load64(ep + b + 80 + 8 * k));
        k = k + 1;
    }
    store64(o + 112, 0);
    return d;
}

// The ring's slot (i, j) at epoch d into rr_v.
fn rr_put_s(i: u64, j: u64, d: u64) -> u64 {
    if i >= RD_NA || j >= RD_NS {
        return pf_halt(RD_E_IDX);
    }
    let ep = rr_ep(d);
    let m = 8 * (RD_SW0 + (i * RD_NS + j) * 4);
    let v = bufaddr(rr_v);
    let k = 0;
    while k < 4 fuel 4 {
        store64(v + 8 * k, load64(ep + m + 8 * k));
        k = k + 1;
    }
    return 0;
}

// The store's account i (the ring's newest epoch) into rr_out.
fn rr_store_a(i: u64) -> u64 {
    return rr_put_a(i, rr_c(0));
}

fn rr_chk_s(i: u64, j: u64, ev: u64) -> u64 {
    if i >= RD_NA || j >= RD_NS {
        return pf_halt(RD_E_IDX);
    }
    let m = rr_sm(i, j);
    let mb = 8 * (RD_SW0 + (i * RD_NS + j) * 4);
    let ep = rr_ep(ev);
    let v = bufaddr(rr_v);
    let bad = 0;
    let k = 0;
    while k < 4 fuel 4 {
        if load64(v + 8 * k) != load64(ep + mb + 8 * k) {

            bad = 7;
        }
        k = k + 1;
    }
    if bad != 0 && rr_gone(ev) == 0 {
        if rr_c(8) == 0 {
            rr_cset(21, rr_c(0));
            rr_cset(22, pf_r64(v3t_hd(), V3T_HDB, 8));
            rr_cset(23, v3t_rd_epoch());
            rr_cset(24, v3t_rd_a(rd_ap(i), bufaddr(rr_out), 1000000));
            rr_cset(25, pf_r64(bufaddr(rr_out), 128, 0));
            let e = 0;
            while e < 200 fuel 200 {
                if rr_w(e, wadd(m, 3)) != 0 && e <= rr_c(0) { rr_cset(26, e); }
                e = e + 1;
            }
            rr_cset(27, rr_w(ev, wmul(i, RD_AWD)));
            rr_cset(28, rr_w(rr_c(0), wmul(i, RD_AWD)));
        }
        rr_fail(bad, ev, wadd(wmul(1000, i), j), pf_r64(v, 32, 24), rr_w(ev, wadd(m, 3)));
    }
    return 0;
}

// One read of account i (sl 0) or slot (i, sl - 1) at view ev, re-pinned
// as the protocol says: the view it ends at.
fn rr_one(i: u64, sl: u64, ev0: u64) -> u64 {
    let ev = ev0;
    let t = 0;
    while t < 100000 fuel 100000 {
        let r = 0;
        if sl == 0 {
            r = v3t_rd_a(rd_ap(i), bufaddr(rr_out), ev);
        } else {
            r = v3t_rd_s(rd_ap(i), rd_sp(sl - 1), bufaddr(rr_v), ev);
        }
        rr_cinc(2);
        if r == 1 {
            rr_path = 0;
            rr_cinc(3);
            if sl == 0 {
                rr_chk_a(i, ev);
            } else {
                rr_chk_s(i, sl - 1, ev);
            }
            return ev;
        }
        if r == 3 {
            rr_cinc(6);
        } else if r == 2 {
            rr_cinc(5);
            ev = v3t_rd_epoch();
        } else {
            rr_dpark();
            // the store
            if sl == 0 {
                rr_store_a(i);
            } else {
                rr_put_s(i, sl - 1, rr_c(0));
            }
            if v3t_rd_miss_ok(ev) == 1 {
                rr_path = 100;
                rr_cinc(4);
                if sl == 0 {
                    rr_chk_a(i, ev);
                } else {
                    rr_chk_s(i, sl - 1, ev);
                }
                return ev;
            }
            rr_cinc(5);
            ev = v3t_rd_epoch();
        }
        t = t + 1;
    }
    return ev;
}

// --- READER 2: a reader whose store view lags the table (store/v3_rt.tl
// v3t_rd_lag_ok, node/state_disk3_rd.tl TL_D3R_LAG) ---------------------------
// The owner's store (the ring) is finalized behind the table as disk3's
// stager does: a done epoch (ctl word 96) that trails the ring's newest by a
// random amount, and the owner's own view (rr_vview, at most done) bounds
// eviction (v3t_evict_lim(view + 1)), as the node's lagging reads do. The
// reader pins the table's epoch without waiting, keeps a view of the ring at
// some done epoch d for up to 64 reads, answers misses from it when
// v3t_rd_lag_ok says they hold, and checks every value it takes against the
// ring at the epoch it pinned. Canaries 7 (the limit ignored), 8 (eviction's
// sequence ignored) and 9 (the last wipe ignored) must fail.

var rr_mode: u64;                // 1 exact (rr_one), 2 lagging
var rr_vview: u64;               // the owner's view (eviction keeps what changed past it)
var rr_lagd: u64;                // the reader's view: the ring's epoch d

// After each commit's snapshot: the done epoch moves on at random (never
// past the ring's newest, never so far behind that the ring overwrote it).
fn rr_lag_done() -> u64 {
    if rr_mode != 2 {
        return 0;
    }
    let sh = rr_c(0);
    let d = rr_c(12);
    if sh > d && sh - d > 400 && sh >= 400 {
        d = sh - 400;
    }
    if rd_below(3) == 0 && sh > d {
        d = wadd(d, rd_below(wadd(sh - d, 1)));
    }
    rr_cset(12, d);
    return 0;
}

// Before each eviction: the owner's view moves on at random up to done, and
// eviction keeps every entry stamped past it.
fn rr_lag_lim() -> u64 {
    if rr_mode != 2 {
        return 0;
    }
    let d = rr_c(12);
    if rd_below(2) == 0 && d > rr_vview {
        rr_vview = wadd(rr_vview, rd_below(wadd(d - rr_vview, 1)));
    }
    v3t_evict_lim(v3t_own(0), wadd(rr_vview, 1));
    return 0;
}

// The reader's view moved to the newest done epoch, waiting (naps) until it
// holds need; 0 when the run ended first.
fn rr_lag_view(need: u64) -> u64 {
    let it = 0;
    while rr_c(12) < need && rr_c(1) == 0 && it < 100000000 fuel 100000000 {
        v3t_rd_nap();
        it = it + 1;
        if (it & 255) == 0 && syscall6(110, 0, 0, 0, 0, 0, 0) != rr_ppid {
            // the owner is gone (it stopped on a failure without the stop
            // word): the reader sets it, so each of its loops ends
            rr_cset(1, 1);
        }
    }
    rr_lagd = rr_c(12);
    if rr_lagd < need {
        return 0;
    }
    return 1;
}

// One read as rr_one, with misses from the lagging view.
fn rr_one_lag(i: u64, sl: u64, ev0: u64) -> u64 {
    let ev = ev0;
    let t = 0;
    while t < 100000 fuel 100000 {
        let s0 = v3t_rd_evseq();
        v3t_rd_xo_clear();
        let r = 0;
        if sl == 0 {
            r = v3t_rd_a(rd_ap(i), bufaddr(rr_out), ev);
        } else {
            r = v3t_rd_s(rd_ap(i), rd_sp(sl - 1), bufaddr(rr_v), ev);
        }
        rr_cinc(2);
        if r == 1 {
            rr_path = 0;
            rr_cinc(3);
            if sl == 0 {
                rr_chk_a(i, ev);
            } else {
                rr_chk_s(i, sl - 1, ev);
            }
            return ev;
        }
        if r == 3 {
            rr_cinc(6);
        } else if r == 2 {
            rr_cinc(5);
            ev = v3t_rd_epoch();
        } else {
            rr_dpark();
            let d = rr_lagd;
            if sl == 0 {
                rr_store_a_at(i, d);
            } else {
                rr_put_s(i, sl - 1, d);
            }
            let isl = 0;
            if sl != 0 {
                isl = 1;
            }
            if rr_gone(d) == 0 && v3t_rd_lag_ok(ev, d, d, s0, isl) == 1 {
                rr_path = 200;
                rr_cinc(4);
                if sl == 0 {
                    rr_chk_a(i, ev);
                } else {
                    rr_chk_s(i, sl - 1, ev);
                }
                return ev;
            }
            rr_cinc(5);
            ev = v3t_rd_epoch();
            let need = v3t_rd_lag_need(ev, isl);
            if rr_lag_view(need) == 0 {
                return ev;
            }
        }
        t = t + 1;
    }
    return ev;
}

fn rr_child() -> u64 {
    rd_rng = wadd(rd_rng, 0x5851F42D4C957F2D);
    if rr_mode == 2 {
        return rr_child_lag();
    }
    if rr_mode == 3 {
        return rr_child_dir();
    }
    let ev = v3t_rd_epoch();
    let left = 0;
    let n = 0;
    while rr_c(1) == 0 && n < 100000000 fuel 100000000 {
        if left == 0 {
            ev = v3t_rd_epoch();
            left = 1 + rd_below(64);
        }
        left = left - 1;
        let i = rd_below(RD_NA);
        let sl = 0;
        if rd_below(5) >= 2 {
            sl = 1 + rd_below(RD_NS);
        }
        ev = rr_one(i, sl, ev);
        n = n + 1;
    }
    syscall6(231, 0, 0, 0, 0, 0, 0);
    return 0;
}

fn rr_child_lag() -> ! {
    let ev = v3t_rd_epoch();
    rr_lagd = rr_c(12);
    let left = 0;
    let n = 0;
    while rr_c(1) == 0 && n < 100000000 fuel 100000000 {
        if left == 0 {
            // a fresh pin (the table's newest, no wait), sometimes a fresh view
            ev = v3t_rd_epoch();
            if rd_below(2) == 0 {
                rr_lagd = rr_c(12);
            }
            left = 1 + rd_below(64);
        }
        left = left - 1;
        let i = rd_below(RD_NA);
        let sl = 0;
        if rd_below(5) >= 2 {
            sl = 1 + rd_below(RD_NS);
        }
        ev = rr_one_lag(i, sl, ev);
        n = n + 1;
    }
    syscall6(231, 0, 0, 0, 0, 0, 0);
    return 0;
}

// The ring's account i at epoch d into rr_out (rr_store_a's layout).
fn rr_store_a_at(i: u64, d: u64) -> u64 {
    return rr_put_a(i, d);
}

fn rr_start() -> u64 {
    rr_map();
    rr_fork();
    // the reader's first read before the run goes on, so every run has
    // one ("rd reads=" at least 1) however the scheduler places the two
    let it = 0;
    while rr_c(2) == 0 && it < 100000000 fuel 100000000 {
        v3t_rd_nap();
        it = it + 1;
    }
    return 0;
}

// The ring and control page mapped (shared with the reader rr_fork makes),
// the start state as epoch 0.
fn rr_map() -> u64 {
    rr_ring = v3t_shm(RR_B);
    rr_ctl = v3t_shm(4096);
    rr_on = 1;
    v3t_slow = 64;
    rr_snap(0, 0);
    return 0;
}

fn rr_fork() -> u64 {
    flush();
    rr_ppid = syscall6(39, 0, 0, 0, 0, 0, 0);
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        rr_child();
    }
    rr_pid = pid;
    return 0;
}

// --- READER 3: directed reads ---------------------------------------------------
// Every step is fixed (the seed only picks the addresses), so the case a
// reader canary breaks happens on every run instead of when the scheduler
// lets a random reader meet it. The reader and the owner pass one turn at
// park points (store/v3_rt.tl v3t_pt / v3t_park: the gate page mapped before
// the fork, one writer per word): the owner hands the reader the turn, the
// reader parks at a fixed point of its read, the owner changes the table
// there and lets it go on. Every case asserts the reader's exact counts
// without a canary (kind 28), so a setup that stops making the race fails,
// and the reader site it parked at (kind 26). Account 1 is K, the key read;
// its nonce goes 1 -> 2 in block 1 unless said otherwise. The cases (the
// 6th argument):
//  0 a lagging probe straddling a fill's move (canary 8: the sequence
//    ignored). A 4-bucket account index whose fills use one lane a bucket
//    (rd_dkick): K (account 1) in its home, F (2) in the other bucket of N
//    (0), whose home is K's, and K's other bucket empty. K and F are filled
//    at epoch 0, block 1 bumps K's nonce, eviction's limit is 1 and the
//    reader's view is epoch 0, which holds every block below the limit: only
//    the move sequence guards the miss below. The reader pins epoch 1 and
//    probes K, parking right after it read K's home's header (point 1); the
//    owner fills N, which moves K to its other bucket and takes its lane:
//    the probe reads N's cell there, and the header it read says nothing
//    spilled, a miss of a resident key. The sequence moved under the probe,
//    so v3t_rd_lag_ok refuses the view's answer (K's nonce 1) and the
//    reader reads again and finds K (nonce 2).
//  1 a copy torn by a commit (canary 4: the seqlock ignored). K resident
//    at epoch 0; the reader pins 0 and parks inside K's entry copy, between
//    its seqlock reads (point 2), while the owner commits block 1: the copy
//    is torn (3), the next read finds K stamped 1 (2: repin), the third
//    hits nonce 2 at epoch 1. Canary 4 takes nonce 2 at epoch 0.
//  2 a miss read after the store moved (canary 5: every miss trusted). K
//    not resident; the reader pins 0, misses and parks before its store
//    read, while the owner commits block 1 (the store, then the table): the
//    store's answer is epoch 1's, v3t_rd_miss_ok refuses it, the reader pins
//    1 and hits. Canary 5 takes nonce 2 at epoch 0.
//  3 a lagging miss below eviction's limit (canary 7: the limit ignored).
//    Block 1 committed, then K (stamped 1) evicted under limit 2; the
//    reader's view is epoch 0, it pins 1, misses and parks before its store
//    read while the owner's stager finalizes block 1 (done epoch 1): the
//    view's answer is refused (the limit says the view must hold block 1),
//    the reader moves its view to 1 and takes the miss there.
//  4 a lagging slot miss behind a committed wipe (canary 9: the wipe
//    ignored). K holds a non-zero slot 0 at epoch 0 that is never resident;
//    block 1 destroys K (a committed wipe at 1, limit 1); the reader's view
//    is 0, it pins 1, misses the slot and parks before its store read while
//    the stager finalizes block 1: the view's value is refused (the wipe
//    passed it), the reader reads 0 at view 1.
//  5 a lagging probe inside a fill's move (canary 14: the odd sequence's
//    wait ignored; 8 too). The index of case 0; the owner fills N after the
//    fork, parking where its move sequence turned odd and again after N's
//    write, before it turns even (point 8). Without the canary the reader
//    waits for an even sequence, parking at each wait (point 4), then
//    probes, parks once after the home's header (point 1) and hits K in its
//    other bucket. With canary 14 it probes at once and parks after K's
//    home's header (point 1); the owner moves K and writes N there, and the
//    sequence, still the same odd value, does not refuse the miss: nonce 1
//    at epoch 1.

var rr_dcase: u64;               // READER 3's case
var rr_dpk: u64;                 // READER 3: 1, the reader parks after its next miss (before the store read)

// READER 3: the reader parks (point 16) after a miss when armed.
fn rr_dpark() -> u64 {
    if rr_dpk == 0 {
        return 0;
    }
    rr_dpk = 0;
    return v3t_park(16);
}

// Accounts 0 (N) and 2 (F) redrawn for a 4-bucket account index (READER 3
// cases 0 and 5): N's home is K's (account 1), its tag's other bucket
// differs from K's, and F's home is N's other bucket.
fn rd_dkick() -> u64 {
    let hk = v3t_ahash(rd_ap(1));
    let bk = hk & 3;
    let t = 0;
    while rd_dkfit(bk, hk) == 0 && t < 100000 fuel 100000 {
        rd_dredraw(0);
        t = t + 1;
    }
    let bf = v3t_alt(bk, v3t_tag(v3t_ahash(rd_ap(0))), 3);
    t = 0;
    while (v3t_ahash(rd_ap(2)) & 3) != bf && t < 100000 fuel 100000 {
        rd_dredraw(2);
        t = t + 1;
    }
    // both draws checked here: N fits K, F's home is N's other bucket
    if rd_dkfit(bk, hk) == 0 || (v3t_ahash(rd_ap(2)) & 3) != bf {
        return pf_halt(RD_E_IDX);
    }
    return 0;
}

fn rd_dkfit(bk: u64, hk: u64) -> u64 {
    let hn = v3t_ahash(rd_ap(0));
    if (hn & 3) != bk || v3t_alt(bk, v3t_tag(hn), 3) == v3t_alt(bk, v3t_tag(hk), 3) {
        return 0;
    }
    return 1;
}

fn rd_dredraw(i: u64) -> u64 {
    let a = rd_ap(i);
    store64(a, rd_rand());
    store64(a + 8, rd_rand());
    store64(a + 16, rd_rand() & 0xFFFFFFFF);
    return 0;
}

// Block 1 committed (the store first, as v2_finalize): account i's nonce
// 1 -> 2 (kill 0) or account i destroyed (kill 1).
fn rd_dblock(i: u64, kill: u64) -> u64 {
    let x = v3t_begin();
    if x >= RD_MB {
        return pf_halt(RD_E_IDX);
    }
    rd_copy(x + 1, 0);
    let e = rd_aentry(i);
    let bk = rd_aw(x + 1, i);
    if kill == 0 {
        rd_ms(wadd(bk, 1), 2);
        rd_tobb(0, wadd(bk, 2));
        rd_tobb(32, wadd(bk, 6));
        rd_tobb(64, wadd(bk, 10));
        v3t_aput(v3t_own(0), e, 1, 2, rd_bbp(0), rd_bbp(32), rd_bbp(64));
    } else {
        v3t_akill(v3t_own(0), e, bufaddr(rd_che));
        rd_ms(bk, 0);
        rd_ms(wadd(bk, 1), 0);
        rd_zw(wadd(bk, 2));
        rd_setw(wadd(bk, 6), bufaddr(rd_che));
        rd_zw(wadd(bk, 10));
        let j = 0;
        while j < RD_NS fuel 24 {
            rd_zw(rd_sw(x + 1, i, j));
            j = j + 1;
        }
    }
    let y = v3t_seal();
    if y != x {
        rd_bad(14, 0, 0, y, x);
    }
    v3t_store_ahead(v3t_own(0));
    rr_snap(1, x + 1);
    let res = v3t_commit1(v3t_own(0), x);
    if res != 0 {
        rd_bad(19, x, 0, res, 0);
    }
    rd_copy(0, x + 1);
    rd_commits = 1;
    rd_blocks = 1;
    if v3t_rd_epoch() != 1 {
        rd_bad(25, 0, 0, v3t_rd_epoch(), 1);
    }
    return 0;
}

// The owner hands the reader the turn and gets it back when the reader
// parks: at site (kind 26 otherwise).
fn rd_dhand(site: u64) -> u64 {
    v3t_park(16);
    let g = v3t_gatep();
    if v3t_r(g, 4096, 40) != site {
        rd_bad(26, 0, 0, v3t_r(g, 4096, 40), site);
    }
    return 0;
}

// The reader's counts (rd reads, hits, misses, repins, torn) without a
// canary (kind 28 otherwise; acct= the first count that differs).
fn rd_dcount(rds: u64, hits: u64, miss: u64, rep: u64, torn: u64) -> u64 {
    if v3t_canary != 0 {
        return 0;
    }
    let k = 0;
    if rr_c(2) != rds {
        k = 2;
    } else if rr_c(3) != hits {
        k = 3;
    } else if rr_c(4) != miss {
        k = 4;
    } else if rr_c(5) != rep {
        k = 5;
    } else if rr_c(6) != torn {
        k = 6;
    }
    if k != 0 {
        rd_bad(28, k, 0, rr_c(k), 0);
    }
    return 0;
}

fn rd_dir(dc: u64) -> u64 {
    rr_dcase = dc;
    v3t_acap = 16;
    v3t_amaxn = 12;
    if dc == 0 || dc == 5 {
        // four buckets of one lane a fill may use: N's fill moves K
        v3t_acap = 32;
        v3t_amaxn = 24;
        v3t_alim = 1;
        rd_dkick();
    }
    // accounts 0..2 exist with nonce 1; case 4: K's slot 0 non-zero
    let i = 0;
    while i < 3 fuel 3 {
        let b = rd_aw(0, i);
        rd_ms(b, 1);
        rd_ms(wadd(b, 1), 1);
        rd_setw(wadd(b, 6), bufaddr(rd_che));
        i = i + 1;
    }
    if dc == 4 {
        rd_ms(wadd(rd_sw(0, 1, 0), 3), 7);
    }
    rr_map();
    v3t_gate_map();
    if dc == 1 {
        rd_aentry(1);
    } else if dc == 3 {
        rd_aentry(1);
        rd_dblock(1, 0);
        v3t_evict_lim(v3t_own(0), 2);
        rd_evicted = v3t_evict(v3t_own(0), 0, 1000000);
        if rd_evicted != 1 || v3t_stat(0) != 0 {
            rd_bad(27, 0, 0, rd_evicted, 1);
        }
    } else if dc == 4 {
        v3t_evict_lim(v3t_own(0), 1);
        rd_aentry(1);
        rd_dblock(1, 1);
        if v3t_stat(1) != 0 || pf_r64(v3t_hd(), V3T_HDB, 24) != 1 {
            rd_bad(27, 0, 0, v3t_stat(1), 0);
        }
    } else if dc == 0 || dc == 5 {
        v3t_evict_lim(v3t_own(0), 1);
        rd_aentry(2);
        rd_aentry(1);
        rd_dblock(1, 0);
    }
    rr_cset(12, 0);
    rr_fork();
    if dc == 0 {
        rd_dhand(1);
        rd_aentry(0);
        if v3t_stat(16) != 1 || v3t_stat(17) != 1 {
            rd_bad(27, 0, 0, v3t_stat(16), 1);
        }
    } else if dc == 1 {
        rd_dhand(2);
        rd_dblock(1, 0);
    } else if dc == 2 {
        rd_dhand(16);
        rd_dblock(1, 0);
    } else if dc == 3 || dc == 4 {
        rd_dhand(16);
        rr_cset(12, 1);
    } else {
        v3t_garm = 8;
        rd_aentry(0);
        v3t_garm = 0;
        if v3t_stat(16) != 1 || v3t_stat(17) != 1 {
            rd_bad(27, 0, 0, v3t_stat(16), 1);
        }
    }
    v3t_gate_done();
    rr_finish();
    let g = v3t_gatep();
    if dc == 0 {
        rd_dcount(2, 1, 0, 1, 0);
    } else if dc == 1 {
        rd_dcount(3, 1, 0, 1, 1);
    } else if dc == 2 {
        rd_dcount(2, 1, 0, 1, 0);
    } else if dc == 3 || dc == 4 {
        rd_dcount(2, 0, 1, 1, 0);
    } else {
        rd_dcount(1, 1, 0, 0, 0);
        // two owner parks, the reader at its even-sequence wait for each,
        // then once after the home's header
        if v3t_canary == 0 && (v3t_r(g, 4096, 0) != 2 || v3t_r(g, 4096, 8) != 3 || v3t_r(g, 4096, 40) != 1) {
            rd_bad(26, v3t_r(g, 4096, 0), v3t_r(g, 4096, 8), v3t_r(g, 4096, 40), 1);
        }
    }
    return 0;
}

// The reader of READER 3: one read of K (case 4: K's slot 0) at the
// table's epoch once it has the turn, armed for its case's park point.
fn rr_child_dir() -> ! {
    v3t_grole = 1;
    rr_lagd = rr_c(12);
    v3t_gate_turn();
    let ev = v3t_rd_epoch();
    let dc = rr_dcase;
    if dc == 0 {
        v3t_garm = 1;
        rr_one_lag(1, 0, ev);
    } else if dc == 1 {
        v3t_garm = 2;
        rr_one(1, 0, ev);
    } else if dc == 2 {
        rr_dpk = 1;
        rr_one(1, 0, ev);
    } else if dc == 3 {
        rr_dpk = 1;
        rr_one_lag(1, 0, ev);
    } else if dc == 4 {
        rr_dpk = 1;
        rr_one_lag(1, 1, ev);
    } else {
        v3t_garm = 5;
        rr_one_lag(1, 0, ev);
    }
    v3t_garm = 0;
    v3t_gate_done();
    syscall6(231, 0, 0, 0, 0, 0, 0);
    return 0;
}

fn rr_finish() -> u64 {
    if rr_on == 0 {
        return 0;
    }
    rr_cset(1, 1);
    syscall6(61, rr_pid, bufaddr(rr_st), 0, 0, 0, 0);
    let i = 0;
    while i < 7 fuel 7 {
        rr_say(i);
        put_num(rr_c(2 + i));
        i = i + 1;
    }
    put(10);
    if rr_c(8) > 0 {
        rr_say(7);
        put_num(rr_c(16));
        rr_say(8);
        put_num(rr_c(17));
        rr_say(9);
        put_num(rr_c(18));
        rr_say(10);
        put_num(rr_c(19));
        rr_say(11);
        put_num(rr_c(20));
        let d = 21;
        while d <= 28 fuel 10 {
            put(32);
            put_num(rr_c(d));
            d = d + 1;
        }
        put(10);
        rd_fail = wadd(rd_fail, rr_c(8));
    }
    flush();
    return 0;
}

fn main() -> u64 {
    let seed = rd_argn(1, 1);
    let steps = rd_argn(2, 3000);
    v3t_canary = rd_argn(3, 0);
    // the index hash's seed follows the run's (each seed its own layout;
    // a run repeats)
    st_seed_pin(st_seed_mix(wadd(seed, 0x6A09E667F3BCC909)));
    v3t_init(1);
    if seed % 2 == 0 {
        // tiny indexes (before any insert): buckets fill and fills move
        // cells; 12 accounts in 14 lanes
        v3t_acap = 16;
        v3t_amaxn = 12;
        v3t_scap = 512;
        v3t_smaxn = 384;
    }
    // the lanes a fill may use (store/v3_rt.tl v3t_slim): LIMIT (a 7th
    // argument) lowers them, so fills move cells and meet full buckets
    // (then overflow cells); canary 15 (a move keeps its cell's flag and
    // spill count) with 6, canary 16 (probes skip the overflow) with 2
    let lim = rd_argn(7, 0);
    if v3t_canary == 15 && lim == 0 {
        lim = 6;
    }
    if v3t_canary == 16 && lim == 0 {
        lim = 2;
    }
    if lim != 0 && lim <= V3T_BL {
        v3t_alim = lim;
        v3t_slim = lim;
    }
    rd_rng = wadd(wmul(seed, 2654435761), 12345);
    rd_tip = RD_NONE;
    rd_open = RD_NONE;
    let i = 0;
    while i < RD_MB fuel 40 {
        rd_tpar[i] = RD_NONE;
        i = i + 1;
    }
    // keccak("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
    st_keccak256(bufaddr(rd_zero), 0, bufaddr(rd_che));
    i = 0;
    while i < RD_NA fuel 12 {
        let a = rd_ap(i);
        store64(a, rd_rand());
        store64(a + 8, rd_rand());
        store64(a + 16, rd_rand() & 0xFFFFFFFF);
        i = i + 1;
    }
    i = 0;
    while i < RD_NA fuel 12 {
        st_keccak256(rd_ap(i), 20, bufaddr(rd_hka) + 32 * i);
        i = i + 1;
    }
    i = 0;
    while i < RD_NS fuel 24 {
        let p = rd_sp(i);
        if i < 12 {
            store8(p + 31, i);
        } else {
            store64(p, rd_rand());
            store64(p + 8, rd_rand());
            store64(p + 16, rd_rand());
            store64(p + 24, rd_rand());
        }
        st_keccak256(p, 32, bufaddr(rd_hks) + 32 * i);
        i = i + 1;
    }
    rr_mode = rd_argn(4, 0);
    if rr_mode == 3 {
        rd_dir(rd_argn(6, 0));
        return rd_report(seed, steps);
    }
    // a committed state to start from: some accounts with storage
    i = 0;
    while i < RD_NA fuel 12 {
        if rd_below(3) != 0 {
            let b = rd_aw(0, i);
            rd_ms(b, 1);
            rd_ms(wadd(b, 1), rd_below(5));
            rd_rword(wadd(b, 2));
            rd_setw(wadd(b, 6), bufaddr(rd_che));
            if rd_below(2) == 0 {
                rd_rword(wadd(b, 6));
            }
            rd_rword(wadd(b, 10));
            let j = 0;
            while j < RD_NS fuel 24 {
                if rd_below(2) == 0 {
                    rd_rword(rd_sw(0, i, j));
                }
                j = j + 1;
            }
        }
        i = i + 1;
    }
    rd_xe = rd_argn(5, 0);
    if rr_mode == 1 || rr_mode == 2 {
        if rr_mode == 2 {
            v3t_evict_lim(v3t_own(0), 1);
        }
        rr_start();
    }
    if steps > 100000000 {
        return pf_halt(RD_E_IDX);
    }
    rd_step = 0;
    let t = 0;
    while t < steps fuel 100000000 {
        rd_step1();
        rd_hchk();
        t = t + 1;
        rd_step = t;
        if t % 400 == 0 {
            rd_full();
        }
    }

    // the end: every key at the head and at random positions
    if rd_open != RD_NONE {
        if rd_below(2) == 0 {
            rd_seal();
        } else {
            rd_abort();
        }
    }
    rd_full();
    rd_position(RD_NONE);
    rd_full();
    let k = 0;
    while k < 5 fuel 5 {
        rd_position(rd_pick());
        rd_full();
        k = k + 1;
    }
    // every pending block dropped: no version or wipe stays live
    rd_position(RD_NONE);
    i = 0;
    while i < RD_MB fuel 40 {
        if rd_tst[i] == 2 && rd_tpar[i] == RD_NONE {
            rd_drop(i);
        }
        i = i + 1;
    }
    rd_chk_pos();
    if v3t_stat(2) != 0 || v3t_stat(3) != 0 || v3t_stat(7) != 0 {
        rd_bad(21, v3t_stat(2), v3t_stat(3), v3t_stat(7), 0);
    }
    // every marked key kept by an eviction to nothing, then handed back
    if rd_xe == 1 {
        rd_evict(0, 0);
        let q = 0;
        while q < 300 fuel 300 {
            rd_xe_rel1(q);
            q = q + 1;
        }
        rd_xe_chk();
        rd_xe_say(0, rd_n_xmark);
        rd_xe_say(1, rd_n_xrel);
        rd_xe_say(2, rd_n_xw);
        rd_xe_say(3, rd_n_xwipe);
        rd_xe_say(4, rd_n_xc);
        put(10);
    }
    // everything evicted (clean, two CLOCK rounds), then refilled
    if rr_mode == 2 {
        rr_cset(12, rr_c(0));
        rr_vview = rr_c(0);
    }
    rd_evict(0, 0);
    if v3t_stat(0) != 0 || v3t_stat(1) != 0 {
        rd_bad(22, 0, 0, v3t_stat(0), v3t_stat(1));
    }
    rd_full();
    rd_hchk();
    rr_finish();
    rd_hsay(0, rd_n_hmade);
    rd_hsay(1, rd_n_hev);
    rd_hsay(2, rd_n_hsh);
    rd_hsay(3, rd_n_hun);
    rd_hsay(4, rd_n_hmv);
    put(10);
    return rd_report(seed, steps);
}

// The last line (see the top); 1 when anything failed.
fn rd_report(seed: u64, steps: u64) -> u64 {
    rd_saynum(0, seed);
    rd_saynum(1, steps);
    rd_saynum(2, rd_blocks);
    rd_saynum(3, rd_commits);
    rd_saynum(4, rd_drops);
    rd_saynum(5, rd_aborts);
    rd_saynum(6, rd_reverts);
    rd_saynum(7, rd_evicted);
    rd_saynum(18, v3t_stat(6));
    rd_saynum(19, wadd(v3t_stat(10), v3t_stat(11)));
    // index cells fills moved, keys placed in their other bucket
    rd_saynum(20, v3t_stat(17));
    rd_saynum(21, v3t_stat(18));
    rd_saynum(8, rd_reads);
    rd_saynum(9, rd_fail);
    put(10);
    flush();
    if rd_fail != 0 {
        return 1;
    }
    return 0;
}

unitless rd_ms "sets model word k (model store) and returns 0, not milliseconds";
unitless rr_lag_view "1 when the reader's pinned commit epoch reached need, else 0; not a consensus view";
