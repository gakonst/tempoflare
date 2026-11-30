// node_state_xe.tl: disk3's xe seam (node/state_disk3_xe.tl) against
// STATE_FILES=full: one random workload of blocks as the execution engine
// xe makes them, built once per mode (tests/node/state_disk/build.sh with
// DRIVER and XSHIM: src-tl/tests/d3xe_full.tl for full, src-tl/tests/
// d3xe_seam.tl for disk3 with D3_XE=1); tests/node/state_disk3/xe.sh diffs
// the runs.
//
//   node_state_xe <steps> <seed> <store> [trace] [bench rounds] [store check every (commits; default 1)]
//
// Keys: 40 accounts (the store dump's three with storage first) and 12
// slots of each. The driver plays xe: it keeps every key's value in each
// pending block (a full copy per block) and the committed state, writes
// each block as a write set (destroys first, then each written account's
// four fields, then slots; every key once), and in xe mode hands it to the
// seam as xe's L does: the block's ws range streamed into r3, closed and
// rooted, registered; a move to another parent streams every key either
// side wrote at its value at the new parent (an account a side destroyed
// rebuilt: d3_r3_rebuild); commits of the head's child and drops of random
// blocks. One new block in six is first rejected: a block on the same
// parent made, streamed, closed and rooted, then refused (its root did not
// match, or a transaction was invalid) and undone with xc_undo without
// ever being registered (no d3_block_ws), before the block taken on that
// parent is made. Keys are loaded with d3_fill_ahead (xe-owned) and handed back
// (d3_release) at random once the watermark passed their last committed
// write and no pending block wrote them, then loaded again, each load
// checked against the committed state, and some reads through d3_read. A
// forked reader (xe mode) answers keys the driver posts ahead (each
// block's keys before it loads them, and random keys between blocks); the
// driver takes its answers before it loads keys, at random after waiting
// for every answer: an answer is inserted only under the epoch rule, and
// every load is still checked against the committed state ("F" line: the
// reader's counters). In
// full mode the same blocks go through node/state_full.tl (ovl_open,
// begin, the writes, state_root, ovl_seal, ovl_commit, ovl_drop).
//
// Lines (alike in both modes): "G <root>" the store's root at open, "E
// <sum>" a checksum of every key's loaded value, "R <step> <root>" every
// sealed block, "J <step> <root>" every rejected block, "C <step> <root>"
// every commit. xe mode only, after every
// commit: the stager's store root must be the head's ("W" fail). The last
// line: "xe steps= blocks= commits= drops= switches= rebuilds= destroys=
// releases= refills= reads= rejects= rejdel= fail=N" (rejdel: rejected
// blocks that destroyed an account on a pending parent); exit 1 when N > 0.
//
// Checked.

// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}
var if_nonce: u64;
var if_rec: u64;
var if_code: u64;
var if_shint: u64;
var if_code_len: u64;

const DX_NA = 40;
const DX_NS = 12;
const DX_NK = 520;               // 40 + 40 * 12
const DX_AW = 14;                // account words: exists, nonce, bal 4, ch 4, cc 4
const DX_SW0 = 560;              // slot words start
const DX_W = 2480;               // words a state
const DX_MB = 40;                // pending blocks at most
const DX_NST = 41;               // states: 0 committed, x + 1 pending block x
const DX_MN = 101680;            // DX_W * DX_NST
const DX_WE = 72;                // a write: key u32 | kind u32 | value 32 | old value 32 (xe_st.tl's slice entry)
const DX_WMAX = 2048;            // writes a block at most
const DX_WB = 147456;            // DX_WMAX * DX_WE
// xe_st.tl's kinds (XS_K_*)
const DX_K_SLOT = 0;
const DX_K_ABAL = 1;
const DX_K_ANONCE = 2;
const DX_K_ACH = 3;
const DX_K_ACC = 4;
const DX_K_DEL = 5;
const DX_NONE = 18446744073709551615;
const DX_E = 75;

var dx_m: [u64; 101680];
var dx_st: [u64; 40];            // 0 free, 1 pending
var dx_par: [u64; 40];           // DX_NONE: the head
var dx_num: [u64; 40];
var dx_dig: [u8; 1280];
var dx_root: [u8; 1280];
var dx_woff: [u64; 40];          // its writes in dx_bw (a block's own buffer)
var dx_wn: [u64; 40];
var dx_bw: [u8; 5898240];        // DX_MB * DX_WB: each block's writes
var dx_cur: u64;                 // the position r3 follows (DX_NONE: the head)
var dx_head_root: [u8; 32];
var dx_head_dig: [u8; 32];
var dx_ncommit: u64;             // the newest committed block's number
var dx_held: [u64; 520];         // xe mode: 1 the key is loaded (xe-owned)
var dx_lastw: [u64; 520];        // the number of the last committed block that wrote it
var dx_mk: [u64; 40];
var dx_addr: [u8; 800];          // 40 addresses, 20 apart
var dx_slot: [u8; 384];          // 12 slot keys
var dx_hka: [u8; 1280];          // keccak of each address
var dx_hks: [u8; 384];
var dx_w: [u8; 147456];          // a block's writes being made
var dx_pq: [u64; 64];
var dx_wn0: u64;
var dx_kw: [u64; 520];           // keys written by the block being made (1)
var dx_fo: [u8; 128];
var dx_v: [u8; 32];
var dx_b: [u8; 128];
var dx_che: [u8; 32];
var dx_zero: [u8; 32];
var dx_rr: [u8; 32];
var dx_rng: u64;
var dx_rng2: u64;
var dx_step: u64;
var dx_fail: u64;
var dx_blocks: u64;
var dx_commits: u64;
var dx_drops: u64;
var dx_switches: u64;
var dx_rebuilds: u64;
var dx_destroys: u64;
var dx_rels: u64;
var dx_refills: u64;
var dx_reads: u64;
var dx_sum: u64;
var dx_quiet: u64;                // xe mode: steps left in which no reader answer is taken
var dx_recent: [u64; 64];         // keys the last commits wrote (a ring): hand-backs try them first
var dx_recentn: u64;
var dx_rejects: u64;
var dx_rejdel: u64;
var dx_text: [u8; 224] = "xe steps=| blocks=| commits=| drops=| switches=| rebuilds=| destroys=| releases=| refills=| reads=| fail=|mismatch step=| kind=| key=| rejects=| rejdel=|";

fn dx_say(id: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 224 fuel 224 {
        let c = dx_text[i];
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

fn dx_saynum(id: u64, v: u64) -> u64 {
    dx_say(id);
    return put_num(v);
}

fn dx_bad(kind: u64, key: u64) -> u64 {
    dx_fail = wadd(dx_fail, 1);
    if dx_fail <= 8 {
        dx_saynum(11, dx_step);
        dx_saynum(12, kind);
        dx_saynum(13, key);
        put(10);
        flush();
    }
    return 0;
}

fn dx_argn(i: u64, d: u64) -> u64 {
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

fn dx_rand() -> u64 {
    dx_rng = wadd(dx_rng, 0x9E3779B97F4A7C15);
    let z = dx_rng;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

fn dx_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return dx_rand() % n;
}

// xe mode's own draws (loads, hand-backs, reads): the main stream stays the
// same in both modes.
fn dx_rand2() -> u64 {
    let x = dx_rng2;
    if x == 0 {
        x = 88172645463325252;
    }
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    dx_rng2 = x;
    return x;
}

// --- the model ----------------------------------------------------------------------

fn dx_mg(k: u64) -> u64 {
    if k >= DX_MN {
        return pf_halt(DX_E);
    }
    return dx_m[k];
}

fn dx_ms(k: u64, v: u64) -> u64 {
    if k >= DX_MN {
        return pf_halt(DX_E);
    }
    dx_m[k] = v;
    return 0;
}

fn dx_aw(s: u64, i: u64) -> u64 {
    return wadd(wmul(s, DX_W), wmul(i, DX_AW));
}

fn dx_sw(s: u64, i: u64, j: u64) -> u64 {
    return wadd(wadd(wmul(s, DX_W), DX_SW0), wmul(wadd(wmul(i, DX_NS), j), 4));
}

// Key kid's model word base in state s (an account's exists word, a slot's
// first value word).
fn dx_kw0(s: u64, kid: u64) -> u64 {
    if kid < DX_NA {
        return dx_aw(s, kid);
    }
    let q = wsub(kid, DX_NA);
    return dx_sw(s, q / DX_NS, q % DX_NS);
}

fn dx_copy(d: u64, s: u64) -> u64 {
    if d >= DX_NST || s >= DX_NST {
        return pf_halt(DX_E);
    }
    let dw = d * DX_W;
    let sw = s * DX_W;
    let k = 0;
    while k < DX_W fuel 2480 {
        dx_m[dw + k] = dx_m[sw + k];
        k = k + 1;
    }
    return 0;
}

// Model words m..m+3 into p (32 bytes, big-endian words in order).
@span(p, 32) fn dx_tob(p: u64, m: u64) -> u64 {
    pf_w64(p, 32, 0, dx_mg(m));
    pf_w64(p, 32, 8, dx_mg(wadd(m, 1)));
    pf_w64(p, 32, 16, dx_mg(wadd(m, 2)));
    pf_w64(p, 32, 24, dx_mg(wadd(m, 3)));
    return 0;
}

@span(p, 32) fn dx_fromb(m: u64, p: u64) -> u64 {
    dx_ms(m, pf_r64(p, 32, 0));
    dx_ms(wadd(m, 1), pf_r64(p, 32, 8));
    dx_ms(wadd(m, 2), pf_r64(p, 32, 16));
    dx_ms(wadd(m, 3), pf_r64(p, 32, 24));
    return 0;
}

@span(p, 32) fn dx_eqb(p: u64, m: u64) -> u64 {
    if pf_r64(p, 32, 0) != dx_mg(m) || pf_r64(p, 32, 8) != dx_mg(wadd(m, 1)) || pf_r64(p, 32, 16) != dx_mg(wadd(m, 2)) || pf_r64(p, 32, 24) != dx_mg(wadd(m, 3)) {
        return 0;
    }
    return 1;
}

// 1 when the 32 bytes at a and b are equal.
@span(a, 32, b, 32) fn dx_eq32(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 4 {
        if pf_r64(a, 32, i) != pf_r64(b, 32, i) {
            return 0;
        }
        i = i + 8;
    }
    return 1;
}

// A random value: zero (1/4), small, or random words.
@span(p, 32) fn dx_rval(p: u64) -> u64 {
    pf_zero(p, 32);
    let r = dx_below(4);
    if r == 1 {
        pf_w8(p, 32, 31, 1 + dx_below(200));
    } else if r >= 2 {
        pf_w64(p, 32, 0, dx_rand());
        pf_w64(p, 32, 8, dx_rand());
        pf_w64(p, 32, 16, dx_rand());
        pf_w64(p, 32, 24, dx_rand());
    }
    return 0;
}

// --- keys ---------------------------------------------------------------------------

@span(return, 20) fn dx_ap(i: u64) -> u64 {
    if i >= DX_NA {
        exit(DX_E);
    }
    return mpt_sl(bufaddr(dx_addr), 800, i * 20, 20);
}

@span(return, 32) fn dx_sp(j: u64) -> u64 {
    if j >= DX_NS {
        exit(DX_E);
    }
    return mpt_sl(bufaddr(dx_slot), 384, j * 32, 32);
}

// Key kid's account and slot (for an account kid: its own, slot 0).
fn dx_kacct(kid: u64) -> u64 {
    if kid < DX_NA {
        return kid;
    }
    return wsub(kid, DX_NA) / DX_NS % DX_NA;
}

fn dx_kslotj(kid: u64) -> u64 {
    if kid < DX_NA {
        return 0;
    }
    return wsub(kid, DX_NA) % DX_NS;
}


// --- writes -------------------------------------------------------------------------

@span(return, DX_WE) fn dx_wp(i: u64) -> u64 {
    if i >= DX_WMAX {
        exit(DX_E);
    }
    return mpt_sl(bufaddr(dx_w), DX_WB, i * DX_WE, DX_WE);
}

// A write appended: key kid (the driver's numbering), kind (DX_K_*),
// value v and old value o (32 bytes each).
@span(v, 32, o, 32) fn dx_wadd(kid: u64, kind: u64, v: u64, o: u64) -> u64 {
    let p = dx_wp(dx_wn0);
    pf_w32(p, DX_WE, 0, kid);
    pf_w32(p, DX_WE, 4, kind);
    rlp_copy_from(p, DX_WE, 8, v, 32, 0, 32);
    rlp_copy_from(p, DX_WE, 40, o, 32, 0, 32);
    dx_wn0 = wadd(dx_wn0, 1);
    return 0;
}

var dx_ov: [u8; 32];

// Account i's group at state s over its parent's ps: ABAL, ANONCE, ACH
// (zero: absent), then ACC whenever the commitment is nonzero or changed.
fn dx_wacct(s: u64, ps: u64, i: u64) -> u64 {
    let b = dx_aw(s, i);
    let pb = dx_aw(ps, i);
    let v = bufaddr(dx_v);
    let o = bufaddr(dx_ov);
    dx_tob(v, wadd(b, 2));
    dx_tob(o, wadd(pb, 2));
    dx_wadd(i, DX_K_ABAL, v, o);
    dx_benc(v, dx_mg(wadd(b, 1)));
    dx_benc(o, dx_mg(wadd(pb, 1)));
    dx_wadd(i, DX_K_ANONCE, v, o);
    dx_tob(v, wadd(b, 6));
    dx_tob(o, wadd(pb, 6));
    dx_wadd(i, DX_K_ACH, v, o);
    dx_tob(v, wadd(b, 10));
    dx_tob(o, wadd(pb, 10));
    // ACC whenever the commitment is nonzero or changed: a group without
    // it has commitment zero (docs/engine/xe_state_iface.md "Kinds")
    if dx_eqb(o, wadd(b, 10)) == 0 || (dx_mg(wadd(b, 10)) | dx_mg(wadd(b, 11)) | dx_mg(wadd(b, 12)) | dx_mg(wadd(b, 13))) != 0 {
        dx_wadd(i, DX_K_ACC, v, o);
    }
    return 0;
}

// v (32 bytes) := n big-endian in its last 8 bytes, zero before.
@span(v, 32) fn dx_benc(v: u64, n: u64) -> u64 {
    pf_zero(v, 32);
    let i = 0;
    while i < 8 fuel 8 {
        pf_w8(v, 32, 24 + i, (n >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// The low 64 bits of v (32 bytes, big-endian).
@span(v, 32) fn dx_bdec(v: u64) -> u64 {
    let x = 0;
    let i = 24;
    while i < 32 fuel 8 {
        x = (x << 8) | pf_r8(v, 32, i);
        i = i + 1;
    }
    return x;
}

// The block's writes saved as pending block x's.
fn dx_wsave(x: u64) -> u64 {
    if x >= DX_MB || dx_wn0 > DX_WMAX {
        return pf_halt(DX_E);
    }
    dx_woff[x] = x * DX_WB;
    dx_wn[x] = dx_wn0;
    let n = wmul(dx_wn0, DX_WE);
    if n > 0 {
        rlp_copy_from(bufaddr(dx_bw), 5898240, x * DX_WB, bufaddr(dx_w), DX_WB, 0, n);
    }
    return 0;
}

// Pending block x's write k: its kid and kind.
fn dx_bkid(x: u64, k: u64) -> u64 {
    if x >= DX_MB || k >= DX_WMAX {
        return pf_halt(DX_E);
    }
    return pf_r32(bufaddr(dx_bw), 5898240, wadd(x * DX_WB, k * DX_WE));
}

fn dx_bkind(x: u64, k: u64) -> u64 {
    if x >= DX_MB || k >= DX_WMAX {
        return pf_halt(DX_E);
    }
    return pf_r32(bufaddr(dx_bw), 5898240, wadd(wadd(x * DX_WB, k * DX_WE), 4));
}

// --- blocks -------------------------------------------------------------------------

@span(return, 32) fn dx_digp(x: u64) -> u64 {
    if x >= DX_MB {
        exit(DX_E);
    }
    return mpt_sl(bufaddr(dx_dig), 1280, x * 32, 32);
}

@span(return, 32) fn dx_rootp(x: u64) -> u64 {
    if x >= DX_MB {
        exit(DX_E);
    }
    return mpt_sl(bufaddr(dx_root), 1280, x * 32, 32);
}

fn dx_state(x: u64) -> u64 {
    if x == DX_NONE {
        return 0;
    }
    return wadd(x, 1);
}

fn dx_live() -> u64 {
    let n = 0;
    let i = 0;
    while i < DX_MB fuel 40 {
        if dx_st[i] == 1 {
            n = wadd(n, 1);
        }
        i = i + 1;
    }
    return n;
}

// A random pending block, or DX_NONE.
fn dx_pick() -> u64 {
    let n = dx_live();
    if n == 0 {
        return DX_NONE;
    }
    let k = dx_below(n);
    let i = 0;
    while i < DX_MB fuel 40 {
        if dx_st[i] == 1 {
            if k == 0 {
                return i;
            }
            k = k - 1;
        }
        i = i + 1;
    }
    return DX_NONE;
}

// 1 when pending block i is x or under it.
fn dx_under(i: u64, x: u64) -> u64 {
    let c = i;
    let n = 0;
    while c < DX_MB && n < 64 fuel 64 {
        if c == x {
            return 1;
        }
        c = dx_par[c];
        n = n + 1;
    }
    return 0;
}

// 1 when pending block b is on the path from the head to x (x DX_NONE: none is).
fn dx_onpath(b: u64, x: u64) -> u64 {
    if x == DX_NONE {
        return 0;
    }
    return dx_under(x, b);
}

// Account i made at state s when it does not exist (a slot write needs it):
// nonce 0, a balance, no code, no commitment.
fn dx_touch(s: u64, i: u64) -> u64 {
    let b = dx_aw(s, i);
    if dx_mg(b) == 1 {
        return 0;
    }
    dx_ms(b, 1);
    dx_ms(wadd(b, 1), 0);
    let v = bufaddr(dx_v);
    dx_rval(v);
    dx_fromb(wadd(b, 2), v);
    dx_fromb(wadd(b, 6), bufaddr(dx_che));
    pf_zero(v, 32);
    dx_fromb(wadd(b, 10), v);
    return 1;
}

// Account i destroyed at state s: absent, its storage gone.
fn dx_kill(s: u64, i: u64) -> u64 {
    let b = dx_aw(s, i);
    let z = bufaddr(dx_zero);
    dx_ms(b, 0);
    dx_ms(wadd(b, 1), 0);
    dx_fromb(wadd(b, 2), z);
    dx_fromb(wadd(b, 6), z);
    dx_fromb(wadd(b, 10), z);
    let j = 0;
    while j < DX_NS fuel 12 {
        dx_fromb(dx_sw(s, i, j), z);
        j = j + 1;
    }
    return 0;
}

var dx_del: [u64; 40];

// A random block's writes at state s (a copy of its parent's, ps): the
// model changed and the write set in dx_w (destroys, then each written
// account's group, ACH zero for one destroyed and not made again, then
// slots), every key once, each with its old value.
fn dx_make(s: u64, ps: u64) -> u64 {
    let k = 0;
    while k < DX_NK fuel 520 {
        dx_kw[k] = 0;
        k = k + 1;
    }
    let i0 = 0;
    while i0 < DX_NA fuel 40 {
        dx_del[i0] = 0;
        i0 = i0 + 1;
    }
    dx_wn0 = 0;
    let v = bufaddr(dx_v);
    if dx_below(8) == 0 {
        let i = dx_below(DX_NA);
        if i >= DX_NA {
            return pf_halt(DX_E);
        }
        // the dump's accounts (1,500 stored slots each) less often
        if i >= 3 || dx_below(4) == 0 {
            dx_kill(s, i);
            dx_del[i] = 1;
            dx_kw[i] = 1;
            dx_destroys = wadd(dx_destroys, 1);
            if dx_below(2) == 0 {
                dx_touch(s, i);
            }
        }
    }
    let na = wadd(1, dx_below(4));
    if na > 4 {
        return pf_halt(DX_E);
    }
    let a = 0;
    while a < na fuel 4 {
        let i = dx_below(DX_NA);
        if i >= DX_NA {
            return pf_halt(DX_E);
        }
        if dx_kw[i] == 0 {
            let b = dx_aw(s, i);
            if dx_touch(s, i) == 0 {
                dx_ms(wadd(b, 1), wadd(dx_mg(wadd(b, 1)), 1));
                dx_rval(v);
                dx_fromb(wadd(b, 2), v);
                if dx_below(8) == 0 {
                    dx_rval(v);
                    dx_fromb(wadd(b, 10), v);
                }
            }
            dx_kw[i] = 1;
        }
        a = a + 1;
    }
    let ns = dx_below(16);
    if ns > 16 {
        return pf_halt(DX_E);
    }
    let q = 0;
    while q < ns fuel 16 {
        let i = dx_below(DX_NA);
        let j = dx_below(DX_NS);
        if i >= DX_NA || j >= DX_NS {
            return pf_halt(DX_E);
        }
        let kid = DX_NA + i * DX_NS + j;
        let dead = 0;
        if dx_del[i] == 1 && dx_mg(dx_aw(s, i)) == 0 {
            dead = 1;
        }
        if dx_kw[kid] == 0 && dead == 0 {
            if dx_touch(s, i) == 1 {
                dx_kw[i] = 1;
            }
            dx_rval(v);
            dx_fromb(dx_sw(s, i, j), v);
            dx_kw[kid] = 1;
        }
        q = q + 1;
    }
    // the write set, in order
    let z = bufaddr(dx_zero);
    let i = 0;
    while i < DX_NA fuel 40 {
        if dx_del[i] == 1 {
            dx_wadd(i, DX_K_DEL, z, z);
        }
        i = i + 1;
    }
    i = 0;
    while i < DX_NA fuel 40 {
        if dx_kw[i] == 1 {
            dx_wacct(s, ps, i);
        }
        i = i + 1;
    }
    let o = bufaddr(dx_ov);
    k = DX_NA;
    while k < DX_NK fuel 520 {
        if dx_kw[k] == 1 {
            dx_tob(v, dx_kw0(s, k));
            dx_tob(o, dx_kw0(ps, k));
            dx_wadd(k, DX_K_SLOT, v, o);
        }
        k = k + 1;
    }
    return 0;
}

// xe mode: the keys the write set names (and their accounts) asked of the
// forked reader, then its answers taken, after waiting for all of them one
// time in two.
fn dx_fv_ahead() -> u64 {
    if dz_mode() != 1 {
        return 0;
    }
    let k = 0;
    while k < dx_wn0 && k < DX_WMAX fuel DX_WMAX {
        let kid = pf_r32(dx_wp(k), DX_WE, 0);
        if kid < DX_NK && dx_held[kid] == 0 {
            dz_post(kid);
        }
        let ak = dx_kacct(kid);
        if kid >= DX_NA && ak < DX_NA && dx_held[ak] == 0 {
            dz_post(ak);
        }
        k = k + 1;
    }
    if dx_quiet == 0 {
        dz_take(dx_rand2() % 2);
    }
    return 0;
}

// xe mode, every 30 steps: every account key xe does not hold asked of the
// reader and answered now, then 20 steps in which no answer is taken, so
// that answers wait while the blocks change, commit, hand back and evict
// some of those keys (the epoch rule must refuse them then).
fn dx_fv_quiet() -> u64 {
    if dz_mode() != 1 {
        return 0;
    }
    if dx_quiet > 0 {
        dx_quiet = dx_quiet - 1;
        return 0;
    }
    if dx_step % 30 != 0 {
        return 0;
    }
    let k = 0;
    while k < DX_NA fuel 40 {
        if dx_held[k] == 0 {
            dz_post(k);
        }
        k = k + 1;
    }
    dz_sync();
    dx_quiet = 20;
    return 0;
}

// xe mode: every key the write set names loaded (xe holds what it writes),
// each load checked against the committed state (no pending block wrote a
// key xe does not hold).
fn dx_hold_writes() -> u64 {
    if dz_mode() != 1 {
        return 0;
    }
    let k = 0;
    while k < dx_wn0 && k < DX_WMAX fuel DX_WMAX {
        let kid = pf_r32(dx_wp(k), DX_WE, 0);
        dx_load(kid);
        if kid >= DX_NA {
            dx_load(dx_kacct(kid));
        }
        k = k + 1;
    }
    return 0;
}

// Key kid loaded (xe mode) when xe does not hold it: the loaded value must
// be the committed state's.
fn dx_load(kid: u64) -> u64 {
    if kid >= DX_NK || dx_held[kid] == 1 {
        return 0;
    }
    let o = bufaddr(dx_fo);
    dz_fill(kid, o);
    dx_held[kid] = 1;
    dx_fill_at[kid] = dx_num_last();
    dx_refills = wadd(dx_refills, 1);
    if dx_same(kid, o, 0) == 0 {
        dx_bad(70, kid);
    }
    return 0;
}

// 1 when o (v3t_rd_a's layout for an account, the value at 0 for a slot)
// is key kid's value at state s (an account's fields only when it exists).
@span(o, 128) fn dx_same(kid: u64, o: u64, s: u64) -> u64 {
    if kid >= DX_NA {
        return dx_eqb(mpt_sl(o, 128, 0, 32), dx_kw0(s, kid));
    }
    let b = dx_aw(s, kid);
    if pf_r64(o, 128, 0) != dx_mg(b) {
        return 0;
    }
    if dx_mg(b) == 0 {
        return 1;
    }
    if pf_r64(o, 128, 8) != dx_mg(wadd(b, 1)) || dx_eqb(mpt_sl(o, 128, 16, 32), wadd(b, 2)) == 0 || dx_eqb(mpt_sl(o, 128, 48, 32), wadd(b, 6)) == 0 || dx_eqb(mpt_sl(o, 128, 80, 32), wadd(b, 10)) == 0 {
        return 0;
    }
    return 1;
}

// r3 moved (xe's fork switch) from the position dx_cur to pending block p
// (DX_NONE: the head): the blocks off p's path undone, newest first
// (xc_undo), then p's path above the common block re-applied, oldest first
// (xc_block). Full mode: nothing (ovl_open positions).
fn dx_move(p: u64) -> u64 {
    if p == dx_cur {
        return 0;
    }
    dx_switches = wadd(dx_switches, 1);
    let c = dx_cur;
    let n = 0;
    while c < DX_MB && dx_onpath(c, p) == 0 && n < 64 fuel 64 {
        dz_undo(c);
        c = dx_par[c];
        n = n + 1;
    }
    let m = 0;
    let q = p;
    while q < DX_MB && q != c && m < 64 fuel 64 {
        dx_pq[m] = q;
        m = m + 1;
        q = dx_par[q];
    }
    while m > 0 fuel 64 {
        m = m - 1;
        dz_redo(dx_pq[m]);
    }
    dx_cur = p;
    return 0;
}

fn dx_lowfree() -> u64 {
    let i = 0;
    while i < DX_MB fuel 40 {
        if dx_st[i] == 0 {
            return i;
        }
        i = i + 1;
    }
    return DX_NONE;
}

@span(r, 32) fn dx_hex(r: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let c = pf_r8(r, 32, i);
        let h = c >> 4;
        let l = c & 15;
        if h < 10 {
            put('0' + h);
        } else {
            put('a' + h - 10);
        }
        if l < 10 {
            put('0' + l);
        } else {
            put('a' + l - 10);
        }
        i = i + 1;
    }
    return 0;
}

@span(r, 32) fn dx_line(tag: u64, r: u64) -> u64 {
    put(tag);
    put(' ');
    put_num(dx_step);
    put(' ');
    dx_hex(r);
    put(10);
    return flush();
}

var dx_trace: u64;               // argument 4 nonzero: every block's write set as T lines

// The block's write set as lines "T <step> <kid> <kind> <value>" (dx_trace).
fn dx_tr() -> u64 {
    if dx_trace == 0 {
        return 0;
    }
    let k = 0;
    while k < dx_wn0 && k < DX_WMAX fuel DX_WMAX {
        let e = dx_wp(k);
        put('T');
        put(' ');
        put_num(dx_step);
        put(' ');
        put_num(pf_r32(e, DX_WE, 0));
        put(' ');
        put_num(pf_r32(e, DX_WE, 4));
        put(' ');
        dx_hex(mpt_sl(e, DX_WE, 8, 32));
        put(10);
        k = k + 1;
    }
    return flush();
}

// A rejected block on parent p (r3 there): made in state s (the next
// block's, made again after), streamed, closed and rooted, then refused
// and undone (xe mode: xc_undo, never registered; full mode: the open
// block abandoned): "J <step> <root>".
fn dx_reject(p: u64, s: u64) -> u64 {
    dx_copy(s, dx_state(p));
    let d0 = dx_destroys;
    dx_make(s, dx_state(p));
    dx_tr();
    dx_fv_ahead();
    dx_hold_writes();
    let r = bufaddr(dx_rr);
    if p != DX_NONE {
        dz_reject(dx_step, 0, dx_digp(p), dx_rootp(p), bufaddr(dx_w), DX_WB, dx_wn0, r);
        if dx_destroys != d0 {
            dx_rejdel = wadd(dx_rejdel, 1);
        }
    } else {
        dz_reject(dx_step, 1, bufaddr(dx_head_dig), bufaddr(dx_head_root), bufaddr(dx_w), DX_WB, dx_wn0, r);
    }
    dx_rejects = wadd(dx_rejects, 1);
    return dx_line('J', r);
}

// A new block on parent p (a pending block, or DX_NONE: the head).
fn dx_block(p: u64) -> u64 {
    let x = dx_lowfree();
    if x >= DX_MB {
        return 0;
    }
    dx_move(p);
    let s = wadd(x, 1);
    if dx_below(6) == 0 {
        dx_reject(p, s);
    }
    dx_copy(s, dx_state(p));
    dx_make(s, dx_state(p));
    dx_tr();
    dx_fv_ahead();
    dx_hold_writes();
    let d = dx_digp(x);
    pf_zero(d, 32);
    pf_w64(d, 32, 0, dx_step);
    pf_w64(d, 32, 8, 0x5EA1);
    if p != DX_NONE {
        dz_block(x, dx_step, 0, dx_digp(p), dx_rootp(p), bufaddr(dx_w), DX_WB, dx_wn0, d, dx_rootp(x));
    } else {
        dz_block(x, dx_step, 1, bufaddr(dx_head_dig), bufaddr(dx_head_root), bufaddr(dx_w), DX_WB, dx_wn0, d, dx_rootp(x));
    }
    dx_st[x] = 1;
    dx_par[x] = p;
    dx_num[x] = dx_step;
    dx_wsave(x);
    dx_cur = x;
    dx_blocks = wadd(dx_blocks, 1);
    if dx_trace != 0 {
        put('P');
        put(' ');
        put_num(dx_step);
        put(' ');
        if p < DX_MB {
            put_num(dx_num[p]);
        } else {
            put_num(0);
        }
        put(10);
    }
    return dx_line('R', dx_rootp(x));
}

// Pending block x and its descendants dropped (r3 moved off them first).
fn dx_drop(x: u64) -> u64 {
    if x >= DX_MB || dx_st[x] != 1 {
        return 0;
    }
    if dx_cur != DX_NONE && dx_under(dx_cur, x) == 1 {
        dx_move(dx_par[x]);
    }
    dz_drop(dx_digp(x));
    let i = 0;
    while i < DX_MB fuel 40 {
        dx_mk[i] = 0;
        if dx_st[i] == 1 && dx_under(i, x) == 1 {
            dx_mk[i] = 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < DX_MB fuel 40 {
        if dx_mk[i] == 1 {
            dx_st[i] = 0;
            dx_par[i] = DX_NONE;
        }
        i = i + 1;
    }
    dx_drops = wadd(dx_drops, 1);
    return 0;
}

// The head's child on the path to pending block y committed.
fn dx_commit(y: u64) -> u64 {
    let c = y;
    let n = 0;
    while c < DX_MB && dx_par[c] != DX_NONE && n < 64 fuel 64 {
        c = dx_par[c];
        n = n + 1;
    }
    if c >= DX_MB {
        return 0;
    }
    if dx_cur == DX_NONE || dx_under(dx_cur, c) == 0 {
        // r3 off the committed fork first
        dx_move(c);
    }
    dz_commit(dx_digp(c));
    rlp_copy_from(bufaddr(dx_head_root), 32, 0, dx_rootp(c), 32, 0, 32);
    rlp_copy_from(bufaddr(dx_head_dig), 32, 0, dx_digp(c), 32, 0, 32);
    dx_copy(0, wadd(c, 1));
    let w = 0;
    let wn = dx_wn[c];
    while w < wn && w < DX_WMAX fuel DX_WMAX {
        let kid = dx_bkid(c, w);
        if kid < DX_NK {
            dx_lastw[kid] = dx_num[c];
            dx_recent[dx_recentn % 64] = kid;
            dx_recentn = wadd(dx_recentn, 1);
            if dx_bkind(c, w) == DX_K_DEL {
                // a destroy: its slots' last write too
                let j = 0;
                while j < DX_NS fuel 12 {
                    dx_lastw_set(wadd(DX_NA, wadd(wmul(kid % DX_NA, DX_NS), j)), dx_num[c]);
                    j = j + 1;
                }
            }
        }
        w = w + 1;
    }
    let i = 0;
    while i < DX_MB fuel 40 {
        dx_mk[i] = 0;
        if dx_st[i] == 1 && dx_under(i, c) == 0 {
            dx_mk[i] = 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < DX_MB fuel 40 {
        if dx_mk[i] == 1 {
            dx_st[i] = 0;
            dx_par[i] = DX_NONE;
        }
        if dx_st[i] == 1 && dx_par[i] == c {
            dx_par[i] = DX_NONE;
        }
        i = i + 1;
    }
    dx_st[c] = 0;
    dx_par[c] = DX_NONE;
    if dx_cur == c {
        dx_cur = DX_NONE;
    }
    dx_commits = wadd(dx_commits, 1);
    dx_ncommit = dx_num[c];
    dx_line('C', bufaddr(dx_head_root));
    // xe mode: the stager's store at the head (it took every block), every
    // dx_wevery-th commit (the others leave the stager's entries waiting)
    let r = bufaddr(dx_rr);
    let we = dx_wevery;
    if we == 0 {
        we = 1;
    }
    if (dx_commits % we) == 0 && dz_store_root(r) == 0 && dx_eq32(r, bufaddr(dx_head_root)) == 0 {
        dx_bad(87, 0);
    }
    // xe mode, every 4th commit: a forked reader reads every key at the
    // committed head (xe-owned entries as misses) while this process waits
    if (dx_commits & 3) == 0 {
        dx_rdcheck();
    }
    return 0;
}

var dx_wevery: u64;              // argument 6: the stager's store checked every this many commits (default 1)
var dx_rdn: u64;                 // forked-reader checks run
var dx_rdheld: u64;              // keys xe held (marked entries) at those checks
var dx_rdstale: u64;             // of those, written since xe loaded them (stale entries)
var dx_fill_at: [u64; 520];      // the commit count when xe loaded the key

// In the forked reader: every key through the reader path, each the
// committed state's (state 0 of this process's copy): the keys that differ.
fn dx_rdkeys() -> u64 {
    let bad = 0;
    let o = bufaddr(dx_fo);
    let k = 0;
    while k < DX_NK fuel 520 {
        dz_read(k, o);
        if dx_same(k, o, 0) == 0 {
            bad = wadd(bad, 1);
        }
        k = k + 1;
    }
    return bad;
}

fn dx_rdcheck() -> u64 {
    let k = 0;
    while k < DX_NK fuel 520 {
        if dx_held[k] == 1 {
            dx_rdheld = wadd(dx_rdheld, 1);
            if dx_lastw[k] != 0 && dx_lastw[k] >= dx_fill_at[k] {
                dx_rdstale = wadd(dx_rdstale, 1);
            }
        }
        k = k + 1;
    }
    let bad = dz_rdfork();
    if bad == 18446744073709551615 {
        return 0;
    }
    dx_rdn = wadd(dx_rdn, 1);
    if bad != 0 {
        dx_bad(73, bad);
    }
    return 0;
}

// The newest committed block's number (0 before any commit).
fn dx_num_last() -> u64 {
    return dx_ncommit;
}

// 1 when a pending block writes key kid.
fn dx_pwrites(kid: u64) -> u64 {
    let x = 0;
    while x < DX_MB fuel 40 {
        if dx_st[x] == 1 {
            let n = dx_wn[x];
            let w = 0;
            while w < n && w < DX_WMAX fuel DX_WMAX {
                let k = dx_bkid(x, w);
                if k == kid || (dx_bkind(x, w) == DX_K_DEL && kid >= DX_NA && dx_kacct(kid) == k) {
                    return 1;
                }
                w = w + 1;
            }
        }
        x = x + 1;
    }
    return 0;
}

// xe mode, between blocks: a key handed back (no pending block writes it,
// its last write finalized), or one read through d3_read and checked.
fn dx_xe_step() -> u64 {
    if dz_mode() != 1 {
        return 0;
    }
    let r = dx_rand2() % 4;
    let kid = dx_rand2() % DX_NK;
    if r == 0 && dx_recentn > 0 && dx_rand2() % 2 == 0 {
        // a key a recent commit wrote: handed back (and evicted) soon after
        // it changed, while a reader's answer from before may still wait
        let m = dx_recentn;
        if m > 64 {
            m = 64;
        }
        kid = dx_recent[dx_rand2() % m];
    }
    if r == 0 && dx_held[kid] == 1 && dx_pwrites(kid) == 0 && dx_lastw[kid] <= dz_wm() {
        dx_release(kid);
    } else if r == 1 && dx_held[kid] == 0 {
        let o = bufaddr(dx_fo);
        dz_read(kid, o);
        dx_reads = wadd(dx_reads, 1);
        if dx_same(kid, o, 0) == 0 {
            dx_bad(71, kid);
        }
    } else if r == 2 {
        // keys read ahead that may be loaded much later (or never): their
        // answers wait for a take, while blocks commit
        if dx_held[kid] == 0 {
            dz_post(kid);
        }
        if dx_rand2() % 8 == 0 && dx_quiet == 0 {
            dz_take(0);
        }
    }
    return 0;
}

fn dx_release(kid: u64) -> u64 {
    if kid >= DX_NK {
        return 0;
    }
    let bb = bufaddr(dx_b);
    if kid < DX_NA {
        let b = dx_aw(0, kid);
        dx_tob(mpt_sl(bb, 128, 0, 32), wadd(b, 2));
        dx_tob(mpt_sl(bb, 128, 32, 32), wadd(b, 6));
        dx_tob(mpt_sl(bb, 128, 64, 32), wadd(b, 10));
    } else {
        dx_tob(mpt_sl(bb, 128, 0, 32), dx_kw0(0, kid));
    }
    dz_release(kid, dx_mg(dx_aw(0, dx_kacct(kid))), dx_mg(wadd(dx_aw(0, dx_kacct(kid)), 1)), mpt_sl(bb, 128, 0, 32), mpt_sl(bb, 128, 32, 32), mpt_sl(bb, 128, 64, 32));
    dx_held[kid] = 0;
    dx_rels = wadd(dx_rels, 1);
    return 0;
}

// --- main -----------------------------------------------------------------------------

var dx_path: [u8; 4096];
var dx_kid1: [u8; 8];

fn dx_lastw_set(kid: u64, v: u64) -> u64 {
    if kid >= DX_NK {
        return pf_halt(DX_E);
    }
    dx_lastw[kid] = v;
    return 0;
}

// The keys: accounts 0-2 the dump's (with storage), the rest made up;
// slots 0-5 by number, 6-11 random words; xe's key table entries.
fn dx_keys() -> u64 {
    let i = 0;
    while i < DX_NA fuel 40 {
        let a = dx_ap(i);
        pf_zero(a, 20);
        if i == 0 || i == 1 {
            pf_w8(a, 20, 0, 0x20);
            pf_w8(a, 20, 1, 0xc0);
            pf_w8(a, 20, 19, i);
        } else if i == 2 {
            pf_w8(a, 20, 0, 0xfe);
            pf_w8(a, 20, 1, 0xec);
        } else {
            pf_w64(a, 20, 0, dx_rand());
            pf_w64(a, 20, 8, dx_rand());
            pf_w32(a, 20, 16, dx_rand() & 0xFFFFFFFF);
        }
        st_keccak256(a, 20, mpt_sl(bufaddr(dx_hka), 1280, i * 32, 32));
        i = i + 1;
    }
    let j = 0;
    while j < DX_NS fuel 12 {
        let p = dx_sp(j);
        pf_zero(p, 32);
        if j < 6 {
            pf_w8(p, 32, 31, j);
        } else {
            pf_w64(p, 32, 0, dx_rand());
            pf_w64(p, 32, 8, dx_rand());
            pf_w64(p, 32, 16, dx_rand());
            pf_w64(p, 32, 24, dx_rand());
        }
        st_keccak256(p, 32, mpt_sl(bufaddr(dx_hks), 384, j * 32, 32));
        j = j + 1;
    }
    return 0;
}

// Every key's committed value loaded into state 0 (xe mode: each held), a
// checksum of them.
fn dx_load_all() -> u64 {
    let o = bufaddr(dx_fo);
    let sum = 0;
    let k = 0;
    while k < DX_NK fuel 520 {
        pf_zero(o, 128);
        dz_load(k, o);
        if k < DX_NA {
            let b = dx_aw(0, k);
            let ex = pf_r64(o, 128, 0);
            dx_ms(b, ex);
            if ex == 1 {
                dx_ms(wadd(b, 1), pf_r64(o, 128, 8));
                dx_fromb(wadd(b, 2), mpt_sl(o, 128, 16, 32));
                dx_fromb(wadd(b, 6), mpt_sl(o, 128, 48, 32));
                dx_fromb(wadd(b, 10), mpt_sl(o, 128, 80, 32));
                let w = 0;
                while w < 13 fuel 13 {
                    sum = wadd(wmul(sum, 1099511628211), dx_mg(wadd(b, w)));
                    w = w + 1;
                }
            } else {
                dx_kill(0, k);
                sum = wadd(wmul(sum, 1099511628211), 7);
            }
        } else {
            let m = dx_kw0(0, k);
            dx_fromb(m, mpt_sl(o, 128, 0, 32));
            sum = wadd(wmul(sum, 1099511628211), dx_mg(m) ^ dx_mg(wadd(m, 3)));
        }
        if dz_mode() == 1 {
            dx_held[k] = 1;
        }
        k = k + 1;
    }
    return sum;
}

fn main() -> u64 {
    let steps = dx_argn(1, 400);
    dx_rng = wadd(wmul(dx_argn(2, 1), 2654435761), 12345);
    dx_rng2 = wadd(dx_argn(2, 1), 77);
    dx_trace = dx_argn(4, 0);
    dx_wevery = dx_argn(6, 1);
    st_keccak256(bufaddr(dx_zero), 0, bufaddr(dx_che));
    let i = 0;
    while i < DX_MB fuel 40 {
        dx_par[i] = DX_NONE;
        i = i + 1;
    }
    dx_cur = DX_NONE;
    dx_keys();
    dz_init();
    if argc() <= 3 {
        return pf_halt(2);
    }
    let n = sys_argv_raw(3);
    if n == 0 || n > 4000 {
        return pf_halt(2);
    }
    pf_zero(bufaddr(dx_path), 4096);
    rlp_copy_from(bufaddr(dx_path), 4096, 0, bufaddr(sys_arg), 4096, 0, n);
    prestate_reset();
    dz_genesis();
    let e = prestate_load_file(bufaddr(dx_path));
    if e != 0 {
        put_num(e);
        put(10);
        flush();
        exit(3);
    }
    prestate_reset();
    dz_head(bufaddr(dx_head_dig));
    dz_head_root(bufaddr(dx_head_root));
    dz_ready();
    dx_line('G', bufaddr(dx_head_root));
    dx_sum = dx_load_all();
    put('E');
    put(' ');
    put_num(dx_sum);
    put(10);
    flush();
    // xe mode, the fill bench (d3xe_seam.tl dz_bench) instead of the blocks
    let bench = dx_argn(5, 0);
    if bench > 0 && dz_mode() == 1 {
        dz_bench(bench);
        dz_fv_end();
        dx_saynum(10, dx_fail);
        put(10);
        flush();
        if dx_fail != 0 {
            return 1;
        }
        return 0;
    }
    if steps > 100000000 {
        return pf_halt(DX_E);
    }
    let s = 1;
    while s <= steps fuel 100000000 {
        dx_step = s;
        dx_fv_quiet();
        let k = dx_below(16);
        if k < 10 {
            let r = dx_below(10);
            let p = DX_NONE;
            if r < 6 {
                p = dx_cur;
            } else if r < 9 {
                p = dx_pick();
            }
            if dx_live() < DX_MB - 1 {
                dx_block(p);
            }
        } else if k < 12 {
            dx_drop(dx_pick());
        } else {
            let y = dx_pick();
            if y != DX_NONE {
                dx_commit(y);
            }
        }
        // (six xe steps a step: keys handed back, refilled and read ahead
        // often enough that a reader's answer meets a key that changed and
        // was evicted since it was read)
        let xs = 0;
        while xs < 6 fuel 6 {
            dx_xe_step();
            xs = xs + 1;
        }
        dz_idle();
        s = s + 1;
    }
    // xe mode: every pending block dropped, the stager drained, every key
    // handed back: no entry stays xe-owned
    if dz_mode() == 1 {
        let x = 0;
        while x < DX_MB fuel 40 {
            if dx_st[x] == 1 && dx_par[x] == DX_NONE {
                dx_drop(x);
            }
            x = x + 1;
        }
        dx_move(DX_NONE);
        dz_store_root(bufaddr(dx_rr));
        if dx_eq32(bufaddr(dx_rr), bufaddr(dx_head_root)) == 0 {
            dx_bad(87, 1);
        }
        let k2 = 0;
        while k2 < DX_NK fuel 520 {
            if dx_held[k2] == 1 {
                dx_release(k2);
            }
            k2 = k2 + 1;
        }
        if dz_xo_n() != 0 {
            dx_bad(72, dz_xo_n());
        }
        dz_fv_end();
    }
    dx_rebuilds = dz_rebuilds();
    // xe mode: the forked reader's checks, the keys xe held at them and the
    // stale entries among those (written since xe loaded them)
    if dz_mode() == 1 {
        put('X');
        put('R');
        put(' ');
        put_num(dx_rdn);
        put(' ');
        put_num(dx_rdheld);
        put(' ');
        put_num(dx_rdstale);
        put(10);
        flush();
    }
    dx_saynum(0, steps);
    dx_saynum(1, dx_blocks);
    dx_saynum(2, dx_commits);
    dx_saynum(3, dx_drops);
    dx_saynum(4, dx_switches);
    dx_saynum(5, dx_rebuilds);
    dx_saynum(6, dx_destroys);
    dx_saynum(7, dx_rels);
    dx_saynum(8, dx_refills);
    dx_saynum(9, dx_reads);
    dx_saynum(14, dx_rejects);
    dx_saynum(15, dx_rejdel);
    dx_saynum(10, dx_fail);
    put(10);
    flush();
    if dx_fail != 0 {
        return 1;
    }
    return 0;
}
@kinds("a test or tool driver: compares its DX_ kinds as numbers");
