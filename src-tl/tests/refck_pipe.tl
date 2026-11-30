// refck_pipe.tl: a bounded refinement check of the pipelined propose's
// deferred roots (node/pipe.tl's store interface: pp_st_defer,
// pp_st_ready, pp_st_attach, pp_st_drop, pp_st_rename) against a
// reference state machine, built once per store:
//   refck_pipe     STATE_FILES=full: node/pipe_st_full.tl (the fake that
//                  roots at pp_st_defer) and node/pipe_st_sf.tl (the
//                  rename) over node/state_full.tl (shim refck_pipe_full.tl)
//   refck_pipe_d3  STATE_FILES=disk3: node/state_disk3_pipe.tl (roots in
//                  r3's workers, inline or forked) over node/state_disk3.tl
//                  and a fresh datadir v2 (shim refck_pipe_d3.tl)
//
// Reference: blocks as maps over a small universe (RK_NA accounts, each a
// nonce, a balance and RK_NS slots: RK_NK keys) with store/state.tl's
// write semantics; a block step copies its parent's map and applies the
// block's writes; a drop forgets the block; a finalization makes it the
// head; a rename changes nothing in the reference. Roots are
// src-tl/tests/refck_root.tl's (rr_: the secure-trie root from scratch).
//
// Abstraction (abs: ppk_abs reads, rk_root_is / rk_attach / ppk_store_abs
// roots): the engine's whole state read back through its own read path and
// its deferred roots forced; the reference step is ppk_ref_step:
//   - the open block, before its writes, reads (state_account, if_nonce,
//     state_exists, state_sload of every key) the reference map of its
//     parent (the deferred block's post-state when it is open over one),
//     and after its writes its own map;
//   - every root the engine gives (pp_st_attach's of a deferred block,
//     state_root at once, out of turn over the open block or at the
//     pending one, the head's after a finalization) equals the reference
//     root of exactly that block's map;
//   - after a drop the dropped digest is gone and its parent reads and
//     roots as before; after a rename the new digest reads the same map
//     and the old one is gone;
//   - with sweep 1, after every block step every sealed block (ovl_open)
//     reads its map, the ones below the pending block root theirs, and the
//     head reads its map;
//   - the store's own staged state (ppk_store_abs: disk3's v2 layers, each
//     layer's root and the newest layer's values) after every step.
// Any difference: "refck_pipe: REJECT <what> sched=<i> step=<k>
// block=<n>" and exit 1.
//
// Schedules: each block step is one letter (w, at, rt, rn, post):
//   w     the block's writes: 0 a slot of account 0 (the key the next
//         block reads), 1 read-modify-write (reads the parent's, so the
//         deferred block's, key, writes account 1's slot and nonce), 2
//         that key deleted, another slot and account 0's balance
//   at    when the pending block is attached: 0 before the open block's
//         first write, 1 after its writes, 2 after a root out of turn over
//         the open block
//   rt    0 its root deferred (pp_st_defer; a refusal roots at once), 1
//         rooted at once
//   rn    1 the attached block's provisional digest renamed to its real one
//   post  0 nothing, 1 the pending block dropped (the next step rebuilds
//         on the same parent; positioned on it when rn is 0, from the
//         head when rn is 1), 2 a root out of turn at the pending block,
//         3 the oldest sealed block finalized (with the pending one above)
// Alphabets: 0 every letter (3 x 3 x 2 x 2 x 4 = 144), 1 core (w 0-1, at
// 0-2, rt 0-1, rn 1, post 0-3: 48), 2 tiny (w 1, at 0-1, rt 0-1, rn 0-1,
// post 0, 1, 3: 24). Every schedule of D letters is run (schedule i is i
// in base |alphabet|, |alphabet|^D of them), then drained: the pending
// block attached, then every sealed block finalized (even i) or all of
// them dropped (odd i). Each schedule starts from the head the last one
// left (checked against the reference), nothing pending.
// Families: alphabet 8, closes: for each K of 1, 2, 30, 31, 32, 33, 34,
// 62, 63, 64, 65, 66 a deferred block and K writes and roots out of turn
// over the next block before its attach (attached after them, or after a
// last root), or K on a decoy block off its path (rk_decoy: disk3 collects
// a deferral 32 closes past it, r3 keeps 64 roots); alphabet 7, wrap: for each gap G
// of 255, 256, 257, 511, 512, 513 up to D, a block writing account 0's
// slot 0 twice (hot in r3's close), G - 1 blocks without it, then a block
// writing it again, each deferred, executed over, attached and the oldest
// finalized (r3's 8-bit close number comes round at 256: bugrev
// pipe_r3_heat_wrap); alphabet 9, random letters of alphabet 0 for D
// blocks from seed first (tested, not exhaustive).
//
//   refck_pipe D alphabet sweep canary [first [count]] [workers [epoch]]
// canary: 1 the engine's own mutant (full: a drop leaves the dropped
// writes applied, sf_canary 2; disk3: the keep at an attach staged with
// the open block shown, TL_D3P_CANARY=1), 2 the 5th deferred root taken
// off by a bit (disk3: TL_D3P_CANARY=2; full: the fake's root at the 5th
// attach, here), 3 a wrong abs (the open block over a deferred one checked
// against the deferred block's parent), 4 a wrong reference (a drop that
// keeps the block). Each must be rejected.
// workers (disk3): r3's workers (0 inline); epoch: r3 restarted every
// epoch finalizations (TL_D3_R3_EPOCH; 0: the store's default, 256).
// Prints "refck_pipe sched= steps= blocks= deferred= refused= attached=
// renamed= dropped= finalized= roots= reads= us=" and exits 0.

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

const RK_NA = 2;
const RK_NS = 2;
const RK_NK = 8;                   // RK_NA * (2 + RK_NS)
const RK_B = 64;                   // reference block cells
const RK_HEAD = 64;                // the head's cell
const RK_NONE = 255;

var rk_st: [u8; 4224];             // (RK_B + 1) * RK_NK
var rk_rt: [u8; 2080];             // (RK_B + 1) * 32: each block's reference root
var rk_num: [u64; 65];
var rk_live: [u64; 65];
var rk_tag: [u64; 65];             // 1 provisional digest, 2 real
var rk_gen: [u64; 65];
var rk_pdef: [u64; 65];            // 1: its root deferred and not attached
var rk_q: [u64; 64];               // sealed blocks above the head, oldest first
var rk_qn: u64;
var rk_pend: u64;                  // the pending (deferred) block, RK_NONE none
var rk_open: [u8; 64];              // the open block's map
var rk_seq: u64;
var rk_dg: [u8; 64];
var rk_dg2: [u8; 64];
var rk_addr: [u8; 64];
var rk_slot: [u8; 32];
var rk_w: [u8; 32];
var rk_b32: [u8; 32];
var rk_ch: [u8; 32];
var rk_kempty: [u8; 32];
var rk_zero: [u8; 32];
var rk_r1: [u8; 32];
var rk_r2: [u8; 32];
var rk_ts: [u8; 16];
var rk_rng: u64;

// the schedule
var rk_sched: u64;
var rk_step: u64;
var rk_canary: u64;
var rk_sweep: u64;
var rk_epoch: u64;                 // disk3: TL_D3_R3_EPOCH (0: the store's default)
var rk_ndef: u64;                  // deferrals the engine took (canary 2: the 5th)
// letters
var rk_lw: u64;
var rk_lat: u64;
var rk_lrt: u64;
var rk_lrn: u64;
var rk_lpost: u64;
// counters
var rk_n_steps: u64;
var rk_n_blocks: u64;
var rk_n_def: u64;
var rk_n_ref: u64;
var rk_n_att: u64;
var rk_n_ren: u64;
var rk_n_drop: u64;
var rk_n_fin: u64;
var rk_n_roots: u64;
var rk_n_reads: u64;

var rk_text: [u8; 640] = "refck_pipe: REJECT |read |root |attach |defer |drop |rename |seal |open |begin |finalize |head |sweep |store layer root |store value |stale digest |exists | sched=| step=| block=| key=| got=| want=|refck_pipe sched=| steps=| blocks=| deferred=| refused=| attached=| renamed=| dropped=| finalized=| roots=| reads=| us=|refck_pipe: bad arguments|";

@trusted("test driver: prints segment id of rk_text (segments end at '|')") fn rk_say(id: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 640 fuel 640 {
        let c = rk_text[i];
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

@trusted("test driver: the clock into its own 16-byte rk_ts") fn rk_now_us() -> u64 {
    syscall6(228, 1, bufaddr(rk_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(rk_ts)), 1000000), load64(bufaddr(rk_ts) + 8) / 1000);
}

@total fn rk_rand() -> u64 {
    let x = rk_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    rk_rng = x;
    return x;
}

fn rk_arg(k: u64, dflt: u64) -> u64 {
    if argc() <= k {
        return dflt;
    }
    let a = sys_argv(k);
    let v = 0;
    let i = 0;
    while i < 20 fuel 20 {
        let c = load8(a + i);
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

@trusted("test driver: zeroes n bytes at p") fn rk_zero_n(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 8192 {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: copies 32 bytes") fn rk_cp32(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: compares 32 bytes") fn rk_eq32(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// v as a big-endian 32-byte word at p.
@trusted("test driver: writes 32 bytes at p") fn rk_be(p: u64, v: u64) -> u64 {
    rk_zero_n(p, 32);
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + 24 + i, (v >> (8 * (7 - i))) & 255);
        i = i + 1;
    }
    return 0;
}

// The big-endian word at p, or 2^64 - 1 when it does not fit 64 bits.
@trusted("test driver: reads 32 bytes at p") fn rk_unbe(p: u64) -> u64 {
    let i = 0;
    while i < 24 fuel 24 {
        if load8(p + i) != 0 {
            return 18446744073709551615;
        }
        i = i + 1;
    }
    let v = 0;
    i = 24;
    while i < 32 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

@trusted("test driver: prints 32 bytes at p in hex") fn rk_hex32(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = load8(p + i);
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 { put('0' + hi); } else { put('a' + hi - 10); }
        if lo < 10 { put('0' + lo); } else { put('a' + lo - 10); }
        i = i + 1;
    }
    return 0;
}

fn rk_fail_head(what: u64, num: u64) -> u64 {
    rk_say(0);
    rk_say(what);
    rk_say(17);
    put_num(rk_sched);
    rk_say(18);
    put_num(rk_step);
    rk_say(19);
    put_num(num);
    return 0;
}

fn rk_fail_end() -> ! {
    put(10);
    flush();
    rk_cleanup();
    exit(1);
    return 0;
}

// The rejection: "refck_pipe: REJECT <what> sched= step= block=" and exit 1.
fn rk_fail(what: u64, num: u64) -> ! {
    rk_fail_head(what, num);
    return rk_fail_end();
}

// The same with the key and the values read and wanted.
fn rk_fail_kv(what: u64, num: u64, key: u64, got: u64, want: u64) -> ! {
    rk_fail_head(what, num);
    rk_say(20);
    put_num(key);
    rk_say(21);
    put_num(got);
    rk_say(22);
    put_num(want);
    return rk_fail_end();
}

// A root rejected: both roots printed.
fn rk_fail_root(what: u64, num: u64, got: u64, want: u64) -> ! {
    rk_fail_head(what, num);
    rk_say(21);
    rk_hex32(got);
    rk_say(22);
    rk_hex32(want);
    return rk_fail_end();
}

// --- the universe ---------------------------------------------------------------

@trusted("test driver: account a's 20-byte address in its own rk_addr") fn rk_ad(a: u64) -> u64 {
    let p = bufaddr(rk_addr) + 32 * (a % 2);
    rk_zero_n(p, 20);
    store8(p, 0xA0 + a);
    store8(p + 7, 0x5E);
    store8(p + 19, 1 + a);
    return p;
}

@trusted("test driver: slot s's key in its own rk_slot") fn rk_sl(s: u64) -> u64 {
    rk_be(bufaddr(rk_slot), 0x5100 + s);
    return bufaddr(rk_slot);
}

@trusted("test driver: cell b's map (RK_NK words)") fn rk_map(b: u64) -> u64 {
    return bufaddr(rk_st) + 8 * RK_NK * (b % (RK_B + 1));
}

@trusted("test driver: cell b's reference root") fn rk_rootp(b: u64) -> u64 {
    return bufaddr(rk_rt) + 32 * (b % (RK_B + 1));
}

@trusted("test driver: copies a map") fn rk_mapcp(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < RK_NK fuel 8 {
        store64(d + 8 * i, load64(s + 8 * i));
        i = i + 1;
    }
    return 0;
}

// The reference root of the map at m (rr_, from scratch).
@trusted("test driver: m is a map of RK_NK words, out32 32 bytes") fn rk_ref_root(m: u64, out32: u64) -> u64 {
    rr_reset();
    let a = 0;
    while a < RK_NA fuel 2 {
        let ad = rk_ad(a);
        let non = load64(m + 8 * (4 * a));
        let bal = load64(m + 8 * (4 * a + 1));
        if non != 0 || bal != 0 {
            rk_be(bufaddr(rk_b32), bal);
            rr_account(ad, non, bufaddr(rk_b32), bufaddr(rk_kempty), bufaddr(rk_zero));
            let s = 0;
            while s < RK_NS fuel 2 {
                let v = load64(m + 8 * (4 * a + 2 + s));
                if v != 0 {
                    rk_be(bufaddr(rk_w), v);
                    rr_slot(ad, rk_sl(s), bufaddr(rk_w));
                }
                s = s + 1;
            }
        }
        a = a + 1;
    }
    rr_root(out32);
    return 0;
}

// The engine at its current position against the map at m: every key
// through the engine's read path.
@trusted("test driver: m is a map of RK_NK words") fn ppk_abs(m: u64, what: u64, num: u64) -> u64 {
    let a = 0;
    while a < RK_NA fuel 2 {
        let ad = rk_ad(a);
        let non = load64(m + 8 * (4 * a));
        let bal = load64(m + 8 * (4 * a + 1));
        let ex = 0;
        if non != 0 || bal != 0 {
            ex = 1;
        }
        if state_exists(ad) != ex {
            rk_fail_kv(16, num, 4 * a, 1 - ex, ex);
        }
        if state_account(ad, bufaddr(rk_b32), bufaddr(rk_ch)) != IfRes.Ok {
            rk_fail_kv(what, num, 4 * a, 99, 0);
        }
        if if_nonce != non {
            rk_fail_kv(what, num, 4 * a, if_nonce, non);
        }
        let gb = rk_unbe(bufaddr(rk_b32));
        if gb != bal {
            rk_fail_kv(what, num, 4 * a + 1, gb, bal);
        }
        if ex == 1 && rk_eq32(bufaddr(rk_ch), bufaddr(rk_kempty)) == 0 {
            rk_fail_kv(what, num, 4 * a + 1, 98, 0);
        }
        let s = 0;
        while s < RK_NS fuel 2 {
            let v = load64(m + 8 * (4 * a + 2 + s));
            if state_sload(rk_ad(a), rk_sl(s), bufaddr(rk_w)) != IfRes.Ok {
                rk_fail_kv(what, num, 4 * a + 2 + s, 99, v);
            }
            let g = rk_unbe(bufaddr(rk_w));
            if g != v {
                rk_fail_kv(what, num, 4 * a + 2 + s, g, v);
            }
            s = s + 1;
        }
        a = a + 1;
    }
    rk_n_reads = wadd(rk_n_reads, 1);
    return 0;
}

// The engine's root at its position against block cell b's reference root.
fn rk_root_is(b: u64, what: u64, num: u64) -> u64 {
    if state_root(bufaddr(rk_r1)) != IfRes.Ok {
        rk_fail(what, num);
    }
    rk_n_roots = wadd(rk_n_roots, 1);
    if rk_eq32(bufaddr(rk_r1), rk_rootp(b)) == 0 {
        rk_fail_root(what, num, bufaddr(rk_r1), rk_rootp(b));
    }
    return 0;
}

// The open block's root against the reference root of its map.
fn rk_open_root_is(what: u64, num: u64) -> u64 {
    if state_root(bufaddr(rk_r1)) != IfRes.Ok {
        rk_fail(what, num);
    }
    rk_n_roots = wadd(rk_n_roots, 1);
    rk_ref_root(bufaddr(rk_open), bufaddr(rk_r2));
    if rk_eq32(bufaddr(rk_r1), bufaddr(rk_r2)) == 0 {
        rk_fail_root(what, num, bufaddr(rk_r1), bufaddr(rk_r2));
    }
    return 0;
}

// The reference block step: block cell b (number num) is its parent's
// map with the open block's writes (rk_open), its root that map's root
// from scratch.
@trusted("test driver: cell indexes below RK_B + 1") fn ppk_ref_step(b: u64, num: u64) -> u64 {
    rk_num[b] = num;
    rk_seq = wadd(rk_seq, 1);
    rk_gen[b] = rk_seq;
    rk_mapcp(rk_map(b), bufaddr(rk_open));
    rk_ref_root(rk_map(b), rk_rootp(b));
    return 0;
}

// The reference drop: the newest sealed block cell p forgotten (its
// parent is the top again; no map changes).
@trusted("test driver: cell indexes below RK_B + 1") fn ppk_ref_drop(p: u64) -> u64 {
    rk_live[p % (RK_B + 1)] = 0;
    rk_pdef[p % (RK_B + 1)] = 0;
    rk_qn = rk_qn - 1;
    return 0;
}

// The reference rename: block cell p's digest provisional -> real; its map
// and root unchanged (the identity on the state).
@trusted("test driver: cell indexes below RK_B + 1") fn ppk_ref_rename(p: u64) -> u64 {
    rk_tag[p % (RK_B + 1)] = 2;
    return 0;
}

// --- digests --------------------------------------------------------------------

// Block cell b's digest with tag t (1 provisional, 2 real) at p.
@trusted("test driver: writes 32 bytes at p") fn rk_dig_at(p: u64, b: u64, t: u64) -> u64 {
    rk_zero_n(p, 32);
    store64(p, rk_num[b % (RK_B + 1)]);
    if t == 1 {
        store64(p + 8, 0x919E);
    } else {
        store64(p + 8, 0x5EA1);
    }
    store64(p + 16, rk_gen[b % (RK_B + 1)]);
    store64(p + 24, 0x52464B);
    return p;
}

// Its digest now (0: the head's, as ovl_open takes it).
@trusted("test driver: cell indexes below RK_B + 1") fn rk_dig(b: u64) -> u64 {
    if b >= RK_HEAD {
        return 0;
    }
    return rk_dig_at(bufaddr(rk_dg), b, rk_tag[b % (RK_B + 1)]);
}

@trusted("test driver: a free block cell") fn rk_cell() -> u64 {
    let i = 0;
    while i < RK_B fuel 64 {
        if rk_live[i] == 0 {
            return i;
        }
        i = i + 1;
    }
    rk_fail(8, 0);
    return 0;
}

// --- writes ---------------------------------------------------------------------

@trusted("test driver: the open map's key k") fn rk_ok(k: u64) -> u64 {
    return bufaddr(rk_open) + 8 * (k % RK_NK);
}

@trusted("test driver: the open map's key") fn rk_sstore(a: u64, s: u64, v: u64, num: u64) -> u64 {
    rk_be(bufaddr(rk_w), v);
    if state_sstore(rk_ad(a), rk_sl(s), bufaddr(rk_w)) != IfRes.Ok {
        rk_fail(1, num);
    }
    store64(rk_ok(4 * a + 2 + s), v);
    return 0;
}

@trusted("test driver: the open map's key") fn rk_sload(a: u64, s: u64, num: u64) -> u64 {
    if state_sload(rk_ad(a), rk_sl(s), bufaddr(rk_w)) != IfRes.Ok {
        rk_fail(1, num);
    }
    let g = rk_unbe(bufaddr(rk_w));
    let want = load64(rk_ok(4 * a + 2 + s));
    if g != want {
        rk_fail_kv(1, num, 4 * a + 2 + s, g, want);
    }
    return g;
}

@trusted("test driver: the open map's keys") fn rk_setacct(a: u64, non: u64, bal: u64, num: u64) -> u64 {
    rk_be(bufaddr(rk_b32), bal);
    if state_set_account(rk_ad(a), non, bufaddr(rk_b32), bufaddr(rk_kempty)) != IfRes.Ok {
        rk_fail(1, num);
    }
    store64(rk_ok(4 * a), non);
    store64(rk_ok(4 * a + 1), bal);
    return 0;
}

// Block num's writes, letter w.
@trusted("test driver: the open map's keys") fn rk_writes(w: u64, num: u64) -> u64 {
    let v = 1 + num % 3;
    if w == 0 {
        rk_sstore(0, 0, v, num);
    } else if w == 1 {
        let x = rk_sload(0, 0, num);
        let y = rk_sload(1, 1, num);
        rk_sstore(1, 1, 1 + (x + y + num) % 3, num);
        rk_setacct(1, wadd(load64(rk_ok(4)), 1), load64(rk_ok(5)), num);
    } else {
        rk_sstore(0, 0, 0, num);
        rk_sstore(0, 1, v, num);
        rk_setacct(0, load64(rk_ok(0)), wadd(load64(rk_ok(1)), 1), num);
    }
    return 0;
}

// The wrap family's writes: phase 0 account 0's slot 0 written twice
// (hot in its close), 1 other keys only, 2 that slot written again.
var rk_wph: u64;
@trusted("test driver: the open map's keys") fn rk_writes_wrap(num: u64) -> u64 {
    if rk_wph == 0 {
        rk_sstore(0, 0, 1 + num % 5, num);
        rk_sstore(0, 0, 2 + num % 5, num);
    } else if rk_wph == 2 {
        rk_sstore(0, 0, 3 + num % 5, num);
    }
    rk_sstore(1, num % 2, 1 + num % 5, num);
    rk_setacct(1, wadd(load64(rk_ok(4)), 1), load64(rk_ok(5)), num);
    return 0;
}

// --- the pipeline ---------------------------------------------------------------

@trusted("test driver: queue entry i") fn rk_qat(i: u64) -> u64 {
    return rk_q[i % 64];
}

fn rk_top() -> u64 {
    if rk_qn == 0 {
        return RK_HEAD;
    }
    return rk_qat(rk_qn - 1);
}

// The pending block attached (pp_st_attach): its root that block's
// reference root; renamed when rn is 1.
@trusted("test driver: cell indexes below RK_B + 1") fn rk_attach(rn: u64) -> u64 {
    let p = rk_pend;
    if p == RK_NONE {
        return 0;
    }
    let num = rk_num[p];
    if pp_st_ready(num) > 1 {
        rk_fail(3, num);
    }
    rk_zero_n(bufaddr(rk_r1), 32);
    let e = pp_st_attach(num, bufaddr(rk_r1));
    if e != 0 {
        rk_fail(3, num);
    }
    rk_n_att = wadd(rk_n_att, 1);
    rk_n_roots = wadd(rk_n_roots, 1);
    rk_attach_canary(bufaddr(rk_r1));
    if rk_eq32(bufaddr(rk_r1), rk_rootp(p)) == 0 {
        rk_fail_root(3, num, bufaddr(rk_r1), rk_rootp(p));
    }
    // attached once: nothing kept for it any more
    if pp_st_ready(num) != 0 {
        rk_fail(3, num);
    }
    rk_pdef[p] = 0;
    rk_pend = RK_NONE;
    if rn == 1 && rk_tag[p] == 1 {
        let o = rk_dig_at(bufaddr(rk_dg), p, 1);
        let n = rk_dig_at(bufaddr(rk_dg2), p, 2);
        if pp_st_rename(o, n) != 1 {
            rk_fail(6, num);
        }
        ppk_ref_rename(p);
        rk_n_ren = wadd(rk_n_ren, 1);
        if ovl_has(rk_dig_at(bufaddr(rk_dg), p, 1)) != 0 || ovl_has(rk_dig_at(bufaddr(rk_dg2), p, 2)) != 1 {
            rk_fail(15, num);
        }
        // a second rename of the old digest finds nothing
        if pp_st_rename(rk_dig_at(bufaddr(rk_dg), p, 1), rk_dig_at(bufaddr(rk_dg2), p, 2)) != 0 {
            rk_fail(6, num);
        }
    }
    return 0;
}

// The oldest sealed block finalized (ovl_commit): the head's root and
// reads then that block's.
@trusted("test driver: cell indexes below RK_B + 1") fn rk_finalize1() -> u64 {
    let b = rk_qat(0);
    let num = rk_num[b];
    if ovl_commit(rk_dig(b)) != IfRes.Ok {
        rk_fail(10, num);
    }
    rk_mapcp(rk_map(RK_HEAD), rk_map(b));
    rk_cp32(rk_rootp(RK_HEAD), rk_rootp(b));
    rk_num[RK_HEAD] = num;
    rk_live[b] = 0;
    let i = 0;
    while i + 1 < rk_qn fuel 64 {
        rk_q[i] = rk_q[i + 1];
        i = i + 1;
    }
    rk_qn = rk_qn - 1;
    rk_n_fin = wadd(rk_n_fin, 1);
    if ovl_has(rk_dig_at(bufaddr(rk_dg), b, 1)) != 0 {
        rk_fail(15, num);
    }
    if ovl_has(rk_dig_at(bufaddr(rk_dg), b, 2)) != 0 {
        rk_fail(15, num);
    }
    rk_head_root(bufaddr(rk_r1));
    rk_n_roots = wadd(rk_n_roots, 1);
    if rk_eq32(bufaddr(rk_r1), rk_rootp(RK_HEAD)) == 0 {
        rk_fail_root(11, num, bufaddr(rk_r1), rk_rootp(RK_HEAD));
    }
    if ovl_open(0) != IfRes.Ok {
        rk_fail(8, num);
    }
    ppk_abs(rk_map(RK_HEAD), 11, num);
    ovl_home();
    ppk_store_abs(num);
    return 0;
}

// The pending block dropped (pp_st_drop, ovl_drop): gone, its parent as
// before.
@trusted("test driver: cell indexes below RK_B + 1") fn rk_drop_pending() -> u64 {
    let p = rk_pend;
    if p == RK_NONE {
        return 0;
    }
    let num = rk_num[p];
    if rk_lrn == 0 {
        // dropped while positioned on it (rn 1: from the head)
        if ovl_open(rk_dig(p)) != IfRes.Ok {
            rk_fail(8, num);
        }
    }
    if pp_st_drop(num) != 0 {
        rk_fail(5, num);
    }
    if ovl_drop(rk_dig(p)) != IfRes.Ok {
        rk_fail(5, num);
    }
    if ovl_has(rk_dig(p)) != 0 {
        rk_fail(15, num);
    }
    if pp_st_ready(num) != 0 {
        rk_fail(5, num);
    }
    rk_n_drop = wadd(rk_n_drop, 1);
    rk_pend = RK_NONE;
    if rk_canary == 4 {
        // the wrong reference: the dropped block kept as the next parent
        // (its digest gone, so the next open of it fails or reads wrong)
        rk_pdef[p] = 0;
        return 0;
    }
    ppk_ref_drop(p);
    let par = rk_top();
    if ovl_open(rk_dig(par)) != IfRes.Ok {
        rk_fail(8, num);
    }
    ppk_abs(rk_map(par), 5, num);
    rk_root_is(par, 5, num);
    ovl_home();
    return 0;
}

// Every sealed block's reads (and the roots below the pending one) and the
// head's.
@trusted("test driver: cell indexes below RK_B + 1") fn rk_sweep_all() -> u64 {
    let i = 0;
    while i < rk_qn fuel 64 {
        let b = rk_qat(i);
        if ovl_open(rk_dig(b)) != IfRes.Ok {
            rk_fail(12, rk_num[b]);
        }
        ppk_abs(rk_map(b), 12, rk_num[b]);
        if rk_pdef[b] == 0 {
            rk_root_is(b, 12, rk_num[b]);
        }
        i = i + 1;
    }
    if ovl_open(0) != IfRes.Ok {
        rk_fail(12, rk_num[RK_HEAD]);
    }
    ppk_abs(rk_map(RK_HEAD), 12, rk_num[RK_HEAD]);
    ovl_home();
    return 0;
}

// One block step with the letters rk_lw .. rk_lpost; stray: roots out of
// turn over the open block before the attach (the closes family); wrap:
// the wrap family's writes.
@trusted("test driver: cell indexes below RK_B + 1") fn rk_block(stray: u64, wrap: u64) -> u64 {
    let par = rk_top();
    let num = wadd(rk_num[par], 1);
    let b = rk_cell();
    if ovl_open(rk_dig(par)) != IfRes.Ok {
        rk_fail(8, num);
    }
    let proot = rk_rootp(par);
    if rk_pdef[par % (RK_B + 1)] == 1 {
        proot = 0;
    }
    if state_begin_block(num, proot) != IfRes.Ok {
        rk_fail(9, num);
    }
    rk_mapcp(bufaddr(rk_open), rk_map(par));
    // the open block reads its parent: the deferred block's post-state
    if rk_canary == 3 && rk_pdef[par % (RK_B + 1)] == 1 {
        // the wrong abs: against the deferred block's parent
        let i = 0;
        let pp = RK_HEAD;
        while i < rk_qn fuel 64 {
            if rk_qat(i) == par && i > 0 {
                pp = rk_qat(i - 1);
            }
            i = i + 1;
        }
        ppk_abs(rk_map(pp), 1, num);
    } else {
        ppk_abs(bufaddr(rk_open), 1, num);
    }
    if rk_lat == 0 {
        rk_attach(rk_lrn);
    }
    if wrap == 1 {
        rk_writes_wrap(num);
    } else {
        rk_writes(rk_lw, num);
    }
    let k = 0;
    while k < stray fuel 100 {
        rk_sstore(1, 0, 1 + (num + k) % 7, num);
        rk_open_root_is(2, num);
        k = k + 1;
    }
    if stray > 0 {
        // a write after the last of them: the block's own root is not
        // known, so its deferral is not refused
        rk_sstore(0, 1, 1 + num % 5, num);
    }
    ppk_abs(bufaddr(rk_open), 1, num);
    if rk_lat == 2 {
        rk_open_root_is(2, num);
    }
    if rk_lat != 0 {
        rk_attach(rk_lrn);
    }
    ppk_ref_step(b, num);
    let deferred = 0;
    if rk_lrt == 0 {
        let rc = pp_st_defer(num);
        if rc == 0 {
            deferred = 1;
            rk_n_def = wadd(rk_n_def, 1);
            rk_ndef = wadd(rk_ndef, 1);
        } else if rc == 1 {
            rk_n_ref = wadd(rk_n_ref, 1);
        } else {
            rk_fail(4, num);
        }
    }
    if deferred == 0 {
        rk_open_root_is(2, num);
        rk_tag[b] = 2;
    } else {
        rk_tag[b] = 1;
    }
    if ovl_seal(rk_dig(b)) != IfRes.Ok {
        rk_fail(7, num);
    }
    if ovl_home() != IfRes.Ok {
        rk_fail(7, num);
    }
    rk_live[b] = 1;
    rk_pdef[b] = deferred;
    rk_q[rk_qn % 64] = b;
    rk_qn = rk_qn + 1;
    rk_n_blocks = wadd(rk_n_blocks, 1);
    if deferred == 1 {
        rk_pend = b;
    }
    if rk_lpost == 1 {
        rk_drop_pending();
    } else if rk_lpost == 2 && rk_pend != RK_NONE {
        if ovl_open(rk_dig(rk_pend)) != IfRes.Ok {
            rk_fail(8, num);
        }
        ppk_abs(rk_map(rk_pend), 1, num);
        rk_root_is(rk_pend, 2, num);
        ovl_home();
    } else if rk_lpost == 3 && rk_qn >= 2 && rk_qat(0) != rk_pend {
        rk_finalize1();
    }
    if rk_qn >= 60 {
        // the queue full: the oldest finalized
        while rk_qn >= 2 && rk_qat(0) != rk_pend fuel 64 {
            rk_finalize1();
        }
    }
    if rk_sweep == 1 {
        rk_sweep_all();
    }
    ppk_store_abs(num);
    rk_n_steps = wadd(rk_n_steps, 1);
    return 0;
}

// K roots out of turn off the pending block's path: a decoy block (the
// same number) opened on its parent, written and rooted K times, then
// dropped; each root its reference root. r3 closes K times while the
// pending block's root waits (disk3 collects it 32 closes past it).
@trusted("test driver: cell indexes below RK_B + 1") fn rk_decoy(kk: u64) -> u64 {
    if rk_pend == RK_NONE || rk_qn == 0 {
        return 0;
    }
    let par = RK_HEAD;
    if rk_qn >= 2 {
        par = rk_qat(rk_qn - 2);
    }
    let num = rk_num[rk_pend];
    if ovl_open(rk_dig(par)) != IfRes.Ok {
        rk_fail(8, num);
    }
    if state_begin_block(num, rk_rootp(par)) != IfRes.Ok {
        rk_fail(9, num);
    }
    rk_mapcp(bufaddr(rk_open), rk_map(par));
    let k = 0;
    while k < kk fuel 100 {
        rk_sstore(1, 1, 1 + (num + k) % 7, num);
        rk_open_root_is(2, num);
        k = k + 1;
    }
    if ovl_drop(0) != IfRes.Ok {
        rk_fail(5, num);
    }
    ovl_home();
    return 0;
}

// The end of a schedule: the pending block attached, then every sealed
// block finalized (fin 1) or all of them dropped.
@trusted("test driver: cell indexes below RK_B + 1") fn rk_drain(fin: u64) -> u64 {
    rk_attach(1);
    if fin == 1 {
        while rk_qn > 0 fuel 64 {
            rk_finalize1();
        }
    } else if rk_qn > 0 {
        let b = rk_qat(0);
        if ovl_drop(rk_dig(b)) != IfRes.Ok {
            rk_fail(5, rk_num[b]);
        }
        let i = 0;
        while i < rk_qn fuel 64 {
            let c = rk_qat(i);
            if ovl_has(rk_dig(c)) != 0 {
                rk_fail(15, rk_num[c]);
            }
            rk_live[c] = 0;
            rk_pdef[c] = 0;
            i = i + 1;
        }
        rk_qn = 0;
        rk_head_root(bufaddr(rk_r1));
        if rk_eq32(bufaddr(rk_r1), rk_rootp(RK_HEAD)) == 0 {
            rk_fail_root(11, rk_num[RK_HEAD], bufaddr(rk_r1), rk_rootp(RK_HEAD));
        }
    }
    if ovl_open(0) != IfRes.Ok {
        rk_fail(8, rk_num[RK_HEAD]);
    }
    ppk_abs(rk_map(RK_HEAD), 11, rk_num[RK_HEAD]);
    ovl_home();
    ppk_store_abs(rk_num[RK_HEAD]);
    return 0;
}

// Letter c of alphabet al into rk_lw .. rk_lpost.
fn rk_letter(al: u64, c: u64) -> u64 {
    let x = c;
    if al == 0 {
        rk_lw = x % 3;
        x = x / 3;
        rk_lat = x % 3;
        x = x / 3;
        rk_lrt = x % 2;
        x = x / 2;
        rk_lrn = x % 2;
        x = x / 2;
        rk_lpost = x % 4;
    } else if al == 1 {
        rk_lw = x % 2;
        x = x / 2;
        rk_lat = x % 3;
        x = x / 3;
        rk_lrt = x % 2;
        x = x / 2;
        rk_lrn = 1;
        rk_lpost = x % 4;
    } else {
        rk_lw = 1;
        rk_lat = x % 2;
        x = x / 2;
        rk_lrt = x % 2;
        x = x / 2;
        rk_lrn = x % 2;
        x = x / 2;
        let p = x % 3;
        if p == 2 {
            p = 3;
        }
        rk_lpost = p;
    }
    return 0;
}

fn rk_alpha(al: u64) -> u64 {
    if al == 0 {
        return 144;
    }
    if al == 1 {
        return 48;
    }
    return 24;
}

// The first block: both accounts made (nonce 1, balance 1) and finalized.
@trusted("test driver: cell indexes below RK_B + 1") fn rk_genesis() -> u64 {
    rk_zero_n(bufaddr(rk_st), 8 * 528);
    rk_num[RK_HEAD] = rk_head_num();
    rk_ref_root(rk_map(RK_HEAD), rk_rootp(RK_HEAD));
    rk_head_root(bufaddr(rk_r1));
    if rk_eq32(bufaddr(rk_r1), rk_rootp(RK_HEAD)) == 0 {
        rk_fail_root(11, 0, bufaddr(rk_r1), rk_rootp(RK_HEAD));
    }
    rk_pend = RK_NONE;
    rk_qn = 0;
    let par = RK_HEAD;
    let num = wadd(rk_num[par], 1);
    let b = rk_cell();
    if ovl_open(0) != IfRes.Ok {
        rk_fail(8, num);
    }
    if state_begin_block(num, rk_rootp(par)) != IfRes.Ok {
        rk_fail(9, num);
    }
    rk_mapcp(bufaddr(rk_open), rk_map(par));
    rk_setacct(0, 1, 1, num);
    rk_setacct(1, 1, 1, num);
    rk_num[b] = num;
    rk_seq = wadd(rk_seq, 1);
    rk_gen[b] = rk_seq;
    rk_tag[b] = 2;
    rk_mapcp(rk_map(b), bufaddr(rk_open));
    rk_ref_root(rk_map(b), rk_rootp(b));
    rk_open_root_is(2, num);
    if ovl_seal(rk_dig(b)) != IfRes.Ok {
        rk_fail(7, num);
    }
    ovl_home();
    rk_live[b] = 1;
    rk_q[0] = b;
    rk_qn = 1;
    rk_finalize1();
    return 0;
}

fn rk_summary(t0: u64) -> u64 {
    rk_say(23);
    put_num(rk_sched);
    rk_say(24);
    put_num(rk_n_steps);
    rk_say(25);
    put_num(rk_n_blocks);
    rk_say(26);
    put_num(rk_n_def);
    rk_say(27);
    put_num(rk_n_ref);
    rk_say(28);
    put_num(rk_n_att);
    rk_say(29);
    put_num(rk_n_ren);
    rk_say(30);
    put_num(rk_n_drop);
    rk_say(31);
    put_num(rk_n_fin);
    rk_say(32);
    put_num(rk_n_roots);
    rk_say(33);
    put_num(rk_n_reads);
    rk_say(34);
    put_num(wsub(rk_now_us(), t0));
    put(10);
    flush();
    return 0;
}

fn rk_bad_args() -> u64 {
    rk_say(35);
    put(10);
    flush();
    return 2;
}

// The closes family's K for index ks.
fn rk_close_k(ks: u64) -> u64 {
    if ks == 0 { return 1; }
    if ks == 1 { return 2; }
    if ks < 7 { return 28 + ks; }
    return 55 + ks;
}

@trusted("test driver: the schedule loops (a is an alphabet size, never 0)") fn main() -> u64 {
    let d = rk_arg(1, 2);
    let al = rk_arg(2, 0);
    rk_sweep = rk_arg(3, 0);
    rk_canary = rk_arg(4, 0);
    let first = rk_arg(5, 0);
    let count = rk_arg(6, 0);
    let workers = rk_arg(7, 1);
    rk_epoch = rk_arg(8, 0);
    if d == 0 || d > 1000 || (al > 2 && al < 7) || al > 9 || rk_canary > 4 {
        return rk_bad_args();
    }
    rk_mode_env(workers, rk_canary);
    let t0 = rk_now_us();
    rk_mode_setup(workers, rk_canary);
    st_keccak256(bufaddr(rk_kempty), 0, bufaddr(rk_kempty));
    rk_rng = 0x9E3779B97F4A7C15 ^ wadd(first, 1);
    rk_genesis();
    if al == 9 {
        // random letters (tested)
        let k = 0;
        while k < d fuel 1000 {
            rk_step = k;
            rk_letter(0, rk_rand() % 144);
            rk_block(0, 0);
            k = k + 1;
        }
        rk_step = d;
        rk_drain(1);
    } else if al == 8 {
        // the closes family: K roots out of turn over the block open on a
        // deferred one before its attach
        let ks = 0;
        while ks < 12 fuel 12 {
            let kk = rk_close_k(ks);
            let at = 1;
            while at <= 3 fuel 3 {
                rk_sched = wadd(wmul(ks, 3), at - 1);
                rk_step = 0;
                rk_lw = 1;
                rk_lat = 1;
                rk_lrt = 0;
                rk_lrn = 1;
                rk_lpost = 0;
                rk_block(0, 0);
                rk_step = 1;
                if at == 3 {
                    rk_decoy(kk);
                    rk_lat = 1;
                    rk_block(0, 0);
                } else {
                    rk_lat = at;
                    rk_block(kk, 0);
                }
                rk_step = 2;
                rk_lat = 1;
                rk_lpost = 3;
                rk_block(0, 0);
                rk_step = 3;
                rk_drain(at % 2);
                at = at + 1;
            }
            ks = ks + 1;
        }
    } else if al == 7 {
        // the wrap family: for each gap G, a block with account 0's slot 0
        // hot, G - 1 blocks without it, a block writing it again; each
        // deferred, executed over, attached and the oldest finalized
        let gi = 0;
        while gi < 6 fuel 6 {
            let g = 255 + gi;
            if gi >= 3 {
                g = 508 + gi;
            }
            if g > d {
                break;
            }
            rk_sched = g;
            let k = 0;
            while k <= g fuel 1000 {
                rk_step = k;
                rk_lw = 0;
                rk_lat = 1;
                rk_lrt = 0;
                rk_lrn = 1;
                rk_lpost = 3;
                rk_wph = 1;
                if k == 0 {
                    rk_wph = 0;
                } else if k == g {
                    rk_wph = 2;
                }
                rk_block(0, 1);
                k = k + 1;
            }
            rk_step = g + 1;
            rk_drain(1);
            gi = gi + 1;
        }
    } else {
        let a = rk_alpha(al);
        let total = 1;
        let i = 0;
        while i < d fuel 1000 {
            total = wmul(total, a);
            if total > 100000000 {
                return rk_bad_args();
            }
            i = i + 1;
        }
        let last = total;
        if count > 0 && wadd(first, count) < total {
            last = wadd(first, count);
        }
        let s = first;
        while s < last fuel 100000000 {
            rk_sched = s;
            let x = s;
            let k = 0;
            while k < d fuel 1000 {
                rk_step = k;
                rk_letter(al, x % a);
                x = x / a;
                rk_block(0, 0);
                k = k + 1;
            }
            rk_step = d;
            rk_drain(1 - s % 2);
            s = s + 1;
        }
    }
    rk_summary(t0);
    rk_cleanup();
    return 0;
}
