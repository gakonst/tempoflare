// refck_state.tl: the refinement checker of the node's state backends
// (STATE_FILES=full: node/state_full.tl over store/state.tl;
// STATE_FILES=disk3: node/state_disk3.tl over the record table and datadir
// v2) against the reference state machine (tests/refck_spec.tl, rs_, rooted
// from scratch by tests/refck_root.tl, rr_). Built once per backend:
// src-tl/tests/refck_state_full.files and refck_state_disk3.files, which
// add the backend's mode file (refck_state_full_m.tl or
// refck_state_disk3_m.tl: rk_engine_open / rk_engine_close).
//
// The backend is driven through the node's own calls (node/state_api.tl's
// state_* and the ovl_* of node/iface.tl), the reference through rs_; after
// EVERY block-level step the simulation relation is checked on the
// backend's whole state:
//
//   abs(engine) = for the committed head and for every sealed overlay x:
//     ovl_open(x) (the head: ovl_open(0)), then, for every address of the
//     universe, state_account (nonce, balance, code hash), state_exists,
//     state_has_storage, state_config_commitment, state_code of its code
//     hash (length and bytes) and state_sload of every slot of the
//     universe, and state_root (which forces whatever the backend defers:
//     staged writes, kept layers, r3's rings)
//   and these must equal rs_'s reads of the same position and rr_'s root
//   of its state; first the head's reads lazily (ovl_home_lazy from where
//   the step left the state, the same reads, then ovl_settle and
//   state_root: node/state_full.tl's lazy head, which disk3 has not). Inside a block every op is a sub-step: after each, the
//   same reads at the open block (and with flag 32 its root).
//
// Steps (the alphabet):
//   seal(p, b)    ovl_open(p) (p the head or a sealed overlay),
//                 state_begin_block(number of p + 1, root of p), block b's
//                 ops, state_root, ovl_seal(fresh digest): a new overlay
//   abort(p, b)   the same, then ovl_drop(0) (the open block dropped)
//   commit(x)     ovl_commit(x) (finality: x and its ancestors committed,
//                 forks of it dropped)
//   drop(x)       ovl_drop(x) (x and its descendants)
//   kcommit(b)    ovl_home, state_begin_block, block b, state_root,
//                 state_commit (the importer's path; only with no overlay)
// A block is a sequence of up to L ops over the universe (NA addresses,
// NS slot keys, NV values): sstore(a, s, v), set_account(a, variant: nonce
// and balance from {(0,0), (1,0), (0,5), (2,7)} with the account's code
// hash, or keccak("") for the last), set_code(a, empty | 5 bytes | 33
// bytes), set_config_commitment(a, 0 | h), destroy(a), checkpoint and
// revert (of the newest checkpoint; at most 2 open). The op kinds a run
// uses are a mask: 1 sstore, 2 set_account, 4 set_code, 8 commitment,
// 16 destroy, 32 checkpoint/revert.
//
// Exhaustive mode (x): a depth-first search over every sequence of at most
// D steps. seal steps recurse in this process and are undone by
// ovl_drop of the new overlay (itself a checked step), so a sequence runs
// after the explored-and-dropped siblings before it; commit, drop and
// kcommit cannot be undone, so each becomes a job: a fresh process (forked
// from the top process, which never touches the backend) with a fresh
// backend replays the job's steps (each checked) and searches on from
// there. Up to J jobs run at once.
//
//   refck_state_<mode> [env=K=V,...] x D L NA NS NV kinds flags maxov J canary
//   refck_state_<mode> [env=K=V,...] r seed steps L NA NS NV kinds flags maxov canary
//
// flags: 1 abort steps (leaves), 2 abort steps recurse, 4 commit jobs,
// 8 drop jobs, 16 kcommit jobs, 32 a root after every op, 64 the genesis
// holds address 0 (nonce 1, balance 1, slot 0 = 1) besides the anchor
// account, 128 (random mode) the validator's pipeline: each block on the
// newest overlay, the oldest committed once two are sealed. maxov: at most
// this many live overlays (seal steps stop there; 0: 6).
// Random mode (r, "tested", not a bound): steps random steps of the same
// alphabet, commits and drops in this process.
// env=: the process runs itself again with these variables first in its
// environment (the backends read their knobs from /proc/self/environ).
//
// canary: 1..9 the backend's own (rk_engine_canary: a wrong backend);
// 101 abs reads overlays without positioning (a wrong abs), 102 and 103
// the reference's (rs_canary 1, 2: a wrong reference that only reads, not
// roots, see). Each must be rejected.
//
// Output: one summary line "refck_state <mode> x: jobs= steps= checks=
// ..."; on a difference "refck_state: <mode> differs: ..." and the trail,
// exit 1.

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

const RK_JQ = 262144;          // jobs (queue)
const RK_JW = 10;              // words per job: n, steps[9]
const RK_DMAX = 9;
const RK_WMAX = 8;
const RK_WO = 131072;          // jobs one worker may emit
const RK_NBMAX = 262144;       // blocks
const RK_BW = 5;               // words per block: n, ops[4]
const RK_OPMAX = 256;

var rk_q: u64;                 // shared: RK_JQ x RK_JW words
var rk_wo: u64;                // shared: per worker 1 + RK_WO x RK_JW words
var rk_ws: u64;                // shared: per worker 8 stat words
var rk_w: u64;                 // this worker's index
var rk_isworker: u64;

var rk_na: u64;
var rk_ns: u64;
var rk_nv: u64;
var rk_kinds: u64;
var rk_flags: u64;
var rk_maxov: u64;
var rk_depth: u64;             // D
var rk_canary: u64;
var rk_addr: [u8; 200];        // address i (20 bytes); the anchor at 9
var rk_slot: [u8; 128];        // slot keys
var rk_val: [u8; 128];         // values
var rk_code: [u8; 128];        // code 1 @0 (5 bytes), code 2 @64 (33 bytes)
var rk_h1: [u8; 32];
var rk_keb: [u8; 32];
var rk_bal: [u8; 32];
var rk_dig: [u8; 8192];        // the digest of rs_ overlay slot k
var rk_gen: u64;
var rk_ops: [u64; 256];        // kind << 32 | a << 16 | x << 8 | y
var rk_nw: u64;                // write ops; rk_nw: checkpoint, rk_nw + 1: revert
var rk_nop: u64;
var rk_blk: [u64; 1310720];    // RK_NBMAX x RK_BW
@capacity(262144, fatal) var rk_nb: u64;
var rk_ecp: [u64; 8];
var rk_scp: [u64; 8];
@capacity(8, fatal) var rk_ncp: u64;
// the trail: the job's steps, then the search's
var rk_trail: [u64; 16];
@capacity(16, fatal) var rk_tn: u64;
var rk_opi: u64;               // the op being checked inside a block (+1), 0 outside
var rk_where: u64;             // the position being checked: 0 head, k + 1 overlay k, 999 the open block
// counters
var rk_nsteps: u64;
var rk_nchecks: u64;
var rk_nemit: u64;
// scratch
var rk_e: [u8; 256];
var rk_s: [u8; 256];
var rk_r1: [u8; 32];
var rk_r2: [u8; 32];
var rk_z32: [u8; 32];
var rk_rng: u64;
var rk_bl: u64;
var rk_mode: u64;              // 0 exhaustive, 1 random

const RK_SS = 1;
const RK_SA = 2;
const RK_SC = 3;
const RK_CC = 4;
const RK_DS = 5;
const RK_CP = 6;
const RK_RV = 7;

const RK_SEAL = 1;
const RK_ABORT = 2;
const RK_COMMIT = 3;
const RK_DROP = 4;
const RK_KCOMMIT = 5;

var rk_m_diff: [u8; 32] = "refck_state: ";
var rk_m_differs: [u8; 16] = " differs: ";
var rk_m_engine: [u8; 16] = ": engine ";
var rk_m_ref: [u8; 16] = " reference ";
var rk_m_trail: [u8; 32] = "refck_state: trail:";
var rk_m_names: [u8; 256] = "root|nonce|balance|code hash|exists|has_storage|commitment|code|slot|begin_block|ovl_seal|ovl_open|ovl_commit|ovl_drop|state_commit|write|revert|ovl_has|worker|";
var rk_m_steps: [u8; 64] = "seal|abort|commit|drop|kcommit|";
var rk_m_ops: [u8; 64] = "sstore|set_account|set_code|set_cc|destroy|checkpoint|revert|";

@trusted("test driver: prints the NUL-terminated string at p") fn rk_puts(p: u64) -> u64 {
    let i = 0;
    while i < 256 && load8(p + i) != 0 fuel 256 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

// Word k of a '|' separated list.
@trusted("test driver: prints word k of the list at p") fn rk_putw(p: u64, k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 256 fuel 256 {
        if load8(p + i) == 124 {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 256 && load8(p + i) != 124 && load8(p + i) != 0 fuel 256 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: prints n bytes at p in hex") fn rk_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let b = load8(p + i);
        let h = b >> 4;
        let l = b & 15;
        if h < 10 { put(48 + h); } else { put(87 + h); }
        if l < 10 { put(48 + l); } else { put(87 + l); }
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: the address of universe index i (9: the anchor)") fn rk_ad(i: u64) -> u64 {
    return bufaddr(rk_addr) + 20 * i;
}

@trusted("refinement checker: test-only driver code") fn rk_sl(i: u64) -> u64 {
    return bufaddr(rk_slot) + 32 * i;
}

@trusted("refinement checker: test-only driver code") fn rk_vl(i: u64) -> u64 {
    return bufaddr(rk_val) + 32 * i;
}

@trusted("test driver: the digest of overlay slot k") fn rk_dg(k: u64) -> u64 {
    return bufaddr(rk_dig) + 32 * (k % 256);
}

// position p (0 head, k + 1 overlay k) as ovl_open's argument
@trusted("refinement checker: test-only driver code") fn rk_pdig(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return rk_dg(p - 1);
}

@trusted("refinement checker: test-only driver code") fn rk_print_step(w: u64) -> u64 {
    let kind = w >> 56;
    let p = (w >> 32) & 16777215;
    let b = w & 4294967295;
    put(32);
    rk_putw(bufaddr(rk_m_steps), kind - 1);
    put(40);
    if kind == RK_SEAL || kind == RK_ABORT {
        if p == 0 { put(104); } else { put(111); put_num(p - 1); }
        put(44);
        rk_print_block(b);
    } else if kind == RK_KCOMMIT {
        rk_print_block(b);
    } else {
        put(111);
        put_num(p - 1);
    }
    put(41);
    return 0;
}

@trusted("test driver: block b's words") fn rk_bw(b: u64, i: u64) -> u64 {
    if b >= RK_NBMAX || i >= RK_BW {
        exit(70);
    }
    return rk_blk[RK_BW * b + i];
}

@trusted("refinement checker: test-only driver code") fn rk_print_block(b: u64) -> u64 {
    put(91);
    let n = rk_bw(b, 0);
    let i = 0;
    while i < n fuel 4 {
        if i > 0 {
            put(59);
        }
        rk_print_op(rk_bw(b, 1 + i));
        i = i + 1;
    }
    put(93);
    return 0;
}

@trusted("test driver: op o's word") fn rk_opw(o: u64) -> u64 {
    if o >= RK_OPMAX {
        exit(70);
    }
    return rk_ops[o];
}

@trusted("refinement checker: test-only driver code") fn rk_print_op(o: u64) -> u64 {
    let w = rk_opw(o);
    let k = w >> 32;
    rk_putw(bufaddr(rk_m_ops), k - 1);
    if k <= RK_DS {
        put(32);
        put_num((w >> 16) & 255);
        if k == RK_SS {
            put(32);
            put_num((w >> 8) & 255);
            put(32);
            put_num(w & 255);
        } else if k != RK_DS {
            put(32);
            put_num(w & 255);
        }
    }
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_print_trail() -> u64 {
    rk_puts(bufaddr(rk_m_trail));
    let i = 0;
    while i < rk_tn && i < 16 fuel 16 {
        rk_print_step(rk_trail[i]);
        i = i + 1;
    }
    put(10);
    return 0;
}

// The run stops: the difference, the trail, exit 1.
@trusted("refinement checker: test-only driver code") fn rk_fail(what: u64, a: u64, s: u64, e: u64, r: u64, n: u64) -> ! {
    rk_puts(bufaddr(rk_m_diff));
    rk_engine_name();
    rk_puts(bufaddr(rk_m_differs));
    rk_putw(bufaddr(rk_m_names), what);
    put(32);
    put(97);
    put(116);
    put(32);
    if rk_where == 999 {
        put(98);
        put(108);
        put(111);
        put(99);
        put(107);
    } else if rk_where == 0 {
        put(104);
        put(101);
        put(97);
        put(100);
    } else {
        put(111);
        put_num(rk_where - 1);
    }
    if rk_opi > 0 {
        put(32);
        put(111);
        put(112);
        put(32);
        put_num(rk_opi);
    }
    if a != 999 {
        put(32);
        put(97);
        put_num(a);
    }
    if s != 999 {
        put(32);
        put(115);
        put_num(s);
    }
    rk_puts(bufaddr(rk_m_engine));
    if n > 0 { rk_hex(e, n); } else { put_num(e); }
    rk_puts(bufaddr(rk_m_ref));
    if n > 0 { rk_hex(r, n); } else { put_num(r); }
    put(10);
    rk_print_trail();
    flush();
    rk_engine_close();
    exit(1);
    return 0;
}

@trusted("test driver: compares n bytes") fn rk_eqn(a: u64, b: u64, n: u64) -> u64 {
    return rr_eq(a, b, n);
}

@trusted("refinement checker: test-only driver code") fn rk_ok(rc: u64, what: u64) -> u64 {
    if rc != IfRes.Ok {
        rk_fail(what, 999, 999, rc, IfRes.Ok, 0);
    }
    return 0;
}

// ---- the universe and the alphabet ----

@trusted("test driver: fills the universe's words") fn rk_universe() -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        let p = rk_ad(i);
        rs_z(p, 20);
        store8(p, 82);
        store8(p + 1, 75);
        store8(p + 19, i + 1);
        i = i + 1;
    }
    // the anchor: 0xf0 ... 01
    rs_z(rk_ad(9), 20);
    store8(rk_ad(9), 240);
    store8(rk_ad(9) + 19, 1);
    rs_z(bufaddr(rk_slot), 128);
    store8(rk_sl(1) + 31, 1);
    i = 0;
    while i < 32 fuel 32 {
        store8(rk_sl(2) + i, 255);
        i = i + 1;
    }
    store8(rk_sl(3) + 30, 1);
    rs_z(bufaddr(rk_val), 128);
    store8(rk_vl(1) + 31, 1);
    store8(rk_vl(2) + 31, 2);
    store8(rk_vl(3), 128);
    store8(rk_vl(3) + 31, 7);
    let c = bufaddr(rk_code);
    i = 0;
    while i < 128 fuel 128 {
        store8(c + i, (i * 7 + 96) & 255);
        i = i + 1;
    }
    i = 0;
    while i < 32 fuel 32 {
        store8(bufaddr(rk_h1) + i, 160 + i);
        i = i + 1;
    }
    keccak256(bufaddr(rk_z32), 0, bufaddr(rk_keb));
    // the write ops
    let n = 0;
    let a = 0;
    while a < rk_na fuel 8 {
        if (rk_kinds & 1) != 0 {
            let s = 0;
            while s < rk_ns fuel 4 {
                let v = 0;
                while v < rk_nv fuel 4 {
                    rk_ops[n] = (RK_SS << 32) | (a << 16) | (s << 8) | v;
                    n = n + 1;
                    v = v + 1;
                }
                s = s + 1;
            }
        }
        if (rk_kinds & 2) != 0 {
            let x = 0;
            while x < 4 fuel 4 {
                rk_ops[n] = (RK_SA << 32) | (a << 16) | x;
                n = n + 1;
                x = x + 1;
            }
        }
        if (rk_kinds & 4) != 0 {
            let x = 0;
            while x < 3 fuel 3 {
                rk_ops[n] = (RK_SC << 32) | (a << 16) | x;
                n = n + 1;
                x = x + 1;
            }
        }
        if (rk_kinds & 8) != 0 {
            let x = 0;
            while x < 2 fuel 2 {
                rk_ops[n] = (RK_CC << 32) | (a << 16) | x;
                n = n + 1;
                x = x + 1;
            }
        }
        if (rk_kinds & 16) != 0 {
            rk_ops[n] = (RK_DS << 32) | (a << 16);
            n = n + 1;
        }
        a = a + 1;
    }
    rk_nw = n;
    rk_ops[n] = RK_CP << 32;
    rk_ops[n + 1] = RK_RV << 32;
    rk_nop = n;
    if (rk_kinds & 32) != 0 {
        rk_nop = n + 2;
    }
    return 0;
}

// Every block of at most L ops (checkpoint/revert well nested, at most 2
// open), shortest first.
@trusted("test driver: fills rk_blk") fn rk_blocks(l: u64) -> u64 {
    rk_nb = 0;
    rk_blk[0] = 0;
    rk_nb = 1;
    let bln = 1;
    while bln <= l && bln <= 4 fuel 4 {
        // every op string of length bln: a counter in base rk_nop
        let total = 1;
        let i = 0;
        while i < bln fuel 4 {
            total = total * rk_nop;
            i = i + 1;
        }
        let c = 0;
        while c < total fuel 67108864 {
            let x = c;
            let ok = 1;
            let open = 0;
            let j = 0;
            let base = RK_BW * rk_nb;
            if rk_nb >= RK_NBMAX {
                exit(72);
            }
            while j < bln fuel 4 {
                let o = x % rk_nop;
                x = x / rk_nop;
                if o == rk_nw {
                    open = open + 1;
                    if open > 2 {
                        ok = 0;
                    }
                } else if o == rk_nw + 1 {
                    if open == 0 {
                        ok = 0;
                    } else {
                        open = open - 1;
                    }
                }
                rk_blk[base + 1 + j] = o;
                j = j + 1;
            }
            if ok == 1 {
                rk_blk[base] = bln;
                rk_nb = rk_nb + 1;
            }
            c = c + 1;
        }
        bln = bln + 1;
    }
    return 0;
}

// ---- one op on both sides ----

@trusted("refinement checker: test-only driver code") fn rk_apply(o: u64) -> u64 {
    let w = rk_opw(o);
    let k = w >> 32;
    let a = (w >> 16) & 255;
    let x = (w >> 8) & 255;
    let y = w & 255;
    let ad = rk_ad(a);
    if k == RK_SS {
        rk_ok(state_sstore(ad, rk_sl(x), rk_vl(y)), 15);
        rs_sstore(ad, rk_sl(x), rk_vl(y));
    } else if k == RK_SA {
        let ch = bufaddr(rk_s) + 128;
        rs_account(ad, bufaddr(rk_s) + 160, ch);
        let n = 0;
        rs_z(bufaddr(rk_bal), 32);
        if y == 1 {
            n = 1;
        } else if y == 2 {
            store8(bufaddr(rk_bal) + 31, 5);
        } else if y == 3 {
            n = 2;
            store8(bufaddr(rk_bal) + 31, 7);
            rr_cp(ch, bufaddr(rk_keb), 32);
        }
        rk_ok(state_set_account(ad, n, bufaddr(rk_bal), ch), 15);
        rs_set_account(ad, n, bufaddr(rk_bal), ch);
    } else if k == RK_SC {
        let bln = 0;
        let p = bufaddr(rk_code);
        if y == 1 {
            bln = 5;
        } else if y == 2 {
            bln = 33;
            p = p + 64;
        }
        rk_ok(state_set_code(ad, p, bln), 15);
        rs_set_code(ad, p, bln);
    } else if k == RK_CC {
        let h = bufaddr(rk_z32);
        if y == 1 {
            h = bufaddr(rk_h1);
        }
        rk_ok(state_set_config_commitment(ad, h), 15);
        rs_set_cc(ad, h);
    } else if k == RK_DS {
        rk_ok(state_destroy(ad), 15);
        rs_destroy(ad);
    } else if k == RK_CP {
        let ec = state_checkpoint();
        let sc = rs_checkpoint();
        if rk_ncp >= 8 {
            exit(70);
        }
        rk_ecp[rk_ncp] = ec;
        rk_scp[rk_ncp] = sc;
        rk_ncp = rk_ncp + 1;
    } else if k == RK_RV {
        if rk_ncp == 0 {
            exit(70);
        }
        rk_ncp = rk_ncp - 1;
        rk_ok(state_revert(rk_ecp[rk_ncp]), 16);
        rs_revert(rk_scp[rk_ncp]);
    }
    return 0;
}

// ---- abs: every key of the universe read back, and the root ----

@trusted("refinement checker: test-only driver code") fn rk_cmp_reads() -> u64 {
    let e = bufaddr(rk_e);
    let s = bufaddr(rk_s);
    let a = 0;
    let na = rk_na;
    while a <= na fuel 9 {
        let ai = a;
        if a == na {
            ai = 9;       // the anchor
        }
        let ad = rk_ad(ai);
        rk_ok(state_account(ad, e, e + 32), 1);
        let en = if_nonce;
        rs_account(ad, s, s + 32);
        if en != rs_nonce {
            rk_fail(1, ai, 999, en, rs_nonce, 0);
        }
        if rk_eqn(e, s, 32) == 0 {
            rk_fail(2, ai, 999, e, s, 32);
        }
        if rk_eqn(e + 32, s + 32, 32) == 0 {
            rk_fail(3, ai, 999, e + 32, s + 32, 32);
        }
        let x1 = state_exists(ad);
        let x2 = rs_exists(ad);
        if x1 != x2 {
            rk_fail(4, ai, 999, x1, x2, 0);
        }
        let h1 = state_has_storage(ad);
        let h2 = rs_has_storage(ad);
        if h1 != h2 {
            rk_fail(5, ai, 999, h1, h2, 0);
        }
        rk_ok(state_config_commitment(ad, e + 64), 6);
        rs_cc(ad, s + 64);
        if rk_eqn(e + 64, s + 64, 32) == 0 {
            rk_fail(6, ai, 999, e + 64, s + 64, 32);
        }
        // the code of its code hash (the reference's)
        if rs_code(s + 32) == 0 {
            rk_fail(7, ai, 999, 1, 0, 0);
        }
        let rc = state_code(s + 32);
        if rc != IfRes.Ok {
            rk_fail(7, ai, 999, rc, IfRes.Ok, 0);
        }
        if if_code_len != rs_code_n {
            rk_fail(7, ai, 999, if_code_len, rs_code_n, 0);
        }
        if rs_code_n > 0 && rk_eqn(if_code, rs_code_p, rs_code_n) == 0 {
            rk_fail(7, ai, 999, if_code, rs_code_p, 16);
        }
        let sl = 0;
        while sl < rk_ns && ai != 9 fuel 4 {
            rk_ok(state_sload(ad, rk_sl(sl), e + 96), 8);
            rs_sload(ad, rk_sl(sl), s + 96);
            if rk_eqn(e + 96, s + 96, 32) == 0 {
                rk_fail(8, ai, sl, e + 96, s + 96, 32);
            }
            sl = sl + 1;
        }
        a = a + 1;
    }
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_cmp_root() -> u64 {
    state_root(bufaddr(rk_r1));
    rs_root(bufaddr(rk_r2));
    if rk_eqn(bufaddr(rk_r1), bufaddr(rk_r2), 32) == 0 {
        rk_fail(0, 999, 999, bufaddr(rk_r1), bufaddr(rk_r2), 32);
    }
    return 0;
}

// The relation on the whole state: the head and every sealed overlay.
@trusted("refinement checker: test-only driver code") fn rk_check_all() -> u64 {
    rk_nchecks = wadd(rk_nchecks, 1);
    rk_opi = 0;
    // the head read lazily: ovl_home_lazy from wherever the step left
    // the state, the head's reads through state_* (which put the head
    // back only when a read's key is among the records left applied),
    // then ovl_settle and its root
    rk_where = 0;
    rk_ok(ovl_home_lazy(), 11);
    rs_ovl_home();
    rk_cmp_reads();
    rk_ok(ovl_settle(), 11);
    rk_cmp_root();
    let x = 0;
    while x <= RS_OV fuel 257 {
        if x == 0 || rs_ov_live[x - 1] == 1 {
            rk_where = x;
            if rk_canary != 101 || x == 0 {
                rk_ok(ovl_open(rk_pdig(x)), 11);
            }
            rs_ovl_open(rk_pdig(x));
            rk_cmp_reads();
            rk_cmp_root();
            // the backend knows exactly the reference's overlays
            if x > 0 && ovl_has(rk_dg(x - 1)) != 1 {
                rk_fail(17, 999, 999, 0, 1, 0);
            }
        }
        x = x + 1;
    }
    return 0;
}

// ---- steps ----

@trusted("refinement checker: test-only driver code") fn rk_pnum(p: u64) -> u64 {
    if p == 0 {
        return rs_hnum;
    }
    return rs_ov_num[(p - 1) % RS_OV];
}

// The block's ops, each a checked sub-step at the open block.
@trusted("refinement checker: test-only driver code") fn rk_run_block(b: u64) -> u64 {
    rk_ncp = 0;
    let n = rk_bw(b, 0);
    let i = 0;
    while i < n fuel 4 {
        rk_apply(rk_bw(b, 1 + i));
        rk_where = 999;
        rk_opi = i + 1;
        rk_cmp_reads();
        if (rk_flags & 32) != 0 {
            rk_cmp_root();
        }
        i = i + 1;
    }
    rk_opi = 0;
    return 0;
}

// A fresh digest for overlay slot k.
@trusted("test driver: writes rk_dig") fn rk_newdig(k: u64) -> u64 {
    let d = rk_dg(k);
    rs_z(d, 32);
    store8(d, 68);
    store8(d + 1, 71);
    store64(d + 8, k);
    rk_gen = rk_gen + 1;
    store64(d + 16, rk_gen);
    store64(d + 24, rk_w + 1);
    return d;
}

@trusted("refinement checker: test-only driver code") fn rk_free_slot() -> u64 {
    let k = 0;
    while k < RS_OV && rs_ov_live[k] == 1 fuel 256 {
        k = k + 1;
    }
    return k;
}

// One step on both sides, then the relation; returns the new overlay's
// position (seal) or 0.
@trusted("refinement checker: test-only driver code") fn rk_step(w: u64) -> u64 {
    let kind = w >> 56;
    let p = (w >> 32) & 16777215;
    let b = w & 4294967295;
    rk_nsteps = wadd(rk_nsteps, 1);
    let ret = 0;
    rk_where = p;
    if kind == RK_SEAL || kind == RK_ABORT {
        rk_ok(ovl_open(rk_pdig(p)), 11);
        rs_ovl_open(rk_pdig(p));
        let pr = bufaddr(rk_r2);
        rs_root(pr);
        let num = rk_pnum(p) + 1;
        rk_where = 999;
        rk_ok(state_begin_block(num, pr), 9);
        rs_begin(num, pr);
        rk_run_block(b);
        if kind == RK_SEAL {
            rk_cmp_root();
            let k = rk_free_slot();
            let d = rk_newdig(k);
            rk_ok(ovl_seal(d), 10);
            rk_ok(rs_ovl_seal(d), 10);
            ret = k + 1;
        } else {
            rk_ok(ovl_drop(0), 13);
            rs_ovl_drop(0);
        }
    } else if kind == RK_COMMIT {
        rk_ok(ovl_commit(rk_pdig(p)), 12);
        rs_ovl_commit(rk_pdig(p));
    } else if kind == RK_DROP {
        rk_ok(ovl_drop(rk_pdig(p)), 13);
        rs_ovl_drop(rk_pdig(p));
    } else if kind == RK_KCOMMIT {
        rk_ok(ovl_home(), 11);
        rs_ovl_home();
        let pr = bufaddr(rk_r2);
        rs_root(pr);
        let num = rs_hnum + 1;
        rk_where = 999;
        rk_ok(state_begin_block(num, pr), 9);
        rs_begin(num, pr);
        rk_run_block(b);
        rk_cmp_root();
        rk_ok(state_commit(), 14);
        rs_commit();
    }
    rk_check_all();
    return ret;
}

@trusted("refinement checker: test-only driver code") fn rk_live_n() -> u64 {
    let n = 0;
    let k = 0;
    while k < RS_OV fuel 256 {
        if rs_ov_live[k] == 1 {
            n = n + 1;
        }
        k = k + 1;
    }
    return n;
}

@trusted("refinement checker: test-only driver code") fn rk_push(w: u64) -> u64 {
    if rk_tn >= 16 {
        exit(70);
    }
    rk_trail[rk_tn] = w;
    rk_tn = rk_tn + 1;
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_sw(kind: u64, p: u64, b: u64) -> u64 {
    return (kind << 56) | (p << 32) | b;
}

// A job: the trail so far and one more step, for a fresh process.
@trusted("test driver: writes this worker's out area in the shared map") fn rk_emit(w: u64) -> u64 {
    let base = rk_wo + 8 * (1 + RK_WO * RK_JW) * rk_w;
    let n = load64(base);
    if n >= RK_WO {
        put_num(n);
        put(10);
        flush();
        exit(73);
    }
    let j = base + 8 + 8 * RK_JW * n;
    store64(j, rk_tn + 1);
    let i = 0;
    while i < rk_tn && i < RK_DMAX fuel 16 {
        store64(j + 8 + 8 * i, rk_trail[i]);
        i = i + 1;
    }
    store64(j + 8 + 8 * rk_tn, w);
    store64(base, n + 1);
    rk_nemit = rk_nemit + 1;
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_maxov_n() -> u64 {
    if rk_maxov == 0 {
        return 6;
    }
    return rk_maxov;
}

// Every sequence of steps below the current one, to depth rk_depth: a
// depth-first search with an explicit stack of frames (level t: the
// parent, block and phase it tries next, the live overlays at its entry).
var rk_fpar: [u64; 16];
var rk_fb: [u64; 16];
var rk_fph: [u64; 16];
var rk_fnp: [u64; 16];
var rk_fkind: [u64; 16];
var rk_flive: [u64; 16];
var rk_npar: u64;
var rk_nblk: u64;

// Frame t opened (the irreversible steps from here emitted as jobs): 1, or
// 0 at the depth bound.
@trusted("refinement checker: test-only driver code") fn rk_enter(t: u64) -> u64 {
    if t >= rk_depth || t >= 16 {
        return 0;
    }
    let live = rk_live_n();
    let x = 0;
    while x < RS_OV fuel 256 {
        if rs_ov_live[x] == 1 {
            if (rk_flags & 4) != 0 {
                rk_emit(rk_sw(RK_COMMIT, x + 1, 0));
            }
            if (rk_flags & 8) != 0 {
                rk_emit(rk_sw(RK_DROP, x + 1, 0));
            }
        }
        x = x + 1;
    }
    if live == 0 && (rk_flags & 16) != 0 {
        let b = 0;
        while b < rk_nb fuel 262144 {
            rk_emit(rk_sw(RK_KCOMMIT, 0, b));
            b = b + 1;
        }
    }
    rk_flive[t] = live;
    rk_fpar[t] = 0;
    rk_fb[t] = 0;
    rk_fph[t] = 0;
    return 1;
}

// Frame t's next step (rk_npar, rk_nblk): 1 seal, 2 abort, 0 none left.
@trusted("refinement checker: test-only driver code") fn rk_next(t: u64) -> u64 {
    let it = 0;
    while it < 4194304 fuel 4194304 {
        it = it + 1;
        let par = rk_fpar[t];
        if par > RS_OV {
            return 0;
        }
        if (par != 0 && rs_ov_live[par - 1] != 1) || rk_fb[t] >= rk_nb {
            rk_fpar[t] = par + 1;
            rk_fb[t] = 0;
            rk_fph[t] = 0;
        } else if rk_fph[t] == 0 {
            rk_fph[t] = 1;
            if rk_flive[t] < rk_maxov_n() {
                rk_npar = par;
                rk_nblk = rk_fb[t];
                return 1;
            }
        } else {
            rk_fph[t] = 0;
            let b = rk_fb[t];
            rk_fb[t] = b + 1;
            if (rk_flags & 3) != 0 {
                rk_npar = par;
                rk_nblk = b;
                return 2;
            }
        }
    }
    return 0;
}

// Frame t's step undone: a sealed overlay dropped (a checked step).
@trusted("refinement checker: test-only driver code") fn rk_undo(t: u64) -> u64 {
    if rk_fkind[t] == 1 {
        let np = rk_fnp[t];
        rk_ok(ovl_drop(rk_pdig(np)), 13);
        rs_ovl_drop(rk_pdig(np));
        rk_check_all();
    }
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_dfs() -> u64 {
    let base = rk_tn;
    if rk_enter(base) == 0 {
        return 0;
    }
    let it = 0;
    while it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        let t = rk_tn;
        let act = rk_next(t);
        if act == 0 {
            if t <= base {
                return 0;
            }
            rk_tn = t - 1;
            rk_undo(t - 1);
        } else {
            let kind = RK_SEAL;
            if act == 2 {
                kind = RK_ABORT;
            }
            let w = rk_sw(kind, rk_npar, rk_nblk);
            rk_push(w);
            rk_fnp[t] = rk_step(w);
            rk_fkind[t] = act;
            let down = 0;
            if act == 1 || (rk_flags & 2) != 0 {
                down = rk_enter(t + 1);
            }
            if down == 0 {
                rk_tn = t;
                rk_undo(t);
            }
        }
    }
    return 0;
}

// ---- genesis ----

// The anchor account (and with flag 64 address 0's) committed as block 1
// through the backend's own importer path; the reference's head the same.
@trusted("refinement checker: test-only driver code") fn rk_genesis() -> u64 {
    rs_ovl_head(bufaddr(rk_z32));
    rk_engine_genesis(rk_ad(9));
    rs_hnum = 0;
    rk_ok(ovl_home(), 11);
    rs_ovl_home();
    rk_where = 999;
    rk_ok(state_begin_block(1, 0), 9);
    rs_begin(1, 0);
    rs_z(bufaddr(rk_bal), 32);
    store8(bufaddr(rk_bal) + 31, 9);
    rk_ok(state_set_account(rk_ad(9), 3, bufaddr(rk_bal), bufaddr(rk_keb)), 15);
    rs_set_account(rk_ad(9), 3, bufaddr(rk_bal), bufaddr(rk_keb));
    if (rk_flags & 64) != 0 {
        store8(bufaddr(rk_bal) + 31, 1);
        rk_ok(state_set_account(rk_ad(0), 1, bufaddr(rk_bal), bufaddr(rk_keb)), 15);
        rs_set_account(rk_ad(0), 1, bufaddr(rk_bal), bufaddr(rk_keb));
        rk_ok(state_sstore(rk_ad(0), rk_sl(0), rk_vl(1)), 15);
        rs_sstore(rk_ad(0), rk_sl(0), rk_vl(1));
    }
    rk_cmp_root();
    rk_ok(state_commit(), 14);
    rs_commit();
    rk_check_all();
    return 0;
}

// ---- the worker: one job ----

@trusted("test driver: reads job i of the shared queue") fn rk_job_word(i: u64, k: u64) -> u64 {
    return load64(rk_q + 8 * (RK_JW * i + k));
}

@trusted("refinement checker: test-only driver code") fn rk_worker(job: u64) -> u64 {
    rk_engine_open(rk_w);
    rk_engine_canary(rk_canary);
    rk_genesis();
    let n = rk_job_word(job, 0);
    rk_tn = 0;
    let i = 0;
    while i < n && i < RK_DMAX fuel 16 {
        let w = rk_job_word(job, 1 + i);
        rk_push(w);
        rk_step(w);
        i = i + 1;
    }
    rk_dfs();
    rk_engine_close();
    return 0;
}

// ---- the top process: the job server ----

@trusted("raw syscall: mmap(MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE) of n bytes, shared with the processes forked after it") fn rk_shm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, wsub(0, 1), 0);
    if p > 140737488355328 {
        exit(74);
    }
    return p;
}

@trusted("raw syscall: fork") fn rk_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

var rk_st: [u8; 16];
var rk_wpid: [u64; 8];
var rk_wjob: [u64; 8];
var rk_fails: u64;
var rk_dead: u64;

// wait4(-1): the pid; rk_st holds the status.
@trusted("raw syscall: wait4(-1, rk_st, 0, 0), retried on EINTR") fn rk_wait() -> u64 {
    let it = 0;
    while it < 1000000 fuel 1000000 {
        let r = syscall6(61, wsub(0, 1), bufaddr(rk_st), 0, 0, 0, 0);
        if r != wsub(0, 4) {
            return r;
        }
        it = it + 1;
    }
    return 0;
}

@trusted("test driver: the shared stats and out areas") fn rk_collect(w: u64) -> u64 {
    let base = rk_wo + 8 * (1 + RK_WO * RK_JW) * w;
    let n = load64(base);
    let i = 0;
    while i < n fuel 131072 {
        if rk_qn >= RK_JQ {
            exit(73);
        }
        let k = 0;
        while k < RK_JW fuel 10 {
            store64(rk_q + 8 * (RK_JW * rk_qn + k), load64(base + 8 + 8 * (RK_JW * i + k)));
            k = k + 1;
        }
        rk_qn = rk_qn + 1;
        i = i + 1;
    }
    store64(base, 0);
    let st = rk_ws + 64 * w;
    rk_tsteps = wadd(rk_tsteps, load64(st));
    rk_tchecks = wadd(rk_tchecks, load64(st + 8));
    store64(st, 0);
    store64(st + 8, 0);
    return 0;
}

@capacity(262144, fatal) var rk_qn: u64;
var rk_tsteps: u64;
var rk_tchecks: u64;
var rk_m_sum: [u8; 64] = "refck_state ";
var rk_m_x: [u8; 64] = " x: jobs=";
var rk_m_st: [u8; 16] = " steps=";
var rk_m_ck: [u8; 16] = " checks=";
var rk_m_bl: [u8; 16] = " blocks=";
var rk_m_ok: [u8; 16] = " ok";
var rk_m_fail: [u8; 16] = " FAIL";
var rk_m_wk: [u8; 64] = "refck_state: worker exit ";

@trusted("test driver: this worker's stats in the shared map") fn rk_wstats() -> u64 {
    let st = rk_ws + 64 * rk_w;
    store64(st, rk_nsteps);
    store64(st + 8, rk_nchecks);
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_server(nw: u64) -> u64 {
    rk_q = rk_shm(8 * RK_JQ * RK_JW);
    rk_wo = rk_shm(8 * (1 + RK_WO * RK_JW) * RK_WMAX);
    rk_ws = rk_shm(64 * RK_WMAX);
    if nw == 0 {
        nw = 1;
    }
    if nw > RK_WMAX {
        nw = RK_WMAX;
    }
    // the root job: no steps
    store64(rk_q, 0);
    rk_qn = 1;
    let next = 0;
    let running = 0;
    let it = 0;
    while (next < rk_qn && rk_fails == 0) || running > 0 fuel 100000000 {
        it = it + 1;
        if running < nw && next < rk_qn && rk_fails == 0 {
            let w = 0;
            while w < nw && rk_wpid[w] != 0 fuel 8 {
                w = w + 1;
            }
            flush();
            let pid = rk_fork();
            if pid == 0 {
                rk_w = w;
                rk_isworker = 1;
                rk_worker(next);
                rk_wstats();
                flush();
                exit(0);
            }
            if pid > 4194304 {
                exit(75);
            }
            rk_wpid[w] = pid;
            rk_wjob[w] = next;
            next = next + 1;
            running = running + 1;
        } else {
            let pid = rk_wait();
            let w = 0;
            while w < nw && rk_wpid[w] != pid fuel 8 {
                w = w + 1;
            }
            if w < nw {
                let st = load64(bufaddr(rk_st)) & 4294967295;
                rk_wpid[w] = 0;
                running = running - 1;
                if st != 0 {
                    rk_fails = rk_fails + 1;
                    rk_puts(bufaddr(rk_m_wk));
                    if (st & 127) == 0 {
                        put_num((st >> 8) & 255);
                    } else {
                        put(115);
                        put_num(st & 127);
                    }
                    put(32);
                    put(106);
                    put_num(rk_wjob[w]);
                    put(10);
                } else {
                    rk_collect(w);
                }
            }
        }
    }
    rk_puts(bufaddr(rk_m_sum));
    rk_engine_name();
    rk_puts(bufaddr(rk_m_x));
    put_num(next);
    rk_puts(bufaddr(rk_m_st));
    put_num(rk_tsteps);
    rk_puts(bufaddr(rk_m_ck));
    put_num(rk_tchecks);
    rk_puts(bufaddr(rk_m_bl));
    put_num(rk_nb);
    if rk_fails == 0 {
        rk_puts(bufaddr(rk_m_ok));
    } else {
        rk_puts(bufaddr(rk_m_fail));
    }
    put(10);
    flush();
    if rk_fails != 0 {
        return 1;
    }
    return 0;
}

// ---- random mode ("tested") ----

@trusted("refinement checker: test-only driver code") fn rk_rand() -> u64 {
    let x = rk_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    rk_rng = x;
    return x;
}

// The k-th live overlay's position (k < live).
@trusted("refinement checker: test-only driver code") fn rk_nth_live(k: u64) -> u64 {
    let x = 0;
    while x < RS_OV fuel 256 {
        if rs_ov_live[x] == 1 {
            if k == 0 {
                return x + 1;
            }
            k = k - 1;
        }
        x = x + 1;
    }
    return 0;
}

// the oldest and newest live overlay (by block number; the pipeline's)
@trusted("refinement checker: test-only driver code") fn rk_oldest(newest: u64) -> u64 {
    let best = 0;
    let bn = 0;
    let x = 0;
    while x < RS_OV fuel 256 {
        if rs_ov_live[x] == 1 {
            let n = rs_ov_num[x];
            if best == 0 || (newest == 0 && n < bn) || (newest == 1 && n > bn) {
                best = x + 1;
                bn = n;
            }
        }
        x = x + 1;
    }
    return best;
}

var rk_m_r: [u8; 64] = " r: steps=";

@trusted("refinement checker: test-only driver code") fn rk_random(seed: u64, steps: u64) -> u64 {
    rk_rng = 0x9E3779B97F4A7C15 ^ wmul(seed, 0x100000001B3);
    rk_w = 0;
    rk_engine_open(0);
    rk_engine_canary(rk_canary);
    rk_genesis();
    let s = 0;
    while s < steps fuel 100000000 {
        let live = rk_live_n();
        let c = rk_rand() % 100;
        let b = rk_rand() % rk_nb;
        let w = 0;
        if (rk_flags & 128) != 0 {
            // the validator's pipeline
            if live >= 2 {
                w = rk_sw(RK_COMMIT, rk_oldest(0), 0);
            } else if c < 10 && live > 0 {
                w = rk_sw(RK_DROP, rk_oldest(1), 0);
            } else if c < 20 {
                w = rk_sw(RK_ABORT, rk_oldest(1), b);
            } else {
                w = rk_sw(RK_SEAL, rk_oldest(1), b);
            }
        } else if live >= rk_maxov_n() || (c >= 60 && live > 0) {
            let x = rk_nth_live(rk_rand() % live);
            if c % 3 == 0 {
                w = rk_sw(RK_DROP, x, 0);
            } else {
                w = rk_sw(RK_COMMIT, x, 0);
            }
        } else if live == 0 && c < 8 {
            w = rk_sw(RK_KCOMMIT, 0, b);
        } else {
            let p = 0;
            if live > 0 {
                let q = rk_rand() % (live + 1);
                if q < live {
                    p = rk_nth_live(q);
                }
            }
            if c < 12 {
                w = rk_sw(RK_ABORT, p, b);
            } else {
                w = rk_sw(RK_SEAL, p, b);
            }
        }
        // the trail: the last 16 steps
        if rk_tn >= 16 {
            let i = 0;
            while i < 15 fuel 15 {
                rk_trail[i] = rk_trail[i + 1];
                i = i + 1;
            }
            rk_tn = 15;
        }
        rk_push(w);
        rk_step(w);
        s = s + 1;
    }
    rk_engine_close();
    rk_puts(bufaddr(rk_m_sum));
    rk_engine_name();
    rk_puts(bufaddr(rk_m_r));
    put_num(rk_nsteps);
    rk_puts(bufaddr(rk_m_ck));
    put_num(rk_nchecks);
    rk_puts(bufaddr(rk_m_bl));
    put_num(rk_nb);
    rk_puts(bufaddr(rk_m_ok));
    put(10);
    flush();
    return 0;
}

// ---- env=: run again with variables first in the environment ----

var rk_envb: [u8; 131072];
var rk_argb: [u8; 8192];
var rk_ptrs: [u8; 16384];
var rk_selfp: [u8; 16] = "/proc/self/exe";
var rk_envp: [u8; 24] = "/proc/self/environ";

@trusted("raw syscalls: reads /proc/self/environ and the arguments into this file's buffers and execve(2)s /proc/self/exe with the env= variables first; returns only when execve fails") fn rk_reexec() -> ! {
    let np = 0;
    let ab = bufaddr(rk_argb);
    let ao = 0;
    // argv: argument 0, then 2..
    let i = 0;
    let na = argc();
    while i < na && i < 64 fuel 64 {
        if i != 1 {
            let n = argv(i, rk_argb, ao, 1000);
            store8(ab + ao + n, 0);
            store64(bufaddr(rk_ptrs) + 8 * np, ab + ao);
            np = np + 1;
            ao = ao + n + 1;
        }
        i = i + 1;
    }
    store64(bufaddr(rk_ptrs) + 8 * np, 0);
    np = np + 1;
    let envs = np;
    // the env= variables (argument 1 past "env="), commas as separators
    let n1 = argv(1, rk_argb, ao, 4000);
    store8(ab + ao + n1, 0);
    let j = 4;
    let start = ab + ao + 4;
    while j <= n1 fuel 4096 {
        let c = load8(ab + ao + j);
        if c == 44 || c == 0 {
            store8(ab + ao + j, 0);
            store64(bufaddr(rk_ptrs) + 8 * np, start);
            np = np + 1;
            start = ab + ao + j + 1;
        }
        j = j + 1;
    }
    // then the environment as it is
    let fd = syscall6(2, bufaddr(rk_envp), 0, 0, 0, 0, 0);
    let eb = bufaddr(rk_envb);
    let el = 0;
    if fd < 65536 {
        let r = syscall6(0, fd, eb, 131000, 0, 0, 0);
        if r < 131000 {
            el = r;
        }
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    store8(eb + el, 0);
    let k = 0;
    let st = 0;
    while k < el && np < 2040 fuel 131072 {
        if load8(eb + k) == 0 {
            if k > st {
                store64(bufaddr(rk_ptrs) + 8 * np, eb + st);
                np = np + 1;
            }
            st = k + 1;
        }
        k = k + 1;
    }
    store64(bufaddr(rk_ptrs) + 8 * np, 0);
    let pa = bufaddr(rk_selfp);
    let pv = bufaddr(rk_ptrs);
    let pe = pv + 8 * envs;
    let ex = syscall6(59, pa, pv, pe, 0, 0, 0);
    exit(76 + ex * 0);
    return 0;
}

@trusted("the argv intrinsic: the first 4 bytes of argument 1") fn rk_arg1_env() -> u64 {
    if argc() < 2 {
        return 0;
    }
    let n = argv(1, rk_argb, 0, 4000);
    if n >= 4 && rk_argb[0] == 101 && rk_argb[1] == 110 && rk_argb[2] == 118 && rk_argb[3] == 61 {
        return 1;
    }
    return 0;
}

@trusted("the argv intrinsic: the first byte of argument i") fn rk_arg_c(i: u64) -> u64 {
    if argc() <= i {
        return 0;
    }
    argv(i, rk_argb, 0, 4000);
    return rk_argb[0];
}

@trusted("refinement checker: test-only driver code") fn rk_num(i: u64, dflt: u64) -> u64 {
    if argc() <= i {
        return dflt;
    }
    let a = sys_argv(i);
    let v = 0;
    let k = 0;
    while k < 20 fuel 20 {
        let c = load8(a + k);
        if c < 48 || c > 57 {
            break;
        }
        v = wadd(wmul(v, 10), c - 48);
        k = k + 1;
    }
    return v;
}

@trusted("refinement checker: test-only driver code") fn main() -> u64 {
    if rk_arg1_env() == 1 {
        rk_reexec();
    }
    tmp = rt_alloc(64);
    rs_init();
    let m = rk_arg_c(1);
    let rc = 0;
    if m == 114 {
        // r seed steps L NA NS NV kinds flags maxov canary
        rk_mode = 1;
        rk_bl = rk_num(4, 1);
        rk_na = rk_num(5, 2);
        rk_ns = rk_num(6, 2);
        rk_nv = rk_num(7, 3);
        rk_kinds = rk_num(8, 63);
        rk_flags = rk_num(9, 0);
        rk_maxov = rk_num(10, 0);
        rk_canary = rk_num(11, 0);
        rk_depth = 16;
    } else {
        // x D L NA NS NV kinds flags maxov J canary
        rk_depth = rk_num(2, 2);
        rk_bl = rk_num(3, 1);
        rk_na = rk_num(4, 2);
        rk_ns = rk_num(5, 2);
        rk_nv = rk_num(6, 3);
        rk_kinds = rk_num(7, 63);
        rk_flags = rk_num(8, 13);
        rk_maxov = rk_num(9, 0);
        rk_canary = rk_num(11, 0);
    }
    if rk_na > 4 { rk_na = 4; }
    if rk_ns > 4 { rk_ns = 4; }
    if rk_nv > 4 { rk_nv = 4; }
    if rk_depth > RK_DMAX { rk_depth = RK_DMAX; }
    if rk_canary == 102 { rs_canary = 1; }
    if rk_canary == 103 { rs_canary = 2; }
    rk_universe();
    rk_blocks(rk_bl);
    if rk_mode == 1 {
        rc = rk_random(rk_num(2, 1), rk_num(3, 0));
    } else {
        rc = rk_server(rk_num(10, 3));
    }
    flush();
    return rc;
}
@kinds("a test or tool driver: compares its RK_ kinds as numbers");
