// State seam DST, genesis check and perf driver for src-tl/store/state.tl.
// Declares the iface globals state.tl needs (IfRes.Ok, IfRes.Invalid, if_nonce,
// if_code, if_code_len) so it builds without node/iface.tl.
//
//   state_dst dst [blocks] [maxops] [seed] [canary]
//     random blocks of random ops (set_account incl. empty accounts,
//     sstore incl. zeroing, set_code, bk_state_destroy incl. re-creation in
//     the same block, EIP-161 deletes on odd seeds (st_eip161 = 1: empty
//     account writes delete), nested checkpoint/revert, reads, mid-block roots, whole
//     block aborts) on state.tl and on a model (plain arrays: committed C,
//     working W; no journal: a revert rebuilds W from C by replaying the
//     block's op log). After every block every account, slot and code read
//     is compared, and state_root (incremental) and state_root_full must
//     both equal sr_* recomputed over the model. canary 1..4 sets st_canary.
//   state_dst slab
//     tiny slabs (st_config): writes past a full account, slot or code slab
//     get IfRes.Unavailable and change nothing; the rest keeps working.
//   state_dst genesis < lines   (A/K/R lines of drivers/genesis_vec.tl)
//     loads the accounts through state_*, compares state_root and
//     state_root_full with R.
//   state_dst perf [accounts] [blocks] [dirty] [full]
//     seeds accounts x 4 slots, then blocks of dirty random writes, each
//     followed by state_root and commit (full=1: state_root_full instead).
// Prints one summary line; exit 0 iff no mismatch.

// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}
var if_nonce: Nonce;
var if_rec: u64;          // node/iface.tl's, which store/state.tl writes
var if_code: u64;
var if_shint: u64;
var if_code_len: Len;

var sd_words: [u8; 256] = "state_dst|blocks|ops|root_checks|read_checks|mismatches|canary|genesis|ok|FAIL|perf|dirty|accounts|slots|MISMATCH|seed|block|root|read|code|reverts|aborts|full|compactions|destroys|slab|unavailable|";

fn sd_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 256 fuel 256 {
        let c = sd_words[i];
        if c == '|' {
            if w == k {
                return 0;
            }
            w = wadd(w, 1);
        } else if w == k {
            mv_put(c);
        }
        i = i + 1;
    }
    return 0;
}

fn sd_kv(k: u64, v: u64) -> u64 {
    mv_put(' ');
    sd_word(k);
    mv_put('=');
    mv_num(v);
    return 0;
}

fn sd_argnum(i: u64, dflt: u64) -> u64 {
    return mv_argnum(i, dflt);
}

var sd_rng: [u8; 8];

@pre(n > 0) fn sd_below(n: u64) -> u64 {
    return kvr_below(bufaddr(sd_rng), n);
}

@span(dst, n) @pre(n <= 4096) fn sd_rand(dst: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(dst + i, kvr_next(bufaddr(sd_rng)) & 255);
        i = i + 1;
    }
    return 0;
}

// --- the DST ----------------------------------------------------------------

const SD_NA = 24;
const SD_NS = 16;
const SD_NC = 5;
const SD_MREC = 592;     // exists, nonce, bal 32, ch 32, NS slots x 32
const SD_OREC = 96;      // kind, a, s|cidx, nonce, val/bal 32, ch 32
const SD_OCAP = 8192;
const SD_DEPTH = 8;

const SD_MB = 14208;      // SD_NA * SD_MREC
var sd_addr: [u8; 768];    // SD_NA x 32
var sd_slot: [u8; 512];    // SD_NS x 32
var sd_code: [u8; 640];    // SD_NC x 128
var sd_codel: [u64; SD_NC];
var sd_codeset: [u64; SD_NC];
var sd_codeh: [u8; 160];   // SD_NC x 32
var sd_mc: [u8; 14208];    // the model: committed
var sd_mw: [u8; 14208];    // working
var sd_ops: [u8; 786432];  // SD_OCAP x SD_OREC
@capacity(SD_OCAP, fatal) var sd_on: u64;
var sd_cps: [u64; SD_DEPTH];
var sd_cpm: [u64; SD_DEPTH];
@capacity(SD_DEPTH, drop) var sd_depth: u64;
var sd_bad: u64;
var sd_roots: Len;
var sd_reads: u64;
const SD_T = 8192;
var sd_tb: [u8; 8192];  // scratch
var sd_seed: u64;
var sd_block: u64;

fn sd_mismatch(what: u64) -> u64 {
    if sd_bad < 10 {
        sd_word(14);
        sd_kv(15, sd_seed);
        sd_kv(16, sd_block);
        mv_put(' ');
        sd_word(what);
        mv_put('\n');
    }
    sd_bad = wadd(sd_bad, 1);
    return 0;
}

// Account a's address, slot s, code c and its hash, model record a of the
// model at w, op i.
@span(return, 20) @pre(a < SD_NA) fn sd_addrp(a: u64) -> u64 {
    return bufaddr(sd_addr) + 32 * a;
}

@span(return, 32) @pre(s < SD_NS) fn sd_slotp(s: u64) -> u64 {
    return bufaddr(sd_slot) + 32 * s;
}

@span(return, 128) @pre(c < SD_NC) fn sd_codep(c: u64) -> u64 {
    return bufaddr(sd_code) + 128 * c;
}

@span(return, 32) @pre(c < SD_NC) fn sd_codehp(c: u64) -> u64 {
    return bufaddr(sd_codeh) + 32 * c;
}

@span(w, SD_MB, return, SD_MREC) @pre(a < SD_NA) fn sd_mrec(w: u64, a: u64) -> u64 {
    return w + SD_MREC * a;
}

@span(return, SD_OREC) @pre(i < SD_OCAP) fn sd_opp(i: u64) -> u64 {
    return bufaddr(sd_ops) + SD_OREC * i;
}

@span(d, n, s, n) fn sd_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i + 8 <= n fuel 17592186044416 {
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    return 0;
}

@span(dst, 32) fn sd_val(dst: u64) -> u64 {
    st_zero32(dst);
    let r = sd_below(4);
    if r == 1 {
        store8(dst + 31, wadd(1, sd_below(255)) & 255);
    } else if r == 2 {
        sd_rand(dst + 24, 8);
    } else if r == 3 {
        sd_rand(dst, 32);
    }
    return 0;
}

@span(m, SD_MREC) fn sd_mtouch(m: u64) -> u64 {
    if load64(m) == 0 {
        store64(m, 1);
        store64(m + 8, 0);
        st_zero32(m + 16);
        st_cp32(m + 48, bufaddr(st_keb));
    }
    return 0;
}

// Model of bk_state_destroy / an EIP-161 delete: the account and its slots.
@span(m, SD_MREC) fn sd_mdestroy(m: u64) -> u64 {
    st_zero(m, SD_MREC);
    st_cp32(m + 48, bufaddr(st_keb));
    return 0;
}

var sd_destroys: u64;

@span(w, SD_MB, o, SD_OREC) fn sd_apply(w: u64, o: u64) -> u64 {
    let k = load64(o);
    let a = load64(o + 8);
    if a >= SD_NA {
        exit(91);
    }
    let m = sd_mrec(w, a);
    if k == 1 && st_eip161 == 1 && load64(o + 24) == 0 && st_is_zero32(o + 32) == 1 && st_eq(o + 64, bufaddr(st_keb), 32) == 1 {
        sd_mdestroy(m);
    } else if k == 4 {
        sd_mdestroy(m);
    } else if k == 1 {
        store64(m, 1);
        store64(m + 8, load64(o + 24));
        st_cp32(m + 16, o + 32);
        st_cp32(m + 48, o + 64);
    } else if k == 2 {
        sd_mtouch(m);
        let s = load64(o + 16);
        if s >= SD_NS {
            exit(91);
        }
        st_cp32(m + 80 + 32 * s, o + 32);
    } else {
        sd_mtouch(m);
        let c = load64(o + 16);
        if c >= SD_NC {
            exit(91);
        }
        st_cp32(m + 48, sd_codehp(c));
    }
    return 0;
}

fn sd_rebuild(n: u64) -> u64 {
    sd_copy(bufaddr(sd_mw), bufaddr(sd_mc), SD_MB);
    let i = 0;
    while i < n && i < SD_OCAP fuel SD_OCAP {
        sd_apply(bufaddr(sd_mw), sd_opp(i));
        i = i + 1;
    }
    return 0;
}

// sr_* root over model m into out.
@span(m, SD_MB, out, 32) fn sd_mroot(m: u64, out: u64) -> u64 {
    sr_begin();
    let a = 0;
    while a < SD_NA fuel SD_NA {
        let r = sd_mrec(m, a);
        if load64(r) == 1 {
            sr_account(sd_addrp(a), load64(r + 8), r + 16, r + 48);
            let s = 0;
            while s < SD_NS fuel SD_NS {
                sr_slot(sd_slotp(s), r + 80 + 32 * s);
                s = s + 1;
            }
        }
        a = a + 1;
    }
    sr_root(out);
    return 0;
}

@span(m, SD_MB) fn sd_root_check(m: u64) -> u64 {
    let want = bufaddr(sd_tb) + 512;
    let got = bufaddr(sd_tb) + 544;
    sd_mroot(m, want);
    state_root(got);
    sd_roots = wadd(sd_roots, 1);
    if st_eq(got, want, 32) == 0 {
        sd_mismatch(17);
    }
    return 0;
}

@span(m, SD_MB) @pre(a < SD_NA && s < SD_NS) fn sd_read_check(m: u64, a: u64, s: u64) -> u64 {
    let r = sd_mrec(m, a);
    let bal = bufaddr(sd_tb) + 576;
    let ch = bufaddr(sd_tb) + 608;
    let v = bufaddr(sd_tb) + 640;
    bk_state_account(sd_addrp(a), bal, ch);
    sd_reads = wadd(sd_reads, 1);
    let ok = 1;
    if load64(r) == 1 {
        if if_nonce != load64(r + 8) || st_eq(bal, r + 16, 32) == 0 || st_eq(ch, r + 48, 32) == 0 {
            ok = 0;
        }
    } else {
        if if_nonce != 0 || st_is_zero32(bal) == 0 || st_eq(ch, bufaddr(st_keb), 32) == 0 {
            ok = 0;
        }
    }
    if ok == 0 {
        sd_mismatch(12);
    }
    bk_state_sload(sd_addrp(a), sd_slotp(s), v);
    if st_eq(v, r + 80 + 32 * s, 32) == 0 {
        sd_mismatch(18);
    }
    return 0;
}

@span(m, SD_MB) fn sd_full_check(m: u64) -> u64 {
    let a = 0;
    while a < SD_NA fuel SD_NA {
        let s = 0;
        while s < SD_NS fuel SD_NS {
            sd_read_check(m, a, s);
            s = s + 1;
        }
        let r = sd_mrec(m, a);
        let c = 0;
        while c < SD_NC fuel SD_NC {
            if sd_codeset[c] == 1 && st_eq(r + 48, sd_codehp(c), 32) == 1 {
                if bk_state_code(r + 48) != IfRes.Ok || if_code_len != sd_codel[c] || if_code_len > 128 {
                    sd_mismatch(19);
                } else {
                    let cl = if_code_len;
                    if cl > 0 {
                        let cb = st_cbuf(if_code, cl);
                        let cw = sd_codep(c);
                        let i = 0;
                        while i < cl fuel 128 {
                            if load8(cb + i) != load8(cw + i) {
                                sd_mismatch(19);
                                break;
                            }
                            i = i + 1;
                        }
                    }
                }
            }
            c = c + 1;
        }
        a = a + 1;
    }
    sd_root_check(m);
    let want = bufaddr(sd_tb) + 512;
    let got = bufaddr(sd_tb) + 544;
    state_root_full(got);
    sd_roots = wadd(sd_roots, 1);
    if st_eq(got, want, 32) == 0 {
        sd_mismatch(22);
    }
    return 0;
}

fn sd_op(kind: u64) -> u64 {
    if sd_on == SD_OCAP {
        exit(90);
    }
    let o = sd_opp(sd_on);
    store64(o, kind);
    let a = sd_below(SD_NA);
    if a >= SD_NA {
        exit(91);
    }
    store64(o + 8, a);
    let addr = sd_addrp(a);
    if kind == 1 {
        let n = 0;
        if sd_below(3) != 0 {
            n = kvr_next(bufaddr(sd_rng));
            if sd_below(2) == 0 {
                n = n & 255;
            }
        }
        sd_val(o + 32);
        let c = sd_below(4);
        if c == 0 {
            st_cp32(o + 64, bufaddr(st_keb));
        } else if c == 3 {
            sd_rand(o + 64, 32);
        } else {
            let ci = sd_below(SD_NC);
            if ci >= SD_NC {
                exit(91);
            }
            st_cp32(o + 64, sd_codehp(ci));
        }
        if sd_below(8) == 0 {
            n = 0;
            st_zero32(o + 32);
            st_cp32(o + 64, bufaddr(st_keb));
        }
        store64(o + 24, n);
        bk_state_set_account(addr, n, o + 32, o + 64);
    } else if kind == 2 {
        let s = sd_below(SD_NS);
        if s >= SD_NS {
            exit(91);
        }
        store64(o + 16, s);
        sd_val(o + 32);
        bk_state_sstore(addr, sd_slotp(s), o + 32);
    } else if kind == 4 {
        bk_state_destroy(addr);
        sd_destroys = wadd(sd_destroys, 1);
    } else {
        let c3 = sd_below(SD_NC);
        if c3 >= SD_NC {
            exit(91);
        }
        store64(o + 16, c3);
        sd_codeset[c3] = 1;
        let cl = sd_codel[c3];
        if cl > 128 {
            exit(91);
        }
        bk_state_set_code(addr, st_sl(sd_codep(c3), 128, 0, cl), cl);
    }
    sd_apply(bufaddr(sd_mw), o);
    sd_on = sd_on + 1;
    return 0;
}

fn sd_dst() -> u64 {
    let blocks = sd_argnum(2, 1000);
    let maxops = sd_argnum(3, 40);
    sd_seed = sd_argnum(4, 1);
    st_canary = sd_argnum(5, 0);
    st_eip161 = sd_seed & 1;
    store64(bufaddr(sd_rng), 0);
    kvr_seed(bufaddr(sd_rng), sd_seed);
    let i = 0;
    while i < SD_NA fuel SD_NA {
        sd_rand(sd_addrp(i), 20);
        i = i + 1;
    }
    i = 0;
    while i < SD_NS fuel SD_NS {
        if i < 4 {
            store8(sd_slotp(i) + 31, i);
        } else {
            sd_rand(sd_slotp(i), 32);
        }
        i = i + 1;
    }
    sd_codel[0] = 0;
    sd_codel[1] = 1;
    sd_codel[2] = 33;
    sd_codel[3] = 100;
    sd_codel[4] = 7;
    i = 0;
    while i < SD_NC fuel SD_NC {
        sd_rand(sd_codep(i), 128);
        let cl = sd_codel[i];
        st_keccak256(st_sl(sd_codep(i), 128, 0, cl), cl, sd_codehp(i));
        i = i + 1;
    }
    // model starts with every account missing: ch defaults to keccak("")
    i = 0;
    while i < SD_NA fuel SD_NA {
        st_cp32(sd_mrec(bufaddr(sd_mc), i) + 48, bufaddr(st_keb));
        st_cp32(sd_mrec(bufaddr(sd_mw), i) + 48, bufaddr(st_keb));
        i = i + 1;
    }
    let tops = 0;
    let reverts = 0;
    let aborts = 0;
    let compacts = 0;
    let prev = bufaddr(sd_tb) + 704;
    // seeds with bit 1 (and canary 5) run every block as a TL_PAR block
    // does for the slots table's overlay: a turn at the block's start, the
    // old table's entries moved a few at a time between ops, and a flush
    // now and then (store/state.tl st_q_turn, st_q_step, st_q_flush)
    let qmode = 0;
    if (sd_seed & 2) != 0 || st_canary == 5 {
        qmode = 1;
    }
    let blk = 0;
    while blk < blocks && blk < ST_LIST_MAX fuel ST_LIST_MAX {
        sd_block = blk;
        state_root(prev);
        if st_begin_one(blk + 1, prev) != IfRes.Ok {
            sd_mismatch(16);
        }
        if qmode == 1 {
            if sd_below(10) == 0 {
                st_q_flush();
            }
            st_q_turn();
        }
        sd_on = 0;
        sd_depth = 0;
        let n = 1;
        if maxops > 0 {
            n = wadd(1, sd_below(maxops));
        }
        let j = 0;
        while j < n && j < ST_LIST_MAX fuel ST_LIST_MAX {
            let r = sd_below(100);
            if r < 14 {
                sd_op(1);
            } else if r < 51 {
                sd_op(2);
            } else if r < 58 {
                sd_op(3);
            } else if r < 62 {
                sd_op(4);
            } else if r < 72 {
                if sd_depth < SD_DEPTH {
                    sd_cps[sd_depth] = state_checkpoint();
                    sd_cpm[sd_depth] = sd_on;
                    sd_depth = sd_depth + 1;
                }
            } else if r < 80 {
                if sd_depth > 0 && sd_depth <= SD_DEPTH {
                    sd_depth = sd_depth - 1;
                    state_revert(sd_cps[sd_depth]);
                    let on = sd_cpm[sd_depth];
                    if on > SD_OCAP {
                        exit(91);
                    }
                    sd_on = on;
                    sd_rebuild(on);
                    reverts = wadd(reverts, 1);
                }
            } else if r < 85 {
                if sd_depth > 0 {
                    sd_depth = sd_depth - 1;
                }
            } else if r < 95 {
                let ra = sd_below(SD_NA);
                let rs = sd_below(SD_NS);
                if ra >= SD_NA || rs >= SD_NS {
                    exit(91);
                }
                sd_read_check(bufaddr(sd_mw), ra, rs);
            } else {
                sd_root_check(bufaddr(sd_mw));
            }
            if qmode == 1 && sd_below(3) == 0 {
                st_q_step(wadd(1, sd_below(3)));
            }
            tops = wadd(tops, 1);
            j = j + 1;
        }
        let abort = 0;
        if sd_below(5) == 0 {
            abort = 1;
        }
        if abort == 0 || sd_below(2) == 0 {
            sd_root_check(bufaddr(sd_mw));
        }
        if abort == 1 {
            bk_state_abort();
            sd_copy(bufaddr(sd_mw), bufaddr(sd_mc), SD_MB);
            aborts = wadd(aborts, 1);
        } else {
            st_commit_one();
            sd_copy(bufaddr(sd_mc), bufaddr(sd_mw), SD_MB);
        }
        if sd_below(20) == 0 {
            st_compact();
            compacts = wadd(compacts, 1);
        }
        sd_full_check(bufaddr(sd_mc));
        blk = blk + 1;
    }
    sd_word(0);
    sd_kv(15, sd_seed);
    sd_kv(1, blocks);
    sd_kv(2, tops);
    sd_kv(20, reverts);
    sd_kv(21, aborts);
    sd_kv(23, compacts);
    sd_kv(24, sd_destroys);
    sd_kv(3, sd_roots);
    sd_kv(4, sd_reads);
    sd_kv(12, st_stats_accounts());
    sd_kv(13, st_stats_slots());
    sd_kv(6, st_canary);
    sd_kv(5, sd_bad);
    mv_put('\n');
    mv_flush();
    if sd_bad == 0 {
        return 0;
    }
    return 1;
}

// --- genesis ----------------------------------------------------------------

const SD_KB = 4194304;
var sd_kb: [u8; 4194304];   // a token's bytes: code
var sd_vb: [u8; 64];        // a root

// The current token as a 32-byte big-endian word at dst.
@span(dst, 32) fn sd_word32(dst: u64) -> u64 {
    let t = bufaddr(sd_tb) + 3072;
    let n = mv_unhex(t, 1024);
    if n > 32 {
        exit(6);
    }
    st_zero32(dst);
    rlp_copy(st_sl(dst, 32, 32 - n, n), st_sl(bufaddr(sd_tb), SD_T, 3072, n), n);
    return 0;
}

fn sd_genesis() -> u64 {
    let ab = bufaddr(sd_tb);
    mv_read_all();
    st_begin_any(0);
    let accts = 0;
    let slots = 0;
    let it = 0;
    while mv_pos < mv_len && it < ST_LIST_MAX fuel ST_LIST_MAX {
        it = it + 1;
        let n = mv_tok();
        if n == 0 {
            mv_eol();
        } else {
            let ts = mv_tok_s;
            if ts >= MV_IN {
                exit(10);
            }
            let c = mv_in[ts];
            if c == 'A' {
                mv_tok();
                if mv_unhex(ab, 32) != 20 {
                    exit(5);
                }
                mv_tok();
                sd_word32(ab + 32);
                let nonce = 0;
                let q = 24;
                while q < 32 fuel 8 {
                    nonce = (nonce << 8) | load8(ab + 32 + q);
                    q = q + 1;
                }
                mv_tok();
                sd_word32(ab + 64);
                mv_tok();
                let cl = mv_unhex(bufaddr(sd_kb), SD_KB);
                if cl > SD_KB {
                    exit(5);
                }
                bk_state_set_account(ab, nonce, ab + 64, bufaddr(st_keb));
                if cl > 0 {
                    bk_state_set_code(ab, st_sl(bufaddr(sd_kb), SD_KB, 0, cl), cl);
                }
                accts = wadd(accts, 1);
            } else if c == 'K' {
                mv_tok();
                sd_word32(ab + 128);
                mv_tok();
                sd_word32(ab + 160);
                bk_state_sstore(ab, ab + 128, ab + 160);
                slots = wadd(slots, 1);
            } else if c == 'R' {
                mv_tok();
                let wl = mv_unhex(bufaddr(sd_vb), 64);
                state_root(ab + 256);
                state_root_full(ab + 288);
                sd_roots = wadd(sd_roots, 2);
                if wl != 32 || st_eq(ab + 256, bufaddr(sd_vb), 32) == 0 {
                    sd_bad = wadd(sd_bad, 1);
                    sd_word(9);
                    mv_put(' ');
                    sd_word(17);
                    mv_put(' ');
                    mv_hexout(ab + 256, 32);
                    mv_put('\n');
                }
                if wl != 32 || st_eq(ab + 288, bufaddr(sd_vb), 32) == 0 {
                    sd_bad = wadd(sd_bad, 1);
                    sd_word(9);
                    mv_put(' ');
                    sd_word(22);
                    mv_put(' ');
                    mv_hexout(ab + 288, 32);
                    mv_put('\n');
                }
                st_commit_one();
            } else {
                exit(10);
            }
            mv_eol();
        }
    }
    sd_word(7);
    mv_put(' ');
    if sd_bad == 0 && sd_roots > 0 {
        sd_word(8);
    } else {
        sd_word(9);
    }
    sd_kv(12, accts);
    sd_kv(13, slots);
    sd_kv(3, sd_roots);
    sd_kv(5, sd_bad);
    mv_put('\n');
    mv_flush();
    if sd_bad == 0 && sd_roots > 0 {
        return 0;
    }
    return 1;
}

// --- perf -------------------------------------------------------------------

fn sd_perf() -> u64 {
    let nacc = sd_argnum(2, 10000);
    if nacc == 0 {
        nacc = 1;
    }
    let blocks = sd_argnum(3, 10);
    let dirty = sd_argnum(4, 1000);
    let full = sd_argnum(5, 0);
    store64(bufaddr(sd_rng), 0);
    kvr_seed(bufaddr(sd_rng), 7);
    let an = wadd(wmul(32, nacc), 32);
    let addrs = mpt_block(an, 0);
    let slot = bufaddr(sd_tb) + 64;
    let val = bufaddr(sd_tb) + 96;
    let bal = bufaddr(sd_tb) + 128;
    let out = bufaddr(sd_tb) + 160;
    st_begin_any(0);
    let i = 0;
    while i < nacc && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let ad = st_sl(addrs, an, wmul(32, i), 32);
        sd_rand(ad, 20);
        sd_val(bal);
        bk_state_set_account(ad, i, bal, bufaddr(st_keb));
        let s = 0;
        while s < 4 fuel 4 {
            st_zero32(slot);
            store8(slot + 31, s);
            sd_rand(val, 32);
            bk_state_sstore(ad, slot, val);
            s = s + 1;
        }
        i = i + 1;
    }
    state_root(out);
    st_commit_one();
    let b = 0;
    while b < blocks && b < ST_LIST_MAX fuel ST_LIST_MAX {
        st_begin_any(b + 1);
        let k = 0;
        while k < dirty && k < ST_LIST_MAX fuel ST_LIST_MAX {
            let a = st_sl(addrs, an, wmul(32, sd_below(nacc)), 32);  // nacc > 0 (sd_perf)
            if sd_below(4) == 0 {
                sd_val(bal);
                bk_state_set_account(a, k, bal, bufaddr(st_keb));
            } else {
                st_zero32(slot);
                store8(slot + 31, sd_below(8) & 255);
                sd_val(val);
                bk_state_sstore(a, slot, val);
            }
            k = k + 1;
        }
        if full == 1 {
            state_root_full(out);
        } else {
            state_root(out);
        }
        st_commit_one();
        b = b + 1;
    }
    sd_word(10);
    sd_kv(12, nacc);
    sd_kv(1, blocks);
    sd_kv(11, dirty);
    sd_kv(22, full);
    sd_kv(13, st_stats_slots());
    mv_put(' ');
    mv_hexout(out, 32);
    mv_put('\n');
    mv_flush();
    return 0;
}

// Tiny slabs: 8 accounts, 16 slots, 2 codes, 64 code bytes.
fn sd_slab() -> u64 {
    let a = bufaddr(sd_tb);
    let v = bufaddr(sd_tb) + 64;
    let k = bufaddr(sd_tb) + 128;
    st_zero32(v);
    store8(v + 31, 9);
    st_begin_any(1);
    let unav = 0;
    let i = 0;
    while i < 10 fuel 10 {
        st_zero32(a);
        store8(a, 1 + i);
        if bk_state_set_account(a, 1, v, bufaddr(st_keb)) == IfRes.Unavailable {
            unav = wadd(unav, 1);
        }
        i = i + 1;
    }
    if unav != 2 || st_stats_accounts() != 8 {
        sd_mismatch(25);
    }
    // the refused accounts read as missing
    st_zero32(a);
    store8(a, 10);
    bk_state_account(a, k, k + 32);
    if if_nonce != 0 || st_is_zero32(k) == 0 {
        sd_mismatch(25);
    }
    unav = 0;
    st_zero32(a);
    store8(a, 1);
    i = 0;
    while i < 20 fuel 20 {
        st_zero32(k);
        store8(k + 31, i);
        if bk_state_sstore(a, k, v) == IfRes.Unavailable {
            unav = wadd(unav, 1);
        }
        i = i + 1;
    }
    if unav != 4 || st_stats_slots() != 16 {
        sd_mismatch(25);
    }
    st_zero32(k);
    store8(k + 31, 19);
    bk_state_sload(a, k, v + 32);
    if st_is_zero32(v + 32) == 0 {
        sd_mismatch(25);
    }
    // code: 40 + 24 bytes fit, then the byte slab is full
    let c = bufaddr(sd_tb) + 1024;
    sd_rand(c, 128);
    if bk_state_set_code(a, st_sl(c, 128, 0, 40), 40) != IfRes.Ok || bk_state_set_code(a, st_sl(c, 128, 1, 24), 24) != IfRes.Ok {
        sd_mismatch(25);
    }
    let r1 = bk_state_set_code(a, st_sl(c, 128, 2, 8), 8);
    bk_state_account(a, k, k + 32);
    st_keccak256(st_sl(c, 128, 1, 24), 24, k + 64);
    if r1 != IfRes.Unavailable || st_eq(k + 32, k + 64, 32) == 0 {
        sd_mismatch(25);
    }
    // the state still works: root, commit, root = full root
    state_root(k);
    st_commit_one();
    state_root_full(k + 32);
    if st_eq(k, k + 32, 32) == 0 {
        sd_mismatch(17);
    }
    sd_word(25);
    sd_kv(12, st_stats_accounts());
    sd_kv(13, st_stats_slots());
    sd_kv(26, st_stats_full());
    sd_kv(5, sd_bad);
    mv_put('
');
    mv_flush();
    if sd_bad == 0 {
        return 0;
    }
    return 1;
}

fn main() -> u64 {
    let mode = 'd';
    if argc() > 1 {
        mv_argv(1);
        mode = mv_arg[0];
    }
    if mode == 's' {
        st_config(8, 16, 2, 64);
    }
    st_init();
    store64(bufaddr(sd_rng), 0);
    if mode == 's' {
        return sd_slab();
    }
    if mode == 'g' {
        return sd_genesis();
    }
    if mode == 'p' {
        return sd_perf();
    }
    return sd_dst();
}
