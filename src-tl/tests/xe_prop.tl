// xe_prop: the xe engine's parallel execution claim as a property test
// (src-tl/xe/xe_ref.tl's models on src-tl/xe/xe_adv.tl's blocks). Chains
// of 20 blocks from seeds 0x5eed0000 + i; each block's candidates (the
// generator's transactions plus those deferred before) are checked twice:
//
//   raw:   the candidates in the generator's order (general transactions
//          mixed in; a calm block's own transactions only) through the
//          verifier (xr_verify) with K shards for K in 1, 2, 3, 8:
//          (i)  when xr_par_block flags nothing, its digest (every state
//               cell, every receipt field) equals xr_seq_block's (and on
//               a flag the verifier's fallback gives the same digest);
//          (iv) the parallel model never accepts a transaction the
//               sequential run rejects: with no flag every transaction is
//               valid in both, and with flags every transaction before the
//               first flagged one has the sequential validity, status and
//               gas phase A computed;
//          (v)  the flags do not depend on K;
//          (iii) blocks the conservative checks flag although the
//               sequential run accepts every transaction are counted and
//               must occur.
//   built: xr_build's block (flagged transactions deferred, invalid ones
//          dropped) on the same state:
//          (ii) the parallel model flags nothing for any K, every
//               transaction is valid sequentially, and the digests match.
//          The chain then commits the sequential result.
//
//   xe_prop [BLOCKS [MUTANT]]   BLOCKS 2000 by default; MUTANT 1..4 breaks
//                               the parallel model (xe_ref.tl XR_M_*) and
//                               must make the run fail
//
// Prints a count summary; exits 1 on any mismatch (each printed with the
// chain's seed, block, K and transaction index), 2 when a case the test
// relies on never occurred.

const XP_PER = 20;                   // blocks per chain
const XP_ST_C = 0;                   // states: committed
const XP_ST_S = 1;                   //   the sequential result
const XP_ST_P = 2;                   //   the parallel result
const XP_ST_X = 3;                   //   the builder's scratch
const XP_B_RAW = 0;                  // blocks: the candidates as generated
const XP_B_OUT = 1;                  //   the built block
const XP_B_POOL = 2;                 //   the candidates
const XP_B_DEF = 3;                  //   deferred
const XP_R_S = 0;                    // result slots: sequential
const XP_R_P = 1;                    //   parallel
const XP_R_X = 2;                    //   the builder's

var xp_lab: [u8; 640] = "xe_prop blocks= mutant= raw: seq_all_valid= par_accept= flagged= flagged_seq_ok= built: txs= hot= general= deferred= dropped= multi_hot= flags: static= seen= old= fee= amt= zero_sender= zero_recipient= dup= evict= wrap= seq: valid= invalid= reverted= oog= evictions= slot_full= mints= burns= cases: MISMATCH chain= seed=0x block= K= tx= id= prop= mismatches= COVERAGE merge_underflow= checks= ";
const XP_LABN = 640;

var xp_mis: u64;                     // mismatches
var xp_prn: u64;                     // mismatches printed
var xp_chk: u64;                     // property checks made
var xp_c: [u64; 32];                 // counters, XP_N_*
var xp_fr: [u64; 12];                // flags by reason, the raw K = 1 runs
var xp_chain: u64;
var xp_seed: u64;
var xp_blk: u64;

const XP_N_BLOCKS = 0;
const XP_N_SEQV = 1;                 // raw blocks the sequential run accepts whole
const XP_N_PAROK = 2;                // raw blocks the parallel model accepts
const XP_N_FLAG = 3;                 // raw blocks it flags
const XP_N_FLAGOK = 4;               // ... although the sequential run accepts all (iii)
const XP_N_BTX = 5;                  // built transactions
const XP_N_BHOT = 6;                 //   in the parallel segment
const XP_N_BGEN = 7;                 //   in the serial segment
const XP_N_DEF = 8;
const XP_N_DROP = 9;
const XP_N_MULTI = 10;               // built blocks with 2+ parallel transactions
const XP_N_VALID = 11;               // sequential, raw blocks
const XP_N_INV = 12;

fn xp_inc(k: u64, v: u64) -> u64 {
    if k < 32 {
        xp_c[k] = wadd(xp_c[k], v);
    }
    return 0;
}

fn xp_get(k: u64) -> u64 {
    if k < 32 {
        return xp_c[k];
    }
    return 0;
}

// Word k of xp_lab.
fn xp_word(k: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < XP_LABN fuel XP_LABN {
        let ch = xp_lab[i];
        if ch == 0 {
            return 0;
        }
        if ch == ' ' {
            if w == k {
                return 0;
            }
            w = wadd(w, 1);
        } else if w == k {
            put(ch);
        }
        i = i + 1;
    }
    return 0;
}

// " word=value" (the word ends in '=').
fn xp_kv(k: u64, v: u64) -> u64 {
    put(' ');
    xp_word(k);
    put_num(v);
    return 0;
}

fn xp_hex(v: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        let d = (v >> (60 - 4 * i)) & 15;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
        i = i + 1;
    }
    return 0;
}

// The decimal at argument i, or d when absent or not a number.
fn xp_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let p = sys_argv(i);
    let v = 0;
    let k = 0;
    while k < 18 && k < sys_n fuel 18 {
        let c = load8(p + k);
        if c < '0' || c > '9' || v > 100000000000000 {
            return d;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

// A mismatch of property prop at transaction j (XR_MN: the block's state)
// of block b with nk shards.
fn xp_bad(prop: u64, b: u64, nk: u64, j: u64) -> u64 {
    xp_mis = wadd(xp_mis, 1);
    if xp_prn >= 12 {
        return 0;
    }
    xp_prn = wadd(xp_prn, 1);
    xp_word(36);
    xp_kv(43, prop);
    xp_kv(37, xp_chain);
    put(' ');
    xp_word(38);
    xp_hex(xp_seed);
    xp_kv(39, xp_blk);
    xp_kv(40, nk);
    xp_kv(41, j);
    if j < XR_MN {
        xp_kv(42, xr_f(b, j, XF_ID));
    }
    put('\n');
    flush();
    return 0;
}

fn xp_kof(i: u64) -> u64 {
    if i == 0 {
        return 1;
    }
    if i == 1 {
        return 2;
    }
    if i == 2 {
        return 3;
    }
    return 8;
}

// The first row of result slots XP_R_S and XP_R_P that differs, or XR_MN.
fn xp_first_diff(n: u64) -> u64 {
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let q = 0;
        while q < 4 fuel 4 {
            if xr_res(XP_R_S, j, q) != xr_res(XP_R_P, j, q) {
                return j;
            }
            q = q + 1;
        }
        j = j + 1;
    }
    return XR_MN;
}

// The first flagged position of the last xr_par_block, or XR_MN.
fn xp_first_flag() -> u64 {
    let j = 0;
    while j < xr_pn && j < XR_MN fuel XR_MN {
        if xr_pget(j) != 0 {
            return j;
        }
        j = j + 1;
    }
    return XR_MN;
}

// Phase A's status (q 0) or gas (q 1) of position j.
fn xp_phase_a(j: u64, q: u64) -> u64 {
    if j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    if q == 0 {
        return xr_ast[j];
    }
    return xr_agas[j];
}

// The raw candidates (block XP_B_RAW) on the committed state.
fn xp_raw(mutant: XrMut) -> u64 {
    let b = XP_B_RAW;
    let n = xr_len(b);
    xr_seq_block(XP_ST_C, XP_ST_S, b, XP_R_S);
    let ds = xr_digest(XP_ST_S, XP_R_S);
    let allv = 1;
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xr_res_v(XP_R_S, j) == 1 {
            xp_inc(XP_N_VALID, 1);
        } else {
            allv = 0;
            xp_inc(XP_N_INV, 1);
        }
        j = j + 1;
    }
    xp_inc(XP_N_SEQV, allv);
    let nf0 = 0;
    let ff0 = 0;
    let ki = 0;
    while ki < 4 fuel 4 {
        let nk = xp_kof(ki);
        let nf = xr_verify(XP_ST_C, XP_ST_P, b, nk, XP_R_P, mutant);
        let ff = xp_first_flag();
        xp_chk = wadd(xp_chk, 1);
        // the verifier's result is the block's: the sequential one
        if xr_digest(XP_ST_P, XP_R_P) != ds {
            xp_bad(1, b, nk, xp_first_diff(n));
        }
        if ki == 0 {
            nf0 = nf;
            ff0 = ff;
            if nf == 0 {
                xp_inc(XP_N_PAROK, 1);
            } else {
                xp_inc(XP_N_FLAG, 1);
                xp_inc(XP_N_FLAGOK, allv);
                let q = 0;
                while q < xr_pn && q < XR_MN fuel XR_MN {
                    let f = xr_pget(q);
                    if f < 12 {
                        xp_fr[f] = wadd(xp_fr[f], 1);
                    }
                    q = q + 1;
                }
            }
        } else if nf != nf0 || ff != ff0 {
            xp_bad(5, b, nk, ff);    // (v) flags depend on K
        }
        if nf == 0 {
            j = 0;
            while j < n && j < XR_MN fuel XR_MN {
                if xr_res_v(XP_R_P, j) == 1 && xr_res_v(XP_R_S, j) == 0 {
                    xp_bad(4, b, nk, j);
                }
                j = j + 1;
            }
        } else {
            // (iv) before the first flag, phase A's outcome is the
            // sequential one
            j = 0;
            while j < ff && j < XR_MN fuel XR_MN {
                if xr_res_v(XP_R_S, j) != 1 || xr_res(XP_R_S, j, 1) != xp_phase_a(j, 0) || xr_res(XP_R_S, j, 2) != xp_phase_a(j, 1) {
                    xp_bad(4, b, nk, j);
                }
                j = j + 1;
            }
        }
        ki = ki + 1;
    }
    return 0;
}

// The built block (XP_B_OUT) on the committed state; leaves its
// sequential result in XP_ST_S.
fn xp_built(mutant: XrMut) -> u64 {
    let b = XP_B_OUT;
    let n = xr_len(b);
    let seg = xr_segment(b);
    xp_inc(XP_N_BTX, n);
    xp_inc(XP_N_BHOT, seg);
    xp_inc(XP_N_BGEN, wsub(n, seg));
    if seg >= 2 {
        xp_inc(XP_N_MULTI, 1);
    }
    let ki = 0;
    while ki < 4 fuel 4 {
        let nk = xp_kof(ki);
        let nf = xr_par_block(XP_ST_C, XP_ST_P, b, nk, XP_R_P, mutant);
        xp_chk = wadd(xp_chk, 1);
        xr_seq_block(XP_ST_C, XP_ST_S, b, XP_R_S);
        if nf != 0 {
            xp_bad(2, b, nk, xp_first_flag());
        } else if xr_digest(XP_ST_P, XP_R_P) != xr_digest(XP_ST_S, XP_R_S) {
            xp_bad(2, b, nk, xp_first_diff(n));
        }
        let j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            if xr_res_v(XP_R_S, j) != 1 {
                xp_bad(2, b, nk, j);
            }
            j = j + 1;
        }
        ki = ki + 1;
    }
    return 0;
}

fn xp_summary(nb: u64, mutant: XrMut) -> u64 {
    xp_word(0);
    xp_kv(1, nb);
    xp_kv(2, mutant);
    xp_kv(47, xp_chk);
    xp_kv(44, xp_mis);
    put('\n');
    xp_word(3);
    xp_kv(4, xp_get(XP_N_SEQV));
    xp_kv(5, xp_get(XP_N_PAROK));
    xp_kv(6, xp_get(XP_N_FLAG));
    xp_kv(7, xp_get(XP_N_FLAGOK));
    put('\n');
    xp_word(8);
    xp_kv(9, xp_get(XP_N_BTX));
    xp_kv(10, xp_get(XP_N_BHOT));
    xp_kv(11, xp_get(XP_N_BGEN));
    xp_kv(12, xp_get(XP_N_DEF));
    xp_kv(13, xp_get(XP_N_DROP));
    xp_kv(14, xp_get(XP_N_MULTI));
    put('\n');
    xp_word(15);
    let f = 1;
    while f < XR_F_N fuel 12 {
        xp_kv(15 + f, xp_fr[f]);
        f = f + 1;
    }
    put('\n');
    xp_word(26);
    xp_kv(27, xp_get(XP_N_VALID));
    xp_kv(28, xp_get(XP_N_INV));
    xp_kv(29, xr_s_rev);
    xp_kv(30, xr_s_oog);
    xp_kv(31, xr_s_evict);
    xp_kv(32, xr_s_live);
    xp_kv(33, xr_s_mint);
    xp_kv(34, xr_s_burn);
    xp_kv(46, xr_merr);
    put('\n');
    xp_word(35);
    let c = 0;
    while c < XA_NC fuel XA_NC {
        put(' ');
        put_num(xa_cc[c]);
        c = c + 1;
    }
    put('\n');
    flush();
    return 0;
}

// The cases the properties need, each seen at least once: 0, or the
// number of the first missing one.
fn xp_coverage() -> u64 {
    if xp_get(XP_N_FLAGOK) == 0 {
        return 1;                    // (iii)
    }
    if xp_get(XP_N_PAROK) == 0 || xp_get(XP_N_MULTI) == 0 || xp_get(XP_N_DEF) == 0 || xp_get(XP_N_BGEN) == 0 {
        return 2;
    }
    if xr_s_evict == 0 || xr_s_live == 0 || xr_s_mint == 0 || xr_s_burn == 0 || xr_s_oog == 0 || xr_s_rev == 0 {
        return 3;
    }
    let f = 1;
    while f < XR_F_N fuel 12 {
        if xp_fr[f] == 0 {
            return 10 + f;
        }
        f = f + 1;
    }
    return 0;
}

fn main() -> u64 {
    let nb = xp_arg(1, 2000);
    let mutant = XrMut(xp_arg(2, 0));
    let done = 0;
    let chain = 0;
    while done < nb && chain < 100000000 fuel 100000000 {
        xp_chain = chain;
        xp_seed = wadd(0x5eed0000, chain);
        xa_world(xp_seed, XP_ST_C);
        xr_setlen(XP_B_POOL, 0);
        let blk = 0;
        while blk < XP_PER && done < nb fuel XP_PER {
            xp_blk = blk;
            xa_env();
            let j = xr_len(XP_B_POOL);
            xa_block(XP_B_POOL);
            // the raw candidates: all of them, or a calm block's own
            xr_setlen(XP_B_RAW, 0);
            let m = xr_len(XP_B_POOL);
            if xa_calm == 0 {
                j = 0;
            }
            while j < m && j < XR_MN fuel XR_MN {
                xr_append(XP_B_RAW, XP_B_POOL, j);
                j = j + 1;
            }
            xp_raw(mutant);
            // the built block, then the chain moves on
            let nd = xr_build(XP_ST_C, XP_ST_X, XP_B_POOL, XP_B_OUT, XP_B_DEF, 3, XP_R_X, mutant);
            xp_inc(XP_N_DEF, nd);
            xp_inc(XP_N_DROP, xr_bdrop);
            xp_built(mutant);
            xr_copy(XP_ST_C, XP_ST_S);
            xr_setlen(XP_B_POOL, 0);
            let md = xr_len(XP_B_DEF);
            j = 0;
            while j < md && j < XR_MN fuel XR_MN {
                xr_append(XP_B_POOL, XP_B_DEF, j);
                j = j + 1;
            }
            xp_inc(XP_N_BLOCKS, 1);
            done = done + 1;
            blk = blk + 1;
        }
        chain = chain + 1;
    }
    xp_summary(nb, mutant);
    if xp_mis != 0 {
        return 1;
    }
    let cv = xp_coverage();
    if cv != 0 && nb >= 2000 {
        xp_word(45);
        put(' ');
        put_num(cv);
        put('\n');
        flush();
        return 2;
    }
    return 0;
}
