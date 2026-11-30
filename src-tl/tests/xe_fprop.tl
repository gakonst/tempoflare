// xe_fprop: footprint scheduling as a property test (src-tl/xe/xe_ref.tl
// xr_fp_block and xr_fp_build on src-tl/xe/xe_adv.tl's blocks with its
// general ops on, xa_fp = 1). Chains of 20 blocks from seeds 0xf00d0000 + i;
// odd chains give zone portal ops a declared footprint (xr_fdecl), even
// ones leave them unknown. Each block's candidates are checked twice:
//
//   raw:   the candidates in the generator's order, their leading hot
//          transactions and footprinted ops as the segment, for K in 1, 2,
//          3, 8: with no flag the digest (every state cell, the general
//          ops' cells, every receipt field) equals xr_seq_block's (1), and
//          the flags do not depend on K (5);
//   built: xr_fp_build's block (hot transactions and the general ops it
//          admits as the segment, the rest serial; flagged hot ones
//          deferred, flagged general ones moved to the serial part): for
//          every K nothing is flagged and the digest equals xr_seq_block's
//          (2), and every transaction is valid sequentially (3).
//          The chain then commits the sequential result.
//
//   xe_fprop [BLOCKS [MUTANT]]   BLOCKS 2000 by default; MUTANT 1..5 breaks
//                                the scheduler (xe_ref.tl XR_FM_*) and must
//                                make the run fail
//
// Prints counts: general ops admitted to the segment by kind, kept serial
// by reason (the builder's flags), raw blocks accepted; exits 1 on a
// mismatch, 2 when a case the test relies on never occurred.

const XQ_PER = 20;
const XQ_ST_C = 0;
const XQ_ST_S = 1;
const XQ_ST_P = 2;
const XQ_ST_X = 3;
const XQ_B_RAW = 0;
const XQ_B_OUT = 1;
const XQ_B_POOL = 2;
const XQ_B_DEF = 3;
const XQ_R_S = 0;
const XQ_R_P = 1;
const XQ_R_X = 2;

var xq_lab: [u8; 768] = "xe_fprop blocks= mutant= checks= mismatches= admitted: mint= burn= setcap= open= zdep= zwd= role= total= blocks_mixed= serial: unknown= exact= order= read_written= window= zero= static= fee= raw: accepted= accepted_general= flagged= built: txs= hot= general_segment= general_serial= deferred= dropped= cases: MISMATCH prop= chain= seed=0x block= K= tx= kind= COVERAGE merge_underflow= ";
const XQ_LABN = 768;

var xq_mis: u64;
var xq_prn: u64;
var xq_chk: u64;
var xq_adm: [u64; 16];               // admitted general ops by kind
// The loops over xq_adm count kinds from XrKind.Mint as plain numbers.
const XQ_K0 = XrKind.Mint;
// The loop over xf_why counts the scheduler's reasons from XrWhy.GStat as plain numbers.
const XQ_G0 = XrWhy.GStat;
var xq_c: [u64; 16];
var xq_chain: u64;
var xq_seed: u64;
var xq_blk: u64;

const XQ_N_MIXED = 0;                // built blocks with hot and general positions in the segment
const XQ_N_RAWOK = 1;
const XQ_N_RAWG = 2;                 // ... with a general op in the segment
const XQ_N_RAWF = 3;
const XQ_N_TX = 4;
const XQ_N_HOT = 5;
const XQ_N_GSEG = 6;
const XQ_N_GSER = 7;
const XQ_N_DEF = 8;
const XQ_N_DROP = 9;

fn xq_inc(k: u64, v: u64) -> u64 {
    if k < 16 {
        xq_c[k] = wadd(xq_c[k], v);
    }
    return 0;
}

fn xq_get(k: u64) -> u64 {
    if k < 16 {
        return xq_c[k];
    }
    return 0;
}

fn xq_word(k: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < XQ_LABN fuel XQ_LABN {
        let ch = xq_lab[i];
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

fn xq_kv(k: u64, v: u64) -> u64 {
    put(' ');
    xq_word(k);
    put_num(v);
    return 0;
}

fn xq_hex(v: u64) -> u64 {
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

fn xq_arg(i: u64, d: u64) -> u64 {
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

fn xq_bad(prop: u64, b: u64, nk: u64, j: u64) -> u64 {
    xq_mis = wadd(xq_mis, 1);
    if xq_prn >= 12 {
        return 0;
    }
    xq_prn = wadd(xq_prn, 1);
    xq_word(36);
    xq_kv(37, prop);
    xq_kv(38, xq_chain);
    put(' ');
    xq_word(39);
    xq_hex(xq_seed);
    xq_kv(40, xq_blk);
    xq_kv(41, nk);
    xq_kv(42, j);
    if j < XR_MN {
        xq_kv(43, xr_f(b, j, XF_KIND));
    }
    put('\n');
    flush();
    return 0;
}

fn xq_kof(i: u64) -> u64 {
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

fn xq_first_diff(n: u64) -> u64 {
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let q = 0;
        while q < 4 fuel 4 {
            if xr_res(XQ_R_S, j, q) != xr_res(XQ_R_P, j, q) {
                return j;
            }
            q = q + 1;
        }
        j = j + 1;
    }
    return XR_MN;
}

fn xq_first_flag() -> u64 {
    let j = 0;
    while j < xr_pn && j < XR_MN fuel XR_MN {
        if xr_pget(j) != 0 {
            return j;
        }
        j = j + 1;
    }
    return XR_MN;
}

// General positions below n of block b.
fn xq_ngen(b: u64, n: u64) -> u64 {
    let g = 0;
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xr_f(b, j, XF_KIND) != XrKind.Hot {
            g = wadd(g, 1);
        }
        j = j + 1;
    }
    return g;
}

fn xq_raw(mutant: XrFMut) -> u64 {
    let b = XQ_B_RAW;
    let n = xr_len(b);
    xr_seq_block(XQ_ST_C, XQ_ST_S, b, XQ_R_S);
    let ds = xr_fdigest(XQ_ST_S, XQ_R_S);
    let seg = xr_fp_prefix(b);
    let nf0 = 0;
    let ff0 = 0;
    let ki = 0;
    while ki < 4 fuel 4 {
        let nk = xq_kof(ki);
        let nf = xr_fp_block(XQ_ST_C, XQ_ST_P, b, seg, nk, XQ_R_P, mutant);
        let ff = xq_first_flag();
        xq_chk = wadd(xq_chk, 1);
        if nf == 0 && xr_fdigest(XQ_ST_P, XQ_R_P) != ds {
            xq_bad(1, b, nk, xq_first_diff(n));
        }
        if ki == 0 {
            nf0 = nf;
            ff0 = ff;
            if nf == 0 {
                xq_inc(XQ_N_RAWOK, 1);
                if xq_ngen(b, seg) != 0 {
                    xq_inc(XQ_N_RAWG, 1);
                }
            } else {
                xq_inc(XQ_N_RAWF, 1);
            }
        } else if nf != nf0 || ff != ff0 {
            xq_bad(5, b, nk, ff);
        }
        ki = ki + 1;
    }
    return 0;
}

// The built block; leaves its sequential result in XQ_ST_S.
fn xq_built(mutant: XrFMut) -> u64 {
    let b = XQ_B_OUT;
    let n = xr_len(b);
    let seg = xf_seg;
    if seg > n {
        rt_fatal(XR_BAD);
        return 0;
    }
    let ng = xq_ngen(b, seg);
    xq_inc(XQ_N_TX, n);
    xq_inc(XQ_N_HOT, wsub(seg, ng));
    xq_inc(XQ_N_GSEG, ng);
    xq_inc(XQ_N_GSER, n - seg);
    if ng != 0 && ng != seg {
        xq_inc(XQ_N_MIXED, 1);
    }
    let j = 0;
    while j < seg && j < XR_MN fuel XR_MN {
        let kind = xr_f(b, j, XF_KIND);
        if kind != XrKind.Hot && kind < 16 {
            xq_adm[kind] = wadd(xq_adm[kind], 1);
        }
        j = j + 1;
    }
    xr_seq_block(XQ_ST_C, XQ_ST_S, b, XQ_R_S);
    let ds = xr_fdigest(XQ_ST_S, XQ_R_S);
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xr_res_v(XQ_R_S, j) != 1 {
            xq_bad(3, b, 0, j);
        }
        j = j + 1;
    }
    let ki = 0;
    while ki < 4 fuel 4 {
        let nk = xq_kof(ki);
        let nf = xr_fp_block(XQ_ST_C, XQ_ST_P, b, seg, nk, XQ_R_P, mutant);
        xq_chk = wadd(xq_chk, 1);
        if nf != 0 {
            xq_bad(2, b, nk, xq_first_flag());
        } else if xr_fdigest(XQ_ST_P, XQ_R_P) != ds {
            xq_bad(2, b, nk, xq_first_diff(n));
        }
        ki = ki + 1;
    }
    return 0;
}

fn xq_summary(nb: u64, mutant: XrFMut) -> u64 {
    xq_word(0);
    xq_kv(1, nb);
    xq_kv(2, mutant);
    xq_kv(3, xq_chk);
    xq_kv(4, xq_mis);
    xq_kv(45, xr_merr);
    put('\n');
    xq_word(5);
    let tot = 0;
    let k = XQ_K0;
    while k <= XrKind.Role fuel 8 {
        xq_kv(wadd(6, wsub(k, XrKind.Mint)), xq_adm[k]);
        tot = wadd(tot, xq_adm[k]);
        k = k + 1;
    }
    xq_kv(13, tot);
    xq_kv(14, xq_get(XQ_N_MIXED));
    put('\n');
    xq_word(15);
    xq_kv(16, xf_why[XrWhy.GUnk]);
    xq_kv(17, xf_why[XrWhy.GExact]);
    xq_kv(18, xf_why[XrWhy.GOrder]);
    xq_kv(19, xf_why[XrWhy.GReadW]);
    xq_kv(20, xf_why[XrWhy.GWin]);
    xq_kv(21, xf_why[XrWhy.GZero]);
    xq_kv(22, xf_why[XrWhy.GStat]);
    xq_kv(23, xf_why[XrWhy.GFee]);
    put('\n');
    xq_word(24);
    xq_kv(25, xq_get(XQ_N_RAWOK));
    xq_kv(26, xq_get(XQ_N_RAWG));
    xq_kv(27, xq_get(XQ_N_RAWF));
    put('\n');
    xq_word(28);
    xq_kv(29, xq_get(XQ_N_TX));
    xq_kv(30, xq_get(XQ_N_HOT));
    xq_kv(31, xq_get(XQ_N_GSEG));
    xq_kv(32, xq_get(XQ_N_GSER));
    xq_kv(33, xq_get(XQ_N_DEF));
    xq_kv(34, xq_get(XQ_N_DROP));
    put('\n');
    xq_word(35);
    let c = 0;
    while c < XA_FNC fuel XA_FNC {
        put(' ');
        put_num(xa_fcc[c]);
        c = c + 1;
    }
    put('\n');
    flush();
    return 0;
}

// 0, or the first missing case.
fn xq_coverage() -> u64 {
    let k = XQ_K0;
    while k <= XrKind.Role fuel 8 {
        if xq_adm[k] == 0 {
            return k;
        }
        k = k + 1;
    }
    if xq_get(XQ_N_MIXED) == 0 || xq_get(XQ_N_RAWG) == 0 || xq_get(XQ_N_DEF) == 0 {
        return 20;
    }
    let f = XQ_G0;
    while f < XR_FG_N fuel 8 {
        if xf_why[f] == 0 && f != XrWhy.GFee {
            return wadd(30, f);
        }
        f = f + 1;
    }
    return 0;
}

fn main() -> u64 {
    let nb = xq_arg(1, 2000);
    let mutant = XrFMut(xq_arg(2, 0));
    xr_xon = 1;
    xa_fp = 1;
    let done = 0;
    let chain = 0;
    while done < nb && chain < 100000000 fuel 100000000 {
        xq_chain = chain;
        xq_seed = wadd(0xf00d0000, chain);
        xr_fdecl = chain % 2;
        xa_world(xq_seed, XQ_ST_C);
        xr_setlen(XQ_B_POOL, 0);
        let blk = 0;
        while blk < XQ_PER && done < nb fuel XQ_PER {
            xq_blk = blk;
            xa_env();
            let j = xr_len(XQ_B_POOL);
            xa_block(XQ_B_POOL);
            xr_setlen(XQ_B_RAW, 0);
            let m = xr_len(XQ_B_POOL);
            if xa_calm == 0 {
                j = 0;
            }
            while j < m && j < XR_MN fuel XR_MN {
                xr_append(XQ_B_RAW, XQ_B_POOL, j);
                j = j + 1;
            }
            xq_raw(mutant);
            xr_fp_build(XQ_ST_C, XQ_ST_X, XQ_B_POOL, XQ_B_OUT, XQ_B_DEF, 3, XQ_R_X, mutant);
            xq_inc(XQ_N_DEF, xf_bdef);
            xq_inc(XQ_N_DROP, xf_bdrop);
            xq_built(mutant);
            xr_copy(XQ_ST_C, XQ_ST_S);
            xr_setlen(XQ_B_POOL, 0);
            let md = xr_len(XQ_B_DEF);
            j = 0;
            while j < md && j < XR_MN fuel XR_MN {
                xr_append(XQ_B_POOL, XQ_B_DEF, j);
                j = j + 1;
            }
            done = done + 1;
            blk = blk + 1;
        }
        chain = chain + 1;
    }
    xq_summary(nb, mutant);
    if xq_mis != 0 {
        return 1;
    }
    let cv = xq_coverage();
    if cv != 0 && nb >= 2000 {
        xq_word(44);
        put(' ');
        put_num(cv);
        put('\n');
        flush();
        return 2;
    }
    return 0;
}
