// tempolang::prover (src/prover.rs) in tl0: Fourier-Motzkin infeasible()
// and prove_nonneg() over fixed tables, no heap. Build after rt.tl, u256.tl
// and num.tl. A linear form c + sum(a[i] * x_i) is a row of 65 I512 slots
// (c, then a[0..64]) in num.tl's pool: two tables of MAX_ROWS rows (the
// current rows and the next round's), and a scratch row. Each answer is
// "proved" (1) only when the Rust prover proves it too: the same variable
// choice, row order, integer tightening, duplicate dropping, overflow and
// MAX_ROWS cut-offs. Tested by tests/selfhost_prover.rs through
// src-tl/drivers/prover.tl.
//
// Scaling (lang2 feature i): callers load rows LW wide; infeasible() first
// compacts them to the columns in use (p_nv columns, rows p_lw = p_nv + 1
// wide, kept in their original order), then sets aside "bound-only"
// variables: a variable all of whose rows mention no other variable and
// whose every pair of opposite rows combines to a non-negative constant.
// Rust eliminates such a variable in some round without changing any other
// row, so its rows only count towards MAX_ROWS while it is alive; the
// rounds replay Rust's choice (fewest new rows, then the lowest original
// index) among the remaining columns and the set-aside variables to keep
// that count, and the answer is the same as with every row present.

const MAX_VARS = 64;
const MAX_ROWS = 4096;
const LW = 65;
const LW8 = 520;
const TABLE = 266240;
// The scratch row, after both tables.
const P_ROW = 532480;
const HS = 8192;
const HS_MASK = 8191;

// Duplicate filter for one round's new rows: row index + 1, 0 when empty.
@range(MAX_ROWS) var p_hs: [u64; HS];
// gcd operands and result, 128-bit as lo/hi.
var ga_lo: u64;
var ga_hi: u64;
var gb_lo: u64;
var gb_hi: u64;
// 1 while infeasible() works on compacted rows p_lw wide (p_nv columns).
var p_cmp: u64;
@range(LW) var p_lw: u64;
@range(MAX_VARS) var p_nv: u64;
// The original column of each compacted column.
var p_col: [u64; MAX_VARS];
var p_keep: [u64; MAX_VARS];
// Set-aside variables: Rust's cost pos * neg, original column, row count,
// 1 while Rust has not eliminated it yet.
var ph_cost: [u64; MAX_VARS];
var ph_col: [u64; MAX_VARS];
var ph_rows: [u64; MAX_VARS];
var ph_alive: [u64; MAX_VARS];
@capacity(MAX_VARS, fatal) var n_ph: u64;
// The alive set-aside variables' rows: each row mentions one of them at
// most, so at most the n <= MAX_ROWS rows set aside.
@range(MAX_ROWS) var ph_live_rows: u64;
// The rounds keep rows in a bump arena over both tables (and the scratch
// row's slots): p_cl lists the current rows' first slots, p_nl the next
// round's; a kept row is not copied. Rows are listed in increasing slot
// order, so sliding them down to the start (p_gc) is safe.
@range(P_ROW) var p_cl: [u64; MAX_ROWS];
@range(P_ROW) var p_nl: [u64; MAX_ROWS];


// The duplicate filter's used slots, cleared after each round.
var p_hu: [u64; MAX_ROWS];
@capacity(MAX_ROWS, drop) var p_nh: u64;
// 1 once an input outgrew the tables: rows past MAX_ROWS given to
// infeasible() or prove_nonneg(), or a row a caller would load past them
// (check.tl copy_to_row sets it). Such a call answers 0 (not proved)
// without reading or writing the tables, and the caller (check.tl) reports
// it as a limit and clears it. Inputs within the tables bound the rest: a
// round lists at most MAX_ROWS rows in p_cl, p_nl and p_hu (the new-row
// cut-off), and HS > MAX_ROWS leaves p_hs an empty slot for every probe.
var p_over: u64;

// The first slot of row r of table t: below P_ROW, so the row (at most
// LW wide) ends inside the pool.
@pre(t < 2 && r < MAX_ROWS) @ensures(result < P_ROW) @total fn p_row(t: u64, r: u64) -> u64 {
    if p_cmp {
        return t * TABLE + r * p_lw;
    }
    return t * TABLE + r * LW;
}

// Row helpers take a row's first slot b <= P_ROW (a p_row result, a
// p_cl or p_nl entry, the bump pointer or the scratch row), so its LW
// slots lie in the pool below the temporaries.

// Zero a full-width (LW) row: callers load rows before infeasible().
@pre(b <= P_ROW) @total fn p_zero_row(b: u64) -> u64 {
    let e = 0;
    while e < LW fuel LW {
        i_zero(b + e);
        e = e + 1;
    }
    return 0;
}

@pre(d <= P_ROW && a <= P_ROW) @total fn p_copy_row(d: u64, a: u64) -> u64 {
    let e = 0;
    while e < p_lw fuel LW {
        i_copy(d + e, a + e);
        e = e + 1;
    }
    return 0;
}

@pre(b <= P_ROW) @total fn p_is_constant(b: u64) -> u64 {
    let i = 0;
    while i < p_nv fuel MAX_VARS {
        if !i_is_zero(b + 1 + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn p_shr_a() -> u64 {
    ga_lo = (ga_lo >> 1) | (ga_hi << 63);
    ga_hi = ga_hi >> 1;
    return 0;
}

@total fn p_shr_b() -> u64 {
    gb_lo = (gb_lo >> 1) | (gb_hi << 63);
    gb_hi = gb_hi >> 1;
    return 0;
}

// ga = gcd(ga, gb) for nonzero 128-bit ga, gb: Euclid when both fit a
// u64, else binary gcd.
@total fn p_gcd() -> u64 {
    if ga_hi == 0 && gb_hi == 0 {
        let it = 0;
        while gb_lo != 0 && it < 200 fuel 200 {
            let t = ga_lo % gb_lo;
            ga_lo = gb_lo;
            gb_lo = t;
            it = it + 1;
        }
        if gb_lo != 0 {
            rt_fatal(1);
        }
        return 0;
    }
    let shift = 0;
    while ((ga_lo | gb_lo) & 1) == 0 && shift < 128 fuel 128 {
        p_shr_a();
        p_shr_b();
        shift = shift + 1;
    }
    let sa = 0;
    while (ga_lo & 1) == 0 && sa < 128 fuel 128 {
        p_shr_a();
        sa = sa + 1;
    }
    if (ga_lo & 1) == 0 {
        rt_fatal(1);
    }
    let it = 0;
    while (gb_lo != 0 || gb_hi != 0) && it < 1000 fuel 1000 {
        let sb = 0;
        while (gb_lo & 1) == 0 && sb < 128 fuel 128 {
            p_shr_b();
            sb = sb + 1;
        }
        if (gb_lo & 1) == 0 {
            rt_fatal(1);
        }
        it = it + 1;
        if ga_hi > gb_hi || (ga_hi == gb_hi && ga_lo > gb_lo) {
            let t = ga_lo;
            ga_lo = gb_lo;
            gb_lo = t;
            t = ga_hi;
            ga_hi = gb_hi;
            gb_hi = t;
        }
        let lo = sub64(gb_lo, ga_lo, 0);
        gb_hi = sub64(gb_hi, ga_hi, u_carry);
        gb_lo = lo;
    }
    while shift > 0 fuel 128 {
        ga_hi = (ga_hi << 1) | (ga_lo >> 63);
        ga_lo = ga_lo << 1;
        shift = shift - 1;
    }
    return 0;
}

// tighten: divide row b by the gcd of its coefficients and floor the
// constant, when every coefficient fits an i128 and 1 < gcd < 2^64.
// Zero coefficients (dropped columns) change nothing.
@pre(b <= P_ROW) @total fn p_tighten(b: u64) -> u64 {
    ga_lo = 0;
    ga_hi = 0;
    let i = 0;
    while i < p_nv fuel MAX_VARS {
        let s = b + 1 + i;
        if !i_fits128(s) {
            return 0;
        }
        let lo = w[s * 8];
        let hi = w[s * 8 + 1];
        if hi >> 63 {
            let nl = sub64(0, lo, 0);
            hi = sub64(0, hi, u_carry);
            lo = nl;
        }
        if lo != 0 || hi != 0 {
            if ga_lo == 0 && ga_hi == 0 {
                ga_lo = lo;
                ga_hi = hi;
            } else {
                gb_lo = lo;
                gb_hi = hi;
                p_gcd();
            }
        }
        i = i + 1;
    }
    if ga_hi != 0 || ga_lo <= 1 {
        return 0;
    }
    let g = ga_lo;
    i = 0;
    while i < p_nv fuel MAX_VARS {
        if !i_is_zero(b + 1 + i) {
            i_div_floor(b + 1 + i, b + 1 + i, g);
        }
        i = i + 1;
    }
    i_div_floor(b, b, g);
    return 1;
}

// Row d = p * -n.a[v] + n * p.a[v]; 1 on overflow. A zero factor makes a
// zero term, which neither overflows nor changes the sum.
@pre(d <= P_ROW && pb <= P_ROW && nb <= P_ROW && v < MAX_VARS) fn p_combine(d: u64, pb: u64, nb: u64, v: u64) -> u64 {
    if i_neg(I_T4, nb + 1 + v) {
        return 1;
    }
    let e = 0;
    while e < p_lw fuel LW {
        let zx = i_is_zero(pb + e);
        let zy = i_is_zero(nb + e);
        if zx {
            if zy {
                i_zero(d + e);
            } else if i_mul(d + e, nb + e, pb + 1 + v) {
                return 1;
            }
        } else if zy {
            if i_mul(d + e, pb + e, I_T4) {
                return 1;
            }
        } else {
            if i_mul(d + e, pb + e, I_T4) {
                return 1;
            }
            if i_mul(I_T5, nb + e, pb + 1 + v) {
                return 1;
            }
            if i_add(d + e, d + e, I_T5) {
                return 1;
            }
        }
        e = e + 1;
    }
    return 0;
}

@pre(b <= P_ROW) @ensures(result < HS) @total fn p_hash(b: u64) -> u64 {
    let h = 0;
    let j = 0;
    let n = p_lw * 8;
    while j < n fuel LW8 {
        let ix = b * 8 + j;
        h = (((h << 5) & U64_MAX) | (h >> 59)) ^ w[ix];
        j = j + 1;
    }
    return h & HS_MASK;
}

@pre(a <= P_ROW && b <= P_ROW) @total fn p_row_eq(a: u64, b: u64) -> u64 {
    let j = 0;
    let n = p_lw * 8;
    while j < n fuel LW8 {
        let ia = a * 8 + j;
        let ib = b * 8 + j;
        if w[ia] != w[ib] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// Record row b as next row n unless an equal new row is there: 1 if it is
// new (HashSet::insert). A new row at n >= MAX_ROWS, or with p_hu full
// (p_nh counts this round's new rows, so p_nh <= n), is past the caller's
// new-row cut-off, which answers 0 at once: it is not recorded.
@pre(b <= P_ROW) fn p_insert(b: u64, n: u64) -> u64 {
    let h = p_hash(b);
    let probes = 0;
    while probes < HS && p_hs[h] != 0 fuel HS {
        let hv = p_hs[h];
        if hv == 0 {
            rt_fatal(1);
        }
        if p_row_eq(p_nl[hv - 1], b) {
            return 0;
        }
        h = (h + 1) & HS_MASK;
        probes = probes + 1;
    }
    if probes >= HS {
        rt_fatal(1);
    }
    if n >= MAX_ROWS || p_nh >= MAX_ROWS {
        return 1;
    }
    p_hs[h] = n + 1;
    p_hu[p_nh] = h;
    p_nh = p_nh + 1;
    return 1;
}

@total fn p_clear_hs() -> u64 {
    let i = 0;
    while i < p_nh fuel MAX_ROWS {
        p_hs[p_hu[i]] = 0;
        i = i + 1;
    }
    p_nh = 0;
    return 0;
}

// Rewrite rows 0..n of table 0 from old width ow (old column c at slot
// 1 + c) to the columns k with p_keep[k], in order, p_lw wide; rows with a
// nonzero dropped column whose p_keep is 2 are removed. Returns the new
// row count. In place: every slot moves down, never up.
@pre(n <= MAX_ROWS && ow <= LW && onv <= MAX_VARS) @ensures(result <= MAX_ROWS) fn p_repack(n: u64, ow: u64, onv: u64) -> u64 {
    let nw = 1;
    let k = 0;
    while k < onv fuel MAX_VARS {
        if p_keep[k] == 1 && nw <= MAX_VARS {
            nw = nw + 1;
        }
        k = k + 1;
    }
    if nw > LW || nw < 1 {
        rt_fatal(1);
    }
    let m = 0;
    let r = 0;
    while r < n fuel MAX_ROWS {
        let a = r * ow;
        let drop = 0;
        k = 0;
        while k < onv fuel MAX_VARS {
            if p_keep[k] == 2 && !i_is_zero(a + 1 + k) {
                drop = 1;
                break;
            }
            k = k + 1;
        }
        if !drop && m < MAX_ROWS {
            let d = m * nw;
            i_copy(d, a);
            let j = 1;
            k = 0;
            while k < onv fuel MAX_VARS {
                if p_keep[k] == 1 && j <= MAX_VARS {
                    i_copy(d + j, a + 1 + k);
                    j = j + 1;
                }
                k = k + 1;
            }
            m = m + 1;
        }
        r = r + 1;
    }
    p_lw = nw;
    p_nv = nw - 1;
    return m;
}

// Compact rows 0..n of table 0 (LW wide) to the columns in use.
@pre(n <= MAX_ROWS) fn p_compact(n: u64) -> u64 {
    let k = 0;
    while k < MAX_VARS fuel MAX_VARS {
        p_keep[k] = 0;
        k = k + 1;
    }
    let r = 0;
    while r < n fuel MAX_ROWS {
        let b = r * LW;
        k = 0;
        while k < MAX_VARS fuel MAX_VARS {
            if !p_keep[k] && !i_is_zero(b + 1 + k) {
                p_keep[k] = 1;
            }
            k = k + 1;
        }
        r = r + 1;
    }
    let j = 0;
    k = 0;
    while k < MAX_VARS fuel MAX_VARS {
        if p_keep[k] {
            if j >= MAX_VARS {
                rt_fatal(1);
            }
            p_col[j] = k;
            j = j + 1;
        }
        k = k + 1;
    }
    p_repack(n, LW, MAX_VARS);
    p_cmp = 1;
    return 0;
}

// Set aside the bound-only variables of rows 0..n (compacted, tightened):
// returns the new row count.
@pre(n <= MAX_ROWS) @ensures(result <= MAX_ROWS) @total fn p_set_aside(n: u64) -> u64 {
    n_ph = 0;
    ph_live_rows = 0;
    let any = 0;
    let u = 0;
    while u < p_nv fuel MAX_VARS {
        p_keep[u] = 1;
        let pos = 0;
        let neg = 0;
        let ok = 1;
        let r = 0;
        while r < n && r < MAX_ROWS && ok fuel MAX_ROWS {
            let b = p_row(0, r);
            if !i_is_zero(b + 1 + u) {
                let k = 0;
                while k < p_nv fuel MAX_VARS {
                    if k != u && !i_is_zero(b + 1 + k) {
                        ok = 0;
                        break;
                    }
                    k = k + 1;
                }
                if i_is_neg(b + 1 + u) {
                    if neg <= r {
                        neg = neg + 1;
                    }
                } else if pos <= r {
                    pos = pos + 1;
                }
            }
            r = r + 1;
        }
        if ok && pos + neg != 0 {
            let p = 0;
            while p < n && ok fuel MAX_ROWS {
                let pb = p_row(0, p);
                if i_is_pos(pb + 1 + u) {
                    let q = 0;
                    while q < n && ok fuel MAX_ROWS {
                        let nb = p_row(0, q);
                        if i_is_neg(nb + 1 + u) {
                            if p_combine(P_ROW, pb, nb, u) {
                                ok = 0;
                            } else {
                                p_tighten(P_ROW);
                                if !p_is_constant(P_ROW) || i_is_neg(P_ROW) {
                                    ok = 0;
                                }
                            }
                        }
                        q = q + 1;
                    }
                }
                p = p + 1;
            }
            if ok {
                p_keep[u] = 2;
                if n_ph >= MAX_VARS {
                    rt_fatal(1);
                }
                ph_cost[n_ph] = pos * neg;
                ph_col[n_ph] = p_col[u];
                ph_rows[n_ph] = pos + neg;
                ph_alive[n_ph] = 1;
                let lr = ph_live_rows + pos + neg;
                if lr > MAX_ROWS {
                    rt_fatal(1);
                }
                ph_live_rows = lr;
                n_ph = n_ph + 1;
                any = 1;
            }
        }
        u = u + 1;
    }
    if !any {
        return n;
    }
    let j = 0;
    u = 0;
    while u < p_nv fuel MAX_VARS {
        if p_keep[u] == 1 {
            if j >= MAX_VARS || u >= MAX_VARS {
                rt_fatal(1);
            }
            p_col[j] = p_col[u];
            j = j + 1;
        }
        u = u + 1;
    }
    return p_repack(n, p_lw, p_nv);
}

// Rust eliminates, before column v of cost c, every alive set-aside
// variable of lower (cost, original column).
@pre(v < MAX_VARS) @total fn p_retire(c: u64, v: u64) -> u64 {
    let i = 0;
    while i < n_ph fuel MAX_VARS {
        if ph_alive[i] && (ph_cost[i] < c || (ph_cost[i] == c && ph_col[i] < p_col[v])) {
            ph_alive[i] = 0;
            let lr = ph_live_rows;
            let pr = ph_rows[i];
            if pr > lr {
                rt_fatal(1);
            }
            ph_live_rows = lr - pr;
        }
        i = i + 1;
    }
    return 0;
}

// The Rust algorithm on the compacted rows.
@pre(n <= MAX_ROWS) fn p_infeasible(n: u64) -> u64 {
    p_compact(n);
    let k = 0;
    let r = 0;
    while r < n && r < MAX_ROWS fuel MAX_ROWS {
        let b = p_row(0, r);
        p_tighten(b);
        if p_is_constant(b) {
            if i_is_neg(b) {
                return 1;
            }
        } else {
            // k counts the rows kept before row r: k <= r.
            if k < r {
                p_copy_row(p_row(0, k), b);
            }
            if k < MAX_ROWS {
                k = k + 1;
            }
        }
        r = r + 1;
    }
    let nr = p_set_aside(k);
    r = 0;
    while r < nr && r < MAX_ROWS fuel MAX_ROWS {
        p_cl[r] = r * p_lw;
        r = r + 1;
    }
    let top = nr * p_lw;
    let round = 0;
    while round < MAX_VARS fuel MAX_VARS {
        if nr == 0 {
            return 0;
        }
        // A round lists at most MAX_ROWS rows and its room check keeps top
        // at or below P_ROW.
        if nr > MAX_ROWS || top > P_ROW {
            rt_fatal(1);
        }


        // The variable whose elimination makes the fewest new rows.
        let best = MAX_VARS;
        let best_cost = U64_MAX;
        let v = 0;
        while v < p_nv fuel MAX_VARS {
            let pos = 0;
            let neg = 0;
            r = 0;
            while r < nr && r < MAX_ROWS fuel MAX_ROWS {
                let s = p_cl[r] + 1 + v;
                if i_is_neg(s) {
                    if neg <= r {
                        neg = neg + 1;
                    }
                } else if !i_is_zero(s) && pos <= r {


                    pos = pos + 1;
                }
                r = r + 1;
            }
            if pos + neg != 0 && pos * neg < best_cost {
                best_cost = pos * neg;
                best = v;
            }
            v = v + 1;
        }
        if best == MAX_VARS {
            return 0;
        }
        v = best;
        p_retire(best_cost, v);
        // Room for MAX_ROWS new rows and a scratch row, each starting at
        // most at P_ROW, else slide the current rows down (after which
        // top + MAX_ROWS * p_lw <= 2 * MAX_ROWS * LW = P_ROW).
        if top + MAX_ROWS * p_lw > P_ROW {
            r = 0;
            while r < nr && r < MAX_ROWS fuel MAX_ROWS {
                let d = r * p_lw;
                if d != p_cl[r] {
                    p_copy_row(d, p_cl[r]);
                    p_cl[r] = d;
                }
                r = r + 1;
            }
            top = nr * p_lw;
        }
        let nn = 0;
        r = 0;
        while r < nr && r < MAX_ROWS fuel MAX_ROWS {
            if i_is_zero(p_cl[r] + 1 + v) {
                if nn >= MAX_ROWS || r >= MAX_ROWS {
                    rt_fatal(1);
                }
                p_nl[nn] = p_cl[r];
                nn = nn + 1;
            }
            r = r + 1;
        }
        let p = 0;
        while p < nr && p < MAX_ROWS fuel MAX_ROWS {
            let pb = p_cl[p];
            if i_is_pos(pb + 1 + v) {
                let q = 0;
                while q < nr && q < MAX_ROWS fuel MAX_ROWS {
                    let nb = p_cl[q];
                    if i_is_neg(nb + 1 + v) {
                        // The room check above keeps every new row and
                        // the scratch row at or below P_ROW.
                        if top > P_ROW {
                            rt_fatal(1);
                        }
                        if p_combine(top, pb, nb, v) {
                            return 0;
                        }
                        p_tighten(top);
                        if p_is_constant(top) {
                            if i_is_neg(top) {
                                return 1;
                            }
                        } else if p_insert(top, nn) {
                            let lr = ph_live_rows;
                            if lr >= MAX_ROWS || nn >= MAX_ROWS - lr {
                                return 0;
                            }
                            p_nl[nn] = top;
                            nn = nn + 1;
                            top = top + p_lw;
                        }
                    }
                    q = q + 1;
                }
            }
            p = p + 1;
        }
        p_clear_hs();
        r = 0;
        while r < nn && r < MAX_ROWS fuel MAX_ROWS {
            p_cl[r] = p_nl[r];
            r = r + 1;
        }
        nr = nn;
        round = round + 1;
    }
    return 0;
}

// 1 only if rows 0..n of table 0 (each "row >= 0", LW wide) have no
// integer solution. The rows are consumed. More rows than the tables
// hold: 0, with p_over.
fn infeasible(n: u64) -> u64 {
    if n > MAX_ROWS {
        p_over = 1;
        return 0;
    }
    let res = p_infeasible(n);
    p_clear_hs();
    p_cmp = 0;
    return res;
}

// 1 only if facts (rows 0..n of table 0) imply goal >= 0, the goal being
// row n: adds -goal - 1 >= 0 and asks infeasible. n >= MAX_ROWS: 0, with
// p_over.
fn prove_nonneg(n: u64) -> u64 {
    if n >= MAX_ROWS {
        p_over = 1;
        return 0;
    }
    let g = p_row(0, n);
    let e = 0;
    while e < LW fuel LW {
        if i_neg(g + e, g + e) {
            return 0;
        }
        e = e + 1;
    }
    i_minus_one(I_T4);
    if i_add(g, g, I_T4) {
        return 0;
    }
    return infeasible(n + 1);
}
@halts("the compiler: a bad program or a full table stops it with its error code");
