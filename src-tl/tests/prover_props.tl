// Property tests for src-tl/prover.tl against brute force, the tl0 port of
// tests/prover_props.rs (built from rt.tl sys.tl u256.tl num.tl
// prover.tl tests/prover_props.tl). The prover may answer "not proved" whenever it
// likes, but it must never claim something false: infeasible(rows) must be
// 0 whenever an integer point satisfies every row, and prove_nonneg(facts,
// goal) must be 0 whenever an integer point satisfies the facts with
// goal < 0. Every random system is boxed (-B <= x_i <= B), so brute force
// enumerates all its integer points; the same systems are rechecked after
// scaling rows by huge constants and shifting variables by ~2^255.
//
// argv[1], when given, is the number of random cases per property (the
// Rust test's TL_PROVER_SEEDS, 20000 by default). Prints, per property,
// "prop <name>: <passed>/<cases>" and a "stats" line, and exits 1 when any
// case fails. Small signed values are wrapped u64 words (two's complement).

const PP_B = 3;
const PP_SIDE = 7;
const PP_MAXV = 4;
const PP_MAXR = 16;
const PP_FUEL = 100000000;
// Spare I512 slots between prover.tl's scratch row and num.tl's
// temporaries: the shifts of up to 4 variables, then the scale.
const PP_SH = 532545;
const PP_K = 532549;

var pp_state: u64;
var pp_c: [u64; PP_MAXR];
var pp_a: [u64; 64];
var pp_x: [u64; PP_MAXV];
var pp_fail: u64;

// ---- SplitMix64, as tests/prover_props.rs's Rng ----

fn pp_next() -> u64 {
    pp_state = wadd(pp_state, 0x9e3779b97f4a7c15);
    let z = pp_state;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// Rng::range(lo, hi) over signed words: lo + next % (hi - lo + 1).
fn pp_range(lo: u64, hi: u64) -> u64 {
    let d = wsub(hi, lo);
    if d == U64_MAX {
        rt_fatal(1);
    }
    return wadd(lo, pp_next() % (d + 1));
}

// ---- rows: c + sum(a_i x_i) >= 0 with small coefficients ----

fn pp_set_row(r: u64, c: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    if r >= PP_MAXR {
        rt_fatal(1);
    }
    pp_c[r] = c;
    pp_a[r * 4] = a0;
    pp_a[r * 4 + 1] = a1;
    pp_a[r * 4 + 2] = a2;
    pp_a[r * 4 + 3] = a3;
    return 0;
}

// box_rows: x_i + B >= 0 and -x_i + B >= 0 as rows 0..2n.
fn pp_box_rows(n: u64) -> u64 {
    let i = 0;
    while i < n && i < PP_MAXV fuel PP_MAXV {
        pp_set_row(2 * i, PP_B, 0, 0, 0, 0);
        pp_set_row(2 * i + 1, PP_B, 0, 0, 0, 0);
        pp_a[2 * i * 4 + i] = 1;
        pp_a[(2 * i + 1) * 4 + i] = neg(1);
        i = i + 1;
    }
    return 2 * i;
}

// random_row into row r.
fn pp_random_row(r: u64, n: u64, cmax: u64) -> u64 {
    if r >= PP_MAXR || n == 0 {
        rt_fatal(1);
    }
    pp_set_row(r, 0, 0, 0, 0, 0);
    let any = 0;
    let i = 0;
    while i < n && i < PP_MAXV fuel PP_MAXV {
        if pp_next() % 3 != 0 {
            let a = pp_range(neg(3), 3);
            pp_a[r * 4 + i] = a;
            if a != 0 {
                any = 1;
            }
        }
        i = i + 1;
    }
    if !any {
        // Rust evaluates an assignment's value before its place.
        let v = pp_range(1, 3);
        if pp_next() % 2 != 0 {
            v = neg(v);
        }
        let k = pp_range(0, n - 1);
        if k >= PP_MAXV {
            rt_fatal(1);
        }
        pp_a[r * 4 + k] = v;
    }
    pp_c[r] = pp_range(neg(cmax), cmax);
    return 0;
}

// Row r at the point pp_x holds.
fn pp_holds(r: u64, n: u64) -> u64 {
    if r >= PP_MAXR {
        rt_fatal(1);
    }
    let v = pp_c[r];
    let i = 0;
    while i < n && i < PP_MAXV fuel PP_MAXV {
        v = wadd(v, wmul(pp_a[r * 4 + i], pp_x[i]));
        i = i + 1;
    }
    return slt(v, 0) == 0;
}

// 1 if a point of [-B, B]^n satisfies rows 0..m and, when g < PP_MAXR,
// violates row g (the brute-force oracle).
fn pp_find(m: u64, n: u64, g: u64) -> u64 {
    let total = 1;
    let i = 0;
    while i < n && i < PP_MAXV fuel PP_MAXV {
        if total > 343 {
            rt_fatal(1);
        }
        total = total * PP_SIDE;
        i = i + 1;
    }
    let p = 0;
    while p < total && p < 2401 fuel 2401 {
        let t = p;
        i = 0;
        while i < n && i < PP_MAXV fuel PP_MAXV {
            pp_x[i] = wsub(t % PP_SIDE, PP_B);
            t = t / PP_SIDE;
            i = i + 1;
        }
        let ok = 1;
        let r = 0;
        while r < m && r < PP_MAXR && ok fuel PP_MAXR {
            ok = pp_holds(r, n);
            r = r + 1;
        }
        if ok && g < PP_MAXR {
            ok = !pp_holds(g, n);
        }
        if ok {
            return 1;
        }
        p = p + 1;
    }
    return 0;
}

// ---- I512 values ----

// I512::from_i64 of a signed word.
fn pp_iset(d: u64, v: u64) -> u64 {
    let fill = 0;
    if slt(v, 0) {
        fill = U64_MAX;
    }
    if d >= NUM_WWORDS {
        rt_fatal(1);
    }
    w[d * 8] = v;
    let i = 1;
    while i < 8 fuel 7 {
        w[d * 8 + i] = fill;
        i = i + 1;
    }
    return 0;
}

// big(r): up to ~2^255, with an occasional exact power or max_u256 edge.
fn pp_big(d: u64) -> u64 {
    let t = pp_next() % 4;
    if t == 3 {
        return pp_iset(d, pp_range(neg(1000), 1000));
    }
    i_zero(d);
    if d >= NUM_WWORDS {
        rt_fatal(1);
    }
    if t == 0 {
        w[d * 8] = U64_MAX;
        w[d * 8 + 1] = U64_MAX;
        w[d * 8 + 2] = U64_MAX;
        w[d * 8 + 3] = U64_MAX;
    } else if t == 1 {
        w[d * 8 + 3] = TOP_BIT;
    } else {
        w[d * 8] = pp_next();
        w[d * 8 + 1] = pp_next();
        w[d * 8 + 2] = pp_next();
        w[d * 8 + 3] = pp_next() >> 1;
    }
    return 0;
}

fn pp_bad(code: u64) -> ! {
    put_str_pp(code);
    flush();
    exit(3);
    return 0;
}

fn put_str_pp(code: u64) -> u64 {
    put('o');
    put('v');
    put('f');
    put(' ');
    put_num(code);
    put('\n');
    return 0;
}

// Row::lin: row r as prover row q of table 0, over shifted variables
// (x_i = y_i - shift_i) when shifted, scaled by PP_K when scaled.
fn pp_lin(q: u64, r: u64, n: u64, shifted: u64, scaled: u64) -> u64 {
    let b = p_row(0, q);
    p_zero_row(b);
    pp_iset(b, pp_c[r]);
    if r >= PP_MAXR {
        rt_fatal(1);
    }
    let i = 0;
    while i < n && i < PP_MAXV fuel PP_MAXV {
        pp_iset(b + 1 + i, pp_a[r * 4 + i]);
        if shifted {
            if i_mul(I_T6, b + 1 + i, PP_SH + i) {
                pp_bad(1);
            }
            if i_sub(b, b, I_T6) {
                pp_bad(2);
            }
        }
        i = i + 1;
    }
    if scaled {
        let e = 0;
        while e < LW fuel LW {
            if i_mul(b + e, b + e, PP_K) {
                pp_bad(3);
            }
            e = e + 1;
        }
    }
    return 0;
}

fn pp_lins(m: u64, n: u64, shifted: u64, scaled: u64) -> u64 {
    let r = 0;
    while r < m && r < PP_MAXR fuel PP_MAXR {
        pp_lin(r, r, n, shifted, scaled);
        r = r + 1;
    }
    return 0;
}

@span(name, nn) fn pp_put_prop(name: u64, nn: u64, passed: u64, total: u64) -> u64 {
    put_s(name, nn, 0);
    put(':');
    put(' ');
    put_num(passed);
    put('/');
    put_num(total);
    put('\n');
    if passed != total {
        pp_fail = 1;
    }
    return 0;
}

// "stats <name>: " (name is "prop <name>"), then the property's counts.
@span(name, nn) fn pp_put_stats(name: u64, nn: u64) -> u64 {
    put_s(bufaddr(pp_n_stats), 8, 0);
    put_s(name, nn, 5);
    put(':');
    put(' ');
    return 0;
}

// The NUL-terminated string at s (n bytes) from offset k.
@span(s, n) fn put_s(s: u64, n: u64, k: u64) -> u64 {
    let i = k;
    while i < n && i < 256 && load8(s + i) != 0 fuel 256 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

var pp_n_infeasible: [u8; 80] = "prop infeasible_never_claims_a_feasible_system_is_infeasible\0";
var pp_n_nonneg: [u8; 64] = "prop prove_nonneg_never_proves_a_false_goal\0";
var pp_n_edges: [u8; 64] = "prop u256_edges_are_neither_overclaimed_nor_off_by_one\0";
var pp_n_overflow: [u8; 64] = "prop overflow_during_elimination_never_proves\0";
var pp_n_stats: [u8; 8] = "stats \0";
var pp_n_limbs: [u8; 24] = "limbs i_minus_one:\0";
var pp_n_minus: [u8; 64] = "prop i_minus_one_is_from_i64_minus_one\0";

// ---- the properties ----

fn pp_prop_infeasible(seeds: u64) -> u64 {
    pp_state = 0x5eed9a0f;
    let passed = 0;
    let feasible = 0;
    let true_inf = 0;
    let proved = 0;
    let s = 0;
    while s < seeds && s < PP_FUEL fuel PP_FUEL {
        let n = pp_range(1, 4);
        let m = pp_range(1, 6);
        let rows = pp_box_rows(n);
        let j = 0;
        while j < m && j < 6 fuel 6 {
            pp_random_row(rows, n, 8);
            rows = rows + 1;
            j = j + 1;
        }
        // check_system
        let witness = pp_find(rows, n, PP_MAXR);
        pp_lins(rows, n, 0, 0);
        let claim = infeasible(rows);
        let ok = 1;
        if witness {
            feasible = pp_inc(feasible);
            if claim {
                ok = 0;
            }
        } else {
            true_inf = pp_inc(true_inf);
            if claim {
                proved = pp_inc(proved);
            }
        }
        let it = 0;
        while it < 2 fuel 2 {
            j = 0;
            while j < n && j < PP_MAXV fuel PP_MAXV {
                pp_big(PP_SH + j);
                j = j + 1;
            }
            let t = pp_next() % 3;
            if t == 0 {
                pp_iset(PP_K, 1);
            } else if t == 1 {
                pp_iset(PP_K, pp_range(2, 7));
            } else {
                i_zero(PP_K);
                w[PP_K * 8] = pp_next();
                w[PP_K * 8 + 1] = pp_next();
            }
            if witness {
                pp_lins(rows, n, 1, 1);
                if infeasible(rows) {
                    ok = 0;
                }
            }
            it = it + 1;
        }
        if ok {
            passed = pp_inc(passed);
        } else {
            put('W');
            put(' ');
            put_num(s);
            put('\n');
        }
        s = s + 1;
    }
    pp_put_prop(bufaddr(pp_n_infeasible), 80, passed, seeds);
    pp_put_stats(bufaddr(pp_n_infeasible), 80);
    put_num(feasible);
    put(' ');
    put_num(true_inf);
    put(' ');
    put_num(proved);
    put('\n');
    return 0;
}

fn pp_prop_nonneg(seeds: u64) -> u64 {
    pp_state = 0x5eed9a10;
    let passed = 0;
    let valid = 0;
    let proved = 0;
    let s = 0;
    while s < seeds && s < PP_FUEL fuel PP_FUEL {
        let n = pp_range(1, 4);
        let rows = pp_box_rows(n);
        let m = pp_range(0, 4);
        let j = 0;
        while j < m && j < 4 fuel 4 {
            pp_random_row(rows, n, 6);
            rows = rows + 1;
            j = j + 1;
        }
        pp_random_row(rows, n, 6);
        let counter = pp_find(rows, n, rows);
        pp_lins(rows + 1, n, 0, 0);
        let claim = prove_nonneg(rows);
        let ok = 1;
        if counter {
            if claim {
                ok = 0;
            }
        } else {
            valid = pp_inc(valid);
            if claim {
                proved = pp_inc(proved);
            }
        }
        if ok {
            passed = pp_inc(passed);
        } else {
            put('W');
            put(' ');
            put_num(s);
            put('\n');
        }
        s = s + 1;
    }
    pp_put_prop(bufaddr(pp_n_nonneg), 64, passed, seeds);
    pp_put_stats(bufaddr(pp_n_nonneg), 64);
    put_num(valid);
    put(' ');
    put_num(proved);
    put('\n');
    return 0;
}

// Prover row q of table 0: c = mx * U256::MAX + add, a[0] = a0, a[1] = a1.
fn pp_fix(q: u64, mx: u64, add: u64, a0: u64, a1: u64) -> u64 {
    let b = p_row(0, q);
    p_zero_row(b);
    if mx > 0 {
        w[b * 8] = U64_MAX;
        w[b * 8 + 1] = U64_MAX;
        w[b * 8 + 2] = U64_MAX;
        w[b * 8 + 3] = U64_MAX;
        if mx == 2 {
            i_add(b, b, b);
        }
    }
    pp_iset(I_T6, add);
    i_add(b, b, I_T6);
    pp_iset(b + 1, a0);
    pp_iset(b + 2, a1);
    return 0;
}

@capacity(PP_FUEL, fatal) var pp_cases: u64;
@capacity(PP_FUEL, fatal) var pp_ok: u64;

fn pp_expect(got: u64, want: u64) -> u64 {
    if pp_cases >= PP_FUEL || pp_ok >= PP_FUEL {
        rt_fatal(1);
    }
    pp_cases = pp_cases + 1;
    if got == want {
        pp_ok = pp_ok + 1;
    } else {
        put('W');
        put(' ');
        put_num(pp_cases);
        put('\n');
    }
    return 0;
}

// The facts x >= 0, y >= 0, MAX - x >= 0 and MAX - x - y + slack >= 0.
fn pp_xy_facts(slack: u64) -> u64 {
    pp_fix(0, 0, 0, 1, 0);
    pp_fix(1, 0, 0, 0, 1);
    pp_fix(2, 1, 0, neg(1), 0);
    pp_fix(3, 1, slack, neg(1), neg(1));
    return 4;
}

// u256-shaped obligations like the checker's, with exact answers known by
// construction: x <= MAX and y <= MAX - x imply x + y <= MAX, but nothing
// weaker does.
fn pp_prop_edges() -> u64 {
    pp_cases = 0;
    pp_ok = 0;
    let m = neg(1);
    pp_fix(pp_xy_facts(0), 1, 0, m, m);
    pp_expect(prove_nonneg(4), 1);
    // Off by one: x + y <= MAX - 1 does not follow.
    pp_fix(pp_xy_facts(0), 1, m, m, m);
    pp_expect(prove_nonneg(4), 0);
    // y <= MAX - x + 1 is not enough for x + y <= MAX.
    pp_fix(pp_xy_facts(1), 1, 0, m, m);
    pp_expect(prove_nonneg(4), 0);
    // 2x <= 2*MAX + 1 gives x <= MAX by tightening, never x <= MAX - 1.
    pp_fix(0, 2, 1, neg(2), 0);
    pp_fix(1, 1, 0, m, 0);
    pp_expect(prove_nonneg(1), 1);
    pp_fix(0, 2, 1, neg(2), 0);
    pp_fix(1, 1, m, m, 0);
    pp_expect(prove_nonneg(1), 0);
    // Negative constants floor down, not toward zero: 2x >= -3 means x >= -1.
    pp_fix(0, 0, 3, 2, 0);
    pp_fix(1, 0, 1, 1, 0);
    pp_expect(prove_nonneg(1), 1);
    pp_fix(0, 0, 3, 2, 0);
    pp_fix(1, 0, 0, 1, 0);
    pp_expect(prove_nonneg(1), 0);
    return pp_put_prop(bufaddr(pp_n_edges), 64, pp_ok, pp_cases);
}

// Coefficients that overflow I512 mid-elimination must answer "not proved".
fn pp_prop_overflow() -> u64 {
    pp_cases = 0;
    pp_ok = 0;
    // huge = 2^509; feasible at x = y = 0, and combining the rows overflows.
    i_zero(I_T7);
    w[I_T7 * 8 + 7] = 2305843009213693952;
    pp_fix(0, 0, 0, 0, 0);
    i_copy(p_row(0, 0) + 1, I_T7);
    i_wneg(p_row(0, 0) + 2, I_T7);
    pp_fix(1, 0, 5, 0, 0);
    i_wneg(p_row(0, 1) + 1, I_T7);
    i_copy(p_row(0, 1) + 2, I_T7);
    pp_fix(2, 0, 0, 1, 0);
    pp_fix(3, 0, 0, 0, 1);
    pp_expect(infeasible(4), 0);
    return pp_put_prop(bufaddr(pp_n_overflow), 64, pp_ok, pp_cases);
}

// num.tl's i_minus_one is I512::from_i64(-1): every limb u64::MAX, equal to
// 0 - 1 and to -1 sign-extended; adding 1 gives zero. Prints its limbs for
// the runner to compare with tempolang's I512::from_i64(-1).
fn pp_prop_minus_one() -> u64 {
    pp_cases = 0;
    pp_ok = 0;
    i_minus_one(I_T6);
    pp_iset(I_T7, neg(1));
    pp_expect(i_cmp(I_T6, I_T7), 1);
    i_zero(I_T7);
    pp_iset(PP_K, 1);
    i_wsub(I_T7, I_T7, PP_K);
    pp_expect(i_cmp(I_T6, I_T7), 1);
    pp_expect(i_add(I_T7, I_T6, PP_K), 0);
    pp_expect(i_is_zero(I_T7), 1);
    pp_expect(i_is_neg(I_T6), 1);
    pp_put_prop(bufaddr(pp_n_minus), 64, pp_ok, pp_cases);
    put_s(bufaddr(pp_n_limbs), 24, 0);
    let i = 0;
    while i < 8 fuel 8 {
        put(' ');
        put_num(w[I_T6 * 8 + i]);
        i = i + 1;
    }
    put('\n');
    return 0;
}

// A count kept below PP_FUEL (at most one step per case), plus one.
fn pp_inc(v: u64) -> u64 {
    if v >= PP_FUEL {
        rt_fatal(1);
    }
    return v + 1;
}

fn main() -> u64 {
    let seeds = 20000;
    if argc() > 1 {
        let k = sys_argv_raw(1);
        seeds = 0;
        let i = 0;
        while i < k && i < 20 fuel 20 {
            let c = sys_arg[i];
            if c < '0' || c > '9' {
                exit(2);
            }
            if seeds > 1844674407370955160 {
                rt_fatal(1);
            }
            seeds = seeds * 10 + (c - '0');
            i = i + 1;
        }
    }
    if PP_K + 1 > I_T0 {
        exit(4);
    }
    pp_prop_minus_one();
    pp_prop_edges();
    pp_prop_overflow();
    flush();
    pp_prop_infeasible(seeds);
    flush();
    pp_prop_nonneg(seeds);
    flush();
    return pp_fail;
}
