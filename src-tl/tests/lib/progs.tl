// The random tl-ledger program generator of tests/common/progs.rs, in tl0,
// byte for byte: the same SplitMix64 draws (tests/common/mod.rs Rng, below()
// as the high half of the 128-bit product), in the same order, give the same
// program text. Build after rt.tl; pg_seed(s) seeds the stream (Rng(s)) and
// each pg_gen() writes the next program into rt.tl's src/len, as successive
// gen_program(&mut r) calls do. Needs no other module.
//
// Strings live in a bump heap (pg_hm, reset by each pg_gen) as a length
// word followed by the bytes; every piece of program text is a template of
// pg_txt (split on '|' by pg_init), with '@' standing for the next argument
// of pg_f1..pg_f6, so the format strings of progs.rs read the same here.

const PG_HEAP = 67108864;
const PG_NT = 94;
const PG_NONE = 18446744073709551615;
const PG_S0 = 0;
const PG_S1 = 1;
const PG_S2 = 2;
const PG_P = 3;
const PG_Q = 4;
const PG_R = 5;
const PG_X = 6;
const PG_Y = 7;
const PG_L0 = 8;
const PG_L1 = 9;
const PG_L2 = 10;
const PG_L3 = 11;
const PG_L4 = 12;
const PG_L5 = 13;
const PG_L6 = 14;
const PG_INV0 = 15;
const PG_INV1 = 16;
const PG_INV2 = 17;
const PG_INV3 = 18;
const PG_INV4 = 19;
const PG_INV5 = 20;
const PG_INV6 = 21;
const PG_INV7 = 22;
const PG_INV8 = 23;
const PG_INV9 = 24;
const PG_INV10 = 25;
const PG_LE = 26;
const PG_LT = 27;
const PG_GE = 28;
const PG_GT = 29;
const PG_EQ = 30;
const PG_NE = 31;
const PG_ADDEQ = 32;
const PG_SUBEQ = 33;
const PG_SET = 34;
const PG_PLUS = 35;
const PG_MINUS = 36;
const PG_MAP1 = 37;
const PG_MAP2 = 38;
const PG_PAREN = 39;
const PG_SP3 = 40;
const PG_AND = 41;
const PG_ASSIGN = 42;
const PG_LET = 43;
const PG_VN = 44;
const PG_REQ_LE_M = 45;
const PG_M_SUB = 46;
const PG_M_ADD = 47;
const PG_REQ_HEAD = 48;
const PG_S0_ADD = 49;
const PG_S0_SUB = 50;
const PG_A_SET = 51;
const PG_REQ_LE_A = 52;
const PG_IF_A_MAX = 53;
const PG_REQ_GE_S0 = 54;
const PG_REQ_LE_MAX = 55;
const PG_S1_SET = 56;
const PG_LET_M = 57;
const PG_REQ_LE = 58;
const PG_M_SETSUB = 59;
const PG_M_SETADD = 60;
const PG_SUBEQ_L = 61;
const PG_ADDEQ_L = 62;
const PG_A_SUB = 63;
const PG_A_ADD = 64;
const PG_S2_S2 = 65;
const PG_IF_LET_ELSE = 66;
const PG_IF_LET = 67;
const PG_S0_ADD2 = 68;
const PG_M_ADD2 = 69;
const PG_IF_IF_LET = 70;
const PG_IF_ZERO = 71;
const PG_REQ_ELSE = 72;
const PG_IF = 73;
const PG_ELSE_BLOCK = 74;
const PG_ELSE_IF = 75;
const PG_SP2 = 76;
const PG_KEY = 77;
const PG_LETSP = 78;
const PG_HEADER = 79;
const PG_INVLINE = 80;
const PG_OPHEAD = 81;
const PG_ADDRP = 82;
const PG_U256P = 83;
const PG_COMMA = 84;
const PG_OPOPEN = 85;
const PG_LINE = 86;
const PG_CLOSE = 87;
const PG_U = 88;
const PG_W_SET = 90;
const PG_W_SWAP = 91;
const PG_W_LET = 92;
const PG_W_IF = 93;
const PG_NLINES = 64;
const PG_NLOC = 64;
// The pg_block/pg_if recursion depth: pg_if(2) nests at most 6 calls.
const PG_DEP = 8;

var pg_txt: [u8; 2048] = "s0|s1|s2|p|q|r|x|y|0|1|2|1000|max_u128|max_u256|340282366920938463463374607431768211456|sum(m) == s0|s0 <= s1|s1 <= max_u128|s2 <= s1|s0 + s2 <= s1|sum(a) == s2|s1 - s0 >= 0|s0 <= 1000|s2 + s1 <= max_u256|sum(m) == s1|s0 - s1 <= 5|<=|<|>=|>|==|!=|+=|-=|=|+|-|m[@]|a[@][@]|(@ @ @)|@ @ @|@ && @|@ @ @;|let @ = @;|v@_@|require @ <= m[@] else E;|m[@] -= @;|m[@] += @;|require @ <= s1 - s0 else E;|s0 += @;|s0 -= @;|a[@][@] = @;|require @ <= a[@][@] else E;|if a[@][@] != max_u256 { a[@][@] -= @; }|require @ >= s0 else E;|require @ <= max_u128 else E;|s1 = @;|let @ = m[@];|require @ <= @ else E;|m[@] = @ - @;|m[@] = @ + @;|@ -= @;|@ += @;|a[@][@] -= @;|a[@][@] += @;|s2 = s2;|if @ { let @ = @; } else { let @ = @; }|if @ { let @ = @; }|s0 += @ + @;|m[@] += @ + @;|if @ { if @ { let @ = @; } }|if @ == 0 { @ = @; } else { a[@][@] = @; }|require @ else E@;|if @ { @ }|@ else { @ }|@ else @|@ @|[@]|let |ledger fuzz;\nstate m: map[address] u256;\nstate a: map[address][address] u256;\nstate s0: u256;\nstate s1: u256;\nstate s2: u256;\n|invariant i@: @;\n|op op@(|@: address|@: u256|, |) {\n|    @\n|}\n|u|w|a[@][@] = @;|a[@][@] = a[@][@];|let @ = a[@][@];|if a[@][@] < @ { a[@][@] = @; } else { m[@] = m[@]; }|";
var pg_t: [u64; 128];
// ADDRS: p, q, r, u, w.
var pg_ad: [u64; 5];
var pg_pct: [u64; 11];
// The string heap: a string is the offset of its length word in pg_hm
// (never 0: pg_init starts the heap at 8).
var pg_hm: [u8; PG_HEAP];
var pg_hp: u64;
var pg_mark: u64;
var pg_ready: u64;
var pg_s: u64;
var pg_a: [u64; 8];
var pg_lines: [u64; PG_NLINES];
@capacity(PG_NLINES, fatal) var pg_nl: u64;
var pg_loc: [u64; PG_NLOC];
@capacity(PG_NLOC, fatal) var pg_nloc: u64;
var pg_addrs: u64;
var pg_nums: u64;
var pg_op: u64;

// ---- Rng (tests/common/mod.rs) ----

fn pg_seed(s: u64) -> u64 {
    pg_s = s;
    return 0;
}

fn pg_next() -> u64 {
    pg_s = wadd(pg_s, 0x9e3779b97f4a7c15);
    let z = pg_s;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// Rng::below: uniform in 0..n, the high 64 bits of the 128-bit product
// (n is at most 100 here).
fn pg_below(n: u64) -> u64 {
    if n > 100 {
        rt_fatal(32);
    }
    return mulhi(pg_next(), n);
}

// Rng::chance: 1 with probability num/den.
fn pg_chance(num: u64, den: u64) -> u64 {
    return pg_below(den) < num;
}

// ---- strings ----

fn pg_get(o: u64) -> u64 {
    if o >= PG_HEAP {
        rt_fatal(31);
    }
    return pg_hm[o];
}

fn pg_put(o: u64, c: u64) -> u64 {
    if o >= PG_HEAP || c > 255 {
        rt_fatal(31);
    }
    pg_hm[o] = c;
    return 0;
}

// The length word of string h.
fn pg_len(h: u64) -> u64 {
    if h > PG_HEAP - 8 {
        rt_fatal(31);
    }
    let n = load64(bufaddr(pg_hm) + h);
    if n > PG_HEAP {
        rt_fatal(31);
    }
    return n;
}

fn pg_alloc(n: u64) -> u64 {
    let hp = pg_hp;
    if n > PG_HEAP || hp > PG_HEAP {
        exit(5);
    }
    let m = (n + 7) / 8 * 8;
    if m > PG_HEAP - hp {
        exit(5);
    }
    pg_hp = hp + m;
    return hp;
}

fn pg_new(n: u64) -> u64 {
    if n > PG_HEAP {
        exit(5);
    }
    let h = pg_alloc(n + 8);
    if h > PG_HEAP - 8 {
        rt_fatal(31);
    }
    store64(bufaddr(pg_hm) + h, n);
    return h;
}

fn pg_copy(dst: u64, s: u64, n: u64) -> u64 {
    if dst > PG_HEAP || s > PG_HEAP {
        rt_fatal(31);
    }
    let i = 0;
    while i < n && i < PG_HEAP fuel PG_HEAP {
        pg_put(dst + i, pg_get(s + i));
        i = i + 1;
    }
    return 0;
}

fn pg_init() -> u64 {
    if pg_ready != 0 {
        return 0;
    }
    pg_hp = 8;
    let i = 0;
    let k = 0;
    let st = 0;
    while i < 2048 && pg_txt[i] != 0 fuel 2048 {
        if pg_txt[i] == '|' {
            if st > i || k >= 128 {
                exit(6);
            }
            let n = i - st;
            let h = pg_new(n);
            if h > PG_HEAP {
                rt_fatal(31);
            }
            let j = 0;
            while j < n && j < 2048 fuel 2048 {
                let x = st + j;
                if x >= 2048 {
                    rt_fatal(31);
                }
                pg_put(h + 8 + j, pg_txt[x]);
                j = j + 1;
            }
            pg_t[k] = h;
            k = k + 1;
            st = i + 1;
        }
        i = i + 1;
    }
    if k != PG_NT {
        exit(6);
    }
    pg_pct[0] = 70;
    pg_pct[1] = 50;
    pg_pct[2] = 40;
    pg_pct[3] = 20;
    pg_pct[4] = 15;
    pg_pct[5] = 25;
    pg_pct[6] = 10;
    pg_pct[7] = 8;
    pg_pct[8] = 15;
    pg_pct[9] = 10;
    pg_pct[10] = 10;
    pg_ad[0] = pg_t[PG_P];
    pg_ad[1] = pg_t[PG_P + 1];
    pg_ad[2] = pg_t[PG_P + 2];
    pg_ad[3] = pg_t[PG_U];
    pg_ad[4] = pg_t[PG_U + 1];
    pg_mark = pg_hp;
    pg_ready = 1;
    return 0;
}

// Template t with its '@'s replaced by pg_a[0..n] in order.
fn pg_fmtv(t: u64, n: u64) -> u64 {
    if t >= 128 {
        rt_fatal(31);
    }
    let s = pg_t[t];
    let ls = pg_len(s);
    if s > PG_HEAP {
        rt_fatal(31);
    }
    let total = 0;
    let i = 0;
    let k = 0;
    while i < ls && i < 4096 fuel 4096 {
        if pg_get(s + 8 + i) == '@' {
            if k >= 8 || total > PG_HEAP {
                exit(7);
            }
            let la = pg_len(pg_a[k]);
            total = total + la;
            k = k + 1;
        } else {
            if total > PG_HEAP {
                exit(7);
            }
            total = total + 1;
        }
        i = i + 1;
    }
    if k != n {
        exit(7);
    }
    let h = pg_new(total);
    if h > PG_HEAP {
        rt_fatal(31);
    }
    let o = h + 8;
    i = 0;
    k = 0;
    while i < ls && i < 4096 fuel 4096 {
        let c = pg_get(s + 8 + i);
        if o > PG_HEAP {
            rt_fatal(31);
        }
        if c == '@' {
            if k >= 8 {
                exit(7);
            }
            let a = pg_a[k];
            let la = pg_len(a);
            if a > PG_HEAP {
                rt_fatal(31);
            }
            pg_copy(o, a + 8, la);
            o = o + la;
            k = k + 1;
        } else {
            pg_put(o, c);
            o = o + 1;
        }
        i = i + 1;
    }
    return h;
}

fn pg_f1(t: u64, a: u64) -> u64 {
    pg_a[0] = a;
    return pg_fmtv(t, 1);
}

fn pg_f2(t: u64, a: u64, b: u64) -> u64 {
    pg_a[0] = a;
    pg_a[1] = b;
    return pg_fmtv(t, 2);
}

fn pg_f3(t: u64, a: u64, b: u64, c: u64) -> u64 {
    pg_a[0] = a;
    pg_a[1] = b;
    pg_a[2] = c;
    return pg_fmtv(t, 3);
}

fn pg_f4(t: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    pg_a[0] = a;
    pg_a[1] = b;
    pg_a[2] = c;
    pg_a[3] = d;
    return pg_fmtv(t, 4);
}

fn pg_f5(t: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    pg_a[0] = a;
    pg_a[1] = b;
    pg_a[2] = c;
    pg_a[3] = d;
    pg_a[4] = e;
    return pg_fmtv(t, 5);
}

fn pg_f6(t: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
    pg_a[0] = a;
    pg_a[1] = b;
    pg_a[2] = c;
    pg_a[3] = d;
    pg_a[4] = e;
    pg_a[5] = f;
    return pg_fmtv(t, 6);
}

// v in decimal (at most 20 digits).
fn pg_num(v: u64) -> u64 {
    let n = 1;
    let w = v;
    while w >= 10 && n < 20 fuel 20 {
        w = w / 10;
        n = n + 1;
    }
    let h = pg_new(n);
    if h > PG_HEAP {
        rt_fatal(31);
    }
    w = v;
    let i = n;
    while i > 0 && i <= 20 fuel 20 {
        i = i - 1;
        pg_put(h + 8 + i, '0' + w % 10);
        w = w / 10;
    }
    return h;
}

// The first index of p in h, or PG_NONE.
fn pg_find(h: u64, p: u64) -> u64 {
    let lh = pg_len(h);
    let lp = pg_len(p);
    if h > PG_HEAP || p > PG_HEAP {
        rt_fatal(31);
    }
    let i = 0;
    while i + lp <= lh && i < 1048576 fuel 1048576 {
        let j = 0;
        while j < lp && j < 1048576 fuel 1048576 {
            if pg_get(h + 8 + i + j) != pg_get(p + 8 + j) {
                break;
            }
            j = j + 1;
        }
        if j == lp {
            return i;
        }
        i = i + 1;
    }
    return PG_NONE;
}

// str::replacen(from, to, 1).
fn pg_replacen(h: u64, from: u64, to: u64) -> u64 {
    let at = pg_find(h, from);
    if at == PG_NONE {
        return h;
    }
    let lh = pg_len(h);
    let lf = pg_len(from);
    let lt = pg_len(to);
    if lf > lh || h > PG_HEAP || to > PG_HEAP {
        rt_fatal(31);
    }
    let rest = lh - lf;
    if at > rest {
        rt_fatal(31);
    }
    let r = pg_new(rest + lt);
    if r > PG_HEAP {
        rt_fatal(31);
    }
    pg_copy(r + 8, h + 8, at);
    pg_copy(r + 8 + at, to + 8, lt);
    pg_copy(r + 8 + at + lt, h + 8 + at + lf, rest - at);
    return r;
}

fn pg_has_let(h: u64) -> u64 {
    return pg_find(h, pg_t[PG_LETSP]) != PG_NONE;
}

// ---- the generator (Gen of progs.rs) ----

fn pg_addr() -> u64 {
    let i = pg_below(pg_addrs);
    if i >= 5 {
        rt_fatal(32);
    }
    return pg_ad[i];
}

fn pg_numv() -> u64 {
    let i = pg_below(pg_nums);
    if i >= 2 {
        rt_fatal(32);
    }
    return pg_t[PG_X + i];
}

fn pg_scalar() -> u64 {
    return pg_t[PG_S0 + pg_below(3)];
}

fn pg_local_name() -> u64 {
    let h = pg_f2(PG_VN, pg_num(pg_op), pg_num(pg_nloc));
    if pg_nloc >= PG_NLOC {
        rt_fatal(32);
    }
    pg_loc[pg_nloc] = h;
    pg_nloc = pg_nloc + 1;
    return h;
}

fn pg_some_local() -> u64 {
    let i = pg_below(pg_nloc);
    if i >= PG_NLOC {
        rt_fatal(32);
    }
    return pg_loc[i];
}

fn pg_cell() -> u64 {
    let r = pg_below(3);
    if r == 0 {
        return pg_scalar();
    }
    if r == 1 {
        let a = pg_addr();
        return pg_f1(PG_MAP1, a);
    }
    let k1 = pg_addr();
    let k2 = pg_addr();
    return pg_f2(PG_MAP2, k1, k2);
}

fn pg_term() -> u64 {
    let r = pg_below(11);
    if r <= 3 {
        return pg_numv();
    }
    if r <= 5 {
        return pg_t[PG_L0 + pg_below(7)];
    }
    if r <= 7 && pg_nloc > 0 {
        return pg_some_local();
    }
    return pg_cell();
}

@rec(2) fn pg_expr(depth: u64) -> u64 {
    if depth > 0 {
        if pg_chance(1, 3) != 0 {
            let op = PG_MINUS;
            if pg_chance(1, 2) != 0 {
                op = PG_PLUS;
            }
            let a = pg_expr(depth - 1);
            let b = pg_expr(depth - 1);
            return pg_f3(PG_PAREN, a, pg_t[op], b);
        }
    }
    return pg_term();
}

fn pg_cmp() -> u64 {
    let op = PG_LE + pg_below(6);
    if pg_addrs >= 2 {
        if pg_chance(1, 5) != 0 {
            let eq = PG_NE;
            if pg_chance(1, 2) != 0 {
                eq = PG_EQ;
            }
            let bi = 1 + pg_below(pg_addrs - 1);
            if bi >= 5 {
                rt_fatal(32);
            }
            let b = pg_ad[bi];
            return pg_f3(PG_SP3, pg_t[PG_P], pg_t[eq], b);
        }
    }
    if pg_chance(1, 2) != 0 {
        let e = pg_expr(1);
        let n = pg_numv();
        let o = PG_LE;
        if pg_below(4) == 1 {
            o = PG_LT;
        }
        return pg_f3(PG_SP3, n, pg_t[o], e);
    }
    let d = 1;
    if pg_chance(1, 4) != 0 {
        d = 2;
    }
    let l = pg_expr(d);
    let r = pg_expr(1);
    return pg_f3(PG_SP3, l, pg_t[op], r);
}

fn pg_cond() -> u64 {
    let c = pg_cmp();
    if pg_chance(1, 4) != 0 {
        let d = pg_cmp();
        c = pg_f2(PG_AND, c, d);
    }
    if pg_chance(1, 10) != 0 {
        let d2 = pg_cmp();
        c = pg_f2(PG_AND, c, d2);
    }
    return c;
}

fn pg_assign() -> u64 {
    let target = pg_cell();
    let k = pg_below(5);
    let op = PG_ADDEQ;
    if k == 1 || k == 4 {
        op = PG_SUBEQ;
    } else if k == 2 {
        op = PG_SET;
    }
    let r = pg_below(6);
    let e = 0;
    if r <= 2 {
        e = pg_numv();
    } else if r == 3 && pg_nloc > 0 {
        e = pg_some_local();
    } else {
        let d = 1;
        if pg_chance(1, 3) != 0 {
            d = 2;
        }
        e = pg_expr(d);
    }
    return pg_f3(PG_ASSIGN, target, pg_t[op], e);
}

fn pg_let() -> u64 {
    let d = 1;
    if pg_chance(1, 3) != 0 {
        d = 2;
    }
    let e = pg_expr(d);
    let name = pg_local_name();
    return pg_f2(PG_LET, name, e);
}

fn pg_push(h: u64) -> u64 {
    if pg_nl >= PG_NLINES {
        rt_fatal(32);
    }
    pg_lines[pg_nl] = h;
    pg_nl = pg_nl + 1;
    return 0;
}

// TIP-20-shaped bodies with random keys and amounts (Gen::template).
fn pg_template() -> u64 {
    let k1 = pg_addr();
    let k2 = pg_addr();
    let k3 = pg_addr();
    let x = pg_numv();
    let s = pg_scalar();
    let t = pg_scalar();
    let m = pg_below(13);
    if m == 0 {
        pg_push(pg_f2(PG_REQ_LE_M, x, k1));
        pg_push(pg_f2(PG_M_SUB, k1, x));
        pg_push(pg_f2(PG_M_ADD, k2, x));
    } else if m == 1 {
        pg_push(pg_f1(PG_REQ_HEAD, x));
        pg_push(pg_f1(PG_S0_ADD, x));
        pg_push(pg_f2(PG_M_ADD, k1, x));
    } else if m == 2 {
        pg_push(pg_f2(PG_REQ_LE_M, x, k1));
        pg_push(pg_f2(PG_M_SUB, k1, x));
        pg_push(pg_f1(PG_S0_SUB, x));
    } else if m == 3 {
        pg_push(pg_f3(PG_A_SET, k1, k2, x));
    } else if m == 4 {
        pg_push(pg_f3(PG_REQ_LE_A, x, k1, k2));
        pg_push(pg_f2(PG_REQ_LE_M, x, k1));
        pg_push(pg_f5(PG_IF_A_MAX, k1, k2, k1, k2, x));
        pg_push(pg_f2(PG_M_SUB, k1, x));
        pg_push(pg_f2(PG_M_ADD, k3, x));
    } else if m == 5 {
        pg_push(pg_f1(PG_REQ_GE_S0, x));
        pg_push(pg_f1(PG_REQ_LE_MAX, x));
        pg_push(pg_f1(PG_S1_SET, x));
    } else if m == 6 {
        let b = pg_local_name();
        let c = pg_local_name();
        pg_push(pg_f2(PG_LET_M, b, k1));
        pg_push(pg_f2(PG_LET_M, c, k2));
        pg_push(pg_f2(PG_REQ_LE, x, b));
        pg_push(pg_f3(PG_M_SETSUB, k1, b, x));
        pg_push(pg_f3(PG_M_SETADD, k2, c, x));
    } else if m == 7 {
        pg_push(pg_f2(PG_REQ_LE, x, s));
        pg_push(pg_f2(PG_SUBEQ_L, s, x));
        pg_push(pg_f2(PG_ADDEQ_L, t, x));
    } else if m == 8 {
        pg_push(pg_f3(PG_REQ_LE_A, x, k1, k2));
        pg_push(pg_f3(PG_A_SUB, k1, k2, x));
        pg_push(pg_f3(PG_A_ADD, k2, k3, x));
        pg_push(pg_t[PG_S2_S2]);
    } else if m == 9 || m == 10 {
        // A let in a branch the path may skip, read after the if.
        let c9 = pg_cond();
        let e9 = pg_expr(1);
        let v9 = pg_local_name();
        pg_push(pg_f1(PG_REQ_HEAD, x));
        if pg_chance(1, 2) != 0 {
            let w9 = pg_local_name();
            pg_push(pg_f5(PG_IF_LET_ELSE, c9, v9, x, w9, e9));
        } else {
            pg_push(pg_f3(PG_IF_LET, c9, v9, x));
        }
        pg_push(pg_f1(PG_S0_ADD, v9));
        pg_push(pg_f2(PG_M_ADD, k1, v9));
    } else if m == 11 {
        // Mint into a let computed in one branch or the other.
        let c11 = pg_cond();
        let v11 = pg_local_name();
        let w11 = pg_local_name();
        pg_push(pg_f1(PG_REQ_HEAD, x));
        pg_push(pg_f5(PG_IF_LET_ELSE, c11, v11, x, w11, x));
        pg_push(pg_f2(PG_S0_ADD2, v11, w11));
        pg_push(pg_f3(PG_M_ADD2, k2, v11, w11));
    } else {
        // A let in a nested branch read by a comparison.
        let c1 = pg_cond();
        let c2 = pg_cond();
        let e12 = pg_expr(1);
        let v12 = pg_local_name();
        pg_push(pg_f4(PG_IF_IF_LET, c1, c2, v12, e12));
        pg_push(pg_f6(PG_IF_ZERO, v12, s, s, k1, k3, x));
    }
    return 0;
}
// Many cells in one op: more than 16 slots puts cell pointers past a
// one-byte displacement, and long bodies need more frame temporaries
// (Gen::wide).
fn pg_wide() -> u64 {
    let n = 14 + pg_below(10);
    let i = 0;
    while i < n && i < 23 fuel 23 {
        let k1 = pg_addr();
        let k2 = pg_addr();
        let x = pg_numv();
        let r = pg_below(9);
        if r <= 3 {
            pg_push(pg_f3(PG_W_SET, k1, k2, x));
        } else if r <= 5 {
            pg_push(pg_f4(PG_W_SWAP, k1, k2, k2, k1));
        } else if r <= 7 && pg_nloc < 8 {
            let v = pg_local_name();
            pg_push(pg_f3(PG_W_LET, v, k1, k2));
        } else {
            let e = pg_term();
            pg_a[0] = k1;
            pg_a[1] = k2;
            pg_a[2] = e;
            pg_a[3] = k2;
            pg_a[4] = k1;
            pg_a[5] = x;
            pg_a[6] = k1;
            pg_a[7] = k1;
            pg_push(pg_fmtv(PG_W_IF, 8));
        }
        i = i + 1;
    }
    return 0;
}

fn pg_random_body() -> u64 {
    let n = pg_below(3);
    let i = 0;
    while i < n && i < 3 fuel 3 {
        let c = pg_cond();
        let e = pg_num(pg_below(3));
        pg_push(pg_f2(PG_REQ_ELSE, c, e));
        i = i + 1;
    }
    n = pg_below(3);
    i = 0;
    while i < n && i < 3 fuel 3 {
        if pg_chance(1, 2) != 0 {
            pg_push(pg_let());
        }
        i = i + 1;
    }
    n = 1 + pg_below(3);
    i = 0;
    while i < n && i < 3 fuel 3 {
        pg_push(pg_assign());
        i = i + 1;
    }
    if pg_chance(1, 2) != 0 {
        pg_push(pg_if(PG_DEP, 2));
    }
    if pg_chance(1, 3) != 0 {
        pg_push(pg_assign());
    }
    return 0;
}

// A branch body: assignments, maybe a let, maybe a nested if (Gen::block).
// dep bounds the pg_block/pg_if recursion (depth stops it long before).
@rec(PG_DEP) fn pg_block(dep: u64, depth: u64) -> u64 {
    if dep == 0 {
        rt_fatal(33);
        return 0;
    }
    let l = 0;
    if pg_chance(1, 3) != 0 {
        l = pg_let();
    }
    let a = pg_assign();
    let f = 0;
    if depth > 0 {
        if pg_chance(1, 3) != 0 {
            f = pg_if(dep - 1, depth - 1);
        }
    }
    if l == 0 && f == 0 {
        return a;
    }
    if l == 0 {
        return pg_f2(PG_SP2, a, f);
    }
    if f == 0 {
        return pg_f2(PG_SP2, l, a);
    }
    return pg_f3(PG_SP3, l, a, f);
}

// An if with assignments, possibly nested, else, or else-if (Gen::if_).
@rec(PG_DEP) fn pg_if(dep: u64, depth: u64) -> u64 {
    if dep == 0 {
        rt_fatal(33);
        return 0;
    }
    let c = pg_cond();
    let then = pg_block(dep - 1, depth);
    let s = pg_f2(PG_IF, c, then);
    let r = pg_below(3);
    if r == 0 {
        let b = pg_block(dep - 1, 0);
        s = pg_f2(PG_ELSE_BLOCK, s, b);
    } else if r == 1 && depth > 0 {
        let e = pg_if(dep - 1, depth - 1);
        s = pg_f2(PG_ELSE_IF, s, e);
    }
    return s;
}

fn pg_mutate() -> u64 {
    if pg_nl == 0 {
        return 0;
    }
    let i = pg_below(pg_nl);
    if i >= PG_NLINES || pg_nl > PG_NLINES {
        rt_fatal(32);
    }
    let m = pg_below(6);
    if m == 0 && pg_nl > 1 && pg_has_let(pg_lines[i]) == 0 {
        let j = i;
        let it = 0;
        while j + 1 < pg_nl && j + 1 < PG_NLINES && it < PG_NLINES fuel PG_NLINES {
            pg_lines[j] = pg_lines[j + 1];
            j = j + 1;
            it = it + 1;
        }
        pg_nl = pg_nl - 1;
    } else if m == 1 {
        let dup = pg_lines[i];
        if pg_has_let(dup) == 0 {
            if pg_nl >= PG_NLINES {
                rt_fatal(32);
            }
            let j = pg_nl;
            let it = 0;
            while j > i && j < PG_NLINES && it < PG_NLINES fuel PG_NLINES {
                let j0 = j - 1;
                pg_lines[j] = pg_lines[j0];
                j = j0;
                it = it + 1;
            }
            pg_lines[i] = dup;
            pg_nl = pg_nl + 1;
        }
    } else if m == 2 {
        // Swap one key for another address parameter.
        let from = pg_addr();
        let to = pg_addr();
        pg_lines[i] = pg_replacen(pg_lines[i], pg_f1(PG_KEY, from), pg_f1(PG_KEY, to));
    } else if m == 3 {
        let a = PG_ADDEQ;
        let b = PG_SUBEQ;
        if pg_chance(1, 2) != 0 {
            a = PG_SUBEQ;
            b = PG_ADDEQ;
        }
        pg_lines[i] = pg_replacen(pg_lines[i], pg_t[a], pg_t[b]);
    } else if m == 4 {
        // A comparison or a scalar for another of its kind.
        let p = pg_below(6);
        let a4 = PG_LE;
        let b4 = PG_LT;
        if p == 1 {
            b4 = PG_GE;
        } else if p == 2 {
            a4 = PG_S1;
            b4 = PG_S2;
        } else if p == 3 {
            a4 = PG_S0;
            b4 = PG_S1;
        } else if p == 4 {
            a4 = PG_L4;
            b4 = PG_L5;
        } else if p == 5 {
            a4 = PG_S0;
            b4 = PG_S2;
        }
        pg_lines[i] = pg_replacen(pg_lines[i], pg_t[a4], pg_t[b4]);
    } else {
        pg_push(pg_assign());
    }
    return 0;
}

// Append string h to src.
fn pg_emit(h: u64) -> u64 {
    let n = pg_len(h);
    if h > PG_HEAP {
        rt_fatal(31);
    }
    let i = 0;
    while i < n && i < 1048576 fuel 1048576 {
        if len >= MAX_SRC {
            rt_fatal(30);
        }
        src[len] = pg_get(h + 8 + i);
        len = len + 1;
        i = i + 1;
    }
    return 0;
}

// The next program of the stream (gen_program) into src[0..len].
fn pg_gen() -> u64 {
    pg_init();
    pg_hp = pg_mark;
    len = 0;
    pg_emit(pg_t[PG_HEADER]);
    let i = 0;
    while i < 11 fuel 11 {
        if pg_below(100) < pg_pct[i] {
            pg_emit(pg_f2(PG_INVLINE, pg_num(i), pg_t[PG_INV0 + i]));
        }
        i = i + 1;
    }
    let ops = 1 + pg_below(4);
    let k = 0;
    while k < ops && k < 4 fuel 4 {
        let wide = pg_chance(1, 8);
        if wide != 0 {
            pg_addrs = 4 + pg_below(2);
        } else {
            pg_addrs = 1 + pg_below(3);
        }
        pg_nums = 1 + pg_below(2);
        let na = pg_addrs;
        if na > 6 {
            rt_fatal(32);
        }
        if pg_nums > 6 - na {
            pg_nums = 6 - na;
        }
        pg_nloc = 0;
        pg_nl = 0;
        pg_op = k;
        if wide != 0 {
            pg_wide();
        } else if pg_chance(3, 5) != 0 {
            pg_template();
        } else {
            pg_random_body();
        }
        if pg_chance(1, 2) != 0 {
            pg_mutate();
        }
        if pg_chance(1, 5) != 0 {
            pg_mutate();
        }
        pg_emit(pg_f1(PG_OPHEAD, pg_num(k)));
        let j = 0;
        while j < pg_addrs && j < 5 fuel 5 {
            if j > 0 {
                pg_emit(pg_t[PG_COMMA]);
            }
            pg_emit(pg_f1(PG_ADDRP, pg_ad[j]));
            j = j + 1;
        }
        j = 0;
        while j < pg_nums && j < 2 fuel 2 {
            pg_emit(pg_t[PG_COMMA]);
            pg_emit(pg_f1(PG_U256P, pg_t[PG_X + j]));
            j = j + 1;
        }
        pg_emit(pg_t[PG_OPOPEN]);
        j = 0;
        while j < pg_nl && j < PG_NLINES fuel PG_NLINES {
            pg_emit(pg_f1(PG_LINE, pg_lines[j]));
            j = j + 1;
        }
        pg_emit(pg_t[PG_CLOSE]);
        k = k + 1;
    }
    return 0;
}
