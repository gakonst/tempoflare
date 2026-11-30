// Differential fuzzing of tl0c's @rec rule (tl0c/safety.tl sf_rec_scc), for
// fuzz_tlc rec (built with tests/fuzz_tlc.tl, whose tf_spawn, tf_path and
// paths it uses, and tests/lib/tl0_gen.tl's rng).
//
//   fuzz_tlc rec DIR SEED N TLC
//       Program i (SEED + i) is a mutual recursion of k (1 to 5) functions
//       f0.. of (r, a), each @rec(N) @pre(r >= 1), one cycle: fi calls
//       f(i + 1 mod k), and 0 to 2 more calls to any member or to walk.
//       Every call passes r - 1 under "if r >= 2" (and a 0 or 1). A call
//       may sit in a loop of up to 2^40 rounds that breaks at a (the
//       cycle's cost saturates), and walk is a @trusted recursion with no depth
//       parameter (its cost is unbounded): the depth stays proven whatever
//       the cost. main enters f0 at a depth 1 to N. Half the programs are
//       broken once (a near miss): the cycle's call passing r (69), a
//       member without @rec (69, or 67), a @bound on a member of a cycle
//       whose cost is unbounded (62 or 63: it stays recursive; with a
//       finite cost the @bound may hold, and then the program must run),
//       the cycle's call without its guard (any error), main entering at
//       N + 1 (68).
//       TLC build0 must exit 0 or 1 with "tl0c: error N line L". A broken
//       program it builds is UNSOUND. A whole one must build (a rejection
//       is over-strict and fails) and its ELF must exit 0 within 20 s. A
//       broken one rejected with another error number is counted. Failing
//       programs are kept as DIR/rec-SEED.tl. Exits 1 on any failure.
//   fuzz_tlc rprint SEED
//       Program SEED's text on stdout.

const RZ_CAP = 65536;
const RZ_MF = 6;
const RZ_NONE = 18446744073709551615;

var rz_b: [u8; RZ_CAP];
@capacity(RZ_CAP, fatal) var rz_n: u64;
// The text table, '|'-separated; '~' prints as '|'.
var rz_txt: [u8; 1024] = "@rec(|) @pre(r >= 1) fn f|(r: u64, a: u64) -> u64 {\nlet x = 0;\n|return x;\n}\n|if r >= 2 {\n|x = x ^ f|(r - 1, (a ^ |(r, (a ^ |) & 1);\n|}\n|let p| = 0;\nwhile p| < 1099511627776 fuel 1099511627776 {\nif p| = p| + 1;\n|x = x ^ walk(a & 7);\n|var prog: [u8; 8];\n@trusted(\"a walk without a depth parameter\") fn walk(i: u64) -> u64 {\nif i >= 8 ~~ prog[i] == 0 { return 0; }\nreturn walk(i + 1);\n}\n|fn main() -> u64 {\nprog[0] = 1;\nprog[1] = 1;\nlet s = f0(|, 0);\nreturn s & 0;\n}\n|@bound(100000) |@pre(r >= 1) fn f| >= a { break; }\n|";
var rz_ts: [u64; 32];
var rz_te: [u64; 32];
var rz_msg: [u8; 256] = "programs |accepted |rejected |other-error |UNSOUND |fail |seed |mutation |over-strict |run status |build status |no error number |rejected errors|";
var rz_ms: [u64; 16];
var rz_me: [u64; 16];
var rz_names: [u8; 32] = "r.tl\0r.err\0r.out\0r.bin\0";
var rz_path: [u64; 4];

// The draw: k functions, depth N (rz_d), entry depth (rz_e), statements
// per function (rz_sn), each statement's callee (rz_cj, RZ_NONE for walk)
// and whether it sits in a loop (rz_lp); the mutation (rz_mut: 0 none,
// 1 r not r - 1, 2 no @rec, 3 @bound, 4 no guard, 5 entry N + 1) and the
// function it breaks (rz_mf, its statement 0, the cycle's call).
var rz_k: u64;
var rz_d: u64;
var rz_e: u64;
var rz_sn: [u64; 6];
var rz_cj: [u64; 24];
var rz_lp: [u64; 24];
var rz_mut: u64;
var rz_mf: u64;
// Whether the cycle's cost is unbounded (a loop or a walk call in it).
var rz_inf: u64;

var rz_acc: u64;
var rz_rej: u64;
var rz_oth: u64;
var rz_uns: u64;
var rz_over: u64;
var rz_fails: u64;
var rz_rj: [u64; 128];

fn rz_init() -> u64 {
    let k = 0;
    let s = 0;
    let i = 0;
    while i < 1024 && k < 32 fuel 1024 {
        if rz_txt[i] == '|' {
            rz_ts[k] = s;
            rz_te[k] = i;
            k = k + 1;
            s = i + 1;
        }
        i = i + 1;
    }
    k = 0;
    s = 0;
    i = 0;
    while i < 256 && k < 16 fuel 256 {
        if rz_msg[i] == '|' {
            rz_ms[k] = s;
            rz_me[k] = i;
            k = k + 1;
            s = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

fn rz_word(k: u64) -> u64 {
    let i = rz_ms[k];
    while i < rz_me[k] && i < 256 fuel 256 {
        put(rz_msg[i]);
        i = i + 1;
    }
    return 0;
}

fn rz_c(c: u64) -> u64 {
    if rz_n >= RZ_CAP {
        exit(5);
    }
    rz_b[rz_n] = c;
    rz_n = rz_n + 1;
    return 0;
}

fn rz_s(t: u64) -> u64 {
    let i = rz_ts[t];
    while i < rz_te[t] && i < 1024 fuel 1024 {
        let c = rz_txt[i];
        if c == '~' {
            c = '|';
        }
        rz_c(c);
        i = i + 1;
    }
    return 0;
}

fn rz_num(v: u64) -> u64 {
    let p = 1;
    let d = 0;
    while d < 19 && p <= v / 10 fuel 19 {
        p = p * 10;
        d = d + 1;
    }
    d = 0;
    while d < 20 && p > 0 fuel 20 {
        rz_c('0' + v / p % 10);
        p = p / 10;
        d = d + 1;
    }
    return 0;
}

fn rz_gen(seed: u64) -> u64 {
    tg_rs = wmul(seed, 0x9e3779b97f4a7c15) ^ 0x5ec0;
    rz_n = 0;
    rz_k = 1 + tg_below(5) % 5;
    rz_inf = 0;
    rz_d = 2 + tg_below(7) % 7;
    rz_e = 1 + tg_below(rz_d) % rz_d;
    let i = 0;
    while i < rz_k fuel RZ_MF {
        rz_sn[i] = 1 + tg_below(3) % 3;
        let j = 0;
        while j < rz_sn[i] && j < 4 fuel 4 {
            let s = 4 * i + j;
            rz_cj[s] = tg_below(rz_k);
            if j == 0 {
                rz_cj[s] = (i + 1) % rz_k;
            } else if tg_below(3) == 0 {
                rz_cj[s] = RZ_NONE;
            }
            rz_lp[s] = tg_below(3) == 0;
            if rz_lp[s] != 0 || rz_cj[s] == RZ_NONE {
                rz_inf = 1;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    rz_mut = 0;
    if tg_below(2) == 0 {
        rz_mut = 1 + tg_below(5) % 5;
    }
    rz_mf = tg_below(rz_k) % rz_k;
    return 0;
}

// Statement j of function i.
fn rz_stmt(i: u64, j: u64) -> u64 {
    let s = 4 * i + j;
    let cj = rz_cj[s];
    if cj == RZ_NONE {
        rz_s(15);
        return 0;
    }
    let here = rz_mf == i && j == 0;
    if rz_lp[s] != 0 {
        rz_s(10);
        rz_num(j);
        rz_s(11);
        rz_num(j);
        rz_s(12);
        rz_num(j);
        rz_s(21);
    }
    let guard = 1;
    if here && rz_mut == 4 {
        guard = 0;
    }
    if guard == 1 {
        rz_s(4);
    }
    rz_s(5);
    rz_num(cj);
    if here && rz_mut == 1 {
        rz_s(7);
    } else {
        rz_s(6);
    }
    rz_num(j + 1);
    rz_s(8);
    if guard == 1 {
        rz_s(9);
    }
    if rz_lp[s] != 0 {
        rz_c('p');
        rz_num(j);
        rz_s(13);
        rz_num(j);
        rz_s(14);
        rz_s(9);
    }
    return 0;
}

fn rz_emit() -> u64 {
    rz_s(16);
    let i = 0;
    while i < rz_k fuel RZ_MF {
        if rz_mut == 3 && rz_mf == i {
            rz_s(19);
        }
        if rz_mut == 2 && rz_mf == i {
            rz_s(20);
        } else {
            rz_s(0);
            rz_num(rz_d);
            rz_s(1);
        }
        rz_num(i);
        rz_s(2);
        let j = 0;
        while j < rz_sn[i] && j < 4 fuel 4 {
            rz_stmt(i, j);
            j = j + 1;
        }
        rz_s(3);
        i = i + 1;
    }
    rz_s(17);
    if rz_mut == 5 {
        rz_num(rz_d + 1);
    } else {
        rz_num(rz_e);
    }
    rz_s(18);
    return 0;
}

// Whether error e is one that mutation m names (4: any).
fn rz_expect(m: u64, e: u64) -> u64 {
    if m == 1 {
        return e == 69;
    }
    if m == 2 {
        return e == 69 || e == 67;
    }
    if m == 3 {
        return e == 62 || e == 63;
    }
    if m == 5 {
        return e == 68;
    }
    return 1;
}

fn rz_paths() -> u64 {
    let k = 0;
    let i = 0;
    while k < 4 fuel 4 {
        let n = 0;
        while i < 32 && n < 32 && rz_names[i] != 0 fuel 32 {
            tf_buf[n] = rz_names[i];
            n = n + 1;
            i = i + 1;
        }
        rz_path[k] = tf_path(n);
        if i < 32 {
            i = i + 1;
        }
        k = k + 1;
    }
    return 0;
}

// tl0c's error number N from "tl0c: error N line L" on stderr, or RZ_NONE.
fn rz_errno() -> u64 {
    if tf_got == 0 {
        return RZ_NONE;
    }
    let n = sys_read_file(rz_path[1], tf_got, TF_CAP);
    if n < 13 || n > TF_CAP || load8(tf_got) != 't' || load8(tf_got + 6) != 'e' || load8(tf_got + 11) != ' ' {
        return RZ_NONE;
    }
    let v = 0;
    let i = 12;
    let d = 0;
    while d < 20 && i < n && v < 1000000000000000000 fuel 20 {
        let c = load8(tf_got + i);
        if c < '0' || c > '9' {
            break;
        }
        v = v * 10 + (c - '0');
        i = i + 1;
        d = d + 1;
    }
    if i == 12 {
        return RZ_NONE;
    }
    return v;
}

// Keep the text as DIR/rec-SEED.tl and say why (message w, value v).
fn rz_keep(seed: u64, w: u64, v: u64) -> u64 {
    rz_word(6);
    put_num(seed);
    put(' ');
    rz_word(7);
    put_num(rz_mut);
    put(' ');
    rz_word(w);
    put_num(v);
    put(10);
    tf_buf[0] = 'r';
    tf_buf[1] = 'e';
    tf_buf[2] = 'c';
    tf_buf[3] = '-';
    let n = 4;
    let p = 1;
    let d = 0;
    while d < 19 && p <= seed / 10 fuel 19 {
        p = p * 10;
        d = d + 1;
    }
    d = 0;
    while d < 20 && p > 0 fuel 20 {
        tf_buf[n] = '0' + seed / p % 10;
        n = n + 1;
        p = p / 10;
        d = d + 1;
    }
    tf_buf[n] = '.';
    tf_buf[n + 1] = 't';
    tf_buf[n + 2] = 'l';
    sys_write_file(tf_path(n + 3), bufaddr(rz_b), rz_n);
    flush();
    return 0;
}

// One program: 0 rejected, 1 accepted, 2 failed.
fn rz_one(seed: u64, tlc: u64) -> u64 {
    rz_gen(seed);
    rz_emit();
    if sys_write_file(rz_path[0], bufaddr(rz_b), rz_n) != 0 {
        exit(4);
    }
    let st = tf_spawn(tf_av2(tlc, bufaddr(tf_build0)), rz_path[0], rz_path[3], rz_path[1], 120);
    if st == 1 {
        let e = rz_errno();
        if e == RZ_NONE {
            rz_fails = wadd(rz_fails, 1);
            rz_keep(seed, 11, 0);
            return 2;
        }
        rz_rj[e & 127] = wadd(rz_rj[e & 127], 1);
        if rz_mut == 0 {
            rz_over = wadd(rz_over, 1);
            rz_keep(seed, 8, e);
            return 2;
        }
        if rz_expect(rz_mut, e) == 0 {
            rz_oth = wadd(rz_oth, 1);
        }
        return 0;
    }
    if st != 0 {
        rz_fails = wadd(rz_fails, 1);
        rz_keep(seed, 10, st);
        return 2;
    }
    // A @bound on a cycle of finite cost is sound when its cost fits:
    // built, it must run like a whole program.
    if rz_mut != 0 && !(rz_mut == 3 && rz_inf == 0) {
        rz_uns = wadd(rz_uns, 1);
        rz_keep(seed, 4, 0);
        return 2;
    }
    let r = tf_spawn(tf_av2(rz_path[3], 0), tf_null, rz_path[2], rz_path[1], 20);
    if r != 0 {
        rz_fails = wadd(rz_fails, 1);
        rz_keep(seed, 9, r);
        return 2;
    }
    return 1;
}

fn rz_run() -> u64 {
    tf_dir = sys_argv(2);
    tf_dn = sys_n;
    let seed = tf_num(sys_argv(3));
    let n = tf_num(sys_argv(4));
    let tlc = sys_argv(5);
    tf_paths();
    rz_init();
    rz_paths();
    let i = 0;
    while i < n && i < 100000000 fuel 100000000 {
        let r = rz_one(wadd(seed, i), tlc);
        if r == 1 {
            rz_acc = wadd(rz_acc, 1);
        } else if r == 0 {
            rz_rej = wadd(rz_rej, 1);
        }
        i = i + 1;
    }
    rz_word(0);
    put_num(n);
    put(' ');
    rz_word(1);
    put_num(rz_acc);
    put(' ');
    rz_word(2);
    put_num(rz_rej);
    put(' ');
    rz_word(3);
    put_num(rz_oth);
    put(' ');
    rz_word(8);
    put_num(rz_over);
    put(' ');
    rz_word(4);
    put_num(rz_uns);
    put(' ');
    rz_word(5);
    put_num(rz_fails);
    put(10);
    rz_word(12);
    let e = 0;
    while e < 128 fuel 128 {
        if rz_rj[e] != 0 {
            put(' ');
            put_num(e);
            put(':');
            put_num(rz_rj[e]);
        }
        e = e + 1;
    }
    put(10);
    flush();
    return rz_uns != 0 || rz_fails != 0 || rz_over != 0;
}

fn rz_print() -> u64 {
    rz_init();
    rz_gen(tf_num(sys_argv(2)));
    rz_emit();
    let i = 0;
    while i < rz_n fuel RZ_CAP {
        put(rz_b[i]);
        i = i + 1;
    }
    flush();
    return 0;
}
