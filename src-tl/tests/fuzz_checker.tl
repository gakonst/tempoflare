// The checker fuzzer in tl0 (built from tests/fuzz_checker.files: rt.tl
// u256.tl num.tl lex.tl parse.tl prover.tl check.tl interp.tl sys.tl
// tests/lib/fc_gen.tl tests/fuzz_checker.tl), the
// port of tests/fuzz_checker.rs: random tl-ledger programs against the
// checker, with the interpreter as the oracle.
//
//   fuzz_checker            (no arguments) run - examples/tip20_core.tl 0x5eedc4ec 300
//   fuzz_checker run CHECK TIP20 SEED PROGRAMS
//       CHECK "-" checks in process with the linked check.tl.
//       CHECK is the tl0 checker (drivers/check.tl's build), TIP20 the path
//       of examples/tip20_core.tl, SEED decimal or 0x hex. Program 0 is
//       tip20_core (checked, counted as accepted, not fuzzed); the rest come
//       from the generator. Each program goes to CHECK on stdin; then a
//       forked child parses it, runs interp.tl on every operation the
//       checker accepted (no wrong ok allowed) or rejected for a semantic
//       reason (overflow, underflow, invariant, conservation: a
//       counterexample justifies it) from many random and extreme states
//       that satisfy the invariants, and reports its counts and the rng
//       state back, so the random stream is the Rust test's. Prints the
//       Rust test's summary and a "counts" line; exits 0 when the generator
//       made only parsable programs, no invariant failed at genesis, no
//       child crashed and there was no wrong ok, else 1.
//   fuzz_checker gen SEED N
//       For s in SEED..SEED+N, the program of a fresh rng seeded with s,
//       each followed by a 0 byte (the differential against fuzzgen.rs).


const FC_CKCAP = 1048576;
const FC_SLOT = 65566;
const FC_POOL = 65566;
const FC_S = 65570;
const FC_SUMM = 65573;
const FC_SUMA = 65574;
const FC_V = 65575;
const FC_ONE = 65576;
const FC_MAX = 65577;
const FC_T = 65578;
const FC_K77 = 65579;
const FC_Z = 65580;
const FC_T2 = 65581;
const FC_BUDGET = 40;
// FC_BUDGET * 25 states tried per search.
const FC_TRIES = 1000;
const FC_MAXD = 4096;
const FC_PROGS = 1000000000;

// The checker's output and exit status; the child's report; the tip20
// source. The program under test is in src[0..len].
var fc_ckb: [u8; FC_CKCAP];
var fc_ckn: u64;
var fc_ckst: u64;
var fc_res: [u8; FC_CKCAP];
var fc_resn: u64;
var fc_tip: [u8; MAX_SRC];
// pipe2's fd pair and the checker's argv (path, then 0).
var fc_fdb: [u8; 8];
var fc_av: [u8; 16];
// Diagnostics of the current program: kind class (0 other, 1 semantic,
// 2 genesis) and op name span in fc_ckb.
var fc_dk: [u64; FC_MAXD];
var fc_ds: [u64; FC_MAXD];
var fc_de: [u64; FC_MAXD];
@capacity(FC_MAXD, fatal) var fc_nd: u64;

// Child results.
var fc_acc: u64;
var fc_calls: u64;
var fc_sem: u64;
var fc_just: u64;
var fc_other: u64;
var fc_wrong: u64;

// a + b, halting where it would wrap (the counts never get near).
fn fc_sum(a: u64, b: u64) -> u64 {
    if a > U64_MAX - b {
        rt_fatal(1);
        return 0;
    }
    return a + b;
}

const FC_L_PROGRAM = 0;
const FC_L_CHECK = 1;
const FC_L_INIT = 2;
const FC_L_RESET = 3;
const FC_L_CALL = 4;
const FC_L_INV = 5;
const FC_L_PUT = 6;
const FC_L_GET = 7;

// The one call into the still-@legacy compiler files: parse.tl's program,
// check.tl's check and interp.tl's interp_init, interp_reset, interp_call,
// it_check_invariants, st_put and st_get, chosen by k with up to four
// arguments; the checked wrappers below name each.
@trusted("forwards call k to parse.tl's program, check.tl's check or interp.tl's interp_init, interp_reset, interp_call, it_check_invariants, st_put or st_get, @legacy files")
fn fc_legacy(k: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    if k == FC_L_PROGRAM {
        return program();
    }
    if k == FC_L_CHECK {
        return check();
    }
    if k == FC_L_INIT {
        return interp_init();
    }
    if k == FC_L_RESET {
        return interp_reset();
    }
    if k == FC_L_CALL {
        return interp_call(a);
    }
    if k == FC_L_INV {
        return it_check_invariants();
    }
    if k == FC_L_PUT {
        return st_put(a, b, c, d);
    }
    return st_get(a, b, c, d);
}

fn fc_program() -> u64 {
    return fc_legacy(FC_L_PROGRAM, 0, 0, 0, 0);
}

fn fc_check_prog() -> u64 {
    return fc_legacy(FC_L_CHECK, 0, 0, 0, 0);
}

fn fc_interp_init() -> u64 {
    return fc_legacy(FC_L_INIT, 0, 0, 0, 0);
}

fn fc_interp_reset() -> u64 {
    return fc_legacy(FC_L_RESET, 0, 0, 0, 0);
}

fn fc_interp_call(op: u64) -> u64 {
    return fc_legacy(FC_L_CALL, op, 0, 0, 0);
}

fn fc_invariants() -> u64 {
    return fc_legacy(FC_L_INV, 0, 0, 0, 0);
}

fn fc_st_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    return fc_legacy(FC_L_PUT, s, k0, k1, v);
}

fn fc_st_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 {
    return fc_legacy(FC_L_GET, d, s, k0, k1);
}

// A decimal or 0x hex argument (sys_argv's 4097 bytes, NUL-terminated).
@span(p, 4097) fn fc_parse_u64(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    if load8(p) == '0' && (load8(p + 1) == 'x' || load8(p + 1) == 'X') {
        i = 2;
        while i < 22 && load8(p + i) != 0 fuel 20 {
            let c = load8(p + i);
            let d = 0;
            if c >= '0' && c <= '9' {
                d = c - '0';
            } else if c >= 'a' && c <= 'f' {
                d = c - 'a' + 10;
            } else if c >= 'A' && c <= 'F' {
                d = c - 'A' + 10;
            } else {
                flush();
                exit(2);
            }
            v = (v << 4) | d;
            i = i + 1;
        }
        return v;
    }
    while i < 21 && load8(p + i) != 0 fuel 21 {
        let c = load8(p + i);
        if c < '0' || c > '9' {
            flush();
            exit(2);
        }
        if v > 1844674407370955161 {
            rt_fatal(1);
        }
        let t = v * 10;
        v = fc_sum(t, c - '0');
        i = i + 1;
    }
    return v;
}

@rec(16) fn fc_put_hex_r(dep: u64, v: u64) -> u64 {
    if dep == 0 {
        return 0;
    }
    if v >= 16 {
        fc_put_hex_r(dep - 1, v >> 4);
    }
    let d = v & 15;
    if d < 10 {
        return put('0' + d);
    }
    return put('a' + d - 10);
}

// v in hex (at most 16 digits).
fn fc_put_hex(v: u64) -> u64 {
    return fc_put_hex_r(16, v);
}

@span(p, n) fn fc_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < MAX_SRC fuel MAX_SRC {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

// Write the bytes of a string literal-free word, NUL-free: s is a global
// byte array, n its length.
var fc_msg: [u8; 512] = "fuzz_checker: seed 0x~, ~ programs (~ unparsable), ~ accepted whole, ~ accepted ops fuzzed with ~ interpreter calls, ~ wrong oks; ~ semantic rejections, ~ with a counterexample found, ~ without (~% over-rejection upper bound); ~ other rejections (require after write, limits)\n~";
var fc_cnt: [u8; 256] = "counts programs=~ unparsable=~ accepted_whole=~ accepted_ops=~ calls=~ wrong=~ semantic=~ justified=~ over=~ other=~ crashes=~ genesis=~\n~";
var fc_msgi: u64;

// Print fc_msg (or fc_cnt) up to its next '~'.
fn fc_msg_part(which: u64) -> u64 {
    let it = 0;
    while it < 512 fuel 512 {
        it = it + 1;
        let m = fc_msgi;
        let c = '~';
        if which == 0 {
            if m < 512 {
                c = fc_msg[m];
            }
        } else if m < 256 {
            c = fc_cnt[m];
        }
        if m < 512 {
            fc_msgi = m + 1;
        }
        if c == '~' {
            return 0;
        }
        put(c);
    }
    return 0;
}

// ---- running the checker ----

// Keep a collected length (sys_collect keeps at most FC_CKCAP bytes).
fn fc_kept(n: u64) -> u64 {
    if n > FC_CKCAP {
        rt_fatal(3);
        return 0;
    }
    return n;
}

// Run the checker at path (0: check.tl in process) on the program in
// src[0..len]; its stdout in fc_ckb[0..fc_ckn] and its exit status in
// fc_ckst.
fn fc_check(path: u64) -> u64 {
    if path == 0 {
        // In process: check.tl is linked in (fuzz_checker.files); a forked
        // child checks the program like drivers/check.tl.
        let cpid = sys_fork_capture();
        if cpid == 0 {
            if lex() != 0 {
                fail(K_SYNTAX, lex_line);
            }
            fc_program();
            fc_check_prog();
            flush();
            exit(0);
        }
        fc_ckn = fc_kept(sys_collect(bufaddr(fc_ckb), FC_CKCAP));
        fc_ckst = sys_wait(cpid);
        return 0;
    }
    let fds = bufaddr(fc_fdb);
    if syscall6(SYS_PIPE2, fds, 0, 0, 0, 0, 0) != 0 {
        flush();
        exit(4);
    }
    let in_r = load64(fds) & 4294967295;
    let in_w = load64(fds) >> 32;
    let pid = sys_fork_capture();
    if pid == 0 {
        syscall6(SYS_DUP2, in_r, 0, 0, 0, 0, 0);
        sys_close(in_r);
        sys_close(in_w);
        let av = bufaddr(fc_av);
        store64(av, path);
        sys_execve(av);
        exit(127);
    }
    sys_close(in_r);
    sys_write_all(in_w, bufaddr(src), len);
    sys_close(in_w);
    fc_ckn = fc_kept(sys_collect(bufaddr(fc_ckb), FC_CKCAP));
    fc_ckst = sys_wait(pid);
    return 0;
}

var fc_kw: [u8; 64] = "diag overflow underflow invariant conservation genesis error ";

// Does the checker output at i start with fc_kw[ko..ko + n)?
fn fc_at(i: u64, ko: u64, n: u64) -> u64 {
    if i > fc_ckn || n > fc_ckn - i {
        return 0;
    }
    let k = 0;
    while k < n && k < 64 fuel 64 {
        let a = i + k;
        let b = ko + k;
        if a >= FC_CKCAP || b >= 64 {
            return 0;
        }
        if fc_ckb[a] != fc_kw[b] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Parse the "diag <kind> <line> <op>|..." lines of fc_ckb.
fn fc_parse_diags() -> u64 {
    fc_nd = 0;
    let n = fc_ckn;
    let i = 0;
    let it = 0;
    while i < n && it < FC_CKCAP fuel FC_CKCAP {
        it = it + 1;
        if fc_at(i, 0, 5) {
            let j = i + 5;
            let cls = 0;
            if fc_at(j, 5, 9) || fc_at(j, 14, 10) || fc_at(j, 24, 10) || fc_at(j, 34, 13) {
                cls = 1;
            } else if fc_at(j, 47, 8) {
                cls = 2;
            }
            // Skip the kind and the line.
            while j < n && j < FC_CKCAP && fc_ckb[j] != ' ' fuel FC_CKCAP {
                j = j + 1;
            }
            if j <= n {
                j = j + 1;
            }
            while j < n && j < FC_CKCAP && fc_ckb[j] != ' ' fuel FC_CKCAP {
                j = j + 1;
            }
            if j <= n {
                j = j + 1;
            }
            let s = j;
            while j < n && j < FC_CKCAP && fc_ckb[j] != '|' fuel FC_CKCAP {
                j = j + 1;
            }
            if fc_nd == FC_MAXD {
                flush();
                exit(8);
            }
            fc_dk[fc_nd] = cls;
            fc_ds[fc_nd] = s;
            fc_de[fc_nd] = j;
            fc_nd = fc_nd + 1;
            i = j;
        }
        while i < n && i < FC_CKCAP && fc_ckb[i] != '\n' fuel FC_CKCAP {
            i = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- states and arguments (fuzz_checker.rs) ----

fn fc_slots_init() -> u64 {
    u_set(FC_POOL, 0, 0, 0, 0);
    u_set(FC_POOL + 1, 1, 0, 0, 0);
    u_set(FC_POOL + 2, 2, 0, 0, 0);
    u_set(FC_POOL + 3, U64_MAX, U64_MAX, M32, 0);
    u_set(FC_ONE, 1, 0, 0, 0);
    u_set(FC_MAX, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    u_set(FC_K77, 77, 0, 0, 0);
    u_zero(FC_Z);
    return 0;
}

// fc_below(n) for a slot offset below n (n at most 4).
fn fc_pick(n: u64) -> u64 {
    let r = fc_below(n);
    if r >= n || r >= 4 {
        fc_halt();
        return 0;
    }
    return r;
}

fn fc_value(d: u64) -> u64 {
    if d >= U_POOL {
        fc_halt();
        return 0;
    }
    let c = fc_below(13);
    if c == 0 {
        return u_zero(d);
    }
    if c == 1 {
        return u_set(d, 1, 0, 0, 0);
    }
    if c == 2 {
        return u_set(d, 2, 0, 0, 0);
    }
    if c == 3 {
        return u_set(d, U64_MAX, U64_MAX, 0, 0);
    }
    if c == 4 {
        return u_set(d, U64_MAX - 1, U64_MAX, 0, 0);
    }
    if c == 5 {
        return u_set(d, 0, 0, 1, 0);
    }
    if c == 6 {
        return u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    }
    if c == 7 {
        return u_set(d, U64_MAX - 1, U64_MAX, U64_MAX, U64_MAX);
    }
    if c == 8 {
        return u_set(d, fc_next() % 1000, 0, 0, 0);
    }
    if c == 9 {
        return u_set(d, fc_next(), 0, 0, 0);
    }
    if c == 10 {
        let a = fc_next();
        let b = fc_next();
        return u_set(d, a, b, 0, 0);
    }
    if c == 11 {
        let a = fc_next();
        let b = fc_next();
        let e = fc_next();
        let f = fc_next();
        return u_set(d, a, b, e, f);
    }
    return u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX >> 1);
}

// d = near(d): one more or one less (unless that wraps), or itself.
fn fc_near(d: u64) -> u64 {
    if d >= U_POOL {
        fc_halt();
        return 0;
    }
    let c = fc_below(4);
    if c == 0 {
        if u_add(FC_T2, d, FC_ONE) == 0 {
            u_copy(d, FC_T2);
        }
    } else if c == 1 {
        if u_sub(FC_T2, d, FC_ONE) == 0 {
            u_copy(d, FC_T2);
        }
    }
    return 0;
}

// An amount for a cell: 0 with chance num/den, else small or value().
fn fc_amount(d: u64, num: u64, den: u64, small: u64, modulo: u64) -> u64 {
    if d >= U_POOL || modulo == 0 {
        fc_halt();
        return 0;
    }
    if num != 0 && fc_chance(num, den) {
        return u_zero(d);
    }
    if small {
        return u_set(d, fc_next() % modulo, 0, 0, 0);
    }
    return fc_value(d);
}

var fc_summ_ok: u64;
var fc_suma_ok: u64;

// One random state into interp.tl's table (random_state).
fn fc_random_state(cm: u64, cm1: u64, ca: u64) -> u64 {
    fc_interp_reset();
    let small = fc_chance(1, 2);
    u_zero(FC_SUMM);
    fc_summ_ok = 1;
    let k = 0;
    while k < 4 fuel 4 {
        fc_amount(FC_V, 2, 5, small, 50);
        if fc_summ_ok && u_add(FC_SUMM, FC_SUMM, FC_V) != 0 {
            fc_summ_ok = 0;
        }
        fc_st_put(0, FC_POOL + k, FC_Z, FC_V);
        k = k + 1;
    }
    u_zero(FC_SUMA);
    fc_suma_ok = 1;
    k = 0;
    while k < 16 fuel 16 {
        fc_amount(FC_V, 3, 5, small, 50);
        if fc_suma_ok && u_add(FC_SUMA, FC_SUMA, FC_V) != 0 {
            fc_suma_ok = 0;
        }
        fc_st_put(1, FC_POOL + k / 4, FC_POOL + k % 4, FC_V);
        k = k + 1;
    }
    if fc_chance(1, 3) {
        fc_amount(FC_V, 0, 1, small, 50);
        if fc_summ_ok && u_add(FC_SUMM, FC_SUMM, FC_V) != 0 {
            fc_summ_ok = 0;
        }
        fc_st_put(0, FC_K77, FC_Z, FC_V);
    }
    let i = 0;
    while i < 3 fuel 3 {
        fc_amount(FC_S + i, 0, 1, small, 400);
        if i > 0 {
            if fc_chance(1, 2) {
                let j = fc_pick(i);
                u_copy(FC_S + i, FC_S + j);
                fc_near(FC_S + i);
            }
        }
        i = i + 1;
    }
    if !fc_summ_ok {
        u_copy(FC_SUMM, FC_MAX);
    }
    if !fc_suma_ok {
        u_copy(FC_SUMA, FC_MAX);
    }
    if cm {
        u_copy(FC_S, FC_SUMM);
    }
    if ca {
        u_copy(FC_S + 2, FC_SUMA);
    }
    if cm1 {
        u_copy(FC_S + 1, FC_SUMM);
    }
    if fc_chance(1, 2) {
        // i over 1, 2, 0.
        let n = 0;
        while n < 3 fuel 3 {
            let s = (n + 1) % 3;
            n = n + 1;
            if (s == 0 && cm) || (s == 1 && cm1) || (s == 2 && ca) {
                continue;
            }
            if fc_chance(1, 2) {
                let j = fc_pick(3);
                u_copy(FC_T, FC_S + j);
                fc_near(FC_T);
                u_copy(FC_S + s, FC_T);
            }
        }
    }
    // Scalar s<i> is state 2 + i (after m and a; fuzz_checker.rs's
    // scalar_key had 3 + i, which never set s0 and put s2 in no state).
    i = 0;
    while i < 3 fuel 3 {
        fc_st_put(2 + i, FC_Z, FC_Z, FC_S + i);
        i = i + 1;
    }
    return 0;
}

// The arguments of op into IS_ARG.. (args_for).
fn fc_args(op: u64) -> u64 {
    if op >= MAX_OPS {
        fc_halt();
        return 0;
    }
    let np = op_np[op];
    let p0 = op_p0[op];
    if p0 >= MAX_ALL_PARAMS {
        fc_halt();
        return 0;
    }
    let p = 0;
    while p < np && p < MAX_PARAMS fuel MAX_PARAMS {
        let q = p0 + p;
        let ty = 0;
        if q < MAX_ALL_PARAMS {
            ty = pa_ty[q];
        }
        if ty == 0 {
            u_copy(IS_ARG + p, FC_POOL + fc_pick(4));
        } else if fc_chance(2, 5) {
            let k0 = FC_POOL + fc_pick(4);
            let c = fc_below(3);
            if c == 0 {
                fc_st_get(FC_T, 2 + fc_below(3), FC_Z, FC_Z);
            } else if c == 1 {
                fc_st_get(FC_T, 0, k0, FC_Z);
            } else {
                let k1 = FC_POOL + fc_pick(4);
                fc_st_get(FC_T, 1, k0, k1);
            }
            if fc_chance(1, 3) {
                u_sub(FC_T, FC_MAX, FC_T);
            }
            fc_near(FC_T);
            u_copy(IS_ARG + p, FC_T);
        } else {
            fc_value(IS_ARG + p);
        }
        p = p + 1;
    }
    return 0;
}

// What the search found: 0 nothing, 1 a fault, 2 a broken invariant (its
// index in fc_vinv).
var fc_vinv: u64;

// Run op from many invariant-satisfying states (search); the first fault
// or broken invariant ends it.
fn fc_search(op: u64) -> u64 {
    let found = 0;
    let it = 0;
    while it < FC_TRIES fuel FC_TRIES {
        if found >= FC_BUDGET {
            break;
        }
        it = it + 1;
        fc_random_state(fc_cm, fc_cm1, fc_ca);
        if fc_invariants() != NIL {
            continue;
        }
        found = found + 1;
        let c = 0;
        while c < 6 fuel 6 {
            fc_args(op);
            let r = fc_interp_call(op);
            fc_calls = fc_sum(fc_calls, 1);
            if r == STOP_OVERFLOW || r == STOP_UNDERFLOW {
                return 1;
            }
            let inv = fc_invariants();
            if inv != NIL {
                fc_vinv = inv;
                return 2;
            }
            c = c + 1;
        }
    }
    return 0;
}

// Does diagnostic d name op (its name in fc_ckb equals op's in src)?
fn fc_diag_is(d: u64, op: u64) -> u64 {
    if d >= FC_MAXD || op >= MAX_OPS {
        return 0;
    }
    let a = fc_ds[d];
    let ae = fc_de[d];
    let s = op_s[op];
    let se = op_e[op];
    if ae < a || se < s || a >= FC_CKCAP || s >= MAX_SRC {
        return 0;
    }
    let n = ae - a;
    if n != se - s {
        return 0;
    }
    let i = 0;
    while i < n && i < FC_CKCAP fuel FC_CKCAP {
        let x = a + i;
        let y = s + i;
        if x >= FC_CKCAP || y >= MAX_SRC {
            return 0;
        }
        if fc_ckb[x] != src[y] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The child: parse the program in src and fuzz every operation; prints
// "R acc calls sem just other wrong rng" and one "W" line per wrong ok.
fn fc_child() -> ! {
    if lex() != 0 {
        exit(9);
    }
    fc_program();
    fc_interp_init();
    let op = 0;
    while op < n_ops && op < MAX_OPS fuel MAX_OPS {
        let d = 0;
        while d < fc_nd && d < FC_MAXD fuel FC_MAXD {
            if fc_diag_is(d, op) {
                break;
            }
            d = d + 1;
        }
        if d == fc_nd || d >= FC_MAXD {
            fc_acc = fc_sum(fc_acc, 1);
            let v = fc_search(op);
            if v != 0 {
                fc_wrong = fc_sum(fc_wrong, 1);
                put('W');
                put(' ');
                put_src(op_s[op], op_e[op]);
                put(' ');
                if v == 1 {
                    fc_puts(bufaddr(fc_kw) + 5, 9);
                    put_num(stop);
                } else {
                    fc_puts(bufaddr(fc_kw) + 24, 10);
                    let vi = fc_vinv;
                    if vi < MAX_INVS {
                        put_src(inv_s[vi], inv_e[vi]);
                    }
                }
                put('\n');
            }
        } else if fc_dk[d] == 1 {
            fc_sem = fc_sum(fc_sem, 1);
            if fc_search(op) != 0 {
                fc_just = fc_sum(fc_just, 1);
            }
        } else {
            fc_other = fc_sum(fc_other, 1);
        }
        op = op + 1;
    }
    put('R');
    put(' ');
    put_num(fc_acc);
    put(' ');
    put_num(fc_calls);
    put(' ');
    put_num(fc_sem);
    put(' ');
    put_num(fc_just);
    put(' ');
    put_num(fc_other);
    put(' ');
    put_num(fc_wrong);
    put(' ');
    put_num(fc_rng);
    put('\n');
    flush();
    exit(0);
    return 0;
}

var fc_rp: u64;

// The next decimal number of the child's report at fc_rp.
fn fc_rnum() -> u64 {
    let n = fc_resn;
    let rp = fc_rp;
    while rp < n && rp < FC_CKCAP && fc_res[rp] == ' ' fuel FC_CKCAP {
        rp = rp + 1;
    }
    let v = 0;
    let it = 0;
    while rp < n && rp < FC_CKCAP && it < 21 fuel 21 {
        let ch = fc_res[rp];
        if ch < '0' || ch > '9' {
            break;
        }
        it = it + 1;
        v = wadd(wmul(v, 10), ch - '0');
        rp = rp + 1;
    }
    fc_rp = rp;
    return v;
}

// The program under test into src: the tip20 source (n bytes) or the
// generator's program.
fn fc_load_tip(n: u64) -> u64 {
    let i = 0;
    while i < n && i < MAX_SRC fuel MAX_SRC {
        src[i] = fc_tip[i];
        i = i + 1;
    }
    len = i;
    return 0;
}

fn fc_load_gen() -> u64 {
    let n = fc_bn;
    let i = 0;
    while i < n && i < FC_BCAP fuel FC_BCAP {
        src[i] = fc_buf[i];
        i = i + 1;
    }
    len = i;
    return 0;
}

var fc_dflt_tip: [u8; 32] = "examples/tip20_core.tl";

fn fc_run() -> u64 {
    // No arguments (scripts/test.sh's src-tl/tests hook, run from the
    // repository root): the in-process checker, 300 programs of seed
    // 0x5eedc4ec. CHECK "-" also means in process.
    let check = 0;
    let tip = bufaddr(fc_dflt_tip);
    let seed = 1592640748;
    let programs = 300;
    if argc() >= 6 {
        let ca = sys_argv(2);
        check = ca;
        if load8(ca) == '-' && load8(ca + 1) == 0 {
            check = 0;
        }
        tip = sys_argv(3);
        seed = fc_parse_u64(sys_argv(4));
        programs = fc_parse_u64(sys_argv(5));
    }
    let tipn = sys_read_file(tip, bufaddr(fc_tip), MAX_SRC);
    if tipn == U64_ALL || tipn >= MAX_SRC {
        flush();
        exit(2);
    }
    fc_slots_init();
    fc_rng = seed;
    let parse_fail = 0;
    let acc_whole = 0;
    let acc_ops = 0;
    let calls = 0;
    let sem = 0;
    let just = 0;
    let other = 0;
    let wrong = 0;
    let crashes = 0;
    let genesis = 0;
    let n = 0;
    let it = 0;
    while n < programs && it < FC_PROGS fuel FC_PROGS {
        it = it + 1;
        if n == 0 {
            fc_load_tip(tipn);
        } else {
            fc_gen_program();
            fc_load_gen();
        }
        fc_check(check);
        if fc_ckst != 0 {
            parse_fail = fc_sum(parse_fail, 1);
            if parse_fail <= 3 {
                put_num(fc_ckst);
                put(' ');
                fc_puts(bufaddr(fc_ckb), fc_ckn);
                put_src(0, len);
            }
            n = n + 1;
            continue;
        }
        fc_parse_diags();
        let d = 0;
        while d < fc_nd && d < FC_MAXD fuel FC_MAXD {
            if fc_dk[d] == 2 {
                genesis = fc_sum(genesis, 1);
                break;
            }
            d = d + 1;
        }
        if fc_nd == 0 {
            acc_whole = fc_sum(acc_whole, 1);
        }
        if n == 0 {
            n = n + 1;
            continue;
        }
        fc_acc = 0;
        fc_calls = 0;
        fc_sem = 0;
        fc_just = 0;
        fc_other = 0;
        fc_wrong = 0;
        let pid = sys_fork_capture();
        if pid == 0 {
            fc_child();
        }
        let rn = fc_kept(sys_collect(bufaddr(fc_res), FC_CKCAP));
        fc_resn = rn;
        let st = sys_wait(pid);
        // The R line is last; W lines before it.
        let r0 = rn;
        if rn > 0 {
            r0 = rn - 1;
        }
        let back = 0;
        while r0 > 0 && r0 <= FC_CKCAP && back < FC_CKCAP && fc_res[r0 - 1] != '\n' fuel FC_CKCAP {
            back = back + 1;
            r0 = r0 - 1;
        }
        let rc = 0;
        if r0 < FC_CKCAP {
            rc = fc_res[r0];
        }
        if st != 0 || rn == 0 || rc != 'R' {
            crashes = fc_sum(crashes, 1);
            if crashes <= 3 {
                put_str_crash(st);
                fc_puts(bufaddr(fc_res), rn);
                put_src(0, len);
            }
            n = n + 1;
            continue;
        }
        fc_rp = r0 + 1;
        acc_ops = fc_sum(acc_ops, fc_rnum());
        calls = fc_sum(calls, fc_rnum());
        sem = fc_sum(sem, fc_rnum());
        just = fc_sum(just, fc_rnum());
        other = fc_sum(other, fc_rnum());
        let w = fc_rnum();
        fc_rng = fc_rnum();
        if w > 0 {
            if wrong < 5 {
                put_wrong();
                if r0 <= rn {
                    fc_puts(bufaddr(fc_res), r0);
                }
                put_src(0, len);
            }
            wrong = fc_sum(wrong, w);
        }
        n = n + 1;
    }
    if just > sem {
        rt_fatal(1);
        return 1;
    }
    let over = sem - just;
    let den = sem;
    if den == 0 {
        den = 1;
    }
    if over > 9223372036854775 || den > 4611686018427387903 {
        rt_fatal(1);
        return 1;
    }
    let tenths = fc_sum(over * 2000, den) / (2 * den);
    fc_msgi = 0;
    fc_msg_part(0);
    fc_put_hex(seed);
    fc_msg_part(0);
    put_num(programs);
    fc_msg_part(0);
    put_num(parse_fail);
    fc_msg_part(0);
    put_num(acc_whole);
    fc_msg_part(0);
    put_num(acc_ops);
    fc_msg_part(0);
    put_num(calls);
    fc_msg_part(0);
    put_num(wrong);
    fc_msg_part(0);
    put_num(sem);
    fc_msg_part(0);
    put_num(just);
    fc_msg_part(0);
    put_num(over);
    fc_msg_part(0);
    put_num(tenths / 10);
    put('.');
    put_num(tenths % 10);
    fc_msg_part(0);
    put_num(other);
    fc_msg_part(0);
    fc_msgi = 0;
    fc_msg_part(1);
    put_num(programs);
    fc_msg_part(1);
    put_num(parse_fail);
    fc_msg_part(1);
    put_num(acc_whole);
    fc_msg_part(1);
    put_num(acc_ops);
    fc_msg_part(1);
    put_num(calls);
    fc_msg_part(1);
    put_num(wrong);
    fc_msg_part(1);
    put_num(sem);
    fc_msg_part(1);
    put_num(just);
    fc_msg_part(1);
    put_num(over);
    fc_msg_part(1);
    put_num(other);
    fc_msg_part(1);
    put_num(crashes);
    fc_msg_part(1);
    put_num(genesis);
    fc_msg_part(1);
    flush();
    if parse_fail != 0 || wrong != 0 || crashes != 0 || genesis != 0 {
        return 1;
    }
    // The default run must reproduce the Rust test's counts for seed
    // 0x5eedc4ec and 300 programs, which pins the same random stream.
    if argc() < 6 {
        if acc_whole != 53 || acc_ops != 165 || calls != 33501 || sem != 411 || just != 251 || other != 0 {
            return 1;
        }
    }
    return 0;
}

var fc_lbl: [u8; 32] = "CRASH status WRONG OK ";

fn put_str_crash(st: u64) -> u64 {
    fc_puts(bufaddr(fc_lbl), 13);
    put_num(st);
    return put('\n');
}

fn put_wrong() -> u64 {
    fc_puts(bufaddr(fc_lbl) + 13, 9);
    return put('\n');
}

fn fc_gen_mode() -> u64 {
    let seed = fc_parse_u64(sys_argv(2));
    let n = fc_parse_u64(sys_argv(3));
    let s = 0;
    while s < n && s < FC_PROGS fuel FC_PROGS {
        fc_rng = wadd(seed, s);
        fc_gen_program();
        fc_puts(bufaddr(fc_buf), fc_bn);
        put(0);
        s = s + 1;
    }
    flush();
    return 0;
}

fn main() -> u64 {
    init_words();
    fc_init();
    if argc() < 2 {
        return fc_run();
    }
    let mode = sys_argv(1);
    if load8(mode) == 'g' {
        return fc_gen_mode();
    }
    if argc() < 6 {
        exit(2);
    }
    return fc_run();
}
@kinds("a test or tool driver: compares its FC_, STOP_ kinds as numbers");
