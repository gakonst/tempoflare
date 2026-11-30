// Native-code soundness in tl0: tests/fuzz_native.rs , parse.tl parses it,
// check.tl checks each op, and the accepted ops form a program that is
// parsed and checked again (it must pass) and compiled by gen0 into the
// module the node would link, run in a module host per program
// (dst/native_g0.tl). Then from random and extreme states that satisfy
// every invariant (values equal to or one off other cells, max_u256 and
// max_u128 edges, limb boundaries, conservation sums), random calls run
// through interp.tl and the module: the outcome (ok, or the same revert)
// and every cell must agree after every call.
//
// argv: [seed [programs [states [calls]]]]. Prints totals; a mismatch prints
// "MISCOMPILE" (or "CHECKER FAULT" for an interpreter fault on an accepted
// op), the call and the program, and exits 1.
// Build: rt u256 num lex parse prover check interp sys x86 errs gen0
// dst/rng dst/store dst/native_g0 tests/lib/progs dst/fuzz; run from the
// repository root (scripts/dst-host.sh builds each module host).

const FZ_X = 65590;
const FZ_D = 65591;
const FZ_A = 65592;
const FZ_B = 65593;
const FZ_S = 65594;
const FZ_MAX = 65595;
const FZ_ONE = 65596;

var fz_gen: [u8; 65536];
var fz_gn: u64;
var fz_hdr: u64;
var fz_nops: u64;
var fz_os: [u64; 8];
var fz_oe: [u64; 8];

fn fz_chance(a: u64, b: u64) -> u64 {
    return rng_below(b) < a;
}

// The next program of tests/lib/progs.tl into fz_gen, with each op's range
// (an op starts at a line beginning "op ").

fn fz_next_program() -> u64 {
    pg_gen();
    let n = len;
    fz_gn = n;
    fz_nops = 0;
    fz_hdr = n;
    if n > 65536 {
        rt_fatal(2);
        return 0;
    }
    let nops = 0;
    let i = 0;
    while i < n fuel 65536 {
        fz_gen[i] = src[i];
        let bol = 1;
        if i > 0 {
            bol = src[i - 1] == 10;
        }
        if bol && src[i] == 'o' && src[i + 1] == 'p' && src[i + 2] == ' ' {
            if nops >= 8 {
                rt_fatal(2);
                return 0;
            }
            if nops == 0 {
                fz_hdr = i;
            } else {
                fz_oe[nops - 1] = i;
            }
            fz_os[nops] = i;
            nops = nops + 1;
            fz_nops = nops;
        }
        i = i + 1;
    }
    if nops > 0 {
        fz_oe[nops - 1] = n;
    }
    return 0;
}
// An op with more lets than parse.tl's MAX_LOCALS: the Rust parser refuses
// the program too (Kind::Limit), and parse.tl's fail() would exit, so the
// fuzzer counts it as rejected without parsing it.
fn fz_over_limit() -> u64 {
    let k = 0;
    let no = fz_nops;
    while k < no && k < 8 fuel 8 {
        let n = 0;
        let i = fz_os[k];
        let e = fz_oe[k];
        if e > 65536 {
            rt_fatal(2);
            return 0;
        }
        let lim = 0;
        if e > 4 {
            lim = e - 4;
        }
        while i < lim fuel 65536 {
            if fz_gen[i] == ' ' && fz_gen[i + 1] == 'l' && fz_gen[i + 2] == 'e' && fz_gen[i + 3] == 't' && fz_gen[i + 4] == ' ' {
                n = wadd(n, 1);
            }
            i = i + 1;
        }
        if n > MAX_LOCALS {
            return 1;
        }
        k = k + 1;
    }
    if k < no {
        rt_fatal(2);
    }
    return 0;
}

var fz_acc: [u64; 8];
var fz_seen_v: [u64; 256];
var fz_seen_a: [u64; 256];
var fz_seen_b: [u64; 256];
var fz_pool_done: u64;
var fz_words: [u8; 256] = "fuzz_native.tl: programs | no accepted op | fuzzed | ops | states | calls | ok | reverts | miscompiles 0|MISCOMPILE |CHECKER FAULT |RECHECK FAILURE|op |";

var fz_programs: u64;
var fz_rejected: u64;
var fz_fuzzed: u64;
var fz_ops: u64;
var fz_states: u64;
var fz_calls: u64;
var fz_oks: u64;
var fz_revs: u64;

fn fz_word(n: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < n && i < 256 fuel 256 {
        if i >= 256 {
            rt_fatal(2);
            return 0;
        }
        if fz_words[i] == '|' {
            k = k + 1;
        }
        i = i + 1;
    }
    if k < n {
        rt_fatal(2);
        return 0;
    }
    let go = 1;
    let it = 0;
    while go && it < 256 fuel 256 {
        it = it + 1;
        if i >= 256 {
            rt_fatal(2);
            return 0;
        }
        let c = fz_words[i];
        if c == '|' {
            go = 0;
        } else {
            put(c);
            i = i + 1;
        }
    }
    if go {
        rt_fatal(2);
    }
    return 0;
}


fn fz_arg(i: u64) -> u64 {
    let n = dst_argv(i);
    let v = 0;
    let k = 0;
    let hex = 0;
    if n > 2 && dst_abuf[0] == '0' && dst_abuf[1] == 'x' {
        hex = 1;
        k = 2;
    }
    while k < n && k < 64 fuel 64 {
        let c = dst_abuf[k];
        if c != '_' {
            if c < '0' {
                rt_fatal(2);
                return 0;
            }
            if hex {
                let d = c - '0';
                if c >= 'a' {
                    d = c - 'a' + 10;
                }
                if v > U64_MAX / 16 {
                    rt_fatal(2);
                    return 0;
                }
                let t = v * 16;
                let room = U64_MAX - t;
                if d > room {
                    rt_fatal(2);
                    return 0;
                }
                v = wadd(t, d);
            } else {
                if v > U64_MAX / 10 {
                    rt_fatal(2);
                    return 0;
                }
                let t = v * 10;
                let room = U64_MAX - t;
                if c > room {
                    rt_fatal(2);
                    return 0;
                }
                v = wadd(t, c - '0');
            }
        }
        k = k + 1;
    }
    if k < n {
        rt_fatal(2);
    }
    return v;
}

// Zero parse.tl's and lex.tl's counters for a fresh program.
fn parse_reset() -> u64 {
    n_tok = 0;
    lex_line = 0;
    pos = 0;
    in_op = 0;
    n_states = 0;
    n_invs = 0;
    n_ops = 0;
    n_pa = 0;
    n_la = 0;
    n_stmts = 0;
    n_atoms = 0;
    n_exprs = 0;
    cur_p0 = 0;
    cur_np = 0;
    cur_l0 = 0;
    cur_nl = 0;
    mk0 = 0;
    mk1 = 0;
    return 0;
}

// Parse pg_out[0..pg_hdr] and the ops whose fz_acc is set (all when all).
fn parse_gen(all: u64) -> u64 {
    len = 0;
    let i = 0;
    let gn = fz_gn;
    let no = fz_nops;
    if gn > 65536 || no > 8 {
        rt_fatal(2);
        return 0;
    }
    while i < gn fuel 65536 {
        let keep = i < fz_hdr;
        let k = 0;
        while k < no fuel 8 {
            if i >= fz_os[k] && i < fz_oe[k] && (all || fz_acc[k]) {
                keep = 1;
            }
            k = k + 1;
        }
        if keep {
            let l = len;
            if l >= MAX_SRC {
                fail(K_LIMIT, 0);
                return 0;
            }
            src[l] = fz_gen[i];
            len = l + 1;
        }
        i = i + 1;
    }
    parse_reset();
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    return 0;
}

// check() of check.tl, op by op: fz_acc[o] = 1 when op o has no
// diagnostic; returns 1 when the genesis check fails (no op counts).

fn check_ops() -> u64 {
    flush();
    ck_init();
    check_genesis();
    if n_out != 0 {
        n_out = 0;
        return 1;
    }
    let o = 0;
    let no = n_ops;
    while o < no && o < MAX_OPS fuel MAX_OPS {
        let r = check_op(o);
        if o >= 8 {
            rt_fatal(2);
            return 1;
        }
        fz_acc[o] = r == 0 && n_out == 0;
        n_out = 0;
        o = o + 1;
    }
    if o < no {
        rt_fatal(2);
    }
    return 0;
}

fn fz_show_prog() -> u64 {
    put_src(0, len);
    flush();
    return 0;
}

// extreme() of fuzz_native.rs into limb slot d.
fn extreme(d: u64) -> u64 {
    let c = rng_below(14);
    if c == 0 {
        u_zero(d);
    } else if c == 1 {
        u_set(d, 1, 0, 0, 0);
    } else if c == 2 {
        u_set(d, 2, 0, 0, 0);
    } else if c == 3 {
        u_set(d, U64_MAX, U64_MAX, 0, 0);
    } else if c == 4 {
        u_set(d, U64_MAX - 1, U64_MAX, 0, 0);
    } else if c == 5 {
        u_set(d, 0, 0, 1, 0);
    } else if c == 6 {
        u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    } else if c == 7 {
        u_set(d, U64_MAX - 1, U64_MAX, U64_MAX, U64_MAX);
    } else if c == 8 {
        u_set(d, rng_next() % 1000, 0, 0, 0);
    } else if c == 9 {
        u_set(d, rng_next(), 0, 0, 0);
    } else if c == 10 {
        let a = rng_next();
        let b = rng_next();
        u_set(d, a, b, 0, 0);
    } else if c == 11 {
        rng_u256(d);
    } else if c == 12 {
        u_set(d, U64_MAX, 0, 0, 0);
    } else {
        let sh = rng_below(64);
        if sh >= 64 {
            rt_fatal(2);
            return 0;
        }
        u_set(d, 0, 1 << sh, 0, 0);
    }
    return 0;
}

// near() of fuzz_native.rs: slot d, in place.
fn near(d: u64) -> u64 {
    let c = rng_below(8);
    if c <= 1 {
        u_set(FZ_ONE, 1, 0, 0, 0);
    } else if c <= 3 {
        u_zero(FZ_ONE);
        let r = rng_below(3);
        if r >= 3 {
            rt_fatal(2);
            return 0;
        }
        limb[FZ_ONE * 4 + 1 + r] = 1;
    } else {
        return 0;
    }
    if fz_chance(1, 2) {
        if u_add(FZ_S, d, FZ_ONE) == 0 {
            u_copy(d, FZ_S);
        }
    } else if u_sub(FZ_S, d, FZ_ONE) == 0 {
        u_copy(d, FZ_S);
    }
    return 0;
}

fn shape_a(v: u64) -> u64 {
    if v >= MAX_STATES {
        rt_fatal(2);
        return 0;
    }
    if st_kind[v] == 0 {
        return 1;
    }
    return DST_ADDRS;
}

fn shape_b(v: u64) -> u64 {
    if v >= MAX_STATES {
        rt_fatal(2);
        return 0;
    }
    if st_kind[v] == 2 {
        return DST_ADDRS;
    }
    return 1;
}

fn key_slot(v: u64, a: u64, first: u64) -> u64 {
    if first && st_kind[v] == 0 {
        return IS_ZERO;
    }
    if !first && st_kind[v] != 2 {
        return IS_ZERO;
    }
    return SL_POOL + a;
}

// The native store into the interpreter's state (after interp_reset).
fn store_to_interp() -> u64 {
    interp_reset();
    let v = 0;
    while v < n_states fuel MAX_STATES {
        let a = 0;
        let na = shape_a(v);
        if na > DST_ADDRS {
            rt_fatal(2);
            return 0;
        }
        while a < na fuel DST_ADDRS {
            let b = 0;
            let nb = shape_b(v);
            if nb > DST_ADDRS {
                rt_fatal(2);
                return 0;
            }
            while b < nb fuel DST_ADDRS {
                cell_get(FZ_X, v, a, b);
                st_put(v, key_slot(v, a, 1), key_slot(v, b, 0), FZ_X);
                b = b + 1;
            }
            a = a + 1;
        }
        v = v + 1;
    }
    return 0;
}

// random_state() of fuzz_native.rs over dst/store.tl's pool: 1 when the
// store and the interpreter hold a state satisfying every invariant.
fn random_state() -> u64 {
    let t = 0;
    while t < 64 fuel 64 {
        store_clear();
        let small = fz_chance(1, 2);
        let ns = 0;
        let v = 0;
        while v < n_states fuel MAX_STATES {
            let sparse = 0;
            if st_kind[v] != 0 {
                let r = rng_below(3);
                if r >= 3 {
                    rt_fatal(2);
                    return 0;
                }
                sparse = 2 + r;
            }
            let a = 0;
            let na = shape_a(v);
            if na > DST_ADDRS {
                rt_fatal(2);
                return 0;
            }
            while a < na fuel DST_ADDRS {
                let b = 0;
                let nb = shape_b(v);
                if nb > DST_ADDRS {
                    rt_fatal(2);
                    return 0;
                }
                while b < nb fuel DST_ADDRS {
                    if rng_below(5) < sparse {
                        u_zero(FZ_X);
                    } else if ns > 0 && fz_chance(1, 4) {
                        let k = rng_below(ns);
                        if k >= 256 {
                            rt_fatal(2);
                            return 0;
                        }
                        cell_get(FZ_X, fz_seen_v[k], fz_seen_a[k], fz_seen_b[k]);
                        near(FZ_X);
                    } else if small {
                        u_set(FZ_X, rng_next() % 64, 0, 0, 0);
                    } else {
                        extreme(FZ_X);
                    }
                    cell_set(v, a, b, FZ_X);
                    if ns < 256 {
                        fz_seen_v[ns] = v;
                        fz_seen_a[ns] = a;
                        fz_seen_b[ns] = b;
                        ns = ns + 1;
                    }
                    b = b + 1;
                }
                a = a + 1;
            }
            v = v + 1;
        }
        let fits = 1;
        let i = 0;
        while i < n_invs fuel MAX_INVS {
            if inv_kind[i] == 1 {
                let m = inv_a[i];
                u_zero(FZ_D);
                let a = 0;
                let na = shape_a(m);
                if na > DST_ADDRS {
                    rt_fatal(2);
                    return 0;
                }
                while a < na fuel DST_ADDRS {
                    let b = 0;
                    let nb = shape_b(m);
                    if nb > DST_ADDRS {
                        rt_fatal(2);
                        return 0;
                    }
                    while b < nb fuel DST_ADDRS {
                        cell_get(FZ_X, m, a, b);
                        if u_add(FZ_D, FZ_D, FZ_X) != 0 {
                            fits = 0;
                        }
                        b = b + 1;
                    }
                    a = a + 1;
                }
                cell_set(inv_b[i], 0, 0, FZ_D);
            }
            i = i + 1;
        }
        if fits {
            store_to_interp();
            if it_check_invariants() == NIL {
                return 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// A random cell of the store into slot d.
fn fz_cell(d: u64) -> u64 {
    let v = rng_below(n_states);
    let a = rng_below(shape_a(v));
    let b = rng_below(shape_b(v));
    cell_get(d, v, a, b);
    return 0;
}

// args_for() of fuzz_native.rs into SL_ARG0.. and dst_argi.
fn args_for(op: u64) -> u64 {
    let j = 0;
    if op >= MAX_OPS {
        rt_fatal(2);
        return 0;
    }
    let np = op_np[op];
    let p0 = op_p0[op];
    if np > MAX_PARAMS || p0 > MAX_ALL_PARAMS {
        rt_fatal(2);
        return 0;
    }
    while j < np fuel MAX_PARAMS {
        let d = SL_ARG0 + j;
        let pi = p0 + j;
        if pi >= MAX_ALL_PARAMS {
            rt_fatal(2);
            return 0;
        }
        if pa_ty[pi] == 0 {
            let a = rng_below(DST_ADDRS);
            if a >= DST_ADDRS {
                rt_fatal(2);
                return 0;
            }
            dst_argi[j] = a;
            u_copy(d, SL_POOL + a);
        } else {
            let c = rng_below(10);
            if c <= 2 {
                fz_cell(d);
                near(d);
            } else if c == 3 {
                fz_cell(FZ_X);
                u_sub(d, FZ_MAX, FZ_X);
                near(d);
            } else if c == 4 {
                fz_cell(FZ_A);
                fz_cell(FZ_B);
                if u_cmp(FZ_A, FZ_B) >= 1 {
                    u_sub(d, FZ_A, FZ_B);
                } else {
                    u_sub(d, FZ_B, FZ_A);
                }
                near(d);
            } else {
                extreme(d);
            }
        }
        u_copy(IS_ARG + j, d);
        j = j + 1;
    }
    return 0;
}

var fz_want: u64;
var fz_got: u64;
var fz_why: u64;

// w: the word (MISCOMPILE or CHECKER FAULT); then the call, "why want got"
// (why: 1 outcome, 2 revert name, 3 a cell) and the program.
fn fz_fail(w: u64, op: u64) -> u64 {
    fz_word(w);
    fz_word(12);
    if op >= MAX_OPS {
        rt_fatal(2);
        return 0;
    }
    put_src(op_s[op], op_e[op]);
    put('(');
    let j = 0;
    let np = op_np[op];
    if np > MAX_PARAMS {
        rt_fatal(2);
        return 0;
    }
    while j < np fuel MAX_PARAMS {
        if j > 0 {
            put(',');
            put(' ');
        }
        u_put(SL_ARG0 + j);
        j = j + 1;
    }
    put(')');
    put(' ');
    put_num(fz_why);
    put(' ');
    put_num(fz_want);
    put(' ');
    put_num(fz_got);
    nl();
    fz_show_prog();
    exit(1);
    return 0;
}

fn cells_agree() -> u64 {
    let v = 0;
    while v < n_states fuel MAX_STATES {
        let a = 0;
        let na = shape_a(v);
        if na > DST_ADDRS {
            rt_fatal(2);
            return 0;
        }
        while a < na fuel DST_ADDRS {
            let b = 0;
            let nb = shape_b(v);
            if nb > DST_ADDRS {
                rt_fatal(2);
                return 0;
            }
            while b < nb fuel DST_ADDRS {
                st_get(SL_CI, v, key_slot(v, a, 1), key_slot(v, b, 0));
                cell_get(SL_CN, v, a, b);
                if u_cmp(SL_CI, SL_CN) != 1 {
                    return 0;
                }
                b = b + 1;
            }
            a = a + 1;
        }
        v = v + 1;
    }
    return 1;
}

fn fuzz_program(states: u64, calls: u64) -> u64 {
    fz_fuzzed = wadd(fz_fuzzed, 1);
    fz_ops = wadd(fz_ops, n_ops);
    let si = 0;
    while si < states && si < 1000000 fuel 1000000 {
        let have = random_state();
        if !have && si == 0 {
            store_clear();
            interp_reset();
            have = 1;
        }
        if have {
            fz_states = wadd(fz_states, 1);
            if !cells_agree() {
                fz_word(11);
                nl();
                fz_show_prog();
                exit(1);
            }
            let c = 0;
            while c < calls && c < 1000000 fuel 1000000 {
                let op = rng_below(n_ops);
                args_for(op);
                let want = interp_call(op);
                fz_calls = wadd(fz_calls, 1);
                if want >= 2 {
                    fz_fail(10, op);
                }
                let got = native_run(op);
                fz_want = want;
                fz_got = got;
                fz_why = 1;
                if got > dst_n_err || (want == 0 && got != 0) || (want == 1 && got == 0) {
                    fz_fail(9, op);
                }
                fz_why = 2;
                if want == 1 {
                    if got == 0 || got > DST_MAX_ERRS {
                        rt_fatal(2);
                        return 0;
                    }
                    if !bytes_eq(stop_s, stop_e, dst_err_s[got - 1], dst_err_e[got - 1]) {
                        fz_fail(9, op);
                    }
                }
                fz_why = 3;
                if !cells_agree() {
                    fz_fail(9, op);
                }
                if want == 0 {
                    fz_oks = wadd(fz_oks, 1);
                } else {
                    fz_revs = wadd(fz_revs, 1);
                }
                c = c + 1;
            }
            if c < calls {
                rt_fatal(2);
                return 0;
            }
        }
        si = si + 1;
    }
    if si < states {
        rt_fatal(2);
    }
    return 0;
}

fn main() -> u64 {
    init_words();
    let seed = 0x0a717e5e;
    let programs = 200;
    let states = 24;
    let calls = 12;
    if argc() > 1 {
        seed = fz_arg(1);
    }
    if argc() > 2 {
        programs = fz_arg(2);
    }
    if argc() > 3 {
        states = fz_arg(3);
    }
    if argc() > 4 {
        calls = fz_arg(4);
    }
    u_set(FZ_MAX, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    pg_seed(seed);
    rng_seed(seed ^ 0x5eed);
    let p = 0;
    while p < programs && p < 100000000 fuel 100000000 {
        fz_next_program();
        fz_programs = wadd(fz_programs, 1);
        let any = 0;
        if !fz_over_limit() {
            parse_gen(1);
            if check_ops() == 0 {
                let o = 0;
                while o < n_ops && o < 8 fuel 8 {
                    any = any | fz_acc[o];
                    o = o + 1;
                }
            }
        }
        if !any {
            fz_rejected = wadd(fz_rejected, 1);
        } else {
            parse_gen(0);
            let o = 0;
            if check_ops() != 0 {
                fz_word(11);
                nl();
                fz_show_prog();
                exit(1);
            }
            while o < n_ops && o < 8 fuel 8 {
                if !fz_acc[o] {
                    fz_word(11);
                    nl();
                    fz_show_prog();
                    exit(1);
                }
                o = o + 1;
            }
            if !fz_pool_done {
                pool_init();
                fz_pool_done = 1;
            }
            interp_init();
            load_gen();
            map_code();
            fuzz_program(states, calls);
        }
        p = p + 1;
    }
    if p < programs {
        rt_fatal(2);
        return 0;
    }
    fz_word(0);
    put_num(fz_programs);
    fz_word(1);
    put_num(fz_rejected);
    fz_word(2);
    put_num(fz_fuzzed);
    fz_word(3);
    put_num(fz_ops);
    fz_word(4);
    put_num(fz_states);
    fz_word(5);
    put_num(fz_calls);
    fz_word(6);
    put_num(fz_oks);
    fz_word(7);
    put_num(fz_revs);
    fz_word(8);
    nl();
    flush();
    return 0;
}
