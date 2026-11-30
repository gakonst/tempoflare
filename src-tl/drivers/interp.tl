// Differential driver for src-tl/interp.tl (built from rt.tl u256.tl num.tl
// lex.tl parse.tl interp.tl drivers/interp.tl). stdin is a .tl program, one
// 0 byte, then whitespace-separated commands:
//
//   o K a0.0 a0.1 a0.2 a0.3 a1.0 ...   run op K on its arguments, each a
//                                      U256 as 4 decimal limbs, low first
//   d                                  dump the state
//   g SEED N                           generate and run N random ops
//   r                                  reset the state to empty
//   x S k0.0 .. k1.0 .. v.0 ..         write cell (S, k0, k1) = v: the
//                                      environment (extern cells, setup)
//
// g is the DST generator in tl0: SplitMix64 from SEED picks each op and its
// arguments (addresses from a six-address pool that favours its first three,
// so aliasing is common; amounts from edge values and existing cells) and
// prints the op as an o command line before its outcome line, so the
// differential test replays exactly what ran. Arguments follow parameter
// types: u64s are small policy ids or random 64-bit words, bytes32s are
// drawn from 0, 1, 2 and the program's bytes32 constants (role ids). Before
// the first op and now and then after, it redraws every extern cell over
// its key domains and grants a few bool cells (roles), printing each write
// as an x command line (no outcome line follows it).
//
// Per o it prints "<outcome> <name> <cells> <hash> <invariant>": the
// outcome "ok -", "revert NAME" or "fault overflow|underflow", the number of
// nonzero cells, st_hash() and the first failing invariant or "-". Per d it
// prints "cell <var> <k0 limbs> <k1 limbs> <value limbs>" per nonzero cell,
// in table order, then "end". A program that does not parse prints
// "error <kind> <line>" and exits 1, as drivers/parse.tl does.

@range(16777217) var ip: u64;
var total_len: u64;

fn skip_ws() -> u64 {
    let fk35 = 0;
    while fk35 < MAX_SRC && ip < total_len && ip < MAX_SRC && (src[ip] == ' ' || src[ip] == '\n' || src[ip] == '\t' || src[ip] == '\r') fuel MAX_SRC {
        ip = ip + 1;
        fk35 = fk35 + 1;
    }
    if fk35 >= MAX_SRC {
        if ip < total_len && ip < MAX_SRC && (src[ip] == ' ' || src[ip] == '\n' || src[ip] == '\t' || src[ip] == '\r') {
            fail(K_LIMIT, 0);
        }
    }
    return 0;
}

fn get_num() -> u64 {
    skip_ws();
    let v = 0;
    let fk44 = 0;
    while fk44 < 21 && ip < total_len && ip < MAX_SRC && src[ip] >= '0' && src[ip] <= '9' fuel 21 {
        let ipc = ip;
        let c = src[ipc];
        if c < '0' || c > '9' {
            fail(K_LIMIT, 0);
        }
        let d = c - '0';
        if v > 1844674407370955161 {
            fail(K_LIMIT, 0);
        }
        if v < 1844674407370955161 {
            v = v * 10 + d;
        } else {
            if d > 5 {
                fail(K_LIMIT, 0);
            }
            v = (U64_MAX - 5) + d;
        }
        ip = ipc + 1;
        fk44 = fk44 + 1;
    }
    if fk44 >= 21 {
        if ip < total_len && ip < MAX_SRC && src[ip] >= '0' && src[ip] <= '9' {
            fail(K_LIMIT, 0);
        }
    }
    return v;
}

@total fn put_str4(a: u64, b: u64, c: u64, d: u64) -> u64 {
    put(a);
    put(b);
    put(c);
    return put(d);
}

@total fn put_limbs(a: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        sp();
        if a >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        put_num(limb[a * 4 + j]);
        j = j + 1;
    }
    return 0;
}

@span(e, 32) fn put_ent_limbs(e: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        sp();
        put_num(load64(e + j * 8));
        j = j + 1;
    }
    return 0;
}

@trusted("lang3 array arguments are stored raw into the di_ab arena block (DI_AWORDS * 32 bytes), each count checked against DI_AWORDS before the stores") fn cmd_op() -> u64 {
    let op = get_num();
    if op >= n_ops {
        flush();
        rt_fatal(5);
    }
    let p = 0;
    let np = op_np[op];
    if np > MAX_PARAMS {
        fail(K_LIMIT, 0);
    }
    let used = 0;
    while p < np fuel MAX_PARAMS {
        let role = di_pa_role_at(op, p);
        if role == 1 {
            // an array (lang3): its length n, then n values of 4 limbs
            if di_ab == 0 {
                di_ab = arena_alloc(DI_AWORDS * 32);
            }
            let n = get_num();
            if n > DI_AWORDS || used + n > DI_AWORDS {
                flush();
                rt_fatal(6);
            }
            let k = 0;
            while k < n fuel DI_AWORDS {
                let j = 0;
                while j < 4 fuel 4 {
                    store64(di_ab + (used + k) * 32 + j * 8, get_num());
                    j = j + 1;
                }
                k = k + 1;
            }
            it_arr_set(p, di_ab + used * 32, n);
            used = used + n;
        } else if role == 0 {
            let j = 0;
            while j < 4 fuel 4 {
                limb[(IS_ARG + p) * 4 + j] = get_num();
                j = j + 1;
            }
        }
        p = p + 1;
    }
    // Address arguments must fit in 160 bits, u64 ones in 64.
    if !it_args_ok(op) {
        flush();
        rt_fatal(6);
    }
    return run_op(op);
}

fn get_slot(d: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        limb[d * 4 + j] = get_num();
        j = j + 1;
    }
    return 0;
}

// x S k0 k1 v: write one cell.
fn cmd_put() -> u64 {
    let s = get_num();
    if s >= n_states {
        flush();
        rt_fatal(5);
    }
    get_slot(G_K0);
    get_slot(G_K1);
    get_slot(G_V);
    return st_put(s, G_K0, G_K1, G_V);
}

// Run op on the arguments in IS_ARG.. and print its outcome line.
fn run_op(op: u64) -> u64 {
    let r = interp_call(op);
    if r == STOP_NONE {
        put('o');
        put('k');
        sp();
        put('-');
    } else if r == STOP_REVERT {
        put_str4('r', 'e', 'v', 'e');
        put('r');
        put('t');
        sp();
        put_src(stop_s, stop_e);
    } else {
        put_str4('f', 'a', 'u', 'l');
        put('t');
        sp();
        if r == STOP_DIVZERO {
            put_str4('d', 'i', 'v', 'i');
            put_str4('s', 'i', 'o', 'n');
            put_str4('_', 'b', 'y', '_');
            put_str4('z', 'e', 'r', 'o');
        } else if r == STOP_OVERFLOW {
            put_str4('o', 'v', 'e', 'r');
            put_str4('f', 'l', 'o', 'w');
        } else {
            put_str4('u', 'n', 'd', 'e');
            put('r');
            put_str4('f', 'l', 'o', 'w');
        }
    }
    sp();
    put_num(st_count());
    sp();
    put_num(st_hash());
    sp();
    let inv = it_check_invariants();
    if inv == NIL {
        put('-');
    } else {
        if inv >= MAX_INVS {
            fail(K_LIMIT, 0);
        }
        put_src(inv_s[inv], inv_e[inv]);
    }
    return put('\n');
}

fn cmd_dump() -> u64 {
    let i = 0;
    while i < tab_cap && i < MAX_TAB fuel MAX_TAB {
        let e = ent(i);
        if load64(e) != 0 && (load64(e + 80) | load64(e + 88) | load64(e + 96) | load64(e + 104)) != 0 {
            put_str4('c', 'e', 'l', 'l');
            sp();
            put_num(load64(e + 8));
            put_ent_limbs(e + 16);
            put_ent_limbs(e + 48);
            put_ent_limbs(e + 80);
            put('\n');
        }
        i = i + 1;
    }
    put('e');
    put('n');
    put('d');
    return put('\n');
}

// ---- the generator ----

const G_POOL = 65570;
const G_ONE = 65576;
const G_X = 65577;
const G_K0 = 65578;
const G_K1 = 65579;
const G_V = 65580;
// Bytes32 key values: limb slots (0, 1, 2, then the bytes32 constants).
var g_b32: [u64; 24];
var g_nb32: u64;

var rng: u64;

// SplitMix64, as tests/common's Rng.
@total fn rnext() -> u64 {
    rng = wadd(rng, 0x9e3779b97f4a7c15);
    let z = rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// Uniform in 0..n.
@total fn below(n: u64) -> u64 {
    mul64(rnext(), n);
    return m_hi;
}

@total fn gen_init() -> u64 {
    u_set(G_POOL, 0, 0, 0, 0);
    u_set(G_POOL + 1, 1, 0, 0, 0);
    u_set(G_POOL + 2, 2, 0, 0, 0);
    u_set(G_POOL + 3, 3, 0, 0, 0);
    u_set(G_POOL + 4, 1, 0, 549453824, 0);
    u_set(G_POOL + 5, U64_MAX, U64_MAX, M32, 0);
    u_set(G_ONE, 1, 0, 0, 0);
    g_b32[0] = G_POOL;
    g_b32[1] = G_POOL + 1;
    g_b32[2] = G_POOL + 2;
    let nb = 3;
    let c = 0;
    while c < n_consts fuel MAX_CONSTS {
        if cn_ty[c] == 3 {
            if nb >= 24 {
                fail(K_LIMIT, 0);
            }
            g_b32[nb] = CN_SLOT + c;
            nb = nb + 1;
        }
        c = c + 1;
    }
    g_nb32 = nb;
    return 0;
}

// The size of key type t's domain (address: the six-address pool; u64: the
// policy ids 0..3; bytes32: g_b32), and its i-th value's limb slot.
@total fn dom_n(t: u64) -> u64 {
    if t == 0 {
        return 6;
    }
    if t == 2 || t == 4 {
        return 4;
    }
    return g_nb32;
}

fn dom_at(t: u64, i: u64) -> u64 {
    // i < dom_n(t), at most 24 (g_b32's size).
    if i >= 24 {
        fail(K_LIMIT, 0);
    }
    if t == 3 {
        return g_b32[i];
    }
    return G_POOL + i;
}

// Print and do x S k0 k1 v from limb slots.
fn gen_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    put('x');
    sp();
    put_num(s);
    put_limbs(k0);
    put_limbs(k1);
    put_limbs(v);
    put('\n');
    return st_put(s, k0, k1, v);
}

// Redraw every extern cell over its key domains: a bool mostly 1, a
// bytes32 a role id, an address scalar a pool address, any other value a
// timestamp near 1000000. Then grant a few cells of each other bool map.
fn gen_env() -> u64 {
    let s = 0;
    while s < n_states fuel MAX_STATES {
        let k = st_kind[s];
        let na = 1;
        let nb = 1;
        if k >= 1 {
            na = dom_n(st_k0ty[s]);
        }
        if k == 2 {
            nb = dom_n(st_k1ty[s]);
        }
        if st_ext[s] {
            let a = 0;
            while a < na && a < 64 fuel 64 {
                let b = 0;
                while b < nb && b < 64 fuel 64 {
                    let k0 = IS_ZERO;
                    let k1 = IS_ZERO;
                    if k >= 1 {
                        k0 = dom_at(st_k0ty[s], a);
                    }
                    if k == 2 {
                        k1 = dom_at(st_k1ty[s], b);
                    }
                    if st_bool[s] {
                        u_set(G_V, below(4) != 0, 0, 0, 0);
                    } else if st_b32[s] {
                        let r = below(g_nb32);
                        if r >= g_nb32 || r >= 24 {
                            fail(K_LIMIT, 0);
                        }
                        u_copy(G_V, g_b32[r]);
                    } else if st_addr[s] {
                        let r = below(6);
                        if r >= 6 {
                            fail(K_LIMIT, 0);
                        }
                        u_copy(G_V, G_POOL + r);
                    } else {
                        let r = below(16);
                        if r >= 16 {
                            fail(K_LIMIT, 0);
                        }
                        u_set(G_V, 1000000 + r, 0, 0, 0);
                    }
                    gen_put(s, k0, k1, G_V);
                    b = b + 1;
                }
                a = a + 1;
            }
        } else if st_bool[s] && k >= 1 {
            let g = 0;
            while g < 4 fuel 4 {
                let k0 = dom_at(st_k0ty[s], below(na));
                let k1 = IS_ZERO;
                if k == 2 {
                    k1 = dom_at(st_k1ty[s], below(nb));
                }
                gen_put(s, k0, k1, G_ONE);
                g = g + 1;
            }
        }
        s = s + 1;
    }
    return 0;
}

// An amount into slot d: edge values, existing cells and their neighbours,
// random words.
fn ir_interesting(d: u64) -> u64 {
    let v = below(n_states);
    let r0 = below(6);
    if r0 >= 6 {
        fail(K_LIMIT, 0);
    }
    let k0 = G_POOL + r0;
    let r1 = below(6);
    if r1 >= 6 {
        fail(K_LIMIT, 0);
    }
    let k1 = G_POOL + r1;
    st_get(G_X, v, k0, k1);
    let c = below(16);
    if c < 2 {
        u_zero(d);
    } else if c == 2 {
        u_copy(d, G_ONE);
    } else if c == 3 {
        u_set(d, rnext() & 65535, 0, 0, 0);
    } else if c == 4 {
        u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    } else if c == 5 {
        u_set(d, U64_MAX, U64_MAX, 0, 0);
    } else if c == 6 {
        u_set(d, 0, 0, 1, 0);
    } else if c == 7 {
        u_set(d, U64_MAX - 1, U64_MAX, U64_MAX, U64_MAX);
    } else if c <= 10 {
        u_copy(d, G_X);
    } else if c == 11 {
        u_add(d, G_X, G_ONE);
    } else if c == 12 {
        u_sub(d, G_X, G_ONE);
    } else if c == 13 {
        let a = rnext();
        let b = rnext();
        let e = rnext();
        u_set(d, a, b, e, rnext());
    } else if c == 14 {
        let a = rnext();
        u_set(d, a, rnext(), 0, 0);
    } else {
        u_set(d, rnext(), 0, 0, 0);
    }
    return 0;
}

fn cmd_gen() -> u64 {
    rng = get_num();
    let n = get_num();
    gen_init();
    gen_env();
    let i = 0;
    if n > 1000000000 {
        fail(K_LIMIT, 0);
    }
    while i < n fuel 1000000000 {
        if below(64) == 0 {
            gen_env();
        }
        let op = below(n_ops);
        put('o');
        sp();
        put_num(op);
        let p = 0;
        if op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        while p < op_np[op] && p < MAX_PARAMS fuel MAX_PARAMS {
            if op >= MAX_OPS {
                fail(K_LIMIT, 0);
            }
            let t = di_pa_ty_at(op, p);
            if t == 0 {
                if rnext() >> 63 == 1 {
                    let r = below(3);
                    if r >= 3 {
                        fail(K_LIMIT, 0);
                    }
                    u_copy(IS_ARG + p, G_POOL + r);
                } else {
                    let r = below(6);
                    if r >= 6 {
                        fail(K_LIMIT, 0);
                    }
                    u_copy(IS_ARG + p, G_POOL + r);
                }
            } else if t == 2 {
                if below(4) != 0 {
                    let r = below(4);
                    if r >= 4 {
                        fail(K_LIMIT, 0);
                    }
                    u_copy(IS_ARG + p, G_POOL + r);
                } else {
                    u_set(IS_ARG + p, rnext(), 0, 0, 0);
                }
            } else if t == 3 {
                let r = below(g_nb32);
                if r >= g_nb32 || r >= 24 {
                    fail(K_LIMIT, 0);
                }
                u_copy(IS_ARG + p, g_b32[r]);
            } else {
                ir_interesting(IS_ARG + p);
            }
            put_limbs(IS_ARG + p);
            p = p + 1;
        }
        put('\n');
        run_op(op);
        i = i + 1;
    }
    return 0;
}

// The commands after the program: src[0..len] holds the program, a 0 byte
// and the commands (main reads them all from stdin; tlc run loads the
// program from a file and appends stdin).
fn ir_go() -> u64 {
    total_len = len;
    let z = 0;
    while z < total_len && z < MAX_SRC && src[z] != 0 fuel MAX_SRC {
        z = z + 1;
    }
    len = z;
    // A sugared program is rewritten in place (lex.tl dsl_run): the
    // commands after it move with it.
    dsl_tail = total_len;
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    total_len = dsl_tail;
    dsl_tail = 0;
    z = len;
    program();
    len = total_len;
    interp_init();
    ip = z + 1;
    let fk497 = 0;
    while fk497 < MAX_SRC fuel MAX_SRC {
        skip_ws();
        if ip >= total_len || ip >= MAX_SRC {
            break;
        }
        let c = src[ip];
        ip = ip + 1;
        if c == 'o' {
            cmd_op();
        } else if c == 'd' {
            cmd_dump();
        } else if c == 'r' {
            interp_reset();
        } else if c == 'g' {
            cmd_gen();
        } else if c == 'x' {
            cmd_put();
        } else {
            flush();
            rt_fatal(4);
        }
        fk497 = fk497 + 1;
    }
    if fk497 >= MAX_SRC {
        fail(K_LIMIT, 0);
    }
    flush();
    return 0;
}

// lang3 array arguments' values (cmd_op), allocated on first use.
const DI_AWORDS = 4096;
var di_ab: u64;

@total fn di_pa_role_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let b = op_p0[op];
    if b >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    return pa_role[j];
}

// pa_ty[op_p0[op] + k], with the checks' bounds on both indexes.
@total fn di_pa_ty_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let b = op_p0[op];
    if b >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    return pa_ty[j];
}
@halts("a test or tool: bad input or a failed check stops it");
