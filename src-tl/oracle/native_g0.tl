// The oracle's third side: gen0's tl0 module for the program, the code the
// node links, run as the replay's native side. It runs the module
// src-tl/gen0.tl emits for the program with prefix g0m (tests/oracle/run.sh
// builds one replay per program with it), so a trace recorded against
// Tempo's Rust precompiles checks the generated code too. oracle/native_off.tl
// has the same API with no native side. Its cells are a table of their own in interp.tl's hash table
// code, as native.tl's; the module reaches them through g0m_get and g0m_put.
//
// Build after rt.tl u256.tl lex.tl parse.tl num.tl prover.tl check.tl
// interp.tl sys.tl x86.tl errs.tl exec/word.tl node/pc_lg.tl and the module.

const NAT_ON = 1;
const NAT_FAULT = 4;

@range(140737488355328) var nat_tab: u64;
@range(134217728) var nat_cap: u64;
@range(134217728) var nat_used: u64;
var nat_ready: u64;
var nat_args: u64;
var nat_stop_s: u64;
var nat_stop_e: u64;
var nat_calls: u64;
var nat_faults: u64;
// 1 while a rollback op runs (g0m_put journals its writes)
var nat_rb: u64;
// The cells' first table (NAT_TAB0 entries; interp.tl's st_grow moves them
// to a bigger one) and the module's argument words.
const NAT_TAB0 = 64;
const NAT_TAB0W = 896;
var nat_tab_b: [u8; 7168];
var nat_args_b: [u8; 384];

@total fn nat_swap() -> u64 {
    let t = tab;
    tab = nat_tab;
    nat_tab = t;
    let c = tab_cap;
    tab_cap = nat_cap;
    nat_cap = c;
    let u = tab_used;
    tab_used = nat_used;
    nat_used = u;
    return 0;
}

@total fn nat_init() -> u64 {
    nat_reset();
    nat_args = bufaddr(nat_args_b);
    w_init();
    return 0;
}

// Empty the cells: a zeroed first table again.
@total fn nat_reset() -> u64 {
    let b = bufaddr(nat_tab_b);
    let i = 0;
    while i < NAT_TAB0W fuel NAT_TAB0W {
        store64(b + i * 8, 0);
        i = i + 1;
    }
    if b >= 140737488355328 {
        exit(77);
        return 0;
    }
    nat_tab = b;
    nat_cap = NAT_TAB0;
    nat_used = 0;
    return 0;
}

@total fn nat_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    nat_swap();
    side_st_put(s, k0, k1, v);
    nat_swap();
    return 0;
}

@total fn nat_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 {
    nat_swap();
    side_get(d, s, k0, k1);
    nat_swap();
    return 0;
}

// Limb slot q = the word at p.
@total @span(p, 32) fn g0n_in(q: u64, p: u64) -> u64 {
    if q >= U_LIMBS / 4 {
        rt_fatal(2);
        return 0;
    }
    let j = 0;
    while j < 4 fuel 4 {
        limb[q * 4 + j] = load64(p + 8 * j);
        j = j + 1;
    }
    return 0;
}

// The module's cells (called inside nat_call, where the tables are swapped
// already), keys and value through slots IS_K0, IS_K1 and IS_V (st_grow
// uses IS_T2 and IS_CUR).
@total @span(d, 32, k0, 32, k1, 32) fn g0m_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 {
    g0n_in(IS_K0, k0);
    g0n_in(IS_K1, k1);
    side_get(IS_V, s, IS_K0, IS_K1);
    let j = 0;
    while j < 4 fuel 4 {
        store64(d + 8 * j, limb[IS_V * 4 + j]);
        j = j + 1;
    }
    return 0;
}

// A rollback op's writes are journaled (interp.tl's journal, the cell's old
// value in IS_CUR), so its revert after writes leaves the cells as they
// were, as the interpreter's own call does (any other op reverts before
// its first write).
@total @span(k0, 32, k1, 32, v, 32) fn g0m_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    g0n_in(IS_K0, k0);
    g0n_in(IS_K1, k1);
    if nat_rb {
        side_get(IS_CUR, s, IS_K0, IS_K1);
        g0n_journal(s);
    }
    g0n_in(IS_V, v);
    return side_st_put(s, IS_K0, IS_K1, IS_V);
}

@total fn g0n_journal(s: u64) -> u64 { return journal(s); }

// A fresh op's unpacked read ("node fresh"): the replay's cells are not
// packed words, so there is nothing to forget.
@total fn g0m_pfresh() -> u64 {
    return 0;
}

// A fresh let's packed word ("node fresh OP CELL"): likewise nothing to
// forget.
@total fn g0m_pforget(s: u64, k0: u64, k1: u64) -> u64 {
    return 0;
}

// The error table (errs.tl's Program::errors, the module's numbering); 1
// when the module is not the program's (its op count differs).
@total fn nat_compile() -> u64 {
    g_n_errs = 0;
    let o = 0;
    while o < n_ops fuel MAX_OPS {
        if o >= MAX_OPS {
            break;
        }
        nat_g_errors(op_body[o]);
        o = o + 1;
    }
    if n_ops != g0m_N_OPS {
        return 1;
    }
    nat_ready = 1;
    return 0;
}

fn nat_g_errors(st: u64) -> u64 { return g_errors(st); }

// The module's array arguments (lang3) read the call's ABI data (its
// g0m_aj / g0m_an and pa_data, pa_len, as node/pc_abi.tl's decoder leaves
// them): nat_abi lays the interpreter's arrays (it_aptr, it_alen, as the
// replay set them) out as calldata, a head word per parameter (an array's
// holds its offset) and each array's length and big-endian elements.
var pa_data: u64;
var pa_len: u64;
var nat_cd: u64;
var nat_cw: u64;
const NAT_CD_WORDS = 4096;
var nat_cd_b: [u8; 131072];
var nat_cw_b: [u8; 32];
@total fn nat_abi(op: u64) -> u64 {
    nat_cd = bufaddr(nat_cd_b);
    nat_cw = bufaddr(nat_cw_b);
    if op >= MAX_OPS {
        rt_fatal(31);
        return 0;
    }
    let np = op_np[op];
    let p0 = op_p0[op];
    let o = np * 32;
    let p = 0;
    while p < np fuel MAX_PARAMS {
        g0m_aj[p] = p;
        g0m_an[p] = 0;
        lr_set(bufaddr(nat_cw_b), 0, 0, 0, 0);
        let k = p0 + p;
        if k >= MAX_ALL_PARAMS {
            rt_fatal(31);
            return 0;
        }
        if pa_role[k] == 1 {
            let n = it_alen[p];
            if n > NAT_CD_WORDS || o > NAT_CD_WORDS * 32 || o / 32 + 1 + n > NAT_CD_WORDS {
                rt_fatal(31);
                return 0;
            }
            g0m_an[p] = n;
            lr_set(bufaddr(nat_cw_b), o, 0, 0, 0);
            w_to_be(nat_cd, p * 32, nat_cw);
            lr_set(bufaddr(nat_cw_b), n, 0, 0, 0);
            w_to_be(nat_cd, o, nat_cw);
            o = o + 32;
            let i = 0;
            while i < n fuel NAT_CD_WORDS {
                w_to_be(nat_cd, o, wadd(it_aptr[p], i * 32));
                if o > NAT_CD_WORDS * 32 {
                    rt_fatal(31);
                    return 0;
                }
                o = o + 32;
                i = i + 1;
            }
        } else {
            w_to_be(nat_cd, p * 32, nat_cw);
        }
        p = p + 1;
    }
    pa_data = nat_cd;
    pa_len = o;
    return 0;
}

// Run op through the module with arguments IS_ARG.. on the side's cells.
@total fn nat_call(op: u64) -> u64 {
    nat_calls = wadd(nat_calls, 1);
    nat_abi(op);
    if op >= MAX_OPS {
        rt_fatal(31);
        return 0;
    }
    let n = op_np[op] * 4;
    let j = 0;
    while j < n fuel 48 {
        store64(bufaddr(nat_args_b) + j * 8, limb[IS_ARG * 4 + j]);
        j = j + 1;
    }
    let r = g0n_run(op);
    if r == 0 {
        return STOP_NONE;
    }
    if r == LR_FAULT || r > g_n_errs {
        nat_faults = wadd(nat_faults, 1);
        return NAT_FAULT;
    }
    nat_stop_s = g_err_s[r - 1];
    nat_stop_e = g_err_e[r - 1];
    return STOP_REVERT;
}

// The constants as the replay set them (TOKEN from NEW), then op on the
// side's cells, rolled back when a rollback op fails.
@total fn g0n_run(op: u64) -> u64 {
    let c = 0;
    while c < n_consts fuel MAX_CONSTS {
        if c >= MAX_CONSTS {
            break;
        }
        let p = g0n_const(c);
        let i = 0;
        while i < 4 fuel 4 {
            store64(p + 8 * i, limb[(CN_SLOT + c) * 4 + i]);
            i = i + 1;
        }
        c = c + 1;
    }
    nat_swap();
    jr_n = 0;
    nat_rb = op_rollback(op);
    let r = g0m_call(op, bufaddr(nat_args_b));
    if r != 0 && nat_rb {
        g0n_rollback();
    }
    jr_n = 0;
    nat_rb = 0;
    nat_swap();
    return r;
}

// The module's constant word c (c < n_consts, its own constant count, which
// gen0 emits no name for).
@trusted("g0m_const(c) for c < n_consts, the module's own constant count (gen0 emits no name for it)") @span(return, 32) fn g0n_const(c: u64) -> u64 { return g0m_const(c); }

@total fn g0n_rollback() -> u64 { return rollback(); }
@halts("a test or tool: bad input or a failed check stops it");
