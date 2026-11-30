// Differential test driver: TIP-20 op sequences through the node precompile
// (src-tl/node/pc*.tl over tl-exec's state.tl) and, from the command stream
// this prints, through examples/tip20.tl's tl0 interpreter
// (src-tl/interp.tl + drivers/interp.tl). tests/node/pc/run.sh builds both,
// feeds "SEED N" on stdin and compares.
//
// Output lines:
//   I <command>     interpreter commands: x (environment and setup cells,
//                   written to the node storage too), o (an op), d (dump)
//   N <outcome>     the node's outcome of each o: "ok" or "revert NAME"
//   N cell ...      the node's dump at each d, in drivers/interp.tl's format
//                   (states balance 0, allowance 1, total_supply 2,
//                   supply_cap 3, paused 4, roles 6), then "N end"
// The environment is kept consistent with the node: invalid_recipient (16)
// is "zero or TIP-20 prefix", reserved_recipient (17) the receive-policy
// guard, may_send / may_receive / may_mint_to (13..15) the token's compound
// TIP-403 policy (sender, recipient and mint whitelists), and the guard is
// always authorized (T6+).

const DF_NA = 7;            // address pool: 1, 2, 3, 4, zero, the token, the guard
const DF_GAS = 30000000;

var df_rng: u64;
var df_poolb: [u8; 224];    // DF_NA addresses, 32 bytes apart (20 used)
var df_envb: [u8; BE_SIZE];
var df_inpb: [u8; 256];
var df_kb: [u8; 256];
var df_vb: [u8; 64];
var df_wb: [u8; 128];
var df_a403b: [u8; 32];     // the TIP-403 registry's address (pc.tl np_a_403)
var df_issb: [u8; 32];      // ISSUER_ROLE (pc.tl np_r_issuer)
var df_ops: [u64; 16];      // ops run per tip20.tl op index
var df_rev: [u64; 16];      // of which reverted
var df_ip: u64;

@total fn df_next() -> u64 {
    df_rng = wadd(df_rng, 0x9E3779B97F4A7C15);
    let z = df_rng;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

@span(return, 32) @pre(i < DF_NA) fn df_addr(i: u64) -> u64 {
    return bufaddr(df_poolb) + 32 * i;
}

// The token: pool address 5.
@span(return, 32) fn df_tok() -> u64 {
    return df_addr(5);
}

@total fn df_sp() -> u64 {
    return put(32);
}

// 32-byte big-endian value at p as 4 decimal limbs, low first.
@span(p, 32) fn df_limbs(p: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        df_sp();
        put_num(np_be(p + 24 - 8 * j, 8));
        j = j + 1;
    }
    return 0;
}

// An address (20 bytes) as limbs.
@span(a20, 20) fn df_alimbs(a20: u64) -> u64 {
    let b = bufaddr(df_kb) + 32;
    hd_zero(b, 12);
    hd_copy(b + 12, a20, 20);
    return df_limbs(b);
}

@total fn df_zero_limbs() -> u64 {
    df_sp(); put(48); df_sp(); put(48); df_sp(); put(48); df_sp(); put(48);
    return 0;
}

@total fn df_small_limbs(v: u64) -> u64 {
    df_sp(); put_num(v); df_sp(); put(48); df_sp(); put(48); df_sp(); put(48);
    return 0;
}

// "I x S <a> <k1> <v>": one environment / setup cell for the interpreter.
@span(a20, 20) fn df_x1(s: u64, a20: u64, v: u64) -> u64 {
    put(73); df_sp(); put(120); df_sp(); put_num(s);
    df_alimbs(a20);
    df_zero_limbs();
    df_small_limbs(v);
    put(10);
    return 0;
}

// Node storage helpers (big-endian 32-byte values).
@grant(rawstate) @span(a20, 20, k32, 32, v32, 32) fn df_store(a20: u64, k32: u64, v32: u64) -> u64 {
    let e = hd_ent(a20, k32);
    if e >= SX_MAXS {
        exit(3);
    }
    let w = bufaddr(df_wb);
    w_from_be(w, v32, 0, 32);
    sx_sto_write(e, w);
    return 0;
}

@grant(rawstate) @span(a20, 20, k32, 32, v32, 32) fn df_load(a20: u64, k32: u64, v32: u64) -> u64 {
    let e = hd_ent(a20, k32);
    if e >= SX_MAXS {
        exit(3);
    }
    w_to_be(v32, 0, wadd(sx_ent(e), 40));
    return 0;
}

@span(a20, 20, k32, 32) fn df_set_u(a20: u64, k32: u64, v: u64) -> u64 {
    let vb = bufaddr(df_vb);
    np_u64_32(vb, v);
    return df_store(a20, k32, vb);
}

// policy_set[pid][a] = on (whitelist membership) at 0x403c.
@span(a20, 20) fn df_pset(pid: u64, a20: u64, on: u64) -> u64 {
    let k = bufaddr(df_kb);
    let kb = k + 64;
    np_u64_32(kb, pid);
    let k1 = k + 96;
    hd_map(k1, kb, 32, 2);
    let k2 = k + 128;
    hd_map2(k2, a20, 20, k1);
    return df_set_u(bufaddr(df_a403b), k2, on);
}

// Redraw the policy verdicts of every pool address (the guard always passes).
fn df_verdicts() -> u64 {
    let i = 0;
    while i < DF_NA fuel DF_NA {
        let a = df_addr(i);
        let s = 0;
        while s < 3 fuel 3 {
            let on = (df_next() % 12) != 0;
            if i == 6 {
                on = 1;
            }
            df_pset(6 + s, a, on);
            df_x1(13 + s, a, on);
            s = s + 1;
        }
        i = i + 1;
    }
    return 0;
}

// roles[a][ISSUER_ROLE] = on.
@pre(i < DF_NA) fn df_role(i: u64, on: u64) -> u64 {
    let a = df_addr(i);
    let k = bufaddr(df_kb);
    let iss = bufaddr(df_issb);
    let k1 = k + 64;
    hd_map(k1, a, 20, 0);
    let k2 = k + 96;
    hd_map2(k2, iss, 32, k1);
    df_set_u(df_tok(), k2, on);
    put(73); df_sp(); put(120); df_sp(); put(54);
    df_alimbs(a);
    df_limbs(iss);
    df_small_limbs(on);
    put(10);
    return 0;
}

fn df_paused(on: u64) -> u64 {
    let k = bufaddr(df_kb);
    np_u64_32(k, 12);
    df_set_u(df_tok(), k, on);
    put(73); df_sp(); put(120); df_sp(); put(52);
    df_zero_limbs(); df_zero_limbs(); df_small_limbs(on); put(10);
    return 0;
}

// supply_cap = max_u128.
fn df_cap() -> u64 {
    let v = bufaddr(df_vb);
    let k = bufaddr(df_kb);
    hd_zero(v, 16);
    let i = 16;
    while i < 32 fuel 16 {
        store8(v + i, 255);
        i = i + 1;
    }
    np_u64_32(k, 13);
    df_store(df_tok(), k, v);
    put(73); df_sp(); put(120); df_sp(); put(51);
    df_zero_limbs(); df_zero_limbs(); df_limbs(v); put(10);
    return 0;
}

var df_fork: u64;

fn df_setup() -> u64 {
    na_init();
    np_init();
    if df_fork >= 4294967296 {
        exit(2);
    }
    gas_set_fork(FORK_OSAKA, Fork(df_fork));
    hd_copy(bufaddr(df_a403b), np_c20(0x403c0000), 32);
    hd_copy(bufaddr(df_issb), np_c32(0x114e74f6ea3bd819, 0x998f78687bfcb11b, 0x140da08e9b7d222f, 0xa9c1f1ba1f2aa122), 32);
    let a403 = bufaddr(df_a403b);
    store8(df_addr(0) + 19, 1);
    store8(df_addr(1) + 19, 2);
    store8(df_addr(2) + 19, 3);
    store8(df_addr(3) + 19, 4);
    let tok = df_tok();
    store8(tok, 0x20);
    store8(tok + 1, 0xc0);
    store8(tok + 19, 1);
    let g = df_addr(6);
    store8(g, 0xb1);
    store8(g + 1, 0x0c);
    let env = bufaddr(df_envb);
    store64(env + BE_TIMESTAMP, 1800000000);
    store64(env + BE_CHAIN_ID, 4217);
    let k = bufaddr(df_kb);
    let v = bufaddr(df_vb);
    let w = bufaddr(df_wb);
    // the token has code (is_initialized)
    w_from_be(w, tok, 0, 20);
    let ti = sx_slot(w);
    if ti >= SX_MAXA {
        exit(2);
    }
    store8(v, 0xef);
    sx_set_code(ti, v, 1);
    // TIP-403: binding token -> compound policy 5 (sender 6, recipient 7,
    // mint 8: whitelists)
    let kb = k + 160;
    hd_map(k, tok, 20, 4);
    hd_zero(v, 32);
    store8(v + 23, 1);
    store8(v + 31, 5);
    df_store(a403, k, v);
    // legacy slot 7 (before T9): transfer_policy_id u64 at offset 20
    np_u64_32(k, 7);
    hd_zero(v, 32);
    store8(v + 11, 5);
    df_store(tok, k, v);
    np_u64_32(kb, 5);
    hd_map(k, kb, 32, 1);
    hd_zero(v, 32);
    store8(v + 31, 2);
    store8(v + 30, 1);
    df_store(a403, k, v);
    w_from_be(w, k, 0, 32);
    let one = w + 32;
    w_set64(one, 1);
    w_add(w, w, one);
    w_to_be(k, 0, w);
    hd_zero(v, 32);
    store8(v + 31, 6);
    store8(v + 23, 7);
    store8(v + 15, 8);
    df_store(a403, k, v);
    let p = 6;
    while p < 9 fuel 3 {
        np_u64_32(kb, p);
        hd_map(k, kb, 32, 1);
        hd_zero(v, 32);
        store8(v + 30, 1);
        df_store(a403, k, v);
        p = p + 1;
    }
    // environment for the interpreter: recipient validity, the guard
    let i = 0;
    while i < DF_NA fuel DF_NA {
        df_x1(16, df_addr(i), i == 4 || i == 5);
        df_x1(17, df_addr(i), i == 6);
        i = i + 1;
    }
    df_verdicts();
    df_cap();
    df_role(0, 1);
    df_role(1, 1);
    df_role(2, 1);
    return 0;
}

// An amount word (big-endian at p) for an op by sender index si.
@span(p, 32) @pre(si < DF_NA) fn df_amount(p: u64, si: u64) -> u64 {
    hd_zero(p, 32);
    let c = df_next() % 12;
    if c == 0 {
        return 0;
    }
    if c == 1 {
        store8(p + 31, 1);
        return 0;
    }
    if c == 2 || c == 3 {
        hd_put64be(p + 24, df_next() % 1000000);
        return 0;
    }
    if c == 11 {
        // the mint edges (tip20/mod.rs _mint): supply_cap - total_supply
        // (lands exactly on the cap), one more (SupplyCapExceeded), or
        // max_u256 - total_supply + 1 (overflows: Panic(0x11), checked first)
        let w = bufaddr(df_wb);
        let k2 = bufaddr(df_kb) + 224;
        let ts = w + 64;
        let cw = w + 96;
        np_slot(k2, T20_TOTAL);
        df_load(df_tok(), k2, p);
        w_from_be(ts, p, 0, 32);
        np_slot(k2, T20_CAP);
        df_load(df_tok(), k2, p);
        w_from_be(cw, p, 0, 32);
        let e = df_next() % 3;
        if e == 2 {
            w_zero(cw);
        }
        w_sub(cw, cw, ts);
        if e >= 1 {
            let one = w + 32;
            w_set64(one, 1);
            w_add(cw, cw, one);
        }
        w_to_be(p, 0, cw);
        return 0;
    }
    if c == 4 || c == 5 || c == 10 {
        // sender's balance (+ 0 or 1)
        let k = bufaddr(df_kb) + 192;
        np_bal_slot(k, df_addr(si));
        df_load(df_tok(), k, p);
        if c == 5 {
            let w5 = bufaddr(df_wb);
            w_from_be(w5, p, 0, 32);
            let one5 = w5 + 32;
            w_set64(one5, 1);
            w_add(w5, w5, one5);
            w_to_be(p, 0, w5);
        }
        return 0;
    }
    if c == 6 {
        let i = 16;
        while i < 32 fuel 16 {
            store8(p + i, 255);
            i = i + 1;
        }
        return 0;
    }
    if c == 7 {
        store8(p + 15, 1);
        return 0;
    }
    if c == 8 {
        let i2 = 0;
        while i2 < 32 fuel 32 {
            store8(p + i2, 255);
            i2 = i2 + 1;
        }
        return 0;
    }
    if c == 9 {
        hd_put64be(p + 24, df_next());
        return 0;
    }
    hd_put64be(p + 24, df_next() % 100000000000);
    return 0;
}

@total fn df_pick() -> u64 {
    let r = df_next() % 16;
    if r < 9 {
        return r % 3;
    }
    if r < 11 {
        return 3;
    }
    return 4 + r % 3;
}

// Calldata: selector, then words (addresses or 32-byte values).
@span(p, 32) @pre(i < 4) fn df_word(i: u64, p: u64) -> u64 {
    hd_copy(bufaddr(df_inpb) + 4 + 32 * i, p, 32);
    return 0;
}

@span(a20, 20) @pre(i < 4) fn df_aword(i: u64, a20: u64) -> u64 {
    let inp = bufaddr(df_inpb);
    hd_zero(inp + 4 + 32 * i, 12);
    hd_copy(inp + 16 + 32 * i, a20, 20);
    return 0;
}

// Revert data -> tip20.tl error name.
fn df_name() -> u64 {
    if np_out_len < 4 {
        put(63);
        return 0;
    }
    let o = np_o();
    let s = np_be(o, 4);
    if s == E_PAUSED { put(67); put(111); put(110); put(116); put(114); put(97); put(99); put(116); put(80); put(97); put(117); put(115); put(101); put(100); return 0; }
    if s == E_INVALID_RECIPIENT { put(73); put(110); put(118); put(97); put(108); put(105); put(100); put(82); put(101); put(99); put(105); put(112); put(105); put(101); put(110); put(116); return 0; }
    if s == E_POLICY_FORBIDS { put(80); put(111); put(108); put(105); put(99); put(121); put(70); put(111); put(114); put(98); put(105); put(100); put(115); return 0; }
    if s == E_ADDRESS_RESERVED { put(65); put(100); put(100); put(114); put(101); put(115); put(115); put(82); put(101); put(115); put(101); put(114); put(118); put(101); put(100); return 0; }
    if s == E_INSUFFICIENT_BALANCE { put(73); put(110); put(115); put(117); put(102); put(102); put(105); put(99); put(105); put(101); put(110); put(116); put(66); put(97); put(108); put(97); put(110); put(99); put(101); return 0; }
    if s == E_INSUFFICIENT_ALLOWANCE { put(73); put(110); put(115); put(117); put(102); put(102); put(105); put(99); put(105); put(101); put(110); put(116); put(65); put(108); put(108); put(111); put(119); put(97); put(110); put(99); put(101); return 0; }
    if s == E_UNAUTHORIZED { put(85); put(110); put(97); put(117); put(116); put(104); put(111); put(114); put(105); put(122); put(101); put(100); return 0; }
    if s == 0x4e487b71 {          // Panic(0x11): under_overflow
        put(85); put(110); put(100); put(101); put(114); put(79); put(118); put(101); put(114); put(102); put(108); put(111); put(119); return 0; }
    if s == E_SUPPLY_CAP { put(83); put(117); put(112); put(112); put(108); put(121); put(67); put(97); put(112); put(69); put(120); put(99); put(101); put(101); put(100); put(101); put(100); return 0; }
    hd_phex(o, 4);
    return 0;
}

// One random op: prints "I o ..." then runs it on the node, "N <outcome>".
fn df_op() -> u64 {
    let r = df_next() % 20;
    let op = 0;
    if r < 4 { op = 0; }
    else if r < 6 { op = 1; }
    else if r < 9 { op = 2; }
    else if r < 10 { op = 3; }
    else if r < 13 { op = 4; }
    else if r < 15 { op = 6; }
    else if r < 16 { op = 7; }
    else if r < 18 { op = 8; }
    else { op = 9; }
    let si = df_pick();
    let a1 = df_pick();
    let a2 = df_pick();
    let inp = bufaddr(df_inpb);
    let am = bufaddr(df_kb) + 224;
    let memo = bufaddr(df_vb) + 32;
    hd_zero(memo, 32);
    hd_put64be(memo + 24, df_next());
    df_amount(am, si);
    let snd = df_addr(si);
    // interpreter line
    put(73); df_sp(); put(111); df_sp(); put_num(op);
    df_alimbs(snd);
    let n = 0;
    let sel = 0;
    if op == 0 || op == 1 || op == 6 || op == 7 {
        df_alimbs(df_addr(a1)); df_limbs(am);
        if op == 1 || op == 7 { df_limbs(memo); }
        df_aword(0, df_addr(a1)); df_word(1, am); df_word(2, memo);
        n = 4 + 64 + 32 * (op == 1 || op == 7);
        if op == 0 { sel = 0xa9059cbb; }
        if op == 1 { sel = 0x95777d59; }
        if op == 6 { sel = 0x40c10f19; }
        if op == 7 { sel = 0xe44f0b12; }
    } else if op == 2 || op == 3 {
        df_alimbs(df_addr(a1)); df_alimbs(df_addr(a2)); df_limbs(am);
        if op == 3 { df_limbs(memo); }
        df_aword(0, df_addr(a1)); df_aword(1, df_addr(a2)); df_word(2, am); df_word(3, memo);
        n = 4 + 96 + 32 * (op == 3);
        if op == 2 { sel = 0x23b872dd; } else { sel = 0x929c2539; }
    } else if op == 4 {
        df_alimbs(df_addr(a1)); df_limbs(am);
        df_aword(0, df_addr(a1)); df_word(1, am);
        n = 68;
        sel = 0x095ea7b3;
    } else {
        df_limbs(am);
        if op == 9 { df_limbs(memo); }
        df_word(0, am); df_word(1, memo);
        n = 4 + 32 + 32 * (op == 9);
        if op == 8 { sel = 0x42966c68; } else { sel = 0x38f23b0b; }
    }
    put(10);
    store8(inp, (sel >> 24) & 255);
    store8(inp + 1, (sel >> 16) & 255);
    store8(inp + 2, (sel >> 8) & 255);
    store8(inp + 3, sel & 255);
    // node: one transaction around the call; a failed call is reverted
    sx_tx_begin();
    lg_reset();
    let snap = jr_n;
    let z = memo;
    let st = tp_if_precompile_call(df_tok(), snd, z, inp, n, DF_GAS, bufaddr(df_envb));
    df_ops[op] = wadd(df_ops[op], 1);
    put(78); df_sp();
    if st != IfRes.Ok {
        put(117); put(110); put(115); df_sp(); put_num(np_uns_why); put(10);
        return 1;
    }
    if if_pc_success == 1 {
        put(111); put(107); put(10);
    } else {
        jr_revert(snap);
        df_rev[op] = wadd(df_rev[op], 1);
        put(114); put(101); put(118); put(101); put(114); put(116); df_sp();
        if if_pc_success == 2 {
            put(79); put(79); put(71);
        } else {
            df_name();
        }
        put(10);
    }
    sx_tx_end();
    return 0;
}

// Node dump of the compared states, nonzero cells.
// The keys k0 (m & 1) and k1 (m & 2), zero limbs for each one not used.
@span(k0, 32, k1, 32, v, 32) fn df_cell(s: u64, k0: u64, k1: u64, m: u64, v: u64) -> u64 {
    if hd_iszero(v, 32) {
        return 0;
    }
    put(78); df_sp(); put(99); put(101); put(108); put(108); df_sp(); put_num(s);
    if (m & 1) == 0 { df_zero_limbs(); } else { df_limbs(k0); }
    if (m & 2) == 0 { df_zero_limbs(); } else { df_limbs(k1); }
    df_limbs(v);
    put(10);
    return 0;
}

fn df_dump() -> u64 {
    put(73); df_sp(); put(100); put(10);
    let v = bufaddr(df_vb);
    let k = bufaddr(df_kb);
    let tok = df_tok();
    let iss = bufaddr(df_issb);
    let ka = k + 160;
    let kb = k + 192;
    let i = 0;
    while i < DF_NA fuel DF_NA {
        hd_zero(ka, 12);
        hd_copy(ka + 12, df_addr(i), 20);
        np_bal_slot(k, df_addr(i));
        df_load(tok, k, v);
        df_cell(0, ka, kb, 1, v);
        let j = 0;
        while j < DF_NA fuel DF_NA {
            hd_zero(kb, 12);
            hd_copy(kb + 12, df_addr(j), 20);
            np_allow_slot(k, df_addr(i), df_addr(j));
            df_load(tok, k, v);
            df_cell(1, ka, kb, 3, v);
            j = j + 1;
        }
        let k1 = k + 64;
        hd_map(k1, df_addr(i), 20, 0);
        let k2 = k + 96;
        hd_map2(k2, iss, 32, k1);
        df_load(tok, k2, v);
        df_cell(6, ka, iss, 3, v);
        i = i + 1;
    }
    let s = 2;
    while s < 5 fuel 3 {
        np_u64_32(k, 8);
        if s == 3 { np_u64_32(k, 13); }
        if s == 4 { np_u64_32(k, 12); }
        df_load(tok, k, v);
        df_cell(s, ka, kb, 0, v);
        s = s + 1;
    }
    put(78); df_sp(); put(101); put(110); put(100); put(10);
    return 0;
}

fn df_num() -> u64 {
    let i = df_ip;
    while i < len && (src[i] < 48 || src[i] > 57) fuel MAX_SRC {
        i = i + 1;
    }
    let v = 0;
    while i < len && src[i] >= 48 && src[i] <= 57 fuel MAX_SRC {
        v = wadd(wmul(v, 10), src[i] & 15);
        i = i + 1;
    }
    df_ip = i;
    return v;
}

fn main() -> u64 {
    read_all();
    let seed = df_num();
    let nops = df_num();
    if nops > 1048576 {
        exit(2);
    }
    df_fork = df_num();
    if df_fork == 0 {
        df_fork = Fork.T13;
    }
    df_rng = seed;
    df_setup();
    let k = 0;
    let bad = 0;
    while k < nops fuel 1048576 {
        let e = df_next() % 64;
        if e == 0 {
            df_verdicts();
        } else if e == 1 {
            df_paused((df_next() % 4) == 0);
        } else if e == 2 {
            df_role(df_next() % DF_NA, df_next() % 2);
        }
        bad = wadd(bad, df_op());
        k = k + 1;
        if k % 100 == 0 {
            df_dump();
        }
    }
    df_dump();
    put(83); put(32); put_num(seed);
    let o = 0;
    while o < 10 fuel 10 {
        put(32); put_num(df_ops[o]); put(47); put_num(df_rev[o]);
        o = o + 1;
    }
    put(10);
    flush();
    return bad;
}

