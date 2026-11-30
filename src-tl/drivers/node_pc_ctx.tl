// Call-context check of the node precompiles (src-tl/node/pc.tl seam):
// tl-exec's CALL path sets ev_pc_static / ev_pc_delegate around a Tempo
// precompile call (tempo.tl tp_pc_is_static / tp_pc_is_delegate); this
// driver sets them directly and calls tempo_precompile_call (through
// exec/tempo.tl tp_if_precompile_call).
//   delegate: DelegateCallNotAllowed() revert, no gas (lib.rs execute)
//   static + mutating entry: StaticCallNotAllowed() revert before T12,
//     exceptional halt from T12 (dispatch.rs mutate)
//   static + view: answers as outside a static context
//   TIP20ChannelReserve domainSeparator() on chains other than 4217 / 42431
// tests/node/pc/run.sh builds and runs it; prints
// "pc_ctx checks=<n> failed=<f>" and exits 1 on any failure.

var px_n: u64;
var pxc_bad: u64;
var px_envb: [u8; BE_SIZE];
var px_inpb: [u8; 256];
var px_tokb: [u8; 32];
var px_whob: [u8; 32];
var px_chb: [u8; 32];
var px_selb: [u8; 8];

fn px_ck(id: u64, got: u64, want: u64) -> u64 {
    px_n = wadd(px_n, 1);
    if got != want {
        pxc_bad = wadd(pxc_bad, 1);
        put(102); put(97); put(105); put(108); put(32); put_num(id); put(32); put_num(got); put(32); put_num(want); put(10);
    }
    return 0;
}

fn px_sel(sel: u64) -> u64 {
    let inp = bufaddr(px_inpb);
    hd_zero(inp, 196);
    store8(inp, (sel >> 24) & 255);
    store8(inp + 1, (sel >> 16) & 255);
    store8(inp + 2, (sel >> 8) & 255);
    store8(inp + 3, sel & 255);
    return 0;
}

@span(a20, 20) @pre(i < 4) fn px_addr(i: u64, a20: u64) -> u64 {
    let inp = bufaddr(px_inpb);
    hd_copy(inp + 4 + 32 * i + 12, a20, 20);
    return 0;
}

// Calls addr20 with the first n bytes of px_inpb in the given context.
fn px_call(addr20: u64, n: u64, stat: u64, deleg: u64) -> u64 {
    let inp = bufaddr(px_inpb);
    ev_pc_static = stat;
    ev_pc_delegate = deleg;
    let r = tp_if_precompile_call(addr20, bufaddr(px_whob), inp + 192, inp, n, 1000000, bufaddr(px_envb));
    ev_pc_static = 0;
    ev_pc_delegate = 0;
    return r;
}

// 1 when the call's output is exactly the 4-byte selector sel.
fn px_out_is(sel: u64) -> u64 {
    if if_pc_out_len != 4 {
        return 0;
    }
    let b = bufaddr(px_selb);
    store8(b, (sel >> 24) & 255);
    store8(b + 1, (sel >> 16) & 255);
    store8(b + 2, (sel >> 8) & 255);
    store8(b + 3, sel & 255);
    return hd_eq(if_pc_out, b, 4);
}

@pre(base < 1000) fn px_fork(base: u64, fork: Fork) -> u64 {
    gas_set_fork(FORK_OSAKA, fork);
    let t12 = fork_at(fork, Fork.T12);
    let inp = bufaddr(px_inpb);
    let tok = bufaddr(px_tokb);
    let who = bufaddr(px_whob);
    let fm = hd_afm();
    let dex = hd_adex();
    // TIP-20 transfer(to, 1): mutating
    px_sel(0xa9059cbb);
    px_addr(0, fm);
    store8(inp + 4 + 63, 1);
    px_ck(base + 1, px_call(tok, 68, 1, 0), IfRes.Ok);
    if t12 {
        px_ck(base + 2, if_pc_success, 2);
        px_ck(base + 3, if_pc_gas, 1000000);
    } else {
        px_ck(base + 2, if_pc_success, 0);
        px_ck(base + 3, px_out_is(E_STATIC_CALL), 1);
    }
    // the same call outside a static context is not a static rejection
    px_ck(base + 4, px_call(tok, 68, 0, 0), IfRes.Ok);
    px_ck(base + 5, px_out_is(E_STATIC_CALL), 0);
    px_ck(base + 6, if_pc_success == 2, 0);
    // balanceOf(who): a view answers under STATICCALL
    px_sel(0x70a08231);
    px_addr(0, who);
    px_ck(base + 7, px_call(tok, 36, 1, 0), IfRes.Ok);
    px_ck(base + 8, if_pc_success, 1);
    px_ck(base + 9, if_pc_out_len, 32);
    // DELEGATECALL into the token: DelegateCallNotAllowed, no gas
    px_ck(base + 10, px_call(tok, 36, 0, 1), IfRes.Ok);
    px_ck(base + 11, if_pc_success, 0);
    px_ck(base + 12, px_out_is(E_DELEGATE_CALL), 1);
    px_ck(base + 13, if_pc_gas, 0);
    // fee manager setUserToken(token): mutating
    px_sel(0xe7897444);
    px_addr(0, tok);
    px_ck(base + 14, px_call(fm, 36, 1, 0), IfRes.Ok);
    if t12 {
        px_ck(base + 15, if_pc_success, 2);
    } else {
        px_ck(base + 15, px_out_is(E_STATIC_CALL), 1);
    }
    // DEX swapExactAmountIn(tokenIn, tokenOut, 1, 0): mutating
    px_sel(0xf8856c0f);
    px_addr(0, tok);
    px_addr(1, who);
    store8(inp + 4 + 95, 1);
    px_ck(base + 16, px_call(dex, 132, 1, 0), IfRes.Ok);
    if t12 {
        px_ck(base + 17, if_pc_success, 2);
    } else {
        px_ck(base + 17, px_out_is(E_STATIC_CALL), 1);
    }
    return 0;
}

// domainSeparator() of TIP20ChannelReserve on chain c: the reference's
// domain_separator_inner (cast keccak of the ABI-encoded EIP-712 domain).
@span(want, 32) @pre(id < 1000) fn px_domain(id: u64, c: u64, want: u64) -> u64 {
    gas_set_fork(FORK_OSAKA, Fork.T13);
    let env = bufaddr(px_envb);
    store64(env + BE_CHAIN_ID, c);
    let ch = bufaddr(px_chb);
    hd_zero(ch, 32);
    store8(ch, 0x4d);
    store8(ch + 1, 0x50);
    store8(ch + 2, 0x50);
    px_sel(0xf698da25);
    px_ck(id, px_call(ch, 4, 0, 0), IfRes.Ok);
    px_ck(id + 1, if_pc_success, 1);
    px_ck(id + 2, if_pc_out_len == 32 && hd_eq(if_pc_out, want, 32), 1);
    store64(env + BE_CHAIN_ID, 4217);
    return 0;
}

fn main() -> u64 {
    na_init();
    np_init();
    let env = bufaddr(px_envb);
    store64(env + BE_TIMESTAMP, 1800000000);
    store64(env + BE_CHAIN_ID, 4217);
    let tok = bufaddr(px_tokb);
    store8(tok, 0x20);
    store8(tok + 1, 0xc0);
    store8(tok + 19, 1);
    let who = bufaddr(px_whob);
    store8(who + 19, 7);
    // the token has code (is_initialized)
    let tw = nd_alloc(32);
    w_from_be(tw, tok, 0, 20);
    let b = nd_alloc(32);
    store8(b, 0xef);
    let slot = sx_slot(tw);
    if slot >= SX_MAXA {
        exit(1);
    }
    sx_set_code(slot, b, 1);
    px_fork(100, Fork.T11);
    px_fork(200, Fork.T12);
    px_domain(300, 1, np_c32(0x81e5e802efcf5812, 0xec0924cd4eb96940, 0xecb40b4ba8a677b8, 0xa4d23ff82547e5d4));
    px_domain(310, 1337, np_c32(0x7f014a95f48406de, 0x96efe01417f4c286, 0x73401fe97be7abd0, 0x6e287f294702792d));
    put(112); put(99); put(95); put(99); put(116); put(120);
    put(32); put(99); put(104); put(101); put(99); put(107); put(115); put(61); put_num(px_n);
    put(32); put(102); put(97); put(105); put(108); put(101); put(100); put(61); put_num(pxc_bad); put(10);
    flush();
    if pxc_bad != 0 {
        return 1;
    }
    return 0;
}
