// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/bool_word.tl's
// module (prefix tlo) over the stub node (stub.tl): a bool cell, whole word
// or packed byte, is true for any nonzero stored value.

const bool_word = 1;
var np_out_len: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];

fn np_use(c: u64) -> PcStatus {
    return PcStatus.Ok;
}

fn np_input_cost(n: u64) -> u64 {
    return 0;
}

fn np_nosel() -> PcStatus {
    return PcStatus(99);
}

fn np_rev_empty() -> PcStatus {
    return PcStatus(98);
}

fn np_unknown_sel(sel: u64) -> PcStatus {
    return PcStatus(97);
}

fn np_uns(why: u64) -> PcStatus {
    return PcStatus(96);
}

fn np_abi_ok(g: u64, inp: u64, n: u64) -> u64 {
    return 1;
}

fn np_be(p: u64, n: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < n fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

fn np_need(n: u64, k: u64) -> u64 {
    if n >= 4 + 32 * k {
        return 1;
    }
    return 0;
}

fn np_arg(inp: u64, i: u64) -> u64 {
    return inp + 4 + 32 * i;
}

fn np_o() -> u64 {
    return bufaddr(t_out);
}

fn np_ret64(v: u64) -> PcStatus {
    hd_u64_32(bufaddr(t_out), v);
    np_out_len = 32;
    return PcStatus.Ok;
}

fn hd_iszero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// pc.tl's: the selector as the output, PcStatus.Rev
fn np_rev(sel: u64) -> PcStatus {
    np_out_len = 4;
    store8(np_o(), (sel >> 24) & 255);
    store8(np_o() + 1, (sel >> 16) & 255);
    store8(np_o() + 2, (sel >> 8) & 255);
    store8(np_o() + 3, sel & 255);
    return PcStatus.Rev;
}

fn t_call(sel: u64, w0: u64, nw: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 68);
    store8(p, (sel >> 24) & 255);
    store8(p + 1, (sel >> 16) & 255);
    store8(p + 2, (sel >> 8) & 255);
    store8(p + 3, sel & 255);
    hd_u64_32(p + 4, w0);
    hd_zero(bufaddr(t_out), 64);
    np_out_len = 0;
    let me = arena_alloc(20);
    hd_zero(me, 20);
    return tlo_abi(me, p, 4 + 32 * nw);
}

fn t_outb(i: u64) -> u64 {
    return load8(bufaddr(t_out) + i);
}

// the stored word of key (first byte b0, last byte b31): the low 8 bytes v,
// byte hb (< 24) hv
fn t_set(b0: u64, b31: u64, v: u64, hb: u64, hv: u64) -> u64 {
    let k = arena_alloc(32);
    hd_zero(k, 32);
    store8(k, b0);
    store8(k + 31, b31);
    let w = bufaddr(t_vals) + 32 * t_ent_account(bufaddr(t_acct), k);
    hd_u64_32(w, v);
    store8(w + hb, hv);
    return w;
}

// the Panic(0x11) revert's output
fn t_panic(what: u64) -> u64 {
    t_want(what, np_out_len, 36);
    t_want(what + 1, t_outb(0), 0x4e);
    t_want(what + 2, t_outb(3), 0x71);
    t_want(what + 3, t_outb(35), 0x11);
    t_want(what + 4, t_outb(34), 0);
    return 0;
}


fn main() -> u64 {
    w_init();
    // the whole-word bool at slot 5: 0 false, 1 true, 2 true (the
    // reference's !is_zero), a high byte alone true
    t_set(0, 5, 0, 0, 0);
    t_want(1, t_call(0x11111111, 0, 0), PcStatus.Ok);
    t_want(2, t_outb(31), 0);
    t_set(0, 5, 1, 0, 0);
    t_want(3, t_call(0x11111111, 0, 0), PcStatus.Ok);
    t_want(4, t_outb(31), 1);
    t_set(0, 5, 2, 0, 0);
    t_want(5, t_call(0x11111111, 0, 0), PcStatus.Ok);
    t_want(6, t_outb(31), 1);
    t_set(0, 5, 0, 3, 128);
    t_want(7, t_call(0x11111111, 0, 0), PcStatus.Ok);
    t_want(8, t_outb(31), 1);
    // the packed bool (slot 6, byte 31): 2 true; a kept pad byte alone false
    t_set(0, 6, 2, 0, 0);
    t_want(10, t_call(0x22222222, 0, 0), PcStatus.Ok);
    t_want(11, t_outb(31), 1);
    t_set(0, 6, 0, 3, 9);
    t_want(12, t_call(0x22222222, 0, 0), PcStatus.Ok);
    t_want(13, t_outb(31), 0);
    exit(t_fail);
    return t_fail;
}
