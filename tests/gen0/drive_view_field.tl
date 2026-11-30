// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/view_field.tl's
// module (prefix tlv) over the stub node (stub.tl) and a stub of the abi
// helpers pc.tl gives: each field view is one metered sload and returns
// its field right-aligned, the word's other bytes dropped.

const view_field = 1;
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

fn np_arg_addr_ok(inp: u64, i: u64) -> u64 {
    return 1;
}

fn np_arg_uint_ok(inp: u64, i: u64, w: u64) -> u64 {
    return 1;
}

fn np_o() -> u64 {
    return bufaddr(t_out);
}

fn np_ret64(v: u64) -> PcStatus {
    hd_u64_32(bufaddr(t_out), v);
    np_out_len = 32;
    return PcStatus.Ok;
}

fn np_mut() -> PcStatus {
    return PcStatus.Ok;
}

fn t_call(sel: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 36);
    store8(p, (sel >> 24) & 255);
    store8(p + 1, (sel >> 16) & 255);
    store8(p + 2, (sel >> 8) & 255);
    store8(p + 3, sel & 255);
    np_out_len = 0;
    return tlv_abi(t_acct, p, 4);
}

// the number of output bytes 0..n that are zero
fn t_zeros(n: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < n fuel 32 {
        if load8(bufaddr(t_out) + i) == 0 {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}

fn main() -> u64 {
    w_init();
    // slot 0: bytes 0..7 stray (0xff), owner 0x11..0x24 at 8..27, the id
    // 0x01020304 at 28..31
    let s = arena_alloc(32);
    hd_u64_32(s, 0);
    let w = bufaddr(t_vals) + 32 * t_ent(s);
    let i = 0;
    while i < 32 fuel 32 {
        if i < 8 {
            store8(w + i, 255);
        } else if i < 28 {
            store8(w + i, 9 + i);
        } else {
            store8(w + i, i - 27);
        }
        i = i + 1;
    }
    t_want(1, t_call(0x8da5cb5b), PcStatus.Ok);
    t_count(10, 1, 0, 0);
    t_want(2, np_out_len, 32);
    t_want(3, t_zeros(12), 12);
    t_want(4, load8(bufaddr(t_out) + 12), 17);
    t_want(5, load8(bufaddr(t_out) + 31), 36);
    t_want(6, t_call(0x266db436), PcStatus.Ok);
    t_count(20, 1, 0, 0);
    t_want(7, np_out_len, 32);
    t_want(8, t_zeros(28), 28);
    t_want(9, np_be(bufaddr(t_out) + 28, 4), 0x01020304);
    // the stored word is unchanged
    t_want(30, load8(w), 255);
    t_want(31, load8(w + 27), 36);
    // a failed sload is the call's failure
    t_sl_fail = 1;
    t_want(32, t_call(0x266db436), T_IO_ERROR);
    t_sl_fail = 0;
    exit(t_fail);
    return t_fail;
}
