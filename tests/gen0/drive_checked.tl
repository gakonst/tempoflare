// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/checked.tl's
// module (prefix tlk) over the stub node (stub.tl): a checked cell's read
// reverts with Panic(0x11) when its stored word does not fit (the
// reference's from_word), at every width, metered and unmetered; a packed
// field is masked, unchecked.

const checked = 1;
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
    return tlk_abi(me, p, 4 + 32 * nw);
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
    // "checked 8" whole word (bal, a map at 1): fits, u64::MAX fits, a
    // nonzero byte above it is Panic(0x11)
    t_set(129, 5, 7, 0, 0);
    t_want(1, t_call(0x11111111, 5, 1), PcStatus.Ok);
    t_want(2, t_outb(31), 7);
    t_set(129, 5, 0xffffffffffffffff, 0, 0);
    t_want(3, t_call(0x11111111, 5, 1), PcStatus.Ok);
    t_want(4, t_outb(24), 255);
    t_want(5, t_outb(23), 0);
    t_set(129, 5, 7, 23, 1);
    t_want(6, t_call(0x11111111, 5, 1), PcStatus.Rev);
    t_panic(10);
    t_set(129, 5, 7, 0, 128);
    t_want(16, t_call(0x11111111, 5, 1), PcStatus.Rev);
    t_panic(20);
    // a u64 field alone in its word (cred, direct field 24 8: StorageCredits'
    // balanceOf, tempolang#673): the view and the metered read
    t_set(0, 9, 3, 0, 0);
    t_want(30, t_call(0x33333333, 9, 1), PcStatus.Ok);
    t_want(31, t_outb(31), 3);
    t_set(0, 9, 3, 23, 1);
    t_want(33, t_call(0x33333333, 9, 1), PcStatus.Rev);
    t_panic(40);
    let a = arena_alloc(32);
    hd_zero(a, 32);
    store8(a + 19, 9);
    t_want(50, tlk_read_cred(a), PcStatus.Rev);
    t_want(51, tlk_rd_cred, 0);
    t_set(0, 9, 3, 0, 0);
    t_want(52, tlk_read_cred(a), PcStatus.Ok);
    t_want(53, tlk_rd_cred, 3);
    // "checked 4" (ptr at 2), an unmetered entry: above u32::MAX it
    // returns the error and writes nothing; in range it counts up
    let p = t_set(0, 2, 0x100000000, 0, 0);
    t_hs = 0;
    t_want(60, tlk_do_bump(), PcStatus.Rev);
    t_want(61, t_hs, 0);
    t_want(62, load8(p + 27), 1);
    hd_u64_32(p, 0xffffffff);
    t_want(63, tlk_do_bump(), PcStatus.Ok);
    hd_u64_32(p, 5);
    t_want(64, tlk_do_bump(), PcStatus.Ok);
    t_want(65, load8(p + 31), 6);
    // a packed field (lo, field 24 8 beside hi's 16 8) is masked, unchecked
    t_set(0, 3, 4, 20, 9);
    t_want(70, t_call(0x22222222, 0, 0), PcStatus.Ok);
    t_want(71, t_outb(31), 4);
    t_want(72, t_outb(20), 0);
    exit(t_fail);
    return t_fail;
}
