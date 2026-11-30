// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/cast.tl's
// module (prefix tlcs) over the stub node (stub.tl): getOrder-style cast
// cells. Word 0 read whole (its own np_sload), then its legacy field and two
// overlapping cast fields from one load; word 1's packed fields from one
// load, then whole; the int16 fields sign-extended (a negative cast tick, a
// positive packed one); nothing stored.

const cast_cells = 1;
var np_out_len: u64;
var t_out: [u8; 256];
var t_in: [u8; 64];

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

fn np_rev(sel: u64) -> PcStatus {
    return PcStatus.Rev;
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

// slot + i (the stub's slots: the last byte, no carry in this test)
fn np_slot_add(k32: u64, base32: u64, i: u64) -> u64 {
    hd_copy(k32, base32, 32);
    store8(k32 + 31, load8(base32 + 31) + i);
    return 0;
}

// order(id)
fn t_call(id: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 36);
    store8(p, 0x13);
    store8(p + 1, 0x13);
    store8(p + 2, 0x13);
    store8(p + 3, 0x13);
    store8(p + 35, id);
    hd_zero(bufaddr(t_out), 256);
    np_out_len = 0;
    t_nt = 0;
    return tlcs_abi(t_acct, p, 36);
}

// returned word k's byte j
fn t_rb(k: u64, j: u64) -> u64 {
    return load8(bufaddr(t_out) + 32 * k + j);
}

// how many of returned word k's bytes a..b-1 equal the stored word w's
// bytes from src on
fn t_from(k: u64, a: u64, b: u64, w: u64, src: u64) -> u64 {
    let c = 0;
    let j = a;
    while j < b fuel 32 {
        if t_rb(k, j) == load8(w + src + j - a) {
            c = c + 1;
        }
        j = j + 1;
    }
    return c;
}

// how many of returned word k's bytes a..b-1 are v
fn t_run(k: u64, a: u64, b: u64, v: u64) -> u64 {
    let c = 0;
    let j = a;
    while j < b fuel 32 {
        if t_rb(k, j) == v {
            c = c + 1;
        }
        j = j + 1;
    }
    return c;
}

fn main() -> u64 {
    w_init();
    // the record of id 5: word 0 at hd_map's slot (0x82 .. 5), word 1 after
    let s0 = arena_alloc(32);
    hd_zero(s0, 32);
    store8(s0, 0x82);
    store8(s0 + 31, 5);
    let s1 = arena_alloc(32);
    hd_copy(s1, s0, 32);
    store8(s1 + 31, 6);
    let w0 = bufaddr(t_vals) + 32 * t_ent(s0);
    let w1 = bufaddr(t_vals) + 32 * t_ent(s1);
    let i = 0;
    while i < 32 fuel 32 {
        store8(w0 + i, 0x10 + i);
        store8(w1 + i, 0x40 + i);
        i = i + 1;
    }
    // tk: -200 (0xff38); t1: 16
    store8(w0 + 6, 0xff);
    store8(w0 + 7, 0x38);
    store8(w1 + 30, 0);
    store8(w1 + 31, 0x10);
    t_want(1, t_call(5), PcStatus.Ok);
    t_want(2, np_out_len, 224);
    // four loads: w0 whole, word 0's fields once, word 1's fields once, w1 whole
    t_count(3, 4, 0, 0);
    t_want(6, t_hs, 0);
    t_want(7, t_nt, 4);
    t_want(8, t_trace[2], 5);
    t_want(9, t_trace[5], 5);
    t_want(10, t_trace[8], 6);
    t_want(11, t_trace[11], 6);
    // w0: the whole word
    t_want(20, t_from(0, 0, 32, w0, 0), 32);
    // lo: bytes 16..31, right-aligned
    t_want(21, t_run(1, 0, 16, 0), 16);
    t_want(22, t_from(1, 16, 32, w0, 16), 16);
    // hi: bytes 8..23 (overlapping lo's top half), right-aligned
    t_want(23, t_run(2, 0, 16, 0), 16);
    t_want(24, t_from(2, 16, 32, w0, 8), 16);
    // tk: -200 sign-extended through the word
    t_want(25, t_run(3, 0, 31, 0xff), 31);
    t_want(26, t_rb(3, 31), 0x38);
    // t1: 16, its high bytes zero
    t_want(27, t_run(4, 0, 31, 0), 31);
    t_want(28, t_rb(4, 31), 0x10);
    // x1: word 1's bytes 16..23
    t_want(29, t_run(5, 0, 24, 0), 24);
    t_want(30, t_from(5, 24, 32, w1, 16), 8);
    // w1: the whole word
    t_want(31, t_from(6, 0, 32, w1, 0), 32);
    // the stored words are unchanged
    t_want(32, load8(w0 + 6), 0xff);
    t_want(33, load8(w1 + 31), 0x10);
    // a positive cast tick: 0x7fff stays as is
    store8(w0 + 6, 0x7f);
    store8(w0 + 7, 0xff);
    t_want(40, t_call(5), PcStatus.Ok);
    t_want(41, t_run(3, 0, 30, 0), 30);
    t_want(42, t_rb(3, 30), 0x7f);
    t_want(43, t_rb(3, 31), 0xff);
    t_count(44, 4, 0, 0);
    // a negative packed tick (0x8000: -32768)
    store8(w1 + 30, 0x80);
    store8(w1 + 31, 0);
    t_want(50, t_call(5), PcStatus.Ok);
    t_want(51, t_run(4, 0, 30, 0xff), 30);
    t_want(52, t_rb(4, 30), 0x80);
    t_want(53, t_rb(4, 31), 0);
    t_count(54, 4, 0, 0);
    // a failed load (the third, word 1's) is the call's failure
    t_sl_fail = 3;
    t_want(60, t_call(5), T_IO_ERROR);
    t_sl_fail = 0;
    t_count(61, 3, 0, 0);
    // an unknown id: zero words, the ticks 0
    t_want(70, t_call(9), PcStatus.Ok);
    t_want(71, t_run(3, 0, 32, 0), 32);
    t_want(72, t_run(0, 0, 32, 0), 32);
    t_count(73, 4, 0, 0);
    exit(t_fail);
    return t_fail;
}
