// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/walk.tl's
// module (prefix tlwk) over the stub node (stub.tl): a walk over three
// linked records, each link's words read at its own id, prev masked off
// next; an empty list; a failed load mid-walk.

const walk_cells = 1;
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

// tally(list)
fn t_call(list: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 36);
    store8(p, 0x13);
    store8(p + 1, 0x13);
    store8(p + 2, 0x13);
    store8(p + 3, 0x13);
    store8(p + 35, list);
    hd_zero(bufaddr(t_out), 256);
    np_out_len = 0;
    t_nt = 0;
    return tlwk_abi(t_acct, p, 36);
}

// the stored word of slot (128 + slot, 0.., k): k's map cell
fn t_word(slot: u64, k: u64) -> u64 {
    let s = arena_alloc(32);
    hd_zero(s, 32);
    store8(s, 128 + slot);
    store8(s + 31, k);
    let w = bufaddr(t_vals) + 32 * t_ent(s);
    hd_zero(w, 32);
    return w;
}

// record id: word 0 next (low 16 bytes) and prev (high 16, here nonzero),
// word 1 the amount
fn t_rec(id: u64, nx: u64, amt: u64) -> u64 {
    let w0 = t_word(2, id);
    store8(w0 + 31, nx);
    store8(w0 + 15, 0x77);
    store8(w0, 0x66);
    let w1 = t_word(2, id + 1);
    store8(w1 + 30, amt / 256);
    store8(w1 + 31, amt % 256);
    return 0;
}

fn main() -> u64 {
    w_init();
    // list 1: 10 -> 20 -> 30, amounts 100, 200, 44
    let h1 = t_word(1, 1);
    store8(h1 + 31, 10);
    t_rec(10, 20, 100);
    t_rec(20, 30, 200);
    t_rec(30, 0, 44);
    t_want(1, t_call(1), PcStatus.Ok);
    t_want(2, np_out_len, 32);
    // 344 = 0x158
    t_want(3, t_rb(0, 30), 1);
    t_want(4, t_rb(0, 31), 0x58);
    t_want(5, t_run(0, 0, 30, 0), 30);
    // the head, then per link its amount (read again for the sum) and next
    t_count(6, 10, 0, 0);
    t_want(9, t_hs, 0);
    // each link reads at its own id: the head (key 1), 10's amount word (11),
    // 30's next word (30, the tenth load)
    t_want(10, t_trace[2], 1);
    t_want(11, t_trace[5], 11);
    t_want(12, t_trace[29], 30);
    // an empty list: the head alone, total 0
    t_want(20, t_call(2), PcStatus.Ok);
    t_want(21, t_run(0, 0, 32, 0), 32);
    t_count(22, 1, 0, 0);
    // a failed load (the fourth, 10's next) is the call's failure
    t_sl_fail = 4;
    t_want(30, t_call(1), T_IO_ERROR);
    t_sl_fail = 0;
    t_count(31, 4, 0, 0);
    exit(t_fail);
    return t_fail;
}
