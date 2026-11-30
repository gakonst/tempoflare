// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/ev.tl's module
// (prefix tle) over the stub node (stub.tl): an op's event declarations
// emit their logs in order, one per element under "each", only the matching
// "when", constant and ghost data words; a revert emits none.

const ev = 1;
var np_out_len: u64;
var t_in: [u8; 512];
// the logs np_emit got: per log its topic count, data length, and the low
// byte of topic 0..3 and of data word 0..2 (8 words a log)
var t_lg: [u64; 128];
var t_nl: u64;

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

var pa_data: u64;
var pa_len: u64;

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

fn np_rev(sel: u64) -> PcStatus {
    return PcStatus(sel & 255);
}

fn np_ret64(v: u64) -> PcStatus {
    return PcStatus.Ok;
}

fn hd_put64be(p: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + i, (v >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

fn np_emit(a20: u64, ntop: u64, topics: u64, data: u64, n: u64) -> PcStatus {
    if t_nl >= 16 {
        return PcStatus(95);
    }
    let b = 8 * t_nl;
    t_lg[b] = ntop;
    t_lg[b + 1] = n;
    let i = 0;
    while i < ntop fuel 4 {
        // a topic's first byte (topic 0's) or its low byte (the rest)
        if i == 0 {
            t_lg[b + 2] = load8(topics);
        } else {
            t_lg[b + 2 + i] = load8(topics + 32 * i + 31);
        }
        i = i + 1;
    }
    i = 0;
    while i < n / 32 fuel 3 {
        t_lg[b + 5 + i] = load8(data + 32 * i + 31);
        i = i + 1;
    }
    t_nl = t_nl + 1;
    return PcStatus.Ok;
}

// add(kind, tag, [k0, k1]): the selector, kind, tag, the offset 96, the
// length, the elements (addresses whose last byte is their key, the word's
// first byte dirty: an address element keeps its low 20 bytes).
fn t_add(c20: u64, kind: u64, tag: u64, len: u64, k0: u64, k1: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 300);
    store8(p, 0x55);
    store8(p + 1, 0x55);
    store8(p + 2, 0x55);
    store8(p + 3, 0x55);
    hd_u64_32(p + 4, kind);
    hd_u64_32(p + 36, tag);
    hd_u64_32(p + 68, 96);
    hd_u64_32(p + 100, len);
    hd_u64_32(p + 132, k0);
    store8(p + 132, 0xee);
    hd_u64_32(p + 164, k1);
    np_out_len = 0;
    t_nl = 0;
    pa_data = p + 4;
    pa_len = 32 * (4 + len);
    return tle_abi(c20, p, 4 + 32 * (4 + len));
}

// log l's word k (0 topics, 1 data length, 2.. topic bytes, 5.. data bytes)
fn t_l(l: u64, k: u64) -> u64 {
    return t_lg[8 * l + k];
}

fn main() -> u64 {
    w_init();
    let me = arena_alloc(20);
    hd_zero(me, 20);
    store8(me + 19, 5);
    // kind 0, two elements: a log 0x11 per element (sender, element) data
    // tag, then the 0x33 log (made, sender) kind, made, 5
    t_want(1, t_add(me, 0, 7, 2, 1, 2), PcStatus.Ok);
    t_want(2, t_nl, 3);
    t_want(3, t_l(0, 0), 3);
    t_want(4, t_l(0, 1), 32);
    t_want(5, t_l(0, 2), 0x11);
    t_want(6, t_l(0, 3), 5);
    t_want(7, t_l(0, 4), 1);
    t_want(8, t_l(0, 5), 7);
    t_want(9, t_l(1, 4), 2);
    t_want(10, t_l(2, 2), 0x33);
    t_want(11, t_l(2, 3), 1);
    t_want(12, t_l(2, 4), 5);
    t_want(13, t_l(2, 1), 96);
    t_want(14, t_l(2, 5), 0);
    t_want(15, t_l(2, 6), 1);
    t_want(16, t_l(2, 7), 5);
    // kind 1: a log 0x22 per element (element, sender) data 1, then 0x33
    t_want(20, t_add(me, 1, 7, 2, 3, 4), PcStatus.Ok);
    t_want(21, t_nl, 3);
    t_want(22, t_l(0, 2), 0x22);
    t_want(23, t_l(0, 3), 3);
    t_want(24, t_l(0, 4), 5);
    t_want(25, t_l(0, 5), 1);
    t_want(26, t_l(1, 3), 4);
    t_want(27, t_l(2, 3), 2);
    t_want(28, t_l(2, 5), 1);
    // no elements: the 0x33 log alone
    t_want(30, t_add(me, 0, 7, 0, 0, 0), PcStatus.Ok);
    t_want(31, t_nl, 1);
    t_want(32, t_l(0, 2), 0x33);
    t_want(33, t_l(0, 3), 3);
    // a revert emits nothing
    t_want(40, t_add(me, 2, 7, 2, 1, 2), 0x77);
    t_want(41, t_nl, 0);
    exit(t_fail);
    return t_fail;
}
