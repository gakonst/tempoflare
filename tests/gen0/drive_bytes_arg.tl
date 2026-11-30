// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/bytes_arg.tl's
// module (prefix tlx) over the stub node (stub.tl): a bytes argument
// checked by np_arg_bytes and decoded by the host t_key before the op, its
// failures before any read, the fall-through and the model cell.

const bytes_arg = 1;
var np_out_len: u64;
var np_dp: u64;
var np_dn: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];
var t_keys_seen: u64;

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

// The stub's bytes argument: word i is its offset (the low byte), the
// word there its length (the low byte); the data must fit in n.
fn np_arg_bytes(inp: u64, n: u64, i: u64) -> u64 {
    let off = load8(inp + 4 + 32 * i + 31);
    if 4 + off + 32 > n {
        return 0;
    }
    let len = load8(inp + 4 + off + 31);
    if 4 + off + 32 + len > n {
        return 0;
    }
    np_dp = inp + 4 + off + 32;
    np_dn = len;
    return 1;
}

fn np_o() -> u64 {
    return bufaddr(t_out);
}

// The host: a key from 1 to 32 bytes, its first byte the key's low byte;
// 95 (a revert) when empty.
fn t_key(d: u64) -> PcStatus {
    t_keys_seen = t_keys_seen + 1;
    if np_dn == 0 {
        return PcStatus(95);
    }
    let b = arena_alloc(32);
    hd_zero(b, 32);
    store8(b + 31, load8(np_dp));
    w_from_be(d, b, 0, 32);
    return PcStatus.Ok;
}

fn t_rest(c20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    return PcStatus(94);
}

// calldata: selector sel, then the bytes argument's offset word, its length
// word and one data word holding byte k; n bytes of it
fn t_call(sel: u64, off: u64, len: u64, k: u64, n: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 132);
    store8(p, (sel >> 24) & 255);
    store8(p + 1, (sel >> 16) & 255);
    store8(p + 2, (sel >> 8) & 255);
    store8(p + 3, sel & 255);
    store8(p + 35, off);
    store8(p + 67, len);
    store8(p + 68, k);
    np_out_len = 0;
    return tlx_abi(bufaddr(t_acct), p, n);
}

fn t_seed(k: u64, v: u64) -> u64 {
    let key = arena_alloc(32);
    hd_zero(key, 32);
    store8(key + 31, k);
    let sl = arena_alloc(32);
    hd_map(sl, key, 32, 3);
    let w = arena_alloc(32);
    hd_zero(w, 32);
    store8(w + 31, v);
    return hd_sstore(bufaddr(t_acct), sl, w);
}

fn main() -> u64 {
    w_init();
    t_seed(7, 42);
    // the key decoded by the host, one metered read, the balance returned
    t_want(1, t_call(0x55555555, 32, 1, 7, 100), PcStatus.Ok);
    t_count(10, 1, 0, 0);
    t_want(2, np_out_len, 32);
    t_want(3, load8(bufaddr(t_out) + 31), 42);
    t_want(4, t_keys_seen, 1);
    // an unknown key reads zero
    t_want(5, t_call(0x55555555, 32, 1, 8, 100), PcStatus.Ok);
    t_count(20, 1, 0, 0);
    t_want(6, load8(bufaddr(t_out) + 31), 0);
    // the host's revert: no read
    t_want(7, t_call(0x55555555, 32, 0, 7, 100), 95);
    t_count(30, 0, 0, 0);
    // a bad offset or length is the empty revert, before the host
    t_want(8, t_call(0x55555555, 96, 1, 7, 100), 98);
    t_want(9, t_call(0x55555555, 32, 40, 7, 100), 98);
    t_want(10, t_call(0x55555555, 32, 1, 7, 35), 98);
    t_count(40, 0, 0, 0);
    t_want(11, t_keys_seen, 3);
    // other selectors fall through; too short is no selector
    t_want(12, t_call(0x66666666, 32, 1, 7, 100), 94);
    t_want(13, t_call(0x55555555, 32, 1, 7, 3), 99);
    // the model cell: unreachable from the abi, and reports np_uns if read
    let w = arena_alloc(32);
    tlx_get(w, tlx_S_hold, w, w);
    t_want(14, tlx_err, 96);
    exit(t_fail);
    return t_fail;
}
