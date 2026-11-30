// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/input_u64.tl's
// module (prefix tln) over the stub node (stub.tl): the u64-keyed host
// input runs (kind 10) only for an id from 2, after the balance's read (1)
// and before its write (2), with the id as its key; a false verdict is the
// op's revert and a host failure the call's, neither writing.

const input_u64 = 1;
var np_out_len: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];
var t_z: [u8; 32];
var t_key: u64;
var t_kfail: u64;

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

fn np_mut() -> PcStatus {
    return PcStatus.Ok;
}

// a revert: its selector's low byte (0x11 Empty, 0x22 Unknown)
fn np_rev(sel: u64) -> PcStatus {
    return PcStatus(sel & 255);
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

// known[id]: id < 5
fn t_known(k0: u64) -> PcStatus {
    t_event(10, bufaddr(t_z), bufaddr(t_z));
    t_key = load64(k0);
    if t_kfail {
        return PcStatus(81);
    }
    np_flag = load64(k0) < 5;
    return PcStatus.Ok;
}

// set(id) from caller 0x0a
fn t_call(id: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 68);
    store8(p, 0x66);
    store8(p + 1, 0x66);
    store8(p + 2, 0x66);
    store8(p + 3, 0x66);
    hd_u64_32(p + 4, id);
    np_out_len = 7;
    t_nt = 0;
    t_key = 99;
    let c = arena_alloc(20);
    hd_zero(c, 20);
    store8(c + 19, 0x0a);
    return tln_abi(c, p, 36);
}

fn t_kinds() -> u64 {
    let v = 0;
    let i = 0;
    while i < t_nt && i < 8 fuel 8 {
        v = v * 16 + t_trace[3 * i];
        i = i + 1;
    }
    return v;
}

fn main() -> u64 {
    w_init();
    // no balance: Empty before the input
    t_want(1, t_call(3), 0x11);
    t_want(2, t_kinds(), 0x1);
    t_want(3, t_key, 99);
    // seed the balance; id 1 (no input) writes once it is nonzero
    let k = arena_alloc(32);
    let v = arena_alloc(32);
    hd_zero(k, 32);
    hd_zero(v, 32);
    let a = arena_alloc(20);
    hd_zero(a, 20);
    store8(a + 19, 0x0a);
    hd_map(k, a, 20, 3);
    store8(v + 31, 9);
    hd_sstore(bufaddr(t_acct), k, v);
    t_want(10, t_call(1), PcStatus.Ok);
    t_want(11, t_kinds(), 0x12);
    t_want(12, t_key, 99);
    // id 0 writes a zero balance: the next call is Empty again
    t_want(13, t_call(0), PcStatus.Ok);
    t_want(14, t_call(1), 0x11);
    hd_sstore(bufaddr(t_acct), k, v);
    // id 3: the input with key 3, then the write
    t_want(20, t_call(3), PcStatus.Ok);
    t_want(21, t_kinds(), 0x1a2);
    t_want(22, t_key, 3);
    // id 7: Unknown, no write
    t_want(30, t_call(7), 0x22);
    t_want(31, t_kinds(), 0x1a);
    t_want(32, t_key, 7);
    // the host's failure is the call's, no write
    t_kfail = 1;
    t_want(40, t_call(4), 81);
    t_want(41, t_kinds(), 0x1a);
    t_kfail = 0;
    exit(t_fail);
    return t_fail;
}
