// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/hook.tl's
// module (prefix tlo) over the stub node (stub.tl): a burn's balance read,
// its lazy host inputs in order, the hook between them and the balance's
// write, the emit after a success, and every failure's stop.

const hook = 1;
var np_out_len: u64;
var np_dp: u64;
var np_dn: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];
var t_caller: [u8; 20];
// host steps in order (kinds 10 paused, 11 allowed, 12 hook, 13 log)
var t_hpaused: u64;
var t_hallow: u64;
var t_hook_amt: u64;
var t_hook_fail: u64;
var t_in_fail: u64;
var t_logs: u64;
var t_log_who: u64;
var t_rev_sel: u64;
var t_z: [u8; 32];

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

fn np_mut() -> PcStatus {
    return PcStatus.Ok;
}

fn np_rev(sel: u64) -> PcStatus {
    t_rev_sel = sel;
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

fn np_arg_bytes(inp: u64, n: u64, i: u64) -> u64 {
    np_dp = inp + 4 + 32;
    np_dn = 1;
    return 1;
}

fn np_o() -> u64 {
    return bufaddr(t_out);
}

fn t_key(d: u64) -> PcStatus {
    let b = arena_alloc(32);
    hd_zero(b, 32);
    store8(b + 31, load8(np_dp));
    w_from_be(d, b, 0, 32);
    return PcStatus.Ok;
}

fn t_rest(c20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    return PcStatus(94);
}

fn t_paused(k0: u64) -> PcStatus {
    t_event(10, bufaddr(t_caller), bufaddr(t_z));
    if t_in_fail == 10 {
        return PcStatus(81);
    }
    np_flag = t_hpaused;
    return PcStatus.Ok;
}

// allowed[sender]: k0 is the sender's word
fn t_allowed(k0: u64) -> PcStatus {
    t_event(11, bufaddr(t_caller), bufaddr(t_z));
    if t_in_fail == 11 {
        return PcStatus(82);
    }
    let b = arena_alloc(32);
    w_to_be(b, 0, k0);
    np_flag = t_hallow && hd_eq(b + 12, bufaddr(t_caller), 20);
    return PcStatus.Ok;
}

// burnt -= amount: burnt reads as all ones, so v is the amount's complement
fn t_hook(v: u64) -> PcStatus {
    t_event(12, bufaddr(t_caller), bufaddr(t_z));
    let b = arena_alloc(32);
    w_to_be(b, 0, v);
    t_hook_amt = 255 - load8(b + 31);
    if load8(b) != 255 {
        t_hook_amt = 999;
    }
    if t_hook_fail {
        return PcStatus(83);
    }
    return PcStatus.Ok;
}

fn t_log(a: u64) -> PcStatus {
    t_event(13, bufaddr(t_caller), bufaddr(t_z));
    let b = arena_alloc(32);
    w_to_be(b, 0, a);
    t_log_who = load8(b + 31);
    t_logs = t_logs + 1;
    return PcStatus.Ok;
}

fn t_call(k: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 132);
    store8(p, 0x55);
    store8(p + 1, 0x55);
    store8(p + 2, 0x55);
    store8(p + 3, 0x55);
    store8(p + 36, k);
    np_out_len = 7;
    t_nt = 0;
    t_rev_sel = 0;
    return tlo_abi(bufaddr(t_caller), p, 100);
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
    store8(bufaddr(t_caller) + 19, 0x0a);
    t_hallow = 1;
    t_seed(7, 5);
    // success: read, paused, allowed, hook, the write, then the log
    t_want(1, t_call(7), PcStatus.Ok);
    t_want(2, t_kinds(), 0x1abc2d);
    t_want(3, t_hook_amt, 5);
    t_want(4, t_logs, 1);
    t_want(5, t_log_who, 0x0a);
    t_want(6, np_out_len, 0);
    t_count(10, 1, 0, 1);
    // the balance is gone: Empty after the one read, no input
    t_want(20, t_call(7), PcStatus.Rev);
    t_want(21, t_rev_sel, 0x11111111);
    t_want(22, t_kinds(), 0x1);
    t_count(23, 1, 0, 0);
    // paused: stops before allowed and the hook
    t_seed(7, 5);
    t_hpaused = 1;
    t_want(30, t_call(7), PcStatus.Rev);
    t_want(31, t_rev_sel, 0x22222222);
    t_want(32, t_kinds(), 0x1a);
    t_hpaused = 0;
    // not allowed
    t_hallow = 0;
    t_want(40, t_call(7), PcStatus.Rev);
    t_want(41, t_rev_sel, 0x33333333);
    t_want(42, t_kinds(), 0x1ab);
    t_hallow = 1;
    t_count(43, 2, 0, 0);
    // an input's failure is the call's, the later input skipped
    t_in_fail = 10;
    t_want(50, t_call(7), 81);
    t_want(51, t_kinds(), 0x1a);
    t_in_fail = 11;
    t_want(52, t_call(7), 82);
    t_want(53, t_kinds(), 0x1ab);
    t_in_fail = 0;
    t_count(54, 2, 0, 0);
    // the hook's failure: no balance write, no log
    t_hook_fail = 1;
    t_want(60, t_call(7), 83);
    t_want(61, t_kinds(), 0x1abc);
    t_want(62, t_logs, 1);
    t_count(63, 1, 0, 0);
    t_hook_fail = 0;
    // the balance read's failure stops everything
    t_sl_fail = 1;
    t_want(70, t_call(7), T_IO_ERROR);
    t_want(71, t_kinds(), 0x1);
    t_sl_fail = 0;
    t_count(72, 1, 0, 0);
    // the balance write's failure: after the hook, no log
    t_ss_fail = 1;
    t_want(80, t_call(7), T_IO_ERROR);
    t_want(81, t_kinds(), 0x1abc2);
    t_want(82, t_logs, 1);
    t_ss_fail = 0;
    // outside the abi call the ghost is a plain ghost
    // (the last call's failure stays in tlo_err until the next call)
    tlo_err = PcStatus.Ok;
    let w = arena_alloc(32);
    tlo_get(w, tlo_S_burnt, w, w);
    let b = arena_alloc(32);
    w_to_be(b, 0, w);
    t_want(90, tlo_err, PcStatus.Ok);
    t_want(91, load8(b), 0);
    exit(t_fail);
    return t_fail;
}
