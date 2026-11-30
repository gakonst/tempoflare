// Test-only driver: real validator admission and one or two front workers.
// Stdin is the funded rpc_pool genesis. argv: port, control pipe read fd.
// H/U force hold/unhold without changing production thresholds; S reports
// ring/admission counters (the last: calls admitted with the worker's
// sender), Q exits. No blocks are built or workers renewed.
var fc_ctl: [u8; 8];
var fc_poll: [u8; 8];
var fc_bhb: [u8; 64];       // the 64 bytes bh points at
var fc_tmpb: [u8; 64];      // the 64 bytes tmp points at
var fc_a: [u8; 64];
var fc_b: [u8; 64];
// Argument arg's leading decimal digits (at most 31) as a number.
fn fc_dec(arg: u64) -> u64 {
    let k = na_arg(arg);
    let i = 0;
    let n = 0;
    while i < 31 && i < k fuel 31 {
        let d = na_a[i];
        if d < '0' || d > '9' { break; }
        n = wadd(wmul(n, 10), d - '0');
        i = i + 1;
    }
    return n;
}
fn node_gossip_tx(p: u64, n: u64) -> u64 { return 0; }
fn dw_announce(p: u64, n: u64, h32: u64) -> u64 { return 0; }
fn main() -> u64 {
    let port = fc_dec(1);
    let ctl = fc_dec(2);
    tempo_schemas();
    let rawb = rt_alloc(RAW_CAP);
    raw = rawb;
    bh = bufaddr(fc_bhb);
    tmp = bufaddr(fc_tmpb);
    let a = bufaddr(fc_a);
    let b = bufaddr(fc_b);
    let c = rt_alloc(1048576);
    if_txquiet = 1;
    pr_init();
    if vr_listen(0) != 0 { exit(42); }
    read_in();
    let chain = 1337;
    let it = 0;
    let done = 0;
    while it < 1000000 fuel 1000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 { done = 1; break; }
        if tag == 'V' {
            if imp_v_line() != 0 { exit(41); }
        } else if tag == 'C' {
            chain = get_dec();
        } else if tag == 'B' {
            if imp_cfg_any == 0 {
                imp_init(imp_sched_builtin(chain));   // no V lines: the chain id's built-in schedule (1337 when no C line)
            } else {
                imp_init(imp_sched_spec(chain));
            }
            vt_init();
            get_dec(); get_hex(bufaddr(fc_bhb), 64); get_dec();
            prestate_reset();
        } else if tag == 'A' {
            get_hex(a, 64); get_hex(b, 64);
            let nonce = get_dec();
            let n = get_hex(c, 1048576);
            // get_hex stores at most its cap
            if n > 1048576 { exit(70); }
            prestate_account(a, b, nonce, c, n);
        } else if tag == 'S' {
            get_hex(a, 64); get_hex(b, 64); get_hex(c, 1048576);
            prestate_slot(a, b, c);
        } else if tag == 'R' {
            let n = get_hex(rawb, RAW_CAP);
            if vt_anchor(rawb, n) != 0 { exit(43); }
            // get_hex stores at most its cap
            if n > RAW_CAP { exit(70); }
            vr_anchor(rawb, n);
        } else { skip_line(); }
    }
    // the old loop's fuel (1000000 lines) ran out
    if done == 0 { exit(70); }
    // Fork only after genesis, so the worker sees the same funded state.
    if vr_listen(port) != 0 || vr_listen(1 << 33) != 0 || vr_fr_n != vr_fr_k || vr_fr_n < 1 || vr_fr_n > 2 { exit(44); }
    put('R');
    let w = 0;
    while w < vr_fr_n && w < 2 fuel 2 {
        put(' '); put_num(rwp_pid[w]); w = w + 1;
    }
    put(10); flush();
    store64(bufaddr(fc_poll), ctl | (1 << 32));
    let lp = 0;
    while lp < 1000000000000 fuel 1000000000000 {
        lp = lp + 1;
        vr_fr_drain(0);
        rh_serve_ready(16);
        if syscall6(7, bufaddr(fc_poll), 1, 1, 0, 0, 0) == 1 {
            if syscall6(0, ctl, bufaddr(fc_ctl), 1, 0, 0, 0) != 1 { break; }
            let cmd = fc_ctl[0];
            if cmd == 'Q' { break; }
            if cmd == 'H' { rfr_hold_set(1); }
            if cmd == 'U' { rfr_hold_set(0); }
            put(cmd);
            if cmd == 'S' {
                put(' '); put_num(vr_n_fr);
                put(' '); put_num(rfr_hold_sum(16));
                put(' '); put_num(load64(rfr_hdr(0)));
                put(' '); put_num(load64(rfr_hdr(0) + 64));
                put(' '); put_num(vr_n_sink);
                put(' '); put_num(rwp_pid[0]);
                put(' '); put_num(vr_n_fr_rec);
            }
            put(10); flush();
        }
    }
    w = 0;
    while w < vr_fr_n && w < 2 fuel 2 {
        syscall6(62, rwp_pid[w], 15, 0, 0, 0, 0);
        syscall6(61, rwp_pid[w], bufaddr(rwp_st), 0, 0, 0, 0);
        w = w + 1;
    }
    return 0;
}
