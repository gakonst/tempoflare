// tl-exec behaviour canaries: regression vectors for classes of consensus
// bugs (frame memory across top-level calls, storage wipe of a destroyed
// account that comes back in a later tx, EIP-2929 warm set reverting with
// its frame and resetting per tx, modexp length/gas overflow, upfront cost
// overflow). tests/evm/canary.sh builds this against the exec build list
// and also checks that each behaviour's mutant of the layer code is caught.
// Prints "ok <id>" or "FAIL <id> <got> <want>"; exits 1 on any failure.
//   1xx top-level call frames start with empty memory
//   2xx destroyed account re-funded later: storage stays wiped, root = rebuild
//   3xx warm set: reverted with the frame, reset per tx, untouched by a rejected tx
//   4xx modexp: huge header lengths fail with all gas, bounded memory
//   5xx upfront gas_limit * price + value overflow: invalid tx, no state change

var cz_pass: u64;
var cz_fail: u64;
var cz_buf: u64;
var cz_n: u64;
var cz_cap: u64;          // cz_buf's size
var cz_tmp: u64;
var cz_used: u64;

fn wl(l3: u64, l2: u64, l1: u64, l0: u64) -> u64 {
    let w = w_new();
    w_store4(w, l0, l1, l2, l3);
    return w;
}

fn w64(v: u64) -> u64 {
    return wl(0, 0, 0, v);
}

fn wmax() -> u64 {
    return wl(18446744073709551615, 18446744073709551615, 18446744073709551615, 18446744073709551615);
}

fn chk(id: u64, got: u64, want: u64) -> u64 {
    if got == want {
        cz_pass = wadd(cz_pass, 1);
        put('o'); put('k'); put(' '); put_num(id); put(10);
        flush();
        return 0;
    }
    cz_fail = wadd(cz_fail, 1);
    put('F'); put('A'); put('I'); put('L'); put(' '); put_num(id);
    put(' '); put_num(got); put(' '); put_num(want); put('\n');
    return 1;
}

// ---- code emitter ----

// The code buffers cz_begin and sb_code made, with their sizes: a ring of
// the last CZ_NB, so cz_code can tell an earlier buffer's size.
const CZ_NB = 16;
var cz_bs: [u64; 16];
var cz_bc: [u64; 16];
var cz_bi: u64;

fn cz_note(b: u64, c: u64) -> u64 {
    let k = cz_bi & 15;            // CZ_NB is 16
    cz_bs[k] = b;
    cz_bc[k] = c;
    cz_bi = (cz_bi + 1) & 15;
    return 0;
}

fn cz_begin() -> u64 {
    cz_buf = rt_alloc(256);
    cz_cap = 256;
    cz_note(cz_buf, 256);
    cz_n = 0;
    return cz_buf;
}

// Byte n of cz_buf = v.
@trusted("cz_buf has cz_cap bytes: cz_begin and sb_code assign the two together; n < cz_cap checked") fn cz_st8(n: u64, v: u64) -> u64 {
    if n >= cz_cap || v > 255 || cz_buf == 0 { rt_fatal(SPAN_BAD); return 0; }
    span_st8(cz_buf, cz_cap, n, v);
    return 0;
}

// code (one of the last CZ_NB buffers cz_begin or sb_code returned) as a span of n bytes.
@trusted("cz_bs[k] maps cz_bc[k] bytes: only cz_note writes them, called by cz_begin and sb_code with the buffer they just rt_alloc'd and its size; code checked equal to a nonzero cz_bs[k] with n <= cz_bc[k]; halts otherwise") @span(return, n) fn cz_code(code: u64, n: u64) -> u64 {
    let k = 0;
    while k < CZ_NB fuel 16 {
        if code != 0 && cz_bs[k] == code && n <= cz_bc[k] {
            return code;
        }
        k = k + 1;
    }
    rt_fatal(SPAN_BAD);
    return 0;
}

fn cb(v: u64) -> u64 {
    let n = cz_n;
    let cap = cz_cap;
    if n < cap && v <= 255 {
        cz_st8(n, v);
    }
    cz_n = wadd(n, 1);
    return 0;
}

fn cb2(a: u64, b: u64) -> u64 {
    cb(a);
    cb(b);
    return 0;
}

@span(return, 32) fn cz_tp() -> u64 {
    if cz_tmp == 0 { rt_fatal(SPAN_BAD); return 0; }
    return cz_tmp;
}

// PUSH20 of address word w.
fn cpush_addr(w: u64) -> u64 {
    if cz_tmp == 0 {
        cz_tmp = rt_alloc(32);
    }
    w_to_be(cz_tmp, 0, w);
    cb(0x73);
    let i = 12;
    while i < 32 fuel 32 {
        cb(span_ld8(cz_tp(), 32, i));
        i = i + 1;
    }
    return 0;
}

// ---- state and tx helpers ----

@unspecced("test driver: seeds nonces through acct_set_nonce") fn setup(fork: u64, tempo: Fork) -> u64 {
    tx_reset();
    sx_reset();
    tx_set_fork(fork);
    tx_set_tempo(tempo);
    gas_set_fork(fork, tempo);
    env_set(ENV_COINBASE, wl(0, 0xc0c0c0c0, 0, 0));
    env_set(ENV_NUMBER, w64(1));
    env_set(ENV_TIMESTAMP, w64(1700000000));
    env_set(ENV_GASLIMIT, w64(30000000));
    env_set(ENV_BASEFEE, w64(0));
    env_set(ENV_CHAINID, w64(1));
    tempo_set_millis(0);
    tps_mode = 0;
    tps_gas = 0;
    tps_pre_fail = 0;
    let s = acct_get(sender());
    w_set64(acct_balance(s), 1000000000000);
    acct_set_nonce(s, 1);
    return 0;
}

fn sender() -> u64 {
    return wl(0, 0x5e5e5e5e, 0, 1);
}

fn mk(addr: u64, code: u64, n: u64) -> u64 {
    let i = acct_get(addr);
    if n != 0 {
        acct_set_code(i, cz_code(code, n), n);
    }
    return i;
}

fn snonce() -> u64 {
    return acct_nonce(acct_get(sender()));
}

// Legacy tx from sender(): to (0 = create), value, gas limit, gas price, data.
fn txrun(to: u64, value: u64, gl: u64, price: u64, data: u64, dlen: u64) -> TxErr {
    tx_reset();
    tx_set(TX_NONCE, w64(snonce()));
    tx_set(TX_SENDER, sender());
    if to == 0 {
        tx_set(TX_IS_CREATE, w64(1));
    } else {
        tx_set(TX_TO, to);
    }
    tx_set(TX_VALUE, value);
    tx_set(TX_GASLIMIT, w64(gl));
    tx_set(TX_GASPRICE, price);
    tx_set(TX_TYPE, w64(0));
    if dlen != 0 {
        tx_set_data(data, 0, dlen);
    }
    return tx_run();
}

@grant(rawstate) fn sto(addr: u64, key: u64) -> u64 {
    let o = w_new();
    sto_get(acct_get(addr), w64(key), o);
    return w_low64(o);
}

// ---- 1xx: top-level frames of one transaction (a Tempo 0x76 batch runs
// each call as its own depth-0 frame, the node handler's loop) ----

var cz_zero: u64;

fn top_begin(t: u64) -> u64 {
    tz_init();
    let s = acct_get(sender());
    sx_tx_begin();
    ev_ftop = 0;
    ev_origin = s;
    w_zero(ev_price);
    sx_warm_acct(s);
    sx_warm_acct(t);
    if cz_zero == 0 {
        cz_zero = w_new();
    }
    w_zero(cz_zero);
    return 0;
}

@trusted("cz_zero is 0 or w_new() (its only assignment), a 32-byte word; halts on 0") @span(return, 32) fn cz_zw() -> u64 {
    if cz_zero == 0 { rt_fatal(SPAN_BAD); return 0; }
    return cz_zero;
}

fn top_frame(t: u64, code: u64, n: u64, gas: Gas) -> EvStatus {
    let st = ev_exec_frame(EV_REC, cz_code(code, n), n, t, acct_get(sender()), cz_zw(), 0, 0, 0, gas, 0);
    cz_used = wsub(gas, ev_r_gas);
    return st;
}

// Nonzero bytes in the last frame's output.
fn out_nonzero() -> u64 {
    let c = 0;
    let i = 0;
    let n = ev_r_len;
    while i < n && i < 4096 fuel 4096 {
        if span_ld8(ev_routp(n), n, i) != 0 {
            c = wadd(c, 1);
        }
        i = i + 1;
    }
    return c;
}

// Byte i of the last frame's output; 256 past its end.
fn out_byte(i: u64) -> u64 {
    let n = ev_r_len;
    if i < n {
        return span_ld8(ev_routp(n), n, i);
    }
    return 256;
}

fn batch_call_memory_starts_empty() -> u64 {
    let t = wl(0, 0xba7c0000, 0, 1);
    // call 1: MSTORE(0, 0xff) STOP
    let c1 = cz_begin();
    cb2(0x60, 0xff); cb2(0x60, 0x00); cb(0x52); cb(0x00);
    let n1 = cz_n;
    // call 2: MSIZE, MLOAD(0); returns both as two words
    let c2 = cz_begin();
    cb(0x59); cb2(0x60, 0x00); cb(0x51);
    cb2(0x60, 0x20); cb(0x52);
    cb2(0x60, 0x00); cb(0x52);
    cb2(0x60, 0x40); cb2(0x60, 0x00); cb(0xf3);
    let n2 = cz_n;
    // call 2 alone
    setup(FORK_OSAKA, Fork.T0);
    let ti = mk(t, 0, 0);
    top_begin(ti);
    chk(101, top_frame(ti, c2, n2, 100000), EvStatus.Ok);
    let alone = cz_used;
    chk(102, ev_r_len, 64);
    chk(103, out_nonzero(), 0);
    // call 1 then call 2 in one transaction
    setup(FORK_OSAKA, Fork.T0);
    ti = mk(t, 0, 0);
    top_begin(ti);
    chk(104, top_frame(ti, c1, n1, 100000), EvStatus.Ok);
    chk(105, top_frame(ti, c2, n2, 100000), EvStatus.Ok);
    chk(106, ev_r_len, 64);
    chk(107, out_byte(31), 0);       // MSIZE at the start of call 2
    chk(108, out_byte(63), 0);       // MLOAD(0) at the start of call 2
    chk(109, out_nonzero(), 0);
    chk(110, cz_used, alone);
    return 0;
}

// ---- 2xx: an account created and self-destructed in tx 1 (EIP-6780) and
// sent value in tx 2 of the same block keeps no storage; the state root
// equals one rebuilt from the expected accounts ----

@unspecced("test driver: seeds an account through the cell setters") fn destroyed_account_refunded_keeps_storage_wiped() -> u64 {
    setup(FORK_CANCUN, Fork.None);
    let s = acct_get(sender());
    let aw = w_new();
    ev_create_addr(aw, s, 1);
    // init code: SSTORE(0, 1) SSTORE(1, 2) SELFDESTRUCT(0)
    let ic = cz_begin();
    cb2(0x60, 0x01); cb2(0x60, 0x00); cb(0x55);
    cb2(0x60, 0x02); cb2(0x60, 0x01); cb(0x55);
    cb2(0x60, 0x00); cb(0xff);
    let icn = cz_n;
    chk(201, txrun(0, w64(0), 200000, w64(0), ic, icn), 0);
    chk(202, tz_status, EvStatus.Ok);
    chk(203, sx_live[sx_slot(aw)], 0);    // acct_get would create it
    chk(204, txrun(aw, w64(5), 100000, w64(0), 0, 0), 0);
    chk(205, tz_status, EvStatus.Ok);
    let a = acct_get(aw);
    chk(206, sx_live[sx_slot(aw)], 1);
    chk(207, w_low64(acct_balance(a)), 5);
    chk(208, sto(aw, 0), 0);
    chk(209, sto(aw, 1), 0);
    chk(210, sto_count_nonzero(a), 0);
    let r1 = w_new();
    er_root(r1);
    // rebuild: sender (2 txs, value 5 sent) and the re-funded account only
    sx_reset();
    let s2 = acct_get(sender());
    w_set64(acct_balance(s2), 1000000000000 - 5);
    acct_set_nonce(s2, 3);
    let a2 = acct_get(aw);
    w_set64(acct_balance(a2), 5);
    let r2 = w_new();
    er_root(r2);
    chk(211, w_eq(r1, r2), 1);
    return 0;
}

// ---- 3xx: EIP-2929 warm set ----

var cz_B: u64;
var cz_C: u64;
var cz_D: u64;

// D: BALANCE(B) then REVERT. C: CALL D, then measure the gas of
// PUSH20 B / BALANCE / POP / GAS into slot 0 (2607 cold, 107 warm).
fn warm_contracts() -> u64 {
    cz_B = wl(0, 0xbbbb0000, 0, 11);
    cz_C = wl(0, 0xcccc0000, 0, 12);
    cz_D = wl(0, 0xdddd0000, 0, 13);
    let d = cz_begin();
    cpush_addr(cz_B); cb(0x31); cb(0x50);
    cb2(0x60, 0x00); cb2(0x60, 0x00); cb(0xfd);
    mk(cz_D, d, cz_n);
    let c = cz_begin();
    cb2(0x60, 0x00); cb2(0x60, 0x00); cb2(0x60, 0x00); cb2(0x60, 0x00); cb2(0x60, 0x00);
    cpush_addr(cz_D); cb(0x5a); cb(0xf1); cb(0x50);
    cb(0x5a); cpush_addr(cz_B); cb(0x31); cb(0x50); cb(0x5a); cb(0x90); cb(0x03);
    cb2(0x60, 0x00); cb(0x55); cb(0x00);
    mk(cz_C, c, cz_n);
    return 0;
}

fn warm_set_reverts_with_frame_and_resets_per_tx() -> u64 {
    setup(FORK_CANCUN, Fork.None);
    warm_contracts();
    chk(301, txrun(cz_C, w64(0), 1000000, w64(0), 0, 0), 0);
    chk(302, tz_status, EvStatus.Ok);
    chk(303, sto(cz_C, 0), 2607);            // B cold again after D reverted
    // B ended tx 1 warm; tx 2 starts with an empty warm set
    chk(304, txrun(cz_C, w64(0), 1000000, w64(0), 0, 0), 0);
    chk(305, sto(cz_C, 0), 2607);
    // A tx rejected after its warm set was built (Tempo fee collection
    // failing) leaves no warm marks and no nonce bump behind.
    setup(FORK_OSAKA, Fork.T0);
    warm_contracts();
    tps_pre_fail = 1;
    tx_reset();
    tx_set(TX_NONCE, w64(snonce()));
    tx_set(TX_SENDER, sender());
    tx_set(TX_TO, cz_C);
    tx_set(TX_GASLIMIT, w64(1000000));
    tx_set(TX_TYPE, w64(1));
    tx_add_access(cz_B);
    chk(306, tx_run(), TxErr.Funds);
    tps_pre_fail = 0;
    chk(307, snonce(), 1);
    chk(308, sx_warm[acct_get(cz_B)], 0);
    chk(309, sx_warm[acct_get(sender())], 0);
    chk(310, txrun(cz_C, w64(0), 1000000, w64(0), 0, 0), 0);
    chk(311, sto(cz_C, 0), 2607);
    return 0;
}

// ---- 4xx: modexp (0x05) header lengths ----

var cz_mx: u64;

// Header: three 32-byte big-endian lengths, each given as (byte index, value)
// of one nonzero byte pattern written by the caller; then three data bytes.
@span(return, 256) fn cz_mxp() -> u64 {
    if cz_mx == 0 { rt_fatal(SPAN_BAD); return 0; }
    return cz_mx;
}

fn mx_begin() -> u64 {
    if cz_mx == 0 {
        cz_mx = rt_alloc(256);
    }
    let i = 0;
    while i < 99 fuel 99 {
        span_st8(cz_mxp(), 256, i, 0);
        i = i + 1;
    }
    span_st8(cz_mxp(), 256, 96, 3);
    span_st8(cz_mxp(), 256, 97, 5);
    span_st8(cz_mxp(), 256, 98, 7);
    return 0;
}

@pre(field < 3 && idx < 32 && v <= 255) fn mx_set(field: u64, idx: u64, v: u64) -> u64 {
    span_st8(cz_mxp(), 256, 32 * field + idx, v);
    return 0;
}

fn mx_run(fork: u64, gas: Gas) -> u64 {
    pc_count(fork);
    return pc_call(5, cz_mxp(), 0, 99, gas);
}

fn modexp_huge_lengths_fail_with_all_gas() -> u64 {
    let g = 30000000;
    let big = 9223372036854775808;
    // bs = 1, es = 2^64 - 1, ms = 1
    mx_begin();
    mx_set(0, 31, 1); mx_set(2, 31, 1);
    let i = 24;
    while i < 32 fuel 32 {
        mx_set(1, i, 0xff);
        i = i + 1;
    }
    chk(401, mx_run(FORK_CANCUN, g), 1);
    chk(402, pc_gas, g);
    chk(403, mx_run(FORK_CANCUN, big), 1);
    chk(404, mx_run(FORK_OSAKA, g), 1);
    // bs = 1, es = 2^255, ms = 1
    mx_begin();
    mx_set(0, 31, 1); mx_set(2, 31, 1); mx_set(1, 0, 0x80);
    chk(405, mx_run(FORK_CANCUN, g), 1);
    chk(406, pc_gas, g);
    // bs = 1, es = 1, ms = 2^255
    mx_begin();
    mx_set(0, 31, 1); mx_set(1, 31, 1); mx_set(2, 0, 0x80);
    chk(407, mx_run(FORK_CANCUN, g), 1);
    // bs = 0, es = 0, ms = 2^35: (ms / 8)^2 = 2^64 must not wrap to 0
    mx_begin();
    mx_set(2, 27, 0x08);
    chk(408, mx_run(FORK_CANCUN, g), 1);
    chk(409, pc_gas, g);
    chk(410, mx_run(FORK_CANCUN, big), 1);
    // bs = 2^39, es = 0, ms = 1: (bs / 8)^2 = 2^72
    mx_begin();
    mx_set(0, 27, 0x80); mx_set(2, 31, 1);
    chk(411, mx_run(FORK_CANCUN, g), 1);
    // bs = 1, es = 2^40 - 1, ms = 1: iteration count 8 * (es - 32)
    mx_begin();
    mx_set(0, 31, 1); mx_set(2, 31, 1);
    i = 27;
    while i < 32 fuel 32 {
        mx_set(1, i, 0xff);
        i = i + 1;
    }
    chk(412, mx_run(FORK_CANCUN, g), 1);
    // bs = 0, es = 2^255, ms = 0: multiplication complexity 0, 200 gas, empty output
    mx_begin();
    mx_set(1, 0, 0x80);
    chk(413, mx_run(FORK_CANCUN, g), 0);
    chk(414, pc_gas, 200);
    chk(415, pc_out_len, 0);
    return 0;
}

// ---- 5xx: upfront cost overflow ----

fn upfront_overflow_case(id: u64, price: u64, value: u64, want: TxErr) -> u64 {
    let s = acct_get(sender());
    let bal = w_new();
    w_copy(bal, acct_balance(s));
    let n0 = snonce();
    chk(id, txrun(wl(0, 0x70700000, 0, 1), value, 100000, price, 0, 0), want);
    chk(id + 1, snonce(), n0);
    chk(id + 2, w_eq(acct_balance(s), bal), 1);
    return 0;
}

fn upfront_cost_overflow_is_invalid_tx() -> u64 {
    let price = w_new();
    w_div(price, wmax(), w64(100000));
    w_add(price, price, w64(1));             // price * 100000 > 2^256 - 1
    let tempo = 0;
    while tempo < 2 fuel 2 {
        if tempo == 0 {
            setup(FORK_CANCUN, Fork.None);
        } else {
            setup(FORK_OSAKA, Fork.T0);     // fees via the fee manager: no balance check
        }
        w_copy(acct_balance(acct_get(sender())), wmax());
        upfront_overflow_case(500 + 10 * tempo, price, w64(0), TxErr.Funds);
        // 100000 + (2^256 - 1); Tempo rejects any native value first
        // (handler/config.rs validate_no_native_value): invalid all the same
        let want = TxErr.Funds;
        if tempo == 1 {
            want = TxErr.Other;
        }
        upfront_overflow_case(503 + 10 * tempo, w64(1), wmax(), want);
        tempo = tempo + 1;
    }
    return 0;
}

// ---- 6xxx/7xxx: stack bounds of every opcode, from the Yellow Paper's
// (delta, alpha) table written out here, independent of evm.tl's ev_io
// table: op with one item fewer than it takes is an exceptional halt that
// consumes all gas (6000 + op); an op that grows the stack, run on a full
// stack of 1024 items, is one too (7000 + op), and on 1023 items it is not
// (8000 + op). ----

// Items op takes (Cancun), 0 for ops that take none, 255 for undefined ops.
@total fn yp_in(op: u64) -> u64 {
    if op >= 0x80 && op <= 0x8f {
        return op - 0x80 + 1;       // DUPn takes n
    }
    if op >= 0x90 && op <= 0x9f {
        return op - 0x90 + 2;       // SWAPn takes n + 1
    }
    if op >= 0xa0 && op <= 0xa4 {
        return op - 0xa0 + 2;       // LOGn takes n + 2
    }
    if op >= 0x5f && op <= 0x7f {
        return 0;                   // PUSH0..PUSH32
    }
    if op == 0x08 || op == 0x09 {
        return 3;                   // ADDMOD MULMOD
    }
    if op >= 0x01 && op <= 0x0b {
        return 2;
    }
    if op == 0x15 || op == 0x19 {
        return 1;                   // ISZERO NOT
    }
    if op >= 0x10 && op <= 0x1d {
        return 2;
    }
    if op == 0x20 {
        return 2;                   // KECCAK256
    }
    if op == 0x31 || op == 0x35 || op == 0x3b || op == 0x3f || op == 0x40 || op == 0x49 {
        return 1;                   // BALANCE CALLDATALOAD EXTCODESIZE EXTCODEHASH BLOCKHASH BLOBHASH
    }
    if op == 0x37 || op == 0x39 || op == 0x3e || op == 0x5e {
        return 3;                   // CALLDATACOPY CODECOPY RETURNDATACOPY MCOPY
    }
    if op == 0x3c {
        return 4;                   // EXTCODECOPY
    }
    if op == 0x30 || op == 0x32 || op == 0x33 || op == 0x34 || op == 0x36 || op == 0x38 || op == 0x3a || op == 0x3d {
        return 0;
    }
    if op >= 0x41 && op <= 0x48 {
        return 0;
    }
    if op == 0x4a || op == 0x58 || op == 0x59 || op == 0x5a || op == 0x5b || op == 0x00 {
        return 0;                   // BLOBBASEFEE PC MSIZE GAS JUMPDEST STOP
    }
    if op == 0x50 || op == 0x51 || op == 0x54 || op == 0x56 || op == 0x5c || op == 0xff {
        return 1;                   // POP MLOAD SLOAD JUMP TLOAD SELFDESTRUCT
    }
    if op == 0x52 || op == 0x53 || op == 0x55 || op == 0x57 || op == 0x5d || op == 0xf3 || op == 0xfd {
        return 2;                   // MSTORE MSTORE8 SSTORE JUMPI TSTORE RETURN REVERT
    }
    if op == 0xf0 {
        return 3;                   // CREATE
    }
    if op == 0xf5 {
        return 4;                   // CREATE2
    }
    if op == 0xf4 || op == 0xfa {
        return 6;                   // DELEGATECALL STATICCALL
    }
    if op == 0xf1 || op == 0xf2 {
        return 7;                   // CALL CALLCODE
    }
    return 255;
}

// 1 when op leaves more items than it takes (it can overflow a full stack).
@total fn yp_grows(op: u64) -> u64 {
    if op >= 0x5f && op <= 0x8f {
        return 1;                   // PUSH0..PUSH32, DUP1..DUP16
    }
    if op == 0x30 || op == 0x32 || op == 0x33 || op == 0x34 || op == 0x36 || op == 0x38 || op == 0x3a || op == 0x3d {
        return 1;
    }
    if op >= 0x41 && op <= 0x48 {
        return 1;
    }
    if op == 0x4a || op == 0x58 || op == 0x59 || op == 0x5a {
        return 1;
    }
    return 0;
}

fn sb_code(items: u64, op: u64) -> u64 {
    cz_buf = rt_alloc(4096);
    cz_cap = 4096;
    cz_note(cz_buf, 4096);
    cz_n = 0;
    let i = 0;
    while i < items fuel 1024 {
        cb2(0x60, 0x00);
        i = i + 1;
    }
    cb(op);
    if op >= 0x60 && op <= 0x7f {
        let k = 0;
        let m = op - 0x5f;
        while k < m fuel 32 {
            cb(0x00);
            k = k + 1;
        }
    }
    cb(0x00);
    return cz_buf;
}

// 1 when the frame was an exceptional halt that used all its gas.
fn sb_halt(ti: u64, items: u64, op: u64) -> u64 {
    setup(FORK_CANCUN, Fork.None);
    let t = acct_addr(ti);
    let c = sb_code(items, op);
    let n = cz_n;
    ti = mk(t, 0, 0);
    top_begin(ti);
    let st = top_frame(ti, c, n, 1000000);
    if st != EvStatus.Ok && cz_used == 1000000 {
        return 1;
    }
    return 0;
}

fn stack_bounds_of_every_opcode() -> u64 {
    let t = wl(0, 0x57ac0000, 0, 1);
    setup(FORK_CANCUN, Fork.None);
    let ti = mk(t, 0, 0);
    let op = 0;
    while op < 256 fuel 256 {
        let need = yp_in(op);
        if need != 255 && need != 0 {
            chk(6000 + op, sb_halt(ti, need - 1, op), 1);
        }
        if yp_grows(op) == 1 {
            chk(7000 + op, sb_halt(ti, 1024, op), 1);
            chk(8000 + op, sb_halt(ti, 1023, op), 0);
        }
        op = op + 1;
    }
    return 0;
}

// ---- 9xx: an account slot reused after sx_reset starts empty (a state
// test or block that follows another one in the same process) ----

@unspecced("test driver: seeds an account through the cell setters") @grant(rawstate) fn reused_slot_starts_empty() -> u64 {
    setup(FORK_CANCUN, Fork.None);
    let x = acct_get(wl(0, 0x5107a000, 0, 1));
    w_set64(acct_balance(x), 7);
    acct_set_nonce(x, 9);
    let c = cz_begin();
    cb(0x00);
    acct_set_code(x, cz_code(c, 1), 1);
    sto_set(x, w64(1), w64(5));
    setup(FORK_CANCUN, Fork.None);
    let y = sx_slot(wl(0, 0x5107b000, 0, 2));   // looked at, not created (acct_get marks it live)
    chk(900, y, x);                         // the same slot, reused
    chk(901, w_is_zero(acct_balance(y)), 1);
    chk(902, acct_nonce(y), 0);
    chk(903, acct_code_len(y), 0);
    chk(904, sto_count_nonzero(y), 0);
    chk(905, sx_live[y], 0);
    return 0;
}

fn main() -> u64 {
    exec_init();
    er_init();
    batch_call_memory_starts_empty();
    destroyed_account_refunded_keeps_storage_wiped();
    warm_set_reverts_with_frame_and_resets_per_tx();
    modexp_huge_lengths_fail_with_all_gas();
    upfront_cost_overflow_is_invalid_tx();
    stack_bounds_of_every_opcode();
    reused_slot_starts_empty();
    put('p'); put('a'); put('s'); put('s'); put(' '); put_num(cz_pass);
    put(' '); put('f'); put('a'); put('i'); put('l'); put(' '); put_num(cz_fail); put('\n');
    flush();
    if cz_fail != 0 {
        return 1;
    }
    return 0;
}
unitless modexp_huge_lengths_fail_with_all_gas "a test case named for what it checks; returns 0, not an amount of gas";
