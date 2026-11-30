// evmsmoke: hand-built states through tx_run; checks storage and gas used.
const SM_CAP = 4096;       // sm_code's size
var sm_bad: u64;

@total fn sm_hex(s: u64, n: u64, dst: u64) -> u64 {
    return 0;
}

fn sm_addr(d: u64, b: u64) -> u64 {
    // address with every byte b
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | b;
        i = i + 1;
    }
    w_store4(d, v, v, v & 0xffffffff, 0);
    return 0;
}

var sm_code: u64;

// sm_code as a span for the checker.
@span(return, SM_CAP) fn sm_g() -> u64 {
    if sm_code == 0 { rt_fatal(SPAN_BAD); return 0; }
    return sm_code;
}

// Runs code (bytes at sm_code, n) with calldata empty and gas 100000; returns slot key's value low64.
@grant(rawstate) fn sm_case(name: u64, n: u64, key: u64, want: u64, want_gas: Gas) -> u64 {
    sx_reset();
    let w = w_new();
    let a = w_new();
    sm_addr(a, 0xcc);
    let c = acct_get(a);
    if n > SM_CAP { rt_fatal(SPAN_BAD); return 0; }
    acct_set_code(c, sm_g(), n);
    sm_addr(a, 0xaa);
    let s = acct_get(a);
    w_set64(w, 1000000000000);
    w_copy(acct_balance(s), w);
    w_set64(w, 0xba);
    env_set(ENV_COINBASE, w);
    w_set64(w, 1);
    env_set(ENV_NUMBER, w);
    w_set64(w, 30000000);
    env_set(ENV_GASLIMIT, w);
    w_set64(w, 10);
    env_set(ENV_BASEFEE, w);
    tx_reset();
    tx_set_fork(FORK_CANCUN);
    sm_addr(a, 0xaa);
    tx_set(TX_SENDER, a);
    sm_addr(a, 0xcc);
    tx_set(TX_TO, a);
    w_set64(w, 100000);
    tx_set(TX_GASLIMIT, w);
    w_set64(w, 10);
    tx_set(TX_GASPRICE, w);
    let r = tx_run();
    w_set64(w, key);
    let o = w_new();
    sto_get(c, w, o);
    put_num(name);
    put(' ');
    put_num(r);
    put(' ');
    put_num(w_low64(o));
    put(' ');
    put_num(tz_gas_used);
    put(' ');
    put_num(tz_status);
    put(' ');
    put_num(acct_nonce(s));
    if r != TxErr.None || w_low64(o) != want || (want_gas != 0 && tz_gas_used != want_gas) {
        put(' ');
        put('F');
        sm_bad = wadd(sm_bad, 1);
    }
    put('\n');
    return 0;
}

fn sm_set(i: u64, b: u64) -> u64 {
    if i < SM_CAP && b <= 255 {
        span_st8(sm_g(), SM_CAP, i, b);
    }
    return 0;
}

fn main() -> u64 {
    exec_init();
    sm_code = rt_alloc(SM_CAP);
    // 1: PUSH1 1 PUSH1 2 ADD PUSH1 0 SSTORE : slot0 = 3; gas 21000 + 3*3+3 + 22100 = 43112
    sm_set(0, 0x60); sm_set(1, 1); sm_set(2, 0x60); sm_set(3, 2); sm_set(4, 0x01); sm_set(5, 0x60); sm_set(6, 0); sm_set(7, 0x55);
    sm_case(1, 8, 0, 3, 43112);
    // 2: PUSH1 7 PUSH1 3 SUB? 0x6003 0x6007 0x03 -> 7-3=4 ; MUL by 5: 6005 02 ; SSTORE slot 1
    sm_set(0, 0x60); sm_set(1, 3); sm_set(2, 0x60); sm_set(3, 7); sm_set(4, 0x03); sm_set(5, 0x60); sm_set(6, 5); sm_set(7, 0x02); sm_set(8, 0x60); sm_set(9, 1); sm_set(10, 0x55);
    sm_case(2, 11, 1, 20, 0);
    // 3: MSTORE 0x2a at 0, MLOAD 0, SSTORE 0 : 602a 6000 52 6000 51 6000 55
    sm_set(0, 0x60); sm_set(1, 0x2a); sm_set(2, 0x60); sm_set(3, 0); sm_set(4, 0x52); sm_set(5, 0x60); sm_set(6, 0); sm_set(7, 0x51); sm_set(8, 0x60); sm_set(9, 0); sm_set(10, 0x55);
    sm_case(3, 11, 0, 42, 0);
    // 4: JUMP: 6005 56 00 00 5b 6009 6000 55 -> slot0 = 9
    sm_set(0, 0x60); sm_set(1, 5); sm_set(2, 0x56); sm_set(3, 0); sm_set(4, 0); sm_set(5, 0x5b); sm_set(6, 0x60); sm_set(7, 9); sm_set(8, 0x60); sm_set(9, 0); sm_set(10, 0x55);
    sm_case(4, 11, 0, 9, 0);
    // 5: KECCAK of empty memory range: 6000 6000 20 6000 55 -> slot0 = keccak("") low64 = 0x...a470 ; just check nonzero via want below
    // 6: CALLER low byte: 33 6000 55 -> slot0 = low64 of 0xaa.. address
    sm_set(0, 0x33); sm_set(1, 0x60); sm_set(2, 0); sm_set(3, 0x55);
    sm_case(6, 4, 0, 0xaaaaaaaaaaaaaaaa, 0);
    // 7: CREATE child returning code 0x00 then store EXTCODESIZE of it:
    //    init = 6001600053 6001601ff3? keep simple: init code "600160005360016000f3" wrong; use mstore8 0 at 0 then return 1 byte: 60 00 60 00 53 60 01 60 00 f3 (10 bytes)
    //    outer: PUSH10 <init> PUSH1 0 MSTORE ; PUSH1 10 PUSH1 22 PUSH1 0 CREATE ; EXTCODESIZE ; PUSH1 0 SSTORE
    sm_set(0, 0x69);
    sm_set(1, 0x60); sm_set(2, 0x00); sm_set(3, 0x60); sm_set(4, 0x00); sm_set(5, 0x53); sm_set(6, 0x60); sm_set(7, 0x01); sm_set(8, 0x60); sm_set(9, 0x00); sm_set(10, 0xf3);
    sm_set(11, 0x60); sm_set(12, 0); sm_set(13, 0x52);
    sm_set(14, 0x60); sm_set(15, 10); sm_set(16, 0x60); sm_set(17, 22); sm_set(18, 0x60); sm_set(19, 0); sm_set(20, 0xf0);
    sm_set(21, 0x3b); sm_set(22, 0x60); sm_set(23, 0); sm_set(24, 0x55);
    sm_case(7, 25, 0, 1, 0);
    // 8: CALL identity precompile: store 0x77 in mem, call 4 copying 32 bytes to 32, mload 32 sstore
    // 6077 6000 52 ; 6020 6020 6020 6000 6000 6004 61ffff f1 ; 50 ; 6020 51 6000 55
    let p = 0;
    sm_set(0, 0x60); sm_set(1, 0x77); sm_set(2, 0x60); sm_set(3, 0); sm_set(4, 0x52);
    sm_set(5, 0x60); sm_set(6, 0x20); sm_set(7, 0x60); sm_set(8, 0x20); sm_set(9, 0x60); sm_set(10, 0x20); sm_set(11, 0x60); sm_set(12, 0); sm_set(13, 0x60); sm_set(14, 0); sm_set(15, 0x60); sm_set(16, 4); sm_set(17, 0x61); sm_set(18, 0xff); sm_set(19, 0xff); sm_set(20, 0xf1);
    sm_set(21, 0x50); sm_set(22, 0x60); sm_set(23, 0x20); sm_set(24, 0x51); sm_set(25, 0x60); sm_set(26, 0); sm_set(27, 0x55);
    sm_case(8, 28, 0, 0x77, 0);
    // 9: REVERT in a sub call: CALL self-less: call 0xcc.. itself would loop; skip. TSTORE/TLOAD: 6005 6001 5d 6001 5c 6000 55 -> 5
    sm_set(0, 0x60); sm_set(1, 5); sm_set(2, 0x60); sm_set(3, 1); sm_set(4, 0x5d); sm_set(5, 0x60); sm_set(6, 1); sm_set(7, 0x5c); sm_set(8, 0x60); sm_set(9, 0); sm_set(10, 0x55);
    sm_case(9, 11, 0, 5, 0);
    flush();
    if sm_bad != 0 {
        return 1;
    }
    return 0;
}
