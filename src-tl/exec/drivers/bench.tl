// bench: tight EVM loops through tx_run, for interpreter speed.
//   bench NAME ITERS    prints "NAME ops <executed opcodes> gas <gas used> status <s>"
// tests/evm/bench.sh times it and reports ns/op and Mgas/s. Each program is
// PUSH4 ITERS; loop: JUMPDEST BODY PUSH1 1 SWAP1 SUB DUP1 PUSH1 5 JUMPI; STOP
// with a stack-neutral BODY of bn_ops opcodes.
var bn_arg: [u8; 64];
var bn_hex: [u8; 512];
var bn_n: Len;
var bn_ops: Len;
var bn_X: [u8; 66] = "7fe5d6c7b8a9f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba98765432100f1e2d";

fn bn_put(h: u64) -> u64 {
    let n = bn_n;
    if n < 512 && h <= 255 {
        bn_hex[n] = h;
    }
    bn_n = wadd(n, 1);
    return 0;
}

var bn_dig: [u8; 16] = "0123456789abcdef";
var bn_lbl: [u8; 24] = " ops  gas  status       ";

// Appends byte v as two hex characters.
fn bn_b(v: u64) -> u64 {
    bn_put(bn_dig[v >> 4]);
    bn_put(bn_dig[v & 15]);
    return 0;
}

fn bn_label(off: Off, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 24 {
        put(bn_lbl[off + i]);
        i = i + 1;
    }
    return 0;
}

fn bn_big() -> u64 {
    let i = 0;
    while i < 66 fuel 66 {
        bn_put(bn_X[i]);
        i = i + 1;
    }
    return 0;
}

fn bn_unhex(c: u64) -> u64 {
    if c >= 'a' {
        return c - 'a' + 10;
    }
    return wsub(c, '0');
}

fn main() -> u64 {
    exec_init();
    // argv[1] (the name) into bn_arg, argv[2] (ITERS) read in st_arg
    let n = st_argv_raw(1);
    let i = 0;
    while i < n && i < 64 fuel 64 {
        bn_arg[i] = st_arg[i];
        i = i + 1;
    }
    let ln = st_argv_raw(2);
    let iters = 0;
    i = 0;
    while i < ln && i < 32 fuel 32 {
        iters = wadd(wmul(iters, 10), wsub(st_arg[i], '0'));
        i = i + 1;
    }
    let nm = 0;
    i = 0;
    while i < n && i < 8 fuel 8 {
        nm = nm | (bn_arg[i] << (8 * i));
        i = i + 1;
    }
    // prologue: PUSH4 iters, JUMPDEST at 5
    bn_b(0x63);
    bn_b((iters >> 24) & 255);
    bn_b((iters >> 16) & 255);
    bn_b((iters >> 8) & 255);
    bn_b(iters & 255);
    bn_b(0x5b);
    if nm == 0x6874697261 { // "arith": PUSH1 3 PUSH1 5 ADD PUSH1 7 MUL PUSH1 9 SUB POP
        bn_b(0x60);
        bn_b(3);
        bn_b(0x60);
        bn_b(5);
        bn_b(0x01);
        bn_b(0x60);
        bn_b(7);
        bn_b(0x02);
        bn_b(0x60);
        bn_b(9);
        bn_b(0x03);
        bn_b(0x50);
        bn_ops = 8;
    } else if nm == 0x6c756d { // "mul": PUSH32 X DUP1 MUL DUP1 MUL POP
        bn_big();
        bn_b(0x80);
        bn_b(0x02);
        bn_b(0x80);
        bn_b(0x02);
        bn_b(0x50);
        bn_ops = 6;
    } else if nm == 0x6d656d { // "mem": PUSH1 0x20 MLOAD PUSH1 0x40 MSTORE
        bn_b(0x60);
        bn_b(0x20);
        bn_b(0x51);
        bn_b(0x60);
        bn_b(0x40);
        bn_b(0x52);
        bn_ops = 4;
    } else if nm == 0x6363656b { // "kecc": keccak of 64 bytes: PUSH1 0x40 PUSH1 0 KECCAK256 POP
        bn_b(0x60);
        bn_b(0x40);
        bn_b(0x60);
        bn_b(0);
        bn_b(0x20);
        bn_b(0x50);
        bn_ops = 4;
    } else if nm == 0x707865 { // "exp": PUSH32 X (exponent) PUSH32 X (base) EXP POP
        bn_big();
        bn_big();
        bn_b(0x0a);
        bn_b(0x50);
        bn_ops = 4;
    } else if nm == 0x646f6d6c756d { // "mulmod": PUSH32 X PUSH32 X PUSH32 X MULMOD POP
        bn_big();
        bn_big();
        bn_big();
        bn_b(0x09);
        bn_b(0x50);
        bn_ops = 5;
    } else if nm == 0x766964 { // "div": PUSH2 0x1234 PUSH32 X DIV POP
        bn_b(0x61);
        bn_b(0x12);
        bn_b(0x34);
        bn_big();
        bn_b(0x04);
        bn_b(0x50);
        bn_ops = 4;
    } else if nm == 0x6b63617473 { // "stack": DUP1 DUP2 SWAP1 POP POP PUSH0 POP
        bn_b(0x80);
        bn_b(0x81);
        bn_b(0x90);
        bn_b(0x50);
        bn_b(0x50);
        bn_b(0x5f);
        bn_b(0x50);
        bn_ops = 7;
    } else if nm == 0x64616f6c73 { // "sload": PUSH1 1 SLOAD POP
        bn_b(0x60);
        bn_b(1);
        bn_b(0x54);
        bn_b(0x50);
        bn_ops = 3;
    } else {
        put('?');
        put('\n');
        flush();
        return 2;
    }
    bn_b(0x60);
    bn_b(1);
    bn_b(0x90);
    bn_b(0x03);
    bn_b(0x80);
    bn_b(0x60);
    bn_b(5);
    bn_b(0x57);
    bn_b(0x00);
    let code = rt_alloc(256);
    let clen = bn_n / 2;
    if clen > 256 { rt_fatal(2); return 0; }    // code holds 256 bytes
    i = 0;
    while i < clen && i < 256 fuel 256 {
        let v = wadd(wmul(bn_unhex(bn_hex[2 * i]), 16), bn_unhex(bn_hex[2 * i + 1]));
        span_st8(code, 256, i, v & 255);
        i = i + 1;
    }
    sx_reset();
    let w = w_new();
    let a = w_new();
    w_set64(a, 0xcccc);
    let c = acct_get(a);
    acct_set_code(c, code, clen);
    w_set64(a, 0xaaaa);
    let s = acct_get(a);
    w_zero(w);
    w_st(w, 2, 1);
    w_copy(acct_balance(s), w);
    w_set64(w, 0xba);
    env_set(ENV_COINBASE, w);
    w_set64(w, 1);
    env_set(ENV_NUMBER, w);
    env_set(ENV_BASEFEE, w);
    w_set64(w, 0x7fffffffffffffff);
    env_set(ENV_GASLIMIT, w);
    tx_reset();
    tx_set_fork(FORK_CANCUN);
    w_set64(a, 0xaaaa);
    tx_set(TX_SENDER, a);
    w_set64(a, 0xcccc);
    tx_set(TX_TO, a);
    w_set64(w, 0x7fffffffffffffff);
    tx_set(TX_GASLIMIT, w);
    w_set64(w, 1);
    tx_set(TX_GASPRICE, w);
    let r = tx_run();
    i = 0;
    while i < n && i < 32 fuel 32 {
        put(bn_arg[i]);
        i = i + 1;
    }
    bn_label(0, 5);
    put_num(wadd(wadd(1, wmul(iters, wadd(bn_ops, 7))), 1));
    bn_label(5, 5);
    put_num(tz_gas_used);
    bn_label(10, 8);
    put_num(wadd(wmul(r, 100), tz_status));
    put('\n');
    flush();
    return 0;
}
