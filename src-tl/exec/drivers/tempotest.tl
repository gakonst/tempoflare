// Tempo semantics vectors for tl-exec (tests/evm/tempo/run.sh builds this
// against the exec build list). Expected values are derived by hand from
// tempoxyz/tempo 123d4f7 (file:line cited per vector) and EIP-7702 / 7918.
// Prints "ok <id>" or "FAIL <id> got <x> want <y>"; exits 1 on any failure.

var tt_pass: u64;
var tt_fail: u64;
var tt_cb: u64;

fn wl(l3: u64, l2: u64, l1: u64, l0: u64) -> u64 {
    let w = w_new();
    w_store4(w, l0, l1, l2, l3);
    return w;
}

fn w64(v: u64) -> u64 {
    return wl(0, 0, 0, v);
}

fn chk(id: u64, got: u64, want: u64) -> u64 {
    if got == want {
        tt_pass = wadd(tt_pass, 1);
        put('o'); put('k'); put(' '); put_num(id); put('\n');
        return 0;
    }
    tt_fail = wadd(tt_fail, 1);
    put('F'); put('A'); put('I'); put('L'); put(' '); put_num(id);
    put(' '); put_num(got); put(' '); put_num(want); put('\n');
    return 1;
}

@pre(b0 <= 255 && b1 <= 255 && b2 <= 255 && b3 <= 255 && b4 <= 255) fn bytes(n: u64, b0: u64, b1: u64, b2: u64, b3: u64, b4: u64) -> u64 {
    let a = rt_alloc(8);
    span_st8(a, 8, 0, b0); span_st8(a, 8, 1, b1); span_st8(a, 8, 2, b2); span_st8(a, 8, 3, b3); span_st8(a, 8, 4, b4);
    return a;
}

// Fresh state, env and tx for (fork, tempo).
var tt_fresh: u64;

fn setup(fork: u64, tempo: Fork) -> u64 {
    tx_reset();
    sx_reset();
    tx_set_fork(fork);
    tx_set_tempo(tempo);
    gas_set_fork(fork, tempo);
    tt_cb = wl(0, 0xc0c0c0c0, 0, 0);
    env_set(ENV_COINBASE, tt_cb);
    env_set(ENV_NUMBER, w64(1));
    env_set(ENV_TIMESTAMP, w64(1700000000));
    env_set(ENV_GASLIMIT, w64(30000000));
    env_set(ENV_BASEFEE, w64(0));
    env_set(ENV_CHAINID, w64(1));
    tempo_set_millis(123);
    tps_mode = 0;
    tps_gas = 0;
    return 0;
}

fn sender() -> u64 {
    return wl(0, 0x5e5e5e5e, 0, 1);
}

@span(code, n) fn mk(addr: u64, code: u64, n: u64) -> u64 {
    let i = acct_get(addr);
    if n != 0 {
        acct_set_code(i, code, n);
    }
    return i;
}

// Call tx of type ty from sender() to 'to' with data; returns tx_run's code.
@unspecced("test driver: seeds nonce 1 through acct_set_nonce") fn call(to: u64, data: u64, dlen: u64, gl: u64, ty: u64) -> TxErr {
    let s = acct_get(sender());
    w_set64(acct_balance(s), 1000000000000);
    if tt_fresh == 0 && acct_nonce(s) == 0 {
        acct_set_nonce(s, 1);        // keep TIP-1000's nonce-0 NEW_ACCOUNT_COST out of other vectors
    }
    tx_set(TX_NONCE, w64(acct_nonce(s)));
    tx_set(TX_SENDER, sender());
    tx_set(TX_TO, to);
    tx_set(TX_GASLIMIT, w64(gl));
    tx_set(TX_GASPRICE, w64(0));
    tx_set(TX_MAX_FEE, w64(0));
    tx_set(TX_TYPE, w64(ty));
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


// ---- node write-back seam (tempo.tl tp_write_back over the stub's node
// state, tns_*): deletions reach the node state through state_destroy and
// the EIP-7610 check asks state_has_storage for never-loaded storage.
fn tn_a20(w: u64) -> u64 {
    let b = rt_alloc(32);
    w_to_be(b, 0, w);
    return b + 12;
}

@span(code, n) fn tn_put(w: u64, nonce: Nonce, bal: u64, code: u64, n: u64) -> u64 {
    let a = tn_a20(w);
    let b = rt_alloc(32);
    w_to_be(b, 0, w64(bal));
    let ch = rt_alloc(32);
    keccak256(code, n, ch);
    if n != 0 {
        state_set_code(a, code, n);
    }
    state_set_account(a, nonce, b, ch);
    return 0;
}

// tn_put with no code.
fn tn_put0(w: u64, nonce: Nonce, bal: u64) -> u64 {
    return tn_put(w, nonce, bal, rt_alloc(8), 0);
}

fn tn_sset(w: u64, key: u64, val: u64) -> u64 {
    let k = rt_alloc(32);
    let v = rt_alloc(32);
    w_to_be(k, 0, w64(key));
    w_to_be(v, 0, w64(val));
    state_sstore(tn_a20(w), k, v);
    return 0;
}

fn tn_sget(w: u64, key: u64) -> u64 {
    let k = rt_alloc(32);
    let v = rt_alloc(32);
    w_to_be(k, 0, w64(key));
    state_sload(tn_a20(w), k, v);
    let o = w_new();
    w_from_be(o, v, 0, 32);
    return w_low64(o);
}

// exists * 1000 + balance * 10 + nonce (small values).
fn tn_acct(w: u64) -> u64 {
    let e = tns_find(tn_a20(w));
    if e == 0 {
        return 0;
    }
    if e > TNS_MAXA {
        return 0;
    }
    let r = wadd(tns_a, TNS_AE * (e - 1));
    let o = w_new();
    w_from_be(o, wadd(r, 32), 0, 32);
    let q = (TNS_AE / 8) * (e - 1);
    return wadd(wadd(wmul(span_ld64(tns_ag(), TNS_MAXA * (TNS_AE / 8), q + 13), 1000), wmul(w_low64(o), 10)), span_ld64(tns_ag(), TNS_MAXA * (TNS_AE / 8), q + 12));
}

fn tn_begin() -> u64 {
    tp_miss = 0;
    setup(FORK_OSAKA, Fork.None);
    tp_init();
    tns_reset();
    tns_on = 1;
    tn_put0(sender(), 1, 1000000);
    return 0;
}

// CREATE address of (w, nonce), computed on a throwaway state.
fn tn_caddr(w: u64, nonce: Nonce) -> u64 {
    let d = w_new();
    ev_create_addr(d, sx_slot(w), nonce);
    sx_reset();
    return d;
}

fn tn_c2addr(w: u64, init: u64, n: u64) -> u64 {
    let d = w_new();
    ev_create2_addr(d, sx_slot(w), w64(0), init, n);
    sx_reset();
    return d;
}

// One tx of the block from sender() (price 0), then the write-back.
fn tn_tx(to: u64, create: u64, data: u64, dlen: u64, value: u64, nonce: Nonce) -> TxErr {
    tx_reset();
    tx_set(TX_SENDER, sender());
    tx_set(TX_NONCE, w64(nonce));
    if create == 1 {
        tx_set(TX_IS_CREATE, w64(1));
    } else {
        tx_set(TX_TO, to);
    }
    tx_set(TX_VALUE, w64(value));
    tx_set(TX_GASLIMIT, w64(1000000));
    tx_set(TX_TYPE, w64(0));
    if dlen != 0 {
        tx_set_data(data, 0, dlen);
    }
    let r = tx_run();
    if r == TxErr.None {
        tp_write_back();
    }
    return r;
}

// The driver checks the cache's size (cachescan).
@grant(cachescan) fn tt_acct_count() -> u64 {
    return acct_count();
}

@unspecced("test driver: seeds nonce 1 through acct_set_nonce") @grant(rawstate) fn tn_vectors() -> u64 {
    // (11) EIP-6780: a create tx onto a balance-only address X (balance 7 in
    // the node state) whose initcode selfdestructs to 0xbb (60 bb ff). X is
    // deleted at tx end: the node state must lose it (state_destroy), not
    // keep its old balance; 0xbb gets 7. A later tx of the block sending 3
    // to X re-creates it with balance 3 only.
    tn_begin();
    let x = tn_caddr(sender(), 1);
    tn_put0(x, 0, 7);
    tp_miss = 1;
    chk(1101, tn_tx(0, 1, bytes(3, 0x60, 0xbb, 0xff, 0, 0), 3, 0, 1), 0);
    chk(1102, tz_status, EvStatus.Ok);
    chk(1103, tn_acct(x), 0);
    chk(1104, tn_acct(w64(0xbb)), 1070);
    // Two destroys: X, then the coinbase (fee 0 at price 0: touched and
    // empty, EIP-161), a no-op in the node state where it never existed.
    chk(1105, tns_destroys, 2);
    chk(1115, tns_eq(tns_dlg(), tn_a20(tt_cb), 20) + tns_eq(tns_dlg(), tn_a20(x), 20), 1);
    chk(1106, tn_tx(x, 0, 0, 0, 3, 2), 0);
    chk(1107, tn_acct(x), 1030);
    chk(1108, tns_destroys, 3);
    chk(1118, tns_eq(tns_dlg(), tn_a20(tt_cb), 20), 1);

    // (12) EIP-161: E (balance 1, nonce 0, no code; node slot 5 = 9 never
    // loaded by exec) touched and emptied in a tx is deleted by sx_tx_end;
    // the write-back destroys it with its storage, so a later tx re-funding
    // E does not resurrect slot 5.
    tn_begin();
    let ea = wl(0, 0xe161e161, 0, 5);
    tn_put0(ea, 0, 1);
    tn_sset(ea, 5, 9);
    tp_miss = 1;
    sx_tx_begin();
    let ei = sx_slot(ea);
    chk(1201, acct_live(ei), 1);
    sx_set_bal(ei, w64(0));
    sx_touch_j(ei);
    sx_tx_end();
    chk(1202, acct_gone(ei), 1);
    chk(1203, tp_write_back(), IfRes.Ok);
    chk(1204, tn_acct(ea), 0);
    chk(1205, tn_sget(ea, 5), 0);
    chk(1206, acct_gone(ei), 0);
    chk(1207, tn_tx(ea, 0, 0, 0, 3, 1), 0);
    chk(1208, tn_acct(ea), 1030);
    chk(1209, tn_sget(ea, 5), 0);
    let se = sx_sfind(0, ei, w64(5), 1);
    chk(1210, tt_sval(se), 0);
    // A zero-value call to an absent address touches it without creating
    // it: no node account, and no destroy for it (only the coinbase's).
    let z = wl(0, 0x2e2e2e2e, 0, 6);
    let d0 = tns_destroys;
    chk(1211, tn_tx(z, 0, 0, 0, 0, 2), 0);
    chk(1212, tn_acct(z), 0);
    chk(1213, wsub(tns_destroys, d0), 1);
    chk(1214, tns_eq(tns_dlg(), tn_a20(tt_cb), 20), 1);

    // (13) EIP-7610 through the node state: factory F runs CREATE2(value 0,
    // init = one zero byte, salt 0) and stores the result at slot 0
    // (60 00 60 01 60 00 60 00 f5 60 00 55). Target T has node storage
    // (slot 1 = 1) but no nonce, code or balance, and exec never loaded its
    // slots: the create must collide (result 0, F's nonce still bumps).
    let fc = rt_alloc(16);
    tt_code(fc, 16, 0, 0x60, 0x00, 0x60, 0x01);
    tt_code(fc, 16, 4, 0x60, 0x00, 0x60, 0x00);
    tt_code(fc, 16, 8, 0xf5, 0x60, 0x00, 0x55);
    let init = rt_alloc(8);
    span_st64(init, 1, 0, 0);
    let f = wl(0, 0xf0f0f0f0, 0, 7);
    tn_begin();
    tn_put(f, 1, 0, fc, 12);
    let t = tn_c2addr(f, init, 1);
    tn_sset(t, 1, 1);
    tp_miss = 1;
    chk(1301, tn_tx(f, 0, 0, 0, 0, 1), 0);
    chk(1302, tz_status, EvStatus.Ok);
    chk(1303, tn_sget(f, 0), 0);
    chk(1304, tn_acct(f), 1002);
    chk(1305, tn_acct(t), 0);
    chk(1306, tn_sget(t, 1), 1);
    // Control: the same CREATE2 with no storage at T succeeds.
    tn_begin();
    tn_put(f, 1, 0, fc, 12);
    tp_miss = 1;
    chk(1307, tn_tx(f, 0, 0, 0, 0, 1), 0);
    chk(1308, tn_sget(f, 0) == w_low64(t), 1);
    chk(1309, tn_acct(t), 1001);
    // A create tx onto an address with node storage collides too (the tx
    // is valid, burns its gas limit, the sender's nonce bumps).
    tn_begin();
    let y = tn_caddr(sender(), 1);
    tn_sset(y, 3, 4);
    tp_miss = 1;
    chk(1310, tn_tx(0, 1, bytes(1, 0x00, 0, 0, 0, 0), 1, 0, 1), 0);
    chk(1311, tz_status == EvStatus.Ok, 0);
    chk(1312, tn_acct(y), 0);
    chk(1313, tn_acct(sender()), 1000 + 10 * 1000000 + 2);   // price 0: balance unchanged

    // (14) Tempo forks have no EIP-7610 storage collision (evm2
    // create_account checks nonce and code hash only), and evm2 reads the
    // created account's storage as empty for the rest of the tx, committing
    // only slots left non-zero (revm CacheAccount::newly_created keeps the
    // database's other slots). Factory G: PUSH11 init, MSTORE at 0,
    // CREATE2(value 0, offset 21, size 11, salt 0), slot 0 := address.
    // init 60 01 54 60 0a 55 60 00 60 02 55 00: slot 10 := SLOAD(1), slot 2
    // := 0. T has node slots 1 = 1 and 2 = 7, never loaded before the
    // create (the node's lazy loads, tp_miss_slot). Ref values from
    // oracle/evm-ref over the same code (tests/evm/diffvec.txt).
    let gi = rt_alloc(24);
    tt_code(gi, 24, 0, 0x60, 0x01, 0x54, 0x60);
    tt_code(gi, 24, 4, 0x0a, 0x55, 0x60, 0x00);
    tt_code(gi, 24, 8, 0x60, 0x02, 0x55, 0x00);
    let gc = rt_alloc(40);
    span_st8(gc, 40, 0, 0x6a);
    let q = 0;
    while q < 11 fuel 11 {
        span_st8(gc, 40, 1 + q, span_ld8(gi, 24, q) & 255);
        q = q + 1;
    }
    tt_code(gc, 40, 12, 0x60, 0x00, 0x52, 0x60);
    tt_code(gc, 40, 16, 0x00, 0x60, 0x0b, 0x60);
    tt_code(gc, 40, 20, 0x15, 0x60, 0x00, 0xf5);
    tt_code(gc, 40, 24, 0x60, 0x00, 0x55, 0x00);
    let g = wl(0, 0x6a6a6a6a, 0, 8);
    tn_begin();
    tx_set_tempo(Fork.T0);
    gas_set_fork(FORK_OSAKA, Fork.T0);
    tn_put(g, 1, 0, gc, 28);
    let tg = tn_c2addr(g, gi, 11);
    tn_sset(tg, 1, 1);
    tn_sset(tg, 2, 7);
    tp_miss = 1;
    chk(1401, tn_tx(g, 0, 0, 0, 0, 1), 0);
    chk(1402, tz_status, EvStatus.Ok);
    chk(1403, tn_sget(g, 0) == w_low64(tg), 1);
    chk(1404, tn_acct(tg), 1001);
    chk(1405, tn_sget(tg, 10), 0);       // SLOAD(1) read empty
    chk(1406, tn_sget(tg, 1), 1);        // untouched: kept
    chk(1407, tn_sget(tg, 2), 7);        // set to zero over empty: never committed
    // A later tx of the block sees the node's values again.
    let si = acct_get(tg);
    let se1 = sx_sfind(0, si, w64(1), 1);
    chk(1408, tt_sval(se1), 1);
    tx_set_tempo(Fork.None);
    gas_set_fork(FORK_OSAKA, Fork.None);

    // (15) The state cache is per block and only grew: a block touching
    // more accounts than its table holds (65536; 2400 gas each through
    // access lists, far less than a 500M-gas block) ended the process with
    // exit 96. tp_write_back now drops the cache once it is over half full;
    // what the earlier txs wrote is read back from the node state.
    tn_begin();
    let ca = wl(0, 0xcace0000, 0, 9);
    tn_put0(ca, 1, 0);
    tn_sset(ca, 5, 9);
    tp_miss = 1;
    sx_tx_begin();
    let cai = sx_slot(ca);
    let cae = sx_sfind(0, cai, w64(5), 1);
    chk(1501, tt_sval(cae), 9);
    tt_swrite(cae, w64(11));
    sx_tx_end();
    chk(1502, tp_write_back(), IfRes.Ok);
    chk(1503, tn_sget(ca, 5), 11);
    tp_miss = 0;                         // fresh addresses: nothing to load
    let round = 0;
    let maxn = 0;
    while round < 6 fuel 6 {
        sx_tx_begin();
        let k = 0;
        while k < 20000 fuel 20000 {
            sx_slot(wl(0, 0xf1e5f1e5, round, k));
            k = k + 1;
        }
        if tt_acct_count() > maxn {
            maxn = tt_acct_count();
        }
        sx_tx_end();
        chk(1504, tp_write_back(), IfRes.Ok);
        round = round + 1;
    }
    chk(1505, maxn < 65536, 1);
    chk(1506, tt_acct_count() < 32768, 1);
    tp_miss = 1;
    sx_tx_begin();
    let cai2 = sx_slot(ca);
    chk(1507, tt_sval(sx_sfind(0, cai2, w64(5), 1)), 11);
    chk(1508, acct_nonce(cai2), 1);
    sx_tx_end();
    tp_miss = 0;
    tns_on = 0;
    return 0;
}

// forks.tl answers as regions: fk_runtime's code.
@trusted("fk_runtime(id) is runtime id's decoded code, rt_alloc(zr_len(id) + 8); halts unless n == zr_len(id)") @span(return, n) fn tt_rt(id: u64, n: u64) -> u64 {
    if id >= FK_NRT || n != zr_len(id) {
        rt_fatal(99); return 0;
    }
    return fk_runtime(id);
}

// ---- fork-boundary writes (forks.tl tempo_fork_markers; tempo
// crates/evm/src/block.rs f8b31d6 apply_pre_execution_changes). Code hash
// prefixes are keccak256 of tempo's crates/contracts/src/zones.rs runtimes;
// the T13 set matches moderato's and mainnet's live code hashes.
// First 8 code-hash bytes (big-endian) of the address forks.tl builds.
fn tfv_hash(pre: u64, nb: u64, lastb: u64) -> u64 {
    let a = fk_addr(pre, nb, lastb);
    let b = rt_alloc(32);
    let ch = rt_alloc(32);
    state_account(a, b, ch);
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | span_ld8(ch, 32, i);
        i = i + 1;
    }
    return v;
}

// Low 8 bytes of slot 0 of the zone factory.
fn tfv_slot0() -> u64 {
    let a = fk_addr(0x5af2, 2, 0);
    let k = rt_alloc(32);
    let v = rt_alloc(32);
    fk_zero(k, 32);
    state_sload(a, k, v);
    let o = 0;
    let i = 0;
    while i < 8 fuel 8 {
        o = (o << 8) | span_ld8(v, 32, 24 + i);
        i = i + 1;
    }
    return o;
}

fn tf_vectors() -> u64 {
    let ef = 0x309b8896ee4c1ff7;      // keccak256(0xef)
    let none = 0xc5d2460186f7233c;    // keccak256("")
    // (14) T9: the T2..T8 markers, no factory yet.
    tn_begin();
    tempo_fork_markers(Fork.T9, Fork.None);
    chk(1401, tfv_hash(0xcccccccc, 4, 1), ef);
    chk(1402, tfv_hash(0x51653, 3, 0), ef);
    chk(1403, tfv_hash(0xfdc0, 2, 0), ef);
    chk(1404, tfv_hash(0x4d505, 3, 0), ef);
    chk(1405, tfv_hash(0xb10c, 2, 0), ef);
    chk(1406, tfv_hash(0x1060, 2, 0), ef);
    chk(1407, tfv_hash(0xc077e, 3, 0), ef);
    chk(1408, tfv_hash(0x5af2, 2, 0), none);
    chk(1409, tfv_hash(0xaacc, 2, 0), none);
    // T10: the factory (slot 0 = 1 | INITIAL_FACTORY_OWNER << 32) and the
    // initial runtimes (zone_factory.rs initial_zone_factory_state).
    tn_begin();
    tempo_fork_markers(Fork.T10, Fork.None);
    chk(1410, tfv_hash(0x5af2, 2, 0), ef);
    chk(1411, tfv_slot0(), 0xab327a1400000001);
    chk(1412, tfv_hash(0x5ad1, 2, 0), 0x109c27a83ea58d7b);
    chk(1413, tfv_hash(0x5a56, 2, 0), 0xf3ab166b6d8637bb);
    chk(1414, tfv_hash(0x5a4d, 2, 0), 0x1ea2e80521c58fd7);
    chk(1415, tfv_hash(0xaacc, 2, 0), none);
    // T13 over a pre-T13 genesis: the T13 set (live on moderato / mainnet).
    tn_begin();
    tempo_fork_markers(Fork.T13, Fork.None);
    chk(1420, tfv_hash(0x5ad1, 2, 0), 0xbb0c0e14d5c2e15c);
    chk(1421, tfv_hash(0x5a56, 2, 0), 0xcf7b19d3c186e4fd);
    chk(1422, tfv_hash(0x5a4d, 2, 0), 0x526c5bb045b6229e);
    // A second block changes nothing (code hashes already match).
    let n = tns_na;
    tempo_fork_markers(Fork.T13, Fork.None);
    chk(1423, tns_na, n);
    chk(1424, tfv_hash(0x5ad1, 2, 0), 0xbb0c0e14d5c2e15c);
    // T14 over a T13 genesis: T14 portal, T13 verifier and messenger.
    tn_begin();
    tempo_fork_markers(Fork.T14, Fork.T13);
    chk(1430, tfv_hash(0x5ad1, 2, 0), 0x044c134910e8ecbf);
    chk(1431, tfv_hash(0x5a56, 2, 0), 0xcf7b19d3c186e4fd);
    chk(1432, tfv_hash(0xaacc, 2, 0), ef);
    // T15 over a pre-T13 genesis: T15 portal.
    tn_begin();
    tempo_fork_markers(Fork.T15, Fork.None);
    chk(1440, tfv_hash(0x5ad1, 2, 0), 0x632c7cec9ae5b13f);
    chk(1441, tfv_hash(0x5a4d, 2, 0), 0x526c5bb045b6229e);
    // T15 at genesis: no upgrade, so a factory installed after genesis gets
    // the initial runtimes (deploy_zone_factory_at_boundary only).
    tn_begin();
    tempo_fork_markers(Fork.T15, Fork.T15);
    chk(1442, tfv_hash(0x5ad1, 2, 0), 0x109c27a83ea58d7b);
    // A factory with code (genesis allocation) is left alone: no slot, no
    // runtimes.
    tn_begin();
    fk_addr(0x5af2, 2, 0);
    let w = w_new();
    w_from_be(w, fk_ap(), 0, 20);
    tn_put(w, 0, 0, bytes(1, 0x00, 0, 0, 0, 0), 1);
    tempo_fork_markers(Fork.T10, Fork.None);
    chk(1450, tfv_hash(0x5af2, 2, 0), 0xbc36789e7a1e2814);   // keccak256(0x00)
    chk(1451, tfv_slot0(), 0);
    chk(1452, tfv_hash(0x5ad1, 2, 0), none);
    // A marker keeps nonce and balance.
    tn_begin();
    fk_addr(0xb10c, 2, 0);
    w_from_be(w, fk_ap(), 0, 20);
    tn_put0(w, 3, 5);
    tempo_fork_markers(Fork.T6, Fork.None);
    chk(1460, tfv_hash(0xb10c, 2, 0), ef);
    chk(1461, tn_acct(w), 1000 + 50 + 3);
    // Runtimes are decoded and hashed once (forks.tl fk_runtime): every
    // cached copy re-hashes to its cached hash, and a fresh decode of the
    // hex matches the cached bytes.
    let id = 0;
    let fh = rt_alloc(32);
    while id < 8 fuel 8 {
        let rn = zr_len(id);
        let c = tt_rt(id, rn);
        keccak256(c, rn, fh);
        chk(1470 + id, fk_eq32(fh, fk_rt_hash[id]), 1);
        let same = 1;
        let i = 0;
        while i < rn fuel ZR_MAX {
            if span_ld8(c, rn, i) != wadd(wmul(fk_hexval(zr_hex(id, wmul(2, i))), 16), fk_hexval(zr_hex(id, wadd(wmul(2, i), 1)))) {
                same = 0;
            }
            i = i + 1;
        }
        chk(1480 + id, same, 1);
        chk(1490 + id, fk_runtime(id), c);
        id = id + 1;
    }
    tns_on = 0;
    return 0;
}

@grant(rawstate) fn main() -> u64 {
    exec_init();
    let c = wl(0, 0xc0de0000, 0, 0);

    // (1) 0x4f MILLIS_TIMESTAMP: instructions.rs:24 (gas 2, push
    // timestamp*1000 + millis, block.rs:35); config.rs:66. Code: 4f 6000 55.
    setup(FORK_OSAKA, Fork.T0);
    mk(c, bytes(4, 0x4f, 0x60, 0x00, 0x55, 0), 4);
    chk(101, call(c, 0, 0, 1000000, 0), 0);
    chk(102, tz_status, EvStatus.Ok);
    chk(103, sto(c, 0), 1700000000123);
    chk(104, tz_gas_used, 21000 + 2 + 3 + 2100 + 20000);
    setup(FORK_OSAKA, Fork.T1C);    // removed at T1C (instructions.rs:26)
    mk(c, bytes(4, 0x4f, 0x60, 0x00, 0x55, 0), 4);
    call(c, 0, 0, 100000, 0);
    chk(105, tz_status, EvStatus.Err);
    chk(106, tz_gas_used, 100000);
    setup(FORK_OSAKA, Fork.None);   // not an Ethereum opcode
    mk(c, bytes(4, 0x4f, 0x60, 0x00, 0x55, 0), 4);
    call(c, 0, 0, 100000, 0);
    chk(107, tz_status, EvStatus.Err);

    // (2) TIP-1060 storage credits, accounting.rs:110. Code 6001 6000 55
    // (slot 0 := 1). Refund mode (default transient state, mod.rs:29):
    // SSTORE cold 2100 + static 100 + residual 5000 (evm2 SstoreStatic + T7
    // SstoreSetWithoutLoadCost), hook warm 100 + cold 2000 + 245000.
    setup(FORK_OSAKA, Fork.T7);
    mk(c, bytes(5, 0x60, 0x01, 0x60, 0x00, 0x55), 5);
    call(c, 0, 0, 1000000, 0);
    chk(201, tz_status, EvStatus.Ok);
    chk(202, tz_gas_used, 21000 + 6 + 2100 + 5100 + 100 + 2000 + 245000);
    chk(203, sto(c, 0), 1);
    // Same with one credit: settlement (config.rs:445) burns it and refunds
    // 245000; T7 has no refund cap (gas.tl quotient 1).
    setup(FORK_OSAKA, Fork.T7);
    mk(c, bytes(5, 0x60, 0x01, 0x60, 0x00, 0x55), 5);
    let cr = wl(0, 0x10600000, 0, 0);
    sto_set(acct_get(cr), c, w64(1));
    call(c, 0, 0, 1000000, 0);
    chk(204, tz_gas_used, 21000 + 6 + 2100 + 5100 + 100 + 2000 + 245000 - 245000);
    let ow = w_new();
    sto_get(acct_get(cr), c, ow);
    chk(205, w_low64(ow), 0);
    // x -> 0 mints a credit; the credit slot write is a clean update (+2800 =
    // SstoreResetWithoutColdLoadCost, accounting.rs:206, evm2 version/mod.rs:740;
    // mainnet block 48730052 confirms). SSTORE: cold 2100 + reset 2900.
    setup(FORK_OSAKA, Fork.T7);
    mk(c, bytes(5, 0x60, 0x00, 0x60, 0x00, 0x55), 5);
    sto_set(acct_get(c), w64(0), w64(5));
    call(c, 0, 0, 1000000, 0);
    chk(206, tz_status, EvStatus.Ok);
    chk(207, tz_gas_used, 21000 + 6 + 2100 + 2900 + 100 + 2000 + 2800);
    sto_get(acct_get(cr), c, ow);
    chk(208, w_low64(ow), 1);
    // Before T7 no hook: 0 -> x pays 100 + SSTORE_CREATE_COST 250000 (TIP-1000).
    setup(FORK_OSAKA, Fork.T6);
    mk(c, bytes(5, 0x60, 0x01, 0x60, 0x00, 0x55), 5);
    call(c, 0, 0, 1000000, 0);
    chk(209, tz_gas_used, 21000 + 6 + 2100 + 250100);

    // Mainnet block 48730042 pattern (node2 regression report): one T7
    // creation (0 -> x, Refund mode) and one clear (x -> 0) in a tx. Creation:
    // cold 2100 + 100 + 5000 (SstoreStatic + T7 SstoreSetWithoutLoadCost) +
    // hook 100 + 2000 + 245000. Clear: cold 2100 + 2900 + hook 100 (credit
    // slot now warm) + 2800 clean update (mints 1). Settlement burns that
    // credit for the pending creation: refund 245000.
    // Code: 6001 6000 55 6000 6001 55.
    setup(FORK_OSAKA, Fork.T7);
    let c6 = rt_alloc(16);
    tt_code(c6, 16, 0, 0x60, 0x01, 0x60, 0x00);
    tt_code(c6, 16, 4, 0x55, 0x60, 0x00, 0x60);
    tt_code(c6, 16, 8, 0x01, 0x55, 0, 0);
    mk(c, c6, 10);
    sto_set(acct_get(c), w64(1), w64(5));
    call(c, 0, 0, 1000000, 0);
    chk(210, tz_status, EvStatus.Ok);
    chk(211, tz_gas_used, 21000 + 12 + 2100 + 5100 + 100 + 2000 + 245000 + 2100 + 2900 + 100 + 2800 - 245000);
    sto_get(acct_get(cr), c, ow);
    chk(212, w_low64(ow), 0);
    chk(213, wadd(wmul(sto(c, 0), 10), sto(c, 1)), 10);

    // The credit hook's balance read warms the credits account 0x1060
    // (evm2 load_account -> account.warm(), crates/evm/src/instructions.rs:59;
    // precompile path storage/evm.rs:144 sload_journal). A zone portal's
    // first deposit creates slots, then CALLs STORAGE_CREDITS.setBudget:
    // Rust tempo 1.19.0 charges that call's account access warm (100).
    // Code: 6001 6000 55 (0 -> x, Refund mode, no credit: no refund),
    // 73 <0x1060..> 31 50 (BALANCE of 0x1060, POP): warm 100.
    setup(FORK_OSAKA, Fork.T13);
    let c7 = rt_alloc(28);
    tt_code(c7, 28, 0, 0x60, 0x01, 0x60, 0x00);
    tt_code(c7, 28, 4, 0x55, 0x73, 0x10, 0x60);
    let z = 8;
    while z < 24 fuel 4 {
        tt_code(c7, 28, z, 0, 0, 0, 0);
        z = z + 4;
    }
    tt_code(c7, 28, 24, 0, 0, 0x31, 0x50);
    mk(c, c7, 28);
    call(c, 0, 0, 1000000, 0);
    chk(214, tz_status, EvStatus.Ok);
    chk(215, tz_gas_used, 21000 + 6 + 2100 + 5100 + 100 + 2000 + 245000 + 3 + 100 + 2);
    // Without a zero-crossing SSTORE first the account is cold: 2600.
    setup(FORK_OSAKA, Fork.T13);
    let c8 = rt_alloc(24);
    tt_code(c8, 24, 0, 0x73, 0x10, 0x60, 0);
    z = 4;
    while z < 20 fuel 4 {
        tt_code(c8, 24, z, 0, 0, 0, 0);
        z = z + 4;
    }
    tt_code(c8, 24, 20, 0, 0x31, 0x50, 0);
    mk(c, c8, 23);
    call(c, 0, 0, 1000000, 0);
    chk(216, tz_status, EvStatus.Ok);
    chk(217, tz_gas_used, 21000 + 3 + 2600 + 2);

    // (3) 0xef configurable account, instructions.rs:140: code [0xef] at a
    // registered account runs the shim (stub: echo, 500 gas).
    let e = wl(0, 0xacc00000, 0, 7);
    setup(FORK_OSAKA, Fork.T14);
    mk(e, bytes(1, 0xef, 0, 0, 0, 0), 1);
    tempo_set_registered(e, 1);
    tps_mode = 1;
    tps_gas = 500;
    call(e, bytes(4, 0xab, 0xab, 0xab, 0xab, 0), 4, 100000, 0);
    chk(301, tz_status, EvStatus.Ok);
    chk(302, tz_gas_used, 21000 + 4 * 16 + 500);
    tempo_set_registered(e, 0);
    setup(FORK_OSAKA, Fork.T14);    // unregistered: OpcodeNotFound
    mk(e, bytes(1, 0xef, 0, 0, 0, 0), 1);
    tps_mode = 1;
    call(e, 0, 0, 100000, 0);
    chk(303, tz_status, EvStatus.Err);
    chk(304, tz_gas_used, 100000);
    setup(FORK_OSAKA, Fork.T13);    // before T14 0xef is invalid
    mk(e, bytes(1, 0xef, 0, 0, 0, 0), 1);
    tempo_set_registered(e, 1);
    tps_mode = 1;
    call(e, 0, 0, 100000, 0);
    chk(305, tz_status, EvStatus.Err);
    tempo_set_registered(e, 0);

    // (4) EIP-7918, alloy-eips eip7840.rs:132. used = 7 blobs, excess 0:
    // reserve 8192 * basefee vs 131072 * blob_fee(0) = 131072.
    chk(401, tz_next_excess_blob_gas(FORK_OSAKA, 0, 7 * 131072, 100), 917504 * 3 / 9);
    chk(402, tz_next_excess_blob_gas(FORK_OSAKA, 0, 7 * 131072, 1), 917504 - 786432);
    chk(403, tz_next_excess_blob_gas(FORK_PRAGUE, 0, 7 * 131072, 100), 917504 - 786432);
    chk(404, tz_next_excess_blob_gas(FORK_CANCUN, 0, 2 * 131072, 100), 0);

    // (5) AA per-call access gas, handler.rs:304 step 3. Calls [A, B, B, A].
    let tg = rt_alloc(32 * 4);
    let a = wl(0, 0xaaaa0000, 0, 0);
    let b = wl(0, 0xbbbb0000, 0, 0);
    w_copy(tg, a); w_copy(tg + 32, b); w_copy(tg + 64, b); w_copy(tg + 96, a);
    let cf = rt_alloc(8);
    span_st64(cf, 1, 0, 0);
    setup(FORK_OSAKA, Fork.T13);
    chk(501, tt_aa_access_gas(tg, cf, 4), 3 * 2600);
    setup(FORK_OSAKA, Fork.T14);
    sx_tx_begin();
    chk(502, tt_aa_access_gas(tg, cf, 4), 2600 + 100 + 100);
    sx_warm_acct(sx_slot(b));
    chk(503, tt_aa_access_gas(tg, cf, 4), 300);
    span_st8(cf, 8, 2, 1);               // third call is a CREATE: no access charge
    sx_tx_begin();
    chk(504, tt_aa_access_gas(tg, cf, 4), 2600 + 100);
    // T14 armed prewarm set (handler.rs:322 prewarm_set): journal warmth of
    // B (a validate_state load) does not count; the list and base
    // precompiles do; one-shot.
    span_st8(cf, 8, 2, 0);
    sx_tx_begin();
    sx_warm_acct(sx_slot(b));
    tp_pw_reset();
    tp_pw_addw(a);
    chk(505, tt_aa_access_gas(tg, cf, 4), 2600 + 100 + 100);
    chk(506, tt_aa_access_gas(tg, cf, 4), 300);
    tp_pw_reset();
    tp_pw_addw(b);
    chk(507, tt_aa_access_gas(tg, cf, 4), 300);
    w_copy(tg + 32, w64(1));         // [A, ecrecover, B, A]: base precompile is prewarmed
    tp_pw_reset();
    chk(508, tt_aa_access_gas(tg, cf, 4), 100 + 2600 + 100);
    w_copy(tg + 32, w64(256));       // P256VERIFY: in the base set from T1C
    tp_pw_reset();
    chk(509, tt_aa_access_gas(tg, cf, 4), 100 + 2600 + 100);
    setup(FORK_OSAKA, Fork.T13);
    tp_pw_reset();
    chk(510, tt_aa_access_gas(tg, cf, 4), 3 * 2600);
    chk(511, tp_pw_on, 0);
    w_copy(tg + 32, b);

    // (6) EIP-7702 type-4: auths (key 1, chain 1), (key 2, chain 0), (key 1
    // again: nonce now stale, skipped). Signatures from coincurve over
    // keccak(0x05 || rlp([chain, D, 0])), D = 0x11..11. Delegate code stores 42.
    setup(FORK_PRAGUE, Fork.None);
    let d = wl(0, 0x11111111, 0x1111111111111111, 0x1111111111111111);
    let a1 = wl(0, 0x7e5f4552, 0x091a69125d5dfcb7, 0xb8c2659029395bdf);
    let a2 = wl(0, 0x2b5ad5c4, 0x795c026514f8317c, 0x7a215e218dccd6cf);
    let r1 = wl(0xf2f312be450341c0, 0x77913cb39720ae8f, 0xf9f76c0aa4e0b8d9, 0x1d872fbfbb25ac8e);
    let s1 = wl(0x097b6b7b54254cdf, 0x882b158340a650b6, 0xfdf52eb3e5de124f, 0x341bb45de2ba441e);
    let r2 = wl(0xc7821e49fe78450a, 0xa065ab20fae30ebf, 0x9e07652a8c4c8eac, 0x0038d8ceffdefb2b);
    let s2 = wl(0x080893c40df59f6e, 0x1a11c5b0dd332e78, 0x281063eae2bcd9fb, 0x8c36d4e6cbf092a7);
    mk(d, bytes(5, 0x60, 0x2a, 0x60, 0x00, 0x55), 5);
    let i2 = acct_get(a2);
    w_set64(acct_balance(i2), 1);    // authority 2 exists: refund 12500
    tx_add_auth(w64(1), d, w64(0), w64(0), r1, s1);
    tx_add_auth(w64(0), d, w64(0), w64(1), r2, s2);
    tx_add_auth(w64(1), d, w64(0), w64(0), r1, s1);
    tz_auth_hash(0);
    chk(601, ec_in[0] * 256 + ec_in[1], 0xd356);
    chk(602, ec_in[30] * 256 + ec_in[31], 0xd99f);
    chk(603, call(a1, 0, 0, 1000000, 4), 0);
    chk(604, tz_status, EvStatus.Ok);
    chk(605, sto(a1, 0), 42);
    chk(606, acct_code_len(acct_get(a1)), 23);
    chk(607, acct_nonce(acct_get(a1)), 1);
    chk(608, acct_code_len(acct_get(a2)), 23);
    chk(609, acct_nonce(acct_get(a2)), 1);
    chk(610, tz_gas_used, 21000 + 3 * 25000 + 6 + 2100 + 20000 - 12500);
    setup(FORK_PRAGUE, Fork.None);  // empty authorization list is invalid
    chk(611, call(a1, 0, 0, 1000000, 4), TxErr.Other);

    // (7) Tempo precompile routing, address.rs:141 + mod.rs:71.
    let t20 = wl(0, 0x20c00000, 0, 1);
    setup(FORK_OSAKA, Fork.T1);
    tps_mode = 1;
    tps_gas = 100;
    let before = tps_calls;
    call(t20, 0, 0, 100000, 0);
    chk(701, wsub(tps_calls, before), 1);
    chk(702, tz_gas_used, 21100);
    setup(FORK_OSAKA, Fork.None);
    before = tps_calls;
    call(t20, 0, 0, 100000, 0);
    chk(703, wsub(tps_calls, before), 0);
    chk(704, tz_gas_used, 21000);
    // TIP-1000 intrinsic (handler/config.rs adjust_intrinsic_gas): from T1 a
    // non-AA tx whose sender nonce is 0 pays NEW_ACCOUNT_COST (250000).
    setup(FORK_OSAKA, Fork.T1);
    tt_fresh = 1;
    chk(711, call(t20 + 0, 0, 0, 100000, 0), TxErr.IntrinsicGas);
    setup(FORK_OSAKA, Fork.T0);
    tt_fresh = 1;
    chk(712, call(c, 0, 0, 100000, 0), 0);
    chk(713, tz_gas_used, 21000);
    setup(FORK_OSAKA, Fork.T1);
    tt_fresh = 1;
    chk(714, call(c, 0, 0, 400000, 0), 0);
    chk(715, tz_gas_used, 271000);
    tt_fresh = 0;
    gas_set_fork(FORK_OSAKA, Fork.T6);
    chk(705, tp_is_precompile(wl(0, 0x10600000, 0, 0)), 0);
    gas_set_fork(FORK_OSAKA, Fork.T7);
    chk(706, tp_is_precompile(wl(0, 0x10600000, 0, 0)), 1);
    gas_set_fork(FORK_OSAKA, Fork.T13);
    chk(707, tp_is_precompile(wl(0, 0xaacc0000, 0, 0)), 0);
    gas_set_fork(FORK_OSAKA, Fork.T14);
    chk(708, tp_is_precompile(wl(0, 0xaacc0000, 0, 0)), 1);
    chk(709, tp_is_precompile(wl(0, 0xcccccccc, 0, 1)), 1);
    chk(710, tp_is_precompile(wl(0, 0x4e4f4e43, 0x4500000000000000, 0)), 1);
    chk(711, tp_is_precompile(wl(0, 0x20c10000, 0, 1)), 0);
    chk(712, tp_is_precompile(wl(0, 0xfeec0000, 0, 0)), 1);

    // (8) Built-in precompiles under Tempo: Prague's set and pricing before
    // T1C, the configured fork (Osaka) from T1C (precompiles/src/lib.rs:186);
    // the tx warm set is that base set only (lib.rs:260, evm2
    // ethereum/mod.rs:478): Tempo precompiles are not prewarmed.
    let p100 = w64(256);
    setup(FORK_OSAKA, Fork.T1B);    // 0x100 is a plain empty account
    call(p100, 0, 0, 100000, 0);
    chk(801, tz_gas_used, 21000);
    setup(FORK_OSAKA, Fork.T1C);    // P256VERIFY: 6900 (EIP-7951)
    call(p100, 0, 0, 100000, 0);
    chk(802, tz_gas_used, 21000 + 6900);
    setup(FORK_OSAKA, Fork.T1B);    // MODEXP minimum: Prague 200
    call(w64(5), 0, 0, 100000, 0);
    chk(803, tz_gas_used, 21000 + 200);
    setup(FORK_OSAKA, Fork.T1C);    // EIP-7883 minimum 500
    call(w64(5), 0, 0, 100000, 0);
    chk(804, tz_gas_used, 21000 + 500);
    // Code 61 0100 31 50 (BALANCE(0x100)): cold before T1C, warm after.
    let pb = rt_alloc(8);
    tt_code(pb, 8, 0, 0x61, 0x01, 0x00, 0x31);
    span_st8(pb, 8, 4, 0x50);
    setup(FORK_OSAKA, Fork.T1B);
    mk(c, pb, 5);
    call(c, 0, 0, 100000, 0);
    chk(805, tz_gas_used, 21000 + 3 + 2600 + 2);
    setup(FORK_OSAKA, Fork.T1C);
    mk(c, pb, 5);
    call(c, 0, 0, 100000, 0);
    chk(806, tz_gas_used, 21000 + 3 + 100 + 2);
    setup(FORK_OSAKA, Fork.None);   // Ethereum Osaka unchanged
    mk(c, pb, 5);
    call(c, 0, 0, 100000, 0);
    chk(807, tz_gas_used, 21000 + 3 + 100 + 2);
    // Code 73 20c0..01 31 50 (BALANCE(TIP-20 token)): not prewarmed, cold 2600.
    let pt = rt_alloc(32);
    span_st8(pt, 32, 0, 0x73);
    let q = 0;
    while q < 20 fuel 20 {
        span_st8(pt, 32, q + 1, 0);
        q = q + 1;
    }
    span_st8(pt, 32, 1, 0x20); span_st8(pt, 32, 2, 0xc0); span_st8(pt, 32, 20, 0x01);
    span_st8(pt, 32, 21, 0x31); span_st8(pt, 32, 22, 0x50);
    setup(FORK_OSAKA, Fork.T14);
    mk(c, pt, 23);
    call(c, 0, 0, 100000, 0);
    chk(808, tz_gas_used, 21000 + 3 + 2600 + 2);

    // (9) T14 root-key retirement (TIP-1113, configurable_account/mod.rs:414
    // via config.rs:226): a non-AA tx from a registered configurable account
    // is invalid at T14+; the sender check charges no gas.
    let sw9 = sender();
    setup(FORK_OSAKA, Fork.T14);
    tempo_set_registered(sw9, 1);
    chk(901, call(c, 0, 0, 100000, 0), TxErr.Other);
    setup(FORK_OSAKA, Fork.T13);
    chk(902, call(c, 0, 0, 100000, 0), 0);
    chk(903, tz_gas_used, 21000);
    tempo_set_registered(sw9, 0);
    setup(FORK_OSAKA, Fork.T14);
    chk(904, call(c, 0, 0, 100000, 0), 0);
    chk(905, tz_gas_used, 21000);   // validation gas 0 for non-AA on L1
    // 0x76 role check helper: cold 2600, then warm 100, caller 0, retired MAX.
    setup(FORK_OSAKA, Fork.T14);
    sx_tx_begin();
    let fp = sx_slot(wl(0, 0xfeefeef0, 0, 9));
    let si9 = sx_slot(sw9);
    chk(906, tp_root_key_gas(fp, si9, 0), 2600);
    chk(907, tp_root_key_gas(fp, si9, 0), 100);
    chk(908, tp_root_key_gas(si9, si9, 0), 0);
    chk(909, tp_root_key_gas(fp, si9, 1), 0);
    tempo_set_registered(wl(0, 0xfeefeef0, 0, 9), 1);
    chk(910, tp_root_key_gas(fp, si9, 0), 18446744073709551615);
    tempo_set_registered(wl(0, 0xfeefeef0, 0, 9), 0);
    setup(FORK_OSAKA, Fork.T13);
    chk(911, tp_root_key_gas(fp, si9, 0), 0);

    // (10) No native value on Tempo (handler/config.rs:562): invalid.
    setup(FORK_OSAKA, Fork.T5);
    tx_set(TX_VALUE, w64(1));
    chk(1001, call(c, 0, 0, 100000, 0), TxErr.Other);
    setup(FORK_OSAKA, Fork.None);
    tx_set(TX_VALUE, w64(1));
    chk(1002, call(c, 0, 0, 100000, 0), 0);
    // Absent sender, zero-cost tx (Tempo T0, price 0): the sender exists
    // afterwards with nonce 1 (evm2 bumps the loaded account; ref-shim 99).
    setup(FORK_OSAKA, Fork.T0);
    let ab = wl(0, 0xab5e0000, 0, 3);
    tx_set(TX_SENDER, ab);
    tx_set(TX_NONCE, w64(0));
    tx_set(TX_TO, c);
    tx_set(TX_GASLIMIT, w64(100000));
    tx_set(TX_TYPE, w64(0));
    chk(1003, tx_run(), 0);
    let abi = acct_get(ab);
    chk(1004, wadd(wmul(acct_live(abi), 10), acct_nonce(abi)), 11);

    // (11) Zone schedule (gas_params.rs apply_zone, TIP-1154): from T14 a
    // zone's cold account access and access-list address pay
    // L1_COMMITMENT_READ_GAS (10000) more; Tempo L1 never does.
    gas_set_zone(1);
    gas_set_fork(FORK_OSAKA, Fork.T13);
    chk(1501, wadd(wmul(gp(GP_COLD_ACCOUNT), 100000), gp(GP_TX_ACCESS_ADDR)), 2600 * 100000 + 2400);
    gas_set_fork(FORK_OSAKA, Fork.T14);
    chk(1502, wadd(wmul(gp(GP_COLD_ACCOUNT), 100000), gp(GP_TX_ACCESS_ADDR)), 12600 * 100000 + 12400);
    gas_set_fork(FORK_OSAKA, Fork.T15);
    chk(1503, gp(GP_COLD_ACCOUNT), 12600);
    chk(1504, gp(GP_WARM), 100);
    // BALANCE(TIP-20 token) as in 808, on a T14 zone: cold 12600.
    setup(FORK_OSAKA, Fork.T14);
    mk(c, pt, 23);
    call(c, 0, 0, 100000, 0);
    chk(1505, tz_gas_used, 21000 + 3 + 12600 + 2);
    setup(FORK_OSAKA, Fork.T13);
    mk(c, pt, 23);
    call(c, 0, 0, 100000, 0);
    chk(1506, tz_gas_used, 21000 + 3 + 2600 + 2);
    // zone_commitment_reads_gas (configurable_account/mod.rs:268): sender
    // 12600, +10000 for a first target that is a valid native account.
    let zs = wl(0, 0x5e5e0000, 0, 7);
    let za = wl(0, 0xaaaa0000, 0, 5);
    gas_set_fork(FORK_OSAKA, Fork.T14);
    chk(1510, tp_zone_reads_gas(zs, za, 1), 22600);
    chk(1511, tp_zone_reads_gas(zs, za, 0), 12600);
    chk(1512, tp_zone_reads_gas(zs, zs, 1), 12600);
    chk(1513, tp_zone_reads_gas(zs, wl(0, 0x20c00000, 0, 1), 1), 12600);   // TIP-20
    chk(1514, tp_zone_reads_gas(zs, w64(1), 1), 12600);                    // ecrecover
    chk(1515, tp_zone_reads_gas(zs, w64(256), 1), 12600);                  // P256VERIFY
    chk(1516, tp_zone_reads_gas(zs, wl(0, 0x5ad00000, 0, 1), 1), 12600);   // zone portal id 1
    chk(1517, tp_zone_reads_gas(zs, wl(0, 0x5ad00000, 0, 0), 1), 22600);   // portal prefix, id 0
    chk(1518, tp_zone_reads_gas(zs, wl(0, 0x12345678, 0xfdfdfdfdfdfdfdfd, 0xfdfd000000000001), 1), 12600);  // virtual
    chk(1519, tp_zone_reads_gas(zs, wl(0, 0, 0, 0), 1), 12600);            // zero address
    chk(1520, tp_zone_reads_gas(zs, wl(0, 0xaacc0000, 0, 0), 1), 12600);   // ConfigurableAccount (T14)
    gas_set_fork(FORK_OSAKA, Fork.T13);
    chk(1521, tp_zone_reads_gas(zs, za, 1), 0);
    gas_set_zone(0);
    gas_set_fork(FORK_OSAKA, Fork.T14);
    chk(1528, tp_zone_reads_gas(zs, za, 1), 0);
    chk(1507, wadd(wmul(gp(GP_COLD_ACCOUNT), 100000), gp(GP_TX_ACCESS_ADDR)), 2600 * 100000 + 2400);
    // (16) Access lists and authorization lists past tx.tl's old capacity
    // (8192 addresses, 1024 tuples) fit Tempo's 30M tx gas cap (T7+): the
    // extra entries were dropped and the intrinsic gas came out short
    // (19681800 instead of 21621000 for 9000 addresses, Tempo's EVM).
    setup(FORK_OSAKA, Fork.T7);
    let ac = wl(0, 0xacce55, 0, 0);
    mk(ac, bytes(1, 0x00, 0, 0, 0, 0), 1);
    tx_reset();
    let q16 = 0;
    while q16 < 9000 fuel 9000 {
        tx_add_access(wl(0, 0, 0, 0x100000 + q16));
        q16 = q16 + 1;
    }
    evm_unsupported = 0;
    chk(1601, call(ac, 0, 0, 30000000, 1), 0);
    chk(1602, tz_gas_used, 21000 + 9000 * 2400);
    chk(1603, evm_unsupported, 0);

    tn_vectors();
    tf_vectors();

    put('T'); put('O'); put('T'); put('A'); put('L'); put(' ');
    put_num(tt_pass); put(' '); put_num(tt_fail); put('\n');
    flush();
    if tt_fail != 0 {
        return 1;
    }
    return 0;
}
// Byte v at a[i] of the n-byte buffer a (the vectors stay inside it).
@span(a, n) fn tt_b(a: u64, n: u64, i: u64, v: u64) -> u64 {
    if i < n && v <= 255 {
        span_st8(a, n, i, v);
    }
    return 0;
}

// Four code bytes at a[i..i + 4] of the n-byte buffer a.
@span(a, n) fn tt_code(a: u64, n: u64, i: u64, b0: u64, b1: u64, b2: u64, b3: u64) -> u64 {
    tt_b(a, n, i, b0);
    tt_b(a, n, wadd(i, 1), b1);
    tt_b(a, n, wadd(i, 2), b2);
    tt_b(a, n, wadd(i, 3), b3);
    return 0;
}

// Low 64 bits of the current value of storage entry se - 1 (sx_sfind's
// index + 1); all ones when there is none.
fn tt_sval(se: u64) -> u64 {
    if se == 0 || se > SX_MAXS {
        return 18446744073709551615;
    }
    return w_low64(wadd(sx_ent(se - 1), 40));
}

// sx_sto_write of storage entry se - 1 (sx_sfind's index + 1).
fn tt_swrite(se: u64, w: u64) -> u64 {
    if se == 0 || se > SX_MAXS {
        return 0;
    }
    return sx_sto_write(se - 1, w);
}

@trusted("tempo.tl's tp_aa_access_gas, not checked yet: the per-call access gas of the n targets and create flags") fn tt_aa_access_gas(targets: u64, creates: u64, n: u64) -> Gas {
    return tp_aa_access_gas(targets, creates, n);
}

