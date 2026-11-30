// Direct INTERNAL production-call regression, not transaction admission.
// Link unchanged node-follow sources with DRIVER=this file (run.sh).
// No replacement decoder, ABI globals, generated hosts, caps or schedules.
// Sparse full-length arrays exercise the true decoded-memory boundary;
// only six fixture accounts are needed. This is NOT all-token/domain proof.
var tm_p: u64;
var tm_env: u64;
var tm_zero: u64;
var tm_code: u64;
var tm_k: u64;
var tm_v: u64;
var tm_kw: u64;
var tm_vw: u64;
var tm_read: u64;
var tm_old_start: u64;
var tm_old_count: u64;
var tm_old_end: u64;
var tm_checks: u64;
var tm_failed: u64;
var tm_cases: u64;
var tm_id: u64;
var tm_tokens: [u64; 6];
var tm_accounts: [u64; 6];
var tm_order: [u64; 64];

fn tm_want(got: u64, want: u64) -> u64 {
    tm_checks = tm_checks + 1;
    if got != want {
        tm_failed = tm_failed + 1;
        put(70); put(32); put_num(tm_id); put(32);
        put_num(tm_checks); put(32); put_num(got); put(32); put_num(want); put(10);
    }
    return 0;
}

fn tm_word(p: u64, v: u64) -> u64 {
    hd_zero(p, 32); hd_put64be(p + 24, v); return 0;
}

fn tm_pid(i: u64) -> u64 {
    if i == 0 { return 0; }                 // reserved zero is migrated/set
    if i == 1 { return 18446744073709551615; }
    if i == 5 { return 1; }                 // reserved one is migrated/set
    return 42;
}

fn tm_legacy(i: u64, cleared: u64) -> u64 {
    let j = 0;
    while j < 32 fuel 32 { store8(tm_v + j, j + 1); j = j + 1; }
    hd_put64be(tm_v + 4, tm_pid(i));
    if cleared { hd_zero(tm_v + 4, 8); }
    return 0;
}

fn tm_reserved() -> u64 {
    hd_zero(tm_v, 32); store8(tm_v, 0x91); store8(tm_v + 23, 1);
    return 0;
}

// Genesis/prestate writes through production state.tl, not metered hosts.
@grant(rawstate) fn tm_seed(a: u64) -> u64 {
    w_from_be(tm_kw, tm_k, 0, 32); w_from_be(tm_vw, tm_v, 0, 32);
    sto_set(a, tm_kw, tm_vw); return 0;
}

@grant(rawstate) fn tm_load(a20: u64) -> u64 {
    w_from_be(tm_kw, tm_k, 0, 32);
    sto_get(hd_acct(a20), tm_kw, tm_vw);
    w_to_be(tm_read, 0, tm_vw); return 0;
}

fn tm_fixture(fork: Fork) -> u64 {
    sx_reset(); lg_reset(); gas_set_fork(FORK_OSAKA, fork);
    // Production in-memory state mode (as in exec state tests): no lazy DB.
    // All state/crypto/precompile implementations remain production ones.
    tp_miss = 0; ev_pc_static = 0; ev_pc_delegate = 0;
    let i = 0;
    while i < 6 fuel 6 {
        w_from_be(tm_kw, tm_tokens[i], 0, 20);
        let a = acct_get(tm_kw); tm_accounts[i] = a;
        if i != 4 { acct_set_code(a, tm_code, 1); } // E has no deployed code
        tm_word(tm_k, 7); tm_legacy(i, 0); tm_seed(a);
        i = i + 1;
    }
    // C is already registered with policy zero. Preserve the WHOLE word.
    hd_map(tm_k, tm_tokens[2], 20, 4); tm_reserved();
    w_from_be(tm_kw, np_a_403, 0, 20);
    let registry = acct_get(tm_kw); tm_seed(registry);
    sx_tx_begin();
    store64(tm_env + BE_HARDFORK, fork);
    return 0;
}

// mode: 0 canonical, 1 dirty last address, 2 trailing byte, 3 head gap.
// B,A,B,C,D,E,A,F occupy the final eight words, not an early prefix.
fn tm_array(count: u64, mode: u64) -> u64 {
    if tm_old_end != 0 { store8(tm_old_end, 0); }
    let i = 0;
    while i < tm_old_count fuel 8 {
        hd_zero(tm_old_start + 32 * i, 32); i = i + 1;
    }
    let off = 32;
    if mode == 3 { off = 64; }
    // Clear old canonical/gap length words and the possible trailing byte.
    hd_zero(tm_p + 36, 64);
    store8(tm_p, 0xa7); store8(tm_p + 1, 0x83);
    store8(tm_p + 2, 0xdc); store8(tm_p + 3, 0x99);
    tm_word(tm_p + 4, off); tm_word(tm_p + 4 + off, count);
    let start = tm_p + 36 + off;
    tm_old_count = 0; tm_old_start = start;
    if count == 1 {
        hd_copy(start + 12, tm_tokens[1], 20); tm_old_count = 1;
    }
    if count >= 8 {
        start = start + 32 * (count - 8); tm_old_start = start;
        tm_old_count = 8;
        hd_copy(start + 12, tm_tokens[1], 20);
        hd_copy(start + 44, tm_tokens[0], 20);
        hd_copy(start + 76, tm_tokens[1], 20);
        hd_copy(start + 108, tm_tokens[2], 20);
        hd_copy(start + 140, tm_tokens[3], 20);
        hd_copy(start + 172, tm_tokens[4], 20);
        hd_copy(start + 204, tm_tokens[0], 20);
        hd_copy(start + 236, tm_tokens[5], 20);
    }
    let n = 36 + off + 32 * count;
    tm_old_end = tm_p + n; store8(tm_old_end, 0);
    if mode == 1 && count != 0 { store8(tm_p + n - 32, 1); }
    if mode == 2 { store8(tm_p + n, 0x51); n = n + 1; }
    return n;
}

// Compare EVERY byte of all legacy words and bindings to fixture semantics.
// Not a reference output file: both actual executions are also compared.
fn tm_state(migrated: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        let moved = migrated != 0 && (i == 0 || i == 1 || i == 5);
        tm_word(tm_k, 7); tm_load(tm_tokens[i]); tm_legacy(i, moved);
        tm_want(hd_eq(tm_read, tm_v, 32), 1);
        hd_map(tm_k, tm_tokens[i], 20, 4); tm_load(np_a_403);
        hd_zero(tm_v, 32);
        if moved { store8(tm_v + 23, 1); hd_put64be(tm_v + 24, tm_pid(i)); }
        if i == 2 { tm_reserved(); }
        tm_want(hd_eq(tm_read, tm_v, 32), 1);
        tm_want(acct_live(tm_accounts[i]), 1);
        tm_want(acct_code_len(tm_accounts[i]), i != 4);
        if i != 4 { tm_want(load8(acct_code(tm_accounts[i])), 0xef); }
        tm_want(acct_nonce(tm_accounts[i]), 0);
        tm_want(w_is_zero(acct_balance(tm_accounts[i])), 1);
        i = i + 1;
    }
    tm_want(lg_count(), 0);
    tm_want(acct_live(hd_acct(np_a_403)), 1);
    return 0;
}

// Normalize ALL nonzero persistent AND transient words by address/key.
// This includes real storage-credit side effects, not just chosen fixtures.
fn tm_entry(e: u64, transient: u64) -> u64 {
    if transient { return sx_tent(e); }
    return sx_ent(e);
}

fn tm_less(a: u64, b: u64, transient: u64) -> u64 {
    let ap = tm_entry(a, transient); let bp = tm_entry(b, transient);
    let aa = acct_addr(load64(ap)); let ba = acct_addr(load64(bp));
    if w_eq(aa, ba) { return w_lt(ap + 8, bp + 8); }
    return w_lt(aa, ba);
}

fn tm_dump(transient: u64) -> u64 {
    let n = sx_sn;
    if transient { n = sx_tn; }
    tm_want(n <= 64, 1);
    if n > 64 { return 0; }
    let used = 0; let e = 0;
    while e < n fuel 64 {
        if w_is_zero(tm_entry(e, transient) + 40) == 0 {
            let j = used;
            while j > 0 fuel 64 {
                if tm_less(e, tm_order[j - 1], transient) == 0 { break; }
                tm_order[j] = tm_order[j - 1]; j = j - 1;
            }
            tm_order[j] = e; used = used + 1;
        }
        e = e + 1;
    }
    put(83); put_num(transient); put(32); put_num(used); put(10);
    e = 0;
    while e < used fuel 64 {
        let p = tm_entry(tm_order[e], transient);
        w_to_be(tm_read, 0, acct_addr(load64(p))); hd_phex(tm_read, 32); put(32);
        w_to_be(tm_read, 0, p + 8); hd_phex(tm_read, 32); put(32);
        w_to_be(tm_read, 0, p + 40); hd_phex(tm_read, 32); put(10);
        e = e + 1;
    }
    return 0;
}

// Normalize every surviving account, including registry/credits/new accounts.
// Empty non-live cache slots are not state. Reject excess code; never truncate.
fn tm_dump_accounts() -> u64 {
    let n = acct_count();
    tm_want(n <= 64, 1);
    if n > 64 { return 0; }
    let used = 0; let e = 0;
    while e < n fuel 64 {
        if acct_live(e) || acct_nonce(e) != 0 ||
            w_is_zero(acct_balance(e)) == 0 || acct_code_len(e) != 0 {
            if acct_code_len(e) > 24576 { tm_want(0, 1); return 0; }
            let j = used;
            while j > 0 fuel 64 {
                if w_lt(acct_addr(e), acct_addr(tm_order[j - 1])) == 0 { break; }
                tm_order[j] = tm_order[j - 1]; j = j - 1;
            }
            tm_order[j] = e; used = used + 1;
        }
        e = e + 1;
    }
    put(65); put(32); put_num(used); put(10);
    e = 0;
    while e < used fuel 64 {
        let a = tm_order[e]; let cn = acct_code_len(a);
        w_to_be(tm_read, 0, acct_addr(a)); hd_phex(tm_read, 32); put(32);
        put_num(acct_live(a)); put(32); put_num(acct_nonce(a)); put(32);
        w_to_be(tm_read, 0, acct_balance(a)); hd_phex(tm_read, 32); put(32);
        put_num(cn); put(32); put_hex(acct_code(a), cn); put(10);
        e = e + 1;
    }
    return 0;
}

// The ordinary EVM caller snapshots jr_n and reverts it on REVERT/ERR
// (exec/evm.tl ev_call). tempo_precompile_call deliberately does not do so.
fn tm_call(n: u64, gas: Gas, success: u64, result: u64, partial: u64) -> u64 {
    let snap = jr_n; let saved = cf_gas;
    let r = tempo_precompile_call(np_a_403, tm_zero, tm_zero, tm_p, n, gas, tm_env);
    tm_cases = tm_cases + 1;
    tm_want(r, IfRes.Ok); tm_want(if_pc_success, success);
    tm_want(cf_gas, saved); tm_want(if_pc_gas <= gas, 1);
    if success == 1 {
        tm_want(if_pc_out_len, 32);
        tm_want(hd_iszero(if_pc_out, 24), 1);
        tm_want(np_be(if_pc_out + 24, 8), result);
    }
    put(67); put(32); put_num(tm_id); put(32); put_num(r); put(32);
    put_num(if_pc_success); put(32); put_num(if_pc_gas); put(32);
    put_num(if_pc_out_len); put(32); hd_phex(if_pc_out, if_pc_out_len); put(10);
    if partial {
        // Calibrated singleton gas must finish B before a later OOG.
        // B has a nonzero legacy field: both storage writes must roll back.
        hd_map(tm_k, tm_tokens[1], 20, 4); tm_load(np_a_403);
        tm_want(load8(tm_read + 23), 1);
        tm_word(tm_k, 7); tm_load(tm_tokens[1]);
        tm_want(hd_iszero(tm_read + 4, 8), 1);
        tm_dump(0); tm_dump(1); tm_dump_accounts();
    }
    if success != 1 { jr_revert(snap); lg_sync(); tm_want(jr_n, snap); }
    put(82); put(32); put_num(sx_refund); put(32); put_num(lg_count()); put(10);
    tm_dump(0); tm_dump(1); tm_dump_accounts();
    return if_pc_gas;
}

fn tm_case(id: u64, fork: Fork, count: u64, mode: u64, success: u64, result: u64) -> u64 {
    tm_id = id; tm_fixture(fork); let n = tm_array(count, mode);
    tm_call(n, 100000000, success, result, 0);
    tm_state(success == 1 && count != 0);
    return 0;
}

fn tm_suite(base: u64, fork: Fork) -> u64 {
    tm_case(base, fork, 0, 0, 1, 0);
    tm_case(base + 1, fork, 524287, 0, 1, 3);
    tm_case(base + 2, fork, 524288, 0, 1, 3);
    tm_want(pa_mem, 16777216);
    tm_want(pa_len, 16777280); // encoded args exceed decoded reservation
    tm_case(base + 3, fork, 524289, 0, 0, 0);
    tm_want(np_abi_bad, 1);
    let lax = fork < Fork.T11;
    tm_case(base + 4, fork, 524288, 1, lax, 3);
    tm_case(base + 5, fork, 8, 2, fork != Fork.T11, 3);
    tm_case(base + 6, fork, 8, 3, lax, 3);
    tm_case(base + 7, fork, 8, 1, lax, 3);
    // Calibrate a genuine first-token migration, not a magic gas schedule.
    tm_id = base + 8; tm_fixture(fork); let n = tm_array(1, 0);
    let one = tm_call(n, 100000000, 1, 1, 0);
    tm_id = base + 9; tm_fixture(fork); n = tm_array(8, 0);
    let budget = one + np_input_cost(n) - np_input_cost(100);
    tm_call(n, budget, 2, 0, 1); tm_state(0);
    // Real static-context rejection, with rollback (T12 exceptional halt).
    tm_id = base + 10; tm_fixture(fork); n = tm_array(8, 0); ev_pc_static = 1;
    let st = 0; if fork >= Fork.T12 { st = 2; }
    tm_call(n, 100000000, st, 0, 0); ev_pc_static = 0; tm_state(0);
    return 0;
}

fn main() -> u64 {
    exec_init(); np_init(); pa_init();
    tm_p = nd_mmap(16777440); tm_env = nd_alloc(BE_SIZE);
    tm_zero = nd_alloc(32); tm_code = nd_alloc(1); store8(tm_code, 0xef);
    tm_k = nd_alloc(32); tm_v = nd_alloc(32); tm_kw = nd_alloc(32);
    tm_vw = nd_alloc(32); tm_read = nd_alloc(32);
    let i = 0;
    while i < 6 fuel 6 {
        tm_tokens[i] = np_c20(0x20c00000);
        store8(tm_tokens[i] + 19, i + 1); i = i + 1;
    }
    store8(tm_tokens[3] + 3, 1); // D has code but violates full TIP20 prefix
    tm_want(PA_MEMLIMIT, 16777216);
    // Even all-zero full calldata exceeds 30M at intrinsic 4 gas/byte.
    tm_want((68 + 32 * 524288) * 4 > 30000000, 1);
    tm_case(8, Fork.T8, 8, 0, 0, 0);
    tm_suite(900, Fork.T9); tm_suite(1100, Fork.T11); tm_suite(1200, Fork.T12);
    put(69); put(32); put_num(tm_cases); put(32);
    put_num(tm_checks); put(32); put_num(tm_failed); put(10); flush();
    return tm_failed != 0;
}

// Raw regression-fixture setup; no totality/proof claim for this driver.
@legacy;
