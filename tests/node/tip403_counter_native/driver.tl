// Focused INTERNAL production ABI parity; not transaction admission.
// Same driver/compiler for literal655 and candidate; no replacement hosts.
var tc_p: u64;
var tc_env: u64;
var tc_zero: u64;
var tc_code: u64;
var tc_tok: u64;
var tc_caller: u64;
var tc_k: u64;
var tc_v: u64;
var tc_kw: u64;
var tc_vw: u64;
var tc_read: u64;
var tc_legacy: u64;
var tc_binding: u64;
var tc_rolekey: u64;
var tc_reg: u64;
var tc_token: u64;
var tc_checks: u64;
var tc_failed: u64;
var tc_cases: u64;
var tc_id: u64;
var tc_order: [u64; 64];

fn tc_want(got: u64, want: u64) -> u64 {
    tc_checks = tc_checks + 1;
    if got != want {
        tc_failed = tc_failed + 1;
        put(70); put(32); put_num(tc_id); put(32);
        put_num(tc_checks); put(32); put_num(got); put(32); put_num(want); put(10);
    }
    return 0;
}
fn tc_word(p: u64, v: u64) -> u64 {
    hd_zero(p, 32); hd_put64be(p + 24, v); return 0;
}
@grant(rawstate) fn tc_seed(a: u64, k: u64, v: u64) -> u64 {
    w_from_be(tc_kw, k, 0, 32); w_from_be(tc_vw, v, 0, 32);
    sto_set(a, tc_kw, tc_vw); return 0;
}
@grant(rawstate) fn tc_load(a: u64, k: u64) -> u64 {
    w_from_be(tc_kw, k, 0, 32); sto_get(a, tc_kw, tc_vw);
    w_to_be(tc_read, 0, tc_vw); return 0;
}
fn tc_counter(low: u64, high: u64) -> u64 {
    tc_word(tc_k, 0); tc_word(tc_v, low); store8(tc_v, high);
    tc_seed(tc_reg, tc_k, tc_v); return 0;
}
@grant(rawstate) fn tc_fixture(fork: Fork, low: u64, high: u64, auth: u64, warm: u64) -> u64 {
    sx_reset(); lg_reset(); gas_set_fork(FORK_OSAKA, fork);
    tp_miss = 0; ev_pc_static = 0; ev_pc_delegate = 0;
    w_from_be(tc_kw, tc_tok, 0, 20); tc_token = acct_get(tc_kw);
    acct_set_code(tc_token, tc_code, 1);
    w_from_be(tc_kw, np_a_403, 0, 20); tc_reg = acct_get(tc_kw);
    acct_set_code(tc_reg, tc_code, 1);
    tc_word(tc_k, 7); tc_seed(tc_token, tc_k, tc_legacy);
    hd_map(tc_k, tc_tok, 20, 4); tc_seed(tc_reg, tc_k, tc_binding);
    hd_map(tc_k, tc_caller, 20, T20_ROLES);
    hd_map2(tc_rolekey, tc_zero, 32, tc_k);
    tc_word(tc_v, auth); tc_seed(tc_token, tc_rolekey, tc_v);
    tc_counter(low, high);
    sx_tx_begin(); store64(tc_env + BE_HARDFORK, fork);
    if warm {
        // Real access-list-like warm setup; no gas host/model replacement.
        sx_warm_acct(tc_token); sx_warm_acct(tc_reg);
        sx_warm_slot(hd_ent(tc_tok, tc_rolekey));
        tc_word(tc_k, 0); sx_warm_slot(hd_ent(np_a_403, tc_k));
        tc_word(tc_k, 7); sx_warm_slot(hd_ent(tc_tok, tc_k));
        hd_map(tc_k, tc_tok, 20, 4); sx_warm_slot(hd_ent(np_a_403, tc_k));
    }
    return 0;
}
// Observe without warming/creating an entry. Fresh builtin/auth-failure
// cases must leave the seeded counter cold (no access is observable here).
@grant(rawstate) fn tc_counter_warm() -> u64 {
    tc_word(tc_k, 0); w_from_be(tc_kw, tc_k, 0, 32);
    let e = sx_sfind(0, tc_reg, tc_kw, 0);
    if e == 0 { return 0; }
    return sx_ef(e - 1, 13);
}
fn tc_input(pid: u64, dirty: u64) -> u64 {
    store8(tc_p, 0xfd); store8(tc_p + 1, 0x5e);
    store8(tc_p + 2, 0x94); store8(tc_p + 3, 0x20);
    tc_word(tc_p + 4, pid); store8(tc_p + 4, dirty); return 0;
}
// Independently check full packed legacy/binding bytes, not just parity.
fn tc_policy(fork: Fork, pid: u64, changed: u64) -> u64 {
    tc_word(tc_k, 7); tc_load(tc_token, tc_k); hd_copy(tc_v, tc_legacy, 32);
    if changed && fork < Fork.T9 { hd_put64be(tc_v + 4, pid); }
    tc_want(hd_eq(tc_read, tc_v, 32), 1);
    hd_map(tc_k, tc_tok, 20, 4); tc_load(tc_reg, tc_k); hd_copy(tc_v, tc_binding, 32);
    if changed && fork >= Fork.T9 { tc_word(tc_v, pid); store8(tc_v + 23, 1); }
    tc_want(hd_eq(tc_read, tc_v, 32), 1); return 0;
}
fn tc_entry(e: u64, transient: u64) -> u64 {
    if transient { return sx_tent(e); }
    return sx_ent(e);
}

fn tc_less(a: u64, b: u64, transient: u64) -> u64 {
    let ap = tc_entry(a, transient); let bp = tc_entry(b, transient);
    let aa = acct_addr(load64(ap)); let ba = acct_addr(load64(bp));
    if w_eq(aa, ba) { return w_lt(ap + 8, bp + 8); }
    return w_lt(aa, ba);
}

fn tc_dump(transient: u64) -> u64 {
    let n = sx_sn;
    if transient { n = sx_tn; }
    tc_want(n <= 64, 1);
    if n > 64 { return 0; }
    let used = 0; let e = 0;
    while e < n fuel 64 {
        if w_is_zero(tc_entry(e, transient) + 40) == 0 {
            let j = used;
            while j > 0 fuel 64 {
                if tc_less(e, tc_order[j - 1], transient) == 0 { break; }
                tc_order[j] = tc_order[j - 1]; j = j - 1;
            }
            tc_order[j] = e; used = used + 1;
        }
        e = e + 1;
    }
    put(83); put_num(transient); put(32); put_num(used); put(10);
    e = 0;
    while e < used fuel 64 {
        let p = tc_entry(tc_order[e], transient);
        w_to_be(tc_read, 0, acct_addr(load64(p))); hd_phex(tc_read, 32); put(32);
        w_to_be(tc_read, 0, p + 8); hd_phex(tc_read, 32); put(32);
        w_to_be(tc_read, 0, p + 40); hd_phex(tc_read, 32); put(10);
        e = e + 1;
    }
    return 0;
}

// Normalize every surviving account, including registry/credits/new accounts.
// Empty non-live cache slots are not state. Reject excess code; never truncate.
fn tc_dump_accounts() -> u64 {
    let n = acct_count();
    tc_want(n <= 64, 1);
    if n > 64 { return 0; }
    let used = 0; let e = 0;
    while e < n fuel 64 {
        if acct_live(e) || acct_nonce(e) != 0 ||
            w_is_zero(acct_balance(e)) == 0 || acct_code_len(e) != 0 {
            if acct_code_len(e) > 24576 { tc_want(0, 1); return 0; }
            let j = used;
            while j > 0 fuel 64 {
                if w_lt(acct_addr(e), acct_addr(tc_order[j - 1])) == 0 { break; }
                tc_order[j] = tc_order[j - 1]; j = j - 1;
            }
            tc_order[j] = e; used = used + 1;
        }
        e = e + 1;
    }
    put(65); put(32); put_num(used); put(10);
    e = 0;
    while e < used fuel 64 {
        let a = tc_order[e]; let cn = acct_code_len(a);
        w_to_be(tc_read, 0, acct_addr(a)); hd_phex(tc_read, 32); put(32);
        put_num(acct_live(a)); put(32); put_num(acct_nonce(a)); put(32);
        w_to_be(tc_read, 0, acct_balance(a)); hd_phex(tc_read, 32); put(32);
        put_num(cn); put(32); put_hex(acct_code(a), cn); put(32);
        put_num(sx_warm[a]); put(32); put_num(sx_touch[a]); put(10);
        e = e + 1;
    }
    return 0;
}

fn tc_logs() -> u64 {
    put(76); put(32); put_num(lg_count()); put(10);
    let i = 0;
    while i < lg_count() fuel 8 {
        hd_phex(lg_addr(i), 20); put(32); put_num(lg_ntop(i)); put(32);
        let j = 0;
        while j < lg_ntop(i) fuel 4 { hd_phex(lg_topic(i, j), 32); put(32); j = j + 1; }
        put_num(lg_dlen(i)); put(32); hd_phex(lg_data(i), lg_dlen(i)); put(10);
        i = i + 1;
    }
    return 0;
}
// Report all touched persistent entries including zero words and warm marks.
// Sorting is address/key based; no pointer or allocation-order transcript.
fn tc_access() -> u64 {
    tc_want(sx_sn <= 64, 1); if sx_sn > 64 { return 0; }
    let i = 0;
    while i < sx_sn fuel 64 {
        let j = i;
        while j > 0 fuel 64 {
            if tc_less(i, tc_order[j - 1], 0) == 0 { break; }
            tc_order[j] = tc_order[j - 1]; j = j - 1;
        }
        tc_order[j] = i; i = i + 1;
    }
    put(87); put(32); put_num(sx_sn); put(10); i = 0;
    while i < sx_sn fuel 64 {
        let e = tc_order[i]; let p = sx_ent(e);
        w_to_be(tc_read, 0, acct_addr(load64(p))); hd_phex(tc_read, 32); put(32);
        w_to_be(tc_read, 0, p + 8); hd_phex(tc_read, 32); put(32);
        w_to_be(tc_read, 0, p + 40); hd_phex(tc_read, 32); put(32);
        w_to_be(tc_read, 0, p + 72); hd_phex(tc_read, 32); put(32);
        put_num(sx_ef(e, 13)); put(10); i = i + 1;
    }
    return 0;
}
// EVM's caller owns the snapshot/revert, not tempo_precompile_call.
// expected=3 means observe a gas sweep; actual success still governs rollback.
fn tc_call(pid: u64, dirty: u64, gas: Gas, expected: u64, no_counter: u64) -> u64 {
    tc_id = tc_id + 1; tc_cases = tc_cases + 1; tc_input(pid, dirty);
    let snap = jr_n; let saved = cf_gas; let before_logs = lg_count();
    let r = tempo_precompile_call(tc_tok, tc_caller, tc_zero, tc_p, 36, gas, tc_env);
    tc_want(r, IfRes.Ok); tc_want(cf_gas, saved); tc_want(if_pc_gas <= gas, 1);
    if expected != 3 { tc_want(if_pc_success, expected); }
    if expected == 2 {
        tc_policy(gas_tempo, pid, 0); tc_want(lg_count(), before_logs);
    }
    if no_counter { tc_want(tc_counter_warm(), 0); }
    if if_pc_success == 1 {
        tc_want(if_pc_out_len, 0); tc_want(lg_count(), before_logs + 1);
        let l = lg_count() - 1;
        tc_want(lg_ntop(l), 3); tc_want(lg_dlen(l), 0);
        tc_want(hd_eq(lg_addr(l), tc_tok, 20), 1);
        tc_want(hd_iszero(lg_topic(l, 1), 12), 1);
        tc_want(hd_eq(lg_topic(l, 1) + 12, tc_caller, 20), 1);
        tc_word(tc_v, pid); tc_want(hd_eq(lg_topic(l, 2), tc_v, 32), 1);
    }
    put(67); put(32); put_num(tc_id); put(32); put_num(pid); put(32);
    put_num(gas); put(32); put_num(r); put(32); put_num(if_pc_success); put(32);
    put_num(if_pc_gas); put(32); put_num(if_pc_out_len); put(32);
    hd_phex(if_pc_out, if_pc_out_len); put(10);
    // Include pre-rollback state: OOG after a store must be observable here.
    put(80); put(32); put_num(sx_refund); put(10); tc_access(); tc_logs();
    if if_pc_success != 1 {
        jr_revert(snap); lg_sync(); tc_want(jr_n, snap);
        tc_want(lg_count(), before_logs);
    }
    put(82); put(32); put_num(sx_refund); put(10);
    tc_dump(0); tc_dump(1); tc_dump_accounts(); tc_logs(); tc_access();
    return if_pc_gas;
}
// Assert the exact production rejection; never accept an earlier auth/ABI revert.
fn tc_invalid_policy() -> u64 {
    tc_want(if_pc_success, 0); tc_want(if_pc_out_len, 4);
    tc_want(np_be(if_pc_out, 4), E_INVALID_POLICY); return 0;
}
fn tc_pid(i: u64) -> u64 {
    if i == 4 { return 18446744073709551615; } return i;
}
fn tc_low(i: u64) -> u64 {
    if i == 5 { return 18446744073709551615; }
    if i == 6 { return 0; } if i == 7 { return 1; }
    if i == 8 { return 2; } if i == 9 { return 4; } return i;
}
fn tc_matrix(fork: Fork) -> u64 {
    let c = 0;
    while c < 10 fuel 10 {
        let low = tc_low(c); let high = c >= 6;
        let p = 0;
        while p < 5 fuel 5 {
            let pid = tc_pid(p); let want = pid < 2 || pid < low;
            let warm = 0;
            while warm < 2 fuel 2 {
                tc_fixture(fork, low, high, 1, warm);
                tc_call(pid, 0, 1000000, want, warm == 0 && pid < 2);
                if want == 0 { tc_invalid_policy(); }
                tc_policy(fork, pid, want); warm = warm + 1;
            }
            p = p + 1;
        }
        c = c + 1;
    }
    // Auth failure must not read counter, even for reserved policies.
    let p = 0;
    while p < 5 fuel 5 {
        tc_fixture(fork, 4, 0, 0, 0); tc_call(tc_pid(p), 0, 1000000, 0, 1);
        tc_policy(fork, 0, 0); p = p + 1;
    }
    // Dirty ABI argument tests real strict/lax dispatch, not helper decoding.
    tc_fixture(fork, 3, 0, 1, 0);
    tc_call(2, 1, 1000000, fork < Fork.T11, fork >= Fork.T11);
    tc_policy(fork, 2, fork < Fork.T11);
    // Fresh generated reset in one process, same transaction/warm slots.
    // First fails at equality, second succeeds, third fails after counter reset.
    tc_fixture(fork, 3, 0, 1, 0); tc_call(3, 0, 1000000, 0, 0); tc_invalid_policy();
    tc_counter(4, 0); tc_call(3, 0, 1000000, 1, 0); tc_policy(fork, 3, 1);
    tc_counter(1, 0); tc_call(3, 0, 1000000, 0, 0); tc_invalid_policy();
    tc_policy(fork, 3, 1);
    // Restore original value within one tx: genuine refund/dirty-store path.
    tc_fixture(fork, 4, 0, 1, 0); tc_call(2, 0, 1000000, 1, 0);
    tc_call(0, 0, 1000000, 1, 0); tc_call(1, 0, 1000000, 1, 0);
    tc_policy(fork, 1, 1); return 0;
}
// Five actual gas budgets around each calibrated transition; full counter
// prefix comes from a real invalid-policy call. No injected I/O/OOG result.
fn tc_window(fork: Fork, warm: u64, center: u64) -> u64 {
    tc_want(center >= 2, 1); if center < 2 { return 0; }
    let i = 0;
    while i < 5 fuel 5 {
        tc_fixture(fork, 3, 0, 1, warm);
        tc_call(2, 0, center - 2 + i, 3, 0);
        tc_policy(fork, 2, if_pc_success == 1); i = i + 1;
    }
    return 0;
}
fn tc_sweep(fork: Fork, warm: u64) -> u64 {
    tc_fixture(fork, 3, 0, 1, warm);
    let prefix = tc_call(3, 0, 1000000, 0, 0); tc_invalid_policy();
    tc_fixture(fork, 3, 0, 1, warm);
    let full = tc_call(2, 0, 1000000, 1, 0);
    let load = gp(GP_WARM); if warm == 0 { load = gp(GP_COLD_SLOAD); }
    let event = 375 + 375 * 3; // production np_emit: three topics, no data
    // Before/static/cold completion of counter SLOAD, end of SSTORE, LOG.
    tc_window(fork, warm, prefix - load);
    tc_window(fork, warm, prefix - load + gp(GP_WARM));
    tc_window(fork, warm, prefix); tc_window(fork, warm, full - event);
    tc_window(fork, warm, full);
    if fork >= Fork.T12 { tc_window(fork, warm, prefix + gp(GP_SSTORE_STIPEND) + 1); }
    if warm == 0 {
        // Reserved policies never touch counter even under constrained gas.
        let p = 0;
        while p < 2 fuel 2 {
            tc_fixture(fork, 3, 0, 1, 0);
            tc_call(p, 0, prefix - 1, 3, 1);
            tc_policy(fork, p, if_pc_success == 1); p = p + 1;
        }
    }
    // Explicit counter OOG then full success on SAME rolled-back state.
    tc_fixture(fork, 3, 0, 1, warm);
    tc_call(2, 0, prefix - 1, 2, 0); tc_policy(fork, 2, 0);
    tc_call(2, 0, 1000000, 1, 0); tc_policy(fork, 2, 1);
    return 0;
}
fn tc_suite(fork: Fork) -> u64 {
    put(84); put(32); put_num(fork); put(10);
    tc_matrix(fork); tc_sweep(fork, 0); tc_sweep(fork, 1); return 0;
}
fn main() -> u64 {
    exec_init(); np_init(); pa_init();
    tc_p = nd_alloc(36); tc_env = nd_alloc(BE_SIZE); tc_zero = nd_alloc(32);
    tc_code = nd_alloc(1); store8(tc_code, 0xef);
    tc_k = nd_alloc(32); tc_v = nd_alloc(32); tc_kw = nd_alloc(32);
    tc_vw = nd_alloc(32); tc_read = nd_alloc(32); tc_rolekey = nd_alloc(32);
    tc_legacy = nd_alloc(32); tc_binding = nd_alloc(32);
    let i = 0;
    while i < 32 fuel 32 { store8(tc_legacy + i, i + 1); i = i + 1; }
    hd_put64be(tc_legacy + 4, 0); tc_word(tc_binding, 0); store8(tc_binding + 23, 1);
    tc_tok = np_c20(0x20c00000); tc_caller = np_c20(0); store8(tc_caller + 19, 0xa0);
    tc_suite(Fork.T8); tc_suite(Fork.T9); tc_suite(Fork.T11); tc_suite(Fork.T13);
    put(69); put(32); put_num(tc_cases); put(32); put_num(tc_checks); put(32);
    put_num(tc_failed); put(10); flush(); return tc_failed != 0;
}
// Raw fixture setup only. No new trusted annotation or production wrapper.
@legacy;
