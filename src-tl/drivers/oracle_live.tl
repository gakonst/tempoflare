// The oracle's live driver (built from rt.tl u256.tl lex.tl parse.tl num.tl
// prover.tl check.tl interp.tl sys.tl oracle/trc.tl, a native side as
// drivers/oracle_replay.tl's, oracle/replay.tl oracle/live.tl oracle/gen_tip20.tl
// oracle/gen_fee_manager.tl oracle/gen_tip403_registry.tl oracle/gen_nonce.tl
// oracle/gen_validator_config.tl oracle/gen_stablecoin_dex.tl
// oracle/gen_account_keychain.tl oracle/gen_tip20_factory.tl
// oracle/gen_address_registry.tl oracle/gen_receive_policy_guard.tl
// oracle/gen_configurable_account.tl oracle/gen_current_committee.tl
// oracle/gen_zone_factory.tl oracle/gen_validator_config_v2.tl
// oracle/gen_storage_credits.tl oracle/gen_tip20_channel_reserve.tl
// oracle/gen_signature_verifier.tl oracle/gen_zone_verifier.tl
// drivers/oracle_live.tl):
//
//   oracle_live PROGRAM.tl TL-REF FORK SEED STEPS [SEEDS [TRACE]]
//
// parses and checks PROGRAM as oracle_replay does, spawns TL-REF (the
// reference shim, oracle/src/bin/tl-ref.rs), and for SEEDS seeds from SEED
// (default 1) runs a STEPS-step random session on FORK through oracle/live.tl
// with the generator of PROGRAM's file name (tip20, fees = fee_manager,
// tip403_registry, nonce, validator_config, stablecoin_dex,
// account_keychain, tip20_factory, address_registry, receive_policy_guard,
// configurable_account, current_committee, zone_factory,
// validator_config_v2, storage_credits, tip20_channel_reserve,
// signature_verifier, zone_verifier), comparing it on interp.tl and,
// with gen0's module for PROGRAM linked, that module with Tempo's
// reference after every op. Numbers are decimal or 0x hex. With TRACE the
// whole session is also written there as a v2 trace, which oracle_replay
// replays with the same verdicts. Prints a "divergence ..." line per
// mismatch, a "live: T<fork> seed ..." line per seed and the totals
// "live: N ops (K ok), M matched, D divergences, P permits (Q ok)". Exit
// status: 0 when every op matched, 1 on any divergence, 2 on a rejected
// program or a broken session.

var lv_av: [u8; 16];     // TL-REF's argv: the path, then NULL

fn lv_count_diags() -> u64 {
    let n = 0;
    let i = 0;
    let bol = 1;
    while i < n_out fuel OUT_CAP {
        if bol && i + 4 <= n_out && out[i] == 'd' && out[i + 1] == 'i' && out[i + 2] == 'a' && out[i + 3] == 'g' {
            n = wadd(n, 1);
        }
        bol = out[i] == '\n';
        i = i + 1;
    }
    return n;
}

// A decimal or 0x hex number at the NUL-terminated string p (a sys_argv
// result) of at most 32 digits; exits 2 on anything else.
@span(p, 4097) fn lv_num(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    let hex = load8(p) == '0' && load8(p + 1) == 'x';
    if hex {
        i = 2;
    }
    if load8(p + i) == 0 {
        exit(2);
        return 0;
    }
    let k = 0;
    while k < 32 && load8(p + i) != 0 fuel 32 {
        let c = load8(p + i);
        let d = 0;
        if c >= '0' && c <= '9' {
            d = c - '0';
        } else if hex && c >= 'a' && c <= 'f' {
            d = c - 'a' + 10;
        } else if hex && c >= 'A' && c <= 'F' {
            d = c - 'A' + 10;
        } else {
            exit(2);
            return 0;
        }
        if hex {
            v = wadd(wmul(v, 16), d);
        } else {
            v = wadd(wmul(v, 10), d);
        }
        i = i + 1;
        k = k + 1;
    }
    if load8(p + i) != 0 {
        exit(2);
        return 0;
    }
    return v;
}

fn main() -> u64 {
    let n = argc();
    if n < 6 || n > 8 {
        exit(2);
    }
    let prog = sys_argv(1);
    let tlref = sys_argv(2);
    let fork = lv_num(sys_argv(3));
    let seed = lv_num(sys_argv(4));
    let steps = lv_num(sys_argv(5));
    let seeds = 1;
    if n >= 7 {
        seeds = lv_num(sys_argv(6));
    }
    let rec = 0;
    if n == 8 {
        rec = sys_argv(7);
    }
    if sys_load_src(prog) != 0 {
        rp_msg_read();
        tr_die(2);
    }
    init_words();
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    flush();
    check();
    if lv_count_diags() != 0 || n_out == OUT_CAP {
        flush();
        exit(2);
    }
    flush();
    lv_prog = lv_prog_of_path(prog);
    interp_init();
    nat_init();
    rp_native = NAT_ON;
    store64(bufaddr(lv_av), tlref);
    let pid = sys_spawn_pipes(bufaddr(lv_av));
    lv_init(sys_wfd, sys_rfd, rec);
    let i = 0;
    while i < seeds && i < 1000000 fuel 1000000 {
        lv_seed(fork, wadd(seed, i), steps);
        i = i + 1;
    }
    let div = lv_done();
    sys_close(sys_wfd);
    let st = sys_wait(pid);
    flush();
    if st != 0 {
        exit(2);
    }
    if div != 0 {
        exit(1);
    }
    return 0;
}
