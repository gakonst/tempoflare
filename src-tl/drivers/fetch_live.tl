// Live fetcher driver; scripts/node-follow/fetch-live.sh builds and execs it.
// Usage: FETCH_LIVE_ROOT=/absolute/repo fetch-live RPC [head|FIRST] [COUNT]
// WITNESS: nonempty TLC is a file-list frontend; only absent/empty TLC
// plus explicit TL0C selects stdin-build0. TLC wins if both are provided.
// No compiler probing, failed-build retry or name-based mode inference.
// No secret values are logged; all inherited env entries are preserved,
// except PRE, whose shell-compatible default is explicitly exported.
fn fl_init() -> u64 {
    fl_last = U64_ALL; fl_held = U64_ALL;
    fl_maps();
    let ep = rt_mmap(FL_STR); let en = fl_read(bufaddr(fl_envfile), ep, FL_STR);
    if en >= FL_STR { return fl_die(71); }
    let parsed = fl_env_parse(ep, en); if parsed != 0 { return fl_die(parsed); }
    let i = 0;
    // Default SIGCHLD makes direct-child ownership observable; parent
    // blocks termination/PIPE and services them via signalfd between I/O.
    if fl_sys(13, 17, bufaddr(fl_action), 0, 8) != 0 { return fl_die(71); }
    store64(bufaddr(fl_mask), 20483);
    if fl_sys(14, 0, bufaddr(fl_mask), 0, 8) != 0 { return fl_die(71); }
    fl_sigfd = fl_sys(289, U64_ALL, bufaddr(fl_mask), 8, 526336);
    if fl_bad(fl_sigfd) { return fl_die(71); }
    fl_root = fl_default(bufaddr(fls_rootkey), bufaddr(fls_dot));
    fl_node = fl_cat(fl_root, bufaddr(fls_nodepath)); fl_source = fl_cat(fl_root, bufaddr(fls_srcpath));
    fl_crypto = fl_default(bufaddr(fls_CRYPTO_DIR), fl_cat(fl_root, bufaddr(fls_cryptopath)));
    fl_tlc = fl_get(bufaddr(fls_TLC));
    if fl_len(fl_tlc) == 0 { fl_tlc = fl_get(bufaddr(fls_TL0C)); fl_build_stdin = 1; }
    fl_proofs = fl_default(bufaddr(fls_PROOFS), bufaddr(fl_empty));
    fl_batch = fl_num(fl_default(bufaddr(fls_BATCH), bufaddr(fls_batch_default)));
    fl_epoch = fl_num(fl_default(bufaddr(fls_EPOCH), bufaddr(fls_epoch_default)));
    fl_keep = fl_num(fl_default(bufaddr(fls_PROOFS_KEEP), bufaddr(fls_keep_default)));
    // Only the string "1" activates each switch; other values pass through.
    fl_fin = fl_eq(fl_default(bufaddr(fls_FIN), bufaddr(fls_one)), bufaddr(fls_one));
    fl_witness = fl_eq(fl_default(bufaddr(fls_WITNESS), bufaddr(fls_zero)), bufaddr(fls_one));
    fl_export(bufaddr(fls_PRE), fl_default(bufaddr(fls_PRE), bufaddr(fls_one)));
    if fl_batch == 0 || fl_batch > 1024 || fl_epoch == 0 || fl_keep > 4096 { return fl_die(64); }
    // Keep sleep's actual POLL syntax; pass one argv element unchanged.
    fl_poll = fl_default(bufaddr(fls_POLL), bufaddr(fls_poll_default));
    if argc() < 2 || argc() > 4 { return fl_die(64); }
    fl_rpc = sys_argv(1);
    let first = bufaddr(fls_head); let count = 0;
    if argc() >= 3 { first = sys_argv(2); if fl_len(first) == 0 { first = bufaddr(fls_head); } }
    if argc() >= 4 { let p = sys_argv(3); if fl_len(p) != 0 { count = fl_num(p); } }
    let tempbase = fl_default(bufaddr(fls_TMPDIR), bufaddr(fls_tmpdefault));
    i = 0;
    while i < 16 fuel 16 {
        if fl_sys(318, bufaddr(fl_random), 8, 0, 0) != 8 { return fl_die(71); }
        fl_tmp = fl_cat(fl_cat(tempbase, bufaddr(fls_tmpstem)), fl_fmt(load64(bufaddr(fl_random)), 16));
        if fl_sys(83, fl_tmp, 448, 0, 0) == 0 { fl_owned = 1; break; } i = i + 1;
    }
    if fl_owned == 0 { return fl_die(73); }
    fl_request = fl_tempfile(bufaddr(fls_file_request)); fl_response = fl_tempfile(bufaddr(fls_file_response));
    fl_result = fl_tempfile(bufaddr(fls_file_result)); fl_q = fl_tempfile(bufaddr(fls_file_q));
    fl_raw = fl_tempfile(bufaddr(fls_file_raw)); fl_s = fl_tempfile(bufaddr(fls_file_s)); fl_w = fl_tempfile(bufaddr(fls_file_w));
    fl_fixlog = fl_tempfile(bufaddr(fls_file_fixlog)); fl_want = fl_tempfile(bufaddr(fls_file_want));
    fl_new = fl_tempfile(bufaddr(fls_file_new)); fl_norm = fl_tempfile(bufaddr(fls_file_norm)); fl_want2 = fl_tempfile(bufaddr(fls_file_want2));
    fl_statebin = fl_tempfile(bufaddr(fls_file_node_state)); fl_grindbin = fl_tempfile(bufaddr(fls_file_grind));
    fl_save(fl_want, bufaddr(fl_empty), 0);
    if fl_witness == 1 { if fl_len(fl_tlc) == 0 { return fl_die(64); } fl_build_state(0); fl_build_state(1); }
    if fl_eq(first, bufaddr(fls_head)) { fl_next = fl_head(); } else { fl_next = fl_num(first); }
    if count > 0 {
        if count > 9223372036854775807 || fl_next > 9223372036854775807 - count { return fl_die(64); } fl_end = wadd(fl_next, count);
    }
    if fl_fin == 1 {
        let epnum = fl_next / fl_epoch; let boundary = 0; if epnum != 0 { boundary = wsub(wmul(epnum, fl_epoch), 1); }
        let extra = fl_field(boundary, bufaddr(fls_q_extra));
        let xn = fl_len(extra);
        if xn >= 2 { let xs = fl_sp(extra, xn); if load8(xs) == '0' && load8(xs + 1) == 'x' { extra = wadd(extra, 2); } }
        if fl_text(1, bufaddr(fls_Kline)) != 0 || fl_text(1, extra) != 0 || fl_text(1, bufaddr(fls_nl)) != 0 { return fl_die(2); }
    }
    fl_floor = fl_used; return 0;
}
fn main() -> u64 {
    fl_init(); fl_poll_loop(); if fl_cleanup() != 0 { return 125; } return 0;
}
