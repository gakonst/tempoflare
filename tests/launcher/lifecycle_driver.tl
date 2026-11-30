@legacy;
// UNEXECUTED native test driver, assembled with the REAL launcher/linux.tl.
// No syscall replacement/model: tests exercise production lp_* functions.
// argv: mode private-directory absolute-python this-harness.py fake-age closed-mask cancel-signal
var lc_startfile: [u8; 16] = "/start";
var lc_pidfile: [u8; 24] = "/driver.pid";
var lc_lostfile: [u8; 24] = "/lost.pid";
var lc_output: [u8; 16] = "/output";
var lc_empty: [u8; 32] = "LP_LIFECYCLE_EMPTY";
var lc_absent: [u8; 32] = "LP_LIFECYCLE_ABSENT";
var lc_value: [u8; 32] = "LP_LIFECYCLE_VALUE";
var lc_literal: [u8; 32] = "literal ; $x";
var lc_default: [u8; 16] = "default";
var lc_secret: [u8; 48] = "lp-fixture-ONLY-never-log-74919";
var lc_helper: [u8; 16] = "--helper";
var lc_env: [u8; 16] = "env";
var lc_exit: [u8; 16] = "wait-exit";
var lc_group: [u8; 16] = "wait-group";
var lc_cancel: [u8; 16] = "wait-cancel";
var lc_timeout: [u8; 16] = "wait-timeout";
var lc_echild: [u8; 16] = "echild";
var lc_age_echild: [u8; 16] = "age-echild";
var lc_writes: [u8; 16] = "short-writes";
var lc_age_empty: [u8; 16] = "age-empty";
var lc_age_cancel: [u8; 16] = "age-cancel";
var lc_age_precancel: [u8; 24] = "age-pre-cancel";
var lc_root: u64;
var lc_data: [u8; LP_CAP];
fn lc_record(path: u64, pid: u64) -> u64 {
    let fd = sys_open(lp_cat(lc_root, path), 524481, 384);
    if lp_bad(fd) { return 1; }
    let r = lp_text(fd, lp_dec(pid));
    if sys_close(fd) != 0 { return 1; }
    return r;
}
fn lc_closed() -> u64 {
    if lpa_pid != 0 || lpa_group != 0 || lpa_master != U64_ALL || lpa_ctl != U64_ALL || lpa_childctl != U64_ALL { return 0; }
    let i = 0;
    while i <= 31 fuel 32 { if lpa_line[i] != 0 { return 0; } i = i + 1; }
    return 1;
}
fn lc_spawn(mode: u64) -> u64 {
    lp_args(); lp_arg(sys_argv(3)); lp_arg(sys_argv(4));
    lp_arg(bufaddr(lc_helper)); lp_arg(mode); lp_arg(lc_root);
    return lp_spawn(U64_ALL, U64_ALL, U64_ALL);
}
fn lc_short_writes() -> u64 {
    // Real production send function, genuine kernel short write/EAGAIN.
    // This is a nonblocking socket control, NOT evidence for PTY line limits.
    if syscall6(53, 1, 526337, 0, bufaddr(lpa_pair), 0, 0) != 0 { return 40; }
    let pair = load64(bufaddr(lpa_pair));
    lpa_master = pair & 4294967295; lpa_childctl = pair >> 32;
    let i = 0;
    while i < LP_CAP fuel LP_CAP { lpa_line[i] = i % 251; i = i + 1; }
    lpa_sent = 0;
    if lp_age_send(0) != 1 || lp_age_send(LP_CAP + 1) != 1 { lp_age_cleanup(); return 41; }
    if lp_age_send(LP_CAP) != 0 || lpa_sent == 0 || lpa_sent >= LP_CAP { lp_age_cleanup(); return 42; }
    let stalled = 0; let turns = 0;
    while turns < 1024 fuel 1024 {
        let before = lpa_sent;
        if lp_age_send(LP_CAP) != 0 { lp_age_cleanup(); return 43; }
        if lpa_sent == before { stalled = 1; break; }
        turns = turns + 1;
    }
    if stalled == 0 { lp_age_cleanup(); return 44; }
    let received = 0; let start = lp_age_now(); turns = 0;
    while received < LP_CAP && turns < 65536 fuel 65536 {
        let now = lp_age_now();
        if now == U64_ALL || now < start || now - start > 3000 { lp_age_cleanup(); return 45; }
        let r = syscall6(0, lpa_childctl, bufaddr(lc_data), 65536, 0, 0, 0);
        if r != LP_EINTR && r != wsub(0, 11) {
            if lp_bad(r) || r == 0 || r > LP_CAP - received { lp_age_cleanup(); return 46; }
            i = 0;
            while i < r fuel 65536 {
                if lc_data[i] != (received + i) % 251 { lp_age_cleanup(); return 47; }
                i = i + 1;
            }
            received = received + r;
        }
        if lp_age_send(LP_CAP) != 0 { lp_age_cleanup(); return 48; }
        turns = turns + 1;
    }
    let ok = received == LP_CAP && lpa_sent == LP_CAP;
    if lp_age_cleanup() != 0 { return 49; }
    i = 0;
    while i < LP_CAP fuel LP_CAP { lpa_line[i] = 0; i = i + 1; }
    if ok == 0 || lc_closed() == 0 { return 50; }
    return 0;
}
fn main() -> u64 {
    let mode = sys_argv(1); lc_root = sys_argv(2);
    let closed = lp_decimal(sys_argv(6)); let d = 0;
    while d < 3 fuel 3 {
        if (closed & (1 << d)) != 0 && syscall6(72, d, 1, 0, 0, 0, 0) != wsub(0, 9) { return 8; }
        d = d + 1;
    }
    if lp_len(lc_root) == 0 || lp_init_env() != 0 || lp_signals() != 0 { return 1; }
    if lc_record(bufaddr(lc_pidfile), syscall6(39, 0, 0, 0, 0, 0, 0)) != 0 { return 2; }
    let spins = 0;
    while lp_exists(lp_cat(lc_root, bufaddr(lc_startfile))) == 0 && spins < 300 fuel 300 { lp_sleep(10); spins = spins + 1; }
    if spins == 300 { return 7; }
    if lp_get(bufaddr(lc_absent)) != 0 { return 3; }
    let empty = lp_get(bufaddr(lc_empty));
    if empty == 0 || lp_len(empty) != 0 || lp_eq(lp_get(bufaddr(lc_value)), bufaddr(lc_literal)) == 0 { return 4; }
    if lp_eq(lp_default(bufaddr(lc_empty), bufaddr(lc_default)), bufaddr(lc_default)) == 0 { return 5; }
    lp_assign(bufaddr(lc_absent), bufaddr(lc_default));
    lp_assign(bufaddr(lc_empty), bufaddr(lc_literal));
    if lp_get(bufaddr(lc_absent)) != 0 || lp_eq(lp_get(bufaddr(lc_empty)), bufaddr(lc_literal)) == 0 { return 6; }
    // Restore exported empty; helper checks the exact inherited distinction.
    lp_set(bufaddr(lc_empty), bufaddr(lp_empty));
    if lp_eq(mode, bufaddr(lc_writes)) { return lc_short_writes(); }
    if lp_eq(mode, bufaddr(lc_env)) || lp_eq(mode, bufaddr(lc_exit)) || lp_eq(mode, bufaddr(lc_group)) || lp_eq(mode, bufaddr(lc_cancel)) || lp_eq(mode, bufaddr(lc_timeout)) || lp_eq(mode, bufaddr(lc_echild)) || lp_eq(mode, bufaddr(lc_age_echild)) {
        let pid = lc_spawn(mode);
        if lp_bad(pid) { return 10; }
        if lp_eq(mode, bufaddr(lc_echild)) || lp_eq(mode, bufaddr(lc_age_echild)) {
            if lc_record(bufaddr(lc_lostfile), pid) != 0 || lp_observe(pid, 1) != 1 { lp_stop_all(); return 11; }
            // A genuine competing wait4 loses ownership. The external tracer
            // independently requires NO kill syscall after the ECHILD event.
            if syscall6(61, pid, bufaddr(lp_stat), 0, 0, 0, 0) != pid { lp_stop_all(); return 12; }
            if lp_eq(mode, bufaddr(lc_echild)) {
                if lp_observe(pid, 0) != 2 || lp_child_index(pid) != U64_ALL { return 13; }
                if lp_kill(pid, 9) != 1 || lp_stop(pid) != 1 { return 14; }
            } else {
                // Intentional lost-owner state for the PTY adapter, using a
                // real reaped child rather than mocking waitid or kill.
                let slot = lp_child_index(pid);
                if slot == U64_ALL { return 26; }
                lp_children[slot] = 0; lp_groups[slot] = 0;
                lpa_pid = pid; lpa_group = 1;
                if lp_age_observe() != 2 || lpa_pid != 0 || lpa_group != 0 { return 15; }
                if lp_age_kill(9) != 1 || lp_age_cleanup() != 0 { return 16; }
            }
            return 0;
        }
        let timeout = 7000;
        if lp_eq(mode, bufaddr(lc_timeout)) { timeout = 1000; }
        let st = lp_wait(pid, timeout);
        if lp_child_index(pid) != U64_ALL { lp_stop_all(); return 17; }
        if lp_eq(mode, bufaddr(lc_cancel)) { if st != 128 + lp_cancel || lp_cancel != lp_decimal(sys_argv(7)) { return 18; } }
        else if lp_eq(mode, bufaddr(lc_timeout)) { if st != 124 { return 19; } }
        else if st != 37 { return 20; }
        return 0;
    }
    let output = lp_cat(lc_root, bufaddr(lc_output));
    if lp_exists(output) { return 21; }
    if lp_eq(mode, bufaddr(lc_age_precancel)) { lp_cancel = 15; }
    let start = lp_age_now();
    let st = lp_age(sys_argv(5), mode, output, bufaddr(lc_secret), lp_len(bufaddr(lc_secret)));
    if lc_closed() == 0 { return 22; }
    if lp_eq(mode, bufaddr(lc_age_cancel)) || lp_eq(mode, bufaddr(lc_age_precancel)) {
        if st == 0 || lp_cancel != lp_decimal(sys_argv(7)) || lp_age_now() - start > 7000 { return 23; }
    } else if lp_eq(mode, bufaddr(lc_age_empty)) {
        if st == 0 || lp_age_now() - start < 14500 { return 24; }
    } else if st != 0 { return 25; }
    return 0;
}
