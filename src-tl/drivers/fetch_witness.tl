// Binary: fetch_witness ROOT RPC FIRST COUNT [test/control options].
// Canonical bootstrap supplies ROOT; normal script API stays RPC FIRST COUNT.
// This is an unproved OS/argv/JSON adapter, NOT a trusted policy boundary.
var fw_envfile: [u8; 19] = "/proc/self/environ";
var fw_batchkey: [u8; 13] = "PROOF_BATCH=";
var fw_jobskey: [u8; 12] = "PROOF_JOBS=";
var fw_prekey: [u8; 5] = "PRE=";
var fw_fromkey: [u8; 6] = "FROM=";
var fw_pre: [u8; 6] = "PRE=1";
var fw_from: [u8; 7] = "FROM=1";
var fw_shell: [u8; 8] = "/bin/sh";
var fw_curl_default: [u8; 5] = "curl";
var fw_pathkey: [u8; 6] = "PATH=";
var fw_path_default: [u8; 61] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
var fw_path: u64;
var fw_fetch_suffix: [u8; 22] = "/src-tl/node/fetch.sh";
var fw_opt_curl: [u8; 7] = "--curl";
var fw_opt_fetch: [u8; 8] = "--fetch";
var fw_opt_attempts: [u8; 11] = "--attempts";
var fw_opt_retry: [u8; 11] = "--retry-ms";
var fw_opt_child: [u8; 11] = "--child-ms";
var fw_fetch: u64;
var fw_first: u64;
var fw_count: u64;
var fw_parser_pid: u64;
var fw_cleanup_bad: u64;
// The little-endian word v at byte off of the cap-byte table t.
@span(t, cap) fn fw_put64(t: u64, cap: u64, off: u64, v: u64) -> u64 {
    if cap < 8 || off > cap - 8 { return wf_die(2); }
    let k = 0;
    while k < 8 fuel 8 {
        let i = off + k;
        if i >= cap { return wf_die(2); }
        span_st8(t, cap, i, (v >> (k * 8)) & 255);
        k = k + 1;
    }
    return 0;
}
// The environment entries of the n bytes at p into the child tables: every
// entry into fw_envp, all but PRE and FROM (then PRE=1 FROM=1) into
// fw_fetch_env; PATH, PROOF_BATCH and PROOF_JOBS read on the way.
@span(p, n) @pre(n < WF_CAP) fn fw_envtab(p: u64, n: u64) -> u64 {
    let cap = (n + 3) * 8;
    let te = rt_alloc(cap); let tf = rt_alloc(cap);
    fw_envp = te; fw_fetch_env = tf;
    let i = 0; let e = 0; let f = 0;
    while i < n && e < WF_CAP fuel WF_CAP {
        let start = i;
        while i < n && span_ld8(p, n, i) != 0 fuel WF_CAP { i = i + 1; }
        if i >= n || i < start { return wf_die(2); }
        let len = i - start;
        let at = wadd(p, start);
        fw_put64(te, cap, e * 8, at); e = e + 1;
        if len >= 5 && wfb_equal_at(p, n, start, bufaddr(fw_pathkey), 5) { fw_path = wf_dupm(wadd(at, 5), len - 5); }
        let pre = wfb_equal_at(p, n, start, bufaddr(fw_prekey), 4);
        let from = wfb_equal_at(p, n, start, bufaddr(fw_fromkey), 5);
        if len < 4 { pre = 0; } if len < 5 { from = 0; }
        if f >= WF_CAP { return wf_die(2); }
        if pre == 0 && from == 0 { fw_put64(tf, cap, f * 8, at); f = f + 1; }
        if len > 12 && wfb_equal_at(p, n, start, bufaddr(fw_batchkey), 12) { fw_batch = wf_decimal(wf_dupm(wadd(at, 12), len - 12)); }
        if len > 11 && wfb_equal_at(p, n, start, bufaddr(fw_jobskey), 11) { fw_jobs = wf_decimal(wf_dupm(wadd(at, 11), len - 11)); }
        i = i + 1;
    }
    if f >= WF_CAP { return wf_die(2); }
    fw_put64(tf, cap, f * 8, bufaddr(fw_pre)); fw_put64(tf, cap, (f + 1) * 8, bufaddr(fw_from));
    return 0;
}
fn fw_environment() -> u64 {
    fw_path = wf_dup(bufaddr(fw_path_default), 60);
    wf_env_data = rt_alloc(WF_ENV_MAP);
    let q = wf_mem(wf_env_data, WF_CAP);
    let n = sys_read_file(bufaddr(fw_envfile), q, WF_CAP);
    if n == U64_ALL || n >= WF_CAP { wf_die(2); return 0; }
    let p = wf_mem(wf_env_data, n);
    return fw_envtab(p, n);
}
// The first byte of the region string p (0 when it is empty).
fn fw_first_byte(p: u64) -> u64 {
    if wf_strlen(p) == 0 { return 0; }
    return span_ld8(wf_mem(p, 1), 1, 0);
}
fn fw_fetch_base() -> u64 {
    fw_cmd(wf_dup(bufaddr(fw_shell), 7)); fw_av[1] = fw_fetch; fw_av[2] = fw_rpc;
    fw_av[3] = fw_first; fw_av[4] = fw_count;
    wf_capture = rt_alloc(WF_CAPTURE_MAP); fw_capture[0] = wf_capture;
    // Only this serial phase owns all adopted children; proof jobs stay grouped.
    fw_base_active = 1;
    let nb = 0;
    let none = wf_mem(wf_buf, nb);
    fw_spawn(0, none, nb, fw_fetch_env, 300000);
    let it = 0;
    while it < 100000000 fuel 100000000 {
        if fw_step(0) != 0 { break; } fw_pause(1); it = it + 1;
    }
    let c = fw_unpark(0); if c == 0 { fw_abort(4); }
    let status = fw_finish(0, c); fw_base_active = 0;
    if status != 0 || fw_bad[0] != 0 || fw_cleanup_bad != 0 || it == 100000000 { fw_abort(1); }
    fw_base = wf_dupm(fw_capture[0], fw_captured[0]); fw_base_n = fw_captured[0]; fw_capture[0] = 0;
    return 0;
}
// The arguments and environment, before any child starts: its exits need
// no drain (main reaches the job table through fw_schedule, so an exit of
// main's own is fw_abort's: docs/TYPESTATE.md, Parking).
fn fw_args() -> u64 {
    if argc() < 5 || argc() > 15 { wf_die(2); }
    wf_text_init(); j_init();
    fw_batch = 40; fw_jobs = 4; fw_attempts = 60; fw_retry_ms = 2000; fw_child_ms = 121000;
    fw_environment();
    let root = wf_arg(1); if fw_first_byte(root) != '/' { wf_die(2); }
    wf_n = 0; wf_text(root); wf_bytes(bufaddr(fw_fetch_suffix), 21); fw_fetch = wf_save();
    fw_rpc = wf_arg(2); fw_first = wf_arg(3); fw_count = wf_arg(4);
    if wf_strlen(fw_rpc) == 0 || wf_decimal(fw_count) == 0 { wf_die(2); }
    fw_curl = wf_dup(bufaddr(fw_curl_default), 4); let i = 5; let k = 0;
    while i < argc() && k < 10 fuel 10 {
        k = k + 1;
        let a = wf_arg(i); i = i + 1; if i >= argc() { wf_die(2); } let v = wf_arg(i);
        if wf_eqn(a, bufaddr(fw_opt_curl), 6) { fw_curl = v; }
        else if wf_eqn(a, bufaddr(fw_opt_fetch), 7) { fw_fetch = v; }
        else if wf_eqn(a, bufaddr(fw_opt_attempts), 10) { fw_attempts = wf_decimal(v); }
        else if wf_eqn(a, bufaddr(fw_opt_retry), 10) { fw_retry_ms = wf_decimal(v); }
        else if wf_eqn(a, bufaddr(fw_opt_child), 10) { fw_child_ms = wf_decimal(v); }
        else { wf_die(2); } i = i + 1;
    }
    if fw_batch == 0 || fw_batch > 1000 || fw_jobs == 0 || fw_jobs > FW_JOBS || fw_attempts == 0 || fw_attempts > 60 || fw_retry_ms > 2000 || fw_child_ms == 0 || fw_child_ms > 121000 { wf_die(2); }
    if fw_first_byte(fw_fetch) != '/' || wf_strlen(fw_curl) == 0 { wf_die(2); }
    return 0;
}
fn main() -> u64 {
    fw_args();
    fw_process_init(); fw_fetch_base(); fw_plan(); fw_batches();
    let b = 0;
    while b < fw_bn fuel FW_BATCHES { fw_result[b] = rt_mmap(JS_CAP); b = b + 1; }
    fw_schedule();
    // Every external child is quiescent before parent JSON parsing/output.
    b = 0;
    while b < fw_bn fuel FW_BATCHES {
        fw_cancel(); fw_schema(fw_result[b], fw_size[b], b, 1);
        wf_sys(28, fw_result[b], JS_CAP, 4, 0); b = b + 1;
    }
    let status = fw_output(); fw_cancel(); if status != 0 { return 1; } return 0;
}
