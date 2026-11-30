var wf_child_ms: [u8; 11] = "--child-ms";
var wf_s0_fetch_witness_fix: [u8; 19] = "/proc/self/environ";
var wf_s1_fetch_witness_fix: [u8; 7] = "EPOCH=";
var wf_s2_fetch_witness_fix: [u8; 13] = "PROOF_BATCH=";
var wf_s3_fetch_witness_fix: [u8; 14] = "/usr/bin/curl";
var wf_s4_fetch_witness_fix: [u8; 3] = "--";
var wf_s5_fetch_witness_fix: [u8; 8] = "--epoch";
var wf_s6_fetch_witness_fix: [u8; 8] = "--batch";
var wf_s7_fetch_witness_fix: [u8; 11] = "--attempts";
var wf_s8_fetch_witness_fix: [u8; 11] = "--retry-ms";
var wf_s9_fetch_witness_fix: [u8; 7] = "--curl";

// Witness algorithm behind node/fetch_witness_fix.sh; canonical input list: witness_fix/sources.list.
// Usage: fetch_witness_fix RPC STATE_BIN GRIND_BIN [options] -- VECTORS...
// Options --epoch N --batch N --curl ABS_PATH --attempts N --retry-ms N.
// EPOCH and PROOF_BATCH environment defaults retain shell compatibility.
// No shell, jq, awk, numeric JSON roundtrip, or executable text generation.
var wf_epoch: u64;
var wf_defaults: [u8; 16];
fn wf_environment() -> u64 {
    // This program never mutates its environment. /proc/self/environ is the
    // complete inherited exec-time byte sequence, not a filtered key map.
    // Linux x86_64 exec environments fit below this explicit 8 MiB bound;
    // sys_read_file rejects the cap instead of silently dropping entries.
    wf_env_data = rt_alloc(WF_ENV_MAP);
    let q = wf_mem(wf_env_data, WF_CAP);
    let n = sys_read_file(bufaddr(wf_s0_fetch_witness_fix), q, WF_CAP);
    if n == U64_ALL || n >= WF_CAP { wf_die(2); return 0; }
    wf_env_bytes = n;
    // At most n entries, including any empty entries; wfp_environment
    // stores the final NULL pointer even when the environment is empty.
    let cap = (n + 1) * 8;
    let envp = rt_alloc(cap); wf_envp = envp;
    span_st64(bufaddr(wf_defaults), 2, 0, wf_epoch);
    span_st64(bufaddr(wf_defaults), 2, 1, wf_batch);
    if wfp_environment(wf_mem(wf_env_data, n), n, envp, cap, bufaddr(wf_defaults)) != 0 { wf_die(2); }
    wf_epoch = span_ld64(bufaddr(wf_defaults), 2, 0);
    wf_batch = span_ld64(bufaddr(wf_defaults), 2, 1);
    // Keep the raw byte mapping alive through every child exec. Only this
    // pointer table is written; values are never printed or written to disk.
    return 0;
}
// The first byte of the heap string p (0 when it is empty).
fn wf_first(p: u64) -> u64 {
    if wf_strlen(p) == 0 { return 0; }
    return span_ld8(wf_mem(p, 1), 1, 0);
}
fn main() -> u64 {
    let n = argc();
    if n < 4 { wf_die(2); }
    wf_text_init(); wf_capture = rt_alloc(WF_CAPTURE_MAP);
    j_init(); wf_epoch = 21600; wf_batch = 40; wf_attempts = 60; wf_retry_ms = 2000; wf_timeout = 300000;
    wf_environment();
    wf_rpc = wf_arg(1); wf_state = wf_arg(2); wf_grind = wf_arg(3);
    if wf_strlen(wf_rpc) == 0 || wf_first(wf_state) != '/' || wf_first(wf_grind) != '/' { wf_die(2); }
    wf_curl = wf_dup(bufaddr(wf_s3_fetch_witness_fix), 13);
    let i = 4;
    let k = 0;
    while i < n && i < 64 && k < 64 fuel 64 {
        k = k + 1;
        let a = wf_arg(i); if wf_strlen(a) == 0 { break; }
        if wf_eqn(a, bufaddr(wf_s4_fetch_witness_fix), 2) { i = i + 1; break; }
        if wf_eqn(a, bufaddr(wf_s5_fetch_witness_fix), 7) { i = i + 1; if i >= n { wf_die(2); } wf_epoch = wf_decimal(wf_arg(i)); }
        else if wf_eqn(a, bufaddr(wf_s6_fetch_witness_fix), 7) { i = i + 1; if i >= n { wf_die(2); } wf_batch = wf_decimal(wf_arg(i)); }
        else if wf_eqn(a, bufaddr(wf_s7_fetch_witness_fix), 10) { i = i + 1; if i >= n { wf_die(2); } wf_attempts = wf_decimal(wf_arg(i)); }
        else if wf_eqn(a, bufaddr(wf_s8_fetch_witness_fix), 10) { i = i + 1; if i >= n { wf_die(2); } wf_retry_ms = wf_decimal(wf_arg(i)); }
        else if wf_eqn(a, bufaddr(wf_child_ms), 10) { i = i + 1; if i >= n { wf_die(2); } wf_timeout = wf_decimal(wf_arg(i)); }
        else if wf_eqn(a, bufaddr(wf_s9_fetch_witness_fix), 6) { i = i + 1; if i >= n { wf_die(2); } wf_curl = wf_arg(i); }
        else { break; }
        i = i + 1;
    }
    if wf_timeout == 0 || wf_timeout > 300000 || wf_epoch == 0 || wf_batch == 0 || wf_batch > WF_ITEMS || wf_attempts == 0 || wf_attempts > 60 || wf_retry_ms > 2000 || wf_first(wf_curl) != '/' { wf_die(2); }
    while i < n && i < 64 fuel 64 {
        let path = wf_arg(i); if wf_strlen(path) == 0 { break; }
        wf_load(path); i = i + 1;
    }
    if wf_fn == 0 || i == 64 { wf_die(2); }
    wf_initial(wf_epoch); wf_committee(); wf_collapse(); wf_commit();
    return 0;
}

