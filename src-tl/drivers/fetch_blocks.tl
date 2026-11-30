// Candidate fetch.sh implementation; production shell unchanged until gate.
// CLI/env deliberately identical: RPC FIRST COUNT [STRIDE], PRE FROM CHAIN REQ.
var fb_environ: [u8; 19] = "/proc/self/environ";
var fb_e_PRE: [u8; 5] = "PRE=";
var fb_e_FROM: [u8; 6] = "FROM=";
var fb_e_CHAIN: [u8; 7] = "CHAIN=";
var fb_e_REQ: [u8; 5] = "REQ=";
var fb_one: [u8; 2] = "1";
var fb_twenty: [u8; 3] = "20";
// Entry values are never rewritten or logged; first match mirrors exec env.
@span(name, keyn) @pre(keyn <= WF_CAP) fn fb_env(name: u64, keyn: u64, fallback: u64) -> u64 {
    let n = wf_env_bytes;
    if n >= WF_CAP { return wf_die(64); }
    let e = fb_mem(wf_env_data, n);
    let pos = 0; let entries = 0;
    while pos < n && entries < WF_CAP fuel WF_CAP {
        let start = pos;
        while pos < n && span_ld8(e, n, pos) != 0 fuel WF_CAP { pos = pos + 1; }
        if pos >= n { return wf_die(64); }
        if pos < start { return wf_die(64); }
        let size = pos - start;
        if size > keyn && wfb_equal_at(e, n, start, name, keyn) { return wadd(wadd(e, start), keyn); }
        pos = pos + 1; entries = entries + 1;
    }
    return fallback;
}
// The little-endian word v at byte off of the cap-byte table t.
@span(t, cap) fn fb_put64(t: u64, cap: u64, off: u64, v: u64) -> u64 {
    if cap < 8 || off > cap - 8 { return wf_die(64); }
    let k = 0;
    while k < 8 fuel 8 {
        let i = off + k;
        if i >= cap { return wf_die(64); }
        span_st8(t, cap, i, (v >> (k * 8)) & 255);
        k = k + 1;
    }
    return 0;
}
// The exec environment table: one pointer per NUL-terminated entry of the
// n bytes at p, then 0, in a fresh table (wf_envp).
@span(p, n) @pre(n < WF_CAP) fn fb_envtab(p: u64, n: u64) -> u64 {
    let cap = (n + 1) * 8;
    let t = rt_alloc(cap); wf_envp = t;
    let pos = 0; let entries = 0;
    while pos < n && entries < WF_CAP fuel WF_CAP {
        fb_put64(t, cap, entries * 8, wadd(p, pos)); entries = entries + 1;
        while pos < n && span_ld8(p, n, pos) != 0 fuel WF_CAP { pos = pos + 1; }
        if pos >= n { return wf_die(64); } pos = pos + 1;
    }
    fb_put64(t, cap, entries * 8, 0); return 0;
}
fn fb_environment() -> u64 {
    wf_env_data = rt_alloc(WF_ENV_MAP);
    let q = fb_mem(wf_env_data, WF_CAP);
    let n = sys_read_file(bufaddr(fb_environ), q, WF_CAP);
    if n == U64_ALL || n >= WF_CAP { return wf_die(64); }
    wf_env_bytes = n;
    let e = fb_mem(wf_env_data, n);
    return fb_envtab(e, n);
}
fn main() -> u64 {
    if argc() < 4 { return wf_die(64); }
    fb_text_init(); wf_capture = rt_alloc(WF_CAPTURE_MAP);
    j_init(); fb_environment();
    fb_rpc = sys_argv(1); let first = fb_shellnum(fb_arg(2)); let count = fb_decimal(fb_arg(3)); let stride = 1;
    if argc() >= 5 { stride = fb_shellnum(fb_arg(4)); }
    let full = fb_cmpn(fb_env(bufaddr(fb_e_FROM), 5, fb_dup(bufaddr(fb_zerodec), 1)), bufaddr(fb_one), 1, 0) == 0;
    let k = 2; if fb_cmpn(fb_env(bufaddr(fb_e_PRE), 4, fb_dup(bufaddr(fb_zerodec), 1)), bufaddr(fb_one), 1, 0) == 0 { k = 4; }
    let req = fb_decimal(fb_env(bufaddr(fb_e_REQ), 4, fb_dup(bufaddr(fb_twenty), 2)));
    // Finite resource contract; REQ=0 in the old shell never progresses.
    if req == 0 || req > FB_ITEMS / k || count > 9223372036854775807 { return wf_die(64); }
    if fb_cmpn(fb_env(bufaddr(fb_e_CHAIN), 6, fb_dup(bufaddr(fb_zerodec), 1)), bufaddr(fb_one), 1, 0) == 0 {
        fb_request = bufaddr(fb_req_chain); if fb_curl(60) != 0 { return wf_die(1); }
        fb_parse(0); fb_c('C'); fb_c(' '); fb_num(fb_quantity(fb_getn(fb_parse_root, bufaddr(fb_k_result), 6)), 10); fb_c(10); fb_flush();
    }
    let i = 0;
    let it = 0;
    while i < count && it < 9223372036854775807 fuel 9223372036854775807 {
        it = it + 1;
        // No retained per-block pointers cross the batch boundary.
        fb_used = 0; let left = count - i; let size = req; if left < req { size = left; }
        let hi = i + size; fb_batch(first, i, hi, stride, k, full); fb_post(); fb_emit(k); i = hi;
    }
    return 0;
}
