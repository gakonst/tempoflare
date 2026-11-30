// Tool boundary reuses witness_fix/process.tl verbatim: bounded captures,
// per-child process group, deadline, group kill and reap, unchanged envp.
var fb_rpc: u64;
var fb_request: u64;
var fb_request_n: u64;
var fb_parse_root: u64;
var fb_env_exe: [u8; 13] = "/usr/bin/env";
var fb_curl_exe: [u8; 5] = "curl";
var fb_sleep_exe: [u8; 6] = "sleep";
var fb_two: [u8; 2] = "2";
var fb_sf: [u8; 4] = "-sf";
var fb_m: [u8; 3] = "-m";
var fb_60: [u8; 3] = "60";
var fb_120: [u8; 4] = "120";
var fb_X: [u8; 3] = "-X";
var fb_POST: [u8; 5] = "POST";
var fb_H: [u8; 3] = "-H";
var fb_type: [u8; 31] = "content-type: application/json";
var fb_data: [u8; 7] = "--data";
var fb_empty: [u8; 1];
fn fb_parse(batch: u64) -> u64 {
    let count = j_count; let i = 0;
    if fb_cache == 0 { return wf_die(1); }
    while i < count && i < J_NODE_CAP fuel J_NODE_CAP { store64(fb_cache + i * 8, 0); i = i + 1; }
    j_count = 1; j_kpos = 0; j_sp = 0;
    let data = wf_capture; let size = wf_captured;
    if data == 0 || data >= 140737488355328 || size >= WF_CAP { return wf_die(1); }
    js_in = data; j_in = data; js_len = size; fb_parse_root = j_parse();
    if batch != 0 {
        if j_kind(fb_parse_root) != JNode.Arr { return wf_die(1); }
        i = 0; let m = j_len(fb_parse_root);
        if m > J_STEPS { return wf_die(1); }
        while i < m fuel J_STEPS {
            let result = fb_getn(j_at(fb_parse_root, i), bufaddr(fb_k_result), 6);
            if result == 0 || j_kind(result) == JNode.Null { return wf_die(1); }
            i = i + 1;
        }
    }
    return 0;
}
fn fb_curl(seconds: u64) -> u64 {
    wf_cmd(bufaddr(fb_env_exe)); wf_av[1] = bufaddr(fb_curl_exe); wf_av[2] = bufaddr(fb_sf);
    wf_av[3] = bufaddr(fb_m); wf_av[4] = bufaddr(fb_120);
    if seconds == 60 { wf_av[4] = bufaddr(fb_60); }
    wf_av[5] = bufaddr(fb_X); wf_av[6] = bufaddr(fb_POST);
    wf_av[7] = bufaddr(fb_H); wf_av[8] = bufaddr(fb_type);
    wf_av[9] = bufaddr(fb_data); wf_av[10] = fb_request; wf_av[11] = fb_rpc;
    wf_run(bufaddr(fb_empty), 0, seconds * 1000 + 1000); return wf_status;
}
fn fb_post() -> u64 {
    let tries = 0;
    while tries < 60 fuel 60 {
        if fb_curl(120) == 0 {
            // Bad JSON and null/per-call results are retryable, like jq -e.
            let pid = wf_parse_fork();
            if pid == 0 { fb_parse(1); rt_fatal(0); }
            if wf_schema_wait(pid) == 0 { fb_parse(1); fb_root = fb_parse_root; return 0; }
        }
        tries = tries + 1;
        if tries < 60 {
            wf_cmd(bufaddr(fb_env_exe)); wf_av[1] = bufaddr(fb_sleep_exe); wf_av[2] = bufaddr(fb_two);
            wf_run(bufaddr(fb_empty), 0, 3000); if wf_status != 0 { return wf_die(1); }
        }
    }
    return wf_die(1);
}
