var fw_idkey: [u8; 3] = "id";
var fw_resultkey: [u8; 7] = "result";
var fw_account: [u8; 13] = "accountProof";
var fw_storage: [u8; 13] = "storageProof";
var fw_proof: [u8; 6] = "proof";
var fw_prefix: [u8; 23] = "{\"jsonrpc\":\"2.0\",\"id\":";
var fw_method: [u8; 37] = ",\"method\":\"eth_getProof\",\"params\":[\"";
var fw_qarray: [u8; 4] = "\",[";
var fw_qhex: [u8; 4] = "\"0x";
var fw_parent: [u8; 6] = "],\"0x";
var fw_close: [u8; 4] = "\"]}";
var fw_silent: [u8; 4] = "-sf";
var fw_time: [u8; 3] = "-m";
var fw_seconds: [u8; 4] = "120";
var fw_x: [u8; 3] = "-X";
var fw_post: [u8; 5] = "POST";
var fw_h: [u8; 3] = "-H";
var fw_content: [u8; 31] = "content-type: application/json";
var fw_data: [u8; 14] = "--data-binary";
var fw_stdin: [u8; 3] = "@-";
var fw_url: [u8; 6] = "--url";
var fw_curl: u64;
var fw_rpc: u64;
var fw_responses: [u64; WF_ITEMS];
var fw_response_ids: [u64; WF_ITEMS];
// json.tl nodes retain RAW strings. Decode through its checked lexer,
// then implement jq object semantics: decoded keys, LAST duplicate wins.
fn fw_decoded(s: u64) -> u64 {
    if j_kind(s) != JNode.Str { wf_die(1); }
    let start = j_start(s); let len = j_len(s);
    if start > JS_CAP || len > JS_CAP { wf_die(1); }
    let end = start + len;
    if end > JS_CAP { wf_die(1); }
    js_s = start; js_e = end; return js_str_decode();
}
// String node s decodes to exactly the n bytes at p.
@span(p, n) fn fw_text_eq(s: u64, p: u64, n: u64) -> u64 {
    if j_kind(s) != JNode.Str { return 0; }
    let d = fw_decoded(s); if d != n || n > WF_CAP { return 0; }
    return wfb_equal(js_sb(), p, n);
}
// Object o's value for the key of the n bytes at k (the last duplicate wins).
@span(k, n) fn fw_get(o: u64, k: u64, n: u64) -> u64 {
    if j_kind(o) != JNode.Obj { return 0; } let i = j_len(o);
    if i > WF_SLOTS { wf_die(1); }
    while i > 0 fuel WF_SLOTS {
        i = i - 1;
        // j_len of an object is at most J_STACK_CAP; retain that call fact.
        if i >= J_STACK_CAP { return 0; }
        if fw_text_eq(j_key(o, i), k, n) { return j_val(o, i); }
    }
    return 0;
}
var fw_id_value: [u8; 8];
fn fw_id(r: u64, lo: u64) -> u64 {
    if r >= fw_rn || r >= WF_ITEMS || lo > r { wf_die(2); }
    if fwp_request_id(fw_rb[r], r - lo, bufaddr(fw_id_value)) != 0 { wf_die(2); }
    return load64(bufaddr(fw_id_value));
}
fn fw_json(lo: u64, hi: u64) -> u64 {
    wf_n = 0; wf_c('['); let r = lo;
    while r < hi && r < WF_ITEMS fuel WF_ITEMS {
        if r > lo { wf_c(','); } wf_bytes(bufaddr(fw_prefix), 22); wf_num(fw_id(r, lo), 10);
        wf_bytes(bufaddr(fw_method), 36); wf_text(fw_ra[r]); wf_bytes(bufaddr(fw_qarray), 3);
        let s = 0; let comma = 0;
        while s < fw_sn && s < WF_SLOTS fuel WF_SLOTS {
            if fw_sr[s] == r {
                if comma { wf_c(','); } comma = 1;
                wf_bytes(bufaddr(fw_qhex), 3); wf_text(fw_ss[s]); wf_c(34);
            } s = s + 1;
        }
        let block = fw_rb[r]; if block == 0 { wf_die(2); }
        wf_bytes(bufaddr(fw_parent), 5); wf_num(block - 1, 16); wf_bytes(bufaddr(fw_close), 3); r = r + 1;
    }
    if r < hi { wf_die(3); }
    wf_c(']'); return wf_save();
}
fn fw_batches() -> u64 {
    let lo = 0; let batch = fw_batch; let it = 0;
    if batch == 0 || batch > 1000 { wf_die(2); }
    while lo < fw_rn && it < FW_BATCHES fuel FW_BATCHES {
        it = it + 1;
        if fw_bn >= FW_BATCHES { wf_die(3); }
        let hi = lo + batch; if hi > fw_rn { hi = fw_rn; }
        fw_lo[fw_bn] = lo; fw_hi[fw_bn] = hi;
        fw_request[fw_bn] = fw_json(lo, hi); fw_length[fw_bn] = wf_n;
        fw_bn = fw_bn + 1; lo = hi;
    }
    return 0;
}
fn fw_curl_cmd() -> u64 {
    fw_cmd(fw_curl); fw_av[1] = bufaddr(fw_silent);
    fw_av[2] = bufaddr(fw_time); fw_av[3] = bufaddr(fw_seconds);
    fw_av[4] = bufaddr(fw_x); fw_av[5] = bufaddr(fw_post);
    fw_av[6] = bufaddr(fw_h); fw_av[7] = bufaddr(fw_content);
    fw_av[8] = bufaddr(fw_data); fw_av[9] = bufaddr(fw_stdin);
    fw_av[10] = bufaddr(fw_url); fw_av[11] = fw_rpc; return 0;
}
fn fw_object(o: u64) -> u64 {
    if j_kind(o) != JNode.Obj || j_len(o) > WF_SLOTS { wf_die(1); }
    return 0;
}
fn fw_nodes(a: u64, block: u64, emit: u64) -> u64 {
    let m = j_len(a);
    if j_kind(a) != JNode.Arr || m > WF_SLOTS { wf_die(1); }
    let i = 0;
    while i < m fuel WF_SLOTS {
        let s = j_at(a, i); if j_kind(s) != JNode.Str { wf_die(1); }
        let n = fw_decoded(s); let p = js_sb();
        if n > WF_CAP || n < 4 || n % 2 != 0 || load8(p) != '0' || load8(p + 1) != 'x' { wf_die(1); }
        let k = 2;
        while k < n fuel WF_CAP {
            if wfb_digit(load8(p + k)) >= 16 { wf_die(1); } k = k + 1;
        }
        if emit { fw_node(block, wf_dup(p, n)); } i = i + 1;
    }
    return 0;
}
// The shared lexer accepts JSON number grammar; j_num intentionally does
// not accept exponents/fractions. Read its raw node extent locally instead.
fn fw_response_id(node: u64) -> u64 {
    if j_kind(node) != JNode.Num { wf_die(1); }
    let start = j_start(node); let end = span_ld64(j_node(node), 4, 2);
    if start > end || end > js_len { wf_die(1); }
    let len = end - start;
    if len > WF_CAP { wf_die(1); }
    if fwp_numeric_id(j_sptr(node, 0, len), len, bufaddr(fw_id_value)) != 0 { wf_die(1); }
    return load64(bufaddr(fw_id_value));
}
fn fw_schema(data: u64, size: u64, b: u64, emit: u64) -> u64 {
    j_count = 1; j_kpos = 0; j_sp = 0; j_nk = 0;
    if data == 0 || data >= 140737488355328 || size >= WF_CAP { wf_die(1); }
    // Each capture really is JS_CAP bytes; no invented span for JSON lexer.
    js_in = data; j_in = data; js_len = size; let root = j_parse();
    if j_kind(root) != JNode.Arr || j_len(root) > WF_ITEMS { wf_die(1); }
    // Match the shell oracle: it does not enforce response cardinality,
    // request membership, unique IDs, jsonrpc or absent error. Duplicate
    // IDs retain response order under sort_by(.id). Validate the supported
    // proof shape, but do not silently strengthen its association policy.
    let count = j_len(root); let i = 0;
    while i < count && i < WF_ITEMS fuel WF_ITEMS {
        let o = j_at(root, i); fw_object(o);
        let id = fw_response_id(fw_get(o, bufaddr(fw_idkey), 2));
        let result = fw_get(o, bufaddr(fw_resultkey), 6); fw_object(result);
        if fwp_insert_response(fw_response_ids, fw_responses, WF_ITEMS, i, id, result) != 0 { wf_die(1); }
        i = i + 1;
    }
    i = 0;
    while i < count && i < WF_ITEMS fuel WF_ITEMS {
        let block = fw_response_ids[i] / 1000; let result = fw_responses[i];
        fw_nodes(fw_get(result, bufaddr(fw_account), 12), block, emit);
        let storage = fw_get(result, bufaddr(fw_storage), 12);
        let m = j_len(storage);
        if j_kind(storage) != JNode.Arr || m > WF_SLOTS { wf_die(1); }
        let s = 0;
        while s < m fuel WF_SLOTS {
            let o = j_at(storage, s); fw_object(o); fw_nodes(fw_get(o, bufaddr(fw_proof), 5), block, emit);
            s = s + 1;
        }
        i = i + 1;
    }
    return 0;
}
