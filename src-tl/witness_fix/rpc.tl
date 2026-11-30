var wf_s0_rpc: [u8; 8] = "jsonrpc";
var wf_s1_rpc: [u8; 4] = "2.0";
var wf_s2_rpc: [u8; 3] = "id";
var wf_s3_rpc: [u8; 6] = "error";
var wf_s4_rpc: [u8; 7] = "result";
var wf_s5_rpc: [u8; 8] = "jsonrpc";
var wf_s6_rpc: [u8; 4] = "2.0";
var wf_s7_rpc: [u8; 3] = "id";
var wf_s8_rpc: [u8; 6] = "error";
var wf_s9_rpc: [u8; 7] = "result";
var wf_s10_rpc: [u8; 8] = "address";
var wf_s11_rpc: [u8; 13] = "accountProof";
var wf_s12_rpc: [u8; 13] = "storageProof";
var wf_s13_rpc: [u8; 4] = "key";
var wf_s14_rpc: [u8; 4] = "key";
var wf_s15_rpc: [u8; 4] = "key";
var wf_s16_rpc: [u8; 6] = "value";
var wf_s17_rpc: [u8; 6] = "proof";
var wf_s18_rpc: [u8; 9] = "--silent";
var wf_s19_rpc: [u8; 7] = "--fail";
var wf_s20_rpc: [u8; 11] = "--max-time";
var wf_s21_rpc: [u8; 4] = "300";
var wf_s22_rpc: [u8; 10] = "--request";
var wf_s23_rpc: [u8; 5] = "POST";
var wf_s24_rpc: [u8; 9] = "--header";
var wf_s25_rpc: [u8; 31] = "content-type: application/json";
var wf_s26_rpc: [u8; 14] = "--data-binary";
var wf_s27_rpc: [u8; 3] = "@-";
var wf_s28_rpc: [u8; 6] = "--url";
var wf_s29_rpc: [u8; 23] = "{\"jsonrpc\":\"2.0\",\"id\":";
var wf_s30_rpc: [u8; 37] = ",\"method\":\"eth_getProof\",\"params\":[\"";
var wf_s31_rpc: [u8; 4] = "\",[";
var wf_s32_rpc: [u8; 4] = "\"0x";
var wf_s33_rpc: [u8; 6] = "],\"0x";
var wf_s34_rpc: [u8; 4] = "\"]}";
var wf_s35_rpc: [u8; 111] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getStorageAt\",\"params\":[\"0xc077e00000000000000000000000000000000000\",\"0x";
var wf_s36_rpc: [u8; 6] = "\",\"0x";
var wf_s37_rpc: [u8; 4] = "\"]}";
var wf_s38_rpc: [u8; 7] = "result";

var wf_root: u64;
var wf_rpc: u64;
var wf_curl: u64;
var wf_batch: u64;
@capacity(WF_ITEMS, fatal) var wf_reqn: u64;
var wf_rb: [u64; WF_ITEMS];
var wf_ra: [u64; WF_ITEMS];
@capacity(WF_SLOTS, fatal) var wf_sn: u64;
var wf_sr: [u64; WF_SLOTS];
var wf_ss: [u64; WF_SLOTS];
var wf_response: [u64; WF_ITEMS];
var wf_method: u64; // 0 proofs, 1 storage
var wf_storage_slot: u64;
var wf_storage_block: u64;
var wf_storage_value: u64;
var wf_attempts: u64;
var wf_retry_ms: u64;
fn wf_jtext(s: u64) -> u64 {
    if j_kind(s) != JNode.Str { wf_die(1); }
    let n = j_len(s);
    return wf_dup(j_sptr(s, 0, n), n);
}
fn wf_unique(obj: u64) -> u64 {
    if j_kind(obj) != JNode.Obj { wf_die(1); }
    let m = j_len(obj);
    if m > WF_SLOTS { return wf_die(3); }
    let i = 0;
    while i < m fuel WF_SLOTS {
        let k = j_key(obj, i); let t = 0;
        while t < i fuel WF_SLOTS {
            let kl = j_len(k);
            if j_str_eq(j_key(obj, t), j_sptr(k, 0, kl), kl) { wf_die(1); }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}
fn wf_jhex(s: u64, digits: u64) -> u64 {
    let p = wf_jtext(s);
    let n = wf_strlen(p);
    if n < 2 { return wf_die(1); }
    let q = wf_mem(p, n);
    if load8(q) != '0' || load8(q + 1) != 'x' { wf_die(1); }
    if digits != 0 && n != digits + 2 { wf_die(1); }
    if digits == 0 && (n <= 2 || n % 2 != 0) { wf_die(1); }
    wf_hex(wadd(p, 2), n - 2); return p;
}
fn wf_nodes(a: u64) -> u64 {
    if j_kind(a) != JNode.Arr || j_len(a) > WF_SLOTS { wf_die(1); }
    let i = 0;
    let m = j_len(a);
    while i < m && i < WF_SLOTS fuel WF_SLOTS { wf_jhex(j_at(a, i), 0); i = i + 1; }
    return 0;
}
fn wf_req(block: u64, addr: u64) -> u64 {
    if block == 0 { wf_die(2); }
    let i = 0;
    while i < wf_reqn fuel WF_ITEMS {
        if wf_rb[i] == block && wf_eq(wf_ra[i], addr) { return i; }
        i = i + 1;
    }
    if wf_reqn >= WF_ITEMS { wf_die(3); }
    wf_rb[wf_reqn] = block; wf_ra[wf_reqn] = addr;
    wf_reqn = wf_reqn + 1; return wf_reqn - 1;
}
fn wf_slot(req: u64, slot: u64) -> u64 {
    wf_hex(slot, 64);
    let i = 0;
    while i < wf_sn fuel WF_SLOTS {
        if wf_sr[i] == req && wf_eq(wf_ss[i], slot) { return 0; }
        i = i + 1;
    }
    if wf_sn >= WF_SLOTS { wf_die(3); }
    wf_sr[wf_sn] = req; wf_ss[wf_sn] = slot; wf_sn = wf_sn + 1; return 0;
}
fn wf_schema(lo: u64, hi: u64) -> u64 {
    j_count = 1; j_kpos = 0; j_sp = 0;
    // The capture is the existing JS_CAP mapping, but these u64 globals do
    // not carry json.tl's address/length ranges. Check local snapshots before
    // publishing them; the 8 MiB successful-capture limit stays unchanged.
    let data = wf_capture; let size = wf_captured;
    if data == 0 || data >= 140737488355328 || size >= WF_CAP { wf_die(1); }
    js_in = data;
    j_in = data;
    js_len = size;
    let root = j_parse(); wf_root = root;
    if wf_method == 1 {
        wf_unique(root);
        if !j_str_eq(j_get_buf(root, bufaddr(wf_s0_rpc), 7), bufaddr(wf_s1_rpc), 3) || j_num(j_get_buf(root, bufaddr(wf_s2_rpc), 2)) != 1 { wf_die(1); }
        let err = j_get_buf(root, bufaddr(wf_s3_rpc), 5);
        if err != 0 && j_kind(err) != JNode.Null { wf_die(1); }
        wf_jhex(j_get_buf(root, bufaddr(wf_s4_rpc), 6), 64); return 0;
    }
    if hi < lo || hi > WF_ITEMS { return wf_die(1); }
    let count = j_len(root);
    if j_kind(root) != JNode.Arr || count != hi - lo { wf_die(1); }
    let i = lo;
    while i < hi fuel WF_ITEMS { wf_response[i] = 0; i = i + 1; }
    i = 0;
    while i < count && i < WF_ITEMS fuel WF_ITEMS {
        let r = j_at(root, i); wf_unique(r);
        if !j_str_eq(j_get_buf(r, bufaddr(wf_s5_rpc), 7), bufaddr(wf_s6_rpc), 3) { wf_die(1); }
        let id = j_num(j_get_buf(r, bufaddr(wf_s7_rpc), 2));
        if id < lo || id >= hi { wf_die(1); }
        if wf_response[id] != 0 { wf_die(1); }
        let err = j_get_buf(r, bufaddr(wf_s8_rpc), 5);
        if err != 0 && j_kind(err) != JNode.Null { wf_die(1); }
        let result = j_get_buf(r, bufaddr(wf_s9_rpc), 6); wf_unique(result);
        let address = wf_addr(wf_jtext(j_get_buf(result, bufaddr(wf_s10_rpc), 7)));
        if !wf_eq(address, wf_ra[id]) { wf_die(1); }
        wf_nodes(j_get_buf(result, bufaddr(wf_s11_rpc), 12));
        let storage = j_get_buf(result, bufaddr(wf_s12_rpc), 12);
        if j_kind(storage) != JNode.Arr { wf_die(1); }
        let want = 0; let s = 0;
        while s < wf_sn && s < WF_SLOTS fuel WF_SLOTS { if wf_sr[s] == id { want = wadd(want, 1); } s = s + 1; }
        let sl = j_len(storage);
        if sl != want { wf_die(1); }
        let k = 0;
        while k < sl && k < WF_SLOTS fuel WF_SLOTS {
            let item = j_at(storage, k); wf_unique(item);
            let key = wf_word(j_get_buf(item, bufaddr(wf_s13_rpc), 3));
            let matched = 0; s = 0;
            while s < wf_sn && s < WF_SLOTS fuel WF_SLOTS {
                if wf_sr[s] == id && wf_eq(wf_ss[s], key) { matched = wadd(matched, 1); }
                s = s + 1;
            }
            if matched != 1 { wf_die(1); }
            let t = 0;
            while t < k fuel WF_SLOTS {
                if wf_eq(wf_word(j_get_buf(j_at(storage, t), bufaddr(wf_s14_rpc), 3)), key) { wf_die(1); }
                t = t + 1;
            }
            wf_word(j_get_buf(item, bufaddr(wf_s16_rpc), 5));
            wf_nodes(j_get_buf(item, bufaddr(wf_s17_rpc), 5)); k = k + 1;
        }
        wf_response[id] = result; i = i + 1;
    }
    return 0;
}
fn wf_post(request: u64, n: u64, lo: u64, hi: u64) -> u64 {
    let tries = 0;
    while tries < wf_attempts && tries < 60 fuel 60 {
        wf_cmd(wf_curl);
        wf_av[1] = bufaddr(wf_s18_rpc); wf_av[2] = bufaddr(wf_s19_rpc);
        wf_av[3] = bufaddr(wf_s20_rpc); wf_av[4] = bufaddr(wf_s21_rpc);
        wf_av[5] = bufaddr(wf_s22_rpc); wf_av[6] = bufaddr(wf_s23_rpc);
        wf_av[7] = bufaddr(wf_s24_rpc); wf_av[8] = bufaddr(wf_s25_rpc);
        wf_av[9] = bufaddr(wf_s26_rpc); wf_av[10] = bufaddr(wf_s27_rpc);
        wf_av[11] = bufaddr(wf_s28_rpc); wf_av[12] = wf_rpc;
        wf_run(wf_mem(request, n), n, wadd(wf_timeout, 1000));
        if wf_status == 0 {
            // Parse/schema errors in the validator child are retryable too.
            // Parent memory remains untouched until a whole batch validates.
            let pid = wf_parse_fork();
            if pid == 0 { wf_schema(lo, hi); rt_fatal(0); }
            if wf_schema_wait(pid) == 0 { wf_schema(lo, hi); return 0; }
        }
        tries = tries + 1;
        if tries < wf_attempts { wf_pause(wf_retry_ms); }
    }
    return wf_die(1);
}
fn wf_proof_json(lo: u64, hi: u64) -> u64 {
    wf_n = 0; wf_c('['); let i = lo;
    while i < hi fuel WF_ITEMS {
        if i > lo { wf_c(','); }
        wf_bytes(bufaddr(wf_s29_rpc), 22); wf_num(i, 10);
        wf_bytes(bufaddr(wf_s30_rpc), 36); wf_text(wf_ra[i]); wf_bytes(bufaddr(wf_s31_rpc), 3);
        let s = 0; let comma = 0;
        while s < wf_sn fuel WF_SLOTS {
            if wf_sr[s] == i {
                if comma { wf_c(','); } comma = 1;
                wf_bytes(bufaddr(wf_s32_rpc), 3); wf_text(wf_ss[s]); wf_c(34);
            }
            s = s + 1;
        }
        wf_bytes(bufaddr(wf_s33_rpc), 5); let b = wf_rb[i]; if b == 0 { return wf_die(2); } wf_num(b - 1, 16); wf_bytes(bufaddr(wf_s34_rpc), 3); i = i + 1;
    }
    wf_c(']'); return wf_save();
}
fn wf_storage(slot: u64, block: u64) -> u64 {
    wf_n = 0;
    wf_bytes(bufaddr(wf_s35_rpc), 110);
    wf_text(slot); wf_bytes(bufaddr(wf_s36_rpc), 5); wf_num(block, 16); wf_bytes(bufaddr(wf_s37_rpc), 3);
    let request = wf_save(); let n = wf_n; wf_method = 1;
    wf_post(request, n, 0, 1);
    // Parse has already checked exactly one full-width word. Never u64-convert values.
    let root = wf_root;
    // Keep the actual container node returned by j_parse.
    let value = wf_jhex(j_get_buf(root, bufaddr(wf_s38_rpc), 6), 64);
    return wf_dupm(wadd(value, 2), 64);
}

var wf_word_scratch: [u8; 64];
fn wf_word(s: u64) -> u64 {
    let p = wf_jtext(s); let n = wf_strlen(p);
    if n > WF_CAP { return wf_die(1); }
    let status = wfp_word(wf_mem(p, n), n, bufaddr(wf_word_scratch));
    if status == 2 { wf_die(2); }
    if status != 0 { wf_die(1); }
    wf_n = 0; wf_bytes(bufaddr(wf_word_scratch), 64); return wf_save();
}

