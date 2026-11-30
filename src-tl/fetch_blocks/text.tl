// JSON/IO/provenance boundary. Checked kernels live in bytes.tl and
// policy.tl. Every string pointer points into a region below (span globals:
// each 0 or an rt_alloc block of its size plus FB_SLACK bytes), and fb_mem
// re-derives its span from the region holding it, so text never runs past
// one; literals pass their own lengths.
const WF_CAP = 8388608;
const FB_HEAP = 134217728;
const FB_SLACK = 8388616;
const FB_HEAP_MAP = 142606344;
const FB_BUF_MAP = 16777224;
const FB_CACHE_BYTES = 134217728; // J_NODE_CAP * 8
const FB_ITEMS = 4096;
const FB_ENTRIES = 65536;
var fb_heap: u64;
var fb_used: u64;
var fb_buf: u64;
@capacity(WF_CAP, fatal) var fb_n: u64;
var fb_cache: u64;
var fb_digits: [u8; 64];
var fb_number: [u8; 8];
var fb_error: [u8; 14] = "fetch failed\n";
fn wf_die(code: u64) -> ! {
    syscall6(1, 2, bufaddr(fb_error), 13, 0, 0, 0); return rt_fatal(code);
}
// The heap, the output buffer and the string cache (main's first step).
fn fb_text_init() -> u64 {
    fb_heap = rt_alloc(FB_HEAP_MAP); fb_buf = rt_alloc(FB_BUF_MAP); fb_cache = rt_alloc(FB_CACHE_BYTES); return 0;
}
// p with n bytes after it inside one region; exits 3 otherwise.
@span(return, n) fn fb_mem(p: u64, n: u64) -> u64 {
    if n > FB_SLACK { return wf_die(3); }
    if fb_heap != 0 && p >= fb_heap {
        let o = p - fb_heap;
        if o <= FB_HEAP && n <= FB_HEAP - o { return fb_heap + o; }
    }
    if fb_buf != 0 && p >= fb_buf {
        let o = p - fb_buf;
        if o <= WF_CAP && n <= WF_CAP - o { return fb_buf + o; }
    }
    if wf_capture != 0 && p >= wf_capture {
        let o = p - wf_capture;
        if o <= JS_CAP && n <= JS_CAP - o { return wf_capture + o; }
    }
    if wf_env_data != 0 && p >= wf_env_data {
        let o = p - wf_env_data;
        if o <= WF_CAP && n <= WF_CAP - o { return wf_env_data + o; }
    }
    return wf_die(3);
}
// Bytes from p to the end of its region, at most WF_CAP; 0 outside them.
fn fb_room(p: u64) -> u64 {
    let r = 0;
    if fb_heap != 0 && p >= fb_heap { let o = p - fb_heap; if o < FB_HEAP { r = FB_HEAP - o; } }
    if r == 0 && fb_buf != 0 && p >= fb_buf { let o = p - fb_buf; if o < WF_CAP { r = WF_CAP - o; } }
    if r == 0 && wf_capture != 0 && p >= wf_capture { let o = p - wf_capture; if o < JS_CAP { r = JS_CAP - o; } }
    if r == 0 && wf_env_data != 0 && p >= wf_env_data { let o = p - wf_env_data; if o < WF_CAP { r = WF_CAP - o; } }
    if r > WF_CAP { return WF_CAP; }
    return r;
}
fn fb_len(p: u64) -> u64 {
    let room = fb_room(p);
    if room == 0 { return wf_die(3); }
    let q = fb_mem(p, room);
    let n = 0;
    while n < room && load8(q + n) != 0 fuel WF_CAP { n = n + 1; }
    if n == room { wf_die(3); } return n;
}
@span(return, n) fn fb_alloc(n: u64) -> u64 {
    let used = fb_used;
    if fb_heap == 0 || n > FB_SLACK || used > FB_HEAP || n > FB_HEAP - used { return wf_die(3); }
    fb_used = used + n;
    return fb_heap + used;
}
@span(p, n) fn fb_dup(p: u64, n: u64) -> u64 {
    let used = fb_used;
    if fb_heap == 0 || n >= WF_CAP || used > FB_HEAP || n >= FB_HEAP - used { return wf_die(3); }
    fb_used = used + n + 1;
    let q = fb_heap + used;
    ex_copy_s(q, p, n); store8(q + n, 0); return q;
}
// A copy of argument i (sys_argv's 4097-byte block holds it NUL-terminated).
fn fb_arg(i: u64) -> u64 {
    let p = sys_argv(i);
    let n = 0;
    while n < 4096 && load8(p + n) != 0 fuel 4096 { n = n + 1; }
    return fb_dup(p, n);
}
fn fb_cmp(a: u64, b: u64, fold: u64) -> u64 {
    let an = fb_len(a); let bn = fb_len(b);
    return fbb_compare(fb_mem(a, an), an, fb_mem(b, bn), bn, fold);
}
// a (a region string) against the n bytes at b.
@span(b, n) @pre(n <= WF_CAP) fn fb_cmpn(a: u64, b: u64, n: u64, fold: u64) -> u64 {
    let an = fb_len(a);
    return fbb_compare(fb_mem(a, an), an, b, n, fold);
}
fn fb_c(c: u64) -> u64 {
    if fb_buf == 0 || c > 255 { wf_die(3); }
    if fb_n >= WF_CAP { wf_die(3); } store8(fb_buf + fb_n, c); fb_n = fb_n + 1; return 0;
}
@span(p, n) fn fb_bytes(p: u64, n: u64) -> u64 {
    if fb_buf == 0 || n > WF_CAP { wf_die(3); }
    let end = wfb_append(fb_buf, WF_CAP, fb_n, p, n);
    if end > WF_CAP { wf_die(3); } fb_n = end; return 0;
}
fn fb_text(p: u64) -> u64 {
    let n = fb_len(p); return fb_bytes(fb_mem(p, n), n);
}
fn fb_num(v: u64, base: u64) -> u64 {
    let n = wfb_format(bufaddr(fb_digits), 64, v, base);
    if n > 64 { wf_die(3); }
    return fb_bytes(bufaddr(fb_digits), n);
}
fn fb_decimal(p: u64) -> u64 {
    let n = fb_len(p);
    if wfb_decimal(fb_mem(p, n), n, bufaddr(fb_number)) != 0 { wf_die(64); }
    return load64(bufaddr(fb_number));
}
fn fb_shellnum(p: u64) -> u64 {
    let n = fb_len(p);
    if fbb_shellnum(fb_mem(p, n), n, bufaddr(fb_number)) != 0 { wf_die(64); }
    return load64(bufaddr(fb_number));
}
// Decode strings through shared RFC8259 lexer, not j_put_str's raw escapes.
// One cache slot per JSON node, reset only for the nodes in the prior parse.
fn fb_string(n: u64) -> u64 {
    if j_kind(n) != JNode.Str || n >= J_NODE_CAP || fb_cache == 0 { wf_die(1); }
    let p = load64(fb_cache + n * 8); if p != 0 { return p; }
    let at = j_start(n); if at == 0 { wf_die(1); }
    js_seek(at - 1); let size = js_str();
    let i = 0;
    while i < size fuel JS_STEPS {
        if span_ld8(js_sb(), JS_CAP, i) == 0 { wf_die(1); } i = i + 1;
    }
    if size >= WF_CAP { wf_die(3); }
    p = fb_dup(js_sb(), size); store64(fb_cache + n * 8, p); return p;
}
var fb_null: [u8; 5] = "null";
var fb_true: [u8; 5] = "true";
var fb_false: [u8; 6] = "false";
fn fb_scalar(n: u64) -> u64 {
    if n == 0 || j_kind(n) == JNode.Null { return fb_dup(bufaddr(fb_null), 4); }
    if j_kind(n) == JNode.Str { return fb_string(n); }
    if j_kind(n) == JNode.True { return fb_dup(bufaddr(fb_true), 4); }
    if j_kind(n) == JNode.False { return fb_dup(bufaddr(fb_false), 5); }
    if j_kind(n) != JNode.Num { wf_die(1); }
    let p = j_node(n); let s = span_ld64(p, 4, 1); let e = span_ld64(p, 4, 2);
    if e < s || e > JS_CAP { wf_die(1); }
    let len = e - s;
    if len >= WF_CAP { wf_die(3); }
    return fb_dup(j_sptr(n, 0, len), len);
}
// Object obj's value for the key of the n bytes at name (the last match).
@span(name, n) @pre(n <= WF_CAP) fn fb_getn(obj: u64, name: u64, n: u64) -> u64 {
    let i = 0; let result = 0; let m = j_len(obj);
    if m > J_STEPS { wf_die(1); }
    while i < m fuel J_STEPS {
        if j_kind(obj) != JNode.Obj { return 0; }
        if fb_cmpn(fb_string(j_key(obj, i)), name, n, 0) == 0 { result = j_val(obj, i); }
        i = i + 1;
    }
    return result;
}
fn fb_get(obj: u64, name: u64) -> u64 {
    let n = fb_len(name);
    return fb_getn(obj, fb_mem(name, n), n);
}
// n's scalar, or the n bytes at value (copied) when n is absent, null or false.
@span(value, vn) @pre(vn <= WF_CAP) fn fb_default(n: u64, value: u64, vn: u64) -> u64 {
    if n == 0 || j_kind(n) == JNode.Null || j_kind(n) == JNode.False { return fb_dup(value, vn); }
    return fb_scalar(n);
}
fn fb_pad(p: u64) -> u64 {
    let size = fb_len(p);
    if size > WF_CAP - 65 { wf_die(3); }
    let cap = size + 65;
    let used = fb_used;
    if fb_heap == 0 || used > FB_HEAP || cap > FB_HEAP - used { wf_die(3); }
    fb_used = used + cap;
    let q = fb_heap + used; let n = fbb_pad64(fb_mem(p, size), size, q, cap - 1);
    if n >= cap { wf_die(3); } store8(q + n, 0); return q;
}
fn fb_flush() -> u64 {
    let n = fb_n;
    if fb_buf == 0 || n > WF_CAP { wf_die(3); }
    if sys_write_all(1, fb_buf, n) != 0 { wf_die(1); } fb_n = 0; return 0;
}
// All table key references are offsets into this batch's actual text arena.
// Decoded strings are copied to this arena by fb_string; never store pointers
// or static fallback literals in the key-reference tables.
fn fb_offset(p: u64) -> u64 {
    if p < fb_heap || p - fb_heap >= fb_used { return wf_die(3); }
    return p - fb_heap;
}
fn fb_quantity(node: u64) -> u64 {
    let p = fb_string(node); let n = fb_len(p);
    if fbb_hexnum(fb_mem(p, n), n, bufaddr(fb_number)) != 0 { return wf_die(1); }
    return load64(bufaddr(fb_number));
}

// JSON/IO adapters for the checked offset-table kernels in policy.tl.
// Only this boundary translates JSON nodes/pointers and emits lines.
var fb_k_id: [u8; 3] = "id";
var fb_k_result: [u8; 7] = "result";
var fb_k_number: [u8; 7] = "number";
var fb_k_hash: [u8; 5] = "hash";
var fb_k_transactions: [u8; 13] = "transactions";
var fb_k_from: [u8; 5] = "from";
var fb_k_pre: [u8; 4] = "pre";
var fb_k_post: [u8; 5] = "post";
var fb_k_balance: [u8; 8] = "balance";
var fb_k_nonce: [u8; 6] = "nonce";
var fb_k_code: [u8; 5] = "code";
var fb_k_storage: [u8; 8] = "storage";
var fb_zerohex: [u8; 4] = "0x0";
var fb_zerodec: [u8; 2] = "0";
var fb_emptyhex: [u8; 3] = "0x";
var fb_order: [u64; FB_ITEMS];
var fb_ids: [u64; FB_ITEMS];
var fb_accounts: [u64; FB_ENTRIES];
var fb_values: [u64; FB_ENTRIES];
@capacity(FB_ENTRIES, fatal) var fb_account_n: u64;
var fb_slot_owner: [u64; FB_ENTRIES];
var fb_slot_key: [u64; FB_ENTRIES];
var fb_slot_value: [u64; FB_ENTRIES];
@capacity(FB_ENTRIES, fatal) var fb_slot_n: u64;
var fb_new: [u64; FB_ENTRIES];
@capacity(FB_ENTRIES, fatal) var fb_new_n: u64;
var fb_root: u64;

fn fb_member(obj: u64, key: u64) -> u64 {
    if j_kind(obj) != JNode.Obj { return 0; }
    let i = 0; let m = j_len(obj);
    if m > J_STEPS { wf_die(1); }
    while i < m fuel J_STEPS {
        if fb_cmp(fb_string(j_key(obj, i)), key, 0) == 0 { return 1; }
        i = i + 1;
    }
    return 0;
}
// diffMode set is union(post.keys - pre.keys), folded only after subtraction.
fn fb_created(diff: u64) -> u64 {
    fb_new_n = 0; let i = 0; let m = j_len(diff);
    if m > J_STEPS { wf_die(1); }
    while i < m fuel J_STEPS {
        let r = fb_getn(j_at(diff, i), bufaddr(fb_k_result), 6);
        let pre = fb_getn(r, bufaddr(fb_k_pre), 3); let post = fb_getn(r, bufaddr(fb_k_post), 4);
        let k = 0; let pm = j_len(post);
        if pm > J_STEPS { wf_die(1); }
        while j_kind(post) == JNode.Obj && k < pm fuel J_STEPS {
            let key = fb_string(j_key(post, k));
            if !fb_member(pre, key) {
                if fb_new_n >= FB_ENTRIES { return wf_die(3); }
                fb_new[fb_new_n] = fb_offset(key); fb_new_n = fb_new_n + 1;
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}
fn fb_isnew(address: u64) -> u64 {
    let used = fb_used;
    if fb_heap == 0 || used > FB_HEAP { return wf_die(3); }
    return fbp_find(fb_heap, used, fb_new, FB_ENTRIES, fb_new_n, fb_offset(address), 1) != U64_ALL;
}
fn fb_account(key: u64, value: u64) -> u64 {
    let offset = fb_offset(key);
    let used = fb_used;
    if fb_heap == 0 || used > FB_HEAP { return wf_die(3); }
    let found = fbp_find(fb_heap, used, fb_accounts, FB_ENTRIES, fb_account_n, offset, 0);
    if found != U64_ALL { return found; }
    if fb_account_n >= FB_ENTRIES { return wf_die(3); }
    let id = fb_account_n; fb_accounts[id] = offset; fb_values[id] = value;
    fb_account_n = fb_account_n + 1; return id;
}
fn fb_slot(owner: u64, key: u64, value: u64) -> u64 {
    let offset = fb_offset(key);
    let used = fb_used;
    if fb_heap == 0 || used > FB_HEAP { return wf_die(3); }
    if fbp_find_slot(fb_heap, used, fb_slot_owner, fb_slot_key, FB_ENTRIES, fb_slot_n, owner, offset) != U64_ALL { return 0; }
    if fb_slot_n >= FB_ENTRIES { return wf_die(3); }
    fb_slot_owner[fb_slot_n] = owner; fb_slot_key[fb_slot_n] = offset; fb_slot_value[fb_slot_n] = value;
    fb_slot_n = fb_slot_n + 1; return 0;
}
fn fb_merge(traces: u64) -> u64 {
    fb_account_n = 0; fb_slot_n = 0; let i = 0; let m = j_len(traces);
    if m > J_STEPS { wf_die(1); }
    while i < m fuel J_STEPS {
        let r = fb_getn(j_at(traces, i), bufaddr(fb_k_result), 6); let k = 0; let rm = j_len(r);
        if rm > J_STEPS { wf_die(1); }
        while j_kind(r) == JNode.Obj && k < rm fuel J_STEPS {
            let key = fb_string(j_key(r, k)); let value = fb_get(r, key); let owner = fb_account(key, value);
            let storage = fb_getn(value, bufaddr(fb_k_storage), 7); let s = 0; let sm = j_len(storage);
            if sm > J_STEPS { wf_die(1); }
            while j_kind(storage) == JNode.Obj && s < sm fuel J_STEPS {
                let key = fb_string(j_key(storage, s));
                fb_slot(owner, key, fb_scalar(fb_get(storage, key)));
                s = s + 1;
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}
fn fb_space() -> u64 { return fb_c(' '); }
fn fb_emit_state() -> u64 {
    let a = 0;
    while a < fb_account_n && a < FB_ENTRIES fuel FB_ENTRIES {
        let addr = wadd(fb_heap, fb_accounts[a]); let v = fb_values[a];
        if !fb_isnew(addr) {
            fb_c('A'); fb_space(); fb_text(addr); fb_space();
            fb_text(fb_pad(fb_default(fb_getn(v, bufaddr(fb_k_balance), 7), bufaddr(fb_zerohex), 3))); fb_space();
            fb_text(fb_default(fb_getn(v, bufaddr(fb_k_nonce), 5), bufaddr(fb_zerodec), 1)); fb_space();
            fb_text(fb_default(fb_getn(v, bufaddr(fb_k_code), 4), bufaddr(fb_emptyhex), 2)); fb_c(10); fb_flush();
            let s = 0;
            while s < fb_slot_n && s < FB_ENTRIES fuel FB_ENTRIES {
                if fb_slot_owner[s] == a {
                    fb_c('S'); fb_space(); fb_text(addr); fb_space(); fb_text(fb_pad(wadd(fb_heap, fb_slot_key[s])));
                    fb_space(); fb_text(fb_pad(fb_slot_value[s])); fb_c(10); fb_flush();
                }
                s = s + 1;
            }
        }
        a = a + 1;
    }
    return 0;
}
// Stable numeric id sorting, matching jq sort_by(.id) before fixed chunks.
fn fb_sort(root: u64) -> u64 {
    let m = j_len(root);
    if j_kind(root) != JNode.Arr || m > FB_ITEMS { return wf_die(1); }
    let i = 0;
    while i < m && i < FB_ITEMS fuel FB_ITEMS {
        let r = j_at(root, i); let id = j_num(fb_getn(r, bufaddr(fb_k_id), 2));
        if fbp_insert(fb_ids, fb_order, FB_ITEMS, i, id, r) != 0 { return wf_die(1); }
        i = i + 1;
    }
    return 0;
}
fn fb_result(index: u64) -> u64 {
    if index >= FB_ITEMS || index >= j_len(fb_root) { return 0; }
    return fb_getn(fb_order[index], bufaddr(fb_k_result), 6);
}
fn fb_emit(k: u64) -> u64 {
    fb_sort(fb_root); let i = 0; let m = j_len(fb_root); let it = 0;
    if k == 0 || k > 4 { return wf_die(64); }
    while i < m && i < FB_ITEMS && it < FB_ITEMS fuel FB_ITEMS {
        it = it + 1;
        let b = fb_result(i); let txs = fb_getn(b, bufaddr(fb_k_transactions), 12);
        fb_c('B'); fb_space(); fb_num(fb_quantity(fb_getn(b, bufaddr(fb_k_number), 6)), 10); fb_space();
        fb_text(fb_scalar(fb_getn(b, bufaddr(fb_k_hash), 4))); fb_space(); fb_num(j_len(txs), 10); fb_c(10); fb_flush();
        let t = 0; let tm = j_len(txs);
        if tm > J_STEPS { wf_die(1); }
        while t < tm fuel J_STEPS {
            let tx = j_at(txs, t); fb_c('T'); fb_space();
            if j_kind(tx) == JNode.Obj {
                fb_text(fb_scalar(fb_getn(tx, bufaddr(fb_k_hash), 4))); fb_c(10); fb_c('F'); fb_space();
                fb_text(fb_scalar(fb_getn(tx, bufaddr(fb_k_from), 4)));
            } else { fb_text(fb_scalar(tx)); }
            fb_c(10); fb_flush(); t = t + 1;
        }
        fb_new_n = 0;
        if k == 4 { fb_created(fb_result(i + 3)); fb_merge(fb_result(i + 2)); fb_emit_state(); }
        fb_c('R'); fb_space(); fb_text(fb_scalar(fb_result(i + 1))); fb_c(10); fb_flush();
        i = i + k;
    }
    return 0;
}
