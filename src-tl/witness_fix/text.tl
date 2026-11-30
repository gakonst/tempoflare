var wf_s0_text: [u8; 53] = "witness-fix: rejected input, child, RPC or capacity\n";

// Private bounded text/record layer. Ethereum keys and values stay hex text;
// only block heights/counts/IDs enter u64, with explicit overflow rejection.
// Every string pointer points into one of the regions below, each 0 or an
// rt_alloc block (a span global) of its size plus WF_SLACK bytes: wf_mem
// re-derives a pointer's span from the region holding it, checking that the
// bytes lie inside the region's size, and the slack lets that proof rest on
// the offset's bound alone.
const WF_CAP = 8388608;
const WF_SLACK = 8388616;
const WF_HEAP = 134217728;
const WF_FMEM = 285212672; // (2 * WF_FILES + 1) * WF_CAP: files, originals, a check buffer
const WF_HEAP_MAP = 142606344;
const WF_BUF_MAP = 16777224;
const WF_FMEM_MAP = 293601288;
const WF_ITEMS = 4096;
const WF_SLOTS = 16384;
const WF_FILES = 16;
var wf_heap: u64;
var wf_hp: u64;
var wf_buf: u64;
var wf_fmem: u64;
@capacity(WF_CAP, fatal) var wf_n: u64;
var wf_scan: u64;
var wf_size: u64;
var wf_pos: u64;
var wf_ls: u64;
var wf_le: u64;
var wf_nf: u64;
var wf_fp: [u64; 8];
var wf_fl: [u64; 8];
var wf_digits: [u8; 64];
var wf_number: [u8; 8];
var wf_record: [u8; 152];
fn wf_die(code: u64) -> ! {
    // No response bodies, command arguments or URL credentials in diagnostics.
    let p = bufaddr(wf_s0_text);
    syscall6(1, 2, p, 52, 0, 0, 0);
    return rt_fatal(code);
}
// The heap, the output buffer and the vector file memory (main's first step).
fn wf_text_init() -> u64 {
    wf_heap = rt_alloc(WF_HEAP_MAP); wf_buf = rt_alloc(WF_BUF_MAP); wf_fmem = rt_alloc(WF_FMEM_MAP); return 0;
}
@span(return, n) fn wf_alloc(n: u64) -> u64 {
    let used = wf_hp;
    if wf_heap == 0 || n > WF_SLACK || used > WF_HEAP || n > WF_HEAP - used { return wf_die(3); }
    wf_hp = used + n;
    return wf_heap + used;
}
// p with n bytes after it inside one region; exits 3 otherwise.
@span(return, n) fn wf_mem(p: u64, n: u64) -> u64 {
    if n > WF_SLACK { return wf_die(3); }
    if wf_heap != 0 && p >= wf_heap {
        let o = p - wf_heap;
        if o <= WF_HEAP && n <= WF_HEAP - o { return wf_heap + o; }
    }
    if wf_buf != 0 && p >= wf_buf {
        let o = p - wf_buf;
        if o <= WF_CAP && n <= WF_CAP - o { return wf_buf + o; }
    }
    if wf_capture != 0 && p >= wf_capture {
        let o = p - wf_capture;
        if o <= JS_CAP && n <= JS_CAP - o { return wf_capture + o; }
    }
    if wf_env_data != 0 && p >= wf_env_data {
        let o = p - wf_env_data;
        if o <= WF_CAP && n <= WF_CAP - o { return wf_env_data + o; }
    }
    if wf_fmem != 0 && p >= wf_fmem {
        let o = p - wf_fmem;
        if o <= WF_FMEM && n <= WF_FMEM - o { return wf_fmem + o; }
    }
    return wf_die(3);
}
// Bytes from p to the end of its region, at most WF_CAP; 0 outside them.
fn wf_room(p: u64) -> u64 {
    let r = 0;
    if wf_heap != 0 && p >= wf_heap { let o = p - wf_heap; if o < WF_HEAP { r = WF_HEAP - o; } }
    if r == 0 && wf_buf != 0 && p >= wf_buf { let o = p - wf_buf; if o < WF_CAP { r = WF_CAP - o; } }
    if r == 0 && wf_capture != 0 && p >= wf_capture { let o = p - wf_capture; if o < JS_CAP { r = JS_CAP - o; } }
    if r == 0 && wf_env_data != 0 && p >= wf_env_data { let o = p - wf_env_data; if o < WF_CAP { r = WF_CAP - o; } }
    if r == 0 && wf_fmem != 0 && p >= wf_fmem { let o = p - wf_fmem; if o < WF_FMEM { r = WF_FMEM - o; } }
    if r > WF_CAP { return WF_CAP; }
    return r;
}
fn wf_strlen(p: u64) -> u64 {
    let room = wf_room(p);
    if room == 0 { return wf_die(3); }
    let q = wf_mem(p, room);
    let n = 0;
    while n < room && load8(q + n) != 0 fuel WF_CAP { n = n + 1; }
    if n == room { return wf_die(3); }
    return n;
}
// All production callers copy between distinct allocations. ex_copy_s is
// forward word/tail copy, not memmove for overlapping destination > source.
@span(d, n, s, n) fn wf_copy(d: u64, s: u64, n: u64) -> u64 {
    if n > WF_CAP { return wf_die(3); }
    return ex_copy_s(d, s, n);
}
@span(s, n) fn wf_dup(s: u64, n: u64) -> u64 {
    let used = wf_hp;
    if wf_heap == 0 || n > WF_CAP || used > WF_HEAP || n >= WF_HEAP - used { return wf_die(3); }
    wf_hp = used + n + 1;
    let p = wf_heap + used;
    wf_copy(p, s, n); store8(p + n, 0); return p;
}
// A copy of the n bytes at p, a pointer into one of the regions.
fn wf_dupm(p: u64, n: u64) -> u64 {
    if n > WF_CAP { return wf_die(3); }
    return wf_dup(wf_mem(p, n), n);
}
fn wf_eq(a: u64, b: u64) -> u64 {
    let n = wf_strlen(a);
    if wf_strlen(b) != n || n > WF_CAP { return 0; }
    return wfb_equal(wf_mem(a, n), wf_mem(b, n), n);
}
// a (a region string) equals the n bytes at b.
@span(b, n) fn wf_eqn(a: u64, b: u64, n: u64) -> u64 {
    let an = wf_strlen(a);
    if an != n || n > WF_CAP { return 0; }
    return wfb_equal(wf_mem(a, n), b, n);
}
fn wf_c(c: u64) -> u64 {
    if wf_buf == 0 || c > 255 { wf_die(3); }
    if wf_n >= WF_CAP { wf_die(3); }
    store8(wf_buf + wf_n, c); wf_n = wf_n + 1; return 0;
}
@span(p, n) fn wf_bytes(p: u64, n: u64) -> u64 {
    if wf_buf == 0 { wf_die(3); }
    if n > WF_CAP { wf_die(3); }
    let end = wfb_append(wf_buf, WF_CAP, wf_n, p, n);
    if end > WF_CAP { wf_die(3); }
    wf_n = end; return 0;
}
fn wf_text(p: u64) -> u64 { let n = wf_strlen(p); return wf_bytes(wf_mem(p, n), n); }
fn wf_save() -> u64 { return wf_dupm(wf_buf, wf_n); }
fn wf_num(v: u64, base: u64) -> u64 {
    let n = wfb_format(bufaddr(wf_digits), 64, v, base);
    if n > 64 { return wf_die(2); }
    return wf_bytes(bufaddr(wf_digits), n);
}
fn wf_decimal(p: u64) -> u64 {
    let n = wf_strlen(p);
    if n > WF_CAP || wfb_decimal(wf_mem(p, n), n, bufaddr(wf_number)) != 0 { return wf_die(2); }
    return load64(bufaddr(wf_number));
}

fn wf_hex(p: u64, n: u64) -> u64 {
    if wf_strlen(p) != n || n > WF_CAP { return wf_die(2); }
    if wfb_hex(wf_mem(p, n), n) != 0 { return wf_die(2); }
    return p;
}
fn wf_addr(p: u64) -> u64 {
    let n = wf_strlen(p);
    if n > WF_CAP || wfb_address(wf_mem(p, n), n) != 0 { return wf_die(2); }
    return p;
}
fn wf_line() -> u64 {
    let size = wf_size;
    if wf_pos >= size { return 0; }
    if size > WF_CAP { return wf_die(2); }
    let next = wfb_line(wf_mem(wf_scan, size), size, wf_pos, bufaddr(wf_record));
    if next == U64_ALL { return wf_die(2); }
    wf_ls = load64(bufaddr(wf_record)); wf_le = next; wf_pos = next;
    wf_nf = load64(bufaddr(wf_record) + 16);
    let i = 0;
    while i < wf_nf && i < 8 fuel 8 {
        wf_fp[i] = wadd(wf_scan, load64(bufaddr(wf_record) + 24 + i * 16));
        wf_fl[i] = load64(bufaddr(wf_record) + 32 + i * 16);
        i = i + 1;
    }
    return 1;
}
fn wf_field(i: u64) -> u64 {
    if i >= wf_nf || i >= 8 { return wf_die(2); }
    return wf_dupm(wf_fp[i], wf_fl[i]);
}
fn wf_tag(c: u64) -> u64 {
    return wf_nf > 0 && wf_fl[0] == 1 && load8(wf_mem(wf_fp[0], 1)) == c;
}
// Line bytes [wf_ls, wf_le) of the scan, appended to the output.
fn wf_line_out() -> u64 {
    let s = wf_ls; let e = wf_le;
    if e < s { return wf_die(2); }
    let len = e - s;
    if len > WF_CAP { return wf_die(2); }
    return wf_bytes(wf_mem(wadd(wf_scan, s), len), len);
}
// Argument i, copied into the heap (sys_argv's 4097-byte block holds it
// NUL-terminated within 4096 bytes).
fn wf_arg(i: u64) -> u64 {
    let p = sys_argv(i);
    let n = 0;
    while n < 4096 && load8(p + n) != 0 fuel 4096 { n = n + 1; }
    return wf_dup(p, n);
}
