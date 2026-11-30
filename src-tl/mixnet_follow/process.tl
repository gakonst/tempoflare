// Small Linux x86-64 exec/env adapter. Existing sys.tl owns pipes/wait/I/O.
// Every string it measures is in the owned pool (mf_pl): environment bytes,
// argv copies, literal copies and helper results. Literals are measured
// against their own declared array sizes (mf_nul), never as MF_CAP spans.
var mf_pool: u64;
var mf_buf: [u8; 65536];
var mf_filtered: [u8; 65537];
var mf_url: [u8; MF_CAP];
var mf_header: [u8; 24];
var mf_proc: [u8; 20] = "/proc/self/environ";
var mf_empty: [u8; 1];
var mf_null: [u8; 10] = "/dev/null";

// The FL_MEM-byte pool mf_init takes from the arena (halts before mf_init).
@span(return, FL_MEM) fn mf_pl() -> u64 {
    if mf_pool == 0 { exit(70); }
    return flb_prefix(mf_pool, FL_MEM, FL_MEM);
}
// The length of the NUL-terminated string at p within its cap bytes.
@span(p, cap) fn mf_nul(p: u64, cap: u64) -> u64 {
    let i = 0;
    while i < cap && i < MF_CAP fuel MF_CAP {
        if load8(p + i) == 0 { return i; } i = i + 1;
    }
    return rt_fatal(70);
}
// A pool string's length (0 for no string); halts outside the pool.
fn mf_len(p: u64) -> u64 {
    let pool = mf_pl();
    return mf_owned_len(pool, FL_MEM, p);
}
// The n bytes of the pool string p (its mf_len), as a span.
@span(return, n) fn mf_at(p: u64, n: u64) -> u64 {
    let pool = mf_pl();
    if n == 0 { return flb_prefix(pool, FL_MEM, n); }
    if p < pool { exit(70); }
    let off = p - pool;
    if off >= FL_MEM { exit(70); }
    return flb_prefix(pool + off, FL_MEM - off, n);
}
// The literal at k (a kc-byte array) copied into the pool.
@span(k, kc) fn mf_lit(k: u64, kc: u64) -> u64 {
    let n = mf_nul(k, kc);
    if n >= kc { exit(70); }
    let pool = mf_pl();
    return mf_owned_copy(pool, FL_MEM, flb_prefix(k, kc, n), n);
}
// Argument i copied into the pool.
fn mf_argv(i: u64) -> u64 {
    let p = sys_argv(i);
    let n = mf_nul(p, 4097);
    if n >= 4097 { exit(70); }
    let pool = mf_pl();
    return mf_owned_copy(pool, FL_MEM, flb_prefix(p, 4097, n), n);
}
// Pool string a followed by the literal b (a bc-byte array).
@span(b, bc) fn mf_cat(a: u64, b: u64, bc: u64) -> u64 {
    let n = mf_len(a);
    let s = mf_at(a, n);
    let m = mf_nul(b, bc);
    if m >= bc { exit(70); }
    let pool = mf_pl();
    return mf_owned_cat(pool, FL_MEM, s, n, flb_prefix(b, bc, m), m);
}
fn mf_dec(v: u64) -> u64 {
    let pool = mf_pl();
    return mf_owned_dec(pool, FL_MEM, v);
}
// Environment keys are literals (kc-byte arrays); values are pool strings.
@span(key, kc) fn mf_get(key: u64, kc: u64) -> u64 {
    let n = mf_nul(key, kc);
    if n >= kc { exit(70); }
    let pool = mf_pl();
    return mf_owned_get(pool, FL_MEM, flb_prefix(key, kc, n), n);
}
@span(key, kc) fn mf_default(key: u64, kc: u64, value: u64) -> u64 {
    let n = mf_nul(key, kc);
    if n >= kc { exit(70); }
    let pool = mf_pl();
    return mf_owned_default(pool, FL_MEM, flb_prefix(key, kc, n), n, value);
}
@span(key, kc) fn mf_set(key: u64, kc: u64, value: u64) -> u64 {
    let n = mf_nul(key, kc);
    if n >= kc { exit(70); }
    let m = mf_len(value);
    let v = mf_at(value, m);
    let pool = mf_pl();
    return mf_owned_set(pool, FL_MEM, flb_prefix(key, kc, n), n, v, m);
}
// Preserve the export attribute of shell assignments, without exporting new keys.
@span(key, kc) fn mf_assign(key: u64, kc: u64, value: u64) -> u64 {
    let n = mf_nul(key, kc);
    if n >= kc { exit(70); }
    let m = mf_len(value);
    let v = mf_at(value, m);
    let pool = mf_pl();
    return mf_owned_assign(pool, FL_MEM, flb_prefix(key, kc, n), n, v, m);
}
fn mf_init() -> u64 {
    mf_pool = rt_alloc(FL_MEM); mf_used = 0;
    let pool = mf_pl();
    let p = mf_owned_alloc(pool, FL_MEM, MF_CAP);
    let n = sys_read_file(bufaddr(mf_proc), p, MF_CAP);
    if n == U64_ALL { return rt_fatal(74); }
    if n > MF_CAP { return rt_fatal(74); }
    let status = mf_env_decode(p, n);
    if status != 0 { return rt_fatal(status); }
    return 0;
}
fn mf_exec() -> ! {
    mf_exec_abi(bufaddr(mf_envexe), mf_av, mf_env); return rt_fatal(127);
}
// Run inherited stdout (0), stdout -> stderr (1), discard stdout (2).
fn mf_run(mode: u64) -> u64 {
    flush(); let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) { return rt_fatal(71); }
    if pid == 0 {
        if mode == 1 && syscall6(33, 2, 1, 0, 0, 0, 0) != 1 { exit(126); }
        if mode == 2 {
            let fd = sys_open(bufaddr(mf_null), 1, 0);
            if slt(fd, 0) || syscall6(33, fd, 1, 0, 0, 0, 0) != 1 { exit(126); }
            if fd != 1 { sys_close(fd); }
        }
        mf_exec();
    }
    return sys_wait(pid);
}
fn mf_capture() -> u64 {
    let pid = sys_fork_capture(); if pid == 0 { mf_exec(); }
    let n = sys_collect(bufaddr(mf_buf), 65536);
    let status = sys_wait(pid);
    if status != 0 { exit(status); }
    if n >= 65536 { return rt_fatal(70); }
    let m = mf_trim(bufaddr(mf_buf), n);
    if m > n { return rt_fatal(70); }
    let pool = mf_pl();
    return mf_owned_copy(pool, FL_MEM, bufaddr(mf_buf), m);
}
// A pool string to fd.
fn mf_text(fd: u64, p: u64) -> u64 {
    let n = mf_len(p);
    let s = mf_at(p, n);
    if sys_write_all(fd, s, n) != 0 { return rt_fatal(74); } return 0;
}
// The literal at p (a cap-byte array) to fd.
@span(p, cap) fn mf_say(fd: u64, p: u64, cap: u64) -> u64 {
    let n = mf_nul(p, cap);
    if n >= cap { exit(70); }
    if sys_write_all(fd, flb_prefix(p, cap, n), n) != 0 { return rt_fatal(74); } return 0;
}
// Read only the snapshot header, not the potentially very large state body.
fn mf_next(path: u64) -> u64 {
    if mf_len(path) == 0 { return 1; }
    let fd = sys_open(path, 0, 0); if slt(fd, 0) { return 1; }
    let h = bufaddr(mf_header);
    let n = 0; let i = 0;
    while n < 24 && i < 1048576 fuel 1048576 {
        i = i + 1;
        let r = syscall6(0, fd, h + n, 24 - n, 0, 0, 0);
        if r == wsub(0, 4) { continue; }
        if r == 0 { break; }
        if slt(r, 0) || r > 24 - n { sys_close(fd); return rt_fatal(74); }
        n = n + r;
    }
    sys_close(fd); if n == 0 { return 1; }
    let hn = n;
    if hn > 24 { return rt_fatal(74); }
    let next = mf_snapshot_next(h, hn);
    if next == U64_ALL { return rt_fatal(64); } return next;
}
// Streaming filter: no complete genesis buffering, including across 64 KiB.
fn mf_genesis() -> u64 {
    mf_filter_state = 0;
    let pid = sys_fork_capture(); if pid == 0 { mf_exec(); }
    let fd = sys_rfd; let i = 0;
    while i < 1073741824 fuel 1073741824 {
        i = i + 1;
        let n = syscall6(0, fd, bufaddr(mf_buf), 65536, 0, 0, 0);
        if slt(n, 0) && rt_retry(n, fd, 1) { continue; }
        if n == 0 { break; }
        if slt(n, 0) { return rt_fatal(74); }
        if n > 65536 { return rt_fatal(74); }
        let used = mf_genesis_chunk(bufaddr(mf_buf), n, bufaddr(mf_filtered), 65537);
        if used > 65537 { exit(74); }
        if sys_write_all(1, bufaddr(mf_filtered), used) != 0 { exit(74); }
    }
    // grep emits a newline for an unterminated kept last line.
    if mf_filter_state == 1 { put('G'); }
    if mf_filter_state == 1 || mf_filter_state == 2 { put(10); }
    flush(); sys_close(fd); sys_wait(pid); return 0;
}
