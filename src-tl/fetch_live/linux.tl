// STATIC Linux x86-64 adapter. No proof claim. rt.tl + sys.tl are read-only
// dependencies. Commands are argv arrays, never evaluated command strings.
var fl_pool: u64;
var fl_used: u64;
var fl_floor: u64;
var fl_data: u64;
var fl_n: u64;
var fl_env: [u64; 8193];
var fl_ec: u64;
var fl_av: [u64; 128];
var fl_ac: u64;
var fl_tmp: u64;
var fl_owned: u64;
var fl_pid: u64;
var fl_group: u64;
var fl_cancel: u64;
var fl_sigfd: u64;
var fl_mask: [u8; 8];
var fl_info: [u8; 128];
var fl_st: [u8; 256];
var fl_ts: [u8; 16];
var fl_action: [u8; 32];
var fl_random: [u8; 8];
var fl_envfile: [u8; 20] = "/proc/self/environ";
var fl_empty: [u8; 1];
var fl_slash: [u8; 2] = "/";
var fl_eqsign: [u8; 2] = "=";
var fl_pathkey: [u8; 8] = "PATH";
var fl_pathdefault: [u8; 32] = "/usr/local/bin:/usr/bin:/bin";
var fl_clean: [u64; 16];
var fl_nc: u64;

@total fn fl_bad(v: u64) -> u64 { return slt(v, 0); }
@trusted("NUL scan of a string this program built or was given: a static literal, an fl_alloc copy, an argv or /proc/self/environ record, each NUL-terminated within FL_STR bytes; halts (70) past FL_STR")
fn fl_len(p: u64) -> u64 {
    if p == 0 { return 0; }
    let n = 0;
    while n < FL_STR fuel FL_STR { if load8(p + n) == 0 { return n; } n = n + 1; }
    return fl_die(70);
}
// The string at p as the span of its n = fl_len(p) bytes before the NUL.
@trusted("p is NUL-terminated with n = fl_len(p) bytes before its NUL (fl_len's contract), so [p, p + n] is mapped; halts (70) unless n < FL_STR")
@span(return, n) fn fl_sp(p: u64, n: u64) -> u64 { if n >= FL_STR { return fl_die(70); } return p; }
// Raw Linux x86-64 calls the kernel table of tl0c does not type. Halts
// (70) on any other number.
@trusted("Linux x86-64 syscalls on scalar arguments, NUL-terminated paths and static buffers: stat 4 (144-byte fl_st), munmap 11 (a whole rt_mmap mapping), rt_sigaction 13 (32-byte fl_action), rt_sigprocmask 14 (8-byte fl_mask), access 21, execve 59 (0-terminated fl_av and fl_env), fcntl 72, mkdir 83, rmdir 84, unlink 87, setpgid 109, getpgid 121, waitid 247 (128-byte fl_info), signalfd4 289 (8-byte fl_mask), getrandom 318 (8-byte fl_random)")
fn fl_sys(nr: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    if nr != 4 && nr != 11 && nr != 13 && nr != 14 && nr != 21 && nr != 59 && nr != 72 && nr != 83 && nr != 84 && nr != 87 && nr != 109 && nr != 121 && nr != 247 && nr != 289 && nr != 318 { exit(70); }
    return syscall6(nr, a, b, c, d, 0, 0);
}
@span(return, n) fn fl_alloc(n: u64) -> u64 {
    if fl_pool == 0 { return fl_die(70); }
    let u = fl_used;
    if n > FL_MEM || u > FL_MEM - n { return fl_die(70); }
    let p = flb_alloc_at(fl_pool, FL_MEM, u, n); fl_used = u + n; return p;
}
@span(p, n) fn fl_copy(p: u64, n: u64) -> u64 {
    if n >= FL_STR { return fl_die(70); }
    let m = n + 1; if n >= m { return fl_die(70); }
    let q = fl_alloc(m);
    flb_copy(q, m, p, n); return q;
}
fn fl_cat(a: u64, b: u64) -> u64 {
    let n = fl_len(a); let m = fl_len(b);
    if n >= FL_STR || m >= FL_STR - n { return fl_die(70); }
    let cap = n + m + 1; let p = fl_alloc(cap);
    if flb_cat(p, cap, fl_sp(a, n), n, fl_sp(b, m), m) != 0 { return fl_die(70); }
    return p;
}
fn fl_eq(a: u64, b: u64) -> u64 {
    let n = fl_len(a); if n != fl_len(b) { return 0; }
    if n >= FL_STR { return fl_die(70); }
    return flb_eq(fl_sp(a, n), fl_sp(b, n), n);
}
fn fl_num(p: u64) -> u64 {
    let n = fl_len(p); if n >= FL_STR { return fl_die(70); }
    let v = flb_num(fl_sp(p, n), n);
    if v == U64_ALL { return fl_die(64); }
    return v;
}
fn fl_fmt(v: u64, base: u64) -> u64 {
    let q = fl_alloc(32);
    if flb_fmt(q, 32, v, base) != 0 { return fl_die(70); }
    return q;
}
fn fl_get(key: u64) -> u64 {
    let n = fl_len(key); let i = 0;
    if n >= FL_STR { return fl_die(70); }
    let k = fl_sp(key, n);
    while i < fl_ec && i < 8192 fuel 8192 {
        let p = fl_env[i]; let pn = fl_len(p);
        if pn >= FL_STR { return fl_die(70); }
        // n < pn < FL_STR: the value after "=" of a record below 2^47.
        if flb_env_match(fl_sp(p, pn), pn, k, n) != 0 { return wadd(p, n + 1); }
        i = i + 1;
    }
    return 0;
}
fn fl_default(key: u64, value: u64) -> u64 {
    let p = fl_get(key); if fl_len(p) == 0 { return value; } return p;
}
fn fl_export(key: u64, value: u64) -> u64 {
    let n = fl_len(key); let i = 0;
    let entry = fl_cat(fl_cat(key, bufaddr(fl_eqsign)), value);
    if n >= FL_STR { return fl_die(70); }
    let k = fl_sp(key, n);
    while i < fl_ec && i < 8192 fuel 8192 {
        let p = fl_env[i]; let pn = fl_len(p);
        if pn >= FL_STR { return fl_die(70); }
        if flb_env_match(fl_sp(p, pn), pn, k, n) != 0 { fl_env[i] = entry; return 0; }
        i = i + 1;
    }
    if fl_ec >= 8192 { return fl_die(70); }
    fl_env[fl_ec] = entry; fl_ec = fl_ec + 1; fl_env[fl_ec] = 0; return 0;
}
// Parse a complete /proc/self/environ buffer into the fixed owned table.
// Status preserves fl_init's capacity70 / unterminated-record71 policy.
@total @span(p, n) fn fl_env_parse(p: u64, n: u64) -> u64 {
    if n > FL_STR { return 71; }
    fl_ec = 0;
    let i = 0; let rows = 0;
    while i < n && rows < 8192 fuel 8192 {
        rows = rows + 1;
        if fl_ec >= 8192 { return 70; }
        fl_env[fl_ec] = p + i; fl_ec = fl_ec + 1;
        while i < n fuel FL_STR {
            let c = load8(p + i); i = i + 1;
            if c == 0 { break; }
        }
        if i == 0 { return 71; }
        let last = i - 1;
        if last >= n { return 71; }
        if load8(p + last) != 0 { return 71; }
    }
    if i < n || fl_ec > 8192 { return 70; }
    fl_env[fl_ec] = 0;
    return 0;
}
// Non-truncating bounded read into caller-owned buffer; NUL terminates.
@total @span(dst, cap) fn fl_read(path: u64, dst: u64, cap: u64) -> u64 {
    if cap == 0 || cap > FL_FILE { return U64_ALL; }
    let fd = sys_open(path, 524288, 0); if fl_bad(fd) { return U64_ALL; }
    let room = cap - 1;
    let buf = flb_prefix(dst, cap, room);
    let n = 0; let i = 0; let result = U64_ALL;
    while i < FL_FILE fuel FL_FILE {
        i = i + 1;
        if n > room { break; }
        let r = syscall6(0, fd, buf + n, room - n, 0, 0, 0);
        if r == wsub(0, 4) { continue; }
        if r == 0 { result = n; break; }
        if fl_bad(r) || r > room - n { break; }
        n = n + r; if n == room { break; }
    }
    sys_close(fd);
    if n >= cap { return U64_ALL; }
    store8(dst + n, 0); return result;
}
// The scratch pool and file buffer: their only nonzero assignments, so
// each is 0 or the base of its whole mapping (span globals).
fn fl_maps() -> u64 { fl_pool = rt_mmap(FL_MEM); fl_data = rt_mmap(FL_FILE); return 0; }
// fl_data as the span of its first n <= FL_FILE bytes.
@span(return, n) fn fl_dat(n: u64) -> u64 {
    if fl_data == 0 || n > FL_FILE { return fl_die(70); }
    return fl_data;
}
// fl_read returns U64_ALL or a length below FL_FILE.
fn fl_load(path: u64) -> u64 {
    let n = fl_read(path, fl_dat(FL_FILE), FL_FILE); fl_n = n;
    if n > FL_FILE { return fl_die(74); } return n;
}
fn fl_fd(fd: u64) -> u64 {
    if fl_bad(fd) || fd > 2 { return fd; }
    let copy = fl_sys(72, fd, 1030, 3, 0);
    sys_close(fd); return copy;
}
@total @span(p, n) fn fl_write(fd: u64, p: u64, n: u64) -> u64 {
    if n > FL_FILE { return 1; }
    let i = 0; let tries = 0;
    while i < n && tries < FL_FILE fuel FL_FILE {
        tries = tries + 1; let r = syscall6(1, fd, p + i, n - i, 0, 0, 0);
        if r == wsub(0, 4) { continue; }
        if r == wsub(0, 11) { syscall6(7, bufaddr(fl_st), 0, 10, 0, 0, 0); continue; }
        if r == 0 || fl_bad(r) || r > n - i { return 1; }
        i = i + r;
    }
    return i != n;
}
fn fl_text(fd: u64, p: u64) -> u64 {
    let n = fl_len(p); if n > FL_FILE { return fl_die(70); } return fl_write(fd, fl_sp(p, n), n);
}
@span(p, n) fn fl_save(path: u64, p: u64, n: u64) -> u64 {
    let fd = sys_open(path, 524865, 384); if fl_bad(fd) { return fl_die(74); }
    let r = fl_write(fd, p, n); sys_close(fd); if r != 0 { return fl_die(74); } return 0;
}
@total fn fl_now() -> u64 {
    if syscall6(228, 1, bufaddr(fl_ts), 0, 0, 0, 0) != 0 { return U64_ALL; }
    let s = load64(bufaddr(fl_ts)); let ns = load64(bufaddr(fl_ts) + 8);
    if s > 18446744073709550 || ns >= 1000000000 { return U64_ALL; }
    return s * 1000 + ns / 1000000;
}
@total fn fl_signal() -> u64 {
    let r = syscall6(0, fl_sigfd, bufaddr(fl_info), 128, 0, 0, 0);
    if r == 128 { fl_cancel = load64(bufaddr(fl_info)) & 4294967295; }
    return fl_cancel;
}
fn fl_pause(ms: u64) -> u64 {
    let start = fl_now(); if start == U64_ALL { return fl_die(71); }
    let k = 0;
    while k < 1073741824 fuel 1073741824 {
        k = k + 1;
        if fl_signal() != 0 { return fl_die(128 + fl_cancel); }
        let now = fl_now(); if now == U64_ALL || now < start { return fl_die(71); }
        let el = now - start; if el >= ms { return 0; }
        let left = ms - el; if left > 10 { left = 10; }
        syscall6(7, bufaddr(fl_st), 0, left, 0, 0, 0);
    }
    return fl_die(71);
}
fn fl_args(exe: u64) -> u64 { fl_ac = 0; return fl_arg(exe); }
fn fl_arg(p: u64) -> u64 {
    if fl_ac >= 127 { return fl_die(70); }
    fl_av[fl_ac] = p; fl_ac = fl_ac + 1; fl_av[fl_ac] = 0; return 0;
}
fn fl_resolve(exe: u64) -> u64 {
    let n = fl_len(exe); let j = 0;
    if n >= FL_STR { return fl_die(70); }
    let e = fl_sp(exe, n);
    while j < n fuel FL_STR { if load8(e + j) == '/' { return exe; } j = j + 1; }
    let path = fl_default(bufaddr(fl_pathkey), bufaddr(fl_pathdefault)); let i = 0; let m = fl_len(path);
    if m >= FL_STR { return fl_die(70); }
    let ps = fl_sp(path, m);
    let it = 0;
    while i <= m && it < FL_STR fuel FL_STR {
        it = it + 1; let a = i;
        while i < m fuel FL_STR { if load8(ps + i) == ':' { break; } i = i + 1; }
        let p = exe;
        if i > a && i <= m { p = fl_cat(fl_cat(fl_copy(ps + a, i - a), bufaddr(fl_slash)), exe); }
        if fl_sys(21, p, 1, 0, 0) == 0 { return p; }
        i = i + 1;
    }
    return 0;
}
// WNOWAIT reserves the child PID while killing its process group. Never
// signal after ECHILD. No other waiters exist in this single-child adapter.
fn fl_observe() -> u64 {
    if fl_pid <= 1 { return 2; }
    store64(bufaddr(fl_info) + 16, 0);
    let r = fl_sys(247, 1, fl_pid, bufaddr(fl_info), 16777221);
    if r == wsub(0, 4) { return 0; }
    if r != 0 { if r == wsub(0, 10) { fl_pid = 0; fl_group = 0; } return 2; }
    if (load64(bufaddr(fl_info) + 16) & 4294967295) == fl_pid { return 1; }
    return 0;
}
fn fl_kill(sig: u64) -> u64 {
    if fl_pid <= 1 { return 1; }
    let target = fl_pid; if fl_group != 0 { target = wsub(0, fl_pid); }
    return syscall6(62, target, sig, 0, 0, 0, 0);
}
fn fl_stop() -> u64 {
    if fl_pid == 0 { return 0; }
    if fl_observe() == 2 { return 1; }
    fl_kill(15); let i = 0;
    while i < 100 fuel 100 {
        let r = fl_observe(); if r == 2 { return 1; } if r == 1 { break; }
        syscall6(7, bufaddr(fl_st), 0, 10, 0, 0, 0); i = i + 1;
    }
    fl_kill(9); i = 0;
    while i < 1048576 fuel 1048576 {
        let r = syscall6(61, fl_pid, bufaddr(fl_st), 1, 0, 0, 0);
        if r == fl_pid { fl_pid = 0; fl_group = 0; return 0; }
        if r == wsub(0, 10) { fl_pid = 0; fl_group = 0; return 1; }
        if r != 0 && r != wsub(0, 4) { return 1; }
        // Bounded reap, never block indefinitely on a failed helper.
        if i >= 1000 { return 1; }
        syscall6(7, bufaddr(fl_st), 0, 1, 0, 0, 0); i = i + 1;
    }
    return 1;
}
// File redirections avoid pipe deadlock; only fresh CLOEXEC fds >=3 are
// duped. The explicit timeout is a safety bound, not a proof of helper work.
fn fl_run(input: u64, output: u64, errors: u64, ms: u64) -> u64 {
    if fl_pid != 0 { return fl_die(71); }
    // A helper missing from PATH (jq on a fresh box) would otherwise end the
    // run with exit 1 and no output at all: say which one.
    let exe = fl_resolve(fl_av[0]);
    if exe == 0 { fl_text(2, bufaddr(fls_noexe_pre)); fl_text(2, fl_av[0]); fl_text(2, bufaddr(fls_noexe_end)); return 127; }
    let infd = U64_ALL; let outfd = U64_ALL; let errfd = U64_ALL;
    if input != 0 { infd = fl_fd(sys_open(input, 524288, 0)); }
    if output != 0 { outfd = fl_fd(sys_open(output, 524865, 384)); }
    if errors != 0 { errfd = fl_fd(sys_open(errors, 524865, 384)); }
    if (input != 0 && fl_bad(infd)) || (output != 0 && fl_bad(outfd)) || (errors != 0 && fl_bad(errfd)) { return fl_die(74); }
    let start = fl_now(); if start == U64_ALL { return fl_die(71); }
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        if fl_sys(109, 0, 0, 0, 0) != 0 { exit(126); }
        if input != 0 && syscall6(33, infd, 0, 0, 0, 0, 0) != 0 { exit(126); }
        if output != 0 && syscall6(33, outfd, 1, 0, 0, 0, 0) != 1 { exit(126); }
        if errors != 0 && syscall6(33, errfd, 2, 0, 0, 0, 0) != 2 { exit(126); }
        fl_sys(14, 1, bufaddr(fl_mask), 0, 8);
        // Ordinary function args accept global aggregate addresses.
        fl_sys(59, exe, fl_av, fl_env, 0); exit(127);
    }
    if input != 0 { sys_close(infd); } if output != 0 { sys_close(outfd); } if errors != 0 { sys_close(errfd); }
    if fl_bad(pid) { return 125; }
    fl_pid = pid; fl_group = 0;
    if fl_sys(109, pid, pid, 0, 0) == 0 || fl_sys(121, pid, 0, 0, 0) == pid { fl_group = 1; }
    else { fl_stop(); return 125; }
    let result = 125; let k = 0;
    while k < 1073741824 fuel 1073741824 {
        k = k + 1;
        let r = fl_observe(); if r == 2 { break; }
        if r == 1 {
            // waitid si_status (x86-64 offset 24) survives cleanup scratch.
            let status = load64(bufaddr(fl_info) + 24) & 4294967295;
            let code = load64(bufaddr(fl_info) + 8) & 4294967295;
            result = status; if code != 1 { result = 128 + status; } break;
        }
        if fl_signal() != 0 { result = 128 + fl_cancel; break; }
        let now = fl_now(); if now == U64_ALL || now < start { break; }
        if now - start >= ms { result = 124; break; }
        syscall6(7, bufaddr(fl_st), 0, 10, 0, 0, 0);
    }
    if fl_stop() != 0 { return fl_die(125); }
    if fl_cancel != 0 { return fl_die(128 + fl_cancel); }
    return result;
}
fn fl_cleanup() -> u64 {
    let result = fl_stop();
    if fl_pid != 0 { return 1; }
    let i = 0;
    while i < fl_nc && i < 16 fuel 16 { fl_sys(87, fl_clean[i], 0, 0, 0); i = i + 1; }
    if fl_owned != 0 { if fl_sys(84, fl_tmp, 0, 0, 0) != 0 { result = 1; } else { fl_owned = 0; } }
    return result;
}
fn fl_die(code: u64) -> ! { fl_cleanup(); exit(code); return code; }
fn fl_tempfile(name: u64) -> u64 {
    if fl_nc >= 16 { return fl_die(70); }
    let path = fl_cat(fl_cat(fl_tmp, bufaddr(fl_slash)), name);
    fl_clean[fl_nc] = path; fl_nc = fl_nc + 1; return path;
}
@halts("a test or tool: bad input or a failed check stops it");
