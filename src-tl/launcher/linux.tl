// Launcher-only Linux x86-64 adapters. UNACTIVATED / statically authored.
// Build after rt.tl, sys.tl, fetch_live/bytes.tl. No sys.tl changes. Strings NUL-ended,
// <= 1 MiB; argv/envp <= 8192 entries. Raw syscall spans need gate review.
const LP_CAP = 1048576;
const LP_EINTR = 18446744073709551612;
var lp_env: [u64; 8193];
var lp_ec: u64;
var lp_sentinels_ready: u64;
var lp_av: [u64; 128];
var lp_ac: u64;
var lp_buf: [u8; 65536];
var lp_stat: [u8; 256];
var lp_ts: [u8; 16];
var lp_siginfo: [u8; 128];
var lp_mask: [u8; 32];
var lp_sigfd: u64;
var lp_cancel: u64;
var lp_status: u64;
var lp_n: u64;
var lp_decimal_out: [u8; 8];
var lp_owned_temp: u64;
var lp_proc: [u8; 32] = "/proc/self/environ";
var lp_envbuf: [u8; LP_CAP];
var lp_path: [u8; 8] = "PATH";
var lp_default_path: [u8; 32] = "/usr/local/bin:/usr/bin:/bin";
var lp_slash: [u8; 2] = "/";
var lp_empty: [u8; 1];
var lp_equal: [u8; 2] = "=";
// Direct-child registry: only lp_fork creates entries, and wait/ECHILD
// retires them. PG=0 means signal only child, PG=pid is kernel-confirmed.
var lp_children: [u64; 128];
var lp_groups: [u64; 128];
var lp_same_group: u64;
var lp_waitinfo: [u8; 128];
var lp_chld_default: [u8; 32];

@total fn lp_bad(r: u64) -> u64 { return slt(r, 0); }
// The one C-string trust point. Every launcher string is NUL-terminated
// and <= 1 MiB: a NUL-ended literal global, an lp_copy/lp_cat/lp_dec arena
// copy (flb_copy/flb_cat/flb_fmt write the NUL), sys_argv's buffer, an
// lp_env entry lp_env_decode found NUL-terminated, or a suffix of one.
// Callers ask for at most the bytes before and including that NUL.
@trusted("launcher C strings: p is a NUL-terminated launcher string (literal global, lp_copy/lp_cat/lp_dec arena copy, sys_argv buffer, lp_env_decode entry, or a suffix of one) and n is at most its length plus its NUL") @span(return, n)
fn lp_sp(p: u64, n: u64) -> u64 { return p; }
@total fn lp_len(p: u64) -> u64 {
    if p == 0 { return 0; }
    let n = 0;
    while n < LP_CAP fuel LP_CAP {
        let s = lp_sp(wadd(p, n), 1);
        if load8(s) == 0 { return n; }
        n = n + 1;
    }
    return rt_fatal(70);
}
// Kernels receive only actual source lengths and the exact new allocation,
// never a fabricated LP_CAP-byte span for a short NUL-terminated string.
@total @span(p, n)
fn lp_copy(p: u64, n: u64) -> u64 {
    if n >= LP_CAP { return rt_fatal(70); }
    let cap = n + 1;
    let q = rt_alloc(cap);
    if flb_cat(q, cap, p, n, bufaddr(lp_empty), 0) != 0 { return rt_fatal(70); }
    return q;
}
// A fresh NUL-terminated copy of bytes [start, end) of an n-byte span.
@total @span(p, n) @pre(n < LP_CAP)
fn lp_slice(p: u64, n: u64, start: u64, end: u64) -> u64 {
    if end > n { return rt_fatal(70); }
    if start > end { return rt_fatal(70); }
    if start > n { return rt_fatal(70); }
    let len = end - start;
    let part = flb_prefix(p + start, n - start, len);
    return lp_copy(part, len);
}
@total fn lp_cat(first: u64, second: u64) -> u64 {
    let n = lp_len(first); let m = lp_len(second);
    if n >= LP_CAP || m >= LP_CAP - n { return rt_fatal(70); }
    let a = lp_sp(first, n); let b = lp_sp(second, m);
    let cap = n + m + 1;
    let q = rt_alloc(cap);
    if flb_cat(q, cap, a, n, b, m) != 0 { return rt_fatal(70); }
    return q;
}
@total fn lp_eq(a: u64, b: u64) -> u64 {
    let n = lp_len(a);
    if n != lp_len(b) { return 0; }
    let sa = lp_sp(a, n); let sb = lp_sp(b, n);
    return flb_eq(sa, sb, n);
}
// Unlike fetch's signed-63 decimal/hex parser, launcher policy accepts
// decimal-only full u64 and empty -> 0. A separate status keeps U64_ALL valid.
@total @span(p, n, out, 8) @pre(n < LP_CAP)
fn lp_decimal_bytes(p: u64, n: u64, out: u64) -> u64 {
    let i = 0; let v = 0;
    while i < n fuel LP_CAP {
        let c = load8(p + i);
        if c < '0' || c > '9' || v > 1844674407370955161 { return 64; }
        let d = c - '0';
        if v == 1844674407370955161 && d > 5 { return 64; }
        v = wadd(wmul(v, 10), d); i = i + 1;
    }
    store64(out, v); return 0;
}
@total fn lp_decimal(p: u64) -> u64 {
    let n = lp_len(p);
    if n >= LP_CAP { return rt_fatal(64); }
    let s = lp_sp(p, n);
    if lp_decimal_bytes(s, n, bufaddr(lp_decimal_out)) != 0 { return rt_fatal(64); }
    return load64(bufaddr(lp_decimal_out));
}
@total fn lp_dec(v: u64) -> u64 {
    let q = rt_alloc(32);
    if flb_fmt(q, 32, v, 10) != 0 { return rt_fatal(70); }
    return q;
}
// Preserve missing (0) versus exported empty (pointer to NUL). No env data
// ever goes to stdout/stderr or disk. Full inherited envp, not an allowlist.
@total fn lp_get(name: u64) -> u64 {
    let n = lp_len(name); let i = 0;
    if n >= LP_CAP { return rt_fatal(70); }
    let sn = lp_sp(name, n);
    while i < lp_ec && i < 8192 fuel 8192 {
        let p = lp_env[i];
        let pn = lp_len(p);
        if pn >= LP_CAP { return rt_fatal(70); }
        let sp = lp_sp(p, pn);
        if flb_env_match(sp, pn, sn, n) != 0 { return sp + n + 1; }
        i = i + 1;
    }
    return 0;
}
@total fn lp_default(name: u64, value: u64) -> u64 {
    let p = lp_get(name);
    if lp_len(p) == 0 { return value; }
    return p;
}
@total fn lp_set(name: u64, value: u64) -> u64 {
    let n = lp_len(name); let i = 0;
    if n >= LP_CAP { return rt_fatal(70); }
    let entry = lp_cat(lp_cat(name, bufaddr(lp_equal)), value);
    let sn = lp_sp(name, n);
    while i < lp_ec && i < 8192 fuel 8192 {
        let p = lp_env[i];
        let pn = lp_len(p);
        if pn >= LP_CAP { return rt_fatal(70); }
        let sp = lp_sp(p, pn);
        if flb_env_match(sp, pn, sn, n) != 0 { lp_env[i] = entry; return 0; }
        i = i + 1;
    }
    let ec = lp_ec;
    if ec >= 8192 { return rt_fatal(70); }
    lp_env[ec] = entry; lp_ec = ec + 1; lp_env[ec + 1] = 0; return 0;
}
// Shell assignment retains export attribute: absence remains absent;
// exported empty defaults and later assignments update existing env entries.
@total fn lp_assign(name: u64, value: u64) -> u64 {
    if lp_get(name) != 0 { lp_set(name, value); }
    return value;
}
// Bounded read rejects truncation, does not silently drain excess.
@total @span(dst, cap) @pre(cap <= LP_CAP)
fn lp_read(path: u64, dst: u64, cap: u64) -> u64 {
    let fd = sys_open(path, 524288, 0); lp_n = 0;
    if lp_bad(fd) { return 1; }
    let it = 0; let result = 1;
    while it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let offset = lp_n;
        if offset > cap { break; }
        let r = syscall6(0, fd, dst + offset, cap - offset, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if r == 0 { result = 0; break; }
        if lp_bad(r) || r > cap - offset { break; }
        lp_n = offset + r;
        if lp_n == cap { break; }
    }
    sys_close(fd); return result;
}
// Decode the exact bounded /proc environment bytes, retaining empty entries
// and entry order. Only successful complete NUL termination publishes envp.
@total @span(p, n) @pre(n < LP_CAP)
fn lp_env_decode(p: u64, n: u64) -> u64 {
    let i = 0; let entries = 0;
    lp_ec = 0;
    while i < n && entries < LP_CAP fuel LP_CAP {
        entries = entries + 1;
        if lp_ec >= 8192 { return 1; }
        lp_env[lp_ec] = p + i;
        lp_ec = lp_ec + 1;
        let terminated = 0;
        while i < n fuel LP_CAP {
            let c = load8(p + i);
            i = i + 1;
            if c == 0 { terminated = 1; break; }
        }
        if terminated == 0 { return 1; }
    }
    if i < n { return 1; }
    lp_env[lp_ec] = 0;
    return 0;
}

// Searches return an offset, never manufacture a capacity for a C string.
// start beyond n means no match; caller keeps its separate known byte span.
@total @span(p, n) @pre(n < LP_CAP)
fn lp_find_byte(p: u64, n: u64, start: u64, byte: u64) -> u64 {
    let i = start;
    if i > n { return n; }
    while i < n fuel LP_CAP {
        if load8(p + i) == byte { return i; }
        i = i + 1;
    }
    return n;
}

// Return the byte after the last delimiter, or zero if none. The bounded
// prefix is essential: basename searches stop before trailing slashes.
@total @span(p, n) @pre(n < LP_CAP)
fn lp_after_last(p: u64, n: u64, byte: u64) -> u64 {
    let i = n;
    while i > 0 && i <= n fuel LP_CAP {
        let previous = i - 1;
        if previous >= n { return 0; }
        if load8(p + previous) == byte { return i; }
        i = i - 1;
    }
    return 0;
}

@total @span(p, n) @pre(n < LP_CAP)
fn lp_basename_end(p: u64, n: u64) -> u64 {
    let end = n;
    while end > 1 && end <= n fuel LP_CAP {
        let previous = end - 1;
        if previous >= n { return end; }
        if load8(p + previous) != '/' { break; }
        end = end - 1;
    }
    return end;
}

// Raw kernel ABI leaves for the syscalls outside check0's syscall table
// (tl0c/safety.tl sf_sys_ok). Each allows only the listed numbers and
// passes scalars, launcher C strings (lp_sp) or the named static buffers;
// ownership and retry policy stay in the checked callers.
// The one raw syscall leaf. Its callers, the checked wrappers below, fix
// each request and prove every buffer span they pass.
@trusted("Linux x86-64 syscalls from a fixed list (any other number halts): scalar ioctl 16, fcntl 72, flock 73, fsync 74, umask 95, setpgid 109, setsid 112, getpgid 121, socketpair 53 and getrandom 318 into static buffers; stat 4, access 21, chdir 80, rename 82, mkdir 83, rmdir 84, unlink 87 and execve 59 on NUL-terminated launcher paths (lp_sp's strings) with the 0-terminated lp_av/lp_env tables; rt_sigaction 13, rt_sigprocmask 14, signalfd4 289 and waitid 247 on buffers whose spans the calling wrapper proves; raw kernel result")
fn lp_sys(nr: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    if nr != 4 && nr != 13 && nr != 14 && nr != 16 && nr != 21 && nr != 53 && nr != 59 && nr != 72 && nr != 73 && nr != 74 && nr != 80 && nr != 82 && nr != 83 && nr != 84 && nr != 87 && nr != 95 && nr != 109 && nr != 112 && nr != 121 && nr != 247 && nr != 289 && nr != 318 { exit(70); }
    return syscall6(nr, a, b, c, d, 0, 0);
}
@total fn lp_scalar_abi(nr: u64, a: u64, b: u64, c: u64) -> u64 {
    if nr == 16 && (b != 21518 || c != 0) { exit(70); }
    if nr == 72 && b != 4 && b != 1030 { exit(70); }
    if nr != 16 && nr != 72 && nr != 73 && nr != 74 && nr != 95 && nr != 109 && nr != 112 && nr != 121 { exit(70); }
    return lp_sys(nr, a, b, c, 0);
}
@total fn lp_path_abi(nr: u64, path: u64, arg: u64) -> u64 {
    if nr == 4 { return lp_sys(4, path, bufaddr(lp_stat), 0, 0); }
    if nr != 21 && nr != 80 && nr != 83 && nr != 84 && nr != 87 { exit(70); }
    return lp_sys(nr, path, arg, 0, 0);
}
@total fn lp_rename_abi(from: u64, to: u64) -> u64 {
    return lp_sys(82, from, to, 0, 0);
}
@total @span(buf, 32)
fn lp_sig_abi(nr: u64, a: u64, buf: u64, flags: u64) -> u64 {
    if nr == 13 || nr == 14 { return lp_sys(nr, a, buf, 0, 8); }
    if nr != 289 { exit(70); }
    return lp_sys(289, a, buf, 8, flags);
}
@total @span(info, 128)
fn lp_waitid_abi(pid: u64, info: u64, flags: u64) -> u64 {
    return lp_sys(247, 1, pid, info, flags);
}
@total fn lp_random_abi() -> u64 {
    return lp_sys(318, bufaddr(lp_stat), 8, 0, 0);
}
// Ordinary function arguments pass aggregate addresses; syscall6 intrinsic
// arguments do not. Keep the existing u64 argv/env tables and their exact
// pointer/terminator bytes, passing their addresses through this wrapper.
@total fn lp_execve(exe: u64, av: u64, env: u64) -> u64 {
    return lp_sys(59, exe, av, env, 0);
}
@total fn lp_init_env() -> u64 {
    // Scalar global initializers are not supported by build0. Initialize
    // exactly once: a later environment refresh must not forget owned FDs.
    if lp_sentinels_ready == 0 {
        lpa_master = U64_ALL; lpa_ctl = U64_ALL; lpa_childctl = U64_ALL;
        lp_sentinels_ready = 1;
    }
    // The environment bytes live in their own static 1 MiB, read once.
    if lp_read(bufaddr(lp_proc), bufaddr(lp_envbuf), LP_CAP) != 0 { return 1; }
    let p = bufaddr(lp_envbuf);
    if lp_n >= LP_CAP { return 1; }
    return lp_env_decode(p, lp_n);
}
@total fn lp_exists(p: u64) -> u64 {
    // stat follows symlinks, regular files only (matching shell -f).
    if lp_path_abi(4, p, 0) != 0 { return 0; }
    return (load64(bufaddr(lp_stat) + 24) & 61440) == 32768;
}
@total fn lp_executable(p: u64) -> u64 {
    return lp_exists(p) && lp_path_abi(21, p, 1) == 0;
}
@total fn lp_resolve(p: u64) -> u64 {
    let pn = lp_len(p);
    if pn >= LP_CAP { return rt_fatal(70); }
    let sp = lp_sp(p, pn);
    if lp_find_byte(sp, pn, 0, '/') < pn { return p; }
    let search = lp_default(bufaddr(lp_path), bufaddr(lp_default_path));
    let n = lp_len(search); let i = 0;
    if n >= LP_CAP { return rt_fatal(70); }
    let path = lp_sp(search, n);
    let it = 0;
    while i <= n && it < LP_CAP fuel LP_CAP {
        it = it + 1;
        let start = i;
        if start > n { return rt_fatal(70); }
        i = lp_find_byte(path, n, i, ':');
        if i < start || i > n { return rt_fatal(70); }
        let dir = lp_slice(path, n, start, i);
        let q = p;
        if i != start { q = lp_cat(lp_cat(dir, bufaddr(lp_slash)), p); }
        if lp_executable(q) { return q; }
        i = i + 1;
    }
    return 0;
}
@total fn lp_args() -> u64 { lp_ac = 0; lp_av[0] = 0; return 0; }
@total fn lp_arg(p: u64) -> u64 {
    if lp_ac >= 127 { return rt_fatal(70); }
    lp_av[lp_ac] = p; lp_ac = lp_ac + 1; lp_av[lp_ac] = 0; return 0;
}
@total fn lp_now() -> u64 {
    let now = lp_age_now();
    if now == U64_ALL { return rt_fatal(71); }
    return now;
}
@total fn lp_sleep(ms: u64) -> u64 {
    // Zero pollfds touch no bytes; keep an owned region for the typed ABI.
    syscall6(7, bufaddr(lp_stat), 0, ms, 0, 0, 0); return 0;
}
@total fn lp_signals() -> u64 {
    // Block HUP, INT, TERM; consume via nonblocking CLOEXEC signalfd.
    store64(bufaddr(lp_mask), 16387);
    // Ignore/SA_NOCLDWAIT inherited from the invoker must not auto-reap our
    // children and invalidate ownership. Applies before any launcher fork.
    if lp_sig_abi(13, 17, bufaddr(lp_chld_default), 0) != 0 { return 1; }
    if lp_sig_abi(14, 0, bufaddr(lp_mask), 0) != 0 { return 1; }
    lp_sigfd = lp_age_fd(lp_sig_abi(289, U64_ALL, bufaddr(lp_mask), 526336));
    return lp_bad(lp_sigfd);
}
@total fn lp_child_index(pid: u64) -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        if lp_children[i] == pid && pid > 1 && pid != U64_ALL { return i; }
        i = i + 1;
    }
    return U64_ALL;
}
// Fresh child only. Shared-group descendants belong to the outer refresh
// group: none may create another PG that outer cleanup cannot reach.
fn lp_fork() -> u64 {
    let slot = 0;
    while slot < 128 fuel 128 { if lp_children[slot] == 0 { break; } slot = slot + 1; }
    if slot == 128 { return U64_ALL; }
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        let i = 0;
        while i < 128 fuel 128 { lp_children[i] = 0; lp_groups[i] = 0; i = i + 1; }
        if lp_same_group == 0 && lp_scalar_abi(109, 0, 0, 0) != 0 { exit(126); }
        return 0;
    }
    if lp_bad(pid) { return U64_ALL; }
    lp_children[slot] = pid; lp_groups[slot] = 0;
    if lp_same_group == 0 {
        let r = lp_scalar_abi(109, pid, pid, 0);
        if r != 0 && lp_scalar_abi(121, pid, 0, 0) != pid {
            // No blind ownership claim after a failed setpgid. lp_stop's
            // unknown-PG path KILLs the direct child, observes terminal state
            // without reaping, THEN queries any group it established.
            lp_stop(pid); return U64_ALL;
        }
        lp_groups[slot] = pid;
    }
    return pid;
}
fn lp_signal() -> u64 {
    let r = syscall6(0, lp_sigfd, bufaddr(lp_siginfo), 128, 0, 0, 0);
    if r == 128 { lp_cancel = load64(bufaddr(lp_siginfo)) & 4294967295; }
    return lp_cancel;
}
@total fn lp_unblock() -> u64 {
    // Executed children inherit original env and default signal delivery.
    lp_sig_abi(14, 1, bufaddr(lp_mask), 0); return 0;
}
// Start structured argv with inherited envp; fd=U64_ALL means inherit.
// New process group makes timeout/cleanup cover helpers' descendants.
fn lp_spawn(infd: u64, outfd: u64, errfd: u64) -> u64 {
    let exe = lp_resolve(lp_av[0]);
    if exe == 0 { return U64_ALL; }
    flush(); let pid = lp_fork();
    if pid == 0 {
        lp_unblock();
        if infd != U64_ALL && syscall6(33, infd, 0, 0, 0, 0, 0) != 0 { exit(126); }
        if outfd != U64_ALL && syscall6(33, outfd, 1, 0, 0, 0, 0) != 1 { exit(126); }
        if errfd != U64_ALL && syscall6(33, errfd, 2, 0, 0, 0, 0) != 2 { exit(126); }
        lp_execve(exe, lp_av, lp_env);
        exit(127);
    }
    if lp_bad(pid) { return U64_ALL; }
    return pid;
}
// Observe without consuming the PID. ECHILD retires ownership immediately;
// no subsequent signal may use that numeric PID or PGID.
fn lp_observe(pid: u64, block: u64) -> u64 {
    let slot = lp_child_index(pid);
    if slot >= 128 { lp_status = 125; return 2; }
    let flags = 16777221;
    if block != 0 { flags = 16777220; }
    let i = 0;
    while i < 1048576 fuel 1048576 {
        i = i + 1; store64(bufaddr(lp_waitinfo) + 16, 0);
        let r = lp_waitid_abi(pid, bufaddr(lp_waitinfo), flags);
        if r == LP_EINTR { continue; }
        if r != 0 {
            if r == wsub(0, 10) { lp_children[slot] = 0; lp_groups[slot] = 0; }
            lp_status = 125; return 2;
        }
        let got = load64(bufaddr(lp_waitinfo) + 16) & 4294967295;
        if got == 0 { return 0; }
        if got == pid { return 1; }
        lp_status = 125; return 2;
    }
    lp_status = 125; return 2;
}
@total fn lp_reap(pid: u64, flags: u64) -> u64 {
    let slot = lp_child_index(pid);
    if slot >= 128 { lp_status = 125; return 2; }
    let i = 0;
    while i < 1048576 fuel 1048576 {
        i = i + 1; store64(bufaddr(lp_stat), 0);
        let r = syscall6(61, pid, bufaddr(lp_stat), flags, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if r == 0 { return 0; }
        if r != pid {
            if r == wsub(0, 10) { lp_children[slot] = 0; lp_groups[slot] = 0; }
            lp_status = 125; return 2;
        }
        lp_children[slot] = 0; lp_groups[slot] = 0;
        let st = load64(bufaddr(lp_stat)) & 65535;
        lp_status = (st >> 8) & 255;
        if (st & 127) != 0 { lp_status = 128 + (st & 127); }
        return 1;
    }
    lp_status = 125; return 2;
}
fn lp_kill(pid: u64, sig: u64) -> u64 {
    let slot = lp_child_index(pid);
    if slot >= 128 { return 1; }
    let target = pid;
    if lp_groups[slot] == pid { target = wsub(0, pid); }
    return syscall6(62, target, sig, 0, 0, 0, 0);
}
fn lp_stop(pid: u64) -> u64 {
    if pid == 0 || pid == U64_ALL { return 0; }
    let slot = lp_child_index(pid);
    if slot >= 128 || lp_observe(pid, 0) == 2 { return 1; }
    if lp_groups[slot] == 0 && lp_same_group == 0 {
        // Failed group setup: stop execution before discovering whether the
        // child won the setpgid race. It cannot exec on failed child setpgid.
        lp_kill(pid, 9);
        if lp_observe(pid, 1) != 1 { return 1; }
        if lp_scalar_abi(121, pid, 0, 0) == pid { lp_groups[slot] = pid; }
    } else {
        lp_kill(pid, 15); let start = lp_age_now(); let i = 0;
        while i < 100 fuel 100 {
            let observed = lp_observe(pid, 0);
            if observed == 2 { return 1; }
            let now = lp_age_now();
            if observed == 1 || now == U64_ALL || start == U64_ALL || now < start || now - start >= 1000 { break; }
            lp_sleep(10); i = i + 1;
        }
    }
    // Leader remains waitable and PID reserved until every group signal is
    // done. In shared refresh group this is only direct child; outer owner
    // separately kills the entire shared group, including stubborn workers.
    lp_kill(pid, 9);
    return lp_reap(pid, 0) != 1;
}
fn lp_wait(pid: u64, ms: u64) -> u64 {
    if pid == U64_ALL { return 127; }
    let start = lp_age_now();
    if start == U64_ALL { lp_stop(pid); return 125; }
    let turns = 0;
    while turns < 1073741824 fuel 1073741824 {
        turns = turns + 1;
        let r = lp_observe(pid, 0);
        if r == 2 { return 125; }
        if r == 1 {
            // Normal leader exit must not leave its owned group alive.
            if lp_stop(pid) != 0 { return 125; }
            return lp_status;
        }
        if lp_signal() != 0 { lp_stop(pid); return 128 + lp_cancel; }
        let now = lp_age_now();
        if now == U64_ALL || now < start { lp_stop(pid); return 125; }
        if ms != 0 && now - start >= ms { lp_stop(pid); return 124; }
        lp_sleep(10);
    }
    lp_stop(pid); return 125;
}
fn lp_stop_all() -> u64 {
    let i = 0; let result = 0;
    while i < 128 fuel 128 {
        let pid = lp_children[i];
        if pid != 0 && lp_stop(pid) != 0 { result = 1; }
        i = i + 1;
    }
    return result;
}
@total @span(p, n) @pre(n <= LP_CAP)
fn lp_write(fd: u64, p: u64, n: u64) -> u64 {
    let i = 0; let attempts = 0;
    while i < n && attempts < 1073741824 fuel 1073741824 {
        attempts = attempts + 1;
        let r = syscall6(1, fd, p + i, n - i, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if lp_bad(r) || r == 0 || r > n - i { return 1; }
        i = i + r;
    }
    return i != n;
}
@total fn lp_text(fd: u64, p: u64) -> u64 {
    let n = lp_len(p);
    if n >= LP_CAP { return 1; }
    let sp = lp_sp(p, n);
    return lp_write(fd, sp, n);
}
@total fn lp_stream(infd: u64, outfd: u64) -> u64 {
    let it = 0;
    while it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = syscall6(0, infd, bufaddr(lp_buf), 65536, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if r == 0 { return 0; }
        if lp_bad(r) || r > 65536 { return 1; }
        if lp_write(outfd, bufaddr(lp_buf), r) != 0 { return 1; }
    }
    return 1;
}
@total fn lp_unlink(p: u64) -> u64 { return lp_path_abi(87, p, 0); }
// Prefix then streaming copy to exclusive same-directory temp; fsync then
// rename. Does not hold arbitrarily large cache/node streams in memory.
fn lp_atomic(srcpath: u64, dstpath: u64, temp: u64, prefix: u64) -> u64 {
    let fd = sys_open(temp, 524481, 384);
    if lp_bad(fd) { return 1; }
    lp_owned_temp = temp;
    let r = lp_text(fd, prefix);
    if srcpath != 0 && r == 0 {
        let input = sys_open(srcpath, 524288, 0);
        if lp_bad(input) { r = 1; } else { r = lp_stream(input, fd); sys_close(input); }
    }
    if r == 0 && lp_scalar_abi(74, fd, 0, 0) != 0 { r = 1; }
    if sys_close(fd) != 0 { r = 1; }
    if r == 0 && lp_rename_abi(temp, dstpath) != 0 { r = 1; }
    if r != 0 { lp_unlink(temp); }
    lp_owned_temp = 0;
    return r;
}
fn lp_lock(path: u64) -> u64 {
    let fd = sys_open(path, 524353, 384);
    if lp_bad(fd) { return U64_ALL; }
    // Nonblocking lock + signal-aware retry; lock fd CLOEXEC.
    let turns = 0;
    while turns < 1073741824 fuel 1073741824 {
        turns = turns + 1;
        let r = lp_scalar_abi(73, fd, 6, 0);
        if r == 0 { return fd; }
        if r != LP_EINTR && r != wsub(0, 11) { break; }
        if lp_signal() != 0 { break; }
        lp_sleep(10);
    }
    sys_close(fd); return U64_ALL;
}

// Direct age PTY bridge; STATIC DRAFT, NOT COMPILED / VERIFIED / ACTIVATED.
// Only the four raw kernel ABI leaves below are trusted; ownership policy
// stays in ordinary checked functions. Candidate check0 remains UNRUN.
// Parent retains the leader as a waitable child until AFTER group cleanup:
// waitid(WNOWAIT) observes exits, wait4 reaps only after the final kill.
// A CLOEXEC socketpair gates exec: child sends READY only after setsid and
// terminal setup, then cannot exec/fork descendants until parent sends ACK.
// Thus before READY only our direct child can exist; after READY the new
// session/group is proven owned. Never use generic lp_stop/lp_wait here.
var lpa_master: u64;
var lpa_ctl: u64;
var lpa_childctl: u64;
var lpa_pid: u64;
var lpa_group: u64;
var lpa_sent: u64;
var lpa_pair: [u8; 8];
var lpa_word: [u8; 8];
var lpa_info: [u8; 128];
var lpa_clockbuf: [u8; 16];
var lpa_waitbuf: [u8; 8];
var lpa_default: [u8; 32];
var lpa_oldchld: [u8; 32];
var lpa_drop: [u8; 4096];
var lpa_line: [u8; LP_CAP];
var lpa_ptmx: [u8; 16] = "/dev/ptmx";
var lpa_pts: [u8; 16] = "/dev/pts/";
var lpa_d: [u8; 4] = "-d";
var lpa_o: [u8; 4] = "-o";

@total fn lp_age_now() -> u64 {
    if syscall6(228, 1, bufaddr(lpa_clockbuf), 0, 0, 0, 0) != 0 { return U64_ALL; }
    let sec = load64(bufaddr(lpa_clockbuf));
    let ns = load64(bufaddr(lpa_clockbuf) + 8);
    if sec > 18446744073709550 || ns >= 1000000000 { return U64_ALL; }
    return sec * 1000 + ns / 1000000;
}
// fd is freshly opened/created and owned. Shared by the PTY and launcher
// redirect paths: normalize away from 0/1/2 before any child redirection.
// In particular, dup2(fd, fd) would retain CLOEXEC and close it at exec.
@total fn lp_age_fd(fd: u64) -> u64 {
    if lp_bad(fd) || fd > 2 { return fd; }
    // fcntl F_DUPFD_CLOEXEC (1030), minimum fd 3.
    let copy = lp_scalar_abi(72, fd, 1030, 3);
    sys_close(fd); return copy;
}
// sigaction to the static zero (SIG_DFL) 32-byte action.
@total fn lp_age_default(sig: u64) -> u64 {
    return lp_sig_abi(13, sig, bufaddr(lpa_default), 0);
}
@total fn lp_chld_save_abi() -> u64 {
    return lp_sys(13, 17, bufaddr(lpa_default), bufaddr(lpa_oldchld), 8);
}
@total fn lp_ptm_abi(fd: u64, req: u64) -> u64 {
    if req != 1074025521 && req != 2147767344 { exit(70); }
    return lp_sys(16, fd, req, bufaddr(lpa_word), 0);
}
@total fn lp_pair_abi() -> u64 {
    return lp_sys(53, 1, 524289, 0, bufaddr(lpa_pair));
}
@total fn lp_age_observe() -> u64 {
    if lpa_pid == 0 { return 2; }
    store64(bufaddr(lpa_info) + 16, 0);
    let r = lp_waitid_abi(lpa_pid, bufaddr(lpa_info), 16777221);
    if r == LP_EINTR { return 0; }
    if r != 0 {
        // ECHILD means ownership was lost: do NOT signal this numeric PID.
        if r == wsub(0, 10) { lpa_pid = 0; lpa_group = 0; }
        return 2;
    }
    let pid = load64(bufaddr(lpa_info) + 16) & 4294967295;
    if pid == 0 { return 0; }
    if pid != lpa_pid { return 2; }
    return 1;
}
// kill 62: scalar signed pid or negative process-group target and signal.
@total fn lp_age_kill_abi(target: u64, sig: u64) -> u64 {
    return syscall6(62, target, sig, 0, 0, 0, 0);
}
@total fn lp_age_kill(sig: u64) -> u64 {
    if lpa_pid <= 1 || lpa_pid == U64_ALL { return 1; }
    let target = lpa_pid;
    if lpa_group != 0 { target = wsub(0, lpa_pid); }
    return lp_age_kill_abi(target, sig);
}
// Central cleanup for normal exit, deadline, cancel and every post-fork
// error. No allocating/string/fatal helper is called while child is owned.
// Keep zombie leader unreaped through TERM + KILL, even on ordinary exit,
// so descendants in the owned group cannot outlive the attempt or reuse ID.
@total fn lp_age_cleanup() -> u64 {
    let result = 0;
    if lpa_pid != 0 {
        // First check ECHILD without consuming the child; SIGCHLD was set to
        // default before fork, with no competing waiter in this synchronous API.
        let observed = lp_age_observe();
        if observed == 2 { result = 1; }
        if lpa_pid != 0 {
            lp_age_kill(15);
            let start = lp_age_now(); let i = 0;
            while i < 100 fuel 100 {
                if observed != 0 || start == U64_ALL { break; }
                let now = lp_age_now();
                if now == U64_ALL || now < start || now - start >= 1000 { break; }
                lp_sleep(10); observed = lp_age_observe(); i = i + 1;
            }
            if lpa_pid != 0 {
                lp_age_kill(9);
                let tries = 0;
                while tries < 1073741824 fuel 1073741824 {
                    tries = tries + 1;
                    let r = syscall6(61, lpa_pid, bufaddr(lpa_waitbuf), 0, 0, 0, 0);
                    if r == LP_EINTR { continue; }
                    if r != lpa_pid { result = 1; }
                    if r == lpa_pid || r == wsub(0, 10) { lpa_pid = 0; lpa_group = 0; }
                    break;
                }
                // Unexpected unreapable kernel failure remains visible and
                // forbids another attempt; never pretend this child is gone.
                if lpa_pid != 0 { result = 1; }
            }
        }
    }
    if lpa_master != U64_ALL { sys_close(lpa_master); lpa_master = U64_ALL; }
    if lpa_ctl != U64_ALL { sys_close(lpa_ctl); lpa_ctl = U64_ALL; }
    if lpa_childctl != U64_ALL { sys_close(lpa_childctl); lpa_childctl = U64_ALL; }
    let i = 0;
    while i < 4096 fuel 4096 { lpa_drop[i] = 0; i = i + 1; }
    return result;
}
// Bounded nonblocking drain: do not log terminal prompts/echo, and do not
// let a continuously writing child starve cancel, wait or deadline checks.
@total fn lp_age_drain() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        let r = syscall6(0, lpa_master, bufaddr(lpa_drop), 4096, 0, 0, 0);
        if r == 0 || r == LP_EINTR || r == wsub(0, 11) || r == wsub(0, 5) { return 0; }
        if lp_bad(r) || r > 4096 { return 1; }
        i = i + 1;
    }
    return 0;
}
// At most one write per turn. n includes newline and stays in static span;
// EINTR/EAGAIN leave offset untouched; positive short writes advance it.
@total fn lp_age_send(n: u64) -> u64 {
    let sent = lpa_sent;
    if n == 0 || n > LP_CAP || sent > n { return 1; }
    if sent == n { return 0; }
    let line = bufaddr(lpa_line);
    let r = syscall6(1, lpa_master, line + sent, n - sent, 0, 0, 0);
    if r == LP_EINTR || r == wsub(0, 11) { return 0; }
    if lp_bad(r) || r == 0 || r > n - sent { return 1; }
    lpa_sent = sent + r; return 0;
}
// Called in fork child only; all pointers/argv are prepared before fork.
fn lp_age_child(exe: u64, slavepath: u64) -> ! {
    sys_close(lpa_master); sys_close(lpa_ctl);
    if lp_bad(lp_scalar_abi(112, 0, 0, 0)) { exit(126); }
    // Session leader explicitly acquires this terminal, never caller's tty.
    let slave = lp_age_fd(sys_open(slavepath, 524546, 0));
    if lp_bad(slave) { exit(126); }
    if lp_scalar_abi(16, slave, 21518, 0) != 0 { exit(126); }
    if syscall6(33, slave, 0, 0, 0, 0, 0) != 0 { exit(126); }
    if syscall6(33, slave, 1, 0, 0, 0, 0) != 1 { exit(126); }
    if syscall6(33, slave, 2, 0, 0, 0, 0) != 2 { exit(126); }
    sys_close(slave);
    // Readiness is sent before exec, so an unacknowledged child cannot have
    // descendants. Parent owns the new session/group before writing ACK.
    store8(bufaddr(lpa_word), 1); let i = 0; let ready = 0;
    while i < 1048576 fuel 1048576 {
        i = i + 1;
        let r = syscall6(1, lpa_childctl, bufaddr(lpa_word), 1, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if r == 1 { ready = 1; } break;
    }
    if ready == 0 { exit(126); }
    store8(bufaddr(lpa_word), 0); i = 0; ready = 0;
    while i < 1048576 fuel 1048576 {
        i = i + 1;
        let r = syscall6(0, lpa_childctl, bufaddr(lpa_word), 1, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if r == 1 && load8(bufaddr(lpa_word)) == 1 { ready = 1; } break;
    }
    if ready == 0 { exit(126); }
    sys_close(lpa_childctl);
    // Reset launcher signal policy for age, including inherited ignored PIPE.
    if lp_age_default(1) != 0 || lp_age_default(2) != 0 || lp_age_default(15) != 0 { exit(126); }
    if lp_age_default(13) != 0 || lp_age_default(17) != 0 { exit(126); }
    if lp_sig_abi(14, 1, bufaddr(lp_mask), 0) != 0 { exit(126); }
    lp_scalar_abi(95, 63, 0, 0);
    // Exact inherited/launcher-overlaid lp_env: no SECRET overlay or argv.
    lp_execve(exe, lp_av, lp_env); exit(127);
    return 0;
}
fn lp_age_attempt(exe: u64, delay: u64, n: u64) -> u64 {
    if lpa_pid != 0 { return 1; }
    lpa_group = 0; lpa_sent = 0;
    let start = lp_age_now();
    if start == U64_ALL || start > U64_ALL - 28001 { return 1; }
    // O_RDWR|O_NOCTTY|O_CLOEXEC; unlock and query slave number (int32).
    lpa_master = lp_age_fd(sys_open(bufaddr(lpa_ptmx), 524546, 0));
    if lp_bad(lpa_master) { lpa_master = U64_ALL; return 1; }
    store64(bufaddr(lpa_word), 0);
    if lp_ptm_abi(lpa_master, 1074025521) != 0 { lp_age_cleanup(); return 1; }
    if lp_ptm_abi(lpa_master, 2147767344) != 0 { lp_age_cleanup(); return 1; }
    // Allocating helpers are allowed here only: no child exists yet.
    let slavepath = lp_cat(bufaddr(lpa_pts), lp_dec(load64(bufaddr(lpa_word)) & 4294967295));
    if lp_scalar_abi(72, lpa_master, 4, 2048) != 0 { lp_age_cleanup(); return 1; }
    if lp_pair_abi() != 0 { lp_age_cleanup(); return 1; }
    let pair = load64(bufaddr(lpa_pair));
    lpa_ctl = lp_age_fd(pair & 4294967295);
    lpa_childctl = lp_age_fd(pair >> 32);
    if lp_bad(lpa_ctl) || lp_bad(lpa_childctl) {
        if lp_bad(lpa_ctl) { lpa_ctl = U64_ALL; }
        if lp_bad(lpa_childctl) { lpa_childctl = U64_ALL; }
        lp_age_cleanup(); return 1;
    }
    if lp_scalar_abi(72, lpa_ctl, 4, 2048) != 0 { lp_age_cleanup(); return 1; }
    if lp_signal() != 0 { lp_age_cleanup(); return 1; }
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 { lp_age_child(exe, slavepath); exit(126); }
    if lp_bad(pid) { lp_age_cleanup(); return 1; }
    lpa_pid = pid; sys_close(lpa_childctl); lpa_childctl = U64_ALL;
    // Delay is measured from the new child's creation, not PTY allocation.
    start = lp_age_now();
    if start == U64_ALL || start > U64_ALL - 28001 { lp_age_cleanup(); return 1; }
    let sendat = start + delay; let deadline = sendat + 20000;
    let state = 0; let result = 1; let turns = 0;
    while turns < 1073741824 fuel 1073741824 {
        turns = turns + 1;
        if lp_signal() != 0 { break; }
        let now = lp_age_now();
        if now == U64_ALL || now < start { break; }
        if now >= deadline { result = 0; break; }
        if state == 0 {
            let r = syscall6(0, lpa_ctl, bufaddr(lpa_word), 1, 0, 0, 0);
            if r == 1 && load8(bufaddr(lpa_word)) == 1 { lpa_group = 1; state = 1; }
            else if r != LP_EINTR && r != wsub(0, 11) { break; }
        }
        if state == 1 {
            store8(bufaddr(lpa_word), 1);
            // sendto(MSG_NOSIGNAL) prevents a dead child socket raising PIPE.
            let r = syscall6(44, lpa_ctl, bufaddr(lpa_word), 1, 16384, 0, 0);
            if r == 1 { state = 2; sys_close(lpa_ctl); lpa_ctl = U64_ALL; }
            else if r != LP_EINTR && r != wsub(0, 11) { break; }
        }
        if state == 2 {
            if lp_age_drain() != 0 { break; }
            let observed = lp_age_observe();
            if observed == 1 { result = 0; break; }
            if observed == 2 { break; }
            if now >= sendat && lp_age_send(n) != 0 { break; }
        }
        lp_sleep(10);
    }
    if lp_age_cleanup() != 0 { result = 1; }
    return result;
}
// Static owned passphrase buffer: copy exact bytes, append one LF, erase
// that same interval after use. The original secret itself is not modified.
@total @span(secret, n) @pre(n < LP_CAP)
fn lp_age_prepare(secret: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel LP_CAP {
        lpa_line[i] = load8(secret + i);
        i = i + 1;
    }
    lpa_line[n] = 10;
    return 0;
}

@total @pre(n < LP_CAP)
fn lp_age_erase(n: u64) -> u64 {
    let i = 0;
    while i <= n && i < LP_CAP fuel LP_CAP {
        lpa_line[i] = 0;
        i = i + 1;
    }
    return 0;
}

// Public synchronous operation. Prepare/validate/copy everything before
// ownership; status 0 means a nonempty output exists, NOT successful age
// status or valid key. Caller still requires exactly 32 decrypted bytes.
// Call only before other launcher children; uses globals, not reentrant.
@span(secret, secret_n)
fn lp_age(age: u64, source: u64, output: u64, secret: u64, secret_n: u64) -> u64 {
    if lpa_pid != 0 || secret == 0 || secret_n >= LP_CAP || secret > U64_ALL - secret_n { return 1; }
    let exe = lp_resolve(age);
    if exe == 0 { return 1; }
    lp_args(); lp_arg(age); lp_arg(bufaddr(lpa_d)); lp_arg(bufaddr(lpa_o)); lp_arg(output); lp_arg(source);
    if lp_age_prepare(secret, secret_n) != 0 { return 1; }
    // Ensure children remain waitable even if invoking environment ignored
    // SIGCHLD/SA_NOCLDWAIT. Restore exact parent's action only after reaping.
    let installed = lp_chld_save_abi() == 0;
    let result = 1;
    if installed {
        let delay = 1000; let tries = 0;
        while delay <= 8000 && tries < 4 fuel 4 {
            tries = tries + 1;
            if lp_signal() != 0 { break; }
            let st = lp_age_attempt(exe, delay, secret_n + 1);
            if lp_signal() != 0 || lpa_pid != 0 { break; }
            // A kernel/ownership failure is not an age exit status and must
            // not be hidden by partial output. Ordinary nonzero age exits
            // still return st=0 from the attempt (observed terminal child).
            if st != 0 { break; }
            // Preserve original retry rule, including age's partial nonempty
            // output. Never delete/truncate output between attempts.
            if lp_path_abi(4, output, 0) == 0 {
                if load64(bufaddr(lp_stat) + 48) != 0 { result = 0; break; }
            }
            delay = delay * 2;
        }
        if lpa_pid == 0 {
            if lp_sig_abi(13, 17, bufaddr(lpa_oldchld), 0) != 0 { result = 1; }
        } else { result = 1; }
    }
    lp_age_erase(secret_n);
    return result;
}
@halts("startup: a bad flag or environment stops the launcher");
