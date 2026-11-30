var wf_s0_process: [u8; 12] = "witness-fix";

// Linux x86_64 only, like sys.tl. No shell interpreter or shell-text exec.
// Each child owns a fresh process group. A monotonic deadline and output
// cap cover both it and inherited-pipe descendants; always kill/reap owner.
// Stdin is an anonymous memfd, avoiding pipe write/read deadlock.
var wf_av: [u64; 24];
var wf_pipe: [u8; 8];
var wf_clock: [u8; 16];
var wf_wait: [u8; 128];
var wf_poll: [u8; 8];
var wf_stat: [u8; 144];
var wf_sigzero: [u8; 32];
var wf_sigmask: [u8; 8];
var wf_dirents: [u8; 4096];
// The capture and the environment copy: span globals, each 0 or an
// rt_alloc block of JS_CAP (WF_CAP) bytes plus 8 MiB + 8 of slack.
const WF_CAPTURE_MAP = 276824072;
const WF_ENV_MAP = 16777224;
var wf_capture: u64;
var wf_captured: u64;
var wf_status: u64;
var wf_timeout: u64;
// Exact inherited env entries, retained as raw NUL-separated bytes in memory.
// No key allowlist, value substitution, logging or on-disk environment copy.
var wf_env_data: u64;
var wf_env_bytes: u64;
var wf_envp: u64;
// The raw syscall gate of the fetch tools: the calls tl0c's typed syscall
// table does not cover. Buffers the kernel writes are fixed here.
@trusted("raw syscall gate: poll with no descriptors (a sleep), setpgid, kill, prctl, lseek, fcntl, fchmod, fsync and madvise(MADV_DONTNEED) take integers or the caller's own capture block; read takes at most WF_CAP bytes into that block; waitid, fstat, rt_sigaction, rt_sigprocmask, signalfd4 and getdents64 get fixed private buffers of their size here; memfd_create, unlink and rename read NUL-terminated strings, execve also 0-terminated argv/envp tables, the caller built; any other number exits 4")
fn wf_sys(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    if n == 247 { c = bufaddr(wf_wait); } else if n == 5 { b = bufaddr(wf_stat); } else if n == 217 { b = bufaddr(wf_dirents); c = 4096; }
    else if n == 13 || n == 14 { b = bufaddr(wf_sigmask); if n == 13 || a == 2 { b = bufaddr(wf_sigzero); } c = 0; d = 8; } else if n == 289 { b = bufaddr(wf_sigmask); c = 8; }
    else if n == 0 { if c > 8388608 { return rt_fatal(4); } }
    else if n != 7 && n != 109 && n != 62 && n != 157 && n != 8 && n != 72 && n != 91 && n != 74 && n != 28 && n != 319 && n != 59 && n != 87 && n != 82 { return rt_fatal(4); }
    return syscall6(n, a, b, c, d, 0, 0);
}
// Ordinary function arguments pass global aggregate addresses; syscall6's
// intrinsic arguments require scalar values. Keep argv/envp bytes unchanged.
fn wf_execve(exe: u64, av: u64, env: u64) -> u64 {
    return wf_sys(59, exe, av, env, 0);
}
fn wf_now() -> u64 {
    if syscall6(228, 1, bufaddr(wf_clock), 0, 0, 0, 0) != 0 { wf_die(4); }
    return wadd(wmul(load64(bufaddr(wf_clock)), 1000), load64(bufaddr(wf_clock) + 8) / 1000000);
}
fn wf_pause(ms: u64) -> u64 {
    wf_sys(7, 0, 0, ms, 0); return 0;
}
// The dedicated witness process adopts same-group tool descendants. A group
// SIGKILL is asynchronous: reaping only its leader does not prove quiescence.
// Do not send another group signal after the reserved leader has been reaped.
fn wf_group_drain(group: WfLive) -> u64 {
    let deadline = wadd(wf_now(), 2000); let it = 0;
    while it < 1000000 fuel 1000000 {
        let r = syscall6(61, wsub(0, group), bufaddr(wf_wait), 1, 0, 0, 0);
        if r == wsub(0, 10) { return 0; } // ECHILD: all adopted group children reaped.
        if slt(r, 0) && r != wsub(0, 4) { return 1; } // only EINTR retries
        if wf_now() >= deadline { return 1; }
        if r == 0 { wf_pause(10); }
        it = it + 1;
    }
    return 1;
}
// A tool child (#665). The group SIGKILL is asynchronous and the tool's
// descendants keep the capture pipe open, so a child is finished only once
// its whole process group is gone. WfLive is linear (session types,
// docs/TYPESTATE.md): wf_fork makes one and wf_end is the only way to end
// it, and wf_end always kills the group, reaps the leader and drains the
// group. A leader-only wait cannot be written: the token goes nowhere else
// (122), and dropping it is 124.
session WfChild {
    -> WfLive by wf_fork;
    WfLive: wf_exited;
    WfLive: wf_group_drain;
    WfLive -> by wf_end;
    outlives;
}
var wf_drain_bad: u64;
// fork(2) for wf_run: 0 in the child. In the parent the child gets its own
// process group (parent-side setpgid closes the fork/exec race; the child
// sets it too). A fork error closes the three descriptors and dies.
fn wf_fork(fd: u64, rd: u64, wr: u64) -> WfLive {
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) { sys_close(fd); sys_close(rd); sys_close(wr); wf_die(4); }
    if pid != 0 { wf_sys(109, pid, pid, 0, 0); }
    return pid;
}
// 1 once the leader exited, 2 on a wait error, else 0. WNOWAIT keeps the
// owner PID reserved until wf_end's group cleanup.
fn wf_exited(c: WfLive) -> u64 {
    ex_zero_s(bufaddr(wf_wait) + 16, 8);
    let pid = c + 0;
    let w = wf_sys(247, 1, pid, bufaddr(wf_wait), 16777221);
    if w == 0 && (load64(bufaddr(wf_wait) + 16) & 4294967295) == pid { return 1; }
    if slt(w, 0) && w != wsub(0, 4) { return 2; }
    return 0;
}
// Kills only this invocation's group (with leftover descendants), reaps the
// leader and drains the group: the leader's status; wf_drain_bad is 1 when
// the group did not drain.
fn wf_end(c: WfLive) -> u64 {
    wf_sys(62, wsub(0, c), 9, 0, 0);
    // sys_wait on the leader: wait4, retried on EINTR, then its status.
    let st = bufaddr(sys_stb);
    store64(st, 0);
    let it = 0;
    while it < 1048576 && syscall6(SYS_WAIT4, c, st, 0, 0, 0, 0) == wsub(0, 4) fuel 1048576 {
        it = it + 1;
    }
    let w = load64(st) & 65535;
    let status = 128 + (w & 127);
    if (w & 127) == 0 {
        status = (w >> 8) & 255;
    }
    wf_drain_bad = wf_group_drain(c);
    return status;
}
@span(input, n) fn wf_run(input: u64, n: u64, timeout: u64) -> u64 {
    // PR_SET_CHILD_SUBREAPER is not inherited across fork; set it on this owner.
    if wf_sys(157, 36, 1, 0, 0) != 0 { wf_die(4); }
    if wf_envp == 0 || wf_capture == 0 { return wf_die(4); }
    let fd = wf_sys(319, bufaddr(wf_s0_process), 1, 0, 0);
    if slt(fd, 0) { wf_die(4); }
    if sys_write_all(fd, input, n) != 0 || wf_sys(8, fd, 0, 0, 0) != 0 { sys_close(fd); wf_die(4); }
    if syscall6(293, bufaddr(wf_pipe), 0, 0, 0, 0, 0) != 0 { sys_close(fd); wf_die(4); }
    let rd = load64(bufaddr(wf_pipe)) & 4294967295;
    let wr = load64(bufaddr(wf_pipe)) >> 32;
    let pid = wf_fork(fd, rd, wr);
    if pid == 0 {
        if wf_sys(109, 0, 0, 0, 0) != 0 { rt_fatal(127); }
        if slt(syscall6(33, fd, 0, 0, 0, 0, 0), 0) || slt(syscall6(33, wr, 1, 0, 0, 0, 0), 0) { rt_fatal(127); }
        sys_close(fd); sys_close(rd); sys_close(wr);
        // Forward every inherited entry unchanged, including absent versus
        // empty variables, duplicate names, order and wrapper settings.
        wf_execve(wf_av[0], wf_av, wf_envp);
        rt_fatal(127);
    }
    sys_close(fd); sys_close(wr);
    if slt(wf_sys(72, rd, 4, 2048, 0), 0) {
        wf_end(pid); sys_close(rd); return wf_die(4);
    }
    let deadline = wadd(wf_now(), timeout);
    let done = 0; let eof = 0; let bad = 0; let status = 0;
    wf_captured = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let got = wf_captured;
        if got >= WF_CAP { bad = 1; break; }
        let r = syscall6(0, rd, wf_capture + got, WF_CAP - got, 0, 0, 0);
        if r == 0 { eof = 1; }
        else if slt(r, 0) == 0 { if r > WF_CAP - got { bad = 1; break; } wf_captured = got + r; }
        else if r != wsub(0, 11) && r != wsub(0, 4) { bad = 1; break; }
        if done == 0 {
            let x = wf_exited(pid);
            if x == 1 { done = 1; }
            else if x == 2 { bad = 1; break; }
        }
        if done == 1 && eof == 1 { break; }
        if wf_now() >= deadline { bad = 1; break; }
        if slt(r, 0) || eof == 1 { wf_pause(10); }
    }
    // Kill only this invocation's group (including leftover descendants).
    status = wf_end(pid);
    let drained = wf_drain_bad;
    sys_close(rd);
    if drained != 0 { wf_die(4); }
    wf_status = 1;
    if bad == 0 && done == 1 && eof == 1 && status == 0 { wf_status = 0; }
    return wf_captured;
}
fn wf_cmd(path: u64) -> u64 {
    let i = 0;
    while i < 24 fuel 24 { wf_av[i] = 0; i = i + 1; }
    wf_av[0] = path; return 0;
}

// The parser/schema validator executes TL only, never tools, but still gets
// a deadline. WNOWAIT prevents PID reuse before this exact child is reaped.
// A schema child: a batch's JSON is parsed and checked in a fork, so the
// parent's memory stays untouched until the batch validates. Once forked it
// is a linear WfParsing token (docs/TYPESTATE.md) that only wf_schema_wait
// ends (reaped once it exits, or killed and reaped past its 10 s deadline),
// on every path and before any exit ("outlives;": a child left running
// keeps parsing and its pipes open, the class of #665).
session WfParse {
    -> WfParsing by wf_parse_fork;
    WfParsing -> by wf_schema_wait;
    outlives;
}
// fork(2): the child's pid in the parent, 0 in the child; a failed fork
// exits 4.
fn wf_parse_fork() -> WfParsing {
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) { wf_die(4); }
    return pid;
}
fn wf_schema_wait(c: WfParsing) -> u64 {
    let pid = c + 0;       // the pid, as a plain number (c ends at return)
    let deadline = wadd(wf_now(), 10000); let it = 0;
    while it < 1000000 fuel 1000000 {
        ex_zero_s(bufaddr(wf_wait) + 16, 8);
        let w = wf_sys(247, 1, pid, bufaddr(wf_wait), 16777221);
        if w == 0 && (load64(bufaddr(wf_wait) + 16) & 4294967295) == pid { return sys_wait(pid); }
        if slt(w, 0) && w != wsub(0, 4) { break; }
        if wf_now() >= deadline { break; }
        wf_pause(10); it = it + 1;
    }
    wf_sys(62, pid, 9, 0, 0); sys_wait(pid); return 1;
}
