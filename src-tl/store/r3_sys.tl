// r3_sys.tl: the raw system calls of the r3 root engine (store/r3.tl),
// prefix r3s_. Each the checker cannot check is an @trusted leaf with a row
// in docs/ARCHITECTURE.md's trusted table; getpid, kill and clock_gettime
// into its own buffer are checked (@total: tl0c/safety.tl sf_sys_ok's
// table), as is everything else in r3.

@deterministic;

const R3S_HALT = 86;

var r3s_ts: [u8; 16];
var r3s_ws: [u8; 16];

// The seam of r3's system calls: each function named here is the syscall
// with its argument and result handling only. spawn: shared and private
// anonymous mappings for the forked workers, fork, wait4, kill, futex,
// getpid, prctl, mprotect and madvise hints (no contents change); clock:
// clock_gettime.
world r3_sys_os { spawn: r3s_shm, r3s_wof, r3s_fork, r3s_rdonly, r3s_getpid, r3s_pdeath, r3s_futex, r3s_reap, r3s_kill, r3s_madv; clock: r3s_clock; }

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE); halts when it fails, so the result maps n bytes shared with the processes forked after it") @span(return, n) fn r3s_shm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if p > 18446744073709547520 {
        exit(R3S_HALT);
    }
    return p;
}

// One private page that fork(2) and clone(2) without CLONE_VM give the
// child zero-filled (MADV_WIPEONFORK, Linux 4.14): r3's producer handle
// (store/r3.tl r3_prod), so no forked copy of the producer holds it.
@trusted("raw syscalls: mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS), then madvise(p, 4096, MADV_WIPEONFORK); halts when either fails, so the result maps 4096 private bytes that every later fork's child sees as zero") @span(return, 4096) fn r3s_wof() -> u64 {
    let p = syscall6(9, 0, 4096, 3, 34, 18446744073709551615, 0);
    if p > 18446744073709547520 {
        exit(R3S_HALT);
    }
    if syscall6(28, p, 4096, 18, 0, 0, 0) != 0 {
        exit(R3S_HALT);
    }
    return p;
}

// A fork wrapper as tl0c knows one (its body returns the fork's result:
// tl0c/units.tl un_forkers), so an until-fork value such as r3's R3Prod
// read past a call of it is 118 (r3_respawn's workers, the stager).
@trusted("raw syscall: fork; 0 in the child, the child's pid in the parent, a negative errno (above 2^64 - 4096) when it fails") fn r3s_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscall: mprotect(a & ~4095, n rounded up to pages, PROT_READ) of a region the caller names (another store's shared map in a forked worker): no buffers; the result ignored") fn r3s_rdonly(a: u64, n: u64) -> u64 {
    let b = a & 18446744073709547520;
    syscall6(10, b, wadd(wsub(a, b), n), 1, 0, 0, 0);
    return 0;
}

@total fn r3s_getpid() -> u64 {
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscalls: prctl(PR_SET_PDEATHSIG, SIGKILL), then getppid: a worker dies with the process that forked it, and exits at once if that one is already gone") fn r3s_pdeath(ppid: u64) -> u64 {
    syscall6(157, 1, 9, 0, 0, 0, 0);
    if syscall6(110, 0, 0, 0, 0, 0, 0) != ppid {
        syscall6(231, 0, 0, 0, 0, 0, 0);
    }
    return 0;
}

// clock_gettime(clock) into its own 16-byte r3s_ts: nanoseconds.
@total fn r3s_clock(clock: u64) -> u64 {
    syscall6(228, clock, bufaddr(r3s_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(r3s_ts)), 1000000000), load64(bufaddr(r3s_ts) + 8));
}

// CLOCK_MONOTONIC, in nanoseconds.
fn r3s_now() -> u64 {
    return r3s_clock(1);
}

// futex(FUTEX_WAIT) on the shared word at a while it holds v, at most ns
// nanoseconds: returns at once when the word differs; spurious wakes are
// the caller's loop.
@trusted("raw syscall: futex on the 8-byte word at a (its declared span), from its two callers below: FUTEX_WAIT while it holds v (op 0) with the relative timeout in its own 16-byte r3s_ws, or FUTEX_WAKE of all (any other op)") @span(a, 8) fn r3s_futex(a: u64, op: u64, v: u64) -> u64 {
    if op == 0 {
        return syscall6(202, a, 0, v & 0xFFFFFFFF, bufaddr(r3s_ws), 0, 0);
    }
    return syscall6(202, a, 1, 2147483647, 0, 0, 0);
}

// futex(FUTEX_WAIT) while the word at a holds v, at most ns nanoseconds.
@span(a, 8) fn r3s_wait(a: u64, v: u64, ns: u64) -> u64 {
    pf_w64(bufaddr(r3s_ws), 16, 0, ns / 1000000000);
    pf_w64(bufaddr(r3s_ws), 16, 8, ns % 1000000000);
    r3s_futex(a, 0, v);
    return 0;
}

// futex(FUTEX_WAKE) of every waiter on the word at a.
@span(a, 8) fn r3s_wake(a: u64) -> u64 {
    r3s_futex(a, 1, 0);
    return 0;
}

// wait4(pid, &status, WNOHANG when nohang, NULL): the pid reaped, 0 when it
// still runs (nohang), or a negative errno; the reaped child's wait status
// in r3s_wst (r3s_wstatus).
var r3s_wst: [u8; 8];
@trusted("raw syscall: wait4(pid, its own 8-byte r3s_wst, nohang ? WNOHANG : 0, NULL): the kernel writes at most the 4-byte status there") fn r3s_reap(pid: u64, nohang: u64) -> u64 {
    return syscall6(61, pid, bufaddr(r3s_wst), nohang & 1, 0, 0, 0);
}

// The wait status of the child r3s_reap reaped last (exit code << 8, or the
// signal in the low 7 bits).
fn r3s_wstatus() -> u64 {
    return pf_r64(bufaddr(r3s_wst), 8, 0) & 0xFFFFFFFF;
}

@total fn r3s_kill(pid: u64, sig: u64) -> u64 {
    return syscall6(62, pid, sig, 0, 0, 0, 0);
}

@halts("halt primitive: stops the process") fn r3s_exit(code: u64) -> ! {
    exit(code);
    return 0;
}

@trusted("raw syscall: madvise(a, n, advice) on the caller's n-byte span at a, advice MADV_HUGEPAGE (14, a hint) or MADV_POPULATE_WRITE (23, the pages faulted in, zero as they were) from its two callers below: no contents change; its result is ignored") @span(a, n) fn r3s_madv(a: u64, n: u64, advice: u64) -> u64 {
    syscall6(28, a, n, advice, 0, 0, 0);
    return 0;
}

// madvise MADV_HUGEPAGE: a hint.
@span(a, n) fn r3s_huge(a: u64, n: u64) -> u64 {
    return r3s_madv(a, n, 14);
}

// madvise MADV_POPULATE_WRITE: the pages faulted in (zero, as they were).
@span(a, n) fn r3s_populate(a: u64, n: u64) -> u64 {
    return r3s_madv(a, n, 23);
}

// CLOCK_PROCESS_CPUTIME_ID: this process's CPU time in nanoseconds.
fn r3s_cpu() -> u64 {
    return r3s_clock(2);
}
