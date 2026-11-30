// Typed time and scheduling syscalls (tl0c/safety.tl sf_sys_ok):
// sched_yield and getpid pass no buffer; clock_gettime(clk, ts) needs 16
// bytes at ts; nanosleep(req, rem) 16 at req and a zero rem (or 16 at it).
// A span global of 16 bytes passes once its guard proves it nonzero.
// These @total functions hold no raw site. Runs: exit 42.
var ts: [u8; 16];
var rem: [u8; 16];
var g_ts: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

@total fn now() -> u64 {
    syscall6(228, 1, bufaddr(ts), 0, 0, 0, 0);
    return load64(bufaddr(ts));
}

@total fn now_g() -> u64 {
    if g_ts == 0 {
        return 0;
    }
    syscall6(228, 0, g_ts, 0, 0, 0, 0);
    return load64(g_ts + 8);
}

@total fn nap() -> u64 {
    store64(bufaddr(ts), 0);
    store64(bufaddr(ts) + 8, 1000);
    syscall6(35, bufaddr(ts), 0, 0, 0, 0, 0);
    return syscall6(35, bufaddr(ts), bufaddr(rem), 0, 0, 0, 0);
}

@total fn yld() -> u64 {
    syscall6(24, 0, 0, 0, 0, 0, 0);
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

fn main() -> ! {
    g_ts = t_mmap(16);
    now();
    now_g();
    nap();
    yld();
    exit(42);
    return 0;
}
