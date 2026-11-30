// xe_sys.tl: the system leaves of the xe execution engine (prefix xo_):
// shared memory mapped before any fork (1 GiB or 2 MiB hugetlb pages when
// reserved, else plain pages with a THP hint), prefaulting, mlock, mbind,
// the page-fault counter, fork, pinning one
// process to one CPU, futex sleep and wake on single-writer words, clocks,
// and three machine-code leaves tl0 has no instruction for (rdtsc, pause,
// mfence), built once into a JIT page. Each raw syscall is an @trusted
// leaf whose reason says exactly what it touches; callers are checked.
//
// Shared words: every word in an xo_map mapping has one writer process;
// x86 keeps stores in order (TSO), and tl0c emits every load and store it
// is given, so a publish is a plain store after the payload's stores. The
// one reordering TSO allows, a later load passing an earlier store, matters
// only to a sleep/wake handshake (a sleeper's flag store then its load of
// the word it waits on, against the writer's word store then its load of
// the flag): put xo_fence() between the store and the load on both sides.

@deterministic;

const XO_HALT = 87;

// xo_map options.
const XO_PRIV = 1;          // MAP_PRIVATE (this process only) instead of MAP_SHARED
const XO_HUGETLB = 2;       // MAP_HUGETLB with 2 MiB pages first; falls back when none are reserved
const XO_THP = 4;           // madvise(MADV_HUGEPAGE) on a plain mapping (and on the hugetlb fallback)
const XO_NOTHP = 8;         // madvise(MADV_NOHUGEPAGE): 4 KiB pages even when THP is always on
const XO_POP = 16;          // prefault every page (MADV_POPULATE_WRITE, else a write per 4 KiB)
const XO_HUGE1G = 32;       // with XO_HUGETLB: 1 GiB hugetlb pages first, then 2 MiB, then plain

// What the last xo_map got (xo_got): its pages.
enum XoGot {
    Plain, // plain pages, no hint (shared memory with shmem THP off: 4 KiB)
    HugeTlb, // 2 MiB hugetlb pages
    Thp, // plain pages with MADV_HUGEPAGE accepted (huge only if the kernel's THP mode allows)
    Small4K, // plain pages with MADV_NOHUGEPAGE accepted
    Huge1G, // 1 GiB hugetlb pages
}
const XO_MAXB = 1099511627776; // the largest mapping xo_map takes (1 TiB)
var xo_got: XoGot;
var xo_popok: u64;          // 1 when the last XO_POP used MADV_POPULATE_WRITE, 0 when it fell back to touching

@total fn xo_bad(r: u64) -> u64 {
    return r >= 0xfffffffffffff000;
}

// n rounded up to a whole number of 2 MiB pages.
@total @pre(n < XO_MAXB) fn xo_r2m(n: u64) -> u64 {
    return (n + 2097151) / 2097152 * 2097152;
}

// n rounded up to a whole number of 1 GiB pages.
@total @pre(n < XO_MAXB) fn xo_r1g(n: u64) -> u64 {
    return (n + 1073741823) / 1073741824 * 1073741824;
}

@trusted("raw syscall: madvise(a, n, MADV_POPULATE_WRITE) on the caller's n-byte span at a; when the kernel refuses it (before Linux 5.14) rewrites the byte at every 4 KiB step with its own value, which faults the zero-filled pages in unchanged; 1 when the madvise did it") @span(a, n) fn xo_populate(a: u64, n: u64) -> u64 {
    if syscall6(28, a, n, 23, 0, 0, 0) == 0 {
        return 1;
    }
    let i = 0;
    while i < n fuel XO_MAXB {
        store8(a + i, load8(a + i));
        i = i + 4096;
    }
    return 0;
}

// The OS seam of xe's system leaves (tl0c/det.tl): each function named here
// is its syscall(s) plus argument and result marshalling, so a call to one
// ends a deterministic caller's reach; a simulation world defines the same.
world xe_os {
    clock: xo_now, xo_cpu, xo_tsc;
    spawn: xo_map, xo_wof, xo_fork, xo_getpid, xo_pdeath, xo_reap, xo_kill, xo_wait4, xo_wait, xo_wake, xo_pin, xo_allowed, xo_mlock, xo_mbind;
    disk: xo_unmap, xo_dontneed, xo_madv;
    env: xo_environ, xo_readf, xo_faults;
}

// n bytes of zeroed memory, shared with every process forked after the
// call unless XO_PRIV. With XO_HUGETLB it first asks for 2 MiB hugetlb
// pages (no MAP_NORESERVE: the mmap fails at once when too few are
// reserved, rather than SIGBUS at a later fault) and falls back to plain
// pages with the THP hint. xo_got says what it got. Halts when no mapping
// can be made.
@trusted("raw syscalls: mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED or MAP_PRIVATE | MAP_ANONYMOUS, with MAP_HUGETLB | MAP_HUGE_2MB and len = n rounded up to 2 MiB first when asked, else MAP_NORESERVE and len = n), then madvise(MADV_HUGEPAGE or MADV_NOHUGEPAGE) on that mapping, then xo_populate when asked; with XO_HUGE1G and XO_HUGETLB first the same with MAP_HUGE_1GB and len = n rounded up to 1 GiB; halts when the plain mmap fails, so the result maps at least n bytes") @span(return, n) @pre(n < XO_MAXB) fn xo_map(n: u64, opt: u64) -> u64 {
    let share = 1;
    if (opt & XO_PRIV) != 0 {
        share = 2;
    }
    xo_got = XoGot.Plain;
    xo_popok = 0;
    let p = 0;
    if (opt & XO_HUGETLB) != 0 && (opt & XO_HUGE1G) != 0 {
        // MAP_ANONYMOUS 0x20 | MAP_HUGETLB 0x40000 | MAP_HUGE_1GB (30 << 26)
        let g = syscall6(9, 0, xo_r1g(n), 3, share | 32 | 262144 | 2013265920, 18446744073709551615, 0);
        if xo_bad(g) == 0 {
            p = g;
            xo_got = XoGot.Huge1G;
        }
    }
    if p == 0 && (opt & XO_HUGETLB) != 0 {
        // MAP_ANONYMOUS 0x20 | MAP_HUGETLB 0x40000 | MAP_HUGE_2MB (21 << 26)
        let q = syscall6(9, 0, xo_r2m(n), 3, share | 32 | 262144 | 1409286144, 18446744073709551615, 0);
        if xo_bad(q) == 0 {
            p = q;
            xo_got = XoGot.HugeTlb;
        }
    }
    if p == 0 {
        // MAP_ANONYMOUS 0x20 | MAP_NORESERVE 0x4000
        p = syscall6(9, 0, n, 3, share | 32 | 16384, 18446744073709551615, 0);
        if xo_bad(p) == 1 {
            exit(XO_HALT);
        }
        if (opt & (XO_THP | XO_HUGETLB)) != 0 {
            if syscall6(28, p, n, 14, 0, 0, 0) == 0 {
                xo_got = XoGot.Thp;
            }
        } else if (opt & XO_NOTHP) != 0 {
            if syscall6(28, p, n, 15, 0, 0, 0) == 0 {
                xo_got = XoGot.Small4K;
            }
        }
    }
    if (opt & XO_POP) != 0 {
        xo_popok = xo_populate(p, n);
    }
    return p;
}

@trusted("raw syscall: munmap(a, len) of a mapping xo_map made with this n, len rounded to 2 MiB or 1 GiB as xo_map rounded it when got says hugetlb; the caller drops its span") @span(a, n) @pre(n < XO_MAXB) fn xo_unmap(a: u64, n: u64, got: XoGot) -> u64 {
    if got == XoGot.Huge1G {
        syscall6(11, a, xo_r1g(n), 0, 0, 0, 0);
    } else if got == XoGot.HugeTlb {
        syscall6(11, a, xo_r2m(n), 0, 0, 0, 0);
    } else {
        syscall6(11, a, n, 0, 0, 0, 0);
    }
    return 0;
}

// mlock(2) of the caller's n bytes at a: kept resident (no reclaim, no
// swap). 0, or a negative errno (EPERM / ENOMEM: RLIMIT_MEMLOCK too small
// without CAP_IPC_LOCK); the pages stay mapped either way. Hugetlb pages
// are never reclaimed, so it matters for the plain-page fallback.
@trusted("raw syscall: mlock(a, n) on the caller's n-byte span at a; touches no bytes") @span(a, n) fn xo_mlock(a: u64, n: u64) -> u64 {
    return syscall6(149, a, n, 0, 0, 0, 0);
}

// madvise(2) of the caller's n bytes at a (a and n multiples of 4096),
// advice adv: MADV_DONTNEED (4: a private anonymous mapping's pages there
// are freed and read zero-filled again on the next touch), MADV_DONTFORK
// (10: a child forked after it has no mapping there, so it inherits none of
// the parent's big private memory; a child must never touch the range) or
// MADV_DOFORK (11: undoes it). 0, or a negative errno.
@trusted("raw syscall: madvise(a, n, how) on the caller's n-byte span at a, how DONTNEED 4 (pages read back as zeros), DONTFORK 10 or DOFORK 11 (only what a later fork inherits); no bytes outside the span") @span(a, n) @pre(how >= 4 && how <= 11 && how != 5 && how != 6 && how != 7 && how != 8 && how != 9) fn xo_madv(a: u64, n: u64, how: u64) -> u64 {
    return syscall6(28, a, n, how, 0, 0, 0);
}
@total @span(a, n) fn xo_dontneed(a: u64, n: u64) -> u64 {
    return xo_madv(a, n, 4);
}
@total @span(a, n) fn xo_dontfork(a: u64, n: u64) -> u64 {
    return xo_madv(a, n, 10);
}
@total @span(a, n) fn xo_dofork(a: u64, n: u64) -> u64 {
    return xo_madv(a, n, 11);
}

// mbind(2) MPOL_PREFERRED of the caller's n bytes at a to NUMA node
// (below 64), before its pages are faulted in: they come from that node
// when it has memory. 0, or a negative errno (EINVAL on a one-node
// machine without the node). The mask is its own 8-byte global.
var xo_nmask: [u8; 8];
@trusted("raw syscall: mbind(a, n, MPOL_PREFERRED, &xo_nmask, 64, 0) on the caller's n-byte span at a, the node mask in its own 8-byte global with bit node set alone (node < 64 by the precondition); touches no bytes of the span") @span(a, n) @pre(node < 64) fn xo_mbind(a: u64, n: u64, node: u64) -> u64 {
    store64(bufaddr(xo_nmask), 1 << node);
    return syscall6(237, a, n, 1, bufaddr(xo_nmask), 64, 0);
}

// This process's minor and major page faults so far (getrusage(2)
// RUSAGE_SELF ru_minflt + ru_majflt): the fault meter's counter. A tl0
// process is one thread, so SELF is the thread.
var xo_ru: [u8; 144];
@insns(45) @trusted("raw syscall: getrusage(RUSAGE_SELF) into its own 144-byte xo_ru (struct rusage), reading ru_minflt @64 and ru_majflt @72") fn xo_faults() -> u64 {
    syscall6(98, 0, bufaddr(xo_ru), 0, 0, 0, 0);
    return wadd(load64(bufaddr(xo_ru) + 64), load64(bufaddr(xo_ru) + 72));
}

// Frames xo_stack goes down: 2048 of 32 bytes, 64 KiB of stack.
const XO_STKF = 2048;

// Write the stack d frames below the caller's, once. After fork(2) every
// private page is copy-on-write and the stack below the parent's deepest
// call is not mapped at all, so a child's first store to each stack page is
// a minor fault: the first time its hot loop goes deeper than before it
// would take one there. xm_attach (xe_mem.tl) and xq_attach (xe_ring.tl)
// call it; it is the only copy.
@rec(XO_STKF) fn xo_stack(d: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    return wadd(xo_stack(d - 1), 0);
}

// A fork wrapper as tl0c knows one (its body returns the fork's result), so
// until-fork units read past a call of it are 118.
@trusted("raw syscall: fork; 0 in the child, the child's pid in the parent, a negative errno (above 2^64 - 4096) when it fails") fn xo_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscall: getpid") fn xo_getpid() -> u64 {
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscalls: prctl(PR_SET_PDEATHSIG, SIGKILL), then getppid: a forked worker dies with the process that forked it, and exits at once if that one is already gone") fn xo_pdeath(ppid: u64) -> u64 {
    syscall6(157, 1, 9, 0, 0, 0, 0);
    if syscall6(110, 0, 0, 0, 0, 0, 0) != ppid {
        syscall6(231, 0, 0, 0, 0, 0, 0);
    }
    return 0;
}

@trusted("raw syscall: wait4(pid, NULL, 0, NULL): no buffers; the pid reaped or a negative errno") fn xo_reap(pid: u64) -> u64 {
    return syscall6(61, pid, 0, 0, 0, 0, 0);
}

@halts("halt primitive: stops the process") fn xo_exit(code: u64) -> ! {
    exit(code);
    return 0;
}

// sched_setaffinity(0, 128, mask of cpu alone): this process runs only on
// cpu from now on (a forked child inherits it until it pins itself). 0, or
// a negative errno (the CPU is offline or outside the cpuset).
var xo_mask: [u8; 128];
@trusted("raw syscall: sched_setaffinity(0, 128, xo_mask), the 128-byte mask in its own global array with bit cpu set alone (cpu < 1024 by the precondition)") @pre(cpu < 1024) fn xo_pin(cpu: u64) -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        xo_mask[i] = 0;
        i = i + 1;
    }
    xo_mask[cpu / 8] = 1 << (cpu % 8);
    return syscall6(203, 0, 128, bufaddr(xo_mask), 0, 0, 0);
}

// futex(FUTEX_WAIT) on the shared word at a while its low 32 bits hold v,
// at most ns nanoseconds: returns at once when the word differs; spurious
// wakes and the timeout are the caller's loop. Not FUTEX_PRIVATE: the
// word lives in a MAP_SHARED mapping that several processes map.
var xo_ws: [u8; 16];
@trusted("raw syscall: futex(a, FUTEX_WAIT, v, timeout) on the 8-byte word at a (its declared span), the relative timeout in its own 16-byte xo_ws") @span(a, 8) fn xo_wait(a: u64, v: u64, ns: u64) -> u64 {
    store64(bufaddr(xo_ws), ns / 1000000000);
    store64(bufaddr(xo_ws) + 8, ns % 1000000000);
    return syscall6(202, a, 0, v & 0xFFFFFFFF, bufaddr(xo_ws), 0, 0);
}

// futex(FUTEX_WAKE) of at most n sleepers on the word at a: how many woke.
@trusted("raw syscall: futex(a, FUTEX_WAKE, n) on the 8-byte word at a (its declared span)") @span(a, 8) fn xo_wake(a: u64, n: u64) -> u64 {
    return syscall6(202, a, 1, n & 0x7FFFFFFF, 0, 0, 0);
}

var xo_ts: [u8; 16];
@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) into its own 16-byte xo_ts; nanoseconds") fn xo_now() -> u64 {
    syscall6(228, 1, bufaddr(xo_ts), 0, 0, 0, 0);
    return load64(bufaddr(xo_ts)) * 1000000000 + load64(bufaddr(xo_ts) + 8);
}

var xo_cs: [u8; 16];
@trusted("raw syscall: clock_gettime(CLOCK_PROCESS_CPUTIME_ID) into its own 16-byte xo_cs; this process's CPU time in nanoseconds") fn xo_cpu() -> u64 {
    syscall6(228, 2, bufaddr(xo_cs), 0, 0, 0, 0);
    return load64(bufaddr(xo_cs)) * 1000000000 + load64(bufaddr(xo_cs) + 8);
}

// The machine-code leaves, one 4 KiB page made once (xo_jit_init) and
// read+exec from then on. Calls go through tl0c's call2, which saves and
// restores every register a caller may keep, so each costs a call plus
// those pushes and pops (a few ns) on top of its instruction.
//   +0  lfence; rdtsc; shl rdx, 32; or rax, rdx; ret   (xo_tsc)
//   +16 pause; ret                                      (xo_pause)
//   +32 mfence; ret                                     (xo_fence)
//   +48 sfence; ret                                     (xo_sfence)
//   +64 rdi = a block {dst, src, n}: while n >= 8 { rax = [src];
//       movnti [dst], rax; src += 8; dst += 8; n -= 8 }; ret   (xo_ntcpy)
// Each line below is 8 code bytes, little-endian; 0x90 (nop) pads.
//
// What one call into each leaf runs, in instructions on its longest path
// (the ret included): the consts their @jit forms are written in. The bytes
// are constants of this file and only xo_jit_init writes the page, so every
// process runs the same code: tests/xe_jit decodes each leaf with x86dec.tl
// (crypto/jit_bound.tl jb_bound, the decoder tl0c's @insns budgets use) and
// fails unless its bound equals these, and counts each one's
// instructions:u. No setup check: there is no builder whose output could
// differ from what the test decodes.
//   XO_JT   xo_tsc: lfence, rdtsc, shl, or, ret
//   XO_JP   xo_pause, XO_JF xo_fence, XO_JS xo_sfence: the instruction, ret
//   XO_JN_C + XO_JN_K * T   xo_ntcpy, T = n / 8 + 1 trips of its loop (the
//           last one the exit: cmp, jb, ret); so at most
//           XO_JN_C + XO_JN_K + XO_JN_KB * n with XO_JN_KB = XO_JN_K / 8
const XO_JT = 5;
const XO_JP = 2;
const XO_JF = 2;
const XO_JS = 2;
const XO_JN_C = 0;
const XO_JN_K = 8;
const XO_JN_KB = (XO_JN_K + 7) / 8;
// The leaves' offsets and lengths in the page (tests/xe_jit).
const XO_J_TSC = 0;
const XO_J_PAUSE = 16;
const XO_J_FENCE = 32;
const XO_J_SFENCE = 48;
const XO_J_NTCPY = 64;
const XO_J_NTLEN = 40;
var xo_jit: u64;

@once @trusted("raw mmap(2) of one 4096-byte private page, 104 constant code bytes stored into its first 104, then mprotect(2) to read+exec; the page's address goes to xo_jit, which only this function sets") fn xo_jit_init() -> u64 {
    if xo_jit != 0 {
        return xo_jit;
    }
    xo_jit = mmap(4096);
    let p = xo_jit;
    store64(p, 0xe2c148310fe8ae0f);
    store64(p + 8, 0x909090c3d0094820);
    store64(p + 16, 0x9090909090c390f3);
    store64(p + 24, 0x9090909090909090);
    store64(p + 32, 0x90909090c3f0ae0f);
    store64(p + 40, 0x9090909090909090);
    store64(p + 48, 0x90909090c3f8ae0f);
    store64(p + 56, 0x9090909090909090);
    // mov rdx, [rdi+16]; mov rsi, [rdi+8]; mov rdi, [rdi]
    // loop: cmp rdx, 8; jb done; mov rax, [rsi]; movnti [rdi], rax;
    // add rsi, 8; add rdi, 8; sub rdx, 8; jmp loop; done: ret
    store64(p + 64, 0x08778b4810578b48);
    store64(p + 72, 0x7208fa83483f8b48);
    store64(p + 80, 0x07c30f48068b4815);
    store64(p + 88, 0x08c7834808c68348);
    store64(p + 96, 0x90c3e5eb08ea8348);
    mprotect(p, 4096, 5);
    return p;
}

// The time-stamp counter (lfence; rdtsc): a count at the TSC's fixed rate,
// which is not the core clock under boost.
@jit(XO_JT, "the page at + 0 is straight-line: lfence; rdtsc; shl; or; ret (tests/xe_jit decodes it)") @trusted("call2 into xo_jit_init's read+exec page at offset 0: lfence; rdtsc; shl rdx, 32; or rax, rdx; ret, which touches no memory") fn xo_tsc() -> u64 {
    return call2(xo_jit_init(), 0, 0);
}

// One pause instruction: a spin-wait hint (tl0 has no pause).
@jit(XO_JP, "the page at + 16 is pause; ret (tests/xe_jit decodes it)") @trusted("call2 into xo_jit_init's read+exec page at offset 16: pause; ret, which touches no memory") fn xo_pause() -> u64 {
    call2(xo_jit_init() + 16, 0, 0);
    return 0;
}

// A full fence (mfence): no load after it passes a store before it.
@jit(XO_JF, "the page at + 32 is mfence; ret (tests/xe_jit decodes it)") @trusted("call2 into xo_jit_init's read+exec page at offset 32: mfence; ret, which touches no memory") fn xo_fence() -> u64 {
    call2(xo_jit_init() + 32, 0, 0);
    return 0;
}

// A store fence (sfence): every non-temporal store before it is globally
// visible before any store after it (an index store that publishes them).
@jit(XO_JS, "the page at + 48 is sfence; ret (tests/xe_jit decodes it)") @trusted("call2 into xo_jit_init's read+exec page at offset 48: sfence; ret, which touches no memory") fn xo_sfence() -> u64 {
    call2(xo_jit_init() + 48, 0, 0);
    return 0;
}

// Copy n bytes (n rounded down to a multiple of 8, n <= XO_NTMAX) from s to d with
// non-temporal stores (movnti): the lines go to memory, not this core's
// cache, so a consumer on another CCD reads them without a remote dirty
// line per 64 bytes. Weakly ordered: xo_sfence before the store that
// publishes them.
const XO_NTMAX = 4096;       // xo_ntcpy's n at most (a bounded call)
var xo_ntb: [u8; 32];
@jit(XO_JN_C + XO_JN_K + XO_JN_KB * n, "the page at + 64 runs n / 8 + 1 trips of its loop (n at + 16 of xo_ntb): XO_JN_C + XO_JN_K * (n / 8 + 1) (tests/xe_jit decodes it)") @pre(n <= XO_NTMAX) @trusted("call2 into xo_jit_init's read+exec page at offset 64 with rdi = its own 32-byte xo_ntb holding d, s and n: reads n & ~7 bytes at s and writes them at d (both the caller's n-byte spans), 8 at a time with movnti; touches nothing else") @span(d, n, s, n) fn xo_ntcpy(d: u64, s: u64, n: u64) -> u64 {
    store64(bufaddr(xo_ntb), d);
    store64(bufaddr(xo_ntb) + 8, s);
    store64(bufaddr(xo_ntb) + 16, n);
    call2(xo_jit_init() + 64, bufaddr(xo_ntb), 0);
    return 0;
}

// One private page that fork(2) gives every child zero-filled
// (MADV_WIPEONFORK, Linux 4.14): a per-process handle or role word that no
// forked copy inherits (xe_ring.tl's role).
@trusted("raw syscalls: mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS), then madvise(p, 4096, MADV_WIPEONFORK); halts when either fails, so the result maps 4096 private bytes that every later fork's child sees as zero") @span(return, 4096) fn xo_wof() -> u64 {
    let p = syscall6(9, 0, 4096, 3, 34, 18446744073709551615, 0);
    if xo_bad(p) == 1 {
        exit(XO_HALT);
    }
    if syscall6(28, p, 4096, 18, 0, 0, 0) != 0 {
        exit(XO_HALT);
    }
    return p;
}
// ---- process control (the topology's supervisor, src-tl/xe/xe_topo.tl) ----

// kill(pid, sig): 0 or a negative errno.
@trusted("raw syscall: kill(pid, sig): no buffers") fn xo_kill(pid: u64, sig: u64) -> u64 {
    return syscall6(62, pid, sig, 0, 0, 0, 0);
}

// wait4(pid, &status, WNOHANG when nohang, NULL), pid 2^64 - 1 for any
// child: the pid reaped, 0 when none has exited yet (nohang), or a negative
// errno (ECHILD: no child left). The status word goes to xo_wstat.
var xo_wst: [u8; 8];
var xo_wstat: u64;
@trusted("raw syscall: wait4(pid, xo_wst, nohang ? WNOHANG : 0, NULL), the status into its own 8-byte xo_wst, copied to xo_wstat") fn xo_wait4(pid: u64, nohang: u64) -> u64 {
    store64(bufaddr(xo_wst), 0);
    let r = syscall6(61, pid, bufaddr(xo_wst), nohang & 1, 0, 0, 0);
    xo_wstat = load64(bufaddr(xo_wst)) & 4294967295;
    return r;
}

// The CPUs this process may run on (sched_getaffinity into xo_amask): how
// many, 0 when the call fails. xo_cpu_nth(k) is the k-th of them.
var xo_amask: [u8; 128];
@trusted("raw syscall: sched_getaffinity(0, 128, xo_amask) into its own 128-byte global array, zeroed first") fn xo_allowed() -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        xo_amask[i] = 0;
        i = i + 1;
    }
    if xo_bad(syscall6(204, 0, 128, bufaddr(xo_amask), 0, 0, 0)) == 1 {
        return 0;
    }
    let n = 0;
    i = 0;
    while i < 1024 fuel 1024 {
        if ((xo_amask[i / 8] >> (i % 8)) & 1) == 1 {
            n = n + 1;
        }
        i = i + 1;
    }
    return n;
}

// The k-th allowed CPU of the last xo_allowed (k counts from 0), 1024 when
// there are not that many.
@total fn xo_cpu_nth(k: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < 1024 fuel 1024 {
        if ((xo_amask[i / 8] >> (i % 8)) & 1) == 1 {
            if n >= k {
                return i;
            }
            n = n + 1;
        }
        i = i + 1;
    }
    return 1024;
}

// 1 when cpu is among the last xo_allowed's CPUs.
@total fn xo_cpu_ok(cpu: u64) -> u64 {
    if cpu >= 1024 {
        return 0;
    }
    return (xo_amask[cpu / 8] >> (cpu % 8)) & 1;
}

// /proc/self/environ (NUL-separated NAME=value entries) into b[0..cap):
// its length, 0 when it cannot be read.
var xo_envp: [u8; 24] = "/proc/self/environ";
@trusted("raw syscalls: open(2) of the NUL-terminated path in its own xo_envp read-only, read(2) into the caller's cap bytes at b (its declared span), close(2)") @span(b, cap) fn xo_environ(b: u64, cap: u64) -> u64 {
    let n = 0;
    let fd = syscall6(2, bufaddr(xo_envp), 0, 0, 0, 0, 0);
    if xo_bad(fd) == 1 {
        return 0;
    }
    while n < cap fuel 4096 {
        let r = syscall6(0, fd, b + n, cap - n, 0, 0, 0);
        if xo_bad(r) == 1 || r == 0 {
            break;
        }
        n = n + r;
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return n;
}


// A small file whose NUL-terminated path is in xo_path (xo_path_put
// builds it) into xo_fbuf: its length, 0 when it cannot be read.
var xo_path: [u8; 128];
var xo_fbuf: [u8; 64];
@trusted("raw syscalls: open(2) of the path in its own 128-byte xo_path read-only (xo_path_put keeps byte 127 NUL), read(2) of at most 63 bytes into its own 64-byte xo_fbuf, close(2)") fn xo_readf() -> u64 {
    xo_path[127] = 0;
    let fd = syscall6(2, bufaddr(xo_path), 0, 0, 0, 0, 0);
    if xo_bad(fd) == 1 {
        return 0;
    }
    let r = syscall6(0, fd, bufaddr(xo_fbuf), 63, 0, 0, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if xo_bad(r) == 1 || r > 63 {
        return 0;
    }
    return r;
}

// Byte i of xo_path (i < 127; the path ends at the first NUL).
@total fn xo_path_put(i: u64, c: u64) -> u64 {
    if i < 127 {
        xo_path[i] = c & 255;
    }
    return 0;
}

var xo_l3a: [u8; 32] = "/sys/devices/system/cpu/cpu";
var xo_l3b: [u8; 24] = "/cache/index3/id";

// The id of the L3 cache CPU cpu sits behind (CPUs with one id share an
// L3: one CCD on Zen), from sysfs; XO_NOL3 when it cannot be read.
const XO_NOL3 = 18446744073709551615;
@total fn xo_l3id(cpu: u64) -> u64 {
    if cpu >= 1024 {
        return XO_NOL3;
    }
    let n = 0;
    let i = 0;
    while i < 32 && xo_l3a[i] != 0 fuel 32 {
        xo_path_put(n, xo_l3a[i]);
        n = wadd(n, 1);
        i = i + 1;
    }
    // the CPU's decimal digits (at most 4)
    let started = 0;
    let k = 0;
    while k < 4 fuel 4 {
        let d = 1;
        if k == 0 {
            d = 1000;
        } else if k == 1 {
            d = 100;
        } else if k == 2 {
            d = 10;
        }
        let q = (cpu / d) % 10;
        if q != 0 || started == 1 || k == 3 {
            xo_path_put(n, '0' + q);
            n = wadd(n, 1);
            started = 1;
        }
        k = k + 1;
    }
    i = 0;
    while i < 24 && xo_l3b[i] != 0 fuel 24 {
        xo_path_put(n, xo_l3b[i]);
        n = wadd(n, 1);
        i = i + 1;
    }
    xo_path_put(n, 0);
    let len = xo_readf();
    if len == 0 {
        return XO_NOL3;
    }
    let v = 0;
    let got = 0;
    i = 0;
    while i < len && i < 64 fuel 64 {
        let c = xo_fbuf[i];
        if c >= '0' && c <= '9' && v < 100000000 {
            v = v * 10 + (c - '0');
            got = 1;
        } else {
            break;
        }
        i = i + 1;
    }
    if got == 0 {
        return XO_NOL3;
    }
    return v;
}

