// node/hex.tl's startup regions (nd_map, nd_prefault, nd_region): a
// mapping pre-faulted by MADV_POPULATE_WRITE, and by the page touch an old
// kernel falls back to, is resident (mincore(2)) with its contents kept; a
// child forked after it reads a private region with no new minor fault
// (getrusage(2) ru_minflt), and a shared one once it pre-faulted it itself
// (the kernel copies no page tables of a shared mapping at fork). Prints
// one line per case: mode, path (1 madvise, 0 touch), resident pages, and
// the child's minor faults over a read of every page.

const NP_N = 8388608;          // 8 MiB: 2048 pages, at least ND_HUGE
const NP_PAGES = 2048;
var np_vec: [u8; 2048];        // mincore's one byte per page
var np_ru: [u8; 144];          // struct rusage
var np_st: [u8; 8];

@trusted("test: getrusage(2) RUSAGE_SELF into its own 144-byte buffer; ru_minflt at byte 64") fn np_minflt() -> u64 {
    syscall6(98, 0, bufaddr(np_ru), 0, 0, 0, 0);
    return load64(bufaddr(np_ru) + 64);
}

// Pages of [m, m + NP_N) resident; NP_PAGES + 1 when mincore fails.
@trusted("test: mincore(2) of the 8 MiB region the caller mapped into its own 2048-byte vector") fn np_resident(m: u64) -> u64 {
    if syscall6(27, m, NP_N, bufaddr(np_vec), 0, 0, 0) != 0 {
        return NP_PAGES + 1;
    }
    let k = 0;
    let i = 0;
    while i < NP_PAGES fuel 2048 {
        k = k + (np_vec[i] & 1);
        i = i + 1;
    }
    return k;
}

// Every page's first byte summed.
@trusted("test: loads of the first byte of each page of the 8 MiB region the caller mapped") fn np_read(m: u64) -> u64 {
    let s = 0;
    let p = 0;
    while p < NP_N fuel 2048 {
        s = wadd(s, load8(m + p));
        p = p + 4096;
    }
    return s;
}

// A child that reads every page (after its own nd_prefault when pre is 1)
// and exits with its new minor faults, at most 250.
@trusted("test: fork(2), the child reads the mapped region and exits; wait4(2) into its own 8-byte status") fn np_child(m: u64, pre: u64) -> u64 {
    let pid = nd_fork();
    if pid == 0 {
        if pre == 1 {
            nd_prefault(m, NP_N, 1);
        }
        np_minflt();                  // its own copy of the rusage buffer
        let f0 = np_minflt();
        let s = np_read(m);
        let f1 = np_minflt();
        let d = f1 - f0;
        if s == 1 {
            d = d + 1;
        }
        if d > 250 {
            d = 250;
        }
        exit(d);
        return 0;
    }
    syscall6(61, pid, bufaddr(np_st), 0, 0, 0, 0);
    let st = load64(bufaddr(np_st)) & 0xffffffff;
    if (st & 127) != 0 {
        return 255;
    }
    return (st >> 8) & 255;
}

fn np_line(name: u64, sh: u64, path: u64, res: u64, flt: u64) -> u64 {
    put(name);
    put(' ');
    put_num(sh);
    put(' ');
    put_num(path);
    put(' ');
    put_num(res);
    put(' ');
    put_num(flt);
    put('\n');
    flush();
    return 0;
}

// One case: a region of mode sh (1 shared, 0 private) pre-faulted by
// madvise (touch 1) or by the touch alone (touch 2); 0 when it passes.
@trusted("test: stores and loads inside the 8 MiB region it mapped (checked nonzero)") fn np_case(sh: u64, touch: u64) -> u64 {
    let m = nd_map(NP_N, sh);
    if m == 0 {
        return 1;
    }
    if np_resident(m) != 0 {
        return 2;
    }
    store8(m + 5, 7);                      // contents kept by the pre-fault
    store8(m + 4096 * 1000 + 9, 11);
    let path = nd_prefault(m, NP_N, touch);
    if touch == 2 && path != 0 {
        return 3;
    }
    if path > 1 {
        return 4;
    }
    let res = np_resident(m);
    if res != NP_PAGES {
        np_line('r', sh, path, res, 0);
        return 5;
    }
    if load8(m + 5) != 7 || load8(m + 4096 * 1000 + 9) != 11 || load8(m + 6) != 0 {
        return 6;
    }
    let flt = np_child(m, sh);
    np_line('c', sh, path, res, flt);
    if flt > 8 {
        return 7;
    }
    return 0;
}

fn main() -> u64 {
    let e = 0;
    let sh = 0;
    while sh < 2 && e == 0 fuel 2 {
        let touch = 1;
        while touch < 3 && e == 0 fuel 2 {
            e = np_case(sh, touch);
            if e != 0 {
                e = e + 10 * (sh * 2 + touch);
            }
            touch = touch + 1;
        }
        sh = sh + 1;
    }
    if e == 0 {
        // the shared region without the child's own pre-fault: its faults
        // are reported, not checked (one per page, or one per huge page)
        let m = nd_region(NP_N, 1);
        if m == 0 || np_resident(m) != NP_PAGES {
            e = 90;
        } else {
            np_line('s', 1, 1, NP_PAGES, np_child(m, 0));
        }
    }
    if e != 0 {
        put_num(e);
        put('\n');
        flush();
    }
    return e;
}
