// uring_test.tl: tests and microbenchmark of store/uring.tl on a real file.
// Build: rt.tl store/uring.tl store/drivers/uring_test.tl.
//
//   uring_test 1 FILE items seed qd fault_pct fault_enter [setup_errno]
//       random batches (1..1000 items, random byte offsets) read through
//       ur_get_batch and, one by one, through a plain pread: every byte
//       must match and no item may come back short. fault_pct percent of
//       completions are rewritten to EAGAIN, EINTR or a short read, and
//       fault_enter percent of enters to EINTR (ur_fault_*); setup_errno
//       makes io_uring_setup fail with that errno (1 EPERM, 38 ENOSYS), so
//       every batch takes the pread fallback.
//   uring_test 2 FILE seed qd
//       items that cross or start past the end of the file: each must come
//       back short (counted), with the file's bytes and then zeros.
//   uring_test 3 FILE items seed qd
//       a forked child sets up its own ring and checks a batch against
//       pread, as does the parent after it.
//   uring_test 4 FILE items qd mode seed [random]
//       random 4 KiB-aligned page reads: mode 0 pread one at a time, 1 the
//       ring with qd in flight (batches of 256 items); prints reads/s.
//       random 1: posix_fadvise(POSIX_FADV_RANDOM) on the file first (no
//       readahead around a missed page).
//   uring_test 5
//       whether the ring is up, and why not.
//   uring_test 6 FILE
//       drops FILE's pages from the page cache (posix_fadvise DONTNEED;
//       clean pages, no root needed), so the next bench reads the device.
// Prints one "uring ..." line; exits 0 on success, 1 on a mismatch.

const UT_NB = 1024;
const UT_BYTES = 4194304;
const UT_NBW = 8192;
const UT_WORDS = 524288;

var ut_path: [u8; 4096];
var ut_arg: [u8; 40];
var ut_st: [u8; 256];
var ut_ts: [u8; 16];
var ut_status: [u8; 8];
var ut_rng: u64;
var ut_offs: u64;   // UT_NB words
var ut_bufs: u64;   // UT_NB words
var ut_a: u64;      // UT_BYTES: the ring's pages
var ut_b: u64;      // UT_BYTES: pread's pages
var ut_lbls: [u8; 512] = "uring items= batches= mismatches= short= ring= why= errno= enters= cqes= eagain= eintr= shortcq= preads= eof= faults= stale= expect_short= reads_per_s= ns= qd= mode= child= flags= dontneed= ";

// open(2) O_RDONLY of ut_path, NUL-terminated within its 4096 bytes (ut_path_arg).
@total fn ut_open() -> u64 {
    return syscall6(2, bufaddr(ut_path), 0, 0, 0, 0, 0);
}

@halts("unreviewed") fn ut_fsize(fd: u64) -> u64 {
    if syscall6(5, fd, bufaddr(ut_st), 0, 0, 0, 0) != 0 {
        exit(66);
    }
    return load64(bufaddr(ut_st) + 48);
}

@total @span(p, n) fn ut_pread(fd: u64, p: u64, n: u64, off: Off) -> u64 {
    return syscall6(17, fd, p, n, off, 0, 0);
}

@trusted("raw syscall: fadvise64(fd, 0, 0, POSIX_FADV_DONTNEED): no memory argument") fn ut_dontneed(fd: u64) -> u64 {
    return syscall6(221, fd, 0, 0, 4, 0, 0);
}

@trusted("raw syscall: fadvise64(fd, 0, 0, POSIX_FADV_RANDOM): no memory argument") fn ut_fadv_random(fd: u64) -> u64 {
    return syscall6(221, fd, 0, 0, 1, 0, 0);
}

@span(return, n) fn ut_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

@trusted("argv(i) into its own 4096-byte ut_path, at most 4095 bytes, then a NUL") fn ut_path_arg(i: u64) -> u64 {
    if i >= argc() {
        exit(64);
    }
    let n = argv(i, ut_path, 0, 4095);
    ut_path[n] = 0;
    return 0;
}

@trusted("argv(i) into its own 40-byte ut_arg, at most 32 bytes") fn ut_argv(i: u64) -> u64 {
    return argv(i, ut_arg, 0, 32);
}

fn ut_num(i: u64, dflt: u64) -> u64 {
    if i >= argc() {
        return dflt;
    }
    let n = ut_argv(i);
    if n > 32 {
        exit(64);
    }
    let v = 0;
    let j = 0;
    while j < n && j < 32 fuel 33 {
        let c = ut_arg[j];
        if c < '0' || c > '9' || v > 100000000000000000 {
            exit(64);
        }
        v = v * 10 + (c - '0');
        j = j + 1;
    }
    return v;
}

fn ut_ns() -> u64 {
    syscall6(228, 1, bufaddr(ut_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(ut_ts)), 1000000000), load64(bufaddr(ut_ts) + 8));
}

fn ut_rand(m: u64) -> u64 {
    let x = ut_rng;
    if x == 0 {
        x = 2463534242;
    }
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    ut_rng = x;
    if m == 0 {
        return 0;
    }
    return x % m;
}

// Label k of ut_lbls (space-separated), then v.
fn ut_kv(k: u64, v: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < 512 && ut_lbls[i] != 0 fuel 513 {
        let c = ut_lbls[i];
        if c == ' ' {
            w = wadd(w, 1);
        } else if w == k {
            put(c);
        }
        i = i + 1;
    }
    if k != 0 {
        put_num(v);
    }
    put(' ');
    return 0;
}

@span(return, UT_BYTES) fn ut_ap() -> u64 {
    if ut_a == 0 {
        exit(70);
    }
    return ut_a;
}

@span(return, UT_BYTES) fn ut_bp() -> u64 {
    if ut_b == 0 {
        exit(70);
    }
    return ut_b;
}

@span(return, UT_NBW) fn ut_op() -> u64 {
    if ut_offs == 0 {
        exit(70);
    }
    return ut_offs;
}

@span(return, UT_NBW) fn ut_bfp() -> u64 {
    if ut_bufs == 0 {
        exit(70);
    }
    return ut_bufs;
}

fn ut_setup() -> u64 {
    ut_a = ut_alloc(UT_BYTES);
    ut_b = ut_alloc(UT_BYTES);
    ut_offs = ut_alloc(UT_NBW);
    ut_bufs = ut_alloc(UT_NBW);
    let a = ut_ap();
    let bf = ut_bfp();
    let i = 0;
    while i < UT_NB fuel 1025 {
        store64(bf + i * 8, a + i * 4096);
        i = i + 1;
    }
    return 0;
}

// Fills both page sets with a pattern, so an item the ring never wrote
// cannot match pread's by chance.
fn ut_scribble() -> u64 {
    let a = ut_ap();
    let b = ut_bp();
    let i = 0;
    while i < UT_WORDS fuel 524289 {
        store64(a + i * 8, 6148914691236517205);
        store64(b + i * 8, 12297829382473034410);
        i = i + 1;
    }
    return 0;
}

// The reference: plain pread of each of the n pages, zeros past the end.
@pre(n <= 1024) fn ut_ref(fd: u64, n: u64) -> u64 {
    let b = ut_bp();
    let o = ut_op();
    let short = 0;
    let i = 0;
    while i < n fuel 1025 {
        let p = b + i * 4096;
        let k = 0;
        let t = 0;
        let go = 1;
        while k < 4096 && t < 64 && go == 1 fuel 65 {
            t = t + 1;
            let r = ut_pread(fd, p + k, 4096 - k, wadd(load64(o + i * 8), k));
            if r == 0 || slt(r, 0) == 1 || r > 4096 - k {
                go = 0;
            } else {
                k = k + r;
            }
        }
        if k < 4096 {
            short = wadd(short, 1);
            while k < 4096 fuel 4097 {
                store8(p + k, 0);
                k = k + 1;
            }
        }
        i = i + 1;
    }
    return short;
}

// Byte-different pages among the first n.
@pre(n <= 1024) fn ut_cmp(n: u64) -> u64 {
    let a = ut_ap();
    let b = ut_bp();
    let bad = 0;
    let i = 0;
    while i < n fuel 1025 {
        let j = 0;
        let same = 1;
        while j < 512 && same == 1 fuel 513 {
            let w = i * 512 + j;
            if load64(a + w * 8) != load64(b + w * 8) {
                same = 0;
            }
            j = j + 1;
        }
        if same == 0 {
            bad = wadd(bad, 1);
        }
        i = i + 1;
    }
    return bad;
}

fn ut_stats() -> u64 {
    ut_kv(5, ur_on());
    ut_kv(6, ur_why);
    ut_kv(7, ur_errno);
    ut_kv(23, ur_flags);
    ut_kv(8, ur_n_enter);
    ut_kv(9, ur_n_cqe);
    ut_kv(10, ur_n_eagain);
    ut_kv(11, ur_n_eintr);
    ut_kv(12, ur_n_short);
    ut_kv(13, ur_n_pread);
    ut_kv(14, ur_n_eof);
    ut_kv(15, ur_n_faults);
    ut_kv(16, ur_n_stale);
    return 0;
}

fn ut_openf(i: u64) -> u64 {
    ut_path_arg(i);
    let fd = ut_open();
    if slt(fd, 0) == 1 {
        exit(66);
    }
    return fd;
}

// Random batches against pread.
fn ut_eq(fd: u64, items: u64, qd: u64) -> u64 {
    let size = ut_fsize(fd);
    if size < 8192 {
        exit(66);
    }
    ur_set_qd(qd);
    let o = ut_op();
    let bf = ut_bfp();
    let done = 0;
    let batches = 0;
    let mism = 0;
    let short = 0;
    while done < items && batches < 1000000000 fuel 1000000001 {
        batches = batches + 1;
        let n = 1 + ut_rand(UT_NB);
        if n > 1000 {
            n = 1000;
        }
        let i = 0;
        while i < n fuel 1001 {
            store64(o + i * 8, ut_rand(size - 4096 + 1));
            i = i + 1;
        }
        ut_scribble();
        short = wadd(short, ur_get_batch(fd, o, bf, n));
        short = wadd(short, ut_ref(fd, n));
        mism = wadd(mism, ut_cmp(n));
        done = wadd(done, n);
    }
    ut_kv(0, 0);
    ut_kv(1, done);
    ut_kv(2, batches);
    ut_kv(3, mism);
    ut_kv(4, short);
    ut_kv(20, qd);
    ut_stats();
    put(10);
    flush();
    if mism != 0 || short != 0 {
        return 1;
    }
    return 0;
}

// Items across and past the end of the file.
fn ut_eof(fd: u64, qd: u64) -> u64 {
    let size = ut_fsize(fd);
    if size < 8192 {
        exit(66);
    }
    ur_set_qd(qd);
    let o = ut_op();
    let bf = ut_bfp();
    let n = 600;
    let expect = 0;
    let i = 0;
    while i < n fuel 601 {
        let k = ut_rand(4);
        let off = 0;
        if k == 0 {
            off = wsub(wsub(size, 1), ut_rand(4095));
            expect = wadd(expect, 1);
        } else if k == 1 {
            off = wadd(size, ut_rand(100000));
            expect = wadd(expect, 1);
        } else {
            off = ut_rand(size - 4096 + 1);
        }
        store64(o + i * 8, off);
        i = i + 1;
    }
    ut_scribble();
    let got = ur_get_batch(fd, o, bf, n);
    let refs = ut_ref(fd, n);
    let mism = ut_cmp(n);
    ut_kv(0, 0);
    ut_kv(1, n);
    ut_kv(3, mism);
    ut_kv(4, got);
    ut_kv(17, expect);
    ut_stats();
    put(10);
    flush();
    if mism != 0 || got != expect || refs != expect {
        return 1;
    }
    return 0;
}

// A child process with its own ring, then the parent.
fn ut_fork(fd: u64, items: u64, qd: u64) -> u64 {
    // the parent's ring first, so the child inherits a live one
    ur_set_qd(qd);
    let o = ut_op();
    let bf = ut_bfp();
    let size = ut_fsize(fd);
    if size < 8192 {
        exit(66);
    }
    store64(o, 0);
    store64(o + 8, 4096);
    ur_get_batch(fd, o, bf, 2);
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        let rc = ut_eq(fd, items, qd);
        exit(rc);
    }
    if slt(pid, 0) == 1 {
        exit(71);
    }
    syscall6(61, pid, bufaddr(ut_status), 0, 0, 0, 0);
    let st = load64(bufaddr(ut_status)) & 65535;
    let rc = ut_eq(fd, items, qd);
    ut_kv(0, 0);
    ut_kv(22, st);
    put(10);
    flush();
    if st != 0 {
        return 1;
    }
    return rc;
}

// Random aligned page reads per second.
fn ut_bench(fd: u64, items: u64, qd: u64, mode: u64) -> u64 {
    let size = ut_fsize(fd);
    let pages = size / 4096;
    if pages < 2 {
        exit(66);
    }
    ur_set_qd(qd);
    ur_set_min_batch(1);
    let o = ut_op();
    let bf = ut_bfp();
    let a = ut_ap();
    let n = 256;
    let done = 0;
    let short = 0;
    let t0 = ut_ns();
    let w = 0;
    while done < items && w < 1000000000 fuel 1000000001 {
        w = w + 1;
        let i = 0;
        while i < n fuel 257 {
            store64(o + i * 8, wmul(ut_rand(pages), 4096));
            i = i + 1;
        }
        if mode == 0 {
            let j = 0;
            while j < n fuel 257 {
                if ut_pread(fd, a + j * 4096, 4096, load64(o + j * 8)) != 4096 {
                    short = wadd(short, 1);
                }
                j = j + 1;
            }
        } else {
            short = wadd(short, ur_get_batch(fd, o, bf, n));
        }
        done = wadd(done, n);
    }
    let ns = wsub(ut_ns(), t0);
    let rate = 0;
    if ns > 0 {
        rate = wmul(done, 1000000000) / ns;
    }
    ut_kv(0, 0);
    ut_kv(1, done);
    ut_kv(4, short);
    ut_kv(21, mode);
    ut_kv(20, qd);
    ut_kv(19, ns);
    ut_kv(18, rate);
    ut_stats();
    put(10);
    flush();
    return 0;
}

fn main() -> u64 {
    let mode = ut_num(1, 0);
    ut_setup();
    if mode == 1 {
        let fd = ut_openf(2);
        ut_rng = ut_num(4, 1);
        ur_fault_rng = wadd(ut_rng, 7);
        let fp = ut_num(6, 0);
        let fe = ut_num(7, 0);
        if fp > 100 || fe > 100 {
            exit(64);
        }
        ur_fault_pct = fp;
        ur_fault_enter = fe;
        ur_fault_setup = ut_num(8, 0);
        return ut_eq(fd, ut_num(3, 10000), ut_num(5, 64));
    }
    if mode == 2 {
        let fd = ut_openf(2);
        ut_rng = ut_num(3, 1);
        return ut_eof(fd, ut_num(4, 64));
    }
    if mode == 3 {
        let fd = ut_openf(2);
        ut_rng = ut_num(4, 1);
        return ut_fork(fd, ut_num(3, 10000), ut_num(5, 64));
    }
    if mode == 4 {
        let fd = ut_openf(2);
        ut_rng = ut_num(6, 1);
        if ut_num(7, 0) == 1 && ut_fadv_random(fd) != 0 {
            exit(66);
        }
        return ut_bench(fd, ut_num(3, 100000), ut_num(4, 64), ut_num(5, 1));
    }
    if mode == 6 {
        let fd = ut_openf(2);
        let rc = ut_dontneed(fd);
        ut_kv(0, 0);
        ut_kv(24, rc);
        put(10);
        flush();
        return rc;
    }
    if mode == 5 {
        ut_kv(0, 0);
        ut_stats();
        put(10);
        flush();
        return 0;
    }
    exit(64);
    return 0;
}
