// v2_wal_file.tl: store/v2_wal.tl's device on a real file (prefix v2wd_),
// wal.v2 beside state.v2 (or <name>.wal: store/v2_wal.tl v2w_walpath). The
// raw syscalls sit in the @trusted functions below (rows in
// ARCHITECTURE.md's trusted table). The state file's flock
// (store/v2_file.tl) keeps a second process out of the datadir, and so out
// of its WAL. The ring is the file but its last page (the header that names
// the datadir's WAL id), grown once with fallocate.

@deterministic;

const V2WD_EINTR = 18446744073709551612;   // -4

var v2wd_fd: u64;
var v2wd_isopen: u64;
var v2wd_bytes: u64;
var v2wd_st: [u8; 256];
var v2wd_ts: [u8; 16];
var v2wd_path: [u8; 4096];

// The WAL file's syscalls, its forked syncer and the forked mergers' and
// readers' process calls (store/v2_wal_sim.tl defines the same functions
// over the simulated disk).
world v2_wal_file_os { disk: v2wd_open_fd, v2wd_grow_fd, v2wd_pread1, v2wd_pwrite1, v2wd_sync, v2wd_syncer_loop, v2wd_close; spawn: v2wd_syncer_start, v2wd_sync_req, v2wd_sync_ans, v2wd_sync_close_fds, v2wd_fork, v2wd_wait, v2wd_kill, v2wd_getpid, v2wd_pdeath, v2wd_shm; rand: v2wd_nonce; clock: v2wd_nap; }

@trusted("raw syscalls: open(O_RDWR | O_CLOEXEC, with O_CREAT when create is 1) of v2wd_path, which v2wd_open NUL-terminates within its 4096 bytes; fstat into its own 256-byte v2wd_st (st_size at +48); close on failure") fn v2wd_open_fd(create: u64) -> u64 {
    let fl = 524290;
    if create == 1 {
        fl = 524354;
    }
    let fd = syscall6(2, bufaddr(v2wd_path), fl, 420, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 7;
    }
    if syscall6(5, fd, bufaddr(v2wd_st), 0, 0, 0, 0) != 0 {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        return 7;
    }
    v2wd_fd = fd;
    v2wd_isopen = 1;
    v2wd_sown = syscall6(39, 0, 0, 0, 0, 0, 0);
    v2wd_bytes = load64(bufaddr(v2wd_st) + 48) / 4096 * 4096;
    return 0;
}

// The WAL file at path (NUL-terminated within 4096 bytes): 0, or 7.
@span(path, 4096) fn v2wd_open(path: u64, create: u64) -> u64 {
    if v2wd_isopen == 1 {
        return 6;
    }
    let i = 0;
    while i < 4095 fuel 4095 {
        let c = load8(path + i);
        v2wd_path[i] = c;
        if c == 0 {
            return v2wd_open_fd(create & 1);
        }
        i = i + 1;
    }
    return 7;
}

@total fn v2wd_size() -> u64 {
    return v2wd_bytes;
}

@trusted("raw syscalls: fallocate(fd, 0, 0, size), or ftruncate(fd, size) when the filesystem refuses fallocate, on the open WAL file") fn v2wd_grow_fd(size: u64) -> u64 {
    if syscall6(285, v2wd_fd, 0, 0, size, 0, 0) != 0 {
        if syscall6(77, v2wd_fd, size, 0, 0, 0, 0) != 0 {
            return 1;
        }
    }
    return 0;
}

fn v2wd_grow(size: u64) -> u64 {
    if v2wd_isopen == 0 {
        return 1;
    }
    if size <= v2wd_bytes {
        return 0;
    }
    if v2wd_grow_fd(size) != 0 {
        return 1;
    }
    v2wd_bytes = size;
    return 0;
}

@trusted("raw syscall: pread64 of at most n bytes at off of the WAL file into the n-byte span dst") @span(dst, n) fn v2wd_pread1(dst: u64, n: u64, off: Off) -> u64 {
    return syscall6(17, v2wd_fd, dst, n, off, 0, 0);
}

@trusted("raw syscall: pwrite64 of at most n bytes of the n-byte span src at off of the WAL file") @span(src, n) fn v2wd_pwrite1(src: u64, n: u64, off: Off) -> u64 {
    return syscall6(18, v2wd_fd, src, n, off, 0, 0);
}

@span(dst, n) fn v2wd_read(off: Off, dst: u64, n: u64) -> u64 {
    let k = 0;
    let t = 0;
    while k < n && t < 1048576 fuel 1048576 {
        t = t + 1;
        let room = n - k;
        let r = v2wd_pread1(mpt_sl(dst, n, k, room), room, wadd(off, k));
        if r == V2WD_EINTR {
            r = 0;
        } else if r == 0 || slt(r, 0) == 1 || r > room {
            return 1;
        }
        k = k + r;
    }
    if k != n {
        return 1;
    }
    return 0;
}

@span(src, n) fn v2wd_write(off: Off, src: u64, n: u64) -> u64 {
    let k = 0;
    let t = 0;
    while k < n && t < 1048576 fuel 1048576 {
        t = t + 1;
        let room = n - k;
        let r = v2wd_pwrite1(mpt_sl(src, n, k, room), room, wadd(off, k));
        if r == V2WD_EINTR {
            r = 0;
        } else if r == 0 || slt(r, 0) == 1 || r > room {
            return 1;
        }
        k = k + r;
    }
    if k != n {
        return 1;
    }
    return 0;
}

@trusted("raw syscall: fdatasync of the open WAL file") fn v2wd_sync() -> u64 {
    if syscall6(75, v2wd_fd, 0, 0, 0, 0, 0) != 0 {
        return 1;
    }
    return 0;
}

// Bytes [0, n) of the WAL file written with zeros, then synced: a fresh
// ring (store/v2_wal.tl v2w_prewrite). fallocate leaves unwritten extents,
// and the first write into one costs a metadata journal commit at its
// fdatasync (75 us appending against 17 us overwriting written blocks,
// docs/engine/microbench.md); written once here, every record's sync is an
// overwrite. Zeros are no record (a record's first word is V2W_MAGIC), as
// the unwritten extents read before. 0, or 1 when a write failed.
const V2WD_ZB = 65536;
var v2wd_z: [u8; 65536];
var v2wd_pre: u64;                 // bytes pre-written (stats)

@total fn v2wd_chunk(left: u64) -> u64 {
    if left > V2WD_ZB {
        return V2WD_ZB;
    }
    return left;
}

// n zero bytes (at most V2WD_ZB).
@span(return, n) fn v2wd_zeros(n: u64) -> u64 {
    if n > V2WD_ZB {
        exit(78);
    }
    return mpt_sl(bufaddr(v2wd_z), V2WD_ZB, 0, n);
}

fn v2wd_prewrite(n: u64) -> u64 {
    if v2wd_isopen == 0 {
        return 1;
    }
    let off = 0;
    let t = 0;
    while off < n && t < 268435456 fuel 268435456 {
        t = t + 1;
        let k = v2wd_chunk(n - off);
        if v2wd_write(off, v2wd_zeros(k), k) != 0 {
            return 1;
        }
        off = wadd(off, k);
    }
    if off < n {
        return 1;
    }
    v2wd_pre = n;
    return v2wd_sync();
}

@total fn v2wd_prewritten() -> u64 {
    return v2wd_pre;
}


// --- the syncer --------------------------------------------------------------------
// A process of its own, forked at the first v2wd_sync_send of the process
// that opened the WAL, that fdatasyncs the WAL file on request, so the
// finalization that wrote a record goes on (its layer, a merge's start)
// while the record reaches the media: 8 bytes on its request pipe ask
// for one fdatasync (0: exit), one status byte on its answer pipe (0: done,
// 1: it failed) answers it. It dies with the process that forked it
// (PR_SET_PDEATHSIG), and holds no reference to the datadir file, so its
// flock goes with the node (v2d_drop_fd).
var v2wd_spid: u64;               // the syncer, or 0
var v2wd_sq: u64;                 // its request pipe (write end)
var v2wd_sa: u64;                 // its answer pipe (read end)
var v2wd_sown: u64;               // the process that may start it (opened the WAL)
var v2wd_sfly: u64;               // 1: a request is not answered yet
var v2wd_sp: [u8; 16];
var v2wd_sm: [u8; 8];

@trusted("raw syscalls, in the forked syncer only: read 8 bytes from the request pipe rq into its own 8-byte v2wd_sm (retried on EINTR), fdatasync of the open WAL file, write one status byte to the answer pipe ws; exit_group(0) on EOF, a short read or a 0 request; never returns") fn v2wd_syncer_loop(rq: u64, ws: u64) -> ! {
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        it = it + 1;
        let r = syscall6(0, rq, bufaddr(v2wd_sm), 8, 0, 0, 0);
        if r == V2WD_EINTR {
            r = 0;
        } else {
            if r != 8 || load64(bufaddr(v2wd_sm)) == 0 {
                syscall6(231, 0, 0, 0, 0, 0, 0);
            }
            store8(bufaddr(v2wd_sm), 0);
            if syscall6(75, v2wd_fd, 0, 0, 0, 0, 0) != 0 {
                store8(bufaddr(v2wd_sm), 1);
            }
            syscall6(1, ws, bufaddr(v2wd_sm), 1, 0, 0, 0);
        }
    }
    syscall6(231, 0, 0, 0, 0, 0, 0);
    return 0;
}

@halts("unreviewed") fn v2wd_syncer_start() -> u64 {
    let p = bufaddr(v2wd_sp);
    if syscall6(293, p, 524288, 0, 0, 0, 0) != 0 {
        return 1;
    }
    let rq = load64(p) & 0xFFFFFFFF;
    let wq = load64(p) >> 32;
    if syscall6(293, p, 524288, 0, 0, 0, 0) != 0 {
        syscall6(3, rq, 0, 0, 0, 0, 0);
        syscall6(3, wq, 0, 0, 0, 0, 0);
        return 1;
    }
    let ra = load64(p) & 0xFFFFFFFF;
    let wa = load64(p) >> 32;
    let parent = syscall6(39, 0, 0, 0, 0, 0, 0);
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        v2wd_pdeath(parent);
        v2d_drop_fd();
        syscall6(3, wq, 0, 0, 0, 0, 0);
        syscall6(3, ra, 0, 0, 0, 0, 0);
        v2wd_syncer_loop(rq, wa);
    }
    syscall6(3, rq, 0, 0, 0, 0, 0);
    syscall6(3, wa, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        syscall6(3, wq, 0, 0, 0, 0, 0);
        syscall6(3, ra, 0, 0, 0, 0, 0);
        return 1;
    }
    v2wd_spid = pid;
    v2wd_sq = wq;
    v2wd_sa = ra;
    return 0;
}

@total fn v2wd_sync_req(v: u64) -> u64 {
    store64(bufaddr(v2wd_sm), v);
    if syscall6(1, v2wd_sq, bufaddr(v2wd_sm), 8, 0, 0, 0) == 8 {
        return 1;
    }
    return 0;
}

@total fn v2wd_sync_ans() -> u64 {
    let t = 0;
    while t < 1000000 fuel 1000000 {
        t = t + 1;
        let r = syscall6(0, v2wd_sa, bufaddr(v2wd_sm), 1, 0, 0, 0);
        if r == 1 {
            return load8(bufaddr(v2wd_sm)) & 1;
        }
        if r != V2WD_EINTR {
            return 1;
        }
    }
    return 1;
}

@total fn v2wd_sync_close_fds() -> u64 {
    syscall6(3, v2wd_sq, 0, 0, 0, 0, 0);
    syscall6(3, v2wd_sa, 0, 0, 0, 0, 0);
    return 0;
}

// The fdatasync of what was written handed to the syncer (started at the
// first call): 1 when it has it (v2wd_sync_wait answers), 0 when the
// caller must sync in place (not the WAL's own process, or no syncer).
fn v2wd_sync_send() -> u64 {
    if v2wd_isopen == 0 || v2wd_sfly == 1 || v2wd_getpid() != v2wd_sown {
        return 0;
    }
    if v2wd_spid == 0 && v2wd_syncer_start() != 0 {
        return 0;
    }
    if v2wd_sync_req(1) == 0 {
        return 0;
    }
    v2wd_sfly = 1;
    return 1;
}

// The syncer's answer to the request in flight: 0 when the WAL is synced.
fn v2wd_sync_wait() -> u64 {
    if v2wd_sfly == 0 {
        return 0;
    }
    v2wd_sfly = 0;
    return v2wd_sync_ans();
}

// The syncer stopped and reaped (the WAL closes).
fn v2wd_syncer_stop() -> u64 {
    if v2wd_spid == 0 || v2wd_getpid() != v2wd_sown {
        return 0;
    }
    v2wd_sync_wait();
    v2wd_sync_req(0);
    v2wd_sync_close_fds();
    v2wd_wait(v2wd_spid, 0);
    v2wd_spid = 0;
    return 0;
}

@trusted("raw syscall: close of the open WAL file") fn v2wd_close() -> u64 {
    v2wd_syncer_stop();
    if v2wd_isopen == 1 {
        syscall6(3, v2wd_fd, 0, 0, 0, 0, 0);
        v2wd_isopen = 0;
        v2wd_bytes = 0;
    }
    return 0;
}

@trusted("raw syscalls: clock_gettime(CLOCK_REALTIME) into its own 16-byte v2wd_ts and getpid, mixed into a WAL id") fn v2wd_nonce() -> u64 {
    syscall6(228, 0, bufaddr(v2wd_ts), 0, 0, 0, 0);
    let x = wadd(wmul(load64(bufaddr(v2wd_ts)), 1000000000), load64(bufaddr(v2wd_ts) + 8));
    x = x ^ (syscall6(39, 0, 0, 0, 0, 0, 0) << 40);
    x = wmul(x ^ (x >> 31), 0xBF58476D1CE4E5B9);
    return (x ^ (x >> 29)) | 1;
}

// A file grows: nothing to reserve.
@total fn v2wd_reserve(n: u64) -> u64 {
    return 0;
}

// --- processes: the forked merger and forked readers (store/v2_merge.tl) ---

var v2wd_st4: [u8; 16];
const V2WD_RUN = 18446744073709551615;

// 1: merges run in a forked process (a real file is shared with it).
@total fn v2wd_can_fork() -> u64 {
    return 1;
}

@trusted("raw syscall: fork; 0 in the child, the child's pid in the parent, halts (78) when it fails") fn v2wd_fork() -> u64 {
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        exit(78);
    }
    return pid;
}

// pid's exit status (0-255; 255 when a signal ended it), or V2WD_RUN when
// nohang is 1 and it is still running.
@trusted("raw syscall: wait4(pid, &status, WNOHANG when nohang is 1, NULL) into its own 16-byte v2wd_st4, retried on EINTR") fn v2wd_wait(pid: u64, nohang: u64) -> u64 {
    let t = 0;
    while t < 1000000 fuel 1000000 {
        t = t + 1;
        let r = syscall6(61, pid, bufaddr(v2wd_st4), nohang & 1, 0, 0, 0);
        if r == 0 && nohang == 1 {
            return V2WD_RUN;
        }
        if r == pid {
            let st = load64(bufaddr(v2wd_st4)) & 0xFFFFFFFF;
            if (st & 127) != 0 {
                return 255;
            }
            return (st >> 8) & 255;
        }
        if r != 18446744073709551612 {
            return 255;
        }
    }
    return 255;
}

@trusted("raw syscall: kill(pid, SIGKILL)") fn v2wd_kill(pid: u64) -> u64 {
    syscall6(62, pid, 9, 0, 0, 0, 0);
    return 0;
}

@trusted("raw syscall: getpid") fn v2wd_getpid() -> u64 {
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscalls: prctl(PR_SET_PDEATHSIG, SIGKILL), then getppid: a forked merger or reader dies with the process that forked it, and exits at once (exit_group 79) if that one is already gone") fn v2wd_pdeath(ppid: u64) -> u64 {
    syscall6(157, 1, 9, 0, 0, 0, 0);
    if syscall6(110, 0, 0, 0, 0, 0, 0) != ppid {
        syscall6(231, 79, 0, 0, 0, 0, 0);
    }
    return 0;
}

@trusted("raw syscall: exit_group(code), without flushing the output buffer the forking process still owns") fn v2wd_exit(code: u64) -> ! {
    syscall6(231, code & 255, 0, 0, 0, 0, 0);
    return 0;
}

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE); halts (78) when it fails, so the result maps n bytes shared with the processes forked after it") @span(return, n) fn v2wd_shm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if slt(p, 0) == 1 || p == 0 {
        exit(78);
    }
    return p;
}

@trusted("raw syscall: nanosleep of us microseconds (below 1 s) on its own 16-byte v2wd_ts") fn v2wd_nap(us: u64) -> u64 {
    store64(bufaddr(v2wd_ts), 0);
    store64(bufaddr(v2wd_ts) + 8, (us % 1000000) * 1000);
    syscall6(35, bufaddr(v2wd_ts), 0, 0, 0, 0, 0);
    return 0;
}

unitless v2wd_nonce "a random WAL id (clock and pid mixed), not an account nonce";
