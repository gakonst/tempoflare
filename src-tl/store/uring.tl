// uring.tl: batched 4 KiB page reads through io_uring, with a pread
// fallback (docs/DISK_NODE.md 3.3), and batched socket sends and receives
// for the RPC's front workers (ur_sk_*, at the end).
//
// ur_get_batch(fd, offs, bufs, n) reads UR_PAGE bytes at offs[i] into
// bufs[i] for every i < n (offs and bufs are n-word arrays; each bufs[i]
// is a UR_PAGE-byte buffer the caller owns until the call returns). It
// returns how many items could not be read whole (end of file, or an I/O
// error that pread also hit); such an item's bytes past what was read are
// zero. Completions come in any order: every item is independent.
//
// One ring per process, set up on first use (a forked child sets up its
// own: SINGLE_ISSUER binds a ring to the task that created it), with
// UR_N = 256 submission entries, IORING_SETUP_SINGLE_ISSUER |
// DEFER_TASKRUN | SUBMIT_ALL (and NO_SQARRAY where the kernel has it),
// buffered reads (IORING_OP_READ), up to ur_qd (default 64) in flight.
// With DEFER_TASKRUN the kernel touches the shared ring words only inside
// this process's io_uring_enter, so the SQ tail and CQ head are published
// with plain stores (x86 TSO keeps the SQE stores before the tail store)
// and no atomics are needed.
//
// The fallback is one pread loop per item. It is taken for every batch
// when setup fails (-EPERM or -ENOSYS: containers, io_uring_disabled;
// -EINVAL: a kernel older than DEFER_TASKRUN), when TL_URING=0 is in the
// environment, after ur_force_off(), and for batches below ur_min_batch
// items (default 2: single reads stay plain pread); and per item when a
// completion carries an error other than EAGAIN or EINTR, or EAGAIN or
// EINTR more than UR_TRIES times. A short completion is resubmitted for
// its remainder; zero bytes is the end of the file.
//
// Tests: tests/store/uring.sh (byte equality against pread on random
// offsets of a real file, forced fallback, end-of-file short reads, and
// injected EAGAIN, EINTR and short completions: ur_fault_pct).

@deterministic;

const UR_N = 256;
const UR_MASK = 255;
const UR_CQ_N = 512;
const UR_PAGE = 4096;
const UR_SQES_BYTES = 16384;
const UR_TRIES = 16;
const UR_LOOPS = 1048576;
const UR_ENVB = 131072;
const UR_M32 = 4294967295;
const UR_HI32 = 18446744069414584320;

const UR_SYS_SETUP = 425;
const UR_SYS_ENTER = 426;
const UR_OP_READ = 22;
const UR_ENTER_GETEVENTS = 1;
const UR_SETUP_SUBMIT_ALL = 128;
const UR_SETUP_SINGLE_ISSUER = 4096;
const UR_SETUP_DEFER_TASKRUN = 8192;
const UR_SETUP_NO_SQARRAY = 65536;
const UR_FEAT_SINGLE_MMAP = 1;
const UR_OFF_SQES = 268435456;
const UR_EINTR = 4;
const UR_EAGAIN = 11;
const UR_EBUSY = 16;
const UR_EINVAL = 22;

// 0 not set up in this process, 1 the ring is up, 2 pread only.
@range(2) var ur_state: u64;
var ur_pid: u64;
var ur_fd: u64;
// Why the ring is off: 0 on, 1 TL_URING=0, 2 ur_force_off, 3 setup
// failed (ur_errno), 4 the kernel's ring does not fit what this file
// expects (entries, offsets, single mmap).
var ur_why: u64;
var ur_errno: u64;
var ur_flags: u64;
var ur_env_done: u64;
var ur_env_n: u64;
// The SQ and CQ rings (one mmap, ur_rlen bytes) and the SQE array.
var ur_ring: u64;
var ur_rlen: u64;
var ur_sqes: u64;
var ur_sq_tail_off: Off;
var ur_cq_head_off: Off;
var ur_cq_tail_off: Off;
var ur_cqes_off: Off;
// This process's copies of the SQ tail and CQ head (u32 counters), SQEs
// queued but not yet taken by the kernel, and the window's generation
// (in every user_data, so a completion of an older window is ignored).
var ur_tail: u64;
var ur_cqh: u64;
var ur_tosub: u64;
var ur_gen: u64;
@range(256) var ur_qd: u64;
var ur_qd_set: u64;
var ur_min_batch: u64;
var ur_mb_set: u64;
var ur_p: [u8; 128];           // struct io_uring_params (120 bytes)
var ur_envb: [u8; 131072];     // /proc/self/environ
var ur_envpath: [u8; 24] = "/proc/self/environ";
var ur_key: [u8; 16] = "TL_URING=";
// Per window slot j < UR_N: bytes read so far and tries; the queue of
// slots waiting to be (re)submitted.
var ur_got: [u64; 256];
var ur_try: [u64; 256];
var ur_rq: [u64; 256];
// Test hooks: ur_fault_pct percent of completions are rewritten to
// -EAGAIN, -EINTR or a short read (a third each), drawn from
// ur_fault_rng; ur_fault_enter percent of enters return -EINTR before
// the syscall; ur_fault_setup, when not 0, is the errno every
// io_uring_setup returns instead of calling the kernel (EPERM, ENOSYS).
@range(100) var ur_fault_pct: u64;
var ur_fault_setup: u64;
@range(100) var ur_fault_enter: u64;
var ur_fault_rng: u64;
// Counters.
var ur_n_batch: u64;
var ur_n_items: u64;
var ur_n_enter: u64;
var ur_n_cqe: u64;
var ur_n_eagain: u64;
var ur_n_eintr: u64;
var ur_n_short: u64;
var ur_n_pread: u64;
var ur_n_eof: u64;
var ur_n_stale: u64;
var ur_n_faults: u64;

// io_uring disk reads: the setup, enter and ring mappings, pread and close
// are the syscalls with argument handling only; ur_env_read reads
// /proc/self/environ; ur_ready compares getpid with the ring's owner.
world uring_os { disk: ur_sys_setup, ur_sys_enter, ur_map_ring, ur_map_sqes, ur_sys_pread, ur_close; env: ur_env_read; spawn: ur_ready; }

// ---- raw syscalls and the shared ring words ----

@trusted("raw syscall: io_uring_setup(entries, ur_p): the kernel reads and writes the 120 bytes of struct io_uring_params in its own 128-byte ur_p") fn ur_sys_setup(entries: u64) -> u64 {
    return syscall6(UR_SYS_SETUP, entries, bufaddr(ur_p), 0, 0, 0, 0);
}

@trusted("raw syscall: io_uring_enter(fd, to_submit, min_complete, flags) with no signal mask; the kernel reads the SQEs this file wrote, reads or writes the buffers they name (ur_push: a caller page of UR_PAGE bytes; ur_sk_push: its checked span, only inside this call) and writes CQEs into the ring mapping") fn ur_sys_enter(fd: u64, sub: u64, minc: u64, fl: u64) -> u64 {
    return syscall6(UR_SYS_ENTER, fd, sub, minc, fl, 0, 0);
}

@trusted("raw syscall: mmap(MAP_SHARED, read and write) of the ring fd's SQ and CQ rings at offset 0; halts unless it maps n bytes") @span(return, n) fn ur_map_ring(fd: u64, n: u64) -> u64 {
    let m = syscall6(9, 0, n, 3, 1, fd, 0);
    if slt(m, 0) == 1 {
        exit(77);
    }
    return m;
}

@trusted("raw syscall: mmap(MAP_SHARED, read and write) of the ring fd's 256 SQEs of 64 bytes at IORING_OFF_SQES; halts unless it maps them") @span(return, UR_SQES_BYTES) fn ur_map_sqes(fd: u64) -> u64 {
    let m = syscall6(9, 0, UR_SQES_BYTES, 3, 1, fd, UR_OFF_SQES);
    if slt(m, 0) == 1 {
        exit(77);
    }
    return m;
}

// The u32 at off of the ring mapping.
@trusted("ur_ring is 0 or ur_map_ring's ur_rlen bytes; off % 4 == 0 and off + 8 <= ur_rlen checked; halts otherwise") fn ur_ld32(off: Off) -> u64 {
    if ur_ring == 0 || off % 4 != 0 || off > ur_rlen || ur_rlen - off < 8 {
        exit(77);
    }
    return load64(ur_ring + off) & UR_M32;
}

// Stores the u32 v at off: one 8-byte store of the aligned word that
// holds it, its other half as it was (the kernel writes the ring only
// inside this process's io_uring_enter under DEFER_TASKRUN).
@trusted("ur_ring is 0 or ur_map_ring's ur_rlen bytes; off % 4 == 0 and off + 8 <= ur_rlen checked, so the aligned word holding the u32 lies inside; halts otherwise; no kernel write races it (DEFER_TASKRUN)") fn ur_st32(off: Off, v: u64) -> u64 {
    if ur_ring == 0 || off % 4 != 0 || off > ur_rlen || ur_rlen - off < 8 {
        exit(77);
    }
    let w = off - off % 8;
    let old = load64(ur_ring + w);
    if off % 8 == 0 {
        store64(ur_ring + w, (old & UR_HI32) | (v & UR_M32));
    } else {
        store64(ur_ring + w, (old & UR_M32) | ((v & UR_M32) << 32));
    }
    return 0;
}

// CQE i (mod UR_CQ_N): its user_data, and its res sign-extended from s32.
@trusted("ur_ring holds UR_CQ_N CQEs of 16 bytes at ur_cqes_off, checked against ur_rlen; the index is masked; halts if the ring is unmapped") fn ur_cqe_ud(i: u64) -> u64 {
    if ur_ring == 0 || ur_cqes_off > ur_rlen || ur_rlen - ur_cqes_off < 16 * UR_CQ_N {
        exit(77);
    }
    return load64(ur_ring + ur_cqes_off + 16 * (i % UR_CQ_N));
}

@trusted("ur_ring holds UR_CQ_N CQEs of 16 bytes at ur_cqes_off, checked against ur_rlen; the index is masked; halts if the ring is unmapped") fn ur_cqe_res(i: u64) -> u64 {
    if ur_ring == 0 || ur_cqes_off > ur_rlen || ur_rlen - ur_cqes_off < 16 * UR_CQ_N {
        exit(77);
    }
    let r = load64(ur_ring + ur_cqes_off + 16 * (i % UR_CQ_N) + 8) & UR_M32;
    if r >= 2147483648 {
        return r | UR_HI32;
    }
    return r;
}

// pread(fd) of n bytes at off into p + k.
@trusted("raw syscall: pread(fd) of n bytes into the caller's buffer at p + k, k + n <= UR_PAGE checked; ur_get_batch's contract is that every bufs[i] has UR_PAGE bytes") fn ur_sys_pread(fd: u64, p: u64, k: u64, n: u64, off: Off) -> u64 {
    if k > UR_PAGE || n > UR_PAGE - k {
        exit(77);
    }
    return syscall6(17, fd, p + k, n, off, 0, 0);
}

// Zeroes bytes [k, UR_PAGE) of the caller's buffer p.
@trusted("stores into bytes k to UR_PAGE of the caller's buffer p, k <= UR_PAGE checked; ur_get_batch's contract is that every bufs[i] has UR_PAGE bytes") fn ur_zero_tail(p: u64, k: u64) -> u64 {
    if k > UR_PAGE {
        exit(77);
    }
    let i = k;
    while i < UR_PAGE fuel 4097 {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

// Test hook (ur_fault_pct): bytes [k, UR_PAGE) of the caller's buffer p
// become 0xA5, as if a read had not reached them.
@trusted("stores into bytes k to UR_PAGE of the caller's buffer p, k <= UR_PAGE checked; ur_get_batch's contract is that every bufs[i] has UR_PAGE bytes") fn ur_scribble(p: u64, k: u64) -> u64 {
    if k > UR_PAGE {
        exit(77);
    }
    let i = k;
    while i < UR_PAGE fuel 4097 {
        store8(p + i, 165);
        i = i + 1;
    }
    return 0;
}

@trusted("raw syscalls: open(/proc/self/environ, O_RDONLY), read into its own UR_ENVB-byte ur_envb, close; returns the bytes read") fn ur_env_read() -> u64 {
    let fd = syscall6(2, bufaddr(ur_envpath), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let k = 0;
    let t = 0;
    while t < 64 && k < UR_ENVB fuel 65 {
        let r = syscall6(0, fd, bufaddr(ur_envb) + k, UR_ENVB - k, 0, 0, 0);
        if r == 0 || slt(r, 0) == 1 || r > UR_ENVB - k {
            t = 64;
        } else {
            k = k + r;
        }
        t = t + 1;
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return k;
}

// ---- knobs ----

// 1 when the klen-byte key (NAME=, its = included) followed by 0 is an
// entry of this process's environment (read once per process).
@span(key, klen) fn ur_env_zero(key: u64, klen: u64) -> u64 {
    if ur_env_done == 0 {
        ur_env_done = 1;
        ur_env_n = ur_env_read();
    }
    let n = ur_env_n;
    if n > UR_ENVB || klen == 0 || klen > 64 {
        return 0;
    }
    // an entry starts at 0 or after a NUL
    let i = 0;
    let prev = 0;
    while i < n && i < UR_ENVB fuel 131073 {
        let e = i + klen;
        if prev == 0 && e + 1 < n && e + 1 < UR_ENVB {
            let k = 0;
            let ok = 1;
            while k < klen && ok == 1 fuel 65 {
                let q = i + k;
                if q < UR_ENVB {
                    if ur_envb[q] != load8(key + k) {
                        ok = 0;
                    }
                } else {
                    ok = 0;
                }
                k = k + 1;
            }
            let e1 = e + 1;
            if ok == 1 && e1 < UR_ENVB && ur_envb[e] == '0' && ur_envb[e1] == 0 {
                return 1;
            }
        }
        prev = ur_envb[i];
        i = i + 1;
    }
    return 0;
}

// 1 when TL_URING=0 is in the environment.
fn ur_env_says_off() -> u64 {
    return ur_env_zero(bufaddr(ur_key), 9);
}

// Requests in flight per batch, 1..256 (default 64).
fn ur_set_qd(q: u64) -> u64 {
    if q == 0 {
        ur_qd = 1;
    } else if q > UR_N {
        ur_qd = UR_N;
    } else {
        ur_qd = q;
    }
    ur_qd_set = 1;
    return ur_qd;
}

// Batches of fewer than m items use pread (default 2).
fn ur_set_min_batch(m: u64) -> u64 {
    ur_min_batch = m;
    ur_mb_set = 1;
    return 0;
}

// Closes this process's ring; the next batch sets one up again.
fn ur_close() -> u64 {
    if ur_state == 1 {
        syscall6(3, ur_fd, 0, 0, 0, 0, 0);
    }
    ur_state = 0;
    ur_ring = 0;
    ur_rlen = 0;
    ur_sqes = 0;
    return 0;
}

// The ring off for the rest of this process.
fn ur_force_off() -> u64 {
    ur_close();
    ur_state = 2;
    ur_why = 2;
    return 0;
}

// ---- setup ----

@pre(off <= 116) fn ur_p32(off: u64) -> u64 {
    return load64(bufaddr(ur_p) + off) & UR_M32;
}

fn ur_try_setup(fl: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 17 {
        store64(bufaddr(ur_p) + 8 * i, 0);
        i = i + 1;
    }
    store64(bufaddr(ur_p) + 8, fl);
    if ur_fault_setup != 0 {
        return wsub(0, ur_fault_setup);
    }
    return ur_sys_setup(UR_N);
}

// 1 when the ring is up in this process (set up on the first call).
@nondeterministic("sets up this process's io_uring (getpid, close inline) after reading the environment and the kernel's ring layout; it only picks how pages are read, the bytes read are the same with pread") fn ur_on() -> u64 {
    let pid = syscall6(39, 0, 0, 0, 0, 0, 0);
    if ur_state != 0 && ur_pid == pid {
        return ur_state & 1;
    }
    if ur_state == 1 {
        // a forked child: the parent's ring is not ours (its mapping stays)
        ur_state = 0;
        ur_ring = 0;
        ur_rlen = 0;
        ur_sqes = 0;
    }
    ur_pid = pid;
    if ur_qd_set == 0 {
        ur_qd = 64;
    }
    if ur_mb_set == 0 {
        ur_min_batch = 2;
    }
    if ur_why == 2 {
        ur_state = 2;
        return 0;
    }
    if ur_env_says_off() == 1 {
        ur_state = 2;
        ur_why = 1;
        return 0;
    }
    let base = UR_SETUP_SINGLE_ISSUER | UR_SETUP_DEFER_TASKRUN | UR_SETUP_SUBMIT_ALL;
    let fl = base | UR_SETUP_NO_SQARRAY;
    let fd = ur_try_setup(fl);
    if fd == wsub(0, UR_EINVAL) {
        fl = base;
        fd = ur_try_setup(fl);
    }
    if slt(fd, 0) == 1 {
        ur_state = 2;
        ur_why = 3;
        ur_errno = wsub(0, fd);
        return 0;
    }
    ur_flags = fl;
    if ur_layout(fd) == 0 {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        ur_ring = 0;
        ur_rlen = 0;
        ur_sqes = 0;
        ur_state = 2;
        ur_why = 4;
        return 0;
    }
    ur_fd = fd;
    ur_state = 1;
    ur_why = 0;
    return 1;
}

// Checks the kernel's ring against what this file expects and maps it:
// 1 when it fits (and is mapped), else 0.
fn ur_layout(fd: u64) -> u64 {
    let sq_n = ur_p32(0);
    let cq_n = ur_p32(4);
    let feat = ur_p32(20);
    // struct io_sqring_offsets at 40, struct io_cqring_offsets at 80
    let sq_tail = ur_p32(44);
    let sq_mask = ur_p32(48);
    let sq_arr = ur_p32(64);
    let cq_mask = ur_p32(88);
    let cq_head = ur_p32(80);
    let cq_tail = ur_p32(84);
    let cqes = ur_p32(100);
    if sq_n != UR_N || cq_n != UR_CQ_N || (feat & UR_FEAT_SINGLE_MMAP) == 0 {
        return 0;
    }
    if sq_tail % 4 != 0 || cq_head % 4 != 0 || cq_tail % 4 != 0 || sq_mask % 4 != 0 || cq_mask % 4 != 0 || cqes % 16 != 0 {
        return 0;
    }
    if sq_tail > 4096 || cq_head > 4096 || cq_tail > 4096 || cqes > 4096 || sq_arr > 1048576 || sq_mask > 4096 || cq_mask > 4096 {
        return 0;
    }
    let nosq = ur_flags & UR_SETUP_NO_SQARRAY;
    let len = cqes + 16 * UR_CQ_N;
    if nosq == 0 && sq_arr + 8 + 4 * UR_N > len {
        len = sq_arr + 8 + 4 * UR_N;
    }
    if sq_tail + 8 > len || cq_head + 8 > len || cq_tail + 8 > len || sq_mask + 8 > len || cq_mask + 8 > len {
        return 0;
    }
    ur_ring = ur_map_ring(fd, len);
    ur_rlen = len;
    ur_sqes = ur_map_sqes(fd);
    ur_sq_tail_off = sq_tail;
    ur_cq_head_off = cq_head;
    ur_cq_tail_off = cq_tail;
    ur_cqes_off = cqes;
    // the ring masks the kernel wrote must be the sizes this file indexes by
    if ur_ld32(sq_mask) != UR_MASK || ur_ld32(cq_mask) != UR_CQ_N - 1 {
        return 0;
    }
    if nosq == 0 {
        // the SQ array maps slot i to SQE i, once
        if sq_arr % 4 != 0 {
            return 0;
        }
        let i = 0;
        while i < UR_N fuel 257 {
            ur_st32(sq_arr + 4 * i, i);
            i = i + 1;
        }
    }
    ur_tail = ur_ld32(sq_tail);
    ur_cqh = ur_ld32(cq_head);
    ur_tosub = 0;
    return 1;
}

// ---- the fallback ----

// UR_PAGE bytes at off into p by pread, from byte k0 on (EINTR and
// EAGAIN retried, short reads continued); bytes past the end of the file
// or an error are zero. 1 when the page was read whole.
@pre(k0 <= 4096) fn ur_pread_from(fd: u64, p: u64, off: Off, k0: u64) -> u64 {
    ur_n_pread = wadd(ur_n_pread, 1);
    let k = k0;
    let t = 0;
    let go = 1;
    while t < 4096 && k < UR_PAGE && go == 1 fuel 4097 {
        t = t + 1;
        let r = ur_sys_pread(fd, p, k, UR_PAGE - k, wadd(off, k));
        if r == 0 {
            go = 0;
        } else if slt(r, 0) == 1 {
            if r != wsub(0, UR_EINTR) && r != wsub(0, UR_EAGAIN) {
                go = 0;
            }
        } else if r > UR_PAGE - k {
            exit(77);
        } else {
            k = k + r;
        }
    }
    if k < UR_PAGE {
        ur_zero_tail(p, k);
        return 0;
    }
    return 1;
}

fn ur_pread_page(fd: u64, p: u64, off: Off) -> u64 {
    return ur_pread_from(fd, p, off, 0);
}

@span(offs, n * 8, bufs, n * 8) @pre(n <= 4294967296) fn ur_pread_batch(fd: u64, offs: u64, bufs: u64, n: u64) -> u64 {
    let bad = 0;
    let i = 0;
    while i < n fuel 4294967297 {
        if ur_pread_page(fd, load64(bufs + i * 8), load64(offs + i * 8)) == 0 {
            bad = wadd(bad, 1);
        }
        i = i + 1;
    }
    return bad;
}

// ---- the ring ----

fn ur_rand(m: u64) -> u64 {
    let x = ur_fault_rng;
    if x == 0 {
        x = 88172645463325252;
    }
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    ur_fault_rng = x;
    if m == 0 {
        return 0;
    }
    return x % m;
}

// Queues one read for window slot j (item i of the caller's arrays): the
// rest of its page.
@span(offs, n * 8, bufs, n * 8) @pre(j < 256) fn ur_push(fd: u64, offs: u64, bufs: u64, n: u64, i: u64, j: u64) -> u64 {
    if i >= n || ur_sqes == 0 {
        exit(77);
    }
    let got = ur_got[j];
    if got >= UR_PAGE {
        exit(77);
    }
    let s = ur_sqes + 64 * (ur_tail & UR_MASK);
    store64(s, UR_OP_READ | wmul(fd & UR_M32, 4294967296));
    store64(s + 8, wadd(load64(offs + i * 8), got));
    store64(s + 16, wadd(load64(bufs + i * 8), got));
    store64(s + 24, UR_PAGE - got);
    store64(s + 32, wadd(wmul(ur_gen, 65536), j));
    store64(s + 40, 0);
    store64(s + 48, 0);
    store64(s + 56, 0);
    ur_tail = wadd(ur_tail, 1) & UR_M32;
    ur_tosub = wadd(ur_tosub, 1);
    return 0;
}

// Publishes the SQ tail, submits what is queued and waits for at least
// minc completions. 0, or the negative errno it will retry (EINTR, EAGAIN,
// EBUSY); halts on any other error of a ring that set up fine.
fn ur_enter(minc: u64) -> u64 {
    ur_st32(ur_sq_tail_off, ur_tail);
    ur_n_enter = wadd(ur_n_enter, 1);
    if ur_fault_enter != 0 && ur_rand(100) < ur_fault_enter {
        ur_n_faults = wadd(ur_n_faults, 1);
        ur_n_eintr = wadd(ur_n_eintr, 1);
        return wsub(0, UR_EINTR);
    }
    let r = ur_sys_enter(ur_fd, ur_tosub, minc, UR_ENTER_GETEVENTS);
    if slt(r, 0) == 1 {
        if r == wsub(0, UR_EINTR) {
            ur_n_eintr = wadd(ur_n_eintr, 1);
            return r;
        }
        if r == wsub(0, UR_EAGAIN) || r == wsub(0, UR_EBUSY) {
            ur_n_eagain = wadd(ur_n_eagain, 1);
            return r;
        }
        ur_errno = wsub(0, r);
        exit(77);
    }
    if r > ur_tosub {
        exit(77);
    }
    ur_tosub = ur_tosub - r;
    return 0;
}

// x - 1 for a count that must not be 0 (halts on 0: a slot finished twice).
fn ur_dec(x: u64) -> u64 {
    if x == 0 {
        exit(77);
    }
    return x - 1;
}

// One window: items [b, b + m) of the caller's arrays, m <= UR_N. Returns
// how many were not read whole.
@span(offs, n * 8, bufs, n * 8) @pre(m <= 256) fn ur_window(fd: u64, offs: u64, bufs: u64, n: u64, b: u64, m: u64) -> u64 {
    if b > n || m > n - b {
        exit(77);
    }
    ur_gen = wadd(ur_gen, 1) & 65535;
    let j = 0;
    while j < m fuel 257 {
        ur_got[j] = 0;
        ur_try[j] = 0;
        ur_rq[j] = j;
        j = j + 1;
    }
    // ur_rq[rh .. rt) (mod UR_N) are the slots to submit. Each slot is
    // queued, in flight or done, so the queue never holds more than m.
    let rh = 0;
    let rt = m;
    let fly = 0;
    let left = m;
    let bad = 0;
    let loops = 0;
    while left > 0 && loops < UR_LOOPS fuel 1048577 {
        loops = loops + 1;
        let t = 0;
        while fly < ur_qd && rh != rt && t < UR_N fuel 257 {
            let s = ur_rq[rh & UR_MASK] & UR_MASK;
            rh = wadd(rh, 1);
            ur_push(fd, offs, bufs, n, wadd(b, s), s);
            fly = fly + 1;
            t = t + 1;
        }
        if fly == 0 {
            exit(77);
        }
        ur_enter(1);
        // harvest every completion the kernel posted
        let tail = ur_ld32(ur_cq_tail_off);
        let h = 0;
        while ur_cqh != tail && h < UR_CQ_N fuel 513 {
            h = h + 1;
            let ud = ur_cqe_ud(ur_cqh);
            let res = ur_cqe_res(ur_cqh);
            ur_cqh = wadd(ur_cqh, 1) & UR_M32;
            ur_n_cqe = wadd(ur_n_cqe, 1);
            let s = ud & 65535;
            if (ud >> 16) != ur_gen || s >= m || s >= UR_N {
                ur_n_stale = wadd(ur_n_stale, 1);
            } else {
                if fly == 0 {
                    exit(77);
                }
                fly = fly - 1;
                let got = ur_got[s];
                if got >= UR_PAGE {
                    exit(77);
                }
                let want = UR_PAGE - got;
                let i = wadd(b, s);
                if ur_fault_pct != 0 && ur_rand(100) < ur_fault_pct && i < n {
                    // the kernel read the bytes; the fault says it did not,
                    // so they are scribbled over and must be read again
                    ur_n_faults = wadd(ur_n_faults, 1);
                    let k = ur_rand(3);
                    if k == 0 {
                        res = wsub(0, UR_EAGAIN);
                        ur_scribble(load64(bufs + i * 8), got);
                    } else if k == 1 {
                        res = wsub(0, UR_EINTR);
                        ur_scribble(load64(bufs + i * 8), got);
                    } else if slt(res, 0) == 0 && res > 1 && res <= want {
                        res = res / 2;
                        ur_scribble(load64(bufs + i * 8), got + res);
                    }
                }
                let requeue = 0;
                if slt(res, 0) == 1 {
                    if res == wsub(0, UR_EAGAIN) || res == wsub(0, UR_EINTR) {
                        if res == wsub(0, UR_EAGAIN) {
                            ur_n_eagain = wadd(ur_n_eagain, 1);
                        } else {
                            ur_n_eintr = wadd(ur_n_eintr, 1);
                        }
                        let tr = wadd(ur_try[s], 1);
                        ur_try[s] = tr;
                        if tr <= UR_TRIES {
                            requeue = 1;
                        }
                    }
                    if requeue == 0 {
                        // an I/O error, or too many retries: pread decides
                        if i >= n {
                            exit(77);
                        }
                        if ur_pread_from(fd, load64(bufs + i * 8), load64(offs + i * 8), got) == 0 {
                            bad = wadd(bad, 1);
                        }
                        left = ur_dec(left);
                    }
                } else if res == 0 {
                    // the end of the file
                    if i >= n {
                        exit(77);
                    }
                    ur_n_eof = wadd(ur_n_eof, 1);
                    ur_zero_tail(load64(bufs + i * 8), got);
                    bad = wadd(bad, 1);
                    left = ur_dec(left);
                } else if res > want {
                    exit(77);
                } else {
                    let g = got + res;
                    ur_got[s] = g;
                    if g < UR_PAGE {
                        ur_n_short = wadd(ur_n_short, 1);
                        requeue = 1;
                    } else {
                        left = ur_dec(left);
                    }
                }
                if requeue == 1 {
                    ur_rq[rt & UR_MASK] = s;
                    rt = wadd(rt, 1);
                }
            }
        }
        ur_st32(ur_cq_head_off, ur_cqh);
    }
    if left != 0 {
        exit(77);
    }
    return bad;
}

@span(offs, n * 8, bufs, n * 8) fn ur_get_batch(fd: u64, offs: u64, bufs: u64, n: u64) -> u64 {
    if n > 4294967296 {
        exit(77);
    }
    ur_n_batch = wadd(ur_n_batch, 1);
    ur_n_items = wadd(ur_n_items, n);
    if ur_on() == 0 || n < ur_min_batch {
        return ur_pread_batch(fd, offs, bufs, n);
    }
    return ur_windows(fd, offs, bufs, n);
}

// 1 when this process's ring is up (ur_on set it up here), without setting
// one up: a run-phase path (a @run handler's) may not reach ur_on's mmap
// (tl0c error 61), so it asks this and its process calls ur_on at startup.
fn ur_ready() -> u64 {
    if ur_state == 1 && ur_pid == syscall6(39, 0, 0, 0, 0, 0, 0) {
        return 1;
    }
    return 0;
}

// ur_get_batch for the run phase: the ring when ur_ready, else pread.
@span(offs, n * 8, bufs, n * 8) fn ur_get_batch_up(fd: u64, offs: u64, bufs: u64, n: u64) -> u64 {
    if n > 4294967296 {
        exit(77);
    }
    ur_n_batch = wadd(ur_n_batch, 1);
    ur_n_items = wadd(ur_n_items, n);
    if ur_ready() == 0 || n < ur_min_batch {
        return ur_pread_batch(fd, offs, bufs, n);
    }
    return ur_windows(fd, offs, bufs, n);
}

// n pages through the ring that is up, UR_N at a time.
@span(offs, n * 8, bufs, n * 8) fn ur_windows(fd: u64, offs: u64, bufs: u64, n: u64) -> u64 {
    let bad = 0;
    let b = 0;
    let w = 0;
    while b < n && w < 16777216 fuel 16777217 {
        w = w + 1;
        let m = n - b;
        if m > UR_N {
            m = UR_N;
        }
        bad = wadd(bad, ur_window(fd, offs, bufs, n, b, m));
        b = b + m;
    }
    if b < n {
        exit(77);
    }
    return bad;
}

// ---- socket batches (node/rpc_fw.tl's front workers) ----
//
// ur_sk_push(op, fd, p, n, ud) queues one send (UR_OP_SEND) or receive
// (UR_OP_RECV) of n bytes at p, with MSG_DONTWAIT (a send also
// MSG_NOSIGNAL): the kernel then completes it inside the io_uring_enter
// that submits it, -EAGAIN when the socket would block (REQ_F_NOWAIT), so
// p is touched only during that call, as by recvfrom or sendto. ur_sk_run
// submits what is queued and waits for all of it: its results in
// ur_sk_ud[i] and ur_sk_res[i] (sign-extended) for i below its return.
// At most UR_N are queued (ur_sk_room); a batch and a page-read window
// both finish before they return, so they share the process's ring, and
// a batch's user data carry UR_SK_TAG, which no window's does.
const UR_OP_SEND = 26;
const UR_OP_RECV = 27;
const UR_SK_TAG = 4611686018427387904;
var ur_sk_ud: [u64; 256];
var ur_sk_res: [u64; 256];
@capacity(UR_N, fatal) var ur_sk_n: u64;
var ur_n_sk: u64;

// How many more ur_sk_push calls fit before ur_sk_run.
fn ur_sk_room() -> u64 {
    if ur_sk_n >= UR_N {
        return 0;
    }
    return UR_N - ur_sk_n;
}

@span(p, n) fn ur_sk_push(op: u64, fd: u64, p: u64, n: u64, ud: u64) -> u64 {
    if ur_sqes == 0 || ur_sk_n >= UR_N || n > UR_M32 || (op != UR_OP_SEND && op != UR_OP_RECV) {
        exit(77);
    }
    let fl = 64;
    if op == UR_OP_SEND {
        fl = 16448;
    }
    let s = ur_sqes + 64 * (ur_tail & UR_MASK);
    store64(s, op | wmul(fd & UR_M32, 4294967296));
    store64(s + 8, 0);
    store64(s + 16, p);
    store64(s + 24, n | wmul(fl, 4294967296));
    store64(s + 32, UR_SK_TAG | (ud & UR_M32));
    store64(s + 40, 0);
    store64(s + 48, 0);
    store64(s + 56, 0);
    ur_tail = wadd(ur_tail, 1) & UR_M32;
    ur_tosub = wadd(ur_tosub, 1);
    ur_sk_n = ur_sk_n + 1;
    return 0;
}

// Submits the queued socket ops and collects every completion; returns
// how many (all that were queued).
fn ur_sk_run() -> u64 {
    let want = ur_sk_n;
    ur_sk_n = 0;
    if want == 0 {
        return 0;
    }
    if want > UR_N {
        exit(77);
    }
    ur_n_sk = wadd(ur_n_sk, 1);
    let got = 0;
    let loops = 0;
    while got < want && loops < UR_LOOPS fuel 1048577 {
        loops = loops + 1;
        ur_enter(want - got);
        let tail = ur_ld32(ur_cq_tail_off);
        let h = 0;
        while ur_cqh != tail && h < UR_CQ_N fuel 513 {
            h = h + 1;
            let ud = ur_cqe_ud(ur_cqh);
            let res = ur_cqe_res(ur_cqh);
            ur_cqh = wadd(ur_cqh, 1) & UR_M32;
            ur_n_cqe = wadd(ur_n_cqe, 1);
            if (ud & UR_SK_TAG) == 0 || got >= want {
                ur_n_stale = wadd(ur_n_stale, 1);
            } else {
                ur_sk_ud[got] = ud & UR_M32;
                ur_sk_res[got] = res;
                got = got + 1;
            }
        }
        ur_st32(ur_cq_head_off, ur_cqh);
    }
    if got != want || ur_tosub != 0 {
        exit(77);
    }
    return got;
}

unitless ur_env_says_off "1 when the environment turns io_uring off (a switch), not an offset";
unitless ur_force_off "turns io_uring off and returns 0, not an offset";
unitless ur_p32.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
