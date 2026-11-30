// v2_import.tl: datadir v2's parallel import (docs/DISK_NODE.md 8), prefix
// v2i_. It reads a TEMPOSB v1 dump (store/datadir_import.tl validated it)
// and writes its slots as FS pages of store/v2.tl, their index entries and
// the bucket summaries of every big owner's trie, with forked workers:
//
//   phase 0 (this process): walk the dump's block headers, count the pairs
//     of every owner (address), sort the owners by keccak(addr) and give
//     each its bucket depth D (store/v2.tl v2_depth_for, from the pair
//     count) and its partitions: 16^min(D, 3) by the top nibbles of
//     keccak(slot), or, for owners of D = 0 (at most 2 * v2_bk() pairs),
//     one partition shared by consecutive small owners. Partitions follow
//     the global key order (owner, hslot).
//   phase 1 (W workers): worker w takes pairs [N w / W, N (w + 1) / W),
//     drops zero values, hashes the slots with keccak256_many and spools
//     the records in runs (V2I_RUN records, counting-sorted by partition)
//     to its own unlinked spool file; the run's partition offsets go to
//     shared memory.
//   phase 2 (W workers): partitions in W contiguous ranges of about equal
//     records. Per partition: its records from every run, sorted by
//     (owner, hslot), repeated keys collapsed to the larger value (as
//     Rust's ETL and datadir v1), cut into FS pages with strict fences
//     (store/v2.tl v2_encode's rule), page ids from this process (one
//     request per partition over a pipe: pages are written where they
//     land, no holes), sealed and written; the index entries and, per
//     bucket of a big owner, the bucket's summary (v2_build, as TT stores
//     it) or, for a small owner, its storage root go to shared memory.
//   phase 3 (this process): the index entries appended in key order
//     (v2x_bulk_add), a trie per big owner filled from the summaries (as
//     v2_load_pages does) and its upper levels rebuilt (v2_fix), and every
//     owner's storage root and leaf count in store/v2.tl's bulk table, which
//     v2_root_pending reads for a new account without staged slots.
// The caller then stages the genesis accounts, slots (store/v2_eng.tl:
// the larger of the genesis and the imported value) and codes and commits
// block 0, which writes the FA pages, TT pages, index chunks, meta chain
// and superblock. The datadir is not valid until that commit: an import
// that stops before it leaves the empty datadir v2_create made (its
// superblock names no FS page), plus unnamed pages, which v2_open frees.
//
// Workers are forked processes (tl0 has no threads); they share only the
// MAP_SHARED regions mapped before the fork, the datadir fd, the dump fd
// and their spool fds, and each writes only its own slots of the shared
// regions. Checked: buffers are span globals of constant size, read
// through accessors that halt outside them; the raw syscalls are the
// @trusted leaves below (rows in ARCHITECTURE.md's trusted table).

@deterministic;

const V2I_RS = 104;               // spool record: hslot 32 | value 32 | raw 32 | owner u32 | 0 u32
const V2I_WMAX = 32;
const V2I_PCAP = 65536;           // partitions
const V2I_RCAP = 256;             // runs per worker
const V2I_RUN = 1048576;          // records per run
const V2I_RUNB = 109051904;       // V2I_RUN * V2I_RS
const V2I_PMAX = 2097152;         // records of one partition
const V2I_PMB = 218103808;        // V2I_PMAX * V2I_RS
const V2I_SEB = 50331648;         // V2I_PMAX * 24: sort elements
const V2I_OCAP = 65536;           // owners
const V2I_OE = 128;               // owner: addr 20 @0 | haddr 32 @32 | pairs @64 | D @72 | first partition @80 | partition bits @88 (0: shared) | summary offset @96 | leaves @104 | 0 @112 | 0 @120
const V2I_OB = 8388608;           // V2I_OCAP * V2I_OE
const V2I_OMAP = 131072;          // address map slots (u32 owner + 1)
const V2I_RT = 32;                // owner roots: 32 bytes each (shared)
const V2I_PE = 32;                // partition: owner lo @0 | owner hi @8 | first index entry @16 | pages @24
const V2I_PB = 2097152;           // V2I_PCAP * V2I_PE
const V2I_PC = 524288;            // per partition: leaves (u64), shared
const V2I_OFFB = 536870912;       // run offset tables: worker, run, partition + 1 (u64)
const V2I_IXCAP = 134217728;      // index entries (24 bytes): one per 32 records plus one per owner run (bloat100gf's 1.68B records need 52.7M)
const V2I_IXB = 3221225472;       // V2I_IXCAP * 24 (NORESERVE: only the entries written are memory)
const V2I_SUMB = 4294967296;      // summaries of every big owner (40 bytes per bucket)
const V2I_CH = 4096;              // pairs per dump read
const V2I_CHB = 262144;           // V2I_CH * 64
const V2I_PGCAP = 16384;          // pages of one partition
const V2I_PGB = 67108864;         // V2I_PGCAP * 4096
const V2I_RTB = 2097152;          // V2I_OCAP * 32
const V2I_OMB = 524288;           // V2I_OMAP * 4
const V2I_ORDB = 262144;          // V2I_OCAP * 4
const V2I_PIDB = 4194304;         // V2I_RUN * 4
const V2I_CNTB = 524296;          // (V2I_PCAP + 1) * 8
const V2I_CH8 = 32768;            // V2I_CH * 8
const V2I_KEEPB = 8388608;        // V2I_PMAX * 4
const V2I_PGKB = 262144;          // V2I_PGCAP * 16
const V2I_NONE = 18446744073709551615;
const V2I_HALT = 95;

var v2i_ready: u64;
// Canaries (tests/store/v2_import.sh: each must change the root): 1 a
// repeated key keeps its first value, not the larger; 2 every big owner's
// first non-empty bucket summary drops its last leaf.
var v2i_canary: u64;
var v2i_own: u64;                 // V2I_OB (shared)
var v2i_omap: u64;                // V2I_OMB
var v2i_ord: u64;                 // V2I_ORDB: owners by haddr (scratch)
var v2i_root: u64;                // V2I_RTB (shared)
var v2i_part: u64;                // V2I_PB (shared)
var v2i_pcnt: u64;                // V2I_PC (shared)
var v2i_offs: u64;                // V2I_OFFB (shared)
var v2i_wst: u64;                 // 4096 (shared): per worker runs @0, entries @256, records @512, status @768
var v2i_ix: u64;                  // V2I_IXB (shared)
var v2i_sum: u64;                 // V2I_SUMB (shared)
@range(65537) var v2i_no: u64;
@range(65537) var v2i_np: u64;
var v2i_w: u64;
var v2i_dfd: u64;
var v2i_dsize: u64;
var v2i_pairs: u64;
var v2i_entries: u64;
var v2i_rstride: u64;             // runs per worker the offset tables hold
var v2i_sumhw: u64;
var v2i_ixhw: u64;
var v2i_sfd: [u64; 32];           // spool fds
var v2i_rq: [u64; 2];             // request pipe: read, write
var v2i_rp: [u64; 64];            // reply pipes: worker w's read @2w, write @2w + 1
var v2i_kids: [u64; 32];
var v2i_hdr: [u8; 64];
var v2i_msg: [u8; 64];
var v2i_ms: [u8; 16];
var v2i_t: [u64; 8];              // phase times (ms)
// worker buffers (mapped in the worker)
var v2i_rb: u64;                  // V2I_CHB: dump pairs
var v2i_run: u64;                 // V2I_RUNB
var v2i_run2: u64;                // V2I_RUNB
var v2i_pid: u64;                 // V2I_PIDB: partition of each run record
var v2i_cnt: u64;                 // V2I_CNTB
var v2i_srcs: u64;                // V2I_CH8
var v2i_lens: u64;
var v2i_dsts: u64;
var v2i_pr: u64;                  // V2I_PMB: one partition's records
var v2i_se: u64;                  // V2I_SEB
var v2i_se2: u64;                 // V2I_SEB
var v2i_keep: u64;                // V2I_KEEPB: survivors (record ids, sorted)
var v2i_pg: u64;                  // V2I_PGB: the partition's pages
var v2i_pgk: u64;                 // V2I_PGKB: k1 | k2 per page

@halts("halt primitive: stops the process") fn v2i_halt(code: u64) -> ! {
    exit(code);
    return 0;
}

// --- syscalls -------------------------------------------------------------------

// The import's OS seam: its forked workers, their shared memory and pipes,
// spool files, the CPU count (the default worker count) and the clock
// (timings only).
world v2_import_os { spawn: v2i_shm, v2i_fork, v2i_pdeath, v2i_getpid, v2i_wait, v2i_pipe, v2i_wmsg, v2i_rmsg, v2i_close; disk: v2i_spool_open, v2i_pread1, v2i_pwrite1; env: v2i_ncpu; clock: v2i_now; }

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE); halts when it fails, so the result maps n bytes shared with the processes forked after it") @span(return, n) fn v2i_shm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if slt(p, 0) == 1 || p == 0 {
        exit(V2I_HALT);
    }
    return p;
}

@trusted("raw syscall: fork; 0 in the child, the child's pid in the parent, halts when it fails") fn v2i_fork() -> u64 {
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        exit(V2I_HALT);
    }
    return pid;
}

@trusted("raw syscalls: prctl(PR_SET_PDEATHSIG, SIGKILL), then getppid: a worker dies with the process that forked it, and exits at once if that one is already gone") fn v2i_pdeath(ppid: u64) -> u64 {
    syscall6(157, 1, 9, 0, 0, 0, 0);
    if syscall6(110, 0, 0, 0, 0, 0, 0) != ppid {
        exit(V2I_HALT + 13);
    }
    return 0;
}

@trusted("raw syscall: getpid") fn v2i_getpid() -> u64 {
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscall: wait4(pid, &status, 0, NULL) into its own 16-byte v2i_ms, retried on EINTR; the child's exit status, or 255 when it did not exit normally") fn v2i_wait(pid: u64) -> u64 {
    let t = 0;
    while t < 1000000 fuel 1000000 {
        t = t + 1;
        let r = syscall6(61, pid, bufaddr(v2i_ms), 0, 0, 0, 0);
        if r == pid {
            let st = load64(bufaddr(v2i_ms)) & 0xFFFFFFFF;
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

@trusted("raw syscall: pipe2(fds, O_CLOEXEC) into its own 16-byte v2i_ms; halts when it fails") fn v2i_pipe(slot: u64) -> u64 {
    if syscall6(293, bufaddr(v2i_ms), 524288, 0, 0, 0, 0) != 0 {
        exit(V2I_HALT);
    }
    let a = load64(bufaddr(v2i_ms));
    if slot == 64 {
        v2i_rq[0] = a & 0xFFFFFFFF;
        v2i_rq[1] = a >> 32;
        return 0;
    }
    if slot >= 32 {
        exit(V2I_HALT);
    }
    v2i_rp[2 * slot] = a & 0xFFFFFFFF;
    v2i_rp[2 * slot + 1] = a >> 32;
    return 0;
}

@trusted("raw syscall: write(fd) of the 16 bytes of v2i_msg (a pipe message, under PIPE_BUF: atomic)") fn v2i_wmsg(fd: u64) -> u64 {
    return syscall6(1, fd, bufaddr(v2i_msg), 16, 0, 0, 0);
}

@trusted("raw syscall: read(fd) of at most 16 bytes into v2i_msg (64 bytes)") fn v2i_rmsg(fd: u64) -> u64 {
    return syscall6(0, fd, bufaddr(v2i_msg), 16, 0, 0, 0);
}

@total fn v2i_close(fd: u64) -> u64 {
    return syscall6(3, fd, 0, 0, 0, 0, 0);
}

@trusted("raw syscalls: open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600) of the NUL-terminated path in its 4096-byte span, then unlink(path): an anonymous spool file; the fd, or halts") @span(path, 4096) fn v2i_spool_open(path: u64) -> u64 {
    let fd = syscall6(2, path, 524866, 384, 0, 0, 0);
    if slt(fd, 0) == 1 {
        exit(V2I_HALT);
    }
    syscall6(87, path, 0, 0, 0, 0, 0);
    return fd;
}

@trusted("raw syscall: pread64(fd) of at most n bytes at off into the n-byte span dst") @span(dst, n) fn v2i_pread1(fd: u64, dst: u64, n: u64, off: Off) -> u64 {
    return syscall6(17, fd, dst, n, off, 0, 0);
}

@trusted("raw syscall: pwrite64(fd) of at most n bytes of the n-byte span src at off") @span(src, n) fn v2i_pwrite1(fd: u64, src: u64, n: u64, off: Off) -> u64 {
    return syscall6(18, fd, src, n, off, 0, 0);
}

@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) into its own 16-byte v2i_ms") fn v2i_now() -> u64 {
    syscall6(228, 1, bufaddr(v2i_ms), 0, 0, 0, 0);
    return load64(bufaddr(v2i_ms)) * 1000 + load64(bufaddr(v2i_ms) + 8) / 1000000;
}

fn v2i_hash(cnt: u64) -> u64 {
    if cnt > V2I_CH || v2i_srcs == 0 {
        exit(V2I_HALT);
    }
    keccak256_many(cnt, v2i_srcs, v2i_lens, v2i_dsts);
    return 0;
}

// n bytes at off of fd into dst: 0, or 1 on a short read or an error.
@span(dst, n) fn v2i_pread(fd: u64, dst: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    let t = 0;
    while k < n && t < 1048576 fuel 1048576 {
        t = t + 1;
        let room = n - k;
        let r = v2i_pread1(fd, mpt_sl(dst, n, k, room), room, wadd(off, k));
        if r == 18446744073709551612 {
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

@span(src, n) fn v2i_pwrite(fd: u64, src: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    let t = 0;
    while k < n && t < 1048576 fuel 1048576 {
        t = t + 1;
        let room = n - k;
        let r = v2i_pwrite1(fd, mpt_sl(src, n, k, room), room, wadd(off, k));
        if r == 18446744073709551612 {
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

// --- accessors ------------------------------------------------------------------

@span(return, V2I_OE) fn v2i_o(i: u64) -> u64 {
    if v2i_own == 0 || i >= V2I_OCAP {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_own, V2I_OB, i * V2I_OE, V2I_OE);
}

@span(return, 32) fn v2i_rt(i: u64) -> u64 {
    if v2i_root == 0 || i >= V2I_OCAP {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_root, V2I_RTB, i * 32, 32);
}

@span(return, V2I_PE) fn v2i_pp(p: u64) -> u64 {
    if v2i_part == 0 || p >= V2I_PCAP {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_part, V2I_PB, p * V2I_PE, V2I_PE);
}

fn v2i_pc(p: u64) -> u64 {
    if v2i_pcnt == 0 || p >= V2I_PCAP {
        exit(V2I_HALT);
    }
    return pf_r64(v2i_pcnt, V2I_PC, p * 8);
}

fn v2i_pcw(p: u64, v: u64) -> u64 {
    if v2i_pcnt == 0 || p >= V2I_PCAP {
        exit(V2I_HALT);
    }
    return pf_w64(v2i_pcnt, V2I_PC, p * 8, v);
}

// Worker state word k (0 runs, 1 entries, 2 records, 3 status) of worker w.
fn v2i_ws(k: u64, w: u64) -> u64 {
    if v2i_wst == 0 || k > 3 || w >= V2I_WMAX {
        exit(V2I_HALT);
    }
    return pf_r64(v2i_wst, 4096, k * 256 + w * 8);
}

fn v2i_wsw(k: u64, w: u64, v: u64) -> u64 {
    if v2i_wst == 0 || k > 3 || w >= V2I_WMAX {
        exit(V2I_HALT);
    }
    return pf_w64(v2i_wst, 4096, k * 256 + w * 8, v);
}

// Offset table entry: worker w, run r, partition p (0..v2i_np): a record
// index into w's spool.
fn v2i_off_at(w: u64, r: u64, p: u64) -> u64 {
    let np1 = wadd(v2i_np, 1);
    if r >= v2i_rstride {
        exit(V2I_HALT + 6);
    }
    let i = wadd(wmul(wadd(wmul(w, v2i_rstride), r), np1), p);
    if v2i_offs == 0 || i >= V2I_OFFB / 8 {
        exit(V2I_HALT);
    }
    return i * 8;
}

fn v2i_off(w: u64, r: u64, p: u64) -> Off {
    let o = v2i_off_at(w, r, p);
    if v2i_offs == 0 {
        exit(V2I_HALT);
    }
    return pf_r64(v2i_offs, V2I_OFFB, o);
}

fn v2i_offw(w: u64, r: u64, p: u64, v: u64) -> u64 {
    let o = v2i_off_at(w, r, p);
    if v2i_offs == 0 {
        exit(V2I_HALT);
    }
    return pf_w64(v2i_offs, V2I_OFFB, o, v);
}

@span(return, 24) fn v2i_ixe(i: u64) -> u64 {
    if v2i_ix == 0 || i >= V2I_IXCAP {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_ix, V2I_IXB, i * 24, 24);
}

@span(return, V2I_RS) fn v2i_r1(i: u64) -> u64 {
    if v2i_run == 0 || i >= V2I_RUN {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_run, V2I_RUNB, i * V2I_RS, V2I_RS);
}

@span(return, V2I_RS) fn v2i_r2(i: u64) -> u64 {
    if v2i_run2 == 0 || i >= V2I_RUN {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_run2, V2I_RUNB, i * V2I_RS, V2I_RS);
}

@span(return, V2I_RS) fn v2i_prr(i: u64) -> u64 {
    if v2i_pr == 0 || i >= V2I_PMAX {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_pr, V2I_PMB, i * V2I_RS, V2I_RS);
}

@span(return, 4096) fn v2i_pgp(i: u64) -> u64 {
    if v2i_pg == 0 || i >= V2I_PGCAP {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_pg, V2I_PGB, i * 4096, 4096);
}

// Sort element i of side s (0: v2i_se, 1: v2i_se2).
@span(return, 24) fn v2i_sep(s: u64, i: u64) -> u64 {
    if i >= V2I_PMAX {
        exit(V2I_HALT);
    }
    if s == 0 {
        if v2i_se == 0 {
            exit(V2I_HALT);
        }
        return mpt_sl(v2i_se, V2I_SEB, i * 24, 24);
    }
    if v2i_se2 == 0 {
        exit(V2I_HALT);
    }
    return mpt_sl(v2i_se2, V2I_SEB, i * 24, 24);
}

fn v2i_omg(s: u64) -> u64 {
    if v2i_omap == 0 || s >= V2I_OMAP {
        exit(V2I_HALT);
    }
    return pf_r32(v2i_omap, V2I_OMB, s * 4);
}

fn v2i_oms(s: u64, v: u64) -> u64 {
    if v2i_omap == 0 || s >= V2I_OMAP {
        exit(V2I_HALT);
    }
    return pf_w32(v2i_omap, V2I_OMB, s * 4, v & 0xFFFFFFFF);
}

fn v2i_ordg(i: u64) -> u64 {
    if v2i_ord == 0 || i >= V2I_OCAP {
        exit(V2I_HALT);
    }
    return pf_r32(v2i_ord, V2I_ORDB, i * 4);
}

fn v2i_ords(i: u64, v: u64) -> u64 {
    if v2i_ord == 0 || i >= V2I_OCAP {
        exit(V2I_HALT);
    }
    return pf_w32(v2i_ord, V2I_ORDB, i * 4, v & 0xFFFFFFFF);
}

fn v2i_pidg(i: u64) -> u64 {
    if v2i_pid == 0 || i >= V2I_RUN {
        exit(V2I_HALT);
    }
    return pf_r32(v2i_pid, V2I_PIDB, i * 4);
}

fn v2i_pids(i: u64, v: u64) -> u64 {
    if v2i_pid == 0 || i >= V2I_RUN {
        exit(V2I_HALT);
    }
    return pf_w32(v2i_pid, V2I_PIDB, i * 4, v & 0xFFFFFFFF);
}

fn v2i_cntg(p: u64) -> u64 {
    if v2i_cnt == 0 || p > V2I_PCAP {
        exit(V2I_HALT);
    }
    return pf_r64(v2i_cnt, V2I_CNTB, p * 8);
}

fn v2i_cnts(p: u64, v: u64) -> u64 {
    if v2i_cnt == 0 || p > V2I_PCAP {
        exit(V2I_HALT);
    }
    return pf_w64(v2i_cnt, V2I_CNTB, p * 8, v);
}

// Hash job m: the 32 bytes at src into dst.
fn v2i_hjob(m: u64, src: u64, dst: u64) -> u64 {
    if v2i_srcs == 0 || v2i_lens == 0 || v2i_dsts == 0 || m >= V2I_CH {
        exit(V2I_HALT);
    }
    pf_w64(v2i_srcs, V2I_CH8, m * 8, src);
    pf_w64(v2i_lens, V2I_CH8, m * 8, 32);
    pf_w64(v2i_dsts, V2I_CH8, m * 8, dst);
    return 0;
}

fn v2i_keepg(i: u64) -> u64 {
    if v2i_keep == 0 || i >= V2I_PMAX {
        exit(V2I_HALT);
    }
    return pf_r32(v2i_keep, V2I_KEEPB, i * 4);
}

fn v2i_keeps(i: u64, v: u64) -> u64 {
    if v2i_keep == 0 || i >= V2I_PMAX {
        exit(V2I_HALT);
    }
    return pf_w32(v2i_keep, V2I_KEEPB, i * 4, v & 0xFFFFFFFF);
}

fn v2i_pgkg(i: u64, w: u64) -> u64 {
    if v2i_pgk == 0 || i >= V2I_PGCAP || w > 1 {
        exit(V2I_HALT);
    }
    return pf_r64(v2i_pgk, V2I_PGKB, i * 16 + w * 8);
}

fn v2i_pgks(i: u64, w: u64, v: u64) -> u64 {
    if v2i_pgk == 0 || i >= V2I_PGCAP || w > 1 {
        exit(V2I_HALT);
    }
    return pf_w64(v2i_pgk, V2I_PGKB, i * 16 + w * 8, v);
}

// Big-endian u64 of the first 8 bytes of p.
@total @span(p, 8) fn v2i_be8(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

@total @span(a, 20, b, 20) fn v2i_eq20(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// --- setup ----------------------------------------------------------------------

@once fn v2i_init() -> u64 {
    if v2i_ready == 1 {
        return 0;
    }
    v2i_own = v2i_shm(V2I_OB);
    v2i_root = v2i_shm(V2I_RTB);
    v2i_part = v2i_shm(V2I_PB);
    v2i_pcnt = v2i_shm(V2I_PC);
    v2i_offs = v2i_shm(V2I_OFFB);
    v2i_wst = v2i_shm(4096);
    v2i_ix = v2i_shm(V2I_IXB);
    v2i_sum = v2i_shm(V2I_SUMB);
    v2i_omap = mpt_block(V2I_OMB, 1);
    v2i_ord = mpt_block(V2I_ORDB, 1);
    v2i_ready = 1;
    return 0;
}

// The owner of addr (20 bytes): its index, made when new (count 0).
@span(addr, 20) fn v2i_owner(addr: u64) -> u64 {
    let h = 0;
    let i = 0;
    while i < 20 fuel 20 {
        h = wmul(h ^ load8(addr + i), 0x100000001B3);
        i = i + 1;
    }
    let s = h % V2I_OMAP;
    let t = 0;
    while t < V2I_OMAP fuel V2I_OMAP {
        t = t + 1;
        let v = v2i_omg(s);
        if v == 0 {
            if v2i_no >= V2I_OCAP {
                return v2i_halt(V2I_HALT + 1);
            }
            let o = v2i_no;
            v2i_no = v2i_no + 1;
            let e = v2i_o(o);
            pf_zero(e, V2I_OE);
            rlp_copy_from(e, V2I_OE, 0, addr, 20, 0, 20);
            v2i_oms(s, o + 1);
            return o;
        }
        let e2 = v2i_o(v - 1);
        if v2i_eq20(e2, addr) == 1 {
            return v - 1;
        }
        s = s + 1;
        if s == V2I_OMAP {
            s = 0;
        }
    }
    return v2i_halt(V2I_HALT + 1);
}

// The dump's block header at off into v2i_hdr: its pair count (the header
// is checked by datadir_import.tl's dd_sb_validate before the import).
fn v2i_header(off: Off) -> u64 {
    if v2i_pread(v2i_dfd, mpt_sl(bufaddr(v2i_hdr), 64, 0, 40), 40, off) != 0 {
        return v2i_halt(V2I_HALT + 2);
    }
    return v2i_be8(mpt_sl(bufaddr(v2i_hdr), 64, 32, 8));
}

// Phase 0: owners and their pair counts, sorted by haddr; D and partitions.
fn v2i_owners() -> u64 {
    let off = 0;
    let n = 0;
    let t = 0;
    let size = v2i_dsize;
    while off < size && t < 4294967296 fuel 4294967296 {
        t = t + 1;
        let rest = size - off;
        if rest < 40 {
            return v2i_halt(V2I_HALT + 2);
        }
        let p = v2i_header(off);
        if p > (rest - 40) / 64 {
            return v2i_halt(V2I_HALT + 2);
        }
        let o = v2i_owner(mpt_sl(bufaddr(v2i_hdr), 64, 12, 20));
        let e = v2i_o(o);
        pf_w64(e, V2I_OE, 64, wadd(pf_r64(e, V2I_OE, 64), p));
        n = wadd(n, p);
        off = wadd(wadd(off, 40), wmul(p, 64));
    }
    v2i_pairs = n;
    // haddr, then the owners by haddr (insertion into v2i_ord)
    let i = 0;
    while i < v2i_no && i < V2I_OCAP fuel V2I_OCAP {
        let ei = v2i_o(i);
        st_keccak256(mpt_sl(ei, V2I_OE, 0, 20), 20, mpt_sl(ei, V2I_OE, 32, 32));
        let j = i;
        let it = 0;
        while j > 0 && it < V2I_OCAP fuel V2I_OCAP {
            it = it + 1;
            let q = v2i_o(v2i_ordg(j - 1));
            if pf_cmp(mpt_sl(q, V2I_OE, 32, 32), mpt_sl(v2i_o(i), V2I_OE, 32, 32)) != 2 {
                break;
            }
            v2i_ords(j, v2i_ordg(j - 1));
            j = j - 1;
        }
        v2i_ords(j, i);
        i = i + 1;
    }
    // permute the table into haddr order (through the spare half of v2i_ord's
    // scratch: the records move by one copy each into v2i_own's upper half)
    if v2i_no > V2I_OCAP / 2 {
        return v2i_halt(V2I_HALT + 1);
    }
    let h = V2I_OCAP / 2;
    let no = v2i_no;
    let i2 = 0;
    while i2 < no && i2 < h fuel V2I_OCAP {
        rlp_copy_from(v2i_o(wadd(h, i2)), V2I_OE, 0, v2i_o(v2i_ordg(i2)), V2I_OE, 0, V2I_OE);
        i2 = i2 + 1;
    }
    let i3 = 0;
    while i3 < no && i3 < h fuel V2I_OCAP {
        rlp_copy_from(v2i_o(i3), V2I_OE, 0, v2i_o(wadd(h, i3)), V2I_OE, 0, V2I_OE);
        i3 = i3 + 1;
    }
    // owner k1s must differ (the index keys pages by the owner's first 8 bytes)
    let i4 = 1;
    while i4 < no && i4 < V2I_OCAP fuel V2I_OCAP {
        if v2_k8(mpt_sl(v2i_o(i4 - 1), V2I_OE, 32, 32)) == v2_k8(mpt_sl(v2i_o(i4), V2I_OE, 32, 32)) {
            return v2i_halt(V2I_HALT + 3);
        }
        i4 = i4 + 1;
    }
    // the address map again, now to ranks
    if v2i_omap == 0 {
        exit(V2I_HALT);
    }
    pf_zero(v2i_omap, V2I_OMB);
    let i5 = 0;
    while i5 < no && i5 < V2I_OCAP fuel V2I_OCAP {
        v2i_owner_rank(mpt_sl(v2i_o(i5), V2I_OE, 0, 20), i5);
        i5 = i5 + 1;
    }
    return v2i_layout();
}

// The address map's slot for owner i (rank order) of addr.
@span(addr, 20) fn v2i_owner_rank(addr: u64, i: u64) -> u64 {
    let h = 0;
    let k = 0;
    while k < 20 fuel 20 {
        h = wmul(h ^ load8(addr + k), 0x100000001B3);
        k = k + 1;
    }
    let s = h % V2I_OMAP;
    let t = 0;
    while t < V2I_OMAP fuel V2I_OMAP {
        t = t + 1;
        if v2i_omg(s) == 0 {
            v2i_oms(s, i + 1);
            return i;
        }
        s = s + 1;
        if s == V2I_OMAP {
            s = 0;
        }
    }
    return v2i_halt(V2I_HALT + 1);
}

// The owner of addr (20 bytes) after v2i_owners: its rank, or halts.
@span(addr, 20) fn v2i_rank(addr: u64) -> u64 {
    let h = 0;
    let k = 0;
    while k < 20 fuel 20 {
        h = wmul(h ^ load8(addr + k), 0x100000001B3);
        k = k + 1;
    }
    let s = h % V2I_OMAP;
    let t = 0;
    while t < V2I_OMAP fuel V2I_OMAP {
        t = t + 1;
        let v = v2i_omg(s);
        if v == 0 {
            return v2i_halt(V2I_HALT + 1);
        }
        if v2i_eq20(v2i_o(v - 1), addr) == 1 {
            return v - 1;
        }
        s = s + 1;
        if s == V2I_OMAP {
            s = 0;
        }
    }
    return v2i_halt(V2I_HALT + 1);
}

// D, partitions and summary offsets per owner (rank order).
fn v2i_layout() -> u64 {
    let np = 0;
    let shared = 0;              // records in the open shared partition
    let open = 0;                // 1: a shared partition is open
    let sum = 0;
    let i = 0;
    while i < v2i_no && i < V2I_OCAP fuel V2I_OCAP {
        let e = v2i_o(i);
        let n = pf_r64(e, V2I_OE, 64);
        let d = 0;
        if n > 2 * v2_bk() {
            d = v2_depth_for(n);
        }
        pf_w64(e, V2I_OE, 72, d);
        if d == 0 {
            if open == 0 || wadd(shared, n) > 65536 {
                if np >= V2I_PCAP {
                    return v2i_halt(V2I_HALT + 4);
                }
                let pe = v2i_pp(np);
                pf_w64(pe, V2I_PE, 0, i);
                np = np + 1;
                open = 1;
                shared = 0;
            }
            shared = wadd(shared, n);
            pf_w64(e, V2I_OE, 80, wsub(np, 1));
            pf_w64(e, V2I_OE, 88, 0);
            pf_w64(v2i_pp(wsub(np, 1)), V2I_PE, 8, i + 1);
        } else {
            open = 0;
            let pb = 4 * d;
            if pb > 12 {
                pb = 12;
            }
            let k = v2_p16(pb / 4);
            if np > V2I_PCAP || k > V2I_PCAP - np {
                return v2i_halt(V2I_HALT + 4);
            }
            pf_w64(e, V2I_OE, 80, np);
            pf_w64(e, V2I_OE, 88, pb);
            let q = 0;
            while q < k && q < 4096 fuel 4096 {
                let pe2 = v2i_pp(np + q);
                pf_w64(pe2, V2I_PE, 0, i);
                pf_w64(pe2, V2I_PE, 8, i + 1);
                q = q + 1;
            }
            np = np + k;
            let bytes = wmul(v2_p16(d), V2_TE);
            if sum > V2I_SUMB || bytes > V2I_SUMB - sum {
                return v2i_halt(V2I_HALT + 5);
            }
            pf_w64(e, V2I_OE, 96, sum);
            sum = sum + bytes;
        }
        i = i + 1;
    }
    if np > V2I_PCAP {
        return v2i_halt(V2I_HALT + 4);
    }
    v2i_np = np;
    v2i_sumhw = sum;
    return 0;
}

// The partition of spool record r.
@span(r, V2I_RS) fn v2i_part_of(r: u64) -> u64 {
    let o = pf_r32(r, V2I_RS, 96);
    let e = v2i_o(o);
    let pb = pf_r64(e, V2I_OE, 88);
    let p0 = pf_r64(e, V2I_OE, 80);
    if pb == 0 {
        return p0;
    }
    if pb > 12 {
        return v2i_halt(V2I_HALT);
    }
    return wadd(p0, v2_k8(mpt_sl(r, V2I_RS, 0, 32)) >> (64 - pb));
}

// --- phase 1: hash and spool --------------------------------------------------

fn v2i_wbufs1() -> u64 {
    v2i_rb = mpt_block(V2I_CHB, 1);
    v2i_run = mpt_block(V2I_RUNB, 1);
    v2i_run2 = mpt_block(V2I_RUNB, 1);
    v2i_pid = mpt_block(V2I_PIDB, 1);
    v2i_cnt = mpt_block(V2I_CNTB, 1);
    v2i_srcs = mpt_block(V2I_CH8, 1);
    v2i_lens = mpt_block(V2I_CH8, 1);
    v2i_dsts = mpt_block(V2I_CH8, 1);
    return 0;
}

// Worker w's run of n records (v2i_run) counting-sorted by partition into
// v2i_run2 and appended to its spool at record soff: the new soff.
fn v2i_flush_run(w: u64, n: u64, soff: u64) -> u64 {
    let r = v2i_ws(0, w);
    if r >= V2I_RCAP || r >= v2i_rstride {
        return v2i_halt(V2I_HALT + 6);
    }
    let np = v2i_np;
    if v2i_cnt == 0 {
        exit(V2I_HALT);
    }
    pf_zero(v2i_cnt, V2I_CNTB);
    let i = 0;
    while i < n && i < V2I_RUN fuel V2I_RUN {
        let pa = v2i_part_of(v2i_r1(i));
        if pa >= np {
            return v2i_halt(V2I_HALT);
        }
        v2i_pids(i, pa);
        v2i_cnts(pa, wadd(v2i_cntg(pa), 1));
        i = i + 1;
    }
    // offsets: the run's partition p starts at soff + sum of earlier counts
    let acc = 0;
    let p2 = 0;
    while p2 < np && p2 < V2I_PCAP fuel V2I_PCAP {
        let c = v2i_cntg(p2);
        v2i_offw(w, r, p2, wadd(soff, acc));
        v2i_cnts(p2, acc);
        acc = wadd(acc, c);
        p2 = p2 + 1;
    }
    v2i_offw(w, r, np, wadd(soff, acc));
    let i6 = 0;
    while i6 < n && i6 < V2I_RUN fuel V2I_RUN {
        let p3 = v2i_pidg(i6);
        let at = v2i_cntg(p3);
        rlp_copy_from(v2i_r2(at), V2I_RS, 0, v2i_r1(i6), V2I_RS, 0, V2I_RS);
        v2i_cnts(p3, wadd(at, 1));
        i6 = i6 + 1;
    }
    if n > 0 && n <= V2I_RUN {
        let bytes = n * V2I_RS;
        if v2i_run2 == 0 || w >= V2I_WMAX {
            exit(V2I_HALT);
        }
        if v2i_pwrite(v2i_sfd[w], mpt_sl(v2i_run2, V2I_RUNB, 0, bytes), bytes, wmul(soff, V2I_RS)) != 0 {
            return v2i_halt(V2I_HALT + 7);
        }
    }
    v2i_wsw(0, w, r + 1);
    return wadd(soff, n);
}

// Phase 1 in worker w: pairs [lo, hi) of the dump.
fn v2i_p1(w: u64, lo: u64, hi: u64) -> u64 {
    v2i_wbufs1();
    let off = 0;
    let pos = 0;
    let n = 0;
    let soff = 0;
    let ent = 0;
    let t = 0;
    while off < v2i_dsize && pos < hi && t < 4294967296 fuel 4294967296 {
        t = t + 1;
        let p = v2i_header(off);
        let o = v2i_rank(mpt_sl(bufaddr(v2i_hdr), 64, 12, 20));
        let a = pos;
        if a < lo {
            a = lo;
        }
        let b = wadd(pos, p);
        if b > hi {
            b = hi;
        }
        let it = 0;
        while a < b && it < 4294967296 fuel 4294967296 {
            it = it + 1;
            let k = b - a;
            if k > V2I_CH {
                k = V2I_CH;
            }
            if n > V2I_RUN - V2I_CH {
                soff = v2i_flush_run(w, n, soff);
                n = 0;
            }
            let bytes = k * 64;
            if v2i_rb == 0 {
                exit(V2I_HALT);
            }
            if v2i_pread(v2i_dfd, mpt_sl(v2i_rb, V2I_CHB, 0, bytes), bytes, wadd(wadd(off, 40), wmul(wsub(a, pos), 64))) != 0 {
                return v2i_halt(V2I_HALT + 2);
            }
            let m = 0;
            let j = 0;
            while j < k && j < V2I_CH fuel V2I_CH {
                if v2i_rb == 0 {
                    exit(V2I_HALT);
                }
                let pr = mpt_sl(v2i_rb, V2I_CHB, j * 64, 64);
                if v2_z32(mpt_sl(pr, 64, 32, 32)) == 0 {
                    let rec = v2i_r1(wadd(n, m));
                    rlp_copy_from(rec, V2I_RS, 64, pr, 64, 0, 32);
                    rlp_copy_from(rec, V2I_RS, 32, pr, 64, 32, 32);
                    pf_w32(rec, V2I_RS, 96, o);
                    pf_w32(rec, V2I_RS, 100, 0);
                    v2i_hjob(m, rec + 64, rec);
                    m = wadd(m, 1);
                }
                j = j + 1;
            }
            if m > 0 {
                v2i_hash(m);
            }
            n = wadd(n, m);
            ent = wadd(ent, m);
            a = wadd(a, k);
        }
        pos = wadd(pos, p);
        off = wadd(wadd(off, 40), wmul(p, 64));
    }
    if n > 0 {
        soff = v2i_flush_run(w, n, soff);
    }
    v2i_wsw(1, w, ent);
    v2i_wsw(2, w, soff);
    return 0;
}

// --- phase 2: sort, pages, summaries ----------------------------------------------

fn v2i_wbufs2() -> u64 {
    v2i_pr = mpt_block(V2I_PMB, 1);
    v2i_se = mpt_block(V2I_SEB, 1);
    v2i_se2 = mpt_block(V2I_SEB, 1);
    v2i_keep = mpt_block(V2I_KEEPB, 1);
    v2i_pg = mpt_block(V2I_PGB, 1);
    v2i_pgk = mpt_block(V2I_PGKB, 1);
    return 0;
}

// Partition p's records from every worker's runs into v2i_pr: the count.
fn v2i_gather(p: u64) -> u64 {
    let n = 0;
    let w = 0;
    while w < v2i_w && w < V2I_WMAX fuel V2I_WMAX {
        let nr = v2i_ws(0, w);
        let r = 0;
        while r < nr && r < V2I_RCAP fuel V2I_RCAP {
            let a = v2i_off(w, r, p);
            let b = v2i_off(w, r, p + 1);
            if b < a || n > V2I_PMAX || b - a > V2I_PMAX - n {
                return v2i_halt(V2I_HALT + 8);
            }
            let k = b - a;
            if k > 0 {
                let bytes = wmul(k, V2I_RS);
                if v2i_pr == 0 {
                    exit(V2I_HALT);
                }
                if v2i_pread(v2i_sfd[w], mpt_sl(v2i_pr, V2I_PMB, wmul(n, V2I_RS), bytes), bytes, wmul(a, V2I_RS)) != 0 {
                    return v2i_halt(V2I_HALT + 7);
                }
                n = wadd(n, k);
            }
            r = r + 1;
        }
        w = w + 1;
    }
    return n;
}

// 0 if element a sorts before b, 1 equal keys, 2 after (owner, hslot).
@span(a, 24, b, 24) fn v2i_ecmp(a: u64, b: u64) -> u64 {
    let x1 = pf_r64(a, 24, 0);
    let y1 = pf_r64(b, 24, 0);
    if x1 != y1 {
        if x1 < y1 {
            return 0;
        }
        return 2;
    }
    return pf_cmp(v2i_prr(pf_r64(a, 24, 16)), v2i_prr(pf_r64(b, 24, 16)));
}

// Sort the n records of v2i_pr by (owner, hslot): element i of v2i_se is
// owner << 32 | hslot's first 4 bytes, the hslot's first 8 bytes, id.
fn v2i_sort(n: u64) -> u64 {
    let i = 0;
    while i < n && i < V2I_PMAX fuel V2I_PMAX {
        let r = v2i_prr(i);
        let e = v2i_sep(0, i);
        pf_w64(e, 24, 0, (pf_r32(r, V2I_RS, 96) << 32) | (v2_k8(mpt_sl(r, V2I_RS, 0, 32)) >> 32));
        pf_w64(e, 24, 8, v2_k8(mpt_sl(r, V2I_RS, 0, 32)));
        pf_w64(e, 24, 16, i);
        i = i + 1;
    }
    // bottom-up merge sort, ping-pong between v2i_se and v2i_se2
    let src = 0;
    let dst = 1;
    let w = 1;
    let it = 0;
    while w < n && it < 64 fuel 64 {
        it = it + 1;
        let lo = 0;
        let it2 = 0;
        while lo < n && it2 < V2I_PMAX fuel V2I_PMAX {
            it2 = it2 + 1;
            let mid = wadd(lo, w);
            if mid > n {
                mid = n;
            }
            let hi = wadd(mid, w);
            if hi > n {
                hi = n;
            }
            let a = lo;
            let b = mid;
            let k = lo;
            while k < hi && k < V2I_PMAX fuel V2I_PMAX {
                let take = 0;
                if a < mid && b < hi {
                    if v2i_ecmp(v2i_sep(src, b), v2i_sep(src, a)) == 0 {
                        take = 1;
                    }
                } else if b < hi {
                    take = 1;
                }
                if take == 0 {
                    rlp_copy_from(v2i_sep(dst, k), 24, 0, v2i_sep(src, a), 24, 0, 24);
                    a = wadd(a, 1);
                } else {
                    rlp_copy_from(v2i_sep(dst, k), 24, 0, v2i_sep(src, b), 24, 0, 24);
                    b = wadd(b, 1);
                }
                k = k + 1;
            }
            lo = hi;
        }
        let tmp = src;
        src = dst;
        dst = tmp;
        w = wmul(w, 2);
    }
    // survivors: one per (owner, hslot), the largest value
    let m = 0;
    let i7 = 0;
    while i7 < n && i7 < V2I_PMAX fuel V2I_PMAX {
        let id = pf_r64(v2i_sep(src, i7), 24, 16);
        let dup = 0;
        if m > 0 {
            let last = wsub(m, 1);
            let pr = v2i_prr(v2i_keepg(last));
            let cur = v2i_prr(id);
            if pf_r32(pr, V2I_RS, 96) == pf_r32(cur, V2I_RS, 96) && pf_cmp(pr, cur) == 1 {
                dup = 1;
                if pf_cmp(mpt_sl(cur, V2I_RS, 32, 32), mpt_sl(pr, V2I_RS, 32, 32)) == 2 && v2i_canary != 1 {
                    v2i_keeps(last, id);
                }
            }
        }
        if dup == 0 {
            v2i_keeps(m, id);
            m = wadd(m, 1);
        }
        i7 = i7 + 1;
    }
    return m;
}

@span(return, V2I_RS) fn v2i_kr(i: u64) -> u64 {
    return v2i_prr(v2i_keepg(i));
}

// Survivors [i, j) of one owner as FS pages appended to the partition's
// pages from page np: the new page count (store/v2.tl v2_encode's cuts).
@span(owner, 32) fn v2i_cut(owner: u64, i: u64, j: u64, np: u64) -> u64 {
    let mode = PF_FS_BIS;
    if (v2_flags & 1) != 0 {
        mode = mode | PF_FS_PRE;
    }
    let k1 = v2_k8(owner);
    let n = np;
    if n >= V2I_PGCAP {
        return v2i_halt(V2I_HALT + 9);
    }
    pf_fs_init(v2i_pgp(n), 4096, owner, mode);
    let start = i;
    let q = i;
    let it = 0;
    while q < j && it < 33554432 fuel 33554432 {
        it = it + 1;
        let r = v2i_kr(q);
        if pf_fs_addp(v2i_pgp(n), 4096, mpt_sl(r, V2I_RS, 0, 32), mpt_sl(r, V2I_RS, 32, 32), mpt_sl(r, V2I_RS, 64, 32)) == 1 {
            q = q + 1;
        } else {
            if q == start {
                return v2i_halt(V2I_HALT + 9);
            }
            let cut = q;
            let it2 = 0;
            while cut > start && pf_fence8(v2i_kr(cut - 1), v2i_kr(cut)) == 0 && it2 < V2I_PMAX fuel V2I_PMAX {
                cut = cut - 1;
                it2 = it2 + 1;
            }
            if cut == start {
                return v2i_halt(V2I_HALT + 9);
            }
            if cut < q {
                pf_fs_init(v2i_pgp(n), 4096, owner, mode);
                let z = start;
                while z < cut && z < V2I_PMAX fuel V2I_PMAX {
                    let rz = v2i_kr(z);
                    if pf_fs_addp(v2i_pgp(n), 4096, mpt_sl(rz, V2I_RS, 0, 32), mpt_sl(rz, V2I_RS, 32, 32), mpt_sl(rz, V2I_RS, 64, 32)) == 0 {
                        return v2i_halt(V2I_HALT + 9);
                    }
                    z = z + 1;
                }
            }
            v2i_pgks(n, 0, k1);
            v2i_pgks(n, 1, v2_k8(v2i_kr(start)));
            n = n + 1;
            if n >= V2I_PGCAP {
                return v2i_halt(V2I_HALT + 9);
            }
            pf_fs_init(v2i_pgp(n), 4096, owner, mode);
            start = cut;
            q = cut;
        }
    }
    if q > start {
        v2i_pgks(n, 0, k1);
        v2i_pgks(n, 1, v2_k8(v2i_kr(start)));
        n = n + 1;
    }
    return n;
}

// Bucket summaries (big owner o of depth d) or the storage root (small
// owner) of survivors [i, j).
fn v2i_tries(o: u64, i: u64, j: u64) -> u64 {
    let e = v2i_o(o);
    let d = pf_r64(e, V2I_OE, 72);
    if d == 0 {
        let n = 0;
        let q = i;
        while q < j && q < V2I_PMAX fuel V2I_PMAX {
            if n >= V2_LRCAP {
                return v2i_halt(V2I_HALT + 10);
            }
            v2_sr_lr(mpt_sl(v2i_kr(q), V2I_RS, 0, 64), v2_lrp(0, n));
            n = n + 1;
            q = q + 1;
        }
        if n == 0 {
            v2_cp32(v2i_rt(o), bufaddr(v2_eroot));
        } else {
            v2_whole_root(0, n, v2i_rt(o));
        }
        return 0;
    }
    if d > V2_DMAX {
        return v2i_halt(V2I_HALT);
    }
    let sh = 64 - 4 * d;
    let base = pf_r64(e, V2I_OE, 96);
    let q2 = i;
    let it = 0;
    while q2 < j && it < V2I_PMAX fuel V2I_PMAX {
        it = it + 1;
        let b = v2_k8(v2i_kr(q2)) >> sh;
        let n2 = 0;
        let s = q2;
        while s < j && (v2_k8(v2i_kr(s)) >> sh) == b && s < V2I_PMAX fuel V2I_PMAX {
            if n2 >= V2_LRCAP {
                return v2i_halt(V2I_HALT + 10);
            }
            v2_sr_lr(mpt_sl(v2i_kr(s), V2I_RS, 0, 64), v2_lrp(0, n2));
            n2 = n2 + 1;
            s = s + 1;
        }
        let nb2 = n2;
        if v2i_canary == 2 && b == 0 && n2 > 1 {
            nb2 = n2 - 1;
        }
        let bs = v2_bs(0);
        v2_build(66, 0, 0, nb2, d, bs);
        if b >= v2_p16(d) {
            return v2i_halt(V2I_HALT);
        }
        let off = wadd(base, wmul(b, V2_TE));
        if v2i_sum == 0 || off > V2I_SUMB - V2_TE {
            return v2i_halt(V2I_HALT + 5);
        }
        let te = mpt_sl(v2i_sum, V2I_SUMB, off, V2_TE);
        v2_tt_enc(bs, te);
        q2 = s;
    }
    // value slots of LEAF buckets are not needed past the summary
    v2_vhw = 1;
    v2_nvf = 0;
    return 0;
}

// Partition p in worker w: pages written, entries and summaries shared.
fn v2i_part_do(w: u64, p: u64) -> u64 {
    let n = v2i_gather(p);
    let pe = v2i_pp(p);
    pf_w64(pe, V2I_PE, 24, 0);
    if n == 0 {
        v2i_pcw(p, 0);
        return 0;
    }
    let m = v2i_sort(n);
    let np = 0;
    let i = 0;
    let it = 0;
    while i < m && it < V2I_PMAX fuel V2I_PMAX {
        it = it + 1;
        let o = pf_r32(v2i_kr(i), V2I_RS, 96);
        let j = i + 1;
        while j < m && pf_r32(v2i_kr(j), V2I_RS, 96) == o && j < V2I_PMAX fuel V2I_PMAX {
            j = j + 1;
        }
        np = v2i_cut(mpt_sl(v2i_o(o), V2I_OE, 32, 32), i, j, np);
        v2i_tries(o, i, j);
        if pf_r64(v2i_o(o), V2I_OE, 72) == 0 {
            // a small owner lies in one partition: its leaf count
            pf_w64(v2i_o(o), V2I_OE, 104, wsub(j, i));
        }
        i = j;
    }
    v2i_pcw(p, m);
    // page ids from the parent, then seal and write
    store64(bufaddr(v2i_msg), w);
    store64(bufaddr(v2i_msg) + 8, np);
    if v2i_wmsg(v2i_rq[1]) != 16 {
        return v2i_halt(V2I_HALT + 11);
    }
    if v2i_rmsg(v2i_rp[2 * w]) != 16 {
        return v2i_halt(V2I_HALT + 11);
    }
    let base = load64(bufaddr(v2i_msg));
    let e0 = pf_r64(pe, V2I_PE, 16);
    let k = 0;
    while k < np && k < V2I_PGCAP fuel V2I_PGCAP {
        let pg = v2i_pgp(k);
        pf_seal(pg, 4096, wadd(v2_gen, 1));
        let ie = v2i_ixe(wadd(e0, k));
        pf_w64(ie, 24, 0, v2i_pgkg(k, 0));
        pf_w64(ie, 24, 8, v2i_pgkg(k, 1));
        pf_w32(ie, 24, 16, wadd(base, k) & 0xFFFFFFFF);
        pf_w32(ie, 24, 20, pf_r32(pg, 4096, 12));
        k = k + 1;
    }
    if np > 0 && np <= V2I_PGCAP {
        let bytes = np * 4096;
        if v2i_pg == 0 {
            exit(V2I_HALT);
        }
        if v2d_write(wmul(base, 4096), mpt_sl(v2i_pg, V2I_PGB, 0, bytes), bytes) != 0 {
            return v2i_halt(V2I_HALT + 7);
        }
    }
    pf_w64(pe, V2I_PE, 24, np);
    return 0;
}

// Phase 2 in worker w: partitions [a, b).
fn v2i_p2(w: u64, a: u64, b: u64) -> u64 {
    v2i_wbufs2();
    let p = a;
    while p < b && p < V2I_PCAP fuel V2I_PCAP {
        v2i_part_do(w, p);
        p = p + 1;
    }
    store64(bufaddr(v2i_msg), w);
    store64(bufaddr(v2i_msg) + 8, V2I_NONE);
    v2i_wmsg(v2i_rq[1]);
    return 0;
}

// The page allocator: one request per partition until every worker is done.
fn v2i_serve() -> u64 {
    let done = 0;
    let t = 0;
    while done < v2i_w && t < 4294967296 fuel 4294967296 {
        t = t + 1;
        let r = v2i_rmsg(v2i_rq[0]);
        if r == 18446744073709551612 {
            continue;
        }
        if r != 16 {
            return 1;
        }
        let w = load64(bufaddr(v2i_msg));
        let k = load64(bufaddr(v2i_msg) + 8);
        if w >= v2i_w {
            return 1;
        }
        if k == V2I_NONE {
            done = done + 1;
            continue;
        }
        let base = v2_np;
        if base > 4294967295 || k > 4294967295 - base {
            return 1;
        }
        let top = base + k;
        v2_np = top;
        let need = wmul(top, 4096);
        if need > v2d_size() {
            // grow in 64 MiB steps
            let want = wmul(wadd(need, 67108863) / 67108864, 67108864);
            if v2d_grow(want) != 0 {
                return 1;
            }
        }
        store64(bufaddr(v2i_msg), base);
        store64(bufaddr(v2i_msg) + 8, 0);
        if v2i_wmsg(v2i_rp[2 * w + 1]) != 16 {
            return 1;
        }
    }
    return 0;
}

// Fork the workers of phase ph and wait for them: 0, or 1 when one failed.
fn v2i_run_phase(ph: u64) -> u64 {
    // partition ranges for phase 2: about equal records
    let total = 0;
    let p = 0;
    if ph == 2 {
        while p < v2i_np && p < V2I_PCAP fuel V2I_PCAP {
            let c = 0;
            let w = 0;
            while w < v2i_w && w < V2I_WMAX fuel V2I_WMAX {
                let nr = v2i_ws(0, w);
                let r = 0;
                while r < nr && r < V2I_RCAP fuel V2I_RCAP {
                    c = wadd(c, wsub(v2i_off(w, r, p + 1), v2i_off(w, r, p)));
                    r = r + 1;
                }
                w = w + 1;
            }
            v2i_pcw(p, c);
            total = wadd(total, c);
            p = p + 1;
        }
        // index entry slots: at most one page per 32 records, plus one per owner run
        let acc = 0;
        p = 0;
        while p < v2i_np && p < V2I_PCAP fuel V2I_PCAP {
            let pe = v2i_pp(p);
            pf_w64(pe, V2I_PE, 16, acc);
            let owners = wsub(pf_r64(pe, V2I_PE, 8), pf_r64(pe, V2I_PE, 0));
            acc = wadd(acc, wadd(v2i_pc(p) / 32 + 1, owners));
            p = p + 1;
        }
        if acc > V2I_IXCAP {
            return v2i_halt(V2I_HALT + 12);
        }
        v2i_ixhw = acc;
        let w2 = 0;
        while w2 < v2i_w && w2 < V2I_WMAX fuel V2I_WMAX {
            v2i_pipe(w2);
            w2 = w2 + 1;
        }
        v2i_pipe(64);
    }
    let pa = 0;
    let acc2 = 0;
    let me = v2i_getpid();
    let w3 = 0;
    while w3 < v2i_w && w3 < V2I_WMAX fuel V2I_WMAX {
        let lo = wmul(v2i_pairs / v2i_w, w3);
        let hi = wmul(v2i_pairs / v2i_w, w3 + 1);
        if w3 + 1 == v2i_w {
            hi = v2i_pairs;
        }
        let pb = pa;
        if ph == 2 {
            let goal = wmul(wadd(total / (v2i_w | 1), 1), w3 + 1);
            if w3 + 1 == v2i_w {
                pb = v2i_np;
            } else {
                while pb < v2i_np && acc2 < goal && pb < V2I_PCAP fuel V2I_PCAP {
                    acc2 = wadd(acc2, v2i_pc(pb));
                    pb = pb + 1;
                }
            }
        }
        let pid = v2i_fork();
        if pid == 0 {
            v2i_pdeath(me);
            v2_config_failstop(1);
            if ph == 1 {
                v2i_p1(w3, lo, hi);
            } else {
                v2i_p2(w3, pa, pb);
            }
            flush();
            exit(0);
        }
        v2i_kids[w3] = pid;
        pa = pb;
        w3 = w3 + 1;
    }
    let bad = 0;
    if ph == 2 {
        // the parent's ends of the pipes, then serve
        let w4 = 0;
        while w4 < v2i_w && w4 < V2I_WMAX fuel V2I_WMAX {
            v2i_close(v2i_rp[2 * w4]);
            w4 = w4 + 1;
        }
        v2i_close(v2i_rq[1]);
        bad = v2i_serve();
        v2i_close(v2i_rq[0]);
        let w5 = 0;
        while w5 < v2i_w && w5 < V2I_WMAX fuel V2I_WMAX {
            v2i_close(v2i_rp[2 * w5 + 1]);
            w5 = w5 + 1;
        }
    }
    let w6 = 0;
    while w6 < v2i_w && w6 < V2I_WMAX fuel V2I_WMAX {
        if v2i_wait(v2i_kids[w6]) != 0 {
            bad = 1;
        }
        w6 = w6 + 1;
    }
    return bad;
}

// --- phase 3 and the API -------------------------------------------------------------

// Phase 3: the index entries in key order, the big owners' tries, every
// owner's storage root and leaf count into store/v2.tl's bulk table.
fn v2i_assemble() -> u64 {
    let p = 0;
    while p < v2i_np && p < V2I_PCAP fuel V2I_PCAP {
        let pe = v2i_pp(p);
        let e0 = pf_r64(pe, V2I_PE, 16);
        let k = pf_r64(pe, V2I_PE, 24);
        let q = 0;
        while q < k && q < V2I_PGCAP fuel V2I_PGCAP {
            let ie = v2i_ixe(wadd(e0, q));
            v2x_bulk_add(V2Idx.Fs, pf_r64(ie, 24, 0), pf_r64(ie, 24, 8), pf_r32(ie, 24, 16), pf_r32(ie, 24, 20));
            q = q + 1;
        }
        p = p + 1;
    }
    let o = 0;
    while o < v2i_no && o < V2I_OCAP fuel V2I_OCAP {
        let e = v2i_o(o);
        let d = pf_r64(e, V2I_OE, 72);
        let hk = mpt_sl(e, V2I_OE, 32, 32);
        let n = 0;
        if d >= 1 {
            let p0 = pf_r64(e, V2I_OE, 80);
            let pb = pf_r64(e, V2I_OE, 88);
            let k2 = v2_p16(pb / 4);
            let q2 = 0;
            while q2 < k2 && q2 < 4096 fuel 4096 {
                n = wadd(n, v2i_pc(wadd(p0, q2)));
                q2 = q2 + 1;
            }
            if n > 0 {
                let t = v2_trie_new(hk, 0, d);
                let nb = v2_p16(d);
                let base = pf_r64(e, V2I_OE, 96);
                let b = 0;
                while b < nb && b < 16777216 fuel 16777216 {
                    let off = wadd(base, wmul(b, V2_TE));
                    if off > V2I_SUMB - V2_TE {
                        return v2i_halt(V2I_HALT + 5);
                    }
                    if v2i_sum == 0 {
                        exit(V2I_HALT);
                    }
                    if v2_tt_dec(t, d, b, mpt_sl(v2i_sum, V2I_SUMB, off, V2_TE)) != 0 {
                        return 2;
                    }
                    b = b + 1;
                }
                v2_fix_up(t);
                v2_sroot(v2_sp(t, 0, 0), v2i_rt(o));
            } else {
                v2_cp32(v2i_rt(o), bufaddr(v2_eroot));
            }
        } else {
            n = pf_r64(e, V2I_OE, 104);
        }
        if n > 0 {
            if v2_bulk_add(hk, v2i_rt(o), n) != 0 {
                return 9;
            }
        }
        o = o + 1;
    }
    return v2_bad;
}

var v2i_spath: [u8; 4096];
var v2i_sfx: [u8; 8] = ".spool.";

// Import the TEMPOSB v1 dump open at fd (size bytes, validated) into the
// open, freshly created datadir at path: 0, or an engine code. Its
// non-zero pairs in v2i_entries; phase times in v2i_t.
@span(path, 4096) fn v2i_import(path: u64, fd: u64, size: u64, workers: u64) -> u64 {
    v2i_init();
    if v2_isopen == 0 {
        return 12;
    }
    let t0 = v2i_now();
    v2i_dfd = fd;
    v2i_dsize = size;
    v2i_no = 0;
    if v2i_omap == 0 || v2i_wst == 0 {
        exit(V2I_HALT);
    }
    pf_zero(v2i_omap, V2I_OMB);
    pf_zero(v2i_wst, 4096);
    v2i_owners();
    let w = workers;
    if w == 0 {
        // one per CPU, at most what memory holds (lib/layout.tl)
        w = ly_count(LY_V2IMP);
    }
    if w == 0 {
        w = 1;
    }
    if w > V2I_WMAX {
        w = V2I_WMAX;
    }
    if w > 1 && v2i_pairs / w < 1024 {
        w = 1;
    }
    v2i_w = w;
    // the offset tables: each worker's runs (a run takes at least
    // V2I_RUN - V2I_CH pairs, the last fewer) times the partitions
    let rs = v2i_pairs / w / (V2I_RUN - V2I_CH) + 2;
    if rs > V2I_RCAP {
        return 9;
    }
    let tab = wmul(wmul(w, rs), wmul(wadd(v2i_np, 1), 8));
    if tab > V2I_OFFB {
        return 9;
    }
    v2i_rstride = rs;
    // spool files next to the datadir: path.spool.<w>, unlinked at once
    let n = 0;
    while n < 4080 && load8(path + n) != 0 fuel 4080 {
        v2i_spath[n] = load8(path + n);
        n = n + 1;
    }
    if n >= 4080 {
        return 7;
    }
    let i = 0;
    while i < w && i < V2I_WMAX fuel V2I_WMAX {
        let k = 0;
        while k < 7 fuel 7 {
            v2i_spath[n + k] = v2i_sfx[k];
            k = k + 1;
        }
        v2i_spath[n + 7] = '0' + i / 10;
        v2i_spath[n + 8] = '0' + i % 10;
        v2i_spath[n + 9] = 0;
        v2i_sfd[i] = v2i_spool_open(bufaddr(v2i_spath));
        i = i + 1;
    }
    let t1 = v2i_now();
    let bad = v2i_run_phase(1);
    let t2 = v2i_now();
    if bad == 0 {
        bad = v2i_run_phase(2);
    }
    let t3 = v2i_now();
    i = 0;
    while i < w && i < V2I_WMAX fuel V2I_WMAX {
        v2i_close(v2i_sfd[i]);
        i = i + 1;
    }
    if bad != 0 {
        return 2;
    }
    let ent = 0;
    i = 0;
    while i < w && i < V2I_WMAX fuel V2I_WMAX {
        ent = wadd(ent, v2i_ws(1, i));
        i = i + 1;
    }
    v2i_entries = ent;
    let rc = v2i_assemble();
    let t4 = v2i_now();
    v2i_t[0] = wsub(t1, t0);
    v2i_t[1] = wsub(t2, t1);
    v2i_t[2] = wsub(t3, t2);
    v2i_t[3] = wsub(t4, t3);
    v2i_t[4] = w;
    return rc;
}

@total fn v2i_entries_n() -> u64 {
    return v2i_entries;
}

@total fn v2i_time(i: u64) -> Millis {
    if i >= 8 {
        return 0;
    }
    return v2i_t[i];
}

unitless v2i_root "the base of the shared table of 32-byte roots (V2I_RTB), indexed; not one root";
