// state_r3.tl: store/state.tl's state root through the r3 engine
// (store/r3.tl, docs/engine/r3.md), prefix sr3_. On with TL_FULL_R3=1
// (default 0 until the full node fits 24G with it: docs/REAL_STATE.md); the in-memory node's FULL_R3=1 builds (STATE_FILES=full,
// node/state_full.tl: the validator's default) link it, every other build
// of state.tl links store/state_r3_none.tl.
//
// With it on, state_root no longer inserts the dirty records into the
// mpt_mem tries and hashes them on the caller's thread (st_root_mm): it
// streams them to r3's forked workers and waits for the root.
//   start    the first root taken inside a block (st_in_block: not a
//            genesis or load root, not a proof's) by the process that read
//            the knobs roots through mpt_mem (st_root_mm: the tries then
//            hold the tables' state exactly, every node hashed) and starts
//            r3 at once, before any write: that state is r3's base, and its
//            workers read it from the copy-on-write snapshot of the tries
//            they inherit (xe/xe_r3p_mem.tl, the provider). A child forked
//            before then roots through its own tries.
//   root     every later root: the dirty accounts, then the dirty slots,
//            streamed at their values now (an existing account as r3_acct,
//            an absent one as r3_delacct, which takes its storage with it;
//            a slot of an absent account is skipped), their marks dropped,
//            then r3_close(N) and r3_root(N), N counting this process's
//            roots since the start. State.tl's invariant carries over: a
//            record not marked dirty holds the value r3 last took, since
//            every change of a value marks it (writes, journal undo, overlay
//            switches, deltas). So whatever moved the tables since the last
//            root (an aborted block, a revert, node/state_full.tl's
//            positioning on another overlay or an older block, and back),
//            the root is of the tables as they stand, as with mpt_mem, and
//            no rewind needs r3's help. A wipe and re-create needs no
//            r3_delacct: the destroy zeroed and marked every slot.
//   tries    mpt_mem stays at r3's base. Every record r3 took since the
//            tries were last brought up to date is listed (ST_A_MPEND /
//            ST_S_MPEND marks, the catch-up lists); sr3_mm_cur, which the
//            readers of the tries call right after a root
//            (node/rpc_proof_full.tl's proofs, node/snap.tl's memory
//            images), inserts them (as st_sync inserts the dirty ones), so the tries
//            are the root's again, and checks their root against r3's
//            (exit 76). Past SR3_PMAX records, or with the pool three
//            quarters full, it rebuilds the tries from the tables
//            (st_compact) and restarts forked workers over them (the
//            rebuild wrote every pool page, which the workers' snapshot
//            would otherwise keep).
//   rebase   a load (st_load_done, st_img_take) replaces the tables
//            without marks: r3 stops, and a later root starts it again.
//            An inline engine keeps its tries in this process and cannot
//            start again: a load after its start halts (exit 74).
//   others   a process forked after the start (TL_PAR and verification
//            workers, the mempool process) holds no r3 handle: its
//            state_root halts in r3_prod (exit 100). sr3_here is 0 there,
//            and the parent-root checks of state.tl's st_begin_one and
//            node/state_full.tl's stacked blocks are skipped (the producer
//            checks every root itself). A build child would need its
//            block's root, so node/state_full.tl sets if_root_here and
//            node/propose.tl builds in this process.
// Knobs (read once, by sr3_cfg from node/state_full.tl's sf_init):
// TL_FULL_R3 (default 0; 1: on), TL_FULL_R3_W (workers; 0: inline, in this
// process at each close; default half the CPUs, no more than the cgroup's
// memory holds at SR3_WMIB MiB each, lib/layout.tl ly_r3, SR3_WMIB generated
// by node/sources.sh: 6144 in an xe build, 12288 in a STATE_FILES=full one,
// so 4 and 2 at 8 CPUs and 24G), TL_FULL_R3_FLUSH (writes per worker between
// hash-ahead passes, default 4096), TL_FULL_R3_STATS (r3's "r3:" timing
// line every that many roots, 0 none), TL_FULL_R3_MAXMB (the workers'
// resident nodes, MiB in all, that restart them: sr3_cap; default 8192, 0
// never).
// Exits: 74 an r3 call failed (a worker died or halted, or an inline
// engine's rebase) or sr3_take was given a stale ticket, 76 the catch-up's
// mpt_mem root differs from r3's.
//
// The deferred root (API; docs/engine/r3.md "Deferred root"): state_root in
// two halves, so block N + 1 executes while r3's workers root N.
//   t = sr3_post()      N's root posted: the dirty records streamed and
//                       r3_close(N), no wait; a ticket (0: no state). With
//                       r3 off or not started, or nothing changed since the
//                       last root, it roots at once (the take then returns
//                       at once). Over the memory cap (TL_FULL_R3_MAXMB) it
//                       waits for the root and restarts the workers (sr3_cap).
//   sr3_take(t, out32)  waits for that root and copies it to out32; again
//                       as often as wanted while t is the latest ticket. An
//                       older ticket halts (exit 74): the next sr3_post
//                       invalidates it.
//   state_root          is sr3_post + sr3_take; it keeps the ticket's root.
// Between the two anything may run: block N + 1's writes, checkpoints and
// reverts, sr3_early (xe's chunks, x3_r3_tick: r3 takes N + 1's writes
// after close N), an abort or overlay switch that undoes N's writes (the
// undo marks the records, so the next root streams their old values and r3
// ends at what the tables hold), and any path that needs a root or the
// tries: state_root (st_begin_one's parent check), sr3_mm_cur (proofs,
// images), sr3_cap, loads (st_load_done, st_img_take, sr3_rebase). Those
// read the posted root first (sr3_wait; the ticket keeps it), then root the
// tables as they stand. At most one root is posted: sr3_post reads the
// previous one first. A dropped block's ticket may be taken (its root is
// then discarded by the caller) or left: the next root reads it anyway.
// After the post st_root_ok is 2 (state.tl) while nothing changed: the
// posted root, once read, is the tables' root (st_rootb). A write after the
// post sets it to 0, so the take never passes N's root off as N + 1's.

@deterministic;

const SR3_ENVB = 65536;
const SR3_PMAX = 2097152;          // catch-up list entries: half of ST_D_CAP, as the catch-up adds the slots' accounts to the account list
// r3_prod's sites (its exit 100 message names one)
enum Sr3Site {
    Acct = 11,           // sr3_stream's accounts
    Slot,                // its slots
    Close,               // sr3_root's close
    Stop,                // sr3_stop
}

var sr3_envpath: [u8; 32] = "/proc/self/environ";
var sr3_env: [u8; 65536];
var sr3_envn: u64;
var sr3_k_on: [u8; 16] = "TL_FULL_R3=";
var sr3_k_w: [u8; 16] = "TL_FULL_R3_W=";
var sr3_k_fl: [u8; 24] = "TL_FULL_R3_FLUSH=";
var sr3_k_st: [u8; 24] = "TL_FULL_R3_STATS=";
var sr3_k_mx: [u8; 24] = "TL_FULL_R3_MAXMB=";
var sr3_k_onl: [u8; 24] = "TL_FULL_R3_ONL=";
var sr3_m_on: [u8; 40] = "state_full: r3 roots, workers ";
var sr3_m_cap: [u8; 16] = " restart MiB ";
var sr3_m_err: [u8; 40] = "\nstate_full: r3 failed, error ";
var sr3_m_cur: [u8; 64] = "\nstate_full: the tries' root differs from r3's\n";

var sr3_cfgd: u64;                 // 1: sr3_cfg ran
var sr3_pid: u64;                  // the process that read the knobs (the only one that starts r3)
var sr3_up: u64;                   // 1: r3 runs (its base: the tries)
var sr3_nw: u64;
var sr3_inl: u64;
var sr3_flush: u64;
var sr3_bn: R3Close;                   // the next close
var sr3_maxu: u64;                 // r3's resident nodes (128-byte units, every worker's) that restart it (0: never; TL_FULL_R3_MAXMB)
var sr3_n_cap: u64;                // restarts for sr3_maxu
var sr3_pa: u64;                   // the catch-up lists: account records
@capacity(ST_D_CAP, drop) var sr3_pan: u64;
var sr3_ps: u64;                   // and slot records
@capacity(ST_D_CAP, drop) var sr3_psn: u64;
var sr3_pfull: u64;                // 1: a list filled up (the catch-up rebuilds)
var sr3_rt: [u8; 32];
var sr3_n_skip: u64;               // mappings the last start left out of the workers
// counters
var sr3_n_roots: Len;
var sr3_n_acct: u64;
var sr3_n_del: u64;
var sr3_n_slot: u64;
var sr3_n_cur: u64;                // catch-ups
var sr3_n_rebuild: u64;            // catch-ups that rebuilt the tries
var sr3_n_start: u64;              // r3 starts
var sr3_ns_stream: u64;            // streaming, ns
var sr3_ns_wait: u64;              // the wait for the root after the close, ns
var sr3_n_early: u64;              // mid-block streams (sr3_early)
var sr3_n_post: u64;               // roots posted (sr3_post) and read later
// the posted root (sr3_post, sr3_take)
var sr3_pst: u64;                  // 0 none, 1 posted (r3_close(sr3_pbn), not read yet), 2 read (sr3_prt)
var sr3_pbn: u64;                  // its close
var sr3_seq: u64;                  // the latest ticket
var sr3_prt: [u8; 32];             // its root, once read

// r3's system calls on the store side: sr3_slurp reads a whole /proc file
// (environ, maps) by path; sr3_memfd and sr3_mapsh make and map the pool's
// shared memfd; sr3_pwrite copies pool bytes into it (pwrite until done).
world state_r3_os { env: sr3_slurp; spawn: sr3_memfd, sr3_mapsh; disk: sr3_pwrite; }

// The file at the NUL-terminated path read into p[0..n): the bytes read,
// 0 when it cannot be opened or read (node/state_full.tl's sf_sys_open and
// sf_bl_read).
@span(p, n) fn sr3_slurp(path: u64, p: u64, n: u64) -> u64 {
    let fd = sf_sys_open(path);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let k = sf_bl_read(fd, p, n);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if k > n {
        return 0;
    }
    return k;
}

// The decimal value of environment variable name (n bytes with its '='),
// or d when it is absent or not a number.
@span(name, n) fn sr3_getenv(name: u64, n: u64, d: u64) -> u64 {
    let len = sr3_envn;
    if len > SR3_ENVB || n == 0 || n > 64 {
        return d;
    }
    let i = 0;
    while i < len fuel SR3_ENVB {
        // a variable starts at 0 or after a NUL
        if (i == 0 || sr3_env[i - 1] == 0) && len - i > n {
            let j = 0;
            let same = 1;
            while j < n && same == 1 fuel 64 {
                let ix = wadd(i, j);
                if ix >= SR3_ENVB {
                    same = 0;
                } else if sr3_env[ix] != load8(name + j) {
                    same = 0;
                }
                j = j + 1;
            }
            if same == 1 {
                let v = 0;
                let k = i + n;
                let digits = 0;
                while k < len && sr3_env[k] >= '0' && sr3_env[k] <= '9' && digits < 18 fuel 18 {
                    v = wadd(wmul(v, 10), wsub(sr3_env[k], '0'));
                    k = k + 1;
                    digits = digits + 1;
                }
                if digits == 0 {
                    return d;
                }
                return v;
            }
        }
        i = i + 1;
    }
    return d;
}

// The knobs, once (node/state_full.tl sf_init, before any root): st_r3 1
// only when TL_FULL_R3=1 (default 0: inline mpt_mem roots). Returns st_r3.
@once fn sr3_cfg() -> u64 {
    if sr3_cfgd == 1 {
        return st_r3;
    }
    sr3_cfgd = 1;
    sr3_envn = sr3_slurp(bufaddr(sr3_envpath), bufaddr(sr3_env), SR3_ENVB);
    if sr3_getenv(bufaddr(sr3_k_on), 11, 0) != 1 {
        return 0;
    }
    sr3_nw = sr3_getenv(bufaddr(sr3_k_w), 13, ly_r3(SR3_WMIB));
    if sr3_nw > R3_WMAX {
        sr3_nw = R3_WMAX;
    }
    ly_use(LY_R3, sr3_nw);
    sr3_flush = sr3_getenv(bufaddr(sr3_k_fl), 17, 4096);
    r3_stat_every = sr3_getenv(bufaddr(sr3_k_st), 17, 0);
    sr3_maxu = wmul(sr3_getenv(bufaddr(sr3_k_mx), 17, sr3_maxmb_def(ly_mib())), 8192);
    // the workers on the pool's CPUs and the leader's core (lib/layout.tl):
    // at a block's close the leader waits for them, and on the pool's CPUs
    // alone they queued behind the front workers (bench box, 8 CPUs: root
    // wait 1.55 -> 1.10 us/tx); TL_FULL_R3_ONL=0 keeps them off it
    r3_onl = sr3_getenv(bufaddr(sr3_k_onl), 15, 1);
    sr3_pa = mpt_block(ST_D_B, 1);
    sr3_ps = mpt_block(ST_D_B, 1);
    sr3_pid = r3s_getpid();
    st_r3 = 1;
    // the node pool shared from now on (st_init just mapped it, before any
    // load and any fork), so neither r3's workers nor any other process
    // forked later holds a copy-on-write image of it (sr3_share)
    sr3_shok = 1;
    sr3_share(1);
    return 1;
}

@span(return, ST_D_B) fn sr3_pa_s() -> u64 {
    if sr3_pa == 0 {
        exit(81);
    }
    return sr3_pa;
}

@span(return, ST_D_B) fn sr3_ps_s() -> u64 {
    if sr3_ps == 0 {
        exit(81);
    }
    return sr3_ps;
}

@span(m, n) fn sr3_say(m: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let c = load8(m + i);
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

fn sr3_fail(e: u64) -> ! {
    flush();
    sr3_say(bufaddr(sr3_m_err), 40);
    put_num(e);
    put(10);
    flush();
    exit(74);
    return 0;
}

// 1 when state_root can root in this process: r3 off, not started, or this
// is r3's producer. 0 in a process forked after the start (its parent-root
// checks are skipped: st_begin_one, node/state_full.tl).
fn sr3_here() -> u64 {
    if st_r3 == 0 {
        return 1;
    }
    if sr3_up == 0 {
        // a process forked over the shared pool (sr3_share) must not root
        // through it: its inserts would land in the node's tries
        if sr3_shend > mm_pool && r3s_getpid() != sr3_pid {
            return 0;
        }
        return 1;
    }
    return r3_isprod();
}

// The mappings r3's workers fork without (sr3_fork_skip): every private
// writable mapping of FKS_MIN bytes or more outside the program's own image
// (below FKS_LOW: its text, data and bss, which hold r3's pool, the
// provider's index and the JIT keccak's blocks) but the node pool, which
// the workers share (sr3_share; the provider reads nothing else of the
// store: xe/xe_r3p_mem.tl copies what it needs of the account records into
// its index, built here before the fork). The arena, the account slab and
// the store's tables are among them. That is the store's tables, slot
// and code slabs, journal and lists, node/state_full.tl's overlay record
// pool, history ring and capture sets, and whatever else the node mapped
// (shared mappings, r3's rings among them, are not private: they fork as
// they are). store/fork_skip.tl lists them (fks_scan, the node pool's
// whole mapping left out), and sr3_shok is cleared when a private mapping
// lies over the shared pool's range [mm_pool, sr3_shend).
fn sr3_scan() -> u64 {
    let n = sr3_slurp(fks_path(), fks_buf(), FKS_MAPB);
    let wan = 0;
    if sr3_shend > mm_pool {
        wan = wsub(sr3_shend, mm_pool);
    }
    let k = fks_scan(n, mm_pool, mm_map(), mm_pool, wan);
    sr3_shok = 1 - (fks_priv & 1);
    return k;
}

// Around r3's forks: the mappings the workers never read left out of them
// (sr3_scan), so this process's writes there never take a copy-on-write
// fault for a page a long-lived worker still shares (a fault and a page
// the worker then holds for as long as it lives: on a large state the
// node's written memory twice over). on 1 before the fork (the scan), 0
// after (the same ranges forked again): store/fork_skip.tl fks_fork,
// madvise(2) MADV_DONTFORK / MADV_DOFORK (store/mpt_mem.tl mm_fork_idle,
// mm_madv).
fn sr3_fork_skip(on: u64) -> u64 {
    sr3_n_skip = fks_fork(on);
    return 0;
}

// ---- the node pool, shared with the workers ----
// The workers read the node pool's tries (r3's base) and nothing else of
// the store. A copy-on-write snapshot of it would cost nothing while this
// process leaves the pool alone, but every other private page a worker
// inherits stays twice in memory once this process writes it. So the pool
// is mapped MAP_SHARED from a memfd from sr3_cfg on (st_init's pool, empty
// then; a load that maps over it, a snapshot's parallel rebuild or an
// image, has its used range copied back at the next start: sr3_share, in
// SR3_SHCH chunks, each mapped over itself, so the copy never holds more
// than a chunk twice), and the workers fork with that and their own
// globals only (sr3_fork_skip). Nothing writes the pool while they run: this
// process inserts into the tries only after it stopped them (sr3_mm_root),
// and a process forked over the shared pool roots nothing (sr3_here,
// sr3_root).
const SR3_SHCH = 67108864;
var sr3_mfn: [u8; 16] = "tl-r3-pool";
var sr3_shfd: u64;                 // the pool's memfd (0: none yet)
var sr3_shend: u64;                // [mm_pool, sr3_shend) maps it (0: nothing)
var sr3_shok: u64;                 // sr3_scan: 1 when every mapping over that range is shared
var sr3_n_share: u64;              // bytes copied into it (stats)

@trusted("memfd_create(2) of the NUL-terminated 16-byte sr3_mfn, then ftruncate(2) to n bytes (sparse); the fd, or 0 when either fails (the fd closed)") fn sr3_memfd(n: u64) -> u64 {
    let fd = syscall6(319, bufaddr(sr3_mfn), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    if syscall6(77, fd, n, 0, 0, 0, 0) != 0 {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        return 0;
    }
    return fd;
}

@trusted("pwrite(2) of the n bytes at p, a range of the node pool this process maps (sr3_share), to fd at offset off, until all are written: 0, or 1 when a write fails") fn sr3_pwrite(fd: u64, p: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    let t = 0;
    while k < n && t < 1048576 fuel 1048576 {
        let r = syscall6(18, fd, p + k, n - k, off + k, 0, 0);
        if r == 0 || slt(r, 0) == 1 || r > n - k {
            return 1;
        }
        k = k + r;
        t = t + 1;
    }
    if k < n {
        return 1;
    }
    return 0;
}

@trusted("mmap(2) of [at, at + n), a page-aligned range of the node pool this process maps, MAP_SHARED | MAP_FIXED from fd at offset off, where sr3_pwrite just put the same bytes: the range stays mapped with its contents; 0, or 1 when mmap fails") fn sr3_mapsh(at: u64, n: u64, fd: u64, off: Off) -> u64 {
    let p = syscall6(9, at, n, 3, 17, fd, off);
    if p != at {
        return 1;
    }
    return 0;
}

// The pool's used range mapped shared from sr3_shfd (what is not yet: all
// of it when sr3_scan found the range no longer shared, a load or an image
// having mapped over it), and with all 1 the rest of the pool too (mapped
// without a copy: its pages were never written). 0, or 1 when it could not
// (the workers then fork with a copy-on-write pool).
fn sr3_share(all: u64) -> u64 {
    if sr3_shok == 0 || sr3_shend < mm_pool {
        sr3_shend = mm_pool;
    }
    if sr3_shfd == 0 {
        sr3_shfd = sr3_memfd(mm_map());
        if sr3_shfd == 0 {
            return 1;
        }
    }
    let top = wadd(mm_pool, mm_map());
    let end = wadd(mm_pp, 2097151) & 18446744073707454464;
    if end > top {
        end = top;
    }
    let at = sr3_shend;
    let it = 0;
    while at < end && it < 1048576 fuel 1048576 {
        let n = wsub(end, at);
        if n > SR3_SHCH {
            n = SR3_SHCH;
        }
        let off = wsub(at, mm_pool);
        if sr3_pwrite(sr3_shfd, at, n, off) != 0 || sr3_mapsh(at, n, sr3_shfd, off) != 0 {
            return 1;
        }
        sr3_n_share = wadd(sr3_n_share, n);
        at = wadd(at, n);
        sr3_shend = at;
        it = it + 1;
    }
    if all == 1 && at < top {
        if sr3_mapsh(at, wsub(top, at), sr3_shfd, wsub(at, mm_pool)) != 0 {
            return 1;
        }
        sr3_shend = top;
    }
    return 0;
}

// Before a fork of the workers: the provider's index of this base built here
// (xe/xe_r3p_mem.tl xpm_ix_build; the workers inherit it), the mappings
// listed (sr3_scan), the pool shared (sr3_share) and the rest left out of
// the fork (sr3_fork_skip).
fn sr3_prefork() -> u64 {
    xpm_ix_build();
    sr3_scan();
    sr3_share(0);
    return sr3_fork_skip(1);
}

// The first start: r3_start sets up the JIT keccak and maps r3's shared
// memory, first-use allocations kept out of the run phase (a root reaches
// here from the node's run-phase paths); later starts are r3_respawn's,
// which allocates nothing.
var sr3_once: u64;
@once fn sr3_first(r: u64, inl: u64) -> u64 {
    if sr3_once == 1 {
        return 0;
    }
    sr3_once = 1;
    if inl == 0 {
        sr3_prefork();
    }
    let e = r3_start(r, inl, sr3_flush);
    if inl == 0 {
        sr3_fork_skip(0);
    }
    return e;
}

// r3 started (or started again) over the tries as they are: the caller has
// just rooted them (st_root_mm), with no write since.
fn sr3_go() -> u64 {
    let r = sr3_nw;
    let inl = 0;
    if r == 0 {
        r = 1;
        inl = 1;
    }
    sr3_inl = inl;
    let e = 0;
    if sr3_once == 0 {
        e = sr3_first(r, inl);
    } else {
        if inl == 0 {
            sr3_prefork();
        }
        e = r3_respawn(r, inl, sr3_flush);
        if inl == 0 {
            sr3_fork_skip(0);
        }
    }
    if e != 0 {
        return sr3_fail(R3Err.Dead);
    }
    sr3_up = 1;
    sr3_bn = 0;
    sr3_n_start = wadd(sr3_n_start, 1);
    if sr3_n_start == 1 {
        flush();
        sr3_say(bufaddr(sr3_m_on), 40);
        put_num(sr3_nw);
        sr3_say(bufaddr(sr3_m_cap), 16);
        put_num(sr3_maxu / 8192);
        put(10);
        flush();
    }
    return 0;
}

fn sr3_stop() -> u64 {
    if sr3_up == 0 {
        return 0;
    }
    sr3_wait();
    r3_stop(r3_prod(Sr3Site.Stop));
    sr3_up = 0;
    return 0;
}

// The catch-up lists emptied, their marks dropped (the tries were rebuilt
// from the tables).
fn sr3_pclear() -> u64 {
    let n = sr3_pan;
    let i = 0;
    if n > 0 {
        let pa = sr3_pa_s();
        while i < n && i < ST_D_CAP fuel ST_D_CAP {
            store64(st_ar(load64(pa + 8 * i)) + ST_A_MPEND, 0);
            i = i + 1;
        }
    }
    sr3_pan = 0;
    n = sr3_psn;
    i = 0;
    if n > 0 {
        let ps = sr3_ps_s();
        while i < n && i < SR3_PMAX fuel SR3_PMAX {
            store64(st_sr(load64(ps + 8 * i)) + ST_S_MPEND, 0);
            i = i + 1;
        }
    }
    sr3_psn = 0;
    sr3_pfull = 0;
    return 0;
}

// A load replaced the tables (state.tl st_load_done, st_img_take): the
// tries hold them, r3 does not. It stops; a later root starts it again.
fn sr3_rebase() -> u64 {
    sr3_wait();
    sr3_pclear();
    if sr3_up == 0 {
        return 0;
    }
    if sr3_inl == 1 {
        return sr3_fail(R3Err.Seq);
    }
    return sr3_stop();
}

// Account record a listed for the catch-up.
@span(a, ST_A_SIZE) fn sr3_pend_a(a: u64) -> u64 {
    if load64(a + ST_A_MPEND) != 0 || sr3_pfull == 1 {
        return 0;
    }
    let pl = sr3_pa_s();
    let k = sr3_pan;
    if k >= SR3_PMAX {
        sr3_pfull = 1;
        return 0;
    }
    store64(pl + 8 * k, a);
    store64(a + ST_A_MPEND, 1);
    sr3_pan = k + 1;
    return 0;
}

@span(s, ST_S_SIZE) fn sr3_pend_s(s: u64) -> u64 {
    if load64(s + ST_S_MPEND) != 0 || sr3_pfull == 1 {
        return 0;
    }
    let pl = sr3_ps_s();
    let k = sr3_psn;
    if k >= SR3_PMAX {
        sr3_pfull = 1;
        return 0;
    }
    store64(pl + 8 * k, s);
    store64(s + ST_S_MPEND, 1);
    sr3_psn = k + 1;
    return 0;
}

// Every dirty record to r3 at its value now, accounts first (an absent
// one's r3_delacct drops its storage, so its slots are skipped); the marks
// dropped, the records listed for the tries' catch-up.
fn sr3_stream() -> u64 {
    return sr3_stream1(0);
}

// sr3_stream, or with early 1 mid-block (sr3_early): a slot whose account
// is absent now stays dirty and listed (the root decides it), so no slot
// is skipped for an account the rest of the block creates.
fn sr3_stream1(early: u64) -> u64 {
    let an = st_dan;
    if an > ST_D_CAP {
        exit(83);
    }
    let i = 0;
    if an > 0 {
        let dl = st_da_s();
        let p = r3_prod(Sr3Site.Acct);
        while i < an fuel ST_D_CAP {
            let a = st_ar(load64(dl + 8 * i));
            store64(a + ST_A_DIRTY, 0);
            if load64(a + ST_A_EXISTS) == 1 {
                r3_acct(p, a + ST_A_HKEY, load64(a + ST_A_NONCE), a + ST_A_BAL, a + ST_A_CH, a + ST_A_CC);
                sr3_n_acct = wadd(sr3_n_acct, 1);
            } else {
                r3_delacct(p, a + ST_A_HKEY);
                sr3_n_del = wadd(sr3_n_del, 1);
            }
            sr3_pend_a(a);
            i = i + 1;
        }
    }
    st_dan = 0;
    let dn = st_dsn;
    if dn > ST_D_CAP {
        exit(83);
    }
    i = 0;
    let kept = 0;
    if dn > 0 {
        let ds = st_ds_s();
        let q = r3_prod(Sr3Site.Slot);
        while i < dn fuel ST_D_CAP {
            let s = st_sr(load64(ds + 8 * i));
            let o = st_ar(load64(s + ST_S_ACCT));
            if load64(o + ST_A_EXISTS) == 1 {
                store64(s + ST_S_DIRTY, 0);
                r3_slot(q, o + ST_A_HKEY, s + ST_S_HSLOT, s + ST_S_VAL);
                sr3_n_slot = wadd(sr3_n_slot, 1);
                sr3_pend_s(s);
            } else if early == 1 && kept <= i {
                store64(ds + 8 * kept, load64(ds + 8 * i));
                kept = kept + 1;
            } else {
                store64(s + ST_S_DIRTY, 0);
                sr3_pend_s(s);
            }
            i = i + 1;
        }
    }
    if kept > ST_D_CAP {
        exit(83);
    }
    st_dsn = kept;
    return 0;
}

// Mid-block, the records written so far to r3 at their values now
// (store/state_r3.tl's root stream, early: xe's TL_XE=3 leader calls it
// once its hot segment is in the state, src-tl/xe/xe_x3.tl xe_hot_put), so
// r3's workers apply and hash them while the block goes on instead of
// after its close. The invariant holds as at a root: a record written
// again is marked dirty again and streamed again (r3 applies its records
// in order, the last value stands), and the block's root streams the
// rest. 1 when it streamed; 0 when r3 does not run in this process.
fn sr3_early() -> u64 {
    if st_r3 == 0 || sr3_up == 0 || st_in_block == 0 || sr3_inl == 1 || r3_isprod() == 0 {
        return 0;
    }
    let t0 = r3s_now();
    sr3_stream1(1);
    // r3's tries moved: node/state_full.tl's sf_tclean must not drop the
    // marks of an undo of these records (an aborted block) as unchanged
    st_tgen = wadd(st_tgen, 1);
    sr3_ns_stream = wadd(sr3_ns_stream, wsub(r3s_now(), t0));
    sr3_n_early = wadd(sr3_n_early, 1);
    return 1;
}

// The root's stream and r3_close of the next block number, which it
// returns (no wait): the dirty records to r3, their marks dropped.
fn sr3_close1() -> u64 {
    let t0 = r3s_now();
    sr3_stream();
    st_tgen = wadd(st_tgen, 1);
    let bn = sr3_bn;
    r3_close(r3_prod(Sr3Site.Close), bn);
    sr3_bn = wadd(bn, 1);
    sr3_ns_stream = wadd(sr3_ns_stream, wsub(r3s_now(), t0));
    return bn;
}

// The posted root read (r3_root), when one is posted: into sr3_prt, and
// with nothing changed since its post (st_root_ok 2) it is the tables' root
// (st_rootb, st_root_ok 1). 1 then (the caller's sr3_cap may follow), else 0.
fn sr3_wait() -> u64 {
    if sr3_pst != 1 {
        return 0;
    }
    let t1 = r3s_now();
    let e = r3_root(sr3_pbn, bufaddr(sr3_prt));
    if e != 0 {
        return sr3_fail(e);
    }
    sr3_pst = 2;
    sr3_ns_wait = wadd(sr3_ns_wait, wsub(r3s_now(), t1));
    sr3_n_roots = wadd(sr3_n_roots, 1);
    if st_root_ok == 2 {
        st_cp32(bufaddr(st_rootb), bufaddr(sr3_prt));
        st_root_ok = 1;
        return 1;
    }
    return 0;
}

// The first half of state_root (the API above): N's root posted, a ticket.
@run fn sr3_post() -> u64 {
    if st_ready == 0 {
        return 0;
    }
    if sr3_wait() == 1 {
        sr3_cap();
    }
    sr3_seq = wadd(sr3_seq, 1);
    if st_r3 == 1 && sr3_up == 1 && st_root_ok != 1 {
        sr3_pbn = sr3_close1();
        sr3_pst = 1;
        st_root_ok = 2;
        sr3_n_post = wadd(sr3_n_post, 1);
        if sr3_capd() == 1 && sr3_wait() == 1 {
            // the restart needs this root: read now
            sr3_cap();
        }
        return sr3_seq;
    }
    // r3 off or not started (a start roots through the tries), or nothing
    // changed since the last root: the root now
    state_root(bufaddr(sr3_prt));
    sr3_pst = 2;
    return sr3_seq;
}

// The second half: ticket t's root (sr3_post's latest) into out32, waited
// for when it is still being computed. 0; halts (74) on any other ticket.
@run @span(out32, 32) fn sr3_take(t: u64, out32: u64) -> u64 {
    if t == 0 || t != sr3_seq || sr3_pst == 0 {
        return sr3_fail(R3Err.Seq);
    }
    if sr3_wait() == 1 {
        sr3_cap();
    }
    st_cp32(out32, bufaddr(sr3_prt));
    return 0;
}

// state_root with st_r3 1 and st_root_ok not 1: a posted root read first,
// then the tables' root into st_rootb.
fn sr3_root() -> u64 {
    if sr3_wait() == 1 {
        sr3_cap();
    }
    if st_root_ok == 1 && st_dan == 0 && st_dsn == 0 {
        return 0;
    }
    if sr3_up == 0 {
        if sr3_shend > mm_pool && r3s_getpid() != sr3_pid {
            // forked over the shared pool: its inserts would be the node's
            return sr3_fail(R3Err.Prod);
        }
        st_root_mm();
        // r3's base: the tries at this root (see "start")
        if st_in_block == 1 && r3s_getpid() == sr3_pid {
            sr3_pclear();
            sr3_go();
        }
        return 0;
    }
    let bn = sr3_close1();
    let t1 = r3s_now();
    let e = r3_root(bn, bufaddr(st_rootb));
    if e != 0 {
        return sr3_fail(e);
    }
    sr3_ns_wait = wadd(sr3_ns_wait, wsub(r3s_now(), t1));
    sr3_n_roots = wadd(sr3_n_roots, 1);
    st_root_ok = 1;
    sr3_cap();
    return 0;
}

// TL_FULL_R3_MAXMB's default, every worker's pool footprint together
// (store/r3.tl r3_foot: resident pages, free lists and the prefaulted step
// included): a quarter of the memory the process has (cg MiB: its memory
// cgroup's limit or the machine's RAM, the smaller, lib/layout.tl ly_mib)
// when that is under 8192, at least 1024: the old default's levels, now in
// footprint (a worker's private memory) rather than live units.
fn sr3_maxmb_def(cg: u64) -> u64 {
    if cg == 0 || cg / 4 >= 8192 {
        return 8192;
    }
    if cg / 4 < 1024 {
        return 1024;
    }
    return cg / 4;
}

// r3's workers keep every node they revealed or made (no eviction:
// docs/engine/r3.md), so random writes into a large state grow them for as
// long as they live. Past sr3_maxu units of pool footprint in all
// (TL_FULL_R3_MAXMB, default sr3_maxmb_def: a quarter of the process's
// memory, at most 8192)
// they start again over the tries brought up to this root
// (sr3_mm_cur: the catch-up, which costs this thread what mpt_mem's roots
// of those records would have), so their memory stays bounded. Not inline.
fn sr3_cap() -> u64 {
    if sr3_capd() == 0 {
        return 0;
    }
    sr3_n_cap = wadd(sr3_n_cap, 1);
    let n0 = sr3_n_start;
    sr3_mm_root();
    if sr3_n_start == n0 {
        // the catch-up kept the workers: start them again over the tries,
        // which hold this root with every node hashed
        sr3_stop();
        sr3_go();
    }
    return 0;
}

// 1 when r3's workers' pool footprints (r3_wstat 23: resident pages, not
// live nodes) pass sr3_maxu units in all (as of their last close):
// sr3_cap restarts them.
fn sr3_capd() -> u64 {
    if sr3_maxu == 0 || sr3_inl == 1 || sr3_up == 0 {
        return 0;
    }
    let u = 0;
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        u = wadd(u, r3_wstat(w, 23));
        w = w + 1;
    }
    if u <= sr3_maxu {
        return 0;
    }
    return 1;
}

// Account record a listed for the catch-up's accounts (sr3_catchup: a
// listed slot's account), up to the list's whole room.
@span(a, ST_A_SIZE) fn sr3_cu_acct(a: u64) -> u64 {
    if load64(a + ST_A_MPEND) != 0 {
        return 0;
    }
    let pl = sr3_pa_s();
    let k = sr3_pan;
    if k >= ST_D_CAP {
        return 0;
    }
    store64(pl + 8 * k, a);
    store64(a + ST_A_MPEND, 1);
    sr3_pan = k + 1;
    return 0;
}

// The listed records into the tries, as state.tl's st_sync inserts the
// dirty ones: the slots into their storage tries (each one's account
// listed too, so its leaf takes the new storage root), every changed
// storage trie hashed in one flush, then the accounts; the root into
// st_rootb. Right after a root (no dirty record), so the tries end at it.
fn sr3_catchup() -> u64 {
    let saved = mpt_node_max;
    mpt_node_max = 1024;
    st_tgen = wadd(st_tgen, 1);
    mm_prefault(wmul(ST_SYNC_POP, wadd(sr3_pan, sr3_psn)));
    let n = sr3_psn;
    let i = 0;
    if n > 0 {
        let ps = sr3_ps_s();
        while i < n && i < SR3_PMAX fuel SR3_PMAX {
            let s = st_sr(load64(ps + 8 * i));
            store64(s + ST_S_MPEND, 0);
            st_put_slot(s);
            sr3_cu_acct(st_ar(load64(s + ST_S_ACCT)));
            i = i + 1;
        }
    }
    sr3_psn = 0;
    n = sr3_pan;
    if n > 0 {
        let pa = sr3_pa_s();
        mm_flush_begin();
        i = 0;
        while i < n && i < ST_D_CAP fuel ST_D_CAP {
            let fa = st_ar(load64(pa + 8 * i));
            if load64(fa + ST_A_EXISTS) == 1 {
                mm_flush_add(load64(fa + ST_A_SNODE));
            }
            i = i + 1;
        }
        mm_flush_run();
        i = 0;
        while i < n && i < ST_D_CAP fuel ST_D_CAP {
            let a = st_ar(load64(pa + 8 * i));
            store64(a + ST_A_MPEND, 0);
            st_put_acct(a);
            i = i + 1;
        }
    }
    sr3_pan = 0;
    mm_root_node = st_atrie;
    mm_root(bufaddr(st_rootb));
    mpt_node_max = saved;
    st_root_ok = 1;
    return 0;
}

// The mpt_mem tries brought to the state's root, for their readers
// (node/rpc_proof_full.tl, node/snap.tl): called right after state_root.
// Their root must be r3's (exit 76). A no-op with r3 off or not started.
fn sr3_mm_cur() -> u64 {
    if st_r3 == 0 || sr3_up == 0 || st_ready == 0 {
        return 0;
    }
    if st_root_ok != 1 || st_dan != 0 || st_dsn != 0 {
        // not right after a root (or one is posted): root first (every
        // mark gone)
        sr3_root();
    }
    return sr3_mm_root();
}

// node/snap.tl's image check: the image holds the tries, which r3's roots
// leave behind, so they are brought to the root first.
fn sr3_img_ready() -> u64 {
    sr3_mm_cur();
    return st_img_ready();
}

// sr3_mm_cur right after a root (no dirty record): the catch-up. An inline
// engine (TL_FULL_R3_W=0) goes on over the caught-up or rebuilt tries
// without a restart: r3 holds every write the tries took, and its provider
// reads each storage trie's root node from the account record at each
// question (xe/xe_r3p_mem.tl xpm_live), since the catch-up moves them.
fn sr3_mm_root() -> u64 {
    sr3_n_cur = wadd(sr3_n_cur, 1);
    st_cp32(bufaddr(sr3_rt), bufaddr(st_rootb));
    let full = 0;
    if sr3_pfull == 1 || wsub(wsub(mm_pp, mm_pool), mm_gap) > mm_pool_size() / 4 * 3 {
        full = 1;
    }
    let again = 0;
    if (full == 1 || sr3_pan > 0 || sr3_psn > 0) && sr3_inl == 0 && sr3_up == 1 {
        // the tries are about to change under workers that read them
        // shared: they stop first and start again over the new tries
        sr3_stop();
        again = 1;
    }
    if full == 1 {
        // rebuilt from the tables
        sr3_n_rebuild = wadd(sr3_n_rebuild, 1);
        sr3_pclear();
        st_compact();
        st_root_mm();
    } else if sr3_pan > 0 || sr3_psn > 0 {
        sr3_catchup();
    } else {
        st_root_mm();
    }
    if st_eq(bufaddr(st_rootb), bufaddr(sr3_rt), 32) == 0 {
        flush();
        sr3_say(bufaddr(sr3_m_cur), 64);
        flush();
        exit(76);
    }
    if again == 1 {
        sr3_go();
    }
    return 0;
}

// Counters for the node's lines: 0 roots, 1 accounts, 2 deletes, 3 slots
// streamed, 4 streaming us, 5 root wait us, 6 catch-ups, 7 rebuilds,
// 8 starts, 9 1 while r3 runs, 10 mappings the last start left out of the
// workers (sr3_fork_skip), 11 restarts for the memory cap (sr3_cap), 12
// bytes copied into the shared pool (sr3_share), 13 roots posted and read
// later (sr3_post).
@total fn sr3_stat(k: u64) -> u64 {
    if k == 0 { return sr3_n_roots; }
    if k == 1 { return sr3_n_acct; }
    if k == 2 { return sr3_n_del; }
    if k == 3 { return sr3_n_slot; }
    if k == 4 { return sr3_ns_stream / 1000; }
    if k == 5 { return sr3_ns_wait / 1000; }
    if k == 6 { return sr3_n_cur; }
    if k == 7 { return sr3_n_rebuild; }
    if k == 8 { return sr3_n_start; }
    if k == 9 { return sr3_up; }
    if k == 10 { return sr3_n_skip; }
    if k == 11 { return sr3_n_cap; }
    if k == 12 { return sr3_n_share; }
    if k == 13 { return sr3_n_post; }
    return 0;
}
