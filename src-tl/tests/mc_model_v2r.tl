// A MODEL, not the real code: disk2's root workers (store/v2_root.tl,
// retired with disk2 in ffafbadb) as they were when the disk2 sealer
// (node/sealer2.tl) shared the node's regions, for the model checker
// (src-tl/tests/mc.tl; harness src-tl/tests/mc_v2r.tl). The functions are
// copied from git history as close to verbatim as a standalone file allows:
//
//   d70ae813^:src-tl/store/v2_root.tl  v2r_job 575-600, v2r_part 1452-1454,
//       v2r_part_r 1459-1510, v2r_serve 1517-1576, v2r_smap 1579-1590,
//       v2r_start 1593-1638, v2r_stop 1642-1667, v2r_send 1675-1700,
//       v2r_collect 1703-1728, v2r_round 1731-1760, v2r_begin 1763-1790
//   d70ae813:src-tl/store/v2_root.tl   (the fix) v2r_xmap 1598-1609,
//       v2r_jshared 1612-1617, v2r_use_shared 1620-1636, v2r_own 1640-1653,
//       and the v2r_alt branches of v2r_start, v2r_round and v2r_begin
//   d70ae813:src-tl/node/sealer2.tl    sl2_serve 183-185 (v2r_own, the fix;
//       d70ae813^ called v2r_stop there)
//
// What the model changes, and why:
// - The SOCK_SEQPACKET socketpair per worker (v2r_pair, v2r_wmsg,
//   v2r_rmsg) is a mailbox per direction in a shared page: a sequence word
//   (one writer: the sending end) and four payload words. A send stores the
//   payload, then the sequence word, fences (a syscall drains the store
//   buffer) and wakes; a receive sleeps on the sequence word until it moves,
//   then reads the payload. Request and reply alternate, so one slot a
//   direction holds every message the protocol has in flight.
// - fork is the model checker's: every participant is a fork of the run
//   root, so a worker (or the sealer) replays, with its own copy of these
//   variables, the process-local steps its real counterpart took before its
//   fork (v2r_fork returns 0 at the fork mdl_child names). v2r_shm hands out
//   1024-byte slots of a pool the harness maps shared before the fork, in
//   the order the real code mapped them, so every replay agrees on which
//   region is whose.
// - A job's output: v2r_gather / v2r_merge / v2r_flush (the leaves, page
//   references and nodes a root's jobs build) are one result word per job,
//   f(x) = 3x + 1 of the job's x, at its slot of the output region. The
//   leaf and page-reference regions (v2r_sl, v2r_srf) and the ahead rounds
//   (op 2, v2r_ah*) are left out: the job, output and header regions carry
//   the protocol.
// - v2r_exit (the process ends) returns; the caller returns to the harness.

const V2R_JE = 128;                // job: kind @0 | x @8 | d @16 | b @24 | lf @32 | ln @40 | rf @48 | rn @56 | w @64 | wiped @72
const V2R_JCAP = 8;
const V2R_WMAX = 16;
const MDL_SLOT = 1024;             // one region of the pool
const MDL_NONE = 18446744073709551615;

var mdl_pool: u64;                 // the regions' pool (the harness maps it shared)
var mdl_cur: u64;                  // slots of it handed out (this process's count)
var mdl_mb: u64;                   // the mailboxes (64 bytes a channel direction)
var mdl_nch: u64;                  // channels made (this process's count)
var mdl_sent: [u64; 16];           // messages sent from channel end fd
var mdl_got: [u64; 16];            // messages received at channel end fd
var mdl_pid: u64;                  // getpid
var mdl_forks: u64;                // forks made (this process's count)
var mdl_child: u64;                // the fork at which this process is the child
var mdl_exited: u64;               // v2r_exit ran
var mdl_r: u64;                    // v2r_workers

var v2r_live: u64;
var v2r_owner: u64;
var v2r_inw: u64;
var v2r_fresh: u64;
var v2r_gen: u64;
var v2r_nj: u64;
var v2r_rounds: u64;
var v2r_jobs: u64;
var v2r_lost: u64;
var v2r_forks: u64;
var v2r_served: u64;
var v2r_pid: [u64; 16];
var v2r_ch: [u64; 32];             // worker w's socketpair: the parent's end @2w, its own @2w + 1
var v2r_msg: [u64; 4];
var v2r_j: u64;
var v2r_o: u64;
var v2r_h: u64;
var v2r_pj: u64;                   // the private regions (a round run here alone)
var v2r_po: u64;
var v2r_ph: u64;
var v2r_sj: u64;
var v2r_so: u64;
var v2r_sh: u64;
var v2r_alt: u64;
var v2r_xready: u64;
var v2r_xj: u64;
var v2r_xo: u64;
var v2r_xh: u64;

// ---- the model's process and channel layer ----

@trusted("model: getpid") fn v2r_getpid() -> u64 {
    return mdl_pid;
}

@trusted("model: fork; 0 in the child the harness replays (mdl_child), else a pid") fn v2r_fork() -> u64 {
    let k = mdl_forks;
    mdl_forks = k + 1;
    if k == mdl_child {
        mdl_pid = wadd(mdl_pid, 1);
        return 0;
    }
    return wadd(1000, k);
}

@trusted("model: the process ends (the harness's participant returns)") fn v2r_exit(c: u64) -> u64 {
    mdl_exited = 1;
    return 1;
}

@trusted("model: prctl(PR_SET_PDEATHSIG), nothing to model") fn v2r_pdeath(p: u64) -> u64 {
    return 0;
}

@trusted("model: close, nothing to model (a mailbox outlives its ends)") fn v2r_close(fd: u64) -> u64 {
    return 0;
}

@trusted("model: waitpid, nothing to model") fn v2r_reap(pid: u64) -> u64 {
    return 0;
}

@trusted("model: the worker count") fn v2r_workers() -> u64 {
    return mdl_r;
}

@trusted("model: v2r_setup, nothing to model") fn v2r_setup() -> u64 {
    return 0;
}

// mmap(MAP_SHARED): the pool's next slot.
@trusted("model: the pool's next 1024-byte slot; halts past the pool's 12 slots") fn v2r_shm(n: u64) -> u64 {
    if mdl_cur >= 12 || n > MDL_SLOT {
        exit(96);
    }
    let a = mdl_pool + mdl_cur * MDL_SLOT;
    mdl_cur = mdl_cur + 1;
    return a;
}

// socketpair: a channel c, its ends 2c (the parent's) and 2c + 1.
@trusted("model: a socketpair: the next channel of the mailbox page") fn v2r_pair(w: u64) -> u64 {
    if mdl_nch >= 8 || w >= V2R_WMAX {
        return 1;
    }
    v2r_ch[2 * w] = 2 * mdl_nch;
    v2r_ch[2 * w + 1] = 2 * mdl_nch + 1;
    mdl_nch = mdl_nch + 1;
    return 0;
}

// The mailbox end fd sends into (dir 0 parent to worker, 1 back).
@trusted("model: a mailbox's address, fd below 16") fn mdl_box(fd: u64, dir: u64) -> u64 {
    return mdl_mb + ((fd >> 1) * 2 + dir) * 64;
}

// send(fd, v2r_msg, 32).
@trusted("model: a send: the payload, then the sequence word, fenced, a wake") fn v2r_wmsg(fd: u64) -> u64 {
    if fd >= 16 {
        return 0;
    }
    let b = mdl_box(fd, fd & 1);
    store64(b + 8, v2r_msg[0]);
    store64(b + 16, v2r_msg[1]);
    store64(b + 24, v2r_msg[2]);
    store64(b + 32, v2r_msg[3]);
    mdl_sent[fd] = mdl_sent[fd] + 1;
    store64(b, mdl_sent[fd]);
    xo_fence();
    xo_wake(b, 1);
    return 32;
}

// recv(fd, v2r_msg, 32): blocks until the peer sends.
@trusted("model: a receive: sleeps on the sequence word until it moves, then the payload") fn v2r_rmsg(fd: u64) -> u64 {
    if fd >= 16 {
        return 0;
    }
    let b = mdl_box(fd, 1 - (fd & 1));
    let want = mdl_got[fd] + 1;
    let it = 0;
    while it < 1000000 fuel 1000000 {
        it = it + 1;
        let s = load64(b);
        if s >= want {
            break;
        }
        xo_wait(b, s, 0);
    }
    v2r_msg[0] = load64(b + 8);
    v2r_msg[1] = load64(b + 16);
    v2r_msg[2] = load64(b + 24);
    v2r_msg[3] = load64(b + 32);
    mdl_got[fd] = want;
    return 32;
}

// ---- the regions ----

@trusted("model: job i of the current job region") fn v2r_jp(i: u64) -> u64 {
    return v2r_j + i * V2R_JE;
}

@trusted("model: the current header region") fn v2r_hp() -> u64 {
    return v2r_h;
}

// The job's output (the model's v2r_gather/v2r_merge/v2r_flush).
@trusted("model") fn mdl_f(x: u64) -> u64 {
    return wadd(wmul(x, 3), 1);
}

// A new job: its index (d70ae813^ v2r_job; d, b, the leaf and page
// reference counts and the owner left out, kb given).
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_job") fn v2r_job(kind: u64, x: u64, kb: u64) -> u64 {
    if v2r_nj >= V2R_JCAP {
        return MDL_NONE;
    }
    let j = v2r_nj;
    let e = v2r_jp(j);
    store64(e, kind);
    store64(e + 8, x);
    // its worker: by the first byte of its key range
    store64(e + 64, (kb * v2r_workers()) >> 8);
    v2r_nj = j + 1;
    return j;
}

// Worker w's jobs (V2R_WMAX: every job) built.
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_part") fn v2r_part(w: u64) -> u64 {
    return v2r_part_r(w, 0, load64(v2r_hp()));
}

// Worker w's jobs among [j0, j1) (V2R_WMAX: all of them) built; a reused
// job (kind 2) is never built.
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_part_r, the build one word") fn v2r_part_r(w: u64, j0: u64, n: u64) -> u64 {
    let j = j0;
    while j < n && j < V2R_JCAP fuel V2R_JCAP {
        let ej = v2r_jp(j);
        if (w == V2R_WMAX || load64(ej + 64) == w) && load64(ej) != 2 {
            store64(v2r_o + 8 * j, mdl_f(load64(ej + 8)));
        }
        j = j + 1;
    }
    return 0;
}

// Worker w: each request builds its share, then answers its generation,
// its v2_bad and the op; op 0 or a closed socket ends it.
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_serve, op 2 (ahead) left out") fn v2r_serve(w: u64) -> u64 {
    v2r_inw = 1;
    let it = 0;
    while it < 1000000 fuel 1000000 {
        it = it + 1;
        if v2r_rmsg(v2r_ch[2 * w + 1]) != 32 || v2r_msg[0] == 0 {
            return v2r_exit(0);
        }
        let op = v2r_msg[0];
        let gen = v2r_msg[1];
        v2r_served = wadd(v2r_served, 1);
        v2r_part(w);
        op = 1;
        v2r_msg[0] = gen;
        v2r_msg[1] = 0;
        v2r_msg[2] = op;
        if v2r_wmsg(v2r_ch[2 * w + 1]) != 32 {
            return v2r_exit(0);
        }
    }
    return v2r_exit(0);
}

// The final rounds' shared regions, mapped once.
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_smap") fn v2r_smap() -> u64 {
    if v2r_sj != 0 {
        return 0;
    }
    v2r_sj = v2r_shm(1024);
    v2r_so = v2r_shm(64);
    v2r_sh = v2r_shm(64);
    return 0;
}

@trusted("model: d70ae813:src-tl/store/v2_root.tl v2r_xmap") fn v2r_xmap() -> u64 {
    if v2r_xready == 1 {
        return 0;
    }
    v2r_xj = v2r_shm(1024);
    v2r_xo = v2r_shm(64);
    v2r_xh = v2r_shm(64);
    v2r_xready = 1;
    return 0;
}

// The job region this process's workers share with it.
@trusted("model: d70ae813:src-tl/store/v2_root.tl v2r_jshared") fn v2r_jshared() -> u64 {
    if v2r_alt == 1 {
        return v2r_xj;
    }
    return v2r_sj;
}

// A round's (or a worker's) regions: the ones this process's workers share.
@trusted("model: d70ae813:src-tl/store/v2_root.tl v2r_use_shared") fn v2r_use_shared() -> u64 {
    if v2r_alt == 1 {
        v2r_j = v2r_xj;
        v2r_o = v2r_xo;
        v2r_h = v2r_xh;
        return 0;
    }
    v2r_j = v2r_sj;
    v2r_o = v2r_so;
    v2r_h = v2r_sh;
    return 0;
}

// In a process forked from the one that runs the workers: those forgotten
// (its copies of their channels closed), and workers of its own started
// at its next round over regions of its own.
@trusted("model: d70ae813:src-tl/store/v2_root.tl v2r_own") fn v2r_own() -> u64 {
    if v2r_live > 1 && v2r_getpid() != v2r_owner {
        let w = 1;
        while w < v2r_live && w < V2R_WMAX fuel V2R_WMAX {
            v2r_close(v2r_ch[2 * w]);
            v2r_pid[w] = 0;
            w = w + 1;
        }
    }
    v2r_live = 0;
    v2r_alt = 1;
    return 0;
}

// The shared regions, and workers 1..R - 1 forked over them: 0, or 1 when
// a socketpair or fork failed (the ones started stop; the rounds run here).
@trusted("model: d70ae813:src-tl/store/v2_root.tl v2r_start (v2r_smap alone before the fix)") fn v2r_start() -> u64 {
    v2r_setup();
    if v2r_live > 1 {
        return 0;
    }
    if v2r_alt == 1 {
        v2r_xmap();
    } else {
        v2r_smap();
    }
    let me = v2r_getpid();
    v2r_owner = me;
    let r = v2r_workers();
    let w = 1;
    while w < r && w < V2R_WMAX fuel V2R_WMAX {
        if v2r_pair(w) != 0 {
            v2r_live = w;
            v2r_stop();
            return 1;
        }
        let pid = v2r_fork();
        if pid == 0 {
            v2r_pdeath(me);
            v2r_use_shared();
            v2r_close(v2r_ch[2 * w]);
            v2r_serve(w);
            return 1;
        }
        // only the worker holds its end: when it dies, the parent's reads
        // see the end of the stream
        v2r_close(v2r_ch[2 * w + 1]);
        v2r_pid[w] = pid;
        v2r_forks = wadd(v2r_forks, 1);
        w = w + 1;
    }
    v2r_live = r;
    return 0;
}

// Every worker told to stop, killed and reaped (only by the process that
// started them; a forked copy just forgets them).
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_stop") fn v2r_stop() -> u64 {
    if v2r_inw == 1 {
        return 0;
    }
    if v2r_live > 1 && v2r_getpid() == v2r_owner {
        let w = 1;
        while w < v2r_live && w < V2R_WMAX fuel V2R_WMAX {
            if v2r_pid[w] != 0 {
                v2r_msg[0] = 0;
                v2r_wmsg(v2r_ch[2 * w]);
            }
            v2r_close(v2r_ch[2 * w]);
            if v2r_pid[w] != 0 {
                v2r_reap(v2r_pid[w]);
            }
            v2r_pid[w] = 0;
            w = w + 1;
        }
    }
    v2r_live = 0;
    return 0;
}

// Workers 1..v2r_live - 1 asked for the round: the round's generation, or
// 0 when none could be asked.
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_send") fn v2r_send() -> u64 {
    v2r_gen = wadd(v2r_gen, 1);
    if v2r_gen == 0 {
        v2r_gen = 1;
    }
    let w = 1;
    let sent = 0;
    while w < v2r_live && w < V2R_WMAX fuel V2R_WMAX {
        v2r_msg[0] = 1;
        v2r_msg[1] = v2r_gen;
        v2r_msg[2] = 0;
        v2r_msg[3] = 0;
        if v2r_pid[w] != 0 && v2r_wmsg(v2r_ch[2 * w]) == 32 {
            sent = 1;
        } else {
            v2r_pid[w] = 0;
        }
        w = w + 1;
    }
    if sent == 0 {
        return 0;
    }
    return v2r_gen;
}

// Every asked worker's answer; a worker that did not answer is lost: its
// share runs here, and the workers stop.
@trusted("model: d70ae813^:src-tl/store/v2_root.tl v2r_collect (v2_corrupt left out)") fn v2r_collect(tok: u64) -> u64 {
    let w = 1;
    let lost = 0;
    while w < v2r_live && w < V2R_WMAX fuel V2R_WMAX {
        let ok = 0;
        if v2r_pid[w] != 0 && v2r_rmsg(v2r_ch[2 * w]) == 32 && v2r_msg[2] == 1 {
            if v2r_msg[0] == v2r_gen {
                ok = 1;
            }
        }
        if ok == 0 {
            lost = 1;
            v2r_lost = wadd(v2r_lost, 1);
            v2r_part(w);
        }
        w = w + 1;
    }
    if lost == 1 {
        v2r_stop();
    }
    return 0;
}

// The planned round built: here alone, or by the workers.
@trusted("model: d70ae813:src-tl/store/v2_root.tl v2r_round (the header's job count and generation)") fn v2r_round() -> u64 {
    let h = v2r_hp();
    store64(h, v2r_nj);
    store64(h + 16, v2r_gen);
    v2r_rounds = wadd(v2r_rounds, 1);
    v2r_jobs = wadd(v2r_jobs, v2r_nj);
    if v2r_live <= 1 || v2r_nj < 2 || v2r_j != v2r_jshared() {
        v2r_part(V2R_WMAX);
        return 0;
    }
    let tok = v2r_send();
    v2r_part(0);
    if tok == 0 {
        let w = 1;
        while w < v2r_live && w < V2R_WMAX fuel V2R_WMAX {
            v2r_part(w);
            w = w + 1;
        }
        v2r_stop();
        return 0;
    }
    v2r_collect(tok);
    return 0;
}

// The round's regions: shared when this process runs the workers (forked
// now when they are not running), else private.
@trusted("model: d70ae813:src-tl/store/v2_root.tl v2r_begin") fn v2r_begin() -> u64 {
    v2r_setup();
    v2r_nj = 0;
    v2r_j = v2r_pj;
    v2r_o = v2r_po;
    v2r_h = v2r_ph;
    if v2r_workers() <= 1 || v2r_inw == 1 {
        return 0;
    }
    if v2r_live > 1 && v2r_getpid() != v2r_owner {
        // a forked copy of the process that runs them: here, privately
        return 0;
    }
    if v2r_fresh == 1 {
        v2r_stop();
    }
    if v2r_live <= 1 && v2r_start() != 0 {
        return 0;
    }
    return v2r_use_shared();
}

// ---- the sealer (node/sealer2.tl) and a root's caller ----

var mdl_old: u64;                  // 1: the sealer as before d70ae813 (v2r_stop)

// The sealer process's start (d70ae813:src-tl/node/sealer2.tl sl2_serve):
// the node's root workers are not its own.
@trusted("model: d70ae813:src-tl/node/sealer2.tl sl2_serve's start") fn sl2_start() -> u64 {
    if mdl_old == 1 {
        v2r_stop();
        return 0;
    }
    // the node's root workers are its own: this process starts its own,
    // over regions of its own (the node roots while this one does)
    v2r_own();
    return 0;
}

// A root's round in this process (its caller, store/v2.tl's root): n jobs
// with x = base + j, their keys' first bytes spread over the workers; each
// job's output read back: 0, or the first job whose output is not f(x)
// (check 1: a wrong root).
@trusted("model: a root's caller: plans n jobs, runs the round, reads every job's output") fn mdl_root(base: u64, n: u64) -> u64 {
    v2r_begin();
    if mdl_exited == 1 {
        return 0;
    }
    let j = 0;
    while j < n && j < V2R_JCAP fuel V2R_JCAP {
        v2r_job(0, wadd(base, j), (j * 256) / n);
        j = j + 1;
    }
    v2r_round();
    j = 0;
    while j < n && j < V2R_JCAP fuel V2R_JCAP {
        let v = load64(v2r_o + 8 * j);
        if v != mdl_f(wadd(base, j)) {
            mc_fail(1, wadd(base, j), v);
            return j + 1;
        }
        j = j + 1;
    }
    return 0;
}
