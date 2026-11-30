// mc_v2r: disk2's root workers and the sealer (a MODEL from git history:
// src-tl/tests/mc_model_v2r.tl, run instrumented by tests/conc/inst.pl)
// under the model checker (src-tl/tests/mc.tl). Four participants: the
// node (0) and its root worker (1), the sealer forked from the node (2)
// and the sealer's root worker (3). The node and the sealer each make one
// root of N jobs at the same time (x = 1000 + j and 2000 + j) and read
// every job's output back (check 1: f(x) of its own job).
//
//   mc_v2r OLD N PB RUNS TOUT SW SYNC
//     OLD 1: the sealer as before d70ae813 (v2r_stop: its workers fork over
//       the node's regions); 0: v2r_own (regions of its own)
//     SW 1: single-writer checks on every word (writers); SYNC 1: the job,
//       output and header regions registered as synchronization words, not
//       data (scheduling points without the race checks, so a shared region
//       shows as the wrong root it makes: check 1)

var mv2_n: u64;
var mv2_sync: u64;

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS); halts when it fails") fn mv2_map(n: u64) -> u64 {
    let a = syscall6(9, 0, n, 3, 33, 18446744073709551615, 0);
    if a > 140737488355328 {
        exit(96);
    }
    return a;
}

@trusted("mc harness: registers region set k of the pool (jobs, outputs, header)") fn mv2_reg(k: u64) -> u64 {
    let b = mdl_pool + 3 * k * MDL_SLOT;
    if mv2_sync == 1 {
        mc_shared(b, 3 * MDL_SLOT);
    } else {
        mc_data(b, MDL_SLOT);
        mc_data(b + MDL_SLOT, 64);
        mc_data(b + 2 * MDL_SLOT, 64);
    }
    return 0;
}

@trusted("mc harness: the run root (the node before its first root): the pool and the mailboxes, mapped shared") fn mch_setup() -> u64 {
    if mdl_pool == 0 {
        mdl_pool = mv2_map(12 * MDL_SLOT);
        mdl_mb = mv2_map(4096);
    }
    let i = 0;
    while i < 12 * MDL_SLOT / 8 fuel 4096 {
        store64(mdl_pool + 8 * i, 0);
        i = i + 1;
    }
    i = 0;
    while i < 512 fuel 512 {
        store64(mdl_mb + 8 * i, 0);
        i = i + 1;
    }
    mv2_reg(0);
    mv2_reg(1);
    // a mailbox's sequence word synchronizes; its payload is the socket's
    // (a message read whole after its sequence word: unchecked, so its
    // loads are not scheduling points)
    mc_quiet(mdl_mb, 1024);
    i = 0;
    while i < 16 fuel 16 {
        mc_shared(mdl_mb + 64 * i, 8);
        i = i + 1;
    }
    mdl_r = 2;
    mdl_pid = 100;
    mdl_child = MDL_NONE;
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return 4;
}

@trusted("mc harness: the node, its worker, the sealer and its worker, on the model's code") fn mch_proc(p: u64) -> u64 {
    if p == 1 {
        // the node's worker: the node's first fork
        mdl_child = 0;
    }
    if p == 3 {
        // the sealer's worker: the sealer's first fork (the node's is 0)
        mdl_child = 1;
    }
    if p >= 2 {
        // the sealer was forked from the node after the node's workers
        // started: the node's process-local steps until then, then its own
        v2r_begin();
        mdl_pid = 200;
        sl2_start();
        mdl_root(2000, mv2_n);
        v2r_stop();
        return 0;
    }
    mdl_root(1000, mv2_n);
    v2r_stop();
    return 0;
}

fn main() -> u64 {
    mdl_old = mv_argnum(1, 0);
    mv2_n = mv_argnum(2, 2);
    if mv2_n < 2 || mv2_n > 8 {
        return 2;
    }
    let pb = mv_argnum(3, 2);
    let runs = mv_argnum(4, 1000000);
    if runs == 0 {
        runs = 1000000;
    }
    let tout = mv_argnum(5, 0);
    let sw = mv_argnum(6, 1);
    mv2_sync = mv_argnum(7, 0);
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, sw);
    // the coverage of file 0 alone (this harness): the model's futex
    // lines are not the real code's, so tests/conc/run.sh COV=1 (the
    // meter's model-checked futex functions) never counts them
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(1);
    }
    return r;
}
