// mc_attach: disk2's attach of a waiting layer's rooted accounts and the
// split mempool process's account read (a MODEL from git history:
// src-tl/tests/mc_model_attach.tl, run instrumented by tests/conc/inst.pl)
// under the model checker (src-tl/tests/mc.tl). Two participants: the node
// attaching the sealer's export to the waiting layer (0) and the reader (1)
// looking every account up once. Check 2: the reader's copy of an entry is
// the old entry whole or the new (rooted) one whole; check 3: an account the
// layer holds is found, and not as deleted.
//
//   mc_attach CANARY NA PB RUNS TOUT SW SYNC
//     CANARY 4: the attach writes in place (5581bb9b's canary 42, the code
//       before it); 0: a new place, then one store names it
//     NA: the layer's accounts (1..8); SYNC 1: the arena's words
//       registered as synchronization words, not data (scheduling points
//       without the race checks, so a torn read shows as check 2 or 3)

var ma_sync: u64;

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS); halts when it fails") fn ma_map(n: u64) -> u64 {
    let a = syscall6(9, 0, n, 3, 33, 18446744073709551615, 0);
    if a > 140737488355328 {
        exit(96);
    }
    return a;
}

@trusted("mc harness: old entry i's word at offset off") fn ma_old(i: u64, off: u64) -> u64 {
    if off == 0 {
        return 100 + 10 * i;
    }
    if off == 32 {
        return 5 + i;
    }
    if off == 40 {
        return 1000 + i;
    }
    if off == 72 {
        return 8;
    }
    if off == 176 {
        return 160 + i;
    }
    return 0;
}

@trusted("mc harness: new (rooted) entry i's word at offset off") fn ma_new(i: u64, off: u64) -> u64 {
    if off == 72 {
        return 10;
    }
    if off == 112 {
        return 7000 + i;
    }
    return ma_old(i, off);
}

@trusted("mc harness: the run root: the layer's arena and table, mapped shared, the old entries, the export") fn mch_setup() -> u64 {
    if v2l_ar == 0 {
        v2l_ar = ma_map(4096);
        v2l_tab = ma_map(4096);
    }
    v2l_arb = 4096;
    let i = 0;
    while i < 512 fuel 512 {
        store64(v2l_ar + 8 * i, 0);
        store64(v2l_tab + 8 * i, 0);
        i = i + 1;
    }
    i = 0;
    while i < mdl_na && i < 8 fuel 8 {
        let e = v2l_ar + i * V2L_AE;
        store64(e, ma_old(i, 0));
        store64(e + 32, ma_old(i, 32));
        store64(e + 40, ma_old(i, 40));
        store64(e + 72, ma_old(i, 72));
        store64(e + 176, ma_old(i, 176));
        store64(e + 216, 1);
        mdl_xk[i] = ma_old(i, 0);
        mdl_xn[i] = ma_old(i, 32);
        mdl_xb[i] = ma_old(i, 40);
        mdl_xr[i] = ma_new(i, 112);
        i = i + 1;
    }
    // the layer's entries at 0, the arena written up to them
    store64(v2l_tab + 32, 0);
    store64(v2l_tab + 72, mdl_na * V2L_AE);
    v2l_hw = mdl_na * V2L_AE;
    v2l_lo = 0;
    if ma_sync == 1 {
        mc_shared(v2l_ar, 4096);
    } else {
        mc_data(v2l_ar, 4096);
    }
    mc_shared(v2l_tab, V2L_TE);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return 2;
}

// 1 when the reader's copy (v2_rec) is entry i whole: old (k 0) or new (1).
@trusted("mc harness: compares the reader's private copy") fn ma_is(i: u64, k: u64) -> u64 {
    let r = bufaddr(v2_rec);
    let offs = 0;
    while offs < 6 fuel 6 {
        let off = 0;
        if offs == 1 { off = 32; }
        if offs == 2 { off = 40; }
        if offs == 3 { off = 72; }
        if offs == 4 { off = 112; }
        if offs == 5 { off = 176; }
        let want = ma_old(i, off);
        if k == 1 {
            want = ma_new(i, off);
        }
        if load64(r + off) != want {
            return 0;
        }
        offs = offs + 1;
    }
    return 1;
}

@trusted("mc harness: the attach (0) and the reader (1) on the model's code") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        if v2_keep_attach(0) != 0 {
            mc_fail(4, 0, 0);
        }
        return 0;
    }
    let i = 0;
    while i < mdl_na && i < 8 fuel 8 {
        let r = v2l_acct(ma_old(i, 0));
        if r != 1 {
            mc_fail(3, i, r);
            return 0;
        }
        if ma_is(i, 0) == 0 && ma_is(i, 1) == 0 {
            mc_fail(2, i, load64(bufaddr(v2_rec) + 112));
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    v2k_canary = mv_argnum(1, 0);
    mdl_na = mv_argnum(2, 2);
    if mdl_na < 1 || mdl_na > 8 {
        return 2;
    }
    let pb = mv_argnum(3, 2);
    let runs = mv_argnum(4, 1000000);
    if runs == 0 {
        runs = 1000000;
    }
    let tout = mv_argnum(5, 0);
    let sw = mv_argnum(6, 1);
    ma_sync = mv_argnum(7, 0);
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
