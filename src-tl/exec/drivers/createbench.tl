// createbench: a create-heavy block on state.tl alone (no EVM), the cost
// of exec/state.tl's created-account mask with a large storage cache.
//   createbench ENTRIES CREATES
// fills the cache with ENTRIES storage entries over ENTRIES / 16 accounts,
// then runs CREATES transactions, each creating a fresh account (the mask
// a Tempo-fork CREATE applies, sx_mask_created), writing two of its slots
// and reverting every other one, with the node build's dirty lists on.
// Prints "createbench entries E creates K ns N ns_per_create P".

fn cb_num(a: u64) -> u64 {
    let ln = st_argv_raw(a);
    let v = 0;
    let i = 0;
    while i < ln && i < 20 fuel 20 {
        v = wadd(wmul(v, 10), wsub(st_arg[i], '0'));
        i = i + 1;
    }
    return v;
}

fn cb_set(w: u64, hi: u64, lo: u64) -> u64 {
    w_store4(w, lo, hi, 0, 0);
    return 0;
}

fn cb_lbl(w: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 24 fuel 24 {
        if w == 1 {
            put(cb_l1[i]);
        } else if w == 2 {
            put(cb_l2[i]);
        } else if w == 3 {
            put(cb_l3[i]);
        } else {
            put(cb_l4[i]);
        }
        i = i + 1;
    }
    return 0;
}

@grant(rawstate) fn main() -> u64 {
    exec_init();
    sx_dl_on();
    let ne = cb_num(1);
    let nk = cb_num(2);
    if ne > 480000 {
        ne = 480000;
    }
    if nk > 30000 {
        nk = 30000;
    }
    let aw = rt_alloc(32);
    let kw = rt_alloc(32);
    let vw = rt_alloc(32);
    cb_set(vw, 0, 7);
    let na = ne / 16 + 1;
    let a = 0;
    while a < na fuel 65536 {
        cb_set(aw, 1, a + 1);
        let i = acct_get(aw);
        let k = 0;
        while k < 16 && a * 16 + k < ne fuel 16 {
            cb_set(kw, 0, k + 1);
            sto_set(i, kw, vw);
            k = k + 1;
        }
        a = a + 1;
    }
    sx_tx_begin();
    sx_tx_end();
    let t0 = ap_now();
    let c = 0;
    while c < nk fuel 65536 {
        sx_tx_begin();
        cb_set(aw, 2, c + 1);
        let t = acct_get(aw);
        let snap = jr_n;
        sx_mask_created(t);
        sx_mark_new(t);
        let s = 0;
        while s < 2 fuel 2 {
            cb_set(kw, 0, s + 1);
            let e = sx_sfind(0, t, kw, 1);
            if e != 0 && e <= SX_MAXS {
                sx_sto_write(e - 1, vw);
            }
            s = s + 1;
        }
        if (c & 1) == 1 {
            jr_revert(snap);
        }
        sx_tx_end();
        c = c + 1;
    }
    let dt = wsub(ap_now(), t0);
    cb_lbl(1, 20);
    put_num(ne);
    cb_lbl(2, 9);
    put_num(nk);
    cb_lbl(3, 4);
    put_num(dt);
    cb_lbl(4, 15);
    if nk > 0 {
        put_num(dt / nk);
    }
    put(10);
    flush();
    return 0;
}
var cb_l1: [u8; 24] = "createbench entries ";
var cb_l2: [u8; 24] = " creates ";
var cb_l3: [u8; 24] = " ns ";
var cb_l4: [u8; 24] = " ns_per_create ";
