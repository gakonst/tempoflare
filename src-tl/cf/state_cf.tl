// cf/state_cf.tl: the node's state backend over the cf store
// (STATE_FILES=cf, node/sources.sh): the bk_state_* calls of node/iface.tl
// on cf/store.tl, the genesis hooks (prestate_*), and the rest of the
// symbol set the follower links from the full state (node/state_full.tl,
// store/state.tl), answered as node/state_disk3_stub.tl answers them: no
// write-set mirror, no record hints, no trie pool, no forked readers
// (if_par_veto: every block runs in this process), no eth_getProof history.
//
// The genesis's A and S lines are an open block of their own, committed at
// prestate_reset, at the first block's begin or by a root, in chunks of at
// most half the store's pinned limits (a genesis larger than one block's
// writes commits in parts: the parts' roots are not consensus roots).
// Stats: TL_CF_STATS=1 prints a "cf blk" line per commit with the
// device's and the store's counters for that block (cf_stat_line).

@deterministic;
@trusted("glue over cf/store.tl: forwards the iface's spans unchanged to the store, which checks its own");

var bk_home_due: u64;
var cf_ready: u64;
var cf_gen: u64;                   // 1: the genesis block is open
var cf_stats: u64;
var cf_last: [u64; 24];            // the counters at the last stats line
var cf_tb: [u8; 64];
var cf_n_commits: u64;
var cf_diffs: u64;                 // 1: each commit's diff to the TL_CF_DIFF file
var cf_t_all: u64;

const ST_FIX = 0;
var st_fetch: u64;
var st_fork_rd: u64;
var st_sn: u64;
var st_fixp: u64;
var mm_pool: u64;
var sf_bl_n: u64;
var sf_bl_seal: u64;
var st_kempty: u64;

@trusted("cf backend: forwards to cf/store.tl") fn cf_init() -> u64 {
    if cf_ready == 1 {
        return 0;
    }
    cf_ready = 1;
    let o = cf_dev_open();
    cf_stats = o & 1;
    cf_diffs = o >> 1;
    cs_open();
    cs_diff_on = cf_diffs;
    if_par_veto = IfParVeto.On;
    return 0;
}

// The counter deltas since the last line: "cf blk <n> pg_get .. bytes ..".
@trusted("cf backend: forwards to cf/store.tl") fn cf_stat_line() -> u64 {
    if cf_stats == 0 {
        return 0;
    }
    put_lbl_cf(0);
    put_num(cs_head_num);
    let i = 0;
    while i < 7 fuel 7 {
        put(' ');
        let v = ps_stat(i);
        put_num(wsub(v, cf_last[i]));
        cf_last[i] = v;
        i = i + 1;
    }
    let j = 0;
    while j < 12 fuel 12 {
        put(' ');
        let k = j;
        if j >= 10 { k = j + 3; }   // 0..9, then 13, 14
        let v = cs_stat(k);
        put_num(wsub(v, cf_last[8 + j]));
        cf_last[8 + j] = v;
        j = j + 1;
    }
    put(' ');
    put_num(ps_stat(7));
    put(' ');
    put_num(cf_t_root);
    cf_t_root = 0;
    put(' ');
    put_num(cf_t_commit);
    put(' ');
    put_num(cf_t_all);
    put(10);
    return 0;
}

var cf_lbl: [u8; 8] = "cf blk ";
@trusted("cf backend: forwards to cf/store.tl") fn put_lbl_cf(k: u64) -> u64 {
    let i = 0;
    while i < 7 fuel 7 {
        put(cf_lbl[i]);
        i = i + 1;
    }
    return 0;
}

var cf_t_root: u64;
var cf_t_commit: u64;
var cf_t_last: u64;
@trusted("cf backend: forwards to cf/store.tl") fn cf_commit_now() -> u64 {
    let t0 = 0;
    if cf_stats == 1 {
        t0 = cf_now_us();
        cs_root_calc();
        let t1 = cf_now_us();
        cf_t_root = wadd(cf_t_root, wsub(t1, t0));
        t0 = t1;
    }
    if cf_gen == 1 {
        cs_diff_on = 0;             // genesis chunks: the replicas start from a snapshot
    }
    cs_commit();
    cs_diff_on = cf_diffs;
    if cf_diffs == 1 && cf_gen == 0 {
        cf_diff_out(bufaddr(cs_diff), cs_diff_n);
    }
    if cf_stats == 1 {
        let t2 = cf_now_us();
        cf_t_commit = wsub(t2, t0);
        // the block's whole time since the last commit
        let all = wsub(t2, cf_t_last);
        cf_t_last = t2;
        cf_t_all = all;
    }
    cf_n_commits = cf_n_commits + 1;
    cf_on_commit(cs_head_num);
    return cf_stat_line();
}

// the genesis block, if open, committed
@trusted("cf backend: forwards to cf/store.tl") fn cf_gen_close() -> u64 {
    if cf_gen == 1 {
        cf_commit_now();
        cf_gen = 0;
    }
    return 0;
}

@trusted("cf backend: forwards to cf/store.tl") fn cf_gen_room() -> u64 {
    if cf_gen == 1 && (cs_dan > CS_DA / 2 || cs_dsn > CS_DS / 2) {
        cf_commit_now();
        cs_begin(0);
    }
    return 0;
}

// ---- genesis ----

@trusted("cf backend: forwards to cf/store.tl") fn prestate_reset() -> u64 {
    cf_init();
    cf_gen_close();
    return 0;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, bal32, 32, code, code_len) fn prestate_account(addr20: u64, bal32: u64, nonce: Nonce, code: u64, code_len: Len) -> u64 {
    cf_init();
    if cf_gen == 0 {
        cf_gen = 1;
        cs_begin(0);
    }
    cf_gen_room();
    if code_len > 0 {
        cs_set_code(addr20, code, code_len);
    }
    let i = cs_awrite(addr20);
    let e = cs_ae(i);
    store64(e + A_NONCE, nonce);
    cs_cp32(e + A_BAL, bal32);
    return 0;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, key32, 32, val32, 32) fn prestate_slot(addr20: u64, key32: u64, val32: u64) -> u64 {
    cf_init();
    if cf_gen == 0 {
        cf_gen = 1;
        cs_begin(0);
    }
    cf_gen_room();
    return cs_sstore(addr20, key32, val32);
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, h32, 32) fn prestate_cc(addr20: u64, h32: u64) -> u64 {
    cf_init();
    if cf_gen == 0 {
        cf_gen = 1;
        cs_begin(0);
    }
    return cs_set_cc(addr20, h32);
}

@total fn witness_node(p: u64, n: u64) -> u64 {
    return 0;
}

@trusted("cf backend: forwards to cf/store.tl") @span(out32, 32) fn state_genesis_root(out32: u64) -> u64 {
    cf_init();
    return cs_state_root(out32);
}

// ---- blocks ----

@trusted("cf backend: forwards to cf/store.tl") fn bk_state_begin_block(number: BlockNum, parent_root32_in: StateRoot) -> u64 {
    cf_init();
    cf_gen_close();
    sf_exec_full();
    if cs_inblk == 0 {
        if parent_root32_in != 0 && cs_eq32(parent_root32_in, bufaddr(cs_head_root)) == 0 {
            return IfRes.Invalid;
        }
        cs_begin(number);
        return IfRes.Ok;
    }
    // a block stacked on the open one: its parent is the state now
    if parent_root32_in != 0 {
        cs_state_root(bufaddr(cf_tb));
        if cs_eq32(parent_root32_in, bufaddr(cf_tb)) == 0 {
            return IfRes.Invalid;
        }
    }
    cs_num = number;
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") fn bk_state_commit() -> u64 {
    cf_init();
    cf_gen = 0;
    cf_commit_now();
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") fn bk_state_abort() -> u64 {
    cf_init();
    cf_gen = 0;
    cs_abort();
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(out32, 32) fn state_root(out32: u64) -> u64 {
    cf_init();
    if cf_stats == 1 && cs_rooted == 0 {
        let t0 = cf_now_us();
        cs_root_calc();
        cf_t_root = wadd(cf_t_root, wsub(cf_now_us(), t0));
    }
    cs_state_root(out32);
    return IfRes.Ok;
}

@total fn state_root_pre() -> u64 {
    return 0;
}

// ---- reads ----

@trusted("forwards to cf/store.tl's cs_account") @unspecced("if_nonce is the account nonce the cf store holds: no term names a stored record") @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    cf_init();
    cs_account(addr20, bufaddr(cf_tb), bal32, codehash32);
    if_nonce = load64(bufaddr(cf_tb));
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, slot32, 32, out32, 32) fn bk_state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    cf_init();
    if_shint = 0;
    cs_sload(addr20, slot32, out32);
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(codehash32, 32) fn bk_state_code(codehash32: CodeHash) -> u64 {
    cf_init();
    let p = cs_code(codehash32);
    if p == 0 {
        if_code = 0;
        if_code_len = 0;
        return IfRes.Invalid;
    }
    if_code = p;
    if_code_len = cs_code_len;
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, out32, 32) fn bk_state_config_commitment(addr20: u64, out32: u64) -> u64 {
    cf_init();
    cs_cc(addr20, out32);
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20) fn bk_state_exists(addr20: u64) -> u64 {
    cf_init();
    return cs_exists(addr20);
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20) fn bk_state_has_storage(addr20: u64) -> u64 {
    cf_init();
    return cs_has_storage(addr20);
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, slot32, 32) fn bk_state_sprefetch(addr20: u64, slot32: u64, stage: u64) -> u64 {
    return 0;
}

@total @span(addr20, 20) fn bk_state_home_a(addr20: u64, whole: u64) -> u64 { return 0; }
@total @span(addr20, 20, slot32, 32) fn bk_state_home_s(addr20: u64, slot32: u64) -> u64 { return 0; }
@total fn bk_state_far_take() -> u64 { return 0; }

// ---- writes ----

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    cf_init();
    cs_set_account(addr20, nonce, bal32, codehash32);
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, slot32, 32, val32, 32) fn bk_state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    cf_init();
    cs_sstore(addr20, slot32, val32);
    return IfRes.Ok;
}

@total @span(k32, 32, h32, 32) fn bk_state_hslot_offer(k32: u64, h32: u64) -> u64 {
    return 0;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, code, code_len) fn bk_state_set_code(addr20: u64, code: u64, code_len: Len) -> u64 {
    cf_init();
    cs_set_code(addr20, code, code_len);
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20, h32, 32) fn bk_state_set_config_commitment(addr20: u64, h32: u64) -> u64 {
    cf_init();
    cs_set_cc(addr20, h32);
    return IfRes.Ok;
}

@trusted("cf backend: forwards to cf/store.tl") @span(addr20, 20) fn bk_state_destroy(addr20: u64) -> u64 {
    cf_init();
    cs_destroy(addr20);
    return IfRes.Ok;
}

// ---- the rest of the full state's symbol set (node/state_disk3_stub.tl's answers) ----

@total @span(d, 32, s, 32) fn st_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

@trusted("cf backend: forwards to cf/store.tl") fn prestate_load_file(path: u64) -> u64 { return 11; }
@total fn prestate_config(accounts: u64, slots: u64, codes: u64, code_bytes: u64, pool: u64) -> u64 { return 0; }
@total fn prestate_bloat_presize(bytes: u64) -> u64 { return 0; }
@total fn prestate_bloat_begin() -> u64 { return 0; }
@total fn sf_file_size(path: u64) -> u64 { return 0; }
@total fn st_back(op: u64, x: u64, y: u64, z: u64) -> u64 { return 0; }
@total fn ovl_ws_apply(p: u64, n: u64) -> u64 { return IfRes.Invalid; }
@total fn ovl_mirror(base: u64, cap: u64, w: u64, a: u64, nw: u64) -> u64 { return 0; }
@total fn ovl_mirror_bad() -> u64 { return 1; }
@total fn ovl_mirror_init() -> u64 { return 0; }
@total fn ovl_mirror_commits(on: u64) -> u64 { return 0; }
@total fn ovl_mirror_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 { return 0; }
@total fn ovl_on() -> u64 { return 0; }
@total fn ovl_pw_tick() -> u64 { return 0; }
@total fn sf_ml_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 { return 0; }
@total fn state_dirty_drop() -> u64 { return 1; }
@total fn state_par_settle() -> u64 { return 1; }
@total fn state_pool_prefault() -> u64 { return 0; }
@total fn state_nojr(v: u64) -> u64 { return 0; }
@total fn state_fork_skip(on: u64) -> u64 { return 0; }
@total fn state_cow_own() -> u64 { return 0; }
@total fn st_nocow_set(on: u64) -> u64 { return 0; }
@total fn st_pop_arm() -> u64 { return 0; }
@total fn st_pop_step() -> u64 { return 0; }
@total fn st_q_turn() -> u64 { return 0; }
@total fn st_q_step(n: u64) -> u64 { return 0; }
@total fn st_x_on() -> u64 { return 0; }
@total fn st_x_fresh() -> u64 { return 0; }
@total fn st_x_count() -> u64 { return 0; }
@total fn state_hint_find(addr20: u64, slot32: u64) -> u64 { return 0; }
@total fn state_hint_set(h: u64) -> u64 { return 0; }
@total fn state_hint_info(i: u64) -> u64 { return 0; }
@total fn sf_stats_records() -> u64 { return 0; }
@total fn sf_stats_applied() -> u64 { return 0; }
