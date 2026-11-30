// Mode 5: the precompile environment of tests/dst.rs's V2 steering in the
// tl0 DST (not draw-for-draw: the Rust V2 stream's solved bounds, path
// requires and one-way windows are not ported; see below). On top of
// mode 0's environment (init_roles, init_token, extern redraws, op
// weights, rewind_scalar_keys) and steer() (md_steer):
//
//   pool      more small ids (4..=11) and each numeric constant's
//             successor join the key pool and u64_extra (s2_init);
//   time      extern timestamps and an extern named now move on, a second
//             an op, a quarter of the time with a gap below 2048 s;
//   verdicts  negative_v2's words (paused, misaligned, short, not_usd,
//             forbidden, blocked, unset, zero, above, exceeded,
//             non_creditable) hold rarely; half the time every extern
//             bool a require of the op compares with a literal is set to
//             that literal (force_verdicts, over every require of the op
//             rather than its path);
//   tx        transient states (*_this_tx) are cleared before an op one
//             time in four (clear_transient);
//   genesis   one op in 2048 the chain starts over: every ledger cell back
//             to zero, then init_roles and init_token;
//   one-way   initialize-style ops wait out a window (s2_early).
//
// At the end s2_report prints the per-program summary
// "v2 ops N never-ok K require-led-never-revert R" and exits 3 when an op
// never succeeded or an op that starts with a require never reverted
// (the vacuity check of tests/dst.rs's dst_check).
// Needs dst/store.tl, dst/native_g0.tl, dst/modes.tl; build before dst/main.tl.

var s2_now: u64;
var s2_trans: [u64; MAX_STATES];
var s2_n_trans: u64;
var s2_words: [u8; 128] = "_this_tx misaligned short not_usd forbidden blocked unset zero above non_creditable paused exceeded now ";
@range(128) var s2_ws: [u64; 16];
@range(128) var s2_wn: [u64; 16];
var s2_nw: u64;
var s2_out: [u8; 64] = "v2 ops  never-ok  require-led-never-revert ";

fn s2_words_init() -> u64 {
    let i = 0;
    let s = 0;
    s2_nw = 0;
    if i >= 128 {
        rt_fatal(2);
    }
    let nw = 0;
    while i < 128 && s2_words[i] != 0 fuel 128 {
        if i >= 128 {
            rt_fatal(2);
        }
        if s2_words[i] == ' ' && nw < 16 && s <= i {
            s2_ws[nw] = s;
            s2_wn[nw] = i - s;
            nw = nw + 1;
            s2_nw = nw;
            s = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// src[s..e] contains word w at offset o.
fn s2_at(s: u64, e: u64, o: u64, w: u64) -> u64 {
    if e < s || e > MAX_SRC {
        rt_fatal(2);
    }
    if s > MAX_SRC {
        rt_fatal(2);
    }
    let wn = s2_wn[w];
    if o > MAX_SRC {
        return 0;
    }
    if o > e - s || o + wn > e - s {
        return 0;
    }
    let k = 0;
    let p = s + o;
    let q = s2_ws[w];
    while k < wn && k < 32 && p < MAX_SRC && q < 128 fuel 32 {
        if w >= 16 {
            rt_fatal(2);
        }
        if src[p] != s2_words[q] {
            return 0;
        }
        k = k + 1;
        p = p + 1;
        q = q + 1;
    }
    return 1;
}

fn s2_has(s: u64, e: u64, w: u64) -> u64 {
    let o = 0;
    if e < s {
        rt_fatal(2);
    }
    let n = e - s;
    while o < n && o < 256 fuel 256 {
        if s2_at(s, e, o, w) {
            return 1;
        }
        o = o + 1;
    }
    return 0;
}

// Append limb slot u to the pool unless there, and its index to u64_extra
// unless there.
fn s2_extra(u: u64) -> u64 {
    let at = pool_find(u);
    if at == dst_pool {
        if dst_pool == DST_POOL {
            rt_fatal(78);
        }
        u_copy(SL_POOL + dst_pool, u);
        dst_pool = dst_pool + 1;
    }
    let i = 0;
    while i < dst_n_u64x fuel MAX_CONSTS {
        if dst_u64x[i] == at {
            return 0;
        }
        i = i + 1;
    }
    if dst_n_u64x < MAX_CONSTS {
        dst_u64x[dst_n_u64x] = at;
        dst_n_u64x = dst_n_u64x + 1;
    }
    return 0;
}

// From mode_init in mode 5, after env_init.
fn s2_init() -> u64 {
    s2_words_init();
    let v = 4;
    while v <= 11 fuel 8 {
        u_set(SL_T, v, 0, 0, 0);
        s2_extra(SL_T);
        v = v + 1;
    }
    let c = 0;
    while c < n_consts fuel MAX_CONSTS {
        let t = cn_ty[c];
        let u = CN_SLOT + c;
        let lo = limb[u * 4];
        if (t == 1 || t == 2) && limb[u * 4 + 1] == 0 && limb[u * 4 + 2] == 0 && limb[u * 4 + 3] == 0 && lo != U64_MAX {
            u_set(SL_T, lo + 1, 0, 0, 0);
            s2_extra(SL_T);
        }
        c = c + 1;
    }
    dst_cells = dst_cells_fresh();
    s2_one_way_init();
    s2_n_trans = 0;
    let s = 0;
    while s < n_states fuel MAX_STATES {
        let ss = st_s[s];
        let se = st_e[s];
        if se < ss {
            rt_fatal(2);
        }
        let n = se - ss;
        if n >= 8 && s2_at(ss, se, n - 8, 0) && s2_n_trans <= s {
            s2_trans[s2_n_trans] = s;
            s2_n_trans = s2_n_trans + 1;
        }
        if st_ext[s] && dst_xc[s] == 2 {
            let w = 1;
            while w < 12 fuel 12 {
                if s2_has(st_s[s], st_e[s], w) {
                    dst_xc[s] = 1;
                }
                w = w + 1;
            }
        }
        if st_ext[s] && !st_bool[s] && n == 3 && s2_at(st_s[s], st_e[s], 0, 12) {
            dst_xc[s] = 3;
        }
        s = s + 1;
    }
    return 0;
}

// The extern-time base of redraw_externs in mode 5.
@total fn s2_time() -> u64 {
    if s2_now > U64_MAX - 2000000 {
        rt_fatal(2);
    }
    let base = 1000000 + s2_now;
    if rng_below(4) == 0 {
        let r = rng_below(2048);
        if r >= 2048 {
            rt_fatal(2);
        }
        base = base + r;
    }
    return base;
}

fn s2_zero_state(st: u64) -> u64 {
    if st >= MAX_STATES {
        rt_fatal(2);
    }
    let k = st_kind[st];
    let na = 1;
    let nb = 1;
    if k != 0 {
        na = dst_pool;
    }
    if k == 2 {
        nb = dst_pool;
    }
    if na > DST_POOL || nb > DST_POOL {
        rt_fatal(2);
    }
    u_zero(SL_T);
    let a = 0;
    while a < na fuel DST_POOL {
        let b = 0;
        while b < nb fuel DST_POOL {
            put_at(st, a, b, SL_T);
            b = b + 1;
        }
        a = a + 1;
    }
    return 0;
}

// Before each op in mode 5: clear_transient, then (after
// rewind_scalar_keys) s2_genesis.
fn s2_clear_transient() -> u64 {
    if s2_n_trans == 0 || rng_below(4) != 0 {
        return 0;
    }
    let i = 0;
    let nt = s2_n_trans;
    if nt > MAX_STATES {
        rt_fatal(2);
    }
    while i < nt fuel MAX_STATES {
        s2_zero_state(s2_trans[i]);
        i = i + 1;
    }
    return 0;
}

fn s2_genesis() -> u64 {
    if rng_below(2048) != 0 {
        return 0;
    }
    let st = 0;
    while st < n_states fuel MAX_STATES {
        if !st_ext[st] {
            s2_zero_state(st);
        }
        st = st + 1;
    }
    init_roles();
    init_token();
    if rng_bool() {
        s2_window = s2_now + 1024;
    } else {
        s2_window = s2_now;
    }
    return 0;
}

// A key's pool index before the op (native_key without the exit), or
// DST_POOL when its value is outside the pool.
fn s2_key(k: u64) -> u64 {
    return s2_key_d(ASM_MAX_DEPTH, k);
}

// s2_key with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn s2_key_d(dep: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY {
        return 0;
    }
    if k >= KEY_NODE {
        let n = k - KEY_NODE;
        if n >= MAX_KNODES {
            rt_fatal(2);
        }
        let a = s2_key_d(dep - 1, kn_k0[n]);
        let b = s2_key_d(dep - 1, kn_k1[n]);
        if a == DST_POOL || b == DST_POOL {
            return DST_POOL;
        }
        cell_get(SL_VAL, kn_st[n], a, b);
    } else if k >= KEY_SCALAR {
        cell_get(SL_VAL, k - KEY_SCALAR, 0, 0);
    } else if k >= KEY_CELL {
        let c = k - KEY_CELL;
        cell_get(SL_VAL, c / 8, dst_argi[c & 7], 0);
    } else if k >= KEY_CONST {
        let c = k - KEY_CONST;
        if c >= KEY_CELL - KEY_CONST || c >= U_POOL - CN_SLOT {
            rt_fatal(2);
        }
        u_copy(SL_VAL, CN_SLOT + c);
    } else {
        if k >= MAX_PARAMS {
            rt_fatal(2);
        }
        return dst_argi[k];
    }
    let at = pool_find(SL_VAL);
    if at == dst_pool {
        return DST_POOL;
    }
    return at;
}

// force_verdicts over the requires of block s (and its ifs' branches).
fn s2_force_block(s: u64) -> u64 {
    return s2_force_block_d(ASM_MAX_DEPTH, s);
}

// s2_force_block with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn s2_force_block_d(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let sfu = 0;
    while s < MAX_STMTS && sfu < MAX_STMTS fuel MAX_STMTS {
        sfu = sfu + 1;
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        if sk[s] == 0 {
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            let k = s_a[s];
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            let kb = s_b[s];
            let ke = MAX_ATOMS;
            if k < MAX_ATOMS && kb < MAX_ATOMS - k {
                ke = k + kb;
            }
            while k < ke && k < MAX_ATOMS fuel MAX_ATOMS {
                if k >= MAX_ATOMS {
                    rt_fatal(2);
                }
                let az = a_z[k];
                let ay = a_y[k];
                if ak[k] == 0 && a_x[k] == 4 && az < MAX_EXPRS && ay < MAX_EXPRS && ek[az] == 0 && (ek[ay] == 3 || ek[ay] == 4) {
                    let l = a_y[k];
                    if l >= MAX_EXPRS {
                        rt_fatal(2);
                    }
                    let st = e_a[l];
                    if st >= MAX_STATES {
                        rt_fatal(2);
                    }
                    if st_ext[st] && st_bool[st] && dst_xc[st] != 0 {
                        let a = 0;
                        let b = 0;
                        if ek[l] == 4 {
                            a = s2_key(e_b[l]);
                            b = s2_key(e_c[l]);
                        }
                        if a != DST_POOL && b != DST_POOL {
                            put_at(st, a, b, a_z[k]);
                        }
                    }
                }
                k = k + 1;
            }
        } else if sk[s] == 3 {
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            s2_force_block_d(dep - 1, s_c[s]);
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            s2_force_block_d(dep - 1, s_d[s]);
        }
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        s = s_next[s];
    }
    return 0;
}

// After the arguments are drawn and steered, in mode 5.
fn s2_force_verdicts(op: u64) -> u64 {
    if rng_below(2) != 0 {
        return 0;
    }
    if op >= MAX_OPS {
        rt_fatal(2);
    }
    s2_force_block(op_body[op]);
    s2_force_block(op_body[op]);
    return 0;
}

fn s2_put_w(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e fuel 64 {
        put(s2_out[i]);
        i = i + 1;
    }
    return 0;
}

// The per-program summary and the vacuity check of mode 5.
fn s2_report() -> u64 {
    let never = 0;
    let quiet = 0;
    let i = 0;
    while i < n_ops fuel MAX_OPS {
        if i >= DST_MAX_OPS {
            rt_fatal(2);
        }
        if dst_ok[i] == 0 && never <= i {
            never = never + 1;
        }
        let s = op_body[i];
        if s != NIL && s < MAX_STMTS && sk[s] == 0 && dst_rev[i] == 0 && quiet <= i {
            quiet = quiet + 1;
        }
        i = i + 1;
    }
    s2_put_w(0, 7);
    put_num(n_ops);
    s2_put_w(7, 17);
    put_num(never);
    s2_put_w(17, 43);
    put_num(quiet);
    nl();
    i = 0;
    while i < n_ops fuel MAX_OPS {
        let s = op_body[i];
        if i >= DST_MAX_OPS {
            rt_fatal(2);
        }
        if dst_ok[i] == 0 || (s != NIL && s < MAX_STMTS && sk[s] == 0 && dst_rev[i] == 0) {
            vacuous_op(i);
        }
        i = i + 1;
    }
    if never != 0 || quiet != 0 {
        flush();
        rt_fatal(3);
    }
    return 0;
}

// "v2 vacuous: op" for an op that never succeeded or never reverted.
var s2_vac: [u8; 16] = "v2 vacuous: ";
fn vacuous_op(op: u64) -> u64 {
    let i = 0;
    while i < 12 fuel 12 {
        put(s2_vac[i]);
        i = i + 1;
    }
    put_src(op_s[op], op_e[op]);
    nl();
    return 0;
}


// One-way genesis ops (one_way_ops of tests/dst.rs): no require anywhere,
// and they set a bool scalar to 1 that some op requires == 0 (initialize
// sets is_init, which migration needs unset). Mode 5 keeps them out of the
// first half of odd seeds' runs and, half the time, the 1024 ops after a
// genesis (s2_window), so the ops that run before them get a window.
var s2_one_way: [u64; MAX_OPS];
var s2_window: u64;

fn s2_has_require(s: u64) -> u64 {
    return s2_has_require_d(ASM_MAX_DEPTH, s);
}

// s2_has_require with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn s2_has_require_d(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let sfu = 0;
    while s < MAX_STMTS && sfu < MAX_STMTS fuel MAX_STMTS {
        sfu = sfu + 1;
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        if sk[s] == 0 {
            return 1;
        }
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        if sk[s] == 3 && (s2_has_require_d(dep - 1, s_c[s]) || s2_has_require_d(dep - 1, s_d[s])) {
            return 1;
        }
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        s = s_next[s];
    }
    return 0;
}

// Some require of block s says scalar x == 0.
fn s2_req_zero(s: u64, x: u64) -> u64 {
    return s2_req_zero_d(ASM_MAX_DEPTH, s, x);
}

// s2_req_zero with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn s2_req_zero_d(dep: u64, s: u64, x: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let sfu = 0;
    while s < MAX_STMTS && sfu < MAX_STMTS fuel MAX_STMTS {
        sfu = sfu + 1;
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        if sk[s] == 0 {
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            let k = s_a[s];
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            let kb = s_b[s];
            let ke = MAX_ATOMS;
            if k < MAX_ATOMS && kb < MAX_ATOMS - k {
                ke = k + kb;
            }
            while k < ke && k < MAX_ATOMS fuel MAX_ATOMS {
                if k >= MAX_ATOMS {
                    rt_fatal(2);
                }
                if ak[k] == 0 && a_x[k] == 4 {
                    let ay = a_y[k];
                    let az = a_z[k];
                    if ay < MAX_EXPRS && az < MAX_EXPRS && ek[ay] == 3 && e_a[ay] == x && ek[az] == 0 && u_is_zero(az) {
                        return 1;
                    }
                }
                k = k + 1;
            }
        }
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        if sk[s] == 3 && (s2_req_zero_d(dep - 1, s_c[s], x) || s2_req_zero_d(dep - 1, s_d[s], x)) {
            return 1;
        }
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        s = s_next[s];
    }
    return 0;
}

fn s2_one_way_init() -> u64 {
    let o = 0;
    while o < n_ops fuel MAX_OPS {
        s2_one_way[o] = 0;
        if !s2_has_require(op_body[o]) {
            let s = op_body[o];
            let sfu = 0;
            while s < MAX_STMTS && sfu < MAX_STMTS fuel MAX_STMTS {
                sfu = sfu + 1;
                if s >= MAX_STMTS {
                    rt_fatal(2);
                }
                let sb = s_b[s];
                let sf = s_f[s];
                if sk[s] == 2 && s_a[s] == 0 && s_e[s] == 0 && sb < MAX_STATES && st_bool[sb] && sf < MAX_EXPRS && ek[sf] == 0 && limb[sf * 4] == 1 && limb[sf * 4 + 1] == 0 && limb[sf * 4 + 2] == 0 && limb[sf * 4 + 3] == 0 {
                    if s >= MAX_STMTS {
                        rt_fatal(2);
                    }
                    let x = s_b[s];
                    let p = 0;
                    while p < n_ops fuel MAX_OPS {
                        if s2_req_zero(op_body[p], x) {
                            s2_one_way[o] = 1;
                        }
                        p = p + 1;
                    }
                }
                if s >= MAX_STMTS {
                    rt_fatal(2);
                }
                s = s_next[s];
            }
        }
        o = o + 1;
    }
    return 0;
}

// Op is one-way and op i is inside the window.
fn s2_early(op: u64, i: u64) -> u64 {
    return dst_mode == 5 && i < s2_window && op < MAX_OPS && s2_one_way[op];
}
@halts("a test or tool: bad input or a failed check stops it");
