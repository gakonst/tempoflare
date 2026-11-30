// A hand-patched DST main for the lang2 runtime before the parser emits
// its tables (tests/lang2/hand_*.tl): parse stdin as dst/stdin.tl does,
// rewrite marked constructs into lang2 table encodings (docs/ARCHITECTURE.md),
// then run the DST (dst_run). Markers:
//   e + L, L = 0x4D << 64 | C   ->  ek 9 Mul(e, C)
//   e + L, L = 0x44 << 64 | D   ->  ek 10 Div(e, D)
//   state NAME_u128             ->  st_u128 = 1
//   invariant read of scalar hk_M  ->  M[v] (KEY_BOUND), the invariant keyed
//   invariant read of scalar hs_M  ->  KSum sum(M[v]), the invariant keyed
// Build: tests/lang2/hand.files (rt sys u256 num lex parse interp x86 errs
// gen0 dst/{rng,store,native_g0,modes,steer2,main} dst/hand.tl).

fn hd_is_marker(id: u64, tag: u64) -> u64 {
    if id >= MAX_EXPRS {
        rt_fatal(2);
        return 0;
    }
    if ek[id] != 0 {
        return 0;
    }
    return limb[id * 4 + 1] == tag && limb[id * 4 + 2] == 0 && limb[id * 4 + 3] == 0 && limb[id * 4] != 0;
}

// src[i]; exits for i outside src.
fn hd_ch(i: u64) -> u64 {
    if i >= MAX_SRC {
        rt_fatal(2);
        return 0;
    }
    return src[i];
}

// The state named src[s..e], or NIL.
fn hd_state(s: u64, e: u64) -> u64 {
    if e < s || e > MAX_SRC || s > MAX_SRC {
        rt_fatal(2);
        return NIL;
    }
    let n = e - s;
    let i = 0;
    let ns = n_states;
    while i < ns && i < MAX_STATES fuel MAX_STATES {
        let a = st_s[i];
        let b = st_e[i];
        if b < a || b > MAX_SRC || a > MAX_SRC {
            rt_fatal(2);
            return NIL;
        }
        if b - a == n {
            let same = 1;
            let k = 0;
            while k < n && k < 64 fuel 64 {
                if hd_ch(a + k) != hd_ch(s + k) {
                    same = 0;
                }
                k = k + 1;
            }
            if k < n {
                rt_fatal(2);
                return NIL;
            }
            if same {
                return i;
            }
        }
        i = i + 1;
    }
    if i < ns {
        rt_fatal(2);
    }
    return NIL;
}

// Rewrite invariant expression id (keyed reads); 1 when it reads a key.
fn hd_inv_expr(id: u64) -> u64 {
    return hd_inv_expr_d(ASM_MAX_DEPTH, id);
}

// hd_inv_expr with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn hd_inv_expr_d(dep: u64, id: u64) -> u64 {
    if dep == 0 || id >= MAX_EXPRS {
        rt_fatal(2);
        return 0;
    }
    let k = ek[id];
    if k == 3 {
        let st = e_a[id];
        if st >= MAX_STATES {
            rt_fatal(2);
            return 0;
        }
        let s = st_s[st];
        let e = st_e[st];
        if e < s || e > MAX_SRC || s > MAX_SRC {
            rt_fatal(2);
            return 0;
        }
        let n = e - s;
        if n > 3 && hd_ch(s) == 'h' && (hd_ch(s + 1) == 'k' || hd_ch(s + 1) == 's') && hd_ch(s + 2) == '_' {
            let s3 = s + 3;
            if s3 > e {
                rt_fatal(2);
                return 0;
            }
            let m = hd_state(s3, e);
            if m == NIL {
                exit(90);
            }
            if hd_ch(s + 1) == 'k' {
                ek[id] = 4;
                e_a[id] = m;
                e_b[id] = KEY_BOUND;
                e_c[id] = NO_KEY;
            } else {
                ek[id] = 8;
                e_a[id] = m;
                e_b[id] = KEY_BOUND;
            }
            return 1;
        }
        return 0;
    }
    if k == 5 || k == 6 {
        let a = hd_inv_expr_d(dep - 1, e_a[id]);
        let b = hd_inv_expr_d(dep - 1, e_b[id]);
        return a | b;
    }
    return 0;
}

// Clear marker constant id's tag limb.
fn hd_unmark(id: u64) -> u64 {
    if id >= MAX_EXPRS {
        rt_fatal(2);
        return 0;
    }
    limb[id * 4 + 1] = 0;
    return 0;
}

fn hd_patch() -> u64 {
    let id = 0;
    let ne = n_exprs;
    while id < ne && id < MAX_EXPRS fuel MAX_EXPRS {
        let b = e_b[id];
        if ek[id] == 5 && hd_is_marker(b, 0x4D) {
            ek[id] = 9;
            hd_unmark(b);
        } else if ek[id] == 5 && hd_is_marker(b, 0x44) {
            ek[id] = 10;
            hd_unmark(b);
        }
        id = id + 1;
    }
    if id < ne {
        rt_fatal(2);
    }
    let s = 0;
    let ns = n_states;
    while s < ns && s < MAX_STATES fuel MAX_STATES {
        let a = st_s[s];
        let e = st_e[s];
        if e < a || e > MAX_SRC {
            rt_fatal(2);
            return 0;
        }
        let n = e - a;
        if n > 5 {
            if e < 5 {
                rt_fatal(2);
                return 0;
            }
            if hd_ch(e - 5) == '_' && hd_ch(e - 4) == 'u' && hd_ch(e - 3) == '1' && hd_ch(e - 2) == '2' && hd_ch(e - 1) == '8' {
                st_u128[s] = 1;
            }
        }
        s = s + 1;
    }
    if s < ns {
        rt_fatal(2);
    }
    let i = 0;
    let ni = n_invs;
    while i < ni && i < MAX_INVS fuel MAX_INVS {
        if inv_kind[i] == 0 {
            let keyed = 0;
            let k = inv_a[i];
            let ke = inv_a[i] + inv_b[i];
            let it = 0;
            while k < ke && it < MAX_ATOMS fuel MAX_ATOMS {
                it = it + 1;
                if k >= MAX_ATOMS {
                    rt_fatal(2);
                    return 0;
                }
                keyed = keyed | hd_inv_expr(a_y[k]) | hd_inv_expr(a_z[k]);
                k = k + 1;
            }
            if k < ke {
                rt_fatal(2);
                return 0;
            }
            if keyed {
                inv_kind[i] = 2;
                inv_vty[i] = 0;
            }
        }
        i = i + 1;
    }
    if i < ni {
        rt_fatal(2);
    }
    return 0;
}

fn main() -> u64 {
    init_words();
    read_all();
    let total = len;
    let z1 = 0;
    while z1 < total && src[z1] != 0 fuel MAX_SRC {
        z1 = z1 + 1;
    }
    if z1 > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    len = z1;
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    hd_patch();
    return dst_run(0);
}
