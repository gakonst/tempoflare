// The error table of a tl-ledger program (Program::errors): every
// require's error name in order of first appearance and each require's
// 1-based index into it; gen0.tl emits them as the module's P_E_<error>
// consts. Built after rt.tl u256.tl lex.tl parse.tl (rt.tl's ASM_MAX_DEPTH
// bounds the walk's recursion).

// Every require's error name in order of first appearance (Program::errors),
// as source ranges, and each require statement's 1-based error index.
var g_err_s: [u64; MAX_STMTS];
var g_err_e: [u64; MAX_STMTS];
@capacity(MAX_STMTS, fatal) var g_n_errs: u64;
var g_req_k: [u64; MAX_STMTS];

fn g_errors(st: u64) -> u64 {
    return g_errors_d(ASM_MAX_DEPTH, st);
}

// g_errors with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn g_errors_d(dep: u64, st: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let fk104 = 0;
    while fk104 < MAX_STMTS && st < MAX_STMTS fuel MAX_STMTS {
        if sk[st] == 0 {
            let k = 0;
            while k < g_n_errs && !src_eq(g_err_s[k], g_err_e[k], s_c[st], s_d[st]) fuel MAX_STMTS {
                k = k + 1;
            }
            if k == g_n_errs {
                if g_n_errs == MAX_STMTS {
                    rt_fatal(30);
                }
                g_err_s[g_n_errs] = s_c[st];
                g_err_e[g_n_errs] = s_d[st];
                g_n_errs = g_n_errs + 1;
            }
            g_req_k[st] = k + 1;
        } else if sk[st] == 3 {
            g_errors_d(dep - 1, s_c[st]);
            g_errors_d(dep - 1, s_d[st]);
        } else if sk[st] == 4 {
            // a for loop's body (lang3; gen0 compiles it)
            g_errors_d(dep - 1, s_c[st]);
        }
        st = s_next[st];
        fk104 = fk104 + 1;
    }
    if fk104 >= MAX_STMTS {
        if st < MAX_STMTS {
            fail(K_LIMIT, 0);
        }
    }
    return 0;
}
