// eqx: per-function functional equivalence proofs (src-tl/tvx/eq.tl) on
// tvx's source-side symbolic executor.
//
//   eqx LIST [-v]   LIST: a build list (paths under src-tl/), or '-' for
//                   the exact tlc build0 input on stdin (files separated by
//                   \034), such as the xe validator's
// It runs tl0c's front passes and checker in process (as tvx does, without
// codegen), then target 1: hd_spend == xe_spend over all of u64 x u64
// (src-tl/tvx/eq.tl says what is proven and assumed). Prints
//   eqx: hd_spend == xe_spend ok (P paths, L lemmas)
// or
//   eqx: hd_spend == xe_spend FAIL <obligation> path <decisions>
// and exits 1 on FAIL or when it could not run.

var eqx_arg: [u8; 512];
var eqx_list: [u8; 65536];
var eqx_path: [u8; 512];
var eqx_pre: [u8; 16] = "src-tl/";
var eqx_verbose: u64;

// Argument k into eqx_arg (through sys.tl's sys_argv_raw); its length, or
// 512 when it does not fit.
fn eqx_argv(k: u64) -> u64 {
    let n = sys_argv_raw(k);
    if n > 511 {
        return 512;
    }
    let i = 0;
    while i < n fuel 512 {
        eqx_arg[i] = sys_arg[i];
        i = i + 1;
    }
    return n;
}

// Symbol s's name (check.tl prints skip reasons with it; drivers/tvx.tl
// has the same).
fn tvx_put_sym(s: u64) -> u64 {
    if s >= SYM_CAP {
        return 0;
    }
    let a = sym_start[s];
    let n = sym_len[s];
    if a >= POOL_CAP || n > POOL_CAP - a {
        return 0;
    }
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        let j = a + i;
        if j >= POOL_CAP {
            return 0;
        }
        put(sym_pool[j]);
        i = i + 1;
    }
    return 0;
}

fn eqx_rd(fd: u64, off: u64) -> u64 {
    if off > MAX_SRC {
        return 0;
    }
    return read(fd, src, off, MAX_SRC - off);
}

// Append the file at eqx_path to src, then a newline and 0x1c.
fn eqx_add_file() -> u64 {
    let l = len;
    if l >= MAX_SRC - 2 {
        rt_fatal(3);
    }
    let fd = sys_open(bufaddr(eqx_path), 0, 0);
    if fd >= 0x8000000000000000 {
        rt_fatal(2);
    }
    let it = 0;
    while it < MAX_SRC fuel MAX_SRC {
        if l >= MAX_SRC - 2 {
            rt_fatal(3);
        }
        let r = eqx_rd(fd, l);
        if r == 0 {
            break;
        }
        if r > MAX_SRC - l {
            rt_fatal(2);
        }
        l = l + r;
        it = it + 1;
    }
    sys_close(fd);
    if l >= MAX_SRC - 2 {
        rt_fatal(3);
    }
    src[l] = '\n';
    src[l + 1] = 28;
    len = l + 2;
    return 0;
}

// The build list at eqx_arg: its files into src.
fn eqx_read_list() -> u64 {
    let fd = sys_open(bufaddr(eqx_arg), 0, 0);
    if fd >= 0x8000000000000000 {
        rt_fatal(2);
    }
    let m = read(fd, eqx_list, 0, 65535);
    sys_close(fd);
    if m > 65535 {
        rt_fatal(2);
    }
    let i = 0;
    let t = 0;
    while t < 65536 && i < m fuel 65536 {
        while i < m && i < 65535 && (eqx_list[i] == ' ' || eqx_list[i] == '\n' || eqx_list[i] == '\t') fuel 65536 {
            i = i + 1;
        }
        if i >= m {
            break;
        }
        let k = 0;
        if eqx_list[i] != '/' {
            while k < 7 fuel 8 {
                eqx_path[k] = eqx_pre[k];
                k = k + 1;
            }
        }
        while i < m && i < 65535 && eqx_list[i] != ' ' && eqx_list[i] != '\n' && eqx_list[i] != '\t' && k < 511 fuel 65536 {
            eqx_path[k] = eqx_list[i];
            k = k + 1;
            i = i + 1;
        }
        if k > 511 {
            rt_fatal(2);
        }
        eqx_path[k] = 0;
        eqx_add_file();
        t = t + 1;
    }
    return 0;
}

var eqx_lits: [u8; 1024] = "eqx: |hd_spend == xe_spend| ok (| paths, | lemmas)| FAIL | path |(a) word at d != xe_spend|(b) xe_spend == XE_U64 on a u64 branch|(c) a quotient == XE_U64|a side trapped|outside the fragment: |path budget|functions not found|eqx: paths: | refuted by folding, | by L1, | hd_spend exits, | outside the precondition, | with both results compared (a); uses: L1 | L2 | L3 |; checker facts assumed |eqx: lemma spot checks | ok| feasible, | == | statements)|statement | != | feasible (compared), | outside the word partition, | exits, | refuted by folding; statements compared |, excluded by a precondition |";
fn eqx_lit(k: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < 1024 fuel 1024 {
        let c = eqx_lits[i];
        if c == 0 {
            return 0;
        }
        if c == '|' {
            n = n + 1;
            if n > k {
                return 0;
            }
        } else if n == k {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

fn eqx_dump() -> u64 {
    put(10);
    put(' ');
    put(' ');
    put_num(tve_oka);
    put(' ');
    put_num(tve_okb);
    put(' ');
    put_num(tve_tline);
    put(10);
    put(' ');
    put(' ');
    put('x');
    put('e');
    put(' ');
    tvt_put(6, tve_rv);
    put(10);
    put(' ');
    put(' ');
    put('d');
    put(' ');
    tvt_put(6, tve_d0);
    put(' ');
    tvt_put(6, tve_d1);
    put(' ');
    tvt_put(6, tve_d2);
    put(' ');
    tvt_put(6, tve_d3);
    return 0;
}

fn main() -> u64 {
    let n = eqx_argv(1);
    if n == 0 || n > 511 {
        rt_fatal(2);
    }
    eqx_arg[n] = 0;
    if argc() > 2 {
        eqx_verbose = 1;
        tve_verbose = 1;
    }
    if n == 1 && eqx_arg[0] == '-' {
        read_all();
    } else {
        eqx_read_list();
    }
    asm_reset();
    lx_init();
    t0_lex();
    t0_enum();
    t0_scope();
    decls();
    en_post();
    sf_rep = 1;
    sf_check();
    sf_pv_final();
    tvs_init();
    let sp = tve_spot();
    eqx_lit(23);
    put_num(sp);
    if sp == 0 {
        eqx_lit(5);
    } else {
        eqx_lit(24);
    }
    put(10);
    let r = tve_target(1);
    eqx_lit(0);
    eqx_lit(1);
    if r == 0 && sp != 0 {
        eqx_lit(2);
        put_num(tve_npaths);
        eqx_lit(3);
        // the lemmas the proof used
        put_num((tve_ul1 != 0) + (tve_ul2 != 0) + (tve_ul3 != 0));
        eqx_lit(4);
    } else {
        eqx_lit(5);
        let w = tve_why;
        if w >= 1 && w <= 7 {
            eqx_lit(6 + w);
        }
        if w == 5 {
            tvs_rname(tve_skipr);
        }
        eqx_lit(6);
        tvp_put_path();
        if eqx_verbose {
            eqx_dump();
        }
    }
    put(10);
    eqx_lit(14);
    put_num(tve_nfeas);
    eqx_lit(25);
    put_num(tve_nfold);
    eqx_lit(15);
    put_num(tve_nl1);
    eqx_lit(16);
    put_num(tve_nexit);
    eqx_lit(17);
    put_num(tve_npre);
    eqx_lit(18);
    put_num(tve_ncmp);
    eqx_lit(19);
    put_num(tve_ul1);
    eqx_lit(20);
    put_num(tve_ul2);
    eqx_lit(21);
    put_num(tve_ul3);
    eqx_lit(22);
    put_num(tve_nassume);
    put(10);
    let bad = r != 0 || sp == 0;
    // the table targets
    let t = 2;
    while t <= TVE_NT fuel 16 {
        let rt = tve_target(t);
        eqx_lit(0);
        tve_putname(tve_tna);
        eqx_lit(26);
        tve_putname(tve_tnb);
        if rt == 0 {
            eqx_lit(2);
            put_num(tve_npaths);
            eqx_lit(3);
            put_num(tve_nst);
            eqx_lit(27);
        } else {
            bad = 1;
            eqx_lit(5);
            let w = tve_why;
            if w == 1 {
                eqx_lit(28);
                tve_putname(tve_snm[tve_wst]);
                put(':');
                put(' ');
                tvt_put(6, tve_lhs);
                eqx_lit(29);
                tvt_put(6, tve_rhs);
            } else if w >= 4 && w <= 7 {
                eqx_lit(6 + w);
            }
            if w == 5 {
                tvs_rname(tve_skipr);
            }
            eqx_lit(6);
            tvp_put_path();
        }
        put(10);
        eqx_lit(14);
        put_num(tve_nfeas);
        eqx_lit(30);
        put_num(tve_npart);
        eqx_lit(31);
        put_num(tve_nexit);
        eqx_lit(32);
        put_num(tve_nfold);
        eqx_lit(33);
        put_num(tve_ncmp);
        eqx_lit(34);
        put_num(tve_nexcl);
        eqx_lit(22);
        put_num(tve_nassume);
        put(10);
        t = t + 1;
    }
    flush();
    if bad {
        return 1;
    }
    return 0;
}
