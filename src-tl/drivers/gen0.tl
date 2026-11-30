// gen0: tl-ledger program -> tl0 module (src-tl/gen0.tl). Built from rt.tl
// sys.tl u256.tl num.tl lex.tl parse.tl prover.tl check.tl flow.tl
// errs.tl lin.tl aara.tl costw.tl gen0.tl and this file.
//
//   gen0 FILE PREFIX    parse and check FILE as tlc check does; when it is
//                       accepted, print its module with names PREFIX_*;
//                       otherwise print nothing and exit 1 (tlc check FILE
//                       gives the diagnostics)
//                       Each P_<op> gets an @cost line from aara.tl's
//                       vector (gen0.tl g0_cost_attr), for tl0c's static
//                       budgets.
//   gen0 FILE PREFIX nocost
//                       the same without the @cost lines

// flow.tl's diagnostics flush; tlc.tl, which defines it for tlc, is not in this build.
@total fn tlc_eflush() -> u64 {
    sys_write_part(2, bufaddr(out), 0, n_out);
    n_out = 0;
    return 0;
}

fn main() -> u64 {
    init_words();
    g0_aara = 1;
    let na = argc();
    if na != 3 && na != 4 {
        exit(2);
    }
    if na == 4 {
        if g0_cost_arg(sys_argv(3)) == 0 {
            exit(2);
        }
        g0_aara = 0;
    }
    let path = sys_argv(1);
    if sys_load_src(path) != 0 {
        exit(2);
    }
    if lex() != 0 {
        exit(1);
    }
    program();
    ck_rec = 1;
    check();
    if ck_nrec != 0 || ck_nlost != 0 {
        exit(1);
    }
    let fl = flow_check(path);
    if fl != 0 {
        exit(1);
    }
    return gen0(sys_argv(2), path);
}
