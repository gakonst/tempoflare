// Driver for tv0 (src-tl/tv0.tl): translation validation of a gen0
// module against its tl-ledger program. Built from rt.tl sys.tl u256.tl
// lex.tl parse.tl tv0.tl and this file.
//
//   tv0 PROGRAM MODULE   PROGRAM a tl-ledger program gen0 accepts, MODULE
//                        its module (any prefix, with or without the node
//                        bindings)
//
// Prints "tv0: OP ok (P paths, A alias cases)" or "tv0: OP FAIL reason"
// per op, then "tv0: V/N ops validated (P paths, A alias cases)"; exits 0
// iff the module's tables and every op validated (2 when a file can't be
// read or the program doesn't parse).

var t0d_tx: [u8; 256] = "tv0: | ok (| paths, | alias cases)| FAIL | at module line | on path |: module |, source |ok|fault|revert |: state |module FAIL: no prefix, workspace or tokens|tables FAIL: |errors|states|ops|dispatch| ops validated (|";

fn t0d_p(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 256 && n < k fuel 256 {
        if t0d_tx[i] == '|' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 256 && t0d_tx[i] != '|' && t0d_tx[i] != 0 fuel 256 {
        put(t0d_tx[i]);
        i = i + 1;
    }
    return 0;
}

// An outcome: ok, fault or revert k.
fn t0d_out(v: u64) -> u64 {
    if v == 0 {
        return t0d_p(9);
    }
    if v == T0_FAULT {
        return t0d_p(10);
    }
    t0d_p(11);
    return put_num(v);
}

fn main() -> u64 {
    init_words();
    if argc() != 3 {
        exit(2);
    }
    if sys_load_src(sys_argv(1)) != 0 {
        exit(2);
    }
    if lex() != 0 {
        exit(2);
    }
    program();
    let n = sys_read_file(sys_argv(2), bufaddr(t0_m), T0_MB);
    if n == U64_ALL || n >= T0_MB {
        exit(2);
    }
    t0_mn = n;
    if t0_lex() != 0 || t0_scan() != 0 || t0_pws() != 0 {
        t0d_p(0);
        t0d_p(13);
        put('\n');
        flush();
        exit(1);
    }
    t0_errors();
    let bad = 0;
    let tb = t0_tables();
    if tb != 0 {
        t0d_p(0);
        t0d_p(14);
        t0d_p(14 + tb);
        put('\n');
        bad = 1;
    }
    let ok = 0;
    let tp = 0;
    let tc = 0;
    let o = 0;
    while o < n_ops && o < MAX_OPS fuel MAX_OPS {
        t0d_p(0);
        put_src(op_s[o], op_e[o]);
        let w = t0_op(o);
        if w == 0 {
            if ok < MAX_OPS {
                ok = ok + 1;
            }
            t0d_p(1);
            put_num(t0_paths);
            t0d_p(2);
            put_num(t0_cases);
            t0d_p(3);
            if tp < T0_BIG && t0_paths < T0_BIG {
                tp = tp + t0_paths;
            }
            if tc < T0_BIG && t0_cases < T0_BIG {
                tc = tc + t0_cases;
            }
        } else {
            bad = 1;
            t0d_p(4);
            t0_msg(w);
            if w == W0_TOKEN || w == W0_LOOP || w == W0_ADDR || w == W0_DEEP {
                t0d_p(5);
                put_num(t0_pline);
            }
            if w == W0_OUTCOME || w == W0_CELL {
                t0d_p(6);
                put_num(t0_dpath);
            }
            if w == W0_OUTCOME {
                t0d_p(7);
                t0d_out(t0_dm);
                t0d_p(8);
                t0d_out(t0_ds);
            }
            let ds = t0_dst;
            if w == W0_CELL && ds < MAX_STATES {
                t0d_p(12);
                put_src(st_s[ds], st_e[ds]);
            }
        }
        put('\n');
        if w == W0_OUTCOME || w == W0_CELL {
            t0_plog();
        }
        o = o + 1;
    }
    t0d_p(0);
    put_num(ok);
    put('/');
    put_num(n_ops);
    t0d_p(19);
    put_num(tp);
    t0d_p(2);
    put_num(tc);
    t0d_p(3);
    put('\n');
    flush();
    if bad != 0 || ok != n_ops {
        exit(1);
    }
    return 0;
}
@kinds("a test or tool driver: compares its W0_ kinds as numbers");
