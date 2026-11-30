// The oracle's replay driver (built from rt.tl u256.tl lex.tl parse.tl
// num.tl prover.tl check.tl interp.tl sys.tl oracle/trc.tl, a native side,
// oracle/replay.tl and drivers/oracle_replay.tl; the native side is x86.tl
// errs.tl exec/word.tl node/pc_lg.tl, the program's gen0 module (prefix
// g0m) and oracle/native_g0.tl, or oracle/native_off.tl for none):
//
//   oracle_replay PROGRAM.tl TRACE.trc
//   oracle_replay --scan TRACE.trc
//
// parses PROGRAM with parse.tl (a parse error prints "error <kind> <line>"
// and exits 1), checks it with check.tl (its "stats" line is printed; any
// diagnostic exits 2), then replays TRACE through interp.tl (see
// oracle/replay.tl) and prints a "divergence ..." line per mismatch and the
// summary "replay: N ops, M matched, D divergences (C cells)". Exit status:
// 0 when every op matched, 1 on any divergence, 2 on a bad trace, a
// rejected program or a trace naming a state or extern the program lacks.
// With gen0's module linked, every op runs on two tl sides against the
// trace's reference: interp.tl and the module (oracle/native_g0.tl), which
// adds a "native: ..." summary line; the module must be PROGRAM's.
// --scan reads the trace's frames without a program and prints what it
// holds ("scan: N ops (ok, revert, error), ... over C cells").

// The number of "diag" lines in out[0..n_out] (check() writes to rt.tl's
// buffer; an accepted program's output is one stats line).
fn count_diags() -> u64 {
    let n = 0;
    let i = 0;
    let bol = 1;
    while i < n_out fuel OUT_CAP {
        if bol && i + 4 <= n_out && out[i] == 'd' && out[i + 1] == 'i' && out[i + 2] == 'a' && out[i + 3] == 'g' {
            n = wadd(n, 1);
        }
        bol = out[i] == '\n';
        i = i + 1;
    }
    return n;
}

fn main() -> u64 {
    if argc() != 3 {
        exit(2);
    }
    let prog = sys_argv(1);
    let trace = sys_argv(2);
    if sys_n > 0 && load8(prog) == '-' && load8(prog + 1) == '-' && load8(prog + 2) == 's' {
        scan(trace);
        flush();
        return 0;
    }
    if sys_load_src(prog) != 0 {
        rp_msg_read();
        tr_die(2);
    }
    init_words();
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    flush();
    check();
    if count_diags() != 0 || n_out == OUT_CAP {
        flush();
        exit(2);
    }
    interp_init();
    nat_init();
    rp_native = NAT_ON;
    if replay(trace) != 0 {
        flush();
        exit(1);
    }
    flush();
    return 0;
}
