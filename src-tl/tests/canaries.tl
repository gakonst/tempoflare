// The canary runner (built from rt.tl sys.tl u256.tl lex.tl parse.tl num.tl
// prover.tl check.tl tests/lib/canary_table.tl tests/canaries.tl): checks
// examples/tip20_core.tl (its path is argv[1]) and every mutation of it in
// tests/lib/canary_table.tl with check.tl, each program in a forked child whose
// canonical output ("diag <kind> <line> <op>|<invariant>|<aliasing>|<path>"
// lines, then "stats ...", or "error <kind> <line>") the parent parses.
// The pass rules are tests/canaries.rs's and tests/canaries_more.rs's:
//
// - the base is accepted with stats 6 12 17 283 (its ensures, modifies and
//   completes clauses add 214 obligations to the 69 of the frozen run);
// - each find matches the base exactly once;
// - CANARIES: exactly one diagnostic, with kind, op and invariant equal and
//   the alias case containing the expected substring;
// - MORE_CANARIES: the first diagnostic of the op matches the same way, or
//   matches the record's alternate kind and invariant (a narrowed require
//   that the op's completes clause rejects before the underflow it causes);
// - BLIND_SPOTS: the frozen run's blind spots (bugs no invariant sees),
//   now rejected by the ops' ensures and modifies clauses (a diagnostic);
// - ill-formed programs: a parse error of the given kind, or for genesis
//   exactly one diagnostic of that kind.
//
// It prints one summary line per group and exits 1 if anything failed.

const CN_OUT_CAP = 1048576;

// The buffers the runner reads by (buffer, offset): the child's output,
// the record being run (canary_table.tl's cn_rec), the base program, the
// literals and the pinned stats.
const CB_OUT = 0;
const CB_REC = 1;
const CB_BASE = 2;
const CB_LIT = 3;
const CB_STATS = 4;

var cn_bb: [u8; 16777216];
@range(MAX_SRC) var cn_nbase: u64;
var cn_ob: [u8; 1048576];
var cn_nbuf: u64;
var cn_code: u64;
var cn_failed: u64;

var cn_lit: [u8; 128] = "diag error stats FAIL ";
var cn_l_stats: [u8; 32] = "6 12 17 283";

// Byte i of buffer w, or 256 past its end.
fn cn_at(w: u64, i: u64) -> u64 {
    if w == CB_OUT {
        if i < CN_OUT_CAP {
            return cn_ob[i];
        }
        return 256;
    }
    if w == CB_REC {
        if i < CN_REC {
            return cn_rec[i];
        }
        return 256;
    }
    if w == CB_BASE {
        if i < MAX_SRC {
            return cn_bb[i];
        }
        return 256;
    }
    if w == CB_LIT {
        if i < 128 {
            return cn_lit[i];
        }
        return 256;
    }
    if i < 32 {
        return cn_l_stats[i];
    }
    return 256;
}

// Text helpers over NUL-terminated fields of the record and (buffer,
// offset, length) runs.
fn cn_rlen(off: u64) -> u64 {
    let n = 0;
    let j = off;
    while n < CN_REC && j < CN_REC && cn_rec[j] != 0 fuel CN_REC {
        j = j + 1;
        n = n + 1;
    }
    return n;
}

// Field k of the record (fields are NUL-terminated, back to back): its
// offset.
fn cn_field(k: u64) -> u64 {
    let p = 0;
    let i = 0;
    while i < k && i < 16 fuel 16 {
        let n = cn_rlen(p);
        if n >= CN_REC || p >= CN_REC - n {
            return CN_REC;
        }
        p = p + n + 1;
        i = i + 1;
    }
    return p;
}

fn cn_eq(wa: u64, a: u64, an: u64, wb: u64, b: u64, bn: u64) -> u64 {
    if an != bn {
        return 0;
    }
    let i = 0;
    while i < an && i < MAX_SRC fuel MAX_SRC {
        let x = cn_at(wa, wadd(a, i));
        if x == 256 || x != cn_at(wb, wadd(b, i)) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Where b (bn bytes of buffer wb) occurs in a (an bytes of wa) at or after
// from, or U64_ALL.
fn cn_find(wa: u64, a: u64, an: u64, from: u64, wb: u64, b: u64, bn: u64) -> u64 {
    if bn > an || an > MAX_SRC {
        return U64_ALL;
    }
    let lim = an - bn;
    let i = from;
    let c = 0;
    while i <= lim && c <= MAX_SRC fuel 16777217 {
        if cn_eq(wa, wadd(a, i), bn, wb, b, bn) == 1 {
            return i;
        }
        i = i + 1;
        c = c + 1;
    }
    return U64_ALL;
}

// The NUL-terminated string in the n bytes at p (a global message).
@span(p, n) fn cn_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 128 && load8(p + i) != 0 fuel 128 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

// Field at offset off of the record.
fn cn_puts_rec(off: u64) -> u64 {
    let j = off;
    let n = 0;
    while n < CN_REC && j < CN_REC && cn_rec[j] != 0 fuel CN_REC {
        put(cn_rec[j]);
        j = j + 1;
        n = n + 1;
    }
    return 0;
}

// Put the n bytes of buffer w at off.
fn cn_putb(w: u64, off: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < CN_OUT_CAP fuel CN_OUT_CAP {
        put(cn_at(w, wadd(off, i)) & 255);
        i = i + 1;
    }
    return 0;
}

// Put the bytes of cn_lit[s..s+n].
fn cn_putl(s: u64, n: u64) -> u64 {
    cn_putb(CB_LIT, s, n);
    return 0;
}

// Copy n bytes of buffer w at off into rt.tl's src buffer at offset at.
fn cn_to_src(at: u64, w: u64, off: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < MAX_SRC fuel MAX_SRC {
        let d = wadd(at, i);
        if d < MAX_SRC {
            src[d] = cn_at(w, wadd(off, i)) & 255;
        }
        i = i + 1;
    }
    return 0;
}

// The checked child: check.tl over src[0..len], its canonical output on
// stdout (the parent's pipe), then exit.
fn cn_child() -> ! {
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    check();
    flush();
    exit(0);
    return 0;
}

// Check src[0..len] with check.tl in a forked child; its output lands in
// cn_ob/cn_nbuf and its exit code in cn_code.
fn cn_run() -> u64 {
    let pid = sys_fork_capture();
    if pid == 0 {
        cn_child();
    }
    cn_nbuf = sys_collect(bufaddr(cn_ob), CN_OUT_CAP);
    cn_code = sys_wait(pid);
    return 0;
}

var cn_msg_once: [u8; 64] = "must match the base exactly once";
var cn_msg_parse: [u8; 64] = "does not check (exit or parse error):";
var cn_msg_want: [u8; 64] = "expected ";
var cn_msg_got: [u8; 64] = ", got:";
var cn_msg_none: [u8; 64] = "no diagnostic in op ";
var cn_msg_accept: [u8; 64] = "expected a diagnostic from the op specs";

// Load base with find replaced by replace (the record's fields 1 and 2)
// into src; 1 (and a FAIL line) unless find occurs exactly once.
fn cn_mutate() -> u64 {
    let find = cn_field(1);
    let fl = cn_rlen(find);
    let rep = cn_field(2);
    let rl = cn_rlen(rep);
    let at = cn_find(CB_BASE, 0, cn_nbase, 0, CB_REC, find, fl);
    let again = U64_ALL;
    if at != U64_ALL {
        again = cn_find(CB_BASE, 0, cn_nbase, at + 1, CB_REC, find, fl);
    }
    // (a match lies inside the base: at + fl <= cn_nbase)
    let rest = 0;
    if at <= cn_nbase {
        rest = cn_nbase - at;
    }
    if at == U64_ALL || again != U64_ALL || at > cn_nbase || fl > rest {
        cn_fail_head();
        cn_puts(bufaddr(cn_msg_once), 64);
        put('\n');
        return 1;
    }
    cn_to_src(0, CB_BASE, 0, at);
    cn_to_src(at, CB_REC, rep, rl);
    cn_to_src(at + rl, CB_BASE, at + fl, rest - fl);
    let nl = wadd(wsub(cn_nbase, fl), rl);
    if nl > MAX_SRC {
        fail(K_LIMIT, 0);
        return 1;
    }
    len = nl;
    return 0;
}

fn cn_fail_head() -> u64 {
    cn_failed = wadd(cn_failed, 1);
    cn_putl(17, 5);
    put('\'');
    cn_puts_rec(0);
    put('\'');
    put(':');
    put(' ');
    return 0;
}

// The captured output, indented, after a FAIL line.
fn cn_dump() -> u64 {
    let i = 0;
    let bol = 1;
    while i < cn_nbuf && i < CN_OUT_CAP fuel CN_OUT_CAP {
        if bol == 1 {
            put(' ');
            put(' ');
        }
        let c = cn_ob[i];
        put(c);
        bol = c == '\n';
        i = i + 1;
    }
    return 0;
}

// Diagnostic lines in cn_ob: cn_dl_s[i]..cn_dl_e[i] (after "diag ", before
// the newline), and their fields.
var cn_dl_s: [u64; 4096];
var cn_dl_e: [u64; 4096];
var cn_ndiag: u64;
var cn_stats_s: u64;
var cn_stats_e: u64;

// 1 when the captured run exited 0 and its output parsed into diag lines
// and one final stats line.
fn cn_parse_out() -> u64 {
    cn_ndiag = 0;
    cn_stats_s = 0;
    cn_stats_e = 0;
    if cn_code != 0 {
        return 0;
    }
    let i = 0;
    let it = 0;
    while i < cn_nbuf && i < CN_OUT_CAP && it < CN_OUT_CAP fuel CN_OUT_CAP {
        it = it + 1;
        let e = i;
        let ln = 0;
        while e < cn_nbuf && e < CN_OUT_CAP && cn_ob[e] != '\n' fuel CN_OUT_CAP {
            e = e + 1;
            ln = ln + 1;
        }
        if ln >= 5 && cn_eq(CB_OUT, i, 5, CB_LIT, 0, 5) == 1 {
            if cn_ndiag >= 4096 {
                return 0;
            }
            cn_dl_s[cn_ndiag] = i + 5;
            cn_dl_e[cn_ndiag] = e;
            cn_ndiag = cn_ndiag + 1;
        } else if ln >= 6 && cn_eq(CB_OUT, i, 6, CB_LIT, 11, 6) == 1 {
            cn_stats_s = i + 6;
            cn_stats_e = e;
        } else {
            return 0;
        }
        i = e + 1;
    }
    return cn_stats_e != 0;
}

// Field f of diagnostic d: 0 kind, 1 line, 2 op, 3 invariant, 4 aliasing,
// 5 path; its offset in cn_ob in cn_fs, the length returned.
var cn_fs: u64;
fn cn_dfield(d: u64, f: u64) -> u64 {
    cn_fs = 0;
    if d >= 4096 {
        return 0;
    }
    let p = cn_dl_s[d];
    let e = cn_dl_e[d];
    let k = 0;
    while k < f && k < 8 fuel 8 {
        let sep = ' ';
        if k >= 2 {
            sep = '|';
        }
        while p < e && p < CN_OUT_CAP && cn_ob[p] != sep fuel CN_OUT_CAP {
            p = p + 1;
        }
        p = wadd(p, 1);
        k = k + 1;
    }
    let q = p;
    let n = 0;
    let sep = ' ';
    if f >= 2 {
        sep = '|';
    }
    if f == 5 {
        sep = '\n';
    }
    while q < e && q < CN_OUT_CAP && cn_ob[q] != sep fuel CN_OUT_CAP {
        q = q + 1;
        n = n + 1;
    }
    cn_fs = p;
    return n;
}

// 1 when diagnostic d has the record's kind (field 3), op (4), invariant
// (5) and an alias case containing field 6; or, for a record with an
// alternate (fields 7 and 8, MORE_CANARIES only), kind field 7 and
// invariant field 8 with the same op and alias case.
fn cn_matches(d: u64) -> u64 {
    if cn_matches_kind(d, cn_field(3), cn_field(5)) {
        return 1;
    }
    let ak = cn_field(7);
    if cn_rlen(ak) == 0 {
        return 0;
    }
    return cn_matches_kind(d, ak, cn_field(8));
}

// 1 when diagnostic d has kind (record offset kf), the record's op (field
// 4), invariant (record offset vf) and an alias case containing field 6.
fn cn_matches_kind(d: u64, kf: u64, vf: u64) -> u64 {
    let n = cn_dfield(d, 0);
    if cn_eq(CB_OUT, cn_fs, n, CB_REC, kf, cn_rlen(kf)) == 0 {
        return 0;
    }
    let op = cn_field(4);
    n = cn_dfield(d, 2);
    if cn_eq(CB_OUT, cn_fs, n, CB_REC, op, cn_rlen(op)) == 0 {
        return 0;
    }
    n = cn_dfield(d, 3);
    if cn_eq(CB_OUT, cn_fs, n, CB_REC, vf, cn_rlen(vf)) == 0 {
        return 0;
    }
    let al = cn_field(6);
    n = cn_dfield(d, 4);
    return cn_find(CB_OUT, cn_fs, n, 0, CB_REC, al, cn_rlen(al)) != U64_ALL;
}

fn cn_want() -> u64 {
    cn_puts(bufaddr(cn_msg_want), 64);
    put('e');
    put('r');
    put('r');
    put('o');
    put('r');
    put('[');
    cn_puts_rec(cn_field(3));
    put(']');
    put(' ');
    cn_puts_rec(cn_field(4));
    put('|');
    cn_puts_rec(cn_field(5));
    put('|');
    put('*');
    cn_puts_rec(cn_field(6));
    put('*');
    cn_puts(bufaddr(cn_msg_got), 64);
    put('\n');
    cn_dump();
    return 0;
}

// Mutate and check; 1 when the run produced a parsed result.
fn cn_prepare() -> u64 {
    if cn_mutate() != 0 {
        return 0;
    }
    cn_run();
    if cn_parse_out() == 0 {
        cn_fail_head();
        cn_puts(bufaddr(cn_msg_parse), 64);
        put('\n');
        cn_dump();
        return 0;
    }
    return 1;
}

fn cn_print_diag(d: u64) -> u64 {
    put(' ');
    put(' ');
    cn_putl(0, 5);
    if d < 4096 {
        cn_putb(CB_OUT, cn_dl_s[d], wsub(cn_dl_e[d], cn_dl_s[d]));
    }
    put('\n');
    return 0;
}

var cn_l_canary: [u8; 32] = "canary rejected: ";
var cn_l_canaries: [u8; 32] = "canaries: ";
var cn_l_more: [u8; 32] = "more canaries: ";
var cn_l_expected: [u8; 64] = " rejected with the expected error";
var cn_l_blind: [u8; 32] = "blind spots: ";
var cn_l_spec: [u8; 32] = " caught by the op specs";
var cn_l_accepted: [u8; 32] = " accepted";
var cn_l_bad: [u8; 32] = "ill-formed programs: ";
var cn_l_bad_tail: [u8; 64] = " rejected with the expected kind";
var cn_l_base: [u8; 64] = "checker: tip20_core.tl accepted: ";
var cn_l_ops: [u8; 32] = " ops, ";
var cn_l_cases: [u8; 32] = " alias cases, ";
var cn_l_paths: [u8; 32] = " paths, ";
var cn_l_obl: [u8; 32] = " proof obligations";
var cn_l_usage: [u8; 64] = "usage: canaries examples/tip20_core.tl\n";

@span(label, ln, tail, tn) fn cn_count(label: u64, ln: u64, caught: u64, total: u64, tail: u64, tn: u64) -> u64 {
    cn_puts(label, ln);
    put_num(caught);
    put('/');
    put_num(total);
    cn_puts(tail, tn);
    put('\n');
    return 0;
}

// The base program: accepted with the pinned stats, printed as
// tests/canaries.rs prints them.
fn cn_base_check() -> u64 {
    cn_to_src(0, CB_BASE, 0, cn_nbase);
    let nb = cn_nbase;
    len = nb;
    cn_run();
    let ok = cn_parse_out();
    if ok == 1 && cn_ndiag != 0 {
        ok = 0;
    }
    if ok == 1 {
        let n = wsub(cn_stats_e, cn_stats_s);
        let wl = 0;
        while wl < 32 && cn_l_stats[wl] != 0 fuel 32 {
            wl = wl + 1;
        }
        if cn_eq(CB_OUT, cn_stats_s, n, CB_STATS, 0, wl) == 0 {
            ok = 0;
        }
    }
    if ok == 0 {
        cn_failed = wadd(cn_failed, 1);
        cn_putl(17, 5);
        cn_puts(bufaddr(cn_l_base), 64);
        cn_puts(bufaddr(cn_msg_want), 64);
        cn_puts(bufaddr(cn_l_stats), 32);
        cn_puts(bufaddr(cn_msg_got), 64);
        put('\n');
        cn_dump();
        return 1;
    }
    // stats a b c d -> "a ops, b alias cases, c paths, d proof obligations"
    cn_puts(bufaddr(cn_l_base), 64);
    let p = cn_stats_s;
    let e = cn_stats_e;
    let k = 0;
    while k < 4 fuel 4 {
        let c = 0;
        while c < 64 && p < e && p < CN_OUT_CAP && cn_ob[p] != ' ' fuel 64 {
            put(cn_ob[p]);
            p = p + 1;
            c = c + 1;
        }
        p = wadd(p, 1);
        if k == 0 {
            cn_puts(bufaddr(cn_l_ops), 32);
        } else if k == 1 {
            cn_puts(bufaddr(cn_l_cases), 32);
        } else if k == 2 {
            cn_puts(bufaddr(cn_l_paths), 32);
        } else {
            cn_puts(bufaddr(cn_l_obl), 32);
        }
        k = k + 1;
    }
    put('\n');
    return 0;
}

fn cn_canaries() -> u64 {
    let caught = 0;
    let i = 0;
    while i < 4096 && cn_canary(i) != 0 fuel 4096 {
        i = i + 1;
        if cn_prepare() == 0 {
            continue;
        }
        if cn_ndiag != 1 || cn_matches(0) == 0 {
            cn_fail_head();
            cn_want();
            continue;
        }
        cn_puts(bufaddr(cn_l_canary), 32);
        cn_puts_rec(0);
        put('\n');
        cn_print_diag(0);
        caught = wadd(caught, 1);
    }
    cn_count(bufaddr(cn_l_canaries), 32, caught, i, bufaddr(cn_l_expected), 64);
    return 0;
}

fn cn_more_canaries() -> u64 {
    let caught = 0;
    let i = 0;
    while i < 4096 && cn_more(i) != 0 fuel 4096 {
        i = i + 1;
        if cn_prepare() == 0 {
            continue;
        }
        let op = cn_field(4);
        let d = 0;
        let hit = U64_ALL;
        while d < cn_ndiag && d < 4096 fuel 4096 {
            let n = cn_dfield(d, 2);
            if cn_eq(CB_OUT, cn_fs, n, CB_REC, op, cn_rlen(op)) == 1 {
                hit = d;
                break;
            }
            d = d + 1;
        }
        if hit == U64_ALL {
            cn_fail_head();
            cn_puts(bufaddr(cn_msg_none), 64);
            cn_puts_rec(op);
            cn_puts(bufaddr(cn_msg_got), 64);
            put('\n');
            cn_dump();
            continue;
        }
        if cn_matches(hit) == 0 {
            cn_fail_head();
            cn_want();
            continue;
        }
        caught = wadd(caught, 1);
    }
    cn_count(bufaddr(cn_l_more), 32, caught, i, bufaddr(cn_l_expected), 64);
    return 0;
}

fn cn_blind_spots() -> u64 {
    let ok = 0;
    let i = 0;
    while i < 4096 && cn_blind(i) != 0 fuel 4096 {
        i = i + 1;
        if cn_prepare() == 0 {
            continue;
        }
        if cn_ndiag == 0 {
            cn_fail_head();
            cn_puts(bufaddr(cn_msg_accept), 64);
            cn_puts(bufaddr(cn_msg_got), 64);
            put('\n');
            cn_dump();
            continue;
        }
        ok = wadd(ok, 1);
    }
    cn_count(bufaddr(cn_l_blind), 32, ok, i, bufaddr(cn_l_spec), 32);
    return 0;
}

// Ill-formed programs: record (source, kind).
fn cn_ill_formed() -> u64 {
    let ok = 0;
    let i = 0;
    while i < 4096 && cn_bad(i) != 0 fuel 4096 {
        i = i + 1;
        let sl = cn_rlen(0);
        let kind = cn_field(1);
        let kl = cn_rlen(kind);
        cn_to_src(0, CB_REC, 0, sl);
        len = sl;
        cn_run();
        let good = 0;
        if cn_parse_out() == 1 {
            // Checked: exactly one diagnostic of the kind (genesis).
            if cn_ndiag == 1 {
                let n = cn_dfield(0, 0);
                good = cn_eq(CB_OUT, cn_fs, n, CB_REC, kind, kl);
            }
        } else if cn_code == 1 && cn_nbuf > 6 && cn_eq(CB_OUT, 0, 6, CB_LIT, 5, 6) == 1 {
            // "error <kind> <line>"
            let e = 6;
            let c = 0;
            while c < 64 && e < cn_nbuf && e < CN_OUT_CAP && cn_ob[e] != ' ' fuel 64 {
                e = e + 1;
                c = c + 1;
            }
            good = cn_eq(CB_OUT, 6, c, CB_REC, kind, kl);
        }
        if good == 0 {
            cn_fail_head();
            cn_puts(bufaddr(cn_msg_want), 64);
            cn_puts_rec(kind);
            cn_puts(bufaddr(cn_msg_got), 64);
            put('\n');
            cn_dump();
            continue;
        }
        ok = wadd(ok, 1);
    }
    cn_count(bufaddr(cn_l_bad), 32, ok, i, bufaddr(cn_l_bad_tail), 64);
    return 0;
}

var cn_dflt_base: [u8; 32] = "examples/tip20_core.tl";

fn main() -> u64 {
    init_words();
    // No arguments (scripts/test.sh's hook runs from the repository root):
    // examples/tip20_core.tl.
    let path = bufaddr(cn_dflt_base);
    if argc() >= 2 {
        path = sys_argv(1);
    }
    if sys_load_src(path) != 0 {
        cn_puts(bufaddr(cn_l_usage), 64);
        flush();
        return 2;
    }
    let n = len;
    cn_nbase = n;
    let i = 0;
    while i < n fuel MAX_SRC {
        cn_bb[i] = src[i];
        i = i + 1;
    }
    cn_base_check();
    cn_canaries();
    cn_more_canaries();
    cn_blind_spots();
    cn_ill_formed();
    flush();
    if cn_failed != 0 {
        return 1;
    }
    return 0;
}
@kinds("a test or tool driver: compares its CB_ kinds as numbers");
