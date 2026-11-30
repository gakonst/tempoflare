// tl-exec differential comparator (dumps from drivers/statedump.tl and
// oracle/evm-ref, format in dump.tl):
//   { cat tl.dump; echo ====; cat ref.dump; } | diff [logs] [all]
// Walks both dumps case by case and prints the first divergent line of each
// divergent case:
//   DIFF <class> <case label> | tl: <line> | ref: <line>
// then "CLASS <name> <n>" per class and "CASES <n> SAME <n> DIFF <n>".
// Tempo forks (labels whose first word is Genesis or T<n>) count under
// tempo-<class>: tl0 has no Tempo semantics yet. "logs"/"log" lines are
// skipped unless argv has "logs"; pcvec enables it to compare receipt
// survivors, including fee logs. With "all", every divergent line is printed
// (still one count per case).

var df_names: [u8; 512] = "validity|status|gas|accounts|nonce|balance|code|storage|logs|unsupported|shape|tempo-validity|tempo-status|tempo-gas|tempo-accounts|tempo-nonce|tempo-balance|tempo-code|tempo-storage|tempo-logs|tempo-unsupported|tempo-shape|";
const DC_VALIDITY = 0;
const DC_STATUS = 1;
const DC_GAS = 2;
const DC_ACCOUNTS = 3;
const DC_NONCE = 4;
const DC_BALANCE = 5;
const DC_CODE = 6;
const DC_STORAGE = 7;
const DC_LOGS = 8;
const DC_UNSUPPORTED = 9;
const DC_SHAPE = 10;
const DC_N = 11;
const DF_MAXL = 8388608;      // lines per side

var df_count: [u64; 32];
var df_logs: u64;
var df_all: u64;
// line tables (DF_MAXL entries each): start offsets into j_in and lengths
var df_a: u64;
var df_al: u64;
var df_na: u64;
var df_b: u64;
var df_bl: u64;
var df_nb: u64;
const DF_TBYTES = 67108864;   // 8 * DF_MAXL: one line table

// The line tables as spans for the checker.
@span(return, DF_TBYTES) fn df_ga() -> u64 {
    if df_a == 0 { rt_fatal(SPAN_BAD); return 0; }
    return df_a;
}
@span(return, DF_TBYTES) fn df_gal() -> u64 {
    if df_al == 0 { rt_fatal(SPAN_BAD); return 0; }
    return df_al;
}
@span(return, DF_TBYTES) fn df_gb() -> u64 {
    if df_b == 0 { rt_fatal(SPAN_BAD); return 0; }
    return df_b;
}
@span(return, DF_TBYTES) fn df_gbl() -> u64 {
    if df_bl == 0 { rt_fatal(SPAN_BAD); return 0; }
    return df_bl;
}


fn df_name(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 512 fuel 600 {
        let c = df_names[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            n = wadd(n, 1);
        } else if n == k {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

// Byte o of the input (0 past its buffer).
fn df_c(o: u64) -> u64 {
    if o < JS_CAP {
        return span_ld8(j_ib(), JS_CAP, o);
    }
    return 0;
}

fn df_put_line(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < J_STEPS fuel J_STEPS {
        put(df_c(wadd(p, i)));
        i = i + 1;
    }
    return 0;
}

// Lines of [p, e) into (starts, lens); returns the count.
fn df_lines(p: u64, e: u64, st: u64, ln: u64) -> u64 {
    let n = 0;
    let s = p;
    while s < e && n < DF_MAXL fuel DF_MAXL {
        let q = s;
        while q < e && q < J_STEPS && df_c(q) != '\n' fuel J_STEPS {
            q = q + 1;
        }
        span_st64(st, DF_MAXL, n, s);
        span_st64(ln, DF_MAXL, n, wsub(q, s));
        n = n + 1;
        s = wadd(q, 1);
    }
    return n;
}

fn df_starts(p: u64, n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    // 1 when the line starts with the given bytes (0 ends the pattern)
    if a != 0 && (n < 1 || df_c(p) != a) { return 0; }
    if b != 0 && (n < 2 || df_c(wadd(p, 1)) != b) { return 0; }
    if c != 0 && (n < 3 || df_c(wadd(p, 2)) != c) { return 0; }
    if d != 0 && (n < 4 || df_c(wadd(p, 3)) != d) { return 0; }
    return 1;
}

fn df_skip(p: u64, n: u64) -> u64 {
    if df_logs {
        return 0;
    }
    return df_starts(p, n, 'l', 'o', 'g', 0);
}

fn df_eq(p: u64, pn: u64, q: u64, qn: u64) -> u64 {
    if pn != qn {
        return 0;
    }
    let i = 0;
    while i < pn && i < J_STEPS fuel J_STEPS {
        if df_c(wadd(p, i)) != df_c(wadd(q, i)) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Start of space-separated field f of a line (n when absent); length in df_fl.
var df_fl: u64;
fn df_field(p: u64, n: u64, f: u64) -> u64 {
    let i = 0;
    let k = 0;
    while i < n && k < J_STEPS fuel J_STEPS {
        let s = i;
        let j = i;
        while j < n && j < J_STEPS && df_c(wadd(p, j)) != ' ' fuel J_STEPS {
            j = j + 1;
        }
        if k == f {
            df_fl = wsub(j, s);
            return s;
        }
        k = k + 1;
        i = wadd(j, 1);
    }
    df_fl = 0;
    return n;
}

fn df_field_eq(p: u64, pn: u64, q: u64, qn: u64, f: u64) -> u64 {
    let a = df_field(p, pn, f);
    let al = df_fl;
    let b = df_field(q, qn, f);
    return df_eq(wadd(p, a), al, wadd(q, b), df_fl);
}

// Class of a divergence between line p (tl) and line q (reference).
fn df_class(p: u64, pn: u64, q: u64, qn: u64) -> u64 {
    if df_starts(p, pn, 'u', 'n', 's', 0) {
        return DC_UNSUPPORTED;
    }
    let pi = df_starts(p, pn, 'i', 'n', 'v', 0);
    let qi = df_starts(q, qn, 'i', 'n', 'v', 0);
    if pi != qi {
        return DC_VALIDITY;
    }
    if df_starts(p, pn, 's', 't', 'a', 0) && df_starts(q, qn, 's', 't', 'a', 0) {
        return DC_STATUS;
    }
    if df_starts(p, pn, 'g', 'a', 's', 0) && df_starts(q, qn, 'g', 'a', 's', 0) {
        return DC_GAS;
    }
    if df_starts(p, pn, 'l', 'o', 'g', 0) || df_starts(q, qn, 'l', 'o', 'g', 0) {
        return DC_LOGS;
    }
    let pa = df_starts(p, pn, 'a', 'c', 'c', 0);
    let qa = df_starts(q, qn, 'a', 'c', 'c', 0);
    if pa && qa {
        if !df_field_eq(p, pn, q, qn, 1) {
            return DC_ACCOUNTS;
        }
        if !df_field_eq(p, pn, q, qn, 2) {
            return DC_NONCE;
        }
        if !df_field_eq(p, pn, q, qn, 3) {
            return DC_BALANCE;
        }
        return DC_CODE;
    }
    let ps = df_starts(p, pn, 's', 'l', 'o', 0);
    let qs = df_starts(q, qn, 's', 'l', 'o', 0);
    if ps || qs {
        if (ps && qa) || (qs && pa) {
            return DC_STORAGE;     // a slot one side lacks before the next account
        }
        if ps && qs {
            if !df_field_eq(p, pn, q, qn, 1) {
                return DC_ACCOUNTS;
            }
            return DC_STORAGE;
        }
        return DC_STORAGE;
    }
    if pa || qa {
        return DC_ACCOUNTS;        // an account one side lacks (other side at "end")
    }
    return DC_SHAPE;
}

// 1 when the case label (line after "case ") names a Tempo fork.
fn df_tempo(p: u64, n: u64) -> u64 {
    if n < 6 {
        return 0;
    }
    let c = df_c(wadd(p, 5));
    if c == 'G' {
        return 1;
    }
    let d = df_c(wadd(p, 6));
    return c == 'T' && n > 6 && d >= '0' && d <= '9';
}

fn df_report(cls: u64, label: u64, ll: u64, p: u64, pn: u64, q: u64, qn: u64) -> u64 {
    put_s('D', 'I', 'F', 'F');
    put(' ');
    df_name(cls);
    put(' ');
    df_put_line(wadd(label, 5), wsub(ll, 5));
    put_s(' ', '|', ' ', 't');
    put_s('l', ':', ' ', 0);
    df_put_line(p, pn);
    put_s(' ', '|', ' ', 'r');
    put_s('e', 'f', ':', ' ');
    df_put_line(q, qn);
    put('\n');
    return 0;
}

fn df_ln(t: u64, i: u64) -> u64 {
    if i < DF_MAXL {
        return span_ld64(t, DF_MAXL, i);
    }
    return 0;
}

// Line index of the next "case" line at or after i (n when none).
fn df_next_case(st: u64, ln: u64, n: u64, i: u64) -> u64 {
    while i < n && i < DF_MAXL fuel DF_MAXL {
        if df_starts(df_ln(st, i), df_ln(ln, i), 'c', 'a', 's', 'e') {
            return i;
        }
        i = i + 1;
    }
    return n;
}

fn main() -> u64 {
    exec_init();
    j_init();
    let ai = 1;
    while ai < argc() && ai < 8 fuel 8 {
        let n = st_argv_raw(ai);     // into st_arg (statetest.tl)
        if n == 4 && st_arg[0] == 'l' && st_arg[1] == 'o' && st_arg[2] == 'g' && st_arg[3] == 's' {
            df_logs = 1;
        }
        if n == 3 && st_arg[0] == 'a' && st_arg[1] == 'l' && st_arg[2] == 'l' {
            df_all = 1;
        }
        ai = ai + 1;
    }
    j_read_stdin();
    // split at the "====" line
    // offsets into j_in
    let p = 0;
    let e = j_n;
    let sep = e;
    let s = p;
    while s < e fuel J_STEPS {
        if (s == p || df_c(wsub(s, 1)) == '\n') && wadd(s, 4) <= e && df_c(s) == '=' && df_c(wadd(s, 1)) == '=' && df_c(wadd(s, 2)) == '=' && df_c(wadd(s, 3)) == '=' {
            sep = s;
            break;
        }
        s = s + 1;
    }
    let bstart = sep;
    while bstart < e && df_c(bstart) != '\n' fuel J_STEPS {
        bstart = bstart + 1;
    }
    if bstart < e {
        bstart = bstart + 1;
    }
    df_a = rt_alloc(8 * DF_MAXL);
    df_al = rt_alloc(8 * DF_MAXL);
    df_b = rt_alloc(8 * DF_MAXL);
    df_bl = rt_alloc(8 * DF_MAXL);
    df_na = df_lines(p, sep, df_ga(), df_gal());
    df_nb = df_lines(bstart, e, df_gb(), df_gbl());
    let cases = 0;
    let same = 0;
    let ndiff = 0;
    let i = df_next_case(df_ga(), df_gal(), df_na, 0);
    let j = df_next_case(df_gb(), df_gbl(), df_nb, 0);
    let nc = 0;
    while (i < df_na || j < df_nb) && nc < DF_MAXL fuel DF_MAXL {
        nc = nc + 1;
        let label = 0;
        let ll = 0;
        if i < df_na {
            label = df_ln(df_ga(), i);
            ll = df_ln(df_gal(), i);
        } else {
            label = df_ln(df_gb(), j);
            ll = df_ln(df_gbl(), j);
        }
        let ie = df_next_case(df_ga(), df_gal(), df_na, wadd(i, 1));
        let je = df_next_case(df_gb(), df_gbl(), df_nb, wadd(j, 1));
        cases = wadd(cases, 1);
        let tempo = 0;
        if df_tempo(label, ll) != 0 {
            tempo = DC_N;
        }
        let x = i;
        let y = j;
        let found = 0;
        let nl = 0;
        while (x < ie || y < je) && (found == 0 || df_all) && nl < DF_MAXL fuel DF_MAXL {
            nl = nl + 1;
            while x < ie && x < DF_MAXL && df_skip(df_ln(df_ga(), x), df_ln(df_gal(), x)) fuel DF_MAXL {
                x = x + 1;
            }
            while y < je && y < DF_MAXL && df_skip(df_ln(df_gb(), y), df_ln(df_gbl(), y)) fuel DF_MAXL {
                y = y + 1;
            }
            let lp = 0;
            let pn = 0;
            let lq = 0;
            let qn = 0;
            if x < ie {
                lp = df_ln(df_ga(), x);
                pn = df_ln(df_gal(), x);
            }
            if y < je {
                lq = df_ln(df_gb(), y);
                qn = df_ln(df_gbl(), y);
            }
            if x >= ie && y >= je {
                break;
            }
            let step = 3;
            if !df_eq(lp, pn, lq, qn) {
                let cls = df_class(lp, pn, lq, qn) % DC_N;
                let ci = cls;
                if tempo != 0 {
                    ci = cls + DC_N;
                }
                if found == 0 && ci < 32 {
                    df_count[ci] = wadd(df_count[ci], 1);
                }
                found = 1;
                df_report(ci, label, ll, lp, pn, lq, qn);
                if cls == DC_UNSUPPORTED || cls == DC_VALIDITY || cls == DC_SHAPE {
                    break;
                }
                // resynchronize on account/slot order: advance the smaller line
                // (step: 1 advances x, 2 advances y, 3 both)
                let pa = df_starts(lp, pn, 'a', 'c', 'c', 0) || df_starts(lp, pn, 's', 'l', 'o', 0);
                let qa = df_starts(lq, qn, 'a', 'c', 'c', 0) || df_starts(lq, qn, 's', 'l', 'o', 0);
                if pa && qa && !df_field_eq(lp, pn, lq, qn, 1) {
                    let fa = df_field(lp, pn, 1);
                    let fal = df_fl;
                    let fb = df_field(lq, qn, 1);
                    let k = 0;
                    let lt = 0;
                    while k < fal && k < df_fl && k < 64 fuel 64 {
                        let ca = df_c(wadd(wadd(lp, fa), k));
                        let cb = df_c(wadd(wadd(lq, fb), k));
                        if ca != cb {
                            lt = ca < cb;
                            break;
                        }
                        k = k + 1;
                    }
                    if lt {
                        step = 1;
                    } else {
                        step = 2;
                    }
                } else if pa && !qa {
                    step = 1;
                } else if qa && !pa {
                    step = 2;
                }
            }
            if step != 2 {
                x = wadd(x, 1);
            }
            if step != 1 {
                y = wadd(y, 1);
            }
        }
        if found {
            ndiff = wadd(ndiff, 1);
        } else {
            same = wadd(same, 1);
        }
        // a case missing on one side: the labels differ
        if i < df_na && j < df_nb && !df_eq(df_ln(df_ga(), i), df_ln(df_gal(), i), df_ln(df_gb(), j), df_ln(df_gbl(), j)) {
            put_s('M', 'I', 'S', 'M');
            put_s('A', 'T', 'C', 'H');
            put(' ');
            df_put_line(df_ln(df_ga(), i), df_ln(df_gal(), i));
            put_s(' ', '|', ' ', 0);
            df_put_line(df_ln(df_gb(), j), df_ln(df_gbl(), j));
            put('\n');
            flush();
            return 1;
        }
        i = ie;
        j = je;
    }
    let k = 0;
    while k < 2 * DC_N && k < 32 fuel 64 {
        if df_count[k] != 0 {
            put_s('C', 'L', 'A', 'S');
            put_s('S', ' ', 0, 0);
            df_name(k);
            put(' ');
            put_num(df_count[k]);
            put('\n');
        }
        k = k + 1;
    }
    put_s('C', 'A', 'S', 'E');
    put_s('S', ' ', 0, 0);
    put_num(cases);
    put_s(' ', 'S', 'A', 'M');
    put_s('E', ' ', 0, 0);
    put_num(same);
    put_s(' ', 'D', 'I', 'F');
    put_s('F', ' ', 0, 0);
    put_num(ndiff);
    put('\n');
    flush();
    return 0;
}
@kinds("a test or tool driver: compares its DC_ kinds as numbers");
