// A random tl0 program generator with its own reference evaluator, for
// differential tests of tl0c (seed/tlc build0 and tlc built from source).
// Build after rt.tl. tg_program(seed) writes a well-typed tl0 program into
// tg_p[0..tg_pn] and what it must do into tg_o[0..tg_on] (its stdout) and
// tg_exit (its exit status: main's result, or 132 when it traps).
//
// Programs use globals (u64 scalars, a u64 array, a u8 array, an array of
// structs with a u64 and a u8 field), functions with parameters and up to
// TG_MAXL locals (more than tl0c's nine registers), nested if / else if /
// else, counted while loops with fuel, break, continue, early returns,
// every binary operator at every precedence level (parentheses only where
// precedence needs them, and some extra), && and || (short-circuit), !, the
// wrapping and bit intrinsics, adc/sbb with carry(), and calls to earlier
// functions (pure ones anywhere in an expression; ones that write globals
// or the carry only as a whole statement, so evaluation order is never in
// question). main prints each function's result for constant arguments,
// then every global, and returns a checksum.
//
// The AST is evaluated here as tl0 defines it: + - * trap on overflow, / %
// on a zero divisor, << >> rotl rotr sar on an amount over 63, an index past
// the array, a store over 255 to a u8, and a loop whose condition holds once
// more than its fuel. Each trap the evaluator meets is repaired in the AST
// (the op becomes its wrapping intrinsic, the divisor gets | 1, the amount
// & 63, the index & (len - 1) or % len, the byte & 255, the fuel its bound)
// and the program is evaluated again; one program in TG_KEEP keeps its first
// trap and must die with SIGILL after printing what came before it.
//
// tg_total_mode (set by the caller) marks every function @total, draws
// mostly trap-free forms (wrapping ops, masked divisors, amounts, indexes
// and bytes, fuel at least the bound) with some checked + - * / % << >>
// left in, and repairs nothing: for the safety checker, a program it
// accepts must never trap.
//
// tg_stress (set by the caller) pushes tl0c's limits instead, one kind per
// program (tg_skind): 0 if/else nested up to 12 deep, 1 expressions up to
// 15 deep, 2 function bodies of up to 63 statements, 3 dozens of block lets
// (register pressure); in every kind, half the constants sit at the u64,
// i64, u32 and i32 edges (or one off them).

const TG_NCAP = 65536;
const TG_PCAP = 4194304;
const TG_OCAP = 65536;
const TG_MAXF = 8;
const TG_MAXL = 20;
const TG_FRAME = 64;
const TG_BL0 = 20;
const TG_NONE = 99;
const TG_STEPS = 400000;
const TG_KEEP = 8;
// Node ids are below TG_NCAP: a mask by TG_NM is the identity on them.
const TG_NM = 65535;
// The depth budget of the recursive walks (generation, printing,
// evaluation): the runtime's call-depth trap (10000 frames) comes first.
const TG_DEP = 10000;

// Node kinds: expressions.
const E_NUM = 1;
const E_LOC = 2;
const E_GLB = 3;
const E_ARR = 4;
const E_BIN = 5;
const E_NOT = 6;
const E_IN2 = 7;
const E_IN1 = 8;
const E_CALL = 9;
const E_ARG = 10;
const E_KON = 11;
// Statements.
const S_SET = 20;
const S_IF = 21;
const S_LOOP = 22;
const S_BRK = 23;
const S_CONT = 24;
const S_RET = 25;
const S_ADC = 26;
const S_LET = 29;
const S_CALLS = 28;

// Binary operators (the first three share their numbers with the wrapping
// intrinsics they are repaired into).
const O_ADD = 1;
const O_SUB = 2;
const O_MUL = 3;
const O_DIV = 4;
const O_MOD = 5;
const O_AND = 6;
const O_OR = 7;
const O_XOR = 8;
const O_SHL = 9;
const O_SHR = 10;
const O_LT = 11;
const O_LE = 12;
const O_GT = 13;
const O_GE = 14;
const O_EQ = 15;
const O_NE = 16;
const O_LAND = 17;
const O_LOR = 18;
const O_N = 18;

// Intrinsics: two arguments, then one.
const I_WADD = 1;
const I_WSUB = 2;
const I_WMUL = 3;
const I_MULHI = 4;
const I_ROTL = 5;
const I_ROTR = 6;
const I_SAR = 7;
const I_SLT = 8;
const I_NEG = 9;
const I_NOTB = 10;

// Arrays: ga (u64, 8), gb (u8, 8), gs[].x (u64, 4), gs[].t (u8, 4), and
// gm (u64, 5 by 3), whose second index is field c (expressions) or e
// (statements).
const A_GA = 0;
const A_GB = 1;
const A_GSX = 2;
const A_GST = 3;
const A_GM = 4;
const TG_NA = 5;
const TG_NK = 4;
const TG_NG = 4;

// Text pieces of tg_txt.
const T_FN = 0;
const T_RET = 1;
const T_WHILE = 2;
const T_FUEL = 3;
const T_IF = 4;
const T_ELSE = 5;
const T_BREAK = 6;
const T_CONT = 7;
const T_LET = 8;
const T_U64 = 9;
const T_ARROW = 10;
const T_GA = 11;
const T_GB = 12;
const T_GS = 13;
const T_DX = 14;
const T_DT = 15;
const T_ADC = 16;
const T_SBB = 17;
const T_CARRY = 18;
const T_PRINT = 19;
const T_HEAD = 20;
const T_MAIN = 21;
const T_TOTAL = 22;
const T_IN0 = 23;
const T_GM = 33;
const T_CONST = 34;
const T_VAR = 35;
const T_RANGE = 36;
const T_PRE = 37;
const T_NT = 38;

var tg_txt: [u8; 1500] = "fn |return |while | fuel |if | else |break;|continue;|let |: u64|) -> u64 {|ga[|gb[|gs[|].x|].t|adc(|sbb(|carry();|print(|struct S { x: u64, t: u8, }\nvar ga: [u64; 8];\nvar gb: [u8; 8];\nvar gs: [S; 4];\nvar gm: [[u64; 3]; 5];\nvar obuf: [u8; 32];\nfn print(v: u64) -> u64 {\n    let n = 0;\n    let t = v;\n    while 1 fuel 21 {\n        n = n + 1;\n        t = t / 10;\n        if t == 0 { break; }\n    }\n    let i = n;\n    while i > 0 fuel 21 {\n        i = i - 1;\n        obuf[i] = '0' + v % 10;\n        v = v / 10;\n    }\n    obuf[n] = '\\n';\n    write(1, obuf, 0, n + 1);\n    return 0;\n}\n|fn main() -> u64 {\n|@total |wadd(|wsub(|wmul(|mulhi(|rotl(|rotr(|sar(|slt(|neg(|not(|gm[|const |var |@range(|@pre(v0 < |";
var tg_ts: [u64; 40];
// Decimal digits of tg_dec and tg_onum.
var tg_db: [u8; 20];
var tg_te: [u64; 40];
var tg_ready: u64;

// The AST: kind and fields a..e, next statement or argument in tg_x.
var tg_k: [u64; TG_NCAP];
var tg_a: [u64; TG_NCAP];
var tg_b: [u64; TG_NCAP];
var tg_c: [u64; TG_NCAP];
var tg_d: [u64; TG_NCAP];
var tg_e: [u64; TG_NCAP];
var tg_x: [u64; TG_NCAP];
var tg_par: [u8; TG_NCAP];
@capacity(TG_NCAP, fatal) var tg_n: u64;

// Functions: parameters, locals (parameters first, then lets, then loop
// counters), let initializers, body, return value, whether it writes
// globals or the carry (impure), and its call arguments in main.
@range(TG_MAXF) var tg_nf: u64;
var tg_fnp: [u64; TG_MAXF];
var tg_fnl: [u64; TG_MAXF];
var tg_fnlets: [u64; TG_MAXF];
var tg_fninit: [u64; 512];
// Names of each function's local slots ('v' or 'w' << 16 | number):
// slots below TG_BL0 are the function-level ones (v0, v1, ...), the rest
// lets inside blocks, which may shadow a visible name.
var tg_slnm: [u64; 512];
var tg_fnb: [u64; TG_MAXF];
var tg_fnr: [u64; TG_MAXF];
var tg_fnimp: [u64; TG_MAXF];
var tg_fntot: [u64; TG_MAXF];
var tg_marg: [u64; 64];

// Generation state.
var tg_rs: u64;
var tg_cf: u64;
@capacity(TG_MAXL, fatal) var tg_cl: u64;
@capacity(TG_MAXL, drop) var tg_ncnt: u64;
var tg_loopd: u64;
var tg_imp: u64;
var tg_size: u64;
var tg_total_mode: u64;
var tg_stress: u64;
var tg_skind: u64;
var tg_sdeep: u64;
// The locals visible where generation is (a stack of slots: a name means
// its last entry), which are loop counters (read only), the next block
// let slot and fresh name number, and the function being printed.
var tg_vis: [u64; 64];
@capacity(TG_FRAME, fatal) var tg_nvis: u64;
var tg_slcnt: [u64; 64];
@capacity(TG_FRAME, drop) var tg_nbl: u64;
var tg_nw: u64;
var tg_pf: u64;
// The program's consts K0.. and the deepest expression it draws.
var tg_kv: [u64; TG_NK];
// Total mode's contracts: @range(N) on global gK (N in tg_rng[K], 0 for
// none) and @pre(v0 < K) on function f (K in tg_pre[f]); tg_viol records
// that the evaluator saw one broken (a store over N, a call between
// functions with v0 >= K), which the checker must not have accepted.
var tg_rng: [u64; 4];
var tg_pre: [u64; TG_MAXF];
var tg_viol: u64;
// In total mode, one binary operator in tg_raw stays checked (0: none).
var tg_raw: u64;
var tg_maxd: u64;

// Output: the program and what it prints.
var tg_p: [u8; TG_PCAP];
// trusted: a byte cursor moved by variable lengths (fuzz_tlc.tl splices)
@capacity(TG_PCAP, trusted) var tg_pn: u64;
var tg_o: [u8; TG_OCAP];
@capacity(TG_OCAP, drop) var tg_on: u64;
var tg_exit: u64;

// Counts over a run.
var tg_repairs: u64;
var tg_kept: u64;
var tg_slow: u64;

// ---- random ----
fn tg_rnd() -> u64 {
    tg_rs = wadd(tg_rs, 0x9e3779b97f4a7c15);
    let z = tg_rs;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn tg_below(n: u64) -> u64 {
    return mulhi(tg_rnd(), n);
}

fn tg_ch(a: u64, b: u64) -> u64 {
    return tg_below(b) < a;
}

// An interesting u64: small, a power of two or one off, near the top, or any.
fn tg_val() -> u64 {
    if tg_stress != 0 && tg_ch(1, 2) {
        return tg_edge();
    }
    let r = tg_below(10);
    if r < 4 {
        return tg_below(10);
    }
    if r == 4 {
        return tg_below(300);
    }
    if r == 5 {
        let s = tg_below(64);
        let v = 1 << (s & 63);
        let d = tg_below(3);
        if d == 0 {
            return v;
        }
        if d == 1 {
            return wsub(v, 1);
        }
        return wadd(v, 1);
    }
    if r == 6 {
        return wsub(0, tg_below(4) + 1);
    }
    if r == 7 {
        return tg_below(4294967296);
    }
    return tg_rnd();
}

// A constant at an edge an x86 immediate or a u64 operation can get
// wrong: 2^63, 2^32, 2^31, 2^16, 2^8 or all ones, or their negations,
// plus or minus up to 2.
fn tg_edge() -> u64 {
    let r = tg_below(7);
    let v = 0;
    if r == 0 {
        v = 0x8000000000000000;
    } else if r == 1 {
        v = 0x100000000;
    } else if r == 2 {
        v = 0x80000000;
    } else if r == 3 {
        v = 0x10000;
    } else if r == 4 {
        v = 0x100;
    } else if r == 5 {
        v = 1 << (tg_below(64) & 63);
    }
    if tg_ch(1, 3) {
        v = wsub(0, v);
    }
    let d = tg_below(5);
    if d < 2 {
        return wsub(v, d + 1);
    }
    return wadd(v, d - 2);
}

// ---- text ----
fn tg_init() -> u64 {
    if tg_ready != 0 {
        return 0;
    }
    let i = 0;
    let k = 0;
    let st = 0;
    while i < 1500 && tg_txt[i] != 0 fuel 1500 {
        if tg_txt[i] == '|' {
            if k >= T_NT {
                exit(6);
            }
            tg_ts[k] = st;
            tg_te[k] = i;
            k = k + 1;
            st = i + 1;
        }
        i = i + 1;
    }
    if k != T_NT {
        exit(6);
    }
    tg_ready = 1;
    return 0;
}

fn tg_c1(c: u64) -> u64 {
    if tg_pn == TG_PCAP {
        exit(5);
    }
    tg_p[tg_pn] = c & 255;
    tg_pn = tg_pn + 1;
    return 0;
}

fn tg_w(t: u64) -> u64 {
    if t >= T_NT {
        exit(6);
    }
    let i = tg_ts[t];
    let e = tg_te[t];
    while i < e && i < 1500 fuel 1500 {
        tg_c1(tg_txt[i]);
        i = i + 1;
    }
    return 0;
}

// v's decimal digits into tg_db[20 - n..20]; returns n.
fn tg_digits(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        tg_db[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    return n;
}

fn tg_dec(v: u64) -> u64 {
    let n = tg_digits(v);
    if n > 20 {
        return 0;
    }
    let i = 20 - n;
    while i < 20 fuel 20 {
        tg_c1(tg_db[i]);
        i = i + 1;
    }
    return 0;
}

fn tg_hex(v: u64) -> u64 {
    tg_c1('0');
    tg_c1('x');
    let started = 0;
    let q = 0;
    while q < 16 fuel 16 {
        let s = 60 - 4 * q;
        let d = (v >> s) & 15;
        if d != 0 || started != 0 || s == 0 {
            started = 1;
            if d < 10 {
                tg_c1('0' + d);
            } else if tg_below(2) == 0 {
                tg_c1('a' + d - 10);
            } else {
                tg_c1('A' + d - 10);
            }
        }
        q = q + 1;
    }
    return 0;
}

fn tg_ind(d: u64) -> u64 {
    let i = 0;
    while i < d && i < 64 fuel 64 {
        tg_c1(' ');
        tg_c1(' ');
        tg_c1(' ');
        tg_c1(' ');
        i = i + 1;
    }
    return 0;
}

fn tg_name(c: u64, i: u64) -> u64 {
    tg_c1(c);
    tg_dec(i);
    return 0;
}

// The name of local slot s of the function being printed.
// The tg_slnm (and tg_fninit) index of slot s of function f.
fn tg_si(f: u64, s: u64) -> u64 {
    return (f & 7) * TG_FRAME + (s & 63);
}

fn tg_lname(s: u64) -> u64 {
    let nm = tg_slnm[tg_si(tg_pf, s)];
    tg_name(nm >> 16, nm & 65535);
    return 0;
}

fn tg_eq() -> u64 {
    tg_c1(' ');
    tg_c1('=');
    tg_c1(' ');
    return 0;
}

fn tg_o1(c: u64) -> u64 {
    if tg_on < TG_OCAP {
        tg_o[tg_on] = c;
        tg_on = tg_on + 1;
    }
    return 0;
}

fn tg_onum(v: u64) -> u64 {
    let n = tg_digits(v);
    if n > 20 {
        return 0;
    }
    let i = 20 - n;
    while i < 20 fuel 20 {
        tg_o1(tg_db[i]);
        i = i + 1;
    }
    tg_o1(10);
    return 0;
}

// ---- AST ----
fn tg_node(k: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    if tg_n == TG_NCAP {
        exit(5);
    }
    let i = tg_n;
    tg_n = tg_n + 1;
    tg_k[i] = k;
    tg_a[i] = a;
    tg_b[i] = b;
    tg_c[i] = c;
    tg_d[i] = d;
    tg_e[i] = 0;
    tg_x[i] = 0;
    tg_par[i] = 0;
    return i;
}

fn tg_alen(a: u64) -> u64 {
    if a < 2 {
        return 8;
    }
    if a == A_GM {
        return 5;
    }
    return 4;
}

// An index bound repair: & (len - 1) for a power of two, else % len.
fn tg_wrap(e: u64, len: u64) -> u64 {
    if (len & (len - 1)) == 0 && tg_ch(1, 2) {
        return tg_node(E_BIN, O_AND, e, tg_num(len - 1), 0);
    }
    return tg_node(E_BIN, O_MOD, e, tg_num(len), 0);
}

fn tg_num(v: u64) -> u64 {
    return tg_node(E_NUM, v, 0, 0, 0);
}

fn tg_push(slot: u64, name: u64, cnt: u64) -> u64 {
    if tg_nvis == TG_FRAME {
        exit(5);
    }
    tg_vis[tg_nvis] = slot;
    tg_nvis = tg_nvis + 1;
    tg_slcnt[slot & 63] = cnt;
    tg_slnm[tg_si(tg_cf, slot)] = name;
    return 0;
}

// A visible local (the slot its name means here), or TG_NONE.
fn tg_rd() -> u64 {
    if tg_nvis == 0 {
        return TG_NONE;
    }
    let i = tg_below(tg_nvis) & 63;
    let nm = tg_slnm[tg_si(tg_cf, tg_vis[i])];
    let j = tg_nvis;
    let t = 0;
    while t < 64 && j > i fuel 64 {
        j = j - 1;
        t = t + 1;
        if tg_slnm[tg_si(tg_cf, tg_vis[j])] == nm {
            return tg_vis[j];
        }
    }
    return tg_vis[i];
}

// A visible local that is not a loop counter, or TG_NONE.
fn tg_wr() -> u64 {
    let t = 0;
    while t < 4 fuel 4 {
        let s = tg_rd();
        if s != TG_NONE && tg_slcnt[s & 63] == 0 {
            return s;
        }
        t = t + 1;
    }
    return TG_NONE;
}

// An array index expression: in range or a value the evaluator repairs.
@rec(TG_DEP) fn tg_index(dep: u64, a: u64, d: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    if tg_total_mode != 0 || tg_ch(1, 2) {
        return tg_num(tg_below(tg_alen(a)));
    }
    return tg_expr_r(dep - 1, wadd(d, 1));
}

// gm's second index.
@rec(TG_DEP) fn tg_index2(dep: u64, d: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    if tg_total_mode != 0 || tg_ch(1, 2) {
        return tg_num(tg_below(3));
    }
    return tg_expr_r(dep - 1, wadd(d, 1));
}

fn tg_leaf() -> u64 {
    let r = tg_below(10);
    if r < 3 && tg_nvis > 0 {
        return tg_node(E_LOC, tg_rd(), 0, 0, 0);
    }
    if r < 5 {
        return tg_node(E_GLB, tg_below(TG_NG), 0, 0, 0);
    }
    if r < 6 {
        let a = tg_below(TG_NA);
        return tg_node(E_ARR, a, tg_num(tg_below(tg_alen(a))), tg_num(tg_below(3)), 0);
    }
    if r < 7 {
        return tg_node(E_KON, tg_below(TG_NK), 0, 0, 0);
    }
    return tg_num(tg_val());
}

// A pure function to call from the current one, or TG_MAXF.
fn tg_pure_callee() -> u64 {
    if tg_cf == 0 {
        return TG_MAXF;
    }
    let j = tg_below(tg_cf) & 7;
    if tg_fnimp[j] != 0 {
        return TG_MAXF;
    }
    return j;
}

@rec(TG_DEP) fn tg_call(dep: u64, f: u64, d: u64) -> u64 {
    if dep == 0 || f >= TG_MAXF {
        exit(5);
    }
    let n = tg_node(E_CALL, f, 0, 0, 0);
    let last = 0;
    let i = 0;
    while i < tg_fnp[f] && i < 8 fuel 8 {
        let a = tg_node(E_ARG, 0, tg_expr_r(dep - 1, wadd(d, 2)), 0, 0);
        if i == 0 && tg_pre[f] != 0 && tg_ch(7, 8) {
            tg_b[a] = tg_node(E_BIN, O_MOD, tg_b[a], tg_num(tg_pre[f]), 0);
        }
        if last == 0 {
            tg_b[n] = a;
        } else {
            tg_x[last & TG_NM] = a;
        }
        last = a;
        i = i + 1;
    }
    return n;
}

fn tg_expr(d: u64) -> u64 {
    return tg_expr_r(TG_DEP, d);
}

@rec(TG_DEP) fn tg_expr_r(dep: u64, d: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    if d >= tg_maxd || tg_ch(1, 4 + 4 * (tg_skind == 1)) {
        return tg_leaf();
    }
    if tg_stress != 0 && tg_n > TG_NCAP / 2 {
        return tg_leaf();
    }
    let r = tg_below(20);
    if r < 11 {
        let op = tg_below(O_N) + 1;
        let safe = tg_total_mode != 0 && (tg_raw == 0 || tg_below(tg_raw) != 0);
        if safe && (op == O_ADD || op == O_SUB || op == O_MUL) {
            return tg_node(E_IN2, op, tg_expr_r(dep - 1, wadd(d, 1)), tg_expr_r(dep - 1, wadd(d, 1)), 0);
        }
        let l = tg_expr_r(dep - 1, wadd(d, 1));
        let rr = tg_expr_r(dep - 1, wadd(d, 1));
        if safe && (op == O_DIV || op == O_MOD) {
            rr = tg_node(E_BIN, O_OR, rr, tg_num(1), 0);
        }
        if safe && (op == O_SHL || op == O_SHR) {
            rr = tg_node(E_BIN, O_AND, rr, tg_num(63), 0);
        }
        let n = tg_node(E_BIN, op, l, rr, 0);
        tg_par[n] = tg_ch(1, 8);
        return n;
    }
    if r < 12 {
        return tg_node(E_NOT, 0, tg_expr_r(dep - 1, wadd(d, 1)), 0, 0);
    }
    if r < 15 {
        let i = tg_below(8) + 1;
        let x = tg_expr_r(dep - 1, wadd(d, 1));
        let rr = tg_expr_r(dep - 1, wadd(d, 1));
        if tg_total_mode != 0 && (i == I_ROTL || i == I_ROTR || i == I_SAR) {
            rr = tg_node(E_BIN, O_AND, rr, tg_num(63), 0);
        }
        return tg_node(E_IN2, i, x, rr, 0);
    }
    if r < 16 {
        return tg_node(E_IN1, I_NEG + (tg_below(2) & 1), tg_expr_r(dep - 1, wadd(d, 1)), 0, 0);
    }
    if r < 18 {
        let a = tg_below(TG_NA);
        let ix = tg_index(dep - 1, a, d);
        let n = tg_node(E_ARR, a, ix, 0, 0);
        if a == A_GM {
            tg_c[n] = tg_index2(dep - 1, d);
        }
        return n;
    }
    let f = tg_pure_callee();
    if f < TG_MAXF {
        return tg_call(dep - 1, f, d);
    }
    return tg_leaf();
}

fn tg_set_global(e: u64) -> u64 {
    tg_imp = 1;
    let g = tg_below(TG_NG) & 3;
    if tg_rng[g] != 0 && tg_ch(7, 8) {
        e = tg_node(E_BIN, O_MOD, e, tg_num(wadd(tg_rng[g], 1)), 0);
    }
    return tg_node(S_SET, 1, g, 0, e);
}

// A statement at nesting depth d.
@rec(TG_DEP) fn tg_stmt(dep: u64, d: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    let r = tg_below(24);
    if tg_stress != 0 && tg_n > TG_NCAP / 2 {
        r = 0;
    } else if tg_skind == 0 && d < tg_sdeep && tg_ch(1, 3) {
        r = 9;
    } else if tg_skind == 3 && tg_ch(1, 3) {
        r = 22;
    }
    if r < 9 {
        let lk = tg_below(3);
        let w = tg_wr();
        if lk == 0 && w == TG_NONE {
            lk = 1;
        }
        if lk == 0 {
            return tg_node(S_SET, 0, w, 0, tg_expr(0));
        }
        if lk == 1 {
            return tg_set_global(tg_expr(0));
        }
        tg_imp = 1;
        let a = tg_below(TG_NA);
        let ix = tg_index(TG_DEP, a, 0);
        let ix2 = 0;
        if a == A_GM {
            ix2 = tg_index2(TG_DEP, 0);
        }
        let v = tg_expr(0);
        if tg_total_mode != 0 && (a == A_GB || a == A_GST) {
            v = tg_node(E_BIN, O_AND, v, tg_num(255), 0);
        }
        let n = tg_node(S_SET, 2, a, ix, v);
        tg_e[n] = ix2;
        return n;
    }
    if r < 13 && d < tg_sdeep {
        let n = tg_node(S_IF, tg_expr(1), tg_block_r(dep - 1, wadd(d, 1)), 0, 0);
        let k = tg_below(4);
        if k == 1 {
            tg_c[n] = tg_block_r(dep - 1, wadd(d, 1));
        } else if k == 2 {
            tg_c[n] = tg_stmt_if(dep - 1, d);
            tg_d[n] = 1;
        }
        return n;
    }
    if r < 16 && (d < 3 || (tg_stress != 0 && tg_loopd < 2)) && tg_cl + tg_ncnt < TG_MAXL && tg_ncnt < TG_MAXL {
        let c = tg_cl + tg_ncnt;
        tg_ncnt = tg_ncnt + 1;
        tg_push(c, ('v' << 16) | c, 1);
        let bound = tg_below(6) & 7;
        let ld = tg_loopd;
        tg_loopd = wadd(ld, 1);
        let body = tg_block_r(dep - 1, wadd(d, 1));
        tg_loopd = ld;
        let fl = bound;
        if tg_total_mode == 0 && bound > 1 && tg_ch(1, 6) {
            fl = bound - 1;
        } else if tg_ch(1, 4) {
            fl = bound + (tg_below(3) & 3);
        }
        if fl == 0 {
            fl = 1;
        }
        return tg_node(S_LOOP, c, bound, body, fl);
    }
    if r < 18 && tg_loopd > 0 {
        let k = S_BRK;
        // tl0c/safety.tl proves a loop's fuel only without continue.
        if tg_total_mode == 0 && tg_ch(1, 2) {
            k = S_CONT;
        }
        return tg_node(S_IF, tg_expr(1), tg_node(k, 0, 0, 0, 0), 0, 0);
    }
    if r < 19 && d > 0 {
        if tg_ch(1, 8) {
            return tg_node(S_RET, 0, 0, 0, 0);
        }
        return tg_node(S_RET, tg_expr(0), 0, 0, 0);
    }
    let wa = tg_wr();
    let wb = tg_wr();
    if r < 20 && wa != TG_NONE && wb != TG_NONE {
        tg_imp = 1;
        let a = wa;
        let b = wb;
        let x = tg_expr(1);
        let y = tg_expr(1);
        let n = tg_node(S_ADC, a, b, x, y);
        tg_e[n] = tg_expr(2);
        tg_par[n] = tg_below(2) & 1;
        return n;
    }
    if r < 22 && tg_cf > 0 {
        let f = tg_below(tg_cf) & 7;
        if tg_fnimp[f] != 0 {
            tg_imp = 1;
        }
        let call = tg_call(TG_DEP, f, 1);
        let k = tg_below(3);
        // A pure function's result may not be dropped (tl0c/pure.tl).
        if tg_fnimp[f] == 0 {
            k = 2;
        }
        if k == 0 {
            return tg_node(S_CALLS, call, 0, 0, 0);
        }
        if k == 1 && wa != TG_NONE {
            return tg_node(S_SET, 0, wa, 0, call);
        }
        return tg_set_global(call);
    }
    if r < 23 && tg_nbl < TG_FRAME - 1 && tg_nbl < TG_FRAME {
        let init = tg_expr(1);
        let slot = tg_nbl;
        tg_nbl = tg_nbl + 1;
        let nm = ('w' << 16) | tg_nw;
        let sh = tg_rd();
        if sh != TG_NONE && tg_ch(1, 2) {
            nm = tg_slnm[tg_si(tg_cf, sh)];
        } else {
            tg_nw = wadd(tg_nw, 1);
        }
        tg_push(slot, nm, 0);
        return tg_node(S_LET, slot, init, tg_below(2), 0);
    }
    if wa != TG_NONE {
        return tg_node(S_SET, 0, wa, 0, tg_expr(0));
    }
    return tg_set_global(tg_expr(0));
}

@rec(TG_DEP) fn tg_stmt_if(dep: u64, d: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    let n = tg_node(S_IF, tg_expr(1), tg_block_r(dep - 1, wadd(d, 1)), 0, 0);
    let k = tg_below(3);
    if k == 1 {
        tg_c[n] = tg_block_r(dep - 1, wadd(d, 1));
    } else if k == 2 && d <= tg_sdeep {
        tg_c[n] = tg_stmt_if(dep - 1, wadd(d, 1));
        tg_d[n] = 1;
    }
    return n;
}

fn tg_block(d: u64) -> u64 {
    return tg_block_r(TG_DEP, d);
}

@rec(TG_DEP) fn tg_block_r(dep: u64, d: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    let n = tg_below(4) + 1;
    if d == 0 {
        n = tg_below(tg_size) + 1;
    }
    let head = 0;
    let last = 0;
    let i = 0;
    let nv = tg_nvis;
    while i < n && i < 64 fuel 64 {
        let s = tg_stmt(dep - 1, d);
        if last == 0 {
            head = s;
        } else {
            tg_x[last & TG_NM] = s;
        }
        last = s;
        i = i + 1;
    }
    // The function's top block keeps its lets for the return after it.
    if d > 0 {
        tg_nvis = nv;
    }
    return head;
}

fn tg_function(f: u64) -> u64 {
    if f >= TG_MAXF {
        exit(5);
    }
    tg_cf = f;
    tg_imp = 0;
    tg_ncnt = 0;
    tg_loopd = 0;
    tg_nvis = 0;
    tg_nbl = TG_BL0;
    tg_nw = 0;
    let np = tg_below(4) & 3;
    if tg_ch(1, 5) {
        np = tg_below(9) % 9;
    }
    tg_fnp[f] = np;
    tg_cl = np;
    tg_pre[f] = 0;
    if tg_total_mode != 0 && np > 0 && tg_ch(1, 3) {
        tg_pre[f] = tg_below(1000) + 1;
    }
    let p = 0;
    while p < np fuel 8 {
        tg_push(p, ('v' << 16) | p, 0);
        p = p + 1;
    }
    let nlets = tg_below(TG_MAXL - 8 - np);
    if tg_ch(1, 3) {
        nlets = tg_below(4);
    }
    let i = 0;
    while i < nlets && i < TG_MAXL fuel TG_MAXL {
        tg_fninit[tg_si(f, i)] = tg_expr(1);
        tg_push(tg_cl, ('v' << 16) | tg_cl, 0);
        if tg_cl == TG_MAXL {
            exit(5);
        }
        tg_cl = tg_cl + 1;
        i = i + 1;
    }
    tg_fnlets[f] = nlets;
    tg_fnb[f] = tg_block(0);
    tg_fnr[f] = tg_expr(0);
    tg_fnl[f] = tg_cl + tg_ncnt;
    tg_fnimp[f] = tg_imp;
    tg_fntot[f] = tg_total_mode;
    i = 0;
    while i < np && i < 8 fuel 8 {
        tg_marg[f * 8 + i] = tg_val();
        i = i + 1;
    }
    if tg_pre[f] != 0 {
        tg_marg[f * 8] = tg_below(tg_pre[f]);
    }
    return 0;
}

// ---- printing ----
fn tg_lvl(op: u64) -> u64 {
    if op == O_LOR {
        return 1;
    }
    if op == O_LAND {
        return 2;
    }
    if op >= O_LT && op <= O_NE {
        return 3;
    }
    if op == O_OR {
        return 4;
    }
    if op == O_XOR {
        return 5;
    }
    if op == O_AND {
        return 6;
    }
    if op == O_SHL || op == O_SHR {
        return 7;
    }
    if op == O_ADD || op == O_SUB {
        return 8;
    }
    return 9;
}

fn tg_opstr(op: u64) -> u64 {
    tg_c1(' ');
    if op == O_ADD {
        tg_c1('+');
    } else if op == O_SUB {
        tg_c1('-');
    } else if op == O_MUL {
        tg_c1('*');
    } else if op == O_DIV {
        tg_c1('/');
    } else if op == O_MOD {
        tg_c1('%');
    } else if op == O_AND {
        tg_c1('&');
    } else if op == O_OR {
        tg_c1('|');
    } else if op == O_XOR {
        tg_c1('^');
    } else if op == O_SHL {
        tg_c1('<');
        tg_c1('<');
    } else if op == O_SHR {
        tg_c1('>');
        tg_c1('>');
    } else if op == O_LT {
        tg_c1('<');
    } else if op == O_LE {
        tg_c1('<');
        tg_c1('=');
    } else if op == O_GT {
        tg_c1('>');
    } else if op == O_GE {
        tg_c1('>');
        tg_c1('=');
    } else if op == O_EQ {
        tg_c1('=');
        tg_c1('=');
    } else if op == O_NE {
        tg_c1('!');
        tg_c1('=');
    } else if op == O_LAND {
        tg_c1('&');
        tg_c1('&');
    } else {
        tg_c1('|');
        tg_c1('|');
    }
    tg_c1(' ');
    return 0;
}

fn tg_parr(a: u64, ix: u64, ix2: u64) -> u64 {
    return tg_parr_r(TG_DEP, a, ix, ix2);
}

@rec(TG_DEP) fn tg_parr_r(dep: u64, a: u64, ix: u64, ix2: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    if a == A_GA {
        tg_w(T_GA);
    } else if a == A_GB {
        tg_w(T_GB);
    } else if a == A_GM {
        tg_w(T_GM);
    } else {
        tg_w(T_GS);
    }
    tg_pe_r(dep - 1, ix, 0, 0);
    if a == A_GM {
        tg_c1(']');
        tg_c1('[');
        tg_pe_r(dep - 1, ix2, 0, 0);
        tg_c1(']');
    } else if a == A_GSX {
        tg_w(T_DX);
    } else if a == A_GST {
        tg_w(T_DT);
    } else {
        tg_c1(']');
    }
    return 0;
}

// Expression n as the operand of an operator of level lv (right: 1 for a
// right operand, where an equal level needs parentheses too).
fn tg_pe(n: u64, lv: u64, right: u64) -> u64 {
    return tg_pe_r(TG_DEP, n, lv, right);
}

@rec(TG_DEP) fn tg_pe_r(dep: u64, n: u64, lv: u64, right: u64) -> u64 {
    if dep == 0 || n >= TG_NCAP {
        exit(5);
    }
    let k = tg_k[n];
    if k == E_BIN {
        let my = tg_lvl(tg_a[n]);
        let p = tg_par[n] != 0 || my < lv || (right != 0 && my == lv);
        if p {
            tg_c1('(');
        }
        tg_pe_r(dep - 1, tg_b[n], my, 0);
        tg_opstr(tg_a[n]);
        tg_pe_r(dep - 1, tg_c[n], my, 1);
        if p {
            tg_c1(')');
        }
        return 0;
    }
    if k == E_NUM {
        if tg_a[n] > 9 && tg_ch(1, 3) {
            tg_hex(tg_a[n]);
        } else {
            tg_dec(tg_a[n]);
        }
        return 0;
    }
    if k == E_LOC {
        tg_lname(tg_a[n]);
        return 0;
    }
    if k == E_GLB {
        tg_name('g', tg_a[n]);
        return 0;
    }
    if k == E_ARR {
        tg_parr_r(dep - 1, tg_a[n], tg_b[n], tg_c[n]);
        return 0;
    }
    if k == E_KON {
        tg_name('K', tg_a[n]);
        return 0;
    }
    if k == E_NOT {
        tg_c1('!');
        let b = tg_b[n];
        if tg_k[b & TG_NM] == E_BIN {
            tg_c1('(');
            tg_pe_r(dep - 1, b, 0, 0);
            tg_c1(')');
        } else {
            tg_pe_r(dep - 1, b, 10, 0);
        }
        return 0;
    }
    if k == E_IN2 {
        tg_w((tg_a[n] & 15) + T_IN0 - 1);
        tg_pe_r(dep - 1, tg_b[n], 0, 0);
        tg_c1(',');
        tg_c1(' ');
        tg_pe_r(dep - 1, tg_c[n], 0, 0);
        tg_c1(')');
        return 0;
    }
    if k == E_IN1 {
        tg_w((tg_a[n] & 15) + T_IN0 - 1);
        tg_pe_r(dep - 1, tg_b[n], 0, 0);
        tg_c1(')');
        return 0;
    }
    // E_CALL
    tg_name('f', tg_a[n]);
    tg_c1('(');
    let a = tg_b[n];
    let first = 1;
    let q = 0;
    while q < 8 && a != 0 fuel 8 {
        q = q + 1;
        if first == 0 {
            tg_c1(',');
            tg_c1(' ');
        }
        first = 0;
        tg_pe_r(dep - 1, tg_b[a & TG_NM], 0, 0);
        a = tg_x[a & TG_NM];
    }
    tg_c1(')');
    return 0;
}

@rec(TG_DEP) fn tg_pblock(dep: u64, s: u64, d: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    let q = 0;
    while q < 1000 && s != 0 fuel 1000 {
        q = q + 1;
        let t = s & TG_NM;
        tg_pstmt(dep - 1, t, d);
        s = tg_x[t];
    }
    return 0;
}

@rec(TG_DEP) fn tg_pif(dep: u64, s: u64, d: u64) -> u64 {
    if dep == 0 || s >= TG_NCAP {
        exit(5);
    }
    tg_w(T_IF);
    tg_pe(tg_a[s], 0, 0);
    tg_c1(' ');
    tg_c1('{');
    tg_c1(10);
    tg_pblock(dep - 1, tg_b[s], wadd(d, 1));
    tg_ind(d);
    tg_c1('}');
    if tg_c[s] != 0 {
        tg_w(T_ELSE);
        if tg_d[s] != 0 {
            tg_pif(dep - 1, tg_c[s], d);
            return 0;
        }
        tg_c1('{');
        tg_c1(10);
        tg_pblock(dep - 1, tg_c[s], wadd(d, 1));
        tg_ind(d);
        tg_c1('}');
    }
    return 0;
}

@rec(TG_DEP) fn tg_pstmt(dep: u64, s: u64, d: u64) -> u64 {
    if dep == 0 || s >= TG_NCAP {
        exit(5);
    }
    let k = tg_k[s];
    tg_ind(d);
    if k == S_SET {
        let lk = tg_a[s];
        if lk == 0 {
            tg_lname(tg_b[s]);
        } else if lk == 1 {
            tg_name('g', tg_b[s]);
        } else {
            tg_parr(tg_b[s], tg_c[s], tg_e[s]);
        }
        tg_eq();
        tg_pe(tg_d[s], 0, 0);
        tg_c1(';');
    } else if k == S_IF {
        tg_pif(dep - 1, s, d);
    } else if k == S_LOOP {
        let c = tg_a[s];
        tg_name('v', c);
        tg_eq();
        tg_c1('0');
        tg_c1(';');
        tg_c1(10);
        tg_ind(d);
        tg_w(T_WHILE);
        tg_name('v', c);
        tg_c1(' ');
        tg_c1('<');
        tg_c1(' ');
        tg_dec(tg_b[s]);
        tg_w(T_FUEL);
        tg_dec(tg_d[s]);
        tg_c1(' ');
        tg_c1('{');
        tg_c1(10);
        tg_ind(wadd(d, 1));
        tg_name('v', c);
        tg_eq();
        tg_name('v', c);
        tg_c1(' ');
        tg_c1('+');
        tg_c1(' ');
        tg_c1('1');
        tg_c1(';');
        tg_c1(10);
        tg_pblock(dep - 1, tg_c[s], wadd(d, 1));
        tg_ind(d);
        tg_c1('}');
    } else if k == S_BRK {
        tg_w(T_BREAK);
    } else if k == S_CONT {
        tg_w(T_CONT);
    } else if k == S_RET {
        if tg_a[s] == 0 {
            tg_w(T_RET);
            if tg_pn > 0 {
                tg_pn = tg_pn - 1;
            }
        } else {
            tg_w(T_RET);
            tg_pe(tg_a[s], 0, 0);
        }
        tg_c1(';');
    } else if k == S_LET {
        tg_w(T_LET);
        tg_lname(tg_a[s]);
        if tg_c[s] != 0 {
            tg_w(T_U64);
        }
        tg_eq();
        tg_pe(tg_b[s], 0, 0);
        tg_c1(';');
    } else if k == S_ADC {
        tg_lname(tg_a[s]);
        tg_eq();
        if tg_par[s] != 0 {
            tg_w(T_SBB);
        } else {
            tg_w(T_ADC);
        }
        tg_pe(tg_c[s], 0, 0);
        tg_c1(',');
        tg_c1(' ');
        tg_pe(tg_d[s], 0, 0);
        tg_c1(',');
        tg_c1(' ');
        tg_pe(tg_e[s], 6, 0);
        tg_c1(' ');
        tg_c1('&');
        tg_c1(' ');
        tg_c1('1');
        tg_c1(')');
        tg_c1(';');
        tg_c1(10);
        tg_ind(d);
        tg_lname(tg_b[s]);
        tg_eq();
        tg_w(T_CARRY);
    } else {
        tg_pe(tg_a[s], 0, 0);
        tg_c1(';');
    }
    tg_c1(10);
    return 0;
}

fn tg_pfn(f: u64) -> u64 {
    if f >= TG_MAXF {
        exit(5);
    }
    tg_pf = f;
    if tg_pre[f] != 0 {
        tg_w(T_PRE);
        tg_dec(tg_pre[f]);
        tg_c1(')');
        tg_c1(' ');
    }
    if tg_fntot[f] != 0 {
        tg_w(T_TOTAL);
    }
    tg_w(T_FN);
    tg_name('f', f);
    tg_c1('(');
    let i = 0;
    while i < tg_fnp[f] && i < 8 fuel 8 {
        if i > 0 {
            tg_c1(',');
            tg_c1(' ');
        }
        tg_name('v', i);
        tg_w(T_U64);
        i = i + 1;
    }
    tg_w(T_ARROW);
    tg_c1(10);
    let np = tg_fnp[f] & 15;
    let nl = tg_fnl[f];
    i = 0;
    while np + i < nl && i < TG_MAXL fuel TG_MAXL {
        tg_ind(1);
        tg_w(T_LET);
        tg_name('v', np + i);
        if tg_ch(1, 2) {
            tg_w(T_U64);
        }
        tg_eq();
        if i < tg_fnlets[f] {
            tg_pe(tg_fninit[tg_si(f, i)], 0, 0);
        } else {
            tg_c1('0');
        }
        tg_c1(';');
        tg_c1(10);
        i = i + 1;
    }
    tg_pblock(TG_DEP, tg_fnb[f], 1);
    tg_ind(1);
    tg_w(T_RET);
    tg_pe(tg_fnr[f], 0, 0);
    tg_c1(';');
    tg_c1(10);
    tg_c1('}');
    tg_c1(10);
    return 0;
}

fn tg_pprint_end() -> u64 {
    tg_c1(')');
    tg_c1(';');
    tg_c1(10);
    return 0;
}

fn tg_pmain() -> u64 {
    tg_w(T_MAIN);
    let f = 0;
    while f < tg_nf fuel TG_MAXF {
        tg_ind(1);
        tg_w(T_PRINT);
        tg_name('f', f);
        tg_c1('(');
        let i = 0;
        while i < tg_fnp[f] && i < 8 fuel 8 {
            if i > 0 {
                tg_c1(',');
                tg_c1(' ');
            }
            tg_dec(tg_marg[f * 8 + i]);
            i = i + 1;
        }
        tg_c1(')');
        tg_pprint_end();
        f = f + 1;
    }
    let g = 0;
    while g < TG_NG fuel TG_NG {
        tg_ind(1);
        tg_w(T_PRINT);
        tg_name('g', g);
        tg_pprint_end();
        g = g + 1;
    }
    let a = 0;
    while a < 4 fuel 4 {
        let i = 0;
        while i < tg_alen(a) && i < 8 fuel 8 {
            tg_ind(1);
            tg_w(T_PRINT);
            tg_parr(a, tg_num(i), 0);
            tg_pprint_end();
            i = i + 1;
        }
        a = a + 1;
    }
    let i = 0;
    while i < 15 fuel 15 {
        tg_ind(1);
        tg_w(T_PRINT);
        tg_parr(A_GM, tg_num(i / 3), tg_num(i % 3));
        tg_pprint_end();
        i = i + 1;
    }
    tg_ind(1);
    tg_w(T_RET);
    tg_c1('(');
    tg_name('g', 0);
    tg_c1(' ');
    tg_c1('^');
    tg_c1(' ');
    tg_name('g', 1);
    tg_c1(')');
    tg_c1(' ');
    tg_c1('&');
    tg_c1(' ');
    tg_dec(63);
    tg_c1(';');
    tg_c1(10);
    tg_c1('}');
    tg_c1(10);
    return 0;
}

// ---- evaluation ----
var tv_loc: [u64; 1024];
var tv_astk: [u64; 1024];
@range(1024) var tv_asp: u64;
@range(960) var tv_fp: u64;
var tv_g: [u64; 4];
var tv_arr: [u64; 48];
var tv_trap: u64;
var tv_why: u64;
var tv_ctl: u64;
const TV_STEPS_CAP = TG_STEPS + 1;
@capacity(TV_STEPS_CAP, drop) var tv_steps: u64;

fn tv_trapat(n: u64, why: u64) -> u64 {
    if tv_trap == 0 {
        tv_trap = n;
        tv_why = why;
    }
    return 0;
}

fn tv_bin(n: u64, op: u64, x: u64, y: u64) -> u64 {
    if op == O_ADD {
        if wadd(x, y) < x {
            return tv_trapat(n, 1);
        }
        return wadd(x, y);
    }
    if op == O_SUB {
        if y > x {
            return tv_trapat(n, 1);
        }
        return x - y;
    }
    if op == O_MUL {
        if mulhi(x, y) != 0 {
            return tv_trapat(n, 1);
        }
        return wmul(x, y);
    }
    if op == O_DIV || op == O_MOD {
        if y == 0 {
            return tv_trapat(n, 2);
        }
        if op == O_DIV {
            return x / y;
        }
        return x % y;
    }
    if op == O_AND {
        return x & y;
    }
    if op == O_OR {
        return x | y;
    }
    if op == O_XOR {
        return x ^ y;
    }
    if op == O_SHL || op == O_SHR {
        if y > 63 {
            return tv_trapat(n, 3);
        }
        if op == O_SHL {
            return x << y;
        }
        return x >> y;
    }
    if op == O_LT {
        return x < y;
    }
    if op == O_LE {
        return x <= y;
    }
    if op == O_GT {
        return x > y;
    }
    if op == O_GE {
        return x >= y;
    }
    if op == O_EQ {
        return x == y;
    }
    return x != y;
}

fn tv_in2(n: u64, i: u64, x: u64, y: u64) -> u64 {
    if i == I_WADD {
        return wadd(x, y);
    }
    if i == I_WSUB {
        return wsub(x, y);
    }
    if i == I_WMUL {
        return wmul(x, y);
    }
    if i == I_MULHI {
        return mulhi(x, y);
    }
    if i == I_SLT {
        return slt(x, y);
    }
    if y > 63 {
        return tv_trapat(n, 3);
    }
    if i == I_ROTL {
        if y == 0 {
            return x;
        }
        return (x << y) | (x >> (64 - y));
    }
    if i == I_ROTR {
        if y == 0 {
            return x;
        }
        return (x >> y) | (x << (64 - y));
    }
    return sar(x, y);
}

@rec(TG_DEP) fn tv_expr(dep: u64, n: u64) -> u64 {
    if dep == 0 || n >= TG_NCAP {
        exit(7);
    }
    if tv_trap != 0 {
        return 0;
    }
    if tv_steps >= TG_STEPS {
        tv_steps = TG_STEPS + 1;
        return tv_trapat(n, 9);
    }
    tv_steps = tv_steps + 1;
    let k = tg_k[n];
    if k == E_NUM {
        return tg_a[n];
    }
    if k == E_LOC {
        return tv_loc[tv_fp + (tg_a[n] & 63)];
    }
    if k == E_GLB {
        return tv_g[tg_a[n] & 3];
    }
    if k == E_KON {
        return tg_kv[tg_a[n] & 3];
    }
    if k == E_ARR {
        let a = tg_a[n];
        let i = tv_expr(dep - 1, tg_b[n]);
        if tv_trap != 0 {
            return 0;
        }
        if i >= tg_alen(a) {
            return tv_trapat(n, 4);
        }
        if a == A_GM {
            let j = tv_expr(dep - 1, tg_c[n]);
            if tv_trap != 0 {
                return 0;
            }
            if j >= 3 {
                return tv_trapat(n, 7);
            }
            // i < tg_alen(A_GM) = 5 already
            if i >= 5 {
                return tv_trapat(n, 4);
            }
            return tv_arr[32 + i * 3 + j];
        }
        return tv_arr[(a & 3) * 8 + (i & 7)];
    }
    if k == E_BIN {
        let op = tg_a[n];
        let x = tv_expr(dep - 1, tg_b[n]);
        if tv_trap != 0 {
            return 0;
        }
        if op == O_LAND {
            if x == 0 {
                return 0;
            }
            return tv_expr(dep - 1, tg_c[n]) != 0;
        }
        if op == O_LOR {
            if x != 0 {
                return 1;
            }
            return tv_expr(dep - 1, tg_c[n]) != 0;
        }
        let y = tv_expr(dep - 1, tg_c[n]);
        if tv_trap != 0 {
            return 0;
        }
        return tv_bin(n, op, x, y);
    }
    if k == E_NOT {
        return tv_expr(dep - 1, tg_b[n]) == 0;
    }
    if k == E_IN2 {
        let x = tv_expr(dep - 1, tg_b[n]);
        let y = tv_expr(dep - 1, tg_c[n]);
        if tv_trap != 0 {
            return 0;
        }
        return tv_in2(n, tg_a[n], x, y);
    }
    if k == E_IN1 {
        let x = tv_expr(dep - 1, tg_b[n]);
        if tg_a[n] == I_NEG {
            return wsub(0, x);
        }
        return x ^ 18446744073709551615;
    }
    // E_CALL
    return tv_call(dep - 1, tg_a[n], tg_b[n]);
}

@rec(TG_DEP) fn tv_call(dep: u64, f: u64, args: u64) -> u64 {
    if dep == 0 || f >= TG_MAXF {
        exit(7);
    }
    let base = tv_fp + TG_FRAME;
    if base + TG_FRAME > 1024 {
        exit(7);
    }

    // Arguments go to a stack first: a call inside one runs in the frame
    // above this one, where they will live.
    let sp = tv_asp;
    if sp + 8 > 1024 {
        exit(7);
    }
    tv_asp = sp + 8;
    let a = args;
    let i = 0;
    while i < 8 && a != 0 fuel 8 {
        let t = a & TG_NM;
        tv_astk[sp + i] = tv_expr(dep - 1, tg_b[t]);
        i = i + 1;
        a = tg_x[t];
    }
    tv_asp = sp;
    if tv_trap != 0 {
        return 0;
    }
    if base > 1024 - TG_FRAME {
        exit(7);
    }
    let j = 0;
    while j < i && j < 8 fuel 8 {
        tv_loc[base + j] = tv_astk[sp + j];
        j = j + 1;
    }
    if tg_pre[f] != 0 && tv_loc[base] >= tg_pre[f] {
        tg_viol = 1;
    }
    return tv_run_r(dep - 1, f, base);
}

fn tv_run(f: u64, base: u64) -> u64 {
    return tv_run_r(TG_DEP, f, base);
}

@rec(TG_DEP) fn tv_run_r(dep: u64, f: u64, base: u64) -> u64 {
    if dep == 0 || f >= TG_MAXF || base > 1024 - TG_FRAME {
        exit(7);
    }
    let saved = tv_fp;
    tv_fp = base;
    let np = tg_fnp[f] & 15;
    let nl = tg_fnl[f];
    let i = 0;
    while np + i < nl && i < TG_MAXL fuel TG_MAXL {
        let v = 0;
        if i < tg_fnlets[f] {
            v = tv_expr(dep - 1, tg_fninit[tg_si(f, i)]);
        }
        tv_loc[base + np + i] = v;
        i = i + 1;
    }
    tv_block(dep - 1, tg_fnb[f]);
    let r = 0;
    if tv_ctl == 3 {
        r = tv_loc[base + TG_FRAME - 1];
        tv_ctl = 0;
    } else {
        r = tv_expr(dep - 1, tg_fnr[f]);
    }
    tv_fp = saved;
    return r;
}

@rec(TG_DEP) fn tv_block(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        exit(7);
    }
    let q = 0;
    while q < 1000 && s != 0 && tv_trap == 0 && tv_ctl == 0 fuel 1000 {
        q = q + 1;
        let t = s & TG_NM;
        tv_stmt(dep - 1, t);
        s = tg_x[t];
    }
    return 0;
}

@rec(TG_DEP) fn tv_stmt(dep: u64, s: u64) -> u64 {
    if dep == 0 || s >= TG_NCAP {
        exit(7);
    }
    // saturates past the budget: only tv_steps > TG_STEPS is ever asked
    if tv_steps < TV_STEPS_CAP {
        tv_steps = tv_steps + 1;
    }
    let k = tg_k[s];
    if k == S_SET {
        let lk = tg_a[s];
        if lk == 2 {
            let a = tg_b[s];
            let i = tv_expr(dep - 1, tg_c[s]);
            let j = 0;
            if a == A_GM {
                j = tv_expr(dep - 1, tg_e[s]);
            }
            let v = tv_expr(dep - 1, tg_d[s]);
            if tv_trap != 0 {
                return 0;
            }
            if i >= tg_alen(a) {
                return tv_trapat(s, 4);
            }
            if a == A_GM {
                if j >= 3 {
                    return tv_trapat(s, 7);
                }
                // i < tg_alen(A_GM) = 5 already
                if i >= 5 {
                    return tv_trapat(s, 4);
                }
                tv_arr[32 + i * 3 + j] = v;
                return 0;
            }
            if (a == A_GB || a == A_GST) && v > 255 {
                return tv_trapat(s, 5);
            }
            tv_arr[(a & 3) * 8 + (i & 7)] = v;
            return 0;
        }
        let v = tv_expr(dep - 1, tg_d[s]);
        if tv_trap != 0 {
            return 0;
        }
        if lk == 0 {
            tv_loc[tv_fp + (tg_b[s] & 63)] = v;
        } else {
            let rg = tg_rng[tg_b[s] & 3];
            if rg != 0 && v > rg {
                tg_viol = 1;
            }
            tv_g[tg_b[s] & 3] = v;
        }
        return 0;
    }
    if k == S_IF {
        let c = tv_expr(dep - 1, tg_a[s]);
        if tv_trap != 0 {
            return 0;
        }
        if c != 0 {
            tv_block(dep - 1, tg_b[s]);
        } else if tg_c[s] != 0 {
            if tg_d[s] != 0 {
                tv_stmt(dep - 1, tg_c[s]);
            } else {
                tv_block(dep - 1, tg_c[s]);
            }
        }
        return 0;
    }
    if k == S_LOOP {
        let c = tv_fp + (tg_a[s] & 63);
        tv_loc[c] = 0;
        let it = 0;
        while it < 16 && tv_loc[c] < tg_b[s] fuel 16 {
            if it == tg_d[s] {
                return tv_trapat(s, 6);
            }
            it = it + 1;
            tv_loc[c] = wadd(tv_loc[c], 1);
            tv_block(dep - 1, tg_c[s]);
            if tv_trap != 0 {
                return 0;
            }
            if tv_ctl == 1 {
                tv_ctl = 0;
                break;
            }
            if tv_ctl == 2 {
                tv_ctl = 0;
            }
            if tv_ctl == 3 {
                return 0;
            }
        }
        return 0;
    }
    if k == S_BRK {
        tv_ctl = 1;
        return 0;
    }
    if k == S_CONT {
        tv_ctl = 2;
        return 0;
    }
    if k == S_LET {
        let v = tv_expr(dep - 1, tg_b[s]);
        if tv_trap != 0 {
            return 0;
        }
        tv_loc[tv_fp + (tg_a[s] & 63)] = v;
        return 0;
    }
    if k == S_RET {
        let v = 0;
        if tg_a[s] != 0 {
            v = tv_expr(dep - 1, tg_a[s]);
        }
        if tv_trap != 0 {
            return 0;
        }
        tv_loc[tv_fp + TG_FRAME - 1] = v;
        tv_ctl = 3;
        return 0;
    }
    if k == S_ADC {
        let x = tv_expr(dep - 1, tg_c[s]);
        let y = tv_expr(dep - 1, tg_d[s]);
        let ci = tv_expr(dep - 1, tg_e[s]) & 1;
        if tv_trap != 0 {
            return 0;
        }
        let r = 0;
        let cf = 0;
        if tg_par[s] != 0 {
            r = wsub(wsub(x, y), ci);
            cf = y > x || (ci == 1 && x == y);
        } else {
            r = wadd(wadd(x, y), ci);
            cf = wadd(x, y) < x || (ci == 1 && wadd(x, y) == 18446744073709551615);
        }
        tv_loc[tv_fp + (tg_a[s] & 63)] = r;
        tv_loc[tv_fp + (tg_b[s] & 63)] = cf;
        return 0;
    }
    // S_CALLS
    tv_expr(dep - 1, tg_a[s]);
    return 0;
}

// Run main: fills tg_o and tg_exit, or leaves tv_trap set.
fn tv_main() -> u64 {
    tg_on = 0;
    tv_asp = 0;
    tg_viol = 0;
    tv_fp = 0;
    tv_ctl = 0;
    tv_trap = 0;
    tv_steps = 0;
    let i = 0;
    while i < 48 fuel 48 {
        tv_arr[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < TG_NG fuel TG_NG {
        tv_g[i] = 0;
        i = i + 1;
    }
    let f = 0;
    while f < tg_nf fuel TG_MAXF {
        let base = TG_FRAME;
        let j = 0;
        while j < tg_fnp[f] && j < 8 fuel 8 {
            tv_loc[base + j] = tg_marg[f * 8 + j];
            j = j + 1;
        }
        let r = tv_run(f, base);
        if tv_trap != 0 {
            tg_exit = 132;
            return 0;
        }
        tg_onum(r);
        f = f + 1;
    }
    i = 0;
    while i < TG_NG fuel TG_NG {
        tg_onum(tv_g[i]);
        i = i + 1;
    }
    let a = 0;
    while a < 4 fuel 4 {
        i = 0;
        while i < tg_alen(a) && i < 8 fuel 8 {
            tg_onum(tv_arr[a * 8 + i]);
            i = i + 1;
        }
        a = a + 1;
    }
    i = 0;
    while i < 15 fuel 15 {
        tg_onum(tv_arr[32 + i]);
        i = i + 1;
    }
    tg_exit = (tv_g[0] ^ tv_g[1]) & 63;
    return 0;
}

// Repair the trap at node n (why: 1 overflow, 2 zero divisor, 3 shift
// amount, 4 index, 5 byte, 6 fuel, 7 gm's second index); 0 when it
// can't be repaired.
fn tg_repair(n: u64, why: u64) -> u64 {
    if n >= TG_NCAP {
        return 0;
    }
    let k = tg_k[n];
    if why == 1 {
        tg_k[n] = E_IN2;
        return 1;
    }
    if why == 2 || why == 3 {
        let op = O_OR;
        let m = 1;
        if why == 3 {
            op = O_AND;
            m = 63;
        }
        tg_c[n] = tg_node(E_BIN, op, tg_c[n], tg_num(m), 0);
        return 1;
    }
    if why == 4 {
        if k == E_ARR {
            tg_b[n] = tg_wrap(tg_b[n], tg_alen(tg_a[n]));
        } else {
            tg_c[n] = tg_wrap(tg_c[n], tg_alen(tg_b[n]));
        }
        return 1;
    }
    if why == 7 {
        if k == E_ARR {
            tg_c[n] = tg_wrap(tg_c[n], 3);
        } else {
            tg_e[n] = tg_wrap(tg_e[n], 3);
        }
        return 1;
    }
    if why == 5 {
        tg_d[n] = tg_node(E_BIN, O_AND, tg_d[n], tg_num(255), 0);
        return 1;
    }
    if why == 6 {
        tg_d[n] = tg_b[n];
        return 1;
    }
    return 0;
}

// Generate program seed s into tg_p, its expected stdout into tg_o and exit
// status into tg_exit. 0 on success, 1 when the program ran too long (the
// caller skips it).
fn tg_program(s: u64) -> u64 {
    tg_init();
    tg_rs = s;
    tg_n = 1;
    tg_pn = 0;
    tg_nf = (tg_below(TG_MAXF) & 7) + 1;
    tg_size = (tg_below(10) & 15) + 2;
    tg_raw = 0;
    if tg_ch(1, 2) {
        tg_raw = 10 + (tg_below(60) & 63);
    }
    tg_maxd = 4;
    if tg_ch(1, 4) {
        tg_maxd = 7;
    }
    tg_skind = TG_NONE;
    tg_sdeep = 3;
    if tg_stress != 0 {
        tg_skind = tg_below(4);
        if tg_skind == 0 {
            tg_sdeep = (tg_below(10) & 15) + 3;
        } else if tg_skind == 1 {
            tg_maxd = (tg_below(8) & 7) + 8;
        } else if tg_skind == 2 {
            tg_size = (tg_below(52) & 63) + 12;
        }
    }
    let ki = 0;
    while ki < TG_NK fuel TG_NK {
        tg_kv[ki] = tg_val();
        ki = ki + 1;
    }
    ki = 0;
    while ki < 4 fuel 4 {
        tg_rng[ki] = 0;
        if tg_total_mode != 0 && tg_ch(1, 3) {
            tg_rng[ki] = tg_below(1000) + 1;
            if tg_ch(1, 4) {
                tg_rng[ki] = tg_below(18446744073709551615);
            }
        }
        ki = ki + 1;
    }
    let keep = tg_ch(1, TG_KEEP) || tg_total_mode != 0;
    let f = 0;
    while f < tg_nf fuel TG_MAXF {
        tg_function(f);
        f = f + 1;
    }
    let tries = 0;
    while tries < 512 fuel 512 {
        tv_main();
        if tv_trap == 0 || tv_why == 9 || keep != 0 {
            break;
        }
        if tries == 500 || tg_repair(tv_trap, tv_why) == 0 {
            tg_slow = wadd(tg_slow, 1);
            return 1;
        }
        tg_repairs = wadd(tg_repairs, 1);
        tries = tries + 1;
    }
    if tv_trap != 0 && tv_why == 9 {
        tg_slow = wadd(tg_slow, 1);
        return 1;
    }
    if tv_trap != 0 {
        tg_kept = wadd(tg_kept, 1);
    }
    tg_print();
    return 0;
}

// The program's text from the AST into tg_p.
fn tg_print() -> u64 {
    // Printing allocates number nodes it drops after.
    let mark = tg_n;
    tg_pn = 0;
    tg_w(T_HEAD);
    let ki = 0;
    while ki < TG_NG fuel TG_NG {
        if tg_rng[ki] != 0 {
            tg_w(T_RANGE);
            tg_dec(tg_rng[ki]);
            tg_c1(')');
            tg_c1(' ');
        }
        tg_w(T_VAR);
        tg_name('g', ki);
        tg_w(T_U64);
        tg_c1(';');
        tg_c1(10);
        ki = ki + 1;
    }
    ki = 0;
    while ki < TG_NK fuel TG_NK {
        tg_w(T_CONST);
        tg_name('K', ki);
        tg_eq();
        tg_pe(tg_num(tg_kv[ki]), 0, 0);
        tg_c1(';');
        tg_c1(10);
        ki = ki + 1;
    }
    let f = 0;
    while f < tg_nf fuel TG_MAXF {
        tg_pfn(f);
        f = f + 1;
    }
    tg_pmain();
    tg_n = mark;
    return 0;
}
@kinds("a test or tool driver: compares its A_, E_, I_, O_, S_, T_ kinds as numbers");
