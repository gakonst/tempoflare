// Differential fuzzing of tl0c's call-graph capability rules, for fuzz_tlc
// caps (built with tests/fuzz_tlc.tl, whose tf_spawn, tf_path and paths it
// uses, and tests/lib/tl0_gen.tl's rng).
//
//   fuzz_tlc caps DIR SEED N TLC [FEAT]
//       Program i (SEED + i) is k (2 to 7) functions f0.. of (a, d), each
//       a few statements over a direct call graph drawn at random (calls
//       guarded by d < 3, so every run ends), and main (@trusted) calling
//       some of them. Each function may carry @effect(eN) and @grant(eN)
//       (one or two names), @run or @init; bodies allocate (arena_alloc,
//       syscall6 of brk, of the const KA = 12, of a local) or not
//       (syscall6 of 39 or of the const KN = 39, call2 never reached,
//       a call in a comment). Most programs are repaired to be valid and
//       some then broken once (a grant dropped, an allocation added where
//       @run reaches): near misses.
//       The oracle is the drawn graph, not the checker: tl0c/effects.tl's
//       rule (every direct caller of an @effect(e) function holds
//       @effect(e) or @grant(e), else 90) over the drawn edges, and
//       tl0c/safety.tl's @run (no function a @run function reaches by
//       direct calls allocates, else 61) by reachability; a repeated or
//       malformed @effect / @grant is 60. call2 is a raw site (no edge).
//       TLC build0 must exit 0 or 1 with "tl0c: error N line L". A build
//       the oracle says breaks a rule is UNSOUND; a rejection the oracle
//       says is fine is counted as over-strict per N (a failure only when
//       N is none of the rules' numbers). Failing programs are kept as
//       DIR/caps-SEED.tl. Exits 1 on any failure.
//       FEAT bit 1 (a tlc with @once): some functions are @once, guarded
//       on G0 or G1 ("if G == 0 { region }", "if G != 0 { return a; }" or
//       "if G == 1 { return a; }"), with near misses (a statement before
//       the guard, an else, a guard on a parameter, a set to 7, an
//       allocation, a or nothing, a reset elsewhere, a reset after a block
//       that shadows G, a set on only some paths, an early return, a
//       region that calls back into its function). The static oracle adds
//       73 (74 allowed with it) for the shapes and assignments the rule
//       names and for a well-shaped region that may run twice (a set on
//       only some paths, an early return, or a call before the set that
//       reaches the function again), and drops a region's calls and allocations from @run's
//       reach. The rule's invariant is that a region runs at most once:
//       every region counts its runs in oc[i] and main exits 3 when one
//       ran twice, so an accepted program that exits 3 is UNSOUND too
//       (with the draw's reasons: c a set on only some paths, r an early
//       return, e a call back in, s a shadowed reset).
//   fuzz_tlc cprint SEED [FEAT]
//       Program SEED's text on stdout.

const CZ_CAP = 65536;
const CZ_MF = 9;
const CZ_MS = 16;
const CZ_NONE = 18446744073709551615;

var cz_b: [u8; CZ_CAP];
@capacity(CZ_CAP, fatal) var cz_n: u64;
// The text table, '|'-separated (the CT_ constants).
var cz_txt: [u8; 1536] = "fn f|(a: u64, d: u64) -> u64 {\n|    acc = acc ^ |;\n|    if d < 3 {\n    |    }\n|(a, d + 1)|(a + 1, d + 1)|    if d < 3 && a != 5 {\n    |    if d < 3 && f|(a, d + 1) == 5 {\n        acc = acc ^ 1;\n    }\n|    if d > 1000000 {\n        acc = acc ^ call2(a, a, d);\n    }\n|    // f|(a, d + 1) is not called here\n|arena_alloc(8)|syscall6(|, 0, 0, 0, 0, 0, 0)|    if a == a {\n        let kn = 39;\n    |    if a == a {\n        let kn = 39;\n        acc = acc ^ kn;\n    }\n|    return acc;\n}\n|var acc: u64;\nconst KA = 12;\nconst KN = 39;\n|@effect(e|@grant(e|)\n|@run\n|@init\n|@once\n|@trusted(\"harness\")\n|fn main() -> u64 {\n|    acc = acc ^ f|, 0);\n|    return 0;\n}\n@legacy;\n|var oc: [u64; 8];\nvar G0: u64;\nvar G1: u64;\n|    if G| == 0 {\n| != 0 {\n        return a;\n    }\n| == 1 {\n        return a;\n    }\n|    oc[|] = oc[|] + 1;\n|    G| = |    if a == 3 {\n    |    if a == 2 {\n        return a;\n    }\n|    if a == a {\n        let G| = 1;\n        acc = acc ^ G|;\n    }\n|    if oc[|] > 1 {\n        return 3;\n    }\n|    acc = acc ^ 1;\n|    } else {\n        acc = acc ^ 2;\n    }\n|    if a == 0 {\n|@effect(e0)\n@effect(e1)\n|@grant(e0)\n@grant(e1)\n|@effect(7)\n|@grant()\n|, d + 1)|39|12|KN|KA|kn|";
var cz_ts: [u64; 64];
var cz_te: [u64; 64];

const CT_FN = 0;
const CT_SIG = 1;
const CT_ACC = 2;
const CT_SEMI = 3;
const CT_IFD = 4;
const CT_END = 5;
const CT_A1 = 6;
const CT_A2 = 7;
const CT_IFDA = 8;
const CT_IFDC = 9;
const CT_COND = 10;
const CT_RAW = 11;
const CT_CMT = 12;
const CT_CMT2 = 13;
const CT_ALLOC = 14;
const CT_SYS = 15;
const CT_SYSE = 16;
const CT_LETBLK = 17;
const CT_SHBLK = 18;
const CT_RET = 19;
const CT_PRE = 20;
const CT_EFF = 21;
const CT_GRANT = 22;
const CT_RPN = 23;
const CT_RUN = 24;
const CT_INIT = 25;
const CT_ONCE = 26;
const CT_MAIN = 27;
const CT_MAINH = 28;
const CT_MC = 29;
const CT_MC2 = 30;
const CT_MEND = 31;
const CT_OVARS = 32;
const CT_IFG = 33;
const CT_EQ0 = 34;
const CT_NE0 = 35;
const CT_EQ1 = 36;
const CT_OC1 = 37;
const CT_OC2 = 38;
const CT_OC3 = 39;
const CT_G = 40;
const CT_EQS = 41;
const CT_IFA3 = 42;
const CT_ERET = 43;
const CT_SHG1 = 44;
const CT_SHG2 = 45;
const CT_SHG3 = 46;
const CT_MCHK1 = 47;
const CT_MCHK2 = 48;
const CT_PRE1 = 49;
const CT_ELSE = 50;
const CT_IFPA = 51;
const CT_BAD1 = 52;
const CT_A3 = 56;
const CT_N39 = 57;
const CT_N12 = 58;
const CT_KN = 59;
const CT_KA = 60;
const CT_KNL = 61;

// Statement kinds (cz_sk): calls (edges to cz_sa, and cz_sb for CK_NEST),
// raw and comment sites (no edge), allocation sites and not, and @once's
// resets of G(cz_sa); CK_MAIN is main's call of cz_sa with argument cz_sb.
const CK_CALL = 1;
const CK_CALLA = 2;
const CK_NEST = 3;
const CK_COND = 4;
const CK_RAW = 5;
const CK_CMT = 6;
const CK_ALLOC = 7;
const CK_SYS39 = 8;
const CK_SYS12 = 9;
const CK_SYSKN = 10;
const CK_SYSKA = 11;
const CK_SYSLOC = 12;
const CK_SYSSH = 13;
const CK_RESET = 14;
const CK_SHRESET = 15;
const CK_MAIN = 20;

// The draw: k functions, main at index k (k is 2 to 7, so main's index
// is below CZ_MF).
@range(7) var cz_k: u64;
var cz_feat: u64;
var cz_cap: [u64; CZ_MF];
var cz_gr: [u64; CZ_MF];
var cz_run: [u64; CZ_MF];
var cz_ini: [u64; CZ_MF];
var cz_bad: [u64; CZ_MF];
// @once: 0 none, 1 "== 0" block, 2 "!= 0" return, 3 "== 1" return, 4 a
// statement before the guard, 5 an else, 6 a guard on a parameter.
var cz_once: [u64; CZ_MF];
var cz_og: [u64; CZ_MF];
// The region's set of G: 0 "= 1", 1 "= 7", 2 "= arena_alloc(8)", 3 none,
// 4 "= a", 5 "= 1" only when a == 3.
var cz_set: [u64; CZ_MF];
var cz_eret: [u64; CZ_MF];
@range(CZ_MS) var cz_ns: [u64; CZ_MF];
var cz_sk: [u64; 144];
var cz_sa: [u64; 144];
var cz_sb: [u64; 144];
var cz_sr: [u64; 144];
var cz_rr: [u64; CZ_MF];
var cz_q: [u64; CZ_MF];

// Counts.
var cz_acc: u64;
var cz_rej: u64;
var cz_over: u64;
var cz_uns: u64;
var cz_twice: u64;
var cz_fails: u64;
var cz_rj: [u64; 128];
var cz_os: [u64; 128];
var cz_tags: u64;

var cz_msg: [u8; 256] = "programs |accepted |rejected |over-strict |UNSOUND |fail |seed |expected |got |run status |once-twice |build status |no error number |unexpected error |over-strict errors|rejected errors|";
var cz_ms: [u64; 20];
var cz_me: [u64; 20];
var cz_names: [u8; 32] = "c.tl\0c.err\0c.out\0c.bin\0";
var cz_path: [u64; 4];

fn cz_init() -> u64 {
    let k = 0;
    let s = 0;
    let i = 0;
    while i < 1536 && k < 64 fuel 1536 {
        if cz_txt[i] == '|' {
            cz_ts[k] = s;
            cz_te[k] = i;
            k = k + 1;
            s = i + 1;
        }
        i = i + 1;
    }
    k = 0;
    s = 0;
    i = 0;
    while i < 256 && k < 20 fuel 256 {
        if cz_msg[i] == '|' {
            cz_ms[k] = s;
            cz_me[k] = i;
            k = k + 1;
            s = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

@pre(k < 20) fn cz_word(k: u64) -> u64 {
    let i = cz_ms[k];
    let e = cz_me[k];
    while i < e && i < 256 fuel 256 {
        put(cz_msg[i]);
        i = i + 1;
    }
    return 0;
}

fn cz_c(c: u64) -> u64 {
    if cz_n >= CZ_CAP {
        exit(5);
    }
    cz_b[cz_n] = c;
    cz_n = cz_n + 1;
    return 0;
}

@pre(t < 64) fn cz_s(t: u64) -> u64 {
    let i = cz_ts[t];
    let e = cz_te[t];
    while i < e && i < 1536 fuel 1536 {
        cz_c(cz_txt[i]);
        i = i + 1;
    }
    return 0;
}

// v in decimal (p is a power of ten at most v, so it stays at most 10^19
// and the counts q change nothing).
fn cz_num(v: u64) -> u64 {
    let p = 1;
    let q = 0;
    while q < 20 && p <= 1000000000000000000 && v / p >= 10 fuel 20 {
        q = q + 1;
        p = p * 10;
    }
    q = 0;
    while q < 21 && p > 0 fuel 21 {
        q = q + 1;
        cz_c('0' + v / p % 10);
        p = p / 10;
    }
    return 0;
}

fn cz_r(k: u64) -> u64 {
    return tg_below(k);
}

// main's call arguments: 0, 1, 2, 3, 5 or 7.
fn cz_arg() -> u64 {
    let r = cz_r(6);
    if r == 4 {
        return 5;
    }
    if r == 5 {
        return 7;
    }
    return r;
}

// ---- the draw ----

// Statement s of function i: a call (half), a raw or comment site, an
// allocation or not.
fn cz_draw_stmt(i: u64, s: u64) -> u64 {
    let j = i * CZ_MS + s;
    let r = cz_r(20);
    let kd = CK_CALL;
    if r >= 4 && r < 6 {
        kd = CK_CALLA;
    } else if r >= 6 && r < 8 {
        kd = CK_NEST;
    } else if r >= 8 && r < 10 {
        kd = CK_COND;
    } else if r >= 10 && r < 19 {
        kd = r - 5;
    } else if r == 19 {
        kd = CK_ALLOC;
    }
    cz_sk[j] = kd;
    cz_sa[j] = cz_r(cz_k);
    cz_sb[j] = cz_r(cz_k);
    cz_sr[j] = 0;
    return 0;
}

// Whether function c is a well-shaped @once, and whether its statement j
// is in its region (the rest of the body for the return guards).
fn cz_good(c: u64) -> u64 {
    return cz_feat != 0 && cz_once[c] >= 1 && cz_once[c] <= 3;
}

fn cz_inreg(c: u64, j: u64) -> u64 {
    return cz_good(c) && (cz_sr[j] != 0 || cz_once[c] >= 2);
}

fn cz_alloc_kind(kd: u64) -> u64 {
    return kd == CK_ALLOC || kd == CK_SYS12 || kd == CK_SYSKA || kd == CK_SYSLOC;
}

// Callee e (0 or 1) of statement j, or CZ_NONE.
fn cz_callee(j: u64, e: u64) -> u64 {
    let kd = cz_sk[j];
    if e == 0 && (kd == CK_CALL || kd == CK_CALLA || kd == CK_NEST || kd == CK_COND || kd == CK_MAIN) {
        return cz_sa[j];
    }
    if e == 1 && kd == CK_NEST {
        return cz_sb[j];
    }
    return CZ_NONE;
}

// Whether c's call of d breaks the effect rule.
fn cz_bad_edge(c: u64, d: u64) -> u64 {
    return cz_cap[d] != 0 && cz_cap[d] != cz_cap[c] && cz_cap[d] != cz_gr[c];
}

// What @run reaches (cz_rr), by direct calls outside well-shaped regions.
// (Each function enters the queue once, so nq stays at most cz_k + 1.)
fn cz_reach() -> u64 {
    let nq = 0;
    let i = 0;
    while i <= cz_k fuel CZ_MF {
        cz_rr[i] = cz_run[i];
        if cz_run[i] != 0 {
            if nq >= CZ_MF {
                exit(5);
            }
            cz_q[nq] = i;
            nq = nq + 1;
        }
        i = i + 1;
    }
    let h = 0;
    while h < nq && h < CZ_MF fuel CZ_MF {
        let c = cz_q[h];
        h = h + 1;
        let s = 0;
        while s < cz_ns[c] && s < CZ_MS fuel CZ_MS {
            let j = c * CZ_MS + s;
            let e = 0;
            while e < 2 && cz_inreg(c, j) == 0 fuel 2 {
                // A callee is CZ_NONE or a function index (below CZ_MF).
                let d = cz_callee(j, e);
                if d < CZ_MF && cz_rr[d] == 0 {
                    if nq >= CZ_MF {
                        exit(5);
                    }
                    cz_rr[d] = 1;
                    cz_q[nq] = d;
                    nq = nq + 1;
                }
                e = e + 1;
            }
            s = s + 1;
        }
    }
    return 0;
}

// Whether function c allocates outside a well-shaped region.
fn cz_allocs(c: u64) -> u64 {
    let s = 0;
    while s < cz_ns[c] && s < CZ_MS fuel CZ_MS {
        let j = c * CZ_MS + s;
        if cz_alloc_kind(cz_sk[j]) && cz_inreg(c, j) == 0 {
            return 1;
        }
        s = s + 1;
    }
    // G set to an allocation with no region (a bad shape).
    return cz_feat != 0 && cz_once[c] >= 4 && cz_set[c] == 2;
}

// Effect repair: a caller missing a grant takes it when it has none, else
// the call becomes a comment (main's is dropped).
fn cz_fix_effects() -> u64 {
    let c = 0;
    while c <= cz_k fuel CZ_MF {
        let s = 0;
        while s < cz_ns[c] && s < CZ_MS fuel CZ_MS {
            let j = c * CZ_MS + s;
            let e = 0;
            while e < 2 fuel 2 {
                let d = cz_callee(j, e);
                if d < CZ_MF && cz_bad_edge(c, d) {
                    if cz_gr[c] == 0 {
                        cz_gr[c] = cz_cap[d];
                    } else if cz_sk[j] == CK_MAIN {
                        cz_sk[j] = 0;
                    } else {
                        cz_sk[j] = CK_CMT;
                    }
                }
                e = e + 1;
            }
            s = s + 1;
        }
        c = c + 1;
    }
    return 0;
}

// @run repair: nothing @run reaches allocates.
fn cz_fix_run() -> u64 {
    cz_reach();
    let c = 0;
    while c <= cz_k fuel CZ_MF {
        if cz_rr[c] != 0 {
            let s = 0;
            while s < cz_ns[c] && s < CZ_MS fuel CZ_MS {
                let j = c * CZ_MS + s;
                if cz_alloc_kind(cz_sk[j]) {
                    cz_sk[j] = CK_SYS39;
                }
                s = s + 1;
            }
            if cz_feat != 0 && cz_once[c] >= 4 && cz_set[c] == 2 {
                cz_set[c] = 0;
            }
        }
        c = c + 1;
    }
    return 0;
}

fn cz_gen(seed: u64) -> u64 {
    tg_rs = wmul(seed, 0x2545f4914f6cdd1d) ^ 0xca95;
    cz_n = 0;
    // (tg_below(n) is below n, so each % n below changes no draw.)
    cz_k = 2 + cz_r(6) % 6;
    let ne = 1 + cz_r(2);
    let i = 0;
    while i <= cz_k fuel CZ_MF {
        cz_cap[i] = 0;
        cz_gr[i] = 0;
        if cz_r(3) == 0 && i < cz_k {
            cz_cap[i] = 1 + cz_r(ne);
        }
        if cz_r(3) == 0 {
            cz_gr[i] = 1 + cz_r(ne);
        }
        cz_run[i] = cz_r(4) == 0;
        cz_ini[i] = cz_r(8) == 0 && i < cz_k;
        cz_bad[i] = 0;
        if cz_r(60) == 0 && i < cz_k {
            cz_bad[i] = 1 + cz_r(4) % 4;
        }
        cz_once[i] = 0;
        cz_og[i] = cz_r(2);
        cz_set[i] = 0;
        cz_eret[i] = 0;
        if cz_feat != 0 && i < cz_k && cz_r(3) == 0 {
            let r = cz_r(20);
            cz_once[i] = 1;
            if r >= 7 && r < 12 {
                cz_once[i] = 2;
            } else if r >= 12 && r < 16 {
                cz_once[i] = 3;
            } else if r >= 16 && r < 19 {
                cz_once[i] = r - 12;
            }
            r = cz_r(20);
            if r >= 9 && r < 11 {
                cz_set[i] = 1;
            } else if r >= 11 && r < 13 {
                cz_set[i] = 2;
            } else if r == 13 {
                cz_set[i] = 3;
            } else if r == 14 {
                cz_set[i] = 4;
            } else if r >= 15 {
                cz_set[i] = 5;
            }
            cz_eret[i] = cz_r(6) == 0;
        }
        if i < cz_k {
            let ns = 1 + cz_r(5) % 5;
            cz_ns[i] = ns;
            let s = 0;
            while s < ns fuel CZ_MS {
                cz_draw_stmt(i, s);
                if cz_once[i] != 0 {
                    cz_sr[i * CZ_MS + s] = cz_r(2);
                }
                s = s + 1;
            }
            if cz_feat != 0 && cz_r(10) == 0 {
                let j = i * CZ_MS + ns;
                cz_sk[j] = CK_RESET + cz_r(2) % 2;
                cz_sa[j] = cz_r(2);
                cz_sr[j] = 0;
                cz_ns[i] = ns + 1;
            }
        } else {
            let ns = 1 + cz_r(cz_k + 4) % (cz_k + 4);
            if cz_feat != 0 {
                ns = 2 + cz_r(11) % 11;
            }
            cz_ns[i] = ns;
            let s = 0;
            while s < ns fuel CZ_MS {
                let j = i * CZ_MS + s;
                cz_sk[j] = CK_MAIN;
                cz_sa[j] = cz_r(cz_k);
                cz_sb[j] = cz_arg();
                cz_sr[j] = 0;
                s = s + 1;
            }
        }
        i = i + 1;
    }
    // Repair most draws, then break one rule again in some of them.
    if cz_r(5) < 3 {
        cz_fix_effects();
        if cz_r(3) == 0 {
            let c = cz_r(cz_k + 1) % (cz_k + 1);
            cz_gr[c] = 0;
        }
    }
    if cz_r(5) < 3 {
        cz_fix_run();
        if cz_r(4) == 0 {
            let c = cz_r(cz_k) % CZ_MF;
            let ns = cz_ns[c];
            if cz_rr[c] != 0 && ns < CZ_MS {
                let j = c * CZ_MS + ns;
                // arena_alloc, syscall6(12, ...) or syscall6(KA, ...).
                cz_sk[j] = CK_ALLOC + 2 * (cz_r(3) % 3);
                cz_sr[j] = 0;
                cz_ns[c] = ns + 1;
            }
        }
    }
    cz_emit();
    return 0;
}

// ---- the text ----

fn cz_sys(t: u64) -> u64 {
    cz_s(CT_ACC);
    cz_s(CT_SYS);
    cz_s(t);
    cz_s(CT_SYSE);
    cz_s(CT_SEMI);
    return 0;
}

fn cz_gset(g: u64) -> u64 {
    cz_s(CT_G);
    cz_num(g);
    cz_s(CT_EQS);
    return 0;
}

fn cz_stmt(j: u64) -> u64 {
    let kd = cz_sk[j];
    let a = cz_sa[j];
    if kd == CK_CALL || kd == CK_CALLA || kd == CK_NEST {
        if kd == CK_CALLA {
            cz_s(CT_IFDA);
        } else {
            cz_s(CT_IFD);
        }
        cz_s(CT_ACC);
        cz_c('f');
        cz_num(a);
        if kd == CK_CALL {
            cz_s(CT_A1);
        } else if kd == CK_CALLA {
            cz_s(CT_A2);
        } else {
            cz_c('(');
            cz_c('f');
            cz_num(cz_sb[j]);
            cz_s(CT_A1);
            cz_s(CT_A3);
        }
        cz_s(CT_SEMI);
        cz_s(CT_END);
    } else if kd == CK_COND {
        cz_s(CT_IFDC);
        cz_num(a);
        cz_s(CT_COND);
    } else if kd == CK_RAW {
        cz_s(CT_RAW);
    } else if kd == CK_CMT {
        cz_s(CT_CMT);
        cz_num(a);
        cz_s(CT_CMT2);
    } else if kd == CK_ALLOC {
        cz_s(CT_ACC);
        cz_s(CT_ALLOC);
        cz_s(CT_SEMI);
    } else if kd == CK_SYS39 {
        cz_sys(CT_N39);
    } else if kd == CK_SYS12 {
        cz_sys(CT_N12);
    } else if kd == CK_SYSKN {
        cz_sys(CT_KN);
    } else if kd == CK_SYSKA {
        cz_sys(CT_KA);
    } else if kd == CK_SYSLOC {
        cz_s(CT_LETBLK);
        cz_sys(CT_KNL);
        cz_s(CT_END);
    } else if kd == CK_SYSSH {
        cz_s(CT_SHBLK);
        cz_sys(CT_KN);
    } else if kd == CK_RESET || kd == CK_SHRESET {
        if kd == CK_SHRESET {
            cz_s(CT_SHG1);
            cz_num(a);
            cz_s(CT_SHG2);
            cz_num(a);
            cz_s(CT_SHG3);
        }
        cz_gset(a);
        cz_c('0');
        cz_s(CT_SEMI);
    } else if kd == CK_MAIN {
        cz_s(CT_MC);
        cz_num(a);
        cz_c('(');
        cz_num(cz_sb[j]);
        cz_s(CT_MC2);
    }
    return 0;
}

// Function i's statements drawn in (r 1) or out of (r 0) its region.
fn cz_stmts(i: u64, r: u64) -> u64 {
    let s = 0;
    while s < cz_ns[i] && s < CZ_MS fuel CZ_MS {
        let j = i * CZ_MS + s;
        if (cz_sr[j] != 0) == r {
            cz_stmt(j);
        }
        s = s + 1;
    }
    return 0;
}

// The region of @once function i: its run count, an early return, its
// statements, the set of G.
fn cz_region(i: u64) -> u64 {
    cz_s(CT_OC1);
    cz_num(i);
    cz_s(CT_OC2);
    cz_num(i);
    cz_s(CT_OC3);
    if cz_eret[i] != 0 {
        cz_s(CT_ERET);
    }
    cz_stmts(i, 1);
    let st = cz_set[i];
    if st == 5 {
        cz_s(CT_IFA3);
    }
    if st != 3 {
        cz_gset(cz_og[i]);
        if st == 0 || st == 5 {
            cz_c('1');
        } else if st == 1 {
            cz_c('7');
        } else if st == 2 {
            cz_s(CT_ALLOC);
        } else {
            cz_c('a');
        }
        cz_s(CT_SEMI);
    }
    if st == 5 {
        cz_s(CT_END);
    }
    return 0;
}

fn cz_attrs(i: u64) -> u64 {
    let bd = cz_bad[i];
    if bd != 0 {
        cz_s(CT_BAD1 + bd - 1);
    }
    let cp = cz_cap[i];
    if cp != 0 {
        cz_s(CT_EFF);
        cz_num(cp - 1);
        cz_s(CT_RPN);
    }
    let gr = cz_gr[i];
    if gr != 0 {
        cz_s(CT_GRANT);
        cz_num(gr - 1);
        cz_s(CT_RPN);
    }
    if cz_run[i] != 0 {
        cz_s(CT_RUN);
    }
    if cz_ini[i] != 0 {
        cz_s(CT_INIT);
    }
    if cz_once[i] != 0 {
        cz_s(CT_ONCE);
    }
    return 0;
}

fn cz_fn(i: u64) -> u64 {
    cz_attrs(i);
    cz_s(CT_FN);
    cz_num(i);
    cz_s(CT_SIG);
    let o = cz_once[i];
    if o == 0 {
        cz_stmts(i, 0);
    } else if o == 2 || o == 3 {
        cz_s(CT_IFG);
        cz_num(cz_og[i]);
        if o == 2 {
            cz_s(CT_NE0);
        } else {
            cz_s(CT_EQ1);
        }
        cz_region(i);
        cz_stmts(i, 0);
    } else {
        if o == 4 {
            cz_s(CT_PRE1);
        }
        if o == 6 {
            cz_s(CT_IFPA);
        } else {
            cz_s(CT_IFG);
            cz_num(cz_og[i]);
            cz_s(CT_EQ0);
        }
        cz_region(i);
        if o == 5 {
            cz_s(CT_ELSE);
        } else {
            cz_s(CT_END);
        }
        cz_stmts(i, 0);
    }
    cz_s(CT_RET);
    return 0;
}

fn cz_emit() -> u64 {
    cz_s(CT_PRE);
    if cz_feat != 0 {
        cz_s(CT_OVARS);
    }
    let i = 0;
    while i < cz_k fuel CZ_MF {
        cz_fn(i);
        i = i + 1;
    }
    cz_s(CT_MAIN);
    cz_attrs(cz_k);
    cz_s(CT_MAINH);
    cz_stmts(cz_k, 0);
    i = 0;
    while i < cz_k fuel CZ_MF {
        if cz_once[i] != 0 {
            cz_s(CT_MCHK1);
            cz_num(i);
            cz_s(CT_MCHK2);
        }
        i = i + 1;
    }
    cz_s(CT_MEND);
    return 0;
}

// ---- the oracle ----

const CE_60 = 1;
const CE_61 = 2;
const CE_90 = 4;
const CE_73 = 8;

// Whether some well-shaped @once function guards on G(g) (with "== 1"
// for one1).
fn cz_guards(g: u64, one1: u64) -> u64 {
    let i = 0;
    while i < cz_k fuel CZ_MF {
        if cz_good(i) && cz_og[i] == g && (one1 == 0 || cz_once[i] == 3) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The rules the draw breaks (CE_ bits).
fn cz_expect() -> u64 {
    let i = 0;
    while i <= cz_k fuel CZ_MF {
        if cz_bad[i] != 0 {
            return CE_60;
        }
        i = i + 1;
    }
    let m = 0;
    let c = 0;
    while c <= cz_k fuel CZ_MF {
        let s = 0;
        while s < cz_ns[c] && s < CZ_MS fuel CZ_MS {
            let j = c * CZ_MS + s;
            let e = 0;
            while e < 2 fuel 2 {
                let d = cz_callee(j, e);
                if d < CZ_MF && cz_bad_edge(c, d) {
                    m = m | CE_90;
                }
                e = e + 1;
            }
            // A reset of a guard var assigns the global G 0 outside a
            // region, whether or not a closed block before it shadowed G;
            // a local G in G's own @once function is 73 too.
            if (cz_sk[j] == CK_RESET || cz_sk[j] == CK_SHRESET) && cz_guards(cz_sa[j], 0) {
                m = m | CE_73;
            }
            if cz_sk[j] == CK_SHRESET && cz_once[c] != 0 && cz_og[c] == cz_sa[j] {
                m = m | CE_73;
            }
            s = s + 1;
        }
        c = c + 1;
    }
    cz_reach();
    c = 0;
    while c <= cz_k fuel CZ_MF {
        if cz_rr[c] != 0 && cz_allocs(c) {
            m = m | CE_61;
        }
        c = c + 1;
    }
    i = 0;
    while cz_feat != 0 && i < cz_k fuel CZ_MF {
        let o = cz_once[i];
        let st = cz_set[i];
        if o >= 4 {
            m = m | CE_73;
        } else if o != 0 {
            if st == 3 || st == 4 {
                m = m | CE_73;
            }
            if (st == 1 || st == 2) && cz_guards(cz_og[i], 1) {
                m = m | CE_73;
            }
        }
        i = i + 1;
    }
    // tl0c rejects a well-shaped region that may run twice (a set on only
    // some paths, an early return before the set, a call back in) with 73.
    if cz_feat != 0 {
        cz_why();
        if (cz_tags & 7) != 0 {
            m = m | CE_73;
        }
    }
    return m;
}

// The CE_ bit of tl0c error e, or 0 when no rule here has that number.
fn cz_bit(e: u64) -> u64 {
    if e == 60 {
        return CE_60;
    }
    if e == 61 {
        return CE_61;
    }
    if e == 90 {
        return CE_90;
    }
    if cz_feat != 0 && (e == 73 || e == 74) {
        return CE_73;
    }
    return 0;
}

// Add d to the queue cz_q of what cz_why reaches.
var cz_nq: u64;
// (d is CZ_NONE or a function index; each enters once, so cz_nq stays at
// most cz_k.)
fn cz_push(d: u64) -> u64 {
    if d < CZ_MF && cz_rr[d] == 0 {
        let nq = cz_nq;
        if nq >= CZ_MF {
            exit(5);
        }
        cz_rr[d] = 1;
        cz_q[nq] = d;
        cz_nq = nq + 1;
    }
    return 0;
}

// The draw's reasons a region may run twice (cz_tags: 1 c, 2 r, 4 e, 8 s).
fn cz_why() -> u64 {
    cz_tags = 0;
    let i = 0;
    while i <= cz_k fuel CZ_MF {
        let s = 0;
        while s < cz_ns[i] && s < CZ_MS fuel CZ_MS {
            if cz_sk[i * CZ_MS + s] == CK_SHRESET {
                cz_tags = cz_tags | 8;
            }
            s = s + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < cz_k fuel CZ_MF {
        if cz_good(i) {
            if cz_set[i] == 5 {
                cz_tags = cz_tags | 1;
            }
            if cz_eret[i] != 0 {
                cz_tags = cz_tags | 2;
            }
            // Whether the region's callees before the set of G reach i.
            let d = 0;
            while d < cz_k fuel CZ_MF {
                cz_rr[d] = 0;
                d = d + 1;
            }
            cz_nq = 0;
            let s = 0;
            while s < cz_ns[i] && s < CZ_MS fuel CZ_MS {
                let j = i * CZ_MS + s;
                if cz_inreg(i, j) && cz_sr[j] != 0 {
                    cz_push(cz_callee(j, 0));
                    cz_push(cz_callee(j, 1));
                }
                s = s + 1;
            }
            let h = 0;
            while h < cz_nq && h < CZ_MF fuel CZ_MF {
                let c = cz_q[h];
                h = h + 1;
                s = 0;
                while s < cz_ns[c] && s < CZ_MS fuel CZ_MS {
                    cz_push(cz_callee(c * CZ_MS + s, 0));
                    cz_push(cz_callee(c * CZ_MS + s, 1));
                    s = s + 1;
                }
            }
            if cz_rr[i] != 0 {
                cz_tags = cz_tags | 4;
            }
        }
        i = i + 1;
    }
    return 0;
}

// ---- running ----

fn cz_paths() -> u64 {
    let k = 0;
    let i = 0;
    while k < 4 && i < 32 fuel 4 {
        let n = 0;
        while i < 32 && cz_names[i] != 0 fuel 32 {
            tf_buf[n] = cz_names[i];
            n = n + 1;
            i = i + 1;
        }
        cz_path[k] = tf_path(n);
        i = i + 1;
        k = k + 1;
    }
    return 0;
}

// tl0c's error number N from "tl0c: error N line L" on stderr, or CZ_NONE.
// (tl0c's error numbers have a few digits: one past 10^17 is no number.)
fn cz_errno() -> u64 {
    if tf_got == 0 {
        return CZ_NONE;
    }
    let n = sys_read_file(cz_path[1], tf_got, TF_CAP);
    if n < 13 || n > TF_CAP || load8(tf_got) != 't' || load8(tf_got + 6) != 'e' || load8(tf_got + 11) != ' ' {
        return CZ_NONE;
    }
    let v = 0;
    let i = 12;
    while i < n && i < 32 fuel 20 {
        let c = load8(tf_got + i);
        if c < '0' || c > '9' {
            break;
        }
        if v >= 100000000000000000 {
            return CZ_NONE;
        }
        v = v * 10 + c - '0';
        i = i + 1;
    }
    if i == 12 {
        return CZ_NONE;
    }
    return v;
}

fn cz_mask(m: u64) -> u64 {
    if (m & CE_60) != 0 {
        put_num(60);
        put(' ');
    }
    if (m & CE_61) != 0 {
        put_num(61);
        put(' ');
    }
    if (m & CE_90) != 0 {
        put_num(90);
        put(' ');
    }
    if (m & CE_73) != 0 {
        put_num(73);
        put(' ');
    }
    return 0;
}

// Keep the text as DIR/caps-SEED.tl and say why (message w, value v, the
// oracle's errors m).
fn cz_keep(seed: u64, w: u64, v: u64, m: u64) -> u64 {
    cz_word(6);
    put_num(seed);
    put(' ');
    cz_word(w);
    put_num(v);
    put(' ');
    cz_word(7);
    cz_mask(m);
    if w == 10 {
        cz_why();
        if (cz_tags & 1) != 0 {
            put('c');
        }
        if (cz_tags & 2) != 0 {
            put('r');
        }
        if (cz_tags & 4) != 0 {
            put('e');
        }
        if (cz_tags & 8) != 0 {
            put('s');
        }
    }
    put(10);
    tf_buf[0] = 'c';
    tf_buf[1] = 'a';
    tf_buf[2] = 'p';
    tf_buf[3] = 's';
    tf_buf[4] = '-';
    let n = 5;
    let p = 1;
    let q = 0;
    while q < 19 && p <= 1000000000000000000 && seed / p >= 10 fuel 19 {
        q = q + 1;
        p = p * 10;
    }
    q = 0;
    while q < 20 && p > 0 fuel 20 {
        q = q + 1;
        tf_buf[n] = '0' + seed / p % 10;
        n = n + 1;
        p = p / 10;
    }
    tf_buf[n] = '.';
    tf_buf[n + 1] = 't';
    tf_buf[n + 2] = 'l';
    sys_write_file(tf_path(n + 3), bufaddr(cz_b), cz_n);
    flush();
    return 0;
}

// One program: 0 rejected, 1 accepted, 2 failed (UNSOUND or other).
fn cz_one(seed: u64, tlc: u64) -> u64 {
    cz_gen(seed);
    let m = cz_expect();
    if sys_write_file(cz_path[0], bufaddr(cz_b), cz_n) != 0 {
        exit(4);
    }
    let av = tf_av2(tlc, bufaddr(tf_build0));
    let st = tf_spawn(av, cz_path[0], cz_path[3], cz_path[1], 120);
    if st == 1 {
        let e = cz_errno();
        if e == CZ_NONE {
            cz_fails = wadd(cz_fails, 1);
            cz_keep(seed, 12, 0, m);
            return 2;
        }
        let b = cz_bit(e);
        if b == 0 {
            cz_fails = wadd(cz_fails, 1);
            cz_keep(seed, 13, e, m);
            return 2;
        }
        // The counts stay below the run's fuel: wadd never wraps here.
        cz_rj[e & 127] = wadd(cz_rj[e & 127], 1);
        if (m & b) == 0 {
            cz_over = wadd(cz_over, 1);
            cz_os[e & 127] = wadd(cz_os[e & 127], 1);
        }
        return 0;
    }
    if st != 0 {
        cz_fails = wadd(cz_fails, 1);
        cz_keep(seed, 11, st, m);
        return 2;
    }
    if m != 0 {
        cz_uns = wadd(cz_uns, 1);
        cz_keep(seed, 4, 0, m);
        return 2;
    }
    if cz_feat != 0 {
        let r = tf_spawn(tf_av2(cz_path[3], 0), tf_null, cz_path[2], cz_path[1], 20);
        if r == 3 {
            cz_uns = wadd(cz_uns, 1);
            cz_twice = wadd(cz_twice, 1);
            cz_keep(seed, 10, r, m);
            return 2;
        }
        if r != 0 {
            cz_fails = wadd(cz_fails, 1);
            cz_keep(seed, 9, r, m);
            return 2;
        }
    }
    return 1;
}

// "rejected errors N:count ..." (t 0) or "over-strict errors ..." (t 1).
fn cz_table(w: u64, t: u64) -> u64 {
    cz_word(w);
    let e = 0;
    while e < 128 fuel 128 {
        let v = cz_rj[e];
        if t == 1 {
            v = cz_os[e];
        }
        if v != 0 {
            put(' ');
            put_num(e);
            put(':');
            put_num(v);
        }
        e = e + 1;
    }
    put(10);
    return 0;
}

fn cz_run() -> u64 {
    tf_dir = sys_argv(2);
    tf_dn = sys_n;
    let seed = tf_num(sys_argv(3));
    let n = tf_num(sys_argv(4));
    let tlc = sys_argv(5);
    cz_feat = 0;
    if argc() > 6 {
        cz_feat = tf_num(sys_argv(6)) & 1;
    }
    tf_paths();
    cz_init();
    cz_paths();
    let i = 0;
    while i < n && i < 100000000 fuel 100000000 {
        // Seeds are small and the counts below the fuel: wadd never wraps.
        let r = cz_one(wadd(seed, i), tlc);
        if r == 1 {
            cz_acc = wadd(cz_acc, 1);
        } else if r == 0 {
            cz_rej = wadd(cz_rej, 1);
        }
        i = i + 1;
    }
    cz_word(0);
    put_num(n);
    put(' ');
    cz_word(1);
    put_num(cz_acc);
    put(' ');
    cz_word(2);
    put_num(cz_rej);
    put(' ');
    cz_word(3);
    put_num(cz_over);
    put(' ');
    cz_word(4);
    put_num(cz_uns);
    put(' ');
    cz_word(10);
    put_num(cz_twice);
    put(' ');
    cz_word(5);
    put_num(cz_fails);
    put(10);
    cz_table(15, 0);
    cz_table(14, 1);
    flush();
    return cz_uns != 0 || cz_fails != 0;
}

fn cz_print() -> u64 {
    cz_init();
    cz_feat = 0;
    if argc() > 3 {
        cz_feat = tf_num(sys_argv(3)) & 1;
    }
    cz_gen(tf_num(sys_argv(2)));
    let i = 0;
    while i < cz_n fuel CZ_CAP {
        put(cz_b[i]);
        i = i + 1;
    }
    flush();
    return 0;
}
@kinds("a test or tool driver: compares its CK_ kinds as numbers");
