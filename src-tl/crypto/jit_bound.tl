// crypto/jit_bound.tl: what one call into a generated page runs, computed
// from the page's bytes with x86dec.tl, the decoder tl0c's @insns budgets
// decode compiled code with (docs/ARCHITECTURE.md, "Static instruction
// budgets", @jit). Needs rt.tl, x86dec.tl, jit_map.tl (jm_nb reads the
// page's bytes) and x86_jit.tl. It keeps no globals: its state is one
// block of JB_SZ bytes from rt_mmap per check, so a program that links it
// gains no static data, and the node builds link it last, so its code moves
// no other function (node/sources.sh JITCK).
//
//   jb_bound(b, f, n) -> e   decodes the page at f (n bytes; 0: up to its
//                            last nonzero byte, the ret every builder ends
//                            with) into block b (jb_new) and bounds its
//                            longest path from offset 0 to a ret:
//                            C + K * T instructions for T >= 1 trips of its
//                            loop (the times control enters the loop's top),
//                            C and K at jb_g(b, JB_W_C), jb_g(b, JB_W_K), its
//                            instructions at JB_W_N; 0, or a JB_E* code when
//                            it has no bound
//   jb_check(f, c, k, w)     at setup, right after page f was built: halts
//                            (exit 22, a line on stderr naming builder w,
//                            x86_jit.tl's perf-map name index) unless
//                            C + K * T <= c + k * T for every T >= 1, that
//                            is K <= k and C + K <= c + k (c + k * T: what
//                            the page's users declare with @jit)
//   jb_build_plain(), jb_build_avx(), jb_build8()
//                            x86_jit.tl's keccak builders, then jb_check
//                            against keccak.tl's KJ_C/KJ_K and KJ8_C/KJ8_K
//                            (keccak_jit.tl's kj_build* call these)
//
// The pages it bounds (anything else is a JB_E* error, so never a bound
// that is not computed):
//   - every byte decodes (no TZ_K_UNK), no call or jmp through a register,
//     every branch target an instruction start inside the page, and no
//     path runs off the page's end;
//   - at most one loop: one backward branch (jcc or jmp, at the loop's
//     end) to its top; branches from outside the loop go only to its top;
//     inside it, forward branches and exits;
//   - a call rel goes to a subroutine, straight-line code ending in ret,
//     counted where it is called (the call, the body and its ret);
//   - the stack: pushes and pops balance on every path (the same depth where
//     paths meet and around the loop), every ret is at depth 0 (so it returns
//     to the caller, or from a subroutine to its call: never to a pushed address), and
//     nothing else names rsp (no rsp-based memory, no write of rsp).
// A trip runs at most L_back instructions (top to the backward branch,
// taken) and the last one at most L_last (top to an exit), so a path
// through the loop counts (T - 1) L_back + L_last; K is L_back, C the
// longest path at T = 1 less K.

const JB_T = 512;                // branch targets and pending edges in a page
const JB_S = 64;                 // subroutines in a page
const JB_BIG = 1099511627776;    // counts stay below it (else JB_EBIG)
const JB_EUNK = 1;               // a byte the decoder does not know
const JB_EIND = 2;               // a call or jmp through a register
const JB_ETGT = 3;               // a branch target off the page or inside an instruction
const JB_ELOOP = 4;              // a second backward branch
const JB_EINTO = 5;              // a branch into the loop past its top
const JB_ESUB = 6;               // a subroutine that is not straight-line
const JB_EEND = 7;               // a path runs off the page's end
const JB_EBIG = 8;               // tables full or counts too large
const JB_ESTK = 10;              // the stack: unbalanced, a ret off depth 0, or rsp named

// The block's words: x86dec.tl's (words 0 .. 31, XD_W_USER the page's
// address), then the bound, the walk's counters and tables, the message.
const JB_W_C = 32;
const JB_W_K = 33;
const JB_W_N = 34;               // the page's instructions (all of them)
const JB_W_TOP = 35;             // its loop: top, the backward branch (JB_BIG: none)
const JB_W_BACK = 36;
const JB_W_NTG = 37;
const JB_W_NS = 38;
const JB_W_NP = 39;
const JB_W_MN = 40;              // the message's length
const JB_W_TG = 64;              // branch targets (JB_T)
const JB_W_ST = 576;             // subroutine entries and their counts (JB_S each)
const JB_W_SC = 640;
const JB_W_PT = 704;             // pending forward edges: target, lane, count, stack depth (JB_T each)
const JB_W_PL = 1216;
const JB_W_PV = 1728;
const JB_W_PD = 2240;
const JB_W_MSG = 2752;           // the message (256 bytes)
const JB_WORDS = 2784;
const JB_SZ = 22272;             // JB_WORDS * 8

// Word w of block b (0 past its JB_WORDS), and setting it.
@total @span(b, JB_SZ) fn jb_g(b: u64, w: u64) -> u64 {
    if w >= JB_WORDS {
        return 0;
    }
    return load64(b + 8 * w);
}

@total @span(b, JB_SZ) fn jb_s(b: u64, w: u64, v: u64) -> u64 {
    if w < JB_WORDS {
        store64(b + 8 * w, v);
    }
    return 0;
}

// A fresh block (zeroed by mmap(2)).
@span(return, JB_SZ) fn jb_new() -> u64 {
    return rt_mmap(JB_SZ);
}

// The shared decoder's bytes (x86dec.tl xd_dec): byte q of the page at the
// block's XD_W_USER word (an x86_jit.tl page, XJ_PAGE bytes, readable).
@total @span(s, XD_SZ) fn xd_byte(s: u64, q: u64) -> u64 {
    if q >= XJ_PAGE {
        return 0;
    }
    return jm_nb(xd_get(s, XD_W_USER), q);
}

@total fn jb_add(a: u64, b: u64) -> u64 {
    if a >= JB_BIG || b >= JB_BIG {
        return JB_BIG;
    }
    return a + b;
}

@total fn jb_max(a: u64, b: u64) -> u64 {
    if a > b {
        return a;
    }
    return b;
}

// What the instruction xd_dec just decoded does to the stack: 0 nothing
// (or a call or ret, which the walk handles), 1 a push, 2 a pop, 3
// anything else that names rsp (refused): rsp-based memory, a write or read
// of rsp as a general register, pop rsp, enter, leave.
@total @span(b, JB_SZ) fn jb_stk(b: u64) -> u64 {
    let op = xd_get(b, XD_W_OP);
    let map = xd_get(b, XD_W_MAP);
    if xd_get(b, XD_W_MEM) && xd_get(b, XD_W_BASE) == 4 {
        return 3;
    }
    if xd_get(b, XD_W_VEX) == 0 && map == 0 {
        if op == 0xc8 || op == 0xc9 {
            return 3;
        }
        if (op >= 0x58 && op <= 0x5f) || (op >= 0x91 && op <= 0x97) || (op >= 0xb8 && op <= 0xbf) {
            if ((op & 7) | (xd_get(b, XD_W_XB) << 3)) == 4 {
                return 3;
            }
        }
    }
    if xd_get(b, XD_W_K) == TZ_K_PUSH {
        return 1;
    }
    if xd_get(b, XD_W_K) == TZ_K_POP {
        if xd_get(b, XD_W_RM3) == 4 {
            return 3;
        }
        return 2;
    }
    if xd_get(b, XD_W_VEX) == 0 && map == 1 && (op == 0xa0 || op == 0xa8) {
        return 1;
    }
    if xd_get(b, XD_W_VEX) == 0 && map == 1 && (op == 0xa1 || op == 0xa9) {
        return 2;
    }
    if xd_get(b, XD_W_K) == TZ_K_CALL || xd_get(b, XD_W_K) == TZ_K_RET {
        return 0;
    }
    if xd_get(b, XD_W_K) != TZ_K_VEC {
        if (xd_get(b, XD_W_REGOP) == 0 && xd_get(b, XD_W_REGX) == 4) || xd_get(b, XD_W_RM3) == 4 || (xd_get(b, XD_W_VEX) != 0 && xd_get(b, XD_W_VV) == 4) {
            return 3;
        }
        return 0;
    }
    // vector forms with a general-register operand
    if map == 1 && op == 0x7e && xd_get(b, XD_W_RM3) == 4 {
        return 3;
    }
    if map == 1 && (op == 0x50 || op == 0xd7 || op == 0x2c || op == 0x2d || op == 0x93) && xd_get(b, XD_W_REGX) == 4 {
        return 3;
    }
    if map == 3 && op >= 0x14 && op <= 0x17 && xd_get(b, XD_W_RM3) == 4 {
        return 3;
    }
    return 0;
}

// The count of the subroutine at t (decoded by jb_scan), or JB_BIG.
@total @span(b, JB_SZ) fn jb_sub(b: u64, t: u64) -> u64 {
    let i = 0;
    while i < jb_g(b, JB_W_NS) && i < JB_S fuel JB_S {
        if jb_g(b, JB_W_ST + i) == t {
            return jb_g(b, JB_W_SC + i);
        }
        i = i + 1;
    }
    return JB_BIG;
}

// The subroutine at t: straight-line code to its ret; its count (the ret
// included) into the table. 0, or a JB_E* code.
@span(b, JB_SZ) fn jb_subscan(b: u64, t: u64, n: u64) -> u64 {
    if jb_sub(b, t) < JB_BIG {
        return 0;
    }
    if jb_g(b, JB_W_NS) >= JB_S {
        return JB_EBIG;
    }
    let p = t;
    let c = 0;
    let dep = 0;
    let it = 0;
    while it < 65536 && p < n fuel 65536 {
        it = it + 1;
        let l = xd_dec(b, p);
        if xd_get(b, XD_W_K) == TZ_K_UNK {
            return JB_EUNK;
        }
        c = jb_add(c, 1);
        let sk = jb_stk(b);
        if sk == 3 {
            return JB_ESTK;
        } else if sk == 1 {
            dep = jb_add(dep, 1);
        } else if sk == 2 {
            if dep == 0 {
                return JB_ESTK;
            }
            dep = dep - 1;
        }
        if xd_get(b, XD_W_BR) == XD_BR_RET {
            if dep != 0 {
                return JB_ESTK;
            }
            let s = jb_g(b, JB_W_NS);
            if s >= JB_S {
                return JB_EBIG;
            }
            jb_s(b, JB_W_ST + s, t);
            jb_s(b, JB_W_SC + s, c);
            jb_s(b, JB_W_NS, s + 1);
            return 0;
        }
        if xd_get(b, XD_W_BR) != 0 {
            return JB_ESUB;
        }
        p = jb_add(p, l);
    }
    return JB_ESUB;
}

// Pass 1: every instruction decodes; the branch targets, the loop (the one
// backward branch) and the subroutines. 0, or a JB_E* code.
@span(b, JB_SZ) fn jb_scan(b: u64, n: u64) -> u64 {
    jb_s(b, JB_W_NTG, 0);
    jb_s(b, JB_W_NS, 0);
    jb_s(b, JB_W_N, 0);
    jb_s(b, JB_W_TOP, JB_BIG);
    jb_s(b, JB_W_BACK, JB_BIG);
    let p = 0;
    let it = 0;
    while it < 65536 && p < n fuel 65536 {
        it = it + 1;
        let l = xd_dec(b, p);
        if xd_get(b, XD_W_K) == TZ_K_UNK {
            return JB_EUNK;
        }
        if xd_get(b, XD_W_BR) == XD_BR_ICALL || xd_get(b, XD_W_BR) == XD_BR_IJMP {
            return JB_EIND;
        }
        if jb_add(p, l) > n {
            return JB_EEND;
        }
        jb_s(b, JB_W_N, jb_add(jb_g(b, JB_W_N), 1));
        if xd_get(b, XD_W_BR) == XD_BR_JCC || xd_get(b, XD_W_BR) == XD_BR_JMP || xd_get(b, XD_W_BR) == XD_BR_CALL {
            let t = xd_get(b, XD_W_TGT);
            if t >= n {
                return JB_ETGT;
            }
            let g = jb_g(b, JB_W_NTG);
            if g >= JB_T {
                return JB_EBIG;
            }
            jb_s(b, JB_W_TG + g, t);
            jb_s(b, JB_W_NTG, g + 1);
            if t <= p && xd_get(b, XD_W_BR) != XD_BR_CALL {
                if jb_g(b, JB_W_BACK) != JB_BIG {
                    return JB_ELOOP;
                }
                jb_s(b, JB_W_TOP, t);
                jb_s(b, JB_W_BACK, p);
            }
        }
        p = jb_add(p, l);
    }
    // the subroutines (after the loop is known: none inside it)
    p = 0;
    it = 0;
    while it < 65536 && p < n fuel 65536 {
        it = it + 1;
        let l = xd_dec(b, p);
        if xd_get(b, XD_W_BR) == XD_BR_CALL {
            let t = xd_get(b, XD_W_TGT);
            if jb_g(b, JB_W_BACK) != JB_BIG && t > jb_g(b, JB_W_TOP) && t <= jb_g(b, JB_W_BACK) {
                return JB_EINTO;
            }
            let e = jb_subscan(b, t, n);
            if e != 0 {
                return e;
            }
        }
        p = jb_add(p, l);
    }
    return 0;
}

// A pending edge to t on lane ln (0 a path before the loop, 1 one through
// it, 2 inside it, counting from its top) with count v. 0, or JB_EBIG.
@total @span(b, JB_SZ) fn jb_push(b: u64, t: u64, ln: u64, v: u64, dp: u64) -> u64 {
    let i = jb_g(b, JB_W_NP);
    if i >= JB_T {
        return JB_EBIG;
    }
    jb_s(b, JB_W_PT + i, t);
    jb_s(b, JB_W_PL + i, ln);
    jb_s(b, JB_W_PV + i, v);
    jb_s(b, JB_W_PD + i, dp);
    jb_s(b, JB_W_NP, i + 1);
    return 0;
}

// A lane reached with depth dp where it already holds depth d (r: it was
// reached): the depth, or JB_BIG when they differ.
@total fn jb_dmeet(r: u64, d: u64, dp: u64) -> u64 {
    if r != 0 && d != dp {
        return JB_BIG;
    }
    return dp;
}

// The longest paths (pass 2): sets jb_g(b, JB_W_C) and jb_g(b, JB_W_K). 0, or a JB_E* code.
@span(b, JB_SZ) fn jb_paths(b: u64, n: u64) -> u64 {
    jb_s(b, JB_W_NP, 0);
    let r0 = 1;                  // lane 0: reached, count before this instruction, stack depth
    let v0 = 0;
    let d0 = 0;
    let r1 = 0;                  // lane 1: through the loop (its last trip counted)
    let v1 = 0;
    let d1 = 0;
    let rw = 0;                  // inside the loop: reached, count from its top
    let w = 0;
    let dw = 0;
    let ent = 0;                 // the loop's entry count and depth (lane 0 at its top)
    let edep = 0;
    let lr = 0;                  // the loop is reached
    let lb = 0;                  // L_back
    let inl = 0;
    let c0 = 0;                  // the longest paths to a ret: lane 0, lane 1
    let c1 = 0;
    let p = 0;
    let it = 0;
    while it < 65536 && p < n fuel 65536 {
        it = it + 1;
        let l = xd_dec(b, p);
        let q = jb_add(p, l);
        // no target inside this instruction
        let j = 0;
        while j < jb_g(b, JB_W_NTG) && j < JB_T fuel JB_T {
            let t = jb_g(b, JB_W_TG + j);
            if t > p && t < q {
                return JB_ETGT;
            }
            j = j + 1;
        }
        // the pending edges that land here (the same depth on every edge)
        j = 0;
        let ir = 0;
        while ir < JB_T && j < jb_g(b, JB_W_NP) && j < JB_T fuel JB_T {
            ir = ir + 1;
            if jb_g(b, JB_W_PT + j) == p {
                let ln = jb_g(b, JB_W_PL + j);
                let v = jb_g(b, JB_W_PV + j);
                let dp = jb_g(b, JB_W_PD + j);
                if ln == 0 {
                    d0 = jb_dmeet(r0, d0, dp);
                    if r0 == 0 {
                        v0 = v;
                    }
                    r0 = 1;
                    v0 = jb_max(v0, v);
                } else if ln == 1 {
                    d1 = jb_dmeet(r1, d1, dp);
                    if r1 == 0 {
                        v1 = v;
                    }
                    r1 = 1;
                    v1 = jb_max(v1, v);
                } else {
                    dw = jb_dmeet(rw, dw, dp);
                    if rw == 0 {
                        w = v;
                    }
                    rw = 1;
                    w = jb_max(w, v);
                }
                if d0 == JB_BIG || d1 == JB_BIG || dw == JB_BIG {
                    return JB_ESTK;
                }
                let np = jb_g(b, JB_W_NP);
                if np == 0 || np > JB_T {
                    return JB_EBIG;
                }
                let m = np - 1;
                jb_s(b, JB_W_PT + j, jb_g(b, JB_W_PT + m));
                jb_s(b, JB_W_PL + j, jb_g(b, JB_W_PL + m));
                jb_s(b, JB_W_PV + j, jb_g(b, JB_W_PV + m));
                jb_s(b, JB_W_PD + j, jb_g(b, JB_W_PD + m));
                jb_s(b, JB_W_NP, m);
            } else {
                j = j + 1;
            }
        }
        if p == jb_g(b, JB_W_TOP) {
            if r1 != 0 {
                return JB_ELOOP;
            }
            inl = 1;
            lr = r0;
            ent = v0;
            edep = d0;
            rw = r0;
            w = 0;
            dw = d0;
            r0 = 0;
            v0 = 0;
        }
        let br = xd_get(b, XD_W_BR);
        let t = xd_get(b, XD_W_TGT);
        let cost = 1;
        if br == XD_BR_CALL {
            cost = jb_add(1, jb_sub(b, t));
        }
        // the stack: a push or pop moves every reached lane's depth; a ret
        // must be at depth 0; nothing else may name rsp
        let sk = jb_stk(b);
        if sk == 3 && (r0 != 0 || r1 != 0 || (inl != 0 && rw != 0)) {
            return JB_ESTK;
        }
        if inl != 0 {
            if rw != 0 {
                let wn = jb_add(w, cost);
                if br == XD_BR_JCC || br == XD_BR_JMP {
                    if p == jb_g(b, JB_W_BACK) {
                        if dw != edep {
                            return JB_ESTK;
                        }
                        lb = jb_max(lb, wn);
                    } else if t > jb_g(b, JB_W_BACK) {
                        if jb_push(b, t, 1, jb_add(ent, wn), dw) != 0 {
                            return JB_EBIG;
                        }
                    } else if t > p {
                        if jb_push(b, t, 2, wn, dw) != 0 {
                            return JB_EBIG;
                        }
                    } else {
                        return JB_ELOOP;
                    }
                    if br == XD_BR_JMP {
                        rw = 0;
                    }
                } else if br == XD_BR_RET {
                    if dw != 0 {
                        return JB_ESTK;
                    }
                    c1 = jb_max(c1, jb_add(ent, wn));
                    rw = 0;
                } else if sk == 1 {
                    dw = jb_add(dw, 1);
                } else if sk == 2 {
                    if dw == 0 {
                        return JB_ESTK;
                    }
                    dw = dw - 1;
                }
                w = wn;
            }
            if p == jb_g(b, JB_W_BACK) {
                if rw != 0 {
                    d1 = jb_dmeet(r1, d1, dw);
                    if d1 == JB_BIG {
                        return JB_ESTK;
                    }
                    if r1 == 0 {
                        v1 = 0;
                    }
                    r1 = 1;
                    v1 = jb_max(v1, jb_add(ent, w));
                }
                inl = 0;
                rw = 0;
            }
        } else {
            if br == XD_BR_JCC || br == XD_BR_JMP {
                if jb_g(b, JB_W_BACK) != JB_BIG && t > jb_g(b, JB_W_TOP) && t <= jb_g(b, JB_W_BACK) {
                    return JB_EINTO;
                }
                if t <= p {
                    return JB_ELOOP;
                }
                if r0 != 0 {
                    if jb_push(b, t, 0, jb_add(v0, cost), d0) != 0 {
                        return JB_EBIG;
                    }
                }
                if r1 != 0 {
                    if t == jb_g(b, JB_W_TOP) {
                        return JB_ELOOP;
                    }
                    if jb_push(b, t, 1, jb_add(v1, cost), d1) != 0 {
                        return JB_EBIG;
                    }
                }
                if br == XD_BR_JMP {
                    r0 = 0;
                    r1 = 0;
                }
            } else if br == XD_BR_RET {
                if (r0 != 0 && d0 != 0) || (r1 != 0 && d1 != 0) {
                    return JB_ESTK;
                }
                if r0 != 0 {
                    c0 = jb_max(c0, jb_add(v0, cost));
                }
                if r1 != 0 {
                    c1 = jb_max(c1, jb_add(v1, cost));
                }
                r0 = 0;
                r1 = 0;
            } else if sk == 1 {
                d0 = jb_add(d0, 1);
                d1 = jb_add(d1, 1);
            } else if sk == 2 {
                if (r0 != 0 && d0 == 0) || (r1 != 0 && d1 == 0) {
                    return JB_ESTK;
                }
                if d0 > 0 {
                    d0 = d0 - 1;
                }
                if d1 > 0 {
                    d1 = d1 - 1;
                }
            }
            v0 = jb_add(v0, cost);
            v1 = jb_add(v1, cost);
        }
        p = q;
    }
    if r0 != 0 || r1 != 0 || rw != 0 {
        return JB_EEND;
    }
    if jb_g(b, JB_W_NP) != 0 {
        return JB_ETGT;
    }
    let k = 0;
    if lr != 0 {
        k = lb;
    }
    let cm = jb_max(c0, c1);
    if cm >= JB_BIG || k >= JB_BIG {
        return JB_EBIG;
    }
    jb_s(b, JB_W_K, k);
    jb_s(b, JB_W_C, 0);
    if cm > k {
        jb_s(b, JB_W_C, cm - k);
    }
    return 0;
}


// The page at f, n bytes (0: up to its last nonzero byte): its bound into
// block b. 0, or a JB_E* code.
@span(b, JB_SZ) fn jb_bound(b: u64, f: u64, n: u64) -> u64 {
    jb_s(b, JB_W_C, 0);
    jb_s(b, JB_W_K, 0);
    xd_set(b, XD_W_USER, f);
    let m = n;
    if m == 0 {
        let q = XJ_PAGE;
        let it = 0;
        while it < XJ_PAGE && q > 0 && m == 0 fuel XJ_PAGE {
            it = it + 1;
            q = q - 1;
            if xd_byte(b, q) != 0 {
                m = q + 1;
            }
        }
    }
    if m == 0 || m > XJ_PAGE {
        return JB_EEND;
    }
    xd_set(b, XD_W_LIM, m);
    let e = jb_scan(b, m);
    if e != 0 {
        return e;
    }
    return jb_paths(b, m);
}

// ---- the setup check ----

// Byte c onto the block's message.
@total @span(b, JB_SZ) fn jb_pc(b: u64, c: u64) -> u64 {
    let i = jb_g(b, JB_W_MN);
    if i < 256 {
        store8(b + 8 * JB_W_MSG + i, c & 255);
        jb_s(b, JB_W_MN, i + 1);
    }
    return 0;
}

@total @span(b, JB_SZ) fn jb_pn(b: u64, v: u64) -> u64 {
    // the digits least significant first, then reversed in place
    let st = jb_g(b, JB_W_MN);
    let x = v;
    let n = 0;
    while n < 20 fuel 20 {
        jb_pc(b, 48 + x % 10);
        x = x / 10;
        n = n + 1;
        if x == 0 {
            break;
        }
    }
    let en = jb_g(b, JB_W_MN);
    if st >= en || en > 256 {
        return 0;
    }
    let i = st;
    let j = en - 1;
    while i < j && j < 256 fuel 256 {
        let o = b + 8 * JB_W_MSG;
        let t = load8(o + i);
        store8(o + i, load8(o + j));
        store8(o + j, t);
        i = i + 1;
        j = j - 1;
    }
    return 0;
}

// x86_jit.tl's perf-map name w (its builders' names, space-separated).
@total @span(b, JB_SZ) fn jb_pname(b: u64, w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 128 fuel 128 {
        if xj_jm_names[i] == 32 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 128 && xj_jm_names[i] != 32 && xj_jm_names[i] != 0 fuel 128 {
        jb_pc(b, xj_jm_names[i]);
        i = i + 1;
    }
    return 0;
}

// The diagnostic halt (tl0c/det.tl): writes its message to stderr and exits.
world jit_bound_os {
    out: jb_halt;
}

// Writes the message to stderr and halts (exit 22).
@span(b, JB_SZ) fn jb_halt(b: u64) -> ! {
    jb_pc(b, 10);
    let n = jb_g(b, JB_W_MN);
    if n > 256 {
        n = 256;
    }
    syscall6(1, 2, b + 8 * JB_W_MSG, n, 0, 0, 0);
    rt_fatal(22);
    return 0;
}

fn jb_check(f: u64, c: u64, k: u64, w: u64) -> u64 {
    let b = jb_new();
    let e = jb_bound(b, f, 0);
    let bc = jb_g(b, JB_W_C);
    let bk = jb_g(b, JB_W_K);
    if e == 0 && bk <= k && jb_add(bc, bk) <= jb_add(c, k) {
        return 0;
    }
    jb_pc(b, 'j');
    jb_pc(b, 'i');
    jb_pc(b, 't');
    jb_pc(b, ' ');
    jb_pc(b, 'b');
    jb_pc(b, 'o');
    jb_pc(b, 'u');
    jb_pc(b, 'n');
    jb_pc(b, 'd');
    jb_pc(b, ':');
    jb_pc(b, ' ');
    jb_pname(b, w);
    if e != 0 {
        jb_pc(b, ' ');
        jb_pc(b, 'p');
        jb_pc(b, 'a');
        jb_pc(b, 'g');
        jb_pc(b, 'e');
        jb_pc(b, ' ');
        jb_pc(b, 'h');
        jb_pc(b, 'a');
        jb_pc(b, 's');
        jb_pc(b, ' ');
        jb_pc(b, 'n');
        jb_pc(b, 'o');
        jb_pc(b, ' ');
        jb_pc(b, 'b');
        jb_pc(b, 'o');
        jb_pc(b, 'u');
        jb_pc(b, 'n');
        jb_pc(b, 'd');
        jb_pc(b, ' ');
        jb_pc(b, '(');
        jb_pc(b, 'e');
        jb_pc(b, 'r');
        jb_pc(b, 'r');
        jb_pc(b, 'o');
        jb_pc(b, 'r');
        jb_pc(b, ' ');
        jb_pn(b, e);
        jb_pc(b, ')');
        return jb_halt(b);
    }
    jb_pc(b, ' ');
    jb_pc(b, 'p');
    jb_pc(b, 'a');
    jb_pc(b, 'g');
    jb_pc(b, 'e');
    jb_pc(b, ' ');
    jb_pc(b, 'd');
    jb_pc(b, 'e');
    jb_pc(b, 'c');
    jb_pc(b, 'o');
    jb_pc(b, 'd');
    jb_pc(b, 'e');
    jb_pc(b, 's');
    jb_pc(b, ' ');
    jb_pc(b, 't');
    jb_pc(b, 'o');
    jb_pc(b, ' ');
    jb_pn(b, bc);
    jb_pc(b, ' ');
    jb_pc(b, '+');
    jb_pc(b, ' ');
    jb_pn(b, bk);
    jb_pc(b, ' ');
    jb_pc(b, '*');
    jb_pc(b, ' ');
    jb_pc(b, 't');
    jb_pc(b, 'r');
    jb_pc(b, 'i');
    jb_pc(b, 'p');
    jb_pc(b, 's');
    jb_pc(b, ',');
    jb_pc(b, ' ');
    jb_pc(b, 'o');
    jb_pc(b, 'v');
    jb_pc(b, 'e');
    jb_pc(b, 'r');
    jb_pc(b, ' ');
    jb_pc(b, 'i');
    jb_pc(b, 't');
    jb_pc(b, 's');
    jb_pc(b, ' ');
    jb_pc(b, 'd');
    jb_pc(b, 'e');
    jb_pc(b, 'c');
    jb_pc(b, 'l');
    jb_pc(b, 'a');
    jb_pc(b, 'r');
    jb_pc(b, 'e');
    jb_pc(b, 'd');
    jb_pc(b, ' ');
    jb_pn(b, c);
    jb_pc(b, ' ');
    jb_pc(b, '+');
    jb_pc(b, ' ');
    jb_pn(b, k);
    jb_pc(b, ' ');
    jb_pc(b, '*');
    jb_pc(b, ' ');
    jb_pc(b, 't');
    jb_pc(b, 'r');
    jb_pc(b, 'i');
    jb_pc(b, 'p');
    jb_pc(b, 's');
    return jb_halt(b);
}

// keccak_jit.tl's builders: each page checked against keccak.tl's consts.
fn jb_build_plain() -> u64 {
    let f = xj_keccak_build();
    jb_check(f, KJ_C, KJ_K, 4);
    return f;
}

fn jb_build_avx() -> u64 {
    let f = xjk_build();
    jb_check(f, KJ_C, KJ_K, 6);
    return f;
}

fn jb_build8() -> u64 {
    let f = xjk8_build();
    jb_check(f, KJ8_C, KJ8_K, 7);
    return f;
}
@kinds("outside the node: compares its TZ_, XD_ kinds as numbers");
