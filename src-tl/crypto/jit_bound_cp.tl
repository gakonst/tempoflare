// crypto/jit_bound_cp.tl: chacha_jit.tl's pages through crypto/jit_bound.tl's
// setup check, as jit_bound.tl's jb_build_* are for the keccak pages. Needs
// jit_bound.tl (and what it needs), chacha_jit.tl and chacha20poly1305.tl.
// Linked right after jit_bound.tl by the programs that link chacha_jit.tl
// (the validator puts both last: scripts/node-devnet/build-validator.sh), so
// its code moves no other function; no globals.
//   jb_build_cc()   chacha_jit.tl's cj_cc_build (ChaCha20, AVX-512), then
//                   halts (exit 22, a line on stderr) unless its page is
//                   within chacha20poly1305.tl's CP_CC_C + CP_CC_K * T
//   jb_build_py()   cj_py_build (Poly1305), against CP_PY_C + CP_PY_K * T
//   jb_build_cc16() cj_cc16_build (16-block ChaCha20, AVX-512), against
//                   CP_CC16_C + CP_CC16_K * T
//   jb_build_pz()   cj_pz_build (IFMA Poly1305), against CP_PZ_C +
//                   CP_PZ_K * T
// cp_use_jit calls these in place of the builders (the same call); T is the
// count the caller passes in rsi, the page loop's counter: ct_cc_jcall's ng,
// ct_py_jcall's nb, ct_cc16_jcall's n16; ct_pz_jcall's ng is one more than
// its page's trips (T <= ng).

// The low n bytes of v (little-endian, n <= 8) onto block b's message.
@total @span(b, JB_SZ) fn jb_p8(b: u64, v: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 8 fuel 8 {
        jb_pc(b, (v >> (8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// chacha_jit.tl's perf-map name w (cj_jm_names, space-separated) onto the
// message.
@total @span(b, JB_SZ) fn jb_cpname(b: u64, w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 72 fuel 72 {
        if cj_jm_names[i] == 32 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 72 && cj_jm_names[i] != 32 && cj_jm_names[i] != 0 fuel 72 {
        jb_pc(b, cj_jm_names[i]);
        i = i + 1;
    }
    return 0;
}

// jit_bound.tl's jb_check for chacha_jit.tl's page w (cj_jm_names): the
// same test and the same message.
fn jb_cp_check(f: u64, c: u64, k: u64, w: u64) -> u64 {
    let b = jb_new();
    let e = jb_bound(b, f, 0);
    let bc = jb_g(b, JB_W_C);
    let bk = jb_g(b, JB_W_K);
    if e == 0 && bk <= k && jb_add(bc, bk) <= jb_add(c, k) {
        return 0;
    }
    jb_p8(b, 0x6e756f622074696a, 8);     // "jit boun"
    jb_p8(b, 0x203a64, 3);               // "d: "
    jb_cpname(b, w);
    if e != 0 {
        jb_p8(b, 0x6168206567617020, 8); // " page ha"
        jb_p8(b, 0x756f62206f6e2073, 8); // "s no bou"
        jb_p8(b, 0x6f7272652820646e, 8); // "nd (erro"
        jb_p8(b, 0x2072, 2);             // "r "
        jb_pn(b, e);
        jb_pc(b, ')');
        return jb_halt(b);
    }
    jb_p8(b, 0x6564206567617020, 8);     // " page de"
    jb_p8(b, 0x6f74207365646f63, 8);     // "codes to"
    jb_p8(b, 0x20, 1);
    jb_pn(b, bc);
    jb_p8(b, 0x202b20, 3);               // " + "
    jb_pn(b, bk);
    jb_p8(b, 0x7370697274202a20, 8);     // " * trips"
    jb_p8(b, 0x69207265766f202c, 8);     // ", over i"
    jb_p8(b, 0x616c636564207374, 8);     // "ts decla"
    jb_p8(b, 0x20646572, 4);             // "red "
    jb_pn(b, c);
    jb_p8(b, 0x202b20, 3);
    jb_pn(b, k);
    jb_p8(b, 0x7370697274202a20, 8);
    return jb_halt(b);
}

fn jb_build_cc() -> u64 {
    let f = cj_cc_build();
    jb_cp_check(f, CP_CC_C, CP_CC_K, 0);
    return f;
}

fn jb_build_py() -> u64 {
    let f = cj_py_build();
    jb_cp_check(f, CP_PY_C, CP_PY_K, 1);
    return f;
}

fn jb_build_cc16() -> u64 {
    let f = cj_cc16_build();
    jb_cp_check(f, CP_CC16_C, CP_CC16_K, 2);
    return f;
}

fn jb_build_pz() -> u64 {
    let f = cj_pz_build();
    jb_cp_check(f, CP_PZ_C, CP_PZ_K, 3);
    return f;
}
