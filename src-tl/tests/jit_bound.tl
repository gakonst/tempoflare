// tests/jit_bound: the generated keccak and record cipher pages'
// instruction bounds (crypto/jit_bound.tl, decoding with x86dec.tl, the
// decoder tl0c's @insns budgets use).
//   - every keccak page x86_jit.tl generates (the plain page, and the
//     AVX-512 and 8-way pages, whose builders need no CPU support) decodes
//     within keccak.tl's declared consts (KJ_C/KJ_K, KJ8_C/KJ8_K), and
//     chacha_jit.tl's ChaCha20 and Poly1305 pages (four- and 16-block
//     ChaCha20, scalar and IFMA Poly1305; their builders need no CPU
//     support) within chacha20poly1305.tl's (CP_CC_C/CP_CC_K,
//     CP_PY_C/CP_PY_K, CP_CC16_C/CP_CC16_K, CP_PZ_C/CP_PZ_K), and they
//     are tight: within 5% of the decoded bounds (a ratchet: a builder that
//     gets shorter lowers them, one that gets longer fails at setup);
//   - keccak_use_jit's and cp_use_jit's own checks (jb_check,
//     jit_bound_cp.tl's jb_cp_check) pass on this CPU's pages;
//   - on this CPU, each page's instructions:u (perf_event_open(2)) over
//     calls at several trip counts stays within its bound (stderr; skipped
//     without a counter or, for the AVX-512 pages, without AVX-512);
//   - synthetic pages: each shape jb_bound bounds, and each it rejects.
// Prints the bounds and the synthetic results (stdout, tests/crypto/
// jit_bound/expected.txt); exit 1 on a failed check. "over": jb_check on
// the plain page with a declared per-trip bound below its decoded one,
// which halts (exit 22, the message on stderr); "over cp" (two arguments):
// jb_cp_check on the Poly1305 page the same way.

@trusted("a test driver: raw page bytes, the instruction counter and calls into the generated pages");

var tb_fail: u64;
var tb_b: u64;                   // jit_bound.tl's block for the bounds below
var tb_syn_pg: u64;              // a page for the synthetic code
var tb_cmax: u64;                // the largest c + k and k of a const group
var tb_kmax: u64;
var tb_pa: [u8; 128];
var tb_fd: u64;                  // the counter's fd + 1 (0: none)
var tb_v: [u8; 8];
var tb_txt: [u8; 640] = "page \0 c \0 k \0 declared \0 insns \0 bytes \0 FAIL over its declared bound\0 FAIL no bound (error \0 FAIL not tight (5%): declared \0synthetic \0 e \0measured \0 trips \0 bound \0 FAIL measured over the bound\0 ins none\0 skipped (no AVX-512)\0keccak_use_jit pages checked: \0ret\0loop\0while\0call\0icall\0unknown\0twoloops\0into\0subjcc\0offend\0midinsn\0offpage\0pushret\0popret\0rspstore\0rspwrite\0pushpop\0pushloop\0";

fn tb_w(fd: u64, w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 640 fuel 640 {
        if tb_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 640 && tb_txt[i] != 0 fuel 640 {
        tb_c(fd, tb_txt[i]);
        i = i + 1;
    }
    return 0;
}

var tb_eb: [u8; 4096];
var tb_en: u64;
// stdout through rt.tl's put; stderr buffered here.
fn tb_c(fd: u64, c: u64) -> u64 {
    if fd == 1 {
        return put(c);
    }
    if tb_en < 4096 {
        tb_eb[tb_en] = c & 255;
        tb_en = tb_en + 1;
    }
    return 0;
}

fn tb_n(fd: u64, v: u64) -> u64 {
    if fd == 1 {
        return put_num(v);
    }
    let d = 1;
    while d <= v / 10 fuel 20 {
        d = d * 10;
    }
    while d > 0 fuel 20 {
        tb_c(fd, 48 + (v / d) % 10);
        d = d / 10;
    }
    return 0;
}

fn tb_eflush() -> u64 {
    let n = tb_en;
    if n > 4096 {
        n = 4096;
    }
    write(2, tb_eb, 0, n);
    tb_en = 0;
    return 0;
}

// Page w's perf-map name onto block b's message: x86_jit.tl's names, or
// chacha_jit.tl's for w >= 100 (100 + its index).
fn tb_name(b: u64, w: u64) -> u64 {
    if w >= 100 {
        return jb_cpname(b, w - 100);
    }
    return jb_pname(b, w);
}

// Page f's bound against the declared c0 + k0 * T; w its perf-map name.
fn tb_page(f: u64, w: u64, c0: u64, k0: u64) -> u64 {
    let b = tb_b;
    let e = jb_bound(b, f, 0);
    let jb_c = jb_g(b, JB_W_C);
    let jb_k = jb_g(b, JB_W_K);
    tb_w(1, 0);
    jb_s(b, JB_W_MN, 0);
    tb_name(b, w);
    let i = 0;
    while i < jb_g(b, JB_W_MN) && i < 256 fuel 256 {
        put(load8(b + 8 * JB_W_MSG + i));
        i = i + 1;
    }
    tb_w(1, 1);
    put_num(jb_c);
    tb_w(1, 2);
    put_num(jb_k);
    tb_w(1, 3);
    put_num(c0);
    put(' ');
    put_num(k0);
    tb_w(1, 4);
    put_num(jb_g(b, JB_W_N));
    if e != 0 {
        tb_w(1, 7);
        put_num(e);
        put(')');
        tb_fail = 1;
    } else if jb_k > k0 || jb_c + jb_k > c0 + k0 {
        tb_w(1, 6);
        tb_fail = 1;
    }
    put('\n');
    if jb_c + jb_k > tb_cmax {
        tb_cmax = jb_c + jb_k;
    }
    if jb_k > tb_kmax {
        tb_kmax = jb_k;
    }
    return 0;
}

// The declared c0 + k0 * T within 5% of the group's largest bound.
fn tb_tight(c0: u64, k0: u64) -> u64 {
    if (c0 + k0) * 100 > tb_cmax * 105 || k0 * 100 > tb_kmax * 105 {
        tb_w(1, 8);
        put_num(c0);
        put(' ');
        put_num(k0);
        put('\n');
        tb_fail = 1;
    }
    tb_cmax = 0;
    tb_kmax = 0;
    return 0;
}

// ---- synthetic pages ----

var tb_hex: [u8; 512];
// Page bytes from hex digits h (NUL-terminated) into tb_syn_pg; its bound.
fn tb_syn(w: u64, h: u64) -> u64 {
    let n = 0;
    let i = 0;
    let pg = tb_syn_pg;
    while i < 510 && load8(h + i) != 0 && n < 255 fuel 510 {
        let a = load8(h + i);
        let c = load8(h + i + 1);
        store8(pg + n, xj_hexv(a) * 16 + xj_hexv(c));
        n = n + 1;
        i = i + 2;
    }
    let b = tb_b;
    let e = jb_bound(b, pg, n);
    let jb_c = jb_g(b, JB_W_C);
    let jb_k = jb_g(b, JB_W_K);
    tb_w(1, 9);
    tb_w(1, w);
    tb_w(1, 10);
    put_num(e);
    tb_w(1, 1);
    put_num(jb_c);
    tb_w(1, 2);
    put_num(jb_k);
    put('\n');
    return e;
}

var tb_s_ret: [u8; 8] = "c3";
var tb_s_loop: [u8; 32] = "b905000000ffc975fcc3";
var tb_s_while: [u8; 32] = "83f9007404ffc9ebf7c3";
var tb_s_call: [u8; 32] = "e801000000c390c3";
var tb_s_icall: [u8; 8] = "ffd0c3";
var tb_s_unk: [u8; 8] = "06c3";
var tb_s_two: [u8; 32] = "9075fd9075fdc3";
var tb_s_into: [u8; 32] = "7403909090909075fbc3";
var tb_s_sub: [u8; 32] = "e801000000c37400c3";
var tb_s_end: [u8; 8] = "90";
var tb_s_mid: [u8; 32] = "eb01b8c3000000c3";
var tb_s_off: [u8; 8] = "eb10c3";
var tb_s_pushret: [u8; 16] = "6800000000c3";
var tb_s_popret: [u8; 8] = "58c3";
var tb_s_rspst: [u8; 16] = "48890424c3";
var tb_s_rspwr: [u8; 16] = "4889c4c3";
var tb_s_pushpop: [u8; 8] = "535bc3";
var tb_s_pushloop: [u8; 16] = "5075fdc3";

fn tb_synthetic() -> u64 {
    let e = 0;
    e = e | (tb_syn(18, bufaddr(tb_s_ret)) != 0);
    e = e | (tb_syn(19, bufaddr(tb_s_loop)) != 0);
    e = e | (tb_syn(20, bufaddr(tb_s_while)) != 0);
    e = e | (tb_syn(21, bufaddr(tb_s_call)) != 0);
    e = e | (tb_syn(22, bufaddr(tb_s_icall)) != JB_EIND);
    e = e | (tb_syn(23, bufaddr(tb_s_unk)) != JB_EUNK);
    e = e | (tb_syn(24, bufaddr(tb_s_two)) != JB_ELOOP);
    e = e | (tb_syn(25, bufaddr(tb_s_into)) != JB_EINTO);
    e = e | (tb_syn(26, bufaddr(tb_s_sub)) != JB_ESUB);
    e = e | (tb_syn(27, bufaddr(tb_s_end)) != JB_EEND);
    e = e | (tb_syn(28, bufaddr(tb_s_mid)) != JB_ETGT);
    e = e | (tb_syn(29, bufaddr(tb_s_off)) != JB_ETGT);
    e = e | (tb_syn(30, bufaddr(tb_s_pushret)) != JB_ESTK);
    e = e | (tb_syn(31, bufaddr(tb_s_popret)) != JB_ESTK);
    e = e | (tb_syn(32, bufaddr(tb_s_rspst)) != JB_ESTK);
    e = e | (tb_syn(33, bufaddr(tb_s_rspwr)) != JB_ESTK);
    e = e | (tb_syn(34, bufaddr(tb_s_pushpop)) != 0);
    e = e | (tb_syn(35, bufaddr(tb_s_pushloop)) != JB_ESTK);
    if e != 0 {
        tb_fail = 1;
    }
    return 0;
}

// ---- measured: instructions:u over one call into a page ----

// perf_event_attr: PERF_TYPE_HARDWARE, size 128, PERF_COUNT_HW_INSTRUCTIONS,
// exclude_kernel and exclude_hv; this thread, any CPU, close-on-exec.
fn tb_ins_open() -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        tb_pa[i] = 0;
        i = i + 1;
    }
    tb_pa[4] = 128;
    tb_pa[8] = 1;
    tb_pa[40] = 96;
    let fd = syscall6(298, bufaddr(tb_pa), 0, 18446744073709551615, 18446744073709551615, 8, 0);
    if fd >= 65536 {
        return 0;
    }
    tb_fd = fd + 1;
    return 1;
}

fn tb_ins() -> u64 {
    let f = tb_fd;
    if f == 0 || syscall6(0, f - 1, bufaddr(tb_v), 8, 0, 0, 0) != 8 {
        return 0;
    }
    let v = 0;
    let i = 8;
    while i > 0 fuel 8 {
        i = i - 1;
        v = (v << 8) | tb_v[i];
    }
    return v;
}

var tb_ret: u64;                 // a page that only returns: the call's own count
var tb_src: u64;                 // 136 * 40 bytes of input

@trusted("calls page f (built by x86_jit.tl, made executable) with a and b between two counter reads") fn tb_run(f: u64, a: u64, b: u64) -> u64 {
    let r0 = tb_ins();
    call2(f, a, b);
    let r1 = tb_ins();
    return wsub(r1, r0);
}

// One call of page f (a, b) at t trips against the bound c + k * t: its
// count less an empty page's (same call, same site), whose ret counts 1;
// the least of 5 tries (an interrupt during a call adds to instructions:u,
// never takes away). The plain and 8-way pages count their trips down in
// memory: tb_reset sets them again before each call.
fn tb_meas(w: u64, t: u64, f: u64, a: u64, b: u64, c: u64, k: u64) -> u64 {
    let v = 18446744073709551615;
    let r = 0;
    while r < 5 fuel 5 {
        tb_reset(w, t);
        let n0 = tb_run(tb_ret, a, b);
        tb_reset(w, t);
        let m = tb_run(f, a, b);
        let x = wsub(m, wsub(n0, 1));
        if x < v {
            v = x;
        }
        r = r + 1;
    }
    tb_w(2, 11);
    let bb = tb_b;
    jb_s(bb, JB_W_MN, 0);
    tb_name(bb, w);
    let i = 0;
    while i < jb_g(bb, JB_W_MN) && i < 256 fuel 256 {
        tb_c(2, load8(bb + 8 * JB_W_MSG + i));
        i = i + 1;
    }
    tb_w(2, 12);
    tb_n(2, t);
    tb_c(2, 32);
    tb_n(2, v);
    tb_w(2, 13);
    tb_n(2, c + k * t);
    // 2 for an interrupt's count during the call
    if v > c + k * t + 2 {
        tb_w(2, 14);
        tb_fail = 1;
    }
    tb_c(2, 10);
    return 0;
}

@trusted("fills the plain page's state block k_jit_st (880 bytes, kj_state) and the AVX-512 control block k_jit_ctl (XJK_CTL bytes, kj_ctl) at constant offsets, then calls the pages") fn tb_measure(ret: u64, avx: u64) -> u64 {
    if tb_ins_open() == 0 {
        tb_w(2, 15);
        tb_c(2, 10);
        return 0;
    }
    // the input touched first: a page fault (or a masked load's assist over
    // an untouched page) adds to instructions:u on some CPUs
    let z = 0;
    while z < 136 * 40 fuel 5440 {
        store8(tb_src + z, 0);
        z = z + 1;
    }
    tb_ret = ret;
    let st = k_jit_st;
    let t = 1;
    while t <= 33 fuel 33 {
        store64(st + 600, t);
        tb_meas(4, t, k_jit_fn, st, tb_src, KJ_C, KJ_K);
        t = t * 2;
    }
    if avx == 0 {
        tb_w(2, 16);
        tb_c(2, 10);
        return 0;
    }
    let c = k_jit_ctl;
    let n = 0;
    while n <= 4352 fuel 4353 {
        store64(c, n);
        store64(c + 8, c + 360);
        tb_meas(6, n / 136 + 1, k_jit_avx, c, tb_src, KJ_C, KJ_K);
        if n == 0 {
            n = 135;
        } else if n == 135 {
            n = 136;
        } else {
            n = n * 4;
        }
    }
    // mode 1: one permutation of the 25 lanes at dst
    store64(c + 400, 1);
    store64(c + 8, tb_src);
    tb_meas(6, 1, k_jit_avx, c, 0, KJ_C, KJ_K);
    store64(c + 400, 0);
    // the 8-way page: s steps, every lane on the zero block, tails empty
    let c8 = k8_ctl;
    let tab = c8 + K8_CTL;
    let m = 0;
    while m < 8 fuel 8 {
        store64(c8 + 480 + 16 * m, tb_src);
        store64(c8 + 488 + 16 * m, 0);
        m = m + 1;
    }
    let s = 1;
    while s <= K8_STEPS fuel 33 {
        let b = 0;
        while b < s fuel K8_STEPS {
            let j = 0;
            while j < 8 fuel 8 {
                store64(tab + 128 * b + 8 * j, c8 + 2144);
                j = j + 1;
            }
            store64(tab + 128 * b + 64, 0);
            b = b + 1;
        }
        store64(c8 + 8, tab);
        tb_meas(7, s, k_jit8, c8, 0, KJ8_C, KJ8_K);
        s = s * 2;
    }
    return 0;
}

// The trip count t of page w where it counts it down: the plain page's
// block count (k_jit_st + 600), the 8-way page's step count (k8_ctl + 0);
// the Poly1305 page's message address (cp_jpc + 48), which it advances.
@trusted("stores the trip count into the plain page's state (kj_state) or the 8-way control block (kj8_ctl), or the input address into cp_jpc") fn tb_reset(w: u64, t: u64) -> u64 {
    if w == 4 {
        store64(k_jit_st + 600, t);
    } else if w == 7 {
        store64(k8_ctl, t);
    } else if w == 101 || w == 103 {
        store64(bufaddr(cp_jpc) + 48, tb_src);
    }
    return 0;
}

var tb_dst: u64;                 // 4096 bytes the ChaCha20 page writes

// chacha_jit.tl's pages on this CPU, T = the count in rsi: the Poly1305
// page at nb = 1 .. 256 blocks of tb_src (always: plain x86-64), the
// ChaCha20 page at ng = 1 .. 16 groups and the 16-block one at n16 = 1 .. 4
// from tb_src to tb_dst (AVX-512 only), the IFMA Poly1305 page at ng = 1 ..
// 32 groups of eight blocks of tb_src (rc 3: IFMA), through the control
// blocks cp_use_jit set up (cp_jinit, cp_jpinit).
fn tb_measure_cp(rc: u64) -> u64 {
    let avx = rc >= 2;
    if tb_fd == 0 {
        return 0;
    }
    let z = 0;
    while z < 4096 fuel 4096 {
        store8(tb_dst + z, 0);
        z = z + 1;
    }
    let p = bufaddr(cp_jpc);
    z = 0;
    while z < 7 fuel 7 {
        store64(p + 8 * z, 0);
        z = z + 1;
    }
    let nb = 1;
    while nb <= 256 fuel 9 {
        tb_meas(101, nb, cj_py, p, nb, CP_PY_C, CP_PY_K);
        nb = nb * 2;
    }
    if avx == 0 {
        tb_w(2, 16);
        tb_c(2, 10);
        return 0;
    }
    let c = bufaddr(cp_jctl);
    store64(c + 64, tb_src);
    store64(c + 72, tb_dst);
    let ng = 1;
    while ng <= 16 fuel 5 {
        tb_meas(100, ng, cj_cc, c, ng, CP_CC_C, CP_CC_K);
        ng = ng * 2;
    }
    let nh = 1;
    while nh <= 4 fuel 3 {
        tb_meas(102, nh, cj_cc16, c, nh, CP_CC16_C, CP_CC16_K);
        nh = nh * 2;
    }
    if rc != 3 {
        return 0;
    }
    let g = 1;
    while g <= 32 fuel 6 {
        tb_meas(103, g, cj_pz, p, g, CP_PZ_C, CP_PZ_K);
        g = g * 2;
    }
    return 0;
}

@trusted("over: the declared per-trip bound one below the plain page's decoded one, so jb_check halts") fn tb_over() -> u64 {
    keccak_init();
    let f = xj_keccak_build();
    return jb_check(f, KJ_C, KJ_K - 1, 4);
}

fn tb_over_cp() -> u64 {
    let f = cj_py_build();
    return jb_cp_check(f, CP_PY_C, CP_PY_K - 1, 1);
}


fn main() -> u64 {
    if argc() > 2 {
        return tb_over_cp();
    }
    if argc() > 1 {
        return tb_over();
    }
    keccak_init();
    // keccak_use_jit's and cp_use_jit's own checks (jb_check, jb_cp_check)
    // on the pages this CPU uses
    let r = keccak_use_jit();
    let rc = cp_use_jit();
    tb_b = jb_new();
    tb_syn_pg = rt_mmap(4096);
    tb_page(xj_keccak_build(), 4, KJ_C, KJ_K);
    tb_page(xjk_build(), 6, KJ_C, KJ_K);
    tb_tight(KJ_C, KJ_K);
    tb_page(xjk8_build(), 7, KJ8_C, KJ8_K);
    tb_tight(KJ8_C, KJ8_K);
    tb_page(cj_cc_build(), 100, CP_CC_C, CP_CC_K);
    tb_tight(CP_CC_C, CP_CC_K);
    tb_page(cj_py_build(), 101, CP_PY_C, CP_PY_K);
    tb_tight(CP_PY_C, CP_PY_K);
    tb_page(cj_cc16_build(), 102, CP_CC16_C, CP_CC16_K);
    tb_tight(CP_CC16_C, CP_CC16_K);
    tb_page(cj_pz_build(), 103, CP_PZ_C, CP_PZ_K);
    tb_tight(CP_PZ_C, CP_PZ_K);
    tb_synthetic();
    flush();
    xj_begin();
    xj_asm_ret();
    let ret = xj_end();
    tb_src = rt_alloc(136 * 40);
    tb_dst = rt_alloc(4096);
    tb_measure(ret, r == 2);
    tb_measure_cp(rc);
    tb_eflush();
    return tb_fail;
}
@kinds("a test or tool driver: compares its JB_ kinds as numbers");
