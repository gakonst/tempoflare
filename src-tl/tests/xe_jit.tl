// tests/xe_jit: the bounds of xe_sys.tl's machine-code leaves (xo_tsc,
// xo_pause, xo_fence, xo_sfence, xo_ntcpy), which their @jit forms are
// written in (XO_JT, XO_JP, XO_JF, XO_JS, XO_JN_C/XO_JN_K):
//   - each leaf of the page xo_jit_init builds decodes (crypto/jit_bound.tl
//     jb_bound on x86dec.tl, the decoder tl0c's @insns budgets use) to
//     exactly its declared C + K * T: never over it, and tight;
//   - on this CPU, each leaf's instructions:u (perf_event_open(2)) over one
//     call stays within its bound (xo_ntcpy at several n, T = n / 8 + 1;
//     stderr; skipped without a counter).
// Prints the decoded bounds (stdout, tests/xe/jit/expected.txt); exit 1 on
// a failed check. "over": xo_ntcpy checked against a per-trip bound one
// below its decoded one, which fails (tests/xe/jit/over.txt).

@trusted("a test driver: raw page bytes, the instruction counter and calls into xe_sys.tl's page");

var tj_fail: u64;
var tj_pa: [u8; 128];
var tj_fd: u64;                  // the counter's fd + 1 (0: none)
var tj_v: [u8; 8];
var tj_blk: [u8; 32];            // xo_ntcpy's block: dst, src, n
var tj_txt: [u8; 256] = "xo_tsc\0xo_pause\0xo_fence\0xo_sfence\0xo_ntcpy\0 c \0 k \0 declared \0 insns \0 FAIL no bound (error \0 FAIL not the declared bound\0measured \0 trips \0 bound \0 FAIL measured over the bound\0 skipped (no counter)\0";

var tj_eb: [u8; 4096];
var tj_en: u64;
// stdout through rt.tl's put; stderr buffered here.
fn tj_c(fd: u64, c: u64) -> u64 {
    if fd == 1 {
        return put(c);
    }
    if tj_en < 4096 {
        tj_eb[tj_en] = c & 255;
        tj_en = tj_en + 1;
    }
    return 0;
}

fn tj_w(fd: u64, w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 256 fuel 256 {
        if tj_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 256 && tj_txt[i] != 0 fuel 256 {
        tj_c(fd, tj_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn tj_n(fd: u64, v: u64) -> u64 {
    if fd == 1 {
        return put_num(v);
    }
    let d = 1;
    while d <= v / 10 fuel 20 {
        d = d * 10;
    }
    while d > 0 fuel 20 {
        tj_c(fd, 48 + (v / d) % 10);
        d = d / 10;
    }
    return 0;
}

// Leaf w (0 xo_tsc .. 4 xo_ntcpy) at f, len bytes, against the declared
// c0 + k0 * T.
fn tj_leaf(b: u64, w: u64, f: u64, len: u64, c0: u64, k0: u64) -> u64 {
    let e = jb_bound(b, f, len);
    let c = jb_g(b, JB_W_C);
    let k = jb_g(b, JB_W_K);
    tj_w(1, w);
    tj_w(1, 5);
    put_num(c);
    tj_w(1, 6);
    put_num(k);
    tj_w(1, 7);
    put_num(c0);
    put(' ');
    put_num(k0);
    tj_w(1, 8);
    put_num(jb_g(b, JB_W_N));
    if e != 0 {
        tj_w(1, 9);
        put_num(e);
        put(')');
        tj_fail = 1;
    } else if c != c0 || k != k0 {
        tj_w(1, 10);
        tj_fail = 1;
    }
    put('\n');
    return 0;
}

// ---- measured: instructions:u over one call into a leaf ----

// perf_event_attr: PERF_TYPE_HARDWARE, size 128, PERF_COUNT_HW_INSTRUCTIONS,
// exclude_kernel and exclude_hv; this thread, any CPU, close-on-exec.
fn tj_ins_open() -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        tj_pa[i] = 0;
        i = i + 1;
    }
    tj_pa[4] = 128;
    tj_pa[8] = 1;
    tj_pa[40] = 96;
    let fd = syscall6(298, bufaddr(tj_pa), 0, 18446744073709551615, 18446744073709551615, 8, 0);
    if fd >= 65536 {
        return 0;
    }
    tj_fd = fd + 1;
    return 1;
}

fn tj_ins() -> u64 {
    let f = tj_fd;
    if f == 0 || syscall6(0, f - 1, bufaddr(tj_v), 8, 0, 0, 0) != 8 {
        return 0;
    }
    let v = 0;
    let i = 8;
    while i > 0 fuel 8 {
        i = i - 1;
        v = (v << 8) | tj_v[i];
    }
    return v;
}

@trusted("calls xe_sys.tl's page at f (a leaf, or the ret at + 18) with a between two counter reads") fn tj_run(f: u64, a: u64) -> u64 {
    let r0 = tj_ins();
    call2(f, a, 0);
    let r1 = tj_ins();
    return wsub(r1, r0);
}

// One call of leaf w at f (a) at t trips against c + k * t: its count less
// the page's lone ret's (same call, same site), whose ret counts 1; the
// least of 5 tries (an interrupt adds to instructions:u, never takes away).
fn tj_meas(w: u64, t: u64, f: u64, ret: u64, a: u64, c: u64, k: u64) -> u64 {
    let v = 18446744073709551615;
    let r = 0;
    while r < 5 fuel 5 {
        let n0 = tj_run(ret, a);
        let m = tj_run(f, a);
        let x = wsub(m, wsub(n0, 1));
        if x < v {
            v = x;
        }
        r = r + 1;
    }
    tj_w(2, 11);
    tj_w(2, w);
    tj_w(2, 12);
    tj_n(2, t);
    tj_c(2, 32);
    tj_n(2, v);
    tj_w(2, 13);
    tj_n(2, c + k * t);
    if v > c + k * t + 2 {
        tj_w(2, 14);
        tj_fail = 1;
    }
    tj_c(2, 10);
    return 0;
}

@trusted("fills xo_ntcpy's 24-byte block in tj_blk and its source and destination (rt_alloc'd, XO_NTMAX bytes each), then calls the leaves") fn tj_measure(p: u64) -> u64 {
    if tj_ins_open() == 0 {
        tj_w(2, 15);
        tj_c(2, 10);
        return 0;
    }
    let ret = p + XO_J_PAUSE + 2;
    tj_meas(0, 1, p + XO_J_TSC, ret, 0, XO_JT, 0);
    tj_meas(1, 1, p + XO_J_PAUSE, ret, 0, XO_JP, 0);
    tj_meas(2, 1, p + XO_J_FENCE, ret, 0, XO_JF, 0);
    tj_meas(3, 1, p + XO_J_SFENCE, ret, 0, XO_JS, 0);
    let src = rt_alloc(XO_NTMAX);
    let dst = rt_alloc(XO_NTMAX);
    let z = 0;
    while z < XO_NTMAX fuel XO_NTMAX {
        store8(src + z, z & 255);
        store8(dst + z, 0);
        z = z + 1;
    }
    let blk = bufaddr(tj_blk);
    let n = 0;
    while n <= XO_NTMAX fuel 16 {
        store64(blk, dst);
        store64(blk + 8, src);
        store64(blk + 16, n);
        tj_meas(4, n / 8 + 1, p + XO_J_NTCPY, ret, blk, XO_JN_C, XO_JN_K);
        if n == 0 {
            n = 7;
        } else if n == 7 {
            n = 8;
        } else if n == 8 {
            n = 64;
        } else {
            n = n * 4;
        }
    }
    return 0;
}

@trusted("reads the page's byte at + 18 (xo_jit_init's page, 4096 bytes), the ret the measured calls subtract") fn tj_retbyte(p: u64) -> u64 {
    return load8(p + XO_J_PAUSE + 2);
}

fn main() -> u64 {
    let over = 0;
    if argc() > 1 {
        over = 1;
    }
    let p = xo_jit_init();
    let b = jb_new();
    tj_leaf(b, 0, p + XO_J_TSC, 16, XO_JT, 0);
    tj_leaf(b, 1, p + XO_J_PAUSE, 16, XO_JP, 0);
    tj_leaf(b, 2, p + XO_J_FENCE, 16, XO_JF, 0);
    tj_leaf(b, 3, p + XO_J_SFENCE, 16, XO_JS, 0);
    tj_leaf(b, 4, p + XO_J_NTCPY, XO_J_NTLEN, XO_JN_C, XO_JN_K - over);
    // the per-byte form covers every trip count: C + K * (n / 8 + 1) <= C + K + KB * n
    if XO_JN_KB * 8 < XO_JN_K {
        tj_w(1, 10);
        put('\n');
        tj_fail = 1;
    }
    // the measured calls subtract the page's ret at + 18
    if tj_retbyte(p) != 195 {
        tj_fail = 1;
    }
    flush();
    if over == 0 {
        tj_measure(p);
        write(2, tj_eb, 0, tj_en);
    }
    return tj_fail;
}
