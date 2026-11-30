// Production UTF-8 regression. Explicit Unicode maximal-subpart vectors,
// not a copy of either classifier. Link the unmodified full node sources.
// Live dispatch stops at the real static-call guard AFTER argument decoding:
// this covers decoder wiring, not successful mutation/storage/transaction gas.
var us_p: u64;
var us_in: u64;
var us_out: u64;
var us_want: u64;
var us_env: u64;
var us_zero: u64;
var us_id: u64;
var us_failed: u64;

fn us_eq(got: u64, want: u64) -> u64 {
    if got != want {
        us_failed = us_failed + 1;
        put_num(us_id); put(32); put_num(got); put(32); put_num(want); put(10);
    }
    return 0;
}

// Literal byte strings, first byte in the most significant octet.
fn us_bytes(p: u64, a: u64, b: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 16 {
        let v = a; let k = j;
        if j >= 8 { v = b; k = j - 8; }
        store8(p + j, (v >> (8 * (7 - k))) & 255);
        j = j + 1;
    }
    return 0;
}

// first = valid first sequence length, bad = maximal invalid first subpart;
// bad == 0 means the WHOLE literal is valid. All actual reads have real memory.
fn us_vec(id: u64, a: u64, n: u64, first: u64, bad: u64, x: u64, y: u64, outn: u64) -> u64 {
    us_id = id;
    hd_zero(us_in, 32); hd_zero(us_want, 32);
    store8(us_in, 0x51); us_bytes(us_in + 1, a, 0, n);
    us_bytes(us_want, x, y, outn);
    us_eq(ip_utf8(us_in + 1, n), bad == 0);
    us_eq(tf_utf8(us_in + 1, n), bad == 0);
    us_eq(np_abi_utf8(us_in + 1, n), bad == 0);
    hd_zero(us_out, 64); store8(us_out, 0xa5); store8(us_out + outn + 1, 0xa5);
    us_eq(ip_lossy(us_in + 1, n, us_out + 1, 62), outn);
    us_eq(hd_eq(us_out + 1, us_want, outn), 1);
    us_eq(load8(us_out), 0xa5); us_eq(load8(us_out + outn + 1), 0xa5);
    us_eq(tf_lossy(us_in + 1, n, 7), 1);
    us_eq(tf_sl, outn); us_eq(hd_eq(tf_sp, us_want, outn), 1);
    return 0;
}

fn us_word(p: u64, v: u64) -> u64 {
    hd_zero(p, 32); hd_put64be(p + 24, v); return 0;
}

fn us_sel(v: u64) -> u64 {
    store8(us_p, v >> 24); store8(us_p + 1, (v >> 16) & 255);
    store8(us_p + 2, (v >> 8) & 255); store8(us_p + 3, v & 255);
    return 0;
}

// Append a real canonical padded dynamic value; return next tail offset.
fn us_tail(arg: u64, off: u64, a: u64, n: u64) -> u64 {
    us_word(us_p + 4 + 32 * arg, off);
    us_word(us_p + 4 + off, n);
    us_bytes(us_p + 36 + off, a, 0, n);
    return off + 32 + (n + 31) / 32 * 32;
}

// Canonical addValidator for VC1 or VC2; both strings can be malformed.
fn us_vc(v2: u64, malformed: u64) -> u64 {
    hd_zero(us_p, 1024);
    let arg = 3; let off = 160;
    us_sel(0xffb4822e);
    if v2 { arg = 2; off = 192; us_sel(0x6dcf616a); }
    let a = 0xc2a2000000000000; let b = 0xf48fbfbf00000000;
    if malformed { a = 0xe182410000000000; b = 0xf090804200000000; }
    off = us_tail(arg, off, a, 3 - (malformed == 0));
    off = us_tail(arg + 1, off, b, 4);
    if v2 { off = us_tail(5, off, 0, 0); }
    return off + 4;
}

// Four independent malformed args, including logoURI at argument 6.
// Valid variant uses distinct valid Unicode strings (no state is written).
fn us_factory(malformed: u64) -> u64 {
    hd_zero(us_p, 1024); us_sel(0x5323d222);
    let a = 0xc2a2000000000000; let b = 0xe0a0800000000000;
    let c = 0xed9fbf0000000000; let d = 0xf48fbfbf00000000;
    let na = 2; let nb = 3; let nc = 3; let nd = 4;
    if malformed {
        a = 0xe182410000000000; b = 0xf090804200000000;
        c = 0xff43000000000000; d = 0xc244000000000000;
        na = 3; nb = 4; nc = 2; nd = 2;
    }
    let off = us_tail(0, 224, a, na);
    off = us_tail(1, off, b, nb); off = us_tail(2, off, c, nc);
    off = us_tail(6, off, d, nd);
    return off + 4;
}

// Real precompile seam, dispatch, descriptor selection and fork-sensitive
// validation. A static context avoids irrelevant account/signature fixtures.
fn us_call(addr: u64, n: u64, fork: Fork, malformed: u64) -> u64 {
    gas_set_fork(FORK_OSAKA, fork); store64(us_env + BE_HARDFORK, fork);
    ev_pc_static = 1; ev_pc_delegate = 0;
    let saved = cf_gas;
    us_eq(tempo_precompile_call(addr, us_zero, us_zero, us_p, n, 30000000, us_env), IfRes.Ok);
    us_eq(cf_gas, saved);
    if malformed && fork_at(fork, Fork.T11) {
        us_eq(np_abi_bad, 1); us_eq(if_pc_success, 0); us_eq(if_pc_out_len, 0);
    } else {
        us_eq(np_abi_bad, 0);
        if fork_at(fork, Fork.T12) {
            us_eq(if_pc_success, 2); us_eq(if_pc_out_len, 0);
        } else {
            us_eq(if_pc_success, 0); us_eq(if_pc_out_len, 4);
            us_eq(np_be(if_pc_out, 4), E_STATIC_CALL);
        }
    }
    return 0;
}

fn us_live(fork: Fork) -> u64 {
    let malformed = 0;
    while malformed < 2 fuel 2 {
        let v2 = 0;
        while v2 < 2 fuel 2 {
            us_id = 200 + 10 * v2 + malformed;
            hd_zero(vc_lzb(0), 32); hd_zero(vc_lzb(1), 32);
            let addr = np_c20(0xcccccccc); store8(addr + 19, v2);
            let n = us_vc(v2, malformed); us_call(addr, n, fork, malformed);
            us_eq(vc_lzb(0) != vc_lzb(1), 1);
            if malformed && fork_before(fork, Fork.T11) {
                // from_utf8_lossy's bytes in each argument's own buffer
                us_bytes(us_want, 0xefbfbd4100000000, 0, 4);
                us_eq(hd_eq(vc_lzb(0), us_want, 4), 1);
                us_bytes(us_want, 0xefbfbd4200000000, 0, 4);
                us_eq(hd_eq(vc_lzb(1), us_want, 4), 1);
            } else if malformed {
                // String's strict decode fails on the first: nothing copied
                us_eq(hd_iszero(vc_lzb(0), 32), 1); us_eq(hd_iszero(vc_lzb(1), 32), 1);
            } else {
                // valid UTF-8 is copied as is, nothing past it
                us_bytes(us_want, 0xc2a2000000000000, 0, 2);
                us_eq(hd_eq(vc_lzb(0), us_want, 2), 1); us_eq(hd_iszero(vc_lzb(0) + 2, 30), 1);
                us_bytes(us_want, 0xf48fbfbf00000000, 0, 4);
                us_eq(hd_eq(vc_lzb(1), us_want, 4), 1); us_eq(hd_iszero(vc_lzb(1) + 4, 28), 1);
            }
            v2 = v2 + 1;
        }
        us_id = 220 + malformed;
        tf_sla[0] = 999; tf_sla[1] = 999; tf_sla[2] = 999; tf_sla[6] = 999;
        let n = us_factory(malformed); us_call(tf_a, n, fork, malformed);
        if malformed && fork_at(fork, Fork.T11) {
            us_eq(tf_sla[0], 999); us_eq(tf_sla[1], 999);
            us_eq(tf_sla[2], 999); us_eq(tf_sla[6], 999);
        } else if malformed {
            // All outputs checked AFTER the final argument has decoded.
            us_bytes(us_want, 0xefbfbd4100000000, 0, 4);
            us_eq(tf_sla[0], 4); us_eq(hd_eq(tf_spa[0], us_want, 4), 1);
            us_bytes(us_want, 0xefbfbd4200000000, 0, 4);
            us_eq(tf_sla[1], 4); us_eq(hd_eq(tf_spa[1], us_want, 4), 1);
            us_bytes(us_want, 0xefbfbd4300000000, 0, 4);
            us_eq(tf_sla[2], 4); us_eq(hd_eq(tf_spa[2], us_want, 4), 1);
            us_bytes(us_want, 0xefbfbd4400000000, 0, 4);
            us_eq(tf_sla[6], 4); us_eq(hd_eq(tf_spa[6], us_want, 4), 1);
            us_eq(tf_spa[0] != tf_spa[1], 1); us_eq(tf_spa[0] != tf_spa[2], 1);
            us_eq(tf_spa[0] != tf_spa[6], 1); us_eq(tf_spa[1] != tf_spa[2], 1);
            us_eq(tf_spa[1] != tf_spa[6], 1); us_eq(tf_spa[2] != tf_spa[6], 1);
        } else {
            us_eq(tf_sla[0], 2); us_eq(tf_sla[1], 3); us_eq(tf_sla[2], 3); us_eq(tf_sla[6], 4);
            us_eq(tf_spa[0], us_p + 260); us_eq(tf_spa[6], us_p + 452);
        }
        malformed = malformed + 1;
    }
    return 0;
}

// Original helper caps, with real full-length allocations (not EVM tx
// admission). Oversized input rejection must leave prior outputs untouched.
fn us_caps() -> u64 {
    us_id = 300;
    let p = nd_mmap(TF_MAXL + 64); let l = TF_MAXL / 3;
    let j = 0;
    while j < l fuel TF_MAXL { store8(p + j, 0xff); j = j + 1; }
    us_eq(tf_lossy(p, l, 5), 1); us_eq(tf_sl, 3 * l);
    us_eq(tf_sp, tf_slot(5));
    j = 0;
    while j < 3 * l fuel TF_MAXL {
        let c = 0xbd;
        if j % 3 == 0 { c = 0xef; }
        if j % 3 == 1 { c = 0xbf; }
        us_eq(load8(tf_sp + j), c); j = j + 1;
    }
    let saved = tf_sp;
    us_eq(tf_lossy(p, l + 1, 5), 0); us_eq(tf_sp, saved); us_eq(tf_sl, 3 * l);
    us_eq(tf_slot(5), saved);
    // Valid max-sized tf_str remains zero-copy, while MAX+1 is rejected.
    // A separate zero-filled ABI buffer: selector, head and length plus
    // all actual input bytes. MAX+1 must fail on its cap, not truncation.
    let abi = nd_mmap(TF_MAXL + 128);
    us_word(abi + 4, 32); us_word(abi + 36, TF_MAXL);
    gas_set_fork(FORK_OSAKA, Fork.T10);
    us_eq(tf_str(abi, TF_MAXL + 68, 0), 1); us_eq(tf_sl, TF_MAXL); us_eq(tf_sp, abi + 68);
    us_word(abi + 36, TF_MAXL + 1);
    us_eq(tf_str(abi, TF_MAXL + 69, 0), 2);
    us_word(abi + 36, VC_STRCAP);
    us_eq(vc_arg_str(abi, VC_STRCAP + 68, 0), 1); us_eq(vc_sn, VC_STRCAP);
    us_word(abi + 36, VC_STRCAP + 1);
    us_eq(vc_arg_str(abi, VC_STRCAP + 69, 0), 2);
    return 0;
}

fn main() -> u64 {
    exec_init(); np_init(); pa_init(); vc_init(); tf_init();
    us_p = nd_mmap(1024); us_in = nd_mmap(32); us_want = nd_mmap(32);
    us_out = nd_mmap(64); us_env = nd_alloc(BE_SIZE); hd_zero(us_env, BE_SIZE);
    us_zero = nd_alloc(32); hd_zero(us_zero, 32);
    us_id = 1; us_eq(pa_err, 0);
    us_vec(10, 0x0000000000000000, 0, 0, 0, 0x0000000000000000, 0x0000000000000000, 0);
    us_vec(11, 0x0000000000000000, 1, 1, 0, 0x0000000000000000, 0x0000000000000000, 1);
    us_vec(12, 0x7f00000000000000, 1, 1, 0, 0x7f00000000000000, 0x0000000000000000, 1);
    us_vec(13, 0xc280000000000000, 2, 2, 0, 0xc280000000000000, 0x0000000000000000, 2);
    us_vec(14, 0xdfbf000000000000, 2, 2, 0, 0xdfbf000000000000, 0x0000000000000000, 2);
    us_vec(15, 0xe0a0800000000000, 3, 3, 0, 0xe0a0800000000000, 0x0000000000000000, 3);
    us_vec(16, 0xed9fbf0000000000, 3, 3, 0, 0xed9fbf0000000000, 0x0000000000000000, 3);
    us_vec(17, 0xee80800000000000, 3, 3, 0, 0xee80800000000000, 0x0000000000000000, 3);
    us_vec(18, 0xefbfbf0000000000, 3, 3, 0, 0xefbfbf0000000000, 0x0000000000000000, 3);
    us_vec(19, 0xf090808000000000, 4, 4, 0, 0xf090808000000000, 0x0000000000000000, 4);
    us_vec(20, 0xf48fbfbf00000000, 4, 4, 0, 0xf48fbfbf00000000, 0x0000000000000000, 4);
    us_vec(21, 0x8000000000000000, 1, 0, 1, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(22, 0xbf00000000000000, 1, 0, 1, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(23, 0xc080000000000000, 2, 0, 1, 0xefbfbdefbfbd0000, 0x0000000000000000, 6);
    us_vec(24, 0xc1bf000000000000, 2, 0, 1, 0xefbfbdefbfbd0000, 0x0000000000000000, 6);
    us_vec(25, 0xf580808000000000, 4, 0, 1, 0xefbfbdefbfbdefbf, 0xbdefbfbd00000000, 12);
    us_vec(26, 0xff00000000000000, 1, 0, 1, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(27, 0xc200000000000000, 1, 0, 1, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(28, 0xe000000000000000, 1, 0, 1, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(29, 0xe0a0000000000000, 2, 0, 2, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(30, 0xed9f000000000000, 2, 0, 2, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(31, 0xf000000000000000, 1, 0, 1, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(32, 0xf090000000000000, 2, 0, 2, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(33, 0xf090800000000000, 3, 0, 3, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(34, 0xf48fbf0000000000, 3, 0, 3, 0xefbfbd0000000000, 0x0000000000000000, 3);
    us_vec(35, 0xc241000000000000, 2, 0, 1, 0xefbfbd4100000000, 0x0000000000000000, 4);
    us_vec(36, 0xe182410000000000, 3, 0, 2, 0xefbfbd4100000000, 0x0000000000000000, 4);
    us_vec(37, 0xf090804100000000, 4, 0, 3, 0xefbfbd4100000000, 0x0000000000000000, 4);
    us_vec(38, 0xe09f800000000000, 3, 0, 1, 0xefbfbdefbfbdefbf, 0xbd00000000000000, 9);
    us_vec(39, 0xeda0800000000000, 3, 0, 1, 0xefbfbdefbfbdefbf, 0xbd00000000000000, 9);
    us_vec(40, 0xf08fbfbf00000000, 4, 0, 1, 0xefbfbdefbfbdefbf, 0xbdefbfbd00000000, 12);
    us_vec(41, 0xf490808000000000, 4, 0, 1, 0xefbfbdefbfbdefbf, 0xbdefbfbd00000000, 12);
    us_vec(42, 0xe182c2a200000000, 4, 0, 2, 0xefbfbdc2a2000000, 0x0000000000000000, 5);
    us_vec(43, 0xf09080c2a2000000, 5, 0, 3, 0xefbfbdc2a2000000, 0x0000000000000000, 5);
    us_vec(44, 0xc2a2e0a080000000, 5, 2, 0, 0xc2a2e0a080000000, 0x0000000000000000, 5);
    us_live(Fork.T10); us_live(Fork.T11); us_live(Fork.T12);
    us_caps();
    if us_failed != 0 { flush(); return 1; }
    put(79); put(75); put(10); flush(); return 0;
}

// Raw test setup is not a production totality/span proof.
@legacy;
