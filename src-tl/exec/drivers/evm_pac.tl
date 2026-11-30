// evm_pac: evm.tl's analysis cache for code loaded by code hash
// (ev_pac_get, the copy tempo.tl's tp_miss_acct hands to an account):
// every cached copy and JUMPDEST map equals a fresh ev_an_build of the same
// bytes (random code with PUSH data holding 0x5b, PUSHes running off the
// end, lengths 1..3000), the same hash and length hit the same entry, the
// same hash with another length or another hash gets its own, ev_analyze
// takes a cached copy as it is and a wrong length through the frame heap,
// and a JUMP through cached code runs as from the state heap. Every
// JUMPDEST map (with its fused-pair marks) also equals a reference walk of
// the code one op at a time, on dense and on sparse code. The
// empty-code-hash test (tempo.tl tp_empty_hash_at) matches keccak256("")
// and nothing one byte off, and gas_set_fork keeps its tables when called
// again with the same schedule while evm.tl's dispatch table follows every
// change (CLZ undefined on Cancun, defined on Osaka, undefined again).
// It also checks state.tl's sx_sort (pc_sort_check) and span.tl's copy and zero
// loops (pc_copy_check). Prints 'evm_pac ok checks=N' or exits 1.
var pc_bad: u64;
var pc_n: u64;
var pc_rng: u64;

@total fn pc_next() -> u64 {
    pc_rng = wadd(wmul(pc_rng, 6364136223846793005), 1442695040888963407);
    return pc_rng >> 33;
}

fn pc_check(c: u64) -> u64 {
    pc_n = wadd(pc_n, 1);
    if c == 0 {
        pc_bad = wadd(pc_bad, 1);
        put('F');
        put_num(pc_n);
        put('\n');
    }
    return 0;
}

// ev_an_build's JUMPDEST map at jd against a walk of code[0..n) one op
// at a time: 1 at a JUMPDEST; at a PUSH, DUP or SWAP whose next op o2
// starts inside the code, 255 - o2 (the fused pair ev_run runs in one
// step), except before JUMP or JUMPI, where only a PUSH0..PUSH4 whose
// value is a JUMPDEST gets it, and never for INVALID or SELFDESTRUCT; 0
// elsewhere.
@span(code, n, jd, n) fn pc_ref_same(code: u64, n: u64, jd: u64) -> u64 {
    let isd = rt_alloc(n);
    // one byte at a time: PUSH data (up to skip) is never a JUMPDEST
    let i = 0;
    let skip = 0;
    while i < n fuel 1048576 {
        span_st8(isd, n, i, 0);
        if i >= skip {
            let op = span_ld8(code, n, i);
            if op == 0x5b {
                span_st8(isd, n, i, 1);
            }
            if op >= 0x60 && op <= 0x7f {
                skip = wadd(i, op - 0x5e);
            }
        }
        i = i + 1;
    }
    let ok = 1;
    i = 0;
    let next = 0;
    while i < n fuel 1048576 {
        let want = 0;
        if i == next {
            let op = span_ld8(code, n, i);
            let len = 1;
            if op >= 0x5f && op <= 0x7f {
                len = op - 0x5e;
            }
            next = wadd(i, len);
            if op == 0x5b {
                want = 1;
            } else if op >= 0x5f && op <= 0x9f && next < n {
                let o2 = span_ld8(code, n, next);
                if o2 == 0x56 || o2 == 0x57 {
                    if op >= 0x80 {
                        want = 255 - o2;
                    } else if op <= 0x63 {
                        let d = 0;
                        let t = 0;
                        while t < 4 fuel 4 {
                            let q = t + 1;
                            if q < len {
                                let j = wadd(i, q);
                                if j < n {
                                    d = wadd(wmul(d, 256), span_ld8(code, n, j));
                                }
                            }
                            t = t + 1;
                        }
                        if d < n && span_ld8(isd, n, d) == 1 {
                            want = 255 - o2;
                        }
                    }
                } else if o2 < 0xfe {
                    want = 255 - o2;
                }
            }
        }
        if span_ld8(jd, n, i) != want {
            ok = 0;
        }
        i = i + 1;
    }
    return ok;
}

// A cached copy p from ev_pac_get(_, _, n) as a span: the len bytes at offset off of its
// analysis block, which starts 8 bytes before p (ev_pac_get_s: the length word at p - 16, then
// the ev_an_size(n)-byte block). Halts unless ev_pac_hit(p, n) and the bytes lie in the block
// and in the EV_PAC arena.
@trusted("ev_pac_hit(p, n): p - 16 is an EV_PAC entry's length word n, so p - 8 starts its ev_an_size(n)-byte analysis block; off + len within that block and the arena are checked, halting otherwise") @span(return, len) fn pc_pacp(p: u64, n: u64, off: Off, len: Len) -> u64 {
    if ev_pac_hit(p, n) == 0 { rt_fatal(SPAN_BAD); return 0; }
    let asz = ev_an_size(n);
    if off > asz || len > asz - off || asz > ev_pac + EV_PAC_BYTES - (p - 8) { rt_fatal(SPAN_BAD); return 0; }
    return p - 8 + off;
}

// ev_analyze of m bytes at a cached copy p analysed for n bytes (m <= n).
fn pc_an(p: u64, n: u64, m: u64) -> u64 {
    return ev_analyze(pc_pacp(p, n, 8, m), m);
}

// The analysis at code copy p (cached) against a fresh build of code (n).
@span(code, n) fn pc_same(p: u64, code: u64, n: u64) -> u64 {
    let sz = ev_an_size(n);
    let fs = wadd(sz, 64);
    let f = rt_alloc(fs);
    ev_zero(f, sz);
    ev_an_build(f, fs, code, n);
    let tot = 2 * ((n + 47) / 8 * 8) + 8;
    // ev_an_build's layout: the code copy at f + 8 and the map after it
    let fc = mem_sl(f, fs, 8, tot);
    let fj = ev_an_jdp(f, fs, n);
    pc_check(ev_an_code == fc && ev_an_jd == fj);
    ev_analyze(pc_pacp(p, n, 8, n), n);
    pc_check(ev_an_code == p);
    let aj = pc_pacp(p, n, 8 + (n + 47) / 8 * 8, n);
    pc_check(ev_an_jd == aj);
    let ok = 1;
    let i = 0;
    let pt = pc_pacp(p, n, 8, tot);
    while i < tot fuel 1048576 {
        if span_ld8(pt, tot, i) != span_ld8(fc, tot, i) {
            ok = 0;
        }
        i = i + 1;
    }
    i = 0;
    while i < n fuel 1048576 {
        if span_ld8(aj, n, i) != span_ld8(fj, n, i) {
            ok = 0;
        }
        i = i + 1;
    }
    pc_check(ok);
    pc_check(span_ld64(pc_pacp(p, n, 0, 8), 1, 0) == 0);
    pc_check(pc_ref_same(code, n, fj));
    return 0;
}

// state.tl's sx_sort over its radix path (more than SX_RSORT words, all
// below 2^20) and its fallback (a word at 2^20 or more): the result is in
// order and keeps the sum and xor of the words.
@span(p, 49600) fn pc_sort_check(p: u64) -> u64 {
    let r = 0;
    while r < 40 fuel 40 {
        let n = 129 + pc_next() % 6000;
        let big = r % 5 == 4;
        let s = 0;
        let x = 0;
        let i = 0;
        while i < n fuel 6200 {
            let v = pc_next() % 1048576;
            if r % 3 == 1 {
                v = v % 64;
            }
            if big && i == n / 2 {
                v = 1048576 + i;
            }
            store64(p + 8 * i, v);
            s = wadd(s, v);
            x = x ^ v;
            i = i + 1;
        }
        sx_sort(p, n);
        let s2 = 0;
        let x2 = 0;
        let ok = 1;
        i = 0;
        while i < n fuel 6200 {
            let v = load64(p + 8 * i);
            if i > 0 && load64(p + 8 * (i - 1)) > v {
                ok = 0;
            }
            s2 = wadd(s2, v);
            x2 = x2 ^ v;
            i = i + 1;
        }
        pc_check(ok == 1 && s == s2 && x == x2);
        r = r + 1;
    }
    return 0;
}

// span.tl's ex_copy_s and ex_zero_s through sx_bytes_copy and ev_zero: for
// every n in 0 ..= 40, the first n bytes change and the rest of the 64 stay.
@span(a, 64, b, 64) fn pc_copy_check(a: u64, b: u64) -> u64 {
    let n = 0;
    while n <= 40 fuel 41 {
        let i = 0;
        while i < 64 fuel 64 {
            span_st8(a, 64, i, (i + n + 1) & 255);
            span_st8(b, 64, i, 238);
            i = i + 1;
        }
        sx_bytes_copy(b, a, n);
        ev_zero(a, n);
        let ok = 1;
        let j = 0;
        while j < 64 fuel 64 {
            let pat = (j + n + 1) & 255;
            let wb = 238;
            let wa = pat;
            if j < n {
                wb = pat;
                wa = 0;
            }
            if span_ld8(b, 64, j) != wb || span_ld8(a, 64, j) != wa {
                ok = 0;
            }
            j = j + 1;
        }
        pc_check(ok);
        n = n + 1;
    }
    return 0;
}

@grant(rawstate) fn main() -> u64 {
    exec_init();
    pc_rng = 7;
    let code = rt_alloc(4096);
    let h = rt_alloc(64);
    let k = 0;
    while k < 300 fuel 300 {
        let n = 1 + pc_next() % 3000;
        if k % 7 == 0 {
            n = 1 + k % 40;
        }
        let i = 0;
        while i < n fuel 4096 {
            let r = pc_next() % 8;
            let b = pc_next() & 255;
            if k % 3 == 1 {
                // sparse: long runs of plain ops between JUMPDESTs and PUSHes
                r = pc_next() % 48;
                if b >= 0x5b && b <= 0x7f {
                    b = 0x01;
                }
            }
            if r == 0 {
                b = 0x5b;
            } else if r == 1 {
                b = 0x60 + pc_next() % 32;
            }
            span_st8(code, 4096, i, b & 255);
            i = i + 1;
        }
        i = 0;
        while i < 32 fuel 32 {
            span_st8(h, 64, i, pc_next() & 255);
            i = i + 1;
        }
        let p = ev_pac_get(h, code, n);
        pc_check(p != 0);
        pc_same(p, code, n);
        // the same hash and length: the same entry
        pc_check(ev_pac_get(h, code, n) == p);
        // the same hash, another length: its own entry
        if n > 1 {
            let q = ev_pac_get(h, code, n - 1);
            pc_check(q != 0 && q != p);
            pc_same(q, code, n - 1);
        }
        // another hash: its own entry
        span_st8(h, 64, 31, (span_ld8(h, 64, 31) ^ 1) & 255);
        let q2 = ev_pac_get(h, code, n);
        pc_check(q2 != 0 && q2 != p);
        // a cached copy with a wrong length is analysed on the frame heap
        if n > 2 {
            pc_an(p, n, n - 2);
            pc_check(ev_an_code != p);
        }
        k = k + 1;
    }
    // JUMP through a cached copy: 6005 56 00 00 5b 6009 6000 55 -> slot0 = 9
    let jc = rt_alloc(64);
    let bytes = rt_alloc(16);
    span_st8(jc, 64, 0, 0x60); span_st8(jc, 64, 1, 5); span_st8(jc, 64, 2, 0x56); span_st8(jc, 64, 3, 0); span_st8(jc, 64, 4, 0);
    span_st8(jc, 64, 5, 0x5b); span_st8(jc, 64, 6, 0x60); span_st8(jc, 64, 7, 9); span_st8(jc, 64, 8, 0x60); span_st8(jc, 64, 9, 0); span_st8(jc, 64, 10, 0x55);
    let jh = rt_alloc(32);
    ev_zero(jh, 32);
    span_st8(jh, 32, 0, 0x42);
    let jp = ev_pac_get(jh, jc, 11);
    sx_reset();
    let w = w_new();
    let a = w_new();
    w_zero(a);
    store64(a, 0xcccccccccccccccc);
    let c = acct_get(a);
    sx_code[c] = jp;
    sx_clen[c] = 11;
    w_zero(a);
    store64(a, 0xaaaaaaaaaaaaaaaa);
    let s = acct_get(a);
    w_set64(w, 1000000000000);
    w_copy(acct_balance(s), w);
    w_set64(w, 1);
    env_set(ENV_NUMBER, w);
    w_set64(w, 30000000);
    env_set(ENV_GASLIMIT, w);
    w_set64(w, 10);
    env_set(ENV_BASEFEE, w);
    tx_reset();
    tx_set_fork(FORK_CANCUN);
    tx_set(TX_SENDER, a);
    w_zero(a);
    store64(a, 0xcccccccccccccccc);
    tx_set(TX_TO, a);
    w_set64(w, 100000);
    tx_set(TX_GASLIMIT, w);
    w_set64(w, 10);
    tx_set(TX_GASPRICE, w);
    let r = tx_run();
    w_set64(w, 0);
    let o = w_new();
    sto_get(c, w, o);
    pc_check(r == TxErr.None && w_low64(o) == 9);
    pc_check(ev_tab[0x1e] == EV_TBAD);
    // the same schedule again keeps the tables; another rebuilds them, and
    // the next top-level frame's dispatch table follows
    let gv = gas_ver;
    gas_set_fork(FORK_CANCUN, gas_tempo);
    pc_check(gas_ver == gv);
    let og = rt_alloc(8 * 256);
    let q = 0;
    while q < 256 fuel 256 {
        span_st64(og, 256, q, wadd(wadd(op_gas[q], wmul(1000000, op_valid[q])), wmul(100000000, op_dyn[q])));
        q = q + 1;
    }
    let stop = rt_alloc(8);
    span_st64(stop, 1, 0, 0);
    w_zero(w);
    gas_set_fork(FORK_OSAKA, gas_tempo);
    pc_check(gas_ver != gv);
    ev_exec_frame(EV_REC, stop, 1, c, s, w, 0, 0, 0, 1000, 0);
    pc_check(ev_tab[0x1e] != EV_TBAD);
    gas_set_fork(FORK_CANCUN, gas_tempo);
    ev_exec_frame(EV_REC, stop, 1, c, s, w, 0, 0, 0, 1000, 0);
    pc_check(ev_tab[0x1e] == EV_TBAD);
    q = 0;
    let same = 1;
    while q < 256 fuel 256 {
        if span_ld64(og, 256, q) != wadd(wadd(op_gas[q], wmul(1000000, op_valid[q])), wmul(100000000, op_dyn[q])) {
            same = 0;
        }
        q = q + 1;
    }
    pc_check(same);
    // keccak256("") is the empty code hash; one byte off is not
    let eh = rt_alloc(32);
    keccak256(eh, 0, eh);
    pc_check(tp_empty_hash_at(eh) == 1);
    q = 0;
    while q < 32 fuel 32 {
        span_st8(eh, 32, q, (span_ld8(eh, 32, q) ^ 0x80) & 255);
        pc_check(tp_empty_hash_at(eh) == 0);
        span_st8(eh, 32, q, (span_ld8(eh, 32, q) ^ 0x80) & 255);
        q = q + 1;
    }
    pc_sort_check(rt_alloc(8 * 6200));
    pc_copy_check(rt_alloc(64), rt_alloc(64));
    if pc_bad != 0 {
        put('F');
        put('A');
        put('I');
        put('L');
        put('\n');
        flush();
        return 1;
    }
    put('e'); put('v'); put('m'); put('_'); put('p'); put('a'); put('c'); put(' '); put('o'); put('k'); put(' ');
    put('c'); put('h'); put('e'); put('c'); put('k'); put('s'); put('=');
    put_num(pc_n);
    put('\n');
    flush();
    return 0;
}
