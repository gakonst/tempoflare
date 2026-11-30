// evm_fuse: ev_run's fused pairs (a PUSH, DUP or SWAP and the op after it
// in one step, the JUMPDEST a jump lands on in the same step; evm.tl
// ev_an_build marks them) against ev_run with fusion off (ev_trace 4, no
// output). Random programs (PUSH0..PUSH32, DUP, SWAP, arithmetic, MLOAD and
// MSTORE, GAS, POP, forward, backward and bad jumps, JUMPDESTs), each run
// from the frame heap and from a copy kept by code hash at a sweep of gas
// limits, so it runs out of gas at every point, between the two ops of a
// pair included: status, gas left, the returned memory (GAS and MSTOREs
// leak gas and stack into it) and the halt's op, gas and stack height must
// be equal. Fixed vectors: a jump onto a marked PUSH or DUP halts, a PUSH
// before a JUMP to a non-JUMPDEST halts, and exact gas around a fused pair
// and a JUMPDEST landed on. tests/evm/fuse.sh also checks that each of its
// mutants of evm.tl is caught. Prints 'evm_fuse ok checks=N' or exits 1.
var fz_bad: u64;
var fz_n: u64;
var fz_rng: u64;
var fz_c: u64;
var fz_s: u64;
var fz_w: u64;
var fz_h: u64;
var fz_r: u64;
var fz_gas: Gas;
var fz_out: u64;
var fz_len: Len;
var fz_hs: u64;
var fz_hop: u64;
var fz_hgas: Gas;
var fz_hsp: u64;
var fz_fix: [u64; 64];
const FZ_CODE = 8192;     // the code buffer's size
const FZ_BIG = 40000;     // the long PUSH run's buffer
var fz_vec: [u8; 128] = "600356600560060100|6001600557808001005b00|6005565b0000|600160020100|610004565b00|600160075700005b00|80600100|";

// The scratch buffers as spans for the checker.
@trusted("fz_w is 0 or w_new() (main, its only assignment), a 32-byte word; halts on 0") @span(return, 32) fn fz_wp() -> u64 {
    if fz_w == 0 { rt_fatal(SPAN_BAD); return 0; }
    return fz_w;
}
@span(return, 32) fn fz_hp() -> u64 {
    if fz_h == 0 { rt_fatal(SPAN_BAD); return 0; }
    return fz_h;
}
@span(return, 4096) fn fz_outp() -> u64 {
    if fz_out == 0 { rt_fatal(SPAN_BAD); return 0; }
    return fz_out;
}
// A kept copy from fz_kept (ev_pac_get) as an n-byte span: ev_pac_hit checks p is an entry's
// copy (its ev_pac_ent bit) analysed for n bytes whose block lies in the EV_PAC arena; halts otherwise.
@trusted("ev_pac_hit(p, n) means p is an EV_PAC entry start (ev_pac_ent bit) analysed for n bytes whose ev_an_size(n)-byte block from p - 8 lies inside the arena, so p maps n code bytes; halts unless it holds") @span(return, n) fn fz_pacp(p: u64, n: u64) -> u64 {
    if ev_pac_hit(p, n) == 0 { rt_fatal(SPAN_BAD); return 0; }
    return p;
}

@total fn fz_next() -> u64 {
    fz_rng = wadd(wmul(fz_rng, 6364136223846793005), 1442695040888963407);
    return fz_rng >> 33;
}

fn fz_check(c: u64, id: u64) -> u64 {
    fz_n = wadd(fz_n, 1);
    if c == 0 {
        fz_bad = wadd(fz_bad, 1);
        if fz_bad < 20 {
            put('F');
            put(' ');
            put_num(id);
            put(' ');
            put_num(fz_n);
            put('\n');
        }
    }
    return 0;
}

// Runs code[0..n) (code holds cap bytes) at depth 0 with gas g, fused (tr 0) or not (tr 4).
@span(code, cap) fn fz_run(code: u64, cap: u64, n: u64, g: u64, tr: u64) -> u64 {
    if n > cap { rt_fatal(SPAN_BAD); return 0; }
    ev_trace = tr;
    ev_halt_set = 0;
    ev_halt_op = 0;
    ev_halt_gas = 0;
    ev_halt_sp = 0;
    w_zero(fz_w);
    let r = ev_exec_frame(EV_REC, code, n, fz_c, fz_s, fz_wp(), 0, 0, 0, g, 0);
    ev_trace = 0;
    return r;
}

@total fn fz_keep(r: u64) -> u64 {
    fz_r = r;
    fz_gas = ev_r_gas;
    fz_len = ev_r_len;
    if fz_len > 4096 {
        fz_len = 4096;
    }
    ev_move(fz_out, ev_r_out, fz_len);
    fz_hs = ev_halt_set;
    fz_hop = ev_halt_op;
    fz_hgas = ev_halt_gas;
    fz_hsp = ev_halt_sp;
    return 0;
}

fn fz_same(r: u64) -> u64 {
    if r != fz_r || ev_r_gas != fz_gas || ev_r_len != fz_len || ev_halt_set != fz_hs {
        return 0;
    }
    if ev_halt_op != fz_hop || ev_halt_gas != fz_hgas || ev_halt_sp != fz_hsp {
        return 0;
    }
    let n = fz_len;
    let m = ev_r_len;
    let i = 0;
    while i < n && i < m && i < 4096 fuel 4096 {
        if span_ld8(ev_routp(m), m, i) != span_ld8(fz_outp(), 4096, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// fz_run on a kept copy p of n bytes (fz_kept), unfused.
fn fz_runk(p: u64, n: u64, g: u64, tr: u64) -> u64 {
    return fz_run(fz_pacp(p, n), n, n, g, tr);
}

// One gas limit, both ways, from code (the frame heap) and from p (kept).
@span(code, cap) fn fz_pair(code: u64, cap: u64, p: u64, n: u64, g: u64) -> u64 {
    fz_keep(fz_run(code, cap, n, g, 4));
    fz_check(fz_same(fz_run(code, cap, n, g, 0)), 1);
    fz_check(fz_same(fz_runk(p, n, g, 0)), 2);
    return 0;
}

// Byte b at buf[n] (buf holds cap bytes; a byte past it is shed); n + 1.
fn fz_bb(buf: u64, cap: u64, n: u64, b: u64) -> u64 {
    if n < cap && b <= 255 {
        span_st8(buf, cap, n, b);
    }
    return wadd(n, 1);
}

// Byte b at code[n] of the FZ_CODE-byte code buffer; n + 1 (FZ_CODE once
// full).
fn fz_b(code: u64, n: u64, b: u64) -> u64 {
    if n >= FZ_CODE {
        return FZ_CODE;
    }
    if b <= 255 {
        span_st8(code, FZ_CODE, n, b);
    }
    return n + 1;
}

// A random program of at most about 600 bytes.
fn fz_gen(code: u64) -> u64 {
    let n = 0;
    let nf = 0;
    let steps = 20 + fz_next() % 120;
    let k = 0;
    while k < steps fuel 200 {
        let r = fz_next() % 28;
        if r < 4 {
            let w = 1;
            let q = fz_next() % 6;
            if q == 2 {
                w = 2;
            } else if q == 3 {
                w = 4;
            } else if q == 4 {
                w = 32;
            } else if q == 5 {
                w = 1 + fz_next() % 32;
            }
            n = fz_b(code, n, wadd(0x5f, w));
            let i = 0;
            while i < w && i < 32 fuel 32 {
                let v = fz_next() & 255;
                if i + 1 < w && fz_next() % 2 == 0 {
                    v = 0;
                }
                n = fz_b(code, n, v);
                i = i + 1;
            }
        } else if r < 6 {
            n = fz_b(code, n, 0x80 + fz_next() % 4);
        } else if r == 6 {
            n = fz_b(code, n, 0x90 + fz_next() % 3);
        } else if r < 10 {
            let ops = fz_next() % 15;
            let o = 0x01;
            if ops == 1 { o = 0x03; } else if ops == 2 { o = 0x02; } else if ops == 3 { o = 0x16; }
            else if ops == 4 { o = 0x17; } else if ops == 5 { o = 0x18; } else if ops == 6 { o = 0x14; }
            else if ops == 7 { o = 0x10; } else if ops == 8 { o = 0x11; } else if ops == 9 { o = 0x1b; }
            else if ops == 10 { o = 0x1c; } else if ops == 11 { o = 0x15; } else if ops == 12 { o = 0x19; }
            else if ops == 13 { o = 0x04; } else if ops == 14 { o = 0x1a; }
            n = fz_b(code, n, o);
        } else if r == 10 {
            n = fz_b(code, n, 0x50);
        } else if r == 11 {
            n = fz_b(code, n, 0x60);
            n = fz_b(code, n, (fz_next() % 8) * 32);
            n = fz_b(code, n, 0x52);
        } else if r == 12 {
            n = fz_b(code, n, 0x60);
            n = fz_b(code, n, (fz_next() % 8) * 32);
            n = fz_b(code, n, 0x51);
        } else if r == 13 {
            n = fz_b(code, n, 0x5a);
        } else if r < 16 {
            n = fz_b(code, n, 0x5b);
        } else if r < 18 && nf < 64 {
            // a jump to a JUMPDEST fixed up below (JUMP or JUMPI)
            n = fz_b(code, n, 0x61);
            fz_fix[nf] = n;
            nf = nf + 1;
            n = fz_b(code, n, 0);
            n = fz_b(code, n, 0);
            n = fz_b(code, n, 0x56 + fz_next() % 2);
        } else if r == 18 {
            // a jump to any byte: mostly not a JUMPDEST, often a marked op
            if fz_next() % 2 == 0 {
                n = fz_b(code, n, 0x60);
                n = fz_b(code, n, (fz_next() % (n + 8)) & 255);
            } else {
                n = fz_b(code, n, 0x61);
                let d = fz_next() % (n + 8);
                n = fz_b(code, n, d >> 8);
                n = fz_b(code, n, d & 255);
            }
            n = fz_b(code, n, 0x56 + fz_next() % 2);
        } else if r == 19 {
            // a dynamic jump: DUP then JUMP or JUMPI, half the time of a
            // JUMPDEST pushed just before (a chain the jump ends)
            if fz_next() % 2 == 0 && nf < 64 {
                n = fz_b(code, n, 0x61);
                fz_fix[nf] = n;
                nf = nf + 1;
                n = fz_b(code, n, 0);
                n = fz_b(code, n, 0);
            }
            n = fz_b(code, n, 0x80 + fz_next() % 3);
            n = fz_b(code, n, 0x56 + fz_next() % 2);
        } else if r == 20 {
            n = fz_b(code, n, 0x5f);
        } else if r == 21 {
            // PUSH1 a PUSH1 b SHL (folded), b across every limb boundary
            n = fz_b(code, n, 0x60);
            n = fz_b(code, n, fz_next() & 255);
            n = fz_b(code, n, 0x60);
            let b = fz_next() & 255;
            if fz_next() % 2 == 0 {
                b = (fz_next() % 4) * 64 + (fz_next() % 2) * (56 + fz_next() % 8);
            }
            n = fz_b(code, n, b);
            n = fz_b(code, n, 0x1b);
            if fz_next() % 2 == 0 {
                n = fz_b(code, n, 0x60);
                n = fz_b(code, n, (fz_next() % 8) * 32);
                n = fz_b(code, n, 0x52);
            }
        } else if r >= 22 && nf < 64 {
            // a comparison or ISZERO straight into a fixed JUMPI (ev_fcj)
            let c = fz_next() % 8;
            let o = 0x15;
            if c == 1 { o = 0x14; } else if c == 2 { o = 0x10; } else if c == 3 { o = 0x11; } else if c == 4 { o = 0x12; } else if c == 5 { o = 0x13; }
            else if c == 6 { o = 0x16; } else if c == 7 { o = 0x17; }
            n = fz_b(code, n, o);
            if fz_next() % 4 == 0 {
                n = fz_b(code, n, 0x80 + fz_next() % 2);    // DUP, not a PUSH, before the JUMPI
            } else {
                n = fz_b(code, n, 0x61);
                fz_fix[nf] = n;
                nf = nf + 1;
                n = fz_b(code, n, 0);
                n = fz_b(code, n, 0);
            }
            n = fz_b(code, n, 0x57);
        } else {
            n = fz_b(code, n, 0x58);
        }
        k = k + 1;
    }
    n = fz_b(code, n, 0x5b);
    let last = n - 1;
    n = fz_b(code, n, 0x59);
    n = fz_b(code, n, 0x5f);
    n = fz_b(code, n, 0xf3);
    // fix-ups: a JUMPDEST anywhere (forward or back), else the last one
    let f = 0;
    while f < nf && f < 64 fuel 64 {
        let d = last;
        let t = 0;
        while t < 8 fuel 8 {
            let c = fz_next() % n;
            if c < FZ_CODE && span_ld8(code, FZ_CODE, c) == 0x5b {
                d = c;
            }
            t = t + 1;
        }
        let x = fz_b(code, fz_fix[f], d >> 8);
        fz_b(code, x, d & 255);
        f = f + 1;
    }
    return n;
}

@span(code, cap) fn fz_kept(code: u64, cap: u64, n: u64) -> u64 {
    if n > cap { rt_fatal(SPAN_BAD); return 0; }
    let i = 0;
    while i < 32 fuel 32 {
        span_st8(fz_hp(), 32, i, fz_next() & 255);
        i = i + 1;
    }
    return ev_pac_get(fz_hp(), code, n);
}

// The idx-th '|'-separated hex vector of fz_vec into code; its length.
fn fz_hex(code: u64, idx: u64) -> u64 {
    let j = 0;
    let k = 0;
    while k < idx && k < 16 fuel 16 {
        while j < 127 && fz_vec[j] != '|' fuel 128 {
            j = j + 1;
        }
        j = wadd(j, 1);
        k = k + 1;
    }
    let n = 0;
    while j < 127 && n < 64 && fz_vec[j] != '|' fuel 64 {
        let hi = fz_vec[j];
        let lo = fz_vec[j + 1];
        if hi >= 0x61 { hi = wsub(hi, 0x57); } else { hi = wsub(hi, 0x30); }
        if lo >= 0x61 { lo = wsub(lo, 0x57); } else { lo = wsub(lo, 0x30); }
        fz_b(code, n, wadd(wmul(hi, 16), lo));
        n = n + 1;
        j = j + 2;
    }
    return n;
}

fn main() -> u64 {
    exec_init();
    fz_rng = 11;
    let a = w_new();
    fz_w = w_new();
    fz_h = rt_alloc(32);
    fz_out = rt_alloc(4096);
    sx_reset();
    w_zero(a);
    store64(a, 0xcccccccccccccccc);
    fz_c = acct_get(a);
    w_zero(a);
    store64(a, 0xaaaaaaaaaaaaaaaa);
    fz_s = acct_get(a);
    gas_set_fork(FORK_CANCUN, gas_tempo);
    let code = rt_alloc(FZ_CODE);
    // fixed vectors, fused (ev_trace 0)
    // PUSH1 3 JUMP | PUSH1 5 PUSH1 6 ADD STOP: 3 is a PUSH marked as a pair
    let n = fz_hex(code, 0);
    fz_check(fz_run(code, FZ_CODE, n, 1000, 0) == EvStatus.Err && ev_halt_op == 0x56, 10);
    let p = fz_kept(code, FZ_CODE, n);
    fz_check(fz_runk(p, n, 1000, 0) == EvStatus.Err && ev_halt_op == 0x56, 11);
    // PUSH1 1 PUSH1 5 JUMPI | DUP1 DUP1 ADD STOP: 5 is a DUP marked as a pair
    n = fz_hex(code, 1);
    fz_check(fz_run(code, FZ_CODE, n, 1000, 0) == EvStatus.Err && ev_halt_op == 0x57, 12);
    // PUSH1 6 JUMP to a byte that is not a JUMPDEST: never a fused jump
    n = fz_hex(code, 2);
    fz_check(fz_run(code, FZ_CODE, n, 1000, 0) == EvStatus.Err && ev_halt_op == 0x56 && ev_halt_sp == 1, 13);
    // PUSH1 1 PUSH1 2 ADD STOP: 9 gas; with 8 ADD runs out (sp 2, 2 left)
    n = fz_hex(code, 3);
    fz_check(fz_run(code, FZ_CODE, n, 9, 0) == EvStatus.Ok && ev_r_gas == 0, 14);
    fz_check(fz_run(code, FZ_CODE, n, 8, 0) == EvStatus.Err && ev_halt_op == 0x01 && ev_halt_sp == 2 && ev_halt_gas == 2, 15);
    fz_check(fz_run(code, FZ_CODE, n, 5, 0) == EvStatus.Err && ev_halt_op == 0x60 && ev_halt_sp == 1 && ev_halt_gas == 2, 16);
    // PUSH2 4 JUMP JUMPDEST STOP: 3 + 8 + 1 gas; with 11 the JUMPDEST runs out
    n = fz_hex(code, 4);
    fz_check(fz_run(code, FZ_CODE, n, 12, 0) == EvStatus.Ok && ev_r_gas == 0, 17);
    fz_check(fz_run(code, FZ_CODE, n, 11, 0) == EvStatus.Err && ev_halt_op == 0x5b && ev_halt_gas == 0, 18);
    // PUSH1 1 PUSH1 7 JUMPI ... JUMPDEST STOP: 3 + 3 + 10 + 1
    n = fz_hex(code, 5);
    fz_check(fz_run(code, FZ_CODE, n, 17, 0) == EvStatus.Ok && ev_r_gas == 0, 19);
    fz_check(fz_run(code, FZ_CODE, n, 16, 0) == EvStatus.Err && ev_halt_op == 0x5b, 20);
    // DUP1 on an empty stack, fused with the PUSH after it: underflow at DUP1
    n = fz_hex(code, 6);
    fz_check(fz_run(code, FZ_CODE, n, 100, 0) == EvStatus.Err && ev_halt_op == 0x80 && ev_halt_sp == 0, 21);
    // 1023 PCs (not fused), then PUSH1 PUSH1 (DUP1 PUSH1): the second overflows
    // the stack, so the pair is not fused
    let q = 0;
    while q < 2 fuel 2 {
        n = 0;
        while n < 1023 fuel 1023 {
            fz_b(code, n, 0x58);
            n = n + 1;
        }
        if q == 0 {
            n = fz_b(code, n, 0x60);
            n = fz_b(code, n, 1);
        } else {
            n = fz_b(code, n, 0x80);
        }
        n = fz_b(code, n, 0x60);
        n = fz_b(code, n, 1);
        n = fz_b(code, n, 0x00);
        fz_check(fz_run(code, FZ_CODE, n, 100000, 0) == EvStatus.Err && ev_halt_op == 0x60 && ev_halt_sp == 1024, 23 + q);
        q = q + 1;
    }
    // random programs at a sweep of gas limits, fused against unfused
    let k = 0;
    while k < 400 fuel 400 {
        n = fz_gen(code);
        p = fz_kept(code, FZ_CODE, n);
        let g = 0;
        let it = 0;
        while g < 2000 && it < 2000 fuel 2000 {
            it = it + 1;
            fz_pair(code, FZ_CODE, p, n, g);
            if g < 64 {
                g = g + 1;
            } else {
                g = wadd(g, 13 + fz_next() % 40);
            }
        }
        fz_pair(code, FZ_CODE, p, n, 100000);
        k = k + 1;
    }
    // a PUSH run long enough that the jump pairs overflow ev_an_build's list:
    // PUSH2 x JUMP JUMPDEST ... with x the next JUMPDEST, then a bad one
    // (built in big itself: the 35000 bytes do not fit the code buffer)
    let big = rt_alloc(FZ_BIG);
    n = 0;
    let it = 0;
    while n < 7000 * 5 && it < 7000 fuel 7000 {
        it = it + 1;
        let d = n + 4;
        fz_bb(big, FZ_BIG, n, 0x61);
        fz_bb(big, FZ_BIG, n + 1, d >> 8);
        fz_bb(big, FZ_BIG, n + 2, d & 255);
        fz_bb(big, FZ_BIG, n + 3, 0x56);
        fz_bb(big, FZ_BIG, n + 4, 0x5b);
        n = n + 5;
    }
    n = fz_bb(big, FZ_BIG, n, 0x60);
    n = fz_bb(big, FZ_BIG, n, 1);
    n = fz_bb(big, FZ_BIG, n, 0x56);
    p = fz_kept(big, FZ_BIG, n);
    fz_pair(big, FZ_BIG, p, n, 10000000);
    fz_check(fz_r == EvStatus.Err && fz_hop == 0x56, 25);
    fz_pair(big, FZ_BIG, p, n, 50000);
    if fz_bad != 0 {
        put('F');
        put('A');
        put('I');
        put('L');
        put('\n');
        flush();
        return 1;
    }
    put('e'); put('v'); put('m'); put('_'); put('f'); put('u'); put('s'); put('e'); put(' '); put('o'); put('k'); put(' ');
    put('c'); put('h'); put('e'); put('c'); put('k'); put('s'); put('=');
    put_num(fz_n);
    put('\n');
    flush();
    return 0;
}
