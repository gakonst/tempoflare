// v3_rt_bench.tl: the record table's probe costs (store/v3_rt.tl), for
// tests/store/v3_rt_bench.sh. Never linked into a node.
//
//   v3_rt_bench <slot keys N> <queries Q> [rounds R] [repeat distance D] [only M] [table MiB T]
//
// Fills N slot entries of 16 accounts (random 32-byte slots, as TIP-20
// balances: one token address, keccak'd holders), then times per op:
//   fill  a key d3_slot's miss path makes (sfind miss, v3t_sfill),
//   hit   v3t_sfind of a random resident key,
//   hitg  the same plus v3t_sget (bk_state_sload's path),
//   rep   half the probes of a key probed D (64) probes before,
//   miss  v3t_sfind of an absent key,
//   many  v3t_sfind_many over groups of 256 random resident keys,
//   wb    a block's write-back: 32,768 keys probed again after 64 MiB of
//         other writes,
//   key   making the key alone (subtracted from the others).
// Prints "R <r> N <n> fill .. key .. hit .. hitg .. rep .. miss .. many .. wb .. ns".
// M (a 5th argument) runs one loop of Q probes alone after the fill, for
// perf stat: 1 hits, 2 the keys alone, 3 misses, 4 batched hits (8-10:
// index cell distances, vb_dist and vb_high; 11 a crowded window,
// vb_crowd). T (a 6th
// argument) sizes the table (v3t_init's MiB; default N / 4096 + 64): 64
// gives 1,048,576 index cells, so N = 786,000 runs the index at 3/4 full,
// the most v3t_snew allows.

const VB_TB = 67108864;            // the other writes between a read and its write-back
var vb_ts: [u8; 16];
var vb_arg: [u8; 64];
var vb_addrs: [u8; 320];
var vb_key: [u8; 52];
var vb_val: [u8; 32];
var vb_out: [u8; 32];
var vb_keys: [u8; 13312];
var vb_eo: [u8; 2048];
var vb_ae: [u64; 16];
var vb_sum: u64;
var vb_hist: [u64; 40];
var vb_cj: [u64; 4096];             // mode 11's keys

@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) into its own 16-byte vb_ts; nanoseconds") fn vb_now() -> u64 {
    syscall6(228, 1, bufaddr(vb_ts), 0, 0, 0, 0);
    return load64(bufaddr(vb_ts)) * 1000000000 + load64(bufaddr(vb_ts) + 8);
}

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte vb_arg; its length") fn vb_argv(i: u64) -> u64 {
    return argv(i, vb_arg, 0, 60);
}

fn vb_argn(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = vb_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = vb_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

// Key i (any u64) into the 52 bytes at k: the address of account i % 16,
// slot words from i.
@span(k, 52) fn vb_mk(i: u64, k: u64) -> u64 {
    v3t_cp20(mpt_sl(k, 52, 0, 20), mpt_sl(bufaddr(vb_addrs), 320, (i % 16) * 20, 20));
    let w = wmul(i, 4);
    pf_w64(k, 52, 20, st_seed_mix(wadd(w, 1)));
    pf_w64(k, 52, 28, st_seed_mix(wadd(w, 2)));
    pf_w64(k, 52, 36, st_seed_mix(wadd(w, 3)));
    pf_w64(k, 52, 44, st_seed_mix(wadd(w, 4)));
    return 0;
}

@span(p, VB_TB) fn vb_thrash(p: u64) -> u64 {
    let z = 0;
    while z < VB_TB fuel 1048576 {
        pf_w64(p, VB_TB, z, z);
        z = z + 64;
    }
    return 0;
}

// (t - base) / q, 0 when the noise made t the smaller.
@total fn vb_per(t: u64, base: u64, q: u64) -> u64 {
    if t <= base || q == 0 {
        return 0;
    }
    return (t - base) / q;
}

fn vb_lab(a: u64, b: u64, c: u64, d: u64, v: u64) -> u64 {
    put(' ');
    put(a);
    put(b);
    if c != 0 {
        put(c);
    }
    if d != 0 {
        put(d);
    }
    put(' ');
    return put_num(v);
}

// Round r of the timed probes over the n entries main filled (fill: its
// time per key).
@span(thr, VB_TB) fn vb_round(r: u64, n: u64, q: u64, dist: u64, thr: u64, fill: u64) -> u64 {
    if n == 0 || q == 0 || dist == 0 {
        return 0;
    }
    let k = bufaddr(vb_key);
    let kp = mpt_sl(k, 52, 0, 20);
    let ks = mpt_sl(k, 52, 20, 32);
    let t0 = 0;
    let i = 0;
    let x = wadd(wmul(r, 1000003), 17);
    t0 = vb_now();
    i = 0;
    while i < q fuel 18446744073709551615 {
        vb_mk(st_seed_mix(wadd(x, i)) % n, k);
        vb_sum = wadd(vb_sum, pf_r64(k, 52, 20));
        i = i + 1;
    }
    let tk = wsub(vb_now(), t0);
    t0 = vb_now();
    i = 0;
    while i < q fuel 18446744073709551615 {
        vb_mk(st_seed_mix(wadd(x, i)) % n, k);
        vb_sum = wadd(vb_sum, v3t_sfind(kp, ks));
        i = i + 1;
    }
    let th = wsub(vb_now(), t0);
    x = wadd(x, 5000011);
    t0 = vb_now();
    i = 0;
    while i < q fuel 18446744073709551615 {
        vb_mk(st_seed_mix(wadd(x, i)) % n, k);
        let s = v3t_sfind(kp, ks);
        if s != 0 {
            v3t_sget(s, bufaddr(vb_out));
        }
        vb_sum = wadd(vb_sum, pf_r64(bufaddr(vb_out), 32, 0));
        i = i + 1;
    }
    let tg = wsub(vb_now(), t0);
    x = wadd(x, 7000003);
    t0 = vb_now();
    i = 0;
    while i < q fuel 18446744073709551615 {
        let j = i;
        if ((i / dist) & 1) == 1 && i >= dist {
            j = i - dist;
        }
        vb_mk(st_seed_mix(wadd(x, j)) % n, k);
        vb_sum = wadd(vb_sum, v3t_sfind(kp, ks));
        i = i + 1;
    }
    let tr = wsub(vb_now(), t0);
    t0 = vb_now();
    i = 0;
    while i < q fuel 18446744073709551615 {
        vb_mk(wadd(n, st_seed_mix(wadd(x, i)) % n), k);
        vb_sum = wadd(vb_sum, v3t_sfind(kp, ks));
        i = i + 1;
    }
    let tm = wsub(vb_now(), t0);
    x = wadd(x, 9000007);
    t0 = vb_now();
    i = 0;
    while i < q fuel 18446744073709551615 {
        let g = 0;
        while g < 256 fuel 256 {
            vb_mk(st_seed_mix(wadd(x, wadd(i, g))) % n, mpt_sl(bufaddr(vb_keys), 13312, g * 52, 52));
            g = g + 1;
        }
        vb_sum = wadd(vb_sum, v3t_sfind_many(bufaddr(vb_keys), 13312, bufaddr(vb_eo), 2048));
        i = wadd(i, 256);
    }
    let tb = wsub(vb_now(), t0);
    x = wadd(x, 11000027);
    let tw = 0;
    let nb = 0;
    while nb < 8 fuel 8 {
        i = 0;
        while i < 32768 fuel 32768 {
            vb_mk(st_seed_mix(wadd(x, i)) % n, k);
            vb_sum = wadd(vb_sum, v3t_sfind(kp, ks));
            i = i + 1;
        }
        vb_thrash(thr);
        t0 = vb_now();
        i = 0;
        while i < 32768 fuel 32768 {
            vb_mk(st_seed_mix(wadd(x, i)) % n, k);
            vb_sum = wadd(vb_sum, v3t_sfind(kp, ks));
            i = i + 1;
        }
        tw = wadd(tw, wsub(vb_now(), t0));
        x = wadd(x, 40009);
        nb = nb + 1;
    }
    let kq = vb_per(tk, 0, q);
    put('R');
    put(' ');
    put_num(r);
    put(' ');
    put('N');
    put(' ');
    put_num(n);
    vb_lab('f', 'i', 'l', 'l', fill);
    vb_lab('k', 'e', 'y', 0, kq);
    vb_lab('h', 'i', 't', 0, vb_per(th, tk, q));
    vb_lab('h', 'i', 't', 'g', vb_per(tg, tk, q));
    vb_lab('r', 'e', 'p', 0, vb_per(tr, tk, q));
    vb_lab('m', 'i', 's', 's', vb_per(tm, tk, q));
    vb_lab('m', 'a', 'n', 'y', vb_per(tb, tk, q));
    vb_lab('w', 'b', 0, 0, vb_per(vb_per(tw, 0, 262144), kq, 1));
    put(' ');
    put('n');
    put('s');
    put(' ');
    put('s');
    put(' ');
    put_num(vb_sum & 255);
    put(10);
    flush();
    return 0;
}

// Account address i (any u64) into the 20 bytes at a (none of vb_addrs').
@span(a, 20) fn vb_mka(i: u64, a: u64) -> u64 {
    let w = wmul(i, 4);
    pf_w64(a, 20, 0, st_seed_mix(wadd(w, 1000001)));
    pf_w64(a, 20, 8, st_seed_mix(wadd(w, 1000002)));
    pf_w32(a, 20, 16, st_seed_mix(wadd(w, 1000003)) & 0xFFFFFFFF);
    return 0;
}

// One loop of q probes (main's 5th argument): 1 hits, 2 the keys alone,
// 3 misses, 4 batched hits (groups of 256); after n account entries more,
// 5 account hits, 6 account misses, 7 the addresses alone.
fn vb_only(m: u64, n: u64, q: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if m == 8 {
        return vb_dist(1);
    }
    if m == 10 {
        return vb_high(q);
    }
    if m == 11 {
        return vb_crowd(q);
    }
    if m >= 5 {
        return vb_only_a(m, n, q);
    }
    let k = bufaddr(vb_key);
    let kp = mpt_sl(k, 52, 0, 20);
    let ks = mpt_sl(k, 52, 20, 32);
    let i = 0;
    while i < q fuel 18446744073709551615 {
        if m == 4 {
            let g = 0;
            while g < 256 fuel 256 {
                vb_mk(st_seed_mix(wadd(i, g)) % n, mpt_sl(bufaddr(vb_keys), 13312, g * 52, 52));
                g = g + 1;
            }
            vb_sum = wadd(vb_sum, v3t_sfind_many(bufaddr(vb_keys), 13312, bufaddr(vb_eo), 2048));
            i = wadd(i, 256);
        } else {
            if m == 3 {
                vb_mk(wadd(n, st_seed_mix(i) % n), k);
            } else {
                vb_mk(st_seed_mix(i) % n, k);
            }
            if m != 2 {
                vb_sum = wadd(vb_sum, v3t_sfind(kp, ks));
            } else {
                vb_sum = wadd(vb_sum, pf_r64(k, 52, 20));
            }
            i = i + 1;
        }
    }
    put_num(vb_sum & 255);
    put(10);
    flush();
    return 0;
}

// Mode 10: q more slot keys of account 0 (q at most 65,536) that differ
// only in the top 4 bits of each of their four slot words, then mode 8's
// buckets: the keyed hash spreads them like random keys (every fill
// placed, rc 0).
fn vb_high(q: u64) -> u64 {
    let k = bufaddr(vb_key);
    let kp = mpt_sl(k, 52, 0, 20);
    let ks = mpt_sl(k, 52, 20, 32);
    let i = 0;
    while i < q && i < 65536 fuel 65536 {
        v3t_cp20(kp, mpt_sl(bufaddr(vb_addrs), 320, 0, 20));
        pf_w64(k, 52, 20, (i & 15) << 60);
        pf_w64(k, 52, 28, ((i >> 4) & 15) << 60);
        pf_w64(k, 52, 36, ((i >> 8) & 15) << 60);
        pf_w64(k, 52, 44, ((i >> 12) & 15) << 60);
        if v3t_sfind(kp, ks) == 0 {
            v3t_sfill(v3t_own(3), vb_ae[0], kp, ks, bufaddr(vb_val));
        }
        i = i + 1;
    }
    return vb_dist(1);
}

// Mode 11: q slot keys (at most 4,096) picked, with this process's hash,
// so that their homes fall in one window of 64 buckets (512 index cells):
// 448 lanes for 2,048 keys, so most fills take their other bucket (the
// homes' spill counts), move cells, or, when both buckets are refused, an
// overflow cell (store/v3_rt.tl v3t_st_slot). Then every key is probed
// again and its value compared. Prints "crowd keys K tries T ovf O lost L"
// and exits 1 unless every key was found with its value (L 0). The 7th
// argument sets v3t_canary.
fn vb_crowd(q: u64) -> u64 {
    v3t_canary = vb_argn(7, 0);
    let k = bufaddr(vb_key);
    let kp = mpt_sl(k, 52, 0, 20);
    let ks = mpt_sl(k, 52, 20, 32);
    let m = wsub(v3t_scap >> 3, 1);
    let j = 1099511627776;
    vb_mk(j, k);
    let home = v3t_shash(kp, ks) & m;
    let got = 0;
    let tries = 0;
    while got < q && got < 4096 && tries < 1000000000 fuel 1000000000 {
        vb_mk(j, k);
        if (wsub(v3t_shash(kp, ks), home) & m) < 64 {
            pf_w64(bufaddr(vb_val), 32, 0, j);
            if v3t_sfind(kp, ks) == 0 {
                v3t_sfill(v3t_own(4), vb_ae[j % 16], kp, ks, bufaddr(vb_val));
            }
            vb_cj[got] = j;
            got = got + 1;
        }
        j = wadd(j, 1);
        tries = tries + 1;
    }
    let lost = 0;
    let i = 0;
    while i < got && i < 4096 fuel 4096 {
        let jj = vb_cj[i];
        vb_mk(jj, k);
        let e = v3t_sfind(kp, ks);
        if e == 0 {
            lost = wadd(lost, 1);
        } else {
            v3t_scommitted(e, bufaddr(vb_out));
            if pf_r64(bufaddr(vb_out), 32, 0) != jj {
                lost = wadd(lost, 1);
            }
        }
        i = i + 1;
    }
    put('c'); put('r'); put('o'); put('w'); put('d');
    vb_lab('k', 'e', 'y', 's', got);
    put(' '); put('t'); put('r'); put('i'); put('e'); put('s'); put(' ');
    put_num(tries);
    vb_lab('o', 'v', 'f', 0, v3t_stat(11));
    vb_lab('m', 'v', 'c', 0, v3t_stat(16));
    vb_lab('l', 'o', 's', 't', lost);
    put(10);
    flush();
    if lost != 0 {
        return 1;
    }
    return 0;
}

// Mode 8 (slots) or 9 (after n account entries more): the index's buckets
// after the fill (store/v3_rt.tl's cuckoo index), as " cell C used U b2 A
// spill S mvc M mvs V" (cells, used lanes, lanes in their key's other
// bucket, buckets whose spill count is not 0, fills that moved cells, cells
// moved) and one "d <lanes> <buckets>" line per lane count 0-7.
fn vb_dist(six: u64) -> u64 {
    let cap = v3t_acap;
    if six == 1 {
        cap = v3t_scap;
    }
    let i = 0;
    while i < 40 fuel 40 {
        vb_hist[i] = 0;
        i = i + 1;
    }
    let used = 0;
    let alt = 0;
    let sp = 0;
    let b = 0;
    while b < cap / 8 && b < 33554432 fuel 33554432 {
        let hd = v3t_ixr(six, b * 8);
        if (hd >> 56) != 0 {
            sp = wadd(sp, 1);
        }
        let n = 0;
        let l = 1;
        while l < 8 fuel 8 {
            let c = v3t_ixr(six, b * 8 + l);
            if c != 0 {
                n = wadd(n, 1);
                if (c & V3T_CALT) != 0 {
                    alt = wadd(alt, 1);
                }
            }
            l = l + 1;
        }
        used = wadd(used, n);
        if n < 8 {
            vb_hist[n] = wadd(vb_hist[n], 1);
        }
        b = b + 1;
    }
    vb_lab('c', 'e', 'l', 'l', cap);
    vb_lab('u', 's', 'e', 'd', used);
    vb_lab('b', '2', 0, 0, alt);
    vb_lab('s', 'p', 'i', 'l', sp);
    vb_lab('m', 'v', 'c', 0, v3t_stat(16));
    vb_lab('m', 'v', 's', 0, v3t_stat(17));
    put(10);
    i = 0;
    while i < 8 fuel 8 {
        put('d');
        put(' ');
        put_num(i);
        put(32);
        put_num(vb_hist[i]);
        put(10);
        i = i + 1;
    }
    flush();
    return 0;
}

// vb_only's account modes: n account entries, then q probes of v3t_afind.
fn vb_only_a(m: u64, n: u64, q: u64) -> u64 {
    let a = mpt_sl(bufaddr(vb_key), 52, 0, 20);
    let v = bufaddr(vb_val);
    let i = 0;
    while i < n fuel 18446744073709551615 {
        vb_mka(i, a);
        if v3t_afind(a) == 0 {
            v3t_afill(v3t_own(1), a, 1, 1, v, v, v, 2);
        }
        i = i + 1;
        if (i & 65535) == 0 {
            v3t_ahead();
        }
    }
    if m == 9 {
        return vb_dist(0);
    }
    i = 0;
    while i < q fuel 18446744073709551615 {
        if m == 6 {
            vb_mka(wadd(n, st_seed_mix(i) % n), a);
        } else {
            vb_mka(st_seed_mix(i) % n, a);
        }
        if m != 7 {
            vb_sum = wadd(vb_sum, v3t_afind(a));
        } else {
            vb_sum = wadd(vb_sum, pf_r64(a, 20, 0));
        }
        i = i + 1;
    }
    put_num(vb_sum & 255);
    put(10);
    flush();
    return 0;
}

fn main() -> u64 {
    let n = vb_argn(1, 1000000);
    let q = vb_argn(2, 1000000);
    let rounds = vb_argn(3, 3);
    let dist = vb_argn(4, 64);
    if n < 1024 || n > 100000000 || q < 256 || dist == 0 {
        return 1;
    }
    // the table's MiB (6th argument): a smaller table runs its index at a
    // higher load (v3t_init: at most 3/4 of the cells hold entries)
    v3t_init(vb_argn(6, n / 4096 + 64));
    let thr = v3t_shm(VB_TB);
    let i = 0;
    while i < 16 fuel 16 {
        let a = mpt_sl(bufaddr(vb_addrs), 320, i * 20, 20);
        pf_w64(a, 20, 0, st_seed_mix(i + 77));
        pf_w64(a, 20, 8, st_seed_mix(i + 99));
        pf_w32(a, 20, 16, st_seed_mix(i + 111) & 0xFFFFFFFF);
        vb_ae[i] = v3t_afill(v3t_own(1), a, 1, 1, bufaddr(vb_val), bufaddr(vb_val), bufaddr(vb_val), 2);
        i = i + 1;
    }
    let k = bufaddr(vb_key);
    let kp = mpt_sl(k, 52, 0, 20);
    let ks = mpt_sl(k, 52, 20, 32);
    pf_w64(bufaddr(vb_val), 32, 0, 7);
    let t0 = vb_now();
    i = 0;
    while i < n fuel 18446744073709551615 {
        vb_mk(i, k);
        let s = v3t_sfind(kp, ks);
        if s == 0 {
            s = v3t_sfill(v3t_own(2), vb_ae[i % 16], kp, ks, bufaddr(vb_val));
        }
        vb_sum = wadd(vb_sum, s);
        i = i + 1;
        if (i & 65535) == 0 {
            v3t_ahead();
        }
    }
    let tf = wsub(vb_now(), t0);
    v3t_ahead();
    let only = vb_argn(5, 0);
    if only != 0 {
        return vb_only(only, n, q);
    }
    let r = 0;
    while r < rounds && r < 1000 fuel 1000 {
        vb_round(r, n, q, dist, thr, vb_per(tf, 0, n));
        r = r + 1;
    }
    return 0;
}
