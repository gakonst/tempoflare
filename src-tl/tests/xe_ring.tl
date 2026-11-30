// The xe engine's cross-core handoffs (src-tl/xe/xe_ring.tl), checked:
//
//   xe_ring model SEED OPS [CANARY]   one process holding both ends: rings of
//       every cap 2..256 and esz 4..256 against a model of the protocol
//       (reserve and peek counts with the private cached indexes, full and
//       empty, partial publish and release, wraparound many times over, the
//       entries in order), and byte arenas (no reservation straddles the end,
//       padding at the wrap, room exactly as the model says, the bytes intact
//       until released), and the same through xq_put and xq_acopy on
//       XQ_O_NT rings and arenas (line-rounded reservations); bad sizes
//       refused.
//   xe_ring pair N CAP ESZ B POLLS OPT [CANARY [RUN]]   a forked producer and
//       consumer pass N entries (batches of 1..B, the consumer peeking 1..B)
//       through a CAP-entry ring: every entry's sequence number and checksum
//       word, and the sum over all, are checked; POLLS 0 sleeps on every wait
//       (the futex path); OPT is xq_new's options: 1 XQ_O_NOFENCE skips the
//       fence before the sleep-flag read, 2 XQ_O_NT writes every entry with
//       xq_put from a staging buffer (non-temporal stores, an sfence before
//       the head store); RUN 1 writes and reads whole pieces through
//       xq_wseg / xq_wbase and xq_rseg / xq_rbase (no call per entry).
//       Each end mlocks the ring. A run whose only mismatches are page
//       faults in the child (checks 47 and 49) while /proc/vmstat shows the
//       kernel migrating or reclaiming pages prints "pair retry" with the
//       counters and runs once more; only the second run's faults count.
//   xe_ring bar P G KIND POLLS [CANARY [STEP]]   P processes pass G generations of
//       a barrier (KIND 0 flat, 1 central): each writes its generation into
//       its slot of a shared array before it arrives, and after passing g
//       finds every slot at g or g + 1 (nobody passed early, nobody ran two
//       ahead); STEP 1 waits through the bounded xq_bstep instead of xq_bar.
//   xe_ring fork   endpoints outside their role halt (exit 94) in a forked
//       child: no role, the other end's role, a second role, a barrier token
//       of a non-participant; the right role's token works in the child.
//   xe_ring stack D   a forked consumer's first sleep, D frames below
//       anything it ran before, takes no page fault (xq_attach wrote its
//       stack).
//
// CANARY plants a bug in xe_ring.tl (xq_set_canary): 1 peek releases the run
// before it is read (pair catches the overwritten entries), 2 the arena never
// pads (model catches the straddle), 3 the flat barrier skips the last
// participant's word (bar catches the early pass). Prints one summary line;
// exit 0 iff no mismatch.

const XU_FUEL = 1099511627776;
var xu_bad: u64;
var xu_st: [u8; 8];

fn xu_fail(what: u64, a: u64, b: u64) -> u64 {
    if xu_bad < 10 {
        put('M'); put(' ');
        put_num(what); put(' ');
        put_num(a); put(' ');
        put_num(b); put(10);
    }
    xu_bad = wadd(xu_bad, 1);
    return 0;
}

@total fn xu_rnd(x: u64) -> u64 {
    let y = x ^ (x << 13);
    y = y ^ (y >> 7);
    return y ^ (y << 17);
}

@total fn xu_mix(x: u64) -> u64 {
    let z = wmul(x ^ 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9);
    return z ^ (z >> 31);
}

@trusted("raw syscall: wait4 into the 8-byte xu_st; the child's exit code, 255 when it was signalled") fn xu_wait(pid: u64) -> u64 {
    syscall6(61, pid, bufaddr(xu_st), 0, 0, 0, 0);
    let s = load64(bufaddr(xu_st)) & 4294967295;
    if s & 127 != 0 {
        return 255;
    }
    return (s >> 8) & 255;
}

fn xu_kv(c0: u64, c1: u64, v: u64) -> u64 {
    put(' ');
    put(c0);
    if c1 != 0 {
        put(c1);
    }
    put('=');
    put_num(v);
    return 0;
}

// Entry contents: the sequence number s (its low 32 bits in a 4-byte
// entry), then its checksum word in an entry of 16 bytes or more.
@total @span(e, 4) fn xu_w4(e: u64, s: u64) -> u64 {
    store8(e, s & 255);
    store8(e + 1, (s >> 8) & 255);
    store8(e + 2, (s >> 16) & 255);
    store8(e + 3, (s >> 24) & 255);
    return 0;
}

@total @span(e, 8) fn xu_w8(e: u64, s: u64) -> u64 {
    store64(e, s);
    return 0;
}

@total @span(e, 16) fn xu_w16(e: u64, s: u64) -> u64 {
    store64(e, s);
    store64(e + 8, xu_mix(s));
    return 0;
}

// 1 when the entry holds s.
@total @span(e, 4) fn xu_r4(e: u64, s: u64) -> u64 {
    let v = load8(e) | (load8(e + 1) << 8) | (load8(e + 2) << 16) | (load8(e + 3) << 24);
    if v != (s & 4294967295) {
        return 0;
    }
    return 1;
}

@total @span(e, 8) fn xu_r8(e: u64, s: u64) -> u64 {
    if load64(e) != s {
        return 0;
    }
    return 1;
}

@total @span(e, 16) fn xu_r16(e: u64, s: u64) -> u64 {
    if load64(e) != s || load64(e + 8) != xu_mix(s) {
        return 0;
    }
    return 1;
}

// ---- model: rings ----

// One ring of cap entries of esz bytes in this process (both ends), OPS
// random operations against the model.
var xu_stg: [u8; 16];

// A piece of bytes / esz entries at base (xq_wbase's), entry k holding
// s + k as xu_w4 / xu_w8 / xu_w16 write it: plain stores, no call per entry.
@total @span(base, bytes) @pre(bytes <= 1099511627776 && esz <= 4096) fn xu_wrun(base: u64, bytes: u64, esz: u64, s: u64) -> u64 {
    if esz < 4 {
        return 0;
    }
    let o = 0;
    let k = s;
    let it = 0;
    if esz >= 16 {
        while o + 16 <= bytes && it < XU_FUEL fuel XU_FUEL {
            it = it + 1;
            store64(base + o, k);
            store64(base + o + 8, xu_mix(k));
            o = o + esz;
            k = wadd(k, 1);
        }
    } else if esz >= 8 {
        while o + 8 <= bytes && it < XU_FUEL fuel XU_FUEL {
            it = it + 1;
            store64(base + o, k);
            o = o + esz;
            k = wadd(k, 1);
        }
    } else {
        while o + 4 <= bytes && it < XU_FUEL fuel XU_FUEL {
            it = it + 1;
            store8(base + o, k & 255);
            store8(base + o + 1, (k >> 8) & 255);
            store8(base + o + 2, (k >> 16) & 255);
            store8(base + o + 3, (k >> 24) & 255);
            o = o + esz;
            k = wadd(k, 1);
        }
    }
    return 0;
}

// 1 when every entry of a piece at base (xq_rbase's) holds s + k.
@total @span(base, bytes) @pre(bytes <= 1099511627776 && esz <= 4096) fn xu_rrun(base: u64, bytes: u64, esz: u64, s: u64) -> u64 {
    if esz < 4 {
        return 0;
    }
    let o = 0;
    let k = s;
    let it = 0;
    if esz >= 16 {
        while o + 16 <= bytes && it < XU_FUEL fuel XU_FUEL {
            it = it + 1;
            if load64(base + o) != k || load64(base + o + 8) != xu_mix(k) {
                return 0;
            }
            o = o + esz;
            k = wadd(k, 1);
        }
    } else if esz >= 8 {
        while o + 8 <= bytes && it < XU_FUEL fuel XU_FUEL {
            it = it + 1;
            if load64(base + o) != k {
                return 0;
            }
            o = o + esz;
            k = wadd(k, 1);
        }
    } else {
        while o + 4 <= bytes && it < XU_FUEL fuel XU_FUEL {
            it = it + 1;
            let v = load8(base + o) | (load8(base + o + 1) << 8) | (load8(base + o + 2) << 16) | (load8(base + o + 3) << 24);
            if v != (k & 4294967295) {
                return 0;
            }
            o = o + esz;
            k = wadd(k, 1);
        }
    }
    return 1;
}

// The first k entries of the reservation f, piece by piece; entry j holds s + j.
@pre(esz <= 4096) fn xu_wpieces(p: XqP, f: RgFree, k: u64, esz: u64, s: u64) -> u64 {
    let i = 0;
    let it = 0;
    while i < k && it < 4 fuel 4 {
        it = it + 1;
        let sg = xq_wseg(p, f, i);
        if sg > k - i {
            sg = k - i;
        }
        if sg == 0 || sg > 1048576 {
            return 1;
        }
        let nb = sg * esz;
        xu_wrun(xq_wbase(p, f, i, nb), nb, esz, wadd(s, i));
        i = wadd(i, sg);
    }
    return 0;
}

// The first n entries of the run f, piece by piece: 1 when entry j holds s + j.
@pre(esz <= 4096) fn xu_rpieces(c: XqC, f: RgFull, n: u64, esz: u64, s: u64) -> u64 {
    let i = 0;
    let it = 0;
    let ok = 1;
    while i < n && it < 4 fuel 4 {
        it = it + 1;
        let sg = xq_rseg(c, f, i);
        if sg == 0 || sg > 1048576 {
            return 0;
        }
        let nb = sg * esz;
        if xu_rrun(xq_rbase(c, f, i, nb), nb, esz, wadd(s, i)) == 0 {
            ok = 0;
        }
        i = wadd(i, sg);
    }
    if i < n {
        return 0;
    }
    return ok;
}

// Entry i of the reservation f written as the helpers write it, through a
// staging buffer and xq_put (non-temporal stores on an XQ_O_NT ring).
fn xu_wput(p: XqP, f: RgFree, i: u64, esz: u64, s: u64) -> u64 {
    if esz >= 16 {
        xu_w16(bufaddr(xu_stg), s);
        return xq_put(p, f, i, bufaddr(xu_stg), 16);
    }
    if esz >= 8 {
        xu_w8(bufaddr(xu_stg), s);
        return xq_put(p, f, i, bufaddr(xu_stg), 8);
    }
    xu_w4(bufaddr(xu_stg), s);
    return xq_put(p, f, i, bufaddr(xu_stg), 4);
}

session XqBatch {
    RgFree: xu_wput;
    RgFree: xu_wpieces;
    RgFull: xu_rpieces;
}

@pre(cap >= 2 && cap <= 256 && esz <= 256) fn xu_mring(cap: u64, esz: u64, ops: u64, seed: u64, opt: u64) -> u64 {
    let q = xq_new(cap, esz, 1, 1, opt);
    if q == XQ_NONE {
        return xu_fail(1, cap, esz);
    }
    let p = xq_prod(q, 1);
    let c = xq_cons(q, 2);
    let mh = 0;
    let mt = 0;
    let mpct = 0;
    let mcch = 0;
    let rng = seed | 1;
    let laps = 0;
    let o = 0;
    while o < ops && o < XU_FUEL fuel XU_FUEL {
        rng = xu_rnd(rng);
        let want = 1 + rng % (cap + 2);
        let part = (rng >> 20) % 4;
        if (rng >> 8) % 2 == 0 {
            // produce: the model's free count with its cached tail
            if wsub(cap, wsub(mh, mpct)) < want {
                mpct = mt;
            }
            let ef = wsub(cap, wsub(mh, mpct));
            if ef > want {
                ef = want;
            }
            let f = xq_reserve(p, want);
            if f == 0 && ef != 0 {
                xu_fail(2, ef, 0);
            }
            if f != 0 {
                let n = xq_free_n(f);
                if n != ef {
                    xu_fail(3, n, ef);
                }
                let k = n;
                if part == 0 && n != 0 {
                    k = (rng >> 24) % n;
                }
                let kk = k;
                if part == 1 {
                    kk = 0;
                }
                let i = 0;
                while i < kk && i < 512 fuel 512 {
                    let s = wadd(mh, i);
                    if (opt & XQ_O_NT) != 0 {
                        xu_wput(p, f, i, esz, s);
                    } else if esz >= 16 {
                        xu_w16(xq_slot(p, f, i, 16), s);
                    } else if esz >= 8 {
                        xu_w8(xq_slot(p, f, i, 8), s);
                    } else {
                        xu_w4(xq_slot(p, f, i, 4), s);
                    }
                    i = i + 1;
                }
                if part == 1 && xu_wpieces(p, f, k, esz, mh) != 0 {
                    xu_fail(10, k, esz);
                }
                xq_pub(p, f, k);
                mh = wadd(mh, k);
            }
        } else {
            // consume: the model's available count with its cached head
            if wsub(mcch, mt) == 0 {
                mcch = mh;
            }
            let ea = wsub(mcch, mt);
            if ea > want {
                ea = want;
            }
            let f = xq_peek(c, want);
            if f == 0 && ea != 0 {
                xu_fail(4, ea, 0);
            }
            if f != 0 {
                let n = xq_full_n(f);
                if n != ea {
                    xu_fail(5, n, ea);
                }
                if part == 1 && xu_rpieces(c, f, n, esz, mt) == 0 {
                    xu_fail(11, mt, esz);
                }
                let nn = n;
                if part == 1 {
                    nn = 0;
                }
                let i = 0;
                while i < nn && i < 512 fuel 512 {
                    let s = wadd(mt, i);
                    let ok = 0;
                    if esz >= 16 {
                        ok = xu_r16(xq_at(c, f, i, 16), s);
                    } else if esz >= 8 {
                        ok = xu_r8(xq_at(c, f, i, 8), s);
                    } else {
                        ok = xu_r4(xq_at(c, f, i, 4), s);
                    }
                    if ok == 0 {
                        xu_fail(6, s, esz);
                    }
                    i = i + 1;
                }
                let k = n;
                if part == 0 && n != 0 {
                    k = (rng >> 24) % n;
                }
                xq_rel(c, f, k);
                mt = wadd(mt, k);
            }
        }
        if wsub(mh, mt) > cap {
            xu_fail(8, mh, mt);
        }
        o = o + 1;
    }
    if xq_stat(q, 6) != mh || xq_stat(q, 7) != mt {
        xu_fail(9, xq_stat(q, 6), mh);
    }
    laps = mh / cap;
    return laps;
}

// ---- model: arenas ----

var xu_off: [u64; 4096];
var xu_len: [u64; 4096];

@total fn xu_byte(off: u64, j: u64) -> u64 {
    return wadd(wmul(wadd(off, j), 7), 3) & 255;
}

// An arena of size bytes, OPS random puts (1..maxlen bytes) and releases;
// the pads taken.
@total fn xu_fill(p: XqP, len: u64, off: u64) -> u64 {
    let w = xq_aw(p, off, len);
    let j = 0;
    while j < len && j < 65536 fuel 65536 {
        store8(w + j, xu_byte(off, j));
        j = j + 1;
    }
    return 0;
}

// 1 when the len bytes at r hold xu_fill's pattern for off.
@total fn xu_same(a: u64, len: u64, off: u64) -> u64 {
    let r = xq_ar(a, off, len);
    let j = 0;
    while j < len && j < 65536 fuel 65536 {
        if load8(r + j) != xu_byte(off, j) {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

var xu_abuf: [u8; 4096];

// The bytes as xu_fill writes them, through a staging buffer and xq_acopy
// (non-temporal on an XQ_O_NT arena).
@pre(len <= 4096) fn xu_fill_cp(p: XqP, len: u64, off: u64) -> u64 {
    let j = 0;
    while j < len && j < 4096 fuel 4096 {
        xu_abuf[j] = xu_byte(off, j);
        j = j + 1;
    }
    return xq_acopy(p, off, bufaddr(xu_abuf), len);
}

@pre(size >= 4096 && size <= 65536 && maxlen >= 1 && maxlen <= 4096) fn xu_marena(size: u64, maxlen: u64, ops: u64, seed: u64, opt: u64) -> u64 {
    let a = xq_anew(size, 1, 1, opt);
    if a == XQ_NONE {
        return xu_fail(20, size, 0);
    }
    let p = xq_prod(a, 3);
    let c = xq_cons(a, 4);
    let mh = 0;
    let mt = 0;
    let qh = 0;
    let qt = 0;
    let pads = 0;
    let rng = seed | 1;
    let o = 0;
    while o < ops && o < XU_FUEL fuel XU_FUEL {
        rng = xu_rnd(rng);
        if (rng >> 9) % 3 != 0 && wsub(qh, qt) < 4096 {
            let len = 1 + rng % maxlen;
            // an XQ_O_NT arena reserves whole lines
            let l2 = len;
            if (opt & XQ_O_NT) != 0 {
                l2 = (len + 63) / 64 * 64;
            }
            let at = mh % size;
            let pad = 0;
            if wadd(at, l2) > size {
                pad = wsub(size, at);
            }
            let room = 0;
            if wsub(size, wsub(mh, mt)) >= wadd(pad, l2) {
                room = 1;
            }
            let off = xq_aput(p, len);
            if off == XQ_NONE {
                if room == 1 {
                    xu_fail(21, mh, len);
                }
            } else if room == 0 || off != wadd(mh, pad) {
                xu_fail(22, off, wadd(mh, pad));
            } else if wadd(off % size, len) > size {
                xu_fail(23, off, len);
            } else {
                if pad != 0 {
                    pads = wadd(pads, 1);
                }
                if (opt & XQ_O_NT) != 0 {
                    xu_fill_cp(p, len, off);
                } else {
                    xu_fill(p, len, off);
                }
                xu_off[qh % 4096] = off;
                xu_len[qh % 4096] = len;
                qh = wadd(qh, 1);
                mh = wadd(off, l2);
                if (opt & XQ_O_NT) != 0 && off % 64 != 0 {
                    xu_fail(25, off, len);
                }
            }
        } else if qt < qh {
            let off = xu_off[qt % 4096];
            let len = xu_len[qt % 4096];
            if xu_same(a, len, off) == 0 {
                xu_fail(24, off, len);
            }
            xq_arel(c, wadd(off, len));
            mt = wadd(off, len);
            qt = wadd(qt, 1);
        }
        o = o + 1;
    }
    return pads;
}

fn xu_model(seed: u64, ops: u64) -> u64 {
    xq_set_role(1);
    let laps = 0;
    let ck = 0;
    while ck < 5 fuel 5 {
        let ek = 0;
        while ek < 4 fuel 4 {
            // caps 2, 8, 32, 128, 256; esz 4, 16, 64, 256
            let cap = 256;
            if ck == 0 {
                cap = 2;
            } else if ck == 1 {
                cap = 8;
            } else if ck == 2 {
                cap = 32;
            } else if ck == 3 {
                cap = 128;
            }
            let esz = 256;
            if ek == 0 {
                esz = 4;
            } else if ek == 1 {
                esz = 16;
            } else if ek == 2 {
                esz = 64;
            }
            laps = wadd(laps, xu_mring(cap, esz, ops, wadd(seed, cap * 1000 + esz), 0));
            ek = ek + 1;
        }
        ck = ck + 1;
    }
    // non-temporal rings: xq_put through a staging buffer
    laps = wadd(laps, xu_mring(2, 4, ops, wadd(seed, 3), XQ_O_NT));
    laps = wadd(laps, xu_mring(8, 16, ops, wadd(seed, 4), XQ_O_NT));
    laps = wadd(laps, xu_mring(32, 64, ops, wadd(seed, 5), XQ_O_NT | XQ_O_NOFENCE));
    laps = wadd(laps, xu_mring(256, 8, ops, wadd(seed, 6), XQ_O_NT));
    let pads = xu_marena(4096, 3840, ops, seed, 0);
    pads = wadd(pads, xu_marena(8192, 3840, ops, wadd(seed, 7), XQ_O_NT));
    pads = wadd(pads, xu_marena(8192, 3840, ops, wadd(seed, 1), 0));
    pads = wadd(pads, xu_marena(65536, 300, ops, wadd(seed, 2), XQ_O_NT));
    // refused sizes
    if xq_new(3, 8, 1, 1, 0) != XQ_NONE || xq_new(1, 8, 1, 1, 0) != XQ_NONE || xq_new(8, 12, 1, 1, 0) != XQ_NONE || xq_new(8, 2, 1, 1, 0) != XQ_NONE {
        xu_fail(30, 0, 0);
    }
    if xq_anew(2048, 1, 1, 0) != XQ_NONE || xq_anew(12288, 1, 1, 0) != XQ_NONE || xq_bnew(1, 1, 0) != XQ_NONE || xq_bnew(17, 1, 0) != XQ_NONE || xq_bnew(4, 0, 0) != XQ_NONE {
        xu_fail(31, 0, 0);
    }
    if laps < 100 {
        xu_fail(32, laps, 0);
    }
    if pads < 10 && xq_canary != 2 {
        xu_fail(33, pads, 0);
    }
    put('x'); put('e'); put('_'); put('r'); put('i'); put('n'); put('g'); put(' ');
    put('m'); put('o'); put('d'); put('e'); put('l');
    xu_kv('o', 'p', ops);
    xu_kv('l', 0, laps);
    xu_kv('p', 'd', pads);
    return 0;
}

// ---- pair: a forked producer and consumer ----

var xu_run: u64;                  // pair: 1 writes and reads whole pieces (xq_wbase, xq_rbase)

@pre(esz <= 4096 && bmax >= 1) fn xu_produce(q: u64, n: u64, bmax: u64, esz: u64, polls: u64, seed: u64, opt: u64) -> u64 {
    let p = xq_prod(q, 5);
    let s = 0;
    let sum = 0;
    let rng = seed | 1;
    let it = 0;
    while s < n && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        rng = xu_rnd(rng);
        let want = 1 + rng % bmax;
        if want > wsub(n, s) {
            want = wsub(n, s);
        }
        let f = xq_reserve(p, want);
        if f == 0 {
            xq_wait_room(p, want, polls);
            continue;
        }
        let k = xq_free_n(f);
        if xu_run == 1 && xu_wpieces(p, f, k, esz, s) != 0 {
            xu_fail(48, s, k);
        }
        let i = 0;
        while i < k && i < 4096 fuel 4096 {
            if xu_run == 1 {
                // written above
            } else if (opt & XQ_O_NT) != 0 {
                xu_wput(p, f, i, 16, wadd(s, i));
            } else {
                xu_w16(xq_slot(p, f, i, 16), wadd(s, i));
            }
            sum = wadd(sum, xu_mix(wadd(s, i)));
            i = i + 1;
        }
        xq_pub(p, f, k);
        s = wadd(s, k);
    }
    return sum;
}

// The consumer's results at res: entries seen @0, bad @8, sum @16, done @24,
// page faults past its first 65536 entries @32 (0 when xq_set_role attached
// the ring and the hot loop touches no new page).
// Page faults while reading one byte of every page of region q: 0 in a
// child whose xq_set_role attached the regions (Linux copies no page table
// entries of a shared mapping at fork), one per page otherwise.
@span(r, n) fn xu_touch(r: u64, n: u64) -> u64 {
    let f0 = xo_faults();
    let x = 0;
    let o = 0;
    while o < n && o < XU_FUEL fuel XU_FUEL {
        x = wadd(x, load8(r + o));
        o = o + 4096;
    }
    return wsub(xo_faults(), f0) + (x & 0);
}

fn xu_touchq(q: u64) -> u64 {
    if q >= XQ_MAX {
        return 0;
    }
    let n = xq_bytes[q];
    if n == 0 || n >= XO_MAXB {
        return 0;
    }
    return xu_touch(xq_regn(q, n), n);
}

@span(res, 4096) @pre(esz <= 4096 && bmax >= 1) fn xu_consume(q: u64, n: u64, bmax: u64, esz: u64, polls: u64, seed: u64, res: u64) -> u64 {
    let c = xq_cons(q, 6);
    let s = 0;
    let sum = 0;
    let bad = 0;
    let rng = seed | 1;
    let f0 = 0;
    xo_faults();
    store64(res + 40, xu_touchq(q));
    let it = 0;
    while s < n && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        if f0 == 0 && s >= 65536 {
            f0 = xo_faults();
        }
        if xq_wait(c, polls) == 0 {
            continue;
        }
        rng = xu_rnd(rng);
        let f = xq_peek(c, 1 + rng % bmax);
        if f == 0 {
            continue;
        }
        let k = xq_full_n(f);
        if xu_run == 1 && xu_rpieces(c, f, k, esz, s) == 0 {
            bad = wadd(bad, 1);
        }
        let i = 0;
        while i < k && i < 4096 fuel 4096 {
            if xu_run == 0 && xu_r16(xq_at(c, f, i, 16), wadd(s, i)) == 0 {
                bad = wadd(bad, 1);
            }
            sum = wadd(sum, xu_mix(wadd(s, i)));
            i = i + 1;
        }
        xq_rel(c, f, k);
        s = wadd(s, k);
    }
    let f1 = xo_faults();
    store64(res + 32, 0);
    if f0 != 0 {
        store64(res + 32, wsub(f1, f0));
    }
    store64(res, s);
    store64(res + 8, bad);
    store64(res + 16, sum);
    store64(res + 24, 1);
    return 0;
}

// ---- the kernel's own page moves (/proc/vmstat) ----
//
// Check 47 (no page fault in the consumer's hot loop) also counts a fault
// the kernel causes: a page it migrates (compaction) or reclaims under the
// consumer, on a busy machine. The parent reads these system-wide counters
// before the fork and after the child exits (the consumer's own page
// counts stay untouched): a run that faulted while any of them moved is
// run once more, and only that run's faults count.

var xu_vmp: [u8; 16] = "/proc/vmstat";
var xu_vmk: [u8; 80] = "pgmigrate_success pgsteal_kswapd pgsteal_direct compact_migrate_scanned ";
const XU_VMN = 4;
const XU_VMB = 32768;
var xu_vmb: [u8; 32768];
var xu_vm: [u64; 8];               // counter k before the run @k, after @4 + k

@trusted("raw open, read and close (2) of /proc/vmstat into its own 32 KiB xu_vmb, at most XU_VMB - 1 bytes; the bytes read, 0 when it cannot be read") fn xu_vmread() -> u64 {
    let n = 0;
    let fd = syscall6(2, bufaddr(xu_vmp), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let more = 1;
    while more == 1 && n < XU_VMB - 1 fuel XU_VMB {
        let r = syscall6(0, fd, bufaddr(xu_vmb) + n, XU_VMB - 1 - n, 0, 0, 0);
        if r == 0 || slt(r, 0) == 1 || r > XU_VMB - 1 - n {
            more = 0;
        } else {
            n = n + r;
        }
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return n;
}

// Counter k's name in xu_vmk: its first byte (the length is xu_vmkl).
fn xu_vmks(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 80 && w < k fuel 80 {
        if xu_vmk[i] == ' ' {
            w = w + 1;
        }
        i = i + 1;
    }
    return i;
}

fn xu_vmkl(ks: u64) -> u64 {
    let j = ks;
    while j < 80 && xu_vmk[j] != ' ' && xu_vmk[j] != 0 fuel 80 {
        j = j + 1;
    }
    return wsub(j, ks);
}

// Counter k's value in the n bytes read ("name value" lines), 0 when absent.
fn xu_vmval(n: u64, k: u64) -> u64 {
    let ks = xu_vmks(k);
    if ks >= 80 {
        return 0;
    }
    let kl = xu_vmkl(ks);
    if kl >= 80 {
        return 0;
    }
    let p = 0;
    while p < n && p < XU_VMB fuel XU_VMB {
        if kl != 0 && (p == 0 || xu_vmb[p - 1] == 10) {
            let e = p + kl;
            let j = 0;
            let ok = 1;
            while j < kl && j < 80 fuel 80 {
                let a = p + j;
                let b = ks + j;
                if a < n && a < XU_VMB && b < 80 {
                    if xu_vmb[a] != xu_vmk[b] {
                        ok = 0;
                    }
                } else {
                    ok = 0;
                }
                j = j + 1;
            }
            if ok == 1 && e < n && e < XU_VMB && xu_vmb[e] == ' ' {
                let v = 0;
                let c = 0;
                let go = 1;
                while c < 20 && go == 1 fuel 20 {
                    let d = e + 1 + c;
                    if d < n && d < XU_VMB {
                        let ch = xu_vmb[d];
                        if ch >= '0' && ch <= '9' && v < 100000000000000000 {
                            v = v * 10 + (ch - '0');
                        } else {
                            go = 0;
                        }
                    } else {
                        go = 0;
                    }
                    c = c + 1;
                }
                return v;
            }
        }
        p = p + 1;
    }
    return 0;
}

// Snapshot every counter into xu_vm: before the run (after 0) or after it
// (after 1).
fn xu_vmsnap(after: u64) -> u64 {
    let n = xu_vmread();
    let at = 0;
    if after != 0 {
        at = XU_VMN;
    }
    let k = 0;
    while k < XU_VMN fuel XU_VMN {
        xu_vm[at + k] = xu_vmval(n, k);
        k = k + 1;
    }
    return 0;
}

// 1 when any counter moved between the snapshots.
fn xu_vmmoved() -> u64 {
    let k = 0;
    while k < XU_VMN fuel XU_VMN {
        if xu_vm[4 + k] != xu_vm[k] {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// The line a retried run prints: its faults and each counter's move.
fn xu_vmsay(pf: u64) -> u64 {
    put('x'); put('e'); put('_'); put('r'); put('i'); put('n'); put('g'); put(' ');
    put('p'); put('a'); put('i'); put('r'); put(' '); put('r'); put('e'); put('t'); put('r'); put('y');
    put(' '); put('p'); put('f'); put('='); put_num(pf);
    let k = 0;
    while k < XU_VMN fuel XU_VMN {
        let ks = xu_vmks(k);
        let kl = xu_vmkl(ks);
        put(' ');
        let j = 0;
        while ks < 80 && j < kl && j < 80 fuel 80 {
            let b = ks + j;
            if b < 80 {
                put(xu_vmk[b]);
            }
            j = j + 1;
        }
        put('='); put('+'); put_num(wsub(xu_vm[4 + k], xu_vm[k]));
        k = k + 1;
    }
    put(10);
    return 0;
}

// Lock ring q's pages in this process (mlock is not inherited across a
// fork, so each end locks its own mapping): no reclaim takes them; the
// kernel may still migrate them. Best effort (RLIMIT_MEMLOCK).
fn xu_lock(q: u64) -> u64 {
    if q >= XQ_MAX {
        return 0;
    }
    let n = xq_bytes[q];
    if n != 0 && n < XO_MAXB {
        xo_mlock(xq_regn(q, n), n);
    }
    return 0;
}

fn xu_pair1(n: u64, cap: u64, esz: u64, bmax: u64, polls: u64, opt: u64, try: u64) -> u64 {
    if esz < 16 || esz > 4096 || bmax < 1 || bmax > 4096 || n > 4294967296 {
        return xu_fail(40, esz, bmax);
    }
    if xq_role() == 0 {
        xq_set_role(1);
    }
    let q = xq_new(cap, esz, 1, 2, opt);
    if q == XQ_NONE {
        return xu_fail(41, cap, esz);
    }
    xu_lock(q);
    let res = xo_map(4096, XO_POP);
    let bad0 = xu_bad;
    xu_vmsnap(0);
    let pid = xo_fork();
    if pid == 0 {
        xq_set_role(2);
        xu_lock(q);
        xu_consume(q, n, bmax, esz, polls, 77, res);
        xo_exit(0);
    }
    if xo_bad(pid) == 1 {
        return xu_fail(42, 0, 0);
    }
    let t0 = xo_now();
    let sum = xu_produce(q, n, bmax, esz, polls, 99, opt);
    let st = xu_wait(pid);
    let t1 = xo_now();
    xu_vmsnap(1);
    if st != 0 || load64(res + 24) != 1 {
        xu_fail(43, st, 0);
    }
    if load64(res) != n {
        xu_fail(44, load64(res), n);
    }
    if load64(res + 8) != 0 {
        xu_fail(45, load64(res + 8), 0);
    }
    if load64(res + 16) != sum {
        xu_fail(46, load64(res + 16), sum);
    }
    // no fault at all: a child that skipped the attach faults once per page
    // of the ring, one whose stack was not written once on its first deep
    // call; a fault while the kernel moved pages (migration, reclaim) runs
    // the pair once more (xu_pair), and only that run's faults count
    let pf = wadd(load64(res + 32), load64(res + 40));
    if pf != 0 && try == 0 && xu_bad == bad0 && xu_vmmoved() == 1 {
        xu_vmsay(pf);
        return 1;
    }
    if load64(res + 32) != 0 {
        xu_fail(47, load64(res + 32), 0);
    }
    if load64(res + 40) != 0 {
        xu_fail(49, load64(res + 40), 0);
    }
    put('x'); put('e'); put('_'); put('r'); put('i'); put('n'); put('g'); put(' ');
    put('p'); put('a'); put('i'); put('r');
    xu_kv('n', 0, n);
    xu_kv('c', 0, cap);
    xu_kv('b', 0, bmax);
    xu_kv('p', 0, polls);
    xu_kv('o', 0, opt);
    xu_kv('r', 0, xu_run);
    xu_kv('b', 'd', load64(res + 8));
    // counters: consumer sleeps and their timeouts, wakes sent, producer sleeps
    xu_kv('c', 's', xq_stat(q, 0));
    xu_kv('c', 't', xq_stat(q, 1));
    xu_kv('p', 'w', xq_stat(q, 2));
    xu_kv('p', 's', xq_stat(q, 3));
    xu_kv('p', 't', xq_stat(q, 4));
    xu_kv('c', 'w', xq_stat(q, 5));
    xu_kv('p', 'f', load64(res + 32));
    xu_kv('a', 'f', load64(res + 40));
    xu_kv('m', 's', wsub(t1, t0) / 1000000);
    return 0;
}

// The pair, retried once when its only mismatches were faults (checks 47
// and 49) while the kernel moved pages (xu_vmmoved): a fault the ring
// itself causes comes back in every run.
fn xu_pair(n: u64, cap: u64, esz: u64, bmax: u64, polls: u64, opt: u64) -> u64 {
    if xu_pair1(n, cap, esz, bmax, polls, opt, 0) == 1 {
        xu_pair1(n, cap, esz, bmax, polls, opt, 1);
    }
    return 0;
}

// ---- stack: the first deep sleep after a fork ----

const XU_DEEP = 512;

// d frames down, then one sleep on q's empty ring (polls 0: the futex path,
// ending at the backstop): a hot loop's first call deeper than any before.
@rec(XU_DEEP) fn xu_deep(d: u64, q: u64) -> u64 {
    if d == 0 {
        return xq_wait(xq_cons(q, 6), 0);
    }
    return wadd(xu_deep(d - 1, q), 0);
}

// A forked consumer, attached (xq_set_role) and warm (its cached head
// written, the fault counter read once), sleeps once from d frames (about
// 48 bytes each) below anything it ran before: no page fault from the
// first read of the counter to the last (xq_attach wrote the stack below
// it). A child without that faults on its first touch of every stack page
// past its deepest call so far, the way the pair's consumer did when its
// first sleep came late (a loaded machine) and its frames crossed into a
// new page.
fn xu_stack(d: u64) -> u64 {
    if d > XU_DEEP {
        return xu_fail(50, d, XU_DEEP);
    }
    xq_set_role(1);
    let q = xq_new(1024, 16, 1, 2, 0);
    if q == XQ_NONE {
        return xu_fail(51, 0, 0);
    }
    let res = xo_map(4096, XO_POP);
    let pid = xo_fork();
    if pid == 0 {
        xq_set_role(2);
        xq_avail(xq_cons(q, 6));
        xo_faults();
        let f0 = xo_faults();
        xu_deep(d, q);
        let f1 = xo_faults();
        // res is written last: a shared mapping's page is a fault on the
        // child's first touch (xq_attach maps the rings' only)
        store64(res, wsub(f1, f0));
        store64(res + 8, 1);
        xo_exit(0);
    }
    if xo_bad(pid) == 1 {
        return xu_fail(52, 0, 0);
    }
    let st = xu_wait(pid);
    if st != 0 || load64(res + 8) != 1 {
        xu_fail(53, st, 0);
    }
    if xq_stat(q, 0) != 1 {
        xu_fail(54, xq_stat(q, 0), 1);
    }
    if load64(res) != 0 {
        xu_fail(55, load64(res), 0);
    }
    put('x'); put('e'); put('_'); put('r'); put('i'); put('n'); put('g'); put(' ');
    put('s'); put('t'); put('a'); put('c'); put('k');
    put(' '); put('d'); put('='); put_num(d);
    put(' '); put('c'); put('s'); put('='); put_num(xq_stat(q, 0));
    put(' '); put('p'); put('f'); put('='); put_num(load64(res));
    return 0;
}

// ---- bar: P processes, G generations ----

var xu_bstep: u64;                // bar: 1 waits with xq_bstep steps instead of xq_bar

// Participant i (role 10 + i) of barrier b: G generations, checking the
// shared slots (slot j at chk + 128 j). Its errors.
@span(chk, 4096) fn xu_brun(b: u64, i: u64, p: u64, g: u64, polls: u64, chk: u64) -> u64 {
    if i >= 16 || p > 16 {
        return 1;
    }
    let t = xq_btok(b, 7);
    let err = 0;
    let k = 1;
    while k <= g && k < XU_FUEL fuel XU_FUEL {
        store64(chk + 128 * i, k);
        let got = 0;
        if xu_bstep == 1 {
            // the bounded step, called until it says every participant arrived
            got = xq_barrive(t);
            let sp = polls;
            if sp > XQ_PMAX {
                sp = XQ_PMAX;
            }
            let st = 0;
            while xq_bstep(t, got, sp) == 0 && st < XU_FUEL fuel XU_FUEL {
                st = st + 1;
            }
        } else {
            got = xq_bar(t, polls);
        }
        if got != k {
            err = wadd(err, 1);
        }
        let j = 0;
        while j < p && j < 16 fuel 16 {
            let x = load64(chk + 128 * j);
            if x < k || x > k + 1 {
                err = wadd(err, 1);
            }
            j = j + 1;
        }
        k = k + 1;
    }
    return err;
}

fn xu_bar(p: u64, g: u64, kind: u64, polls: u64) -> u64 {
    if p < 2 || p > 16 || g > 1000000000 {
        return xu_fail(50, p, 0);
    }
    xq_set_role(10);
    let b = xq_bnew(p, 10, kind);
    if b == XQ_NONE {
        return xu_fail(51, p, kind);
    }
    let chk = xo_map(4096, XO_POP);
    let i = 1;
    while i < p && i < 16 fuel 16 {
        let pid = xo_fork();
        if pid == 0 {
            xq_roleinit();
            // a fork's child starts with no role
            if xq_role() != 0 {
                xo_exit(3);
            }
            xq_set_role(10 + i);
            let e = xu_brun(b, i, p, g, polls, chk);
            if e != 0 {
                xo_exit(1);
            }
            xo_exit(0);
        }
        i = i + 1;
    }
    let t0 = xo_now();
    let e0 = xu_brun(b, 0, p, g, polls, chk);
    let t1 = xo_now();
    if e0 != 0 {
        xu_fail(52, 0, e0);
    }
    let sl = 0;
    i = 1;
    while i < p && i < 16 fuel 16 {
        let st = xu_wait(18446744073709551615);
        if st != 0 {
            xu_fail(53, st, 0);
        }
        i = i + 1;
    }
    i = 0;
    while i < p && i < 16 fuel 16 {
        sl = wadd(sl, xq_bstat(b, i, 0));
        if xq_bstat(b, i, 3) != g {
            xu_fail(54, i, xq_bstat(b, i, 3));
        }
        i = i + 1;
    }
    put('x'); put('e'); put('_'); put('r'); put('i'); put('n'); put('g'); put(' ');
    put('b'); put('a'); put('r');
    xu_kv('p', 0, p);
    xu_kv('g', 0, g);
    xu_kv('k', 0, kind);
    xu_kv('s', 'l', sl);
    if g != 0 {
        xu_kv('n', 's', wsub(t1, t0) / g);
    }
    return 0;
}

// ---- fork: endpoints outside their role ----

// Fork a child that runs case k; its exit code. res @0: the child got past
// the call that should have halted.
@span(res, 4096) fn xu_fcase(k: u64, q: u64, b: u64, res: u64) -> u64 {
    store64(res, 0);
    let pid = xo_fork();
    if pid == 0 {
        if k == 1 {
            let p = xq_prod(q, 11);
            store64(res, 1);
            let f = xq_reserve(p, 1);
            if f != 0 {
                xq_pub(p, f, 0);
            }
        } else if k == 2 {
            xq_set_role(2);
            let p2 = xq_prod(q, 12);
            store64(res, 1);
            let f2 = xq_reserve(p2, 1);
            if f2 != 0 {
                xq_pub(p2, f2, 0);
            }
        } else if k == 3 {
            xq_set_role(2);
            xq_set_role(3);
            store64(res, 1);
        } else if k == 4 {
            xq_set_role(9);
            let t = xq_btok(b, 14);
            store64(res, 1);
            xq_barrive(t);
        } else if k == 5 {
            xq_set_role(2);
            let c = xq_cons(q, 15);
            let f3 = xq_peek(c, 1);
            if f3 != 0 {
                store64(res, load64(xq_at(c, f3, 0, 8)));
                xq_rel(c, f3, 1);
            }
        } else if k == 6 {
            // the parent's role is not the child's
            let c2 = xq_cons(q, 16);
            store64(res, 1);
            let f4 = xq_peek(c2, 1);
            if f4 != 0 {
                xq_rel(c2, f4, 0);
            }
        }
        xo_exit(0);
    }
    return xu_wait(pid);
}

fn xu_fork() -> u64 {
    xq_set_role(1);
    let q = xq_new(8, 8, 1, 2, 0);
    let b = xq_bnew(2, 1, XQ_FLAT);
    let res = xo_map(4096, XO_POP);
    // one entry published before the forks: the child with the consumer's role reads it
    let p = xq_prod(q, 10);
    let f = xq_reserve(p, 1);
    if f != 0 {
        store64(xq_slot(p, f, 0, 8), 4242);
        xq_pub(p, f, 1);
    }
    let k = 1;
    while k <= 6 fuel 6 {
        let st = xu_fcase(k, q, b, res);
        let want = XQ_HALT;
        let past = 0;
        if k == 5 {
            want = 0;
            past = 4242;
        }
        if st != want || load64(res) != past {
            xu_fail(60 + k, st, load64(res));
        }
        k = k + 1;
    }
    put('x'); put('e'); put('_'); put('r'); put('i'); put('n'); put('g'); put(' ');
    put('f'); put('o'); put('r'); put('k');
    xu_kv('c', 0, 6);
    return 0;
}

var xu_arg: [u8; 16];

@trusted("the argv intrinsic: at most 12 bytes of argument 1 into the 16-byte xu_arg; its length") fn xu_argv1() -> u64 {
    return argv(1, xu_arg, 0, 12);
}

fn main() -> u64 {
    let m = 0;
    if argc() > 1 && xu_argv1() > 0 {
        m = xu_arg[0];
    }
    if m == 'm' {
        xq_set_canary(mv_argnum(4, 0));
        xu_model(mv_argnum(2, 1), mv_argnum(3, 20000));
    } else if m == 'p' {
        xq_set_canary(mv_argnum(8, 0));
        xu_run = mv_argnum(9, 0) & 1;
        xu_pair(mv_argnum(2, 10000000), mv_argnum(3, 1024), mv_argnum(4, 16), mv_argnum(5, 64), mv_argnum(6, 1000), mv_argnum(7, 0));
    } else if m == 'b' {
        xq_set_canary(mv_argnum(6, 0));
        xu_bstep = mv_argnum(7, 0) & 1;
        xu_bar(mv_argnum(2, 4), mv_argnum(3, 20000), mv_argnum(4, 0), mv_argnum(5, 2000));
    } else if m == 'f' {
        xu_fork();
    } else if m == 's' {
        xu_stack(mv_argnum(2, 256));
    } else {
        return 2;
    }
    put(' '); put('c'); put('a'); put('n'); put('a'); put('r'); put('y'); put('='); put_num(xq_canary);
    put(' '); put('m'); put('i'); put('s'); put('m'); put('a'); put('t'); put('c'); put('h'); put('e'); put('s'); put('=');
    put_num(xu_bad);
    put(10);
    flush();
    if xu_bad != 0 {
        return 1;
    }
    return 0;
}
