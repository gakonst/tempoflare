// xe_ringbench.tl: the xe ring library's microbenchmarks (prefix xv_),
// built into xe_sysbench with src-tl/xe/xe_ring.tl and driven through its
// real API; scripts/engine/xe_sys.sh runs them next to the C reference
// (scripts/engine/xe_sys.c, the same protocols: cached indexes, one index
// store per batch, a fence before reading the sleep flag, futex sleeps with
// a backstop) and takes medians. Lines read xe_sys bench=q... lang=tl.
//
//   xe_sysbench qring  A_CPU B_CPU ESZ B RECORDS PINGPONG POLLS FENCE CAP NT RUN [PROF]
//   xe_sysbench qarena A_CPU B_CPU RECORDS LMIN LMAX B POLLS SIZE NT RUN
//   xe_sysbench qbar   P ROUNDS KIND POLLS CPU0 CPU1 ...
//   xe_sysbench qwake  A_CPU B_CPU ROUNDS MODE
//   xe_sysbench qloop  CPU ESZ B RECORDS RUN NT CAP
//   xe_sysbench qaloop CPU RECORDS LMIN LMAX B RUN NT SIZE
//
// qring: a producer on A_CPU writes every byte of RECORDS entries of ESZ
// bytes into a CAP-entry ring in batches of B (it waits for room for a whole
// batch, reserves it, writes it, publishes it with one head store); a forked
// consumer on B_CPU peeks whatever is published, reads every byte (checking
// each entry's sequence number) and releases it with one tail store.
// POLLS: pause-polls before a futex sleep. FENCE 0 makes the ring with
// XQ_O_NOFENCE. PINGPONG 1: after each batch the consumer publishes one
// entry on a second ring and the producer waits for it: oneway_ns is half
// that round trip. ns is per batch, ns_rec per entry. NT 1: the ring has
// XQ_O_NT and the producer builds each entry in a private staging buffer and
// writes it with xq_put (non-temporal stores, an sfence before the head
// store); NT 0 writes in place with plain stores. RUN 1 (both benches):
// each batch is written and read as at most two contiguous pieces
// (xq_wseg / xq_wbase, xq_rseg / xq_rbase; xq_putn for NT) with word loops
// over the piece, no call per entry; RUN 0 goes through xq_slot / xq_at
// (xq_put) per entry. PROF 1: TSC
// reads around each side's steps split the time, as ns per entry: the
// producer's wait for room (p_wait) and its writes (p_wr), the consumer's
// wait (c_wait) and its reads (c_rd), and peek the consumer's mean run.
// qarena: raw-transaction-shaped bytes: per record LMIN..LMAX bytes into a
// SIZE-byte arena (xq_await, xq_aput, write) and a 16-byte (offset, length)
// entry in a ring, published every B records; the consumer reads the bytes
// and releases the arena to the last record's end per batch. ns_rec per
// record, gbs bytes per ns. NT 1: an XQ_O_NT arena written with xq_acopy
// from a staging buffer.
// qbar: P processes on the CPUs pass ROUNDS generations of an xq barrier,
// KIND 0 flat, 1 central; POLLS pause-polls before each futex sleep (0:
// sleep at once; a huge value: spin). ns per generation.
// qloop: both ends in one process on CPU: reserve B, write, publish, peek,
// read, release, RECORDS entries: the API and copy cost per entry without
// a line crossing cores, timed by this process's CPU time (cpu_ns per
// entry, so a loaded machine's preemption counts less). RUN and NT as qring.
// qaloop: qarena's producer and consumer steps in one process, as qloop.
// qwake: one-way latency of a single entry carrying the producer's TSC,
// MODE 0 futex (the consumer is asleep in xq_wait when the entry is
// published: the producer waits for its sleep count to move, then 20 us),
// MODE 1 spin (the consumer polls). ns is the mean, min_ns the least.

const XV_FUEL = 1099511627776;

var xv_s_qring: [u8; 8] = "qring";
var xv_s_qarena: [u8; 8] = "qarena";
var xv_s_qbar: [u8; 8] = "qbar";
var xv_s_qwake: [u8; 8] = "qwake";
var xv_s_flat: [u8; 8] = "flat";
var xv_s_central: [u8; 8] = "central";
var xv_k_esz: [u8; 8] = " esz=";
var xv_k_polls: [u8; 8] = " polls=";
var xv_k_fence: [u8; 8] = " fence=";
var xv_k_cap: [u8; 8] = " cap=";
var xv_k_one: [u8; 16] = " oneway_ns=";
var xv_k_gbs: [u8; 8] = " gbs=";
var xv_k_lmin: [u8; 8] = " lmin=";
var xv_k_lmax: [u8; 8] = " lmax=";
var xv_k_size: [u8; 8] = " size=";
var xv_k_min: [u8; 16] = " min_ns=";
var xv_k_wk: [u8; 16] = " wakes_k=";
var xv_k_tout: [u8; 16] = " touts=";
var xv_k_nt: [u8; 8] = " nt=";
var xv_k_run: [u8; 8] = " run=";
var xv_stg: [u8; 4096];
var xv_big: [u8; 1048576];        // a staging piece for NT runs
var xv_bad: u64;
var xv_prof: u64;                 // qring PROF, and its TSC sums
var xv_pw: u64;
var xv_pq: u64;
var xv_k_pw: [u8; 8] = " p_wr=";
var xv_k_pq: [u8; 16] = " p_wait=";
var xv_k_cr: [u8; 8] = " c_rd=";
var xv_k_cq: [u8; 16] = " c_wait=";
var xv_k_pk: [u8; 8] = " peek=";

@total fn xv_tsc() -> u64 {
    if xv_prof == 0 {
        return 0;
    }
    return xo_tsc();
}

// ---- entry contents ----

// Every byte of an entry of esz bytes: words s, s + 1, ... (4 bytes: s's low 32 bits).
@total @span(e, esz) fn xv_wr(e: u64, esz: u64, s: u64) -> u64 {
    if esz < 8 {
        if esz >= 4 {
            store8(e, s & 255);
            store8(e + 1, (s >> 8) & 255);
            store8(e + 2, (s >> 16) & 255);
            store8(e + 3, (s >> 24) & 255);
        }
        return 0;
    }
    let j = 0;
    while j + 8 <= esz && j < 4096 fuel 4096 {
        store64(e + j, wadd(s, j));
        j = j + 8;
    }
    return 0;
}

// The sum of an entry's words (4 bytes: their value), its first word in xv_first.
var xv_first: u64;
@total @span(e, esz) fn xv_rd(e: u64, esz: u64) -> u64 {
    if esz < 8 {
        if esz >= 4 {
            let v = load8(e) | (load8(e + 1) << 8) | (load8(e + 2) << 16) | (load8(e + 3) << 24);
            xv_first = v;
            return v;
        }
        return 0;
    }
    xv_first = load64(e);
    let sum = 0;
    let j = 0;
    while j + 8 <= esz && j < 4096 fuel 4096 {
        sum = wadd(sum, load64(e + j));
        j = j + 8;
    }
    return sum;
}

@span(sh, shb) fn xv_spin_until(sh: u64, shb: u64, off: Off, v: u64) -> u64 {
    let k = 0;
    while xb_r64(sh, shb, off) < v && k < XV_FUEL fuel XV_FUEL {
        xo_pause();
        k = k + 1;
    }
    return 0;
}

// ---- qring ----

// A piece of bytes at base: entry k (from seq s) gets words s + k + j at
// byte j, as xv_wr writes one entry (4-byte entries: s + k's low 32 bits,
// two per word). Whole 64-byte lines per iteration (8 stores with constant
// offsets) when the line holds one entry's words or whole entries of 8, 16
// or 32 bytes; otherwise word by word.
@total @span(base, bytes) @pre(esz <= 4096 && bytes <= 1099511627776) fn xv_wrun(base: u64, bytes: u64, esz: u64, s: u64) -> u64 {
    let o = 0;
    let k = s;
    let it = 0;
    if esz < 8 {
        while o + 8 <= bytes && it < XV_FUEL fuel XV_FUEL {
            it = it + 1;
            store64(base + o, (k & 4294967295) | (wadd(k, 1) << 32));
            o = o + 8;
            k = wadd(k, 2);
        }
        if o + 4 <= bytes {
            store8(base + o, k & 255);
            store8(base + o + 1, (k >> 8) & 255);
            store8(base + o + 2, (k >> 16) & 255);
            store8(base + o + 3, (k >> 24) & 255);
        }
        return 0;
    }
    let j = 0;
    if esz >= 64 && esz % 64 == 0 {
        while o + 64 <= bytes && it < XV_FUEL fuel XV_FUEL {
            it = it + 1;
            let v = wadd(k, j);
            store64(base + o, v);
            store64(base + o + 8, wadd(v, 8));
            store64(base + o + 16, wadd(v, 16));
            store64(base + o + 24, wadd(v, 24));
            store64(base + o + 32, wadd(v, 32));
            store64(base + o + 40, wadd(v, 40));
            store64(base + o + 48, wadd(v, 48));
            store64(base + o + 56, wadd(v, 56));
            o = o + 64;
            j = j + 64;
            if j >= esz {
                j = 0;
                k = wadd(k, 1);
            }
        }
        return 0;
    }
    if esz == 8 || esz == 16 || esz == 32 {
        let a1 = 1;
        let a2 = 2;
        let a3 = 3;
        let a4 = 4;
        let a5 = 5;
        let a6 = 6;
        let a7 = 7;
        let step = 8;
        if esz == 16 {
            a1 = 8; a2 = 1; a3 = 9; a4 = 2; a5 = 10; a6 = 3; a7 = 11; step = 4;
        } else if esz == 32 {
            a1 = 8; a2 = 16; a3 = 24; a4 = 1; a5 = 9; a6 = 17; a7 = 25; step = 2;
        }
        while o + 64 <= bytes && it < XV_FUEL fuel XV_FUEL {
            it = it + 1;
            store64(base + o, k);
            store64(base + o + 8, wadd(k, a1));
            store64(base + o + 16, wadd(k, a2));
            store64(base + o + 24, wadd(k, a3));
            store64(base + o + 32, wadd(k, a4));
            store64(base + o + 40, wadd(k, a5));
            store64(base + o + 48, wadd(k, a6));
            store64(base + o + 56, wadd(k, a7));
            o = o + 64;
            k = wadd(k, step);
        }
    }
    while o + 8 <= bytes && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        store64(base + o, wadd(k, j));
        o = o + 8;
        j = j + 8;
        if j >= esz {
            j = 0;
            k = wadd(k, 1);
        }
    }
    return 0;
}

// The sum of a piece's words (4-byte entries: their values); every entry
// whose first word is not its sequence number counts in xv_bad. Whole lines
// per iteration as xv_wrun.
@total @span(base, bytes) @pre(esz <= 4096 && bytes <= 1099511627776) fn xv_rrun(base: u64, bytes: u64, esz: u64, s: u64) -> u64 {
    let o = 0;
    let k = s;
    let sum = 0;
    let it = 0;
    if esz < 8 {
        while o + 8 <= bytes && it < XV_FUEL fuel XV_FUEL {
            it = it + 1;
            let w = load64(base + o);
            sum = wadd(sum, wadd(w & 4294967295, w >> 32));
            if w != ((k & 4294967295) | (wadd(k, 1) << 32)) {
                xv_bad = wadd(xv_bad, 1);
            }
            o = o + 8;
            k = wadd(k, 2);
        }
        if o + 4 <= bytes {
            let v = load8(base + o) | (load8(base + o + 1) << 8) | (load8(base + o + 2) << 16) | (load8(base + o + 3) << 24);
            sum = wadd(sum, v);
            if v != (k & 4294967295) {
                xv_bad = wadd(xv_bad, 1);
            }
        }
        return sum;
    }
    let j = 0;
    if esz >= 64 && esz % 64 == 0 {
        while o + 64 <= bytes && it < XV_FUEL fuel XV_FUEL {
            it = it + 1;
            let w0 = load64(base + o);
            let t = wadd(wadd(w0, load64(base + o + 8)), wadd(load64(base + o + 16), load64(base + o + 24)));
            t = wadd(t, wadd(wadd(load64(base + o + 32), load64(base + o + 40)), wadd(load64(base + o + 48), load64(base + o + 56))));
            sum = wadd(sum, t);
            if j == 0 && w0 != k {
                xv_bad = wadd(xv_bad, 1);
            }
            o = o + 64;
            j = j + 64;
            if j >= esz {
                j = 0;
                k = wadd(k, 1);
            }
        }
        return sum;
    }
    if esz == 8 || esz == 16 || esz == 32 {
        let step = 8;
        let w1 = 8;
        let w2 = 16;
        let w3 = 24;
        if esz == 16 {
            step = 4;
            w1 = 16; w2 = 32; w3 = 48;
        } else if esz == 32 {
            step = 2;
            w1 = 32; w2 = 32; w3 = 32;
        }
        while o + 64 <= bytes && it < XV_FUEL fuel XV_FUEL {
            it = it + 1;
            let w0 = load64(base + o);
            let t = wadd(wadd(w0, load64(base + o + 8)), wadd(load64(base + o + 16), load64(base + o + 24)));
            t = wadd(t, wadd(wadd(load64(base + o + 32), load64(base + o + 40)), wadd(load64(base + o + 48), load64(base + o + 56))));
            sum = wadd(sum, t);
            // the first word of the line's first two entries
            if w0 != k || load64(base + o + w1) != wadd(k, 1) {
                xv_bad = wadd(xv_bad, 1);
            }
            o = o + 64;
            k = wadd(k, step);
        }
    }
    while o + 8 <= bytes && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        let w = load64(base + o);
        sum = wadd(sum, w);
        if j == 0 && w != k {
            xv_bad = wadd(xv_bad, 1);
        }
        o = o + 8;
        j = j + 8;
        if j >= esz {
            j = 0;
            k = wadd(k, 1);
        }
    }
    return sum;
}

// The first k entries of f as pieces (s: the first entry's sequence number).
@pre(esz <= 4096) fn xv_wpieces(p: XqP, f: RgFree, k: u64, esz: u64, s: u64, nt: u64) -> u64 {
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
        if nt == 1 && nb <= 1048576 {
            xv_wrun(bufaddr(xv_big), nb, esz, wadd(s, i));
            xq_putn(p, f, i, bufaddr(xv_big), nb);
        } else {
            xv_wrun(xq_wbase(p, f, i, nb), nb, esz, wadd(s, i));
        }
        i = wadd(i, sg);
    }
    return 0;
}

// The first n entries of f read as pieces: their words' sum.
@pre(esz <= 4096) fn xv_rpieces(c: XqC, f: RgFull, n: u64, esz: u64, s: u64) -> u64 {
    let i = 0;
    let it = 0;
    let sum = 0;
    while i < n && it < 4 fuel 4 {
        it = it + 1;
        let sg = xq_rseg(c, f, i);
        if sg == 0 || sg > 1048576 {
            return sum;
        }
        let nb = sg * esz;
        sum = wadd(sum, xv_rrun(xq_rbase(c, f, i, nb), nb, esz, wadd(s, i)));
        i = wadd(i, sg);
    }
    return sum;
}

// Entry i of f built in the staging buffer and written by xq_put.
@pre(esz <= 4096) fn xv_wput(p: XqP, f: RgFree, i: u64, esz: u64, s: u64) -> u64 {
    xv_wr(bufaddr(xv_stg), esz, s);
    return xq_put(p, f, i, bufaddr(xv_stg), esz);
}

session XqBatch {
    RgFree: xv_wput;
    RgFree: xv_wpieces;
    RgFull: xv_rpieces;
    RgFree: xv_arecs;
    RgFull: xv_aread;
}

// The producer's side: n entries (a multiple of b) in batches of b.
@pre(esz <= 4096) fn xv_prod(q: u64, qb: u64, n: u64, b: u64, esz: u64, pp: u64, polls: u64, nt: u64, run: u64) -> u64 {
    let p = xq_prod(q, 1);
    let s = 0;
    let it = 0;
    while s < n && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        let a0 = xv_tsc();
        if xq_wait_room(p, b, polls) < b {
            xv_pq = wadd(xv_pq, wsub(xv_tsc(), a0));
            continue;
        }
        let f = xq_reserve(p, b);
        if f == 0 {
            continue;
        }
        let a1 = xv_tsc();
        xv_pq = wadd(xv_pq, wsub(a1, a0));
        let k = xq_free_n(f);
        let kk = k;
        if run == 1 {
            xv_wpieces(p, f, k, esz, s, nt);
            kk = 0;
        }
        let i = 0;
        while i < kk && i < 4096 fuel 4096 {
            if nt == 1 {
                xv_wput(p, f, i, esz, wadd(s, i));
            } else {
                xv_wr(xq_slot(p, f, i, esz), esz, wadd(s, i));
            }
            i = i + 1;
        }
        xv_pw = wadd(xv_pw, wsub(xv_tsc(), a1));
        xq_pub(p, f, k);
        s = wadd(s, k);
        if pp == 1 {
            xv_echo_wait(qb, polls);
        }
    }
    return s;
}

// Wait for and release one echo entry on ring qb (the producer consumes it).
fn xv_echo_wait(qb: u64, polls: u64) -> u64 {
    let c = xq_cons(qb, 3);
    let it = 0;
    while it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        if xq_wait(c, polls) != 0 {
            let f = xq_peek(c, 1);
            if f != 0 {
                xq_rel(c, f, 1);
                return 0;
            }
        }
    }
    return 0;
}

// Publish one echo entry on ring qb.
fn xv_echo(qb: u64, polls: u64) -> u64 {
    let p = xq_prod(qb, 4);
    let it = 0;
    while it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        let f = xq_reserve(p, 1);
        if f != 0 {
            xq_pub(p, f, 1);
            return 0;
        }
        xq_wait_room(p, 1, polls);
    }
    return 0;
}

// The consumer's side: results at res (bad @0, sum @8, done @16).
@span(res, 4096) @pre(esz <= 4096) fn xv_cons(q: u64, qb: u64, n: u64, b: u64, esz: u64, pp: u64, polls: u64, run: u64, res: u64) -> u64 {
    let c = xq_cons(q, 2);
    let s = 0;
    let bad = 0;
    let sum = 0;
    let it = 0;
    let cr = 0;
    let cq = 0;
    let cn = 0;
    while s < n && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        let a0 = xv_tsc();
        if xq_wait(c, polls) == 0 {
            cq = wadd(cq, wsub(xv_tsc(), a0));
            continue;
        }
        let f = xq_peek(c, 4096);
        if f == 0 {
            continue;
        }
        let a1 = xv_tsc();
        cq = wadd(cq, wsub(a1, a0));
        cn = wadd(cn, 1);
        let k = xq_full_n(f);
        let kk = k;
        if run == 1 {
            sum = wadd(sum, xv_rpieces(c, f, k, esz, s));
            kk = 0;
        }
        let i = 0;
        while i < kk && i < 4096 fuel 4096 {
            sum = wadd(sum, xv_rd(xq_at(c, f, i, esz), esz));
            let want = wadd(s, i);
            if esz < 8 {
                want = want & 4294967295;
            }
            if xv_first != want {
                bad = wadd(bad, 1);
            }
            i = i + 1;
        }
        cr = wadd(cr, wsub(xv_tsc(), a1));
        xq_rel(c, f, k);
        s = wadd(s, k);
        if pp == 1 && b != 0 && s % b == 0 {
            xv_echo(qb, polls);
        }
    }
    store64(res + 32, cr);
    store64(res + 40, cq);
    store64(res + 48, cn);
    store64(res, wadd(bad, xv_bad));
    store64(res + 8, sum);
    store64(res + 16, 1);
    return 0;
}

// TSC ticks over n entries as hundredths of a ns per entry, with ns
// nanoseconds measured over dt ticks.
@total fn xv_tns(ticks: u64, n: u64, ns: u64, dt: u64) -> u64 {
    let per = xb_per(ticks, n);
    if dt == 0 || ns > 1099511627776 || per > 1048576 {
        return 0;
    }
    return per * ns / dt;
}

fn xv_qring() -> u64 {
    let acpu = xb_num(2, 0);
    let bcpu = xb_num(3, 1);
    let esz = xb_num(4, 64);
    let b = xb_num(5, 64);
    let n = xb_num(6, 4194304);
    let pp = xb_num(7, 0);
    let polls = xb_num(8, 1000000);
    let fence = xb_num(9, 1);
    let cap = xb_num(10, 4096);
    let nt = xb_num(11, 0);
    let run = xb_num(12, 0);
    xv_prof = xb_num(13, 0);
    if acpu >= 1024 || bcpu >= 1024 || b < 1 || b > 4096 || b > cap || n > XB_MAXQ || esz > 4096 {
        return xb_halt();
    }
    n = n / b * b;
    let opt = 0;
    if fence == 0 {
        opt = XQ_O_NOFENCE;
    }
    if nt == 1 {
        opt = opt | XQ_O_NT;
    }
    xq_set_role(1);
    let q = xq_new(cap, esz, 1, 2, opt);
    let qb = xq_new(64, 8, 2, 1, opt);
    if q == XQ_NONE || qb == XQ_NONE {
        return xb_halt();
    }
    let res = xo_map(4096, XO_POP);
    let pid = xo_fork();
    if pid == 0 {
        xq_set_role(2);
        xo_pin(bcpu);
        store64(res + 24, 1);
        xv_cons(q, qb, n, b, esz, pp, polls, run, res);
        xo_exit(0);
    }
    if xo_bad(pid) == 1 {
        return xb_halt();
    }
    xo_pin(acpu);
    xv_spin_until(res, 4096, 24, 1);
    let c0 = xv_tsc();
    let t0 = xo_now();
    xv_prod(q, qb, n, b, esz, pp, polls, nt, run);
    xv_spin_until(res, 4096, 16, 1);
    let t1 = xo_now();
    let c1 = xv_tsc();
    xo_reap(pid);
    let ns = wsub(t1, t0);
    let nb = n / b;
    xb_ps(xb_s_head, 16);
    xb_ps(xv_s_qring, 8);
    xb_kv(xb_k_a, 8, acpu);
    xb_kv(xb_k_bc, 8, bcpu);
    xb_kv(xv_k_esz, 8, esz);
    xb_kv(xb_k_b, 8, b);
    xb_kv(xb_k_pp, 8, pp);
    xb_kv(xv_k_polls, 8, polls);
    xb_kv(xv_k_fence, 8, fence);
    xb_kv(xv_k_cap, 8, cap);
    xb_kv(xv_k_nt, 8, nt);
    xb_kv(xv_k_run, 8, run);
    xb_ps(xb_s_lang, 16);
    if xv_prof == 1 && n > 0 && c1 > c0 {
        let dt = wsub(c1, c0);
        xb_kfx(xv_k_pq, 16, xv_tns(xv_pq, n, ns, dt));
        xb_kfx(xv_k_pw, 8, xv_tns(xv_pw, n, ns, dt));
        xb_kfx(xv_k_cq, 16, xv_tns(load64(res + 40), n, ns, dt));
        xb_kfx(xv_k_cr, 8, xv_tns(load64(res + 32), n, ns, dt));
        let cn = load64(res + 48);
        if cn > 0 {
            xb_kv(xv_k_pk, 8, n / cn);
        }
    }
    if nb > 0 && n > 0 {
        xb_kfx(xb_k_ns, 8, xb_per(ns, nb));
        xb_kfx(xb_k_nrec, 16, xb_per(ns, n));
        if ns > 0 && n < 18446744073709 {
            xb_kfx(xb_k_mrs, 16, n * 100000 / ns);
        }
        if pp == 1 {
            xb_kfx(xv_k_one, 16, xb_per(ns, nb * 2));
        }
    }
    xb_kfx(xb_k_slk, 16, xb_per(wmul_safe(xq_stat(q, 0), 1000), nb));
    xb_kv(xb_k_err, 8, wadd(load64(res), wsub(1, load64(res + 16))));
    put(10);
    flush();
    return 0;
}

// ---- qarena ----

// Write len bytes at w: whole words, then the tail bytes.
@total @span(w, len) fn xv_fill(w: u64, len: Len, v: u64) -> u64 {
    let j = 0;
    while j + 64 <= len && j < 65536 fuel 65536 {
        let x = wadd(v, j);
        store64(w + j, x);
        store64(w + j + 8, wadd(x, 8));
        store64(w + j + 16, wadd(x, 16));
        store64(w + j + 24, wadd(x, 24));
        store64(w + j + 32, wadd(x, 32));
        store64(w + j + 40, wadd(x, 40));
        store64(w + j + 48, wadd(x, 48));
        store64(w + j + 56, wadd(x, 56));
        j = j + 64;
    }
    while j + 8 <= len && j < 65536 fuel 65536 {
        store64(w + j, wadd(v, j));
        j = j + 8;
    }
    while j < len && j < 65536 fuel 65536 {
        store8(w + j, v & 255);
        j = j + 1;
    }
    return 0;
}

@total @span(w, len) fn xv_sum(w: u64, len: Len) -> u64 {
    let s = 0;
    let j = 0;
    while j + 64 <= len && j < 65536 fuel 65536 {
        let t = wadd(wadd(load64(w + j), load64(w + j + 8)), wadd(load64(w + j + 16), load64(w + j + 24)));
        t = wadd(t, wadd(wadd(load64(w + j + 32), load64(w + j + 40)), wadd(load64(w + j + 48), load64(w + j + 56))));
        s = wadd(s, t);
        j = j + 64;
    }
    while j + 8 <= len && j < 65536 fuel 65536 {
        s = wadd(s, load64(w + j));
        j = j + 8;
    }
    while j < len && j < 65536 fuel 65536 {
        s = wadd(s, load8(w + j));
        j = j + 1;
    }
    return s;
}

@total @span(e, 16) fn xv_rec(e: u64, off: Off, len: Len) -> u64 {
    store64(e, off);
    store64(e + 8, len);
    return 0;
}

@total @pre(len <= 4096) fn xv_aone(pa: XqP, len: Len, polls: u64, nt: u64) -> u64 {
    let it = 0;
    while it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        let off = xq_aput(pa, len);
        if off != XQ_NONE {
            if nt == 1 {
                xv_fill(bufaddr(xv_stg), len, off);
                xq_acopy(pa, off, bufaddr(xv_stg), len);
            } else {
                xv_fill(xq_aw(pa, off, len), len, off);
            }
            return off;
        }
        xq_await(pa, len, polls);
    }
    return 0;
}

// The producer: n records (a multiple of b); the bytes written.
@pre(lmax <= 3840) fn xv_aprod(q: u64, a: u64, n: u64, lmin: u64, lmax: u64, b: u64, polls: u64, nt: u64, run: u64) -> u64 {
    let p = xq_prod(q, 5);
    let pa = xq_prod(a, 6);
    let rng = 88172645463325252;
    let bytes = 0;
    let s = 0;
    let it = 0;
    while s < n && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        if xq_wait_room(p, b, polls) < b {
            continue;
        }
        let f = xq_reserve(p, b);
        if f == 0 {
            continue;
        }
        let k = xq_free_n(f);
        let i = 0;
        while i < k && i < 4096 fuel 4096 {
            rng = rng ^ (rng << 13);
            rng = rng ^ (rng >> 7);
            rng = rng ^ (rng << 17);
            let len = lmin;
            let span = wsub(lmax, lmin);
            if span != 0 {
                len = wadd(lmin, rng % span);
            }
            if len > 3840 {
                len = 3840;
            }
            let off = xv_aone(pa, len, polls, nt);
            if run == 1 {
                xv_aoff[i] = off;
                xv_alen[i] = len;
            } else {
                xv_rec(xq_slot(p, f, i, 16), off, len);
            }
            bytes = wadd(bytes, len);
            i = i + 1;
        }
        if run == 1 {
            xv_arecs(p, f, k);
        }
        xq_pub(p, f, k);
        s = wadd(s, k);
    }
    return bytes;
}

// The records of the first k entries of f, as pieces: offsets and lengths
// from the arrays xv_aoff / xv_alen.
var xv_aoff: [u64; 4096];
var xv_alen: [u64; 4096];

@total @span(base, bytes) @pre(bytes <= 65536) fn xv_recrun(base: u64, bytes: u64, i0: u64) -> u64 {
    let o = 0;
    let i = i0;
    while o + 16 <= bytes && i < 4096 fuel 4096 {
        store64(base + o, xv_aoff[i]);
        store64(base + o + 8, xv_alen[i]);
        o = o + 16;
        i = i + 1;
    }
    return 0;
}

fn xv_arecs(p: XqP, f: RgFree, k: u64) -> u64 {
    let i = 0;
    let it = 0;
    while i < k && it < 4 fuel 4 {
        it = it + 1;
        let sg = xq_wseg(p, f, i);
        if sg > k - i {
            sg = k - i;
        }
        if sg == 0 || sg > 4096 {
            return 1;
        }
        let nb = sg * 16;
        xv_recrun(xq_wbase(p, f, i, nb), nb, i);
        i = wadd(i, sg);
    }
    return 0;
}

// Read every record of a piece: its bytes' sum; the last record's end in xv_aend.
var xv_aend: u64;
@span(base, bytes) @pre(bytes <= 65536) fn xv_arun(a: u64, base: u64, bytes: u64) -> u64 {
    let o = 0;
    let sum = 0;
    let it = 0;
    while o + 16 <= bytes && it < 4096 fuel 4096 {
        it = it + 1;
        let off = load64(base + o);
        let len = load64(base + o + 8);
        if len >= 1 && len <= 65536 {
            sum = wadd(sum, xv_sum(xq_ar(a, off, len), len));
        }
        xv_aend = wadd(off, len);
        o = o + 16;
    }
    return sum;
}

fn xv_aread(c: XqC, f: RgFull, n: u64, a: u64) -> u64 {
    let i = 0;
    let it = 0;
    let sum = 0;
    while i < n && it < 4 fuel 4 {
        it = it + 1;
        let sg = xq_rseg(c, f, i);
        if sg == 0 || sg > 4096 {
            return sum;
        }
        let nb = sg * 16;
        sum = wadd(sum, xv_arun(a, xq_rbase(c, f, i, nb), nb));
        i = wadd(i, sg);
    }
    return sum;
}

@span(e, 16) fn xv_off(e: u64) -> Off { return load64(e); }
@span(e, 16) fn xv_len(e: u64) -> Len { return load64(e + 8); }

@span(res, 4096) fn xv_acons(q: u64, a: u64, n: u64, polls: u64, run: u64, res: u64) -> u64 {
    let c = xq_cons(q, 7);
    let ca = xq_cons(a, 8);
    let s = 0;
    let sum = 0;
    let it = 0;
    while s < n && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        if xq_wait(c, polls) == 0 {
            continue;
        }
        let f = xq_peek(c, 4096);
        if f == 0 {
            continue;
        }
        let k = xq_full_n(f);
        let end = 0;
        let kk = k;
        if run == 1 {
            sum = wadd(sum, xv_aread(c, f, k, a));
            end = xv_aend;
            kk = 0;
        }
        let i = 0;
        while i < kk && i < 4096 fuel 4096 {
            let off = xv_off(xq_at(c, f, i, 16));
            let len = xv_len(xq_at(c, f, i, 16));
            if len >= 1 && len <= 65536 {
                sum = wadd(sum, xv_sum(xq_ar(a, off, len), len));
            }
            end = wadd(off, len);
            i = i + 1;
        }
        xq_arel(ca, end);
        xq_rel(c, f, k);
        s = wadd(s, k);
    }
    store64(res + 8, sum);
    store64(res + 16, 1);
    return 0;
}

fn xv_qarena() -> u64 {
    let acpu = xb_num(2, 0);
    let bcpu = xb_num(3, 1);
    let n = xb_num(4, 1048576);
    let lmin = xb_num(5, 100);
    let lmax = xb_num(6, 600);
    let b = xb_num(7, 64);
    let polls = xb_num(8, 1000000);
    let size = xb_num(9, 4194304);
    let nt = xb_num(10, 0);
    let run = xb_num(11, 0);
    if acpu >= 1024 || bcpu >= 1024 || b < 1 || b > 1024 || n > XB_MAXQ || lmin < 1 || lmax < lmin || lmax > 3840 || size < 65536 {
        return xb_halt();
    }
    n = n / b * b;
    xq_set_role(1);
    let q = xq_new(4096, 16, 1, 2, 0);
    let aopt = 0;
    if nt == 1 {
        aopt = XQ_O_NT;
    }
    let a = xq_anew(size, 1, 2, aopt);
    if q == XQ_NONE || a == XQ_NONE {
        return xb_halt();
    }
    let res = xo_map(4096, XO_POP);
    let pid = xo_fork();
    if pid == 0 {
        xq_set_role(2);
        xo_pin(bcpu);
        store64(res + 24, 1);
        xv_acons(q, a, n, polls, run, res);
        xo_exit(0);
    }
    if xo_bad(pid) == 1 {
        return xb_halt();
    }
    xo_pin(acpu);
    xv_spin_until(res, 4096, 24, 1);
    let t0 = xo_now();
    let bytes = xv_aprod(q, a, n, lmin, lmax, b, polls, nt, run);
    xv_spin_until(res, 4096, 16, 1);
    let t1 = xo_now();
    xo_reap(pid);
    let ns = wsub(t1, t0);
    xb_ps(xb_s_head, 16);
    xb_ps(xv_s_qarena, 8);
    xb_kv(xb_k_a, 8, acpu);
    xb_kv(xb_k_bc, 8, bcpu);
    xb_kv(xv_k_lmin, 8, lmin);
    xb_kv(xv_k_lmax, 8, lmax);
    xb_kv(xb_k_b, 8, b);
    xb_kv(xv_k_polls, 8, polls);
    xb_kv(xv_k_size, 8, size);
    xb_kv(xv_k_nt, 8, nt);
    xb_kv(xv_k_run, 8, run);
    xb_ps(xb_s_lang, 16);
    if n > 0 && ns > 0 {
        xb_kfx(xb_k_ns, 8, xb_per(ns, n / b));
        xb_kfx(xb_k_nrec, 16, xb_per(ns, n));
        if bytes < 184467440737095 {
            xb_kfx(xv_k_gbs, 8, bytes * 100 / ns);
        }
    }
    xb_kv(xb_k_err, 8, wsub(1, load64(res + 16)));
    put(10);
    flush();
    return 0;
}

// ---- qbar ----

var xv_cpus: [u64; 16];

fn xv_qbar() -> u64 {
    let p = xb_num(2, 2);
    let rounds = xb_num(3, 1000000);
    let kind = xb_num(4, 0);
    let polls = xb_num(5, 1000000000);
    if p < 2 || p > 16 || rounds < 1 || rounds >= XB_MAXQ || kind > 1 {
        return xb_halt();
    }
    let i = 0;
    while i < p && i < 16 fuel 16 {
        let c = xb_num(6 + i, i);
        if c >= 1024 {
            return xb_halt();
        }
        xv_cpus[i] = c;
        i = i + 1;
    }
    xq_set_role(10);
    let b = xq_bnew(p, 10, kind);
    if b == XQ_NONE {
        return xb_halt();
    }
    let sh = xo_map(4096, XO_POP);
    let me = 0;
    i = 1;
    while i < p && i < 16 fuel 16 {
        let pid = xo_fork();
        if pid == 0 {
            me = i;
            break;
        }
        if xo_bad(pid) == 1 {
            return xb_halt();
        }
        i = i + 1;
    }
    if me >= 16 {
        return xb_halt();
    }
    if me != 0 {
        xq_set_role(10 + me);
    }
    xo_pin(xv_cpus[me]);
    let t = xq_btok(b, 9);
    // a warm-up generation, then the timed rounds
    xq_bar(t, polls);
    let t0 = xo_now();
    let c0 = xo_cpu();
    let g = 0;
    while g < rounds && g < XB_MAXQ fuel XB_MAXQ {
        xq_bar(t, polls);
        g = g + 1;
    }
    let t1 = xo_now();
    let c1 = xo_cpu();
    if me != 0 {
        xo_exit(0);
        return 0;
    }
    i = 1;
    while i < p && i < 16 fuel 16 {
        xo_reap(18446744073709551615);
        i = i + 1;
    }
    let sl = 0;
    let to = 0;
    i = 0;
    while i < p && i < 16 fuel 16 {
        sl = wadd(sl, xq_bstat(b, i, 0));
        to = wadd(to, xq_bstat(b, i, 1));
        i = i + 1;
    }
    xb_ps(xb_s_head, 16);
    xb_ps(xv_s_qbar, 8);
    xb_kv(xb_k_p, 8, p);
    xb_ps(xb_k_cpus, 8);
    i = 0;
    while i < p && i < 16 fuel 16 {
        if i > 0 {
            put(',');
        }
        put_num(xv_cpus[i]);
        i = i + 1;
    }
    xb_ps(xb_k_kind, 8);
    if kind == 1 {
        xb_ps(xv_s_central, 8);
    } else {
        xb_ps(xv_s_flat, 8);
    }
    xb_kv(xv_k_polls, 8, polls);
    xb_ps(xb_s_lang, 16);
    xb_kfx(xb_k_ns, 8, xb_per(wsub(t1, t0), rounds));
    xb_kfx(xb_k_cpu, 8, xb_per(wsub(c1, c0), rounds));
    xb_kfx(xb_k_slk, 16, xb_per(wmul_safe(sl, 1000), rounds));
    xb_kv(xv_k_tout, 16, to);
    xb_kv(xb_k_err, 8, sh & 0);
    put(10);
    flush();
    return 0;
}

// ---- qwake ----

// TSC ticks per 1000 ns (over 20 ms of xo_now).
fn xv_tpus() -> u64 {
    let n0 = xo_now();
    let t0 = xo_tsc();
    let k = 0;
    while wsub(xo_now(), n0) < 20000000 && k < XV_FUEL fuel XV_FUEL {
        k = k + 1;
    }
    let dn = wsub(xo_now(), n0);
    let dt = wsub(xo_tsc(), t0);
    if dn == 0 || dt > 18446744073709 {
        return 1000;
    }
    return dt * 1000 / dn;
}

@span(e, 8) fn xv_w8(e: u64, v: u64) -> u64 {
    store64(e, v);
    return 0;
}

@span(e, 8) fn xv_r8(e: u64) -> u64 {
    return load64(e);
}

// The consumer: rounds entries, each one's latency (ticks) summed at res @0, min @8.
@span(res, 4096) fn xv_wcons(q: u64, qb: u64, rounds: u64, polls: u64, res: u64) -> u64 {
    let c = xq_cons(q, 20);
    let pb = xq_prod(qb, 21);
    let s = 0;
    let sum = 0;
    let mn = 18446744073709551615;
    let it = 0;
    while s < rounds && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        if xq_wait(c, polls) == 0 {
            continue;
        }
        let f = xq_peek(c, 1);
        if f == 0 {
            continue;
        }
        let ts = xv_r8(xq_at(c, f, 0, 8));
        let d = wsub(xo_tsc(), ts);
        xq_rel(c, f, 1);
        sum = wadd(sum, d);
        if d < mn {
            mn = d;
        }
        s = s + 1;
        let g = xq_reserve(pb, 1);
        if g != 0 {
            xq_pub(pb, g, 1);
        }
    }
    store64(res, sum);
    store64(res + 8, mn);
    store64(res + 16, 1);
    return 0;
}

fn xv_qwake() -> u64 {
    let acpu = xb_num(2, 0);
    let bcpu = xb_num(3, 1);
    let rounds = xb_num(4, 2000);
    let mode = xb_num(5, 0);
    if acpu >= 1024 || bcpu >= 1024 || rounds < 1 || rounds > 1000000 {
        return xb_halt();
    }
    let polls = 0;
    if mode == 1 {
        polls = 1000000000;
    }
    xq_set_role(1);
    xq_set_backstop(50000000);
    let q = xq_new(64, 8, 1, 2, 0);
    let qb = xq_new(64, 8, 2, 1, 0);
    if q == XQ_NONE || qb == XQ_NONE {
        return xb_halt();
    }
    let tpus = xv_tpus();
    let res = xo_map(4096, XO_POP);
    let pid = xo_fork();
    if pid == 0 {
        xq_set_role(2);
        xo_pin(bcpu);
        xv_wcons(q, qb, rounds, polls, res);
        xo_exit(0);
    }
    if xo_bad(pid) == 1 {
        return xb_halt();
    }
    xo_pin(acpu);
    let p = xq_prod(q, 22);
    let cb = xq_cons(qb, 23);
    let r = 0;
    while r < rounds && r < 1000000 fuel 1000000 {
        if mode == 0 {
            // the consumer's sleep count moves when it goes to sleep: then 20 us more
            let it = 0;
            while xq_stat(q, 0) <= r && it < XV_FUEL fuel XV_FUEL {
                xo_pause();
                it = it + 1;
            }
            let t0 = xo_now();
            let k = 0;
            while wsub(xo_now(), t0) < 20000 && k < XV_FUEL fuel XV_FUEL {
                k = k + 1;
            }
        } else {
            let t0 = xo_now();
            let k = 0;
            while wsub(xo_now(), t0) < 2000 && k < XV_FUEL fuel XV_FUEL {
                k = k + 1;
            }
        }
        let f = xq_reserve(p, 1);
        if f != 0 {
            xv_w8(xq_slot(p, f, 0, 8), xo_tsc());
            xq_pub(p, f, 1);
        }
        let it2 = 0;
        while it2 < XV_FUEL fuel XV_FUEL {
            it2 = it2 + 1;
            if xq_wait(cb, 1000000000) != 0 {
                let g = xq_peek(cb, 1);
                if g != 0 {
                    xq_rel(cb, g, 1);
                    break;
                }
            }
        }
        r = r + 1;
    }
    xv_spin_until(res, 4096, 16, 1);
    xo_reap(pid);
    let sum = load64(res);
    let mn = load64(res + 8);
    xb_ps(xb_s_head, 16);
    xb_ps(xv_s_qwake, 8);
    xb_kv(xb_k_a, 8, acpu);
    xb_kv(xb_k_bc, 8, bcpu);
    xb_ps(xb_k_wait, 8);
    if mode == 0 {
        xb_ps(xb_s_futex, 8);
    } else {
        xb_ps(xb_s_spin, 8);
    }
    xb_ps(xb_s_lang, 16);
    if tpus > 0 && sum < 184467440737095 && mn < 184467440737095 {
        xb_kfx(xb_k_ns, 8, sum * 100000 / tpus / rounds);
        xb_kfx(xv_k_min, 16, mn * 100000 / tpus);
    }
    xb_kv(xv_k_tout, 16, xq_stat(q, 1));
    xb_kv(xb_k_err, 8, wsub(1, load64(res + 16)));
    put(10);
    flush();
    return 0;
}

var xv_s_qloop: [u8; 8] = "qloop";

fn xv_qloop() -> u64 {
    let cpu = xb_num(2, 0);
    let esz = xb_num(3, 64);
    let b = xb_num(4, 64);
    let n = xb_num(5, 4194304);
    let run = xb_num(6, 1);
    let nt = xb_num(7, 0);
    let cap = xb_num(8, 4096);
    if cpu >= 1024 || b < 1 || b > 4096 || b > cap || n > XB_MAXQ || esz > 4096 || esz < 4 {
        return xb_halt();
    }
    n = n / b * b;
    let opt = 0;
    if nt == 1 {
        opt = XQ_O_NT;
    }
    xq_set_role(1);
    let q = xq_new(cap, esz, 1, 1, opt);
    if q == XQ_NONE {
        return xb_halt();
    }
    xo_pin(cpu);
    let p = xq_prod(q, 30);
    let c = xq_cons(q, 31);
    let c0 = xo_cpu();
    let t0 = xo_now();
    let s = 0;
    let sum = 0;
    let it = 0;
    while s < n && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        let f = xq_reserve(p, b);
        if f == 0 {
            return xb_halt();
        }
        let k = xq_free_n(f);
        let kk = k;
        if run == 1 {
            xv_wpieces(p, f, k, esz, s, nt);
            kk = 0;
        }
        let i = 0;
        while i < kk && i < 4096 fuel 4096 {
            if nt == 1 {
                xv_wput(p, f, i, esz, wadd(s, i));
            } else {
                xv_wr(xq_slot(p, f, i, esz), esz, wadd(s, i));
            }
            i = i + 1;
        }
        xq_pub(p, f, k);
        let g = xq_peek(c, 4096);
        if g == 0 {
            return xb_halt();
        }
        let m = xq_full_n(g);
        let mm = m;
        if run == 1 {
            sum = wadd(sum, xv_rpieces(c, g, m, esz, s));
            mm = 0;
        }
        let j = 0;
        while j < mm && j < 4096 fuel 4096 {
            sum = wadd(sum, xv_rd(xq_at(c, g, j, esz), esz));
            let want = wadd(s, j);
            if esz < 8 {
                want = want & 4294967295;
            }
            if xv_first != want {
                xv_bad = wadd(xv_bad, 1);
            }
            j = j + 1;
        }
        xq_rel(c, g, m);
        s = wadd(s, k);
    }
    let c1 = xo_cpu();
    let t1 = xo_now();
    xb_ps(xb_s_head, 16);
    xb_ps(xv_s_qloop, 8);
    xb_kv(xb_k_a, 8, cpu);
    xb_kv(xv_k_esz, 8, esz);
    xb_kv(xb_k_b, 8, b);
    xb_kv(xv_k_cap, 8, cap);
    xb_kv(xv_k_nt, 8, nt);
    xb_kv(xv_k_run, 8, run);
    xb_ps(xb_s_lang, 16);
    if n > 0 {
        xb_kfx(xb_k_ns, 8, xb_per(wsub(t1, t0), n));
        xb_kfx(xb_k_cpu, 8, xb_per(wsub(c1, c0), n));
    }
    xb_kv(xb_k_err, 8, xv_bad + (sum & 0));
    put(10);
    flush();
    return 0;
}

var xv_s_qaloop: [u8; 8] = "qaloop";

fn xv_arec1(a: u64, off: Off, len: Len) -> u64 {
    if len >= 1 && len <= 65536 {
        return xv_sum(xq_ar(a, off, len), len);
    }
    return 0;
}

fn xv_qaloop() -> u64 {
    let cpu = xb_num(2, 0);
    let n = xb_num(3, 1048576);
    let lmin = xb_num(4, 100);
    let lmax = xb_num(5, 600);
    let b = xb_num(6, 64);
    let run = xb_num(7, 1);
    let nt = xb_num(8, 0);
    let size = xb_num(9, 4194304);
    if cpu >= 1024 || b < 1 || b > 1024 || n > XB_MAXQ || lmin < 1 || lmax < lmin || lmax > 3840 || size < 65536 {
        return xb_halt();
    }
    n = n / b * b;
    xq_set_role(1);
    let aopt = 0;
    if nt == 1 {
        aopt = XQ_O_NT;
    }
    let q = xq_new(4096, 16, 1, 1, 0);
    let a = xq_anew(size, 1, 1, aopt);
    if q == XQ_NONE || a == XQ_NONE {
        return xb_halt();
    }
    xo_pin(cpu);
    let p = xq_prod(q, 32);
    let pa = xq_prod(a, 33);
    let c = xq_cons(q, 34);
    let ca = xq_cons(a, 35);
    let rng = 88172645463325252;
    let bytes = 0;
    let sum = 0;
    let c0 = xo_cpu();
    let t0 = xo_now();
    let s = 0;
    let it = 0;
    while s < n && it < XV_FUEL fuel XV_FUEL {
        it = it + 1;
        let f = xq_reserve(p, b);
        if f == 0 {
            return xb_halt();
        }
        let k = xq_free_n(f);
        let i = 0;
        while i < k && i < 4096 fuel 4096 {
            rng = rng ^ (rng << 13);
            rng = rng ^ (rng >> 7);
            rng = rng ^ (rng << 17);
            let len = lmin;
            let span = wsub(lmax, lmin);
            if span != 0 {
                len = wadd(lmin, rng % span);
            }
            if len > 3840 {
                len = 3840;
            }
            let off = xv_aone(pa, len, 0, nt);
            if run == 1 {
                xv_aoff[i] = off;
                xv_alen[i] = len;
            } else {
                xv_rec(xq_slot(p, f, i, 16), off, len);
            }
            bytes = wadd(bytes, len);
            i = i + 1;
        }
        if run == 1 {
            xv_arecs(p, f, k);
        }
        xq_pub(p, f, k);
        let g = xq_peek(c, 4096);
        if g == 0 {
            return xb_halt();
        }
        let m = xq_full_n(g);
        let end = 0;
        let mm = m;
        if run == 1 {
            sum = wadd(sum, xv_aread(c, g, m, a));
            end = xv_aend;
            mm = 0;
        }
        let j = 0;
        while j < mm && j < 4096 fuel 4096 {
            let off = xv_off(xq_at(c, g, j, 16));
            let len = xv_len(xq_at(c, g, j, 16));
            sum = wadd(sum, xv_arec1(a, off, len));
            end = wadd(off, len);
            j = j + 1;
        }
        xq_arel(ca, end);
        xq_rel(c, g, m);
        s = wadd(s, k);
    }
    let c1 = xo_cpu();
    let t1 = xo_now();
    xb_ps(xb_s_head, 16);
    xb_ps(xv_s_qaloop, 8);
    xb_kv(xb_k_a, 8, cpu);
    xb_kv(xv_k_lmin, 8, lmin);
    xb_kv(xv_k_lmax, 8, lmax);
    xb_kv(xb_k_b, 8, b);
    xb_kv(xv_k_size, 8, size);
    xb_kv(xv_k_nt, 8, nt);
    xb_kv(xv_k_run, 8, run);
    xb_ps(xb_s_lang, 16);
    if n > 0 {
        xb_kfx(xb_k_ns, 8, xb_per(wsub(t1, t0), n));
        xb_kfx(xb_k_cpu, 8, xb_per(wsub(c1, c0), n));
        let dc = wsub(c1, c0);
        if dc > 0 && bytes < 184467440737095 {
            xb_kfx(xv_k_gbs, 8, bytes * 100 / dc);
        }
    }
    xb_kv(xb_k_err, 8, sum & 0);
    put(10);
    flush();
    return 0;
}

// The q benches by xb_arg[1] (the second letter of the mode).
fn xv_main() -> u64 {
    let c = xb_arg[1];
    if c == 'r' {
        return xv_qring();
    }
    if c == 'a' && xb_arg[2] == 'r' {
        return xv_qarena();
    }
    if c == 'b' {
        return xv_qbar();
    }
    if c == 'w' {
        return xv_qwake();
    }
    if c == 'l' {
        return xv_qloop();
    }
    if c == 'a' && xb_arg[2] == 'l' {
        return xv_qaloop();
    }
    return xb_halt();
}
