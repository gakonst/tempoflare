// xe_sysbench.tl: the X-M0 systems microbenchmarks of the xe execution
// engine, in tl0 (the language the engine runs in), on xe_sys.tl's leaves.
// scripts/engine/xe_sys.sh builds and runs it next to the C floor
// (scripts/engine/xe_sys.c, the same algorithms and data) and summarizes.
//
//   xe_sysbench probe ACCTS PAGES CELL QUERIES SEED
//   xe_sysbench bal   ACCTS PAGES W TRANSFERS HOT SEED
//   xe_sysbench ring  A_CPU B_CPU B RECORDS PINGPONG PAUSE CAP
//   xe_sysbench bar   P ROUNDS SPIN FUTEX CPU0 CPU1 ...
//   xe_sysbench fault MB
//   xe_sysbench qring|qarena|qbar|qwake ...  the xe_ring.tl benches
//       (src-tl/xe/drivers/xe_ringbench.tl, built with xe_ring.tl)
//
// PAGES: 0 private 4 KiB (MADV_NOHUGEPAGE), 1 private THP (MADV_HUGEPAGE),
// 2 shared MAP_HUGETLB (falls back to shared + MADV_HUGEPAGE; got= says
// which), 3 shared plain (what the hugetlb fallback is where shmem THP is
// off). Every line reads: xe_sys bench=... <config> lang=tl <values>, with
// ns per operation.
//
// probe: an open-addressed table, load factor 0.5 (cells = 2 x ACCTS
// rounded up to a power of two), linear probing, home cell from address
// bytes 8..16 (addresses are hashes). CELL 32: the cell holds the whole
// 20-byte address and idx + 1 (u32), one line per probe; CELL 16: a u64
// fingerprint (address bytes 0..8) and idx + 1, then the 20-byte compare
// against the address column (a second line). QUERIES random present keys
// from a private list; modes dep (the next query waits for this one's
// result: the latency), seq (one at a time, independent: what the core
// overlaps by itself), pf8 and pf16 (prefetch the home cell k ahead).
//
// bal: per transfer, debit the fee from the payer's fee-token column
// (payer = sender), check and debit the sender's token balance, credit the
// recipient: three cells by u32 idx in two columns. Mode dep: the next
// transfer's record offset depends on all three loaded balances (a data
// dependency; one through the branch outcome would be speculated past). W 8: u64 balances (a
// floor: TIP-20 balances need u128); W 16: u128 as two words (the honest
// cell); W 32: u128 in a 32-byte slot-sized cell. HOT 0 draws sender and
// recipient uniformly over ACCTS; HOT h draws both from h accounts spread
// over the column (txgen's tip20 senders come from ~10k-50k accounts).
// Modes as probe's.
//
// ring: a producer pinned on A_CPU writes batches of B 64-byte records into
// a CAP-record ring in shared memory and publishes its tail word; a forked
// consumer on B_CPU reads every record and publishes its head word. Spin
// waits are plain loads (PAUSE 1: one pause through xo_pause, a call into
// a JIT page, per spin). PINGPONG 1: the producer waits for each batch to be
// consumed before the next (the round trip).
//
// bar: P processes on the listed CPUs, each round every process stores its
// generation word (its own 128-byte block), then waits until every word
// reaches it. FUTEX 1: once a wait has spun SPIN TSC ticks (checked every
// 16 polls, through xo_tsc) the waiter flags itself and sleeps on the word
// it waits for (1 ms timeout); a writer that sees a flag for its word wakes
// it (xo_fence on both sides). The budget is time, not polls, so it means
// the same in tl and C.
//
// fault: per 4 KiB page, first touch of shared memory, the touch again, a
// MADV_POPULATE_WRITE prefault, a touch after it, private first touch, and
// hugetlb populate and first touch (per 4 KiB of a 2 MiB page) when
// hugepages are reserved.

const XB_MAXC = 4294967296;      // cells, accounts, queries: below 2^32
const XB_MAXQ = 268435456;       // queries, transfers, records per run
const XB_SPIN = 1099511627776;   // polls before a wait gives up (halts)
const XB_HALT = 88;
const XB_MAXP = 16;

var xb_arg: [u8; 64];

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte xb_arg; its length") fn xb_argv(i: u64) -> u64 {
    return argv(i, xb_arg, 0, 60);
}

fn xb_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = xb_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = xb_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@halts("halt primitive: stops the process") fn xb_halt() -> ! {
    let c: u64 = XB_HALT;
    exit(c);
    return 0;
}

@total fn xb_mix(x: u64) -> u64 {
    let z = wadd(x, 11400714819323198485);
    z = (z ^ (z >> 30)) ^ rotl(z, 17);
    z = z ^ (z >> 27) ^ rotl(z, 41);
    z = z ^ (z >> 31) ^ rotl(z, 7);
    return z;
}

// p[i..i + 8) as a u64, and its store: checked against the span.
@halts("unreviewed") @span(p, n) fn xb_r64(p: u64, n: u64, i: u64) -> u64 {
    if i > n || n - i < 8 {
        return xb_halt();
    }
    return load64(p + i);
}

@halts("unreviewed") @span(p, n) fn xb_w64(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i > n || n - i < 8 {
        return xb_halt();
    }
    store64(p + i, v);
    return 0;
}

// base + off as a span of k bytes inside the span (base, n).
@trusted("base maps n bytes (its declared span); off <= n and k <= n - off are checked (halts otherwise), so base + off maps k bytes") @span(base, n, return, k) fn xb_sl(base: u64, n: u64, off: Off, k: u64) -> u64 {
    if off > n || k > n - off {
        return xb_halt();
    }
    return base + off;
}

// ---- output ----

var xb_s_head: [u8; 16] = "xe_sys bench=";
var xb_s_probe: [u8; 8] = "probe";
var xb_s_bal: [u8; 8] = "bal";
var xb_s_ring: [u8; 8] = "ring";
var xb_s_bar: [u8; 8] = "bar";
var xb_s_fault: [u8; 8] = "fault";
var xb_s_4k: [u8; 8] = "4k";
var xb_s_thp: [u8; 8] = "thp";
var xb_s_htlb: [u8; 8] = "hugetlb";
var xb_s_shm: [u8; 8] = "shm";
var xb_s_plain: [u8; 8] = "plain";
var xb_s_dep: [u8; 8] = "dep";
var xb_s_seq: [u8; 8] = "seq";
var xb_s_pf: [u8; 8] = "pf";
var xb_s_lang: [u8; 16] = " lang=tl";
var xb_k_size: [u8; 8] = " size=";
var xb_k_pages: [u8; 8] = " pages=";
var xb_k_got: [u8; 8] = " got=";
var xb_k_mode: [u8; 8] = " mode=";
var xb_k_cell: [u8; 8] = " cell=";
var xb_k_w: [u8; 8] = " w=";
var xb_k_hot: [u8; 8] = " hot=";
var xb_k_ns: [u8; 8] = " ns=";
var xb_k_err: [u8; 8] = " err=";
var xb_k_hmb: [u8; 16] = " huge_mb=";
var xb_k_tsc: [u8; 8] = " tsc=";
var xb_k_b: [u8; 8] = " b=";
var xb_k_a: [u8; 8] = " a_cpu=";
var xb_k_bc: [u8; 8] = " b_cpu=";
var xb_k_pp: [u8; 8] = " pp=";
var xb_k_wait: [u8; 8] = " wait=";
var xb_k_nrec: [u8; 16] = " ns_rec=";
var xb_k_mrs: [u8; 16] = " mrec_s=";
var xb_k_p: [u8; 8] = " p=";
var xb_k_cpus: [u8; 8] = " cpus=";
var xb_k_cpu: [u8; 8] = " cpu_ns=";
var xb_k_slk: [u8; 16] = " sleeps_k=";
var xb_k_kind: [u8; 8] = " kind=";
var xb_s_spin: [u8; 8] = "spin";
var xb_s_pause: [u8; 8] = "pause";
var xb_s_futex: [u8; 8] = "futex";
var xb_s_touch: [u8; 16] = "touch";
var xb_s_retouch: [u8; 16] = "retouch";
var xb_s_pop: [u8; 16] = "populate";
var xb_s_poptouch: [u8; 16] = "pop_touch";
var xb_s_priv: [u8; 16] = "priv_touch";
var xb_s_hpop: [u8; 16] = "huge_pop";
var xb_s_htouch: [u8; 16] = "huge_touch";
var xb_k_nopop: [u8; 16] = " pop=fallback";

// The bytes of the global array s up to its first NUL, at most n.
@trusted("load8 of s[0..n): s names a global byte array of at least n bytes (each caller passes one with its declared size)") fn xb_ps(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let c = load8(s + i);
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

// v / 100 with two decimals.
@total fn xb_fx(v: u64) -> u64 {
    put_num(v / 100);
    put('.');
    put('0' + v / 10 % 10);
    put('0' + v % 10);
    return 0;
}

// x per op in hundredths: 100 * num / den, rounded down (den > 0).
@total fn xb_per(num: u64, den: u64) -> u64 {
    if den == 0 || num > 184467440737095516 {
        return 0;
    }
    return num * 100 / den;
}

// An account count as 1M, 64K or a number.
@total fn xb_size(n: u64) -> u64 {
    if n >= 1048576 && n % 1048576 == 0 {
        put_num(n / 1048576);
        put('M');
    } else if n >= 1024 && n % 1024 == 0 {
        put_num(n / 1024);
        put('K');
    } else {
        put_num(n);
    }
    return 0;
}

fn xb_pages(pg: u64) -> u64 {
    xb_ps(xb_k_pages, 8);
    if pg == 0 {
        xb_ps(xb_s_4k, 8);
    } else if pg == 1 {
        xb_ps(xb_s_thp, 8);
    } else if pg == 2 {
        xb_ps(xb_s_htlb, 8);
    } else {
        xb_ps(xb_s_shm, 8);
    }
    return 0;
}

fn xb_got(g: XoGot) -> u64 {
    xb_ps(xb_k_got, 8);
    if g == XoGot.HugeTlb {
        xb_ps(xb_s_htlb, 8);
    } else if g == XoGot.Thp {
        xb_ps(xb_s_thp, 8);
    } else if g == XoGot.Small4K {
        xb_ps(xb_s_4k, 8);
    } else {
        xb_ps(xb_s_plain, 8);
    }
    return 0;
}

fn xb_mode(m: u64) -> u64 {
    xb_ps(xb_k_mode, 8);
    if m == 0 {
        xb_ps(xb_s_dep, 8);
    } else if m == 1 {
        xb_ps(xb_s_seq, 8);
    } else {
        xb_ps(xb_s_pf, 8);
        put_num(m);
    }
    return 0;
}

fn xb_kv(k: u64, n: u64, v: u64) -> u64 {
    xb_ps(k, n);
    put_num(v);
    return 0;
}

fn xb_kfx(k: u64, n: u64, v: u64) -> u64 {
    xb_ps(k, n);
    xb_fx(v);
    return 0;
}

// The xo_map options of PAGES.
@total fn xb_opt(pg: u64) -> u64 {
    if pg == 0 {
        return XO_PRIV | XO_NOTHP;
    }
    if pg == 1 {
        return XO_PRIV | XO_THP;
    }
    if pg == 2 {
        return XO_HUGETLB;
    }
    return 0;
}

// Huge pages this process maps, in kB: the sum of /proc/self/smaps_rollup's
// lines whose name holds "Huge" or "Pmd" (AnonHugePages, ShmemPmdMapped,
// Shared_Hugetlb, Private_Hugetlb, ...).
var xb_sm: [u8; 8192];
var xb_sm_path: [u8; 32] = "/proc/self/smaps_rollup";

@trusted("open, read and close of /proc/self/smaps_rollup into the 8192-byte global xb_sm; its length, at most 8191") fn xb_sm_read() -> u64 {
    let n = 0;
    let fd = syscall6(2, bufaddr(xb_sm_path), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 0 {
        let more = 1;
        while more == 1 && n < 8191 fuel 8192 {
            let r = syscall6(0, fd, bufaddr(xb_sm) + n, 8191 - n, 0, 0, 0);
            if slt(r, 1) == 1 || r > 8191 - n {
                more = 0;
            } else {
                n = n + r;
            }
        }
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    return n;
}

fn xb_hugekb() -> u64 {
    let n = xb_sm_read();
    let tot = 0;
    let i = 0;
    let hit = 0;
    let v = 0;
    while i < n && i < 8192 fuel 8192 {
        let c = xb_sm[i];
        if c == 10 {
            if hit == 1 && tot < 1000000000000 && v < 1000000000000 {
                tot = tot + v;
            }
            hit = 0;
            v = 0;
        } else if c >= '0' && c <= '9' {
            if v < 1000000000000 {
                v = v * 10 + c - '0';
            }
        } else if i + 3 < n && i + 3 < 8192 {
            if (c == 'H' && xb_sm[i + 1] == 'u' && xb_sm[i + 2] == 'g' && xb_sm[i + 3] == 'e') || (c == 'P' && xb_sm[i + 1] == 'm' && xb_sm[i + 2] == 'd') {
                hit = 1;
            }
        }
        i = i + 1;
    }
    return tot;
}

// ---- probe ----

// Account i's address: three words (w2 is the last 4 bytes), the same in
// xe_sys.c.
@total fn xb_aw0(seed: u64, i: u64) -> u64 {
    return xb_mix(i ^ xb_mix(seed));
}

// Account i's address into the 32-byte record at a[o..o + 32).
@span(a, ab) fn xb_addr(a: u64, ab: u64, o: u64, seed: u64, i: u64) -> u64 {
    let w0 = xb_aw0(seed, i);
    let w1 = xb_mix(w0);
    let w2 = xb_mix(w1) & 0xFFFFFFFF;
    xb_w64(a, ab, o, w0);
    xb_w64(a, ab, o + 8, w1);
    xb_w64(a, ab, o + 16, w2);
    return 0;
}

// CELL 32: address 20 bytes | idx + 1 u32 | 8 spare.
@span(t, tb) @pre(mask < XB_MAXC && idx < 4294967295) fn xb_ins32(t: u64, tb: u64, mask: u64, w0: u64, w1: u64, w2: u64, idx: u64) -> u64 {
    let c = w1 & mask;
    let it = 0;
    while it <= mask && it < XB_MAXC fuel XB_MAXC {
        let o = c * 32;
        if (xb_r64(t, tb, o + 16) >> 32) == 0 {
            xb_w64(t, tb, o, w0);
            xb_w64(t, tb, o + 8, w1);
            xb_w64(t, tb, o + 16, (w2 & 0xFFFFFFFF) | ((idx + 1) << 32));
            return 1;
        }
        c = (c + 1) & mask;
        it = it + 1;
    }
    return xb_halt();
}

// idx + 1 of the key, 0 when absent.
@span(t, tb) @pre(mask < XB_MAXC) fn xb_find32(t: u64, tb: u64, mask: u64, w0: u64, w1: u64, w2: u64) -> u64 {
    let c = w1 & mask;
    let it = 0;
    while it <= mask && it < XB_MAXC fuel XB_MAXC {
        let o = c * 32;
        let hi = xb_r64(t, tb, o + 16);
        if (hi >> 32) == 0 {
            return 0;
        }
        if xb_r64(t, tb, o) == w0 && xb_r64(t, tb, o + 8) == w1 && (hi & 0xFFFFFFFF) == w2 {
            return hi >> 32;
        }
        c = (c + 1) & mask;
        it = it + 1;
    }
    return 0;
}

// CELL 16: fingerprint u64 (address bytes 0..8) | idx + 1 u64.
@span(t, tb) @pre(mask < XB_MAXC && idx < 4294967295) fn xb_ins16(t: u64, tb: u64, mask: u64, w0: u64, w1: u64, idx: u64) -> u64 {
    let c = w1 & mask;
    let it = 0;
    while it <= mask && it < XB_MAXC fuel XB_MAXC {
        let o = c * 16;
        if xb_r64(t, tb, o + 8) == 0 {
            xb_w64(t, tb, o, w0);
            xb_w64(t, tb, o + 8, idx + 1);
            return 1;
        }
        c = (c + 1) & mask;
        it = it + 1;
    }
    return xb_halt();
}

@span(t, tb, a, ab) @pre(mask < XB_MAXC) fn xb_find16(t: u64, tb: u64, mask: u64, a: u64, ab: u64, w0: u64, w1: u64, w2: u64) -> u64 {
    let c = w1 & mask;
    let it = 0;
    while it <= mask && it < XB_MAXC fuel XB_MAXC {
        let o = c * 16;
        let v = xb_r64(t, tb, o + 8);
        if v == 0 {
            return 0;
        }
        if xb_r64(t, tb, o) == w0 && v < XB_MAXC {
            let ao = (v - 1) * 32;
            if xb_r64(a, ab, ao + 8) == w1 && (xb_r64(a, ab, ao + 16) & 0xFFFFFFFF) == w2 {
                return v;
            }
        }
        c = (c + 1) & mask;
        it = it + 1;
    }
    return 0;
}

// One pass over the nq queries (32-byte records: address words at 0, 8, 16,
// idx at 24); the misses and wrong answers.
@span(t, tb, a, ab, q, qb) @pre(mask < XB_MAXC && nq <= XB_MAXQ && mode <= 64 && cell <= 32) fn xb_prun(t: u64, tb: u64, mask: u64, a: u64, ab: u64, cell: u64, q: u64, qb: u64, nq: u64, mode: u64) -> u64 {
    let i = 0;
    let err = 0;
    let dep = 0;
    while i < nq && i < XB_MAXQ fuel XB_MAXQ {
        if mode >= 8 && i + mode < nq {
            let h = xb_r64(q, qb, (i + mode) * 32 + 8) & mask;
            prefetch(wadd(t, h * cell));
        }
        // dep: this query's offset waits for the last result (adds 0)
        let o = i * 32 + dep;
        let r = 0;
        if cell == 32 {
            r = xb_find32(t, tb, mask, xb_r64(q, qb, o), xb_r64(q, qb, o + 8), xb_r64(q, qb, o + 16));
        } else {
            r = xb_find16(t, tb, mask, a, ab, xb_r64(q, qb, o), xb_r64(q, qb, o + 8), xb_r64(q, qb, o + 16));
        }
        if r != wadd(xb_r64(q, qb, o + 24), 1) && err < XB_MAXQ {
            err = err + 1;
        }
        i = i + 1;
        if mode == 0 {
            dep = r >> 40;
        }
    }
    return err;
}

fn xb_probe_line(na: u64, pg: u64, got: XoGot, cell: u64, mode: u64, ns100: u64, hkb: u64, err: u64) -> u64 {
    xb_ps(xb_s_head, 16);
    xb_ps(xb_s_probe, 8);
    xb_ps(xb_k_size, 8);
    xb_size(na);
    xb_pages(pg);
    xb_got(got);
    xb_kv(xb_k_cell, 8, cell);
    xb_mode(mode);
    xb_ps(xb_s_lang, 16);
    xb_kfx(xb_k_ns, 8, ns100);
    xb_kv(xb_k_hmb, 16, hkb / 1024);
    xb_kv(xb_k_err, 8, err);
    put(10);
    flush();
    return 0;
}

fn xb_probe() -> u64 {
    let na = xb_num(2, 1048576);
    let pg = xb_num(3, 2);
    let cell = xb_num(4, 32);
    let nq = xb_num(5, 2097152);
    let seed = xb_num(6, 1);
    if na < 16 || (na & (na - 1)) != 0 {
        return xb_halt();
    }
    if na > 268435456 {
        return xb_halt();
    }
    if nq < 1 {
        return xb_halt();
    }
    if nq > XB_MAXQ {
        return xb_halt();
    }
    if cell != 16 && cell != 32 {
        return xb_halt();
    }
    if cell > 32 {
        return xb_halt();
    }
    // load factor 0.5: ACCTS is a power of two, cells twice that
    let nc = 2 * na;
    let mask = nc - 1;
    let opt = xb_opt(pg);
    let tb = nc * cell;
    let t = xo_map(tb, opt);
    let got = xo_got;
    let ab = na * 32;
    let a = xo_map(ab, opt);
    let i = 0;
    while i < na && i < XB_MAXQ fuel XB_MAXQ {
        xb_addr(a, ab, i * 32, seed, i);
        if cell == 32 {
            xb_ins32(t, tb, mask, xb_r64(a, ab, i * 32), xb_r64(a, ab, i * 32 + 8), xb_r64(a, ab, i * 32 + 16), i);
        } else {
            xb_ins16(t, tb, mask, xb_r64(a, ab, i * 32), xb_r64(a, ab, i * 32 + 8), i);
        }
        i = i + 1;
    }
    let qb = nq * 32;
    let q = xo_map(qb, XO_PRIV);
    let qs = xb_mix(seed ^ 77);
    i = 0;
    while i < nq && i < XB_MAXQ fuel XB_MAXQ {
        let j = xb_mix(qs ^ i) % na;
        let o = i * 32;
        xb_w64(q, qb, o, xb_r64(a, ab, j * 32));
        xb_w64(q, qb, o + 8, xb_r64(a, ab, j * 32 + 8));
        xb_w64(q, qb, o + 16, xb_r64(a, ab, j * 32 + 16));
        xb_w64(q, qb, o + 24, j);
        i = i + 1;
    }
    let hkb = xb_hugekb();
    let m = 0;
    while m < 4 fuel 4 {
        let mode = 0;
        if m == 1 {
            mode = 1;
        } else if m == 2 {
            mode = 8;
        } else if m == 3 {
            mode = 16;
        }
        let t0 = xo_now();
        let err = xb_prun(t, tb, mask, a, ab, cell, q, qb, nq, mode);
        let t1 = xo_now();
        xb_probe_line(na, pg, got, cell, mode, xb_per(wsub(t1, t0), nq), hkb, err);
        m = m + 1;
    }
    return 0;
}

// ---- bal ----

// One pass over nt transfers (16-byte records: sender u32 | recipient u32,
// amount u64); returns the fees collected, failed debits counted in xb_bfail.
var xb_bfail: u64;

@span(tk, cb, fe, cb, x, xb) @pre(nt <= XB_MAXQ && mode <= 64) fn xb_brun8(tk: u64, fe: u64, cb: u64, x: u64, xb: u64, nt: u64, mode: u64) -> u64 {
    let i = 0;
    let coll = 0;
    let fail = 0;
    let dep = 0;
    while i < nt && i < XB_MAXQ fuel XB_MAXQ {
        if mode >= 8 && i + mode < nt {
            let y = xb_r64(x, xb, (i + mode) * 16);
            prefetch(wadd(fe, (y & 0xFFFFFFFF) * 8));
            prefetch(wadd(tk, (y & 0xFFFFFFFF) * 8));
            prefetch(wadd(tk, (y >> 32) * 8));
        }
        // dep: this transfer's offset waits for the last one's balance check (adds 0)
        let y = xb_r64(x, xb, i * 16 + dep);
        let amt = xb_r64(x, xb, i * 16 + 8 + dep);
        let so = (y & 0xFFFFFFFF) * 8;
        let ro = (y >> 32) * 8;
        let fee = 3 + (amt & 7);
        let fb = xb_r64(fe, cb, so);
        let sb = xb_r64(tk, cb, so);
        let rb = xb_r64(tk, cb, ro);
        if fb >= fee && sb >= amt {
            xb_w64(fe, cb, so, fb - fee);
            xb_w64(tk, cb, so, sb - amt);
            xb_w64(tk, cb, ro, wadd(xb_r64(tk, cb, ro), amt));
            coll = wadd(coll, fee);
        } else if fail < XB_MAXQ {
            fail = fail + 1;
        }
        i = i + 1;
        if mode == 0 {
            // balances stay below 2^63: adds 0, but only once all three loads are in
            dep = (fb | sb | rb) >> 63;
        }
    }
    xb_bfail = fail;
    return coll;
}

// u128 balances, lo word at +0 and hi at +8 of each w-byte cell.
@span(tk, cb, fe, cb, x, xb) @pre(nt <= XB_MAXQ && mode <= 64 && w <= 64) fn xb_brun128(tk: u64, fe: u64, cb: u64, w: u64, x: u64, xb: u64, nt: u64, mode: u64) -> u64 {
    let i = 0;
    let coll = 0;
    let fail = 0;
    let dep = 0;
    while i < nt && i < XB_MAXQ fuel XB_MAXQ {
        if mode >= 8 && i + mode < nt {
            let y = xb_r64(x, xb, (i + mode) * 16);
            prefetch(wadd(fe, (y & 0xFFFFFFFF) * w));
            prefetch(wadd(tk, (y & 0xFFFFFFFF) * w));
            prefetch(wadd(tk, (y >> 32) * w));
        }
        // dep: this transfer's offset waits for the last one's balance check (adds 0)
        let y = xb_r64(x, xb, i * 16 + dep);
        let amt = xb_r64(x, xb, i * 16 + 8 + dep);
        let so = (y & 0xFFFFFFFF) * w;
        let ro = (y >> 32) * w;
        let fee = 3 + (amt & 7);
        let flo = xb_r64(fe, cb, so);
        let fhi = xb_r64(fe, cb, so + 8);
        let slo = xb_r64(tk, cb, so);
        let shi = xb_r64(tk, cb, so + 8);
        let rhi = xb_r64(tk, cb, ro + 8);
        if (fhi != 0 || flo >= fee) && (shi != 0 || slo >= amt) {
            xb_w64(fe, cb, so, wsub(flo, fee));
            xb_w64(fe, cb, so + 8, wsub(fhi, flo < fee));
            xb_w64(tk, cb, so, wsub(slo, amt));
            xb_w64(tk, cb, so + 8, wsub(shi, slo < amt));
            let rlo = xb_r64(tk, cb, ro);
            let nlo = wadd(rlo, amt);
            xb_w64(tk, cb, ro, nlo);
            xb_w64(tk, cb, ro + 8, wadd(xb_r64(tk, cb, ro + 8), nlo < rlo));
            coll = wadd(coll, fee);
        } else if fail < XB_MAXQ {
            fail = fail + 1;
        }
        i = i + 1;
        if mode == 0 {
            // the hi words are 0 here: adds 0, but only once all three loads are in
            dep = (fhi | shi | rhi) >> 63;
        }
    }
    xb_bfail = fail;
    return coll;
}

fn xb_bal_line(na: u64, pg: u64, got: XoGot, w: u64, hot: u64, mode: u64, ns100: u64, hkb: u64, err: u64) -> u64 {
    xb_ps(xb_s_head, 16);
    xb_ps(xb_s_bal, 8);
    xb_ps(xb_k_size, 8);
    xb_size(na);
    xb_pages(pg);
    xb_got(got);
    xb_kv(xb_k_w, 8, w);
    xb_kv(xb_k_hot, 8, hot);
    xb_mode(mode);
    xb_ps(xb_s_lang, 16);
    xb_kfx(xb_k_ns, 8, ns100);
    xb_kv(xb_k_hmb, 16, hkb / 1024);
    xb_kv(xb_k_err, 8, err);
    put(10);
    flush();
    return 0;
}

// The wrapping sum of every cell's lo word.
@span(c, cb) @pre(na <= 268435456 && w <= 64) fn xb_bsum(c: u64, cb: u64, na: u64, w: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < na && i < 268435456 fuel 268435456 {
        s = wadd(s, xb_r64(c, cb, i * w));
        i = i + 1;
    }
    return s;
}

fn xb_bal() -> u64 {
    let na = xb_num(2, 1048576);
    let pg = xb_num(3, 2);
    let w = xb_num(4, 16);
    let nt = xb_num(5, 2097152);
    let hot = xb_num(6, 0);
    let seed = xb_num(7, 1);
    if na < 16 || hot > na {
        return xb_halt();
    }
    if na > 268435456 {
        return xb_halt();
    }
    if hot > 268435456 {
        return xb_halt();
    }
    if nt < 1 {
        return xb_halt();
    }
    if nt > XB_MAXQ {
        return xb_halt();
    }
    if w != 8 && w != 16 && w != 32 {
        return xb_halt();
    }
    if w > 32 {
        return xb_halt();
    }
    let opt = xb_opt(pg);
    let cb = na * w;
    let tk = xo_map(cb, opt);
    let got = xo_got;
    let fe = xo_map(cb, opt);
    let init = 17179869184;
    let i = 0;
    while i < na && i < 268435456 fuel 268435456 {
        xb_w64(tk, cb, i * w, init);
        xb_w64(fe, cb, i * w, init);
        i = i + 1;
    }
    // the hot set: hot accounts spread over the column
    let hb = hot * 8 + 8;
    let hs = xo_map(hb, XO_PRIV);
    i = 0;
    while i < hot && i < 268435456 fuel 268435456 {
        xb_w64(hs, hb, i * 8, xb_mix(seed ^ 0x5eed ^ (i << 20)) % na);
        i = i + 1;
    }
    let xb = nt * 16;
    let x = xo_map(xb, XO_PRIV);
    let ts = xb_mix(seed ^ 99);
    i = 0;
    while i < nt && i < XB_MAXQ fuel XB_MAXQ {
        let r1 = xb_mix(ts ^ (i * 2));
        let r2 = xb_mix(r1);
        let s = r1 % na;
        let r = r2 % na;
        if hot > 0 {
            s = xb_r64(hs, hb, (r1 % hot) * 8);
            r = xb_r64(hs, hb, (r2 % hot) * 8);
        }
        if s >= XB_MAXC || r >= XB_MAXC {
            return xb_halt();
        }
        xb_w64(x, xb, i * 16, s | (r << 32));
        xb_w64(x, xb, i * 16 + 8, 1 + (r2 >> 54));
        i = i + 1;
    }
    let hkb = xb_hugekb();
    let m = 0;
    let coll = 0;
    let fails = 0;
    while m < 4 fuel 4 {
        let mode = 0;
        if m == 1 {
            mode = 1;
        } else if m == 2 {
            mode = 8;
        } else if m == 3 {
            mode = 16;
        }
        let t0 = xo_now();
        let c = 0;
        if w == 8 {
            c = xb_brun8(tk, fe, cb, x, xb, nt, mode);
        } else {
            c = xb_brun128(tk, fe, cb, w, x, xb, nt, mode);
        }
        let t1 = xo_now();
        coll = wadd(coll, c);
        fails = wadd(fails, xb_bfail);
        // conservation: token sum unchanged, fee sum + collected unchanged
        let err = fails;
        if xb_bsum(tk, cb, na, w) != na * init || wadd(xb_bsum(fe, cb, na, w), coll) != na * init {
            err = wadd(err, 1000000);
        }
        xb_bal_line(na, pg, got, w, hot, mode, xb_per(wsub(t1, t0), nt), hkb, err);
        m = m + 1;
    }
    return 0;
}

// ---- shared-word waits ----

// Polls the word at sh[off] until it is at least v; its value. PAUSE 1:
// one xo_pause per poll.
@span(sh, shb) fn xb_until(sh: u64, shb: u64, off: Off, v: u64, pause: u64) -> u64 {
    let x = xb_r64(sh, shb, off);
    let k = 0;
    while x < v && k < XB_SPIN fuel XB_SPIN {
        if pause == 1 {
            xo_pause();
        }
        x = xb_r64(sh, shb, off);
        k = k + 1;
    }
    if x < v {
        return xb_halt();
    }
    return x;
}

// ---- ring ----
// Shared layout: tail at 0 (producer), head at 128 (consumer), ready at
// 256, the consumer's bad-record count at 384 and its done mark at 392;
// records from 4096, CAP x 64 bytes.

// The consumer reads every record up to the tail it last saw, then
// publishes its head and waits for more.
@span(sh, shb) @pre(cap <= 1048576 && cap >= 1 && total <= XB_MAXQ) fn xb_cons(sh: u64, shb: u64, cap: u64, total: u64, pause: u64) -> u64 {
    let head = 0;
    let bad = 0;
    let sum = 0;
    let tc = 0;
    while head < total && head < XB_MAXQ fuel XB_MAXQ {
        if head == tc {
            xb_w64(sh, shb, 128, head);
            tc = xb_until(sh, shb, 0, head + 1, pause);
        }
        let o = 4096 + (head & (cap - 1)) * 64;
        let w0 = xb_r64(sh, shb, o);
        sum = wadd(sum, xb_r64(sh, shb, o + 8));
        sum = wadd(sum, xb_r64(sh, shb, o + 16));
        sum = wadd(sum, xb_r64(sh, shb, o + 24));
        sum = wadd(sum, xb_r64(sh, shb, o + 32));
        sum = wadd(sum, xb_r64(sh, shb, o + 40));
        sum = wadd(sum, xb_r64(sh, shb, o + 48));
        let w7 = xb_r64(sh, shb, o + 56);
        if (w0 != head || w7 != wadd(head, 7)) && bad < XB_MAXQ {
            bad = bad + 1;
        }
        head = head + 1;
    }
    xb_w64(sh, shb, 128, head);
    xb_w64(sh, shb, 384, bad + (sum & 0));
    xb_w64(sh, shb, 392, 1);
    return 0;
}

@span(sh, shb) @pre(cap <= 1048576 && cap >= 1 && b <= cap && b >= 1 && total <= XB_MAXQ) fn xb_prod(sh: u64, shb: u64, cap: u64, b: u64, total: u64, pp: u64, pause: u64) -> u64 {
    let tail = 0;
    let hc = 0;
    let nb = total / b;
    let k = 0;
    while k < nb && k < XB_MAXQ fuel XB_MAXQ {
        tail = k * b;
        // room for b records: head at least tail + b - cap
        if tail + b > cap && hc < wsub(tail + b, cap) {
            hc = xb_until(sh, shb, 128, wsub(tail + b, cap), pause);
        }
        let j = 0;
        while j < b && j < 1048576 fuel 1048576 {
            let s = tail + j;
            let o = 4096 + (s & (cap - 1)) * 64;
            xb_w64(sh, shb, o, s);
            xb_w64(sh, shb, o + 8, s + 1);
            xb_w64(sh, shb, o + 16, s + 2);
            xb_w64(sh, shb, o + 24, s + 3);
            xb_w64(sh, shb, o + 32, s + 4);
            xb_w64(sh, shb, o + 40, s + 5);
            xb_w64(sh, shb, o + 48, s + 6);
            xb_w64(sh, shb, o + 56, s + 7);
            j = j + 1;
        }
        tail = tail + b;
        xb_w64(sh, shb, 0, tail);
        if pp == 1 {
            hc = xb_until(sh, shb, 128, tail, pause);
        }
        k = k + 1;
    }
    return xb_until(sh, shb, 128, nb * b, pause);
}

fn xb_ring() -> u64 {
    let acpu = xb_num(2, 0);
    let bcpu = xb_num(3, 1);
    let b = xb_num(4, 64);
    let total = xb_num(5, 4194304);
    let pp = xb_num(6, 0);
    let pause = xb_num(7, 0);
    let cap = xb_num(8, 4096);
    if acpu >= 1024 {
        return xb_halt();
    }
    if bcpu >= 1024 {
        return xb_halt();
    }
    if cap < 1 || (cap & (cap - 1)) != 0 {
        return xb_halt();
    }
    if cap > 1048576 {
        return xb_halt();
    }
    if b < 1 {
        return xb_halt();
    }
    if b > cap {
        return xb_halt();
    }
    if total > XB_MAXQ || b > 1048576 {
        return xb_halt();
    }
    total = total / b * b;
    if total > XB_MAXQ {
        return xb_halt();
    }
    let shb = 4096 + cap * 64;
    let sh = xo_map(shb, XO_POP);
    xo_jit_init();
    let pid = xo_fork();
    if pid == 0 {
        xo_pin(bcpu);
        xb_w64(sh, shb, 256, 1);
        xb_cons(sh, shb, cap, total, pause);
        xo_exit(0);
        return 0;
    }
    if xo_bad(pid) == 1 {
        return xb_halt();
    }
    xo_pin(acpu);
    xb_until(sh, shb, 256, 1, 0);
    let t0 = xo_now();
    xb_prod(sh, shb, cap, b, total, pp, pause);
    let t1 = xo_now();
    xo_reap(pid);
    let err = xb_r64(sh, shb, 384);
    if xb_r64(sh, shb, 392) != 1 {
        err = wadd(err, 1000000);
    }
    let ns = wsub(t1, t0);
    xb_ps(xb_s_head, 16);
    xb_ps(xb_s_ring, 8);
    xb_kv(xb_k_a, 8, acpu);
    xb_kv(xb_k_bc, 8, bcpu);
    xb_kv(xb_k_b, 8, b);
    xb_kv(xb_k_pp, 8, pp);
    xb_ps(xb_k_wait, 8);
    if pause == 1 {
        xb_ps(xb_s_pause, 8);
    } else {
        xb_ps(xb_s_spin, 8);
    }
    xb_ps(xb_s_lang, 16);
    if total > 0 {
        xb_kfx(xb_k_ns, 8, xb_per(ns, total / b));
        xb_kfx(xb_k_nrec, 16, xb_per(ns, total));
        if ns > 0 && total < 18446744073709 {
            xb_kfx(xb_k_mrs, 16, total * 100000 / ns);
        }
    }
    xb_kv(xb_k_err, 8, err);
    put(10);
    flush();
    return 0;
}

// ---- bar ----
// Shared layout: process i's block at 128 i: generation at +0, its sleep
// flag at +8 (g * 64 + the process it sleeps on, 0 awake), ready at +16;
// go at 128 * XB_MAXP.

@span(sh, shb) @pre(p <= XB_MAXP && i < XB_MAXP) fn xb_bwait(sh: u64, shb: u64, p: u64, i: u64, g: u64, spin: u64, fx: u64) -> u64 {
    let sl = 0;
    let j = 0;
    while j < p && j < XB_MAXP fuel XB_MAXP {
        if j != i {
            let x = xb_r64(sh, shb, 128 * j);
            let k = 0;
            let t0 = 0;
            let over = 0;
            while x < g && k < XB_SPIN fuel XB_SPIN {
                k = k + 1;
                // every 16 polls: past the spin budget (TSC ticks) since the wait began?
                if fx == 1 && over == 0 && (k & 15) == 0 {
                    if t0 == 0 {
                        t0 = xo_tsc();
                    } else if wsub(xo_tsc(), t0) > spin {
                        over = 1;
                    }
                }
                if over == 1 && g < 72057594037927936 {
                    xb_w64(sh, shb, 128 * i + 8, g * 64 + j);
                    xo_fence();
                    x = xb_r64(sh, shb, 128 * j);
                    if x < g {
                        xo_wait(xb_sl(sh, shb, 128 * j, 8), x, 1000000);
                        if sl < XB_SPIN {
                            sl = sl + 1;
                        }
                    }
                    xb_w64(sh, shb, 128 * i + 8, 0);
                }
                x = xb_r64(sh, shb, 128 * j);
            }
            if x < g {
                return xb_halt();
            }
        }
        j = j + 1;
    }
    return sl;
}

// Process i's rounds; its sleeps.
@span(sh, shb) @pre(p <= XB_MAXP && i < XB_MAXP && rounds < XB_MAXQ) fn xb_brounds(sh: u64, shb: u64, p: u64, i: u64, rounds: u64, spin: u64, fx: u64) -> u64 {
    let sl = 0;
    let g = 1;
    while g <= rounds && g < XB_MAXQ fuel XB_MAXQ {
        xb_w64(sh, shb, 128 * i, g);
        if fx == 1 {
            xo_fence();
            let j = 0;
            while j < p && j < XB_MAXP fuel XB_MAXP {
                if j != i && xb_r64(sh, shb, 128 * j + 8) == g * 64 + i {
                    xo_wake(xb_sl(sh, shb, 128 * i, 8), 64);
                }
                j = j + 1;
            }
        }
        sl = wadd(sl, xb_bwait(sh, shb, p, i, g, spin, fx));
        g = g + 1;
    }
    return sl;
}

var xb_cpus: [u64; 16];

fn xb_bar() -> u64 {
    let p = xb_num(2, 2);
    let rounds = xb_num(3, 1000000);
    let spin = xb_num(4, 1000);
    let fx = xb_num(5, 0);
    if p < 2 || p > XB_MAXP || rounds < 1 || rounds >= XB_MAXQ {
        return xb_halt();
    }
    let i = 0;
    while i < p && i < XB_MAXP fuel XB_MAXP {
        let c = xb_num(6 + i, i);
        if c >= 1024 {
            return xb_halt();
        }
        xb_cpus[i] = c;
        i = i + 1;
    }
    let shb = 128 * XB_MAXP + 128;
    let sh = xo_map(shb, XO_POP);
    xo_jit_init();
    let me = 0;
    i = 1;
    let pid0 = 0;
    while i < p && i < XB_MAXP fuel XB_MAXP {
        let pid = xo_fork();
        if pid == 0 {
            me = i;
            break;
        }
        if xo_bad(pid) == 1 {
            return xb_halt();
        }
        if pid0 == 0 {
            pid0 = pid;
        }
        i = i + 1;
    }
    if me >= XB_MAXP {
        return xb_halt();
    }
    xo_pin(xb_cpus[me]);
    xb_w64(sh, shb, 128 * me + 16, 1);
    if me != 0 {
        xb_until(sh, shb, 128 * XB_MAXP, 1, 0);
        xb_brounds(sh, shb, p, me, rounds, spin, fx);
        xo_exit(0);
        return 0;
    }
    i = 1;
    while i < p && i < XB_MAXP fuel XB_MAXP {
        xb_until(sh, shb, 128 * i + 16, 1, 0);
        i = i + 1;
    }
    xb_w64(sh, shb, 128 * XB_MAXP, 1);
    let c0 = xo_cpu();
    let t0 = xo_now();
    let sl = xb_brounds(sh, shb, p, 0, rounds, spin, fx);
    let t1 = xo_now();
    let c1 = xo_cpu();
    i = 1;
    while i < p && i < XB_MAXP fuel XB_MAXP {
        xo_reap(18446744073709551615);
        i = i + 1;
    }
    xb_ps(xb_s_head, 16);
    xb_ps(xb_s_bar, 8);
    xb_kv(xb_k_p, 8, p);
    xb_ps(xb_k_cpus, 8);
    i = 0;
    while i < p && i < XB_MAXP fuel XB_MAXP {
        if i > 0 {
            put(',');
        }
        put_num(xb_cpus[i]);
        i = i + 1;
    }
    xb_ps(xb_k_wait, 8);
    if fx == 1 {
        xb_ps(xb_s_futex, 8);
        put_num(spin);
    } else {
        xb_ps(xb_s_spin, 8);
    }
    xb_ps(xb_s_lang, 16);
    xb_kfx(xb_k_ns, 8, xb_per(wsub(t1, t0), rounds));
    xb_kfx(xb_k_cpu, 8, xb_per(wsub(c1, c0), rounds));
    xb_kfx(xb_k_slk, 16, xb_per(wmul_safe(sl, 1000), rounds));
    xb_kv(xb_k_err, 8, pid0 & 0);
    put(10);
    flush();
    return 0;
}

@total fn wmul_safe(a: u64, b: u64) -> u64 {
    if a > 18446744073709 || b > 1000000 {
        return 0;
    }
    return a * b;
}

// ---- fault ----

// One write per 4 KiB page of p[0..n).
@span(p, n) @pre(n < XO_MAXB) fn xb_touch(p: u64, n: u64) -> u64 {
    let i = 0;
    while i + 8 <= n && i < XO_MAXB fuel XO_MAXB {
        xb_w64(p, n, i, i);
        i = i + 4096;
    }
    return 0;
}

fn xb_fault_line(kind: u64, kn: u64, ns100: u64, note: u64) -> u64 {
    xb_ps(xb_s_head, 16);
    xb_ps(xb_s_fault, 8);
    xb_ps(xb_k_kind, 8);
    xb_ps(kind, kn);
    xb_ps(xb_s_lang, 16);
    xb_kfx(xb_k_ns, 8, ns100);
    if note == 1 {
        xb_ps(xb_k_nopop, 16);
    }
    put(10);
    flush();
    return 0;
}

fn xb_fault() -> u64 {
    let mb = xb_num(2, 256);
    if mb < 2 || mb > 65536 {
        return xb_halt();
    }
    let n = mb * 1048576;
    let pages = n / 4096;
    // shared, 4 KiB pages: first touch, then again
    let a = xo_map(n, 0);
    let t0 = xo_now();
    xb_touch(a, n);
    let t1 = xo_now();
    xb_touch(a, n);
    let t2 = xo_now();
    xb_fault_line(xb_s_touch, 16, xb_per(wsub(t1, t0), pages), 0);
    xb_fault_line(xb_s_retouch, 16, xb_per(wsub(t2, t1), pages), 0);
    xo_unmap(a, n, xo_got);
    // shared, prefaulted by MADV_POPULATE_WRITE, then touched
    let b = xo_map(n, 0);
    t0 = xo_now();
    let ok = xo_populate(b, n);
    t1 = xo_now();
    xb_touch(b, n);
    t2 = xo_now();
    xb_fault_line(xb_s_pop, 16, xb_per(wsub(t1, t0), pages), 1 - (ok & 1));
    xb_fault_line(xb_s_poptouch, 16, xb_per(wsub(t2, t1), pages), 0);
    xo_unmap(b, n, xo_got);
    // private, 4 KiB pages: first touch
    let c = xo_map(n, XO_PRIV | XO_NOTHP);
    t0 = xo_now();
    xb_touch(c, n);
    t1 = xo_now();
    xb_fault_line(xb_s_priv, 16, xb_per(wsub(t1, t0), pages), 0);
    xo_unmap(c, n, xo_got);
    // hugetlb, when reserved: populate one, first-touch another
    let d = xo_map(n, XO_HUGETLB);
    if xo_got == XoGot.HugeTlb {
        t0 = xo_now();
        xo_populate(d, n);
        t1 = xo_now();
        xb_fault_line(xb_s_hpop, 16, xb_per(wsub(t1, t0), pages), 0);
    }
    xo_unmap(d, n, xo_got);
    let e = xo_map(n, XO_HUGETLB);
    if xo_got == XoGot.HugeTlb {
        t0 = xo_now();
        xb_touch(e, n);
        t1 = xo_now();
        xb_fault_line(xb_s_htouch, 16, xb_per(wsub(t1, t0), pages), 0);
    }
    xo_unmap(e, n, xo_got);
    return 0;
}

fn main() -> u64 {
    let c = 0;
    if argc() > 1 && xb_argv(1) > 1 {
        c = xb_arg[0] * 256 + xb_arg[1];
    }
    if argc() > 1 && xb_arg[0] == 'q' {
        xv_main();
    } else if c == 'p' * 256 + 'r' {
        xb_probe();
    } else if c == 'b' * 256 + 'a' && xb_arg[2] == 'l' {
        xb_bal();
    } else if c == 'b' * 256 + 'a' {
        xb_bar();
    } else if c == 'r' * 256 + 'i' {
        xb_ring();
    } else if c == 'f' * 256 + 'a' {
        xb_fault();
    } else {
        return xb_halt();
    }
    flush();
    return 0;
}
