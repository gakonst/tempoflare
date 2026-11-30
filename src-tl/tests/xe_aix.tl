// xe_aix's checks (src-tl/xe/xe_aix.tl), against a model: addresses
// inserted one at a time and in batches get indexes 0, 1, ... in order and
// keep them; every inserted address is found with its index, every other
// one is not; batched lookups equal single ones; a full index refuses new
// addresses and still finds old ones; a forked reader that attached finds
// every address with no page fault in its steady-state blocks. A third of
// the addresses share bytes 0..12 and another third bytes 8..20 (ground
// addresses): the keyed home keeps their probes short, so at the hot cap
// (32 cells) nothing reaches the stash. With a cap of 4 (the second
// argument) runs overflow into the stash on purpose: every lookup still
// answers its index, the hot path answering XAI_SLOW for exactly the
// stashed addresses.
//
//   xe_aix [seed] [cap]
// Prints one summary line; exit 0 iff no mismatch.

const XT_N = 30000;               // addresses in the model
const XT_IN = 20000;              // inserted one at a time; then 8,000 in batches
const XT_BIN = 28000;             // inserted in all; 28,000 .. 30,000 never
const XT_CAP = 65536;
const XT_AB = 600000;             // XT_N * 20

var xt_rng: u64;
var xt_bad: u64;
var xt_arg: [u8; 64];
var xt_out: [u8; 2048];           // XAI_BO
var xt_idx: [u64; 30000];         // the model: address u's index, XAI_NONE when not in

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte xt_arg; its length") fn xt_argv(i: u64) -> u64 {
    return argv(i, xt_arg, 0, 60);
}

fn xt_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = xt_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = xt_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@total fn xt_next() -> u64 {
    xt_rng = wadd(xt_rng, 0x9e3779b97f4a7c15);
    return xai_mix(xt_rng);
}

var xt_words: [u8; 128] = "xe_aix test accounts=| cap=| stashed=| slow=| child_bad=| ok=| FAIL |";

@total fn xt_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 128 && w < k fuel 128 {
        if xt_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 128 && xt_words[i] != '|' fuel 128 {
        put(xt_words[i]);
        i = i + 1;
    }
    return 0;
}

@total fn xt_fail(what: u64, a: u64, b: u64) -> u64 {
    if xt_bad < 10 {
        xt_word(6); put_num(what); put(' '); put_num(a); put(' '); put_num(b); put(10);
    }
    xt_bad = wadd(xt_bad, 1);
    return 0;
}

@trusted("raw syscall: wait4(pid, &st, 0, NULL) with its own 8-byte status word; the child's exit code (st >> 8 & 255), 255 when the wait fails") fn xt_wait(pid: u64) -> u64 {
    let st = rt_alloc(8);
    store64(st, 0);
    let r = syscall6(61, pid, st, 0, 0, 0, 0);
    if r != pid {
        return 255;
    }
    return (load64(st) >> 8) & 255;
}

// Address u of the model.
@span(as, XT_AB) @pre(u < XT_N) fn xt_ap(as: u64, u: u64) -> u64 {
    return as + 20 * u;
}

// The model's addresses: random, then a third sharing bytes 0..12, then a
// third sharing bytes 8..20 (each distinct in the bytes left).
@span(as, XT_AB) fn xt_fill(as: u64) -> u64 {
    let c0 = xt_next();
    let c1 = xt_next();
    let c2 = xt_next();
    let u = 0;
    while u < XT_N fuel XT_N {
        let p = as + 20 * u;
        if u % 3 == 0 {
            store64(p, xt_next());
            store64(p + 8, xt_next());
            store64(p + 12, xt_next());
        } else if u % 3 == 1 {
            store64(p, c0);
            store64(p + 8, c1);
            store64(p + 12, wadd(c1 >> 32, u << 32));
        } else {
            store64(p, wadd(c2, u));
            store64(p + 8, c1);
            store64(p + 12, c0);
        }
        u = u + 1;
    }
    return 0;
}

// Check every address against the model (both paths: xai_get).
@span(as, XT_AB) fn xt_check_all(as: u64, tag: u64) -> u64 {
    let u = 0;
    let bad = 0;
    while u < XT_N fuel XT_N {
        let k = xai_get(as + 20 * u);
        let want = xt_idx[u];
        if k != want {
            if tag != 0 {
                xt_fail(tag, u, k);
            }
            bad = wadd(bad, 1);
        }
        u = u + 1;
    }
    return bad;
}

// Address u went in with index k (XAI_NONE: refused): the model takes it,
// and k must be new (the next in order) or u's own.
@pre(u < XT_N) fn xt_took(u: u64, k: u64, tag: u64) -> u64 {
    if k == XAI_NONE || k == XAI_SLOW {
        xt_fail(tag, u, k);
        return 0;
    }
    if xt_idx[u] == XAI_NONE {
        xt_idx[u] = k;
    } else if xt_idx[u] != k {
        xt_fail(tag + 1, u, k);
    }
    return 0;
}

fn main() -> u64 {
    xt_rng = xt_num(1, 1);
    let cap = xt_num(2, 32);
    if cap < 1 || cap > XAI_PCAP {
        return 2;
    }
    let u = 0;
    while u < XT_N fuel XT_N {
        xt_idx[u] = XAI_NONE;
        u = u + 1;
    }
    if xai_plan(XT_CAP) != 0 {
        xt_fail(1, 0, 0);
    }
    if xai_plan(XT_CAP) == 0 {
        xt_fail(1, 1, 0);
    }
    if xm_open(XO_POP) != 0 {
        xt_fail(2, 0, 0);
    }
    if xai_init(XT_CAP, 7) == 0 {
        xt_fail(3, 0, 0);
    }
    if xai_init(XT_BIN, xt_next()) != 0 {
        xt_fail(3, 1, 0);
    }
    xai_test_cap(cap);
    let as = xo_map(XT_AB, XO_PRIV | XO_POP);
    xt_fill(as);
    // one at a time, twice each: the second put returns the same index
    u = 0;
    while u < XT_IN fuel XT_IN {
        let k = xai_put(as + 20 * u);
        if k != u {
            xt_fail(4, u, k);
        }
        xt_took(u, k, 20);
        if xai_put(as + 20 * u) != u {
            xt_fail(5, u, 0);
        }
        u = u + 1;
    }
    xt_check_all(as, 6);
    // batches: 8,000 more inserted (XAI_SLOW entries through the stash, in
    // order), then every address looked up in batches
    let b = XT_IN;
    while b < XT_BIN fuel XT_BIN {
        let n = XT_BIN - b;
        if n > XAI_B {
            n = XAI_B;
        }
        if b + XAI_B <= XT_N {
            if xai_insert_many(as + 20 * b, n, bufaddr(xt_out)) != 0 {
                xt_fail(7, b, 0);
            }
            let j = 0;
            while j < n fuel XAI_B {
                let k = load64(bufaddr(xt_out) + 8 * j);
                if k == XAI_SLOW {
                    k = xai_insert_slow(as + 20 * (b + j));
                }
                if b + j < XT_N {
                    xt_took(b + j, k, 22);
                }
                j = j + 1;
            }
        }
        b = b + XAI_B;
    }
    // 117 whole batches (29,952 addresses; check_all covers the rest)
    let q = 0;
    while q < 117 fuel 117 {
        let bq = q * XAI_B;
        if bq + XAI_B <= XT_N {
            xai_find_many(as + 20 * bq, XAI_B, bufaddr(xt_out));
            let j = 0;
            while j < XAI_B fuel XAI_B {
                let k = load64(bufaddr(xt_out) + 8 * j);
                if k == XAI_SLOW {
                    k = xai_find_slow(as + 20 * (bq + j));
                }
                if bq + j < XT_N {
                    if k != xt_idx[bq + j] {
                        xt_fail(9, bq + j, k);
                    }
                }
                j = j + 1;
            }
        }
        q = q + 1;
    }
    // full: a new address is refused, old ones still found
    if xai_count() != XT_BIN {
        xt_fail(10, xai_count(), 0);
    }
    if xai_put(as + 20 * (XT_N - 1)) != XAI_NONE {
        xt_fail(11, 0, 0);
    }
    if xai_put(as + 20 * 5) != xt_idx[5] {
        xt_fail(12, 0, 0);
    }
    xt_check_all(as, 13);
    // at the hot cap nothing reaches the stash (a hash the ground thirds
    // defeat would); with a short cap the stash is used, and the hot path
    // answers XAI_SLOW for exactly the stashed addresses
    let st = xai_over_count();
    if cap == XAI_PCAP && (st != 0 || xai_slow_count() != 0) {
        xt_fail(15, st, xai_slow_count());
    }
    if cap < 8 && st == 0 {
        xt_fail(16, 0, 0);
    }
    let ns = 0;
    u = 0;
    while u < XT_BIN fuel XT_BIN {
        if xai_find(as + 20 * u) == XAI_SLOW {
            ns = wadd(ns, 1);
            if xai_find_slow(as + 20 * u) != xt_idx[u] {
                xt_fail(17, u, 0);
            }
        }
        u = u + 1;
    }
    if ns != st {
        xt_fail(18, ns, st);
    }
    flush();
    // a forked reader that attached: every address, no steady-state fault
    let cb = 255;
    let pid = xo_fork();
    if pid == 0 {
        xm_attach(1 << XM_R_AIX);
        xm_fault_warm(1);
        let bad = 0;
        let r = 0;
        while r < 4 fuel 4 {
            xm_fault_begin();
            bad = wadd(bad, xt_check_all(as, 0));
            xm_fault_end();
            r = r + 1;
        }
        let code = 0;
        if bad != 0 {
            code = 1;
        }
        if xm_fault_bad() != 0 {
            code = code | 2;
        }
        xo_exit(code);
    }
    if pid < 18446744073709547520 {
        cb = xt_wait(pid);
    }
    if cb != 0 {
        xt_fail(14, cb, 0);
    }
    xt_word(0); put_num(xai_count());
    xt_word(1); put_num(cap);
    xt_word(2); put_num(st);
    xt_word(3); put_num(xai_slow_count());
    xt_word(4); put_num(cb);
    xt_word(5);
    if xt_bad == 0 {
        put('1');
    } else {
        put('0');
    }
    put(10);
    flush();
    if xt_bad != 0 {
        return 1;
    }
    return 0;
}
