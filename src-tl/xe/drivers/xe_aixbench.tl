// xe_aixbench.tl: the account index's lookup cost (src-tl/xe/xe_aix.tl)
// on the bench box; scripts/engine/xe_mem.sh "aix" runs it.
//
//   xe_aixbench ACCTS PAGES LOOKUPS HOT MODE SEED
//
// ACCTS random addresses inserted (in batches) into an index of the next
// power of two >= 2 x ACCTS cells, in xe_mem's plan: PAGES 1 hugetlb (falls
// back to THP; got= says which), 0 plain shared pages. Then LOOKUPS present
// addresses, drawn uniformly over the first HOT accounts (0: all), looked
// up: MODE 0 one at a time (xai_find), 1 in batches of 256 (xai_find_many:
// homes hashed once, home lines prefetched 8 ahead), 2 none (the bench's own
// per-lookup work: drawing and copying the addresses, for instruction
// counts by difference). Prints one line:
//   xe_aix bench accts= pages= got= mode= hot= lookups= ns_lookup= slow= bad=

const XB_MAXA = 16777216;         // accounts at most
const XB_MAXQ = 16777216;         // lookups at most
const XB_HALT = 84;

var xb_arg: [u8; 64];
var xb_rng: u64;
var xb_out: [u8; 2048];           // XAI_BO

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

@total fn xb_next() -> u64 {
    xb_rng = wadd(xb_rng, 0x9e3779b97f4a7c15);
    return xai_mix(xb_rng);
}

var xb_words: [u8; 128] = "xe_aix bench accts=| pages=| got=| mode=| hot=| lookups=| ns_lookup=| slow=| bad=|";

@total fn xb_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 128 && w < k fuel 128 {
        if xb_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 128 && xb_words[i] != '|' fuel 128 {
        put(xb_words[i]);
        i = i + 1;
    }
    return 0;
}

// x / 100 with two decimals
@total fn xb_put2(x: u64) -> u64 {
    put_num(x / 100);
    put('.');
    let f = x % 100;
    if f < 10 {
        put('0');
    }
    put_num(f);
    return 0;
}

// Address i of the n at p (20 bytes each).
@trusted("p maps 20 * n bytes (the caller's xo_map of that size) and i < n is checked, so the 20 bytes at p + 20 i are mapped; halts otherwise") @span(return, 20) fn xb_ad(p: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        exit(XB_HALT);
    }
    return p + 20 * i;
}

// The XAI_B addresses from i on (i + XAI_B <= n checked).
@trusted("p maps 20 * n bytes (the caller's xo_map) and i + XAI_B <= n is checked, so XAI_BA bytes from p + 20 i are mapped; halts otherwise") @span(return, XAI_BA) fn xb_batch(p: u64, n: u64, i: u64) -> u64 {
    if i + XAI_B > n {
        exit(XB_HALT);
    }
    return p + 20 * i;
}

fn main() -> u64 {
    let na = xb_num(1, 1000000);
    let pages = xb_num(2, 1);
    let nq = xb_num(3, 4194304);
    let hot = xb_num(4, 0);
    let mode = xb_num(5, 1);
    xb_rng = xb_num(6, 1);
    if na < XAI_B || na > XB_MAXA || nq < XAI_B || nq > XB_MAXQ || mode > 2 || hot > na {
        return 2;
    }
    if hot == 0 {
        hot = na;
    }
    nq = nq / XAI_B * XAI_B;
    let cap = 16;
    let k = 0;
    while k < 22 fuel 22 {
        if cap < 2 * na && cap <= 33554432 {
            cap = cap * 2;
        }
        k = k + 1;
    }
    if xai_plan(cap) != 0 {
        return 3;
    }
    let opt = XO_POP;
    if pages == 1 {
        opt = opt | XO_HUGETLB;
    }
    if xm_open(opt) != 0 || xai_init(na, xb_next()) != 0 {
        return 3;
    }
    // the accounts, inserted in batches
    let ab = 20 * na;
    let as = xo_map(ab, XO_PRIV | XO_POP);
    let i = 0;
    while i < na && i < XB_MAXA fuel XB_MAXA {
        let p = xb_ad(as, na, i);
        store64(p, xb_next());
        store64(p + 8, xb_next());
        store64(p + 12, xb_next());
        i = i + 1;
    }
    let bad = 0;
    i = 0;
    while i + XAI_B <= na && i < XB_MAXA fuel XB_MAXA {
        bad = wadd(bad, xai_insert_many(xb_batch(as, na, i), XAI_B, bufaddr(xb_out)));
        i = i + XAI_B;
    }
    while i < na && i < XB_MAXA fuel XB_MAXA {
        if xai_put(xb_ad(as, na, i)) == XAI_NONE {
            bad = wadd(bad, 1);
        }
        i = i + 1;
    }
    // the lookups: copies of present addresses, so a batch is contiguous
    let qb = 20 * nq;
    let qs = xo_map(qb, XO_PRIV | XO_POP);
    i = 0;
    while i < nq && i < XB_MAXQ fuel XB_MAXQ {
        let src = xb_ad(as, na, xb_next() % hot);
        let dst = xb_ad(qs, nq, i);
        store64(dst, load64(src));
        store64(dst + 8, load64(src + 8));
        store64(dst + 12, load64(src + 12));
        i = i + 1;
    }
    let s0 = xai_slow_count();
    let sink = 0;
    let t0 = xo_now();
    i = 0;
    if mode == 1 {
        while i + XAI_B <= nq && i < XB_MAXQ fuel XB_MAXQ {
            xai_find_many(xb_batch(qs, nq, i), XAI_B, bufaddr(xb_out));
            sink = wadd(sink, load64(bufaddr(xb_out) + 8 * 255));
            i = i + XAI_B;
        }
    } else if mode == 0 {
        while i < nq && i < XB_MAXQ fuel XB_MAXQ {
            sink = wadd(sink, xai_find(xb_ad(qs, nq, i)));
            i = i + 1;
        }
    }
    let ns = wsub(xo_now(), t0);
    // every lookup answered (a spot check over the last batch)
    let j = 0;
    while j < XAI_B fuel XAI_B {
        if mode == 1 && load64(bufaddr(xb_out) + 8 * j) >= XAI_SLOW {
            bad = wadd(bad, 1);
        }
        j = j + 1;
    }
    xb_word(0); put_num(na);
    xb_word(1); put_num(pages);
    xb_word(2); put_num(xm_got);
    xb_word(3); put_num(mode);
    xb_word(4); put_num(hot);
    xb_word(5); put_num(nq);
    xb_word(6); xb_put2(wmul(ns, 100) / nq);
    xb_word(7); put_num(wsub(xai_slow_count(), s0));
    xb_word(8); put_num(bad);
    put(' '); put('s'); put('='); put_num(sink & 7);
    put(10);
    flush();
    return 0;
}
