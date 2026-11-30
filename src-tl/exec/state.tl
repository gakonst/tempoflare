// tl-exec state.tl: world state with a journal (abi.tl's state contract).
// Accounts are dense indices into global arrays; addresses and balances are
// WORDs in the arena. An account slot exists for every address the EVM ever
// looked at (so warm marks have a home); sx_live says whether the account
// exists in the state. Storage and transient storage are open-addressing
// hash tables over arena entries keyed by (account, key). Every change made
// while a transaction runs goes through a journaled setter; a snapshot is
// the journal length and jr_revert(snap) undoes back to it.

@deterministic;

const SX_MAXA = 65536;
const SX_AMASK = 131071;
const SX_MAXS = 524288;
const SX_SMASK = 1048575;
const SX_SE = 192;          // storage entry: acct, key, cur, orig, warm, hslot, masked, hidden cur, hidden orig
const SX_MAXT = 2097152;    // 120M gas of warm TSTOREs (100 each) fits
const SX_TMASK = 4194303;
const SX_TE = 80;           // transient entry: acct, key, val, hslot
const SX_JMAX = 4194304;
// 256 MiB in wasm's static memory (tl0c/parse.tl TL_WASM)
const SX_HEAP = 1073741824 - TL_WASM * (1073741824 - 268435456); // state heap: code bytes (touched on use); a 30M-gas tx loads at most
                            // 30M / 2400 accounts of 24576 bytes (307 MB) on top of tp_cache_bound's half
const SX_K1 = 0x9E3779B97F4A7C15;
const SX_K2 = 0xC2B2AE3D27D4EB4F;
const SX_K3 = 0x165667B19E3779F9;

enum JrKind {
    Bal = 1,
    Nonce,
    Code,
    Sto,
    Tsto,
    Warma,
    Warms,
    Live,
    Dead,
    Touch,
    Refund,
    Cmask,
    Cc,             // TIP-1108 config commitment (tempo.tl tp_cc_set): b = old registration, w = old 32 bytes
    Log = 64,       // a journaled log (exec/logs.tl): a = its index
}

var sx_inited: u64;
@range(140737488355328) var sx_addr: u64;
@range(140737488355328) var sx_bal: u64;
@range(140737488355328) var sx_ahash: u64;
var sx_aslot: [u64; SX_MAXA];
@cell(nonce) var sx_nonce: [Nonce; SX_MAXA];
var sx_code: [u64; SX_MAXA];
var sx_clen: [u64; SX_MAXA];
@range(1) var sx_live: [u8; SX_MAXA];
var sx_warm: [u8; SX_MAXA];
var sx_new: [u8; SX_MAXA];
var sx_dead: [u8; SX_MAXA];
var sx_touch: [u8; SX_MAXA];
var sx_cmask: [u8; SX_MAXA];  // created over pre-existing storage this tx (sx_mask_created)
var sx_gone: [u8; SX_MAXA];   // deleted by sx_tx_end and not yet written back (node_adapter)
@range(65536) priv var sx_n: u64;      // the cache's sizes: acct_count, sto_count (cachescan)
@range(140737488355328) var sx_sto: u64;
@range(140737488355328) var sx_shash: u64;
@range(524288) priv var sx_sn: u64;
@range(140737488355328) var sx_ts: u64;
@range(140737488355328) var sx_thash: u64;
@range(2097152) var sx_tn: u64;
@range(140737488355328) var sx_heap: u64;
@range(SX_HEAP) var sx_htop: u64;
@range(140737488355328) var sx_zero: u64;
var jr_k: [u8; SX_JMAX];
var jr_a: [u64; SX_JMAX];
var jr_b: [u64; SX_JMAX];
@range(140737488355328) var jr_w: u64;
@range(4194304) var jr_n: u64;
var sx_refund: u64;
var sx_gen: u64;           // bumped by sx_reset: code addresses are stable within one
// Per-transaction dirty lists (node builds: node_adapter na_init calls
// sx_dl_on). Every change a transaction makes goes through jr_push, which
// lists the account or storage entry it names once per list (marks hold
// the list's serial); sx_tx_begin, sx_tx_end and tempo.tl tp_write_back
// then visit only those instead of every account and slot the block's
// cache holds, which made a block's cost grow with the square of its
// transactions. sx_nl lists the accounts loaded since the last write-back
// (written back once, as the full scan did). A CREATE over existing
// storage (JrKind.Cmask) masks entries without journaling each: it lists the
// account and each entry it masks (sx_mask_created, and sx_sfind_s for
// one loaded later). sx_dfull (the first transaction after sx_dl_on) makes
// the next boundaries scan everything, as do builds without sx_dl_on.
var sx_lists: u64;
var sx_dfull: u64;
var sx_dser: u64;
var sx_dla: u64;
var sx_dlam: u64;
@range(65536) var sx_dln: u64;
var sx_dle: u64;
var sx_dlem: u64;
@range(524288) var sx_dlen: u64;
var sx_nl: u64;
var sx_nlm: u64;
@range(65536) var sx_nln: u64;
var sx_nser: u64;
// The per-account storage index: account i's cached storage entries are a
// chain from sx_shead[i] through sx_snext (index + 1, 0 ends it). Entries
// are only ever appended (sx_slookup, the one place an entry gets its
// account) and only ever dropped all at once (sx_reset), so each new entry
// is pushed on its account's chain where it is made and the chains empty
// where the table empties: a chain holds exactly its account's entries,
// newest first (entry indices strictly falling along it). Both arrays are
// private to this file, so nothing else can break that; every chain walk
// checks each link (sx_snx: an entry of another account, or one not below
// the last, halts with 95) and sx_sidx_check walks the whole table at
// doubling sizes (sx_sidx_due). A CREATE's mask, a revert's unmask, a
// selfdestruct and the EIP-7610 check visit only the account's chain
// instead of every cached entry (a CREATE cost O(cache): quadratic in a
// block's creates).
priv var sx_shead: [u64; SX_MAXA];
priv var sx_snext: [u64; SX_MAXS];
priv var sx_sidx_at: u64;     // sx_sn at which sx_sidx_due next checks the whole index
// 1 + the highest account sx_slookup chained an entry to since sx_reset
// (which zeroes every head below it): sx_shead[i] is 0 for i >= sx_shmax,
// since the push and the reset are the heads' only writes, so
// sx_sidx_check walks the heads below it only.
@range(65536) priv var sx_shmax: u64;
// The tables' generation (tl0c/gens.tl, docs/HILLCLIMB.md "Implemented:
// gens"): an account's slot and a storage entry's index, once made, stay
// what lookups find until sx_reset drops them all. Only sx_reset (the
// ender, which bumps sx_gen), sx_init (which makes the tables), sx_slot and
// sx_slookup (which add accounts and entries, never moving one) and helpers
// only they call write the account and entry indexes and their hash tables
// (151); sx_sto's rows are read by Sx's pure lookups (their account and key
// fields are written only by sx_slookup, as it makes the entry). An SxEnt
// is an entry index of a generation: one read past a call that may reach
// sx_reset is 154, one kept outside a @cache(Sx) 155.
gen Sx ends by sx_reset counter sx_gen grows by sx_init, sx_slot, sx_slookup protects sx_n, sx_sn, sx_shead, sx_snext, sx_shmax, sx_aslot, sx_ahash, sx_shash, sx_addr, sx_ah_set, sx_sh_set reads sx_sto;
unit SxEnt@Sx;

fn sx_init() -> u64 {
    if sx_inited == 1 {
        return 0;
    }
    sx_inited = 1;
    sx_addr = rt_alloc(32 * SX_MAXA);
    sx_bal = rt_alloc(32 * SX_MAXA);
    sx_ahash = rt_alloc(8 * (SX_AMASK + 1));
    sx_sto = rt_alloc(SX_SE * SX_MAXS);
    sx_shash = rt_alloc(8 * (SX_SMASK + 1));
    sx_ts = rt_alloc(SX_TE * SX_MAXT);
    sx_thash = rt_alloc(8 * (SX_TMASK + 1));
    jr_w = rt_alloc(32 * SX_JMAX);
    sx_heap = rt_alloc(SX_HEAP);
    sx_htop = 0;
    sx_zero = rt_alloc(32);
    return 0;
}

fn sx_dl_on() -> u64 {
    if sx_lists == 1 {
        return 0;
    }
    sx_dla = rt_alloc(8 * SX_MAXA);
    sx_dlam = rt_alloc(8 * SX_MAXA);
    sx_dle = rt_alloc(8 * SX_MAXS);
    sx_dlem = rt_alloc(8 * SX_MAXS);
    sx_nl = rt_alloc(8 * SX_MAXA);
    sx_nlm = rt_alloc(8 * SX_MAXA);
    sx_dser = 1;
    sx_nser = 1;
    sx_dln = 0;
    sx_dlen = 0;
    sx_nln = 0;
    sx_dfull = 1;
    sx_lists = 1;
    return 0;
}

// The lists' words: the account lists (sx_dla, sx_dlam, sx_nl, sx_nlm)
// hold SX_MAXA words, the entry lists (sx_dle, sx_dlem) SX_MAXS; callers pass
// the list and its length n.
@trusted("raw load: p is one of the lists and n its length (SX_MAXA words for the account lists, SX_MAXS for the entry lists)") @pre(i < n) fn sx_lw(p: u64, n: u64, i: u64) -> u64 {
    return load64(p + 8 * i);
}
@trusted("raw store: p is one of the lists and n its length (SX_MAXA words for the account lists, SX_MAXS for the entry lists)") @pre(i < n) fn sx_lw_set(p: u64, n: u64, i: u64, v: u64) -> u64 {
    store64(p + 8 * i, v);
    return 0;
}

// Each account and entry is listed once per serial, so a list never
// passes its table's size.
@halts("unreviewed") fn sx_dl_acct(i: u64) -> u64 {
    let n = sx_dln;
    if i >= SX_MAXA || n >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    if sx_lw(sx_dlam, SX_MAXA, i) != sx_dser {
        sx_lw_set(sx_dlam, SX_MAXA, i, sx_dser);
        sx_lw_set(sx_dla, SX_MAXA, n, i);
        sx_dln = n + 1;
    }
    return 0;
}

@halts("unreviewed") fn sx_dl_ent(e: u64) -> u64 {
    let n = sx_dlen;
    if e >= SX_MAXS || n >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    if sx_lw(sx_dlem, SX_MAXS, e) != sx_dser {
        sx_lw_set(sx_dlem, SX_MAXS, e, sx_dser);
        sx_lw_set(sx_dle, SX_MAXS, n, e);
        sx_dlen = n + 1;
    }
    return 0;
}

@total fn sx_dl_clear() -> u64 {
    sx_dser = wadd(sx_dser, 1);
    sx_dln = 0;
    sx_dlen = 0;
    sx_dfull = 0;
    return 0;
}

@halts("unreviewed") fn sx_nl_add(i: u64) -> u64 {
    let n = sx_nln;
    if i >= SX_MAXA || n >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    if sx_lw(sx_nlm, SX_MAXA, i) != sx_nser {
        sx_lw_set(sx_nlm, SX_MAXA, i, sx_nser);
        sx_lw_set(sx_nl, SX_MAXA, n, i);
        sx_nln = n + 1;
    }
    return 0;
}

@total fn sx_nl_clear() -> u64 {
    sx_nser = wadd(sx_nser, 1);
    sx_nln = 0;
    return 0;
}

// In-place heapsort of n u64 at p (ascending).
// In-place heapsort of n u64 at p (ascending), through span.tl's bounded
// accessors: every index is proven below n.
@span(p, n * 8) @pre(s < n) fn sx_sift(p: u64, s: u64, n: u64) -> u64 {
    let r = s;
    let d = 0;
    while d < 64 fuel 64 {
        d = d + 1;
        if r >= 4611686018427387903 {
            return 0;
        }
        let c = 2 * r + 1;
        if c >= n {
            return 0;
        }
        let c1 = c + 1;
        if c1 < n {
            if span_ld64(p, n, c1) > span_ld64(p, n, c) {
                c = c1;
            }
        }
        if r >= n || c >= n {
            return 0;
        }
        let a = span_ld64(p, n, r);
        let b = span_ld64(p, n, c);
        if a >= b {
            return 0;
        }
        span_st64(p, n, r, b);
        span_st64(p, n, c, a);
        r = c;
    }
    return 0;
}

// Up to SX_ISORT u64 (the per-tx write lists) sort by insertion, faster
// than the heap on so few.
const SX_ISORT = 24;

// Past SX_RSORT words below 2^20 (account and entry indices: the block's
// write-back lists) two 10-bit counting passes through a scratch copy
// replace the heap.
const SX_RSORT = 128;
var sx_rs_tmp: u64;      // 1048576 words
var sx_rs_cnt: u64;      // 1024 words

// The scratch and counts, on first use or at startup (node/handler.tl
// hd_static_init): arena blocks, untouched until a sort runs.
fn sx_rs_init() -> u64 {
    if sx_rs_tmp == 0 {
        sx_rs_tmp = rt_alloc(8 * 1048576);
        sx_rs_cnt = rt_alloc(8 * 1024);
    }
    return 0;
}

@trusted("sx_rs_init allocates the 8388608-byte scratch and 8192-byte counts once (their only assignments), then passes them with the 8n-byte span p as nb = 8n <= 8388608") @span(p, n * 8) fn sx_rsort(p: u64, n: u64) -> u64 {
    if n > 1048576 {
        rt_fatal(95); return 0;
    }
    let nb = n * 8;
    sx_rs_init();
    if sx_rs_pass(p, sx_rs_tmp, sx_rs_cnt, nb, 0) != 0 {
        return 0;
    }
    sx_rs_pass(sx_rs_tmp, p, sx_rs_cnt, nb, 10);
    return 1;
}

// One stable counting pass of the nb/8 words at src into dst on the 10-bit
// digit at sh; the counts hold byte offsets, and each word's is below nb.
// Returns 1, with dst untouched, when a word is 2^20 or more (more than two
// 10-bit digits), else 0.
@span(src, nb, dst, nb, cnt, 8192) @pre(nb <= 8388608 && sh <= 10) fn sx_rs_pass(src: u64, dst: u64, cnt: u64, nb: u64, sh: u64) -> u64 {
    let d = 0;
    while d < 1024 fuel 1024 {
        store64(cnt + 8 * d, 0);
        d = d + 1;
    }
    let o = 0;
    while o < nb fuel 1048576 {
        if nb - o < 8 {
            break;
        }
        let w = load64(src + o);
        if w >= 1048576 {
            return 1;
        }
        let k = (w >> sh) & 1023;
        store64(cnt + 8 * k, wadd(load64(cnt + 8 * k), 8));
        o = o + 8;
    }
    let t = 0;
    d = 0;
    while d < 1024 fuel 1024 {
        let c = load64(cnt + 8 * d);
        store64(cnt + 8 * d, t);
        t = wadd(t, c);
        d = d + 1;
    }
    o = 0;
    while o < nb fuel 1048576 {
        if nb - o < 8 {
            break;
        }
        let v = load64(src + o);
        let k = (v >> sh) & 1023;
        let at = load64(cnt + 8 * k);
        if at >= nb || nb - at < 8 {
            rt_fatal(95); return 0;
        }
        store64(dst + at, v);
        store64(cnt + 8 * k, at + 8);
        o = o + 8;
    }
    return 0;
}

@span(p, n * 8) fn sx_sort(p: u64, n: u64) -> u64 {
    if n < 2 {
        return 0;
    }
    if n > 1048576 {
        rt_fatal(95); return 0;
    }
    if n > SX_RSORT && sx_rsort(p, n) == 1 {
        return 0;
    }
    if n <= SX_ISORT {
        let i = 1;
        while i < n fuel SX_ISORT {
            let x = span_ld64(p, n, i);
            // the larger ones below i move up one; x lands at j
            let j = i;
            let s = 0;
            while s < i && j > 0 fuel SX_ISORT {
                let q = j - 1;
                if q >= n || j >= n {
                    break;
                }
                let y = span_ld64(p, n, q);
                if y <= x {
                    break;
                }
                span_st64(p, n, j, y);
                j = q;
                s = s + 1;
            }
            if j < n {
                span_st64(p, n, j, x);
            }
            i = i + 1;
        }
        return 0;
    }
    let h = n / 2;
    let k = 0;
    while k < h fuel 1048576 {
        let q = h - k;      // h - 1 down to 0, below n
        k = k + 1;
        if q >= 1 {
            let r = q - 1;
            if r < n {
                sx_sift(p, r, n);
            }
        }
    }
    k = 1;
    while k < n fuel 1048576 {
        let e = n - k;      // n - 1 down to 1
        k = k + 1;
        if e < n {
            if e > 0 && e < n {
                let t = span_ld64(p, n, 0);
                span_st64(p, n, 0, span_ld64(p, n, e));
                span_st64(p, n, e, t);
                sx_sift(p, 0, e);
            }
        }
    }
    return 0;
}

// 4-limb helpers on raw arena words (copies and zeroes are word.tl's w_copy and w_zero, compares its w_eq).
@trusted("raw limb access: its word arguments are 32-byte cells") fn sx_wset64(d: u64, v: u64) -> u64 {
    store64(d, v);
    return 0;
}

@total fn sx_mix(x: u64) -> u64 {
    let h = wmul(x ^ (x >> 31), SX_K1);
    h = wmul(h ^ (h >> 29), SX_K2);
    return h ^ (h >> 32);
}

// 1 when the cache holds over half of any table (accounts, storage
// entries, code heap): tempo.tl tp_cache_bound drops it between txs.
@total fn sx_over_half() -> u64 {
    return sx_n > SX_MAXA / 2 || sx_sn > SX_MAXS / 2 || sx_htop > SX_HEAP / 2;
}

@span(return, SX_HEAP) fn sx_heapb() -> u64 {
    if sx_heap == 0 { rt_fatal(97); return 0; }
    return sx_heap;
}

// Bytes on the state heap (code); reset by sx_reset.
@span(return, n) fn sx_halloc(n: u64) -> u64 {
    let t = sx_htop;
    let room = SX_HEAP - t;
    if n > room {
        rt_fatal(97);                // halts
    }
    let m = (n + 7) / 8 * 8;
    if m > room {
        rt_fatal(97);
    }
    let a = mem_sl(sx_heapb(), SX_HEAP, t, n);
    sx_htop = SX_HEAP - (room - m);
    return a;
}

@trusted("passes its n-byte destination and source") fn sx_bytes_copy(d: u64, s: u64, n: u64) -> u64 {
    return ex_copy_s(d, s, n);
}

// ---- accounts ----

@trusted("raw limb access: its word arguments are 32-byte cells") fn sx_ahash_of(w: u64) -> u64 {
    return sx_mix(load64(w) ^ wmul(load64(w + 8), SX_K3) ^ wmul(load64(w + 16), SX_K2)) & SX_AMASK;
}

@total @pre(i < SX_MAXA) fn sx_aeq(i: u64, w: u64) -> u64 {
    return w_eq(sx_addr + 32 * i, w);
}

// Raw slots and entry fields of the state tables. sx_init allocates
// sx_ahash, sx_shash and sx_thash with mask + 1 words and sx_sto / sx_ts
// with SX_MAXS / SX_MAXT entries, so an index the @pre bounds stays inside
// its table; every caller is checked.
@trusted("raw load: sx_ahash holds SX_AMASK + 1 words") @pre(h <= SX_AMASK) fn sx_ah(h: u64) -> u64 {
    return load64(sx_ahash + 8 * h);
}
@trusted("raw store: sx_ahash holds SX_AMASK + 1 words") @pre(h <= SX_AMASK) fn sx_ah_set(h: u64, v: u64) -> u64 {
    store64(sx_ahash + 8 * h, v);
    return 0;
}
@trusted("raw load: sx_shash holds SX_SMASK + 1 words") @pre(h <= SX_SMASK) fn sx_sh(h: u64) -> u64 {
    return load64(sx_shash + 8 * h);
}
@trusted("raw store: sx_shash holds SX_SMASK + 1 words") @pre(h <= SX_SMASK) fn sx_sh_set(h: u64, v: u64) -> u64 {
    store64(sx_shash + 8 * h, v);
    return 0;
}
@trusted("raw load: sx_thash holds SX_TMASK + 1 words") @pre(h <= SX_TMASK) fn sx_th(h: u64) -> u64 {
    return load64(sx_thash + 8 * h);
}
@trusted("raw store: sx_thash holds SX_TMASK + 1 words") @pre(h <= SX_TMASK) fn sx_th_set(h: u64, v: u64) -> u64 {
    store64(sx_thash + 8 * h, v);
    return 0;
}
@trusted("raw load: sx_sto holds SX_MAXS entries of SX_SE bytes") @pre(e < SX_MAXS && f < 24) fn sx_ef(e: u64, f: u64) -> u64 {
    return load64(sx_sto + SX_SE * e + 8 * f);
}
@trusted("raw store: sx_sto holds SX_MAXS entries of SX_SE bytes") @pre(e < SX_MAXS && f < 24) fn sx_ef_set(e: u64, f: u64, v: u64) -> u64 {
    store64(sx_sto + SX_SE * e + 8 * f, v);
    return 0;
}
@trusted("raw load: sx_ts holds SX_MAXT entries of SX_TE bytes") @pre(e < SX_MAXT && f < 10) fn sx_tf(e: u64, f: u64) -> u64 {
    return load64(sx_ts + SX_TE * e + 8 * f);
}
@trusted("raw store: sx_ts holds SX_MAXT entries of SX_TE bytes") @pre(e < SX_MAXT && f < 10) fn sx_tf_set(e: u64, f: u64, v: u64) -> u64 {
    store64(sx_ts + SX_TE * e + 8 * f, v);
    return 0;
}

// A probe walks at most SX_MAXP cells and then continues in sx_p_far (an
// @event: counted in sx_n_far, outside @insns budgets). The address,
// storage and transient tables are kept at most half full, so a probe this
// long is a clustering, not a cost.
const SX_MAXP = 1024;
var sx_n_far: u64;               // probes continued past SX_MAXP cells

// A probe past SX_MAXP cells continues here from h0 + p0 to the end of its
// table (t: 0 the addresses, k the address; 1 storage, 2 transient, account
// i and key k), returning the key's cell or the empty cell where it goes.
@event("probe overflow: counted, not budgeted") @halts("unreviewed") fn sx_p_far(t: u64, i: u64, k: u64, h0: u64, p0: u64) -> u64 {
    sx_n_far = wadd(sx_n_far, 1);
    let p = p0;
    if t == 0 {
        while p <= SX_AMASK fuel 131072 {
            let h = (h0 + p) & SX_AMASK;
            let e = sx_ah(h);
            if e == 0 {
                return h;
            }
            if e > SX_MAXA {
                rt_fatal(96); return 0;
            }
            if sx_aeq(e - 1, k) {
                return h;
            }
            p = p + 1;
        }
        rt_fatal(96);
        return 0;
    }
    if t == 1 {
        while p <= SX_SMASK fuel 1048576 {
            let h = (h0 + p) & SX_SMASK;
            let e = sx_sh(h);
            if e == 0 {
                return h;
            }
            if e > SX_MAXS {
                rt_fatal(95); return 0;
            }
            if sx_ef(e - 1, 0) == i && w_eq((sx_sto + SX_SE * (e - 1)) + 8, k) {
                return h;
            }
            p = p + 1;
        }
        rt_fatal(95);
        return 0;
    }
    while p <= SX_TMASK fuel 4194304 {
        let h = (h0 + p) & SX_TMASK;
        let e = sx_th(h);
        if e == 0 {
            return h;
        }
        if e > SX_MAXT {
            rt_fatal(95); return 0;
        }
        if sx_tf(e - 1, 0) == i && w_eq((sx_ts + SX_TE * (e - 1)) + 8, k) {
            return h;
        }
        p = p + 1;
    }
    rt_fatal(95);
    return 0;
}

// The far probes since the last take (the validator's P line's far=).
@total fn sx_far_take() -> u64 {
    let v = sx_n_far;
    sx_n_far = 0;
    return v;
}

// A new slot for address w at its empty cell h (sx_slot's miss).
@unspecced("zeroes sx_nonce[i] of a new account slot: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @halts("unreviewed") @pre(h <= SX_AMASK) fn sx_anew(w: u64, h: u64) -> u64 {
    let i = sx_n;
    if i >= SX_MAXA {
        rt_fatal(96); return 0;
    }
    sx_n = i + 1;
    w_copy(sx_addr + 32 * i, w);
    w_zero(sx_bal + 32 * i);
    sx_nonce[i] = 0;
    sx_code[i] = 0;
    sx_clen[i] = 0;
    sx_live[i] = 0;
    sx_warm[i] = 0;
    sx_new[i] = 0;
    sx_dead[i] = 0;
    sx_touch[i] = 0;
    sx_gone[i] = 0;
    sx_cmask[i] = 0;
    sx_aslot[i] = h;
    sx_ah_set(h, i + 1);
    if sx_lists == 1 {
        sx_nl_add(i);
    }
    tp_miss_acct(i);         // tempo.tl: lazy load from the node state (off in state tests)
    return i;
}

// A new storage entry for (account i, key k) at its empty cell h (sx_slookup's miss).
@halts("unreviewed") @pre(h <= SX_SMASK) fn sx_snew(i: u64, k: u64, h: u64) -> u64 {
    let n = sx_sn;
    if n >= SX_MAXS || i >= SX_MAXA {
        rt_fatal(95); return 0;
    }
    sx_sn = n + 1;
    let a = (sx_sto + SX_SE * n);
    sx_ef_set(n, 0, i);
    sx_snext[n] = sx_shead[i];
    sx_shead[i] = n + 1;
    if i >= sx_shmax {
        sx_shmax = i + 1;
    }
    w_copy(a + 8, k);
    w_zero(a + 40);
    w_zero(a + 72);
    sx_ef_set(n, 13, 0);
    sx_ef_set(n, 14, h);
    sx_ef_set(n, 15, 0);
    sx_sh_set(h, n + 1);
    return SX_NEW + n;
}

// A new transient entry for (account i, key k) at its empty cell h (sx_tfind's miss).
@halts("unreviewed") @pre(h <= SX_TMASK) fn sx_tnew(i: u64, k: u64, h: u64) -> u64 {
    let n = sx_tn;
    if n >= SX_MAXT {
        rt_fatal(95); return 0;
    }
    sx_tn = n + 1;
    let a = (sx_ts + SX_TE * n);
    sx_tf_set(n, 0, i);
    w_copy(a + 8, k);
    w_zero(a + 40);
    sx_tf_set(n, 9, h);
    sx_th_set(h, n + 1);
    return n + 1;
}

// index + 1 of the slot for address w, or 0 when it never had one.
@insns(28748)
@halts("unreviewed") fn sx_lookup(w: u64) -> u64 {
    let h0 = sx_ahash_of(w) & SX_AMASK;
    let p = 0;
    while p < SX_MAXP fuel SX_MAXP {
        let h = (h0 + p) & SX_AMASK;
        let e = sx_ah(h);
        if e == 0 {
            return 0;
        }
        if e > SX_MAXA {
            rt_fatal(96); return 0;
        }
        if sx_aeq(e - 1, w) {
            return e;
        }
        p = p + 1;
    }
    let e = sx_ah(sx_p_far(0, 0, w, h0, p) & SX_AMASK);
    if e > SX_MAXA {
        rt_fatal(96); return 0;
    }
    return e;
}

// The slot for address w, allocated (not live) when new.
@halts("unreviewed") fn sx_slot(w: u64) -> u64 {
    let h0 = sx_ahash_of(w) & SX_AMASK;
    let p = 0;
    while p < SX_MAXP fuel SX_MAXP {
        let h = (h0 + p) & SX_AMASK;
        let e = sx_ah(h);
        if e == 0 {
            return sx_anew(w, h);
        }
        if e > SX_MAXA {
            rt_fatal(96); return 0;
        }
        if sx_aeq(e - 1, w) {
            tp_hit_acct(e - 1);      // tempo.tl: retry a failed soft load
            return e - 1;
        }
        p = p + 1;
    }
    let h = sx_p_far(0, 0, w, h0, p) & SX_AMASK;
    let e = sx_ah(h);
    if e == 0 {
        return sx_anew(w, h);
    }
    if e > SX_MAXA {
        rt_fatal(96); return 0;
    }
    tp_hit_acct(e - 1);      // tempo.tl: retry a failed soft load
    return e - 1;
}

@total fn acct_find(w: u64) -> u64 {
    let e = sx_lookup(w);
    if e != 0 && e <= SX_MAXA && sx_live[e - 1] == 1 {
        return e;
    }
    return 0;
}

@halts("unreviewed") fn acct_get(w: u64) -> u64 {
    let i = sx_slot(w);
    if i >= SX_MAXA {
        rt_fatal(96); return 0;
    }
    sx_live[i] = 1;
    return i;
}

@span(return, 32 * SX_MAXA) fn sx_addrp() -> u64 {
    if sx_addr == 0 { rt_fatal(99); return 0; }
    return sx_addr;
}

@span(return, 32 * SX_MAXA) fn sx_balp() -> u64 {
    if sx_bal == 0 { rt_fatal(99); return 0; }
    return sx_bal;
}

@total @pre(i < SX_MAXA) @span(return, 32) fn acct_addr(i: u64) -> u64 {
    return sx_addrp() + 32 * i;
}

@total @pre(i < SX_MAXA) @span(return, 32) fn acct_balance(i: u64) -> u64 {
    return sx_balp() + 32 * i;
}

@total @pre(i < SX_MAXA) @ensures(result == sx_nonce[i] && sx_nonce[i] == old(sx_nonce[i])) @modifies() fn acct_nonce(i: u64) -> Nonce {
    return sx_nonce[i];
}

@cell(nonce, sx_nonce) @total @pre(i < SX_MAXA) @ensures(sx_nonce[i] == n && result == 0) @modifies(sx_nonce) fn acct_set_nonce(i: u64, n: Nonce) -> u64 {
    sx_nonce[i] = n;
    return 0;
}

@total @span(buf, n) @pre(i < SX_MAXA) fn acct_set_code(i: u64, buf: u64, n: u64) -> u64 {
    let a = sx_halloc(n);
    sx_bytes_copy(a, buf, n);
    sx_code[i] = a;
    sx_clen[i] = n;
    return 0;
}

@total @pre(i < SX_MAXA) fn acct_code(i: u64) -> u64 {
    return sx_code[i];
}

@total @pre(i < SX_MAXA) fn acct_code_len(i: u64) -> Len {
    return sx_clen[i];
}

// The cache's sizes (#214: tp_write_back rewrote every cached account after
// each transaction, 15% of a block). sx_n and sx_sn are private to this
// file; elsewhere a visit of every cached account or storage entry bounds
// its loop by acct_count or sto_count, which are @effect(cachescan): only a
// @grant(cachescan) function reaches them (docs/ARCHITECTURE.md, the
// cachescan row of the effects table): block-level work (the state root,
// dumps, zone snapshots and roots), tracing, test drivers, and on the
// per-transaction path only the write-back's fallback for a transaction
// whose dirty lists are off or overflowed. A per-transaction path that
// visits the whole cache again is error 90.
@effect(cachescan) @total fn acct_count() -> u64 {
    return sx_n;
}

@effect(cachescan) @total fn sto_count() -> u64 {
    return sx_sn;
}

// Whether i is a slot the cache handed out (a check, not a visit).
@total fn acct_known(i: u64) -> u64 {
    return i < sx_n;
}

@total @pre(i < SX_MAXA) fn acct_live(i: u64) -> u64 {
    return sx_live[i];
}

// 1 when sx_tx_end deleted account i (selfdestruct, EIP-161) since the last
// acct_clear_gone(i): the node adapter destroys it in the node state.
@total @pre(i < SX_MAXA) fn acct_gone(i: u64) -> u64 {
    return sx_gone[i];
}

@total @pre(i < SX_MAXA) fn acct_clear_gone(i: u64) -> u64 {
    sx_gone[i] = 0;
    return 0;
}

// EIP-161 empty (or absent).
@total @pre(i < SX_MAXA) fn sx_empty(i: u64) -> u64 {
    return sx_nonce[i] == 0 && sx_clen[i] == 0 && w_is_zero(sx_bal + 32 * i);
}

// ---- storage (t = 0) and transient storage (t = 1) ----

@trusted("raw limb access: its word arguments are 32-byte cells") fn sx_shash_of(i: u64, k: u64) -> u64 {
    return sx_mix(load64(k) ^ wmul(load64(k + 8), SX_K1) ^ wmul(load64(k + 16), SX_K2) ^ wmul(load64(k + 24), SX_K3) ^ wmul(i + 1, 0x2545F4914F6CDD1D));
}

// Entry index + 1 of (acct i, key k) in table t; with create, made (zero) when absent.
// The storage (t = 0) or transient (t = 1) entry for (account i, key k):
// index + 1, or 0 when absent and create is 0.
@effect(rawstate) fn sx_sfind(t: u64, i: u64, k: u64, create: u64) -> u64 {
    if t == 1 {
        return sx_tfind(i, k, create);
    }
    return sx_sfind_s(i, k, create);
}

// Hooks out of state.tl: the node's lazy loads (tempo.tl) and the state
// trace (trace.tl) are not checked yet, so checked code reaches them only
// through these @trusted forwarders.
@total fn sx_h_miss_slot(e: u64) -> u64 {
    return tp_miss_slot(e);
}

@total fn sx_h_hit_slot(e: u64) -> u64 {
    return tp_hit_slot(e);
}

@total fn sx_h_tr_pre() -> u64 {
    return tr_state_pre();
}

@total fn sx_h_tr_post() -> u64 {
    return tr_state_post();
}

// sx_slookup's flag on an entry it just made (index + 1 is below it).
const SX_NEW = 4294967296;

@effect(rawstate) fn sx_sfind_s(i: u64, k: u64, create: u64) -> u64 {
    let r = sx_slookup(i, k, create);
    if r == 0 {
        return 0;
    }
    if r >= SX_NEW {
        let n = r - SX_NEW;
        if n >= SX_MAXS {
            rt_fatal(95); return 0;
        }
        sx_h_miss_slot(n);   // tempo.tl: lazy load from the node state
        if i < SX_MAXA && sx_cmask[i] == 1 {
            sx_mask_ent(n);
            if sx_lists == 1 {
                sx_dl_ent(n);
            }
        }
        return n + 1;
    }
    sx_h_hit_slot(r - 1);     // tempo.tl: retry a failed soft load
    return r;
}

// The storage entry for (account i, key k) without the node hooks: index + 1
// when present, SX_NEW + index for one made just now (zeroed, not loaded),
// 0 when absent and create is 0. A node state read (the SPF's state_sload)
// looks entries up here, so the lazy load never re-enters itself.
@insns(41227)
fn sx_slookup(i: u64, k: u64, create: u64) -> u64 {
    let h0 = sx_shash_of(i, k) & SX_SMASK;
    let p = 0;
    while p < SX_MAXP fuel SX_MAXP {
        let h = (h0 + p) & SX_SMASK;
        let e = sx_sh(h);
        if e == 0 {
            if create == 0 {
                return 0;
            }
            return sx_snew(i, k, h);
        }
        if e > SX_MAXS {
            rt_fatal(95); return 0;
        }
        if sx_ef(e - 1, 0) == i && w_eq((sx_sto + SX_SE * (e - 1)) + 8, k) {
            return e;
        }
        p = p + 1;
    }
    let h = sx_p_far(1, i, k, h0, p) & SX_SMASK;
    let e = sx_sh(h);
    if e == 0 {
        if create == 0 {
            return 0;
        }
        return sx_snew(i, k, h);
    }
    if e > SX_MAXS {
        rt_fatal(95); return 0;
    }
    return e;
}

@insns(41162)
@halts("unreviewed") fn sx_tfind(i: u64, k: u64, create: u64) -> u64 {
    let h0 = sx_shash_of(i, k) & SX_TMASK;
    let p = 0;
    while p < SX_MAXP fuel SX_MAXP {
        let h = (h0 + p) & SX_TMASK;
        let e = sx_th(h);
        if e == 0 {
            if create == 0 {
                return 0;
            }
            return sx_tnew(i, k, h);
        }
        if e > SX_MAXT {
            rt_fatal(95); return 0;
        }
        if sx_tf(e - 1, 0) == i && w_eq((sx_ts + SX_TE * (e - 1)) + 8, k) {
            return e;
        }
        p = p + 1;
    }
    let h = sx_p_far(2, i, k, h0, p) & SX_TMASK;
    let e = sx_th(h);
    if e == 0 {
        if create == 0 {
            return 0;
        }
        return sx_tnew(i, k, h);
    }
    if e > SX_MAXT {
        rt_fatal(95); return 0;
    }
    return e;
}

@total @pre(e < SX_MAXS) fn sx_ent(e: u64) -> u64 {
    return sx_sto + SX_SE * e;
}

@total @pre(e < SX_MAXT) fn sx_tent(e: u64) -> u64 {
    return sx_ts + SX_TE * e;
}

// The first link of account i's storage chain (index + 1, 0: none).
@total @pre(i < SX_MAXA) fn sx_shd(i: u64) -> u64 {
    return sx_shead[i];
}

// The link after entry e1 - 1 on account i's chain, checked: e1 names an
// entry of i below sx_sn, and the next link is below e1 (so a walk ends).
@halts("unreviewed") fn sx_snx(i: u64, e1: u64) -> u64 {
    if e1 == 0 || e1 > sx_sn || e1 > SX_MAXS {
        rt_fatal(95); return 0;
    }
    if sx_ef(e1 - 1, 0) != i {
        rt_fatal(95); return 0;
    }
    let x = sx_snext[e1 - 1];
    if x >= e1 {
        rt_fatal(95); return 0;
    }
    return x;
}

// The whole index against the table: every chain's links hold its own
// account's entries, strictly falling, and the chains together hold
// sx_sn entries, so each entry is on its account's chain exactly once.
// 1 when it holds.
@effect(cachescan) @total fn sx_sidx_check() -> u64 {
    let tot = 0;
    let i = 0;
    while i < sx_shmax && i < SX_MAXA fuel SX_MAXA {   // the heads past sx_shmax are 0
        let e1 = sx_shead[i];
        let last = SX_MAXS + 1;
        let c1 = 0;
        while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
            if e1 > sx_sn || e1 > SX_MAXS || e1 >= last {
                return 0;
            }
            if sx_ef(e1 - 1, 0) != i {
                return 0;
            }
            if tot < SX_MAXS {
                tot = tot + 1;
            }
            last = e1;
            e1 = sx_snext[e1 - 1];
            c1 = c1 + 1;
        }
        if e1 != 0 {
            return 0;
        }
        i = i + 1;
    }
    return tot == sx_sn;
}

// sx_sidx_check each time the table has doubled since the last check (and
// from 64 entries after a reset): amortized O(1) per entry made. Halts
// with 95 when the index is broken.
@grant(cachescan) @halts("unreviewed") fn sx_sidx_due() -> u64 {
    if sx_sn < sx_sidx_at {
        return 0;
    }
    if sx_sidx_check() == 0 {
        rt_fatal(95); return 0;
    }
    if sx_sn < 32 {
        sx_sidx_at = 64;
    } else {
        sx_sidx_at = 2 * sx_sn;
    }
    return 0;
}

@effect(rawstate) fn sto_set(i: u64, k: u64, v: u64) -> u64 {
    let e1 = sx_sfind(0, i, k, 1);
    if e1 == 0 || e1 > SX_MAXS {
        rt_fatal(95); return 0;
    }
    let a = (sx_sto + SX_SE * (e1 - 1));
    w_copy(a + 40, v);
    w_copy(a + 72, v);
    return 0;
}

@effect(rawstate) fn sto_get(i: u64, k: u64, out: u64) -> u64 {
    let e = sx_sfind(0, i, k, 0);
    if e == 0 {
        w_zero(out);
        return 0;
    }
    if e > SX_MAXS {
        rt_fatal(95); return 0;
    }
    w_copy(out, (sx_sto + SX_SE * (e - 1)) + 40);
    return 0;
}

@halts("unreviewed") fn sto_count_nonzero(i: u64) -> u64 {
    if i >= SX_MAXA {
        return 0;
    }
    let c = 0;
    let e1 = sx_shd(i);
    let c1 = 0;
    while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
        if e1 > SX_MAXS {
            rt_fatal(95); return 0;
        }
        if w_is_zero((sx_sto + SX_SE * (e1 - 1)) + 40) == 0 {
            if c < SX_MAXS {
                c = c + 1;
            }
        }
        e1 = sx_snx(i, e1);
        c1 = c1 + 1;
    }
    return c;
}

// The k-th non-zero slot of account i in entry order (oldest first): the
// chain is newest first, so it is the (count - 1 - k)-th on the chain.
@halts("unreviewed") fn sto_slot(i: u64, k: u64, key_out: u64, val_out: u64) -> u64 {
    let n = sto_count_nonzero(i);
    if k >= n {
        return 0;
    }
    if i >= SX_MAXA {
        return 0;
    }
    let want = wsub(n, wadd(k, 1));     // k < n
    let c = 0;
    let e1 = sx_shd(i);
    let c1 = 0;
    while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
        if e1 > SX_MAXS {
            rt_fatal(95); return 0;
        }
        let a = (sx_sto + SX_SE * (e1 - 1));
        if w_is_zero(a + 40) == 0 {
            if c == want {
                w_copy(key_out, a + 8);
                w_copy(val_out, a + 40);
                return 1;
            }
            if c < SX_MAXS {
                c = c + 1;
            }
        }
        e1 = sx_snx(i, e1);
        c1 = c1 + 1;
    }
    return 0;
}

// Any non-zero storage (EIP-7610 collision). Cached slots first (i's
// chain); with tp_miss on, slots never loaded live in the node state
// (tempo.tl).
@halts("unreviewed") fn sx_has_storage(i: u64) -> u64 {
    if i >= SX_MAXA {
        rt_fatal(95); return 0;
    }
    let e1 = sx_shd(i);
    let c1 = 0;
    while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
        if e1 > SX_MAXS {
            rt_fatal(95); return 0;
        }
        if w_is_zero((sx_sto + SX_SE * (e1 - 1)) + 40) == 0 {
            return 1;
        }
        e1 = sx_snx(i, e1);
        c1 = c1 + 1;
    }
    return tp_miss_has_storage(i);
}

@total fn sx_tclear() -> u64 {
    let e = 0;
    let en = sx_tn;
    while e < en fuel SX_MAXT {
        sx_th_set(sx_tf(e, 9) & SX_TMASK, 0);
        e = e + 1;
    }
    sx_tn = 0;
    return 0;
}

@total fn sx_reset() -> u64 {
    let i = 0;
    let n = sx_n;
    while i < n fuel SX_MAXA {
        sx_ah_set(sx_aslot[i] & SX_AMASK, 0);
        i = i + 1;
    }
    sx_n = 0;
    let e = 0;
    let en = sx_sn;
    while e < en fuel SX_MAXS {
        sx_sh_set(sx_ef(e, 14) & SX_SMASK, 0);
        let ai = sx_ef(e, 0);
        if ai < SX_MAXA {
            sx_shead[ai] = 0;
        }
        e = e + 1;
    }
    // every head sx_slookup set, whatever its entries say
    let hm = sx_shmax;
    let hi = 0;
    while hi < hm && hi < SX_MAXA fuel SX_MAXA {
        sx_shead[hi] = 0;
        hi = hi + 1;
    }
    sx_shmax = 0;
    sx_sn = 0;
    sx_sidx_at = 64;
    sx_tclear();
    sx_htop = 0;
    jr_n = 0;
    sx_refund = 0;
    sx_gen = wadd(sx_gen, 1);
    if sx_lists == 1 {
        sx_dl_clear();
        sx_nl_clear();
    }
    return 0;
}

// ---- journal ----

@ensures(jr_n == old(jr_n) + 1 when result != 0)
@ensures(jr_n >= 1 when result != 0) @modifies(jr_k, jr_a, jr_b, jr_n, sx_dln, sx_dlen) @halts("unreviewed") @pre(k <= 255) fn jr_push(k: JrKind, a: u64, b: u64) -> u64 {
    let j = jr_n;
    if j >= SX_JMAX {
        rt_fatal(94); return 0;
    }
    jr_k[j] = k;
    jr_a[j] = a;
    jr_b[j] = b;
    jr_n = j + 1;
    if sx_lists == 1 {
        if k == JrKind.Sto || k == JrKind.Warms {
            sx_dl_ent(a);
        } else if k != JrKind.Tsto && k != JrKind.Refund {
            sx_dl_acct(a);
        }
    }
    return jr_w + 32 * j;
}

@unspecced("restores journaled sx_nonce[a] entries in a loop: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @ensures(result == 0) @modifies(jr_n, sx_nonce, sx_code, sx_clen, sx_warm, sx_live, sx_new, sx_dead, sx_touch, sx_refund, sx_cmask, tp_cc, tp_reg) @halts("unreviewed") fn jr_revert(snap: u64) -> u64 {
    let c = 0;
    while c < SX_JMAX fuel SX_JMAX {
        let j = jr_n;
        if j <= snap {
            return 0;
        }
        j = j - 1;
        jr_n = j;
        let k = JrKind(jr_k[j]);
        let a = jr_a[j];
        let b = jr_b[j];
        let w = jr_w + 32 * j;
        if k == JrKind.Bal {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            w_copy(sx_bal + 32 * a, w);
        } else if k == JrKind.Nonce {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            sx_nonce[a] = b;
        } else if k == JrKind.Code {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            sx_code[a] = b;
            sx_clen[a] = w_low64(w);
        } else if k == JrKind.Sto {
            if a >= SX_MAXS {
                rt_fatal(94); return 0;
            }
            w_copy((sx_sto + SX_SE * a) + 40, w);
        } else if k == JrKind.Tsto {
            if a >= SX_MAXT {
                rt_fatal(94); return 0;
            }
            w_copy((sx_ts + SX_TE * a) + 40, w);
        } else if k == JrKind.Warma {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            sx_warm[a] = 0;
        } else if k == JrKind.Warms {
            if a >= SX_MAXS {
                rt_fatal(94); return 0;
            }
            sx_ef_set(a, 13, 0);
        } else if k == JrKind.Live {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            sx_live[a] = b & 1;
            sx_new[a] = (b >> 1) & 1;
        } else if k == JrKind.Dead {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            sx_dead[a] = 0;
        } else if k == JrKind.Touch {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            sx_touch[a] = 0;
        } else if k == JrKind.Refund {
            sx_refund = b;
        } else if k == JrKind.Cmask {
            if a >= SX_MAXA {
                rt_fatal(94); return 0;
            }
            sx_unmask(a, 0);
        } else if k == JrKind.Cc {
            tp_cc_undo(a, b, w);
        }
        c = c + 1;
    }
    return 0;
}

// ---- journaled setters (used while a transaction runs) ----

@unspecced("the balance is the heap word at sx_bal + 32 i, which no  term names") @cell(balance) @total @pre(i < SX_MAXA) fn sx_set_bal(i: u64, w: u64) -> u64 {
    let jw = jr_push(JrKind.Bal, i, 0);
    w_copy(jw, sx_bal + 32 * i);
    w_copy(sx_bal + 32 * i, w);
    return 0;
}

@cell(nonce, sx_nonce) @total @pre(i < SX_MAXA) @ensures(sx_nonce[i] == n && result == 0) fn sx_set_nonce(i: u64, n: Nonce) -> u64 {
    jr_push(JrKind.Nonce, i, sx_nonce[i]);
    sx_nonce[i] = n;
    return 0;
}

@total @span(a, n) @pre(i < SX_MAXA) fn sx_set_code(i: u64, a: u64, n: u64) -> u64 {
    let jw = jr_push(JrKind.Code, i, sx_code[i]);
    sx_wset64(jw, sx_clen[i]);
    sx_code[i] = a;
    sx_clen[i] = n;
    return 0;
}

@total @pre(e < SX_MAXS) fn sx_sto_write(e: u64, w: u64) -> u64 {
    let a = (sx_sto + SX_SE * e) + 40;
    let jw = jr_push(JrKind.Sto, e, 0);
    w_copy(jw, a);
    w_copy(a, w);
    return 0;
}

@total @pre(e < SX_MAXT) fn sx_t_write(e: u64, w: u64) -> u64 {
    let a = (sx_ts + SX_TE * e) + 40;
    let jw = jr_push(JrKind.Tsto, e, 0);
    w_copy(jw, a);
    w_copy(a, w);
    return 0;
}

// Marks account i warm; returns 1 when it was cold.
@total @pre(i < SX_MAXA) fn sx_warm_acct(i: u64) -> u64 {
    if sx_warm[i] == 1 {
        return 0;
    }
    jr_push(JrKind.Warma, i, 0);
    sx_warm[i] = 1;
    return 1;
}

@total @pre(e < SX_MAXS) fn sx_warm_slot(e: u64) -> u64 {
    if sx_ef(e, 13) == 1 {
        return 0;
    }
    jr_push(JrKind.Warms, e, 0);
    sx_ef_set(e, 13, 1);
    return 1;
}

@total @pre(i < SX_MAXA) fn sx_make_live(i: u64) -> u64 {
    if sx_live[i] == 1 {
        return 0;
    }
    jr_push(JrKind.Live, i, sx_live[i] | (sx_new[i] << 1));
    sx_live[i] = 1;
    return 0;
}

// Created in this transaction (EIP-6780).
@total @pre(i < SX_MAXA) fn sx_mark_new(i: u64) -> u64 {
    jr_push(JrKind.Live, i, sx_live[i] | (sx_new[i] << 1));
    sx_live[i] = 1;
    sx_new[i] = 1;
    return 0;
}

// Storage of an account created over pre-existing storage (Tempo forks:
// no EIP-7610 storage collision). Tempo's EVM (evm2) reads such an account's
// storage as empty for the rest of the transaction (current and original
// zero) and commits only the slots whose value then differs from zero
// (revm CacheAccount::newly_created keeps the database's other slots; a
// self-destruct wipes them all). Each slot's prior values are kept at
// +128/+160 with the mark at +120; slots loaded later are masked as they
// load (sx_sfind).
@total @pre(e < SX_MAXS) fn sx_mask_ent(e: u64) -> u64 {
    let a = (sx_sto + SX_SE * e);
    sx_ef_set(e, 15, 1);
    w_copy(a + 128, a + 40);
    w_copy(a + 160, a + 72);
    w_zero(a + 40);
    w_zero(a + 72);
    return 0;
}

// The mask's entries go on the dirty entry list (JrKind.Cmask lists the
// account), so the transaction's boundaries and write-back still visit
// only its lists.
@halts("unreviewed") @pre(i < SX_MAXA) fn sx_mask_created(i: u64) -> u64 {
    if sx_cmask[i] == 1 {
        return 0;
    }
    jr_push(JrKind.Cmask, i, 0);
    sx_cmask[i] = 1;
    let e1 = sx_shd(i);
    let c1 = 0;
    while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
        if e1 > SX_MAXS {
            rt_fatal(95); return 0;
        }
        let e = e1 - 1;
        if sx_ef(e, 15) == 0 {
            sx_mask_ent(e);
            if sx_lists == 1 {
                sx_dl_ent(e);
            }
        }
        e1 = sx_snx(i, e1);
        c1 = c1 + 1;
    }
    return 0;
}

// Ends account i's mask. keep = 0 (journal revert): every slot gets its prior
// values back. keep = 1 (end of the transaction): a slot the transaction left
// at zero gets its prior value back (it was never committed), one it left
// non-zero keeps it; originals return to the prior ones either way, so a
// node write-back sees what changed.
@halts("unreviewed") @pre(i < SX_MAXA) fn sx_unmask(i: u64, keep: u64) -> u64 {
    sx_cmask[i] = 0;
    let e1 = sx_shd(i);
    let c1 = 0;
    while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
        if e1 > SX_MAXS {
            rt_fatal(95); return 0;
        }
        let e = e1 - 1;
        let a = (sx_sto + SX_SE * e);
        if sx_ef(e, 15) == 1 {
            sx_ef_set(e, 15, 0);
            if keep == 0 || w_is_zero(a + 40) {
                w_copy(a + 40, a + 128);
            }
            w_copy(a + 72, a + 160);
        }
        e1 = sx_snx(i, e1);
        c1 = c1 + 1;
    }
    return 0;
}

@total @pre(i < SX_MAXA) fn sx_mark_dead(i: u64) -> u64 {
    if sx_dead[i] == 1 {
        return 0;
    }
    jr_push(JrKind.Dead, i, 0);
    sx_dead[i] = 1;
    return 0;
}

@total @pre(i < SX_MAXA) fn sx_touch_j(i: u64) -> u64 {
    if sx_touch[i] == 1 {
        return 0;
    }
    jr_push(JrKind.Touch, i, 0);
    sx_touch[i] = 1;
    return 0;
}

// sx_refund += d (two's complement, may go negative inside a transaction).
@total fn sx_refund_add(d: u64) -> u64 {
    jr_push(JrKind.Refund, 0, sx_refund);
    sx_refund = wadd(sx_refund, d);
    return 0;
}

@unspecced("zeroes sx_nonce[i] of a deleted account: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @halts("unreviewed") @pre(i < SX_MAXA) fn sx_delete(i: u64) -> u64 {
    sx_live[i] = 0;
    sx_gone[i] = 1;
    sx_nonce[i] = 0;
    sx_code[i] = 0;
    sx_clen[i] = 0;
    w_zero(sx_bal + 32 * i);
    let e1 = sx_shd(i);
    let c1 = 0;
    while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
        if e1 > SX_MAXS {
            rt_fatal(95); return 0;
        }
        let a = (sx_sto + SX_SE * (e1 - 1));
        w_zero(a + 40);
        w_zero(a + 72);
        e1 = sx_snx(i, e1);
        c1 = c1 + 1;
    }
    return 0;
}

// A destroyed created account's mask marks go (sx_tx_end).
@halts("unreviewed") @pre(i < SX_MAXA) fn sx_clear_marks(i: u64) -> u64 {
    let e1 = sx_shd(i);
    let c1 = 0;
    while e1 != 0 && c1 < SX_MAXS fuel SX_MAXS {
        if e1 > SX_MAXS {
            rt_fatal(95); return 0;
        }
        sx_ef_set(e1 - 1, 15, 0);
        e1 = sx_snx(i, e1);
        c1 = c1 + 1;
    }
    return 0;
}

// The end of a transaction's mask for account i: kept where it is still
// live, dropped (marks cleared) where the transaction destroyed it.
@total @pre(i < SX_MAXA) fn sx_end_mask(i: u64) -> u64 {
    if sx_cmask[i] == 1 {
        if sx_live[i] == 1 {
            sx_unmask(i, 1);
        } else {
            sx_cmask[i] = 0;
            sx_clear_marks(i);
        }
    }
    return 0;
}

@ensures(result == 0 && jr_n == 0 && sx_refund == 0)
@halts("unreviewed") fn sx_tx_begin() -> u64 {
    if sx_lists == 1 && sx_dfull == 0 {
        let q = 0;
        let dn = sx_dln;
        while q < dn fuel SX_MAXA {
            let x = sx_lw(sx_dla, SX_MAXA, q);
            if x >= SX_MAXA {
                rt_fatal(99); return 0;
            }
            sx_warm[x] = 0;
            sx_new[x] = 0;
            sx_dead[x] = 0;
            sx_touch[x] = 0;
            q = q + 1;
        }
        q = 0;
        let den = sx_dlen;
        while q < den fuel SX_MAXS {
            let d = sx_lw(sx_dle, SX_MAXS, q);
            if d >= SX_MAXS {
                rt_fatal(99); return 0;
            }
            let a = (sx_sto + SX_SE * d);
            w_copy(a + 72, a + 40);
            sx_ef_set(d, 13, 0);
            q = q + 1;
        }
        sx_dl_clear();
        sx_tclear();
        jr_n = 0;
        sx_refund = 0;
        return 0;
    }
    if sx_lists == 1 {
        sx_dl_clear();
    }
    let i = 0;
    let n = sx_n;
    while i < n fuel SX_MAXA {
        sx_warm[i] = 0;
        sx_new[i] = 0;
        sx_dead[i] = 0;
        sx_touch[i] = 0;
        i = i + 1;
    }
    let e = 0;
    let en = sx_sn;
    while e < en fuel SX_MAXS {
        let a = (sx_sto + SX_SE * e);
        w_copy(a + 72, a + 40);
        sx_ef_set(e, 13, 0);
        e = e + 1;
    }
    sx_tclear();
    jr_n = 0;
    sx_refund = 0;
    return 0;
}

// End of a transaction: self-destructed accounts and touched empty ones go.
@trusted("raw load of dirty-list entry q of the SX_MAXA cells sx_dl_on allocates") @pre(q < SX_MAXA) fn sx_dla_at(q: u64) -> u64 {
    return load64(sx_dla + 8 * q);
}

@ensures(result == 0 && jr_n == 0) fn sx_tx_end() -> u64 {
    if tr_on == 1 {
        sx_h_tr_pre();               // trace.tl
    }
    if sx_lists == 1 && sx_dfull == 0 {
        let q = 0;
        while q < sx_dln && q < SX_MAXA fuel SX_MAXA {
            let x = sx_dla_at(q);
            if x < SX_MAXA && sx_live[x] == 1 {
                if sx_dead[x] == 1 {
                    sx_delete(x);
                } else if sx_touch[x] == 1 && sx_empty(x) {
                    sx_delete(x);
                }
            }
            q = q + 1;
        }
        q = 0;
        while q < sx_dln && q < SX_MAXA fuel SX_MAXA {
            let x = sx_dla_at(q);
            if x < SX_MAXA {
                sx_end_mask(x);
            }
            q = q + 1;
        }
        sx_tclear();
        jr_n = 0;
        sx_sidx_due();
        if tr_on == 1 {
            sx_h_tr_post();
        }
        return 0;
    }
    let i = 0;
    let n = sx_n;
    while i < n fuel SX_MAXA {
        if sx_live[i] == 1 {
            if sx_dead[i] == 1 {
                sx_delete(i);
            } else if sx_touch[i] == 1 && sx_empty(i) {
                sx_delete(i);
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < n fuel SX_MAXA {
        sx_end_mask(i);
        i = i + 1;
    }
    sx_tclear();
    jr_n = 0;
    sx_sidx_due();
    if tr_on == 1 {
        sx_h_tr_post();
    }
    return 0;
}
unitless sx_ahash "the address of the account hash table (SX_AMASK + 1 bucket words of account indexes), not a hash";
unitless sx_shash "the address of the storage-entry hash table (SX_SMASK + 1 bucket words of entry indexes), not a hash";
unitless sx_thash "the address of the transient-storage hash table (SX_TMASK + 1 bucket words of entry indexes), not a hash";
unitless sx_ts "the address of the transient-storage entry table (SX_MAXT entries of SX_TE bytes), not a timestamp";
unitless acct_set_nonce "a setter whose result is always 0, not a nonce; its nonce parameter is a Nonce";
unitless sx_set_nonce "a setter whose result is always 0, not a nonce; its nonce parameter is a Nonce";
