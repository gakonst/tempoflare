// xe_par.tl: xe's sharded parallel kernel (X-M2). xe_par_block runs a block
// (n u32 refs into admission's pool slab of decoded records, XR, src-tl/xe/
// xe_rec.tl: the record at slab + XR_SZ * ref, as the kernel reads them,
// src-tl/xe/xe_kern.tl) on P shards of a pool forked once (src-tl/xe/
// xe_pool.tl), checking each transaction against the conservative
// conditions of docs/engine/xe_parallel.md; xe_ser_block is its serial
// twin, the kernel's own xe_batch over the same refs. Both run over the
// kernel's state (one shared mapping, XE_BYTES), never write a record, and
// give the same state and per-transaction results (status | gas << 8 in
// result cell j, XE_RES bytes, j the block position) whenever xe_par_block
// flags nothing; tests/xe_par checks that for P in 1, 2, 3, 8.
// Prefix xy_ (xp_ is xe_prop's and the kernel's XP_ part bits).
//
// Ownership. An account index belongs to one shard (idx % P, or contiguous
// ranges of [0, nacct): xy_owner); a replay hash to the shard whose range
// of seen cells holds its home cell (xy_howner: home * P / 2^23). Phases,
// each ended by a barrier of the pool (the leader L, shard 0, gathers every
// worker at the step, does its serial part, then releases it):
//   route  each shard reads its contiguous n/P slice of the block and sends
//          each position j to its sender's owner (lists below).
//   A      each shard runs its senders' transactions in block order, read
//          only on the state: static validity, the fee check on gl * max
//          fee and the transfer against the committed balance less the
//          sender's own earlier debits (its debit cell: credits are never
//          counted), the zero-balance rule on the sender, the nonce at
//          slot ptr + j against the committed seen and ring. A transaction
//          that passes gets its status and gas (its result cell), adds its debits to its debit cells and sends a credit (to the
//          recipient's owner), an insert of its hash and an eviction of the
//          ring slot's hash (to the hashes' owners). One that fails is
//          flagged, and its sender stops: none of its later transactions
//          runs, so every flag depends only on the block (not on P).
//   M      (merge check, still read only) each shard checks the credits it
//          got: the recipient's committed balance is above all of its own
//          debits (its own debit cell: the rule's other half), and committed plus
//          every credit stays below 2^128; and the nonce exclusions among
//          its hashes: a hash inserted twice, or evicted at j after an
//          insert at i < j (the later position is flagged).
//   L      takes the first flag over every shard, and the fee totals'
//          overflow. A flag ends the round: the state was not written (the
//          debit/credit cells are zeroed again before the round ends).
//   B1     each shard writes its touched balance cells once (committed less
//          its debits plus its credits), then evicts its hashes from seen.
//   B2     each shard writes the ring slot of each hash it owns and inserts
//          the hash into seen (every eviction is done before any insert, the
//          order the proof needs).
//   L      ring pointer, the fee manager's balance, collected fees and the
//          status counts, once per block.
// The seen table is open addressing over the whole table, so a shard only
// changes cells of its own range: an eviction or insert whose run (home to
// the first empty cell) reaches past its range end (or within xy_marg of
// it, a test knob) is deferred to L, which runs those alone after the
// phase's barrier.
//
// Debit/credit cells. Per token a column of XE_MAXA 32-byte cells beside
// the state (one shared mapping): D, the account's debits in the block so
// far, and C, its credits, both u128 and zero outside a block. Only the
// account's owner writes them, lists each cell it makes nonzero and zeroes
// it again in B1 (or at the end of a flagged round). Stopped senders sit in
// a small private map, touched only once a shard has flagged one.
//
// Flagged blocks (the protocol). xe_par_block returns 0 when it ran the
// block, else 1 + the index of the first flagged transaction, and then the
// committed state is exactly as before the call: phases route, A and M
// write no state (only private maps, the lists and the result cells,
// which then hold nothing meaningful; the debit/credit cells, zeroed
// before the round ends), so no undo or shadow copy is needed.
// The builder defers the flagged transaction; a verifier runs the block
// with xe_ser_block from the same committed state. Every transaction
// before the first flag passed phase A, and its phase A status and gas
// equal the serial run's (tests/xe_par checks it).
//
// Lists. Shard s writes its messages to shard d into its own arena (one
// per shard in one shared mapping, made before the fork) as a chain of
// 4 KiB chunks per (d, kind), and publishes the chains' heads in its arena
// header before the barrier; d reads them after it. Every word has one
// writer and the barrier orders the writes before the reads.
//
// Write set (ws != 0). Each shard emits the final value of each key it
// owns, once per block, into its own slice: XwKind.Bal (the kernel's entry) per
// balance cell it wrote, XwKind.Ring (ring slot, then the hash) per slot and
// XwKind.Seen (expiry, then the hash; 0 when evicted and not inserted again)
// per seen key; L appends xe_close's entries (the fee manager's balance,
// collected fees, ring pointer). xe_ser_block's slice is the kernel's own
// per-transaction write set. Keys become xe_st.tl kids where L interns them.
//
// Not here: cumulative gas per receipt (the block total only: L sums the
// shards'), logs and blooms (the kernel has none), the block gas limit
// (condition 5: the kernel checks each transaction's own limit; the builder
// checks the sum).

@deterministic;

const XY_PMAX = 16;
const XY_NMAX = 32768;            // transactions in a block, at most
const XY_NSMAX = 524288;          // records a slab, at most (admission's pool at its largest, xe_adm.tl XAD_PMAX)
const XY_ARB = 6291456;           // a shard's arena: header page, chunks, a slack page
const XY_HDRB = 4096;
const XY_CHB = 4096;              // a chunk: count, next chunk + 1, then entries
const XY_NCH = 1534;              // chunks an arena holds
const XY_SLB = 12582912;          // a write-set slice
const XY_SLWL = 12533760;         // XY_SLB - XE_WSB: the last offset a kernel batch starts at
const XY_SLEL = 12582848;         // XY_SLB - 64: the last offset of a 64-byte entry
const XY_FOREVER = 4611686018427387904;

// list kinds and their entry sizes
const XY_K_ROUTE = 0;             //  8: j
const XY_K_CRED = 1;              // 32: recipient | token << 32, j, amount lo, hi
const XY_K_INS = 2;               // 48: j, valid_before, the hash
const XY_K_EVI = 3;               // 48: j, 0, the evicted hash
const XY_K_DEF1 = 4;              //  8: a deferred seen op's message (to L), from B1
const XY_K_DEF2 = 5;              //  8: from B2

// arena header (shard s writes, L reads after a barrier)
const XY_H_FA = 1024;             // first phase A flag: j + 1, 0 none
const XY_H_FM = 1032;             // first merge flag: j + 1, 0 none
const XY_H_GAS = 1040;            // gas of its transactions
field XY_H_GAS: Gas;
const XY_H_DG = 1048;             // results digest (a sum over its transactions)
const XY_H_NOK = 1056;            // transactions that passed phase A
field XY_H_NOK: Len;
const XY_H_WSO = 1064;            // write-set bytes in its slice
field XY_H_WSO: Len;
const XY_H_NDEF = 1072;           // seen ops deferred to L
field XY_H_NDEF: Len;
const XY_H_FEE = 1088;            // + 16 t: fees charged in token t (u128)
const XY_H_FJ = 1152;             // + 8 t: first j + 1 paying in token t
const XY_H_RC = 1216;             // + 8 r: flags for reason r

// flag reasons
const XY_F_STATIC = 1;            // the kernel would not run it here (XeStat.Slow's cases)
const XY_F_INV = 2;               // invalid without state: price, gas, window
const XY_F_FEE = 3;               // the fee check fails on the lower bound
const XY_F_AMT = 4;               // the transfer exceeds the lower bound
const XY_F_ZSND = 5;              // the sender's bound reaches 0
const XY_F_REPLAY = 6;            // the committed seen[h] is live
const XY_F_RING = 7;              // the committed ring slot's hash is live
const XY_F_ZRCV = 8;              // the recipient's committed balance <= its debits
const XY_F_OVF = 9;               // committed plus the credits reaches 2^128
const XY_F_DUP = 10;              // the hash is inserted earlier in the block
const XY_F_EVINS = 11;            // the evicted hash is inserted earlier in the block
const XY_F_FEEOVF = 12;           // the fee manager's balance or collected fees overflow
const XY_NF = 16;

// write-set kinds beyond the kernel's: XwKind.Ring and XwKind.Seen (xe_kern.tl)

// debits and credits (shared, one writer per cell: the account's owner):
// per token a column of XE_MAXA 32-byte cells, D (u128) then C (u128),
// zero outside a block
const XY_DCOL = 67108864;         // XE_MAXA * 32
const XY_DCB = 268435456;         // XE_NTOK * XY_DCOL

// private memory (each process its own)
const XY_DT = 262144;             // debit map cells
const XY_DTM = 262143;
const XY_DE = 131072;             // stop map entries (key, flag, cell) and touched cells (keys)
const XY_NTC = 131072;            // nonce table cells: first hash word, message, j
const XY_NTM = 131071;
const XY_PV_DT = 0;
const XY_PV_DE = 2097152;
const XY_PV_NT = 10485760;
const XY_PV_JL = 14680064;        // this shard's positions, block order
const XY_PV_CL = 14942208;        // touched debit/credit cells: tok << 24 | idx
const XY_PV_NL = 15990784;        // nonce table cells in use
const XY_PV_WS = 16252928;        // the serial kernel's scratch write set
const XY_PVB = 16777216;
const XY_KSTOP = 4;               // a debit map key's token for a stopped sender

const XY_HALT = 89;

const XY_H_FLT = 1080;            // arena header: the shard's page faults in its last round

var xy_m: u64;                    // the kernel's state (XE_BYTES, shared)
var xy_reg: u64;                  // the arenas (xy_np * XY_ARB, shared)
var xy_wsr: u64;                  // the write-set slices (xy_np * XY_SLB, shared)
var xy_pv: u64;                   // private memory (XY_PVB)
var xy_dc: u64;                   // debits and credits (XY_DCB, shared)
@range(16) var xy_np: u64;
var xy_cpus: [u64; 16];
var xy_dgw: [u64; 4];             // the last block's digest words
var xy_t: [u64; 8];               // the leader's phase timestamps (TSC)
var xy_fr: [u64; 16];             // flags by reason, the last flagged block

// the round, from L's arguments: the slab (xy_ns records), the refs (xy_n
// u32), the result cells (xy_n, shared: the shards write them)
var xy_slab: u64;
var xy_ns: u64;
var xy_refs: u64;
var xy_res: u64;
@range(32768) var xy_n: u64;
@range(16) var xy_p: u64;
@range(15) var xy_me: u64;
var xy_mode: u64;
var xy_wsf: u64;
var xy_mut: u64;
var xy_nacct: u64;
var xy_marg: u64;
@range(2999999) var xy_ptr0: u64;
var xy_now: u64;

// this process's lists and maps
var xy_wc: [u64; 128];            // (d, kind): current chunk + 1
var xy_wn: [u64; 128];            //   entries in it
var xy_wh: [u64; 128];            //   first chunk + 1
@range(1534) var xy_nextc: u64;
@range(131072) var xy_ne: u64;
@range(131072) var xy_ncl: u64;
@range(32768) var xy_nnl: u64;
@range(32768) var xy_nj: u64;
@range(12582912) var xy_wso: u64;
var xy_fa: u64;                   // first phase A flag (j + 1)
var xy_nstop: u64;                // 1 once a sender of this shard stopped
var xy_novf: u64;                 // 1 once a credit sum overflowed
var xy_rc: [u64; 16];             // flags by reason
var xy_pfee: [u64; 8];            // fees per token (u128), this shard's transactions
var xy_pfj: [u64; 4];             // first position + 1 paying in each token
var xy_pgas: Gas;
var xy_pdg: u64;
var xy_pnok: u64;
var xy_fm: u64;                   // first merge flag (j + 1)

// knobs (set before xy_open; tests and the bench)
var xy_k_mode: u64;               // 0: idx % P, 1: contiguous ranges of [0, nacct)
var xy_k_nacct: u64;
var xy_k_marg: u64;               // seen-op deferral margin in cells (0 in production)
var xy_k_amask: u64;              // xe_mem regions a worker attaches (bit id; 0: every planned one)
var xy_wflt: u64;                 // the workers' page faults in the last xe_par_block
var xy_k_mut: u64;                // mutants: 1 no recipient zero rule, 2 inserts before evictions, 3 no sender zero rule

// ---- memory ----

@trusted("xy_m is 0 or an XE_BYTES-byte kernel state the leader named (xy_open, xy_use; a worker takes it from the round's arguments), each mapped shared by the leader's caller before the pool's fork; halts on 0") @span(return, XE_BYTES) fn xy_st() -> u64 {
    if xy_m == 0 {
        exit(XY_HALT);
    }
    return xy_m;
}

@trusted("xy_reg is 0 or the xy_np * XY_ARB-byte shared mapping xy_open made (its only assignment); s is checked below xy_np, so arena s lies inside it; halts on 0") @span(return, XY_ARB) fn xy_arena(s: u64) -> u64 {
    if xy_reg == 0 || s >= xy_np {
        exit(XY_HALT);
    }
    return xy_reg + XY_ARB * s;
}

@trusted("xy_wsr is 0 or the xy_np * XY_SLB-byte shared mapping xy_open made; s is checked below xy_np; halts on 0") @span(return, XY_SLB) fn xy_slice(s: u64) -> u64 {
    if xy_wsr == 0 || s >= xy_np {
        exit(XY_HALT);
    }
    return xy_wsr + XY_SLB * s;
}

@span(return, XY_PVB) fn xy_pvp() -> u64 {
    if xy_pv == 0 {
        exit(XY_HALT);
    }
    return xy_pv;
}

@span(return, XY_DCB) fn xy_dcp() -> u64 {
    if xy_dc == 0 {
        exit(XY_HALT);
    }
    return xy_dc;
}

// Ref j of the round's block (u32, little-endian).
@trusted("xe_par_block's and xe_ser_block's caller maps xy_n u32 refs at xy_refs; j is checked below xy_n, so its 4 bytes lie inside; halts on 0") fn xy_ref(j: u64) -> u64 {
    if xy_refs == 0 || j >= xy_n {
        exit(XY_HALT);
    }
    let a = xy_refs + 4 * j;
    return load8(a) | (load8(a + 1) << 8) | (load8(a + 2) << 16) | (load8(a + 3) << 24);
}

@trusted("the record (XR) of position j: the caller maps xy_ns records of XR_SZ bytes at xy_slab (admission's pool slab); its ref is checked below xy_ns; halts on 0") @span(return, XR_SZ) fn xy_rec(j: u64) -> u64 {
    let q = xy_ref(j);
    if xy_slab == 0 || q >= xy_ns {
        exit(XY_HALT);
    }
    return xy_slab + XR_SZ * q;
}

@trusted("result cell j: the caller maps xy_n cells of XE_RES bytes at xy_res, shared with the pool's workers (mapped before the fork); j is checked below xy_n; halts on 0") @span(return, XE_RES) fn xy_cell(j: u64) -> u64 {
    if xy_res == 0 || j >= xy_n {
        exit(XY_HALT);
    }
    return xy_res + XE_RES * j;
}


@span(return, 48) fn xy_ent(s: u64, c: u64, e: u64, esz: u64) -> u64 {
    if c >= XY_NCH || esz == 0 || esz > 48 || e > 512 || 16 + (e + 1) * esz > XY_CHB {
        exit(XY_HALT);
    }
    return xy_arena(s) + XY_HDRB + XY_CHB * c + 16 + e * esz;
}

@trusted("a message address taken from this round's lists (an entry of a chunk in an arena, kept in a table or a deferred list): checked to lie in the arenas with 48 bytes left, which every chunk entry has (a chunk or the slack page follows each chunk)") @span(return, 48) fn xy_msg(a: u64) -> u64 {
    if xy_reg == 0 || a < xy_reg + XY_HDRB || a > xy_reg + XY_ARB * xy_np - 48 {
        exit(XY_HALT);
    }
    return a;
}

@span(return, XE_WSB) fn xy_slw(s: u64, off: Off) -> u64 {
    if off > XY_SLWL {
        exit(XY_HALT);
    }
    return xy_slice(s) + off;
}

// Word w of arena s's header.
@total fn xy_hrd(s: u64, w: u64) -> u64 {
    if w > XY_HDRB - 8 {
        return 0;
    }
    return load64(xy_arena(s) + w);
}

@total fn xy_hwr(s: u64, w: u64, v: u64) -> u64 {
    if w > XY_HDRB - 8 {
        return 0;
    }
    store64(xy_arena(s) + w, v);
    return 0;
}

// Chunk c of arena s: its count (k 0) or next chunk + 1 (k 8).
@total fn xy_crd(s: u64, c: u64, k: u64) -> u64 {
    if c >= XY_NCH || k > 8 {
        return 0;
    }
    return load64(xy_arena(s) + XY_HDRB + XY_CHB * c + k);
}

// The head (first chunk + 1) of list (d, k) that shard s published.
@total fn xy_head(s: u64, d: u64, k: u64) -> u64 {
    if d >= XY_PMAX || k >= 8 {
        return 0;
    }
    return xy_hrd(s, 8 * (8 * d + k));
}

// ---- mixing ----

@total fn xy_mix(z0: u64) -> u64 {
    let z = wmul(z0 ^ (z0 >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// A transaction's result cell c in the block's digest (a sum, so shards
// add theirs).
@total fn xy_rmix(j: u64, c: u64) -> u64 {
    return xy_mix(wadd(xy_mix(wadd(j, 0x9e3779b97f4a7c15)), c));
}

// ---- ownership ----

// The shard that owns account idx.
@total fn xy_owner(idx: u64) -> u64 {
    let p = xy_p;
    if p <= 1 {
        return 0;
    }
    if xy_mode == 0 {
        return idx % p;
    }
    let na = xy_nacct;
    if na == 0 || idx >= na || idx >= XE_MAXA {
        return p - 1;
    }
    let o = idx * p / na;
    if o >= p {
        return p - 1;
    }
    return o;
}

// The shard that owns a hash: its home's range.
@total fn xy_howner(h0: u64) -> u64 {
    let p = xy_p;
    if p <= 1 {
        return 0;
    }
    return (xe_seen_home(h0) * p) / XE_SCAP;
}

// The end (exclusive) of shard d's range of seen cells.
@total fn xy_hend(d: u64) -> u64 {
    let p = xy_p;
    if p <= 1 || d >= XY_PMAX || d + 1 >= p {
        return XE_SCAP;
    }
    return ((d + 1) * XE_SCAP + p - 1) / p;
}

// 1 when every cell an op on a hash homed at home touches (home to the
// first empty cell) lies in shard d's range, short of its end by xy_marg.
@total @span(m, XE_BYTES) fn xy_safe(m: u64, d: u64, home: u64) -> u64 {
    let hi = xy_hend(d);
    if xy_marg >= hi {
        return 0;
    }
    let lim = hi - xy_marg;
    if home >= lim || xe_seen_run(m, home, lim) >= lim {
        return 0;
    }
    return 1;
}

// ---- the lists this process writes ----

@total fn xy_wreset() -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        xy_wc[i] = 0;
        xy_wn[i] = 0;
        xy_wh[i] = 0;
        i = i + 1;
    }
    xy_nextc = 0;
    return 0;
}

// The offset in this shard's arena ar of the next entry (esz bytes) of
// list (d, k); the caller checks it at most XY_ARB - 48 (it always is: a
// chunk or the slack page follows every chunk).
@halts("unreviewed") @span(ar, XY_ARB) fn xy_put(ar: u64, d: u64, k: u64, esz: u64) -> u64 {
    if d >= XY_PMAX || k >= 8 || esz == 0 || esz > 48 {
        exit(XY_HALT);
    }
    let i = 8 * d + k;
    let cap = (XY_CHB - 16) / esz;
    let c = xy_wc[i];
    let cnt = xy_wn[i];
    if c > XY_NCH || cnt > cap {
        exit(XY_HALT);
    }
    if c == 0 || cnt == cap {
        let nc = xy_nextc;
        if nc >= XY_NCH - 1 {
            exit(XY_HALT);           // the arena holds a block's worst case (XY_NMAX)
        }
        xy_nextc = nc + 1;
        let ch = ar + XY_HDRB + XY_CHB * nc;
        store64(ch, 0);
        store64(ch + 8, 0);
        if c == 0 {
            xy_wh[i] = nc + 1;
        } else {
            let pc = ar + XY_HDRB + XY_CHB * (c - 1);
            store64(pc, cnt);
            store64(pc + 8, nc + 1);
        }
        c = nc + 1;
        cnt = 0;
        xy_wc[i] = c;
    }
    xy_wn[i] = cnt + 1;
    return XY_HDRB + XY_CHB * (c - 1) + 16 + cnt * esz;
}

// Publish lists of kind k to every shard: the last chunk's count, the heads.
@total @span(ar, XY_ARB) fn xy_pub(ar: u64, k: u64) -> u64 {
    if k >= 8 {
        return 0;
    }
    let d = 0;
    while d < XY_PMAX fuel XY_PMAX {
        let i = 8 * d + k;
        let c = xy_wc[i];
        if c != 0 && c <= XY_NCH {
            store64(ar + XY_HDRB + XY_CHB * (c - 1), xy_wn[i]);
        }
        store64(ar + 8 * i, xy_wh[i]);
        d = d + 1;
    }
    return 0;
}

// ---- the debit map (private): key tok << 24 | idx -> D (u128), C (u128),
// the first credit's position, its cell, an overflow bit ----

@total fn xy_dhash(key: u64) -> u64 {
    return wmul(wadd(key, 1), 0x9e3779b97f4a7c15) >> 46;
}

// The entry of key + 1, or 0 when absent.
@total @span(pv, XY_PVB) fn xy_dfind(pv: u64, key: u64) -> u64 {
    let c = xy_dhash(key);
    let n = 0;
    while n < XY_DT fuel XY_DT {
        let ci = c & XY_DTM;
        let e = load64(pv + XY_PV_DT + 8 * ci);
        if e == 0 {
            return 0;
        }
        if e <= XY_DE {
            if load64(pv + XY_PV_DE + 64 * (e - 1)) == key {
                return e;
            }
        }
        c = ci + 1;
        n = n + 1;
    }
    return 0;
}

// The entry of key, made (all zero, min j at its maximum) when absent;
// always below XY_DE.
@halts("unreviewed") @span(pv, XY_PVB) fn xy_dget(pv: u64, key: u64) -> u64 {
    let c = xy_dhash(key);
    let n = 0;
    while n < XY_DT fuel XY_DT {
        let ci = c & XY_DTM;
        let e = load64(pv + XY_PV_DT + 8 * ci);
        if e == 0 {
            let i = xy_ne;
            if i >= XY_DE {
                exit(XY_HALT);       // at most 4 keys a transaction of XY_NMAX
            }
            xy_ne = i + 1;
            store64(pv + XY_PV_DT + 8 * ci, i + 1);
            let a = pv + XY_PV_DE + 64 * i;
            store64(a, key);
            store64(a + 8, 0);
            store64(a + 16, 0);
            store64(a + 24, 0);
            store64(a + 32, 0);
            store64(a + 40, XE_U64);
            store64(a + 48, ci);
            store64(a + 56, 0);
            return i;
        }
        if e <= XY_DE {
            if load64(pv + XY_PV_DE + 64 * (e - 1)) == key {
                return e - 1;
            }
        }
        c = ci + 1;
        n = n + 1;
    }
    exit(XY_HALT);
    return 0;
}

// Add (lo, hi) to the u128 at a; 1 on a carry out.
@total @span(a, 16) fn xy_add128(a: u64, lo: u64, hi: u64) -> u64 {
    let x = adc(load64(a), lo, 0);
    let y = adc(load64(a + 8), hi, carry());
    let cy = carry();
    store64(a, x);
    store64(a + 8, y);
    return cy;
}

// ---- the nonce table (private): a hash's first insert in the block ----
// Cells of 32 bytes: the hash's first word, its message, its position.

// The cell holding the insert of hash h (32 bytes) + 1, or 0; when absent
// and add != 0, the message a (position j) takes the empty cell and the
// result is 0.
@halts("unreviewed") @span(pv, XY_PVB, h, 32) fn xy_nfind(pv: u64, h: u64, a: u64, j: u64, add: u64) -> u64 {
    let h0 = load64(h);
    let c = load64(h + 8) & XY_NTM;
    let n = 0;
    while n < XY_NTC fuel XY_NTC {
        let cp = pv + XY_PV_NT + 32 * c;
        let ma = load64(cp + 8);
        if ma == 0 {
            if add != 0 {
                let q = xy_nnl;
                if q >= XY_NMAX {
                    exit(XY_HALT);
                }
                store64(cp, h0);
                store64(cp + 8, a);
                store64(cp + 16, j);
                store64(pv + XY_PV_NL + 8 * q, c);
                xy_nnl = q + 1;
            }
            return 0;
        }
        if load64(cp) == h0 {
            if xe_eq32(xy_msg(ma) + 16, h) == 1 {
                return c + 1;
            }
        }
        c = (c + 1) & XY_NTM;
        n = n + 1;
    }
    exit(XY_HALT);
    return 0;
}

// List the debit/credit cell at c (key tok << 24 | idx) when it is still
// zero: B writes and clears exactly the listed cells.
@halts("unreviewed") @span(pv, XY_PVB, c, 32) fn xy_touch(pv: u64, c: u64, key: u64) -> u64 {
    if (load64(c) | load64(c + 8) | load64(c + 16) | load64(c + 24)) != 0 {
        return 0;
    }
    let q = xy_ncl;
    if q >= XY_DE {
        exit(XY_HALT);               // at most 4 cells a transaction of XY_NMAX
    }
    store64(pv + XY_PV_CL + 8 * q, key);
    xy_ncl = q + 1;
    return 1;
}

// ---- flags ----

@total fn xy_flag_a(j: u64, why: u64) -> u64 {
    if j < XY_NMAX && (xy_fa == 0 || j + 1 < xy_fa) {
        xy_fa = j + 1;
    }
    if why < XY_NF {
        xy_rc[why] = wadd(xy_rc[why], 1);
    }
    return why;
}

@total fn xy_flag_m(j: u64, why: u64) -> u64 {
    if j >= XY_NMAX {
        return 0;
    }
    if xy_fm == 0 || j + 1 < xy_fm {
        xy_fm = j + 1;
    }
    if why < XY_NF {
        xy_rc[why] = wadd(xy_rc[why], 1);
    }
    return why;
}

// ---- phase A: one transaction ----

// The call's gas (xe_tx's, from the record's own fields).
@total @pre(same <= 1) fn xy_callg(same: u64, unch: u64) -> u64 {
    let slf = 2100;
    let ocf = 1;
    if same == 1 {
        slf = 100;
        ocf = 0;
    }
    let u = 0;
    if unch != 0 {
        u = 1;
    }
    return 2390 + xe_cfg_gas(same) + slf + xe_sst_gas(u, ocf) + 2100 + xe_sst_gas(u, 1) + 1756;
}

// Phase A of position j on the sender's shard (state m, private memory
// pv, its arena ar): 0 when it passes (its result cell written, its debits
// in the map, its messages sent), else the flag reason (the sender stops).
// The record is read as xe_tx reads it (xe_kern.tl): a record the kernel
// would leave to the generic path, and transferWithMemo (XR_K_MEMO: this
// kernel's gas is transfer's), are XY_F_STATIC.
//
// Budget: ~150 ns/tx of one core (the kernel's own xe_tx is 144-172 ns on
// the Hand with prefetch): its reads and checks, two map entries for its
// writes, three list entries.
@halts("unreviewed") @span(m, XE_BYTES, pv, XY_PVB, ar, XY_ARB, dc, XY_DCB) @pre(j < XY_NMAX) fn xy_txa(m: u64, pv: u64, ar: u64, dc: u64, j: u64) -> u64 {
    let r = xy_rec(j);
    let mi = m + XE_MISC;
    let a0 = load64(r + XR_IDX);
    let s = a0 & 4294967295;
    let t = a0 >> 32;
    let a1 = load64(r + XR_COLF);
    let tok = a1 & 65535;
    let ftk = (a1 >> 16) & 65535;
    let xf = a1 >> 32;
    if s >= XE_MAXA || t >= XE_MAXA || tok >= XE_NTOK || ftk >= XE_NTOK || (xf & XE_XF_MASK) != XE_XF_WANT || ((xf >> XR_K_SHIFT) & 15) != XR_K_TRANSFER || s == t || load64(r + XR_VA) != 0 {
        return xy_flag_a(j, XY_F_STATIC);
    }
    let amlo = load64(r + XR_AMT);
    let amhi = load64(r + XR_AMT + 8);
    let gl = load64(r + XR_GAS);
    let maxf = load64(r + XR_MAXFEE);
    let prio = load64(r + XR_PRIO);
    let vb = load64(r + XR_VB);
    let intr = load64(r + XR_LEN) >> 32;
    let now = xy_now;
    let bf = load64(mi + XM_BASEFEE);
    if prio > maxf || maxf < bf {
        return xy_flag_a(j, XY_F_INV);
    }
    if gl > load64(mi + XM_GASLIM) || gl > XE_TXCAP || gl < intr {
        return xy_flag_a(j, XY_F_INV);
    }
    if vb <= now || vb - now > XE_WINDOW {
        return xy_flag_a(j, XY_F_INV);
    }
    let price = maxf;
    if bf <= maxf - prio {
        price = bf + prio;
    }
    let same = 0;
    if tok == ftk {
        same = 1;
    }
    let ft = load8(m + XE_FLG + t);
    let fs = load8(m + XE_FLG + s);
    let cfg_t = load64(mi + XM_CFG + 8 * tok);
    let cfg_f = load64(mi + XM_CFG + 8 * ftk);
    let maxw = xe_spend(gl, maxf);
    let coll = xe_spend(gl, price);
    if maxw == XE_U64 || maxw == 0 || coll == 0 || (cfg_f & XC_FEE) == 0 || (fs & (XF_SLOW | XF_WIDE)) != 0 {
        return xy_flag_a(j, XY_F_STATIC);
    }
    if (cfg_t & XC_PLAIN) == 0 || ft != 0 {
        return xy_flag_a(j, XY_F_STATIC);
    }
    let unch = 0;
    if (amlo | amhi) == 0 {
        unch = 1;
    }
    let callg = xy_callg(same, unch);
    if gl - intr < callg + XE_MARGIN {
        return xy_flag_a(j, XY_F_STATIC);
    }
    let used = intr + callg;         // no floor (xe_tx's comment)
    if used > gl || used > XE_TXCAP {
        exit(XY_HALT);
    }
    let actual = xe_spend(used, price);
    if actual > coll {
        exit(XY_HALT);               // used <= gas limit and price <= max fee
    }
    // the fee check on the bound: committed less this sender's debits
    let fe = dc + XY_DCOL * ftk + 32 * s;
    let pb = m + XE_COLB * ftk + 16 * s;
    let blo = sbb(load64(pb), load64(fe), 0);
    let bhi = sbb(load64(pb + 8), load64(fe + 8), carry());
    if carry() != 0 {
        exit(XY_HALT);               // debits never pass the committed balance
    }
    if bhi == 0 && blo < maxw {
        return xy_flag_a(j, XY_F_FEE);
    }
    // the transfer on the bound (after the fee's precharge when the token
    // is the fee token)
    let te = dc + XY_DCOL * tok + 32 * s;
    let flo = sbb(blo, coll, 0);
    let fhi = sbb(bhi, 0, carry());
    if same == 0 {
        let fb = m + XE_COLB * tok + 16 * s;
        flo = sbb(load64(fb), load64(te), 0);
        fhi = sbb(load64(fb + 8), load64(te + 8), carry());
        if carry() != 0 {
            exit(XY_HALT);
        }
    }
    if unch == 0 {
        let nlo = sbb(flo, amlo, 0);
        let nhi = sbb(fhi, amhi, carry());
        if carry() != 0 {
            return xy_flag_a(j, XY_F_AMT);
        }
        if (nlo | nhi) == 0 && xy_mut != 3 {
            return xy_flag_a(j, XY_F_ZSND);
        }
    }
    // the nonce against the committed seen and ring
    let h = r + XR_REPLAY;
    if xe_seen_val(m, h) > now {
        return xy_flag_a(j, XY_F_REPLAY);
    }
    let slot = xy_ptr0 + j;
    if slot >= XE_RN {
        slot = slot - XE_RN;
    }
    if slot >= XE_RN {
        exit(XY_HALT);
    }
    let ring = m + XE_RING + 32 * slot;
    let evict = 0;
    if xe_zero32(ring) == 0 {
        evict = 1;
        if xe_seen_val(m, ring) > now {
            return xy_flag_a(j, XY_F_RING);
        }
    }
    // passes: debits (cells listed when first written), out words, messages
    xy_touch(pv, fe, (ftk << 24) | s);
    xy_add128(fe, actual, 0);
    if unch == 0 {
        xy_touch(pv, te, (tok << 24) | s);
        xy_add128(te, amlo, amhi);
    }
    @ignore("writes the result record; its return only echoes st") xe_out(xy_cell(j), XeStat.Ok, used);
    if unch == 0 {
        let co = xy_put(ar, xy_owner(t), XY_K_CRED, 32);
        if co > XY_ARB - 48 {
            exit(XY_HALT);
        }
        let c = ar + co;
        store64(c, t | (tok << 32));
        store64(c + 8, j);
        store64(c + 16, amlo);
        store64(c + 24, amhi);
    }
    let io = xy_put(ar, xy_howner(load64(h)), XY_K_INS, 48);
    if io > XY_ARB - 48 {
        exit(XY_HALT);
    }
    let ins = ar + io;
    store64(ins, j);
    store64(ins + 8, vb);
    store64(ins + 16, load64(h));
    store64(ins + 24, load64(h + 8));
    store64(ins + 32, load64(h + 16));
    store64(ins + 40, load64(h + 24));
    if evict == 1 {
        let eo = xy_put(ar, xy_howner(load64(ring)), XY_K_EVI, 48);
        if eo > XY_ARB - 48 {
            exit(XY_HALT);
        }
        let ev = ar + eo;
        store64(ev, j);
        store64(ev + 8, 0);
        store64(ev + 16, load64(ring));
        store64(ev + 24, load64(ring + 8));
        store64(ev + 32, load64(ring + 16));
        store64(ev + 40, load64(ring + 24));
    }
    // the shard's partials (private; the header gets them once)
    xy_pfee[2 * ftk] = adc(xy_pfee[2 * ftk], actual, 0);
    xy_pfee[2 * ftk + 1] = adc(xy_pfee[2 * ftk + 1], 0, carry());
    if xy_pfj[ftk] == 0 {
        xy_pfj[ftk] = j + 1;
    }
    xy_pgas = wadd(xy_pgas, used);
    xy_pdg = wadd(xy_pdg, xy_rmix(j, XeStat.Ok | (used << 8)));
    xy_pnok = wadd(xy_pnok, 1);
    return 0;
}

// Prefetch for position j, far ahead: its record's three lines and its
// ring slot.
@total @span(m, XE_BYTES) @pre(j < XY_NMAX) fn xy_pf_far(m: u64, j: u64) -> u64 {
    let r = xy_rec(j);
    xe_pf_rec(r);
    let slot = xy_ptr0 + j;
    if slot >= XE_RN {
        slot = slot - XE_RN;
    }
    if slot < XE_RN {
        prefetch(m + XE_RING + 32 * slot);
    }
    return 0;
}

// Near: the sender's balance cells, the hash's seen cell (xe_pf_tx), and
// the seen cell of the hash in its ring slot.
@total @span(m, XE_BYTES, dc, XY_DCB) @pre(j < XY_NMAX) fn xy_pf_near(m: u64, dc: u64, j: u64) -> u64 {
    let r = xy_rec(j);
    xe_pf_tx(m, r);
    let s = load64(r + XR_IDX) & 2097151;
    let a1 = load64(r + XR_COLF);
    prefetch(dc + XY_DCOL * ((a1 >> 16) & 3) + 32 * s);
    prefetch(dc + XY_DCOL * (a1 & 3) + 32 * s);
    let slot = xy_ptr0 + j;
    if slot >= XE_RN {
        slot = slot - XE_RN;
    }
    if slot < XE_RN {
        xe_pf_seen(m, load64(m + XE_RING + 32 * slot));
    }
    return 0;
}

// ---- the phases (each shard's part) ----

// Copy the round's arguments; reset the lists and partials.
fn xy_begin(o: XhOwn) -> u64 {
    let d = xh_shard(o);
    if d >= XY_PMAX || d >= xy_np {
        exit(XY_HALT);
    }
    xy_me = d;
    xy_slab = xh_arg(0);
    let n = xh_arg(1);
    if n > XY_NMAX {
        exit(XY_HALT);
    }
    xy_n = n;
    let cfg = xh_arg(2);
    xy_ns = cfg >> 32;
    xy_refs = xh_arg(6);
    xy_res = xh_arg(7);
    let p = cfg & 255;
    if p == 0 || p > XY_PMAX {
        exit(XY_HALT);
    }
    xy_p = p;
    xy_mode = (cfg >> 8) & 255;
    xy_wsf = (cfg >> 16) & 1;
    xy_mut = (cfg >> 24) & 255;
    xy_nacct = xh_arg(3);
    xy_marg = xh_arg(4);
    let ms = xh_arg(5);
    if ms != 0 {
        xy_m = ms;
    }
    let m = xy_st();
    let ptr = load64(m + XE_MISC + XM_PTR);
    if ptr >= XE_RN {
        exit(XY_HALT);
    }
    xy_ptr0 = ptr;
    xy_now = load64(m + XE_MISC + XM_NOW);
    xy_wreset();
    let ar = xy_arena(d);
    let w = 1024;
    while w < XY_HDRB fuel 512 {
        store64(ar + w, 0);
        w = w + 8;
    }
    let i = 0;
    while i < XY_NF fuel XY_NF {
        xy_rc[i] = 0;
        i = i + 1;
    }
    let t = 0;
    while t < 8 fuel 8 {
        xy_pfee[t] = 0;
        t = t + 1;
    }
    let u = 0;
    while u < XE_NTOK fuel XE_NTOK {
        xy_pfj[u] = 0;
        u = u + 1;
    }
    xy_pgas = 0;
    xy_pdg = 0;
    xy_pnok = 0;
    xy_fa = 0;
    xy_fm = 0;
    xy_wso = 0;
    return 0;
}

// Route: positions of this shard's slice to their senders' owners.
// Budget: ~3 ns/tx (one record line read, one list word).
fn xy_ph_route(o: XhOwn) -> u64 {
    let d = xh_shard(o);
    let ar = xy_arena(d);
    let n = xy_n;
    let p = xy_p;
    if p == 0 || d >= p {
        return 0;
    }
    let lo = d * n / p;
    let hi = (d + 1) * n / p;
    let j = lo;
    while j < hi && j < XY_NMAX fuel XY_NMAX {
        let s = load64(xy_rec(j)) & 4294967295;
        if s >= XE_MAXA {
            s = 0;
        }
        let eo = xy_put(ar, xy_owner(s), XY_K_ROUTE, 8);
        if eo > XY_ARB - 48 {
            exit(XY_HALT);
        }
        store64(ar + eo, j);
        j = j + 1;
    }
    xy_pub(ar, XY_K_ROUTE);
    return 0;
}

// Phase A over this shard's senders, in block order.
// Budget: ~160 ns/tx of the shard's transactions (xy_txa plus the list).
fn xy_ph_a(o: XhOwn) -> u64 {
    let d = xh_shard(o);
    let pv = xy_pvp();
    let m = xy_st();
    let dc = xy_dcp();
    let ar = xy_arena(d);
    let nj = 0;
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        let sa = xy_arena(s);
        let c = load64(sa + 8 * (8 * d + XY_K_ROUTE));
        let g = 0;
        while c != 0 && c <= XY_NCH && g < XY_NCH fuel XY_NCH {
            let ch = sa + XY_HDRB + XY_CHB * (c - 1);
            let cnt = load64(ch);
            let e = 0;
            while e < cnt && e < 510 fuel 510 {
                if nj >= XY_NMAX {
                    exit(XY_HALT);
                }
                store64(pv + XY_PV_JL + 8 * nj, load64(ch + 16 + 8 * e));
                nj = nj + 1;
                e = e + 1;
            }
            c = load64(ch + 8);
            g = g + 1;
        }
        s = s + 1;
    }
    let q = 0;
    while q < nj && q < XY_NMAX fuel XY_NMAX {
        if q + 16 < nj && q + 16 < XY_NMAX {
            let jf = load64(pv + XY_PV_JL + 8 * (q + 16));
            if jf < XY_NMAX {
                xy_pf_far(m, jf);
            }
        }
        if q + 8 < nj && q + 8 < XY_NMAX {
            let jn = load64(pv + XY_PV_JL + 8 * (q + 8));
            if jn < XY_NMAX {
                xy_pf_near(m, dc, jn);
            }
        }
        let j = load64(pv + XY_PV_JL + 8 * q);
        if j >= XY_NMAX {
            exit(XY_HALT);
        }
        let sk = (XY_KSTOP << 24) | (load64(xy_rec(j)) & 16777215);
        if xy_nstop == 0 || xy_dfind(pv, sk) == 0 {
            if xy_txa(m, pv, ar, dc, j) != 0 {
                let st = xy_dget(pv, sk);
                if st < XY_DE {
                    store64(pv + XY_PV_DE + 64 * st + 8, 1);
                }
                xy_nstop = 1;
            }
        }
        q = q + 1;
    }
    xy_pub(ar, XY_K_CRED);
    xy_pub(ar, XY_K_INS);
    xy_pub(ar, XY_K_EVI);
    store64(ar + XY_H_FA, xy_fa);
    store64(ar + XY_H_GAS, xy_pgas);
    store64(ar + XY_H_DG, xy_pdg);
    store64(ar + XY_H_NOK, xy_pnok);
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        store64(ar + XY_H_FEE + 16 * t, xy_pfee[2 * t]);
        store64(ar + XY_H_FEE + 16 * t + 8, xy_pfee[2 * t + 1]);
        store64(ar + XY_H_FJ + 8 * t, xy_pfj[t]);
        t = t + 1;
    }
    return 0;
}

// The first position crediting recipient word w (idx | tok << 32) among
// the credits shard d got (the overflow flag's position; rare).
fn xy_mincredit(d: u64, w: u64) -> u64 {
    let best = XE_U64;
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        let sa = xy_arena(s);
        let c = load64(sa + 8 * (8 * (d & 15) + XY_K_CRED));
        let g = 0;
        while c != 0 && c <= XY_NCH && g < XY_NCH fuel XY_NCH {
            let ch = sa + XY_HDRB + XY_CHB * (c - 1);
            let cnt = load64(ch);
            let e = 0;
            while e < cnt && e < 127 fuel 127 {
                let a = ch + 16 + 32 * e;
                if load64(a) == w && load64(a + 8) < best {
                    best = load64(a + 8);
                }
                e = e + 1;
            }
            c = load64(ch + 8);
            g = g + 1;
        }
        s = s + 1;
    }
    return best;
}

// Merge check: credits against the recipients' debits and overflow; the
// nonce exclusions among this shard's hashes. Reads only.
// Budget: ~25 ns/tx (a balance cell and a map entry a credit, a table
// probe a hash).
fn xy_ph_m(o: XhOwn) -> u64 {
    let d = xh_shard(o);
    let pv = xy_pvp();
    let m = xy_st();
    let dc = xy_dcp();
    let ar = xy_arena(d);
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        let sa = xy_arena(s);
        let c = load64(sa + 8 * (8 * d + XY_K_CRED));
        let g = 0;
        while c != 0 && c <= XY_NCH && g < XY_NCH fuel XY_NCH {
            let ch = sa + XY_HDRB + XY_CHB * (c - 1);
            let cnt = load64(ch);
            let e = 0;
            while e < cnt && e < 127 fuel 127 {
                if e + 6 < cnt && e + 6 < 127 {
                    let wn = load64(ch + 16 + 32 * (e + 6));
                    let tn = wn & 4294967295;
                    let kn = wn >> 32;
                    if tn < XE_MAXA && kn < XE_NTOK {
                        prefetch(m + XE_COLB * kn + 16 * tn);
                        prefetch(dc + XY_DCOL * kn + 32 * tn);
                    }
                }
                let a = ch + 16 + 32 * e;
                let w0 = load64(a);
                let t = w0 & 4294967295;
                let tok = w0 >> 32;
                let j = load64(a + 8);
                if t >= XE_MAXA || tok >= XE_NTOK || j >= XY_NMAX {
                    exit(XY_HALT);
                }
                let cp = dc + XY_DCOL * tok + 32 * t;
                let cb = m + XE_COLB * tok + 16 * t;
                if xy_mut != 1 {
                    // committed > debits: committed - debits does not borrow nor give 0
                    let x = sbb(load64(cb), load64(cp), 0);
                    let xh = sbb(load64(cb + 8), load64(cp + 8), carry());
                    let b1 = carry();
                    if b1 != 0 || (x | xh) == 0 {
                        xy_flag_m(j, XY_F_ZRCV);
                    }
                }
                xy_touch(pv, cp, (tok << 24) | t);
                if xy_add128(cp + 16, load64(a + 16), load64(a + 24)) != 0 {
                    store64(cp + 16, XE_U64);    // saturated: the overflow check below flags it
                    store64(cp + 24, XE_U64);
                }
                e = e + 1;
            }
            c = load64(ch + 8);
            g = g + 1;
        }
        s = s + 1;
    }
    // committed + credits < 2^128
    let q = 0;
    while q < xy_ncl && q < XY_DE fuel XY_DE {
        let ckey = load64(pv + XY_PV_CL + 8 * q);
        let ctok = ckey >> 24;
        let ct = ckey & 16777215;
        if ctok < XE_NTOK && ct < XE_MAXA {
            let ccp = dc + XY_DCOL * ctok + 32 * ct;
            if (load64(ccp + 16) | load64(ccp + 24)) != 0 {
                let ccb = m + XE_COLB * ctok + 16 * ct;
                adc(load64(ccb), load64(ccp + 16), 0);
                adc(load64(ccb + 8), load64(ccp + 24), carry());
                if carry() != 0 {
                    xy_flag_m(xy_mincredit(d, ct | (ctok << 32)), XY_F_OVF);
                }
            }
        }
        q = q + 1;
    }
    // inserts: a hash inserted twice flags the later position
    let si = 0;
    while si < xy_p && si < XY_PMAX fuel XY_PMAX {
        let sai = xy_arena(si);
        let ci2 = load64(sai + 8 * (8 * d + XY_K_INS));
        let gi = 0;
        while ci2 != 0 && ci2 <= XY_NCH && gi < XY_NCH fuel XY_NCH {
            let chi = sai + XY_HDRB + XY_CHB * (ci2 - 1);
            let cnti = load64(chi);
            let ei = 0;
            while ei < cnti && ei < 85 fuel 85 {
                if ei + 6 < cnti && ei + 6 < 85 {
                    prefetch(pv + XY_PV_NT + 32 * (load64(chi + 16 + 48 * (ei + 6) + 24) & XY_NTM));
                }
                let ai = chi + 16 + 48 * ei;
                let ji = load64(ai);
                let f = xy_nfind(pv, ai + 16, ai, ji, 1);
                if f != 0 && f <= XY_NTC {
                    let fp = pv + XY_PV_NT + 32 * (f - 1);
                    let j2 = load64(fp + 16);
                    if j2 < ji {
                        xy_flag_m(ji, XY_F_DUP);
                    } else {
                        xy_flag_m(j2, XY_F_DUP);
                        store64(fp + 8, ai);
                        store64(fp + 16, ji);
                    }
                }
                ei = ei + 1;
            }
            ci2 = load64(chi + 8);
            gi = gi + 1;
        }
        si = si + 1;
    }
    // evictions: a hash inserted at i < j and evicted at j
    let se = 0;
    while se < xy_p && se < XY_PMAX fuel XY_PMAX {
        let sae = xy_arena(se);
        let ce = load64(sae + 8 * (8 * d + XY_K_EVI));
        let ge = 0;
        while ce != 0 && ce <= XY_NCH && ge < XY_NCH fuel XY_NCH {
            let che = sae + XY_HDRB + XY_CHB * (ce - 1);
            let cnte = load64(che);
            let ee = 0;
            while ee < cnte && ee < 85 fuel 85 {
                if ee + 6 < cnte && ee + 6 < 85 {
                    prefetch(pv + XY_PV_NT + 32 * (load64(che + 16 + 48 * (ee + 6) + 24) & XY_NTM));
                }
                let ae = che + 16 + 48 * ee;
                let je = load64(ae);
                let fe = xy_nfind(pv, ae + 16, ae, je, 0);
                if fe != 0 && fe <= XY_NTC {
                    if load64(pv + XY_PV_NT + 32 * (fe - 1) + 16) < je {
                        xy_flag_m(je, XY_F_EVINS);
                    }
                }
                ee = ee + 1;
            }
            ce = load64(che + 8);
            ge = ge + 1;
        }
        se = se + 1;
    }
    store64(ar + XY_H_FM, xy_fm);
    let r = 0;
    while r < XY_NF fuel XY_NF {
        store64(ar + XY_H_RC + 8 * r, xy_rc[r]);
        r = r + 1;
    }
    return 0;
}

// One write-set entry of four words into this shard's slice.
@halts("unreviewed") fn xy_ws4(a: u64, b: u64, c: u64, dd: u64) -> u64 {
    let off = xy_wso;
    if off > XY_SLEL {
        exit(XY_HALT);               // a slice holds a block's worst case
    }
    let p = xy_slice(xy_me) + off;
    store64(p, a);
    store64(p + 8, b);
    store64(p + 16, c);
    store64(p + 24, dd);
    xy_wso = off + 32;
    return 0;
}

@total @span(h, 32) fn xy_ws_hash(h: u64) -> u64 {
    return xy_ws4(load64(h), load64(h + 8), load64(h + 16), load64(h + 24));
}

// Evict the hash at h (its message a): delete its seen cell when its run
// is safe in shard d's range (d XY_PMAX: L, alone), else defer it to L
// (list k, the message with bit 0 set when L is to emit seen[h] = 0). The
// write set gets seen[h] = 0 when emit != 0: the owner passes 1 unless the
// hash is inserted again in the block (it then emits the insert's value).
@halts("unreviewed") @span(m, XE_BYTES, h, 32) fn xy_evict(m: u64, d: u64, h: u64, a: u64, k: u64, emit: u64) -> u64 {
    if d != XY_PMAX && xy_safe(m, d, xe_seen_home(load64(h))) == 0 {
        let ar = xy_arena(d);
        let eo = xy_put(ar, 0, k, 8);
        if eo > XY_ARB - 48 {
            exit(XY_HALT);
        }
        store64(ar + eo, a | (emit & 1));
        return 1;
    }
    let c = xe_seen_find(m, h);
    if c != 0 && c <= XE_SCAP {
        xe_seen_del(m, c - 1);
        if emit != 0 {
            xy_ws4(XwKind.Seen, 0, 0, 0);
            xy_ws_hash(h);
        }
    }
    return 0;
}

// Insert the hash at h (message a, position j, expiry vb) at its ring slot
// (written first when ring != 0), when its run is safe, else defer it to L.
@halts("unreviewed") @span(m, XE_BYTES, h, 32) fn xy_insert(m: u64, d: u64, h: u64, a: u64, j: u64, vb: u64, k: u64, ring: u64) -> u64 {
    let slot = xy_ptr0 + j;
    if slot >= XE_RN {
        slot = slot - XE_RN;
    }
    if slot >= XE_RN || vb == 0 {
        exit(XY_HALT);
    }
    if ring != 0 {
        let rp = m + XE_RING + 32 * slot;
        store64(rp, load64(h));
        store64(rp + 8, load64(h + 8));
        store64(rp + 16, load64(h + 16));
        store64(rp + 24, load64(h + 24));
        if xy_wsf != 0 {
            xy_ws4(XwKind.Ring | (slot << 32), 0, 0, 0);
            xy_ws_hash(h);
            xy_ws4(XwKind.Seen, vb, 0, 0);
            xy_ws_hash(h);
        }
    }
    if d != XY_PMAX && xy_safe(m, d, xe_seen_home(load64(h))) == 0 {
        let ar = xy_arena(d);
        let eo = xy_put(ar, 0, k, 8);
        if eo > XY_ARB - 48 {
            exit(XY_HALT);
        }
        store64(ar + eo, a);
        return 1;
    }
    xe_seen_put(m, h, slot, vb);
    return 0;
}

// Prefetch for a nonce message at a: its hash's home cell (two lines: a
// probe may run into the next) and its position's ring slot.
@total @span(m, XE_BYTES, a, 48) fn xy_pf_msg(m: u64, a: u64) -> u64 {
    xe_pf_seen(m, load64(a + 16));
    let j = load64(a);
    if j < XY_NMAX {
        let slot = xy_ptr0 + j;
        if slot >= XE_RN {
            slot = slot - XE_RN;
        }
        if slot < XE_RN {
            prefetch(m + XE_RING + 32 * slot);
        }
    }
    return 0;
}

// The evictions of this shard's hashes (k: the deferred list).
fn xy_evictions(o: XhOwn, k: u64) -> u64 {
    let d = xh_shard(o);
    let m = xy_st();
    let pv = xy_pvp();
    let nd = 0;
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        let sa = xy_arena(s);
        let c = load64(sa + 8 * (8 * d + XY_K_EVI));
        let g = 0;
        while c != 0 && c <= XY_NCH && g < XY_NCH fuel XY_NCH {
            let ch = sa + XY_HDRB + XY_CHB * (c - 1);
            let cnt = load64(ch);
            let e = 0;
            while e < cnt && e < 85 fuel 85 {
                if e + 8 < cnt && e + 8 < 85 {
                    xy_pf_msg(m, ch + 16 + 48 * (e + 8));
                }
                let a = ch + 16 + 48 * e;
                let emit = 0;
                if xy_wsf != 0 && xy_nfind(pv, a + 16, 0, 0, 0) == 0 {
                    emit = 1;
                }
                nd = wadd(nd, xy_evict(m, d, a + 16, a, k, emit));
                e = e + 1;
            }
            c = load64(ch + 8);
            g = g + 1;
        }
        s = s + 1;
    }
    return nd;
}

// The ring writes and inserts of this shard's hashes.
fn xy_inserts(o: XhOwn, k: u64) -> u64 {
    let d = xh_shard(o);
    let m = xy_st();
    let nd = 0;
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        let sa = xy_arena(s);
        let c = load64(sa + 8 * (8 * d + XY_K_INS));
        let g = 0;
        while c != 0 && c <= XY_NCH && g < XY_NCH fuel XY_NCH {
            let ch = sa + XY_HDRB + XY_CHB * (c - 1);
            let cnt = load64(ch);
            let e = 0;
            while e < cnt && e < 85 fuel 85 {
                if e + 8 < cnt && e + 8 < 85 {
                    xy_pf_msg(m, ch + 16 + 48 * (e + 8));
                }
                let a = ch + 16 + 48 * e;
                let j = load64(a);
                if j >= XY_NMAX {
                    exit(XY_HALT);
                }
                nd = wadd(nd, xy_insert(m, d, a + 16, a, j, load64(a + 8), k, 1));
                e = e + 1;
            }
            c = load64(ch + 8);
            g = g + 1;
        }
        s = s + 1;
    }
    return nd;
}

// B1: this shard's balance cells (committed - debits + credits, written
// once), then its evictions (inserts first under mutant 2).
// Budget: ~20 ns/tx (cells warm from A and M; a seen cell a hash).
fn xy_ph_b1(o: XhOwn) -> u64 {
    let d = xh_shard(o);
    let m = xy_st();
    let pv = xy_pvp();
    let ar = xy_arena(d);
    let dc = xy_dcp();
    let q = 0;
    while q < xy_ncl && q < XY_DE fuel XY_DE {
        if q + 8 < xy_ncl && q + 8 < XY_DE {
            let kn = load64(pv + XY_PV_CL + 8 * (q + 8));
            let tn = kn & 16777215;
            let on = (kn >> 24) & 3;
            if tn < XE_MAXA {
                prefetch(m + XE_COLB * on + 16 * tn);
                prefetch(dc + XY_DCOL * on + 32 * tn);
            }
        }
        let key = load64(pv + XY_PV_CL + 8 * q);
        let tok = key >> 24;
        let t = key & 16777215;
        if tok < XE_NTOK && t < XE_MAXA {
            let cp = dc + XY_DCOL * tok + 32 * t;
            let cb = m + XE_COLB * tok + 16 * t;
            let lo = sbb(load64(cb), load64(cp), 0);
            let hi = sbb(load64(cb + 8), load64(cp + 8), carry());
            lo = adc(lo, load64(cp + 16), 0);
            hi = adc(hi, load64(cp + 24), carry());
            store64(cb, lo);
            store64(cb + 8, hi);
            store64(cp, 0);
            store64(cp + 8, 0);
            store64(cp + 16, 0);
            store64(cp + 24, 0);
            if xy_wsf != 0 {
                xy_ws4(XwKind.Bal | (tok << 8) | (t << 32), lo, hi, 0);
            }
        }
        q = q + 1;
    }
    let nd = 0;
    if xy_mut == 2 {
        nd = xy_inserts(o, XY_K_DEF1);
    } else {
        nd = xy_evictions(o, XY_K_DEF1);
    }
    xy_pub(ar, XY_K_DEF1);
    store64(ar + XY_H_NDEF, nd);
    return 0;
}

// B2: ring slots and inserts (evictions under mutant 2).
// Budget: ~25 ns/tx (one ring slot, one seen probe).
fn xy_ph_b2(o: XhOwn) -> u64 {
    let d = xh_shard(o);
    let ar = xy_arena(d);
    let nd = 0;
    if xy_mut == 2 {
        nd = xy_evictions(o, XY_K_DEF2);
    } else {
        nd = xy_inserts(o, XY_K_DEF2);
    }
    xy_pub(ar, XY_K_DEF2);
    store64(ar + XY_H_NDEF, wadd(load64(ar + XY_H_NDEF), nd));
    store64(ar + XY_H_WSO, xy_wso);
    return 0;
}

// Clear the private maps for the next block.
@total fn xy_ph_end() -> u64 {
    let pv = xy_pvp();
    let dc = xy_dcp();
    let q0 = 0;
    while q0 < xy_ncl && q0 < XY_DE fuel XY_DE {
        let key = load64(pv + XY_PV_CL + 8 * q0);
        let tok = key >> 24;
        let t = key & 16777215;
        if tok < XE_NTOK && t < XE_MAXA {
            let cp = dc + XY_DCOL * tok + 32 * t;
            store64(cp, 0);
            store64(cp + 8, 0);
            store64(cp + 16, 0);
            store64(cp + 24, 0);
        }
        q0 = q0 + 1;
    }
    let i = 0;
    while i < xy_ne && i < XY_DE fuel XY_DE {
        let c = load64(pv + XY_PV_DE + 64 * i + 48);
        if c < XY_DT {
            store64(pv + XY_PV_DT + 8 * c, 0);
        }
        i = i + 1;
    }
    xy_ne = 0;
    xy_ncl = 0;
    xy_nstop = 0;
    let q = 0;
    while q < xy_nnl && q < XY_NMAX fuel XY_NMAX {
        let c = load64(pv + XY_PV_NL + 8 * q);
        if c < XY_NTC {
            store64(pv + XY_PV_NT + 32 * c, 0);
            store64(pv + XY_PV_NT + 32 * c + 8, 0);
            store64(pv + XY_PV_NT + 32 * c + 16, 0);
        }
        q = q + 1;
    }
    xy_nnl = 0;
    return 0;
}

// ---- a worker ----

// A worker's life: its private memory, then rounds until a stop.
fn xy_worker(s: u64) -> u64 {
    // a forked process has none of the shared mapping's page tables:
    // prefault them before the first block (xe_mem.tl)
    if xm_base != 0 {
        let mask = xy_k_amask;
        if mask == 0 {
            mask = XE_U64;
        }
        xm_attach(mask);
    }
    xy_pv = xo_map(XY_PVB, XO_PRIV | XO_HUGETLB | XO_POP);
    let o = xh_own();
    if xh_shard(o) != s {
        exit(XY_HALT);
    }
    let last = 0;
    let k = 0;
    while k < XY_FOREVER fuel XY_FOREVER {
        let g = xh_take(o, last);
        if g == 0 {
            return 0;
        }
        xm_fault_begin();
        xy_begin(o);
        if s < xy_p {
            xy_ph_route(o);
            xh_arrive(g, s, 1);
            xy_ph_a(o);
            xh_arrive(g, s, 2);
            xy_ph_m(o);
            let dec = xh_arrive(g, s, 3);
            if dec == 0 {
                xy_ph_b1(o);
                xh_arrive(g, s, 4);
                xy_ph_b2(o);
            }
            xy_ph_end();
        }
        store64(xy_arena(s) + XY_H_FLT, xm_fault_end());
        last = xh_rest(g, s);
        k = k + 1;
    }
    return 0;
}

// ---- the leader ----

// Set CPU i of the pool (shard i runs there; default i).
fn xy_setcpu(i: u64, cpu: u64) -> u64 {
    if i < XY_PMAX && cpu < 1024 {
        xy_cpus[i] = cpu + 1;
    }
    return 0;
}

// Plan the pool's shared regions in xe_mem.tl's mapping for np processes
// (before xm_open; the caller plans XM_R_KERN for the state too). Without
// a plan xy_open maps them itself. 0, or 1.
fn xy_plan(np: u64) -> u64 {
    if np == 0 || np > XY_PMAX {
        return 1;
    }
    if xm_plan(XM_R_PAR, XY_ARB * np, 2097152) != 0 {
        return 1;
    }
    if xm_plan(XM_R_PDC, XY_DCB, 2097152) != 0 {
        return 1;
    }
    return xm_plan(XM_R_PWS, XY_SLB * np, 2097152);
}

// Open the pool: np processes (this one is shard 0), over the kernel state
// m (XE_BYTES, mapped shared by the caller before this call), polling spin
// TSC ticks before sleeping. Pins this process to its CPU. 0, or 1.
fn xy_open(m: u64, np: u64, spin: u64) -> u64 {
    if m == 0 || np == 0 || np > XY_PMAX || xy_reg != 0 {
        return 1;
    }
    if xh_open(np, spin) != 0 {
        return 1;
    }
    xy_m = m;
    xy_np = np;
    if xm_base != 0 && xm_len(XM_R_PAR) >= XY_ARB * np && xm_len(XM_R_PDC) >= XY_DCB && xm_len(XM_R_PWS) >= XY_SLB * np {
        xy_reg = xm_at(XM_R_PAR, XY_ARB * np);
        xy_dc = xm_at(XM_R_PDC, XY_DCB);
        xy_wsr = xm_at(XM_R_PWS, XY_SLB * np);
    } else {
        xy_reg = xo_map(XY_ARB * np, XO_HUGETLB | XO_POP);
        xy_wsr = xo_map(XY_SLB * np, 0);
        xy_dc = xo_map(XY_DCB, XO_HUGETLB);
    }
    xy_pv = xo_map(XY_PVB, XO_PRIV | XO_HUGETLB | XO_POP);
    let ppid = xo_getpid();
    let s = 1;
    while s < np && s < XY_PMAX fuel XY_PMAX {
        let cpu = s;
        let cc = xy_cpus[s];
        if cc != 0 && cc <= 1024 {
            cpu = cc - 1;
        }
        let pid = xh_fork();
        if pid == 0 {
            xh_child(s, cpu, ppid);
            xy_worker(s);
            exit(0);
        }
        if xo_bad(pid) == 1 {
            exit(XY_HALT);
        }
        xh_forked(s, pid);
        s = s + 1;
    }
    let c0 = 0;
    let cz = xy_cpus[0];
    if cz != 0 && cz <= 1024 {
        c0 = cz - 1;
    }
    xo_pin(c0);
    return 0;
}

// Run the next blocks over the kernel state m instead (XE_BYTES, mapped
// shared before xy_open forked the pool, as every state the pool runs on).
fn xy_use(m: u64) -> u64 {
    if m != 0 {
        xy_m = m;
    }
    return 0;
}

fn xy_close() -> u64 {
    let o = xh_own();
    return xh_stop(o);
}

// The leader's serial part after M: the first flag over every shard and
// the fee totals' overflow; 0 or j + 1.
@span(m, XE_BYTES) fn xy_lead_decide(m: u64) -> u64 {
    let f = 0;
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        let a = xy_hrd(s, XY_H_FA);
        if a != 0 && (f == 0 || a < f) {
            f = a;
        }
        let fmj = xy_hrd(s, XY_H_FM);
        if fmj != 0 && (f == 0 || fmj < f) {
            f = fmj;
        }
        s = s + 1;
    }
    let fm = load64(m + XE_MISC + XM_FM);
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        let lo = 0;
        let hi = 0;
        let ovf = 0;
        let fj = 0;
        s = 0;
        while s < xy_p && s < XY_PMAX fuel XY_PMAX {
            lo = adc(lo, xy_hrd(s, XY_H_FEE + 16 * t), 0);
            hi = adc(hi, xy_hrd(s, XY_H_FEE + 16 * t + 8), carry());
            ovf = ovf | carry();
            let x = xy_hrd(s, XY_H_FJ + 8 * t);
            if x != 0 && (fj == 0 || x < fj) {
                fj = x;
            }
            s = s + 1;
        }
        if (lo | hi) != 0 && fm < XE_MAXA {
            let b = m + XE_COLB * t + 16 * fm;
            adc(load64(b), lo, 0);
            adc(load64(b + 8), hi, carry());
            ovf = ovf | carry();
            let cl = m + XE_MISC + XM_COLL + 16 * t;
            adc(load64(cl), lo, 0);
            adc(load64(cl + 8), hi, carry());
            ovf = ovf | carry();
            if ovf != 0 && fj != 0 && (f == 0 || fj < f) {
                f = fj;
            }
        }
        t = t + 1;
    }
    return f;
}

// The deferred seen ops of list k, alone (every shard is at a barrier).
@span(m, XE_BYTES) fn xy_lead_deferred(m: u64, k: u64) -> u64 {
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        let c = xy_head(s, 0, k);
        let g = 0;
        while c != 0 && g < XY_NCH fuel XY_NCH {
            let cnt = xy_crd(s, c - 1, 0);
            let e = 0;
            while e < cnt && e < 510 fuel 510 {
                let v = load64(xy_ent(s, c - 1, e, 8));
                let a = xy_msg(v & 18446744073709551608);
                if load64(a + 8) == 0 {
                    xy_evict(m, XY_PMAX, a + 16, a, k, v & 1);
                } else {
                    let j = load64(a);
                    if j >= XY_NMAX {
                        exit(XY_HALT);
                    }
                    xy_insert(m, XY_PMAX, a + 16, a, j, load64(a + 8), k, 0);
                }
                e = e + 1;
            }
            c = xy_crd(s, c - 1, 8);
            g = g + 1;
        }
        s = s + 1;
    }
    return 0;
}

// The block's once-per-block writes: ring pointer, the fee manager's
// balance and collected fees per token, the status count.
@span(m, XE_BYTES) fn xy_lead_close(m: u64) -> u64 {
    let mi = m + XE_MISC;
    let np = xy_ptr0 + xy_n;
    if np >= XE_RN {
        np = np - XE_RN;
    }
    store64(mi + XM_PTR, np);
    let fm = load64(mi + XM_FM);
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        let lo = 0;
        let hi = 0;
        let s = 0;
        while s < xy_p && s < XY_PMAX fuel XY_PMAX {
            lo = adc(lo, xy_hrd(s, XY_H_FEE + 16 * t), 0);
            hi = adc(hi, xy_hrd(s, XY_H_FEE + 16 * t + 8), carry());
            s = s + 1;
        }
        if (lo | hi) != 0 && fm < XE_MAXA {
            let b = m + XE_COLB * t + 16 * fm;
            let x = adc(load64(b), lo, 0);
            let y = adc(load64(b + 8), hi, carry());
            store64(b, x);
            store64(b + 8, y);
            let cl = mi + XM_COLL + 16 * t;
            x = adc(load64(cl), lo, 0);
            y = adc(load64(cl + 8), hi, carry());
            store64(cl, x);
            store64(cl + 8, y);
        }
        t = t + 1;
    }
    let st = mi + XM_STAT + 8 * XeStat.Ok;
    store64(st, wadd(load64(st), xy_n));
    if xy_wsf != 0 {
        let off = xy_wso;
        if off > XY_SLWL {
            exit(XY_HALT);
        }
        let wo = xe_close(m, xy_slw(0, off), 0);
        if wo > XE_WSB {
            exit(XY_HALT);
        }
        xy_wso = off + wo;
        xy_hwr(0, XY_H_WSO, xy_wso);
    }
    return 0;
}

// The workers' page faults in the round just finished (into xy_wflt).
fn xy_wfaults(p: u64) -> u64 {
    let f = 0;
    let s = 1;
    while s < p && s < XY_PMAX fuel XY_PMAX {
        f = wadd(f, xy_hrd(s, XY_H_FLT));
        s = s + 1;
    }
    xy_wflt = f;
    return f;
}

// The digest words: results digest, gas, fees (low words), write-set bytes.
@span(dg, 32) fn xy_lead_digest(dg: u64) -> u64 {
    let r = 0;
    let gas = 0;
    let fee = 0;
    let wsb = 0;
    let s = 0;
    while s < xy_p && s < XY_PMAX fuel XY_PMAX {
        r = wadd(r, xy_hrd(s, XY_H_DG));
        gas = wadd(gas, xy_hrd(s, XY_H_GAS));
        let t = 0;
        while t < XE_NTOK fuel XE_NTOK {
            fee = wadd(fee, xy_hrd(s, XY_H_FEE + 16 * t));
            t = t + 1;
        }
        wsb = wadd(wsb, xy_hrd(s, XY_H_WSO));
        s = s + 1;
    }
    store64(dg, r);
    store64(dg + 8, gas);
    store64(dg + 16, fee);
    store64(dg + 24, wsb);
    return 0;
}

// The block on P shards of the pool (p <= the pool's size): n refs (u32)
// at refs into the slab of ns records (XR, admission's pool: the record at
// slab + XR_SZ * ref), transaction j's result to cell j at res (n cells of
// XE_RES bytes, mapped shared before the pool's fork: the shards write
// them). 0 when it ran (state, result cells, the write set when ws != 0,
// the digest words at dg), else 1 + the first flagged position, with the
// state untouched (the caller runs xe_ser_block or defers it).
@refines(rx_ref_block, rx_abs) @span(slab, ns * XR_SZ, refs, n * 4, res, n * XE_RES, dg, 32) fn xe_par_block(slab: u64, ns: u64, refs: u64, n: u64, res: u64, ws: u64, dg: u64) -> u64 {
    return xy_par(slab, ns, refs, n, res, ws, dg, xy_np);
}

@span(slab, ns * XR_SZ, refs, n * 4, res, n * XE_RES, dg, 32) fn xy_par(slab: u64, ns: u64, refs: u64, n: u64, res: u64, ws: u64, dg: u64, p: u64) -> u64 {
    if n == 0 {
        store64(dg, 0);
        store64(dg + 8, 0);
        store64(dg + 16, 0);
        store64(dg + 24, 0);
        return 0;
    }
    let m = xy_st();
    if slab == 0 || refs == 0 || res == 0 || ns == 0 || ns > XY_NSMAX || n > XY_NMAX || p == 0 || p > xy_np || load64(m + XE_MISC + XM_PARTS) != 7 {
        return 1;
    }
    let o = xh_own();
    if xh_shard(o) != 0 {
        exit(XY_HALT);
    }
    let wsf = 0;
    if ws != 0 {
        wsf = 1;
    }
    xh_setarg(0, slab);
    xh_setarg(1, n);
    xh_setarg(2, p | (xy_k_mode << 8) | (wsf << 16) | ((xy_k_mut & 255) << 24) | (ns << 32));
    xh_setarg(3, xy_k_nacct);
    xh_setarg(4, xy_k_marg);
    xh_setarg(5, xy_m);
    xh_setarg(6, refs);
    xh_setarg(7, res);
    xy_t[0] = xo_tsc();
    let lv = xh_post(o, XH_OP_RUN);
    if lv == 0 {
        return 1;
    }
    xy_begin(o);
    xy_ph_route(o);
    xh_gather(lv, 1);
    xh_release(lv, 1, 0);
    xy_ph_a(o);
    xh_gather(lv, 2);
    xh_release(lv, 2, 0);
    xy_t[1] = xo_tsc();
    xy_ph_m(o);
    xh_gather(lv, 3);
    let f = xy_lead_decide(m);
    xy_t[2] = xo_tsc();
    if f != 0 {
        xh_release(lv, 3, 1);
        xy_ph_end();
        xh_finish(lv);
        xy_wfaults(p);
        let r = 0;
        while r < XY_NF fuel XY_NF {
            let c = 0;
            let s = 0;
            while s < p && s < XY_PMAX fuel XY_PMAX {
                c = wadd(c, xy_hrd(s, XY_H_RC + 8 * r));
                s = s + 1;
            }
            xy_fr[r] = c;
            r = r + 1;
        }
        xy_t[3] = xy_t[2];
        xy_t[4] = xo_tsc();
        xy_t[5] = xy_t[4];
        return f;
    }
    xh_release(lv, 3, 0);
    xy_ph_b1(o);
    xh_gather(lv, 4);
    let l0 = xo_tsc();
    xy_lead_deferred(m, XY_K_DEF1);
    let l1 = xo_tsc();
    xh_release(lv, 4, 0);
    xy_ph_b2(o);
    xy_ph_end();
    xh_finish(lv);
    xy_t[3] = xo_tsc();
    xy_wfaults(p);
    xy_lead_deferred(m, XY_K_DEF2);
    xy_lead_close(m);
    xy_lead_digest(dg);
    xy_t[4] = xo_tsc();
    // L's serial time: the deferred ops and the close (the decision is in M)
    xy_t[5] = wadd(xy_t[4], wsub(l1, l0));
    return 0;
}

// The same block (xe_par_block's arguments) on the kernel alone, one
// core: xe_batch over it in batches of XE_BATCH (8 transactions prefetched
// ahead), then xe_close when ws != 0 (the slice of shard 0 holds the
// per-transaction write set). 0 when every transaction is XeStat.Ok, else 1 +
// the first that is not; the state holds the whole block either way. The
// digest words as xe_par_block's (the fees: what the collected-fee words
// gained).
@span(slab, ns * XR_SZ, refs, n * 4, res, n * XE_RES, dg, 32) fn xe_ser_block(slab: u64, ns: u64, refs: u64, n: u64, res: u64, ws: u64, dg: u64) -> u64 {
    let m = xy_st();
    if n > XY_NMAX || slab == 0 || refs == 0 || res == 0 || ns == 0 || ns > XY_NSMAX {
        return 1;
    }
    xy_slab = slab;
    xy_ns = ns;
    xy_refs = refs;
    xy_res = res;
    xy_n = n;
    let first = 0;
    let r = 0;
    let gas = 0;
    let fee0 = 0;
    let t0 = 0;
    while t0 < XE_NTOK fuel XE_NTOK {
        fee0 = wadd(fee0, load64(m + XE_MISC + XM_COLL + 16 * t0));
        t0 = t0 + 1;
    }
    let wso = 0;
    let i = 0;
    let bi = 0;
    while i < n && i < XY_NMAX && bi < XY_NMAX fuel XY_NMAX {
        bi = bi + 1;
        let nb = n - i;
        if nb > XE_BATCH {
            nb = XE_BATCH;
        }
        if ws != 0 {
            if wso > XY_SLWL {
                exit(XY_HALT);
            }
            let wo = xe_batch(m, slab, ns, refs, n, i, nb, res, xy_slw(0, wso), 8);
            if wo > XE_WSB {
                exit(XY_HALT);
            }
            wso = wso + wo;
        } else {
            xe_batch(m, slab, ns, refs, n, i, nb, res, xy_pvp() + XY_PV_WS, 8);
        }
        let k = 0;
        while k < nb && k < XE_BATCH fuel XE_BATCH {
            let w0 = load64(xy_cell(i + k));
            if (w0 & 255) != XeStat.Ok && first == 0 {
                first = i + k + 1;
            }
            r = wadd(r, xy_rmix(i + k, w0));
            gas = wadd(gas, w0 >> 8);
            k = k + 1;
        }
        i = i + nb;
    }
    let fee = 0;
    let t1 = 0;
    while t1 < XE_NTOK fuel XE_NTOK {
        fee = wadd(fee, load64(m + XE_MISC + XM_COLL + 16 * t1));
        t1 = t1 + 1;
    }
    fee = wsub(fee, fee0);
    if ws != 0 {
        if wso > XY_SLWL {
            exit(XY_HALT);
        }
        wso = wso + xe_close(m, xy_slw(0, wso), 0);
    }
    if wso > XY_SLB {
        exit(XY_HALT);
    }
    xy_wso = wso;
    store64(dg, r);
    store64(dg + 8, gas);
    store64(dg + 16, fee);
    store64(dg + 24, wso);
    return first;
}

// The write-set slice s's bytes after the last block, and its base.
fn xy_ws_len(s: u64) -> Len {
    if s >= xy_np {
        return 0;
    }
    return xy_hrd(s, XY_H_WSO);
}

// The leader's phase times of the last xe_par_block, TSC ticks: k 0 route
// and A, 1 merge, 2 B (both halves, with L's deferred ops between), 3 L's
// serial part (deferred ops and the close).
fn xy_phase(k: u64) -> u64 {
    if k == 0 {
        return wsub(xy_t[1], xy_t[0]);
    }
    if k == 1 {
        return wsub(xy_t[2], xy_t[1]);
    }
    if k == 2 {
        return wsub(xy_t[3], xy_t[2]);
    }
    if k == 3 {
        return wsub(xy_t[5], xy_t[3]);
    }
    return 0;
}
