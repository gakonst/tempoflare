// state_disk3_par.tl: STATE_FILES=disk3's verifier workers, the store
// side (prefix d3w_; docs/engine/disk3.md section 14, docs/engine/
// state_iface.md 8.1). N processes forked from the validator L read the
// state at a block's parent P, a sealed block possibly several pending
// slots above the committed head, each as a forked reader
// (node/state_disk3_rd.tl: committed values at a pinned epoch, misses
// through a v2 reader slot of its own, never a shared write) whose private
// overlay holds the writes of the path from the head to P as a base layer
// below its journal. They return records to L (the glue's: node/import.tl,
// node/vpx.tl), which replays them into its own open block; they never
// write the record table (V3Own: exit 92) nor publish to r3 (R3Prod: exit
// 100). This is node/state_disk3_kid.tl's build child generalized to N
// slots, and to persistent workers that take a new base each block.
//
//   open    d3w_reserve(n) on L before any worker forks: up to n v2 reader
//           slots, leaving D3W_KEEP free (the build child, the mempool
//           process, r3's workers and the stager hold theirs already or
//           reserve later), pinning nothing; the shared hand table and
//           export ring mapped. d3w_ok() is 1 in L from then on.
//   hand    d3w_hand(P) on L, standing at P (a block open on it, empty or
//           not): a descriptor in the shared hand table: the stager's ring
//           entry of each kept slot at the path's bottom (built at its
//           keep, in shared memory: no copy) and the rest of the path (and
//           the open block's writes) exported into the shared export ring
//           at their values at L's position. Pins nothing. A plain id, so
//           a persistent worker that reads it from its mailbox takes it
//           with d3w_hand_of.
//   fork    d3w_arm(h, k) before worker k's fork (d3w_arm0(k) for a
//           persistent worker: no hand; its slot pinned at the store's
//           newest view for the fork); d3w_park(a, pid) after it,
//           d3w_unarm(a) when it failed; d3w_reaped(k) once the worker is
//           gone (its slot unpinned for the next arm).
//   worker  d3w_claim(a, h) right after the fork: the reader slot claimed
//           (d3r_start, v3t_rdhold_set: its own children read nothing,
//           92); with a hand, the base applied and a block opened on it
//           (exit 81 when the ring or the export moved under the reads or
//           a commit left the hand's path, 83 malformed, 84 the base does
//           not fit). Then bk_state_* run through the reader path into the
//           private journal. A persistent worker claims once with
//           d3w_claim0(a), and per block d3w_begin(h) (the newest view pinned, the base of
//           h applied with the same checks: 0, its share dropped, instead
//           of 81 or 84) and d3w_end(b) once the block's records are
//           written (the overlay dropped, its v2 view unpinned): 1 when the
//           hand held to the end (no commit left its path), else the
//           records are void.
//   commit  d3_commit1(x) on L calls d3w_commit(x) before it writes: a hand
//           whose path's next slot is not x (slot and digest as the hand
//           recorded them) is marked in its descriptor and every worker
//           parked on it is killed (SIGKILL) first; d3w_hand_ok(h) reads the
//           mark. Cuts of the stager's ring lower each hand's own cut word
//           (d3w_cut, from node/state_disk3_stx.tl d3x_cut).
//
// Soundness (as the build child's): a worker reads committed values at an
// epoch it pins after the hand and before its last read; while the hand's
// mark is clear every such epoch is a prefix of the path, whose writes the
// base shadows with the same values (a base wipe zeroes every slot of the
// account the base does not hold). The mark is written before the commit
// that would break that, so a worker that reads it clear after its last
// read read nothing of that commit. The rings: a byte of the stager's ring
// is rewritten only after a cut at or below it (published in the hand's
// cut word first) or once the write end passed it by the ring's size
// (published before each write); the export ring has no cuts, and its
// write bound is published before each export (one export's bytes stay
// below it). A descriptor is rewritten only after the hands started passed
// its id by D3W_HN (published first). So every check reads its words
// after the reads it covers, and a check that passes covers them.
// has_storage it cannot answer exactly exits 82 (node/state_disk3_kid.tl
// d3c_inexact): the glue runs that transaction (or the block) on L.
//
// Checked.

@deterministic;

const D3W_MAXW = 32;               // workers at most
const D3W_KEEP = 8;                // v2 reader slots d3w_reserve leaves free
const D3W_HN = 64;                 // hand descriptors (a ring)
const D3W_HD = 2048;               // a descriptor's bytes
const D3W_CB = 4096;               // the control page
const D3W_TB = 135168;             // D3W_CB + D3W_HN * D3W_HD (shared)
const D3W_XB = 134217728;          // the export ring (shared, NORESERVE)
const D3W_XMAX = 67108864;         // one export at most
const D3W_PN = 64;                 // a hand's path slots at most
const D3W_RS = 64;                 // its ring segments at most
const D3W_HPW = 4096;              // D3W_HN * D3W_PN
const D3W_HDB = 131072;            // D3W_HPW * 32
// control words (L writes them)
const D3W_C_HSTART = 0;            // hands started: published before a descriptor is written
const D3W_C_HDONE = 8;             // hands published
const D3W_C_XEND = 16;             // the export ring's write bound: published before an export
const D3W_C_W = 256;               // worker k: 256 + 32 k: its slot | state (1 armed, 2 parked) | hand | pid
// descriptor words
const D3W_D_SEQ = 0;               // its hand id
const D3W_D_MARK = 8;              // 1: a commit left its path (or it was abandoned)
const D3W_D_CUTLO = 16;            // the lowest position a cut of the stager's ring moved its head back to since the hand
const D3W_D_NR = 24;               // ring segments
const D3W_D_XS = 32;               // the export: first byte (absolute), bytes, ops
const D3W_D_XN = 40;
const D3W_D_XO = 48;
const D3W_D_PN = 56;               // path slots
const D3W_D_ROPS = 64;             // ring ops
const D3W_D_SEG = 128;             // segment i at 128 + 24 i: first byte (absolute) | bytes | ops
const D3W_X_MOVED = 81;
const D3W_X_BAD = 83;
const D3W_X_FULL = 84;
const D3W_MAX = 18446744073709551615;

// A hand: a published descriptor's id (0: refused, the block imports
// alone). Only this file makes one (d3w_hand on L, d3w_hand_of in a worker
// from an id the glue passed it).
sealed D3wHand;

// A worker's token is its index + 1: made only by d3w_arm, which refuses
// while that worker is armed or parked; it ends once in each process: in
// the worker at its claim, in L parked with the worker's pid (d3w_park) or
// given back when the fork failed (d3w_unarm); a parked one comes out
// (d3w_unpark) only to be released (d3w_release), which unpins the slot.
// Only those steps write d3w_tok (122); a second claim of one token is
// 123, a claim of an unchecked arm 127 (bugrev/d3w_claim_twice).
session D3wKid {
    -> D3wArmed by d3w_arm;
    -> D3wArmed by d3w_arm0;
    D3wArmed -> by d3w_claim;
    D3wArmed -> by d3w_claim0;
    D3wArmed -> by d3w_park;
    D3wArmed -> by d3w_unarm;
    -> D3wArmed by d3w_unpark;
    D3wArmed -> by d3w_release;
    parks d3w_tok;
}

// A persistent worker's block: begun once (the base of its hand), ended
// once (its overlay dropped and its view unpinned).
session D3wBlk {
    -> D3wBlk by d3w_begin;
    D3wBlk -> by d3w_end;
}

var d3w_tok: [u64; 32];
// The file's words, in two arrays rather than scalar globals (tl0c's
// modified-globals summary indexes up to 2,048 stored scalars per program,
// and the disk3 validator is at that cap; only the two span globals below
// are scalars). d3w_v: 0 workers reserved (L), 3 the export
// ring's next byte (L, absolute), 4 and 5 the export being written: bytes,
// ops (L), 6 hands made (L), 7 1 in a claimed worker, 8 its index, 9 its
// base's last write position, 10 the hand of its block (0 none), 11
// unused (the test builds' canary knob was here), 12 and 13 the base's ring bytes: lowest start, highest end.
var d3w_v: [u64; 16];
var d3w_c: u64;                    // D3W_TB, shared (a span global: d3w_reserve)
var d3w_xr: u64;                   // D3W_XB, shared
// d3w_ct: the counters d3w_stat reads (its order).
var d3w_ct: [u64; 16];
var d3w_slot: [u64; 32];           // their v2 reader slots (L)
var d3w_path: [u64; 1040];         // L: the path of the hand being made, oldest first (d3c_export_list's list)
var d3w_hpath: [u64; 4096];        // L: per descriptor, its path's slots
var d3w_hdig: [u8; 131072];        // and their digests at the hand
var d3w_hpn: [u64; 64];            // its path slots
var d3w_hnc: [u64; 64];            // of them committed since
var d3w_d: [u8; 2048];             // a descriptor copied
var d3w_hd: [u8; 24];
// The worker's canaries live in the test builds only (tests/d3_canary.tl
// d3t_w_*; node/state_disk3_canary_none.tl here).
// counters (L's): hands, refusals, slots handed as ring entries, slots
// exported, export ops, bytes and ns, hands marked, workers killed, arms,
// arms refused; (the worker's) its last base's ns, ops, ring bytes, bases
// applied, bases refused

// Counters: 0 hands, 1 refused, 2 slots handed as ring entries, 3 slots
// exported, 4 export ops, 5 export bytes, 6 export ns, 7 hands marked by a
// commit off their path, 8 workers killed, 9 arms, 10 arms refused; the
// worker's 11 last base ns, 12 its ops, 13 its ring bytes, 14 bases
// applied, 15 bases refused (moved, full).
@total fn d3w_stat(i: u64) -> u64 {
    if i == 0 {
        return d3w_ct[0];
    }
    if i == 1 {
        return d3w_ct[1];
    }
    if i == 2 {
        return d3w_ct[2];
    }
    if i == 3 {
        return d3w_ct[3];
    }
    if i == 4 {
        return d3w_ct[4];
    }
    if i == 5 {
        return d3w_ct[5];
    }
    if i == 6 {
        return d3w_ct[6];
    }
    if i == 7 {
        return d3w_ct[7];
    }
    if i == 8 {
        return d3w_ct[8];
    }
    if i == 9 {
        return d3w_ct[9];
    }
    if i == 10 {
        return d3w_ct[10];
    }
    if i == 11 {
        return d3w_ct[11];
    }
    if i == 12 {
        return d3w_ct[12];
    }
    if i == 13 {
        return d3w_ct[13];
    }
    if i == 14 {
        return d3w_ct[14];
    }
    return d3w_ct[15];
}

// --- the shared regions ---------------------------------------------------------------

fn d3w_cr(off: u64) -> u64 {
    if d3w_c == 0 || off > D3W_CB - 8 {
        exit(95);
    }
    return pf_r64(d3w_c, D3W_TB, off);
}

fn d3w_cw(off: u64, v: u64) -> u64 {
    if d3w_c == 0 || off > D3W_CB - 8 {
        exit(95);
    }
    return pf_w64(d3w_c, D3W_TB, off, v);
}

// Worker k's word w (0 slot, 1 state, 2 hand, 3 pid).
fn d3w_wr(k: u64, w: u64) -> u64 {
    return d3w_cr(D3W_C_W + (k % D3W_MAXW) * 32 + 8 * (w % 4));
}

fn d3w_ww(k: u64, w: u64, v: u64) -> u64 {
    return d3w_cw(D3W_C_W + (k % D3W_MAXW) * 32 + 8 * (w % 4), v);
}

// Hand h's descriptor (h >= 1).
@span(return, D3W_HD) fn d3w_desc(h: u64) -> u64 {
    if d3w_c == 0 || h == 0 {
        exit(95);
    }
    return mpt_sl(d3w_c, D3W_TB, D3W_CB + ((h - 1) % D3W_HN) * D3W_HD, D3W_HD);
}

// n bytes of src (a span of sn bytes) from si into the export ring at
// absolute position pos (it wraps).
@span(src, sn) fn d3w_put_at(pos: u64, src: u64, sn: u64, si: u64, n: u64) -> u64 {
    if d3w_xr == 0 || n > D3W_XB {
        exit(95);
    }
    let p = pos % D3W_XB;
    let a = n;
    if a > D3W_XB - p {
        a = D3W_XB - p;
    }
    rlp_copy_from(d3w_xr, D3W_XB, p, src, sn, si, a);
    if a < n {
        rlp_copy_from(d3w_xr, D3W_XB, 0, src, sn, wadd(si, a), n - a);
    }
    return 0;
}

// n bytes of the export ring at absolute position pos into dst (a span of
// dn bytes) at di.
@span(dst, dn) fn d3w_get_at(pos: u64, dst: u64, dn: u64, di: u64, n: u64) -> u64 {
    if d3w_xr == 0 || n > D3W_XB {
        exit(95);
    }
    let p = pos % D3W_XB;
    let a = n;
    if a > D3W_XB - p {
        a = D3W_XB - p;
    }
    rlp_copy_from(dst, dn, di, d3w_xr, D3W_XB, p, a);
    if a < n {
        rlp_copy_from(dst, dn, wadd(di, a), d3w_xr, D3W_XB, 0, n - a);
    }
    return 0;
}

// The op in node/state_disk3_kid.tl's scratch (d3c_ob, its bytes at 8)
// appended to the export being written: 0, or 1 when the export passes
// D3W_XMAX (the bound published for it).
fn d3w_xput() -> u64 {
    let o = bufaddr(d3c_ob);
    let n = pf_r64(o, D3C_OB, 8);
    if n > D3C_OB || d3w_v[4] > D3W_XMAX - n {
        return 1;
    }
    d3w_put_at(wadd(d3w_v[3], d3w_v[4]), o, D3C_OB, 0, n);
    d3w_v[4] = wadd(d3w_v[4], n);
    d3w_v[5] = wadd(d3w_v[5], 1);
    return 0;
}

// --- L ----------------------------------------------------------------------------------

// At the store's open, before any worker forks: up to n v2 reader slots
// reserved for verifier workers, pinning nothing (an arm pins one for its
// fork), leaving D3W_KEEP slots free; the shared hand table and export
// ring mapped, and the reader's private overlay (node/state_disk3_rd.tl
// d3r_init, untouched here: each worker faults in only what it uses). The
// workers reserved (0: none, the node imports alone). Once: a later call
// answers the first's count.
fn d3w_reserve(n: u64) -> u64 {
    d3_init();
    if v3t_isown() == 0 || d3_store != 1 || d3w_v[0] != 0 || d3w_c != 0 {
        return d3w_v[0];
    }
    d3t_w_env();
    v2e_init();
    let free = 0;
    let i = 0;
    while i < V2E_SLOTS fuel V2E_SLOTS {
        if pf_r64(v2e_sp(i), 16, 8) == 0 {
            free = wadd(free, 1);
        }
        i = i + 1;
    }
    let want = n;
    if want > D3W_MAXW {
        want = D3W_MAXW;
    }
    if free <= D3W_KEEP {
        return 0;
    }
    if want > free - D3W_KEEP {
        want = free - D3W_KEEP;
    }
    if want == 0 {
        return 0;
    }
    d3w_c = r3s_shm(D3W_TB);
    d3w_xr = r3s_shm(D3W_XB);
    d3r_init();
    let k = 0;
    while k < want && k < D3W_MAXW fuel D3W_MAXW {
        let s = v2e_reserve();
        if s == 0 {
            break;
        }
        d3c_unpin_slot(s);
        d3w_slot[k] = s;
        d3w_ww(k, 0, s);
        k = k + 1;
    }
    d3w_v[0] = k;
    return k;
}

// 1 in the disk3 validator that reserved verifier workers (its forks that
// claimed may read the state: node/iface.tl if_par_veto stays for every
// other fork), else 0.
@total fn d3w_ok() -> u64 {
    if d3w_v[0] > 0 && v3t_isown() == 1 {
        return 1;
    }
    return 0;
}

// Workers reserved (L).
@total fn d3w_workers() -> u64 {
    return d3w_v[0];
}

fn d3w_refuse() -> D3wHand {
    d3w_ct[1] = wadd(d3w_ct[1], 1);
    return 0;
}

// The path from the committed head to slot x (oldest first) into
// d3w_path: its length, or D3W_MAX when longer than D3W_PN.
fn d3w_walk(x: u64) -> u64 {
    let n = 0;
    let y = x;
    while y != V3T_NONE && n < D3W_PN fuel D3W_PN {
        d3w_path[n] = y;
        y = v3t_par(y);
        n = n + 1;
    }
    if y != V3T_NONE {
        return D3W_MAX;
    }
    let lo = 0;
    let hi = n;
    while lo < hi && hi <= D3W_PN fuel D3W_PN {
        hi = hi - 1;
        if lo < hi {
            let t = d3w_path[lo];
            d3w_path[lo] = d3w_path[hi];
            d3w_path[hi] = t;
        }
        lo = lo + 1;
    }
    return n;
}

// Before forking verifier workers for a block on P (digest d32: 0 or the
// head's, the committed head), with L standing at P with a block open on
// it (empty, or with writes made before the hand: exported with the path)
// or none: the hand (a published descriptor's id), or 0 (refused: import
// alone) when no workers were reserved, P is not where L stands, its path
// is longer than D3W_PN slots, or the export passes D3W_XMAX. It pins
// nothing.
fn d3w_hand(d32: u64) -> D3wHand {
    d3_init();
    if v3t_isown() == 0 || d3_store != 1 || d3w_v[0] == 0 || d3w_c == 0 || d3w_xr == 0 {
        return d3w_refuse();
    }
    let x = d3_slot_of(d32);
    if x == D3_NONE - 1 || x != v3t_tip_slot() {
        return d3w_refuse();
    }
    let n = d3w_walk(x);
    if n == D3W_MAX || n > D3W_PN {
        return d3w_refuse();
    }
    let ne = n;
    let o = v3t_open_slot();
    if o != V3T_NONE && o < D3_OV && v3t_ov_count(o) != 0 {
        d3w_path[n] = o;
        ne = n + 1;
    }
    let seq = wadd(d3w_v[6], 1);
    d3w_v[6] = seq;
    // published before its descriptor is written (a worker of the hand
    // D3W_HN before it sees its own rewritten)
    d3w_cw(D3W_C_HSTART, seq);
    let dp = d3w_desc(seq);
    pf_zero(dp, D3W_HD);
    pf_w64(dp, D3W_HD, D3W_D_SEQ, seq);
    // cuts counted from here (d3w_cut), before the entries are read
    pf_w64(dp, D3W_HD, D3W_D_CUTLO, D3W_MAX);
    // the kept slots at the path's bottom whose entries the stager's ring
    // holds
    let h = bufaddr(d3w_hd);
    let k = 0;
    let rops = 0;
    while k < n && k < d3_nk && k < D3W_RS fuel D3W_RS {
        if d3_kept[k] != d3w_path[k] || d3x_kentry(d3w_path[k], h) != 0 {
            break;
        }
        let so = D3W_D_SEG + 24 * k;
        pf_w64(dp, D3W_HD, so, pf_r64(h, 24, 0));
        pf_w64(dp, D3W_HD, so + 8, pf_r64(h, 24, 8));
        pf_w64(dp, D3W_HD, so + 16, pf_r64(h, 24, 16));
        rops = wadd(rops, pf_r64(h, 24, 16));
        k = k + 1;
    }
    d3t_w_hand(dp, k);
    // the rest exported (with the open block's writes), its write bound
    // published first
    let t0 = r3s_now();
    let xs = d3w_v[3];
    d3w_cw(D3W_C_XEND, wadd(xs, D3W_XMAX));
    d3w_v[4] = 0;
    d3w_v[5] = 0;
    if d3c_export_list(k, ne, 1) != 0 {
        // never handed: marked, so nobody takes it
        pf_w64(dp, D3W_HD, D3W_D_MARK, 1);
        d3w_v[3] = wadd(xs, D3W_XMAX);
        d3w_hpn[wsub(seq, 1) % D3W_HN] = 0;
        return d3w_refuse();
    }
    d3w_v[3] = wadd(xs, d3w_v[4]);
    pf_w64(dp, D3W_HD, D3W_D_NR, k);
    pf_w64(dp, D3W_HD, D3W_D_XS, xs);
    pf_w64(dp, D3W_HD, D3W_D_XN, d3w_v[4]);
    pf_w64(dp, D3W_HD, D3W_D_XO, d3w_v[5]);
    pf_w64(dp, D3W_HD, D3W_D_PN, n);
    pf_w64(dp, D3W_HD, D3W_D_ROPS, rops);
    // the path as committed slots will be checked against (d3w_commit)
    let ix = wsub(seq, 1) % D3W_HN;
    let j = 0;
    while j < n && j < D3W_PN fuel D3W_PN {
        d3w_hpath[ix * D3W_PN + j] = d3w_path[j];
        v3t_cp32(bufaddr(d3w_hdig), D3W_HDB, wmul(ix * D3W_PN + j, 32), d3_digp(d3w_path[j]), 32, 0);
        j = j + 1;
    }
    d3w_hpn[ix] = n;
    d3w_hnc[ix] = 0;
    d3w_cw(D3W_C_HDONE, seq);
    d3w_ct[6] = wadd(d3w_ct[6], wsub(r3s_now(), t0));
    d3w_ct[0] = wadd(d3w_ct[0], 1);
    d3w_ct[2] = wadd(d3w_ct[2], k);
    d3w_ct[3] = wadd(d3w_ct[3], wsub(ne, k));
    d3w_ct[4] = wadd(d3w_ct[4], d3w_v[5]);
    d3w_ct[5] = wadd(d3w_ct[5], d3w_v[4]);
    return seq;
}

// 1 when hand h is still published and no commit left its path (L, or a
// worker: the descriptor's words, the hands started read last).
fn d3w_live(h: u64) -> u64 {
    if d3w_c == 0 || h == 0 {
        return 0;
    }
    let dp = d3w_desc(h);
    let mk = pf_r64(dp, D3W_HD, D3W_D_MARK);
    let sq = pf_r64(dp, D3W_HD, D3W_D_SEQ);
    let hs = d3w_cr(D3W_C_HSTART);
    if sq != h || mk != 0 || hs >= wadd(h, D3W_HN) || h > d3w_cr(D3W_C_HDONE) {
        return 0;
    }
    return 1;
}

// L: 1 when hand h's workers' records may be taken (no commit left its
// path while they read), else 0 (drop them; its parked workers were killed).
fn d3w_hand_ok(h: u64) -> u64 {
    return d3w_live(h);
}

// Before L commits slot x (node/state_disk3.tl d3_commit1, before it writes
// anything): each hand of the last D3W_HN whose path's next slot is x (the
// slot and digest it recorded) moves on; any other is marked (its
// descriptor's word, published before the commit writes) and every worker
// parked on it is killed, since an epoch pinned after this commit would not
// be a prefix of its path. A persistent worker (parked with no hand) reads
// the mark at d3w_end instead.
fn d3w_commit(x: u64) -> u64 {
    if d3w_c == 0 || d3w_v[6] == 0 {
        return 0;
    }
    let lo = 1;
    if d3w_v[6] > D3W_HN {
        lo = wadd(wsub(d3w_v[6], D3W_HN), 1);
    }
    let i = 0;
    while i < D3W_HN fuel D3W_HN {
        let s = wadd(lo, i);
        if s > d3w_v[6] {
            break;
        }
        let dp = d3w_desc(s);
        if pf_r64(dp, D3W_HD, D3W_D_MARK) == 0 {
            let ix = wsub(s, 1) % D3W_HN;
            let nc = d3w_hnc[ix];
            let on = 0;
            if nc < d3w_hpn[ix] && nc < D3W_PN && x < D3_OV {
                let pi = ix * D3W_PN + nc;
                if d3w_hpath[pi] == x && v3t_eq32(d3_digp(x), 32, 0, bufaddr(d3w_hdig), D3W_HDB, wmul(pi, 32)) == 1 {
                    on = 1;
                }
            }
            if on == 1 {
                d3w_hnc[ix] = wadd(nc, 1);
            } else {
                pf_w64(dp, D3W_HD, D3W_D_MARK, 1);
                d3w_ct[7] = wadd(d3w_ct[7], 1);
                d3w_kill_hand(s);
            }
        }
        i = i + 1;
    }
    return 0;
}

// Every worker parked on hand s killed (SIGKILL; the glue reaps them).
fn d3w_kill_hand(s: u64) -> u64 {
    let k = 0;
    while k < d3w_v[0] && k < D3W_MAXW fuel D3W_MAXW {
        if d3w_tok[k] != 0 && d3w_wr(k, 1) == 2 && d3w_wr(k, 2) == s {
            let pid = d3w_wr(k, 3);
            if pid != 0 {
                v2wd_kill(pid);
                d3w_ct[8] = wadd(d3w_ct[8], 1);
            }
        }
        k = k + 1;
    }
    return 0;
}

// A cut of the stager's ring moving its head back to absolute position at
// (node/state_disk3_stx.tl d3x_cut, before the head moves): each of the last
// D3W_HN hands with ring segments keeps the lowest.
fn d3w_cut(at: u64) -> u64 {
    if d3w_c == 0 || d3w_v[6] == 0 {
        return 0;
    }
    let lo = 1;
    if d3w_v[6] > D3W_HN {
        lo = wadd(wsub(d3w_v[6], D3W_HN), 1);
    }
    let i = 0;
    while i < D3W_HN fuel D3W_HN {
        let s = wadd(lo, i);
        if s > d3w_v[6] {
            break;
        }
        let dp = d3w_desc(s);
        if pf_r64(dp, D3W_HD, D3W_D_NR) != 0 && at < pf_r64(dp, D3W_HD, D3W_D_CUTLO) {
            pf_w64(dp, D3W_HD, D3W_D_CUTLO, at);
        }
        i = i + 1;
    }
    return 0;
}

// Before forking worker k (0..d3w_reserve's count) for hand h: its token,
// or 0 (refused) when k is not reserved, armed or parked already, h is not
// a live hand, or its slot could not be pinned. The slot is pinned at the
// store's newest view (the index the worker inherits) until its claim
// takes its own.
fn d3w_arm(h: D3wHand, k: u64) -> D3wArmed {
    if d3w_live(h) == 0 {
        d3w_ct[10] = wadd(d3w_ct[10], 1);
        return 0;
    }
    return d3w_arm1(h, k);
}

// d3w_arm for a persistent worker, which takes its hands with d3w_begin
// (claimed with d3w_claim0).
fn d3w_arm0(k: u64) -> D3wArmed {
    return d3w_arm1(0, k);
}

// Worker k armed for hand id h (0 none): its token, or 0.
fn d3w_arm1(h: u64, k: u64) -> u64 {
    d3_init();
    if k >= D3W_MAXW {
        d3w_ct[10] = wadd(d3w_ct[10], 1);
        return 0;
    }
    if v3t_isown() == 0 || d3w_c == 0 || k >= d3w_v[0] || d3w_tok[k] != 0 || d3w_wr(k, 1) != 0 {
        d3w_ct[10] = wadd(d3w_ct[10], 1);
        return 0;
    }
    v2e_release(d3w_slot[k]);
    let s = v2e_reserve();
    d3w_slot[k] = s;
    d3w_ww(k, 0, s);
    if s == 0 {
        d3w_ct[10] = wadd(d3w_ct[10], 1);
        return 0;
    }
    d3w_ww(k, 1, 1);
    d3w_ww(k, 2, h);
    d3w_ww(k, 3, 0);
    d3w_ct[9] = wadd(d3w_ct[9], 1);
    return wadd(k, 1);
}

// After the fork, in L: worker a parked with its pid until d3w_reaped.
fn d3w_park(a: D3wArmed, pid: u64) -> u64 {
    let k = wsub(a, 1) % D3W_MAXW;
    d3w_tok[k] = a;
    d3w_ww(k, 3, pid);
    d3w_ww(k, 1, 2);
    return 0;
}

// The fork failed: the slot unpinned, the worker free.
fn d3w_unarm(a: D3wArmed) -> u64 {
    return d3w_free(wsub(a, 1) % D3W_MAXW);
}

fn d3w_free(k: u64) -> u64 {
    if k < D3W_MAXW {
        d3c_unpin_slot(d3w_slot[k]);
    }
    d3w_ww(k, 1, 0);
    d3w_ww(k, 2, 0);
    d3w_ww(k, 3, 0);
    return 0;
}

fn d3w_unpark(k: u64) -> D3wArmed {
    if k >= D3W_MAXW {
        return 0;
    }
    let a = d3w_tok[k];
    d3w_tok[k] = 0;
    return a;
}

// A parked worker released (its slot unpinned): its index.
fn d3w_release(a: D3wArmed) -> u64 {
    let k = wsub(a, 1) % D3W_MAXW;
    d3w_free(k);
    return k;
}

// Worker k is gone (reaped): its slot unpinned and free for the next arm.
fn d3w_reaped(k: u64) -> u64 {
    let a = d3w_unpark(k);
    if a != 0 {
        d3w_release(a);
    }
    return 0;
}

// Hand h's path slots committed since it was made (L; tests).
fn d3w_path_commits(h: u64) -> u64 {
    if h == 0 {
        return 0;
    }
    return d3w_hnc[wsub(h, 1) % D3W_HN];
}

// Hand h's ring segments (L; tests).
fn d3w_hand_ring(h: u64) -> u64 {
    if h == 0 || d3w_c == 0 {
        return 0;
    }
    return pf_r64(d3w_desc(h), D3W_HD, D3W_D_NR);
}

// Worker k's parked pid (0 none).
fn d3w_pid(k: u64) -> u64 {
    if k >= D3W_MAXW {
        return 0;
    }
    if d3w_c == 0 || d3w_tok[k] == 0 {
        return 0;
    }
    return d3w_wr(k, 3);
}

// --- the worker ---------------------------------------------------------------------------

// Right after the fork, in worker a: it reads as a forked reader over its
// slot, with hand h's base applied and a block opened on it. Returns 0;
// exits (81 the base moved under its reads or the hand left its path, 83
// not armed or a malformed op, 84 the base does not fit).
fn d3w_claim(a: D3wArmed, h: D3wHand) -> u64 {
    d3w_take(wsub(a, 1) % D3W_MAXW);
    let rc = d3w_base(h);
    if rc != 0 {
        exit(rc);
    }
    d3r_inblk = 1;
    d3w_v[10] = h;
    return 0;
}

// d3w_claim in a persistent worker (armed by d3w_arm0): no base until its
// first d3w_begin, and no v2 view pinned while it waits for one.
fn d3w_claim0(a: D3wArmed) -> u64 {
    d3w_take(wsub(a, 1) % D3W_MAXW);
    return d3w_unpin();
}

// Worker k's reader slot claimed (exit 83 when it was not armed).
fn d3w_take(k: u64) -> u64 {
    if v3t_isown() == 1 || d3r_on != 0 || d3w_v[7] != 0 || d3c_kid != 0 || d3w_c == 0 {
        exit(D3W_X_BAD);
    }
    let slot = d3w_wr(k, 0);
    if slot == 0 || d3w_wr(k, 1) == 0 {
        exit(D3W_X_BAD);
    }
    d3w_v[7] = 1;
    d3w_v[8] = k;
    d3r_start(slot);
    v3t_rdhold_set();
    d3t_w_claim();
    return 0;
}

// In a persistent worker, a hand id the glue passed it (its mailbox): the
// hand, or 0 when that id is not published or no longer held.
fn d3w_hand_of(id: u64) -> D3wHand {
    if d3w_v[7] != 1 || d3w_live(id) == 0 {
        return 0;
    }
    return id;
}

// In a claimed worker with no block: the newest view pinned and hand h's
// base applied, a block opened on it. 0 (its share dropped: the base moved
// under its reads, the hand left its path or the base does not fit) or the
// block, which d3w_end ends; a malformed op exits 83.
fn d3w_begin(h: D3wHand) -> D3wBlk {
    if d3w_v[7] != 1 || d3r_on != 1 || d3r_inblk != 0 || d3w_v[10] != 0 {
        exit(D3W_X_BAD);
    }
    let rc = d3w_base(h);
    if rc == D3W_X_BAD {
        exit(D3W_X_BAD);
    }
    if rc != 0 {
        d3r_base_begin(0);
        d3w_ct[15] = wadd(d3w_ct[15], 1);
        d3w_unpin();
        return 0;
    }
    d3r_inblk = 1;
    d3w_v[10] = h;
    return d3w_v[10];
}

// The block's records written: its overlay dropped (the journal and the
// base) and the v2 view unpinned (the next d3w_begin takes the newest). 1
// when its hand held to here (no commit left its path: what it read is
// the state at P), else 0 (its records are void).
fn d3w_end(b: D3wBlk) -> u64 {
    let ok = d3w_live(d3w_v[10]);
    d3r_inblk = 0;
    d3r_base_begin(0);
    d3w_v[10] = 0;
    d3w_unpin();
    return ok;
}

// The worker's v2 view given up between blocks (its slot stays reserved):
// the next pin takes a new one.
fn d3w_unpin() -> u64 {
    if d3r_on == 1 && sd2r_slot_id != 0 {
        d3c_unpin_slot(sd2r_slot_id);
        d3r_vev = 0;
    }
    return 0;
}

// Hand h's base into the overlay (its index sized for it): the newest
// view pinned, the descriptor copied, its ring segments applied oldest
// first, then its export (d3w_apply); then every check, after the last
// read (d3w_held): 0, or D3W_X_MOVED (a byte read may have been
// rewritten, or a commit left the path), D3W_X_BAD, D3W_X_FULL.
fn d3w_base(h: u64) -> u64 {
    let t0 = r3s_now();
    d3r_pin();
    let dc = bufaddr(d3w_d);
    rlp_copy_from(dc, D3W_HD, 0, d3w_desc(h), D3W_HD, 0, D3W_HD);
    if d3w_live(h) == 0 {
        return D3W_X_MOVED;
    }
    if pf_r64(dc, D3W_HD, D3W_D_NR) > D3W_RS || pf_r64(dc, D3W_HD, D3W_D_XN) > D3W_XMAX {
        return D3W_X_BAD;
    }
    d3r_base_begin(wadd(pf_r64(dc, D3W_HD, D3W_D_ROPS), pf_r64(dc, D3W_HD, D3W_D_XO)));
    let rc = 0;
    if d3t_w_nobase() == 0 {
        rc = d3w_apply();
    }
    d3w_v[9] = d3r_base_end();
    if d3w_held(h) == 0 {
        return D3W_X_MOVED;
    }
    if rc != 0 {
        return rc;
    }
    d3w_ct[11] = wsub(r3s_now(), t0);
    d3w_ct[14] = wadd(d3w_ct[14], 1);
    return 0;
}

// The copied descriptor's ring segments, then its export, into the base:
// 0, or d3c_ring_apply's code at the first that stops it. Sets d3w_smin,
// d3w_emax (the segments' bytes), d3w_pre_ops and d3w_pre_rbytes.
fn d3w_apply() -> u64 {
    let dc = bufaddr(d3w_d);
    let nr = pf_r64(dc, D3W_HD, D3W_D_NR);
    let nowipe = d3t_w_nowipe();
    d3w_v[12] = D3W_MAX;
    d3w_v[13] = 0;
    d3w_ct[12] = 0;
    d3w_ct[13] = 0;
    let rc = 0;
    let i = 0;
    while i < nr && i < D3W_RS && rc == 0 fuel D3W_RS {
        let so = D3W_D_SEG + 24 * i;
        let s = pf_r64(dc, D3W_HD, so);
        let nb = pf_r64(dc, D3W_HD, so + 8);
        if s < d3w_v[12] {
            d3w_v[12] = s;
        }
        if wadd(s, nb) > d3w_v[13] {
            d3w_v[13] = wadd(s, nb);
        }
        rc = d3c_ring_apply(0, s, nb, pf_r64(dc, D3W_HD, so + 16), nowipe);
        d3w_ct[12] = wadd(d3w_ct[12], d3c_nops[0]);
        d3w_ct[13] = wadd(d3w_ct[13], nb);
        i = i + 1;
    }
    let xn = pf_r64(dc, D3W_HD, D3W_D_XN);
    if rc == 0 && xn > 0 {
        rc = d3c_ring_apply(1, pf_r64(dc, D3W_HD, D3W_D_XS), xn, pf_r64(dc, D3W_HD, D3W_D_XO), nowipe);
        d3w_ct[12] = wadd(d3w_ct[12], d3c_nops[0]);
    }
    return rc;
}

// After the last read of hand h's base (the copied descriptor's segments
// and export): 1 when none of those bytes can have been rewritten since
// and the hand still holds. Each word is read after the reads it covers,
// the hands started last (d3w_live).
fn d3w_held(h: u64) -> u64 {
    let dc = bufaddr(d3w_d);
    let nr = pf_r64(dc, D3W_HD, D3W_D_NR);
    let xs = pf_r64(dc, D3W_HD, D3W_D_XS);
    let xn = pf_r64(dc, D3W_HD, D3W_D_XN);
    let cl = pf_r64(d3w_desc(h), D3W_HD, D3W_D_CUTLO);
    let hm = 0;
    if nr > 0 {
        hm = d3x_cr(D3X_HMAX);
    }
    let xe = d3w_cr(D3W_C_XEND);
    if d3w_live(h) == 0 {
        return 0;
    }
    if nr > 0 && (cl < d3w_v[13] || hm > wadd(d3w_v[12], d3x_ringb())) {
        return 0;
    }
    if xn > 0 && xe > wadd(xs, D3W_XB) {
        return 0;
    }
    return 1;
}

unitless d3w_cr.off "an offset in the workers control page, kept u64: callers pass D3W_C_* consts and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
unitless d3w_cw.off "an offset in the workers control page, kept u64: callers pass D3W_C_* consts and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
