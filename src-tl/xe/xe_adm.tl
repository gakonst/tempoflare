// xe_adm.tl: xe's admission, prefix xad_ (public: xe_adm_*), docs/engine/
// xe_intake.md section 5. Admission takes batches of decoded records (XR,
// xe_rec.tl) and, per record:
//   (a) dedup: the replay hash against a pending table of every pooled
//       transaction (open addressing, XAD_PT cells, removal by backward shift);
//   (b) the head's checks: valid_after <= now < valid_before, valid_before -
//       now <= 300 s (the nonce precompile's MAX_EXPIRY_SECS, T11+), gas
//       limit at least the intrinsic gas and at most the head's cap, max fee
//       per gas at least the base fee (xe_adm_head);
//   (c) seen: the committed seen[replay hash] (xe_adm_seen) not above now;
//   (d) balance: the committed pathUSD balance (xe_adm_bal) covers this
//       pool's pending debits of the sender plus this transaction's max fee
//       (ceil(gas limit * max fee per gas / 10^12), as hd_spend) and, for a
//       pathUSD transfer, its amount;
//   (e) account indexes and balance columns (xe_adm_idx, xe_adm_col); a
//       sender or recipient with no index (the index full, or xe_aix's
//       XAI_SLOW: an address in its stash) is admitted as the general tier
//       (no hot bit or kind, no columns, XR_NOIDX), its debits keyed by its
//       address (xad_dkey). The checks find the sender's index (xai_find,
//       xe_adm_bal gets XR_NOIDX for a new one); a new sender is inserted
//       only once its transaction passed every check, and only with a
//       committed balance above 0, and a recipient only for a sender with
//       an index, so refused and unfunded senders never fill the index
//       (which never frees an index).
// An admitted record is copied once into the pool (xe_adm_init's cap slots:
// cap records of 256 bytes, then XAD_RAWC raw bytes per slot; the pooled
// record's raw_ref is the raw bytes' offset in the pool's memory) and its slot ref (u32) written,
// in arrival order, to the caller's array and to the in-process ready
// queue. Every record's verdict (XR_F_ADMIT, or a refusal code in flags bits
// 8-15) is written into the caller's record, where its producer reads it.
// Every table is fixed-size and faulted in by xe_adm_init, and nothing walks
// the pool: a finalized block's refs free their slots, pending cells and
// debits in O(block) (xe_adm_fin).
//
// The interface is in-process and ring-free (the processes and rings around
// it are the thread-per-core lane's):
//   xe_adm_init(mem, memn, cap)       cap pool slots (XAD_PMIN0 .. XAD_PMAX,
//                                     chosen at startup: xe_seam_node.tl
//                                     xe_adm_size); mem: memn bytes the
//                                     caller maps (shared, before forking
//                                     readers), at least cap * XAD_SLOTB
//   xe_adm_head(now, base_fee, cap)   the head's facts
//   xe_adm_batch(recs, n, raw, rawn, out) -> admitted
//                                     n contiguous XR records at recs; each
//                                     one's raw bytes at raw + raw_ref
//                                     (rawn bytes); the admitted refs to out
//                                     (u32 each, n of room)
//   xe_adm_pop(out, max) -> n         refs from the ready queue (u32 each):
//                                     requeued ones first, then arrival order
//   xe_adm_requeue(ref)               a ref the kernel deferred
//   xe_adm_fin(refs, n) -> freed      refs (u32 each) leaving the pool
//   xe_adm_rec(ref), xe_adm_raw(ref)  a pooled record and its raw bytes
//   xe_adm_fp_init()                  after xm_open: the footprint slots of
//                                     region XM_R_FP (xe_adm_plan plans it)
//   xe_adm_fps(refs, n, reg) -> kept the admitted refs' footprints in the
//                                     region at reg (XM_R_FP's), right after
//                                     the xe_adm_batch that admitted them
//                                     (below)
//   xe_adm_fp(ref)                    its footprint slot, or XR_FP_NONE
//   xe_adm_part(lo, hi, flo, fhi)     before any record: this process takes
//                                     only pool slots lo..hi and footprint
//                                     slots flo..fhi (two processes over one
//                                     slab, src-tl/xe/xe_in.tl)
// Single-threaded: one process (or thread) calls all of it; with
// xe_adm_part, one per process over disjoint slots of one slab.
//
// Footprints (docs/engine/xe_state_iface.md "Footprints"). A general-tier
// record (XR_F_HOT cleared) gets XR_FP_SLOT = XR_FP_NONE when admitted;
// xe_adm_fps then gives each one whose raw 0x76 transaction has exactly one
// call, with value 0, that runs a spec-defined op (the seam xe_adm_fpc,
// node/import.tl imp_fp_call: a TIP-20's transfer, transferWithMemo,
// transferFrom, mint, burn or approve) of at most XFP_EMAX entries a slot
// of region XM_R_FP (xe_rec.tl's layout) from a free stack of XFP_NS: the
// count word and the entries, then the slot id at the pooled record's
// XR_FP_SLOT. Any other (more calls, a value, another target, no op, more
// entries, no free slot) keeps XR_FP_NONE. The leader interns a slot's
// entries into xe's key table (src-tl/xe/xe_fp.tl xfp_intern) before the
// transaction runs; the slot is freed with the pool slot (xad_free: drop,
// fin). The footprint is a call of its own, after xe_adm_batch: imp_fp_call
// hashes its slots (keccak, which has no static bound), so xe_adm_fps and
// xad_fp_take carry no @insns, and the functions admission budgets
// (xad_free, xe_adm_drop and the rest) reach no keccak.
//
// Seams (link-time, defined by the build: src-tl/xe/xe_seam_node.tl in the
// node, or a test driver):
//   xe_adm_seen(slot32) -> u64         committed seen value (2^64 - 1: wider)
//   xe_adm_bal(sender20, idx, out16)   0 and the committed pathUSD balance
//                                      (u128 LE, saturated) in out16, or a
//                                      refusal code (XadRej.Acct)
//   xe_adm_idx(addr20) -> u32          the account index (inserted when new),
//                                      or none: any answer >= XAD_NOIX
//                                      (XR_NOIDX when the index is full,
//                                      xe_aix's XAI_SLOW for its stash)
//                                      (xe_aix.tl's xai_insert)
//   xe_adm_col(token20) -> u16         the token's balance column (the
//                                      kernel's token id, below XAD_NTOK), or
//                                      XR_NOCOL: the transaction is admitted
//                                      as the general tier (the node's:
//                                      xe_adm_tcol below)
//   xe_adm_hot(token20) -> 0 / 1       1 when the token may run the hot kind
//                                      (its transfer policy is ALLOW_ALL at the
//                                      head); else the transaction is admitted
//                                      as the general tier: XR_F_HOT cleared,
//                                      no token column (asked once per token
//                                      per head, xad_hotq's cache)
//   xe_adm_fpc(c20, snd20, inp, n, out6144) -> entries
//                                      the storage footprint of the call
//                                      inp[0..n] by snd20 to c20 (gen0's
//                                      128-byte entries at out), XAD_NONE
//                                      when it runs no spec-defined op
// Reads of committed state race the kernel's writers and are advisory: the
// kernel checks everything again. A transaction whose debit was committed
// but not yet finalized counts twice (state and pending): conservative.
//
// Budget (bench box target): xe_adm_batch at most 0.5 us per record,
// xe_adm_fin and xe_adm_pop at most 0.1.
//
// Static instruction budgets (@insns, tl0c/cost.tl): each is the function's
// static bound when it was set, the largest over the builds that link this
// file (the test and bench drivers' seams, xe_seam_node.tl's), a ratchet
// that only goes down; nothing is priced on trust (no @cost). The pending
// and debit tables (XAD_PT cells each, the homes in use the power of two
// at least 4 * cap: load <= 1/4) probe at most XAD_PCAP
// (16) cells from a key's home, and every key lies within XAD_PCAP of its
// home: an insert takes only such a cell, and a removal's backward shift
// only moves keys toward their homes. A probe run of XAD_PCAP cells with
// no free cell is refused as a full pool (XadRej.Full, counted:
// xe_adm_count(16)); a backward shift walks at most XAD_SCAP (16) cells and
// otherwise leaves a tombstone (counted: xe_adm_count(17)), which probes
// pass over and inserts reuse. At load <= 1/4 a run of 16 occupied cells
// and a cluster of 16 are vanishingly rare (simulated: no displacement
// of 12 or more over 2^17 inserts into 2^19 cells, the longest cluster
// 15); the property test forces both with lowered caps
// (xe_adm_test_cap). In the node the seams' state reads have no static
// bound (xe_seam_node.tl), so xe_adm_one, xe_adm_batch and xad_hotq carry
// no @insns; every other function on the per-transaction path does.
// Cost-model targets: admission 1,500 instructions a transaction
// excluding keccak and ecrecover, pop 60 (xad_pop1 and its u32 store:
// 53), fin 200 (xad_free: the static bound of its two capped probes and
// shifts is the worst case; the expected walk is a few cells).

@deterministic;

const XAD_HALT = 90;
// The pool's size is chosen at startup (xe_adm_init's cap, the node's
// xe_seam_node.tl xe_adm_size); the private tables are sized here for the
// largest, XAD_PMAX, and only the part a cap uses is ever touched.
const XAD_PMAX = 524288;       // pool slots at most (2^19): every per-slot table's size
const XAD_PMK = XAD_PMAX - 1;
const XAD_PMIN = 262144;       // the node's pool slots at least (2^18)
const XAD_PMIN0 = 1024;        // xe_adm_init's cap at least (drivers and tests)
const XAD_RAWC = 512;          // raw bytes per slot
const XAD_SLOTB = XR_SZ + XAD_RAWC;   // shared bytes a slot: its record, its raw bytes
const XAD_MEMMAX = XAD_PMAX * XAD_SLOTB;
// Bytes a slot costs at most, all processes together: the shared slab
// (XAD_SLOTB) and the ready and fin rings (2 x 4 B, rounded up to a power
// of two: 16), the pending and debit tables' homes in use (up to 8 cells a
// slot at 16 + 32 B: 384), admission's per-slot tables (7 x 8 B: 56) and
// the leader's (xe_src_adm.tl: 3 x 8 + 2 B: 26), rounded up. The node's
// xe_adm_size spends at most a fraction of memory.max at this price.
const XAD_SLOTCOST = 1280;
const XAD_PT = 4 * XAD_PMAX;   // pending table cells (2^21): key, ref + 1
const XAD_PTM = XAD_PT - 1;
const XAD_PTW = 2 * XAD_PT;
const XAD_DT = 4 * XAD_PMAX;   // debit table cells (2^21): idx + 1, count, lo, hi
const XAD_DTM = XAD_DT - 1;
const XAD_DTW = 4 * XAD_DT;
const XAD_HSH = 43;            // the homes' hash: its top 21 bits (XAD_PT cells)
const XAD_PCAP = 16;           // cells a probe reads at most (from the key's home)
const XAD_SCAP = 16;           // cells a backward shift walks at most
const XAD_PRUN = 2 * XAD_PT;  // xad_pfind: no match and no free cell in the probe run
const XAD_TOMB = 9223372036854775808;   // a tombstone: the pending cell's ref + 1, the debit cell's key
const XAD_BMAX = 256;          // records per xe_adm_batch call (a front worker's batch)
const XAD_EXPIRY = 300;
const XAD_FEEDIV = 1000000000000;
const XAD_NONE = 18446744073709551615;
const XAD_NTOK = 4;            // token columns: the kernel's XE_NTOK (xe_kern.tl)

// refusal codes (XR flags bits 8-15)
// The flags a verdict keeps: all but the admitted bit (2) and the refusal
// code (bits 8-15); the calldata's offset (bits 16-27, XR_CD_SHIFT) and the
// hot kind stay. 0xffff00fb.
const XAD_FLKEEP = 4294902011;

enum XadRej {
    Shape = 1, // not the hot shape, no sender, or raw bytes over XAD_RAWC or outside the batch's
    Dup, // already pending
    Early, // now < valid_after
    Expired, // valid_before <= now
    Window, // valid_before - now > 300
    Gas, // gas limit below the intrinsic gas or over the cap
    Fee, // max fee per gas below the base fee
    Seen, // committed seen[replay] > now
    Bal, // balance below pending debits + this one
    Full, // the pool is full
    Idx, // unused: a transaction with no account index is admitted as the general tier
    Acct, // the sender's account refused (code, unreadable)
    Head, // no head facts yet
    // xe_in.tl's own verdicts, in the same flags byte:
    Incl, // the head shows it included (pl_admit's replay error)
    Fwd, // today's path decided this transaction before
    Wait, // not a verdict: admission's process parked the record (its sender's balance not published yet) and writes the verdict into its entry later
}
const XAD_NOIX = 4294967294;   // xe_adm_idx answers at or above it carry no index (XAI_SLOW, XR_NOIDX)
const XAD_DKX = 4294967296;    // debit keys of senders with no index: XAD_DKX + a fold of the address
const XAD_DKG = 4611686018427387904;   // xe_adm_put's records: live, with no debit cell (2^62)

var xad_ready: u64;
var xad_mem0: u64;             // the pool's memory (xad_memn bytes, the caller's)
var xad_memn: u64;             // its bytes: xad_pn * XAD_SLOTB
@range(524288) var xad_pn: u64;    // pool slots (xe_adm_init's cap, at most XAD_PMAX)
var xad_rawb: u64;             // the raw bytes' offset in the pool's memory: xad_pn * XR_SZ
var xad_pt: [u64; XAD_PTW];    // pending: key (replay hash bytes 0..8), ref + 1
var xad_dt: [u64; XAD_DTW];    // debits: sender idx + 1, count, lo, hi
@range(16) var xad_pc: u64;    // the probe cap in use: XAD_PCAP (tests lower it)
@range(16) var xad_sc: u64;    // the shift cap in use: XAD_SCAP (tests lower it)
var xad_hmp: u64;              // the homes in use: xad_hm(cap) (tests narrow them)
var xad_qmk: u64;              // the ready and requeue rings' mask: xad_p2m(cap), so they stay in the first pages
var xad_hmd: u64;
var xad_n_run: u64;            // refusals for a probe run with no free cell
var xad_n_tomb: u64;           // tombstones a capped shift left
var xad_fs: [u64; XAD_PMAX];   // free slots (a stack)
@range(524288) var xad_nf: u64;
var xad_live: [u64; XAD_PMAX]; // the debit cell's key while pooled (0: free)
var xad_nlo: [u64; XAD_PMAX];  // the debit each pooled tx holds
var xad_nhi: [u64; XAD_PMAX];
var xad_rdq: [u64; XAD_PMAX];  // the ready queue (FIFO of refs)
var xad_rh: u64;
var xad_rt: u64;
var xad_lq: [u64; XAD_PMAX];   // requeued refs (FIFO, popped first)
var xad_lh: u64;
var xad_lt: u64;
var xad_bl: [u8; 16];          // xe_adm_bal's answer
var xad_now: u64;              // the head's facts
var xad_base: u64;
var xad_cap: u64;
var xad_hok: u64;
var xad_hgen: u64;             // heads seen (xe_adm_head calls): a seam's per-head cache key
var xad_fcol: u64;
var xad_vb: u64;               // the record's valid_before while xe_adm_seen runs (a seam may read it)
var xad_hk0: [u64; 8];        // xad_hotq's cache: token words 0..8, 8..16, 12..20
var xad_hk1: [u64; 8];
var xad_hk2: [u64; 8];
var xad_hv: [u64; 8];         // its verdict + 1 (0: empty); cleared by a new head
var xad_path: [u8; 32];        // pathUSD, 0x20c0 then 18 zero bytes
var xad_tk0: [u64; 4];         // the token columns' addresses (xe_adm_tcol): words 0..8, 8..16, 12..20
var xad_tk1: [u64; 4];
var xad_tk2: [u64; 4];
var xad_ntk: u64;              // columns taken
var xad_n_in: u64;             // counters
var xad_n_ok: u64;
var xad_n_put: u64;            // general records pooled by xe_adm_put
var xad_n_fin: u64;
var xad_n_rq: u64;
var xad_n_ref: [u64; 16];      // refusals by code
var xad_fpon: u64;             // 1 once xe_adm_fp_init found region XM_R_FP
var xad_fps: [u64; 16384];     // free footprint slots (a stack of XFP_NS)
@range(16384) var xad_nfp: u64;
var xad_fpr: [u64; XAD_PMAX];  // per pool slot: its footprint slot + 1 (0: none)
var xad_fpb: [u8; 6144];       // xe_adm_fpc's entries (at most 48)
var xad_inb: [u8; 512];        // the call's input (XAD_RAWC)
var xad_ho: u64;               // xad_rlp: the item's payload offset, length, kind (1 list)
var xad_hl: u64;
var xad_hk: u64;
var xad_cto: u64;              // xad_call: the call's target and input in the raw bytes
var xad_cio: u64;
var xad_cil: u64;
var xad_n_fp: u64;             // footprints kept
var xad_n_fpno: u64;           // general records without one (no single call, no op, over XFP_EMAX)
var xad_n_fpfull: u64;         // general records without one because no slot was free

// ---- 128-bit helpers ----
var xad_hi: u64;               // the high word of the last xad_mul / xad_fee
@range(524288) var xad_ncap: u64;  // the pool slots this process's admission takes (xad_pn, or xe_adm_part's)

// a * b: the low 64 bits; the high 64 in xad_hi.
@insns(65)
@total fn xad_mul(a: u64, b: u64) -> u64 {
    let a0 = a & 4294967295;
    let a1 = a >> 32;
    let b0 = b & 4294967295;
    let b1 = b >> 32;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 32) + (p01 & 4294967295) + (p10 & 4294967295);
    xad_hi = wadd(wadd(p11, p01 >> 32), wadd(p10 >> 32, mid >> 32));
    return wmul(a, b);
}

// ceil(gl * mf / 10^12): the max fee in pathUSD's units (hd_spend); the
// high word in xad_hi.
@insns(542)
@total fn xad_fee(gl: u64, mf: u64) -> u64 {
    let lo = xad_mul(gl, mf);
    let hi = xad_hi;
    if hi == 0 && lo <= 18446744073709551615 - XAD_FEEDIV {
        xad_hi = 0;
        return (lo + XAD_FEEDIV - 1) / XAD_FEEDIV;
    }
    // hi:lo + 10^12 - 1, then long division by 10^12 in 16-bit digits
    let s = wadd(lo, XAD_FEEDIV - 1);
    if s < lo {
        hi = wadd(hi, 1);
    }
    let qh = 0;
    let ql = 0;
    let rem = 0;
    let k = 0;
    while k < 8 fuel 8 {
        let d = 0;
        if k < 4 {
            d = (hi >> (48 - 16 * k)) & 65535;
        } else {
            d = (s >> (48 - 16 * (k - 4))) & 65535;
        }
        let cur = (rem << 16) | d;
        let q = cur / XAD_FEEDIV;
        rem = cur % XAD_FEEDIV;
        qh = (qh << 16) | (ql >> 48);
        ql = (ql << 16) | (q & 65535);
        k = k + 1;
    }
    xad_hi = qh;
    return ql;
}

// ---- tables ----

@insns(16)
@total fn xad_ph(key: u64) -> u64 {
    return (wmul(key, 0x9E3779B97F4A7C15) >> XAD_HSH) & xad_hmp & XAD_PTM;
}

@insns(16)
@total fn xad_dh(key: u64) -> u64 {
    return (wmul(key, 0xC2B2AE3D27D4EB4F) >> XAD_HSH) & xad_hmd & XAD_DTM;
}

// The k bytes at off of the pool's memory (xad_memn bytes: xad_pn records,
// then their raw bytes).
@insns(26) @trusted("xad_mem0 is 0 or the block passed to xe_adm_init (its @span(mem, memn), proven at that call) and xad_memn at most its memn (checked there; their only assignments), which its caller keeps mapped; off <= xad_memn and k <= xad_memn - off are checked; halts otherwise or on 0") @span(return, k) fn xad_at(off: Off, k: Len) -> u64 {
    if xad_mem0 == 0 || off > xad_memn || k > xad_memn - off {
        exit(XAD_HALT);
    }
    return xad_mem0 + off;
}

// The pool record of slot ref (a slot of the pool's: below xad_pn).
@insns(32)
@span(return, XR_SZ) fn xad_rec(ref: u64) -> u64 {
    return xad_at(XR_SZ * (ref & XAD_PMK), XR_SZ);
}

// Its raw bytes (XAD_RAWC).
@insns(37)
@span(return, XAD_RAWC) fn xad_raw(ref: u64) -> u64 {
    return xad_at(wadd(xad_rawb, XAD_RAWC * (ref & XAD_PMK)), XAD_RAWC);
}

// 1 when the 32 bytes at a and b are equal.
@insns(54)
@total @span(a, 32, b, 32) fn xad_eq32(a: u64, b: u64) -> u64 {
    return load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24);
}

// The pending cell of record r's replay hash: its index with a live cell
// (a duplicate), or XAD_PT + the free cell where it would go (the first
// tombstone of its probe run, else the empty cell ending it), or XAD_PRUN
// when its xad_pc cells from home hold neither (the caller refuses it as a
// full pool, counted). A key not found within xad_pc cells is not pending
// (xe_adm.tl's header).
@insns(1685)
@span(r, XR_SZ) fn xad_pfind(r: u64) -> u64 {
    let key = load64(r + XR_REPLAY);
    let i = xad_ph(key);
    let fr = XAD_PRUN;
    let n = 0;
    while n < XAD_PCAP && n < xad_pc fuel XAD_PCAP {
        let v = xad_pt[2 * i + 1];
        if v == 0 {
            if fr == XAD_PRUN {
                return XAD_PT + i;
            }
            return fr;
        }
        if v == XAD_TOMB {
            if fr == XAD_PRUN {
                fr = XAD_PT + i;
            }
        } else {
            if xad_pt[2 * i] == key {
                let o = xad_rec(wsub(v, 1));
                if xad_eq32(o + XR_REPLAY, r + XR_REPLAY) {
                    return i;
                }
            }
        }
        i = (i + 1) & XAD_PTM;
        n = n + 1;
    }
    return fr;
}

@insns(42)
@total fn xad_pput(i: u64, key: u64, ref: u64) -> u64 {
    let c = i & XAD_PTM;
    if xad_pt[2 * c + 1] == 0 || xad_pt[2 * c + 1] == XAD_TOMB {
        xad_pt[2 * c] = key;
        xad_pt[2 * c + 1] = ref + 1;
    }
    return 0;
}

// Removes ref's pending cell (key its replay hash's first word): backward
// shift, so no tombstones unless the shift walks xad_sc cells (counted).
@insns(1454)
fn xad_pdel(key: u64, ref: u64) -> u64 {
    let i = xad_ph(key);
    let n = 0;
    while n < XAD_PCAP && n < xad_pc && xad_pt[2 * i + 1] != ref + 1 fuel XAD_PCAP {
        if xad_pt[2 * i + 1] == 0 {
            return 0;               // not there
        }
        i = (i + 1) & XAD_PTM;
        n = n + 1;
    }
    if n >= XAD_PCAP || n >= xad_pc {
        return 0;
    }
    let j = i;
    let end = 0;
    n = 0;
    while n < XAD_SCAP && n < xad_sc fuel XAD_SCAP {
        j = (j + 1) & XAD_PTM;
        let v = xad_pt[2 * j + 1];
        let g = wsub(j, i) & XAD_PTM;
        if v == 0 || g >= xad_pc {
            end = 1;                // an empty cell, or past every key that may fill i
            break;
        }
        let d = 0;
        if v != XAD_TOMB {
            d = wsub(j, xad_ph(xad_pt[2 * j])) & XAD_PTM;
        }
        if d >= g {
            xad_pt[2 * i] = xad_pt[2 * j];
            xad_pt[2 * i + 1] = v;
            i = j;
        }
        n = n + 1;
    }
    xad_pt[2 * i] = 0;
    xad_pt[2 * i + 1] = 0;
    if end == 0 {
        xad_pt[2 * i + 1] = XAD_TOMB;   // the walk's cap: a key past it may need i
        xad_n_tomb = wadd(xad_n_tomb, 1);
    }
    return 0;
}

// The debit cell of key (sender idx + 1): its index, live or the free cell
// where it would go (the first tombstone of its probe run, else the empty
// cell ending it), or XAD_DT when its xad_pc cells from home hold neither.
@insns(431)
fn xad_dfind(key: u64) -> u64 {
    let i = xad_dh(key);
    let fr = XAD_DT;
    let n = 0;
    while n < XAD_PCAP && n < xad_pc fuel XAD_PCAP {
        let v = xad_dt[4 * i];
        if v == key {
            return i;
        }
        if v == 0 {
            if fr == XAD_DT {
                return i;
            }
            return fr;
        }
        if v == XAD_TOMB && fr == XAD_DT {
            fr = i;
        }
        i = (i + 1) & XAD_DTM;
        n = n + 1;
    }
    return fr;
}

// Adds lo:hi to key's debit (a new cell when it has none).
@insns(89)
@total fn xad_dadd(i: u64, key: u64, lo: u64, hi: u64) -> u64 {
    let c = i & XAD_DTM;
    if xad_dt[4 * c] == 0 || xad_dt[4 * c] == XAD_TOMB {
        xad_dt[4 * c] = key;
        xad_dt[4 * c + 1] = 0;
        xad_dt[4 * c + 2] = 0;
        xad_dt[4 * c + 3] = 0;
    }
    if xad_dt[4 * c] != key {
        return 0;
    }
    let l = wadd(xad_dt[4 * c + 2], lo);
    let h = wadd(xad_dt[4 * c + 3], hi);
    if l < lo {
        h = wadd(h, 1);
    }
    xad_dt[4 * c + 1] = wadd(xad_dt[4 * c + 1], 1);
    xad_dt[4 * c + 2] = l;
    xad_dt[4 * c + 3] = h;
    return 0;
}

// Takes lo:hi off key's debit; the cell goes (backward shift, capped as
// xad_pdel's) with its last transaction.
@insns(1794)
fn xad_dsub(key: u64, lo: u64, hi: u64) -> u64 {
    let f = xad_dfind(key);
    if f >= XAD_DT {
        return 0;
    }
    let i = f & XAD_DTM;
    if xad_dt[4 * i] != key {
        return 0;
    }
    let cnt = xad_dt[4 * i + 1];
    if cnt > 1 {
        let l = xad_dt[4 * i + 2];
        let h = wsub(xad_dt[4 * i + 3], hi);
        if l < lo {
            h = wsub(h, 1);
        }
        xad_dt[4 * i + 1] = cnt - 1;
        xad_dt[4 * i + 2] = wsub(l, lo);
        xad_dt[4 * i + 3] = h;
        return 0;
    }
    let j = i;
    let end = 0;
    let n = 0;
    while n < XAD_SCAP && n < xad_sc fuel XAD_SCAP {
        j = (j + 1) & XAD_DTM;
        let v = xad_dt[4 * j];
        let g = wsub(j, i) & XAD_DTM;
        if v == 0 || g >= xad_pc {
            end = 1;
            break;
        }
        let d = 0;
        if v != XAD_TOMB {
            d = wsub(j, xad_dh(v)) & XAD_DTM;
        }
        if d >= g {
            xad_dt[4 * i] = v;
            xad_dt[4 * i + 1] = xad_dt[4 * j + 1];
            xad_dt[4 * i + 2] = xad_dt[4 * j + 2];
            xad_dt[4 * i + 3] = xad_dt[4 * j + 3];
            i = j;
        }
        n = n + 1;
    }
    xad_dt[4 * i] = 0;
    xad_dt[4 * i + 1] = 0;
    xad_dt[4 * i + 2] = 0;
    xad_dt[4 * i + 3] = 0;
    if end == 0 {
        xad_dt[4 * i] = XAD_TOMB;
        xad_n_tomb = wadd(xad_n_tomb, 1);
    }
    return 0;
}

// ---- setup ----

// The power of two at least x (1 .. XAD_PT), less 1: a mask.
@insns(30)
@total fn xad_p2m(x: u64) -> u64 {
    if x > XAD_PT {
        return XAD_PTM;
    }
    if x <= 1 {
        return 0;
    }
    x = x - 1;
    x = x | (x >> 1);
    x = x | (x >> 2);
    x = x | (x >> 4);
    x = x | (x >> 8);
    x = x | (x >> 16);
    return x & XAD_PTM;
}

// The pending and debit tables' homes for cap pool slots (at most
// XAD_PMAX): a mask, the power of two at least 4 * cap (load <= 1/4), at
// least 1,024 cells.
@insns(36)
@total fn xad_hm(cap: u64) -> u64 {
    if cap > XAD_PMAX {
        return XAD_PTM;
    }
    return xad_p2m(4 * cap) | 1023;
}

// Sets admission up with cap pool slots (XAD_PMIN0 .. XAD_PMAX) over the
// first cap * XAD_SLOTB of the caller's memn bytes at mem (shared memory
// when other processes read the pool). Once. 0, or 1 (cap out of range or
// memn short). Its own tables are faulted
// in by the caller where it runs (xe_in.tl xin_pop_tables in the validator,
// after the node's last fork; xe_adm_touch in a driver).
@insns(5243147)
@span(mem, memn) fn xe_adm_init(mem: u64, memn: u64, cap: u64) -> u64 {
    if xad_ready == 1 {
        return 0;
    }
    if cap < XAD_PMIN0 || cap > XAD_PMAX || memn < cap * XAD_SLOTB {
        return 1;
    }
    xad_ready = 1;
    xad_mem0 = mem;
    xad_memn = cap * XAD_SLOTB;
    xad_pn = cap;
    xad_rawb = cap * XR_SZ;
    xad_pc = XAD_PCAP;
    xad_sc = XAD_SCAP;
    xad_hmp = xad_hm(cap);
    xad_hmd = xad_hm(cap);
    xad_qmk = xad_p2m(cap) & XAD_PMK;
    let p = bufaddr(xad_path);
    store64(p, 0xc020);
    store64(p + 8, 0);
    store64(p + 16, 0);
    store64(p + 24, 0);
    let i = 0;
    while i < XAD_PMAX && i < cap fuel XAD_PMAX {
        xad_fs[i] = wsub(wsub(cap, 1), i);    // slot 0 on top
        i = i + 1;
    }
    xad_nf = cap;
    xad_ncap = cap;
    // token columns 0 and 1: pathUSD and AlphaUSD (0x20c0..01)
    xad_tk0[0] = 0xc020;
    xad_tk0[1] = 0xc020;
    xad_tk2[1] = 0x0100000000000000;
    xad_ntk = 2;
    xad_fcol = xe_adm_col(p) & 65535;
    return 0;
}

// Writes every 4 KiB page of admission's own tables once (each word with
// its own value), so their faults happen here, not on the hot path: a
// driver's, after xe_adm_init (the validator's are xe_in.tl's
// xin_pop_tables, after its last fork).
@insns(189475)
@total fn xe_adm_touch() -> u64 {
    let i = 0;
    let e = 2 * (xad_hmp + 1 + XAD_PCAP);    // the homes in use and a probe run past the last
    while i < e && i < XAD_PTW fuel 8192 {
        xad_pt[i] = xad_pt[i];
        i = i + 512;
    }
    i = 0;
    e = 4 * (xad_hmd + 1 + XAD_PCAP);
    while i < e && i < XAD_DTW fuel 16384 {
        xad_dt[i] = xad_dt[i];
        i = i + 512;
    }
    i = 0;
    e = xad_pn;
    while i < e && i < XAD_PMAX fuel 1024 {
        xad_live[i] = xad_live[i];
        xad_nlo[i] = xad_nlo[i];
        xad_nhi[i] = xad_nhi[i];
        xad_rdq[i] = xad_rdq[i];
        xad_lq[i] = xad_lq[i];
        xad_fpr[i] = xad_fpr[i];
        i = i + 512;
    }
    return 0;
}

// Tests: lower the probe cap to pc (1..XAD_PCAP), the shift cap to sc
// (1..XAD_SCAP) and narrow the homes to the first hp + 1 pending and hd + 1
// debit cells (masks), so full probe runs and tombstones happen. After
// xe_adm_init, before any record.
@insns(28)
fn xe_adm_test_cap(pc: u64, sc: u64, hp: u64, hd: u64) -> u64 {
    if pc >= 1 && pc <= XAD_PCAP {
        xad_pc = pc;
    }
    if sc >= 1 && sc <= XAD_SCAP {
        xad_sc = sc;
    }
    xad_hmp = hp & XAD_PTM;
    xad_hmd = hd & XAD_DTM;
    return 0;
}

// The head admission checks against: its timestamp (s), base fee and the
// per-transaction gas cap (0: none).
@insns(67)
@total fn xe_adm_head(now: Timestamp, base_fee: u64, gas_cap: Gas) -> u64 {
    xad_hgen = wadd(xad_hgen, 1);
    let i = 0;
    while i < 8 fuel 8 {
        xad_hv[i] = 0;
        i = i + 1;
    }
    xad_now = now;
    xad_base = base_fee;
    xad_cap = gas_cap;
    xad_hok = 1;
    return 0;
}

// ---- u32 arrays ----

@insns(49)
@total @span(p, n * 4) @pre(i < n) fn xad_st32(p: u64, n: u64, i: u64, v: u64) -> u64 {
    let a = p + i * 4;
    store8(a, v & 255);
    store8(a + 1, (v >> 8) & 255);
    store8(a + 2, (v >> 16) & 255);
    store8(a + 3, (v >> 24) & 255);
    return 0;
}

@insns(42)
@total @span(p, n * 4) @pre(i < n) fn xad_ld32(p: u64, n: u64, i: u64) -> u64 {
    let a = p + i * 4;
    return load8(a) | (load8(a + 1) << 8) | (load8(a + 2) << 16) | (load8(a + 3) << 24);
}

// ---- admission ----

@insns(51)
@total @span(r, XR_SZ) fn xad_refuse(r: u64, code: XadRej) -> u64 {
    let f = (xr_flags(r) & XAD_FLKEEP) | ((code & 255) << 8);
    store64(r + XR_COLF, (load64(r + XR_COLF) & 4294967295) | (f << 32));
    xad_n_ref[code & 15] = wadd(xad_n_ref[code & 15], 1);
    return XAD_NONE;
}

// Copies len bytes (len <= sn) from s to d.
@insns(2288)
@span(d, XAD_RAWC, s, sn) fn xad_copy(d: u64, s: u64, sn: u64, len: Len) -> u64 {
    if len > sn || len > XAD_RAWC {
        return 0;
    }
    let i = 0;
    while i < len && len - i >= 8 && i < XAD_RAWC && XAD_RAWC - i >= 8 && i < sn && sn - i >= 8 fuel 64 {
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    // the tail: under 8 bytes (len <= XAD_RAWC and len <= sn, checked above,
    // so the word loop stopped at len - i < 8)
    let t = 0;
    while i < len && i < XAD_RAWC && i < sn && t < 8 fuel 8 {
        store8(d + i, load8(s + i));
        i = i + 1;
        t = t + 1;
    }
    return 0;
}

// Copies the 256-byte record s to d.
@insns(527)
@total @span(d, XR_SZ, s, XR_SZ) fn xad_copyr(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store64(d + 8 * i, load64(s + 8 * i));
        i = i + 1;
    }
    return 0;
}

// The kernel's token column of the TIP-20 at t (its token id: the
// balance column, XM_CFG and XM_COLL index of xe_kern.tl): 0 pathUSD,
// 1 AlphaUSD (set by xe_adm_init), 2 and 3 the next two distinct tokens
// asked for (first come, fixed for the pool's life), else XR_NOCOL (the
// general tier). At most XAD_NTOK compares. The node's xe_adm_col.
@insns(113)
@span(t, 20) fn xe_adm_tcol(t: u64) -> u64 {
    let w0 = load64(t);
    let w1 = load64(t + 8);
    let w2 = load64(t + 12);
    let n = xad_ntk;
    let i = 0;
    while i < n && i < XAD_NTOK fuel 4 {
        if xad_tk0[i] == w0 && xad_tk1[i] == w1 && xad_tk2[i] == w2 {
            return i;
        }
        i = i + 1;
    }
    if n >= XAD_NTOK {
        return XR_NOCOL;
    }
    xad_tk0[n] = w0;
    xad_tk1[n] = w1;
    xad_tk2[n] = w2;
    xad_ntk = n + 1;
    return n;
}

// 1 when the token at t may run the hot kind at this head (xe_adm_hot,
// cached per head in 8 cells).
@span(t, 20) fn xad_hotq(t: u64) -> u64 {
    let w0 = load64(t);
    let w1 = load64(t + 8);
    let w2 = load64(t + 12);
    let i = wmul(w0 ^ w1 ^ w2, 0x9E3779B97F4A7C15) >> 61;
    if xad_hv[i] != 0 && xad_hk0[i] == w0 && xad_hk1[i] == w1 && xad_hk2[i] == w2 {
        return wsub(xad_hv[i], 1);
    }
    let v = 0;
    if xe_adm_hot(t) != 0 {
        v = 1;
    }
    xad_hk0[i] = w0;
    xad_hk1[i] = w1;
    xad_hk2[i] = w2;
    xad_hv[i] = v + 1;
    return v;
}

// The debit key of the sender at a with account index si: si + 1, or for a
// sender with no index (si >= XAD_NOIX) XAD_DKX + a 32-bit fold of its
// address (two such senders whose folds agree share a debit: conservative).
@insns(33)
@total @span(a, 20) fn xad_dkey(a: u64, si: u64) -> u64 {
    if si < XAD_NOIX {
        return si + 1;
    }
    let x = load64(a) ^ load64(a + 8) ^ load64(a + 12);
    return XAD_DKX | ((x ^ (x >> 32)) & 4294967295);
}

// One record r (its raw bytes at raw + raw_ref, rawn bytes there): its
// verdict written into r; the pool ref, or XAD_NONE when refused.
@refines(rfxi_ref_admit, rfxi_abs_intake) @span(r, XR_SZ, raw, rawn) fn xe_adm_one(r: u64, raw: u64, rawn: u64) -> u64 {
    xad_n_in = wadd(xad_n_in, 1);
    let fl = xr_flags(r);
    let len = xr_raw_len(r);
    let off = load64(r + XR_RAW);
    if (fl & (XR_F_HOT | XR_F_SENDER)) != (XR_F_HOT | XR_F_SENDER) || len > XAD_RAWC || off > rawn || len > rawn - off {
        return xad_refuse(r, XadRej.Shape);
    }
    // (a) dedup
    let pc = xad_pfind(r);
    if pc < XAD_PT {
        return xad_refuse(r, XadRej.Dup);
    }
    // (b) the head's checks
    if xad_hok == 0 {
        return xad_refuse(r, XadRej.Head);
    }
    let now = xad_now;
    let va = load64(r + XR_VA);
    let vb = load64(r + XR_VB);
    if va != 0 && now < va {
        return xad_refuse(r, XadRej.Early);
    }
    if vb <= now {
        return xad_refuse(r, XadRej.Expired);
    }
    if vb - now > XAD_EXPIRY {
        return xad_refuse(r, XadRej.Window);
    }
    let gl = load64(r + XR_GAS);
    if gl < xr_igas(r) || (xad_cap != 0 && gl > xad_cap) {
        return xad_refuse(r, XadRej.Gas);
    }
    let mf = load64(r + XR_MAXFEE);
    if mf < xad_base {
        return xad_refuse(r, XadRej.Fee);
    }
    // (c) seen
    xad_vb = vb;
    if xe_adm_seen(r + XR_SEEN) > now {
        return xad_refuse(r, XadRej.Seen);
    }
    // (e) the sender's index if it has one: a new sender takes one only
    // once admitted (below), so refused senders never fill the index
    let si = xai_find(r + XR_SENDER);
    let noix = 0;
    if si >= XAD_NOIX {
        si = XR_NOIDX;
    }
    // (d) balance: committed - pending >= fee (+ amount for pathUSD)
    let nlo = xad_fee(gl, mf);
    let nhi = xad_hi;
    let tok = r + XR_TOKEN;
    let path = bufaddr(xad_path);
    if load64(tok) == load64(path) && load64(tok + 8) == 0 && load64(tok + 12) == 0 {
        let al = load64(r + XR_AMT);
        let ah = load64(r + XR_AMT + 8);
        let l = wadd(nlo, al);
        let h = wadd(nhi, ah);
        if l < nlo {
            h = wadd(h, 1);
        }
        if h < nhi || (h == nhi && l < nlo) {
            return xad_refuse(r, XadRej.Bal);
        }
        nlo = l;
        nhi = h;
    }
    let dk = xad_dkey(r + XR_SENDER, si);
    let df = xad_dfind(dk);
    let dc = df & XAD_DTM;
    let tlo = nlo;
    let thi = nhi;
    if df < XAD_DT && xad_dt[4 * dc] == dk {
        let pl = xad_dt[4 * dc + 2];
        tlo = wadd(nlo, pl);
        thi = wadd(nhi, xad_dt[4 * dc + 3]);
        if tlo < pl {
            thi = wadd(thi, 1);
        }
        if thi < nhi {
            return xad_refuse(r, XadRej.Bal);
        }
    }
    let bl = bufaddr(xad_bl);
    if xe_adm_bal(r + XR_SENDER, si, bl) != 0 {
        return xad_refuse(r, XadRej.Acct);
    }
    let blo = load64(bl);
    let bhi = load64(bl + 8);
    if bhi < thi || (bhi == thi && blo < tlo) {
        return xad_refuse(r, XadRej.Bal);
    }
    // a pool slot
    if xad_nf == 0 {
        return xad_refuse(r, XadRej.Full);
    }
    // a new sender's index, now that it pays: none for a committed balance
    // of 0 (a transaction that costs it nothing is the general tier)
    if si == XR_NOIDX {
        if blo != 0 || bhi != 0 {
            si = xe_adm_idx(r + XR_SENDER);
        }
        if si >= XAD_NOIX {
            si = XR_NOIDX;
            noix = 1;
        } else {
            dk = xad_dkey(r + XR_SENDER, si);   // its debits by index from now on (a new index: none yet)
            df = xad_dfind(dk);
            dc = df & XAD_DTM;
        }
    }
    if pc >= XAD_PRUN || df >= XAD_DT {
        xad_n_run = wadd(xad_n_run, 1);
        return xad_refuse(r, XadRej.Full);     // a probe run with no free cell: counted, as a full pool
    }
    // the recipient's index (the kernel's column) only for a sender with one
    let ri = XR_NOIDX;
    if noix == 0 {
        ri = xe_adm_idx(r + XR_TO);
    } else {
        ri = xai_find(r + XR_TO);
    }
    if ri >= XAD_NOIX {
        ri = XR_NOIDX;
        noix = 1;
    }
    let tc = XR_NOCOL;
    let fc = xad_fcol;
    let hot = 0;
    if noix == 0 {
        hot = xad_hotq(tok);
    } else {
        fc = XR_NOCOL;                      // no account index: the general tier, no columns
    }
    if hot == 1 {
        tc = xe_adm_col(tok) & 65535;
        if tc >= XAD_NTOK || xad_fcol >= XAD_NTOK {
            hot = 0;                        // no kernel column: the general tier
            tc = XR_NOCOL;
        }
    }
    let top = xad_nf;
    if top == 0 {
        return xad_refuse(r, XadRej.Full);     // never: the seams leave the pool alone
    }
    xad_nf = top - 1;
    let ref = xad_fs[top - 1] & XAD_PMK;
    let d = xad_rec(ref);
    let nf = (fl & XAD_FLKEEP) | XR_F_ADMIT;
    if hot == 0 {
        nf = nf & 4294967054;               // the general tier: no hot bit, no hot kind (bits 4-7)
    }
    xr_set_colf(r, xr_token_col(r), xr_fee_col(r), nf);
    xad_copyr(d, r);
    xad_copy(xad_raw(ref), raw + off, rawn - off, len);
    store64(d + XR_RAW, wadd(xad_rawb, XAD_RAWC * ref));
    xr_set_idx(d, si, ri);
    xr_set_colf(d, tc, fc, nf);
    if (nf & XR_F_HOT) == 0 {
        xr_set_fp_slot(d, XR_FP_NONE);      // its footprint: xe_adm_fps
    }
    xad_pput(pc, load64(r + XR_REPLAY), ref);
    xad_dadd(dc, dk, nlo, nhi);
    xad_live[ref] = dk;
    xad_nlo[ref] = nlo;
    xad_nhi[ref] = nhi;
    xad_rdq[xad_rt & xad_qmk & XAD_PMK] = ref;
    xad_rt = wadd(xad_rt, 1);
    xad_n_ok = wadd(xad_n_ok, 1);
    return ref;
}

// A general-tier record another admission already checked (node/rpc_pool.tl
// pl_admit's, into the consensus process's mempool: src-tl/xe/xe_in.tl's
// mempool feed), pooled with no check of its own: no pending cell (the
// mempool deduplicated it), no debit (pl_admit checked the balance), no
// index, no columns, no footprint yet (xe_adm_fps), and onto the ready
// queue. Its len raw bytes at raw. The ref, or XAD_NONE when the pool is
// full or the bytes do not fit a slot (XAD_RAWC).
@insns(712 + 27 * len)
@span(r, XR_SZ, raw, len) fn xe_adm_put(r: u64, raw: u64, len: Len) -> u64 {
    if len == 0 || len > XAD_RAWC {
        return XAD_NONE;
    }
    let top = xad_nf;
    if top == 0 || top > XAD_PMAX {
        return XAD_NONE;
    }
    xad_nf = top - 1;
    let ref = xad_fs[top - 1] & XAD_PMK;
    let d = xad_rec(ref);
    let nf = (xr_flags(r) & 4294967054) | XR_F_ADMIT;   // no hot bit, no hot kind (bits 4-7)
    xad_copyr(d, r);
    xad_copy(xad_raw(ref), raw, len, len);
    store64(d + XR_RAW, wadd(xad_rawb, XAD_RAWC * ref));
    xr_set_idx(d, XR_NOIDX, XR_NOIDX);
    xr_set_colf(d, XR_NOCOL, XR_NOCOL, nf);
    xr_set_fp_slot(d, XR_FP_NONE);
    xad_live[ref] = XAD_DKG;
    xad_nlo[ref] = 0;
    xad_nhi[ref] = 0;
    xad_rdq[xad_rt & xad_qmk & XAD_PMK] = ref;
    xad_rt = wadd(xad_rt, 1);
    xad_n_put = wadd(xad_n_put, 1);
    return ref;
}

// A batch: n records at recs (contiguous, XR_SZ each; at most XAD_BMAX),
// their raw bytes in raw (rawn bytes, each at its record's raw_ref). The
// admitted refs go to out (u32 each, in arrival order) and to the ready
// queue; every record gets its verdict. The number admitted.
@span(recs, n * XR_SZ, raw, rawn, out, n * 4) fn xe_adm_batch(recs: u64, n: u64, raw: u64, rawn: u64, out: u64) -> u64 {
    let k = 0;
    let i = 0;
    while i < n && i < XAD_BMAX fuel 256 {
        let ref = xe_adm_one(recs + i * XR_SZ, raw, rawn);
        if ref != XAD_NONE && k < n {
            xad_st32(out, n, k, ref);
            k = k + 1;
        }
        i = i + 1;
    }
    return k;
}

// Frees pool slot ref (included in a finalized block, or dropped): its
// pending cell, its debit and the slot. 0, or 1 when ref was not pooled.
@insns(3329)
fn xad_free(ref: u64) -> u64 {
    if ref >= xad_pn || ref >= XAD_PMAX {
        return 1;
    }
    let dk = xad_live[ref];
    if dk == 0 {
        return 1;
    }
    let d = xad_rec(ref);
    xad_pdel(load64(d + XR_REPLAY), ref);
    xad_dsub(dk, xad_nlo[ref], xad_nhi[ref]);
    xad_live[ref] = 0;
    let fs = xad_fpr[ref];
    if fs != 0 {
        xad_fpr[ref] = 0;
        let k = xad_nfp;
        if k < XFP_NS {
            xad_fps[k] = (fs - 1) & XFP_NSM;
            xad_nfp = k + 1;
        }
    }
    let nf = xad_nf;
    if nf < XAD_PMAX {
        xad_fs[nf] = ref;
        xad_nf = nf + 1;
    }
    xad_n_fin = wadd(xad_n_fin, 1);
    return 0;
}

// A popped ref struck from a block (invalid at execution): it leaves the
// pool without inclusion. 0, or 1 when ref was not pooled.
@insns(3343)
fn xe_adm_drop(ref: u64) -> u64 {
    return xad_free(ref);
}

// The n refs at refs (u32 each) leave the pool (a finalized block's, or
// dropped): O(n). The number freed (a ref not pooled is skipped).
@insns(38 + 3364 * n)
@span(refs, n * 4) fn xe_adm_fin(refs: u64, n: u64) -> u64 {
    let k = 0;
    let i = 0;
    while i < n && i < XAD_PMAX fuel XAD_PMAX {
        if xad_free(xad_ld32(refs, n, i)) == 0 {
            k = wadd(k, 1);
        }
        i = i + 1;
    }
    return k;
}

// The next ref of the ready queue (the requeued ones first), or XAD_NONE.
@insns(23)
@total fn xad_pop1() -> u64 {
    if xad_lh != xad_lt {
        let r = xad_lq[xad_lh & xad_qmk & XAD_PMK];
        xad_lh = wadd(xad_lh, 1);
        return r;
    }
    if xad_rh != xad_rt {
        let q = xad_rdq[xad_rh & xad_qmk & XAD_PMK];
        xad_rh = wadd(xad_rh, 1);
        return q;
    }
    return XAD_NONE;
}

// Up to max refs into out (u32 each): the requeued ones first, in the
// order requeued, then the ready queue's in arrival order.
@insns(23 + 75 * max)
@span(out, max * 4) fn xe_adm_pop(out: u64, max: u64) -> u64 {
    let k = 0;
    while k < max && k < XAD_PMAX fuel XAD_PMAX {
        let r = xad_pop1();
        if r == XAD_NONE {
            break;
        }
        xad_st32(out, max, k, r);
        k = k + 1;
    }
    return k;
}

// A popped ref the kernel deferred: popped again before anything else.
@insns(37)
@halts("unreviewed") fn xe_adm_requeue(ref: u64) -> u64 {
    if wsub(xad_lt, xad_lh) > xad_qmk {
        exit(XAD_HALT);              // never: at most xad_pn refs exist
    }
    xad_lq[xad_lt & xad_qmk & XAD_PMK] = ref & XAD_PMK;
    xad_lt = wadd(xad_lt, 1);
    xad_n_rq = wadd(xad_n_rq, 1);
    return 0;
}

// The pooled record and raw bytes of slot ref (the kernel, the sealer).
@insns(32)
@span(return, XR_SZ) fn xe_adm_rec(ref: u64) -> u64 {
    return xad_rec(ref);
}

@insns(37)
@span(return, XAD_RAWC) fn xe_adm_raw(ref: u64) -> u64 {
    return xad_raw(ref);
}

// The bytes xe_adm_init took (0 before it ran): xe_adm_cap() * XAD_SLOTB.
@insns(10)
@total fn xe_adm_bytes() -> u64 {
    return xad_memn;
}

// The pool's slots (xe_adm_init's cap; 0 before it ran).
@insns(8)
@total fn xe_adm_cap() -> u64 {
    return xad_pn;
}

// The ready and requeue rings' mask (xe_src_adm.tl's queues take it too).
@insns(8)
@total fn xe_adm_qmk() -> u64 {
    return xad_qmk;
}

// The raw bytes' offset in the pool's memory (a pooled record's XR_RAW is
// it + XAD_RAWC * ref).
@insns(8)
@total fn xe_adm_rawb() -> u64 {
    return xad_rawb;
}

// ---- footprints ----

// After xm_open, once: the footprint slots, when region XM_R_FP is planned
// (xe_seam_node.tl xe_adm_plan) and mapped: 0, or 1 (no region: every
// general record keeps XR_FP_NONE).
@insns(98334)
fn xe_adm_fp_init() -> u64 {
    if xad_fpon == 1 {
        return 0;
    }
    if xm_isopen() == 0 || xm_len(XM_R_FP) < XFP_REGB {
        return 1;
    }
    let i = 0;
    while i < XFP_NS fuel 16384 {
        xad_fps[i] = XFP_NSM - i;     // slot 0 on top
        i = i + 1;
    }
    xad_nfp = XFP_NS;
    xad_fpon = 1;
    return 0;
}

// The RLP item at p[o..n): its end, with its payload's offset, length and
// kind (0 string, 1 list) in xad_ho, xad_hl, xad_hk; XAD_NONE when it is
// not one inside n. Lengths of at most two bytes (a raw cell holds
// XAD_RAWC); the front end took only canonical items (xe_fe.tl xfe_hdr).
@insns(93)
@total @span(p, n) @pre(n <= XAD_RAWC) fn xad_rlp(p: u64, n: u64, o: u64) -> u64 {
    if o >= n {
        return XAD_NONE;
    }
    let b = load8(p + o);
    if b < 0x80 {
        xad_ho = o;
        xad_hl = 1;
        xad_hk = 0;
        return o + 1;
    }
    let off = o + 1;
    let len = 0;
    let k = 0;
    let ll = 0;
    if b < 0xb8 {
        len = b - 0x80;
    } else if b < 0xc0 {
        ll = b - 0xb7;
    } else if b < 0xf8 {
        k = 1;
        len = b - 0xc0;
    } else {
        k = 1;
        ll = b - 0xf7;
    }
    if ll != 0 {
        if ll > 2 || off >= n || n - off < ll {
            return XAD_NONE;
        }
        len = load8(p + off);
        if ll == 2 && off + 1 < n {
            len = (len << 8) | load8(p + off + 1);
        }
        off = off + ll;
    }
    if off > n || len > n - off {
        return XAD_NONE;
    }
    xad_ho = off;
    xad_hl = len;
    xad_hk = k;
    return off + len;
}

// The call of the 0x76 transaction p[0..n) (node/tempo.tl S_TEMPO: 0 chain
// id, 1 priority fee, 2 max fee, 3 gas, 4 calls): 1 when its calls list
// holds exactly one call [to, value, input] with a 20-byte to and value 0,
// its target's offset in xad_cto and its input's offset and length in
// xad_cio, xad_cil; else 0.
@insns(1005)
@total @span(p, n) @pre(n <= XAD_RAWC) fn xad_call(p: u64, n: u64) -> u64 {
    if n < 2 || load8(p) != 0x76 {
        return 0;
    }
    let e = xad_rlp(p, n, 1);
    if e != n || xad_hk != 1 {
        return 0;
    }
    let o = xad_ho;
    let i = 0;
    while i < 4 fuel 4 {
        o = xad_rlp(p, n, o);
        if o == XAD_NONE || xad_hk != 0 {
            return 0;
        }
        i = i + 1;
    }
    let ce = xad_rlp(p, n, o);
    if ce == XAD_NONE || xad_hk != 1 {
        return 0;
    }
    let c1 = xad_rlp(p, n, xad_ho);
    if c1 != ce || xad_hk != 1 {
        return 0;                       // none, or more than one call
    }
    let q = xad_rlp(p, n, xad_ho);
    if q == XAD_NONE || xad_hk != 0 || xad_hl != 20 {
        return 0;
    }
    let to = xad_ho;
    q = xad_rlp(p, n, q);
    if q == XAD_NONE || xad_hk != 0 || xad_hl != 0 {
        return 0;                       // a value
    }
    q = xad_rlp(p, n, q);
    if q != c1 || xad_hk != 0 {
        return 0;
    }
    xad_cto = to;
    xad_cio = xad_ho;
    xad_cil = xad_hl;
    return 1;
}

// Pool slot ref's footprint (a general record, pooled, none yet): a slot
// of region XM_R_FP with its count and entries, its id at the record's
// XR_FP_SLOT and in xad_fpr; the slot, or XR_FP_NONE. reg: the region.
@insns(327501)
@span(reg, XFP_REGB) fn xad_fp_take(ref: u64, reg: u64) -> u64 {
    let d = xad_rec(ref);
    let len = xr_raw_len(d);
    if len > XAD_RAWC {
        xad_n_fpno = wadd(xad_n_fpno, 1);
        return XR_FP_NONE;
    }
    let raw = xad_raw(ref);
    if xad_call(raw, len) == 0 {
        xad_n_fpno = wadd(xad_n_fpno, 1);
        return XR_FP_NONE;
    }
    let to = xad_cto;
    let io = xad_cio;
    let il = xad_cil;
    if to > XAD_RAWC - 20 || io > XAD_RAWC || il > XAD_RAWC - io {
        xad_n_fpno = wadd(xad_n_fpno, 1);
        return XR_FP_NONE;
    }
    // the input, copied to the start of a cell-sized buffer (its span then
    // holds il bytes)
    let inb = bufaddr(xad_inb);
    xad_copy(inb, raw + io, XAD_RAWC - io, il);
    let b = bufaddr(xad_fpb);
    let m = xe_adm_fpc(raw + to, d + XR_SENDER, inb, il, b);
    if m == XAD_NONE || m == 0 || m > XFP_EMAX {
        xad_n_fpno = wadd(xad_n_fpno, 1);
        return XR_FP_NONE;
    }
    let top = xad_nfp;
    if top == 0 {
        xad_n_fpfull = wadd(xad_n_fpfull, 1);
        return XR_FP_NONE;
    }
    xad_nfp = top - 1;
    let s = xad_fps[top - 1] & XFP_NSM;
    let e = reg + XFP_CW + XFP_SLB * s;
    let w = 0;
    while w < 16 * m && w < 128 fuel 128 {
        store64(e + 8 * w, load64(b + 8 * w));
        w = w + 1;
    }
    store64(reg + 8 * s, m);
    xad_fpr[ref] = s + 1;
    xr_set_fp_slot(d, s);           // last: a reader that sees the slot sees its entries
    xad_n_fp = wadd(xad_n_fp, 1);
    return s;
}

// The footprints of the n refs at refs (u32 each): the refs xe_adm_batch
// just admitted (it wrote them to its out). Each general one pooled without
// a footprint yet gets one when it has one (xad_fp_take), in region
// XM_R_FP at reg (xm_at(XM_R_FP, XFP_REGB): the caller's, as xe_adm_init's
// mem). The number kept.
@span(refs, n * 4, reg, XFP_REGB) fn xe_adm_fps(refs: u64, n: u64, reg: u64) -> u64 {
    if xad_fpon == 0 {
        return 0;
    }
    let k = 0;
    let i = 0;
    while i < n && i < XAD_PMAX fuel XAD_PMAX {
        let ref = xad_ld32(refs, n, i) & XAD_PMK;
        if xad_live[ref] != 0 && xad_fpr[ref] == 0 && (xr_flags(xad_rec(ref)) & XR_F_HOT) == 0 {
            if xad_fp_take(ref, reg) != XR_FP_NONE {
                k = wadd(k, 1);
            }
        }
        i = i + 1;
    }
    return k;
}

// Pool slot ref's footprint slot (its count word and entries in region
// XM_R_FP: xe_rec.tl's layout), or XR_FP_NONE.
@insns(24)
@total fn xe_adm_fp(ref: u64) -> u64 {
    if ref >= xad_pn || ref >= XAD_PMAX || xad_live[ref] == 0 {
        return XR_FP_NONE;
    }
    let v = xad_fpr[ref];
    if v == 0 {
        return XR_FP_NONE;
    }
    return (v - 1) & XFP_NSM;
}

// Footprints kept (0), general records without one (1), without one for
// want of a free slot (2), free slots (3).
@insns(17)
@total fn xe_adm_fpcount(k: u64) -> u64 {
    if k == 0 {
        return xad_n_fp;
    }
    if k == 1 {
        return xad_n_fpno;
    }
    if k == 2 {
        return xad_n_fpfull;
    }
    return xad_nfp;
}

// ---- counters and audits (tests) ----

// Sender idx's pending debit: the low word (the high in xad_hi); 0 when it
// has none.
@insns(433)
fn xe_adm_debit(idx: u64) -> u64 {
    return xad_debit_k(wadd(idx, 1));
}

// The pending debit of the sender at a when it has no account index.
@insns(450)
@span(a, 20) fn xe_adm_debit_a(a: u64) -> u64 {
    return xad_debit_k(xad_dkey(a, XR_NOIDX));
}

@insns(418)
fn xad_debit_k(k: u64) -> u64 {
    let f = xad_dfind(k);
    let i = f & XAD_DTM;
    if f >= XAD_DT || xad_dt[4 * i] != k {
        xad_hi = 0;
        return 0;
    }
    xad_hi = xad_dt[4 * i + 3];
    return xad_dt[4 * i + 2];
}

var xad_aud_bad: u64;          // xe_adm_audit: cells a probe from home would not reach
var xad_aud_deb: u64;          // live debit cells

// Walks both tables (tests only, O(table)): the live pending cells;
// xad_aud_deb the live debit cells, xad_aud_bad the live cells of either
// table that a probe from their home would miss (an empty cell between, or
// xad_pc cells or more from home). Tombstones are not live.
fn xe_adm_audit() -> u64 {
    let np = 0;
    let bad = 0;
    let i = 0;
    while i < XAD_PT fuel XAD_PT {
        let v = xad_pt[2 * i + 1];
        if v != 0 && v != XAD_TOMB {
            np = wadd(np, 1);
            let j = xad_ph(xad_pt[2 * i]);
            let n = 0;
            while j != i && n < XAD_PT fuel XAD_PT {
                if xad_pt[2 * j + 1] == 0 || n + 1 >= xad_pc {
                    bad = wadd(bad, 1);
                    break;
                }
                j = (j + 1) & XAD_PTM;
                n = n + 1;
            }
        }
        i = i + 1;
    }
    let nd = 0;
    i = 0;
    while i < XAD_DT fuel XAD_PT {
        let k = xad_dt[4 * i];
        if k != 0 && k != XAD_TOMB {
            nd = wadd(nd, 1);
            let j = xad_dh(k);
            let n = 0;
            while j != i && n < XAD_DT fuel XAD_PT {
                if xad_dt[4 * j] == 0 || n + 1 >= xad_pc {
                    bad = wadd(bad, 1);
                    break;
                }
                j = (j + 1) & XAD_DTM;
                n = n + 1;
            }
        }
        i = i + 1;
    }
    xad_aud_bad = bad;
    xad_aud_deb = nd;
    return np;
}

// The heads seen: a seam's per-head cache key (xe_seam_node.tl).
@insns(10)
@total fn xe_adm_hgen() -> u64 {
    return xad_hgen;
}

@insns(13)
@total fn xe_adm_pooled() -> u64 {
    return wsub(xad_pn, xad_nf);
}

// Admission in two processes over one slab (src-tl/xe/xe_in.tl,
// TL_XE_ADM_PROC=1: the admission process admits the hot records, the
// consensus process pools the general ones): this process takes only pool
// slots lo..hi (lo first) and footprint slots flo..fhi, the other one the
// rest, so the two never hand out the same slot. Once, after xe_adm_init
// and xe_adm_fp_init, before any record. 0, or 1.
fn xe_adm_part(lo: u64, hi: u64, flo: u64, fhi: u64) -> u64 {
    if xad_ready != 1 || xad_nf != xad_ncap || lo >= hi || hi > xad_pn || flo > fhi || fhi > XFP_NS {
        return 1;
    }
    let n = 0;
    let s = hi;
    while s > lo && n < XAD_PMAX fuel XAD_PMAX {
        s = s - 1;
        xad_fs[n] = s;
        n = n + 1;
    }
    xad_nf = n;
    xad_ncap = n;
    if xad_fpon == 1 {
        let m = 0;
        let f = fhi;
        while f > flo && m < XFP_NS fuel 16384 {
            f = f - 1;
            xad_fps[m] = f;
            m = m + 1;
        }
        xad_nfp = m;
    }
    return 0;
}

// Admission in its own process (src-tl/xe/xe_in.tl): no token column past
// the two xe_adm_init fixes (pathUSD 0, AlphaUSD 1) is taken here, since the
// leader's x3 numbers the later ones in its own process (xe_idx.tl
// xi_tokid): a hot record of another token is admitted as the general tier.
@total fn xe_adm_tfix() -> u64 {
    xad_ntk = XAD_NTOK;
    return 0;
}

// Takes back the counters of a refusal its caller will decide again (src-
// tl/xe/xe_in.tl: a record whose sender's balance the leader has not
// published yet waits, and goes through xe_adm_one again once it has).
@total fn xe_adm_unref(code: XadRej) -> u64 {
    xad_n_in = wsub(xad_n_in, 1);
    xad_n_ref[code & 15] = wsub(xad_n_ref[code & 15], 1);
    return 0;
}

@insns(25)
@total fn xe_adm_count(k: u64) -> u64 {
    if k == 0 {
        return xad_n_in;
    }
    if k == 1 {
        return xad_n_ok;
    }
    if k == 2 {
        return xad_n_fin;
    }
    if k == 3 {
        return xad_n_rq;
    }
    if k == 16 {
        return xad_n_run;
    }
    if k == 17 {
        return xad_n_tomb;
    }
    return xad_n_ref[k & 15];
}
