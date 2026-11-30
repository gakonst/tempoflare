// Validator hooks of the Simplex voter (src-tl/consensus/simplex.tl) over
// the node's block import (node/import.tl) and state hooks (node/iface.tl).
//
//   vt_node_block(digest, bytes, len)      a block's bytes (the execution block's
//                                       RLP, as tempo's consensus Block
//                                       encodes it) arrived; kept when
//                                       keccak(header) == digest
//   vt_node_verify(parent, digest)  -> 1   the block extends parent and imports:
//                                       header, body, execution and every
//                                       root match (and the consensus
//                                       context, when the voter set it)
//                                   0   invalid (an E_* import code, a parent
//                                       that is not its parent, an invalid
//                                       ancestor)
//                                   2   pending: its bytes or an ancestor's
//                                       are missing, or a hook or a capacity
//                                       limit left it unavailable (U_*): the
//                                       node abstains
//   vt_node_certify(digest)         -> 1   verified and its timestamp is not
//                                       ahead of the local clock; 0 invalid;
//                                       2 not yet
//   vt_node_finalized(digest, epoch, view, cert, certlen)
//                                       the finalization certificate (when
//                                       cert != 0) is checked (vt_cert_ok),
//                                       then every block from the finalized
//                                       tip to digest is applied for good
//                                       (state_commit) and becomes the tip
//   vt_node_propose(parent, view, ts_ms, out) is in node/propose.tl.
//
// State. The committed state is the finalized tip's. A candidate is
// verified over a per-candidate overlay: the state is rewound to the tip
// (state_abort), each unfinalized ancestor and then the candidate are
// applied in order, and the overlay is dropped again (state_abort). So
// any number of candidates on different parents verify independently and
// committed state changes only in vt_node_finalized.
//
// On the full state (node/state_full.tl, ovl_on() == 1) each block that
// executes is kept as an overlay keyed by its digest (its post-state as
// the records it changed), so a candidate is executed once: vt_at positions
// the state at the deepest block of its chain with an overlay (writing
// records, not executing) and executes only the blocks above it. A block
// this validator built is kept with the overlay of its build's execution
// and marked verified (node/propose.tl pr_seal), so vt_node_verify of our own
// proposal checks its consensus context and nothing else. vt_node_finalized
// commits the overlays (ovl_commit) instead of executing the blocks again;
// with the JSON-RPC on (vt_wants_receipts) each finalized block is
// executed once more on the committed state for its receipts. Between
// hooks the state is always the committed tip's (vt_rewind: ovl_home), as
// the RPC, the pool and the glue read it; after our own seal only lazily
// (vt_rewind_lazy: those readers position it first, node/state_full.tl
// ovl_settle).
//
// Blocks live in VT_N slots keyed by digest; slots at or below the tip's
// number are freed when the tip moves. vt_used counts the taken slots: a
// ring by its @capacity, so the one function that takes a slot must also
// evict when every slot is taken (#59: a lagging node's table filled with
// blocks near the network's tip and dropped the blocks it commits next).

@deterministic;

const VT_N = 256;
// A slot's state, for
// the answers that must decide every state: vt_node_certify matches on it
// without a _ arm, so a state it forgets is error 80 (#119: a held block,
// never verified, fell through to "pending" and was never certified;
// bugrev/certify_held_119).
enum VtSt {
    Empty,
    Have,       // bytes kept, not verified
    Valid,
    Invalid,
}
// A slot's state moves only by these steps: a block's bytes are held only
// in a free slot (vt_hold), a verdict goes only to a slot holding a block
// not judged invalid (vt_ok, vt_bad: an evicted or reused slot, or a block
// known invalid, takes none), and only a taken slot is freed (vt_drop). Any
// other store into vt_st is error 122 (docs/TYPESTATE.md, VtSlot). A token
// is the slot + 1, 0 unless the slot is in that state.
session VtSlot {
    -> VtFree by vt_free_of;
    -> VtHeld by vt_held_of;
    -> VtOcc by vt_occ_of;
    VtFree -> by vt_hold;
    VtHeld -> by vt_ok;
    VtHeld -> by vt_bad;
    VtOcc -> by vt_drop;
    parks vt_st;
}
const VT_NONE = 18446744073709551615;
const VT_DEPTH = 256;

var vt_ready: u64;
@capacity(VT_N, evict) var vt_used: u64;   // slots not VtSt.Empty
var vt_dig: [u8; VT_N * 32];            // VT_N * 32
var vt_par: [u8; VT_N * 32];            // VT_N * 32
var vt_raw: [u64; VT_N];
var vt_cap: [u64; VT_N];
var vt_len: [Len; VT_N];
var vt_num: [BlockNum; VT_N];
var vt_ms: [Millis; VT_N];
var vt_st: [u64; VT_N];
var vt_code: [u64; VT_N];   // import code of the last verification
var vt_chain: [u64; VT_DEPTH];

// Slot s + 1 while its state is one of mask m's bits (1 << VT_*), else 0.
@total fn vt_in(s: u64, m: u64) -> u64 {
    if s < VT_N && vt_st[s] < 4 && ((m >> vt_st[s]) & 1) == 1 {
        return s + 1;
    }
    return 0;
}
fn vt_free_of(s: u64) -> VtFree { return vt_in(s, 1); }
fn vt_held_of(s: u64) -> VtHeld { return vt_in(s, 6); }     // VtSt.Have, VtSt.Valid
fn vt_occ_of(s: u64) -> VtOcc { return vt_in(s, 14); }      // any but VtSt.Empty
// The slot of token value t (VT_NONE for 0 or past VT_N).
@total fn vt_slot_of(t: u64) -> u64 {
    if t == 0 || t > VT_N {
        return VT_NONE;
    }
    return t - 1;
}
fn vt_hold(t: VtFree) -> u64 {
    let s = vt_slot_of(t + 0);
    if s < VT_N {
        vt_st[s] = VtSt.Have;
    }
    return 0;
}
fn vt_ok(t: VtHeld) -> u64 {
    let s = vt_slot_of(t + 0);
    if s < VT_N {
        vt_st[s] = VtSt.Valid;
    }
    return 0;
}
fn vt_bad(t: VtHeld) -> u64 {
    let s = vt_slot_of(t + 0);
    if s < VT_N {
        vt_st[s] = VtSt.Invalid;
    }
    return 0;
}
// Slot s's verdict, when it still holds a block not judged invalid.
fn vt_mark_ok(s: u64) -> u64 {
    let hv = vt_held_of(s);
    if hv != 0 {
        vt_ok(hv);
    }
    return 0;
}
fn vt_mark_bad(s: u64) -> u64 {
    let hb = vt_held_of(s);
    if hb != 0 {
        vt_bad(hb);
    }
    return 0;
}
fn vt_drop(t: VtOcc) -> u64 {
    let s = vt_slot_of(t + 0);
    if s < VT_N {
        vt_st[s] = VtSt.Empty;
    }
    return 0;
}

var vt_have_tip: u64;
var vt_tip: [u8; 32];            // 32: the finalized tip's digest
var vt_tip_raw: u64;
var vt_tip_cap: u64;
var vt_tip_len: Len;
var vt_tip_num: BlockNum;
var vt_tip_ms: Millis;         // its header's timestamp (ms)
var vt_ts: u64;             // 16: timespec
var vt_h: [u8; 32];              // 32 scratch

// Expected consensus context of the block being verified, set by the
// voter glue before vt_node_verify / vt_node_certify (vt_ctx_on = 0: not checked).
var vt_ctx_on: u64;
var vt_ctx_epoch: Epoch;
var vt_ctx_view: View;
var vt_ctx_pview: u64;
var vt_ctx_leader: [u8; 32];     // 32: the leader's ed25519 key

// Counters.
var vt_n_block: u64;
var vt_n_baddig: u64;
var vt_n_full: u64;
var vt_n_evict: u64;
var vt_n_verify: u64;
var vt_n_valid: u64;
var vt_n_invalid: u64;
var vt_n_pending: u64;
var vt_n_final: u64;
var vt_n_certbad: u64;
var vt_n_finfail: u64;
var vt_last_code: u64;
var vt_at_i: u64;           // vt_at: the index of the block that failed
var vt_n_exec: u64;         // blocks executed by vt_at (stats)
var vt_n_cached: u64;       // blocks vt_at positioned on from an overlay
var vt_n_self: u64;         // own blocks kept verified from their build
var vt_n_rx: u64;           // finalized blocks executed again for receipts
// Each block vt_at executes (vt_apply: decode, checks, execution, roots),
// timed for the stats line and the catch-up's "node: vx" lines
// (node/val_glue.tl, the node input's "U" line).
var vt_vx_n: u64;           // blocks timed
var vt_vx_us: u64;          // their us
var vt_vx_tx: u64;          // their transactions
var vt_vx_last: u64;        // the last one's us
var vt_vx_ltx: u64;         // and its transactions
// The vx line's split of node_verify (node/val_glue.tl vg_vx_more's nvs=):
// us per step since its snapshot (vg_vx_snap zeroes them), each slot one
// step of vt_node_verify / vt_at / vt_apply:
//   0 vt_node_verify before vt_path   1 vt_path
//   2 vt_at's overlay search + state_abort   3 ovl_open   4 vt_parent_at
//   5 vt_rewind_rec (no overlay to start from)
//   6 vt_apply's decode   7 hash, context and header checks   8 body
//   9 vt_mempool_hints   10 imp_execute   11 imp_advance   12 vt_ad_save
//   13 the verdict's marks   14 vt_rx_save   15 ovl_seal   16 ovl_open
//   17 vt_rewind_rec after vt_at
// vt_nv_t is the last step's end (the rest up to the vx line is its own
// slot there).
var vt_nvs: [u64; 18];
var vt_nv_t: u64;
@total @pre(i < 18) fn vt_nv(i: u64, t0: u64) -> u64 {
    let t = imp_now_us();
    vt_nvs[i] = wadd(vt_nvs[i], wsub(t, t0));
    vt_nv_t = t;
    return t;
}

// A verified block's seal after the vote: node/val_glue.tl's node_verify
// sets vt_ds_want around vt_node_verify. The verdict rests on vt_apply
// alone (every root, the receipts, gas and bloom are checked there), so
// vt_at leaves the last block of the chain it verified executed on the
// state, its writes open, and vt_settle keeps its receipts (vt_rx_save),
// seals its overlay (disk3: the stager's entry, ~0.1 us per write) and
// rewinds, at the next hook (val_glue.tl vg_dl_run and every hook that may
// read or execute on the state call it first, so after the vote went
// out) or at the next vt_* entry that reads the state. A seal that fails
// there (the open block gone) leaves the block without an overlay, and the
// next vt_at executes it again (vt_n_dsfail: never on a healthy node,
// tests/node/tlnet/verify_net.sh checks it).
var vt_ds_want: u64;
var vt_ds: u64;             // 1: block vt_ds_d executed on the state, not sealed yet
var vt_ds_d: [u8; 32];
var vt_ds_reached: u64;     // its imp_exec_reached (vt_rx_save)
var vt_ds_t: u64;           // when it was left open (us)
var vt_ds_us: u64;          // the last vt_settle's time
var vt_ds_gap: u64;         // its start less the time its block was left open (us)
var vt_ds_site: VtSite;        // the site that ran it (a VtSite)
var vt_ds_rx: u64;          // of its us: its receipts kept (vt_rx_save)
var vt_ds_sl: u64;          // and its seal (ovl_seal; disk3: the stager's entry)
var vt_n_ds: u64;           // seals deferred
var vt_n_dsfail: u64;       // of those, failed or dropped in vt_settle
// vt_settle's sites: node/val_glue.tl's hooks, then voter.tl's entries
enum VtSite {
    Dl = 1,         // val_glue.tl vg_dl_run (a hook not named below)
    Intake,     // node_intake
    Txin,       // node_tx_in
    Gossip,     // node_gossip_tx
    Dwtx,       // node_dw_tx
    Idle,       // node_idle
    Bound,      // node_boundary
    Sync,       // node_sync
    Syncc,      // node_sync_commit
    Stop,      // node_stop
    At,        // vt_at (a build, a re-execution)
    Verify,    // vt_node_verify
    Fin,       // vt_node_finalized
    Sload,     // val_glue.tl vgl_state_sload (the validator config's reads)
    Block,     // node_block
    Nverify,   // node_verify
    Propose,   // node_propose
    Final,     // node_finalized
}
var vt_ap_ntx: u64;         // vt_apply: the decoded block's transactions

// ---- checked access ----
// The checker proves this file (docs/ARCHITECTURE.md, "Checks on by
// default"). The calls into files that are still @legacy go through the
// one-line forwarders below, and the raw memory it reads through the
// accessors after them.

@halts("unreviewed") fn vtx_imp_seal(blk: u64) -> u64 { return imp_seal(blk); }
// Slot i's block (vt_raw / vt_len) as a span of its n bytes.
@trusted("vt_raw[i] / vt_cap[i] are assigned together only in vt_init, to nd_mmap(VT_SLOTB) / VT_SLOTB (never unmapped), and in vt_keep_slot, to nd_alloc(c) / c (an arena block; the arena never frees), so vt_raw[i] maps vt_cap[i] bytes; halts unless i < VT_N, vt_raw[i] != 0, n is vt_len[i] and n <= vt_cap[i]") @span(return, n) fn vt_rawb(i: u64, n: u64) -> u64 {
    if i >= VT_N || vt_raw[i] == 0 || n != vt_len[i] || n > vt_cap[i] {
        rt_fatal(70);
        return 0;
    }
    return vt_raw[i];
}
@trusted("the state backend's ovl_has for node/vpx.tl and node/pipe.tl: d32 is 32 bytes (vpx_vdig, vpx_vpar and pp_dg slot digests, which carry no span)") fn vtx_ovl_has(d32: u64) -> u64 { return ovl_has(d32); }
fn vtx_ovl_open(d32: u64) -> u64 { return ovl_open(d32); }
@trusted("the state backend's ovl_seal for node/vpx.tl: d32 is 32 bytes (a vpx_at entry digest)") fn vtx_ovl_seal(d32: u64) -> u64 { return ovl_seal(d32); }
fn vtx_ovl_drop(d32: u64) -> u64 { return ovl_drop(d32); }
@trusted("the state backend's ovl_commit for node/vpx.tl: d32 is 32 bytes (a vpx_at entry digest)") fn vtx_ovl_commit(d32: u64) -> u64 { return ovl_commit(d32); }


// The decoder's pool (node/codec.tl's pv, po, pl): slot i of a decoded
// block is below POOL (halts otherwise, where the index would trap).
fn vtx_pv(i: u64) -> u64 {
    if i >= POOL { rt_fatal(70); return 0; }
    return pv[i];
}
fn vtx_po(i: u64) -> u64 {
    if i >= POOL { rt_fatal(70); return 0; }
    return po[i];
}
fn vtx_pl(i: u64) -> u64 {
    if i >= POOL { rt_fatal(70); return 0; }
    return pl[i];
}

// Every block buffer is mapped here, once, at its limit (static
// allocation, as TigerBeetle's: sized at start-up, nothing allocated once
// the node runs): each slot's VT_SLOTB bytes, the finalized tip's, and the
// receipts ring's VT_RXN entries (vt_rx_save). The mappings are lazy, so a
// buffer's pages are touched only as far as its largest block. The growth
// paths in vt_keep_slot, vt_keep_tip and vt_rx_save stay for a block past
// the limit (none decodes: node/vectors.tl RAW_CAP).
const VT_SLOTB = 134217728;     // a block's bytes at most (node/vectors.tl RAW_CAP)
@once fn vt_init() -> u64 {
    if vt_ready == 1 {
        return 0;
    }
    vt_ts = nd_alloc(16);
    let s = 0;
    while s < VT_N fuel VT_N {
        if vt_cap[s] < VT_SLOTB {
            vt_raw[s] = nd_mmap(VT_SLOTB);
            vt_cap[s] = VT_SLOTB;
        }
        s = s + 1;
    }
    if vt_tip_cap < VT_SLOTB {
        vt_tip_raw = nd_mmap(VT_SLOTB);
        vt_tip_cap = VT_SLOTB;
    }
    let e = 0;
    while e < VT_RXN fuel VT_RXN {
        if vt_rx_cap[e] < VT_RXCAP {
            vt_rx_mem[e] = nd_mmap(VT_RXCAP);
            vt_rx_cap[e] = VT_RXCAP;
        }
        e = e + 1;
    }
    vt_ready = 1;
    return 0;
}

// The voter's world seam (tl0c/det.tl): its wall clock.
world voter_os { clock: vt_now_ms; }
@trusted("clock_gettime(2) (CLOCK_REALTIME) into vt_ts, the 16-byte arena block vt_init allocates (its only assignment; the arena never frees), read back as ms (seconds * 1000 does not wrap for 584 million years); halts on 0") fn vt_now_ms() -> Millis {
    if vt_ts == 0 { rt_fatal(70); return 0; }
    syscall6(228, 0, vt_ts, 0, 0, 0, 0);
    return load64(vt_ts) * 1000 + load64(vt_ts + 8) / 1000000;
}

@total @span(d32, 32) fn vt_find(d32: u64) -> u64 {
    let i = 0;
    while i < VT_N fuel VT_N {
        if vt_st[i] != VtSt.Empty && mem_eq(bufaddr(vt_dig) + i * 32, d32, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    return VT_NONE;
}

@total fn vt_free_slot() -> u64 {
    let i = 0;
    while i < VT_N fuel VT_N {
        if vt_st[i] == VtSt.Empty {
            return i;
        }
        i = i + 1;
    }
    return VT_NONE;
}

// Every slot taken: frees the one holding the greatest height when that
// is above num and returns it, else VT_NONE (vt_node_block counts it in
// vt_used). A node far behind holds
// blocks near the network's tip (proposals, certificates' blocks) that
// it cannot commit yet; the blocks it commits next, from its tip up,
// must still fit. An evicted block is fetched again when it is wanted.
fn vt_evict(num: u64) -> u64 {
    let m = 0;
    let f = 0;          // m holds a slot
    let i = 0;
    while i < VT_N fuel VT_N {
        if vt_st[i] != VtSt.Empty && (f == 0 || vt_num[i] > vt_num[m]) {
            m = i;
            f = 1;
        }
        i = i + 1;
    }
    if f == 0 || vt_num[m] <= num {
        return VT_NONE;
    }
    let o = vt_occ_of(m);
    if o != 0 {
        vt_drop(o);
    }
    vt_n_evict = wadd(vt_n_evict, 1);
    return m;
}

// The n bytes at p that vt_decode reads: a slot's or the tip's buffer
// (vt_raw[s] / vt_tip_raw, which vt_keep_slot sized to hold vt_len[s] /
// vt_tip_len) or a caller's message buffer of n bytes.
@trusted("p is vt_raw[s] / vt_tip_raw with n = vt_len[s] / vt_tip_len (vt_keep_slot sized them), vt_raw[s] with n at most vt_cap[s] (vt_node_block, after vt_keep_slot sized it to n) or a caller's received message of n bytes; halts if [p, p + n) wraps") @span(return, n) fn vt_bytes(p: u64, n: u64) -> u64 { if n > VT_NONE - p { rt_fatal(70); } return p; }

// Decodes n bytes at p into pool slot 0 and seals it (imp_hash). 0 ok,
// RLP_E_* or ImpErr.UnavCap otherwise.
var vt_dec_seq: u64;               // vt_decode calls
@effect(decode) fn vt_decode(p: u64, n: u64) -> u64 {
    return vt_decode_s(p, n, 1);
}

// vt_decode without the seal (imp_hash left as it was) when seal is 0:
// node/propose.tl's pr_classify decodes each pool transaction inside a
// one-transaction block whose header nothing reads, and hashing that
// header was a keccak of ~600 bytes per transaction classified.
@effect(decode) fn vt_decode_s(p: u64, n: u64, seal: u64) -> u64 {
    vt_dec_seq = wadd(vt_dec_seq, 1);
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, vt_bytes(p, n), n);
    if e != 0 && cap_full != 0 {
        return ImpErr.UnavCap;
    }
    if e != 0 {
        return e;
    }
    if rd_end != wadd(p, n) {
        return RLP_E_LENGTH;
    }
    if seal == 1 {
        vtx_imp_seal(0);
    }
    return 0;
}

// The transaction of n bytes at p (a block's list item: a legacy list, a
// typed one as a string) decoded alone into the pool as a block's
// transaction (node/propose.tl pr_classify): its slot, else 0 (they do not
// decode whole).
@effect(decode) fn vt_decode_tx(p: u64, n: u64) -> u64 {
    vt_dec_seq = wadd(vt_dec_seq, 1);
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    let t = pool_alloc(1);
    if t >= POOL || dec_field(DEC_DEP, FieldKind.Tx, 0, t, vt_bytes(p, n), n) != 0 || rd_end != wadd(p, n) {
        return 0;
    }
    return t;
}

// Mempool entry s as transaction k of a transactions root (node/propose.tl
// pr_root): its bytes (mempool.tl mp_raw, its EIP-2718 bytes) under key
// rlp(k) into the trie trie_begin opened; the trie's status. Here, not in
// mempool.tl, which builds without the node's interface and tries
// (tests/node/mempool).
fn vt_root_put(k: u64, s: u64) -> u64 {
    if s >= MP_N {
        return IfRes.Unavailable;
    }
    enc_init();
    enc_u64(k);
    let m = mp_len[s];
    let kl = wp;
    return trie_put(enc_at(0, kl), kl, mp_raw_of(s, m), m);
}

// The decode node/vpx.tl's vpx_hand made of a block at its arrival, kept
// for vt_apply (vt_decode_kept): pool slot 0 still holds it when no decode
// ran since, the pool's top is where the decode left it and its header
// seals to the block's digest again. The verification decoded every handed
// block twice (~10 ms a block of ~13k transactions on its thread).
var vt_dc_p: u64;
var vt_dc_n: u64;
var vt_dc_seq: u64;
var vt_dc_pn: u64;
@total fn vt_dc_arm(p: u64, n: u64) -> u64 {
    vt_dc_p = p;
    vt_dc_n = n;
    vt_dc_seq = vt_dec_seq;
    vt_dc_pn = pn;
    return 0;
}

// vt_decode of n bytes at p, the block of digest dig, or the decode
// vt_dc_arm kept of them.
@effect(decode) @span(dig, 32) fn vt_decode_kept(p: u64, n: u64, dig: u64) -> u64 {
    let kept = 0;
    if p != 0 && vt_dc_p == p && vt_dc_n == n && vt_dc_seq == vt_dec_seq && vt_dc_pn == pn {
        kept = 1;
    }
    vt_dc_p = 0;
    if kept == 1 {
        vtx_imp_seal(0);
        if mem_eq(bufaddr(imp_hash), dig, 32) == 1 {
            return 0;
        }
    }
    return vt_decode(p, n);
}

// A kept block buffer's new capacity for n bytes: at least twice the old
// one (and 64 KiB), so a buffer outgrown by blocks that grow a little at a
// time is replaced a logarithmic number of times. The arena never frees: a
// buffer regrown at every new maximum (n + 64) left ~310 MiB behind over a
// 60 s ramp at 36k tx/s (53 + 33 regrowths, scripts/engine/xe_box.sh).
@total fn vt_grow(old: u64, n: u64) -> u64 {
    let c = wadd(n, 64);
    if c < 65536 {
        c = 65536;
    }
    if old < 4611686018427387904 && c < 2 * old {
        c = 2 * old;
    }
    return c;
}

// Copies n bytes at p into slot s's buffer (vt_raw, vt_cap), or the
// finalized tip's (vt_tip_raw, vt_tip_cap), grown in the arena when too
// small; returns the buffer (nothing to copy when p is that buffer
// already: vt_node_block's).
fn vt_keep_slot(s: u64, p: u64, n: u64) -> u64 {
    if s >= VT_N || n > VT_NONE - 64 {
        rt_fatal(70);
        return 0;
    }
    if p != 0 && p == vt_raw[s] && n <= vt_cap[s] {
        return p;
    }
    if vt_cap[s] < n || vt_raw[s] == 0 {
        let c = vt_grow(vt_cap[s], n);
        vt_raw[s] = nd_alloc(c);
        vt_cap[s] = c;
    }
    mem_copy(vt_raw[s], p, n);
    return vt_raw[s];
}

fn vt_keep_tip(p: u64, n: u64) -> u64 {
    if n > VT_NONE - 64 {
        rt_fatal(70);
        return 0;
    }
    if vt_tip_cap < n || vt_tip_raw == 0 {
        let c = vt_grow(vt_tip_cap, n);
        vt_tip_raw = nd_alloc(c);
        vt_tip_cap = c;
    }
    mem_copy(vt_tip_raw, p, n);
    return vt_tip_raw;
}

// ---- hooks ----

@grant(decode) @span(digest, 32) fn vt_node_block(digest: u64, bytes: u64, len: Len) -> u64 {
    vt_init();
    vt_n_block = wadd(vt_n_block, 1);
    if vt_find(digest) != VT_NONE {
        return 0;
    }
    // the bytes go into the free slot vt_node_keep takes and are decoded
    // there, so node/vpx.tl vpx_hand and vt_apply keep the decode
    // (vt_decode_kept) instead of decoding the block again
    let b = bytes;
    let f = VT_NONE;
    if vt_used < VT_N {
        f = vt_free_slot();
    }
    if f < VT_N {
        b = vt_keep_slot(f, bytes, len);
    }
    if vt_decode(b, len) != 0 || mem_eq(bufaddr(imp_hash), digest, 32) == 0 {
        vt_n_baddig = wadd(vt_n_baddig, 1);
        return 0;
    }
    if f < VT_N {
        vt_dc_arm(b, len);
    }
    let hdr = fld(0, 0);
    let r = vt_node_keep(digest, b, len, imp_u(hdr, I_NUMBER), imp_ms(hdr), vtx_po(fld(imp_inner(hdr), I_PARENT)));
    vt_vs_block();
    return r;
}

// At a kept block's arrival (vt_node_block, its decode in pool slot 0):
// hashes its transactions (mempool.tl mp_txh, kept for its hints and its
// finalization) and posts each one neither the pool nor the sender cache
// knows to the sender workers (vs_post), so its sender is recovered off
// this thread while the block waits for node_verify and its body is
// checked; vt_mp_hints takes the senders (vs_take).
const VT_VS_WAIT_US = 8000;        // vt_mp_hints waits at most this long for them
var vt_vs_jp: [u64; IMP_MAX_TX];   // per transaction: its job's position + 1, 0 none
var vt_vs_d: [u8; 32];             // the block vt_vs_jp is for
var vt_vs_n: u64;                  // its transactions (0: none)
var vt_vs_np: u64;                 // the last block's: jobs posted (node/val_glue.tl's vx line)
var vt_vs_prep: u64;               // and vt_vs_block's time
var vt_vs_took: u64;               // the last hints': senders taken from the workers
var vt_vs_late: u64;               // jobs not done by the deadline
var vt_vs_wus: u64;                // and the time spent waiting for jobs

// --- the sender workers ---
// A peer's block carries transactions this validator never pooled (17-34%
// of a 13,400-transaction block on 4 AWS validators); execution recovered
// each of those senders on this thread, ~2,300-3,500 a block, ~30 ms
// between the block's arrival and its verdict. vt_vs_start forks vs_n
// workers (TL_VSW, default half the CPUs, at most VS_MAXW) over a shared
// ring of VS_N jobs: vt_vs_block posts the bytes of each missing
// transaction (vs_post), worker w takes positions w, w + vs_n, ... in
// batches of up to VS_B, decodes each one alone (vt_decode_tx) and
// recovers its sender (recover_sender, queued: crypto/hooks.tl srq_arm,
// one srq_flush a batch), and sleeps on the ring's wake word (futex)
// between blocks. vs_take gives a done job's sender when the job still
// holds the transaction's hash; the job's bytes are the ones that hash
// names, copied from the block. A job not done by the caller's deadline,
// or whose recovery failed, is left to execution, which recovers (and
// rejects) it as before. Job layout: 0 posted (position + 1), 8 done
// (position + 1), 16 the item's length, 24 the code (IF_*), 32 the sender
// (20), 64 the transaction's hash (32), from VS_ITEM the transaction as a
// block's list item (a typed one inside its string header).
const VS_N = 16384;
const VS_JOB = 1024;
const VS_ITEM = 96;
const VS_MAXB = 925;               // VS_JOB - VS_ITEM - 3: its bytes after a 3-byte header
const VS_RING = 16781312;          // VS_N * VS_JOB + 4096: the ring, then the wake word
const VS_MAXW = 16;
const VS_B = 64;
var vs_k: [u8; 8] = "TL_VSW=";
var vs_ring: u64;                  // the shared ring (nd_mmap_shared)
var vs_n: u64;                     // workers (0: none, nothing posted)
var vs_ppid: u64;                  // the process that posts (forked them)
var vs_p: u64;                     // next position to post at
var vs_pos: [u64; VS_B];           // a worker's batch: queue position + 1
var vt_n_vsw_post: u64;            // jobs posted
var vt_n_vsw_take: u64;            // senders taken
var vt_n_vsw_full: u64;            // not posted: the ring's job still with its worker
var vt_n_vsw_late: u64;            // not taken: not done by the deadline
var vt_n_vsw_wus: u64;             // time vs_take waited for jobs (us)

// The job at ring position p, and the wake word. Budgets (@insns): today's
// static bounds, ratchets that only go down (target: the mem_sl call's).
@insns(61) @halts("unreviewed") @span(return, VS_JOB) fn vs_job(p: u64) -> u64 {
    if vs_ring == 0 {
        rt_fatal(93);
    }
    return mem_sl(vs_ring, VS_RING, (p % VS_N) * VS_JOB, VS_JOB);
}
@insns(59) @halts("unreviewed") @span(return, 8) fn vs_wakew() -> u64 {
    if vs_ring == 0 {
        rt_fatal(93);
    }
    return mem_sl(vs_ring, VS_RING, VS_N * VS_JOB, 8);
}

// Forks the workers (TL_VSW of them; unset: half this process's CPUs, at
// least 1), once, from the validator's process: how many, 0 when none.
fn vt_vs_start() -> u64 {
    if vs_n != 0 || vs_ring != 0 {
        return 0;
    }
    // half the CPUs, 1 to 16 (lib/layout.tl)
    let n = ly_use(LY_VSW, imp_env(bufaddr(vs_k), 7, ly_count(LY_VSW)));     // TL_VSW=0: none
    if n == 0 {
        return 0;
    }
    if n > VS_MAXW {
        n = VS_MAXW;
    }
    vs_ring = nd_mmap_shared(VS_RING);
    vs_ppid = nd_getpid();
    let w = 0;
    while w < n fuel VS_MAXW {
        let pid = nd_fork();
        if pid == 0 {
            ly_child();
            vs_worker(w, n, imp_pdeath_lfd(vs_ppid));
        }
        if pid > 18446744073709547520 {
            return 0;                // a worker short: its positions would go unserved; post none
        }
        w = w + 1;
    }
    vs_n = n;
    return n;
}

// Worker w of n: recovers the senders of its positions' jobs until the
// validator exits.
@run(report) @grant(decode) fn vs_worker(w: u64, n: u64, armed: PdArmed) -> ! {
    let p = w;
    let idle = 0;
    while n > 0 fuel 18446744073709551615 {
        let g = load64(vs_wakew());
        if load64(vs_job(p)) != wadd(p, 1) {
            imp_px_futex(vs_wakew(), 0, g, 50000000);   // 50 ms, then the parent check
            idle = wadd(idle, 1);
            if idle % 64 == 0 && nd_getppid() != vs_ppid {
                syscall6(60, 0, 0, 0, 0, 0, 0);
            }
        } else {
            idle = 0;
            let m = 0;
            let q = p;
            while m < VS_B && load64(vs_job(q)) == wadd(q, 1) fuel VS_B {
                let j = vs_job(q);
                vs_pos[m] = 0;
                let pos = srq_arm(mem_sl(j, VS_JOB, 32, 20));
                let rc = vs_one(j);
                srq_disarm();
                if srq_n > pos && pos < 256 {
                    vs_pos[m] = pos + 1;
                } else {
                    store64(j + 24, rc);
                }
                m = m + 1;
                q = wadd(q, n);
            }
            srq_flush();
            let k = 0;
            q = p;
            while k < m && k < VS_B fuel VS_B {
                let jk = vs_job(q);
                let qp = vs_pos[k];
                if qp != 0 && qp <= 256 {
                    store64(jk + 24, srq_rc[qp - 1]);
                }
                store64(jk + 8, wadd(q, 1));
                k = k + 1;
                q = wadd(q, n);
            }
            p = q;
        }
    }
    syscall6(60, 0, 0, 0, 0, 0, 0);
    return 0;
}

// Worker: job j's transaction decoded alone and its sender recovered into
// the job (or queued, srq_arm): recover_sender's code, 2 when it does not
// decode.
@grant(decode) @span(j, VS_JOB) fn vs_one(j: u64) -> u64 {
    let len = load64(j + 16);
    if len == 0 || len > VS_JOB - VS_ITEM {
        return 2;
    }
    let t = vt_decode_tx(mem_sl(j, VS_JOB, VS_ITEM, len), len);
    if t == 0 {
        return 2;
    }
    return recover_sender(t, mem_sl(j, VS_JOB, 32, 20));
}

// Posts the n bytes at src (a transaction's EIP-2718 bytes, its hash h32)
// to the workers: its position + 1, 0 when not posted (no workers, too
// long, or the ring's job still with its worker).
@span(h32, 32, src, n) fn vs_post(h32: u64, src: u64, n: u64) -> u64 {
    if vs_n == 0 || n == 0 || n > VS_MAXB {
        return 0;
    }
    let p = vs_p;
    let j = vs_job(p);
    if p >= VS_N && load64(j + 8) != wadd(p - VS_N, 1) {
        vt_n_vsw_full = wadd(vt_n_vsw_full, 1);
        return 0;
    }
    // as a block's list item: a legacy one is its own list, a typed one
    // (its type byte below 0x80) goes inside a string header
    let it = mem_sl(j, VS_JOB, VS_ITEM, VS_JOB - VS_ITEM);
    let hl = 0;
    if load8(src) < 192 {
        if n < 56 {
            store8(it, 128 + n);
            hl = 1;
        } else if n < 256 {
            store8(it, 184);
            store8(it + 1, n);
            hl = 2;
        } else {
            store8(it, 185);
            store8(it + 1, n / 256);
            store8(it + 2, n % 256);
            hl = 3;
        }
    }
    mem_copy(it + hl, src, n);
    store64(j + 8, 0);
    store64(j + 16, hl + n);
    store64(j + 24, 2);
    mem_copy(mem_sl(j, VS_JOB, 64, 32), h32, 32);
    store64(j, wadd(p, 1));          // posted last
    vs_p = wadd(p, 1);
    vt_n_vsw_post = wadd(vt_n_vsw_post, 1);
    if vs_p % 32 == 0 {
        vs_wake();                   // the workers start while the rest are posted
    }
    return vs_p;
}

// Wakes the workers sleeping on the wake word. Budget: today's static
// bound, ratchets down (target: the futex call's).
@insns(107) fn vs_wake() -> u64 {
    if vs_n == 0 {
        return 0;
    }
    let w = vs_wakew();
    store64(w, wadd(load64(w), 1));
    imp_px_futex(w, 1, 2147483647, 0);
    return 0;
}

// The sender of the job at position p1 - 1 (vs_post's) into out20 when the
// job still holds the transaction with hash h32 and its recovery
// succeeded: 1, else 0. Waits for the job until imp_now_us() reaches until
// (0 when it was not done by then).
@span(h32, 32, out20, 20) fn vs_take(p1: u64, h32: u64, out20: u64, until: u64) -> u64 {
    if vs_n == 0 || p1 == 0 || p1 > vs_p || wadd(p1, VS_N) <= vs_p {
        return 0;
    }
    let j = vs_job(p1 - 1);
    if load64(j) != p1 || mem_eq(mem_sl(j, VS_JOB, 64, 32), h32, 32) == 0 {
        return 0;
    }
    if load64(j + 8) != p1 {
        let t0 = imp_now_us();
        let t = t0;
        while load64(j + 8) != p1 && t < until fuel 18446744073709551615 {
            t = imp_now_us();
        }
        vt_n_vsw_wus = wadd(vt_n_vsw_wus, wsub(t, t0));
        if load64(j + 8) != p1 {
            vt_n_vsw_late = wadd(vt_n_vsw_late, 1);
            return 0;
        }
    }
    if load64(j + 24) != IfRes.Ok {
        return 0;
    }
    mem_copy(out20, mem_sl(j, VS_JOB, 32, 20), 20);
    vt_n_vsw_take = wadd(vt_n_vsw_take, 1);
    return 1;
}

// 1 when this process posts to the sender workers: they were forked from
// it (vt_vs_start), not from a process it forked, whose ring and positions
// are its parent's. Budget: today's static bound, ratchets down (target:
// the getpid call's).
@insns(54) fn vt_vs_own() -> u64 {
    if vs_n == 0 || nd_getpid() != vs_ppid {
        return 0;
    }
    return 1;
}
fn vt_vs_block() -> u64 {
    if vs_n == 0 || mp_on == 0 || mp_live == 0 || pr_ready == 0 || vt_find(bufaddr(imp_hash)) >= VT_N {
        return 0;
    }
    if vt_vs_own() == 0 {
        return 0;
    }
    let txs = fld(0, B_TXS);
    let n = vtx_pl(txs);
    if n == 0 || n > IMP_MAX_TX {
        return 0;
    }
    let t0 = imp_now_us();
    vt_vs_n = 0;
    mp_hx_for(bufaddr(imp_hash));
    if mp_txh(0) != n {
        rt_fatal(70);       // the same block's transaction list
        return 0;
    }
    let base = vtx_pv(txs);
    let np = 0;
    let k = 0;
    while k < n && k < MP_HXN fuel IMP_MAX_TX {
        vt_vs_jp[k] = 0;
        let h = mp_hxp(k);
        if mp_find(h) >= MP_N && sc_get(h) == 0 {
            let r = dec_tx_raw(wadd(base, k));     // the bytes mp_txh hashed
            if r < POOL {
                let rn = pool_l(r);
                let p1 = vs_post(h, pool_span(r, rn), rn);
                vt_vs_jp[k] = p1;
                if p1 != 0 {
                    np = wadd(np, 1);
                }
            }
        }
        k = k + 1;
    }
    vs_wake();                       // for the rest
    mem_copy(bufaddr(vt_vs_d), bufaddr(imp_hash), 32);
    vt_vs_n = n;
    vt_vs_np = np;
    vt_vs_prep = wsub(imp_now_us(), t0);
    return 0;
}

// vt_node_block's slot for a block whose bytes were decoded and checked
// against digest already (its number, header ms and parent digest at
// par32 given): a build's seal, the forked child's block (propose.tl).
@span(digest, 32) fn vt_node_keep(digest: u64, bytes: u64, len: Len, num: BlockNum, ms: Millis, par32: u64) -> u64 {
    if vt_find(digest) != VT_NONE || (vt_have_tip == 1 && num <= vt_tip_num) {
        return 0;
    }
    let s = VT_NONE;
    if vt_used < VT_N {
        s = vt_free_slot();
    }
    if s >= VT_N {
        // every slot taken: the highest block above num makes room
        s = vt_evict(num);
        if s >= VT_N {
            vt_n_full = wadd(vt_n_full, 1);
            return 0;
        }
        if vt_used > 0 {
            vt_used = vt_used - 1;
        }
    }
    if vt_used >= VT_N {
        rt_fatal(97);
        return 0;
    }
    vt_used = vt_used + 1;
    let b = vt_keep_slot(s, bytes, len);
    vt_len[s] = len;
    vt_num[s] = num;
    vt_ms[s] = ms;
    mem_copy(bufaddr(vt_dig) + s * 32, digest, 32);
    mem_copy(bufaddr(vt_par) + s * 32, par32, 32);
    let fr = vt_free_of(s);
    if fr == 0 {
        rt_fatal(97);           // vt_free_slot and vt_evict give a free slot
        return 0;
    }
    vt_hold(fr);
    vt_code[s] = 0;
    return 0;
}

// Rewinds the state to the finalized tip and makes the tip the import's
// parent record.
fn vt_rewind() -> u64 {
    return vt_rewind_to(0, 0);
}

// vt_rewind for the voter's own paths, whose next import decodes its block
// first: the tip's parent record kept from its last advance (vt_ad_take)
// instead of decoding the tip into pool slot 0 again. (vt_rewind's other
// callers may read the tip's decoded block or imp_hash after it.)
fn vt_rewind_rec() -> u64 {
    return vt_rewind_to(1, 0);
}

// vt_rewind_rec after a block was sealed (xe/xe_pipe.tl xe_seal_block's
// own build, vt_settle's and vt_node_verify's verified ones): the state at
// the tip lazily (node/state_full.tl ovl_home_lazy), the sealed overlays'
// records left applied, since the next proposal on the block or its
// finalization starts from there; a reader of the head in between
// positions it first (ovl_settle). Disk3's ovl_home_lazy is its ovl_home.
fn vt_rewind_lazy() -> u64 {
    return vt_rewind_to(1, 1);
}

@grant(decode) fn vt_rewind_to(rec: u64, lazy: u64) -> u64 {
    state_abort();
    if lazy == 1 {
        ovl_home_lazy();
    } else {
        ovl_home();
    }
    if vt_have_tip == 0 {
        imp_have_parent = 0;
        return 0;
    }
    if rec == 1 && vt_ad_take(bufaddr(vt_tip)) == 1 {
        return 0;
    }
    if vt_decode(vt_tip_raw, vt_tip_len) != 0 {
        imp_have_parent = 0;
        return 0;
    }
    imp_advance(0);
    vt_ad_save();
    return 0;
}

var vt_ctx_pk: [u8; 32];         // vt_ctx_ok: the block's proposer key

// The consensus context in the decoded header (pool slot 0) against the
// one the voter expects. 1 when it matches or is not checked.
fn vt_ctx_ok() -> u64 {
    if vt_ctx_on == 0 {
        return 1;
    }
    let hdr = fld(0, 0);
    if vtx_pl(hdr) < 5 {
        return 0;
    }
    let c = fld(hdr, 4);
    if vtx_pv(fld(c, 0)) != vt_ctx_epoch || vtx_pv(fld(c, 1)) != vt_ctx_view || vtx_pv(fld(c, 2)) != vt_ctx_pview {
        return 0;
    }
    let pkf = fld(c, 3);
    if vtx_pl(pkf) != 32 {
        return 0;
    }
    mem_copy(bufaddr(vt_ctx_pk), vtx_po(pkf), 32);
    if mem_eq(bufaddr(vt_ctx_pk), bufaddr(vt_ctx_leader), 32) == 0 {
        return 0;
    }
    return 1;
}

// Imports slot s's block on the current parent record and state (applied,
// not committed). 0 when every check and root matches.
@run(report) @grant(decode) @roots(report) fn vt_apply(s: VtLink, check_ctx: u64) -> u64 {
    if s >= VT_N {
        px_exit(70);
        return 0;
    }
    let q = imp_now_us();
    imp_st_mark(ST_IO);
    let e = vt_decode_kept(vt_raw[s], vt_len[s], mem_sl(bufaddr(vt_dig), VT_N * 32, s * 32, 32));
    imp_st_mark(ST_DEC);
    q = vt_nv(6, q);
    if e == ImpErr.UnavCap {
        return ImpErr.UnavCap;
    }
    if e != 0 {
        return ImpErr.TxInvalid;
    }
    if mem_eq(bufaddr(imp_hash), bufaddr(vt_dig) + s * 32, 32) == 0 {
        return ImpErr.ParentHash;
    }
    let hdr = fld(0, 0);
    vt_ap_ntx = vtx_pl(fld(0, B_TXS));   // its transactions (vt_vx_note; the pool is reused past here)
    if check_ctx == 1 && vt_ctx_ok() == 0 {
        return ImpErr.Extra;
    }
    e = imp_header_alone(hdr);
    if e != 0 {
        return e;
    }
    if imp_have_parent == 1 {
        e = imp_header_parent(hdr);
        if e != 0 {
            return e;
        }
    }
    imp_st_mark(ST_HDR);
    q = vt_nv(7, q);
    // the senders the mempool cannot give go to the recovery workers now,
    // so they recover while this thread checks the body
    // (not those the sender workers have from its arrival: vt_vs_block)
    if vt_vs_n == 0 || mem_eq(bufaddr(vt_vs_d), bufaddr(imp_hash), 32) == 0 {
        vt_rw_early(bufaddr(imp_hash), hdr);
    }
    e = imp_body(0);
    imp_st_mark(ST_BODY);
    q = vt_nv(8, q);
    if e != 0 {
        return e;
    }
    vt_mempool_hints(hdr);
    q = vt_nv(9, q);
    xe_vfy_begin(hdr);           // TL_XE_VERIFY: the block's leading hot run on xe's kernel (src-tl/xe/xe_x3v.tl; a no-op without xe)
    e = imp_execute(0);
    xe_vfy_end(e);               // and xe's cache then reflects the block (or is dropped)
    q = vt_nv(10, q);
    if e != 0 {
        return e;
    }
    imp_advance(0);
    q = vt_nv(11, q);
    vt_ad_save();
    imp_st_mark(ST_COMMIT);
    vt_nv(12, q);
    return 0;
}

// Senders from the mempool for the decoded block (slot 0, header hdr): a
// transaction whose bytes match a live entry the builder classified under
// the block's fork (node/propose.tl pr_classify recovered its sender from
// those same bytes) takes that sender as a hint (import.tl imp_hint), so
// execution does not recover it again. An entry not classified yet whose
// sender a recovery worker recovered at admission (propose.tl rcw_worker,
// from the same bytes) gives it too, so a proposal of transactions this
// validator admitted recovers none of them again; the senders of the rest
// come from the recovery workers' jobs and this thread (vt_rw_help below)
// when there are enough of them, else execution recovers them as before.
// Hints already made for this block (node/vpx.tl, handing it to its
// workers) are kept.
var vt_n_mphint: u64;              // senders taken from the mempool
var vt_hx_got: u64;                // the last block's: senders it took (node/val_glue.tl's vx line)
var vt_hx_us: u64;                 // and its hints' time
var vt_n_rwhint: u64;              // of those, from a recovery worker's job
var vt_hint_d: [u8; 32];           // the block the hints were made for
// The vx line's hm= (node/val_glue.tl vg_vx_more), since its snapshot:
// senders taken 0 classified under the block's fork, 1 from the sender
// cache, 2 from a recovery worker's job; not taken 3 not in the pool
// (mp_find), 4 classified under another fork, 5 in the pool neither new nor
// MpState.Ok, 6 not classified and no worker job (none posted, or its ring slot
// reused), 7 its job not done yet, 8 its job failed; 9 transactions of
// blocks the hints did not look at (pool off, empty or not ready).
var vt_hm: [u64; 10];
@total @pre(i < 10) fn vt_hm_n(i: u64, n: u64) -> u64 {
    vt_hm[i] = wadd(vt_hm[i], n);
    return 0;
}
fn vtx_hint_flag(k: u64, v: u64) -> u64 {
    if imp_hint == 0 || k >= IMP_MAX_TX || v > 255 { rt_fatal(70); return 0; }
    store8(imp_hint + k * 21, v);
    return 0;
}
@span(return, 20) fn vtx_hint_from(k: u64) -> u64 {
    if imp_hint == 0 || k >= IMP_MAX_TX { rt_fatal(70); return 0; }
    return imp_hint + k * 21 + 1;
}
@trusted("e is a nonzero sc_get result (node/mempool.tl): an SC_SZ-byte entry of the sender cache sc_tab, whose bytes 32..52 hold the sender; halts on 0") @span(return, 20) fn vtx_sc_from(e: u64) -> u64 {
    if e == 0 { rt_fatal(70); return 0; }
    return e + 32;
}
fn vt_mempool_hints(hdr: u64) -> u64 {
    let t0 = imp_now_us();
    let r = vt_mp_hints(hdr);
    vt_hx_us = wsub(imp_now_us(), t0);
    return r;
}
fn vt_mp_hints(hdr: u64) -> u64 {
    let txs = fld(0, B_TXS);
    let n = vtx_pl(txs);
    vt_vs_took = 0;
    vt_vs_late = 0;
    vt_vs_wus = 0;
    if mp_on == 0 || mp_live == 0 || pr_ready == 0 {
        vt_hx_got = 0;
        vt_hm_n(9, n);
        return 0;
    }
    if n == 0 || n > IMP_MAX_TX {
        return 0;
    }
    if imp_hint_n == n && mem_eq(bufaddr(vt_hint_d), bufaddr(imp_hash), 32) == 1 {
        return 0;
    }
    let t0 = vtx_pv(txs);     // the first transaction's pool slot
    if t0 >= POOL {
        rt_fatal(70);
        return 0;
    }
    let hf1 = imp_hf_at(imp_u(hdr, I_TIMESTAMP)) + 1;
    // the transactions' hashes, batched and kept for the finalization's
    // mp_seen (mempool.tl mp_txh)
    mp_hx_for(bufaddr(imp_hash));
    mh_begin(bufaddr(imp_hash), imp_u(hdr, I_NUMBER));   // its entries marked as found: node/pr_held.tl
    if mp_txh(0) != n {
        rt_fatal(70);       // the same block's transaction list
        return 0;
    }
    let got = 0;
    let m = 0;                // the unhinted, listed in vt_rw_u
    // the senders vt_vs_block's workers recovered, waited for until vsu
    let vs = 0;
    if vt_vs_n == n && mem_eq(bufaddr(vt_vs_d), bufaddr(imp_hash), 32) == 1 {
        vs = 1;
    }
    let vl0 = vt_n_vsw_late;
    let vw0 = vt_n_vsw_wus;
    let vsu = wadd(imp_now_us(), VT_VS_WAIT_US);
    let k = 0;
    while k < n && k < MP_HXN fuel IMP_MAX_TX {
        vtx_hint_flag(k, 1);
        let h = mp_hxp(k);
        let s = mp_find(h);
        mh_mark(s);
        if s < MP_N && mp_st[s] == MpState.Ok && pr_hf[s] == hf1 && pr_hs[s] == 1 {
            vtx_hint_flag(k, 0);
            mem_copy(vtx_hint_from(k), pr_from_at(s), 20);
            got = wadd(got, 1);
            vt_hm_n(0, 1);
        } else {
            // not classified (yet): the sender cache's (mempool.tl sc_get),
            // else the recovery worker's job for the entry
            let e = sc_get(h);
            if e != 0 {
                vtx_hint_flag(k, 0);
                mem_copy(vtx_hint_from(k), vtx_sc_from(e), 20);
                got = wadd(got, 1);
                vt_hm_n(1, 1);
            } else {
                let rs = 0;
                let took = 0;
                if s < MP_N {
                    rs = rcw_state(s);
                }
                @ignore("a job's stored result word: a failed job gives no hint") if rs == 1 && mem_ld64(rcw_job(rcw_rp), VT_RW_W, 3) == IfRes.Ok {
                    vtx_hint_flag(k, 0);
                    rlp_copy(vtx_hint_from(k), mem_sl(rcw_job(rcw_rp), RCW_SZ, 32, 20), 20);
                    got = wadd(got, 1);
                    vt_n_rwhint = wadd(vt_n_rwhint, 1);
                    vt_hm_n(2, 1);
                    took = 1;
                    rs = 3;
                } else if vs == 1 && vt_vs_jp[k] != 0 && vs_take(vt_vs_jp[k], h, vtx_hint_from(k), vsu) == 1 {
                    // (still counted below by why the pool had none)
                    vtx_hint_flag(k, 0);
                    got = wadd(got, 1);
                    vt_vs_took = wadd(vt_vs_took, 1);
                    took = 1;
                }
                if rs == 3 {
                } else if s >= MP_N {
                    vt_hm_n(3, 1);
                } else if mp_st[s] == MpState.Ok && pr_hs[s] == 1 {
                    vt_hm_n(4, 1);
                } else if mp_st[s] != MpState.Ok && mp_st[s] != MpState.New {
                    vt_hm_n(5, 1);
                } else if rs == 0 {
                    vt_hm_n(6, 1);
                } else if rs == 2 {
                    vt_hm_n(7, 1);
                } else {
                    vt_hm_n(8, 1);
                }
                if took == 0 {
                    // the rest: listed for vt_rw_help
                    if m < IMP_MAX_TX {
                        vt_rw_u[m] = k;
                        m = m + 1;
                    }
                }
            }
        }
        k = k + 1;
    }
    // the rest: this process's recovery workers and this thread at once
    got = wadd(got, vt_rw_help(txs, m));
    vt_hx_got = got;
    vt_vs_late = wsub(vt_n_vsw_late, vl0);
    vt_vs_wus = wsub(vt_n_vsw_wus, vw0);
    if got > 0 {
        imp_hint_n = n;
        mem_copy(bufaddr(vt_hint_d), bufaddr(imp_hash), 32);
        vt_n_mphint = wadd(vt_n_mphint, got);
    }
    return 0;
}

// Senders the mempool could not give (vt_rw_*). A peer's block holds
// transactions this validator has not admitted yet (they reached the
// leader just before its build: about a fifth of a full block on a
// four-validator network), whose senders the import's sender loop
// recovered a TL_SIGBATCH batch at a time on this thread, ~13 us each.
// This process's recovery workers (node/propose.tl rcw_start) take them
// instead, as jobs holding the transaction's own bytes (what a worker's
// recover_sender returns is a function of those bytes, as for a mempool
// entry's job):
//  - before the body check (vt_apply, vt_rw_early), every transaction of
//    a block of at least VT_RW_MIN that the mempool cannot hint yet is
//    posted, and its job's position kept by its hash (vt_rwt), so the
//    workers recover while this thread checks the body (node_verify runs
//    as the block arrives: on the AWS bench 0.7 ms after it, so posting at
//    arrival would gain nothing more);
//  - with the hints (vt_mp_hints, vt_rw_help), the transactions still
//    unhinted take their job's sender when it is done; the rest are posted
//    now, and this thread recovers from the far end of the list in batches
//    while the workers finish the near end, until they meet (a job this
//    thread overtook is simply not read).
// Each sender taken becomes a hint. A job that failed or was reused leaves
// its transaction unhinted, so the sender loop recovers it and reports a
// failure in order as before.
const VT_RW_MIN = 32;
const VT_RWT = 65536;              // the early table's slots (a power of two)
const VT_RW_W = 168;               // RCW_SZ / 8: a job's words
var vt_rwt: [u64; 65536];          // a transaction hash's slot: its job's position + 1
var vt_rw_u: [u64; 65536];         // vt_mp_hints' unhinted transactions (IMP_MAX_TX entries)
var vt_rw_k: [u64; 65536];         // vt_rw_help's list: transaction index
var vt_rw_j: [u64; 65536];         // and its job's position + 1 (0: none)
var vt_rw_qk: [u64; 256];          // this thread's batch: the index by queue position
var vt_rw_got: u64;                // the last block's senders taken so
var vt_rw_jobs: u64;               // and of those, from the workers' jobs
var vt_n_rw: u64;                  // all blocks' (the summary)
var vt_n_rwpost: u64;              // jobs posted before the body check
// This process's recovery workers, 0 when there are none. Budget: today's
// static bound, ratchets down.
@insns(22)
fn vt_rw_workers() -> u64 {
    if rcw_base == 0 || rcw_ro == 1 {
        return 0;
    }
    return rcw_n;
}
// Posts transaction slot t (hash h32) as the next job of the recovery
// workers' ring (node/propose.tl rcw_dispatch's layout: the bytes at
// RCW_HDR, their length at 16, the hash at 96, 58 cleared so the worker
// recovers, the posted word last): its position + 1, 0 when its bytes are
// not kept, do not fit a job, or its job is still a ring behind.
// Budget: today's static bound, ratchets down (rlp_copy_s at its fuel; target
// ~400: two copies of at most RCW_PAY bytes and five word stores).
@insns(5787829221065125)
@span(h32, 32) fn vt_rw_post(t: u64, h32: u64) -> u64 {
    let r = dec_tx_raw(t);
    if r >= POOL {
        return 0;
    }
    let rn = pool_l(r);
    if rn == 0 || rn > RCW_PAY {
        return 0;
    }
    let p = rcw_post;
    let j = rcw_job(p);
    if p >= RCW_N && mem_ld64(j, VT_RW_W, 1) != wadd(p - RCW_N, 1) {
        return 0;
    }
    mem_st64(j, VT_RW_W, 1, 0);
    rlp_copy(mem_sl(j, RCW_SZ, RCW_HDR, rn), pool_span(r, rn), rn);
    mem_st64(j, VT_RW_W, 2, rn);
    rlp_copy(mem_sl(j, RCW_SZ, 96, 32), h32, 32);
    hd_zero(mem_sl(j, RCW_SZ, 58, 1), 1);
    mem_st64(j, VT_RW_W, 0, wadd(p, 1));
    rcw_post = wadd(p, 1);
    return wadd(p, 1);
}
// Job p1 - 1's state for the transaction of hash h32: 0 still with its
// worker, 1 done with a sender (copied to out20), 2 done without one, or
// not this transaction's job (reused by now).
// Budget: today's static bound, ratchets down (target ~100: three loads,
// a 32-byte compare, a 20-byte copy).
@insns(2893927019446516)
@span(h32, 32, out20, 20) fn vt_rw_state(p1: u64, h32: u64, out20: u64) -> u64 {
    if p1 == 0 {
        return 2;
    }
    let j = rcw_job(p1 - 1);
    if mem_ld64(j, VT_RW_W, 0) != p1 || mem_eq(mem_sl(j, RCW_SZ, 96, 32), h32, 32) == 0 {
        return 2;
    }
    if mem_ld64(j, VT_RW_W, 1) != p1 {
        return 0;
    }
    if mem_ld64(j, VT_RW_W, 3) != IfRes.Ok {
        return 2;
    }
    rlp_copy(out20, mem_sl(j, RCW_SZ, 32, 20), 20);
    return 1;
}
// The early table's slot of hash h32.
// Budget: today's static bound, ratchets down.
@insns(19)
@span(h32, 32) fn vt_rwt_at(h32: u64) -> u64 {
    return mem_ld64(h32, 4, 0) & (VT_RWT - 1);
}
// 1 when the mempool gives transaction k's sender (vt_mp_hints' sources,
// hf1 the block's fork + 1): a live entry classified under it, the sender
// cache, or a recovery job for the entry (done or not).
// Budget: today's static bound, ratchets down (mp_find and sc_get at their
// fuel; target ~300: a probe of each table).
@insns(4068106139538322)
@pre(k < MP_HXN) fn vt_rw_pooled(k: u64, hf1: u64) -> u64 {
    let h = mp_hxp(k);
    let s = mp_find(h);
    if s < MP_N && mp_st[s] == MpState.Ok && pr_hf[s] == hf1 && pr_hs[s] == 1 {
        return 1;
    }
    if sc_get(h) != 0 {
        return 1;
    }
    if s < MP_N && rcw_state(s) != 0 {
        return 1;
    }
    return 0;
}

// vt_apply, the block decoded in slot 0 (header hdr, hash d32): its
// transactions the mempool cannot hint yet go to the workers.
@span(d32, 32) fn vt_rw_early(d32: u64, hdr: u64) -> u64 {
    if vt_rw_workers() == 0 || mp_on == 0 || mp_live == 0 || pr_ready == 0 {
        return 0;
    }
    let txs = fld(0, B_TXS);
    let n = vtx_pl(txs);
    if n < VT_RW_MIN || n > IMP_MAX_TX || n > MP_HXN {
        return 0;
    }
    if imp_hint_n == n && mem_eq(bufaddr(vt_hint_d), d32, 32) == 1 {
        return 0;               // hinted already (node/vpx.tl)
    }
    let t0 = vtx_pv(txs);
    let hf1 = wadd(imp_hf_at(imp_u(hdr, I_TIMESTAMP)), 1);
    mp_hx_for(d32);
    if mp_txh(0) != n {
        return 0;
    }
    let k = 0;
    while k < n && k < MP_HXN fuel IMP_MAX_TX {
        if vt_rw_pooled(k, hf1) == 0 {
            let p1 = vt_rw_post(wadd(t0, k), mp_hxp(k));
            if p1 != 0 {
                vt_rwt[vt_rwt_at(mp_hxp(k))] = p1;
                vt_n_rwpost = wadd(vt_n_rwpost, 1);
            }
        }
        k = k + 1;
    }
    return 0;
}

// The senders it took for the block's m unhinted transactions (vt_rw_u;
// list txs, the decoded block's slot; their hashes in mp_hx), each now a
// hint.
@grant(decode) fn vt_rw_help(txs: u64, m: u64) -> u64 {
    vt_rw_got = 0;
    vt_rw_jobs = 0;
    if vt_rw_workers() == 0 || m < VT_RW_MIN || m > IMP_MAX_TX {
        return 0;
    }
    let t0 = vtx_pv(txs);
    // the list: jobs posted early first, then jobs posted now, then
    // the transactions no job holds (their bytes not kept: this thread's)
    let u = 0;
    let pass = 0;
    while pass < 3 fuel 3 {
        let i = 0;
        while i < m && i < IMP_MAX_TX && u < IMP_MAX_TX fuel IMP_MAX_TX {
            let k = vt_rw_u[i];
            if k < MP_HXN {
                let h = mp_hxp(k);
                let p1 = vt_rwt[vt_rwt_at(h)];
                if pass == 0 && p1 != 0 && vt_rw_state(p1, h, vtx_hint_from(k)) != 2 {
                    vt_rw_k[u] = k;
                    vt_rw_j[u] = p1;
                    u = u + 1;
                    vt_rw_u[i] = MP_HXN;     // listed
                } else if pass == 1 {
                    let q1 = vt_rw_post(wadd(t0, k), h);
                    if q1 != 0 {
                        vt_rwt[vt_rwt_at(h)] = q1;
                        vt_rw_k[u] = k;
                        vt_rw_j[u] = q1;
                        u = u + 1;
                        vt_rw_u[i] = MP_HXN;
                    }
                } else if pass == 2 {
                    vt_rw_k[u] = k;
                    vt_rw_j[u] = 0;
                    u = u + 1;
                }
            }
            i = i + 1;
        }
        pass = pass + 1;
    }
    // this thread's batches through crypto/hooks.tl srq_* when nothing
    // else is queued, else one at a time
    let nb = imp_sigbatch();
    if nb > 256 {
        nb = 256;
    }
    let qok = 1;
    if nb < 2 || srq_n != 0 {
        qok = 0;
        nb = 1;
    }
    let got = 0;
    let lo = 0;
    let hi = u;
    let it = 0;
    while lo < hi && it < IMP_MAX_TX fuel IMP_MAX_TX {
        it = it + 1;
        // the near end: the jobs the workers finished
        let st = 0;
        let kl = IMP_MAX_TX;
        let jl = 0;
        if lo < IMP_MAX_TX {
            kl = vt_rw_k[lo];
            jl = vt_rw_j[lo];
        }
        if kl >= MP_HXN || kl >= IMP_MAX_TX {
            rt_fatal(70);                // lo < hi <= u <= m, each listed k < MP_HXN
            return got;
        }
        if jl != 0 {
            st = vt_rw_state(jl, mp_hxp(kl), vtx_hint_from(kl));
        }
        if st == 1 {
            vtx_hint_flag(kl, 0);
            got = wadd(got, 1);
            vt_rw_jobs = wadd(vt_rw_jobs, 1);
            lo = lo + 1;
        } else if st == 2 {
            lo = lo + 1;
        } else {
            // this thread: up to nb from the far end
            let c = wsub(hi, lo);
            if c > nb {
                c = nb;
            }
            let b = wsub(hi, c);
            let j = 0;
            while j < c && j < 256 fuel 256 {
                let ix = wadd(b, j);
                let ki = IMP_MAX_TX;
                if ix < IMP_MAX_TX {
                    ki = vt_rw_k[ix];
                }
                if ki >= IMP_MAX_TX {
                    rt_fatal(70);        // b + j < hi <= u <= m, each listed k < n
                    return got;
                }
                let pos = srq_n;
                if qok == 1 {
                    pos = srq_arm(vtx_hint_from(ki));
                }
                let s = recover_sender(wadd(t0, ki), vtx_hint_from(ki));
                srq_disarm();
                if qok == 1 && srq_n > pos {
                    vt_rw_qk[pos % 256] = ki;
                } else if s == IfRes.Ok {
                    vtx_hint_flag(ki, 0);
                    got = wadd(got, 1);
                }
                j = j + 1;
            }
            let qm = 0;
            if qok == 1 {
                qm = srq_flush();
            }
            let q = 0;
            while q < qm && q < 256 fuel 256 {
                if srq_rc[q] == 0 {
                    vtx_hint_flag(vt_rw_qk[q], 0);
                    got = wadd(got, 1);
                }
                q = q + 1;
            }
            hi = b;
        }
    }
    vt_rw_got = got;
    vt_n_rw = wadd(vt_n_rw, got);
    return got;
}

// The 32-byte digest of slot c of vt_dig (halts unless c < VT_N).
@span(return, 32) fn vt_dg(c: u64) -> u64 {
    if c >= VT_N {
        rt_fatal(70);
        return bufaddr(vt_tip);
    }
    return bufaddr(vt_dig) + c * 32;
}

// Slot i of vt_chain (vt_path's chain): below VT_N (halts otherwise).
// A VtLink is minted only here: a slot on the chain vt_path filled from
// the tip's child up to the block asked for, in order, so its ancestors
// below it are on the chain too. Only such a slot is executed (vt_apply)
// or made the finalized tip (vt_set_tip, @effect(final)): executing or
// finalizing a slot found any other way (vt_find's, a held slot), which
// skips its unexecuted ancestors, does not compile (115).
unit VtLink = vt_link;
fn vt_link(i: u64) -> VtLink {
    if i >= VT_DEPTH {
        rt_fatal(70);
        return 0;
    }
    let c = vt_chain[i];
    if c >= VT_N {
        rt_fatal(70);
        return 0;
    }
    return c;
}

// Fills vt_chain with the slots from the tip's child up to slot s (in
// order); returns its length, VT_NONE when an ancestor is missing (or the
// chain is deeper than VT_DEPTH), VtSt.Invalid + VT_DEPTH when an ancestor
// is known invalid.
fn vt_path(s: u64) -> u64 {
    if s >= VT_N {
        rt_fatal(70);
        return 0;
    }
    let n = 0;
    let cur = s;
    let top = 0;        // reached the tip's child
    while top == 0 && n < VT_DEPTH fuel VT_DEPTH {
        vt_chain[n] = cur;
        n = n + 1;
        if vt_st[cur] == VtSt.Invalid {
            return VT_DEPTH + VtSt.Invalid;
        }
        let pd = bufaddr(vt_par) + cur * 32;
        if vt_have_tip == 0 || mem_eq(pd, bufaddr(vt_tip), 32) == 1 {
            top = 1;
        } else {
            let p = vt_find(pd);
            if p >= VT_N {
                return VT_NONE;
            }
            cur = p;
        }
    }
    if top == 0 {
        return VT_NONE;     // deeper than VT_DEPTH
    }
    if n == 0 || n > VT_DEPTH {
        rt_fatal(70);       // the loop stores at least one slot, at most VT_DEPTH
        return 0;
    }
    // reversed: slot i swaps with slot n - 1 - i for i < n / 2
    let i = 0;
    let j = n - 1;
    while i < j fuel VT_DEPTH {
        let t = vt_chain[i];
        vt_chain[i] = vt_chain[j];
        vt_chain[j] = t;
        i = i + 1;
        j = j - 1;
    }
    return n;
}

// The parent records (node/import.tl imp_advance's imp_p_*) of the last
// VT_ADN blocks advanced past, by block hash: vt_parent_at takes one instead
// of decoding the parent again (a whole block, only for its header).
const VT_ADN = 8;
var vt_ad_d: [u8; 256];          // VT_ADN * 32: the blocks' hashes
var vt_ad_sr: [u8; 256];         // their state roots
var vt_ad_ok: [u64; VT_ADN];
var vt_ad_num: [BlockNum; VT_ADN];
var vt_ad_ms: [Millis; VT_ADN];
var vt_ad_gl: [Gas; VT_ADN];
var vt_ad_gu: [Gas; VT_ADN];
var vt_ad_bf: [GasPrice; VT_ADN];
var vt_ad_ex: [u64; VT_ADN];
var vt_ad_bu: [u64; VT_ADN];
var vt_ad_next: u64;
var vt_n_adhit: u64;             // vt_parent_at calls that decoded nothing

// After imp_advance(0): keeps the parent record it set.
fn vt_ad_save() -> u64 {
    let i = vt_ad_next % VT_ADN;
    vt_ad_next = wadd(vt_ad_next, 1);
    vt_ad_ok[i] = 0;
    mem_copy(bufaddr(vt_ad_d) + 32 * i, imp_p_hash, 32);
    mem_copy(bufaddr(vt_ad_sr) + 32 * i, imp_p_state_root, 32);
    vt_ad_num[i] = imp_p_number;
    vt_ad_ms[i] = imp_p_ms;
    vt_ad_gl[i] = imp_p_gas_limit;
    vt_ad_gu[i] = imp_p_gas_used;
    vt_ad_bf[i] = imp_p_base_fee;
    vt_ad_ex[i] = imp_p_excess;
    vt_ad_bu[i] = imp_p_blob_used;
    vt_ad_ok[i] = 1;
    return 0;
}

// The parent record a block this node built and sealed itself leaves (as
// vt_ad_save keeps after imp_advance(0) decoded it): hash d32, state root
// sr, number, header ms, gas limit, gas used and base fee from the header
// its builder wrote (no blob gas: both blob fields 0). xe's seal
// (xe/xe_pipe.tl xe_seal_block), so neither the next proposal on it nor
// its finalization decodes the block for its header.
@span(d32, 32, sr, 32) fn vt_ad_built(d32: u64, sr: u64, num: BlockNum, ms: Millis, gl: Gas, gu: Gas, bf: GasPrice) -> u64 {
    let i = vt_ad_next % VT_ADN;
    vt_ad_next = wadd(vt_ad_next, 1);
    mem_copy(bufaddr(vt_ad_d) + 32 * i, d32, 32);
    mem_copy(bufaddr(vt_ad_sr) + 32 * i, sr, 32);
    vt_ad_num[i] = num;
    vt_ad_ms[i] = ms;
    vt_ad_gl[i] = gl;
    vt_ad_gu[i] = gu;
    vt_ad_bf[i] = bf;
    vt_ad_ex[i] = 0;
    vt_ad_bu[i] = 0;
    vt_ad_ok[i] = 1;
    return 0;
}

// The parent record of the block with hash d32 made current as
// imp_advance(0) would after decoding it: 1, else 0 (not kept).
@span(d32, 32) fn vt_ad_take(d32: u64) -> u64 {
    let i = 0;
    while i < VT_ADN fuel VT_ADN {
        if vt_ad_ok[i] == 1 && mem_eq(bufaddr(vt_ad_d) + 32 * i, d32, 32) == 1 {
            imp_have_parent = 1;
            mem_copy(imp_p_hash, d32, 32);
            if imp_b_defer == 0 {
                if_bh_put(vt_ad_num[i], d32);
            }
            mem_copy(imp_p_state_root, bufaddr(vt_ad_sr) + 32 * i, 32);
            imp_p_number = vt_ad_num[i];
            imp_p_ms = vt_ad_ms[i];
            imp_p_gas_limit = vt_ad_gl[i];
            imp_p_gas_used = vt_ad_gu[i];
            imp_p_base_fee = vt_ad_bf[i];
            imp_p_excess = vt_ad_ex[i];
            imp_p_blob_used = vt_ad_bu[i];
            vt_n_adhit = wadd(vt_n_adhit, 1);
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The parent record at block vt_chain[k - 1] (k == 0: the tip) without
// executing: the block hashes of the chain below it, then its header.
@grant(decode) fn vt_parent_at(k: u64) -> u64 {
    if k > VT_DEPTH {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i + 1 < k && i < VT_DEPTH fuel VT_DEPTH {
        let c = vt_link(i);
        if imp_b_defer == 0 {
            if_bh_put(vt_num[c], bufaddr(vt_dig) + c * 32);    // provisional under deferred sealing
        }
        i = i + 1;
    }
    // the parent's record as its last advance left it, else decoded again
    if k == 0 && vt_have_tip == 1 && vt_ad_take(bufaddr(vt_tip)) == 1 {
        return 0;
    }
    if k > 0 && vt_ad_take(bufaddr(vt_dig) + vt_link(k - 1) * 32) == 1 {
        return 0;
    }
    let e = 0;
    if k == 0 {
        e = vt_decode(vt_tip_raw, vt_tip_len);
    } else {
        e = vt_decode(vt_raw[vt_link(k - 1)], vt_len[vt_link(k - 1)]);
    }
    if e != 0 {
        return e;
    }
    imp_advance(0);
    vt_ad_save();
    return 0;
}

// The open block's seal (vt_ds), at site (a VtSite below: the hook or
// entry that ran it): its receipts kept, its overlay sealed, the state
// rewound to the tip (vt_ds_us its time). A block whose slot left meanwhile is dropped, not
// sealed (an overlay no slot names would never be pruned); that and a seal
// that fails count in vt_n_dsfail. 1 when a block was open.
fn vt_settle(site: VtSite) -> u64 {
    if vt_ds == 0 {
        return 0;
    }
    vt_ds = 0;
    let t0 = imp_now_us();
    vt_ds_gap = wsub(t0, vt_ds_t);
    vt_ds_site = site;
    vt_ds_rx = 0;
    vt_ds_sl = 0;
    if vt_find(bufaddr(vt_ds_d)) == VT_NONE {
        vt_n_dsfail = wadd(vt_n_dsfail, 1);
    } else {
        vt_rx_save(bufaddr(vt_ds_d), vt_ds_reached);
        let t1 = imp_now_us();
        vt_ds_rx = wsub(t1, t0);
        if ovl_seal(bufaddr(vt_ds_d)) != IfRes.Ok {
            vt_n_dsfail = wadd(vt_n_dsfail, 1);
        }
        vt_ds_sl = wsub(imp_now_us(), t1);
    }
    vt_rewind_lazy();               // the overlay stays applied for its finalization
    vt_ds_us = wsub(imp_now_us(), t0);
    return 1;
}

// Positions the state and the parent record at the post-state of
// vt_chain[0..n) (n == 0: the tip), with a block open on it for the next
// execution. On the full state the blocks below the deepest one with an
// overlay are not executed, and each block executed is kept as its
// overlay. mark 1: each executed block's verdict goes to vt_st / vt_code
// (vt_node_verify); ctx 1: the last one's consensus context is checked.
// 0, else the import code of the block that failed (index vt_at_i) with
// the state rewound to the tip.
fn vt_at(n: u64, mark: u64, ctx: u64) -> u64 {
    if n > VT_DEPTH {
        px_exit(70);
        return 0;
    }
    vt_settle(VtSite.At);
    let k = 0;
    let ov = 0;
    let q = imp_now_us();
    if ovl_on() == 1 && vt_have_tip == 1 {
        k = n;
        while k > 0 && ovl_has(vt_dg(vt_link(k - 1))) == 0 fuel VT_DEPTH {
            k = k - 1;
        }
        state_abort();
        q = vt_nv(2, q);
        let op = 0;
        if k > 0 {
            op = ovl_open(vt_dg(vt_link(k - 1)));
        } else {
            op = ovl_open(bufaddr(vt_tip));
        }
        q = vt_nv(3, q);
        if op == IfRes.Ok && vt_parent_at(k) == 0 {
            ov = 1;
            vt_n_cached = wadd(vt_n_cached, k);
        } else {
            k = 0;
        }
        q = vt_nv(4, q);
    }
    if ov == 0 {
        vt_rewind_rec();
        vt_nv(5, q);
    }
    let i = k;
    while i < n fuel VT_DEPTH {
        let c = vt_link(i);
        let cx = 0;
        if ctx == 1 && i + 1 == n {
            cx = 1;
        }
        let t0 = imp_now_us();
        let e = vt_apply(c, cx);
        let t1 = imp_now_us();
        if t1 < t0 {
            px_exit(70);       // imp_now_us went back
            return 0;
        }
        vt_vx_note(e, t1 - t0);
        vt_n_exec = wadd(vt_n_exec, 1);
        if mark == 1 {
            vt_code[c] = e;
            let v = vt_verdict(e);
            if v == 0 {
                vt_mark_bad(c);
            } else if v == 1 {
                vt_mark_ok(c);
            }
        }
        if e != 0 {
            vt_at_i = i;
            vt_rewind();
            return e;
        }
        let q2 = vt_nv(13, t1);
        if ov == 1 && mark == 1 && vt_ds_want == 1 && i + 1 == n {
            // sealed after the vote (vt_settle)
            vt_ds = 1;
            mem_copy(bufaddr(vt_ds_d), vt_dg(c), 32);
            vt_ds_reached = imp_exec_reached;
            vt_ds_t = imp_now_us();
            vt_n_ds = wadd(vt_n_ds, 1);
        } else {
            vt_rx_save(bufaddr(vt_dig) + c * 32, imp_exec_reached);
            q2 = vt_nv(14, q2);
            if ov == 1 {
                if ovl_seal(vt_dg(c)) == IfRes.Ok {
                    q2 = vt_nv(15, q2);
                    ovl_open(vt_dg(c));
                    vt_nv(16, q2);
                } else {
                    ov = 0;
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// The timing of a block vt_apply just ran (e its code, us its time).
fn vt_vx_note(e: u64, us: u64) -> u64 {
    let n = 0;
    if e == 0 {
        n = vt_ap_ntx;
    }
    vt_vx_n = wadd(vt_vx_n, 1);
    vt_vx_us = wadd(vt_vx_us, us);
    vt_vx_tx = wadd(vt_vx_tx, n);
    vt_vx_last = us;
    vt_vx_ltx = n;
    return 0;
}

// Drops the overlays whose block left the slots (evicted, or a fork below
// the tip) or never verified.
var vt_pd: [u8; 32];             // vt_prune: an overlay digest
fn vt_prune() -> u64 {
    let m = ovl_max();
    let i = 0;
    while i < m fuel 65536 {
        let d = ovl_nth(i);
        if d != 0 {
            mem_copy(bufaddr(vt_pd), d, 32);
            let s = vt_find(bufaddr(vt_pd));
            if s >= VT_N || vt_st[s] != VtSt.Valid {
                ovl_drop(bufaddr(vt_pd));
            }
        }
        i = i + 1;
    }
    return 0;
}

@total fn vt_verdict(e: u64) -> u64 {
    if e == 0 {
        return 1;
    }
    if e > 100 {
        return 2;
    }
    return 0;
}

@grant(decode) @span(parent, 32, digest, 32) fn vt_node_verify(parent: u64, digest: u64) -> u64 {
    let q = imp_now_us();
    vt_init();
    vt_settle(VtSite.Verify);
    vt_n_verify = wadd(vt_n_verify, 1);
    let s = vt_find(digest);
    if s >= VT_N {
        vt_n_pending = wadd(vt_n_pending, 1);
        return 2;
    }
    if mem_eq(bufaddr(vt_par) + s * 32, parent, 32) == 0 {
        vt_n_invalid = wadd(vt_n_invalid, 1);
        return 0;
    }
    if vt_st[s] == VtSt.Invalid {
        vt_n_invalid = wadd(vt_n_invalid, 1);
        return 0;
    }
    // executed already (verified, kept as an overlay, or our own build):
    // only the consensus context is left to check
    if vt_st[s] == VtSt.Valid || ovl_has(digest) == 1 {
        let ok = 1;
        if vt_ctx_on == 1 {
            ok = 0;
            if vt_decode(vt_raw[s], vt_len[s]) == 0 && vt_ctx_ok() == 1 {
                ok = 1;
            }
        }
        if ok == 1 {
            vt_mark_ok(s);
            vt_n_valid = wadd(vt_n_valid, 1);
            return 1;
        }
        vt_last_code = ImpErr.Extra;
        vt_n_invalid = wadd(vt_n_invalid, 1);
        return 0;
    }
    q = vt_nv(0, q);
    let n = vt_path(s);
    q = vt_nv(1, q);
    if n == VT_NONE {
        vt_n_pending = wadd(vt_n_pending, 1);
        return 2;
    }
    if n == VT_DEPTH + VtSt.Invalid {
        vt_mark_bad(s);
        vt_n_invalid = wadd(vt_n_invalid, 1);
        return 0;
    }
    let e = vt_at(n, 1, 1);
    q = imp_now_us();
    if vt_ds == 0 {
        vt_rewind_lazy();           // its overlays stay applied (vt_at rewound a failure)
    }
    vt_nv(17, q);
    vt_last_code = e;
    let r = vt_verdict(e);
    if r == 1 {
        vt_n_valid = wadd(vt_n_valid, 1);
    } else if r == 0 {
        vt_n_invalid = wadd(vt_n_invalid, 1);
    } else {
        vt_n_pending = wadd(vt_n_pending, 1);
    }
    return r;
}

@span(digest, 32) fn vt_node_certify(digest: u64) -> u64 {
    vt_init();
    // no vt_settle: a Valid block's certification reads its slot alone, and
    // a held one is verified through vt_node_verify, which settles
    let s = vt_find(digest);
    if s >= VT_N {
        return 2;
    }
    // every state decided (no _ arm: a new or forgotten state is 80)
    match VtSt(vt_st[s]) {
        VtSt.Invalid => {
            return 0;
        }
        VtSt.Have => {
            // held, never verified (notarized by others while our own
            // notarize vote came from the journal): verify it on its
            // parent now
            mem_copy(bufaddr(vt_h), bufaddr(vt_par) + s * 32, 32);
            let r = vt_node_verify(bufaddr(vt_h), digest);
            if r != 1 {
                return r;
            }
        }
        VtSt.Valid => {
        }
        VtSt.Empty => {
            return 2;               // vt_find takes no empty slot
        }
    }
    if vt_st[s] != VtSt.Valid {
        return 2;
    }
    if vt_ms[s] > vt_now_ms() {
        return 2;
    }
    return 1;
}

// Makes the decoded block in slot s the finalized tip.
@effect(final) fn vt_set_tip(s: VtLink) -> u64 {
    if s >= VT_N {
        rt_fatal(70);
        return 0;
    }
    let b = vt_keep_tip(vt_raw[s], vt_len[s]);
    vt_tip_len = vt_len[s];
    vt_tip_num = vt_num[s];
    vt_tip_ms = vt_ms[s];
    mem_copy(bufaddr(vt_tip), bufaddr(vt_dig) + s * 32, 32);
    vt_have_tip = 1;
    return 0;
}

// Anchors the node at a block known final (genesis, or the first block of
// a follow run) without executing it: its bytes become the tip.
@grant(decode) fn vt_anchor(bytes: u64, len: Len) -> u64 {
    vt_init();
    if vt_decode(bytes, len) != 0 {
        return 1;
    }
    let b = vt_keep_tip(bytes, len);
    vt_tip_len = len;
    vt_tip_num = imp_u(fld(0, 0), I_NUMBER);
    vt_tip_ms = imp_ms(fld(0, 0));
    mem_copy(bufaddr(vt_tip), bufaddr(imp_hash), 32);
    vt_have_tip = 1;
    state_commit();
    ovl_head(bufaddr(vt_tip));
    imp_advance(0);
    return 0;
}

// Frees every slot at or below the new tip.
@total fn vt_free_below() -> u64 {
    let k = 0;
    while k < VT_N fuel VT_N {
        if vt_st[k] != VtSt.Empty && vt_num[k] <= vt_tip_num {
            let o = vt_occ_of(k);
            if o != 0 {
                vt_drop(o);
            }
            if vt_used > 0 {
                vt_used = vt_used - 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// Receipts of executed blocks for the JSON-RPC (vt_wants_receipts): a block
// executed while verified (vt_at) or built here (node/propose.tl pr_seal)
// keeps, by digest, what node/rpc.tl rpc_after_block takes from its
// execution (the senders, imp_kept and its logs, how far it got), so
// vt_fin_ovl commits it from its overlay without executing it a second time
// for its receipts. Execution is a function of the parent state and the
// block, so they are the receipts that execution would give. VT_RXN
// entries, round robin; VT_RX 0 executes again as before.
const VT_RX = 1;
const VT_RXN = 4;
var vt_rx_dig: [u8; 128];
var vt_rx_ok: [u64; 4];
var vt_rx_mem: [u64; 4];
var vt_rx_cap: [u64; 4];
var vt_rx_num: [u64; 4];
var vt_rx_n: [u64; 4];
var vt_rx_used: [u64; 4];
var vt_rx_reached: [u64; 4];
var vt_rx_next: u64;
var vt_n_rxsave: u64;
var vt_n_rxhit: u64;

// An entry's mapping: the most a block keeps (n * 64 + u + 8 with n <=
// IMP_MAX_TX, u <= IMP_KEPT_CAP: 2 * IMP_KEPT_REC + IMP_KEPT_CAP + 8),
// mapped once (its pages are touched only as used).
const VT_RXCAP = 71303176;
@trusted("vt_rx_mem[e] / vt_rx_cap[e] are assigned together only in vt_init, to nd_mmap(VT_RXCAP) / VT_RXCAP, and never unmapped, so vt_rx_mem[e] maps vt_rx_cap[e] bytes; halts unless e < VT_RXN, vt_rx_mem[e] != 0 and off + k <= vt_rx_cap[e]") @span(return, k) fn vtx_rxm(e: u64, off: u64, k: u64) -> u64 {
    if e >= VT_RXN || vt_rx_mem[e] == 0 || off > vt_rx_cap[e] || k > vt_rx_cap[e] - off { rt_fatal(70); return 0; }
    return vt_rx_mem[e] + off;
}
// The first n bytes of src (a span of sn bytes) into dst: by x86_jit.tl's
// rep movsb (xj_copy) from 4 KiB on, a few times faster than rlp_copy on
// the megabytes of a block's receipts.
@span(dst, n, src, sn) fn vt_copy(dst: u64, src: u64, sn: u64, n: u64) -> u64 {
    if n < 4096 || xj_cpf == 0 {
        return rlp_copy_from(dst, n, 0, src, sn, 0, n);
    }
    return xj_copy(dst, mem_sl(src, sn, 0, n), n);
}

fn vt_rx_save(d32: u64, reached: u64) -> u64 {
    if VT_RX == 0 || vt_wants_receipts() == 0 || imp_kept_over == 1 || imp_exec_reached < 2 {
        return 0;
    }
    let n = imp_kept_n;
    let u = imp_kept_used;
    let e = vt_rx_next;
    if n > IMP_MAX_TX || u > IMP_KEPT_CAP || e >= VT_RXN {
        rt_fatal(70);       // past imp_kept's and imp_kept_logs' mappings (node/import.tl), or vt_rx_*'s
        return 0;
    }
    vt_rx_ok[e] = 0;
    if VT_RXCAP > vt_rx_cap[e] {
        return 0;           // never: vt_init maps every entry at VT_RXCAP
    }
    let k = n * 32;
    vt_copy(vtx_rxm(e, 0, k), imp_senders_m(), IMP_KEPT_REC, k);
    vt_copy(vtx_rxm(e, k, k), imp_kept_m(), IMP_KEPT_REC, k);
    vt_copy(vtx_rxm(e, n * 64, u), imp_kept_logs_m(), IMP_KEPT_CAP, u);
    mem_copy(bufaddr(vt_rx_dig) + 32 * e, d32, 32);
    vt_rx_num[e] = imp_kept_num;
    vt_rx_n[e] = n;
    vt_rx_used[e] = u;
    vt_rx_reached[e] = reached;
    vt_rx_ok[e] = 1;
    vt_rx_next = (e + 1) % VT_RXN;
    vt_n_rxsave = wadd(vt_n_rxsave, 1);
    return 1;
}

// A forked build's receipts for the validator (node/propose.tl
// pr_fx_child, pr_fx_take), in the n-byte mapping q: block d32's kept
// receipts (vt_rx_load) at offset ro (their count, log bytes and block
// number, then the senders, the kept words and the logs) and ro at offset
// at; 1 when written.
var vt_rxh: [u8; 24];
@span(d32, 32, q, n) fn vt_rx_put(d32: u64, q: u64, n: u64, ro: u64, at: u64) -> u64 {
    if imp_keep == 0 || n < 8 || at > n - 8 || ro < 8 || ro > n || vt_rx_load(d32) == 0 {
        return 0;
    }
    let m = n - ro;
    let kn = imp_kept_n;
    let ku = imp_kept_used;
    if kn > IMP_MAX_TX || ku > IMP_KEPT_CAP || m < 24 || kn * 64 + ku > m - 24 {
        return 0;
    }
    let kum: u64 = imp_kept_num;
    store64(bufaddr(vt_rxh), kn);
    store64(bufaddr(vt_rxh) + 8, ku);
    store64(bufaddr(vt_rxh) + 16, kum);
    let r = q + ro;
    mem_copy(r, bufaddr(vt_rxh), 24);
    mem_copy(r + 24, imp_senders, kn * 32);
    mem_copy(r + 24 + kn * 32, imp_kept, kn * 32);
    mem_copy(r + 24 + kn * 64, imp_kept_logs, ku);
    store64(q + at, ro);
    return 1;
}

// The receipts vt_rx_put wrote in q (n bytes, their offset at offset at,
// 0 none), kept for block d32 as its own execution's would be
// (vt_rx_save); 1 when kept.
@span(d32, 32, q, n) fn vt_rx_take(d32: u64, q: u64, n: u64, at: u64) -> u64 {
    if imp_keep == 0 || n < 8 || at > n - 8 {
        return 0;
    }
    let ro = load64(q + at);
    if ro < 8 || ro > n {
        return 0;
    }
    let m = n - ro;
    if m < 24 {
        return 0;
    }
    let r = q + ro;
    mem_copy(bufaddr(vt_rxh), r, 24);
    let kn = load64(bufaddr(vt_rxh));
    let ku = load64(bufaddr(vt_rxh) + 8);
    if kn > IMP_MAX_TX || ku > IMP_KEPT_CAP || kn * 64 + ku > m - 24 {
        return 0;
    }
    mem_copy(imp_senders, r + 24, kn * 32);
    mem_copy(imp_kept, r + 24 + kn * 32, kn * 32);
    mem_copy(imp_kept_logs, r + 24 + kn * 64, ku);
    imp_kept_n = kn;
    imp_kept_used = ku;
    imp_kept_num = load64(bufaddr(vt_rxh) + 16);
    imp_kept_over = 0;
    imp_exec_reached = 2;
    return vt_rx_save(d32, 3);
}

// The kept receipts of block d32 back where rpc_after_block reads them;
// 1 found.
@span(d32, 32) fn vt_rx_load(d32: u64) -> u64 {
    if VT_RX == 0 {
        return 0;
    }
    let e = 0;
    while e < VT_RXN fuel 4 {
        if vt_rx_ok[e] == 1 && mem_eq(bufaddr(vt_rx_dig) + 32 * e, d32, 32) == 1 {
            let n = vt_rx_n[e];
            let u = vt_rx_used[e];
            if n > IMP_MAX_TX || u > IMP_KEPT_CAP {
                rt_fatal(70);   // vt_rx_save keeps n <= IMP_MAX_TX, u <= IMP_KEPT_CAP
                return 0;
            }
            let k = n * 32;
            vt_copy(mem_sl(imp_senders_m(), IMP_KEPT_REC, 0, k), vtx_rxm(e, 0, k), k, k);
            vt_copy(mem_sl(imp_kept_m(), IMP_KEPT_REC, 0, k), vtx_rxm(e, k, k), k, k);
            vt_copy(mem_sl(imp_kept_logs_m(), IMP_KEPT_CAP, 0, u), vtx_rxm(e, n * 64, u), u, u);
            imp_kept_num = vt_rx_num[e];
            imp_kept_n = n;
            imp_kept_used = u;
            imp_kept_over = 0;
            imp_exec_reached = vt_rx_reached[e];
            vt_n_rxhit = wadd(vt_n_rxhit, 1);
            return 1;
        }
        e = e + 1;
    }
    return 0;
}

// vt_node_finalized on the full state: the n blocks of vt_chain are committed
// from their overlays (executing those that have none), each executed once
// more on the committed state when the RPC wants its receipts and its own
// execution's were not kept (vt_rx_load).
@grant(decode) @effect(final) fn vt_fin_ovl(n: u64) -> u64 {
    if n > VT_DEPTH {
        px_exit(70);
        return 0;
    }
    let e = vt_at(n, 0, 0);
    let rx = vt_wants_receipts();
    let i = 0;
    while e == 0 && i < n fuel VT_DEPTH {
        let c = vt_link(i);
        let d = vt_dg(c);
        // receipts from the execution that made its overlay, if kept
        let kept = 0;
        if rx == 1 && ovl_has(d) == 1 {
            kept = vt_rx_load(d);
        }
        if kept == 0 && (rx == 1 || ovl_has(d) == 0) {
            // on the committed state: kept again when it had no overlay
            // (none was free), else executed for its receipts only
            state_abort();
            if ovl_open(bufaddr(vt_tip)) != IfRes.Ok {
                e = ImpErr.UnavCap;
            } else {
                e = vt_parent_at(0);
            }
            if e == 0 {
                e = vt_apply(c, 0);
                vt_n_rx = wadd(vt_n_rx, 1);
            }
            if e == 0 && ovl_has(d) == 0 && ovl_seal(d) != IfRes.Ok {
                e = ImpErr.UnavCap;
            }
            state_abort();
        }
        if e == 0 && ovl_commit(d) != IfRes.Ok {
            e = ImpErr.UnavCap;
        }
        if e != 0 {
            break;
        }
        vt_code[c] = 0;
        // its transactions leave the mempool: by the hashes its
        // verification kept (mempool.tl mp_seen_kept), else decoded again
        if mp_on == 1 {
            mp_tr_num = vt_num[c];
            mp_hx_for(d);
            if mp_seen_kept() == 0 {
                if xe_fin_hx(d) == 1 {
                    // xe's sealed block: its hashes from its records
                    mp_hx_for(d);
                    mp_seen_kept();
                } else if vt_decode(vt_raw[c], vt_len[c]) == 0 {
                    mp_seen(0);
                }
            }
        }
        xe_fin_note(d);              // xe's sealed blocks (src-tl/xe/xe_pipe.tl; a no-op without xe)
        vt_set_tip(c);
        vt_mark_ok(c);
        vt_n_final = wadd(vt_n_final, 1);
        vt_committed(c);
        i = i + 1;
    }
    if e != 0 {
        // a finalized block that does not import here: the node has
        // diverged (or lacks a hook); keep the tip and report it
        vt_last_code = e;
        vt_n_finfail = wadd(vt_n_finfail, 1);
    }
    vt_free_below();
    vt_prune();
    vt_rewind_rec();
    return 0;
}

@grant(final) @span(digest, 32) fn vt_node_finalized(digest: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    vt_init();
    vt_settle(VtSite.Fin);
    if cert != 0 && vt_cert_ok(digest, epoch, view, cert, certlen) == 0 {
        vt_n_certbad = wadd(vt_n_certbad, 1);
        return 0;
    }
    if vt_have_tip == 1 && mem_eq(digest, bufaddr(vt_tip), 32) == 1 {
        return 0;
    }
    let s = vt_find(digest);
    if s >= VT_N {
        vt_n_finfail = wadd(vt_n_finfail, 1);
        return 0;
    }
    let n = vt_path(s);
    if n == VT_NONE || n == VT_DEPTH + VtSt.Invalid {
        vt_n_finfail = wadd(vt_n_finfail, 1);
        return 0;
    }
    if n > VT_DEPTH {
        px_exit(70);       // vt_path's chain is at most VT_DEPTH long
        return 0;
    }
    if ovl_on() == 1 {
        return vt_fin_ovl(n);
    }
    vt_rewind();
    let i = 0;
    while i < n fuel VT_DEPTH {
        let c = vt_link(i);
        let e = vt_apply(c, 0);
        vt_code[c] = e;
        if e != 0 {
            // A finalized block that does not import here: the node has
            // diverged (or lacks a hook); keep the tip and report it.
            vt_last_code = e;
            vt_n_finfail = wadd(vt_n_finfail, 1);
            vt_rewind();
            return 0;
        }
        // finalized: its transactions leave the mempool (a block only
        // verified or proposed may still be nullified, and its
        // transactions must stay to be proposed again)
        mp_tr_num = vt_num[c];
        mp_hx_for(bufaddr(vt_dig) + c * 32);
        mp_seen(0);
        state_commit();
        xe_fin_note(bufaddr(vt_dig) + c * 32);
        vt_set_tip(c);
        vt_mark_ok(c);
        vt_n_final = wadd(vt_n_final, 1);
        // committed: the JSON-RPC's head moves (node/val_rpc.tl; no-op in
        // node/val_rpc_none.tl)
        vt_committed(c);
        i = i + 1;
    }
    vt_free_below();
    vt_rewind_rec();
    return 0;
}

unitless vt_ts "the address of a 16-byte struct timespec for clock_gettime(2), not a timestamp";
unitless vtx_rxm.off "a byte offset in a saved receipt block, kept u64: callers pass 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
