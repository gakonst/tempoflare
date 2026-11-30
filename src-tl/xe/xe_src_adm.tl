// xe_src_adm.tl: the block pipeline's ready source over xe admission
// (prefix xsa_), in a STATE_FILES=xe validator whose intake is xe's
// (src-tl/xe/xe_in.tl, TL_XE_SRC=1): src-tl/xe/xe_src.tl's
// interface (xe_src_pop, requeue, retry, drop, fin, rec, raw, ready, live)
// forwards here while xin_src_on() says admission feeds the pipeline
// (scripts/node-devnet/build-validator.sh links this file and xe_src.tl
// with XSV_ADM = 1; elsewhere, and without TL_XE_SRC=1, the v0 feed runs).
//
// A ref is admission's pool slot: its record and raw bytes (at most
// XAD_RAWC) lie in admission's pool slab (xe_mem's region XM_R_RECS,
// shared, mapped before the workers fork), read in place by xe_src_rec and
// xe_src_raw, nothing copied on the way to a block. Admitted refs arrive on the ready ring (u32 refs,
// xin_rqid); xsa_feed, which the pipeline calls before each selection
// (xe_src_v0_feed), finds what admission's step (xsa_pump, from the
// intake step) moved onto the leader's own queue. Requeues and retries stay on that queue (a
// requeue at its head, a retry at its tail; after XSV_TRIES retries the
// ref is dropped). A finalized or dropped ref goes back to admission on
// the fin ring (u32 refs, xin_fqid), which frees its slot, pending cell
// and debit (xe_adm_fin). Admission and the leader run in one process
// today; the two rings are the seam an admission process of its own would
// take, each side writing only its own words of each.
//
// Transactions that reach the consensus process's mempool another way (the
// node input's M file, peers' gossip, today's RPC path for shapes xe does
// not take) are pooled as general records by admission's step (xe_in.tl
// xin_mfeed) and proposed from here too.
//
// With admission in a process of its own (TL_XE_ADM_PROC=1, xe_in.tl) the
// general records are the consensus process's own refs (xin_lown: the top
// XIN_GEN slots): they skip the ready ring (xsa_lpush onto the queue) and are
// freed here when xsa_flush meets them (xin_lfree), while admission's refs
// take both rings as above, each one's sender's balance refreshed for
// admission before it goes back (xin_lref). A finalized ref goes back with
// XIN_FINC set in its fin ring word (a dropped one without): admission's
// process then puts its transaction's seen value in its own seen table as
// it frees the ref (xe_in.tl xin_fins), so the leader writes no seen value
// and takes none back. xsa_live counts admission's refs only then.

@deterministic;

const XSA_N = XAD_PMAX;        // refs: admission's pool slots, at most (xe_adm_cap() of them in use)
const XSA_NM = XAD_PMK;
const XSA_OUT = 2;             // popped (in a block being built or sealed)
const XSA_READY = 1;           // on the leader's queue

var xsa_st: [u8; XSA_N];       // 0 admission's, XSA_READY, XSA_OUT
var xsa_try: [u8; XSA_N];      // retries so far
var xsa_q: [u64; XSA_N];       // the leader's queue (a ring of refs, xe_adm_qmk() its mask)
var xsa_qh: u64;
var xsa_qt: u64;
var xsa_pr: [u64; XSA_N];      // fin ring words not yet sent (a ring, xe_adm_qmk() its mask): a ref, | XIN_FINC when finalized
var xsa_ph: u64;
var xsa_pt: u64;
var xsa_mp: [u64; XSA_N];      // a general record's mempool ring position + 1 (xe_in.tl xin_mfeed), 0 none
var xsa_n_in: u64;             // refs taken from the ready ring, sent back
var xsa_n_out: u64;
var xsa_n_lin: u64;            // the consensus process's own refs queued, freed (TL_XE_ADM_PROC=1)
var xsa_n_lout: u64;

// A held ref onto the queue's tail (XSA_READY).
@insns(31)
fn xsa_push(r: u64) -> u64 {
    if r >= XSA_N || wsub(xsa_qt, xsa_qh) > xad_qmk {
        return 0;
    }
    xsa_q[xsa_qt & xad_qmk & XSA_NM] = r;
    xsa_qt = wadd(xsa_qt, 1);
    xsa_st[r] = XSA_READY;
    return 1;
}

// The pending refs sent on the fin ring, as many as it has room for.
fn xsa_flush() -> u64 {
    let ph = xsa_ph;
    let n = wsub(xsa_pt, ph);
    if n == 0 || n > XSA_N {
        return 0;
    }
    let p = xq_prod(xin_fqid(), 7);
    let f = xq_reserve(p, n);
    if f == 0 {
        return 0;
    }
    let m = xq_free_n(f);
    // admission in its own process (xe_in.tl, TL_XE_ADM_PROC=1): the
    // consensus process's own general refs freed here, not sent; each of
    // admission's refs' senders read again first, so admission frees a
    // pending debit only once its balance cell shows the block (xin_lref)
    let i = 0;
    let j = 0;
    while i < n && j < m && i < XSA_N fuel XSA_N {
        let w = xsa_pr[wadd(ph, i) & xad_qmk & XSA_NM];
        let r = w & XSA_NM;
        i = i + 1;
        if xin_lown(r) == 1 {
            xin_lfree(r);
            xsa_n_lout = wadd(xsa_n_lout, 1);
        } else {
            xin_lref(r);
            xe_st32(xq_slot(p, f, j, 4), w);
            j = j + 1;
        }
    }
    xq_pub(p, f, j);
    xsa_ph = wadd(ph, i);
    xsa_n_out = wadd(xsa_n_out, j);
    return j;
}

// A popped ref back to admission: finalized (fin 1) or dropped (0).
@insns(41)
fn xsa_give(r: u64, fin: u64) -> u64 {
    if r >= XSA_N || xsa_st[r] != XSA_OUT {
        return 0;
    }
    if wsub(xsa_pt, xsa_ph) > xad_qmk {
        return 0;                   // never: at most xe_adm_cap() refs exist
    }
    xsa_st[r] = 0;
    xsa_try[r] = 0;
    xsa_mp[r] = 0;
    xsa_pr[xsa_pt & xad_qmk & XSA_NM] = r | (fin << 31);   // XIN_FINC (fin is 0 or 1)
    xsa_pt = wadd(xsa_pt, 1);
    return 1;
}

// One of the consensus process's own general refs onto the queue
// (xe_in.tl xin_lready, TL_XE_ADM_PROC=1).
fn xsa_lpush(r: u64) -> u64 {
    if r >= XSA_N || xsa_st[r] != 0 {
        return 0;
    }
    if xsa_push(r) == 1 {
        xsa_n_lin = wadd(xsa_n_lin, 1);
        return 1;
    }
    return 0;
}

// Admission's step (xe_in.tl xin_drain, from node/val_glue.tl node_intake):
// the pending fin refs sent, the ready ring's refs onto the queue. The
// refs taken. The pipeline's own calls (xe_src_*, under the voter's
// handlers, which allocate nothing) never touch the rings.
fn xsa_pump() -> u64 {
    if xin_src_on() == 0 {
        return 0;
    }
    xsa_flush();
    let c = xq_cons(xin_rqid(), 8);
    let f = xq_peek(c, XSA_N);
    if f == 0 {
        return 0;
    }
    let n = xq_full_n(f);
    let g = xsa_gos_on();
    let i = 0;
    while i < n && i < XSA_N fuel XSA_N {
        let r = xe_ld32(xq_at(c, f, i, 4)) & XSA_NM;
        if xsa_st[r] == 0 {
            xsa_push(r);
            if g == 1 {
                xsa_gossip(r);
            }
        }
        i = i + 1;
    }
    xq_rel(c, f, n);
    xsa_n_in = wadd(xsa_n_in, n);
    return n;
}

// TL_XE_GOSSIP=1 (default off): each hot transaction admission admitted
// (flags hot, sender and admitted; transfer or transferWithMemo) goes to
// the gossip peers as it reaches the leader's queue (xsa_pump), its raw
// bytes and the sender its front worker recovered in node/val_glue.tl's
// gossip batch (node_gossip_tx, version 2: a peer admits it with that
// sender while its own recovery job runs). Without it a hot transaction
// sent to one validator waits in that validator's pool until it leads
// (TL_XE_MULTI=1). A peer pools it from its mempool as a general record,
// whose walk finds it hot (xe_x3.tl x3_prep); once a peer's finalized
// block included it, our own admitted copy is freed when the selection
// meets it (xe_src.tl xe_src_gone: mp_was_included), not proposed again.
// What admission refused, the general tier and peers' copies are not
// gossiped from here (the general tier reached the mempool another way).
var xsa_kgos: [u8; 16] = "TL_XE_GOSSIP=";
var xsa_gos: u64;              // 0 unread, 1 off, 2 on
var xsa_n_gos: u64;            // hot transactions gossiped

// 1 when TL_XE_GOSSIP=1 (read once).
fn xsa_gos_on() -> u64 {
    if xsa_gos == 0 {
        xsa_gos = 1;
        if imp_env(bufaddr(xsa_kgos), 13, 0) == 1 {
            xsa_gos = 2;
        }
    }
    if xsa_gos == 2 {
        return 1;
    }
    return 0;
}

// Admitted ref r to the gossip peers when it is a hot transaction: 1 sent.
fn xsa_gossip(r: u64) -> u64 {
    let x = xe_src_rec(r);
    let f = xr_flags(x);
    let kind = (f >> XR_K_SHIFT) & 15;
    if (f & 7) != 7 || (kind != XR_K_TRANSFER && kind != XR_K_MEMO) {
        return 0;
    }
    let n = xr_raw_len(x);
    if n < 2 || n > XAD_RAWC {
        return 0;
    }
    pl_sink_from = x + XR_SENDER;
    let q = node_gossip_tx(xe_src_raw(r, n), n);
    pl_sink_from = 0;
    xsa_n_gos = wadd(xsa_n_gos, q);
    return q;
}

// Before each selection (xe_src_v0_feed): what admission's last step
// queued is there already; the refs waiting.
@insns(15)
@total fn xsa_feed() -> u64 {
    return wsub(xsa_qt, xsa_qh);
}

@span(out, max * 4) fn xsa_pop(max: u64, out: u64) -> u64 {
    let n = 0;
    let c = 0;
    while c < XSA_N && n < max && xsa_qh != xsa_qt fuel XSA_N {
        c = c + 1;
        let r = xsa_q[xsa_qh & xad_qmk & XSA_NM];
        xsa_qh = wadd(xsa_qh, 1);
        if r < XSA_N && xsa_st[r] == XSA_READY {
            xsa_st[r] = XSA_OUT;
            xe_st32(out + n * 4, r);
            n = n + 1;
        }
    }
    return n;
}

@insns(33)
fn xsa_requeue(r: u64) -> u64 {
    if r >= XSA_N || xsa_st[r] != XSA_OUT || wsub(xsa_qt, xsa_qh) > xad_qmk {
        return 0;
    }
    xsa_qh = wsub(xsa_qh, 1);
    xsa_q[xsa_qh & xad_qmk & XSA_NM] = r;
    xsa_st[r] = XSA_READY;
    return 1;
}

fn xsa_drop(r: u64) -> u64 {
    xsa_unpool(r);
    return xsa_give(r, 0);
}

// A general record xin_mfeed took from the mempool at ring position q.
@insns(21)
@total fn xsa_note(r: u64, q: u64) -> u64 {
    if r < XSA_N {
        xsa_mp[r] = wadd(q, 1);
    }
    return 0;
}

// A dropped general record's mempool entry, when its slot still holds it,
// dropped from the mempool too (it failed in XSV_TRIES of xe's blocks), as
// xe_src.tl's xsv_v0_unpool does.
fn xsa_unpool(r: u64) -> u64 {
    if r >= XSA_N || xsa_mp[r] == 0 {
        return 0;
    }
    let s = mp_slot(wsub(xsa_mp[r], 1));
    let x = xe_src_rec(r);
    if mp_st[s] != MpState.Free && mem_eq(mp_hash_of(s), x + XR_HASH, 32) == 1 {
        mp_drop(s);
    }
    return 0;
}

// 1 queued again (tail), 0 dropped.
fn xsa_retry(r: u64) -> u64 {
    if r >= XSA_N || xsa_st[r] != XSA_OUT {
        return 0;
    }
    let t = xsa_try[r] + 1;
    if t >= XSV_TRIES {
        xsa_drop(r);
        return 0;
    }
    xsa_try[r] = t;
    return xsa_push(r);
}

@insns(26 + 86 * n)
@span(refs, n * 4) fn xsa_fin(refs: u64, n: u64) -> u64 {
    let i = 0;
    let k = 0;
    while i < n fuel XSA_N {
        k = wadd(k, xsa_give(xe_ld32(refs + i * 4), 1));
        i = i + 1;
    }
    return k;
}

// Refs on the queue, and those still on the ready ring.
@insns(80)
@total fn xsa_ready() -> u64 {
    let q = xin_rqid();
    return wadd(wsub(xsa_qt, xsa_qh), wsub(xq_stat(q, 6), xq_stat(q, 7)));
}

// Refs not back with admission: every ref it published, less those sent
// back on the fin ring.
@insns(49)
@total fn xsa_live() -> u64 {
    return wsub(xq_stat(xin_rqid(), 6), xsa_n_out);
}

// Ref r's mempool ring position + 1 (a general record's, xe_in.tl
// xin_mfeed), 0 none (xe_src.tl xe_src_gone).
@total fn xsa_mpos(r: u64) -> u64 {
    return xsa_mp[r & XSA_NM];
}
