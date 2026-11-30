// VOPR for tempolang (docs/HILLCLIMB.md, "Implemented: determinism"): the
// real Simplex voter (consensus/simplex.tl), four validators in one
// process over the simulation world (world/sim.tl), TigerBeetle's VOPR in
// shape: a seed picks the cluster's fault options (swarm testing), the
// simulator runs a safety phase under faults, then a liveness phase (faults
// stop, crashed nodes restart, the network heals) in which every node must
// finalize new blocks within a bound; every step is checked. The file is
// @deterministic (tl0c/det.tl), so the compiler proves that a seed replays
// byte for byte: the trace hash of a run is a function of (seed, mutant,
// build) alone.
//
//   vopr seed S [M]       one run of seed S (mutant M, default 0): its line
//   vopr replay S [M]     the run twice in one process: the trace hashes match
//   vopr swarm S K [M]    seeds S .. S + K - 1: one line per failing seed and
//                         a summary; exit 1 when M = 0 and a seed fails, or
//                         M > 0 and none does (the mutant must be caught)
//   vopr trace S [M]      seed S with one line per event (for debugging)
//
// Blocks: a leader's proposal is a new block whose 32-byte digest carries its
// id, view, height and parent id (le64 each); node_verify accepts a digest
// whose parent and height agree with the registry. Messages are the
// voter's votes, (kind, view, parent view, block id) from a node to a node.
//
// Checks, every step (a failing check ends the run with its code):
//   1 conflicting finalization: two different blocks finalized at a height
//   2 finalized state roots differ: a node's running hash over its
//     finalized chain disagrees with another's at a height
//   3 a node finalized out of order (a height skipped or a non-child)
//   4 an honest node sent two different notarize votes in one view
//   5 an honest node sent finalize after nullify in one view
//   6 an honest node's finalize and notarize disagree in one view
//   7 liveness: some node finalized fewer than LIVE_NEW new blocks within
//     LIVE_MS of the liveness phase
// The vote ledger (4..6) is the simulator's record of what each node sent,
// which a crash does not erase: a node that loses its journal and votes
// again is caught.
//
// Mutants (M): 1 the voter's SxMutant.FinAfterNull, 2 the node drops its
// retransmissions (a dropped retransmit), 3 journal_persist acknowledges a
// record before it is durable (a skipped fsync: the record is lost when the
// node crashes before its next write), 4 the voter's SxMutant.Quorum2f,
// 5 the voter's SxMutant.NoJournal. M = 9 is no mutant but a fault class past
// the fault model: latent sector corruption of the journal, which a node
// with one copy of its journal cannot repair (its restart keeps the records
// before the first one whose checksum fails, so it may vote again in a view
// it voted in: VOPR finds that).
//
// Storage: the voter's journal (64-byte records) is the node's durable
// image (world/sim.tl). A crash during journal_persist tears the record
// (a prefix lands) and the node dies before it sends that handler's votes;
// a restart reads the image back (sectors that fail to read are retried)
// and drops a torn or (with option corrupt) checksum-failing tail, then
// sx_restore replays it.

const VN = 4;
const VMAXB = 65536;             // blocks
const VMAXV = 65536;             // views in the ledgers
const VMAXH = 65536;             // heights
const TICK = 20;                 // ms between timer checks per node
const SAFETY_MS = 20000;
const LIVE_MS = 30000;
const LIVE_NEW = 3;
const VSTEPS = 4000000;
const VNONE = 18446744073709551615;
const VREC = 64;

// Blocks: view, height, parent id. Block 0 is genesis.
var vb_view: [u64; VMAXB];
var vb_h: [u64; VMAXB];
var vb_par: [u64; VMAXB];
@capacity(VMAXB, drop) var vb_n: u64;
var v_digb: [u8; 32];            // scratch digest
var v_genb: [u8; 32];            // genesis digest
var v_certb: [u8; 8];

// Per node: next timer check, finalized height, last finalized id, state hash.
var vn_tick: [u64; VN];
var vn_fh: [u64; VN];
var vn_fid: [u64; VN];
var vn_st: [u64; VN];
var vn_dead: u64;                // the running handler's node crashed in it
var vn_crashes: u64;
var vn_restarts: u64;
var vn_pauses: u64;
// Lazy-fsync mutant: per node the pending (not yet durable) record.
var vn_lz_on: [u64; VN];
var vn_lz_off: [u64; VN];
var vn_lz_buf: [u8; 256];        // VN * VREC
// Journal checksums per record (option corrupt).
var vn_ck: [u64; 65536];         // VN * 16384

var vn_path: [u64; VMAXH];
// Per height: finalized id + 1 and the state hash there.
var vf_id: [u64; VMAXH];
var vf_st: [u64; VMAXH];
// The vote ledger per (node, view): notarize id + 1, nullified, finalize id + 1.
var vl_not: [u64; 262144];       // VN * VMAXV
var vl_null: [u8; 262144];
var vl_fin: [u64; 262144];

// Options picked from the seed.
var vo_crash_ppm: u64;
var vo_restart_ms: u64;
var vo_torn_ppm: u64;
var vo_pause_ppm: u64;
var vo_pause_ms: u64;
var vo_pend_ppm: u64;
var vo_tmo: u64;
var vo_corrupt: u64;
var v_mut: u64;
var v_trace: u64;
var v_fail: u64;
var v_fail_t: u64;
@capacity(VSTEPS, drop) var v_steps: u64;
var v_hash: u64;
var v_live: u64;
var v_maxh: u64;
var v_live_t: u64;
var v_live_base: [u64; VN];

// ---- the trace ----

fn vh(x: u64) -> u64 {
    let z = wmul(v_hash ^ x, 0x100000001b3);
    v_hash = z ^ (z >> 29);
    return 0;
}

fn vfail(code: u64) -> u64 {
    if v_fail == 0 {
        v_fail = code;
        v_fail_t = sw_now;
    }
    return 0;
}

var vt_txt: [u8; 160] = "vopr seed=\0 mutant=\0 steps=\0 time=\0 height=\0 trace=\0 result=\0ok\0fail \0 crashes=\0 lost=\0 dup=\0 torn=\0 rerr=\0 cut=\0 pauses=\0";

fn vt_w(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 160 fuel 160 {
        if vt_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 160 && vt_txt[i] != 0 fuel 160 {
        put(vt_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn vt_kv(w: u64, v: u64) -> u64 {
    vt_w(w);
    put_num(v);
    return 0;
}

fn vt_hex(v: u64) -> u64 {
    let sh = 64;
    while sh >= 4 fuel 16 {
        sh = sh - 4;
        let d = (v >> sh) & 15;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
    }
    return 0;
}

// One event line in trace mode: time, kind letter, node, a, b.
fn vt_ev(c: u64, j: u64, a: u64, b: u64) -> u64 {
    vh(c);
    vh(j);
    vh(a);
    vh(b);
    if v_trace == 1 {
        put_num(sw_now);
        put(' ');
        put(c);
        put(' ');
        put_num(j);
        put(' ');
        put_num(a);
        put(' ');
        put_num(b);
        put(10);
    }
    return 0;
}

// ---- blocks ----

@span(return, 32) fn vdig(id: u64) -> u64 {
    let d = bufaddr(v_digb);
    let k = id % VMAXB;
    mem_put_le64(d, id);
    mem_put_le64(d + 8, vb_view[k]);
    mem_put_le64(d + 16, vb_h[k]);
    mem_put_le64(d + 24, vb_par[k]);
    return d;
}

// The block a digest names, VNONE when it names none the registry holds.
@span(dig, 32) fn vid(dig: u64) -> u64 {
    let id = mem_get_le64(dig);
    if id >= vb_n || id >= VMAXB {
        return VNONE;
    }
    if mem_get_le64(dig + 8) != vb_view[id] || mem_get_le64(dig + 16) != vb_h[id] || mem_get_le64(dig + 24) != vb_par[id] {
        return VNONE;
    }
    return id;
}

// ---- hooks ----

@span(parent, 32, out, 32) fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    let p = vid(parent);
    if p >= VMAXB || vb_n >= VMAXB {
        return 0;
    }
    let id = vb_n;
    vb_n = vb_n + 1;
    vb_view[id] = view;
    vb_h[id] = wadd(vb_h[p], 1);
    vb_par[id] = p;
    sx_copy(out, vdig(id), 32);
    vt_ev('P', sx_inst, id, view);
    return 1;
}

@span(parent, 32, digest, 32) fn node_verify(parent: u64, digest: u64) -> u64 {
    if sw_ppm(vo_pend_ppm) {
        return 2;
    }
    let p = vid(parent);
    let b = vid(digest);
    if p >= VMAXB || b >= VMAXB || vb_par[b] != p || vb_view[b] != sx_hook_view {
        return 0;
    }
    return 1;
}

@span(digest, 32) fn node_certify(digest: u64) -> u64 {
    if sw_ppm(vo_pend_ppm) {
        return 2;
    }
    return 1;
}

@span(digest, 32, bytes, len) fn node_block(digest: u64, bytes: u64, len: u64) -> u64 {
    return 0;
}

// Checks 1..3 on node sx_inst's finalization of digest.
@span(digest, 32, cert, certlen) fn node_finalized(digest: u64, epoch: u64, view: u64, cert: u64, certlen: u64) -> u64 {
    let j = sx_inst;
    let b = vid(digest);
    vt_ev('F', j, b, view);
    if b >= VMAXB || j >= VN {
        vfail(3);
        return 0;
    }
    let h = vb_h[b];
    if h >= VMAXH {
        return 0;
    }
    if h <= vn_fh[j] {
        // again (a restarted voter reports what it finalized before): the
        // same block as everyone's at that height
        if vf_id[h] != b + 1 {
            vfail(1);
        }
        return 0;
    }
    // a voter that lost a block's ancestors (a restart) reports the block
    // alone: the node takes its ancestors from the chain (as it would sync
    // them), and they must extend what it finalized before
    let n = 0;
    let x = b;
    while vb_h[x % VMAXB] > vn_fh[j] && n < VMAXH fuel VMAXH {
        vn_path[n] = x;
        n = n + 1;
        x = vb_par[x % VMAXB];
    }
    if x != vn_fid[j] {
        vfail(3);
        return 0;
    }
    while n > 0 && n <= VMAXH fuel VMAXH {
        n = n - 1;
        vfin1(j, vn_path[n]);
    }
    return 0;
}

// Node j finalizes block b, the child of its last finalized block.
fn vfin1(j: u64, b: u64) -> u64 {
    if j >= VN || b >= VMAXB {
        return 0;
    }
    let h = vb_h[b];
    if h >= VMAXH {
        return 0;
    }
    vn_fh[j] = h;
    vn_fid[j] = b;
    let z = wmul(vn_st[j] ^ wadd(b, 0x9e3779b97f4a7c15), 0xff51afd7ed558ccd);
    vn_st[j] = z ^ (z >> 33);
    if vf_id[h] == 0 {
        vf_id[h] = wadd(b, 1);
        vf_st[h] = vn_st[j];
    } else if vf_id[h] != wadd(b, 1) {
        vfail(1);
    } else if vf_st[h] != vn_st[j] {
        vfail(2);
    }
    if h > v_maxh {
        v_maxh = h;
    }
    return 0;
}

// The journal: record bytes [addr, addr + len) of node sx_inst's in-memory
// journal reach its durable image (world/sim.tl), at the same offset.
fn vjbase(j: u64) -> u64 {
    return sx_jbuf_m() + (j % VN) * SX_JCAP;
}

fn vck(a: u64) -> u64 {
    let h = 0xcbf29ce484222325;
    let i = 0;
    while i < VREC fuel VREC {
        h = wmul(h ^ load8(a + i), 0x100000001b3);
        i = i + 1;
    }
    return h;
}

@span(addr, len) fn journal_persist(addr: u64, len: u64) -> u64 {
    let j = sx_inst % VN;
    let off = wsub(addr, vjbase(j));
    if len != VREC || off > SW_DCAP - VREC {
        rt_fatal(70);
        return 0;
    }
    vn_ck[j * 16384 + (off / VREC) % 16384] = vck(addr);
    if v_mut == 3 {
        // skipped fsync: the last record becomes durable only with the next
        if vn_lz_on[j] == 1 {
            sw_dwrite(j, vn_lz_off[j], bufaddr(vn_lz_buf) + j * VREC, VREC, 0);
        }
        let i = 0;
        while i < VREC fuel VREC {
            vn_lz_buf[j * VREC + i] = load8(addr + i);
            i = i + 1;
        }
        vn_lz_on[j] = 1;
        vn_lz_off[j] = off;
        return 0;
    }
    if vn_dead == 1 {
        // the node died earlier in this handler: nothing lands
        return 0;
    }
    let torn = 0;
    if sw_ppm(vo_torn_ppm) {
        torn = 1;
    }
    sw_dwrite(j, off, addr, VREC, torn);
    if torn == 1 {
        // the node dies in the write: nothing this handler queued is sent
        vn_dead = 1;
    }
    return 0;
}

// ---- certificates (the node's gossip) ----
//
// A node broadcasts a certificate when the votes it holds for a view reach
// 2f + 1 (a notarization, nullification or finalization), as commonware's
// voter does, and rebroadcasts the certificates of its last views on its
// timeouts; a receiver passes one to sx_on_cert (already verified: this
// harness signs nothing). Without them a node that missed a notarization
// (it was down) never learns it, and the cluster stalls.

const TW = 1024;                 // views per node in the tallies (a window)
var tv_view: [u64; 4096];        // VN * TW: the view a cell holds + 1
var tv_blk: [u64; 4096];
var tv_pv: [u64; 4096];
var tv_nm: [u64; 4096];          // notarize signers
var tv_xm: [u64; 4096];          // nullify signers
var tv_fm: [u64; 4096];          // finalize signers
var tv_ck: [u64; 4096];          // certificates known: bit k for kind k

fn vtcell(j: u64, v: u64) -> u64 {
    let c = (j % VN) * TW + v % TW;
    if tv_view[c] != wadd(v, 1) {
        tv_view[c] = wadd(v, 1);
        tv_blk[c] = 0;
        tv_pv[c] = 0;
        tv_nm[c] = 0;
        tv_xm[c] = 0;
        tv_fm[c] = 0;
        tv_ck[c] = 0;
    }
    return c;
}

fn vpop(m: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < VN fuel VN {
        n = wadd(n, (m >> i) & 1);
        i = i + 1;
    }
    return n;
}

// Node j holds a vote (kind, v, parent view pv, block b) from signer s: a
// certificate it now has is broadcast.
fn vtally(j: u64, s: u64, kind: u64, v: u64, pv: u64, b: u64) -> u64 {
    if s >= VN {
        return 0;
    }
    let c = vtcell(j, v) % 4096;
    if kind == VoteKind.Notarize {
        if tv_nm[c] == 0 {
            tv_blk[c] = b;
            tv_pv[c] = pv;
        }
        if tv_blk[c] == b {
            tv_nm[c] = tv_nm[c] | (1 << s);
        }
    } else if kind == VoteKind.Nullify {
        tv_xm[c] = tv_xm[c] | (1 << s);
    } else {
        if tv_nm[c] == 0 && tv_fm[c] == 0 {
            tv_blk[c] = b;
            tv_pv[c] = pv;
        }
        if tv_blk[c] == b {
            tv_fm[c] = tv_fm[c] | (1 << s);
        }
    }
    let q = 3;
    if (tv_ck[c] & 1) == 0 && vpop(tv_nm[c] | tv_fm[c]) >= q {
        vcert_send(j, 0, c, v);
    }
    if (tv_ck[c] & 2) == 0 && vpop(tv_xm[c]) >= q {
        vcert_send(j, 1, c, v);
    }
    if (tv_ck[c] & 4) == 0 && vpop(tv_fm[c]) >= q {
        vcert_send(j, 2, c, v);
    }
    return 0;
}

fn vcert_send(j: u64, kind: u64, c: u64, v: u64) -> u64 {
    tv_ck[c] = tv_ck[c] | (1 << kind);
    vt_ev('K', j, kind * 1000000 + v, tv_blk[c]);
    let to = 0;
    while to < VN fuel VN {
        if to != j {
            sw_send(j, to, 3 + kind, v, tv_pv[c], tv_blk[c], 0, 0);
        }
        to = to + 1;
    }
    return 0;
}

// On a timeout of node j (its voter acted at a deadline): the certificates
// of its last views again (a dropped-retransmit mutant drops these too).
fn vcert_again(j: u64) -> u64 {
    if v_mut == 2 {
        return 0;
    }
    let v = sx_view[j];
    let w = 0;
    if v > 8 {
        w = v - 8;
    }
    let it = 0;
    while it < 16 && w <= v fuel 16 {
        it = it + 1;
        let c = (j % VN) * TW + w % TW;
        if tv_view[c] == w + 1 && tv_ck[c] != 0 {
            let k = 0;
            while k < 3 fuel 3 {
                if ((tv_ck[c] >> k) & 1) == 1 {
                    let to = 0;
                    while to < VN fuel VN {
                        if to != j {
                            sw_send(j, to, 3 + k, w, tv_pv[c], tv_blk[c], 0, 0);
                        }
                        to = to + 1;
                    }
                }
                k = k + 1;
            }
        }
        w = w + 1;
    }
    return 0;
}

// ---- votes ----

// The ledger checks (4..6) on a vote node j sends.
fn vledger(j: u64, kind: u64, v: u64, b: u64) -> u64 {
    if v >= VMAXV {
        return 0;
    }
    let k = j * VMAXV + v;
    if kind == VoteKind.Notarize {
        if vl_not[k] != 0 && vl_not[k] != b + 1 {
            vfail(4);
        }
        vl_not[k] = b + 1;
    } else if kind == VoteKind.Nullify {
        if vl_fin[k] != 0 {
            vfail(5);
        }
        vl_null[k] = 1;
    } else {
        if vl_null[k] != 0 {
            vfail(5);
        }
        if vl_not[k] != 0 && vl_not[k] != b + 1 {
            vfail(6);
        }
        vl_fin[k] = b + 1;
    }
    return 0;
}

// Node j's outbound queue after a handler: to every peer, through the
// packet simulator (nothing when the node died in the handler).
fn vflush(j: u64) -> u64 {
    if vn_dead == 1 {
        vn_dead = 0;
        vcrash(j);
        return 0;
    }
    let o = 0;
    while o < sx_ob_n fuel SX_OBMAX {
        let kind = sx_ob_kind[o];
        let v = sx_ob_view[o];
        let b = 0;
        if kind != VoteKind.Nullify {
            b = vid(sx_ob_dig_m() + o * 32);
            if b == VNONE {
                b = 0;
            }
        }
        if sx_ob_re[o] == 0 {
            vledger(j, kind, v, b);
        }
        vtally(j, j, kind, v, sx_ob_parent[o], b);
        vt_ev('V', j, kind * 1000000 + v, b);
        if sx_ob_re[o] == 1 && v_mut == 2 {
            // a dropped retransmit
        } else {
            let to = 0;
            while to < VN fuel VN {
                if to != j {
                    sw_send(j, to, kind, v, sx_ob_parent[o], b, 0, 0);
                }
                to = to + 1;
            }
        }
        o = o + 1;
    }
    return 0;
}

fn vdeliver(c: u64) -> u64 {
    let j = sw_pto[c];
    let from = sw_pfrom[c];
    let kind = sw_pword(c, 0);
    let v = sw_pword(c, 1);
    let pv = sw_pword(c, 2);
    let b = sw_pword(c, 3);
    sw_pfree(c);
    if sw_cut_of(from, j) == 1 {
        vt_ev('X', j, from, v);
        return 0;
    }
    vt_ev('D', j, from, wadd(wmul(kind, 1000000), v));
    sx_select(j);
    if kind >= 3 && kind <= 5 {
        let ck = kind - 3;
        let c = vtcell(j, v) % 4096;
        tv_ck[c] = tv_ck[c] | (1 << ck);
        if tv_nm[c] == 0 && tv_fm[c] == 0 {
            tv_blk[c] = b;
            tv_pv[c] = pv;
        }
        // a certificate this harness signs nothing for: no bytes (as cert 0)
        sx_on_cert(sw_node_now(j), VoteKind(ck), 0, v, pv, vdig(b), bufaddr(v_certb), 0);
    } else if kind <= 2 && from < VN && v < SX_VLIM && pv < SX_VLIM {
        vtally(j, from, kind, v, pv, b);
        sx_on_vote(sw_node_now(j), VoteKind(kind), from, 0, v, pv, vdig(b));
    }
    vflush(j);
    return 0;
}

fn sw_cut_of(from: u64, to: u64) -> u64 {
    if sw_linked(from, to) == 0 {
        sw_n_part = wadd(sw_n_part, 1);
        return 1;
    }
    return 0;
}

fn vtimer(j: u64) -> u64 {
    vn_tick[j % VN] = wadd(sw_now, TICK);
    vt_ev('T', j, sw_node_now(j), 0);
    sx_select(j);
    let out = sx_on_timeout(sw_node_now(j));
    if out != 0 {
        vcert_again(j);
    }
    vflush(j);
    return 0;
}

// ---- crash and restart ----

fn vcrash(j: u64) -> u64 {
    if sw_up[j] == 0 {
        return 0;
    }
    sw_up[j] = 0;
    sw_down[j] = wadd(wadd(sw_now, 1), sw_below(wadd(vo_restart_ms, 1)));
    vn_crashes = wadd(vn_crashes, 1);
    // the lazy-fsync mutant loses its pending record
    vn_lz_on[j] = 0;
    // packets to a dead node are lost when they arrive (vstep drops them)
    vt_ev('C', j, sw_down[j], 0);
    return 0;
}

// The durable journal back into memory: whole records, each read retried
// while its sector fails, up to the first torn (or, with option corrupt,
// checksum-failing) record; then sx_restore replays it.
fn vrestart(j: u64) -> u64 {
    sw_up[j] = 1;
    vn_restarts = wadd(vn_restarts, 1);
    let base = vjbase(j);
    let n = sw_ilen[j] / VREC;
    let r = 0;
    let good = 0;
    while r < n && r < 16384 fuel 16384 {
        let tries = 0;
        while tries < 64 && sw_dread_fails(j) == 1 fuel 64 {
            tries = tries + 1;
        }
        let i = 0;
        while i < VREC fuel VREC {
            store8(base + r * VREC + i, sw_dbyte(j, r * VREC + i));
            i = i + 1;
        }
        if vo_corrupt == 1 && vck(base + r * VREC) != vn_ck[j * 16384 + r] {
            break;
        }
        good = r + 1;
        r = r + 1;
    }
    sx_jlen[j] = good * VREC;
    // the torn or bad tail is gone from the image too
    sw_ilen[j] = good * VREC;
    vn_tick[j] = wadd(sw_now, TICK);
    vt_ev('R', j, good, 0);
    sx_select(j);
    sx_restore(sw_node_now(j));
    vflush(j);
    return 0;
}

// ---- options ----

fn vopts(seed: u64) -> u64 {
    sw_seed(seed);
    sw_reset(VN);
    sw_dmin = sw_range(0, 30);
    sw_dmean = sw_range(30, 100);
    sw_loss_ppm = wmul(sw_range(0, 30), 10000);
    sw_dup_ppm = wmul(sw_range(0, 50), 10000);
    sw_clog_ppm = wmul(sw_range(0, 2), 10000);
    sw_clog_ms = sw_range(0, 3000);
    sw_part_mode = sw_below(4);
    sw_part_sym = sw_below(2);
    sw_part_ppm = wmul(sw_range(0, 3), 10000);
    sw_unpart_ppm = wmul(sw_range(1, 10), 10000);
    sw_part_stab = wadd(100, sw_below(2000));
    sw_unpart_stab = sw_below(1000);
    sw_rerr_ppm = wmul(sw_range(0, 10), 10000);
    sw_corrupt_ppm = 0;
    vo_crash_ppm = wmul(sw_range(0, 20), 100);
    vo_restart_ms = sw_range(0, 3000);
    vo_torn_ppm = wmul(sw_range(0, 10), 10000);
    vo_pause_ppm = wmul(sw_range(0, 20), 100);
    vo_pause_ms = sw_range(0, 2000);
    vo_pend_ppm = wmul(sw_range(0, 25), 10000);
    vo_tmo = sw_range(300, 1000);
    let j = 0;
    while j < VN fuel VN {
        sw_off[j] = sw_below(200);
        // drift in [-1000, 1000] ppm
        sw_drift[j] = wsub(sw_below(2001), 1000);
        j = j + 1;
    }
    return 0;
}

// ---- a run ----

fn vreset(seed: u64, mut: u64) -> u64 {
    vopts(seed);
    v_mut = mut;
    sx_mutant = SxMutant.None;
    if mut == 1 {
        sx_mutant = SxMutant.FinAfterNull;
    } else if mut == 4 {
        sx_mutant = SxMutant.Quorum2f;
    } else if mut == 5 {
        sx_mutant = SxMutant.NoJournal;
    }
    vo_corrupt = 0;
    if mut == 9 {
        // latent sector corruption on, beyond the fault model (option 9)
        vo_corrupt = 1;
        sw_corrupt_ppm = 2000;
    }
    v_fail = 0;
    v_fail_t = 0;
    v_steps = 0;
    v_hash = 0xcbf29ce484222325 ^ seed;
    v_live = 0;
    v_maxh = 0;
    vn_dead = 0;
    vn_crashes = 0;
    vn_restarts = 0;
    vn_pauses = 0;
    let i = 0;
    while i < VMAXH fuel VMAXH {
        vf_id[i] = 0;
        vf_st[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 262144 fuel 262144 {
        vl_not[i] = 0;
        vl_null[i] = 0;
        vl_fin[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < SW_PQ fuel SW_PQ {
        sw_pat[i] = VNONE;
        i = i + 1;
    }
    i = 0;
    while i < 4096 fuel 4096 {
        tv_view[i] = 0;
        i = i + 1;
    }
    vb_n = 1;
    vb_view[0] = 0;
    vb_h[0] = 0;
    vb_par[0] = 0;
    sx_copy(bufaddr(v_genb), vdig(0), 32);
    let j = 0;
    while j < VN fuel VN {
        sxv_init(j, VN, j, 0, 0, seed % VN, vo_tmo, bufaddr(v_genb));
        vn_tick[j] = 0;
        vn_fh[j] = 0;
        vn_fid[j] = 0;
        vn_st[j] = 0;
        vn_lz_on[j] = 0;
        j = j + 1;
    }
    return 0;
}

// Fault events for one step: crashes, restarts, pauses, the network's.
fn vfaults() -> u64 {
    sw_net_tick();
    let j = 0;
    while j < VN fuel VN {
        if sw_up[j] == 1 && sw_ppm(vo_crash_ppm) {
            vcrash(j);
        } else if sw_up[j] == 1 && sw_pause[j] <= sw_now && sw_ppm(vo_pause_ppm) {
            sw_pause[j] = wadd(wadd(sw_now, 1), sw_below(wadd(vo_pause_ms, 1)));
            vn_pauses = wadd(vn_pauses, 1);
            vt_ev('Z', j, sw_pause[j], 0);
        }
        j = j + 1;
    }
    return 0;
}

// The liveness phase: faults stop, every node is up and running.
fn vlive() -> u64 {
    v_live = 1;
    v_live_t = sw_now;
    sw_heal();
    vo_crash_ppm = 0;
    vo_torn_ppm = 0;
    vo_pause_ppm = 0;
    vo_pend_ppm = 0;
    let j = 0;
    while j < VN fuel VN {
        sw_pause[j] = 0;
        if sw_up[j] == 0 {
            vrestart(j);
        }
        v_live_base[j] = vn_fh[j];
        j = j + 1;
    }
    vt_ev('L', 0, sw_now, v_maxh);
    return 0;
}

fn vlive_done() -> u64 {
    let j = 0;
    while j < VN fuel VN {
        if vn_fh[j] < wadd(v_live_base[j], LIVE_NEW) {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// One run; 0 ok, else the failing check's code.
fn vrun(seed: u64, mut: u64) -> u64 {
    vreset(seed, mut);
    while v_steps < VSTEPS && v_fail == 0 fuel VSTEPS {
        v_steps = v_steps + 1;
        if v_live == 0 && sw_now >= SAFETY_MS {
            vlive();
        }
        if v_live == 1 {
            if vlive_done() == 1 {
                break;
            }
            if sw_now >= wadd(v_live_t, LIVE_MS) {
                vfail(7);
                break;
            }
        } else {
            vfaults();
        }
        // restarts due
        let j = 0;
        while j < VN fuel VN {
            if sw_up[j] == 0 && sw_down[j] <= sw_now {
                vrestart(j);
            }
            j = j + 1;
        }
        // the ready events: due packets to running nodes (a packet to a dead
        // node is lost now), due timers of running nodes
        let nr = 0;
        let c = 0;
        while c < sw_pn fuel SW_PQ {
            if sw_pat[c] <= sw_now {
                let to = sw_pto[c];
                if sw_up[to] == 0 {
                    sw_pfree(c);
                } else if sw_runs(to) == 1 {
                    nr = wadd(nr, 1);
                }
            }
            c = c + 1;
        }
        let nt = 0;
        j = 0;
        while j < VN fuel VN {
            if sw_runs(j) == 1 && vn_tick[j] <= sw_now {
                nt = wadd(nt, 1);
            }
            j = j + 1;
        }
        if wadd(nr, nt) == 0 {
            // nothing ready: time moves to the next event
            let t = wadd(sw_now, TICK);
            let na = sw_next_at();
            if na < t && na > sw_now {
                t = na;
            }
            j = 0;
            while j < VN fuel VN {
                if vn_tick[j] > sw_now && vn_tick[j] < t {
                    t = vn_tick[j];
                }
                j = j + 1;
            }
            sw_now = t;
        } else {
            let pick = sw_below(wadd(nr, nt));
            if pick < nr {
                c = 0;
                let k = 0;
                while c < sw_pn fuel SW_PQ {
                    if sw_pat[c] <= sw_now && sw_runs(sw_pto[c]) == 1 {
                        if k == pick {
                            vdeliver(c);
                            break;
                        }
                        k = wadd(k, 1);
                    }
                    c = c + 1;
                }
            } else {
                let k = nr;
                j = 0;
                while j < VN fuel VN {
                    if sw_runs(j) == 1 && vn_tick[j] <= sw_now {
                        if k == pick {
                            vtimer(j);
                            break;
                        }
                        k = wadd(k, 1);
                    }
                    j = j + 1;
                }
            }
        }
    }
    if v_fail == 0 && v_live == 0 {
        vfail(7);
    }
    return v_fail;
}

fn vline(seed: u64, mut: u64) -> u64 {
    vt_kv(0, seed);
    vt_kv(1, mut);
    vt_kv(2, v_steps);
    vt_kv(3, sw_now);
    vt_kv(4, v_maxh);
    vt_kv(9, vn_crashes);
    vt_kv(10, sw_n_lost);
    vt_kv(11, sw_n_dup);
    vt_kv(12, sw_n_torn);
    vt_kv(13, sw_n_rerr);
    vt_kv(14, sw_n_part);
    vt_kv(15, vn_pauses);
    vt_w(5);
    vt_hex(v_hash);
    vt_w(6);
    if v_fail == 0 {
        vt_w(7);
    } else {
        vt_w(8);
        put_num(v_fail);
    }
    put(10);
    return 0;
}

// ---- arguments (the world's env) ----

world vopr_env { env: varg, vword; }

fn varg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let p = sys_argv(i);
    let n = sys_n;
    let v = 0;
    let k = 0;
    while k < n && k < 4096 fuel 4096 {
        v = wadd(wmul(v, 10), wsub(load8(p + k), '0'));
        k = k + 1;
    }
    return v;
}

// The first letter of argument 1 (s seed, r replay, w swarm, t trace).
fn vword() -> u64 {
    if argc() < 2 {
        return 's';
    }
    let p = sys_argv(1);
    if load8(p) == 's' && load8(p + 1) == 'w' {
        return 'w';
    }
    return load8(p);
}

var vs_txt: [u8; 96] = "vopr swarm seeds=\0 mutant=\0 failed=\0 first=\0replay mismatch\n\0replay ok \0";

fn vs_w(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 96 fuel 96 {
        if vs_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 96 && vs_txt[i] != 0 fuel 96 {
        put(vs_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    let w = vword();
    let seed = varg(2, 1);
    if w == 'w' {
        let cnt = varg(3, 10);
        let mut = varg(4, 0);
        let failed = 0;
        let first = VNONE;
        let s = 0;
        while s < cnt && s < 1048576 fuel 1048576 {
            if vrun(wadd(seed, s), mut) != 0 {
                failed = wadd(failed, 1);
                if first == VNONE {
                    first = wadd(seed, s);
                }
                vline(wadd(seed, s), mut);
                flush();
            }
            s = s + 1;
        }
        vs_w(0);
        put_num(cnt);
        vs_w(1);
        put_num(mut);
        vs_w(2);
        put_num(failed);
        if first != VNONE {
            vs_w(3);
            put_num(first);
        }
        put(10);
        flush();
        if mut == 0 && failed != 0 {
            return 1;
        }
        if mut != 0 && failed == 0 {
            return 1;
        }
        return 0;
    }
    let mut = varg(3, 0);
    if w == 't' {
        v_trace = 1;
    }
    let r = vrun(seed, mut);
    if w == 'r' {
        let h1 = v_hash;
        let st1 = v_steps;
        vline(seed, mut);
        let r2 = vrun(seed, mut);
        vline(seed, mut);
        if h1 != v_hash || st1 != v_steps || r2 != r {
            vs_w(4);
            flush();
            return 1;
        }
        vs_w(5);
        vt_hex(h1);
        put(10);
        flush();
        return 0;
    }
    vline(seed, mut);
    flush();
    if r != 0 {
        return 1;
    }
    return 0;
}

@deterministic;
