// Simplex voter over real digests, views and epochs (tl-proto2 driver, tl0).
//
// The same voting rules as src-tl/proto/simplex.tl (the model), over 32-byte
// payload digests and u64 views of one epoch, as commonware_consensus::simplex
// 2026.10.0 runs them in Tempo (bls12381_threshold::vrf, n = 3f + 1):
//   notarize(p)  p = (round, parent view, payload) in the current view: p was
//                proposed by the view's leader (its notarize vote, or our own
//                proposal), node_verify accepts it, its parent view holds a
//                notarized proposal (or genesis, or the last finalized view)
//                and every view strictly between is nullified (F1, F3);
//   nullify(v)   on the view's timeout, or when node_certify rejects the
//                notarized proposal of the view;
//   finalize(p)  once p is notarized (2f+1 notarize votes or a certificate),
//                certified, and only if we did not nullify the view (F2, F4);
//   advance      to v + 1 when v is nullified or notarized, and jump past any
//                later view that is nullified or notarized.
// A proposal is finalized at 2f+1 finalize votes or a finalization
// certificate; node_finalized then gets every newly finalized digest in view
// order (ancestors first, walked through the parent views).
//
// Journal (persist before broadcast). Every own vote is appended to the
// journal and journal_persist() is called before the vote enters the
// outbound queue; sx_restore() rebuilds a crashed voter from its journal
// alone, re-entering the latest view the journal shows (the model's
// restored_view), so a restarted node never votes twice in one view.
//
// Votes: one notarize and one finalize per signer and view (an equivocating
// second vote is dropped and counted), so a view holds at most 2n proposals.
// On each deadline after the first in a view, the voter retransmits its own
// journaled votes of that view and the SX_RETX views before it (sx_ob_re = 1),
// so peers that lost votes (a crash drops what a node received) catch up.
//
// Handlers are total and non-blocking: sx_on_vote / sx_on_cert /
// sx_on_timeout only read and write this instance's state, every loop has a
// fuel bound tied to the view window (SX_W) or the committee (SX_NMAX), and
// the outbound votes are left in the sx_ob_* queue for the caller.
//
// Instances: SX_NI voters live side by side (for the DST); sx_select(i)
// picks the one every other function works on.
//
// Hooks (defined by the node, or by a stub driver; frozen with node2):
//   node_propose(parent, view, ts_ms, out) -> 1 wrote a 32-byte digest at
//                                   out, 0 none (ts_ms: the handler's now)
//   node_verify(parent, digest)     -> 1 ok, 0 invalid, 2 pending
//   node_certify(digest)            -> 1 ok, 0 nullify the view, 2 pending
//   node_block(digest, bytes, len)  -> 0: block bytes for digest arrived
//                                   (sx_on_block passes them on)
//   node_finalized(digest, epoch, view, cert, certlen) -> 0; cert is the
//                                   finalization certificate's bytes as
//                                   sx_on_cert got them, or 0 when the voter
//                                   holds none (finalized by votes, or an
//                                   ancestor): the node fetches it
//   journal_persist(addr, len)      -> 0 (durable once it returns)
// Before each node_verify, node_certify and node_propose call the voter sets
// sx_hook_epoch, sx_hook_view, sx_hook_parent_view and sx_hook_leader (the
// view's leader as a participant index; the voter itself for node_propose),
// and sx_participant_pk(i, out) copies participant i's 32-byte ed25519 key
// from the table sx_participants(inst, pks) installed, so the node can check
// a block's TempoConsensusContext (epoch, view, parent_view, proposer) as
// tempo's verify_header does and build it when proposing.
// Digests are addresses of 32 bytes. A pending (2) verify or certify never
// blocks: the proposal stays unverified (or the notarization uncertified)
// and the hook is asked again on the next sx_on_vote, sx_on_cert,
// sx_on_block, sx_on_seed or sx_on_timeout, before a timeout nullifies.
//
// Leader election (sx_elector): Tempo runs commonware's elector::Random
// with Sha256 (crates/consensus/src/epoch/manager/actor.rs; V0 before T12,
// V1 from T12). View 1's leader is (epoch + 1) mod n; the leader of view
// v + 1 is modulo(seed, n) (V0) or modulo(sha256(seed), n) (V1), where seed
// is the 48-byte compressed VRF seed signature of view v's certificate
// (commonware sets it from the first notarization, nullification or
// finalization of v; the seed is the threshold signature of the round, the
// same in all three) and modulo reads the bytes big-endian. sx_on_cert
// takes it from the certificate bytes (the commonware encoding ends with
// the vote and seed signatures, 48 bytes each); sx_on_seed takes one the
// node recovered from votes. Until it is known the view has no leader:
// nobody is taken as its proposer and the view times out. SxElect.Rr, the
// round-robin (v + loff) mod n, is the model's leader (proto/simplex.tl)
// and drives the differential DST.

const SX_NI = 4;
const SX_NMAX = 16;
const SX_W = 64;
const SX_P = 32;
const SX_W2 = 130;
// Slots of all instances (SX_W * SX_NI): sxv_slot's 'none'.
const SX_NS = 256;
const SX_OBMAX = 64;
const SX_RETX = 4;
// sx_step's rounds (4 * SX_W).
const SX_ROUNDS = 256;
const SX_JREC = 64;
const SX_JCAP = 1048576;
// Last journal offset a record fits at (SX_JCAP - SX_JREC).
const SX_JLAST = 1048512;
// Records the journal holds (SX_JCAP / SX_JREC): bounds the replay loops.
const SX_JNREC = 16384;
// Finalization certificate bytes kept per view slot (larger ones are not
// kept: node_finalized then gets cert = 0).
const SX_CMAX = 256;
const SX_SEEDLEN = 48;
// A certificate's two trailing signatures (2 * SX_SEEDLEN).
const SX_SEED2 = 96;
const SX_NOLEADER = 18446744073709551615;
// Views from the wire at or above this are refused (no honest run reaches
// them), so view + 1 and view + SX_W never overflow.
const SX_VLIM = 4611686018427387904;

// Leader election (sx_elect per instance).
enum SxElect {
    Rr,
    V0,
    V1,
}

// Journal record of the anchor (sx_anc_v): view field = sx_null_to, parent
// field = sx_anc_v, digest = the anchor's digest.
const SX_ANCHOR = 3;
// Journal record of an older anchor: view field = the end of its run
// (sa_to), parent field = its view, digest = its digest.
const SX_ALTANC = 5;

// Rejection / fault reasons counted in sx_faults.
const SX_F_STALE = 0;
const SX_F_EQUIV = 1;
const SX_F_FULL = 2;
const SX_F_SIGNER = 3;
const SX_F_EPOCH = 4;
const SX_NF = 5;

// Planted bugs for the DST (sx_mutant = 0 is the protocol).
enum SxMutant {
    None,           // the protocol
    FinAfterNull,
    Quorum2f,
    NoGap,
    NoJournal,
    NoParentNotar,
}
const SXM_N = 5;               // the last mutant (the DSTs run 1 .. SXM_N)
var sx_mutant: u64;            // an SxMutant, set from a DST's counter or argument

@range(3) var sx_inst: u64;
@range(192) var sx_ib: u64;
var sx_ready: u64;
var sx_mem: u64;

// Per instance configuration.
@range(16) var sxv_n: [u64; SX_NI];
var sx_me: [u64; SX_NI];
var sx_passive: [u64; SX_NI];
var sx_epoch: [Epoch; SX_NI];
var sx_loff: [u64; SX_NI];
var sx_tmo: [u64; SX_NI];
var sx_elect: [u64; SX_NI];

// Per instance state.
@range(SX_VLIM) var sx_view: [View; SX_NI];
var sx_deadline: [u64; SX_NI];
var sx_now: [u64; SX_NI];
@range(SX_VLIM) var sx_finv: [View; SX_NI];
var sx_reported: [u64; SX_NI];
var sx_proposed: [u64; SX_NI];
var sx_faults: [u64; 20];

// Per view slot (instance * SX_W + view % SX_W).
@range(SX_VLIM) var sv_view: [View; 256];
@range(32) var sv_np: [u64; 256];
@range(32) var sv_cnotar: [u64; 256];
@range(1) var sv_cnull: [u64; 256];
@range(32) var sv_cfin: [u64; 256];
@range(32) var sv_mynotar: [u64; 256];
var sv_mynull: [u64; 256];
// Our nullify and finalize of a view exclude each other (Simplex: a
// validator that nullified a view never finalizes it, and one that
// finalized never nullifies it). Each is a park session over its table
// whose open token (the slot + 1) sx_open_n / sx_open_f give only while
// the slot holds neither vote: the votes (sx_vote_nullify,
// sx_vote_finalize) and the journal's replay of them (sx_jr_null,
// sx_jr_fin) take it, a slot cleared for a new view ends what it held
// (sx_clear_n, sx_clear_f), and any other store into the tables is 122
// (docs/TYPESTATE.md, SvNull and SvFin).
session SvNull {
    -> SvOpenN by sx_open_n;
    SvOpenN -> by sx_vote_nullify;
    SvOpenN -> by sx_jr_null;
    -> SvSetN by sx_setn_of;
    SvSetN -> by sx_clear_n;
    parks sv_mynull;
}
// Our notarize of a view is one, and none after our nullify (Simplex: a
// validator notarizes at most one proposal per view, and not once it has
// nullified the view): sx_open_t gives the token only while the slot holds
// neither our notarize nor our nullify.
session SvNotar {
    -> SvOpenT by sx_open_t;
    SvOpenT -> by sx_vote_notarize;
    SvOpenT -> by sx_jr_notar;
    -> SvSetT by sx_sett_of;
    SvSetT -> by sx_clear_t;
    parks sv_mynotar;
}
session SvFin {
    -> SvOpenF by sx_open_f;
    SvOpenF -> by sx_vote_finalize;
    SvOpenF -> by sx_jr_fin;
    -> SvSetF by sx_setf_of;
    SvSetF -> by sx_clear_f;
    parks sv_myfin;
}
@range(32) var sv_myfin: [u64; 256];
var sv_certify: [u64; 256];
var sv_rep: [u64; 256];
// Leader + 1 of the view (0: not known yet; Random electors only).
var sv_leader: [u64; 256];
// Length of the finalization certificate kept at sx_cert + slot * SX_CMAX.
var sv_certlen: [u64; 256];
// Per proposal (slot * SX_P + k). A proposal counts as proposed when the
// view's leader voted notarize for it (vt_notar), checked when it is read,
// so a leader learned later (a seed) applies to votes already received.
var sp_parent: [u64; 8192];
var sp_ver: [u64; 8192];
// Per vote (slot * SX_NMAX + signer): proposal index + 1, or 1 for nullify.
@range(32) var vt_notar: [u64; 4096];
@range(1) var vt_null: [u64; 4096];
@range(32) var vt_fin: [u64; 4096];

// Arena: digests (per proposal), genesis, finalized digest, journal, scratch.
var sx_dig: u64;
var sxv_gen: [u64; SX_NI];
var sx_findig: u64;
var sx_jbuf: u64;
var sx_jlen: [u64; SX_NI];
var sx_tmp: u64;
var sx_cert: u64;

// Outbound queue (the last handler's own votes, in order).
@range(SX_OBMAX) var sx_ob_n: u64;
var sx_ob_kind: [u64; SX_OBMAX];
var sx_ob_view: [View; SX_OBMAX];
var sx_ob_parent: [View; SX_OBMAX];
var sx_ob_re: [u64; SX_OBMAX];
var sx_ob_dig: u64;
// Finalized log of the last handler (views; digests are in the slots).
@capacity(SX_OBMAX, drop) var sx_fin_n: u64;
var sx_fin_view: [View; SX_OBMAX];
var sx_fin_dig: u64;
var sx_fin_total: [u64; SX_NI];

fn sx_mem_init() -> u64 {
    if sx_ready == 1 {
        return 0;
    }
    sx_dig = mem_alloc8(SX_NI * SX_W * SX_P * 32);
    sx_findig = mem_alloc8(SX_NI * 32);
    sx_jbuf = mem_alloc8(SX_NI * SX_JCAP);
    sx_tmp = mem_alloc8(256);
    sx_ob_dig = mem_alloc8(SX_OBMAX * 32);
    sx_fin_dig = mem_alloc8(SX_OBMAX * 32);
    sx_mem = mem_alloc8(SX_NI * 32);
    sx_anc_dig = mem_alloc8(SX_NI * 32);
    sa_dig = mem_alloc8(SX_NI * SX_ALT * 32);
    sx_cert = mem_alloc8(SX_NI * SX_W * SX_CMAX);
    sx_pks = mem_alloc8(SX_NI * SX_NMAX * 32);
    sx_ready = 1;
    return 0;
}

// Byte sizes of sx_mem_init's mappings (SX_NI * ..., as literals).
const SX_DIGN = 262144;    // SX_NI * SX_W * SX_P * 32
const SX_IDN = 128;        // SX_NI * 32
const SX_JBN = 4194304;    // SX_NI * SX_JCAP
const SX_TMPN = 256;
const SX_OBN = 2048;       // SX_OBMAX * 32
const SX_SAN = 1024;       // SX_NI * SX_ALT * 32
const SX_CERTN = 65536;    // SX_NI * SX_W * SX_CMAX
const SX_PKSN = 2048;      // SX_NI * SX_NMAX * 32

// The mappings by their sizes (load and test; a use before sx_mem_init halts).
@span(return, SX_DIGN) fn sx_dig_m() -> u64 {
    if sx_dig == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_dig;
}

@span(return, SX_IDN) fn sx_findig_m() -> u64 {
    if sx_findig == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_findig;
}

@span(return, SX_JBN) fn sx_jbuf_m() -> u64 {
    if sx_jbuf == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_jbuf;
}

@span(return, SX_TMPN) fn sx_tmp_m() -> u64 {
    if sx_tmp == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_tmp;
}

@span(return, SX_OBN) fn sx_ob_dig_m() -> u64 {
    if sx_ob_dig == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_ob_dig;
}

@span(return, SX_OBN) fn sx_fin_dig_m() -> u64 {
    if sx_fin_dig == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_fin_dig;
}

@span(return, SX_IDN) fn sx_mem_m() -> u64 {
    if sx_mem == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_mem;
}

@span(return, SX_IDN) fn sx_anc_dig_m() -> u64 {
    if sx_anc_dig == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_anc_dig;
}

@span(return, SX_SAN) fn sa_dig_m() -> u64 {
    if sa_dig == 0 {
        rt_fatal(70);
        return 0;
    }
    return sa_dig;
}

@span(return, SX_CERTN) fn sx_cert_m() -> u64 {
    if sx_cert == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_cert;
}

@span(return, SX_PKSN) fn sx_pks_m() -> u64 {
    if sx_pks == 0 {
        rt_fatal(70);
        return 0;
    }
    return sx_pks;
}

// A digest of zeros for votes that carry none (nullify).
var sx_zdig: [u8; 32];

fn sx_select(i: u64) -> u64 {
    if i < SX_NI {
        sx_inst = i;
        sx_ib = i * SX_W;
    } else {
        rt_fatal(70);
    }
    return 0;
}

@span(d, n, s, n) @pre(n <= 4096) fn sx_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        mem_st8(d, n, i, mem_ld8(s, n, i) & 255);
        i = i + 1;
    }
    return 0;
}

@span(a, n, b, n) @pre(n <= 4096) fn sx_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        if mem_ld8(a, n, i) != mem_ld8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn sx_quorum() -> u64 {
    let n = sxv_n[sx_inst];
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    let f = (n - 1) / 3;
    if sx_mutant == SxMutant.Quorum2f {
        return 2 * f;
    }
    if f <= n {
        return n - f;
    }
    return 0;
}

// commonware_utils::modulo: the bytes as a big-endian integer, mod n.
@span(a, len) @pre(len <= 64 && n != 0) fn sx_modulo(a: u64, len: u64, n: u64) -> u64 {
    let r = 0;
    let i = 0;
    while i < len fuel 64 {
        r = ((r << 8) | mem_ld8(a, len, i)) % n;
        i = i + 1;
    }
    return r;
}

// elector::Random::select_leader for a 48-byte seed signature, n < 2^32
// (version SxElect.V0 or SxElect.V1).
@span(seed, SX_SEEDLEN) @pre(n != 0) fn sx_elect_seed(mode: SxElect, seed: u64, n: u64) -> u64 {
    if mode == SxElect.V0 {
        return sx_modulo(seed, SX_SEEDLEN, n);
    }
    let t = sx_tmp_m() + 128;
    sha256_to(seed, SX_SEEDLEN, t);
    return sx_modulo(t, 32, n);
}

// Leader of view v, or SX_NOLEADER while its seed is unknown.
fn sx_leader(v: u64) -> u64 {
    let n = sxv_n[sx_inst];
    if sx_elect[sx_inst] == SxElect.Rr {
        let lo = sx_loff[sx_inst];
        // (v + lo) % n trapped where v + lo overflows or n is 0
        if n == 0 || wadd(v, lo) < v {
            rt_fatal(70);
            return SX_NOLEADER;
        }
        return (v % n + lo % n) % n;
    }
    if v == 1 {
        if n != 0 {
            return wadd(sx_epoch[sx_inst], 1) % n;
        }
        rt_fatal(70);
        return SX_NOLEADER;
    }
    let s = sxv_slot(v);
    if s < SX_NS {
        let ld = sv_leader[s];
        if ld != 0 {
            return ld - 1;
        }
    }
    return SX_NOLEADER;
}

// Proposal k of slot s was proposed: the view's leader voted notarize for it.
@pre(s < 256 && k < SX_P) fn sx_proposed_by_leader(s: u64, k: u64) -> u64 {
    let l = sx_leader(sv_view[s]);
    if l < SX_NMAX {
        if vt_notar[s * SX_NMAX + l] == k + 1 {
            return 1;
        }
    }
    return 0;
}

@span(return, 32) fn sx_genesis() -> u64 {
    return sx_mem_m() + sx_inst * 32;
}

// Slot of view v if it is in the window and holds v, else SX_W * SX_NI.
fn sxv_slot(v: u64) -> u64 {
    let s = sx_ib + v % SX_W;
    if sv_view[s] == v && v != 0 {
        return s;
    }
    return SX_W * SX_NI;
}

// The open tokens: slot s + 1 while it holds neither our nullify nor our
// finalize (sx_open_f lets SxMutant.FinAfterNull, the DST's planted bug,
// finalize after a nullify), else 0; the set ones while it holds that vote.
fn sx_open_n(s: u64) -> SvOpenN {
    if s < SX_NS && sv_mynull[s] == 0 && sv_myfin[s] == 0 {
        return s + 1;
    }
    return 0;
}
fn sx_open_f(s: u64) -> SvOpenF {
    if s < SX_NS && sv_myfin[s] == 0 && (sv_mynull[s] == 0 || sx_mutant == SxMutant.FinAfterNull) {
        return s + 1;
    }
    return 0;
}
fn sx_open_t(s: u64) -> SvOpenT {
    if s < SX_NS && sv_mynotar[s] == 0 && sv_mynull[s] == 0 {
        return s + 1;
    }
    return 0;
}
fn sx_sett_of(s: u64) -> SvSetT {
    if s < SX_NS && sv_mynotar[s] != 0 {
        return s + 1;
    }
    return 0;
}
fn sx_jr_notar(t: SvOpenT, k1: u64) -> u64 {
    let s = sx_tslot(t + 0);
    if s < SX_NS {
        sv_mynotar[s] = k1;
    }
    return 0;
}
fn sx_clear_t(t: SvSetT) -> u64 {
    let s = sx_tslot(t + 0);
    if s < SX_NS {
        sv_mynotar[s] = 0;
    }
    return 0;
}
fn sx_setn_of(s: u64) -> SvSetN {
    if s < SX_NS && sv_mynull[s] != 0 {
        return s + 1;
    }
    return 0;
}
fn sx_setf_of(s: u64) -> SvSetF {
    if s < SX_NS && sv_myfin[s] != 0 {
        return s + 1;
    }
    return 0;
}
// The slot of token value t (SX_NS for 0 or past it).
@total fn sx_tslot(t: u64) -> u64 {
    if t == 0 || t > SX_NS {
        return SX_NS;
    }
    return t - 1;
}
fn sx_jr_null(t: SvOpenN) -> u64 {
    let s = sx_tslot(t + 0);
    if s < SX_NS {
        sv_mynull[s] = 1;
    }
    return 0;
}
fn sx_jr_fin(t: SvOpenF, k1: u64) -> u64 {
    let s = sx_tslot(t + 0);
    if s < SX_NS {
        sv_myfin[s] = k1;
    }
    return 0;
}
fn sx_clear_n(t: SvSetN) -> u64 {
    let s = sx_tslot(t + 0);
    if s < SX_NS {
        sv_mynull[s] = 0;
    }
    return 0;
}
fn sx_clear_f(t: SvSetF) -> u64 {
    let s = sx_tslot(t + 0);
    if s < SX_NS {
        sv_myfin[s] = 0;
    }
    return 0;
}

@pre(s < SX_NS && v < SX_VLIM) fn sx_slot_clear(s: u64, v: u64) -> u64 {
    sv_view[s] = v;
    sv_np[s] = 0;
    sv_cnotar[s] = 0;
    sv_cnull[s] = 0;
    sv_cfin[s] = 0;
    let ct = sx_sett_of(s);
    if ct != 0 {
        sx_clear_t(ct);
    }
    let cn = sx_setn_of(s);
    if cn != 0 {
        sx_clear_n(cn);
    }
    let cf = sx_setf_of(s);
    if cf != 0 {
        sx_clear_f(cf);
    }
    sv_certify[s] = 0;
    sv_rep[s] = 0;
    sv_leader[s] = 0;
    sv_certlen[s] = 0;
    let i = 0;
    while i < SX_NMAX fuel SX_NMAX {
        vt_notar[s * SX_NMAX + i] = 0;
        vt_null[s * SX_NMAX + i] = 0;
        vt_fin[s * SX_NMAX + i] = 0;
        i = i + 1;
    }
    return 0;
}

// Claim view v's slot: views more than SX_W below the current view, at or
// below the finalized view (except the current view itself, which may be
// finalized before the voter leaves it), or more than SX_W above the
// current view, are refused (returns SX_W * SX_NI). Any u64 view is safe
// here (a vote's view comes off the wire before its signature is checked).
// The window (2 SX_W - 1 views) is wider than the slots (SX_W), so two
// views in it can share a slot: the one held is evicted only when it is
// at or below the finalized view, out of the window, inside the anchor's
// nullified run (the anchor keeps what it needs), or farther from the
// current view than v. Otherwise v is refused: a vote SX_W - 1 views ahead
// (anyone can send one) must not wipe the votes and certificates of the
// view just behind the current one. The current view always gets its slot
// (a view sharing it is SX_W away).
fn sx_claim(v: u64) -> u64 {
    let cur = sx_view[sx_inst];
    if v == 0 || (v <= sx_finv[sx_inst] && v != cur) {
        return SX_W * SX_NI;
    }
    if v < cur && cur - v >= SX_W {
        return SX_W * SX_NI;
    }
    if v > cur && v - cur >= SX_W {
        return SX_W * SX_NI;
    }
    // In the window of a view at or above SX_VLIM - SX_W (2^62 views): halt.
    if v >= SX_VLIM {
        rt_fatal(70);
        return SX_W * SX_NI;
    }
    let s = sx_ib + v % SX_W;
    let w = sv_view[s];
    if w == v {
        return s;
    }
    if w != 0 && w > sx_finv[sx_inst] && (w <= sx_anc_v[sx_inst] || w > sx_null_to[sx_inst]) {
        let dw = 0;
        if w < cur {
            dw = cur - w;
        } else {
            dw = w - cur;
        }
        let dv = 0;
        if v < cur {
            dv = cur - v;
        } else {
            dv = v - cur;
        }
        if dw < SX_W && (dw < dv || (dw == dv && w < v)) {
            return SX_W * SX_NI;
        }
    }
    sx_slot_clear(s, v);
    return s;
}

@span(return, 32) @pre(s < 256 && k < SX_P) fn sx_pdig(s: u64, k: u64) -> u64 {
    return sx_dig_m() + (s * SX_P + k) * 32;
}

// Proposal index (+1) of (parent, digest) in slot s, adding it if new;
// 0 when the slot is full.
@span(dig, 32) @pre(s < SX_NS) fn sx_find_prop(s: u64, parent: u64, dig: u64, add: u64) -> u64 {
    let k = 0;
    let np = sv_np[s];
    while k < np fuel SX_P {
        if sp_parent[s * SX_P + k] == parent && sx_eq(sx_pdig(s, k), dig, 32) == 1 {
            return k + 1;
        }
        k = k + 1;
    }
    if add == 0 {
        return 0;
    }
    if np >= SX_P {
        return 0;
    }
    k = np;
    sv_np[s] = k + 1;
    sp_parent[s * SX_P + k] = parent;
    sp_ver[s * SX_P + k] = 0;
    sx_copy(sx_pdig(s, k), dig, 32);
    return k + 1;
}

@pre(s < SX_NS) fn sx_count_notar(s: u64, k1: u64) -> u64 {
    let c = 0;
    let i = 0;
    let n = sxv_n[sx_inst];
    while i < n fuel SX_NMAX {
        if vt_notar[s * SX_NMAX + i] == k1 && c < SX_NMAX {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}

@pre(s < SX_NS) fn sx_count_fin(s: u64, k1: u64) -> u64 {
    let c = 0;
    let i = 0;
    let n = sxv_n[sx_inst];
    while i < n fuel SX_NMAX {
        if vt_fin[s * SX_NMAX + i] == k1 && c < SX_NMAX {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}

@pre(s < SX_NS) fn sx_count_null(s: u64) -> u64 {
    let c = 0;
    let i = 0;
    let n = sxv_n[sx_inst];
    while i < n fuel SX_NMAX {
        if c < SX_NMAX {
            c = c + vt_null[s * SX_NMAX + i];
        }
        i = i + 1;
    }
    return c;
}

// The anchor: the latest notarized view this instance knows (genesis, the
// finalized view, or a notarization), its digest, and how far the views
// after it are known nullified without a gap (sx_null_to: every view in
// (sx_anc_v, sx_null_to] is nullified). It outlives the view window, so a
// leader can still extend the anchor after more than SX_W nullified views
// (commonware's parent may be any distance back), and sx_parent_ok and
// sx_pick_parent fall back to it when the slots are gone.
@range(SX_VLIM) var sx_anc_v: [u64; SX_NI];
@range(SX_VLIM) var sx_null_to: [u64; SX_NI];
var sx_anc_dig: u64;
var sx_anc_jn: [u64; SX_NI];
var sx_anc_ja: [u64; SX_NI];

// Older anchors (SX_ALT per instance): notarized views below sx_anc_v, each
// with its own nullified run (sa_to: every view in (sa_v, sa_to] is
// nullified). A view can be both notarized and nullified, so honest nodes
// can hold different anchors: one that saw the notarization of view y
// anchors at y, one that saw only its nullification keeps an older x, and
// commonware lets a leader build on x (every view between x and its
// proposal is nullified, y included) at any distance. A previous anchor
// keeps its run here when the anchor moves on, and a verified notarization
// of a view below the anchor (a parent fetched for a proposal, perhaps far
// outside the window) adds one; sx_parent_ok accepts a proposal on any of
// them whose run reaches the proposal's view. Entries below the finalized
// view are free; when full, the lowest view goes.
const SX_ALT = 8;
// Alternative anchors of all instances (SX_NI * SX_ALT): sx_alt_find's 'none'.
const SX_NA = 32;
var sa_ok: [u64; 32];
@range(SX_VLIM) var sa_v: [u64; 32];
@range(SX_VLIM) var sa_to: [u64; 32];
// sa_to as last journaled
var sa_jto: [u64; 32];
var sa_dig: u64;

// Journal the anchor whenever it moves: certificates are not journaled, so
// a restart would otherwise lose the only record of a view's certificate
// (a notarization or nullification only this node assembled, or a long
// nullified run), and once every holder restarted no leader could propose
// again (commonware journals certificates for the same reason). A new
// anchor inside the nullified run (a view both notarized and nullified)
// leaves sx_null_to as it was and is journaled too.
fn sx_anc_journal() -> u64 {
    let a = sx_anc_v[sx_inst];
    let n = sx_null_to[sx_inst];
    if n != sx_anc_jn[sx_inst] || a != sx_anc_ja[sx_inst] {
        sx_anc_jn[sx_inst] = n;
        sx_anc_ja[sx_inst] = a;
        sx_journal(SX_ANCHOR, n, a, sx_anc_dig_m() + sx_inst * 32);
    }
    return 0;
}

fn sx_anc_reset() -> u64 {
    sx_anc_jn[sx_inst] = 0;
    sx_anc_ja[sx_inst] = 0;
    sx_anc_v[sx_inst] = 0;
    sx_null_to[sx_inst] = 0;
    sx_copy(sx_anc_dig_m() + sx_inst * 32, sx_genesis(), 32);
    let a = 0;
    while a < SX_ALT fuel SX_ALT {
        sa_ok[sx_inst * SX_ALT + a] = 0;
        a = a + 1;
    }
    return 0;
}

fn sx_alt_find(v: u64) -> u64 {
    let a = 0;
    while a < SX_ALT fuel SX_ALT {
        let e = sx_inst * SX_ALT + a;
        if sa_ok[e] == 1 && sa_v[e] == v {
            return e;
        }
        a = a + 1;
    }
    return SX_NI * SX_ALT;
}

// The last view of a known nullified run through w (w >= 1): the anchor's
// or an older anchor's run holding w, else w itself when its slot is
// nullified, else w - 1 (w is not known nullified).
@pre(w != 0) fn sx_run_end(w: u64) -> u64 {
    let e = w - 1;
    if w > sx_anc_v[sx_inst] && w <= sx_null_to[sx_inst] {
        e = sx_null_to[sx_inst];
    }
    let a = 0;
    while a < SX_ALT fuel SX_ALT {
        let x = sx_inst * SX_ALT + a;
        if sa_ok[x] == 1 && w > sa_v[x] && w <= sa_to[x] && sa_to[x] > e {
            e = sa_to[x];
        }
        a = a + 1;
    }
    if e < w {
        let sw = sxv_slot(w);
        if sw < SX_NS && sv_cnull[sw] != 0 {
            e = w;
        }
    }
    return e;
}

// Grow every older anchor's run over the runs and nullified slots after
// it, journaling an entry (SX_ALTANC) while its run has not been journaled
// past the anchor yet; beyond that, sx_restore joins it to the anchor's.
fn sx_alt_extend() -> u64 {
    let a = 0;
    while a < SX_ALT fuel SX_ALT {
        let x = sx_inst * SX_ALT + a;
        if sa_ok[x] == 1 {
            let n = 0;
            while n < SX_W2 fuel SX_W2 {
                let e = sx_run_end(sa_to[x] + 1);
                if e <= sa_to[x] || e >= SX_VLIM {
                    break;
                }
                sa_to[x] = e;
                n = n + 1;
            }
            if sa_to[x] != sa_jto[x] && sa_jto[x] < sx_anc_v[sx_inst] {
                sa_jto[x] = sa_to[x];
                sx_journal(SX_ALTANC, sa_to[x], sa_v[x], sa_dig_m() + x * 32);
            }
        }
        a = a + 1;
    }
    return 0;
}

// Add (or widen) the older anchor v (below the anchor) with digest dig and
// run to; jto: its run as journaled already. 1 when held.
@span(dig, 32) @pre(v <= SX_VLIM && to <= SX_VLIM) fn sx_alt_add(v: u64, dig: u64, to: u64, jto: u64) -> u64 {
    if v >= sx_anc_v[sx_inst] || v < sx_finv[sx_inst] {
        return 0;
    }
    let x = sx_alt_find(v);
    if x < SX_NA {
        if to > sa_to[x] {
            sa_to[x] = to;
        }
        if jto > sa_jto[x] {
            sa_jto[x] = jto;
        }
        return 1;
    }
    let lo = SX_NI * SX_ALT;
    let a = 0;
    while a < SX_ALT fuel SX_ALT {
        let y = sx_inst * SX_ALT + a;
        if sa_ok[y] == 0 || sa_v[y] < sx_finv[sx_inst] {
            lo = y;
            break;
        }
        if lo >= SX_NA || sa_v[y] < sa_v[lo] {
            lo = y;
        }
        a = a + 1;
    }
    if lo >= SX_NA {
        return 0;
    }
    if sa_ok[lo] == 1 && sa_v[lo] >= sx_finv[sx_inst] && sa_v[lo] > v {
        return 0;
    }
    sa_ok[lo] = 1;
    sa_v[lo] = v;
    sa_to[lo] = to;
    sa_jto[lo] = jto;
    sx_copy(sa_dig_m() + lo * 32, dig, 32);
    return 1;
}

// The anchor moves to the notarized view v (above it): the previous anchor
// and its run (journaled as the anchor) become an older anchor.
@span(dig, 32) @pre(v <= SX_VLIM) fn sx_anc_move(v: u64, dig: u64) -> u64 {
    let a = sx_anc_v[sx_inst];
    let n = sx_null_to[sx_inst];
    sx_anc_v[sx_inst] = v;
    if v > n {
        sx_null_to[sx_inst] = v;
    }
    sx_alt_add(a, sx_anc_dig_m() + sx_inst * 32, n, sx_anc_jn[sx_inst]);
    sx_copy(sx_anc_dig_m() + sx_inst * 32, dig, 32);
    // runs that already reach the new anchor are journaled again so a
    // restart can join them to its run
    let i = 0;
    while i < SX_ALT fuel SX_ALT {
        let x = sx_inst * SX_ALT + i;
        if sa_ok[x] == 1 && sa_to[x] >= v && sa_jto[x] < v {
            sa_jto[x] = sa_to[x];
            sx_journal(SX_ALTANC, sa_to[x], sa_v[x], sa_dig_m() + x * 32);
        }
        i = i + 1;
    }
    return 0;
}

// A notarized view below the anchor: an older anchor, journaled.
@span(dig, 32) @pre(v <= SX_VLIM) fn sx_anc_older(v: u64, dig: u64) -> u64 {
    if v >= sx_anc_v[sx_inst] || sx_alt_find(v) < SX_NA {
        return 0;
    }
    if sx_alt_add(v, dig, v, v) == 1 {
        sx_journal(SX_ALTANC, v, v, dig);
    }
    return 0;
}

// Extend the nullified run over the window's nullified slots and the older
// anchors' runs, then the older anchors' runs.
fn sx_anc_extend() -> u64 {
    let n = 0;
    while n < SX_W2 fuel SX_W2 {
        let e = sx_run_end(sx_null_to[sx_inst] + 1);
        if e <= sx_null_to[sx_inst] || e >= SX_VLIM {
            break;
        }
        sx_null_to[sx_inst] = e;
        n = n + 1;
    }
    sx_alt_extend();
    return 0;
}

// Slot s just became notarized and/or nullified.
@pre(s < SX_NS) fn sx_anc_update(s: u64) -> u64 {
    let v = sv_view[s];
    let c = sv_cnotar[s];
    if c != 0 {
        let d = sx_pdig(s, c - 1);
        if v > sx_anc_v[sx_inst] {
            sx_anc_move(v, d);
        } else {
            sx_anc_older(v, d);
        }
    }
    if sv_cnull[s] != 0 && v == sx_null_to[sx_inst] + 1 {
        sx_null_to[sx_inst] = v;
    }
    sx_anc_extend();
    sx_anc_journal();
    return 0;
}

// A verified certificate moves the anchor even when its view is out of the
// window (a node catching up fetches the nullifications it missed); a
// notarization below the anchor adds an older anchor at any distance.
@span(dig, 32) @pre(v <= SX_VLIM) fn sx_anc_cert(kind: VoteKind, v: u64, dig: u64) -> u64 {
    if kind == VoteKind.Nullify {
        if v == sx_null_to[sx_inst] + 1 {
            sx_null_to[sx_inst] = v;
        }
        let a = 0;
        while a < SX_ALT fuel SX_ALT {
            let x = sx_inst * SX_ALT + a;
            if sa_ok[x] == 1 && v == sa_to[x] + 1 {
                sa_to[x] = v;
            }
            a = a + 1;
        }
    } else if v > sx_anc_v[sx_inst] {
        sx_anc_move(v, dig);
    } else {
        sx_anc_older(v, dig);
    }
    sx_anc_extend();
    sx_anc_journal();
    return 0;
}

// The anchor as the parent of a proposal at view v: its view, or v when
// some view between is not known nullified.
fn sx_anc_parent(v: u64) -> u64 {
    let a = sx_anc_v[sx_inst];
    if a < v && a >= sx_finv[sx_inst] && sx_null_to[sx_inst] + 1 >= v {
        return a;
    }
    return v;
}

// Digest of the older anchor pv as the parent of a proposal at view v (its
// run reaches v), or 0.
fn sx_alt_parent(v: u64, pv: u64) -> u64 {
    if pv < sx_finv[sx_inst] || pv >= v {
        return 0;
    }
    let x = sx_alt_find(pv);
    if x >= SX_NA || sa_to[x] + 1 < v {
        return 0;
    }
    return wadd(sa_dig, x * 32);
}

// Certificate state from the votes of slot s.
@pre(s < SX_NS) fn sx_tally(s: u64) -> u64 {
    let c0 = sv_cnotar[s];
    let n0 = sv_cnull[s];
    sx_tally_votes(s);
    if sv_cnotar[s] != c0 || sv_cnull[s] != n0 {
        sx_anc_update(s);
    }
    return 0;
}

@pre(s < SX_NS) fn sx_tally_votes(s: u64) -> u64 {
    let q = sx_quorum();
    if sv_cnull[s] == 0 && sx_count_null(s) >= q {
        sv_cnull[s] = 1;
    }
    let k = 0;
    let np = sv_np[s];
    while k < np fuel SX_P {
        if sv_cnotar[s] == 0 && sx_count_notar(s, k + 1) >= q {
            sv_cnotar[s] = k + 1;
        }
        if sv_cfin[s] == 0 && sx_count_fin(s, k + 1) >= q {
            sv_cfin[s] = k + 1;
            if sv_cnotar[s] == 0 {
                sv_cnotar[s] = k + 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

fn sx_nullified(v: u64) -> u64 {
    if v == 0 {
        return 0;
    }
    if sx_run_end(v) < v {
        return 0;
    }
    return 1;
}

// Digest of the notarized proposal at view pv (genesis at 0, the finalized
// digest at the finalized view), or 0.
fn sx_notarized_dig(pv: u64) -> u64 {
    if pv == 0 {
        return sx_genesis();
    }
    let s = sxv_slot(pv);
    if s < SX_NS {
        let c = sv_cnotar[s];
        if c != 0 {
            return sx_pdig(s, c - 1);
        }
    }
    if pv == sx_finv[sx_inst] {
        return wadd(sx_findig, sx_inst * 32);
    }
    if pv == sx_anc_v[sx_inst] {
        return wadd(sx_anc_dig, sx_inst * 32);
    }
    let x = sx_alt_find(pv);
    if x < SX_NA && pv >= sx_finv[sx_inst] {
        return wadd(sa_dig, x * 32);
    }
    return 0;
}

// 1 when this instance holds a notarization (or the anchor, genesis or the
// finalized view) for view pv: a proposal on pv needs no fetch for it.
fn sx_have_notar(pv: u64) -> u64 {
    if sx_notarized_dig(pv) != 0 {
        return 1;
    }
    return 0;
}

// The parent of proposal k at slot s is notarized and every view between is
// nullified (the model's parent_ok). Returns the parent's digest or 0.
// Sealed: the node verifies a proposal (sx_node_verify) only on a parent
// digest this check made, so a path that takes the parent's notarized
// digest alone (sx_notarized_dig), skipping the nullified views between,
// does not compile (115; docs/TYPESTATE.md, SxParentOk).
sealed SxParentOk = sx_parent_ok;
@pre(s < SX_NS && k < SX_P) fn sx_parent_ok(s: u64, k: u64) -> SxParentOk {
    let v = sv_view[s];
    let pv = sp_parent[s * SX_P + k];
    if pv < v && sx_anc_parent(v) == pv {
        return wadd(sx_anc_dig, sx_inst * 32);
    }
    if sx_mutant != SxMutant.NoGap {
        let ad = sx_alt_parent(v, pv);
        if ad != 0 {
            return ad;
        }
    }
    if pv >= v || pv < sx_finv[sx_inst] {
        return 0;
    }
    let gap = v - pv;
    if gap > SX_W {
        return 0;
    }
    let pd = sx_notarized_dig(pv);
    if pd == 0 {
        let sp = sxv_slot(pv);
        if sx_mutant != SxMutant.NoParentNotar || sp >= SX_NS || sv_np[sp] == 0 {
            return 0;
        }
        pd = sx_pdig(sp, 0);
    }
    if sx_mutant == SxMutant.NoGap {
        return pd;
    }
    // Every view pv + j strictly between pv and v.
    let j = 1;
    while j < gap fuel SX_W {
        if sx_nullified(pv + j) == 0 {
            return 0;
        }
        j = j + 1;
    }
    return pd;
}

// --- hook context ---------------------------------------------------------

var sx_hook_epoch: Epoch;
var sx_hook_view: u64;
var sx_hook_parent_view: View;
unitless sx_hook_view "a View, kept plain: node/val_glue.tl passes it to vg_spec_want, whose parameter is its own narrowed VgView (VgPos & 2^32-1), a different unit for the same view";
var sx_hook_leader: u64;
var sx_pks: u64;
@range(16) var sx_npks: [u64; SX_NI];

fn sx_set_hook(v: u64, pv: u64, leader: u64) -> u64 {
    sx_hook_epoch = sx_epoch[sx_inst];
    sx_hook_view = v;
    sx_hook_parent_view = pv;
    sx_hook_leader = leader;
    return 0;
}

// The epoch's participants of instance i: n 32-byte ed25519 public keys at
// pks, in commonware's participant order (sorted keys: the elector's index).
// nb = 32 * n: the keys' bytes.
@span(pks, nb) fn sx_participants(i: u64, pks: u64, nb: u64) -> u64 {
    sx_mem_init();
    if i >= SX_NI {
        rt_fatal(70);
        return 0;
    }
    let n = nb / 32;
    if n > SX_NMAX || nb != n * 32 {
        return 0;
    }
    sx_copy(sx_pks_m() + i * SX_NMAX * 32, pks, nb);
    sx_npks[i] = n;
    return 1;
}

// Participant i's key (32 bytes) of the selected instance at out: 1, or 0
// when i is not in the table.
@span(out, 32) fn sx_participant_pk(i: u64, out: u64) -> u64 {
    let np = sx_npks[sx_inst];
    if i >= np || i >= SX_NMAX {
        return 0;
    }
    sx_copy(out, sx_pks_m() + (sx_inst * SX_NMAX + i) * 32, 32);
    return 1;
}

// --- journal and outbound -------------------------------------------------

// The node's hooks (see the header) are defined by the node or a driver,
// outside the checked consensus code: each is called through one wrapper.
@trusted("node hook: defined by the node or driver") fn sx_node_verify(parent: SxParentOk, digest: u64) -> u64 {
    return node_verify(parent, digest);
}

fn sx_node_certify(digest: u64) -> u64 {
    return node_certify(digest);
}

@trusted("node hook: defined by the node or driver") fn sx_node_propose(parent: u64, view: u64, ts: Millis, out: u64) -> u64 {
    return node_propose(parent, view, ts, out);
}

@trusted("node hook: defined by the node or driver") fn sx_node_block(digest: u64, bytes: u64, len: Len) -> u64 {
    return node_block(digest, bytes, len);
}

@trusted("node hook: defined by the node or driver") fn sx_node_finalized(digest: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    return node_finalized(digest, epoch, view, cert, certlen);
}

fn sx_journal_persist(addr: u64, len: u64) -> u64 {
    return journal_persist(addr, len);
}

// Set while sx_restore rebuilds the anchors from the journal: what it
// derives is derived again from the same records, so nothing is appended.
var sx_quiet: u64;

// Journal record (SX_JREC bytes): kind, epoch, view, parent, digest.
@span(dig, 32) fn sx_journal(kind: u64, v: u64, parent: u64, dig: u64) -> u64 {
    if sx_quiet == 1 {
        return 1;
    }
    let j = sx_jlen[sx_inst];
    if j > SX_JLAST {
        sx_fault(SX_F_FULL);
        return 0;
    }
    let a = sx_jbuf_m() + sx_inst * SX_JCAP + j;
    sx_jrec(a, kind, v, parent, dig);
    if sx_mutant != SxMutant.NoJournal {
        sx_jlen[sx_inst] = j + SX_JREC;
    }
    sx_journal_persist(a, SX_JREC);
    return 1;
}

// dig: 32 bytes (sx_zdig for a vote without a digest).
@span(a, SX_JREC, dig, 32) fn sx_jrec(a: u64, kind: u64, v: u64, parent: u64, dig: u64) -> u64 {
    mem_put_le64(a, kind);
    mem_put_le64(a + 8, sx_epoch[sx_inst]);
    mem_put_le64(a + 16, v);
    mem_put_le64(a + 24, parent);
    sx_copy(a + 32, dig, 32);
    return 0;
}

@span(dig, 32) fn sx_emit(kind: VoteKind, v: u64, parent: u64, dig: u64) -> u64 {
    if sx_journal(kind, v, parent, dig) == 0 {
        return 0;
    }
    if sx_ob_n >= SX_OBMAX {
        return 0;
    }
    return sx_queue(kind, v, parent, dig, 0);
}

// Outbound only (re = 1: a retransmission of a journaled vote).
// dig: 32 bytes, kept unless kind is VoteKind.Nullify (which passes sx_zdig).
@span(dig, 32) fn sx_queue(kind: VoteKind, v: u64, parent: u64, dig: u64, re: u64) -> u64 {
    let o = sx_ob_n;
    if o >= SX_OBMAX {
        return 0;
    }
    sx_ob_re[o] = re;
    sx_ob_kind[o] = kind;
    sx_ob_view[o] = v;
    sx_ob_parent[o] = parent;
    if kind != VoteKind.Nullify {
        sx_copy(sx_ob_dig_m() + o * 32, dig, 32);
    }
    sx_ob_n = o + 1;
    return 1;
}

// --- own actions ----------------------------------------------------------

// a + b (a deadline: now plus the timeout); halts (rt_fatal 70) where the
// plain + overflowed (trapped).
fn sx_sadd(a: u64, b: u64) -> u64 {
    let x = wadd(a, b);
    if x < a {
        rt_fatal(70);
    }
    return x;
}

// Views at or above SX_VLIM (2^62) are never entered: halt there.
fn sx_enter(v: u64) -> u64 {
    if v > sx_view[sx_inst] && v >= SX_VLIM {
        rt_fatal(70);
    }
    if v > sx_view[sx_inst] && v < SX_VLIM {
        sx_view[sx_inst] = v;
        sx_deadline[sx_inst] = sx_sadd(sx_now[sx_inst], sx_tmo[sx_inst]);
        sx_claim(v);
    }
    return 0;
}

fn sx_vote_notarize(t: SvOpenT, k: u64) -> u64 {
    let s = sx_tslot(t + 0);
    if s >= SX_NS || k >= SX_P {
        return 0;
    }
    let me = sx_me[sx_inst];
    sv_mynotar[s] = k + 1;
    if me < SX_NMAX {
        vt_notar[s * SX_NMAX + me] = k + 1;
    } else {
        rt_fatal(70);
    }
    sx_emit(VoteKind.Notarize, sv_view[s], sp_parent[s * SX_P + k], sx_pdig(s, k));
    return 1;
}

fn sx_vote_nullify(t: SvOpenN) -> u64 {
    let s = sx_tslot(t + 0);
    if s >= SX_NS {
        return 0;
    }
    let me = sx_me[sx_inst];
    sv_mynull[s] = 1;
    if me < SX_NMAX {
        vt_null[s * SX_NMAX + me] = 1;
    } else {
        rt_fatal(70);
    }
    sx_emit(VoteKind.Nullify, sv_view[s], 0, sx_zdig);
    return 1;
}

fn sx_vote_finalize(t: SvOpenF, k: u64) -> u64 {
    let s = sx_tslot(t + 0);
    if s >= SX_NS || k >= SX_P {
        return 0;
    }
    let me = sx_me[sx_inst];
    sv_myfin[s] = k + 1;
    if me < SX_NMAX {
        vt_fin[s * SX_NMAX + me] = k + 1;
    } else {
        rt_fatal(70);
    }
    sx_emit(VoteKind.Finalize, sv_view[s], sp_parent[s * SX_P + k], sx_pdig(s, k));
    return 1;
}

// Latest view at or below v - 1 with a notarized proposal such that every
// view after it up to v - 1 is nullified: the parent a leader of v extends.
@pre(v <= SX_VLIM) fn sx_pick_parent(v: u64) -> u64 {
    let a = sx_anc_parent(v);
    if a < v {
        return a;
    }
    if v == 0 {
        rt_fatal(70);
        return 0;
    }
    let w = v - 1;
    let t = 0;
    while w > 0 && w <= SX_VLIM && t < SX_W2 fuel SX_W2 {
        if sx_notarized_dig(w) != 0 {
            return w;
        }
        if w <= sx_finv[sx_inst] || w + SX_W <= v {
            return v;
        }
        if sx_nullified(w) == 0 {
            return v;
        }
        w = w - 1;
        t = t + 1;
    }
    // more than SX_W2 views back: the old loop ran out of fuel (trapped)
    if w > 0 {
        rt_fatal(70);
    }
    return 0;
}

// Leader-proposed, verified, parent-ok proposal to notarize in slot s.
@pre(s < SX_NS) fn sx_try_notarize(s: u64) -> u64 {
    if sv_mynotar[s] != 0 || sv_mynull[s] != 0 {
        return 0;
    }
    let k = 0;
    let np = sv_np[s];
    while k < np fuel SX_P {
        let i = s * SX_P + k;
        if sp_ver[i] != 3 && sx_proposed_by_leader(s, k) == 1 {
            let pd = sx_parent_ok(s, k);
            if pd != 0 {
                if sp_ver[i] == 0 || sp_ver[i] == 2 {
                    sx_set_hook(sv_view[s], sp_parent[i], sx_leader(sv_view[s]));
                    let r = sx_node_verify(pd, sx_pdig(s, k));
                    if r == 1 {
                        sp_ver[i] = 1;
                    } else if r == 0 {
                        sp_ver[i] = 3;
                    } else {
                        sp_ver[i] = 2;
                    }
                }
                if sp_ver[i] == 1 {
                    let to = sx_open_t(s);
                    if to != 0 {
                        return sx_vote_notarize(to, k);
                    }
                    return 0;
                }
            }
        }
        k = k + 1;
    }
    return 0;
}

@pre(v <= SX_VLIM && s < SX_NS) fn sx_try_propose(v: u64, s: u64) -> u64 {
    if sx_leader(v) != sx_me[sx_inst] || sx_proposed[sx_inst] >= v || sv_mynull[s] != 0 || sv_mynotar[s] != 0 {
        return 0;
    }
    let pv = sx_pick_parent(v);
    if pv >= v {
        return 0;
    }
    let pd = sx_notarized_dig(pv);
    if pd == 0 {
        return 0;
    }
    sx_set_hook(v, pv, sx_me[sx_inst]);
    let t = sx_tmp_m();
    if sx_node_propose(pd, v, sx_now[sx_inst], t) != 1 {
        return 0;
    }
    sx_proposed[sx_inst] = v;
    let k1 = sx_find_prop(s, pv, t, 1);
    if k1 > SX_P {
        return 0;
    }
    if k1 == 0 {
        return 0;
    }
    sp_ver[s * SX_P + k1 - 1] = 1;
    let to = sx_open_t(s);
    if to == 0 {
        return 0;
    }
    return sx_vote_notarize(to, k1 - 1);
}

@range(8191) var sx_stack: [u64; SX_OBMAX];

// Record newly finalized proposals, ancestors first, and hand them to the
// node. Walks parent views back from view v's finalized proposal while they
// are in the window and above the last reported view; sx_fin_view/sx_fin_dig
// get (view, digest) per finalized proposal, oldest first.
fn sx_report(v: u64) -> u64 {
    let s = sxv_slot(v);
    if s >= SX_NS {
        return 0;
    }
    if sv_cfin[s] == 0 || sv_rep[s] != 0 {
        return 0;
    }
    // v, as the slot holds it.
    let vs = sv_view[s];
    let n = 0;
    let sw = s;
    let k1 = sv_cfin[s];
    while n < SX_OBMAX fuel SX_OBMAX {
        // sw * SX_P + k1 - 1: sw is a slot and 1 <= k1 <= SX_P (the notarized
        // proposal + 1), so the % change nothing.
        let pi = (sw % SX_NS) * SX_P + (k1 % SX_P + SX_P - 1) % SX_P;
        sx_stack[n] = pi;
        n = n + 1;
        let pv = sp_parent[pi];
        if pv == 0 || pv <= sx_reported[sx_inst] {
            break;
        }
        sw = sxv_slot(pv);
        if sw >= SX_NS || sv_cnotar[sw] == 0 || sv_rep[sw] != 0 {
            break;
        }
        k1 = sv_cnotar[sw];
    }
    let j = n;
    let t = 0;
    while j > 0 && j <= SX_OBMAX && t < SX_OBMAX fuel SX_OBMAX {
        j = j - 1;
        t = t + 1;
        let pi = sx_stack[j];
        let ps = pi / SX_P;
        sv_rep[ps] = 1;
        let fi = sx_fin_n;
        if fi < SX_OBMAX {
            sx_fin_view[fi] = sv_view[ps];
            sx_copy(sx_fin_dig_m() + fi * 32, sx_dig_m() + pi * 32, 32);
            let ca = 0;
            let cl = 0;
            if ps == s && sv_certlen[s] != 0 {
                ca = wadd(sx_cert, s * SX_CMAX);
                cl = sv_certlen[s];
            }
            sx_node_finalized(wadd(sx_fin_dig, fi * 32), sx_epoch[sx_inst], sv_view[ps], ca, cl);
            sx_fin_n = fi + 1;
        }
        let ft = sx_fin_total[sx_inst];
        if ft < SX_NOLEADER {
            sx_fin_total[sx_inst] = ft + 1;
        }
    }
    sx_reported[sx_inst] = v;
    let cf = sv_cfin[s];
    if cf != 0 {
        sx_copy(sx_findig_m() + sx_inst * 32, sx_pdig(s, cf - 1), 32);
    }
    if vs > sx_finv[sx_inst] {
        sx_finv[sx_inst] = vs;
    }
    return n;
}

// Run every enabled own action until none is (bounded by the window).
fn sx_step() -> u64 {
    let rounds = 0;
    while rounds < SX_ROUNDS fuel 1024 {
        rounds = rounds + 1;
        if sx_step_round() == 0 {
            return 0;
        }
    }
    return 0;
}

// One round of sx_step: 1 when the voter entered a later view (run again),
// 0 when no action is enabled.
fn sx_step_round() -> u64 {
    let v = sx_view[sx_inst];
    let s = sx_claim(v);
    if s >= SX_NS {
        return 0;
    }
    // Finalizations anywhere in the window (in view order).
    let w = sx_finv[sx_inst] + 1;
    if v > SX_W && w + SX_W < v {
        w = v - SX_W;
    }
    let lim = v + SX_W;
    let t = 0;
    while w < lim && t < SX_W2 fuel SX_W2 {
        let sw = sxv_slot(w);
        if sw < SX_NS && sv_cfin[sw] != 0 && sv_rep[sw] == 0 {
            sx_report(w);
        }
        w = w + 1;
        t = t + 1;
    }
    if sx_passive[sx_inst] == 0 {
        sx_try_propose(v, s);
        sx_try_notarize(s);
    }
    let cn = sv_cnotar[s];
    if cn != 0 {
        let k = cn - 1;
        let nl = sv_mynull[s];
        if sx_mutant == SxMutant.FinAfterNull {
            nl = 0;
        }
        // Certification is asked for (and asked again while pending)
        // after a nullify too: leaving the view waits on it.
        if sx_passive[sx_inst] == 0 && sv_myfin[s] == 0 {
            if sv_certify[s] == 0 || sv_certify[s] == 2 {
                sx_set_hook(v, sp_parent[s * SX_P + k], sx_leader(v));
                let r = sx_node_certify(sx_pdig(s, k));
                if r == 1 {
                    sv_certify[s] = 1;
                } else if r == 0 {
                    sv_certify[s] = 3;
                } else {
                    sv_certify[s] = 2;
                }
            }
            // No finalize in an equivocated view (commonware's
            // construct_finalize): the leader's or our own notarize is
            // for another proposal than the notarized one.
            let lv = sx_leader(v);
            let eq = 0;
            if sv_mynotar[s] != 0 && sv_mynotar[s] != k + 1 {
                eq = 1;
            }
            if lv < SX_NMAX && vt_notar[s * SX_NMAX + lv] != 0 && vt_notar[s * SX_NMAX + lv] != k + 1 {
                eq = 1;
            }
            if sv_certify[s] == 1 && nl == 0 && eq == 0 {
                let tf = sx_open_f(s);
                if tf != 0 {
                    sx_vote_finalize(tf, k);
                }
            } else if sv_certify[s] == 3 {
                let tn = sx_open_n(s);
                if tn != 0 {
                    sx_vote_nullify(tn);
                }
            }
        }
        // A finalized view needs no certification of ours (its 2f+1
        // finalizes include f+1 honest nodes that certified it).
        if sx_passive[sx_inst] == 1 || sv_certify[s] != 2 || sv_cfin[s] != 0 {
            sx_enter(v + 1);
            return 1;
        }
    }
    if sv_cnull[s] != 0 {
        sx_enter(v + 1);
        return 1;
    }
    // Jump past the latest later view that is notarized or nullified.
    let best = 0;
    w = v + 1;
    t = 0;
    while w < lim && t < SX_W fuel SX_W {
        let sw = sxv_slot(w);
        if sw < SX_NS && (sv_cnotar[sw] != 0 || sv_cnull[sw] != 0) {
            best = w;
        }
        w = w + 1;
        t = t + 1;
    }
    if best != 0 {
        if best < SX_VLIM {
            sx_enter(best + 1);
        } else {
            rt_fatal(70);
        }
        return 1;
    }
    return 0;
}

// --- handlers -------------------------------------------------------------

fn sx_begin(now: u64) -> u64 {
    sx_ob_n = 0;
    sx_fin_n = 0;
    if now > sx_now[sx_inst] {
        sx_now[sx_inst] = now;
    }
    return 0;
}

@pre(r < SX_NF) fn sx_fault(r: u64) -> u64 {
    let f = sx_faults[sx_inst * SX_NF + r];
    if f < SX_NOLEADER {
        sx_faults[sx_inst * SX_NF + r] = f + 1;
    }
    return 0;
}

// A vote that already passed signature verification. kind is VoteKind.Notarize,
// VoteKind.Nullify or VoteKind.Finalize; parent and dig are ignored for nullify.
// Returns the number of outbound votes (in sx_ob_*).
@span(dig, 32) @run fn sx_on_vote(now: u64, kind: VoteKind, signer: u64, epoch: Epoch, v: View, parent: View, dig: u64) -> u64 {
    sx_begin(now);
    if epoch != sx_epoch[sx_inst] {
        sx_fault(SX_F_EPOCH);
        return 0;
    }
    if v >= SX_VLIM {
        sx_fault(SX_F_STALE);
        return 0;
    }
    let n = sxv_n[sx_inst];
    if signer >= n || signer == sx_me[sx_inst] {
        sx_fault(SX_F_SIGNER);
        return 0;
    }
    let s = sx_claim(v);
    if s >= SX_NS {
        sx_fault(SX_F_STALE);
        return 0;
    }
    let i = s * SX_NMAX + signer;
    if kind == VoteKind.Nullify {
        vt_null[i] = 1;
    } else {
        // One notarize and one finalize per signer and view: an equivocating
        // second vote is dropped before it can add a proposal, so a slot
        // holds at most 2 n proposals (SX_P = 2 SX_NMAX).
        let k0 = sx_find_prop(s, parent, dig, 0);
        if kind == VoteKind.Notarize && vt_notar[i] != 0 && vt_notar[i] != k0 {
            sx_fault(SX_F_EQUIV);
            return 0;
        }
        if kind == VoteKind.Finalize && vt_fin[i] != 0 && vt_fin[i] != k0 {
            sx_fault(SX_F_EQUIV);
            return 0;
        }
        let k1 = sx_find_prop(s, parent, dig, 1);
        if k1 > SX_P {
            return 0;
        }
        if k1 == 0 {
            sx_fault(SX_F_FULL);
            return 0;
        }
        if kind == VoteKind.Notarize {
            if vt_notar[i] != 0 && vt_notar[i] != k1 {
                sx_fault(SX_F_EQUIV);
                return 0;
            }
            vt_notar[i] = k1;
        } else {
            if vt_fin[i] != 0 && vt_fin[i] != k1 {
                sx_fault(SX_F_EQUIV);
                return 0;
            }
            vt_fin[i] = k1;
        }
    }
    sx_tally(s);
    sx_step();
    return sx_ob_n;
}

// The leader of view v + 1 from view v's seed signature (48 bytes at seed),
// for the Random electors; the first seed of a view wins (they are equal).
@span(seed, SX_SEEDLEN) fn sx_seed(v: u64, seed: u64) -> u64 {
    if sx_elect[sx_inst] == SxElect.Rr {
        return 0;
    }
    if v >= SX_VLIM {
        return 0;
    }
    let s = sx_claim(v + 1);
    if s >= SX_NS || sv_leader[s] != 0 {
        return 0;
    }
    let n = sxv_n[sx_inst];
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    // l < n: always stored.
    let l = sx_elect_seed(SxElect(sx_elect[sx_inst]), seed, n);
    if l < SX_NMAX {
        sv_leader[s] = l + 1;
    }
    return 1;
}

// A certificate that already passed verification: kind VoteKind.Notarize
// (notarization), VoteKind.Nullify (nullification) or VoteKind.Finalize (finalization),
// with its commonware-encoded bytes (cert, certlen; cert = 0 when the caller
// has none). The bytes end with the seed signature, which sets the leader
// of view v + 1; a finalization's bytes are kept for node_finalized.
@span(dig, 32, cert, certlen) @run fn sx_on_cert(now: u64, kind: VoteKind, epoch: Epoch, v: View, parent: View, dig: u64, cert: u64, certlen: u64) -> u64 {
    sx_begin(now);
    if epoch != sx_epoch[sx_inst] {
        sx_fault(SX_F_EPOCH);
        return 0;
    }
    if v >= SX_VLIM {
        sx_fault(SX_F_STALE);
        return 0;
    }
    sx_anc_cert(kind, v, dig);
    if v >= sx_view[sx_inst] + SX_W {
        // A voter far behind skips ahead on a certificate of any kind (a
        // node that fell out of the window during a run of nullified views
        // must catch up on nullifications alone). It never votes in the
        // views it skips.
        sx_view[sx_inst] = v;
        sx_deadline[sx_inst] = sx_sadd(sx_now[sx_inst], sx_tmo[sx_inst]);
    }
    let s = sx_claim(v);
    if s >= SX_NS {
        // outside the window: it may still have moved the anchor or added
        // an older one, which a waiting proposal may name as its parent
        sx_fault(SX_F_STALE);
        sx_step();
        return sx_ob_n;
    }
    let c0 = sv_cnotar[s];
    let n0 = sv_cnull[s];
    if kind == VoteKind.Nullify {
        sv_cnull[s] = 1;
    } else {
        let k1 = sx_find_prop(s, parent, dig, 1);
        if k1 > SX_P {
            return 0;
        }
        if k1 == 0 {
            sx_fault(SX_F_FULL);
            return 0;
        }
        if sv_cnotar[s] == 0 {
            sv_cnotar[s] = k1;
        }
        if kind == VoteKind.Finalize && sv_cfin[s] == 0 {
            sv_cfin[s] = k1;
        }
        if kind == VoteKind.Finalize && cert != 0 && certlen <= SX_CMAX && sv_certlen[s] == 0 && sv_cfin[s] == k1 {
            sx_copy(sx_cert_m() + s * SX_CMAX, cert, certlen);
            sv_certlen[s] = certlen;
        }
    }
    if sv_cnotar[s] != c0 || sv_cnull[s] != n0 {
        sx_anc_update(s);
    }
    if cert != 0 && certlen >= SX_SEED2 {
        sx_seed(v, mem_sl(cert, certlen, certlen - SX_SEEDLEN, SX_SEEDLEN));
    }
    sx_step();
    return sx_ob_n;
}

// A seed signature of view v (48 bytes) the node recovered from 2f+1 votes'
// partial seed signatures (commonware's batcher does this when it builds a
// certificate): sets the leader of view v + 1.
@span(seed, SX_SEEDLEN) @run fn sx_on_seed(now: u64, v: u64, seed: u64) -> u64 {
    sx_begin(now);
    sx_seed(v, seed);
    sx_step();
    return sx_ob_n;
}

// Block bytes for digest arrived (from the network or the node's store):
// handed to node_block, then pending verifications are asked again.
@run fn sx_on_block(now: u64, digest: u64, bytes: u64, len: Len) -> u64 {
    sx_begin(now);
    sx_node_block(digest, bytes, len);
    sx_step();
    return sx_ob_n;
}

@pre(s < SX_NS) fn sx_rebroadcast(s: u64) -> u64 {
    let k1 = sv_mynotar[s];
    if k1 != 0 {
        sx_queue(VoteKind.Notarize, sv_view[s], sp_parent[s * SX_P + k1 - 1], sx_pdig(s, k1 - 1), 1);
    }
    if sv_mynull[s] != 0 {
        sx_queue(VoteKind.Nullify, sv_view[s], 0, sx_zdig, 1);
    }
    k1 = sv_myfin[s];
    if k1 != 0 {
        sx_queue(VoteKind.Finalize, sv_view[s], sp_parent[s * SX_P + k1 - 1], sx_pdig(s, k1 - 1), 1);
    }
    return 0;
}

// Timeout: nullify the current view once its deadline passed; on each
// later deadline in the same view, retransmit its own votes.
@run fn sx_on_timeout(now: u64) -> u64 {
    sx_begin(now);
    // Ask pending verifications and certifications again first: one that
    // resolved may move the view on before its deadline nullifies it.
    sx_step();
    let v = sx_view[sx_inst];
    let s = sx_claim(v);
    if s >= SX_NS {
        return 0;
    }
    if sx_passive[sx_inst] == 0 && now >= sx_deadline[sx_inst] {
        let tn = sx_open_n(s);
        if tn != 0 {
            sx_vote_nullify(tn);
            sx_tally(s);
        } else {
            // Still stuck: retransmit this view's votes and those of the
            // SX_RETX views before it (commonware rebroadcasts its votes and
            // latest certificates on later timeouts) so peers that lost them
            // (a crash drops what a node received) can catch up.
            let w = 1;
            if v > SX_RETX {
                w = v - SX_RETX;
            }
            let t = 0;
            while w <= v && t < SX_W fuel SX_W {
                let sw = sxv_slot(w);
                if sw < SX_NS {
                    sx_rebroadcast(sw);
                }
                w = w + 1;
                t = t + 1;
            }
        }
        sx_deadline[sx_inst] = sx_sadd(now, sx_tmo[sx_inst]);
    }
    sx_step();
    return sx_ob_n;
}

// --- setup, crash and replay ------------------------------------------------

fn sx_reset_state() -> u64 {
    sx_anc_reset();
    sx_view[sx_inst] = 0;
    sx_finv[sx_inst] = 0;
    sx_reported[sx_inst] = 0;
    sx_proposed[sx_inst] = 0;
    sx_deadline[sx_inst] = 0;
    let s = 0;
    while s < SX_W fuel SX_W {
        sx_slot_clear(sx_ib + s, 0);
        s = s + 1;
    }
    let r = 0;
    while r < SX_NF fuel SX_NF {
        sx_faults[sx_inst * SX_NF + r] = 0;
        r = r + 1;
    }
    return 0;
}

// Configure instance i: n validators, own index me (n for an observer),
// passive (1 = never vote), epoch, leader offset, timeout, 32-byte genesis.
@span(genesis, 32) fn sxv_init(i: u64, n: u64, me: u64, passive: u64, epoch: Epoch, loff: u64, tmo: u64, genesis: u64) -> u64 {
    sx_mem_init();
    if i >= SX_NI || n > SX_NMAX {
        rt_fatal(70);
        return 0;
    }
    sx_select(i);
    sxv_n[i] = n;
    sx_me[i] = me;
    sx_passive[i] = passive;
    sx_epoch[i] = epoch;
    sx_loff[i] = loff;
    sx_tmo[i] = tmo;
    sx_elect[i] = SxElect.Rr;
    sx_now[i] = 0;
    sx_jlen[i] = 0;
    sx_fin_total[i] = 0;
    sx_copy(sx_genesis(), genesis, 32);
    sx_copy(sx_findig_m() + i * 32, genesis, 32);
    sx_reset_state();
    sx_ob_n = 0;
    sx_fin_n = 0;
    sx_enter(1);
    sx_deadline[i] = tmo;
    return 0;
}

// Leader election of instance i (SxElect.Rr, SxElect.V0 or SxElect.V1), after
// sxv_init; Tempo's voter uses SxElect.V0 / SxElect.V1 (by the epoch's hardfork).
fn sx_elector(i: u64, mode: SxElect) -> u64 {
    if i < SX_NI {
        sx_elect[i] = mode;
    } else {
        rt_fatal(70);
    }
    return 0;
}

// Crash and restart from the journal alone: received votes, certificates and
// finalization progress are lost; own votes are replayed and the voter
// re-enters the latest view its journal shows (one past a view it voted
// finalize in). The journal is kept as-is (replay appends nothing). Only
// records of the instance's epoch count: views restart at 1 in each epoch,
// so another epoch's votes would mark views of this one as voted (or put
// the voter far ahead) and be rebroadcast as this epoch's votes.
fn sx_restore(now: u64) -> u64 {
    sx_reset_state();
    sx_now[sx_inst] = now;
    sx_ob_n = 0;
    sx_fin_n = 0;
    let me = sx_me[sx_inst];
    // First pass: the view to re-enter.
    let r = 1;
    let j = 0;
    let jq = 0;
    let base = sx_jbuf_m() + sx_inst * SX_JCAP;
    let jl = sx_jlen[sx_inst];
    // The journal holds at most SX_JCAP bytes: past it the old loops ran
    // out of fuel (trapped).
    if jl > SX_JCAP {
        rt_fatal(70);
        return 0;
    }
    let ep = sx_epoch[sx_inst];
    jq = 0;
    while j < jl && jq < SX_JNREC fuel 16384 {
        // Records lie at multiples of SX_JREC below jl <= SX_JCAP.
        if j > SX_JLAST {
            rt_fatal(70);
            return 0;
        }
        let ra = base + j;
        let kind = mem_get_le64(ra);
        let v = mem_get_le64(ra + 16);
        if mem_get_le64(ra + 8) != ep {
            kind = SX_ANCHOR + 1;
            v = 0;
        }
        let c = v;
        if kind == VoteKind.Finalize {
            // c = v + 1, or out of range (not taken below) for a bad record.
            c = SX_VLIM;
            if v < SX_VLIM {
                c = v + 1;
            } else if v == SX_NOLEADER {
                rt_fatal(70);
            }
        }
        if kind == SX_ANCHOR {
            c = 0;
            if v >= sx_null_to[sx_inst] && v < SX_VLIM {
                sx_null_to[sx_inst] = v;
                let av = mem_get_le64(ra + 24);
                // Never clamped: the journal holds anchors below SX_VLIM.
                if av <= SX_VLIM {
                    sx_anc_v[sx_inst] = av;
                } else {
                    rt_fatal(70);
                }
                sx_copy(sx_anc_dig_m() + sx_inst * 32, ra + 32, 32);
                sx_anc_jn[sx_inst] = v;
                sx_anc_ja[sx_inst] = sx_anc_v[sx_inst];
            }
        }
        if kind == SX_ALTANC {
            c = 0;
        }
        if c > r && c < SX_VLIM {
            r = c;
        }
        j = j + SX_JREC;
        jq = jq + 1;
    }
    // Older anchors: every other anchor record and the older anchors'
    // records, joined to the runs they reach.
    sx_quiet = 1;
    j = 0;
    jq = 0;
    while j < jl && jq < SX_JNREC fuel 16384 {
        // Records lie at multiples of SX_JREC below jl <= SX_JCAP.
        if j > SX_JLAST {
            rt_fatal(70);
            return 0;
        }
        let rb = base + j;
        let kind = mem_get_le64(rb);
        let v = mem_get_le64(rb + 16);
        if mem_get_le64(rb + 8) == ep && (kind == SX_ANCHOR || kind == SX_ALTANC) && v < SX_VLIM {
            let av = mem_get_le64(rb + 24);
            // av > SX_VLIM: sx_alt_add returned 0 (av >= the anchor's view)
            if av <= SX_VLIM {
                sx_alt_add(av, rb + 32, v, v);
            }
        }
        j = j + SX_JREC;
        jq = jq + 1;
    }
    sx_anc_extend();
    sx_quiet = 0;
    // Past a journaled nullified run (its nullifications let the voter
    // leave every view in it).
    if sx_null_to[sx_inst] > sx_anc_v[sx_inst] && sx_null_to[sx_inst] + 1 > r {
        r = sx_null_to[sx_inst] + 1;
    }
    // r < SX_VLIM: the else is never taken.
    if r <= SX_VLIM {
        sx_view[sx_inst] = r;
    } else {
        rt_fatal(70);
    }
    sx_deadline[sx_inst] = sx_sadd(now, sx_tmo[sx_inst]);
    // Second pass: own votes for views still in the window.
    j = 0;
    jq = 0;
    while j < jl && jq < SX_JNREC fuel 16384 {
        // Records lie at multiples of SX_JREC below jl <= SX_JCAP.
        if j > SX_JLAST {
            rt_fatal(70);
            return 0;
        }
        let rc = base + j;
        let kind = mem_get_le64(rc);
        let v = mem_get_le64(rc + 16);
        let parent = mem_get_le64(rc + 24);
        let s = SX_W * SX_NI;
        if mem_get_le64(rc + 8) != ep {
            kind = SX_ANCHOR;
        } else {
            s = sx_claim(v);
        }
        if kind == SX_ANCHOR || kind == SX_ALTANC {
            s = SX_W * SX_NI;
        }
        if s < SX_NS {
            if kind == VoteKind.Nullify {
                let jn = sx_open_n(s);
                if jn != 0 {
                    sx_jr_null(jn);
                }
                if me < SX_NMAX {
                    vt_null[s * SX_NMAX + me] = 1;
                } else {
                    rt_fatal(70);
                }
            } else {
                let k1 = sx_find_prop(s, parent, rc + 32, 1);
                if k1 != 0 && k1 <= SX_P {
                    if kind == VoteKind.Notarize {
                        let jt = sx_open_t(s);
                        if jt != 0 {
                            sx_jr_notar(jt, k1);
                        }
                        if me < SX_NMAX {
                            vt_notar[s * SX_NMAX + me] = k1;
                        } else {
                            rt_fatal(70);
                        }
                    } else {
                        let jf = sx_open_f(s);
                        if jf != 0 {
                            sx_jr_fin(jf, k1);
                        }
                        if me < SX_NMAX {
                            vt_fin[s * SX_NMAX + me] = k1;
                        } else {
                            rt_fatal(70);
                        }
                    }
                }
            }
        }
        if v >= sx_proposed[sx_inst] && kind == VoteKind.Notarize && sx_leader(v) == me {
            sx_proposed[sx_inst] = v;
        }
        j = j + SX_JREC;
        jq = jq + 1;
    }
    return r;
}

// Compact instance i's journal in place (sx_jbuf): own votes of views below
// v0 and every anchor record go; the anchor and the older anchors are
// written again as they stand (the restart that reads it rebuilds them).
// Returns the new length; the caller writes it out (journal_persist is not
// called).
fn sx_compact(i: u64, v0: u64) -> u64 {
    if i >= SX_NI {
        rt_fatal(70);
        return 0;
    }
    sx_select(i);
    let base = sx_jbuf_m() + i * SX_JCAP;
    let jl = sx_jlen[i];
    // The journal holds at most SX_JCAP bytes: past it the old loops ran
    // out of fuel (trapped).
    if jl > SX_JCAP {
        rt_fatal(70);
        return 0;
    }
    let w = 0;
    let j = 0;
    let jq = 0;
    while j < jl && jq < SX_JNREC fuel 16384 {
        // Records lie at multiples of SX_JREC below jl <= SX_JCAP.
        if j > SX_JLAST {
            rt_fatal(70);
            return 0;
        }
        let ja = base + j;
        let kind = mem_get_le64(ja);
        if kind != SX_ANCHOR && kind != SX_ALTANC && mem_get_le64(ja + 16) >= v0 {
            // Always taken: w <= j < jl.
            if w <= SX_JLAST {
                if w != j {
                    sx_copy(base + w, ja, SX_JREC);
                }
                w = w + SX_JREC;
            }
        }
        j = j + SX_JREC;
        jq = jq + 1;
    }
    // The journal has room for the anchor records (never full here).
    if w <= SX_JLAST {
        sx_jrec(base + w, SX_ANCHOR, sx_null_to[i], sx_anc_v[i], sx_anc_dig_m() + i * 32);
        w = w + SX_JREC;
    } else {
        rt_fatal(70);
    }
    sx_anc_jn[i] = sx_null_to[i];
    sx_anc_ja[i] = sx_anc_v[i];
    let a = 0;
    while a < SX_ALT fuel SX_ALT {
        let x = i * SX_ALT + a;
        if sa_ok[x] == 1 && sa_v[x] >= sx_finv[i] {
            if w <= SX_JLAST {
                sx_jrec(base + w, SX_ALTANC, sa_to[x], sa_v[x], sa_dig_m() + x * 32);
                sa_jto[x] = sa_to[x];
                w = w + SX_JREC;
            } else {
                rt_fatal(70);
            }
        }
        a = a + 1;
    }
    // Always taken: every append above kept w <= SX_JCAP.
    if w <= SX_JCAP {
        sx_jlen[i] = w;
    }
    return w;
}

unitless sx_node_propose.view "a View, kept plain: the validator's node_propose (node/val_glue.tl) takes it as its own narrowed VgView (VgPos & 2^32-1), a different unit for the same view";
unitless sx_journal_persist.len "the record's Len, kept u64: tl0c inlines sx_journal_persist and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless sx_modulo.len "the seed's byte Len, kept u64: tl0c inlines sx_modulo and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
