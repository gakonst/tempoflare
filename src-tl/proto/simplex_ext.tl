// Simplex coverage extension (tl-proto2, tl0).
//
// Forked from proto/simplex.tl at e2cac71 (lane/tl-proto), keeping the
// proto_* interface of proto/mc.tl, and extended toward
// commonware_consensus::simplex 2026.10.0 (the version tempoxyz/tempo pins in
// its Cargo.toml) as Tempo configures it in
// crates/consensus/src/epoch/manager/actor.rs (tempo 1867902):
//
//   elector: elector::Random (bls12381_threshold vrf). commonware's Random
//     elector does not support term_length > 1, so Tempo runs term length 1.
//     x_term = 2 models commonware's stable-leader terms (elector::Terms::
//     stable, used with RoundRobin) with optimistic_views = 0: a
//     nullification covers its view and the rest of the term, a proposal at a
//     non-term-start view must extend view v-1, a nullification enters
//     next_term_start(v), and the finalize gate (a node that voted nullify(u)
//     withholds finalize for later views of that term until it observes a
//     same-term finalization at or above u).
//   skip: SkipPolicy::Enabled { timeout, budget: Participants }. Skipping
//     only makes nullify(v) fire early, and the model checker already lets an
//     honest node nullify its view at any time, so for safety the policy is
//     subsumed; the DST (kmode 1) implements it (leader inactivity and
//     certify failure nullify at once while the budget of unfinalized skipped
//     terms lasts). M_SKIP_* plant wrong skip implementations.
//   certify: with x_cf = 1 a block with payload 1 (only a byzantine leader
//     proposes one) verifies but fails certification, deterministically for
//     every honest node: it may be notarized, but an honest node neither
//     finalizes it nor builds on it (a parent must be finalized, or notarized
//     and certified) and leaves the view by nullification.
//   epochs: x_ne = 2 runs two epochs. Epoch 0 ends at boundary height x_bound
//     (Tempo's epoch_strategy.last): once a block at that height exists,
//     proposals re-propose it (same content, same height), as marshal does.
//     A node enters epoch 1 when it observes the finalization of a boundary
//     block and takes it as the epoch's genesis (Floor::Genesis(digest)). The
//     signing scheme changes at the boundary: participant index 3 is identity
//     3 (byzantine) in epoch 0 and identity 4 (byzantine, its new share) in
//     epoch 1; votes carry their epoch and count only in it, signed by the
//     epoch's participants.
//   Not modelled: optimistic validation and pipelined handoff (Tempo uses
//     neither: they need term_length > 1), the resolver, forwarding.
//
// Identities 0..2 are honest, 3 and 4 byzantine (see above). Late finalize:
// commonware keeps certifying a notarization after leaving its view by a
// nullification, so a node may vote finalize(c, w) for w below its view if it
// did not nullify w, the gate is open and w is above every finalization it
// has seen. That widens simplex.tl's behaviours.
//
// Invariants (proto_check codes): 1 two finalized blocks of different
// content at one height (per epoch; epoch 1 heights continue epoch 0's), 2 a
// finalized chain holds a block that fails certification, 3 epoch hand-off:
// an honest node entered epoch 1 on a boundary that is not the finalized one,
// 4 a view is both finalized and covered by a same-term nullification at or
// below it (commonware's same-term vote safety invariant).

const NI = 5;
const H = 3;
const NE = 2;
const VMAX = 6;
const VS = 8;
const MAXB = 1100;
const KW = 6;
const NK = 6;

const K_NOTAR = 0;
const K_NULL = 1;
const K_FIN = 2;
const K_ADV = 3;
const K_JUMP = 4;
const K_EPOCH = 5;

// Planted protocol bugs (mutant = 0 is the protocol). 1..10 are simplex.tl's.
const M_FIN_AFTER_NULL = 1;
const M_QUORUM_2F = 2;
const M_NO_GAP_CHECK = 3;
const M_NO_PARENT_NOTAR = 4;
const M_NULL_AFTER_FIN = 5;
const M_FIN_ON_WEAK = 6;
const M_FINALIZED_F1 = 7;
const M_STALE_VOTE = 8;
const M_ANY_PROPOSER = 9;
const M_AMNESIA = 10;
// Stable-leader terms.
const M_NO_FIN_GATE = 11;
const M_COVER_BACK = 12;
// Skip policy.
const M_SKIP_LEADER_CERT = 13;
const M_SKIP_LATE_NULL = 14;
// Certification.
const M_FIN_UNCERT = 15;
const M_BUILD_UNCERT = 16;
// Epochs.
const M_EPOCH_NULL_REPLAY = 17;
const M_OLD_SCHEME = 18;
const M_EARLY_EPOCH = 19;
const N_MUTANTS = 19;

// Configuration (set by ext_config before proto_setup).
// x_term at most 64: every term of 8 or more views acts the same (views are
// at most VMAX + 1). x_bound at most 15: heights are at most VMAX.
@range(64) var x_term: u64;
@range(NE) var x_ne: u64;
var x_cf: u64;
@range(15) var x_bound: u64;

@range(VMAX) var nv: u64;
@range(3) var loff: u64;
var mutant: u64;
@range(MAXB) var nblocks: u64;
@range(63) var bw: u64;
@range(1) var b_epoch: [u64; MAXB];
@range(VMAX) var b_view: [u64; MAXB];
@range(MAXB - 1) var b_parent: [u64; MAXB];
var b_payload: [u64; MAXB];
@range(VMAX) var b_height: [u64; MAXB];
@range(MAXB - 1) var b_content: [u64; MAXB];
@range(MAXB - 1) var e_gen: [u64; NE];
@range(MAXB) var ev_first: [u64; 16];
@range(MAXB) var ev_end: [u64; 16];

@range(1) var s_ep: [u64; H];
@range(16) var s_view: [u64; H];
var s_egen: [u64; H];
var s_notar: [u64; 48];
var s_null: [u64; 48];
var s_fin: [u64; 48];

var kmode: u64;
var kself: u64;
var r_notar: [u8; 16500];
var r_null: [u8; 240];
var r_fin: [u8; 16500];

var hmark: [u64; 16];

fn ext_config(term: u64, ne: u64, cf: u64, bound: u64) -> u64 {
    // A configuration out of range halts (fail-stop), never clamps.
    if term <= 64 && ne <= NE && bound <= 15 {
        x_term = term;
        x_ne = ne;
        x_cf = cf;
        x_bound = bound;
    } else {
        rt_fatal(70);
    }
    return 0;
}

// Blocks always fit (MAXB is sized for the largest tree); the guard halts if
// not.
fn add_block(e: u64, v: u64, p: u64, pay: u64, h: u64, c: u64) -> u64 {
    let nb = nblocks;
    if nb < MAXB && e < NE && v <= VMAX && p < MAXB && h <= VMAX && c < MAXB {
        b_epoch[nb] = e;
        b_view[nb] = v;
        b_parent[nb] = p;
        b_payload[nb] = pay;
        b_height[nb] = h;
        b_content[nb] = c;
        nblocks = nb + 1;
    } else {
        rt_fatal(70);
    }
    return 0;
}

@pre(e < NE) fn build_epoch(e: u64) -> u64 {
    let g = nblocks;
    if g >= MAXB {
        rt_fatal(70);
        return 0;
    }
    e_gen[e] = g;
    add_block(e, 0, g, 0, 0, g);
    ev_first[e * VS] = g;
    ev_end[e * VS] = g + 1;
    let v = 1;
    let n = nv;
    while v <= n fuel VS {
        ev_first[e * VS + v] = nblocks;
        let lim = nblocks;
        let p = g;
        while p < lim fuel MAXB {
            if e == 0 && x_ne == 2 && b_height[p] == x_bound {
                add_block(e, v, p, b_payload[p], b_height[p], b_content[p]);
            } else {
                add_block(e, v, p, 0, b_height[p] + 1, nblocks);
                add_block(e, v, p, 1, b_height[p] + 1, nblocks);
            }
            p = p + 1;
        }
        ev_end[e * VS + v] = nblocks;
        v = v + 1;
    }
    return 0;
}

// Build the block trees. Returns 1 when the configuration does not fit the
// packed state (then nothing may run).
fn proto_setup(views: u64, leader_offset: u64, m: u64) -> u64 {
    if x_term == 0 {
        ext_config(1, 1, 0, 1);
    }
    if views > VMAX {
        // too many views for the block tables: halt
        rt_fatal(70);
        return 1;
    }
    nv = views;
    // only leader() reads loff, modulo 4
    loff = leader_offset % 4;
    mutant = m;
    nblocks = 0;
    let e = 0;
    let ne = x_ne;
    while e < ne fuel NE {
        build_epoch(e);
        e = e + 1;
    }
    let nb = nblocks;
    let w = 1;
    while w < 63 fuel 63 {
        if (1 << w) >= nb {
            break;
        }
        w = w + 1;
    }
    if w <= 63 {
        bw = w;
    }
    kmode = 0;
    if 4 + nv * (2 * bw + 1) > 64 || (x_ne == 2 && 1 + bw + nv * (2 * bw + 1) > 64) {
        return 1;
    }
    return 0;
}

// Views are 1..VS and x_term is set (the guard halts otherwise).
fn tstart(v: u64) -> u64 {
    let t = x_term;
    if t == 0 || v == 0 || v > VS {
        rt_fatal(70);
        return 1;
    }
    return ((v - 1) / t) * t + 1;
}

fn nts(v: u64) -> u64 {
    let t = x_term;
    if t == 0 || v == 0 || v > VS {
        rt_fatal(70);
        return 1;
    }
    return ((v - 1) / t + 1) * t + 1;
}

// Participant index of view v's leader, then its identity in epoch e.
fn leader(e: u64, v: u64) -> u64 {
    let t = x_term;
    if t == 0 || v == 0 || v > VS {
        rt_fatal(70);
        return 0;
    }
    let idx = ((v - 1) / t + 1 + loff) % 4;
    if e == 1 && idx == 3 {
        return 4;
    }
    return idx;
}

// Whether a vote signed by identity i counts in epoch e.
fn counts(e: u64, i: u64) -> u64 {
    if i < H {
        return 1;
    }
    if e == 0 {
        if i == 3 {
            return 1;
        }
        return 0;
    }
    if i == 4 || mutant == M_OLD_SCHEME {
        return 1;
    }
    return 0;
}

fn quorum() -> u64 {
    if mutant == M_QUORUM_2F {
        return 2;
    }
    return 3;
}

@pre(i < H && e < NE) fn sidx(i: u64, e: u64) -> u64 {
    return (i * NE + e) * VS;
}

// What the knower (everyone in kmode 0, kself in kmode 1) knows i voted.
fn k_notar(i: u64, b: u64) -> u64 {
    if i >= NI || b >= MAXB {
        return 0;
    }
    if kmode == 0 || i == kself {
        if i >= H {
            return 1;
        }
        if s_notar[(i * NE + b_epoch[b]) * VS + b_view[b]] == b {
            return 1;
        }
        return 0;
    }
    let ks = kself;
    if ks < H {
        return r_notar[(ks * NI + i) * MAXB + b];
    }
    return 0;
}

fn k_null(e: u64, i: u64, v: u64) -> u64 {
    if e >= NE || i >= NI || v >= VS {
        return 0;
    }
    if kmode == 0 || i == kself {
        if i >= H {
            return 1;
        }
        return s_null[(i * NE + e) * VS + v];
    }
    let ks = kself;
    if ks < H {
        return r_null[(ks * NI + i) * NE * VS + e * VS + v];
    }
    return 0;
}

fn k_fin(i: u64, b: u64) -> u64 {
    if i >= NI || b >= MAXB {
        return 0;
    }
    if kmode == 0 || i == kself {
        if i >= H {
            return 1;
        }
        if s_fin[(i * NE + b_epoch[b]) * VS + b_view[b]] == b {
            return 1;
        }
        return 0;
    }
    let ks = kself;
    if ks < H {
        return r_fin[(ks * NI + i) * MAXB + b];
    }
    return 0;
}

@pre(b < MAXB) fn is_gen(b: u64) -> u64 {
    if e_gen[b_epoch[b]] == b {
        return 1;
    }
    return 0;
}

@pre(b < MAXB) fn notar_votes(b: u64) -> u64 {
    let e = b_epoch[b];
    let c = 0;
    let i = 0;
    while i < NI fuel NI {
        if counts(e, i) == 1 {
            // k_notar is 0 or 1
            let k = k_notar(i, b);
            if k <= 1 && c < NI {
                c = c + k;
            }
        }
        i = i + 1;
    }
    return c;
}

@pre(b < MAXB) fn notarized(b: u64) -> u64 {
    if is_gen(b) == 1 {
        return 1;
    }
    if notar_votes(b) >= quorum() {
        return 1;
    }
    return 0;
}

@pre(e < NE && v < VS) fn nullified(e: u64, v: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < NI fuel NI {
        // c <= i < NI
        if c < NI {
            if counts(e, i) == 1 && k_null(e, i, v) == 1 {
                c = c + 1;
            } else if mutant == M_EPOCH_NULL_REPLAY && e == 1 && counts(0, i) == 1 && k_null(0, i, v) == 1 {
                c = c + 1;
            }
        }
        i = i + 1;
    }
    if c >= quorum() {
        return 1;
    }
    return 0;
}

@pre(b < MAXB) fn finalized(b: u64) -> u64 {
    if is_gen(b) == 1 {
        return 1;
    }
    let e = b_epoch[b];
    let c = 0;
    let i = 0;
    while i < NI fuel NI {
        if counts(e, i) == 1 {
            // k_fin is 0 or 1
            let k = k_fin(i, b);
            if k <= 1 && c < NI {
                c = c + k;
            }
        }
        i = i + 1;
    }
    let need = quorum();
    if mutant == M_FINALIZED_F1 {
        need = 2;
    }
    if c >= need {
        return 1;
    }
    return 0;
}

// Deterministic application verdict of certify (the same at every node).
@pre(b < MAXB) fn cert_ok(b: u64) -> u64 {
    if x_cf == 0 || is_gen(b) == 1 {
        return 1;
    }
    if b_payload[b] == 0 {
        return 1;
    }
    return 0;
}

// A parent a proposal may extend: finalized, or notarized and certified.
@pre(b < MAXB) fn certified(b: u64) -> u64 {
    if is_gen(b) == 1 {
        return 1;
    }
    if notarized(b) == 1 && (cert_ok(b) == 1 || mutant == M_BUILD_UNCERT) {
        return 1;
    }
    return finalized(b);
}

// View w of epoch e is covered by a nullification: one at a view u in
// [term_start(w), w] (a nullification covers the rest of its term).
@pre(e < NE && w <= VMAX) fn covered(e: u64, w: u64) -> u64 {
    let u = tstart(w);
    let n = nv;
    let hi = w;
    if mutant == M_COVER_BACK {
        let t = nts(w);
        if t > 0 {
            hi = t - 1;
        }
        if hi > n {
            hi = n;
        }
    }
    // hi <= nv
    while u <= hi && u <= n fuel VS {
        if nullified(e, u) == 1 {
            return 1;
        }
        if mutant == M_SKIP_LEADER_CERT && k_null(e, leader(e, u), u) == 1 {
            return 1;
        }
        u = u + 1;
    }
    return 0;
}

@pre(b < MAXB) fn proposed(b: u64) -> u64 {
    if mutant == M_ANY_PROPOSER {
        if notar_votes(b) > 0 {
            return 1;
        }
        return 0;
    }
    return k_notar(leader(b_epoch[b], b_view[b]), b);
}

// b may extend its parent: the parent is certified (or genesis); at a term
// start every view strictly between them is covered, elsewhere the parent
// is at view v-1.
// b may extend its parent: the parent is certified (or genesis); at a term
// start every view strictly between them is covered, elsewhere the parent
// is at view v-1.
@pre(b < MAXB) fn parent_ok(b: u64) -> u64 {
    let p = b_parent[b];
    let e = b_epoch[b];
    let v = b_view[b];
    if mutant != M_NO_PARENT_NOTAR && certified(p) == 0 {
        return 0;
    }
    if mutant == M_NO_GAP_CHECK {
        return 1;
    }
    if v != tstart(v) {
        if b_view[p] + 1 != v {
            return 0;
        }
        return 1;
    }
    let w = b_view[p] + 1;
    while w < v fuel VMAX {
        if covered(e, w) == 0 {
            return 0;
        }
        w = w + 1;
    }
    return 1;
}

@pre(e < NE && w < VS) fn view_certified(e: u64, w: u64) -> u64 {
    let b = ev_first[e * VS + w];
    let end = ev_end[e * VS + w];
    while b < end fuel MAXB {
        if certified(b) == 1 {
            return 1;
        }
        b = b + 1;
    }
    return 0;
}

@pre(e < NE && w < VS) fn view_finalized(e: u64, w: u64) -> u64 {
    let b = ev_first[e * VS + w];
    let end = ev_end[e * VS + w];
    while b < end fuel MAXB {
        if finalized(b) == 1 {
            return 1;
        }
        b = b + 1;
    }
    return 0;
}

// Highest view of epoch e with a finalization the knower has seen.
// Highest view of epoch e with a finalization the knower has seen.
@pre(e < NE) fn hfin(e: u64) -> u64 {
    let n = nv;
    let t = 0;
    while t < n fuel VS {
        let w = n - t;
        if view_finalized(e, w) == 1 {
            return w;
        }
        t = t + 1;
    }
    return 0;
}

// The finalize gate for node i voting finalize at view w of epoch e.
// The finalize gate for node i voting finalize at view w of epoch e.
@pre(i < H && e < NE && w <= VMAX) fn gate_ok(i: u64, e: u64, w: u64) -> u64 {
    if x_term == 1 || mutant == M_NO_FIN_GATE {
        return 1;
    }
    let s = (i * NE + e) * VS;
    let ts = tstart(w);
    let top = 0;
    // u = w - 1 down to tstart(w)
    let k = 1;
    while k <= w fuel VS {
        let u = w - k;
        if u < ts {
            break;
        }
        if s_null[s + u] == 1 {
            top = u;
            break;
        }
        k = k + 1;
    }
    if top == 0 {
        return 1;
    }
    let x = top;
    while x < w fuel VMAX {
        if view_finalized(e, x) == 1 {
            return 1;
        }
        x = x + 1;
    }
    return 0;
}

fn view_cap(w: u64) -> u64 {
    if w > nv + 1 {
        return nv + 1;
    }
    return w;
}

// Action ids: node * NK * nblocks + kind * nblocks + arg.
@pre(i < H && kind < NK && arg < MAXB) fn act_id(i: u64, kind: u64, arg: u64) -> u64 {
    return i * NK * nblocks + kind * nblocks + arg;
}

fn proto_n_actions() -> u64 {
    return H * NK * nblocks;
}

@pre(arg < MAXB) fn fin_ok(arg: u64) -> u64 {
    if notarized(arg) == 0 {
        return 0;
    }
    if cert_ok(arg) == 1 || mutant == M_FIN_UNCERT {
        return 1;
    }
    return 0;
}

@pre(i < H) fn node_enabled(i: u64, kind: u64, arg: u64) -> u64 {
    let e = s_ep[i];
    let v = s_view[i];
    let n = nv;
    let nb = nblocks;
    if kind == K_EPOCH {
        if x_ne < 2 || e != 0 || arg >= nb {
            return 0;
        }
        if b_epoch[arg] != 0 {
            return 0;
        }
        if is_gen(arg) == 1 || b_height[arg] != x_bound {
            return 0;
        }
        if mutant == M_EARLY_EPOCH {
            return notarized(arg);
        }
        return finalized(arg);
    }
    if v > n {
        return 0;
    }
    let s = (i * NE + e) * VS;
    if kind == K_NOTAR {
        if arg >= nb {
            return 0;
        }
        if b_epoch[arg] != e || is_gen(arg) == 1 {
            return 0;
        }
        let bv = b_view[arg];
        if bv != v && (mutant != M_STALE_VOTE || bv > v) {
            return 0;
        }
        if s_notar[s + bv] != 0 {
            return 0;
        }
        if i == leader(e, bv) {
            if b_payload[arg] != 0 {
                return 0;
            }
        } else if proposed(arg) == 0 {
            return 0;
        }
        return parent_ok(arg);
    }
    if kind == K_NULL {
        if arg == 0 || arg > v {
            return 0;
        }
        if s_null[s + arg] != 0 {
            return 0;
        }
        if arg != v && mutant != M_SKIP_LATE_NULL {
            return 0;
        }
        return 1;
    }
    if kind == K_FIN {
        if arg >= nb {
            return 0;
        }
        if b_epoch[arg] != e || is_gen(arg) == 1 {
            return 0;
        }
        let bv = b_view[arg];
        if bv > v {
            return 0;
        }
        if bv == v {
            if mutant == M_NULL_AFTER_FIN && s_fin[s + v] != 0 {
                return 0;
            }
            if mutant == M_FIN_ON_WEAK {
                if notar_votes(arg) >= 2 {
                    return 1;
                }
                return 0;
            }
            return fin_ok(arg);
        }
        if s_fin[s + bv] != 0 || s_null[s + bv] != 0 {
            return 0;
        }
        if bv <= hfin(e) || gate_ok(i, e, bv) == 0 {
            return 0;
        }
        return fin_ok(arg);
    }
    if kind == K_ADV {
        if arg == 0 || arg > n {
            return 0;
        }
        if view_cap(nts(arg)) <= v || nts(arg) <= v {
            return 0;
        }
        return nullified(e, arg);
    }
    if kind == K_JUMP {
        if arg <= v || arg > n {
            return 0;
        }
        return view_certified(e, arg);
    }
    return 0;
}

// Applies an action node_enabled allows (a vote's block exists, views are at
// most nv); the guards never fail then.
@pre(i < H) fn node_apply(i: u64, kind: u64, arg: u64) -> u64 {
    let e = s_ep[i];
    let v = s_view[i];
    let s = (i * NE + e) * VS;
    if kind == K_NOTAR {
        if arg < MAXB {
            s_notar[s + b_view[arg]] = arg;
        }
    } else if kind == K_NULL {
        if arg < VS {
            s_null[s + arg] = 1;
        }
    } else if kind == K_FIN {
        if arg < MAXB {
            let bv = b_view[arg];
            if (s_null[s + bv] == 0 || mutant == M_FIN_AFTER_NULL) && s_fin[s + bv] == 0 {
                if gate_ok(i, e, bv) == 1 {
                    s_fin[s + bv] = arg;
                }
            }
            if bv == v && mutant != M_NULL_AFTER_FIN && v < 16 {
                s_view[i] = v + 1;
            }
        }
    } else if kind == K_ADV {
        // view_cap(nts(arg))
        let t = nts(arg);
        let n = nv;
        if t <= n {
            s_view[i] = t;
        } else {
            s_view[i] = n + 1;
        }
    } else if kind == K_JUMP {
        if arg < 16 {
            s_view[i] = arg + 1;
        }
    } else if kind == K_EPOCH {
        s_ep[i] = 1;
        s_egen[i] = arg;
        s_view[i] = 1;
    }
    return 0;
}

fn proto_enabled(a: u64) -> u64 {
    let nb = nblocks;
    if nb == 0 {
        return 0;
    }
    let per = NK * nb;
    let r = a % per;
    let i = a / per;
    if i >= H {
        return 0;
    }
    return node_enabled(i, r / nb, r % nb);
}

fn proto_apply(a: u64) -> u64 {
    let nb = nblocks;
    if nb == 0 {
        return 0;
    }
    let per = NK * nb;
    let r = a % per;
    let i = a / per;
    if i >= H {
        return 0;
    }
    return node_apply(i, r / nb, r % nb);
}

@pre(i < H) fn node_reset(i: u64) -> u64 {
    s_view[i] = 1;
    s_ep[i] = 0;
    s_egen[i] = 0;
    let v = 0;
    let s = i * NE * VS;
    while v < 16 fuel 16 {
        s_notar[s + v] = 0;
        s_null[s + v] = 0;
        s_fin[s + v] = 0;
        v = v + 1;
    }
    return 0;
}

fn proto_reset() -> u64 {
    let i = 0;
    while i < H fuel H {
        node_reset(i);
        i = i + 1;
    }
    return 0;
}

// Two words per honest node: word 0 view (4 bits) and epoch 0's votes,
// word 1 epoch (1 bit), the epoch-1 genesis (bw bits) and epoch 1's votes;
// per view notar (bw bits), null (1 bit), fin (bw bits).
// A field's shift, saturating at 1024 (xp_or and xp_shr halt past 63: the
// layout does not fit a word, which proto_setup rules out).
fn xp_adv(sh: u64, k: u64) -> u64 {
    if sh < 1024 && k < 1024 {
        return sh + k;
    }
    return 1024;
}

fn xp_or(w: u64, x: u64, sh: u64) -> u64 {
    if sh <= 63 {
        return w | (x << sh);
    }
    rt_fatal(70);
    return w;
}

fn xp_shr(w: u64, sh: u64) -> u64 {
    if sh <= 63 {
        return w >> sh;
    }
    rt_fatal(70);
    return 0;
}

@pre(i < H && e < NE) fn pack_votes(i: u64, e: u64, w0: u64, sh0: u64) -> u64 {
    let b = bw;
    let n = nv;
    let w = w0;
    let sh = sh0;
    let s = (i * NE + e) * VS;
    let v = 1;
    while v <= n fuel VS {
        w = xp_or(w, s_notar[s + v], sh);
        sh = xp_adv(sh, b);
        w = xp_or(w, s_null[s + v], sh);
        sh = xp_adv(sh, 1);
        w = xp_or(w, s_fin[s + v], sh);
        sh = xp_adv(sh, b);
        v = v + 1;
    }
    return w;
}

@pre(i < H && e < NE) fn unpack_votes(i: u64, e: u64, w0: u64) -> u64 {
    let b = bw;
    let n = nv;
    let m = 0;
    let p = 1 << b;
    if p > 0 {
        m = p - 1;
    }
    let w = w0;
    let s = (i * NE + e) * VS;
    let v = 1;
    while v <= n fuel VS {
        s_notar[s + v] = w & m;
        w = w >> b;
        s_null[s + v] = w & 1;
        w = w >> 1;
        s_fin[s + v] = w & m;
        w = w >> b;
        v = v + 1;
    }
    return 0;
}

fn proto_pack(addr: u64) -> u64 {
    let i = 0;
    while i < H fuel H {
        mem_st64(addr, KW, i * 2, pack_votes(i, 0, s_view[i], 4));
        let w1 = 0;
        if x_ne == 2 {
            w1 = pack_votes(i, 1, s_ep[i] | (s_egen[i] << 1), 1 + bw);
        }
        mem_st64(addr, KW, i * 2 + 1, w1);
        i = i + 1;
    }
    return 0;
}

fn proto_unpack(addr: u64) -> u64 {
    let b = bw;
    let m = 0;
    let p = 1 << b;
    if p > 0 {
        m = p - 1;
    }
    let i = 0;
    while i < H fuel H {
        let w = mem_ld64(addr, KW, i * 2);
        s_view[i] = w & 15;
        unpack_votes(i, 0, w >> 4);
        let w1 = mem_ld64(addr, KW, i * 2 + 1);
        s_ep[i] = w1 & 1;
        s_egen[i] = (w1 >> 1) & m;
        if x_ne == 2 {
            unpack_votes(i, 1, xp_shr(w1, 1 + b));
        }
        i = i + 1;
    }
    return 0;
}

// Mark the finalized chains of epoch e by height (content + 1). Returns 1 on
// a fork, 2 on a finalized block that fails certification.
// Mark the finalized chains of epoch e by height (content + 1). Returns 1 on
// a fork, 2 on a finalized block that fails certification.
@pre(e < NE) fn check_epoch(e: u64) -> u64 {
    let h = 0;
    while h < 16 fuel 16 {
        hmark[h] = 0;
        h = h + 1;
    }
    let g = e_gen[e];
    let b = g + 1;
    let end = ev_end[e * VS + nv];
    while b < end fuel MAXB {
        if finalized(b) == 1 {
            let x = b;
            // a chain from a block to its epoch's genesis has at most VS blocks
            let d = 0;
            while d < 16 fuel 16 {
                if x == g || x >= MAXB {
                    break;
                }
                let hx = b_height[x];
                if hmark[hx] == 0 {
                    hmark[hx] = b_content[x] + 1;
                } else if hmark[hx] != b_content[x] + 1 {
                    return 1;
                }
                if cert_ok(x) == 0 {
                    return 2;
                }
                x = b_parent[x];
                d = d + 1;
            }
        }
        b = b + 1;
    }
    return 0;
}

@pre(e < NE) fn check_cover(e: u64) -> u64 {
    let x = 1;
    let n = nv;
    while x <= n fuel VS {
        if view_finalized(e, x) == 1 {
            let u = tstart(x);
            while u <= x fuel VS {
                if nullified(e, u) == 1 {
                    return 4;
                }
                u = u + 1;
            }
        }
        x = x + 1;
    }
    return 0;
}

// Safety. Returns 0 when every invariant holds, else the code (see header).
// Safety. Returns 0 when every invariant holds, else the code (see header).
fn proto_check() -> u64 {
    let c = check_epoch(0);
    if c != 0 {
        return c;
    }
    if x_ne == 2 {
        let fb = hmark[x_bound];
        let i = 0;
        while i < H fuel H {
            if s_ep[i] == 1 {
                let g = s_egen[i];
                // a node's epoch genesis is a block (g < nblocks)
                if g >= MAXB {
                    return 3;
                }
                if finalized(g) == 0 || fb != b_content[g] + 1 {
                    return 3;
                }
            }
            i = i + 1;
        }
        c = check_epoch(1);
        if c != 0 {
            return c;
        }
    }
    let e = 0;
    let ne = x_ne;
    while e < ne fuel NE {
        c = check_cover(e);
        if c != 0 {
            return c;
        }
        e = e + 1;
    }
    return 0;
}

@pre(b < MAXB) fn put_block(b: u64) -> u64 {
    put('b');
    put_num(b);
    put('(');
    put('e');
    put_num(b_epoch[b]);
    put(' ');
    put('v');
    put_num(b_view[b]);
    put(' ');
    put('p');
    put_num(b_parent[b]);
    put(' ');
    put_num(b_payload[b]);
    put(')');
    return 0;
}

@pre(arg < MAXB) fn put_act(i: u64, kind: u64, arg: u64) -> u64 {
    put('n');
    put_num(i);
    put(' ');
    if kind == K_NOTAR {
        put_word(0x657a697261746f6e);
        put(' ');
        put_block(arg);
    } else if kind == K_NULL {
        put_word(0x207966696c6c756e);
        put('v');
        put_num(arg);
    } else if kind == K_FIN {
        put_word(0x657a696c616e6966);
        put(' ');
        put_block(arg);
    } else if kind == K_ADV {
        put_word(0x2065636e61766461);
        put('v');
        put_num(view_cap(nts(arg)));
    } else if kind == K_JUMP {
        put_word(0x20706d756a);
        put('v');
        put_num(arg + 1);
    } else {
        put_word(0x2068636f7065);
        put_block(arg);
    }
    return 0;
}

fn proto_put_action(a: u64) -> u64 {
    let nb = nblocks;
    if nb == 0 {
        return 0;
    }
    let per = NK * nb;
    let r = a % per;
    return put_act(a / per, r / nb, r % nb);
}

@deterministic;
@kinds("outside the node: compares its K_, M_ kinds as numbers");
