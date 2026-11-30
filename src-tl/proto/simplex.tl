// Simplex finalization as an I/O automaton (tl-proto, written in tl0).
//
// This is the voting core of commonware's simplex as Tempo runs it per epoch
// (crates/consensus/src/epoch/manager/actor.rs: simplex::Engine with the
// bls12381_threshold scheme, term length 1): votes notarize(c,v), nullify(v)
// and finalize(c,v), certificates of 2f+1 votes, the leader's notarize vote
// is its proposal, and a proposal's parent must be notarized with every
// skipped view nullified. n = 4, f = 1: nodes 0..2 are honest, node 3 is
// byzantine. Certify always succeeds; signatures are abstracted to sender
// identities (a vote names its sender and cannot be forged).
//
// Blocks are enumerated up front as a tree: block = (view, parent, payload)
// for every parent at an earlier view and payload 0 or 1 (honest leaders
// propose payload 0, a byzantine leader either), so two blocks at one height
// conflict exactly when their ids differ.
//
// Handlers are total and non-blocking: proto_enabled and proto_apply read
// and write only the node's own state, every loop is bounded by the block
// table, and nothing waits. What a node knows comes through k_notar, k_null
// and k_fin:
//   kmode 0 (model checker): the set of every vote ever sent, i.e. a network
//     that delivers any sent message at any time, in any order, any number of
//     times, or never. The byzantine node has sent every vote.
//   kmode 1 (DST): the votes node kself has received over the simulated
//     network, plus its own.
// Enabling conditions only grow with knowledge, so every behaviour of a real
// node (which knows a subset of what was sent) is a behaviour of kmode 0.
//
// Persisted votes and the sent set. s_notar, s_null and s_fin are a node's
// journal: commonware's voter journals a vote before broadcasting it, so what
// the node itself remembers having voted after a restart is exactly this.
// The sent set (what kmode 0 knows) is the journal plus one ghost slot
// (x_node, x_view, x_notar, x_null, x_fin) holding votes that were sent and
// then dropped from a node's journal. Only mutants drop journal entries; an
// action that would drop a second time while the ghost is occupied is
// disabled (a bound, like the view bound), so the protocol never fills it.
//
// Crash/restart (K_CRASH, at most crash_max per run, honest nodes only):
// received messages are lost (nothing to do in kmode 0, where knowledge is
// global), the journal is replayed and the node re-enters the latest view
// its journal shows (restored_view). M_AMNESIA drops the crashed node's
// votes for its current view from the journal first, as if the journal write
// had not been synced before the broadcast; the restarted node may then vote
// again, differently, in a view where its first votes are already out.
//
// Mutants that are safety-equivalent (proof). Simplex safety (a finalized
// block b at view v is an ancestor of every block notarized at a later view)
// follows from four facts about honest votes only:
//   F1 an honest node notarizes at most one block per view;
//   F2 an honest node does not both nullify and finalize one view;
//   F3 an honest notarize for c holds only if c's parent is notarized and
//      every view between them is nullified (parent_ok over true facts);
//   F4 an honest finalize for c holds only if c is notarized.
// notarized(c) also holds at 2f+1 finalize votes for c (commonware's voter
// treats a finalization as a notarization): those include f+1 honest
// finalizes, and the first of them, by F4, followed 2f+1 notarize votes for
// c, so the inference adds no notarization the votes did not already make.
// Proof sketch: 2f+1 finalizes for b at v and 2f+1 nullifies for v share an
// honest node (2(2f+1) - (3f+1) = f+1 > f), contradicting F2, so v is never
// nullified. A second block b' at v notarized needs f+1 honest notarizes
// besides those f+1 honest for b, contradicting F1 (n = 3f+1). By induction on
// the view of a notarized block c above v: some honest node notarized c, so
// by F3 c's parent p is notarized and the views between are nullified; p
// below v would put v among them (impossible), p at v is b, and p above v
// extends b by induction.
//   M_ANY_PROPOSER (a node notarizes any block someone notarized, not only
//   the leader's proposal) changes none of F1..F4: who proposed a block is a
//   validity/liveness property, not part of the proof. It is
//   safety-equivalent, so the drivers expect N_MUTANTS - 1 caught.
//   M_STALE_VOTE in its weak form (notarize a block of an earlier view the
//   node already left, deduplicated per that view) is equivalent the same
//   way: the time of a vote appears nowhere in F1..F4. The mutant checked
//   here is the strong form, a real bug: the duplicate-vote check reads the
//   node's current view instead of the vote's view, so a node that moved on
//   can notarize a second block in an old view (breaks F1).

const N = 4;
const H = 3;
const BYZ = 3;
const VMAX = 6;
const VS = 8;
const MAXB = 1100;
const KW = 4;
const NK = 6;

const K_NOTAR = 0;
const K_NULL = 1;
const K_FIN = 2;
const K_ADV = 3;
const K_JUMP = 4;
const K_CRASH = 5;

// Planted protocol bugs (mutant = 0 is the protocol).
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
const N_MUTANTS = 10;
// Mutants the drivers must catch: all but M_ANY_PROPOSER (see the proof).
const N_EXPECT = 9;
// Liveness-only planted bug, outside the safety mutants 1..N_MUTANTS (the
// model checker's safety search treats it as the protocol): an honest leader
// never proposes (proto/dst.tl pick). Safety holds; progress does not, and
// the DST's progress check (drivers/proto_dst.tl) must catch it.
const M_LEADER_SILENT = 11;

@range(VMAX) var nv: u64;
@range(N - 1) var loff: u64;
var mutant: u64;
@range(MAXB) var nblocks: u64;
@range(63) var bw: u64;
@range(VMAX) var b_view: [u64; MAXB];
@range(MAXB - 1) var b_parent: [u64; MAXB];
@range(1) var b_payload: [u64; MAXB];
@range(VMAX) var b_height: [u64; MAXB];
@range(MAXB) var v_first: [u64; VS];
@range(MAXB) var v_end: [u64; VS];

var s_view: [u64; N];
var s_notar: [u64; 32];
@range(1) var s_null: [u64; 32];
var s_fin: [u64; 32];

// Crash budget and the ghost slot of dropped-but-sent votes (see above).
var crash_max: u64;
var n_crash: u64;
var x_node: u64;
var x_view: u64;
var x_notar: u64;
var x_null: u64;
var x_fin: u64;

var kmode: u64;
var kself: u64;
@range(1) var r_notar: [u8; 17600];
@range(1) var r_null: [u8; 128];
@range(1) var r_fin: [u8; 17600];

var mark: [u64; MAXB];
var hmark: [u64; MAXB];

// Build the block tree for views 1..views and the packing width.
@pre(views <= VMAX && leader_offset < N) fn proto_setup(views: u64, leader_offset: u64, m: u64) -> u64 {
    nv = views;
    loff = leader_offset;
    mutant = m;
    b_view[0] = 0;
    b_parent[0] = 0;
    b_payload[0] = 0;
    b_height[0] = 0;
    v_first[0] = 0;
    v_end[0] = 1;
    nblocks = 1;
    let v = 1;
    let n = nv;
    while v <= n fuel VS {
        v_first[v] = nblocks;
        let lim = nblocks;
        let p = 0;
        while p < lim fuel MAXB {
            let pay = 0;
            while pay < 2 fuel 2 {
                // a parent is at an earlier view, so its height is below v
                let nb = nblocks;
                let hp = b_height[p];
                if nb < MAXB && hp < v {
                    b_view[nb] = v;
                    b_parent[nb] = p;
                    b_payload[nb] = pay;
                    b_height[nb] = hp + 1;
                    nblocks = nb + 1;
                }
                pay = pay + 1;
            }
            p = p + 1;
        }
        v_end[v] = nblocks;
        v = v + 1;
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
    crash_max = 1;
    return 0;
}

@pre(v <= VMAX) fn leader(v: u64) -> u64 {
    return (v + loff) % N;
}

fn quorum() -> u64 {
    if mutant == M_QUORUM_2F {
        return 2;
    }
    return 3;
}

// What the knower (everyone in kmode 0, kself in kmode 1) knows node i voted.
@pre(i < N && b < MAXB) fn k_notar(i: u64, b: u64) -> u64 {
    if kmode == 0 || i == kself {
        if kmode == 0 && i == BYZ {
            return 1;
        }
        if s_notar[i * VS + b_view[b]] == b {
            return 1;
        }
        if kmode == 0 && x_node == i + 1 && x_view == b_view[b] && x_notar == b {
            return 1;
        }
        return 0;
    }
    let ks = kself;
    if ks < N {
        return r_notar[(ks * N + i) * MAXB + b];
    }
    return 0;
}

@pre(i < N && v <= VMAX) fn k_null(i: u64, v: u64) -> u64 {
    if kmode == 0 || i == kself {
        if kmode == 0 && i == BYZ {
            return 1;
        }
        if kmode == 0 && x_node == i + 1 && x_view == v && x_null == 1 {
            return 1;
        }
        return s_null[i * VS + v];
    }
    let ks = kself;
    if ks < N {
        return r_null[(ks * N + i) * VS + v];
    }
    return 0;
}

@pre(i < N && b < MAXB) fn k_fin(i: u64, b: u64) -> u64 {
    if kmode == 0 || i == kself {
        if kmode == 0 && i == BYZ {
            return 1;
        }
        if s_fin[i * VS + b_view[b]] == b {
            return 1;
        }
        if kmode == 0 && x_node == i + 1 && x_view == b_view[b] && x_fin == b {
            return 1;
        }
        return 0;
    }
    let ks = kself;
    if ks < N {
        return r_fin[(ks * N + i) * MAXB + b];
    }
    return 0;
}

@pre(b < MAXB) fn notar_votes(b: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < N fuel N {
        // k_notar is 0 or 1
        if k_notar(i, b) != 0 && c < N {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}

@pre(b < MAXB) fn fin_votes(b: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < N fuel N {
        // k_fin is 0 or 1
        if k_fin(i, b) != 0 && c < N {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}

// Notarized: 2f+1 notarize votes, or 2f+1 finalize votes (finalized implies
// notarized, as commonware's voter reads a finalization: 2f+1 finalizers
// include f+1 honest ones, each of which saw b notarized, F4).
@pre(b < MAXB) fn notarized(b: u64) -> u64 {
    if b == 0 {
        return 1;
    }
    let q = quorum();
    if notar_votes(b) >= q {
        return 1;
    }
    if fin_votes(b) >= q {
        return 1;
    }
    return 0;
}

@pre(v <= VMAX) fn nullified(v: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < N fuel N {
        // k_null is 0 or 1
        if k_null(i, v) != 0 && c < N {
            c = c + 1;
        }
        i = i + 1;
    }
    if c >= quorum() {
        return 1;
    }
    return 0;
}

@pre(b < MAXB) fn finalized(b: u64) -> u64 {
    if b == 0 {
        return 1;
    }
    let c = fin_votes(b);
    let need = quorum();
    if mutant == M_FINALIZED_F1 {
        need = 2;
    }
    if c >= need {
        return 1;
    }
    return 0;
}

// b was proposed: its view's leader voted notarize for it.
@pre(b < MAXB) fn proposed(b: u64) -> u64 {
    if mutant == M_ANY_PROPOSER {
        if notar_votes(b) > 0 {
            return 1;
        }
        return 0;
    }
    let l = leader(b_view[b]);
    if l < N {
        return k_notar(l, b);
    }
    return 0;
}

// b may extend its parent: the parent is notarized (or genesis) and every
// view strictly between them is nullified.
@pre(b < MAXB) fn parent_ok(b: u64) -> u64 {
    let p = b_parent[b];
    if mutant != M_NO_PARENT_NOTAR && notarized(p) == 0 {
        return 0;
    }
    if mutant != M_NO_GAP_CHECK {
        let w = b_view[p] + 1;
        let e = b_view[b];
        while w < e fuel VMAX {
            if nullified(w) == 0 {
                return 0;
            }
            w = w + 1;
        }
    }
    return 1;
}

@pre(w < VS) fn view_notarized(w: u64) -> u64 {
    let b = v_first[w];
    let e = v_end[w];
    while b < e fuel MAXB {
        if notarized(b) == 1 {
            return 1;
        }
        b = b + 1;
    }
    return 0;
}

// Drop node i's journal entries for view v into the ghost slot: all three
// votes (all == 1) or only the notarize. Returns 0 when the ghost is taken
// (the caller's action is then disabled), 1 otherwise.
@pre(i < N) fn can_forget(i: u64, v: u64, all: u64) -> u64 {
    let n = nv;
    if x_node == 0 || v > n {
        return 1;
    }
    if s_notar[i * VS + v] != 0 {
        return 0;
    }
    if all == 1 && (s_null[i * VS + v] != 0 || s_fin[i * VS + v] != 0) {
        return 0;
    }
    return 1;
}

@pre(i < N) fn forget(i: u64, v: u64, all: u64) -> u64 {
    let n = nv;
    if v > n {
        return 0;
    }
    let a = s_notar[i * VS + v];
    let b = 0;
    let c = 0;
    if all == 1 {
        b = s_null[i * VS + v];
        c = s_fin[i * VS + v];
    }
    if a == 0 && b == 0 && c == 0 {
        return 0;
    }
    x_node = i + 1;
    x_view = v;
    x_notar = a;
    x_null = b;
    x_fin = c;
    s_notar[i * VS + v] = 0;
    if all == 1 {
        s_null[i * VS + v] = 0;
        s_fin[i * VS + v] = 0;
    }
    return 0;
}

// The view a restarted node re-enters from its journal: the latest view it
// voted in, or the one after it when it finalized there.
@pre(i < N) fn restored_view(i: u64) -> u64 {
    let r = 1;
    let w = 1;
    let n = nv;
    while w <= n fuel VS {
        let c = 0;
        if s_notar[i * VS + w] != 0 || s_null[i * VS + w] != 0 {
            c = w;
        }
        if s_fin[i * VS + w] != 0 {
            c = w + 1;
        }
        if c > r {
            r = c;
        }
        w = w + 1;
    }
    return r;
}

// Action ids: node * NK * nblocks + kind * nblocks + arg.
@pre(i < N && kind < NK && arg < MAXB) fn act_id(i: u64, kind: u64, arg: u64) -> u64 {
    return i * NK * nblocks + kind * nblocks + arg;
}

fn proto_n_actions() -> u64 {
    return H * NK * nblocks;
}

@pre(i < N) fn node_enabled(i: u64, kind: u64, arg: u64) -> u64 {
    let v = s_view[i];
    let n = nv;
    let nb = nblocks;
    if kind == K_CRASH {
        if arg != 0 || n_crash >= crash_max {
            return 0;
        }
        if mutant == M_AMNESIA {
            return can_forget(i, v, 1);
        }
        return 1;
    }
    if v > n {
        return 0;
    }
    if kind == K_NOTAR {
        if arg == 0 || arg >= nb {
            return 0;
        }
        let bv = b_view[arg];
        if bv != v && (mutant != M_STALE_VOTE || bv > v) {
            return 0;
        }
        // Duplicate-vote check: the vote's view; M_STALE_VOTE reads the
        // node's current view instead (overwriting the old view's entry).
        if mutant == M_STALE_VOTE {
            if s_notar[i * VS + v] != 0 {
                return 0;
            }
            let old = s_notar[i * VS + bv];
            if old == arg || (old != 0 && can_forget(i, bv, 0) == 0) {
                return 0;
            }
        } else if s_notar[i * VS + bv] != 0 {
            return 0;
        }
        if i == leader(bv) {
            if b_payload[arg] != 0 {
                return 0;
            }
        } else if proposed(arg) == 0 {
            return 0;
        }
        return parent_ok(arg);
    }
    if kind == K_NULL {
        if arg != v || s_null[i * VS + v] != 0 {
            return 0;
        }
        return 1;
    }
    if kind == K_FIN {
        if arg == 0 || arg >= nb || b_view[arg] != v {
            return 0;
        }
        if mutant == M_NULL_AFTER_FIN && s_fin[i * VS + v] != 0 {
            return 0;
        }
        if mutant == M_FIN_ON_WEAK {
            if notar_votes(arg) >= 2 {
                return 1;
            }
            return 0;
        }
        return notarized(arg);
    }
    if kind == K_ADV {
        if arg != 0 {
            return 0;
        }
        return nullified(v);
    }
    if kind == K_JUMP {
        if arg <= v || arg > n {
            return 0;
        }
        if nullified(arg) == 1 {
            return 1;
        }
        return view_notarized(arg);
    }
    return 0;
}

// Applies an action node_enabled allows (so arg < nblocks for a vote and
// the node's view is at most nv but for K_CRASH); the guards never fail then.
@pre(i < N) fn node_apply(i: u64, kind: u64, arg: u64) -> u64 {
    let v = s_view[i];
    let n = nv;
    if kind == K_NOTAR {
        if arg < MAXB {
            let bv = b_view[arg];
            if s_notar[i * VS + bv] != 0 {
                forget(i, bv, 0);
            }
            s_notar[i * VS + bv] = arg;
        }
    } else if kind == K_CRASH {
        let nc = n_crash;
        if nc < 4294967296 {
            n_crash = nc + 1;
        }
        if mutant == M_AMNESIA {
            forget(i, v, 1);
        }
        s_view[i] = restored_view(i);
    } else if kind == K_NULL {
        if v <= n {
            s_null[i * VS + v] = 1;
        }
    } else if kind == K_FIN {
        if v <= n {
            if s_null[i * VS + v] == 0 || mutant == M_FIN_AFTER_NULL {
                s_fin[i * VS + v] = arg;
            }
            if mutant != M_NULL_AFTER_FIN {
                s_view[i] = v + 1;
            }
        }
    } else if kind == K_ADV {
        if v <= n {
            s_view[i] = v + 1;
        }
    } else if kind == K_JUMP {
        if arg <= n {
            s_view[i] = arg + 1;
        }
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
    if i >= N {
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
    if i >= N {
        return 0;
    }
    return node_apply(i, r / nb, r % nb);
}

@pre(i < N) fn node_reset(i: u64) -> u64 {
    s_view[i] = 1;
    let v = 0;
    while v < VS fuel VS {
        s_notar[i * VS + v] = 0;
        s_null[i * VS + v] = 0;
        s_fin[i * VS + v] = 0;
        v = v + 1;
    }
    return 0;
}

fn proto_reset() -> u64 {
    n_crash = 0;
    x_node = 0;
    x_view = 0;
    x_notar = 0;
    x_null = 0;
    x_fin = 0;
    let i = 0;
    while i < N fuel N {
        node_reset(i);
        i = i + 1;
    }
    return 0;
}

// One word per honest node: view (4 bits), then per view notar (bw bits),
// null (1 bit), fin (bw bits). nv <= 4 keeps it within 64 bits. Word H:
// n_crash (2 bits), x_node (2), x_view (4), x_notar (bw), x_null (1),
// x_fin (bw).
// A field's shift, saturating at 1024 (pk_or and pk_shr halt past 63: the
// layout does not fit a word).
fn pk_adv(sh: u64, k: u64) -> u64 {
    if sh < 1024 && k < 1024 {
        return sh + k;
    }
    return 1024;
}

fn pk_or(w: u64, x: u64, sh: u64) -> u64 {
    if sh <= 63 {
        return w | (x << sh);
    }
    rt_fatal(70);
    return w;
}

fn pk_shr(w: u64, sh: u64) -> u64 {
    if sh <= 63 {
        return w >> sh;
    }
    rt_fatal(70);
    return 0;
}

fn proto_pack(addr: u64) -> u64 {
    let b = bw;
    let n = nv;
    let i = 0;
    while i < H fuel H {
        let w = s_view[i];
        let sh = 4;
        let v = 1;
        while v <= n fuel VS {
            w = pk_or(w, s_notar[i * VS + v], sh);
            sh = pk_adv(sh, b);
            w = pk_or(w, s_null[i * VS + v], sh);
            sh = pk_adv(sh, 1);
            w = pk_or(w, s_fin[i * VS + v], sh);
            sh = pk_adv(sh, b);
            v = v + 1;
        }
        mem_st64(addr, KW, i, w);
        i = i + 1;
    }
    let x = n_crash | (x_node << 2) | (x_view << 4) | (x_notar << 8);
    x = pk_or(x, x_null, 8 + b);
    x = pk_or(x, x_fin, 9 + b);
    mem_st64(addr, KW, H, x);
    return 0;
}

fn proto_unpack(addr: u64) -> u64 {
    let b = bw;
    let n = nv;
    let m = wsub(1 << b, 1);
    let i = 0;
    while i < H fuel H {
        let w = mem_ld64(addr, KW, i);
        s_view[i] = w & 15;
        w = w >> 4;
        let v = 1;
        while v <= n fuel VS {
            s_notar[i * VS + v] = w & m;
            w = w >> b;
            s_null[i * VS + v] = w & 1;
            w = w >> 1;
            s_fin[i * VS + v] = w & m;
            w = w >> b;
            v = v + 1;
        }
        i = i + 1;
    }
    let x = mem_ld64(addr, KW, H);
    n_crash = x & 3;
    x_node = (x >> 2) & 3;
    x_view = (x >> 4) & 15;
    x_notar = (x >> 8) & m;
    x_null = pk_shr(x, 8 + b) & 1;
    x_fin = pk_shr(x, 9 + b) & m;
    return 0;
}

// Safety: the finalized blocks and their ancestors form one chain, so no two
// different blocks are finalized at one height. Returns 1 on a violation.
fn proto_check() -> u64 {
    let h = 0;
    while h < MAXB fuel MAXB {
        hmark[h] = 0;
        h = h + 1;
    }
    let b = 1;
    let nb = nblocks;
    while b < nb fuel MAXB {
        if finalized(b) == 1 {
            let x = b;
            // a chain from a block to genesis has at most VMAX blocks
            let d = 0;
            while d < VS fuel VS {
                if x == 0 || x >= MAXB {
                    break;
                }
                let hx = b_height[x];
                if hmark[hx] == 0 {
                    hmark[hx] = x + 1;
                } else if hmark[hx] != x + 1 {
                    return 1;
                }
                x = b_parent[x];
                d = d + 1;
            }
        }
        b = b + 1;
    }
    return 0;
}

@pre(b < MAXB) fn put_block(b: u64) -> u64 {
    put('b');
    put_num(b);
    put('(');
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
        put_word(0x65636e61766461);
    } else if kind == K_CRASH {
        put_word(0x6873617263);
    } else {
        put_word(0x20706d756a);
        put('v');
        put_num(arg + 1);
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
