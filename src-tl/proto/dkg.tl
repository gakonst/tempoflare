// Tempo's DKG and resharing (commonware ce8d1ad bls12381::dkg::feldman_desmedt
// as driven by tempo's crates/consensus/src/dkg/manager) as an I/O automaton
// for the explicit-state checker src-tl/proto/mc.tl. Abstract: no real crypto.
// A share is a version tag of the dealer's commitment; a log is (commitment,
// ack mask, reveal mask). The player set equals the dealer set (index i is
// both); in a reshare the dealers are the previous Output's players.
//
// Parameters (dk_setup, runtime): n <= 7 players/dealers, f byzantine (mask
// dk_byzm), t = n - f (commonware N3f1 quorum: degree t - 1, max_faults f).
//   required_commitments = max(dealers.quorum, previous.quorum) = t
//   max_reveals          = players.max_faults = f  (a log with more reveals
//                          has DealerResult::TooManyReveals: unusable)
//   reveal_threshold V1  = required_commitments - max_faults        = t - f
//   Output.revealed      = players revealed in >= reveal_threshold selected logs
// Selection (Logs::select): filter the on-chain logs that check (pub msg,
// <= max_reveals reveals, acks bound to (dealer, commitment)), then take the
// first required_commitments in dealer order.
//
// Commitments: honest dealers use commitment 0. A byzantine dealer may send
// each honest player a share of commitment 0 or 1 (equivocation) or 2; in a
// full DKG "2" is a bad share, in a reshare it is a commitment whose constant
// is not the dealer's previous public share (check_dealer_pub_msg rejects it,
// for players and for log verification alike).
// rcv[d*7+p]: 0 nothing, v = 1..3 a dealing of commitment v - 1.
// ackd[d*7+p]: bit c = p has signed an ack of (d, commitment c).
//
// Actions:
//   deliver d p    honest dealer d's dealing reaches honest p (or is lost)
//   bsend d p v    byzantine dealer d sends p a dealing of commitment v - 1
//   post d mask    honest d finalizes its log at mid-epoch with the acks of
//                  any subset of players that acked (acks may be lost; a
//                  byzantine player may ack or not); everyone outside the
//                  mask is revealed. dk_cmode 0: the log is on chain at once;
//                  dk_cmode 1: tempo puts a dealer's log in extra_data of a
//                  block that dealer proposes itself (application asks the
//                  DKG manager for its own finalized log), so it waits for:
//   lead d         d leads a finalized block carrying its log (on chain)
//   nlead d        d's block is notarized but its view nullified; the dealer
//                  keeps the log until it sees it finalized (mutant 14 drops)
//   bpost d c mask byzantine dealer's log on chain (byzantine proposers put
//                  their own log in whenever they lead, or never)
//   restart p      honest player p crashes and restarts: tempo persists each
//                  dealing (append_dealing) before returning the ack and
//                  replays them (create_player_for_round -> replay); the
//                  abstract state after replay equals the one before
//   close          epoch boundary: the outcome is computed from on-chain logs
//                  only, and every honest player finalizes from it.
// A byzantine proposer censors by never including honest logs: in cmode 1 an
// honest log reaches the chain only when its dealer leads, so close may come
// first; the round must then fail safely.
//
// Invariants (proto_check):
//   1 consistency: every honest player that finishes selects the on-chain
//     outcome's dealer set; none finish on failure
//   2 secrecy: for every selected honest dealer, adversary-known points of its
//     polynomial (byzantine players' plus revealed ones) number < t
//   3 completeness: every finished honest player holds, for every selected
//     dealer, a share valid for the posted commitment, or it is revealed
//   4 group key (reshare): a successful outcome interpolates >= previous
//     quorum commitments, each with the dealer's previous share as constant,
//     with Lagrange weights over exactly the selected dealers
//   5 journal: no honest player signs acks of two commitments of one dealer
//   6 revealed soundness: an honest player whose aggregate share the adversary
//     can compute (every selected contribution byzantine or revealed) is in
//     Output.revealed
//   7 asynchrony bound: the adversary computes at most f honest aggregate
//     shares, so with its own f it knows <= 2f < t shares of the new key
//   8 selection liveness: with >= t usable logs on chain the round succeeds
//   9 log retention: an honest dealer never loses its finalized log before it
//     is on chain (else censorship plus a nullified view loses it forever)
//
// dk_mutant selects a planted bug (0 = the protocol):
//   1 max_reveals + 1: a log with t - 1 acks counts as usable
//   2 honest dealers reveal every share, acked ones included
//   3 players select from their local ack view instead of the on-chain logs
//   4 threshold t = f + 1
//   5 acks are not bound to the commitment (equivocation reuses acks)
//   6 players ack shares without verifying them
//   7 reveal_threshold + 1 (Output.revealed misses computable players)
//   8 reshare: dealers deal a fresh secret (Info built without previous)
//   9 reshare: required_commitments = previous quorum - 1
//  10 reshare: interpolation weights over the first t previous players
//     instead of the selected dealers
//  11 reshare: check_dealer_pub_msg skips the constant check
//  12 restart does not replay the journaled dealings
//  13 select takes the first required logs, then filters usable ones
//  14 a dealer drops its log once it is notarized instead of finalized

const KW = 8;
const DK_NMAX = 7;
const DK_NN = 49;

var dk_mutant: u64;
var dk_byzm: u64;
@range(7) var dk_n: u64;
@range(7) var dk_f: u64;
@range(7) var dk_t: u64;
@range(128) var dk_m: u64;
var dk_reshare: u64;
var dk_cmode: u64;

@range(4096) var dk_o_bsend: u64;
@range(4096) var dk_o_post: u64;
@range(4096) var dk_o_bpost: u64;
@range(4096) var dk_o_lead: u64;
@range(4096) var dk_o_nlead: u64;
@range(4096) var dk_o_restart: u64;
@range(4096) var dk_o_close: u64;

var dk_rcv: [u64; 49];
var dk_ackd: [u64; 49];
// st: 0 no log, 1 finalized by its dealer but not on chain, 2 on chain,
// 3 dropped without reaching the chain (mutant 14)
var dk_st: [u64; 7];
var dk_com: [u64; 7];
var dk_amask: [u64; 7];
var dk_rmask: [u64; 7];
var dk_closed: u64;
var dk_out_ok: u64;
var dk_out_sel: u64;
var dk_fdone: [u64; 7];
var dk_fok: [u64; 7];
var dk_fsel: [u64; 7];

// Vacuity counters, bumped by proto_check on each new closed state.
var dk_cov_ok: u64;
var dk_cov_fail: u64;
var dk_cov_byzsel: u64;
var dk_cov_reveal: u64;
var dk_cov_revealed: u64;
var dk_cov_comp: u64;
var dk_cov_censored: u64;
var dk_cov_maxrev: u64;

var pk_w: u64;
@range(64) var pk_b: u64;
// trusted: packed-word cursor; the packed state is sized by KW words for the DK_NMAX bound, pk_put/pk_get step it once per word
@capacity(KW, trusted) var pk_i: u64;

fn dk_pop(x: u64) -> u64 {
    return (x & 1) + ((x >> 1) & 1) + ((x >> 2) & 1) + ((x >> 3) & 1)
        + ((x >> 4) & 1) + ((x >> 5) & 1) + ((x >> 6) & 1) + ((x >> 7) & 1);
}

// x + 1 for a counter (halts at the maximum, as the old overflow trap did).
fn dk_inc(x: u64) -> u64 {
    if x == 0xffffffffffffffff {
        rt_fatal(70);
        return x;
    }
    return x + 1;
}

@pre(i < 64) fn dk_is_byz(i: u64) -> u64 {
    return (dk_byzm >> i) & 1;
}

// dk_m - 1 (dk_m = 1 << dk_n).
fn dk_full() -> u64 {
    let n = dk_n;
    return (1 << n) - 1;
}

fn dk_honest_mask() -> u64 {
    return dk_full() & (dk_full() ^ dk_byzm);
}

fn dk_setup(mutant: u64, byzm: u64, n: u64, f: u64, reshare: u64, cmode: u64) -> u64 {
    // Valid configurations only: n <= DK_NMAX, f < n.
    if n > DK_NMAX {
        rt_fatal(70);
        return 0;
    }
    if f >= n {
        rt_fatal(70);
        return 0;
    }
    dk_mutant = mutant;
    dk_byzm = byzm;
    dk_n = n;
    dk_f = f;
    dk_t = n - f;
    dk_m = 1 << n;
    dk_reshare = reshare;
    dk_cmode = cmode;
    if mutant == 4 {
        dk_t = f + 1;
    }
    let m = 1 << n;
    let ob = n * n;
    let op = ob + n * n * 3;
    let obp = op + n * m;
    let ol = obp + n * 3 * m;
    dk_o_bsend = ob;
    dk_o_post = op;
    dk_o_bpost = obp;
    dk_o_lead = ol;
    dk_o_nlead = ol + n;
    dk_o_restart = ol + n + n;
    dk_o_close = ol + n + n + n;
    dk_cov_ok = 0;
    dk_cov_fail = 0;
    dk_cov_byzsel = 0;
    dk_cov_reveal = 0;
    dk_cov_revealed = 0;
    dk_cov_comp = 0;
    dk_cov_censored = 0;
    dk_cov_maxrev = 0;
    return 0;
}

fn proto_reset() -> u64 {
    let i = 0;
    while i < DK_NN fuel DK_NN {
        dk_rcv[i] = 0;
        dk_ackd[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < DK_NMAX fuel DK_NMAX {
        dk_st[i] = 0;
        dk_com[i] = 0;
        dk_amask[i] = 0;
        dk_rmask[i] = 0;
        dk_fdone[i] = 0;
        dk_fok[i] = 0;
        dk_fsel[i] = 0;
        i = i + 1;
    }
    dk_closed = 0;
    dk_out_ok = 0;
    dk_out_sel = 0;
    return 0;
}

// Bit packing: fields never straddle a word.
// a is proto_pack's KW-word buffer
@span(a, KW * 8) @pre(w <= 63) fn pk_put(a: u64, v: u64, w: u64) -> u64 {
    let b = pk_b;
    let e = b + w;
    if e > 64 {
        let i = pk_i;
        if i >= KW {
            rt_fatal(70);
            return 0;
        }
        mem_st64(a, KW, i, pk_w);
        pk_i = i + 1;
        pk_w = 0;
        b = 0;
        e = w;
    }
    if b >= 64 {
        rt_fatal(70);
        return 0;
    }
    pk_w = pk_w | (v << b);
    if e <= 64 {
        pk_b = e;
    }
    return 0;
}

// a is proto_unpack's KW-word buffer
@span(a, KW * 8) @pre(w <= 63) fn pk_get(a: u64, w: u64) -> u64 {
    let b = pk_b;
    let e = b + w;
    if e > 64 {
        let j = pk_i + 1;
        if j >= KW {
            rt_fatal(70);
            return 0;
        }
        pk_i = j;
        pk_w = mem_ld64(a, KW, j);
        b = 0;
        e = w;
    }
    if b >= 64 {
        rt_fatal(70);
        return 0;
    }
    let v = (pk_w >> b) & ((1 << w) - 1);
    if e <= 64 {
        pk_b = e;
    }
    return v;
}

@span(addr, KW * 8) fn proto_pack(addr: u64) -> u64 {
    pk_w = 0;
    pk_b = 0;
    pk_i = 0;
    let n = dk_n;
    let d = 0;
    while d < n fuel DK_NMAX {
        let p = 0;
        while p < n fuel DK_NMAX {
            pk_put(addr, dk_rcv[d * DK_NMAX + p] | (dk_ackd[d * DK_NMAX + p] << 2), 5);
            p = p + 1;
        }
        pk_put(addr, dk_st[d] | (dk_com[d] << 2), 4);
        pk_put(addr, dk_amask[d], n);
        pk_put(addr, dk_rmask[d], n);
        pk_put(addr, dk_fdone[d] | (dk_fok[d] << 1), 2);
        pk_put(addr, dk_fsel[d], n);
        d = d + 1;
    }
    pk_put(addr, dk_closed | (dk_out_ok << 1), 2);
    pk_put(addr, dk_out_sel, n);
    let i = pk_i;
    if i < KW {
        mem_st64(addr, KW, i, pk_w);
    }
    i = i + 1;
    while i < KW fuel KW {
        mem_st64(addr, KW, i, 0);
        i = i + 1;
    }
    return 0;
}

@span(addr, KW * 8) fn proto_unpack(addr: u64) -> u64 {
    pk_w = mem_ld64(addr, KW, 0);
    pk_b = 0;
    pk_i = 0;
    let n = dk_n;
    let d = 0;
    while d < n fuel DK_NMAX {
        let p = 0;
        while p < n fuel DK_NMAX {
            let x = pk_get(addr, 5);
            dk_rcv[d * DK_NMAX + p] = x & 3;
            dk_ackd[d * DK_NMAX + p] = x >> 2;
            p = p + 1;
        }
        let y = pk_get(addr, 4);
        dk_st[d] = y & 3;
        dk_com[d] = y >> 2;
        dk_amask[d] = pk_get(addr, n);
        dk_rmask[d] = pk_get(addr, n);
        let z = pk_get(addr, 2);
        dk_fdone[d] = z & 1;
        dk_fok[d] = z >> 1;
        dk_fsel[d] = pk_get(addr, n);
        d = d + 1;
    }
    let c = pk_get(addr, 2);
    dk_closed = c & 1;
    dk_out_ok = c >> 1;
    dk_out_sel = pk_get(addr, n);
    return 0;
}

fn proto_n_actions() -> u64 {
    return dk_o_close + 1;
}

// Does commitment c carry the right constant (always, in a full DKG)?
fn dk_const_ok(c: u64) -> u64 {
    if dk_reshare == 0 || c < 2 {
        return 1;
    }
    if dk_mutant == 8 || dk_mutant == 11 {
        return 1;
    }
    return 0;
}

// Does an honest player accept a dealing of commitment v - 1 and ack it?
fn dk_accepts(v: u64) -> u64 {
    if v == 1 || v == 2 {
        return 1;
    }
    if dk_reshare == 0 {
        if dk_mutant == 6 {
            return 1;
        }
        return 0;
    }
    return dk_const_ok(2);
}

// The commitment an honest dealer deals (2: wrong constant, mutant 8).
fn dk_hcom() -> u64 {
    if dk_reshare == 1 && dk_mutant == 8 {
        return 2;
    }
    return 0;
}

// May player p's ack of (d, c) appear in d's log?
@pre(d < 7 && p < 7) fn dk_ack_ok(d: u64, p: u64, c: u64) -> u64 {
    if dk_is_byz(p) == 1 {
        return 1;
    }
    let a = dk_ackd[d * DK_NMAX + p];
    if c >= 64 {
        rt_fatal(70);
        return 0;
    }
    if (a >> c) & 1 == 1 {
        return 1;
    }
    if dk_mutant == 5 && c < 2 && (a & 3) != 0 {
        return 1;
    }
    if dk_mutant == 6 && dk_reshare == 0 && (a & 4) != 0 {
        return 1;
    }
    return 0;
}

@pre(d < 7) fn dk_mask_ok(d: u64, c: u64, mask: u64) -> u64 {
    let n = dk_n;
    let p = 0;
    while p < n fuel DK_NMAX {
        if (mask >> p) & 1 == 1 {
            if dk_ack_ok(d, p, c) == 0 {
                return 0;
            }
        }
        p = p + 1;
    }
    return 1;
}

fn proto_enabled(a: u64) -> u64 {
    if dk_closed == 1 {
        return 0;
    }
    let n = dk_n;
    let m = dk_m;
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    if m == 0 {
        rt_fatal(70);
        return 0;
    }
    let ob = dk_o_bsend;
    let op = dk_o_post;
    let obp = dk_o_bpost;
    let ol = dk_o_lead;
    let onl = dk_o_nlead;
    let ors = dk_o_restart;
    let oc = dk_o_close;
    if a < ob {
        let d = a / n;
        let p = a % n;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        if dk_is_byz(d) == 1 || dk_is_byz(p) == 1 || dk_st[d] != 0 {
            return 0;
        }
        if dk_rcv[d * DK_NMAX + p] == 0 {
            return 1;
        }
        return 0;
    }
    if a < op {
        let k = (a - ob) / 3;
        let d = k / n;
        let p = k % n;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        if dk_is_byz(d) == 0 || dk_is_byz(p) == 1 || dk_st[d] != 0 {
            return 0;
        }
        if dk_rcv[d * DK_NMAX + p] == 0 {
            return 1;
        }
        return 0;
    }
    if a < obp {
        let d = (a - op) / m;
        let mask = (a - op) % m;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        if dk_is_byz(d) == 1 || dk_st[d] != 0 {
            return 0;
        }
        return dk_mask_ok(d, dk_hcom(), mask);
    }
    if a < ol {
        let k = (a - obp) / m;
        let mask = (a - obp) % m;
        let d = k / 3;
        let c = k % 3;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        if dk_is_byz(d) == 0 || dk_st[d] != 0 {
            return 0;
        }
        if c == 2 && dk_reshare == 0 {
            return 0;
        }
        return dk_mask_ok(d, c, mask);
    }
    if a < onl {
        let d = a - ol;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        if dk_st[d] == 1 {
            return 1;
        }
        return 0;
    }
    if a < ors {
        let d = a - onl;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        // A nullified view changes nothing unless the dealer drops its log.
        if dk_mutant == 14 && dk_st[d] == 1 {
            return 1;
        }
        return 0;
    }
    if a < oc {
        let d = a - ors;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        if dk_is_byz(d) == 1 {
            return 0;
        }
        return 1;
    }
    return 1;
}

// A posted log passes check_dealer_log: on chain, constant checked, at most
// max_reveals reveals (at least t acks).
@pre(d < 7) fn dk_usable(d: u64) -> u64 {
    if dk_st[d] != 2 {
        return 0;
    }
    if dk_const_ok(dk_com[d]) == 0 {
        return 0;
    }
    let t = dk_t;
    if t == 0 {
        rt_fatal(70);
        return 0;
    }
    let need = t;
    if dk_mutant == 1 {
        need = t - 1;
    }
    if dk_pop(dk_amask[d]) >= need {
        return 1;
    }
    return 0;
}

fn dk_required() -> u64 {
    let t = dk_t;
    if t == 0 {
        rt_fatal(70);
        return 0;
    }
    if dk_reshare == 1 && dk_mutant == 9 {
        return t - 1;
    }
    return t;
}

// Player p's share for each dealer in sel: 1 when every one is held valid
// for the posted commitment or revealed on chain.
@pre(p < 7) fn dk_shares_ok(p: u64, sel: u64) -> u64 {
    let n = dk_n;
    let d = 0;
    while d < n fuel DK_NMAX {
        if (sel >> d) & 1 == 1 {
            if dk_st[d] != 2 {
                return 0;
            }
            if (dk_rmask[d] >> p) & 1 == 0 {
                // dk_rcv is at most 3, so a dk_com of 3 or more never matches.
                let cm = dk_com[d];
                if cm >= 3 {
                    return 0;
                }
                if dk_rcv[d * DK_NMAX + p] != cm + 1 {
                    return 0;
                }
            }
        }
        d = d + 1;
    }
    return 1;
}

@pre(d < 7) fn dk_post(d: u64, c: u64, mask: u64, st: u64) -> u64 {
    let n = dk_n;
    dk_st[d] = st;
    dk_com[d] = c;
    dk_amask[d] = mask;
    dk_rmask[d] = dk_full() & (dk_full() ^ mask);
    if dk_mutant == 2 && dk_is_byz(d) == 0 {
        dk_rmask[d] = dk_full();
    }
    // Canonical form: once the log is fixed, a share outside its ack mask is
    // never read by a correct player (it uses the reveal), so forget it; and
    // no more acks of d are signed, so forget those too (code 5 was checked
    // on every state before this one).
    let p = 0;
    while p < n fuel DK_NMAX {
        if dk_mutant != 3 && (mask >> p) & 1 == 0 {
            dk_rcv[d * DK_NMAX + p] = 0;
        }
        dk_ackd[d * DK_NMAX + p] = 0;
        p = p + 1;
    }
    return 0;
}

@pre(d < 7 && p < 7 && v <= 3) fn dk_receive(d: u64, p: u64, v: u64) -> u64 {
    let i = d * DK_NMAX + p;
    dk_rcv[i] = v;
    if v == 0 {
        rt_fatal(70);
        return 0;
    }
    if dk_accepts(v) == 1 {
        dk_ackd[i] = dk_ackd[i] | (1 << (v - 1));
    }
    return 0;
}

fn dk_close() -> u64 {
    let n = dk_n;
    dk_closed = 1;
    let req = dk_required();
    let sel = 0;
    let k = 0;
    let bad = 0;
    let d = 0;
    while d < n fuel DK_NMAX {
        if dk_mutant == 13 {
            // Bug: take the first req on-chain logs, then demand all usable.
            if k < req && dk_st[d] == 2 {
                sel = sel | (1 << d);
                k = k + 1;
                if dk_usable(d) == 0 {
                    bad = 1;
                }
            }
        } else if k < req && dk_usable(d) == 1 {
            sel = sel | (1 << d);
            k = k + 1;
        }
        d = d + 1;
    }
    if k == req && bad == 0 {
        dk_out_ok = 1;
        dk_out_sel = sel;
    }
    let p = 0;
    while p < n fuel DK_NMAX {
        if dk_is_byz(p) == 0 {
            if dk_mutant == 3 {
                // Bug: select the first req dealers this player acked itself.
                let ls = 0;
                let ln = 0;
                let e = 0;
                while e < n fuel DK_NMAX {
                    let r = dk_rcv[e * DK_NMAX + p];
                    if ln < req && (r == 1 || r == 2) {
                        ls = ls | (1 << e);
                        ln = ln + 1;
                    }
                    e = e + 1;
                }
                if ln == req {
                    dk_fdone[p] = 1;
                    dk_fsel[p] = ls;
                    dk_fok[p] = dk_shares_ok(p, ls);
                }
            } else if dk_out_ok == 1 {
                dk_fdone[p] = 1;
                dk_fsel[p] = sel;
                dk_fok[p] = dk_shares_ok(p, sel);
            }
        }
        p = p + 1;
    }
    return 0;
}

@pre(p < 7) fn dk_restart(p: u64) -> u64 {
    let n = dk_n;
    // Volatile player state (the commonware Player's view) is lost ...
    let save = 0;
    let d = 0;
    while d < n fuel DK_NMAX {
        save = save | (dk_rcv[d * DK_NMAX + p] << (d * 2));
        dk_rcv[d * DK_NMAX + p] = 0;
        d = d + 1;
    }
    // ... and rebuilt by replaying the journaled dealings, each written
    // before its ack left (state::Storage::append_dealing).
    if dk_mutant != 12 {
        d = 0;
        while d < n fuel DK_NMAX {
            dk_rcv[d * DK_NMAX + p] = (save >> (d * 2)) & 3;
            d = d + 1;
        }
    }
    return 0;
}

fn proto_apply(a: u64) -> u64 {
    let n = dk_n;
    let m = dk_m;
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    if m == 0 {
        rt_fatal(70);
        return 0;
    }
    let ob = dk_o_bsend;
    let op = dk_o_post;
    let obp = dk_o_bpost;
    let ol = dk_o_lead;
    let onl = dk_o_nlead;
    let ors = dk_o_restart;
    let oc = dk_o_close;
    if a < ob {
        let d = a / n;
        let c = dk_hcom();
        if d >= n || c >= 3 {
            rt_fatal(70);
            return 0;
        }
        dk_receive(d, a % n, c + 1);
        return 0;
    }
    if a < op {
        let k = (a - ob) / 3;
        let d = k / n;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        dk_receive(d, k % n, (a - ob) % 3 + 1);
        return 0;
    }
    if a < obp {
        let st = 2;
        if dk_cmode == 1 {
            st = 1;
        }
        let d = (a - op) / m;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        dk_post(d, dk_hcom(), (a - op) % m, st);
        return 0;
    }
    if a < ol {
        let k = (a - obp) / m;
        let d = k / 3;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        dk_post(d, k % 3, (a - obp) % m, 2);
        return 0;
    }
    if a < onl {
        let d = a - ol;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        dk_st[d] = 2;
        return 0;
    }
    if a < ors {
        let d = a - onl;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        dk_st[d] = 3;
        return 0;
    }
    if a < oc {
        let d = a - ors;
        if d >= n {
            rt_fatal(70);
            return 0;
        }
        dk_restart(d);
        return 0;
    }
    dk_close();
    return 0;
}

// Revealed-share bookkeeping for the closed, successful outcome: code 6 or
// 7 on a violation, else 0. Updates the coverage counters.
fn dk_check_revealed(h: u64) -> u64 {
    let n = dk_n;
    let rq = dk_required();
    let f = dk_f;
    if f > rq {
        rt_fatal(70);
        return 0;
    }
    let thr = rq - f;
    if dk_mutant == 7 && thr < DK_NN {
        thr = thr + 1;
    }
    let nrev = 0;
    let ncomp = 0;
    let p = 0;
    while p < n fuel DK_NMAX {
        let cnt = 0;
        let comp = 1;
        let d = 0;
        while d < n fuel DK_NMAX {
            if (dk_out_sel >> d) & 1 == 1 {
                if (dk_rmask[d] >> p) & 1 == 1 {
                    if cnt < DK_NMAX {
                        cnt = cnt + 1;
                    }
                } else if dk_is_byz(d) == 0 {
                    comp = 0;
                }
            }
            d = d + 1;
        }
        if cnt >= thr && nrev < DK_NMAX {
            nrev = nrev + 1;
        }
        if (h >> p) & 1 == 1 && comp == 1 {
            if ncomp < DK_NMAX {
                ncomp = ncomp + 1;
            }
            if cnt < thr {
                return 6;
            }
        }
        p = p + 1;
    }
    if nrev > 0 {
        dk_cov_revealed = dk_inc(dk_cov_revealed);
    }
    if nrev > dk_cov_maxrev {
        dk_cov_maxrev = nrev;
    }
    if ncomp > 0 {
        dk_cov_comp = dk_inc(dk_cov_comp);
    }
    if ncomp > dk_f {
        return 7;
    }
    return 0;
}

fn proto_check() -> u64 {
    let h = dk_honest_mask();
    let nn = dk_n;
    let d = 0;
    let p = 0;
    // 5 and 9 hold on every state.
    while d < nn fuel DK_NMAX {
        if (h >> d) & 1 == 1 && dk_st[d] == 3 {
            return 9;
        }
        p = 0;
        while p < nn fuel DK_NMAX {
            if (h >> p) & 1 == 1 && dk_pop(dk_ackd[d * DK_NMAX + p]) > 1 {
                return 5;
            }
            p = p + 1;
        }
        d = d + 1;
    }
    if dk_closed == 0 {
        return 0;
    }
    let nus = 0;
    let cens = 0;
    d = 0;
    while d < nn fuel DK_NMAX {
        if dk_usable(d) == 1 && nus < DK_NMAX {
            nus = nus + 1;
        }
        if (h >> d) & 1 == 1 && dk_st[d] == 1 {
            cens = 1;
        }
        d = d + 1;
    }
    if cens == 1 {
        dk_cov_censored = dk_inc(dk_cov_censored);
    }
    if dk_out_ok == 0 {
        dk_cov_fail = dk_inc(dk_cov_fail);
    } else {
        dk_cov_ok = dk_inc(dk_cov_ok);
        if dk_out_sel & dk_byzm != 0 {
            dk_cov_byzsel = dk_inc(dk_cov_byzsel);
        }
        let rv = 0;
        d = 0;
        while d < nn fuel DK_NMAX {
            if (dk_out_sel >> d) & 1 == 1 && dk_rmask[d] & h != 0 {
                rv = 1;
            }
            d = d + 1;
        }
        if rv == 1 {
            dk_cov_reveal = dk_inc(dk_cov_reveal);
        }
    }
    p = 0;
    while p < nn fuel DK_NMAX {
        if (h >> p) & 1 == 1 && dk_fdone[p] == 1 {
            if dk_out_ok == 0 || dk_fsel[p] != dk_out_sel {
                return 1;
            }
        }
        p = p + 1;
    }
    if dk_out_ok == 0 {
        if nus >= dk_t {
            return 8;
        }
        return 0;
    }
    d = 0;
    while d < nn fuel DK_NMAX {
        if (h >> d) & 1 == 1 && (dk_out_sel >> d) & 1 == 1 {
            let known = (dk_rmask[d] & h) | dk_byzm;
            if dk_pop(known) >= dk_t {
                return 2;
            }
        }
        d = d + 1;
    }
    p = 0;
    while p < nn fuel DK_NMAX {
        if (h >> p) & 1 == 1 && dk_fdone[p] == 1 && dk_fok[p] == 0 {
            return 3;
        }
        p = p + 1;
    }
    if dk_reshare == 1 {
        // Lagrange weights the observer uses (Interpolator over the
        // previous players restricted to the selected dealers).
        let w = dk_out_sel;
        if dk_mutant == 10 {
            let rq = dk_required();
            if rq >= 64 {
                rt_fatal(70);
                return 0;
            }
            w = (1 << rq) - 1;
        }
        let n = dk_n;
        let f = dk_f;
        if f > n {
            rt_fatal(70);
            return 0;
        }
        let nf = n - f;
        if dk_pop(dk_out_sel) < nf || w != dk_out_sel {
            return 4;
        }
        d = 0;
        while d < nn fuel DK_NMAX {
            if (dk_out_sel >> d) & 1 == 1 && dk_com[d] == 2 {
                return 4;
            }
            d = d + 1;
        }
    }
    return dk_check_revealed(h);
}

fn proto_put_action(a: u64) -> u64 {
    let n = dk_n;
    let m = dk_m;
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    if m == 0 {
        rt_fatal(70);
        return 0;
    }
    let ob = dk_o_bsend;
    let op = dk_o_post;
    let obp = dk_o_bpost;
    let ol = dk_o_lead;
    let onl = dk_o_nlead;
    let ors = dk_o_restart;
    let oc = dk_o_close;
    if a < ob {
        put_word(0x20726576696c6564);
        put_num(a / n);
        put(' ');
        put_num(a % n);
        return 0;
    }
    if a < op {
        let k = (a - ob) / 3;
        put_word(0x20646e657362);
        put_num(k / n);
        put(' ');
        put_num(k % n);
        put(' ');
        put_num((a - ob) % 3 + 1);
        return 0;
    }
    if a < obp {
        put_word(0x2074736f70);
        put_num((a - op) / m);
        put(' ');
        put_num((a - op) % m);
        return 0;
    }
    if a < ol {
        let k = (a - obp) / m;
        put_word(0x2074736f7062);
        put_num(k / 3);
        put(' ');
        put_num(k % 3);
        put(' ');
        put_num((a - obp) % m);
        return 0;
    }
    if a < onl {
        put_word(0x206461656c);
        put_num(a - ol);
        return 0;
    }
    if a < ors {
        put_word(0x206461656c6e);
        put_num(a - onl);
        return 0;
    }
    if a < oc {
        put_word(0x2074726174736572);
        put_num(a - ors);
        return 0;
    }
    put_word(0x65736f6c63);
    put(' ');
    put_num(dk_out_ok);
    put(' ');
    put_num(dk_out_sel);
    return 0;
}

@deterministic;
