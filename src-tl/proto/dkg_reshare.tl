// DKG resharing (commonware ce8d1ad bls12381::dkg::feldman_desmedt with a
// previous Output, Reveal::V1, as tempo's crates/consensus/src/dkg/manager
// drives it when is_full_dkg is false) as an I/O automaton for
// src-tl/proto/mc.tl. Abstract: no real crypto.
//
// Setting (runtime parameters, rs_setup): the previous Output shared the
// group secret among no <= 7 old players with fo faults (quorum qo = no - fo).
// The dealers are the old players; the players are a new set of nn <= 7 with
// fn faults (t = nn - fn: degree t - 1). Byzantine dealers: mask rs_byzd over
// the old set; byzantine new players: mask rs_byzp (pooled adversary). Each
// dealer deals a polynomial whose constant is its OLD share;
// check_dealer_pub_msg rejects a commitment whose constant is not the
// dealer's previous public share. Observers interpolate the selected
// commitments with Lagrange weights over the previous players, so the group
// public key is unchanged iff >= qo valid commitments are used.
//
//   required_commitments = max(dealers.quorum, previous.quorum)   = qo
//   max_reveals          = players.max_faults                     = fn
//                          (a log with more: TooManyReveals, no results)
//   reveal_threshold V1  = required_commitments - previous.players.max_faults
//                                                                 = qo - fo
//   Output.revealed      = new players with >= reveal_threshold reveals
//                          across the selected logs
//
// Commitments: honest dealers use commitment 0. A byzantine dealer posts
// commitment 0 or 1 (both with the right constant: equivocation on the other
// coefficients) or 2 (wrong constant). rcv[d*7+p] = c + 1: p holds a share
// of d's commitment c; 0 none.
//
// Old index i and new index i are the same validator: an honest dealer's own
// player always holds its share and acks it (local, never lost).
// Actions: deliver d p (honest d -> honest p, may be lost), bsend d p v
// (byzantine dealer d sends p a share of commitment v - 1), post d mask
// (honest log with acks of any subset of players that acked, since acks may
// be lost; everyone outside the mask is revealed), bpost d c mask, close
// (the outcome from the finalized logs; every honest player finalizes).
//
// Invariants (proto_check):
//   1 consistency: every finishing honest player selects the on-chain set
//   2 old-share secrecy: for every selected honest dealer whose old share was
//     secret, the points of its polynomial the adversary knows are < t; with
//     a carried-forward failed round before (rs_carry), the two rounds'
//     polynomials share the constant: known points k1 + k2 < 2t - 1
//   3 completeness: a finished honest player holds or sees revealed a valid
//     share for every selected dealer
//   4 group key: a successful outcome interpolates >= qo commitments, all
//     with the dealer's old share as constant, with weights over exactly the
//     selected dealers
//   5 revealed soundness: every honest new player whose aggregate share the
//     adversary computes from byzantine dealings and reveals is in
//     Output.revealed (rs_no5 disables 5 and 8)
//   6 asynchrony bound: the adversary knows at most 2fn aggregate shares
//     (byzantine players' included, and every leak of code 8), never t
//   7 |Output.revealed| <= fn: a reported metric (cov over), never a
//     violation. The protocol exceeds it at nn=7 fn=2 (up to 3 revealed).
//     Flag 8 is kept for old command lines and changes nothing.
//   9 strengthened revealed' (rs_revealed2: counts a previously-revealed
//     dealer's exposed polynomial as a reveal) covers every computable
//     honest aggregate share, leaks included
//   8 (violation only with rs_leakchk; else counted as cov leak)
//     previously-revealed dealer leak: an honest dealer whose OLD share is in
//     the previous Output.revealed has a public constant; constant +
//     byzantine sub-shares + its allowed reveals can reach t points and
//     expose every sub-share it dealt, so a new player's aggregate share may
//     be computable while Output.revealed does not list it.
//
// rs_prevrev: mask of honest dealers whose old share is in the previous
// Output.revealed (public constant). rs_carry: the previous ceremony of this
// reshare failed (tempo carries the output and shares forward and the next
// epoch reshares again); the failed round's logs revealed up to fn honest
// sub-shares of each honest dealer's round-1 polynomial (worst case, chosen
// disjoint from this round's reveals). Tempo draws a fresh seed per epoch
// (State.seed = Summary::random), so round 2 deals an independent polynomial.
//
// rs_mutant selects a planted bug (0 = the protocol):
//   1 dealers reshare a fresh secret (Info built without the previous Output)
//   2 required_commitments = previous quorum - 1
//   3 Output.revealed ignored (always empty)
//   4 reveal_threshold off by one (required - max_faults + 1)
//   5 max_reveals off by one (a log revealing fn + 1 players stays usable)
//   6 the commitment constant is not checked against the previous share
//   7 the dealer seed carries forward with a failed ceremony: the retried
//     round deals the same polynomial (needs rs_carry)
//   8 interpolation weights over the first qo previous players instead of
//     the selected dealers

const KW = 5;
const RS_NMAX = 7;
const RS_NN = 49;

var rs_mutant: u64;
@range(7) var rs_no: u64;
@range(7) var rs_fo: u64;
@range(7) var rs_nn: u64;
@range(7) var rs_fn: u64;
var rs_byzd: u64;
var rs_byzp: u64;
var rs_prevrev: u64;
var rs_leakchk: u64;
var rs_no5: u64;
var rs_carry: u64;
var rs_skip7: u64;
@range(7) var rs_t: u64;
var rs_qo: u64;
var rs_req: u64;
var rs_thr: u64;
var rs_maxrev: u64;
@range(128) var rs_mn: u64;
var rs_hp: u64;

@range(4096) var rs_o_bsend: u64;
@range(4096) var rs_o_post: u64;
@range(4096) var rs_o_bpost: u64;
@range(4096) var rs_o_close: u64;

var rs_rcv: [u64; 49];
var rs_posted: [u64; 7];
var rs_com: [u64; 7];
var rs_amask: [u64; 7];
var rs_rmask: [u64; 7];
var rs_closed: u64;
var rs_out_ok: u64;
var rs_out_sel: u64;
var rs_out_rev: u64;
var rs_fdone: [u64; 7];
var rs_fok: [u64; 7];
var rs_fsel: [u64; 7];

// Vacuity counters (closed states): succeeded, failed, selected a byzantine
// dealer, non-empty Output.revealed, an honest aggregate share computable,
// the gated leak (code 8) present; max |Output.revealed| and max adversary-
// known aggregate shares seen.
var rs_cov_ok: u64;
var rs_cov_fail: u64;
var rs_cov_byzsel: u64;
var rs_cov_rev: u64;
var rs_cov_known: u64;
var rs_cov_leak: u64;
var rs_cov_maxrev: u64;
var rs_cov_maxknown: u64;
var rs_cov_over: u64;

var pk_w: u64;
@range(64) var pk_b: u64;
// trusted: packed-word cursor; the packed state is sized by KW words for the DK_NMAX bound, pk_put/pk_get step it once per word
@capacity(KW, trusted) var pk_i: u64;

fn rs_pop(x: u64) -> u64 {
    return (x & 1) + ((x >> 1) & 1) + ((x >> 2) & 1) + ((x >> 3) & 1)
        + ((x >> 4) & 1) + ((x >> 5) & 1) + ((x >> 6) & 1) + ((x >> 7) & 1);
}

// x + 1 for a counter (halts at the maximum, as the old overflow trap did).
fn rs_inc(x: u64) -> u64 {
    if x == 0xffffffffffffffff {
        rt_fatal(70);
        return x;
    }
    return x + 1;
}

fn rs_setup(mutant: u64, no: u64, fo: u64, nn: u64, fnn: u64, byzd: u64, byzp: u64, prevrev: u64, flags: u64) -> u64 {
    // Valid configurations only: no, nn <= RS_NMAX, fo < no, fnn < nn.
    if no > RS_NMAX {
        rt_fatal(70);
        return 0;
    }
    if nn > RS_NMAX {
        rt_fatal(70);
        return 0;
    }
    if fo >= no {
        rt_fatal(70);
        return 0;
    }
    if fnn >= nn {
        rt_fatal(70);
        return 0;
    }
    rs_mutant = mutant;
    rs_no = no;
    rs_fo = fo;
    rs_nn = nn;
    rs_fn = fnn;
    rs_byzd = byzd;
    rs_byzp = byzp;
    rs_prevrev = prevrev;
    rs_leakchk = flags & 1;
    rs_no5 = (flags >> 1) & 1;
    rs_carry = (flags >> 2) & 1;
    rs_skip7 = (flags >> 3) & 1;
    rs_t = nn - fnn;
    let qo = no - fo;
    rs_qo = qo;
    let req = qo;
    if mutant == 2 && qo != 0 {
        req = qo - 1;
    }
    rs_req = req;
    if fo > req {
        rt_fatal(70);
        return 0;
    }
    let thr = req - fo;
    if mutant == 4 && thr < RS_NN {
        thr = thr + 1;
    }
    rs_thr = thr;
    rs_maxrev = fnn;
    if mutant == 5 {
        rs_maxrev = fnn + 1;
    }
    let mn = 1 << nn;
    rs_mn = mn;
    rs_hp = (mn - 1) & ((mn - 1) ^ byzp);
    let ob = no * nn;
    let op = ob + no * nn * 3;
    let obp = op + no * mn;
    rs_o_bsend = ob;
    rs_o_post = op;
    rs_o_bpost = obp;
    rs_o_close = obp + no * 3 * mn;
    rs_cov_ok = 0;
    rs_cov_fail = 0;
    rs_cov_byzsel = 0;
    rs_cov_rev = 0;
    rs_cov_known = 0;
    rs_cov_leak = 0;
    rs_cov_maxrev = 0;
    rs_cov_maxknown = 0;
    rs_cov_over = 0;
    return 0;
}

@pre(d < 64) fn rs_bd(d: u64) -> u64 {
    return (rs_byzd >> d) & 1;
}

@pre(p < 64) fn rs_bp(p: u64) -> u64 {
    return (rs_byzp >> p) & 1;
}

fn proto_reset() -> u64 {
    let no = rs_no;
    let nn = rs_nn;
    let i = 0;
    while i < RS_NN fuel RS_NN {
        rs_rcv[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < RS_NMAX fuel RS_NMAX {
        rs_posted[i] = 0;
        rs_com[i] = 0;
        rs_amask[i] = 0;
        rs_rmask[i] = 0;
        rs_fdone[i] = 0;
        rs_fok[i] = 0;
        rs_fsel[i] = 0;
        i = i + 1;
    }
    rs_closed = 0;
    rs_out_ok = 0;
    rs_out_sel = 0;
    rs_out_rev = 0;
    // Self-delivery: old index i and new index i are the same validator; an
    // honest dealer's own player takes its share and acks it locally (tempo
    // "stored our own ACK and share"), so it is never lost.
    i = 0;
    while i < no fuel RS_NMAX {
        if i < rs_nn && rs_bd(i) == 0 && rs_bp(i) == 0 {
            rs_rcv[i * RS_NMAX + i] = 1;
        }
        i = i + 1;
    }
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
    let no = rs_no;
    let nn = rs_nn;
    pk_w = 0;
    pk_b = 0;
    pk_i = 0;
    let d = 0;
    while d < no fuel RS_NMAX {
        let p = 0;
        while p < nn fuel RS_NMAX {
            pk_put(addr, rs_rcv[d * RS_NMAX + p], 2);
            p = p + 1;
        }
        pk_put(addr, rs_posted[d] | (rs_com[d] << 1), 3);
        pk_put(addr, rs_amask[d], rs_nn);
        pk_put(addr, rs_rmask[d], rs_nn);
        d = d + 1;
    }
    let p = 0;
    while p < nn fuel RS_NMAX {
        pk_put(addr, rs_fdone[p] | (rs_fok[p] << 1), 2);
        pk_put(addr, rs_fsel[p], rs_no);
        p = p + 1;
    }
    pk_put(addr, rs_closed | (rs_out_ok << 1), 2);
    pk_put(addr, rs_out_sel, rs_no);
    pk_put(addr, rs_out_rev, rs_nn);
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
    let no = rs_no;
    let nn = rs_nn;
    pk_w = mem_ld64(addr, KW, 0);
    pk_b = 0;
    pk_i = 0;
    let d = 0;
    while d < no fuel RS_NMAX {
        let p = 0;
        while p < nn fuel RS_NMAX {
            rs_rcv[d * RS_NMAX + p] = pk_get(addr, 2);
            p = p + 1;
        }
        let x = pk_get(addr, 3);
        rs_posted[d] = x & 1;
        rs_com[d] = x >> 1;
        rs_amask[d] = pk_get(addr, rs_nn);
        rs_rmask[d] = pk_get(addr, rs_nn);
        d = d + 1;
    }
    let p = 0;
    while p < nn fuel RS_NMAX {
        let y = pk_get(addr, 2);
        rs_fdone[p] = y & 1;
        rs_fok[p] = y >> 1;
        rs_fsel[p] = pk_get(addr, rs_no);
        p = p + 1;
    }
    let z = pk_get(addr, 2);
    rs_closed = z & 1;
    rs_out_ok = z >> 1;
    rs_out_sel = pk_get(addr, rs_no);
    rs_out_rev = pk_get(addr, rs_nn);
    return 0;
}

fn proto_n_actions() -> u64 {
    return rs_o_close + 1;
}

// Does commitment c of dealer d carry d's old share as its constant?
// Honest dealers deal commitment 0; mutant 1 deals a fresh secret.
@pre(d < 64) fn rs_const_ok(d: u64, c: u64) -> u64 {
    if rs_bd(d) == 0 && rs_mutant == 1 {
        return 0;
    }
    if c == 2 {
        return 0;
    }
    return 1;
}

// Is the constant check performed (players and observers)?
fn rs_checks_const() -> u64 {
    if rs_mutant == 1 || rs_mutant == 6 {
        return 0;
    }
    return 1;
}

@pre(d < 7 && p < 7 && c < 3) fn rs_ack_ok(d: u64, p: u64, c: u64) -> u64 {
    if rs_bp(p) == 1 {
        return 1;
    }
    if rs_checks_const() == 1 && rs_const_ok(d, c) == 0 {
        return 0;
    }
    if rs_rcv[d * RS_NMAX + p] == c + 1 {
        return 1;
    }
    return 0;
}

@pre(d < 7 && c < 3) fn rs_mask_ok(d: u64, c: u64, mask: u64) -> u64 {
    let no = rs_no;
    let nn = rs_nn;
    let p = 0;
    while p < nn fuel RS_NMAX {
        if (mask >> p) & 1 == 1 {
            if rs_ack_ok(d, p, c) == 0 {
                return 0;
            }
        }
        p = p + 1;
    }
    return 1;
}

fn proto_enabled(a: u64) -> u64 {
    if rs_closed == 1 {
        return 0;
    }
    let no = rs_no;
    let nn = rs_nn;
    let mn = rs_mn;
    if nn == 0 {
        rt_fatal(70);
        return 0;
    }
    if mn == 0 {
        rt_fatal(70);
        return 0;
    }
    let ob = rs_o_bsend;
    let op = rs_o_post;
    let obp = rs_o_bpost;
    let oc = rs_o_close;
    if a < ob {
        let d = a / nn;
        let p = a % nn;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        if rs_bd(d) == 1 || rs_bp(p) == 1 || rs_posted[d] == 1 {
            return 0;
        }
        if rs_rcv[d * RS_NMAX + p] == 0 {
            return 1;
        }
        return 0;
    }
    if a < op {
        let k = (a - ob) / 3;
        let d = k / nn;
        let p = k % nn;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        if rs_bd(d) == 0 || rs_bp(p) == 1 || rs_posted[d] == 1 {
            return 0;
        }
        if rs_rcv[d * RS_NMAX + p] == 0 {
            return 1;
        }
        return 0;
    }
    if a < obp {
        let d = (a - op) / mn;
        let mask = (a - op) % mn;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        if rs_bd(d) == 1 || rs_posted[d] == 1 {
            return 0;
        }
        if d < nn && rs_bp(d) == 0 && (mask >> d) & 1 == 0 {
            return 0;
        }
        return rs_mask_ok(d, 0, mask);
    }
    if a < oc {
        let k = (a - obp) / mn;
        let d = k / 3;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        if rs_bd(d) == 0 || rs_posted[d] == 1 {
            return 0;
        }
        return rs_mask_ok(d, k % 3, (a - obp) % mn);
    }
    return 1;
}

// Usable: posted, at most max_reveals reveals (else commonware's dealer
// omits its results), and the constant matches the previous public share.
@pre(d < 7) fn rs_usable(d: u64) -> u64 {
    if rs_posted[d] == 0 {
        return 0;
    }
    if rs_pop(rs_rmask[d]) > rs_maxrev {
        return 0;
    }
    if rs_checks_const() == 1 && rs_const_ok(d, rs_com[d]) == 0 {
        return 0;
    }
    return 1;
}

@pre(p < 7) fn rs_shares_ok(p: u64, sel: u64) -> u64 {
    let no = rs_no;
    let nn = rs_nn;
    let d = 0;
    while d < no fuel RS_NMAX {
        if (sel >> d) & 1 == 1 {
            if rs_posted[d] == 0 {
                return 0;
            }
            if (rs_rmask[d] >> p) & 1 == 0 {
                // rs_rcv is at most 3, so a rs_com of 3 or more never matches.
                let cm = rs_com[d];
                if cm >= 3 {
                    return 0;
                }
                if rs_rcv[d * RS_NMAX + p] != cm + 1 {
                    return 0;
                }
            }
        }
        d = d + 1;
    }
    return 1;
}

@pre(d < 7) fn rs_post(d: u64, c: u64, mask: u64) -> u64 {
    let no = rs_no;
    let nn = rs_nn;
    rs_posted[d] = 1;
    rs_com[d] = c;
    rs_amask[d] = mask;
    let mn = rs_mn;
    if mn == 0 {
        rt_fatal(70);
        return 0;
    }
    rs_rmask[d] = (mn - 1) & ((mn - 1) ^ mask);
    // Canonical form: a share outside the ack mask is never read again.
    let p = 0;
    while p < nn fuel RS_NMAX {
        if (mask >> p) & 1 == 0 {
            rs_rcv[d * RS_NMAX + p] = 0;
        }
        p = p + 1;
    }
    return 0;
}

fn rs_close() -> u64 {
    rs_closed = 1;
    let no = rs_no;
    let nn = rs_nn;
    let req = rs_req;
    let sel = 0;
    let n = 0;
    let d = 0;
    while d < no fuel RS_NMAX {
        if n < req && rs_usable(d) == 1 {
            sel = sel | (1 << d);
            n = n + 1;
        }
        d = d + 1;
    }
    if n == rs_req {
        rs_out_ok = 1;
        rs_out_sel = sel;
        // Observe::reckon: count each player's reveals across the selected logs.
        let rev = 0;
        let p = 0;
        while p < nn fuel RS_NMAX {
            let cnt = 0;
            let e = 0;
            while e < no fuel RS_NMAX {
                if (sel >> e) & 1 == 1 && (rs_rmask[e] >> p) & 1 == 1 {
                    if cnt < RS_NMAX {
                        cnt = cnt + 1;
                    }
                }
                e = e + 1;
            }
            if cnt >= rs_thr {
                rev = rev | (1 << p);
            }
            p = p + 1;
        }
        if rs_mutant == 3 {
            rev = 0;
        }
        rs_out_rev = rev;
    }
    let q = 0;
    while q < nn fuel RS_NMAX {
        if rs_bp(q) == 0 && rs_out_ok == 1 {
            rs_fdone[q] = 1;
            rs_fsel[q] = sel;
            rs_fok[q] = rs_shares_ok(q, sel);
        }
        q = q + 1;
    }
    return 0;
}

fn proto_apply(a: u64) -> u64 {
    let no = rs_no;
    let nn = rs_nn;
    let mn = rs_mn;
    if nn == 0 {
        rt_fatal(70);
        return 0;
    }
    if mn == 0 {
        rt_fatal(70);
        return 0;
    }
    let ob = rs_o_bsend;
    let op = rs_o_post;
    let obp = rs_o_bpost;
    let oc = rs_o_close;
    if a < ob {
        let d = a / nn;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        rs_rcv[d * RS_NMAX + a % nn] = 1;
        return 0;
    }
    if a < op {
        let k = (a - ob) / 3;
        let d = k / nn;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        rs_rcv[d * RS_NMAX + k % nn] = (a - ob) % 3 + 1;
        return 0;
    }
    if a < obp {
        let d = (a - op) / mn;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        rs_post(d, 0, (a - op) % mn);
        return 0;
    }
    if a < oc {
        let k = (a - obp) / mn;
        let d = k / 3;
        if d >= no {
            rt_fatal(70);
            return 0;
        }
        rs_post(d, k % 3, (a - obp) % mn);
        return 0;
    }
    rs_close();
    return 0;
}

// Points of honest dealer d's (this round's) polynomial the adversary knows:
// the byzantine players' sub-shares, the revealed honest sub-shares, the
// constant when d's old share is public; under mutant 7 also the failed
// round's reveals of the same polynomial.
// (rs_pop is at most 8: the & 15 only bounds it for the checker.)
@pre(d < 7) fn rs_points(d: u64) -> u64 {
    let k = (rs_pop(rs_byzp) & 15) + (rs_pop(rs_rmask[d] & rs_hp) & 15) + ((rs_prevrev >> d) & 1);
    if rs_carry == 1 && rs_mutant == 7 {
        let f = rs_fn;
        return k + f;
    }
    return k;
}

// Can the adversary compute new player p's aggregate share (every selected
// dealer's component)? leak = 1 also counts dealers whose polynomial is
// exposed (rs_points >= t).
@pre(p < 64) fn rs_agg_known(p: u64, leak: u64) -> u64 {
    let no = rs_no;
    let nn = rs_nn;
    if rs_bp(p) == 1 {
        return 1;
    }
    let d = 0;
    while d < no fuel RS_NMAX {
        if (rs_out_sel >> d) & 1 == 1 && rs_bd(d) == 0 {
            if (rs_rmask[d] >> p) & 1 == 0 {
                if leak == 0 || rs_points(d) < rs_t {
                    return 0;
                }
            }
        }
        d = d + 1;
    }
    return 1;
}

// Strengthened revealed': like Observe::reckon, but a selected dealer whose
// old share is in previous.revealed() counts as revealing every player once
// its public constant, fn assumed-byzantine sub-shares and its reveals reach
// t points (the observer does not know which players are byzantine).
@pre(p < 64) fn rs_revealed2(p: u64) -> u64 {
    let no = rs_no;
    let nn = rs_nn;
    let cnt = 0;
    let d = 0;
    while d < no fuel RS_NMAX {
        if (rs_out_sel >> d) & 1 == 1 {
            if (rs_rmask[d] >> p) & 1 == 1 {
                if cnt < RS_NMAX {
                    cnt = cnt + 1;
                }
            } else if (rs_prevrev >> d) & 1 == 1 && 1 + rs_fn + (rs_pop(rs_rmask[d]) & 15) >= rs_t {
                if cnt < RS_NMAX {
                    cnt = cnt + 1;
                }
            }
        }
        d = d + 1;
    }
    if cnt >= rs_thr {
        return 1;
    }
    return 0;
}

fn proto_check() -> u64 {
    if rs_closed == 0 {
        return 0;
    }
    let h = rs_hp;
    let no = rs_no;
    let nn = rs_nn;
    if rs_out_ok == 0 {
        rs_cov_fail = rs_inc(rs_cov_fail);
    } else {
        rs_cov_ok = rs_inc(rs_cov_ok);
        if rs_out_sel & rs_byzd != 0 {
            rs_cov_byzsel = rs_inc(rs_cov_byzsel);
        }
        if rs_out_rev != 0 {
            rs_cov_rev = rs_inc(rs_cov_rev);
        }
        if rs_pop(rs_out_rev) > rs_cov_maxrev {
            rs_cov_maxrev = rs_pop(rs_out_rev);
        }
    }
    let p = 0;
    while p < nn fuel RS_NMAX {
        if (h >> p) & 1 == 1 && rs_fdone[p] == 1 {
            if rs_out_ok == 0 || rs_fsel[p] != rs_out_sel {
                return 1;
            }
        }
        p = p + 1;
    }
    if rs_out_ok == 0 {
        return 0;
    }
    let d = 0;
    while d < no fuel RS_NMAX {
        if rs_bd(d) == 0 && (rs_out_sel >> d) & 1 == 1 && (rs_prevrev >> d) & 1 == 0 {
            if rs_points(d) >= rs_t {
                return 2;
            }
            // Carried-forward failed round with an independent polynomial of
            // the same constant: 2t - 1 unknowns, k1 + k2 known points.
            if rs_carry == 1 && rs_mutant != 7 {
                // (rs_pop <= 8 and rs_points <= 24: the masks only bound them; x >= 2t - 1 as x + 1 >= 2t.)
                let f = rs_fn;
                if (rs_pop(rs_byzp) & 15) + f + (rs_points(d) & 63) + 1 >= 2 * rs_t {
                    return 2;
                }
            }
        }
        d = d + 1;
    }
    p = 0;
    while p < nn fuel RS_NMAX {
        if (h >> p) & 1 == 1 && rs_fdone[p] == 1 && rs_fok[p] == 0 {
            return 3;
        }
        p = p + 1;
    }
    // Group key: Lagrange interpolation over the previous players recovers
    // the old constant only from >= qo old-share constants, weighted for
    // exactly the selected dealers.
    if rs_pop(rs_out_sel) < rs_qo {
        return 4;
    }
    if rs_mutant == 8 {
        let req = rs_req;
        if req >= 64 {
            rt_fatal(70);
            return 0;
        }
        if rs_out_sel != (1 << req) - 1 {
            return 4;
        }
    }
    d = 0;
    while d < no fuel RS_NMAX {
        if (rs_out_sel >> d) & 1 == 1 && rs_const_ok(d, rs_com[d]) == 0 {
            return 4;
        }
        d = d + 1;
    }
    let known = 0;
    let anyh = 0;
    let leak = 0;
    p = 0;
    while p < nn fuel RS_NMAX {
        if rs_agg_known(p, 1) == 1 {
            if known < RS_NMAX {
                known = known + 1;
            }
            if rs_bp(p) == 0 {
                anyh = 1;
                if (rs_out_rev >> p) & 1 == 0 {
                    if rs_agg_known(p, 0) == 1 {
                        if rs_no5 == 0 {
                            rs_cov_known = rs_inc(rs_cov_known);
                            return 5;
                        }
                    } else {
                        leak = 1;
                    }
                }
            }
        }
        p = p + 1;
    }
    if anyh == 1 {
        rs_cov_known = rs_inc(rs_cov_known);
    }
    if leak == 1 {
        rs_cov_leak = rs_inc(rs_cov_leak);
    }
    if known > rs_cov_maxknown {
        rs_cov_maxknown = known;
    }
    if leak == 1 && rs_leakchk == 1 && rs_no5 == 0 {
        return 8;
    }
    p = 0;
    while p < nn fuel RS_NMAX {
        if rs_bp(p) == 0 && rs_agg_known(p, 1) == 1 && rs_revealed2(p) == 0 {
            return 9;
        }
        p = p + 1;
    }
    if known > 2 * rs_fn || known >= rs_t {
        return 6;
    }
    if rs_pop(rs_out_rev) > rs_fn {
        rs_cov_over = rs_inc(rs_cov_over);
    }
    return 0;
}

fn proto_put_action(a: u64) -> u64 {
    let nn = rs_nn;
    let mn = rs_mn;
    if nn == 0 {
        rt_fatal(70);
        return 0;
    }
    if mn == 0 {
        rt_fatal(70);
        return 0;
    }
    let ob = rs_o_bsend;
    let op = rs_o_post;
    let obp = rs_o_bpost;
    let oc = rs_o_close;
    if a < ob {
        put_word(0x20726576696c6564);
        put_num(a / nn);
        put(' ');
        put_num(a % nn);
        return 0;
    }
    if a < op {
        let k = (a - ob) / 3;
        put_word(0x20646e657362);
        put_num(k / nn);
        put(' ');
        put_num(k % nn);
        put(' ');
        put_num((a - ob) % 3 + 1);
        return 0;
    }
    if a < obp {
        put_word(0x2074736f70);
        put_num((a - op) / mn);
        put(' ');
        put_num((a - op) % mn);
        return 0;
    }
    if a < oc {
        let k = (a - obp) / mn;
        put_word(0x2074736f7062);
        put_num(k / 3);
        put(' ');
        put_num(k % 3);
        put(' ');
        put_num((a - obp) % mn);
        return 0;
    }
    put_word(0x65736f6c63);
    put(' ');
    put_num(rs_out_ok);
    put(' ');
    put_num(rs_out_sel);
    put(' ');
    put_num(rs_out_rev);
    return 0;
}

@deterministic;
