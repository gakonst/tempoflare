// The DKG outcome a boundary block carries (tl0): commonware-cryptography
// 2026.10.0's observe (bls12381::dkg::feldman_desmedt::observe, N3f1) over
// the round's dealer logs, wrapped into Tempo's OnchainDkgOutcome as its
// proposer writes it into the extra data of the epoch's last block (tempo
// crates/consensus application build -> parent_state boundary_outcome).
// Build after consensus/dkg.tl (the round is dk_round's: summary, dealers,
// players, previous polynomial). Names oc_.
//
// Logs (Tempo's DKG actor): a dealer's first signed log of the round in a
// finalized block of the epoch counts (later ones are dropped), then, for
// dealers with none, the oldest in the notarized blocks from the finalized
// tip to the boundary's parent. The caller adds them in that order
// (oc_add: first wins); oc_keep / oc_add_kept keep the finalized blocks'
// extra data across the epoch so the proposer of the boundary has them.
//
// Observe (Logs::select + Observe::reckon): in dealer order (the dealer set
// is sorted), take the first required = max(quorum(dealers), quorum of the
// previous output) logs that are usable: commitment of quorum(players)
// coefficients with a non-identity leading one and (reshare) the dealer's
// previous share key as constant term; results either "too many reveals"
// (unusable, not a fault) or exactly the round's players, every ack an
// ed25519 signature of that player over resume(summary).fork("ack")
// .commit(dealer).commit(commitment), at most max_faults(players) reveals,
// each a scalar s with commitment(player + 1) = s G2. Fewer usable logs
// than required: the round fails and the previous Output carries forward.
// revealed = the players revealed in at least reveal_threshold (V1:
// required - max_faults(previous players)) of the selected logs; the
// public polynomial = the selected commitments interpolated at 0 over
// x = dealer index + 1 (Lagrange, coefficient by coefficient), or their sum
// for a full DKG; Output = summary, Sharing (mode 0, total = players,
// polynomial), selected dealers, players, revealed.
//
// OnchainDkgOutcome = UInt(epoch + 1) || Output || next players (set) ||
// is_next_full_dkg (bool), the next players and the flag read from the
// validator config at the parent (consensus/vcfg.tl).
//
//   oc_init()                   buffers
//   oc_begin()                  forget the logs added for a round
//   oc_add(x, n)                a block's extra data: 1 when it is a signed
//                               log of the round (signature checked) from a
//                               dealer without one yet; oc_last_d its dealer
//   oc_keep(h, x, n)            keep a finalized block's extra data (height
//                               h); drops what is older than the previous
//                               epoch
//   oc_add_kept(e, below)       oc_add the kept extra data of epoch e at
//                               heights below `below`, oldest first
//   oc_observe(out)             the round's Output at out: its length, or 0
//                               when the round fails (too few usable logs);
//                               oc_nsel, oc_sel[i] the selected dealers
//   oc_outcome(out, cur, curn, next, nn, full)
//                               the boundary block's OnchainDkgOutcome for
//                               the epoch after dk_epoch (cur: the epoch's
//                               outcome, whose Output a failed round
//                               carries; next: the next players' set
//                               encoding, nn of them); its length, 0 on a
//                               malformed input

const OC_LCAP = 16384;
const OC_AMAX = 0x800000000000;    // addresses (user space) are below 2^47
const OC_VMAX = 4160;              // 65 DK_MAXD: a log's values
const OC_NK = 4096;
const OC_NK1 = 4097;
@slots(fe, 6) const OC_ACC = 8650;
@slots(fe, 6) const OC_P = 8656;
@slots(fe, 6) const OC_Q = 8662;
@slots(fe, 6) const OC_T = 8668;
@slots(fe, 1) const OC_S = 8674;

var oc_ready: u64;
var oc_dl: u64;                  // DK_MAXD logs of the round
var oc_dln: [u64; DK_MAXD];
var oc_dok: [u64; DK_MAXD];      // 0 unchecked, 1 usable, 2 unusable
// the lowest epoch whose kept logs are not dropped (the voter's: a node
// ahead of it keeps the logs of the epochs the voter has yet to enter)
var oc_floor: u64;
var oc_kn: [u64; OC_NK];
var oc_kh: [u64; OC_NK];
// kept log i at oc_kb + OC_LCAP * i: one OC_NK * OC_LCAP-byte mapping made
// by oc_init, whose pages are touched only as logs are kept (the lowest
// free slot first), so memory follows the logs held, not OC_NK * OC_LCAP
var oc_kb: u64;
var oc_tmp: u64;
var oc_e1: u64;
var oc_e2: u64;
var oc_last_d: u64;
@capacity(DK_MAXD, drop) var oc_nsel: u64;
@range(63) var oc_sel: [u64; DK_MAXD];
var oc_nrev: [u64; DK_MAXD];

// the parsed log (oc_parse)
@range(63) var oc_p_d: u64;
var oc_p_c: u64;
var oc_p_cn: u64;
var oc_p_t: u64;
var oc_p_tag: u64;
var oc_p_keys: u64;
var oc_p_nk: u64;
var oc_p_vals: u64;

var oc_n_logs: u64;
var oc_n_bad: u64;
var oc_n_dup: u64;

@once fn oc_init() -> u64 {
    if oc_ready == 1 {
        return 0;
    }
    oc_dl = mem_alloc8(DK_MAXD * OC_LCAP);
    oc_kb = rt_mmap(OC_KB);
    oc_tmp = mem_alloc8(64);
    oc_e1 = mem_alloc8(96);
    oc_e2 = mem_alloc8(96);
    oc_ready = 1;
    return 0;
}

const OC_DLB = 1048576;     // DK_MAXD * OC_LCAP: oc_dl's bytes
const OC_KB = 67108864;     // OC_NK * OC_LCAP: oc_kb's bytes
const OC_NEXTN = 4096;      // oc_outcome's next: 1 + 32 nn bytes, nn < 128

@span(return, 64) fn oc_tmp_m() -> u64 {
    if oc_tmp == 0 { rt_fatal(70); return 0; }
    return oc_tmp;
}

@span(return, OC_DLB) fn oc_dl_m() -> u64 {
    if oc_dl == 0 { rt_fatal(70); return 0; }
    return oc_dl;
}

@span(return, 96) fn oc_e1_m() -> u64 {
    if oc_e1 == 0 { rt_fatal(70); return 0; }
    return oc_e1;
}

@span(return, 96) fn oc_e2_m() -> u64 {
    if oc_e2 == 0 { rt_fatal(70); return 0; }
    return oc_e2;
}

// The kept extra data in slot i, n bytes of it.
@trusted("oc_kb is 0 or the OC_KB-byte mapping oc_init made (its only assignment), slot i its OC_LCAP bytes at OC_LCAP * i; halts unless i < OC_NK, oc_kb != 0 and n <= OC_LCAP") @span(return, n) fn oc_kp_of(i: u64, n: u64) -> u64 {
    if i >= OC_NK || oc_kb == 0 || n > OC_LCAP {
        rt_fatal(70);
        return 0;
    }
    return oc_kb + OC_LCAP * i;
}

fn oc_begin() -> u64 {
    oc_init();
    let i = 0;
    while i < DK_MAXD fuel DK_MAXD {
        oc_dln[i] = 0;
        oc_dok[i] = 0;
        i = i + 1;
    }
    oc_nsel = 0;
    oc_n_logs = 0;
    oc_n_bad = 0;
    oc_n_dup = 0;
    return 0;
}

// The identity of G2 into slot d (crypto/bls12381_curve.tl, legacy).
@trusted("call into crypto (bls12381): d is an fe slot index, which its @slots checks, not an address") fn ocx_g2_set_inf(d: u64) -> u64 {
    return ct_g2_set_inf(d);
}

// The signed log at x (n bytes) against the round: fills oc_p_*; 1 when it
// decodes and its signature verifies.
@span(x, n) fn oc_parse(x: u64, n: u64) -> u64 {
    if dk_on == 0 || n < 32 + 1 + 96 + 1 + 64 {
        return 0;
    }
    if x >= OC_AMAX || n >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    let d = dk_dfind(mem_sl(x, n, 0, 32));
    if d >= DK_MAXD {
        // ep_set_find: an index < dk_nd <= DK_MAXD or U64_ALL (not found)
        if d != U64_ALL {
            rt_fatal(70);
        }
        return 0;
    }
    let t = dk_uint(x, 32, n);
    if cw_err != 0 || t == 0 || t > DK_MAXD {
        return 0;
    }
    let c0 = cw_pos;
    if c0 < 32 {
        rt_fatal(70);
        return 0;
    }
    if c0 > n {
        return 0;
    }
    let cn = c0 - 32 + 96 * t;
    let p = 32 + cn;
    if p >= n {
        return 0;
    }
    let tag = mem_ld8(x, n, p);
    p = p + 1;
    oc_p_nk = 0;
    if tag == 0 {
        let nk = dk_uint(x, p, n);
        if cw_err != 0 || nk > DK_MAXD {
            return 0;
        }
        let c1 = cw_pos;
        if c1 > n {
            return 0;
        }
        oc_p_keys = x + c1;
        p = c1 + 32 * nk;
        if p > n {
            return 0;
        }
        let nv = dk_uint(x, p, n);
        if cw_err != 0 || nv != nk {
            return 0;
        }
        p = cw_pos;
        if p > n {
            return 0;
        }
        oc_p_vals = x + p;
        let i = 0;
        while i < nk fuel DK_MAXD {
            if p >= n {
                return 0;
            }
            let vt = mem_ld8(x, n, p);
            if vt == 0 {
                p = p + 65;
            } else if vt == 1 {
                p = p + 33;
            } else {
                return 0;
            }
            i = i + 1;
        }
        oc_p_nk = nk;
    } else if tag != 1 {
        return 0;
    }
    if p > n {
        return 0;
    }
    if p + 64 != n || p < 32 {
        return 0;
    }
    dkx_tr_resume(dk_tr_m(), dk_sum_m(), TR_V0);
    dkx_tr_fork(dk_tr_m(), dk_llog, 3, dk_tr_m());
    let lp = p - 32;
    dkx_tr_commit(dk_tr_m(), mem_sl(x, n, 32, lp), lp);
    dkx_tr_summarize(dk_tr_m(), oc_tmp_m());
    if dkx_verify_ns(x, oc_tmp_m(), 0, oc_tmp_m(), 32, mem_sl(x, n, p, 64)) != 0 {
        return 0;
    }
    oc_p_d = d;
    oc_p_c = x + 32;
    oc_p_cn = cn;
    oc_p_t = t;
    oc_p_tag = tag;
    return 1;
}

@span(x, n) fn oc_add(x: u64, n: u64) -> u64 {
    oc_init();
    oc_last_d = U64_ALL;
    if n > OC_LCAP || oc_parse(x, n) == 0 {
        oc_n_bad = mem_inc(oc_n_bad);
        return 0;
    }
    let d = oc_p_d;
    oc_last_d = d;
    if oc_dln[d] != 0 {
        oc_n_dup = mem_inc(oc_n_dup);
        return 0;
    }
    let dl = oc_dl_m();
    if dl >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    ep_cpy(oc_dl_m() + OC_LCAP * d, x, n);
    oc_dln[d] = n;
    oc_dok[d] = 0;
    oc_n_logs = mem_inc(oc_n_logs);
    return 1;
}

@span(x, n) fn oc_keep(h: u64, x: u64, n: u64) -> u64 {
    oc_init();
    if n == 0 || n > OC_LCAP {
        return 0;
    }
    let e = ep_of(h);
    let i = 0;
    let free = U64_ALL;
    while i < OC_NK fuel OC_NK {
        if oc_kn[i] != 0 {
            if oc_kh[i] == h {
                return 0;
            }
            let ke = ep_of(oc_kh[i]);
            if ke == U64_ALL {
                rt_fatal(70);
            }
            if ke < e && e - ke > 1 && ke < oc_floor {
                oc_kn[i] = 0;
            }
        }
        if oc_kn[i] == 0 && free == U64_ALL {
            free = i;
        }
        i = i + 1;
    }
    if free >= OC_NK {
        return 0;
    }
    ep_cpy(oc_kp_of(free, n), x, n);
    oc_kn[free] = n;
    oc_kh[free] = h;
    return 1;
}

fn oc_add_kept(e: u64, below: u64) -> u64 {
    oc_init();
    let lo = ep_first(e);
    let got = 0;
    let done = 0;
    // oldest first: each round the lowest height above the last one taken
    let last = 0;
    let first = 1;
    let r = 0;
    while done == 0 && r < OC_NK1 fuel OC_NK1 {
        let best = U64_ALL;
        let i = 0;
        while i < OC_NK fuel OC_NK {
            let h = oc_kh[i];
            if oc_kn[i] != 0 && h >= lo && h < below && (first == 1 || h > last) {
                if best >= OC_NK || h < oc_kh[best] {
                    best = i;
                }
            }
            i = i + 1;
        }
        if best >= OC_NK {
            done = 1;
        } else {
            last = oc_kh[best];
            first = 0;
            let kn = oc_kn[best];
            if oc_add(oc_kp_of(best, kn), kn) == 1 && got < OC_NK1 {
                got = got + 1;
            }
        }
        r = r + 1;
    }
    return got;
}

// Dealer d's log: 1 usable (Available), 0 not.
@pre(d < DK_MAXD)
fn oc_check(d: u64) -> u64 {
    if oc_dok[d] != 0 {
        if oc_dok[d] == 1 {
            return 1;
        }
        return 0;
    }
    oc_dok[d] = 2;
    let dl = oc_dl_m();
    let keys = oc_p_keys;
    let tmp = oc_tmp_m();
    if dl >= OC_AMAX || keys >= OC_AMAX || tmp >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    let x = oc_dl_m() + OC_LCAP * d;
    let xn = oc_dln[d];
    if xn > OC_LCAP {
        rt_fatal(70);
        return 0;
    }
    if oc_parse(x, xn) == 0 || oc_p_d != d {
        return 0;
    }
    // a commitment past DK_PUBCAP bytes never passed dk_check_pub
    let pcn = oc_p_cn;
    if oc_p_tag != 0 || pcn > DK_PUBCAP {
        return 0;
    }
    // oc_parse leaves its pointers inside x
    if oc_p_c < x {
        rt_fatal(70);
        return 0;
    }
    if dk_check_pub(d, mem_sl(x, OC_LCAP, oc_p_c - x, pcn), pcn) == 0 {
        return 0;
    }
    let np = dk_np;
    if oc_p_nk != np || np > DK_MAXD {
        return 0;
    }
    keys = oc_p_keys;
    let c = oc_p_c;
    let v0 = oc_p_vals;
    if keys >= OC_AMAX || c >= OC_AMAX || v0 >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    if keys < x || c < x || v0 < x {
        rt_fatal(70);
        return 0;
    }
    let j = 0;
    while j < np fuel DK_MAXD {
        if ep_eq(mem_sl(x, OC_LCAP, keys - x + 32 * j, 32), dk_pkey(j), 32) == 0 {
            return 0;
        }
        j = j + 1;
    }
    // the summary each player's ack signs
    dkx_tr_resume(dk_tr_m(), dk_sum_m(), TR_V0);
    dkx_tr_fork(dk_tr_m(), dk_lack, 3, dk_tr_m());
    dkx_tr_commit(dk_tr_m(), x, 32);
    let ccn0 = oc_p_cn;
    dkx_tr_commit(dk_tr_m(), mem_sl(x, OC_LCAP, c - x, ccn0), ccn0);
    dkx_tr_summarize(dk_tr_m(), tmp + 32);
    let reveals = 0;
    let o = 0;
    j = 0;
    while j < np fuel DK_MAXD {
        if o > OC_VMAX {
            return 0;
        }
        let q = v0 + o;
        let qo = v0 - x + o;
        if ep_get8(x, OC_LCAP, qo) == 0 {
            if dkx_verify_ns(mem_sl(x, OC_LCAP, keys - x + 32 * j, 32), tmp, 0, tmp + 32, 32, mem_sl(x, OC_LCAP, qo + 1, 64)) != 0 {
                return 0;
            }
            o = o + 65;
        } else {
            if reveals < DK_MAXD {
                reveals = reveals + 1;
            }
            if reveals > (np - 1) / 3 {
                return 0;
            }
            if ep_cmp(mem_sl(x, OC_LCAP, qo + 1, 32), dk_r_m(), 32) != 0 {
                return 0;
            }
            // one read of oc_p_cn, so the window and its length agree
            let ccn = oc_p_cn;
            let cwin = mem_sl(x, OC_LCAP, c - x, ccn);
            let hl = dk_uint(cwin, 0, ccn);
            let cp = cw_pos;
            if cp >= OC_AMAX {
                rt_fatal(70);
                return 0;
            }
            if hl == 0 {
                return 0;
            }
            if hl > DK_TMAX {
                rt_fatal(70);
                return 0;
            }
            let hn = 96 * hl;
            if dk_g2_evaln(mem_sl(x, OC_LCAP, c - x + cp, hn), hn, hl, j + 1, oc_e1_m()) == 0 {
                return 0;
            }
            dk_g2_base(mem_sl(x, OC_LCAP, qo + 1, 32), oc_e2_m());
            if ep_eq(oc_e1_m(), oc_e2_m(), 96) == 0 {
                return 0;
            }
            o = o + 33;
        }
        j = j + 1;
    }
    oc_dok[d] = 1;
    return 1;
}

// Required commitments: max(quorum(dealers), quorum of the previous output).
fn oc_required() -> u64 {
    let r = dk_quorum(dk_nd);
    if dk_full == 0 && dk_pt > r {
        r = dk_pt;
    }
    return r;
}

// Compressed G2 at a into slot d (projective); 1 ok.
@slots(fe, d) @span(a, 96)
fn oc_g2_in(d: u64, a: u64) -> u64 {
    if dk_g2_in(DK_TMP, a) == 0 {
        return 0;
    }
    cwx_ct_g2_copy(d, DK_TMP);
    return 1;
}

@span(out, on) fn oc_observe(out: u64, on: u64) -> u64 {
    oc_init();
    oc_nsel = 0;
    if dk_on == 0 || dk_np == 0 {
        return 0;
    }
    let nd = dk_nd;
    let np = dk_np;
    let dl = oc_dl_m();
    if nd == 0 {
        return 0;
    }
    if nd > DK_MAXD || np > DK_MAXD || out >= OC_AMAX || dl >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    let req = oc_required();
    let ns = 0;
    let d = 0;
    while d < nd && ns < req && ns < DK_MAXD fuel DK_MAXD {
        if oc_dln[d] != 0 && oc_check(d) == 1 {
            oc_sel[ns] = d;
            ns = ns + 1;
            oc_nsel = ns;
        }
        d = d + 1;
    }
    if ns < req || ns == 0 || ns > TH_MAX || ns > DK_MAXD {
        return 0;
    }
    let t = dk_q;
    if t > DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    // revealed: players revealed in at least reveal_threshold selected logs
    let mf = (nd - 1) / 3;
    if req < mf {
        rt_fatal(70);
        return 0;
    }
    let thr = req - mf;
    let j = 0;
    while j < np fuel DK_MAXD {
        oc_nrev[j] = 0;
        j = j + 1;
    }
    let i = 0;
    while i < ns fuel DK_MAXD {
        let sd = oc_sel[i];
        let xs = oc_dl_m() + OC_LCAP * sd;
        let xn = oc_dln[sd];
        if xn > OC_LCAP {
            rt_fatal(70);
            return 0;
        }
        oc_parse(xs, xn);
        let v0 = oc_p_vals;
        if v0 >= OC_AMAX || v0 < xs {
            rt_fatal(70);
            return 0;
        }
        let o = 0;
        j = 0;
        while j < np fuel DK_MAXD {
            if o > OC_VMAX {
                return 0;
            }
            if ep_get8(xs, OC_LCAP, v0 - xs + o) == 0 {
                o = o + 65;
            } else {
                let c = oc_nrev[j];
                if c < OC_NK {
                    oc_nrev[j] = c + 1;
                }
                o = o + 33;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    // summary, Sharing (mode, total, polynomial)
    ep_cpy(mem_sl(out, on, 0, 32), dk_sum_m(), 32);
    let p = 32;
    ep_put8(out, on, p, 0);
    ep_put8(out, on, p + 1, (np >> 24) & 255);
    ep_put8(out, on, p + 2, (np >> 16) & 255);
    ep_put8(out, on, p + 3, (np >> 8) & 255);
    ep_put8(out, on, p + 4, np & 255);
    p = cw_put_uint_s(out, on, p + 5, t);
    if dk_full == 0 {
        i = 0;
        while i < ns fuel DK_MAXD {
            th_x[i] = oc_sel[i] + 1;
            i = i + 1;
        }
        if dkx_lagrange0(ns) == 0 {
            return 0;
        }
    }
    let k = 0;
    while k < t fuel DK_MAXD {
        if p >= OC_AMAX {
            rt_fatal(70);
            return 0;
        }
        ocx_g2_set_inf(OC_ACC);
        i = 0;
        while i < ns fuel DK_MAXD {
            let x = oc_dl_m() + OC_LCAP * oc_sel[i];
            let hl = dk_uint(x, 32, oc_dln[oc_sel[i]]);
            if hl != t {
                return 0;
            }
            let cp = cw_pos;
            if cp >= OC_AMAX {
                rt_fatal(70);
                return 0;
            }
            if oc_g2_in(OC_P, mem_sl(x, OC_LCAP, cp + 96 * k, 96)) == 0 {
                return 0;
            }
            if dk_full == 0 {
                dkx_fr_from_mont(OC_S, TH_LAM + i);
                cwx_ct_g2_mul(OC_Q, OC_P, OC_S);
                cwx_ct_g2_add(OC_T, OC_ACC, OC_Q);
            } else {
                cwx_ct_g2_add(OC_T, OC_ACC, OC_P);
            }
            cwx_ct_g2_copy(OC_ACC, OC_T);
            i = i + 1;
        }
        dk_g2_out(OC_ACC, mem_sl(out, on, p, 96));
        p = p + 96;
        k = k + 1;
    }
    // selected dealers, players, revealed
    p = cw_put_uint_s(out, on, p, ns);
    i = 0;
    while i < ns fuel DK_MAXD {
        if p >= OC_AMAX {
            rt_fatal(70);
            return 0;
        }
        ep_cpy(mem_sl(out, on, p, 32), dk_dkey(oc_sel[i]), 32);
        p = p + 32;
        i = i + 1;
    }
    p = cw_put_uint_s(out, on, p, np);
    if p >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    let kn = 32 * np;
    ep_cpy(mem_sl(out, on, p, kn), dk_pkn(kn), kn);
    p = p + 32 * np;
    let nr = 0;
    j = 0;
    while j < np fuel DK_MAXD {
        if oc_nrev[j] >= thr && nr < OC_NK {
            nr = nr + 1;
        }
        j = j + 1;
    }
    p = cw_put_uint_s(out, on, p, nr);
    j = 0;
    while j < np fuel DK_MAXD {
        if p >= OC_AMAX {
            rt_fatal(70);
            return 0;
        }
        if oc_nrev[j] >= thr {
            ep_cpy(mem_sl(out, on, p, 32), dk_pkey(j), 32);
            p = p + 32;
        }
        j = j + 1;
    }
    return p;
}

@span(out, EP_SCAP, cur, curn, next, OC_NEXTN) fn oc_outcome(out: u64, cur: u64, curn: u64, next: u64, nn: u64, full: u64) -> u64 {
    if ep_outcome(cur, curn) != 1 || nn == 0 || nn >= 128 {
        return 0;
    }
    let co = ep_o_out;
    let con = ep_o_outn;
    if co < cur {
        rt_fatal(70);
        return 0;
    }
    let ep = dk_epoch;
    if out >= OC_AMAX || con >= OC_AMAX || ep == U64_ALL {
        rt_fatal(70);
        return 0;
    }
    let p = cw_put_uint_s(out, EP_SCAP, 0, ep + 1);
    if p >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    if p > EP_SCAP {
        rt_fatal(70);
        return 0;
    }
    let on = EP_SCAP - p;
    let n = oc_observe(mem_sl(out, EP_SCAP, p, on), on);
    if n == 0 {
        ep_cpy(mem_sl(out, EP_SCAP, p, con), mem_sl(cur, curn, co - cur, con), con);
        n = con;
    }
    if n >= OC_AMAX {
        rt_fatal(70);
        return 0;
    }
    p = p + n;
    let nl = 1 + 32 * nn;
    ep_cpy(mem_sl(out, EP_SCAP, p, nl), next, nl);
    p = p + 1 + 32 * nn;
    if full > 255 {
        rt_fatal(70);
        return 0;
    }
    ep_put8(out, EP_SCAP, p, full);
    return p + 1;
}

@deterministic;
