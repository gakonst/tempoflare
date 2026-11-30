// Recomputes the DKG outcomes of live Tempo boundary blocks byte for byte
// (consensus/outcome.tl, consensus/vcfg.tl; fixture on stdin, e.g.
// src-tl/consensus/fixtures/dkg_outcome.txt). Lines:
//   L <epoch length>
//   G <hex>            genesis extra data (epoch 0's outcome)
//   V <slot> <value>   validator config V2 storage (the genesis alloc;
//                      the set never changed on the devnet)
//   X <height> <hex>   a finalized block's extra data (a dealer log)
//   O <height> <hex>   a boundary block's extra data (the next outcome)
//   C <height> <hex>   the same, only as the next epoch's input (its own
//                      epoch's logs were not captured)
//   S <hex>            a dealer's ed25519 secret (devnet key), for the
//                      parse-back of a log the tl dealer signs
// For each O whose epoch's outcome is known (G or the previous O): the
// round of that epoch (dk_round), its logs in height order (first per
// dealer wins), observe, the next players and the full-DKG flag from the
// V2 storage, and the outcome compared with the block's bytes. Then, in
// the last matched epoch: our outcome parsed back by consensus/epoch.tl
// (the codec the tl validator reads Tempo's with), a log dealt and signed
// by the tl dealer (dk_deal_log, key S) read back as a log of the round
// (the codec Tempo's logs are read with); canaries: without one selected
// dealer's log the round fails and the epoch's Output carries forward
// (Tempo's rule), a log with a broken signature is refused, a log of the
// previous round is refused, a dealer's second log is ignored. Exits 0
// when all hold.

const OD_INCAP = 4194304;   // od_in's bytes (stdin)
const OD_NL = 65536;        // line starts
const OD_NV = 4096;         // V2 storage words
const OD_VSB = 262144;      // 64 * OD_NV: od_vs's bytes
const OD_TMPN = 65536;
const OD_NXN = 4096;        // od_next: oc_outcome's OC_NEXTN

var od_in: [u8; OD_INCAP];
var od_inn: u64;
var od_buf: [u8; EP_SCAP];
var od_out: [u8; EP_SCAP];
var od_next: [u8; OD_NXN];
var od_tmp: [u8; OD_TMPN];
var od_fail: u64;
var od_lines: [u64; OD_NL];   // line starts (offsets into od_in)
var od_nl: u64;
var od_vs: [u8; OD_VSB];      // V2 storage: slot, value
var od_nv: u64;
var od_cur: [u8; EP_SCAP];
var od_curn: u64;
var od_have: u64;      // od_cur is the outcome of epoch od_cure
var od_cure: u64;
var od_ok: u64;
var od_bad: u64;
var od_skip: u64;
var od_sk: [u8; 32];
var od_pk: [u8; 32];
var od_nsb: [u8; 8];
var od_le: u64;        // the last matched epoch: its outcome, boundary, height
var od_lcur: [u8; EP_SCAP];
var od_lcurn: u64;
var od_lb: [u8; EP_SCAP];
var od_lbn: u64;
var od_lh: u64;
var od_failed: u64;
var od_se: u64;        // a matched epoch with more usable logs than required
var od_scur: [u8; EP_SCAP];
var od_scurn: u64;
var od_sb: [u8; EP_SCAP];
var od_sbn: u64;
var od_sh: u64;

var od_m_ok: [u8; 8] = "ok   ";
var od_m_fail: [u8; 8] = "FAIL ";
var od_m_ep: [u8; 8] = "epoch ";
var od_m_logs: [u8; 8] = " logs ";
var od_m_sel: [u8; 16] = " selected ";
var od_m_rev: [u8; 16] = " revealed ";
var od_m_by: [u8; 16] = " bytes ";
var od_m_eq: [u8; 8] = " =";
var od_m_ne: [u8; 16] = " MISMATCH";
var od_m_fl: [u8; 16] = " failed round";
var od_m_sum: [u8; 32] = "outcomes matched ";
var od_m_of: [u8; 8] = " of ";
var od_m_vc: [u8; 96] = "validator config: next players are the outcomes' next players";
var od_m_pb: [u8; 96] = "outcome parses back (epoch, players, polynomial, next players)";
var od_m_dl: [u8; 96] = "tl dealer's signed log reads back as a log of the round";
var od_m_c1: [u8; 96] = "canary: a log of the previous round is refused";
var od_m_c2: [u8; 96] = "canary: with fewer logs than required the round fails, the Output carries forward";
var od_m_c5: [u8; 96] = "canary: without the first selected log the next dealer is selected";
var od_m_c5n: [u8; 96] = "canary: (no epoch with a spare log)";
var od_m_c3: [u8; 96] = "canary: a log with a broken signature is refused";
var od_m_c4: [u8; 96] = "canary: a dealer's second log is ignored";

fn od_nib(c: u64) -> u64 {
    if c >= 48 && c <= 57 {
        return c - 48;
    }
    if c >= 97 && c <= 102 {
        return c - 87;
    }
    return 16;
}

// Input byte p (0 past the buffer, as the zeroed bytes after the input).
fn od_c(p: u64) -> u64 {
    if p >= OD_INCAP {
        return 0;
    }
    return od_in[p];
}

// od_inn, checked against od_in's size.
fn od_len() -> u64 {
    let inn = od_inn;
    if inn > OD_INCAP {
        rt_fatal(70);
        return 0;
    }
    return inn;
}

// Hex at input offset p (up to a non-hex byte) into dst (cap bytes); its
// byte count.
@span(dst, cap) fn od_hex(p: u64, dst: u64, cap: u64) -> u64 {
    let inn = od_len();
    if p >= inn {
        return 0;
    }
    let n = 0;
    while n < OD_INCAP && p + 2 * n + 1 < inn && od_nib(od_c(p + 2 * n)) < 16 fuel 4194304 {
        if n >= cap {
            rt_fatal(70);
            return 0;
        }
        let v = (od_nib(od_c(p + 2 * n)) * 16 + od_nib(od_c(p + 2 * n + 1))) & 255;
        mem_st8(dst, cap, n, v);
        n = n + 1;
    }
    return n;
}

fn od_word(p: u64) -> u64 {
    let inn = od_len();
    let q = p;
    while q < inn && od_c(q) != 32 && od_c(q) != 10 fuel 4194304 {
        q = q + 1;
    }
    let k = 0;
    while k < 16 && q < inn && od_c(q) == 32 fuel 16 {
        q = q + 1;
        k = k + 1;
    }
    return q;
}

fn od_num(p: u64) -> u64 {
    let v = 0;
    let q = p;
    let k = 0;
    while k < 20 && od_c(q) >= 48 && od_c(q) <= 57 fuel 20 {
        let c = od_c(q);
        if c < 48 {
            break;
        }
        v = wadd(wmul(v, 10), c - 48);
        q = wadd(q, 1);
        k = k + 1;
    }
    return v;
}

@span(s, n) fn od_s(s: u64, n: u64) -> u64 {
    if n > 256 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n && mem_ld8(s, n, i) != 0 fuel 256 {
        put(mem_ld8(s, n, i));
        i = i + 1;
    }
    return 0;
}

@span(what, wn) fn od_expect(ok: u64, what: u64, wn: u64) -> u64 {
    if ok == 1 {
        od_s(bufaddr(od_m_ok), 8);
    } else {
        od_s(bufaddr(od_m_fail), 8);
        od_fail = wadd(od_fail, 1);
    }
    od_s(what, wn);
    put(10);
    return 0;
}

fn od_line(i: u64) -> u64 {
    if i >= OD_NL {
        rt_fatal(70);
        return 0;
    }
    return od_lines[i];
}

// The first n bytes of od_tmp.
@span(return, n) fn od_tmpw(n: u64) -> u64 {
    return mem_sl(bufaddr(od_tmp), OD_TMPN, 0, n);
}

// The k bytes at p, an address inside the n-byte buffer a (a field
// ep_outcome found in it).
@span(a, n, return, k) fn od_win(a: u64, n: u64, p: u64, k: u64) -> u64 {
    let off = U64_ALL;    // past the buffer: mem_sl halts
    if p >= a {
        off = p - a;
    }
    return mem_sl(a, n, off, k);
}

// A length kept for one of the EP_SCAP-byte outcome buffers.
fn od_n(n: u64) -> u64 {
    if n > EP_SCAP {
        rt_fatal(70);
        return 0;
    }
    return n;
}

@span(slot32, 32, out32, 32) fn vc_sload(slot32: u64, out32: u64) -> u64 {
    let nv = od_nv;
    if nv > OD_NV {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < nv fuel 4096 {
        if ep_eq(mem_sl(bufaddr(od_vs), OD_VSB, 64 * i, 32), slot32, 32) == 1 {
            ep_cpy(out32, mem_sl(bufaddr(od_vs), OD_VSB, 64 * i + 32, 32), 32);
            return 0;
        }
        i = i + 1;
    }
    let k = 0;
    while k < 32 fuel 32 {
        mem_st8(out32, 32, k, 0);
        k = k + 1;
    }
    return 0;
}

// The round of epoch e from the outcome at od_cur, with the X lines of
// epoch e below height last added in order, skipping dealer index
// skip_d's logs (U64_ALL: none) and keeping at most maxlogs logs.
fn od_round(e: u64, last: u64, skip_d: u64, maxlogs: u64) -> u64 {
    let curn = od_n(od_curn);
    ep_outcome(bufaddr(od_cur), curn);
    let ocn = ep_o_cn;
    let opn172 = ep_o_playersn;
    let onn172 = ep_o_nextn;
    let outn = ep_o_outn;
    dk_round(e, ep_o_full, od_win(bufaddr(od_cur), EP_SCAP, ep_o_out, outn), outn, ep_coef(ocn), ocn, ep_o_t, ep_oplayersw(opn172), opn172, ep_o_nplayers, ep_onextw(onn172), onn172, ep_o_nnext, 1);
    oc_begin();
    let nl = od_nl;
    if nl > OD_NL {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < nl fuel 65536 {
        let p = od_line(i);
        if od_c(p) == 88 {
            let a = od_word(p);
            let h = od_num(a);
            if h >= ep_first(e) && h < last && oc_n_logs < maxlogs {
                let n = od_hex(od_word(a), bufaddr(od_tmp), OD_TMPN);
                if n > 32 && dk_dfind(bufaddr(od_tmp)) != skip_d {
                    oc_add(od_tmpw(n), n);
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

fn od_outcome(e: u64) -> u64 {
    let nn = vc_players(bufaddr(od_next));
    let full = 0;
    if vc_rotation() == wadd(e, 1) {
        full = 1;
    }
    let n = oc_outcome(bufaddr(od_out), bufaddr(od_cur), od_n(od_curn), bufaddr(od_next), nn, full);
    od_failed = 0;
    if oc_nsel < oc_required() {
        od_failed = 1;
    }
    return od_n(n);
}

// The X line of epoch e with the lowest height (its extra data in od_tmp);
// its length, 0 when none.
fn od_first_log(e: u64) -> u64 {
    let nl = od_nl;
    if nl > OD_NL {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < nl fuel 65536 {
        let p = od_line(i);
        if od_c(p) == 88 {
            let a = od_word(p);
            let h = od_num(a);
            if h >= ep_first(e) && h < ep_last(e) {
                let n = od_hex(od_word(a), bufaddr(od_tmp), OD_TMPN);
                if n > OD_TMPN {
                    rt_fatal(70);
                    return 0;
                }
                return n;
            }
        }
        i = i + 1;
    }
    return 0;
}

// Byte k of od_tmp with its low bit flipped (k < n bytes held).
fn od_flip(k: u64) -> u64 {
    if k >= OD_TMPN {
        rt_fatal(70);
        return 0;
    }
    let b = od_tmp[k];
    od_tmp[k] = (b ^ 1) & 255;
    return 0;
}

// The last selected dealer (0 when none).
fn od_lastsel() -> u64 {
    let ns = oc_nsel;
    if ns == 0 || ns > DK_MAXD {
        return 0;
    }
    return oc_sel[ns - 1];
}

// Parse-back and canaries in the last matched epoch od_le.
fn od_checks() -> u64 {
    let e = od_le;
    let h = od_lh;
    let lcn = od_n(od_lcurn);
    ep_cpy(bufaddr(od_cur), bufaddr(od_lcur), lcn);
    od_curn = lcn;
    // our outcome read back by epoch.tl: the fields the validator uses
    od_round(e, h, U64_ALL, 1000);
    let n = od_outcome(e);
    let ok = 0;
    if ep_outcome(bufaddr(od_out), n) == 1 && ep_o_epoch == wadd(e, 1) {
        let pt = ep_o_t;
        let pc = ep_o_coef;
        let pnn = ep_o_nnext;
        let pp = ep_o_nplayers;
        let lbn = od_n(od_lbn);
        if ep_outcome(bufaddr(od_lb), lbn) == 1 && pt == ep_o_t && pnn == ep_o_nnext && pp == ep_o_nplayers && pt <= EP_SCAP {
            let cn = 96 * pt;
            if ep_eq(od_win(bufaddr(od_out), EP_SCAP, pc, cn), od_win(bufaddr(od_lb), EP_SCAP, ep_o_coef, cn), cn) == 1 {
                ok = 1;
            }
        }
    }
    od_expect(ok, bufaddr(od_m_pb), 96);
    // a log the tl dealer signs, read back as a log of the round
    ok = 0;
    fr_from_u64(DK_A, 7);
    ct_fr_from_mont(DK_A, DK_A);
    let sh = mem_sl(bufaddr(od_tmp), OD_TMPN, 60000, 32);
    cws_raw_bytes(DK_A, sh, 32);
    if dk_deal_start(1, sh) == 1 {
        let dln = dk_deal_log(mem_sl(bufaddr(od_tmp), OD_TMPN, 32768, DK_LOGCAP));
        if dln <= DK_LOGCAP {
            let lw = mem_sl(bufaddr(od_tmp), OD_TMPN, 32768, dln);
            if oc_parse(lw, dln) == 1 && oc_p_d == dk_d_me && dk_on_log(lw, dln) == 1 {
                ok = 1;
            }
        }
    }
    od_expect(ok, bufaddr(od_m_dl), 96);
    // a log of the previous round
    od_round(e, h, U64_ALL, 1000);
    let pn = od_first_log(wsub(e, 1));
    od_expect(pn > 0 && oc_add(od_tmpw(pn), pn) == 0, bufaddr(od_m_c1), 96);
    // fewer logs than required: the round fails, the Output carries
    od_round(e, h, U64_ALL, 1000);
    let req = oc_required();
    od_round(e, h, U64_ALL, wsub(req, 1));
    n = od_outcome(e);
    ok = 0;
    if od_failed == 1 && ep_outcome(bufaddr(od_out), n) == 1 {
        let o1 = ep_o_out;
        let o1n = ep_o_outn;
        let curn = od_n(od_curn);
        if ep_outcome(bufaddr(od_cur), curn) == 1 && o1n == ep_o_outn {
            if ep_eq(od_win(bufaddr(od_out), EP_SCAP, o1, o1n), od_win(bufaddr(od_cur), EP_SCAP, ep_o_out, o1n), o1n) == 1 {
                let lbn2 = od_n(od_lbn);
                if n != lbn2 || ep_eq(bufaddr(od_out), bufaddr(od_lb), n) == 0 {
                    ok = 1;
                }
            }
        }
    }
    od_expect(ok, bufaddr(od_m_c2), 96);
    // a broken signature; a dealer's second log
    od_round(e, h, U64_ALL, 0);
    let ln = od_first_log(e);
    if ln > 0 {
        od_flip(ln - 1);
    }
    let r1 = oc_add(od_tmpw(ln), ln);
    if ln > 0 {
        od_flip(ln - 1);
    }
    od_expect(ln > 0 && r1 == 0, bufaddr(od_m_c3), 96);
    let r2 = oc_add(od_tmpw(ln), ln);
    let r3 = oc_add(od_tmpw(ln), ln);
    od_expect(r2 == 1 && r3 == 0 && oc_n_dup == 1, bufaddr(od_m_c4), 96);
    // a spare log: without the first selected one the next dealer is
    // selected, and the outcome differs from the block's
    if od_sbn == 0 {
        od_s(bufaddr(od_m_c5n), 96);
        put(10);
        return 0;
    }
    let scn = od_n(od_scurn);
    ep_cpy(bufaddr(od_cur), bufaddr(od_scur), scn);
    od_curn = scn;
    od_round(od_se, od_sh, U64_ALL, 1000);
    od_outcome(od_se);
    let s0 = oc_sel[0];
    let last = od_lastsel();
    od_round(od_se, od_sh, s0, 1000);
    n = od_outcome(od_se);
    ok = 0;
    let sbn = od_n(od_sbn);
    if od_failed == 0 && od_lastsel() > last && (n != sbn || ep_eq(bufaddr(od_out), bufaddr(od_sb), n) == 0) {
        ok = 1;
    }
    od_expect(ok, bufaddr(od_m_c5), 96);
    return 0;
}

// stdin into dst (up to cap bytes): its length.
@span(dst, cap) fn od_read(dst: u64, cap: u64) -> u64 {
    if cap > 1099511627776 || dst > 140737488355328 {
        rt_fatal(3);
        return 0;
    }
    let n = 0;
    let it = 0;
    while it < 1048576 && n < cap fuel 1048576 {
        it = it + 1;
        let r = syscall6(SYS_READ, 0, dst + n, cap - n, 0, 0, 0);
        if slt(r, 0) == 1 || r == 0 {
            break;
        }
        if r > cap - n {
            rt_fatal(3);
            return 0;
        }
        n = n + r;
    }
    return n;
}

// The validator config's next players against the outcome in od_buf
// (bn bytes): 1 when they agree or it does not parse.
fn od_vc_agrees(bn: u64) -> u64 {
    if ep_outcome(bufaddr(od_buf), bn) != 1 {
        return 1;
    }
    let nn = vc_players(bufaddr(od_tmp));
    if nn != ep_o_nnext || nn > 64 {
        return 0;
    }
    let nb = 1 + 32 * nn;
    let nx = ep_o_nextn;
    if nb > nx {
        return 0;
    }
    return ep_eq(od_tmpw(nb), mem_sl(ep_onextw(nx), nx, 0, nb), nb);
}

fn main() -> u64 {
    od_inn = od_read(bufaddr(od_in), OD_INCAP);
    od_nsb[0] = 84;
    od_nsb[1] = 69;
    od_nsb[2] = 77;
    od_nsb[3] = 80;
    od_nsb[4] = 79;
    cwv_init(bufaddr(od_nsb), 5);
    fr_init();
    keccak_init();
    od_sk[0] = 1;
    let inn = od_len();
    let p = 0;
    let nl = 0;
    while nl < OD_NL && p < inn fuel 65536 {
        od_lines[nl] = p;
        nl = nl + 1;
        od_nl = nl;
        let c = od_c(p);
        let a = od_word(p);
        if c == 76 {
            ep_len = od_num(a);
        } else if c == 71 {
            od_curn = od_hex(a, bufaddr(od_cur), EP_SCAP);
            od_have = 1;
            od_cure = 0;
        } else if c == 83 {
            od_hex(a, bufaddr(od_sk), 32);
        } else if c == 86 && od_nv < OD_NV {
            let nv = od_nv;
            od_hex(a, mem_sl(bufaddr(od_vs), OD_VSB, 64 * nv, 32), 32);
            od_hex(od_word(a), mem_sl(bufaddr(od_vs), OD_VSB, 64 * nv + 32, 32), 32);
            od_nv = nv + 1;
        }
        while p < inn && od_c(p) != 10 fuel 4194304 {
            p = p + 1;
        }
        p = p + 1;
    }
    if p < inn {
        rt_fatal(70);
        return 1;
    }
    ed25519_pubkey(bufaddr(od_sk), bufaddr(od_pk));
    dk_init(bufaddr(od_sk), bufaddr(od_pk));
    // every boundary in height order
    let vcok = 1;
    let i = 0;
    while i < nl fuel 65536 {
        let q = od_line(i);
        let qc = od_c(q);
        if qc == 79 || qc == 67 {
            let a = od_word(q);
            let h = od_num(a);
            let bn = od_n(od_hex(od_word(a), bufaddr(od_buf), EP_SCAP));
            let e = ep_of(h);
            if qc == 79 && od_have == 1 && od_cure == e && h == ep_last(e) {
                od_round(e, h, U64_ALL, 1000);
                let n = od_outcome(e);
                od_s(bufaddr(od_m_ep), 8);
                put_num(wadd(e, 1));
                od_s(bufaddr(od_m_logs), 8);
                put_num(oc_n_logs);
                if od_failed == 1 {
                    od_s(bufaddr(od_m_fl), 16);
                } else {
                    od_s(bufaddr(od_m_sel), 16);
                    let ns = oc_nsel;
                    if ns > DK_MAXD {
                        rt_fatal(70);
                        return 1;
                    }
                    let k = 0;
                    while k < ns fuel 64 {
                        if k > 0 {
                            put(',');
                        }
                        put_num(oc_sel[k]);
                        k = k + 1;
                    }
                }
                od_s(bufaddr(od_m_by), 16);
                put_num(n);
                if n == bn && ep_eq(bufaddr(od_out), bufaddr(od_buf), n) == 1 {
                    od_s(bufaddr(od_m_eq), 8);
                    od_ok = wadd(od_ok, 1);
                    if od_failed == 0 {
                        od_le = e;
                        od_lh = h;
                        let curn = od_n(od_curn);
                        ep_cpy(bufaddr(od_lcur), bufaddr(od_cur), curn);
                        od_lcurn = curn;
                        ep_cpy(bufaddr(od_lb), bufaddr(od_buf), bn);
                        od_lbn = bn;
                        if oc_n_logs > oc_required() && od_sbn == 0 {
                            od_se = e;
                            od_sh = h;
                            ep_cpy(bufaddr(od_scur), bufaddr(od_cur), curn);
                            od_scurn = curn;
                            ep_cpy(bufaddr(od_sb), bufaddr(od_buf), bn);
                            od_sbn = bn;
                        }
                    }
                } else {
                    od_s(bufaddr(od_m_ne), 16);
                    od_bad = wadd(od_bad, 1);
                }
                put(10);
                if od_vc_agrees(bn) == 0 {
                    vcok = 0;
                }
            } else {
                od_skip = wadd(od_skip, 1);
            }
            if ep_outcome(bufaddr(od_buf), bn) == 1 && ep_o_epoch == wadd(e, 1) {
                ep_cpy(bufaddr(od_cur), bufaddr(od_buf), bn);
                od_curn = bn;
                od_have = 1;
                od_cure = wadd(e, 1);
            }
        }
        i = i + 1;
    }
    od_s(bufaddr(od_m_sum), 32);
    put_num(od_ok);
    od_s(bufaddr(od_m_of), 8);
    put_num(wadd(od_ok, od_bad));
    put(10);
    if od_bad != 0 || od_ok == 0 {
        od_fail = wadd(od_fail, 1);
    }
    od_expect(vcok, bufaddr(od_m_vc), 96);
    if od_lbn > 0 {
        od_checks();
    }
    flush();
    if od_fail == 0 {
        return 0;
    }
    return 1;
}
