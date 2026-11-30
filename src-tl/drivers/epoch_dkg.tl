// Replays one DKG round the tl validator took part in on a live Tempo
// devnet (src-tl/consensus/fixtures/epoch_dkg.txt on stdin: our ed25519
// secret, the epoch's outcome, the dealings dealers sent us on channel 5,
// their signed logs from block extra data and the boundary's outcome)
// through consensus/epoch.tl and consensus/dkg.tl: every dealing verifies
// and is acknowledged, each dealer log's signature verifies against our
// round summary and carries our ack byte for byte (Tempo's dealers checked
// those acks before logging them), and the selected dealers' dealings
// combine into a share that matches the next epoch's polynomial at our
// index. Canaries: a tampered scalar, a tampered commitment, a tampered log
// signature, a log of another round, a missing dealing and a wrong dealing
// must each be refused. Exits 0 when all hold.

const XD_INCAP = 1048576;  // xd_in's bytes (stdin)
const XD_OCAP = 32768;     // an outcome's bytes
const XD_KMN = 1024;       // a dealing's bytes
const XD_XBN = 4096;       // a log's bytes
const XD_TMPN = 4096;

var xd_in: [u8; XD_INCAP];
var xd_inn: u64;
var xd_sk: [u8; 32];
var xd_pk: [u8; 32];
var xd_o: [u8; XD_OCAP];
var xd_on: u64;
var xd_fail: u64;
var xd_kd: [u8; 512];      // dealings: dealer key, message, length (kept for the canaries)
var xd_km: [u8; 16384];
var xd_kn: [u64; 16];
var xd_kc: u64;
var xd_xb: [u8; 65536];    // logs
var xd_xn: [u64; 16];
var xd_xh: [u64; 16];
var xd_xc: u64;
var xd_nb: [u8; XD_OCAP];
var xd_nbn: u64;
var xd_tmp: [u8; XD_TMPN];
var xd_nsb: [u8; 8];
var xd_id0: [u8; 96];
var xd_sh8: [u8; 32];
var xd_lg: [u8; DK_LOGCAP];
var xd_fk: [u8; 80];
var xd_c0: [u8; 96];

fn xd_nib(c: u64) -> u64 {
    if c >= 48 && c <= 57 {
        return c - 48;
    }
    if c >= 97 && c <= 102 {
        return c - 87;
    }
    return 16;
}

// Input byte p (0 past the buffer, as the zeroed bytes after the input).
fn xd_c(p: u64) -> u64 {
    if p >= XD_INCAP {
        return 0;
    }
    return xd_in[p];
}

// xd_inn, checked against xd_in's size.
fn xd_len() -> u64 {
    let inn = xd_inn;
    if inn > XD_INCAP {
        rt_fatal(70);
        return 0;
    }
    return inn;
}

// Hex at input offset p (up to a non-hex byte) into dst (cap bytes); its
// byte count.
@span(dst, cap) fn xd_hex(p: u64, dst: u64, cap: u64) -> u64 {
    let inn = xd_len();
    if p >= inn {
        return 0;
    }
    let n = 0;
    while n < XD_INCAP && p + 2 * n + 1 < inn && xd_nib(xd_c(p + 2 * n)) < 16 fuel 1048576 {
        if n >= cap {
            rt_fatal(70);
            return 0;
        }
        let v = (xd_nib(xd_c(p + 2 * n)) * 16 + xd_nib(xd_c(p + 2 * n + 1))) & 255;
        mem_st8(dst, cap, n, v);
        n = n + 1;
    }
    return n;
}

fn xd_skip(p: u64) -> u64 {
    let inn = xd_len();
    let q = p;
    while q < inn && xd_c(q) != 32 && xd_c(q) != 10 fuel 1048576 {
        q = q + 1;
    }
    let k = 0;
    while k < 16 && q < inn && xd_c(q) == 32 fuel 16 {
        q = q + 1;
        k = k + 1;
    }
    return q;
}

fn xd_num(p: u64) -> u64 {
    let v = 0;
    let q = p;
    let k = 0;
    while k < 20 && xd_c(q) >= 48 && xd_c(q) <= 57 fuel 20 {
        let c = xd_c(q);
        if c < 48 {
            break;
        }
        v = wadd(wmul(v, 10), c - 48);
        q = wadd(q, 1);
        k = k + 1;
    }
    return v;
}

@span(s, n) fn xd_s(s: u64, n: u64) -> u64 {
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

@span(what, wn) fn xd_expect(ok: u64, what: u64, wn: u64) -> u64 {
    if ok == 1 {
        xd_s(bufaddr(xd_m_ok), 8);
    } else {
        xd_s(bufaddr(xd_m_fail), 8);
        xd_fail = wadd(xd_fail, 1);
    }
    xd_s(what, wn);
    put(10);
    return 0;
}

// The k bytes at p, an address inside the n-byte buffer a (a field
// ep_outcome found in it).
@span(a, n, return, k) fn xd_win(a: u64, n: u64, p: u64, k: u64) -> u64 {
    let off = U64_ALL;    // past the buffer: mem_sl halts
    if p >= a {
        off = p - a;
    }
    return mem_sl(a, n, off, k);
}

// A length kept for one of the XD_OCAP-byte outcome buffers.
fn xd_n(n: u64) -> u64 {
    if n > XD_OCAP {
        rt_fatal(70);
        return 0;
    }
    return n;
}

// dk_round of epoch e from the outcome at xd_o.
fn xd_round0(e: u64) -> u64 {
    let on = xd_n(xd_on);
    ep_outcome(bufaddr(xd_o), on);
    let ocn = ep_o_cn;
    let opn = ep_o_playersn;
    let onn = ep_o_nextn;
    let outn = ep_o_outn;
    return dk_round(e, ep_o_full, xd_win(bufaddr(xd_o), XD_OCAP, ep_o_out, outn), outn, ep_coef(ocn), ocn, ep_o_t, ep_oplayersw(opn), opn, ep_o_nplayers, ep_onextw(onn), onn, ep_o_nnext, 1);
}

// dk_finish with the outcome ep_outcome last read.
fn xd_finish() -> u64 {
    let fcn = ep_o_cn;
    let fdn = ep_o_dealersn;
    let fpn = ep_o_playersn;
    return dk_finish(ep_coef(fcn), fcn, ep_o_t, ep_odealersw(fdn), fdn, ep_o_ndealers, ep_oplayersw(fpn), fpn, ep_o_nplayers);
}

var xd_m_ok: [u8; 8] = "ok   ";
var xd_m_fail: [u8; 8] = "FAIL ";
var xd_m_c1: [u8; 64] = "canary: dealing with a tampered scalar refused";
var xd_m_c2: [u8; 64] = "canary: dealing with a tampered commitment refused";
var xd_m_c3: [u8; 64] = "canary: log with a tampered signature refused";
var xd_m_c4: [u8; 64] = "canary: log checked against another round refused";
var xd_m_c5: [u8; 64] = "canary: finish without one selected dealing fails (missing)";
var xd_m_c6: [u8; 64] = "canary: finish with a wrong dealing fails the share check";
var xd_m_sh: [u8; 64] = "share for the next epoch matches its polynomial";
var xd_m_id: [u8; 64] = "reshare keeps the identity";
var xd_m_acks: [u8; 64] = "every log carries our ack byte for byte";

// Run the round: dk_round from the outcome, the dealings, the logs, then
// finish with the boundary's outcome; 1 when the share checks.
fn xd_round(e: u64, quiet: u64) -> u64 {
    xd_round0(e);
    if quiet == 0 {
        xd_s(bufaddr(xd_l_round), 8);
        put_num(dk_epoch);
        xd_s(bufaddr(xd_l_d), 16);
        put_num(dk_nd);
        xd_s(bufaddr(xd_l_p), 16);
        put_num(dk_np);
        xd_s(bufaddr(xd_l_me), 8);
        put_num(dk_me);
        xd_s(bufaddr(xd_l_q), 16);
        put_num(dk_q);
        put(10);
    }
    let kc = xd_kc;
    if kc > 16 {
        rt_fatal(70);
        return 0;
    }
    let k = 0;
    while k < kc fuel 16 {
        let kn = xd_kn[k];
        if kn > XD_KMN {
            rt_fatal(70);
            return 0;
        }
        let kd = mem_sl(bufaddr(xd_kd), 512, 32 * k, 32);
        let r = dk_on_msg(kd, mem_sl(bufaddr(xd_km), 16384, XD_KMN * k, kn), kn);
        if quiet == 0 {
            xd_s(bufaddr(xd_l_k), 16);
            put_num(dk_dfind(kd));
            put(' ');
            if r == 0 {
                put('b');
                put('a');
                put('d');
            } else if dk_new == 1 {
                put('n');
                put('e');
                put('w');
                put(',');
                put(' ');
                put('a');
                put('c');
                put('k');
                put(' ');
                vd8(mem_sl(dk_reply_m(), 128, 1, 8));
            } else {
                put('r');
                put('e');
                put('s');
                put('e');
                put('n');
                put('t');
                put(',');
                put(' ');
                put('s');
                put('a');
                put('m');
                put('e');
                put(' ');
                put('a');
                put('c');
                put('k');
            }
            put(10);
        }
        k = k + 1;
    }
    let xc = xd_xc;
    if xc > 16 {
        rt_fatal(70);
        return 0;
    }
    let j = 0;
    while j < xc fuel 16 {
        let xn = xd_xn[j];
        if xn > XD_XBN {
            rt_fatal(70);
            return 0;
        }
        let xw = mem_sl(bufaddr(xd_xb), 65536, XD_XBN * j, xn);
        let rl = dk_on_log(xw, xn);
        if quiet == 0 {
            let d = dk_dfind(mem_sl(bufaddr(xd_xb), 65536, XD_XBN * j, 32));
            xd_s(bufaddr(xd_l_x), 16);
            put_num(xd_xh[j]);
            xd_s(bufaddr(xd_l_xd), 16);
            put_num(d);
            put(' ');
            if rl == 1 {
                put('o');
                put('k');
                put(',');
                put(' ');
                put('o');
                put('u');
                put('r');
                put(' ');
                put('a');
                put('c');
                put('k');
                put(' ');
                if d < DK_MAXD && dk_logack[d] == 2 {
                    put('=');
                } else if d < DK_MAXD && dk_logack[d] == 1 {
                    put('!');
                } else {
                    put('-');
                }
            } else {
                put('b');
                put('a');
                put('d');
            }
            put(10);
        }
        j = j + 1;
    }
    ep_outcome(bufaddr(xd_nb), xd_n(xd_nbn));
    return xd_finish();
}

var xd_l_round: [u8; 8] = "round ";
var xd_l_d: [u8; 16] = " dealers ";
var xd_l_p: [u8; 16] = " players ";
var xd_l_me: [u8; 8] = " me ";
var xd_l_q: [u8; 16] = " quorum ";
var xd_l_k: [u8; 16] = "dealing dealer ";
var xd_l_x: [u8; 16] = "log block ";
var xd_l_xd: [u8; 16] = " dealer ";
var xd_hexd: [u8; 16] = "0123456789abcdef";

// The first 8 bytes at a in hex.
@span(a, 8) fn vd8(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let b = mem_ld8(a, 8, i);
        put(xd_hexd[(b >> 4) & 15]);
        put(xd_hexd[b & 15]);
        i = i + 1;
    }
    return 0;
}

// stdin into dst (up to cap bytes): its length.
@span(dst, cap) fn xd_read(dst: u64, cap: u64) -> u64 {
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

// Byte i of a buffer of n bytes at b with its bit m flipped.
@span(b, n) fn xd_flip(b: u64, n: u64, i: u64, m: u64) -> u64 {
    if i >= n {
        rt_fatal(70);
        return 0;
    }
    let v = mem_ld8(b, n, i);
    mem_st8(b, n, i, (v ^ m) & 255);
    return 0;
}

// A dealer index from dk_dfind, checked.
fn xd_d(d: u64) -> u64 {
    if d >= DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    return d;
}

fn main() -> u64 {
    xd_inn = xd_read(bufaddr(xd_in), XD_INCAP);
    xd_nsb[0] = 84;
    xd_nsb[1] = 69;
    xd_nsb[2] = 77;
    xd_nsb[3] = 80;
    xd_nsb[4] = 79;
    cwv_init(bufaddr(xd_nsb), 5);
    fr_init();
    // lines
    let inn = xd_len();
    let p = 0;
    let nl = 0;
    let e0 = 0;
    while nl < 4096 && p < inn fuel 4096 {
        nl = nl + 1;
        let c = xd_c(p);
        let a = xd_skip(p);
        if c == 83 {
            xd_hex(a, bufaddr(xd_sk), 32);
        } else if c == 79 {
            xd_on = xd_hex(a, bufaddr(xd_o), XD_OCAP);
        } else if c == 75 && xd_kc < 16 {
            let kc = xd_kc;
            xd_hex(a, mem_sl(bufaddr(xd_kd), 512, 32 * kc, 32), 32);
            xd_kn[kc] = xd_hex(xd_skip(a), mem_sl(bufaddr(xd_km), 16384, XD_KMN * kc, XD_KMN), XD_KMN);
            xd_kc = kc + 1;
        } else if c == 88 {
            let h = xd_num(a);
            let b = xd_skip(a);
            let n = xd_hex(b, bufaddr(xd_tmp), XD_TMPN);
            if n > XD_TMPN {
                rt_fatal(70);
                return 1;
            }
            if ep_outcome(bufaddr(xd_tmp), n) == 1 {
                ep_cpy(bufaddr(xd_nb), bufaddr(xd_tmp), n);
                xd_nbn = n;
            } else if xd_xc < 16 {
                let xc = xd_xc;
                ep_cpy(mem_sl(bufaddr(xd_xb), 65536, XD_XBN * xc, n), bufaddr(xd_tmp), n);
                xd_xn[xc] = n;
                xd_xh[xc] = h;
                xd_xc = xc + 1;
            }
        }
        while p < inn && xd_c(p) != 10 fuel 1048576 {
            p = p + 1;
        }
        p = p + 1;
    }
    if p < inn {
        rt_fatal(70);
        return 1;
    }
    ed25519_pubkey(bufaddr(xd_sk), bufaddr(xd_pk));
    dk_init(bufaddr(xd_sk), bufaddr(xd_pk));
    if ep_outcome(bufaddr(xd_o), xd_n(xd_on)) != 1 || xd_nbn == 0 {
        xd_s(bufaddr(xd_m_fail), 8);
        put(10);
        flush();
        return 1;
    }
    e0 = ep_o_epoch;
    let icn = ep_o_cn;
    ep_cpy(bufaddr(xd_id0), mem_sl(ep_coef(icn), icn, 0, 96), 96);
    // the round as it happened
    let ok = xd_round(e0, 0);
    let opn306 = ep_o_playersn;
    let me = ep_set_find(ep_oplayersw(opn306), opn306, ep_o_nplayers, bufaddr(xd_pk));
    xd_expect(ok, bufaddr(xd_m_sh), 64);
    let kcn = ep_o_cn;
    xd_expect(ep_eq(mem_sl(ep_coef(kcn), kcn, 0, 96), bufaddr(xd_id0), 96), bufaddr(xd_m_id), 64);
    let all = 1;
    let nd = dk_nd;
    let d = 0;
    while d < nd fuel 64 {
        if dk_logseen[d] == 1 && dk_logack[d] != 2 {
            all = 0;
        }
        d = d + 1;
    }
    if dk_n_logs == 0 {
        all = 0;
    }
    xd_expect(all, bufaddr(xd_m_acks), 64);
    xd_s(bufaddr(xd_l_me), 8);
    put_num(me);
    put(' ');
    // the share's public key (not the share)
    dk_g2_base(dk_share_m(), mem_sl(bufaddr(xd_tmp), XD_TMPN, 0, 96));
    vd8(bufaddr(xd_tmp));
    put(10);
    ep_cpy(bufaddr(xd_sh8), dk_share_m(), 32);
    // dealing in the next round with that share
    xd_dealer(wadd(e0, 1), bufaddr(xd_sh8));
    // canaries
    xd_round(e0, 1);
    let kn0 = xd_kn[0];
    if kn0 == 0 || kn0 > XD_KMN || kn0 <= 100 {
        rt_fatal(70);
        return 1;
    }
    let m0 = mem_sl(bufaddr(xd_km), 16384, 0, kn0);
    let d0 = xd_d(dk_dfind(bufaddr(xd_kd)));
    dk_got[d0] = 0;
    xd_flip(m0, kn0, kn0 - 1, 1);
    xd_expect(1 - min1(dk_on_msg(bufaddr(xd_kd), m0, kn0)), bufaddr(xd_m_c1), 64);
    xd_flip(m0, kn0, kn0 - 1, 1);
    dk_got[d0] = 0;
    xd_flip(m0, kn0, 100, 4);
    xd_expect(1 - min1(dk_on_msg(bufaddr(xd_kd), m0, kn0)), bufaddr(xd_m_c2), 64);
    xd_flip(m0, kn0, 100, 4);
    let xn0 = xd_xn[0];
    if xn0 == 0 || xn0 > XD_XBN {
        rt_fatal(70);
        return 1;
    }
    let x0 = mem_sl(bufaddr(xd_xb), 65536, 0, xn0);
    xd_flip(x0, xn0, xn0 - 1, 1);
    xd_expect(1 - dk_on_log(x0, xn0), bufaddr(xd_m_c3), 64);
    xd_flip(x0, xn0, xn0 - 1, 1);
    // another round: the same logs under epoch e0 + 1's summary
    xd_round0(wadd(e0, 1));
    xd_expect(1 - dk_on_log(x0, xn0), bufaddr(xd_m_c4), 64);
    // a selected dealer's dealing missing (no reveal for us in its log)
    xd_round(e0, 1);
    ep_outcome(bufaddr(xd_nb), xd_n(xd_nbn));
    let sdn = ep_o_dealersn;
    let s0 = xd_d(dk_dfind(ep_set_key(ep_odealersw(sdn), sdn, 0)));
    dk_got[s0] = 0;
    xd_expect(1 - xd_finish(), bufaddr(xd_m_c5), 64);
    let why5 = dk_why;
    // a wrong scalar kept for it (as if storage were corrupted)
    dk_got[s0] = 1;
    xd_flip(dk_priv_m(), DK_32N, 32 * s0 + 31, 1);
    dk_logseen[s0] = 0;
    xd_expect(1 - xd_finish(), bufaddr(xd_m_c6), 64);
    put_num(why5);
    put(' ');
    put_num(dk_why);
    put(10);
    flush();
    if xd_fail != 0 {
        return 1;
    }
    return 0;
}

var xd_m_d1: [u8; 64] = "dealer: our dealing passes our player's checks";
var xd_m_d2: [u8; 64] = "dealer: every player's evaluation matches the commitment";
var xd_m_d3: [u8; 64] = "dealer: our signed log verifies as a dealer log";
var xd_m_d4: [u8; 64] = "dealer: a forged ack is refused";
var xd_m_d5: [u8; 64] = "dealer: the same polynomial after a restart";

// The last coefficient of our dealing's commitment (96 bytes).
@span(return, 96) fn xd_dcom_last() -> u64 {
    let q = dk_q;
    if q == 0 || q > DK_MAXD {
        rt_fatal(70);
    }
    return mem_sl(dk_dcom_m(), DK_PUBCAP, wadd(1, wmul(96, wsub(q, 1))), 96);
}

// The round of epoch e (previous = the boundary's outcome) dealt by us.
@span(share, 32) fn xd_dealer(e: u64, share: u64) -> u64 {
    let bn = xd_n(xd_nbn);
    ep_outcome(bufaddr(xd_nb), bn);
    let ocn = ep_o_cn;
    let opn392 = ep_o_playersn;
    let onn392 = ep_o_nextn;
    let outn = ep_o_outn;
    dk_round(e, ep_o_full, xd_win(bufaddr(xd_nb), XD_OCAP, ep_o_out, outn), outn, ep_coef(ocn), ocn, ep_o_t, ep_oplayersw(opn392), opn392, ep_o_nplayers, ep_onextw(onn392), onn392, ep_o_nnext, 1);
    let ok = dk_deal_start(1, share);
    let d = xd_d(dk_d_me);
    let c1 = 0;
    if ok == 1 && dk_got[d] == 1 {
        c1 = 1;
    }
    xd_expect(c1, bufaddr(xd_m_d1), 64);
    let all = ok;
    let np = dk_np;
    let q = dk_q;
    if q > DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    let cq = 96 * q;
    let j = 0;
    while j < np fuel 64 {
        let n = dk_deal_msg(j);
        if n == 0 || dk_g2_eval(mem_sl(dk_dmsg_m(), DK_MSGN, 2, cq), cq, q, j + 1, mem_sl(bufaddr(xd_tmp), XD_TMPN, 0, 96)) == 0 {
            all = 0;
        } else {
            let cn = dk_dcomn;
            dk_g2_base(mem_sl(dk_dmsg_m(), DK_MSGN, 1 + cn, 32), mem_sl(bufaddr(xd_tmp), XD_TMPN, 96, 96));
            if ep_eq(mem_sl(bufaddr(xd_tmp), XD_TMPN, 0, 96), mem_sl(bufaddr(xd_tmp), XD_TMPN, 96, 96), 96) == 0 {
                all = 0;
            }
        }
        j = j + 1;
    }
    xd_expect(all, bufaddr(xd_m_d2), 64);
    let ln = dk_deal_log(bufaddr(xd_lg));
    if ln > DK_LOGCAP {
        rt_fatal(70);
        return 0;
    }
    xd_expect(dk_on_log(mem_sl(bufaddr(xd_lg), DK_LOGCAP, 0, ln), ln), bufaddr(xd_m_d3), 64);
    // an ack from player 0 signed over the wrong summary
    xd_fk[0] = 1;
    ep_cpy(mem_sl(bufaddr(xd_fk), 80, 1, 64), mem_sl(dk_ack_m(), DK_64N, 64 * d, 64), 64);
    let p0 = dk_pkey(0);
    xd_expect(1 - dk_on_ack(p0, bufaddr(xd_fk), 65), bufaddr(xd_m_d4), 64);
    ep_cpy(bufaddr(xd_c0), xd_dcom_last(), 96);
    dk_deal_start(1, share);
    xd_expect(ep_eq(bufaddr(xd_c0), xd_dcom_last(), 96), bufaddr(xd_m_d5), 64);
    put('d');
    put(' ');
    put_num(d);
    put(' ');
    vd8(xd_dcom_last());
    put(' ');
    put_num(ln);
    put(10);
    return 0;
}

fn min1(v: u64) -> u64 {
    if v > 0 {
        return 1;
    }
    return 0;
}
