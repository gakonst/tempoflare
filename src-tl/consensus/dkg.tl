// The DKG player of the tl validator (tl0): commonware-cryptography
// 2026.10.0's Feldman/Desmedt reshare (bls12381::dkg::feldman_desmedt,
// MinSig, N3f1, Mode::NonZeroCounter) as Tempo's DKG actor runs it (tempo
// crates/consensus/src/dkg/manager), from the player's side: verify each
// dealer's dealing, acknowledge it, and at the epoch boundary combine the
// selected dealers' dealings into the share of the next epoch. Build after
// crypto (bls12381_*, sha256, sha512, ed25519, blake3, transcript),
// consensus/codec.tl, verify.tl, sign.tl and consensus/epoch.tl. Names dk_.
//
// Round (Info) of epoch e: namespace "TEMPO", round = e, previous = epoch
// e's Output (none for a full DKG), dealers = its players, players = its
// next_players, reveal V1 (T12 at the epoch's boundary). Its summary is
//   Transcript::new("_COMMONWARE_CRYPTOGRAPHY_BLS12381_DKG", V0)
//   .commit("TEMPO").commit(e as u64 BE).commit(Option<Output>)
//   .commit(dealers).commit(players)[.commit(80 01): the modes (mode 0,
//   reveal 1); nothing for reveal V0].
//
// Wire (p2p channel 5, epoch-muxed): Dealer = 00 || DealerPubMsg (the
// dealer's commitment: UInt t, t compressed G2 points) || DealerPrivMsg (a
// 32-byte big-endian scalar, nonzero, canonical); Ack = 01 || 64-byte
// ed25519 signature. A dealing from dealer d is valid when its commitment
// has t = quorum(players) coefficients, a non-identity leading one, a
// constant term equal to the previous polynomial at d + 1 (reshare), and
// commitment(me + 1) = scalar * G2. The ack signs (ed25519, empty
// commonware namespace) the summary of
//   Transcript::resume(summary).fork("ack").commit(dealer key)
//   .commit(commitment).
// A dealer's signed log (block extra data) = dealer key || commitment ||
// results (00 Map<player key, 00 ack sig | 01 revealed scalar> | 01 too
// many reveals) || signature over resume(summary).fork("log").commit(log).
//
// Finalize (Player::finalize for the boundary's outcome): the selected
// dealers are the outcome Output's dealers; our dealing from each is the
// one we acknowledged, or the scalar its log reveals for us (when we hold
// none, or its log commits to another commitment); the share is their
// Lagrange combination at 0 over x = dealer index + 1 (a full DKG sums
// them), checked against the outcome's polynomial at our index + 1.
//
//   dk_init(sk, pk)             our ed25519 secret and key (32 bytes each)
//   dk_round(e, full, out, outn, coef, t, dealers, nd, players, np, v1)
//                               start the round of epoch e (set encodings
//                               as consensus/epoch.tl keeps them)
//   dk_on_msg(from, m, n)       a channel-5 message from the member with key
//                               from: the Ack reply's length (0 none), the
//                               reply at dk_reply; dk_new = 1 for a new
//                               dealing; a dealer's dealing again gets the
//                               same ack, a different one from it none
//   dk_jfd                      where dealings are appended (fdatasync)
//                               before their ack goes out (0: nowhere);
//                               dk_replay(b, n) reapplies a journal's
//                               records of the round
//   dk_on_log(x, n)             a block's extra data: 1 when it is a dealer
//                               log of this round with a valid signature
//   dk_finish(coef, t, dealers, nd, players, np)
//                               1 when the outcome's share for us is in
//                               dk_share (32 bytes, big-endian), checked
//                               against coef; else dk_why says why not
//   dk_g2_eval(coef, cn, t, x, out) the polynomial of t compressed G2
//                               coefficients at x, compressed into out
// and the dealer's side below (dk_deal_*).

const DK_MAXD = 64;
const DK_PUBCAP = 6400;
@slots(fe, 6) const DK_ACC = 8610;
@slots(fe, 6) const DK_TMP = 8616;
@slots(fe, 4) const DK_AFF = 8622;
@slots(fe, 2) const DK_RAW = 8626;
@slots(fe, 1) const DK_X = 8628;
@slots(fe, 1) const DK_SK = 8629;
@slots(fe, 1) const DK_S = 8641;
@slots(fe, 1) const DK_SM = 8642;
@slots(fe, 1) const DK_PR = 8643;
@slots(fe, 1) const DK_SUM = 8644;

// dk_why: why dk_finish gave no share
enum DkWhy {
    None,
    Noplayer,
    Dealer,
    Missing,
    Lagrange,
    Check,
    Round,
}

var dk_ns: [u8; 40] = "_COMMONWARE_CRYPTOGRAPHY_BLS12381_DKG";
var dk_app: [u8; 8] = "TEMPO";
var dk_lack: [u8; 4] = "ack";
var dk_llog: [u8; 4] = "log";
var dk_rhex: [u8; 72] = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";

var dk_ready: u64;
var dk_sk: u64;
var dk_pk: u64;
var dk_tr: u64;
var dk_buf: u64;
var dk_sum: u64;
var dk_tmp: u64;
var dk_e1: u64;
var dk_e2: u64;
var dk_r: u64;
var dk_share: u64;
var dk_reply: u64;
var dk_jfd: u64;
var dk_jrec: [u8; 6464];    // DK_JRECN: one journal record

var dk_on: u64;
var dk_epoch: Epoch;
var dk_full: u64;
var dk_pcoef: u64;
var dk_pcn: u64;
var dk_pt: u64;
var dk_dealers: u64;
var dk_dealersn: u64;
@range(DK_MAXD) var dk_nd: u64;
var dk_players: u64;
var dk_playersn: u64;
@range(DK_MAXD) var dk_np: u64;
var dk_me: u64;
var dk_q: u64;
var dk_new: u64;
var dk_why: DkWhy;

var dk_got: [u64; DK_MAXD];
@range(DK_PUBCAP) var dk_publen: [u64; DK_MAXD];
var dk_logseen: [u64; DK_MAXD];
var dk_hasrev: [u64; DK_MAXD];
var dk_logack: [u64; DK_MAXD];   // 1 its log carries an ack of ours, 2 our ack byte for byte
var dk_pub: u64;
var dk_priv: u64;
var dk_ack: u64;
var dk_lph: u64;
var dk_rev: u64;

var dk_n_deal: u64;
var dk_n_bad: u64;
var dk_n_ack: u64;
var dk_n_logs: u64;
var dk_n_logbad: u64;
var dk_n_logack: u64;
var dk_n_rev: u64;
var dk_n_used_rev: u64;


// Spans (bytes) of the buffers dk_init and dk_deal_start allocate.
const DK_BUFN = 65536;
const DK_JRECN = 6464;
const DK_PUBN = 409600;
const DK_32N = 2048;
const DK_64N = 4096;
const DK_MSGN = 6464;
// dk_deal_log writes at most 32 + 6145 + 2 + 32 * 64 + 1 + 65 * 64 + 64 bytes.
const DK_LOGCAP = 16384;
const DK_TMAX = 192153584101141162;   // 96 * DK_TMAX < 2^64
const DK_LOGP65 = 16319;    // DK_LOGCAP - 65
const DK_LOGP64 = 16320;    // DK_LOGCAP - 64
const DK_DEALMAX = 6433;   // 1 + DK_PUBCAP + 32
const DK_OUTMAX = 18446744073709551551;   // 2^64 - 1 - 64

// Crypto (legacy files the checker cannot follow): one trusted wrapper each.
@total @span(t, TR_BYTES, ns, n) fn dkx_tr_new(t: u64, ns: u64, n: u64, ver: u64) -> u64 {
    return tr_new(t, ns, n, ver);
}

@total @span(t, TR_BYTES, data, n) fn dkx_tr_commit(t: u64, data: u64, n: u64) -> u64 {
    return tr_commit(t, data, n);
}

@total @span(t, TR_BYTES, sum, 32) fn dkx_tr_resume(t: u64, sum: u64, ver: u64) -> u64 {
    return tr_resume(t, sum, ver);
}

@total @span(t, TR_BYTES, label, n, dst, TR_BYTES) fn dkx_tr_fork(t: u64, label: u64, n: u64, dst: u64) -> u64 {
    return tr_fork(t, label, n, dst);
}

@total @span(t, TR_BYTES, out, 32) fn dkx_tr_summarize(t: u64, out: u64) -> u64 {
    return tr_summarize(t, out);
}

@span(sk, 32, ns, nslen, msg, n, out, 64) @pre(nslen <= 1099511627776 && n <= 1099511627776) fn dkx_sign_ns(sk: u64, ns: u64, nslen: u64, msg: u64, n: u64, out: u64) -> u64 {
    return ed25519_sign_ns(sk, ns, nslen, msg, n, out);
}

@span(pk, 32, ns, nslen, msg, n, sig, 64) @pre(nslen <= 1099511627776 && n <= 1099511627776) fn dkx_verify_ns(pk: u64, ns: u64, nslen: u64, msg: u64, n: u64, sig: u64) -> u64 {
    return ed25519_verify_ns(pk, ns, nslen, msg, n, sig);
}

@trusted("call into crypto (bls12381_fr): d, a and b are fe slot indices, which its @slots checks, not addresses") fn dkx_fr_from_u64(d: u64, v: u64) -> u64 {
    return fr_from_u64(d, v);
}

@trusted("call into crypto (bls12381_fr): d, a and b are fe slot indices, which its @slots checks, not addresses") fn dkx_fr_mul(d: u64, a: u64, b: u64) -> u64 {
    return ct_fr_mul(d, a, b);
}

@trusted("call into crypto (bls12381_fr): d, a and b are fe slot indices, which its @slots checks, not addresses") fn dkx_fr_add(d: u64, a: u64, b: u64) -> u64 {
    return ct_fr_add(d, a, b);
}

@trusted("call into crypto (bls12381_fr): d, a and b are fe slot indices, which its @slots checks, not addresses") fn dkx_fr_to_mont(d: u64, a: u64) -> u64 {
    return ct_fr_to_mont(d, a);
}

@trusted("call into crypto (bls12381_fr): d, a and b are fe slot indices, which its @slots checks, not addresses") fn dkx_fr_from_mont(d: u64, a: u64) -> u64 {
    return ct_fr_from_mont(d, a);
}

@total fn dkx_lagrange0(n: u64) -> u64 {
    return th_lagrange0(n);
}

// The world seam of the DKG journal (tl0c/det.tl).
world dkg_disk { disk: dkx_fdatasync; }

@trusted("fdatasync(2) syscall") fn dkx_fdatasync(fd: u64) -> u64 {
    return syscall6(75, fd, 0, 0, 0, 0, 0);
}

// v + 1 for a counter (it never reaches 2^64 - 1: halt where it would trap).
fn dk_inc(v: u64) -> u64 {
    if v < U64_ALL {
        return v + 1;
    }
    rt_fatal(70);
    return 0;
}

fn dk_hexval(c: u64) -> u64 {
    if c >= 48 && c <= 57 {
        return c - 48;
    }
    if c >= 87 {
        return c - 87;
    }
    rt_fatal(70);
    return 0;
}

@span(return, DK_BUFN) fn dk_buf_m() -> u64 {
    if dk_buf == 0 { rt_fatal(70); return 0; }
    return dk_buf;
}
@span(return, 32) fn dk_sum_m() -> u64 {
    if dk_sum == 0 { rt_fatal(70); return 0; }
    return dk_sum;
}
@span(return, TR_BYTES) fn dk_tr_m() -> u64 {
    if dk_tr == 0 { rt_fatal(70); return 0; }
    return dk_tr;
}
@span(return, 32) fn dk_dsum_m() -> u64 {
    if dk_dsum == 0 { rt_fatal(70); return 0; }
    return dk_dsum;
}
@span(return, 64) fn dk_tmp_m() -> u64 {
    if dk_tmp == 0 { rt_fatal(70); return 0; }
    return dk_tmp;
}
@span(return, 96) fn dk_e1_m() -> u64 {
    if dk_e1 == 0 { rt_fatal(70); return 0; }
    return dk_e1;
}
@span(return, 96) fn dk_e2_m() -> u64 {
    if dk_e2 == 0 { rt_fatal(70); return 0; }
    return dk_e2;
}
@span(return, 32) fn dk_r_m() -> u64 {
    if dk_r == 0 { rt_fatal(70); return 0; }
    return dk_r;
}
// ct-secret: return
@span(return, 32) fn dk_share_m() -> u64 {
    if dk_share == 0 { rt_fatal(70); return 0; }
    return dk_share;
}
@span(return, 128) fn dk_reply_m() -> u64 {
    if dk_reply == 0 { rt_fatal(70); return 0; }
    return dk_reply;
}
@span(return, DK_PUBN) fn dk_pub_m() -> u64 {
    if dk_pub == 0 { rt_fatal(70); return 0; }
    return dk_pub;
}
// ct-secret: return
@span(return, DK_32N) fn dk_priv_m() -> u64 {
    if dk_priv == 0 { rt_fatal(70); return 0; }
    return dk_priv;
}
@span(return, DK_64N) fn dk_ack_m() -> u64 {
    if dk_ack == 0 { rt_fatal(70); return 0; }
    return dk_ack;
}
@span(return, DK_32N) fn dk_lph_m() -> u64 {
    if dk_lph == 0 { rt_fatal(70); return 0; }
    return dk_lph;
}
@span(return, DK_32N) fn dk_rev_m() -> u64 {
    if dk_rev == 0 { rt_fatal(70); return 0; }
    return dk_rev;
}
@trusted("dk_sk is 0 or the 32-byte key dk_init was given (its only assignment; dk_init's @span makes its callers prove 32 bytes); halts on 0") @span(return, 32) fn dk_sk_m() -> u64 {
    if dk_sk == 0 { rt_fatal(70); return 0; }
    return dk_sk;
}
@trusted("dk_pk is 0 or the 32-byte key dk_init was given (its only assignment; dk_init's @span makes its callers prove 32 bytes); halts on 0") @span(return, 32) fn dk_pk_m() -> u64 {
    if dk_pk == 0 { rt_fatal(70); return 0; }
    return dk_pk;
}

@span(sk, 32, pk, 32) fn dk_init(sk: u64, pk: u64) -> u64 {
    if dk_ready == 1 {
        return 0;
    }
    dk_sk = sk;
    dk_pk = pk;
    dk_tr = mem_alloc8(TR_BYTES);
    dk_buf = mem_alloc8(DK_BUFN);
    dk_sum = mem_alloc8(32);
    dk_tmp = mem_alloc8(64);
    dk_e1 = mem_alloc8(96);
    dk_e2 = mem_alloc8(96);
    dk_r = mem_alloc8(32);
    dk_share = mem_alloc8(32);
    dk_reply = mem_alloc8(128);
    dk_pub = mem_alloc8(DK_PUBN);
    dk_priv = mem_alloc8(DK_32N);
    dk_ack = mem_alloc8(DK_64N);
    dk_lph = mem_alloc8(DK_32N);
    dk_rev = mem_alloc8(DK_32N);
    let i = 0;
    while i < 32 fuel 32 {
        // hex digits: each value is below 16
        let hi = dk_hexval(dk_rhex[2 * i]) & 15;
        let lo = dk_hexval(dk_rhex[2 * i + 1]) & 15;
        mem_st8(dk_r_m(), 32, i, hi * 16 + lo);
        i = i + 1;
    }
    dk_ready = 1;
    return 0;
}

// N3f1 quorum of n: n - (n - 1) / 3.
fn dk_quorum(n: u64) -> u64 {
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    let a = (n - 1) / 3;
    if a <= n {
        return n - a;
    }
    rt_fatal(70);
    return 0;
}

// Projective G2 point p compressed into out (96 bytes).
@slots(fe, p) @span(out, 96)
fn dk_g2_out(p: u64, out: u64) -> u64 {
    // ct-declassify: the points it compresses are published (commitments and public keys)
    let inf = cwx_ct_g2_to_affine(DK_AFF, p);
    cwx_g2_compress(DK_RAW, DK_AFF, inf);
    cws_raw_bytes(DK_RAW, out, 48);
    cws_raw_bytes(DK_RAW + 1, out + 48, 48);
    return 0;
}

// Compressed G2 at a into projective slot d; 1 ok.
@slots(fe, d) @span(a, 96)
fn dk_g2_in(d: u64, a: u64) -> u64 {
    cwv_load(DK_RAW, a, 48);
    cwv_load(DK_RAW + 1, a + 48, 48);
    if cwx_g2_decompress(DK_AFF, DK_RAW) != 1 {
        return 0;
    }
    cwx_ct_g2_from_affine(d, DK_AFF);
    return 1;
}

@span(coef, cn, out, 96) fn dk_g2_evaln(coef: u64, cn: u64, t: u64, x: u64, out: u64) -> u64 {
    if t == 0 {
        return 0;
    }
    // coef + 96 * (t - 1) trapped past 2^64
    if t > DK_TMAX {
        rt_fatal(70);
        return 0;
    }
    if cn != 96 * t {
        rt_fatal(70);
        return 0;
    }
    let m = t - 1;
    let off = 96 * m;
    if off > cn {
        rt_fatal(70);
        return 0;
    }
    if dk_g2_in(DK_ACC, mem_sl(coef, cn, off, 96)) == 0 {
        return 0;
    }
    let j = m;
    let k = 0;
    while j > 0 && k < 256 fuel 256 {
        j = j - 1;
        // j counts down from m: j < m, inside the t coefficients
        if j >= m {
            rt_fatal(70);
            return 0;
        }
        let oj = 96 * j;
        if oj > cn {
            rt_fatal(70);
            return 0;
        }
        cwx_fp_zero_raw(DK_X);
        fe[DK_X * NL] = x;
        cwx_ct_g2_mul(DK_ACC, DK_ACC, DK_X);
        if dk_g2_in(DK_TMP, mem_sl(coef, cn, oj, 96)) == 0 {
            return 0;
        }
        cwx_ct_g2_add(DK_TMP, DK_ACC, DK_TMP);
        cwx_ct_g2_copy(DK_ACC, DK_TMP);
        k = k + 1;
    }
    // more than 256 steps ran out of fuel (trapped): halt
    if j > 0 {
        rt_fatal(70);
        return 0;
    }
    dk_g2_out(DK_ACC, out);
    return 1;
}

// dk_g2_evaln over coefficients the caller knows by t alone.
@span(coef, cn, out, 96) fn dk_g2_eval(coef: u64, cn: u64, t: u64, x: u64, out: u64) -> u64 {
    if t == 0 {
        return 0;
    }
    if t > DK_TMAX || cn != 96 * t {
        rt_fatal(70);
        return 0;
    }
    return dk_g2_evaln(coef, cn, t, x, out);
}

// scalar (32 bytes BE at s) * G2, compressed into out.
@span(s, 32, out, 96) fn dk_g2_base(s: u64, out: u64) -> u64 {
    cwv_load(DK_SK, s, 32);
    cwx_ct_g2_from_affine(DK_TMP, S_G2GEN);
    cwx_ct_g2_mul(DK_ACC, DK_TMP, DK_SK);
    dk_g2_out(DK_ACC, out);
    return 0;
}

// 1 when the 32-byte big-endian scalar at s is in 1..r-1, in constant time
// (s is a dealer's private share): s - r over all 32 bytes from the last
// (its final borrow is s < r) and the OR of every byte (s != 0), decided
// once at the end.
@span(s, 32) fn dk_scalar_ok(s: u64) -> u64 {
    let r = dk_r_m();
    let w = 0;
    let nz = 0;
    let i = 0;
    while i < 32 fuel 32 {
        let k = 31 - i;
        let x = mem_ld8(s, 32, k);
        w = wsub(wsub(x, mem_ld8(r, 32, k)), w) >> 63;
        nz = nz | x;
        i = i + 1;
    }
    return w & ((nz | wsub(0, nz)) >> 63);
}

// UInt at buf + pos of the end-byte buf (canonical, 32 bits); sets cw_pos past it.
@span(buf, end) fn dk_uint(buf: u64, pos: u64, end: u64) -> u64 {
    cw_pos = pos;
    cw_end = end;
    cw_err = 0;
    return cw_uint_s(buf, end, 32);
}

// dk_pcoef as the n-byte span dk_round proved it (@span(coef, cn)).
@trusted("dk_pcoef / dk_pcn are dk_round's coef and cn, set together from its @span(coef, cn) (their only assignment) and kept mapped by its caller for the round; halts unless n is dk_pcn and dk_pcoef is set") @span(return, n) fn dk_pcoef_of(n: u64) -> u64 {
    if n != dk_pcn || dk_pcoef == 0 {
        rt_fatal(70);
        return 0;
    }
    return dk_pcoef;
}

// dk_dealers / dk_players as the n-byte spans dk_round proved them.
@trusted("dk_dealers / dk_dealersn are dk_round's dealers and dn, set together from its @span(dealers, dn) (their only assignment) and kept mapped by its caller for the round; halts unless n is dk_dealersn") @span(return, n) fn dk_dealersw(n: u64) -> u64 {
    if n != dk_dealersn {
        rt_fatal(70);
        return 0;
    }
    return dk_dealers;
}

@trusted("dk_players / dk_playersn are dk_round's players and pn, set together from its @span(players, pn) (their only assignment) and kept mapped by its caller for the round; halts unless n is dk_playersn") @span(return, n) fn dk_playersw(n: u64) -> u64 {
    if n != dk_playersn {
        rt_fatal(70);
        return 0;
    }
    return dk_players;
}

// Key i of the round's dealers (halts past their count).
@span(return, 32) fn dk_dkey(i: u64) -> u64 {
    let sn = dk_dealersn;
    return ep_set_key(dk_dealersw(sn), sn, i);
}

@span(return, 32) fn dk_pkey(i: u64) -> u64 {
    let sn = dk_playersn;
    return ep_set_key(dk_playersw(sn), sn, i);
}

// Index of key k in the round's dealers / players, or U64_ALL.
@span(k, 32) fn dk_dfind(k: u64) -> u64 {
    let sn = dk_dealersn;
    return ep_set_find(dk_dealersw(sn), sn, dk_nd, k);
}

@span(k, 32) fn dk_pfind(k: u64) -> u64 {
    let sn = dk_playersn;
    return ep_set_find(dk_playersw(sn), sn, dk_np, k);
}

// The first len bytes of the round's player keys.
@span(return, len) fn dk_pkn(len: Len) -> u64 {
    let sn = dk_playersn;
    return ep_set_kn(dk_playersw(sn), sn, 0, len);
}

@span(out, outn, coef, cn, dealers, dn, players, pn) fn dk_round(e: u64, full: u64, out: u64, outn: u64, coef: u64, cn: u64, t: u64, dealers: u64, dn: u64, nd: u64, players: u64, pn: u64, np: u64, v1: u64) -> u64 {
    dk_on = 0;
    // outn + 64 trapped past 2^64
    if outn > DK_OUTMAX {
        rt_fatal(70);
        return 0;
    }
    if t > DK_TMAX || cn != 96 * t {
        rt_fatal(70);
        return 0;
    }
    if nd > DK_MAXD || np > DK_MAXD || outn + 64 > DK_BUFN {
        return 0;
    }
    dk_epoch = e;
    dk_full = full;
    dk_pcoef = coef;
    dk_pcn = cn;
    dk_pt = t;
    dk_dealers = dealers;
    dk_dealersn = dn;
    dk_nd = nd;
    dk_players = players;
    dk_playersn = pn;
    dk_np = np;
    dk_me = ep_set_find(players, pn, np, dk_pk_m());
    dk_q = dk_quorum(np);
    let i = 0;
    while i < DK_MAXD fuel DK_MAXD {
        dk_got[i] = 0;
        dk_logseen[i] = 0;
        dk_hasrev[i] = 0;
        dk_logack[i] = 0;
        i = i + 1;
    }
    let t0 = dk_tr_m();
    dkx_tr_new(t0, dk_ns, 37, TR_V0);
    dkx_tr_commit(t0, dk_app, 5);
    i = 0;
    while i < 8 fuel 8 {
        mem_st8(dk_buf_m(), DK_BUFN, i, (e >> (8 * (7 - i))) & 255);
        i = i + 1;
    }
    dkx_tr_commit(t0, dk_buf_m(), 8);
    if full == 1 {
        mem_st8(dk_buf_m(), DK_BUFN, 0, 0);
        dkx_tr_commit(t0, dk_buf_m(), 1);
    } else {
        mem_st8(dk_buf_m(), DK_BUFN, 0, 1);
        ep_cpy(mem_sl(dk_buf_m(), DK_BUFN, 1, outn), out, outn);
        let on1 = outn + 1;
        dkx_tr_commit(t0, mem_sl(dk_buf_m(), DK_BUFN, 0, on1), on1);
    }
    let dl = 1 + 32 * nd;
    dkx_tr_commit(t0, mem_sl(dealers, dn, 0, dl), dl);
    let pl = 1 + 32 * np;
    dkx_tr_commit(t0, mem_sl(players, pn, 0, pl), pl);
    if v1 == 1 {
        mem_st8(dk_buf_m(), DK_BUFN, 0, 128);
        mem_st8(dk_buf_m(), DK_BUFN, 1, 1);
        dkx_tr_commit(t0, dk_buf_m(), 2);
    }
    dkx_tr_summarize(t0, dk_sum_m());
    dk_on = 1;
    return 1;
}

// The commitment at c (UInt t, t points; n bytes in all): 1 when it has
// dk_q coefficients, a non-identity leading one and (reshare) the constant
// term of dealer d's previous share key.
@pre(d < DK_MAXD && n <= DK_PUBCAP) @span(c, n)
fn dk_check_pub(d: u64, c: u64, n: u64) -> u64 {
    let t = dk_uint(c, 0, n);
    let pos = cw_pos;
    // dk_q <= DK_MAXD, and cw_pos <= n after a UInt read without error
    if cw_err != 0 || t != dk_q || t == 0 || t > DK_MAXD || pos > n {
        return 0;
    }
    if pos + 96 * t != n {
        return 0;
    }
    let lead = pos + 96 * (t - 1);
    if lead >= n {
        rt_fatal(70);
        return 0;
    }
    let p = mem_sl(c, n, pos, 96);
    // compressed infinity: flag bit 0x40 of the first byte
    if (mem_ld8(c, n, lead) & 64) != 0 {
        return 0;
    }
    if dk_full == 0 {
        let pcn0 = dk_pcn;
        if dk_g2_eval(dk_pcoef_of(pcn0), pcn0, dk_pt, d + 1, dk_e1_m()) == 0 {
            return 0;
        }
        if ep_eq(dk_e1_m(), p, 96) == 0 {
            return 0;
        }
    }
    return 1;
}

// commitment c (n bytes) at x = me + 1 equals scalar s * G2.
@span(c, n, s, 32) fn dk_check_priv(c: u64, n: u64, s: u64) -> u64 {
    let t = dk_uint(c, 0, n);
    let pos = cw_pos;
    let me = dk_me;
    // after dk_check_pub: cw_pos <= n; a dealing is taken only with dk_me set
    if pos > n || me >= DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    if t == 0 {
        return 0;
    }
    if t > DK_TMAX {
        rt_fatal(70);
        return 0;
    }
    let tn = 96 * t;
    if dk_g2_evaln(mem_sl(c, n, pos, tn), tn, t, me + 1, dk_e1_m()) == 0 {
        return 0;
    }
    dk_g2_base(s, dk_e2_m());
    return ep_eq(dk_e1_m(), dk_e2_m(), 96);
}

// Our ack of dealer d's commitment c (n bytes) into dk_ack + 64 d.
@pre(d < DK_MAXD) @span(c, n)
fn dk_sign_ack(d: u64, c: u64, n: u64) -> u64 {
    dkx_tr_resume(dk_tr_m(), dk_sum_m(), TR_V0);
    dkx_tr_fork(dk_tr_m(), dk_lack, 3, dk_tr_m());
    dkx_tr_commit(dk_tr_m(), dk_dkey(d), 32);
    dkx_tr_commit(dk_tr_m(), c, n);
    dkx_tr_summarize(dk_tr_m(), dk_tmp_m());
    dkx_sign_ns(dk_sk_m(), dk_tmp_m(), 0, dk_tmp_m(), 32, dk_ack_m() + 64 * d);
    return 0;
}

@effect(ack) @pre(d < DK_MAXD) fn dk_put_ack(d: u64) -> u64 {
    mem_st8(dk_reply_m(), 128, 0, 1);
    ep_cpy(dk_reply_m() + 1, dk_ack_m() + 64 * d, 64);
    return 65;
}

// Journal record: epoch, dealer, commitment length (8 bytes LE each), the
// commitment, the scalar.
@pre(d < DK_MAXD)
fn dk_persist(d: u64) -> u64 {
    if dk_jfd == 0 {
        return 0;
    }
    let r = bufaddr(dk_jrec);
    let pl = dk_publen[d];
    if pl > DK_PUBCAP {
        rt_fatal(70);
        return 0;
    }
    mem_put_le64(r, dk_epoch);
    mem_put_le64(r + 8, d);
    mem_put_le64(r + 16, pl);
    ep_cpy(r + 24, dk_pub_m() + DK_PUBCAP * d, pl);
    ep_cpy(r + 24 + pl, dk_priv_m() + 32 * d, 32);
    let len = 24 + pl + 32;
    let k = 0;
    let it = 0;
    while k < len && it < 1024 fuel 1024 {
        let w = sys_write_part(dk_jfd, r, k, len);
        if slt(w, 0) == 1 || w == 0 {
            return 0;
        }
        let room = len - k;
        if w > room {
            k = len;
        } else {
            k = k + w;
        }
        it = it + 1;
    }
    // more than 1024 writes ran out of fuel (trapped): halt
    if k < len {
        rt_fatal(70);
        return 0;
    }
    dkx_fdatasync(dk_jfd);
    return 1;
}

// A dealing (commitment c, n bytes; scalar s) from dealer d: 1 accepted.
// ct-secret: s
@pre(d < DK_MAXD) @span(c, n, s, 32)
fn dk_take(d: u64, c: u64, n: u64, s: u64) -> u64 {
    if n > DK_PUBCAP {
        return 0;
    }
    // ct-declassify: the share's validity: the dealer learns it from our ack or its absence
    if dk_scalar_ok(s) == 0 {
        return 0;
    }
    if dk_check_pub(d, c, n) == 0 || dk_check_priv(c, n, s) == 0 {
        return 0;
    }
    ep_cpy(dk_pub_m() + DK_PUBCAP * d, c, n);
    dk_publen[d] = n;
    ep_cpy(dk_priv_m() + 32 * d, s, 32);
    dk_sign_ack(d, c, n);
    dk_got[d] = 1;
    return 1;
}

@run @span(from, 32, m, n) fn dk_on_msg(from: u64, m: u64, n: u64) -> u64 {
    dk_new = 0;
    if dk_on == 0 || n < 1 {
        return 0;
    }
    if mem_ld8(m, n, 0) != 0 {
        // an Ack of our dealing
        dk_on_ack(from, m, n);
        return 0;
    }
    let d = dk_dfind(from);
    if d == U64_ALL || dk_me == U64_ALL {
        dk_n_bad = dk_inc(dk_n_bad);
        return 0;
    }
    // ep_set_find gives an index below dk_nd <= DK_MAXD
    if d >= DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    dk_n_deal = dk_inc(dk_n_deal);
    if dk_got[d] == 1 {
        return dk_reack(d, m, n);
    }
    return dk_fresh(d, m, n);
}

// The dealing m (n bytes) again from dealer d, whose dealing we hold (a
// dealer resends until it has our ack): the same ack; any other dealing
// from it gets none.
@grant(ack) @pre(d < DK_MAXD) @span(m, n) fn dk_reack(d: u64, m: u64, n: u64) -> u64 {
    let pl = dk_publen[d];
    if n != 1 + pl + 32 {
        dk_n_bad = dk_inc(dk_n_bad);
        return 0;
    }
    let sp = 1 + pl;
    if sp > n {
        rt_fatal(70);
        return 0;
    }
    // the share against ours in constant time (ep_eq stops at the first
    // byte that differs)
    // ct-declassify: whether the resent dealing is the one we hold: the dealer learns it from our ack or its absence
    if ep_eq(mem_sl(m, n, 1, pl), dk_pub_m() + DK_PUBCAP * d, pl) == 0 || dk_share_eq(mem_sl(m, n, sp, 32), dk_priv_m() + 32 * d) == 0 {
        dk_n_bad = dk_inc(dk_n_bad);
        return 0;
    }
    dk_n_ack = dk_inc(dk_n_ack);
    return dk_put_ack(d);
}

// 1 when the 32 bytes at a and b are equal, in constant time (b is a share
// we hold).
@span(a, 32, b, 32) fn dk_share_eq(a: u64, b: u64) -> u64 {
    let x = 0;
    let i = 0;
    while i < 32 fuel 32 {
        x = x | (mem_ld8(a, 32, i) ^ mem_ld8(b, 32, i));
        i = i + 1;
    }
    return ((x | wsub(0, x)) >> 63) ^ 1;
}

// The first dealing m (n bytes) from dealer d: acked once dk_take checked
// and kept it.
@grant(ack) @pre(d < DK_MAXD) @span(m, n) fn dk_fresh(d: u64, m: u64, n: u64) -> u64 {
    let t = dk_uint(m, 1, n);
    let pos = cw_pos;
    // a dealing is at most 1 + 5 + 96 * DK_MAXD + 32 bytes: a longer n never
    // matched its length below
    if cw_err != 0 || t == 0 || t > DK_MAXD || n > DK_DEALMAX || pos < 1 || pos > n {
        dk_n_bad = dk_inc(dk_n_bad);
        return 0;
    }
    let cn = pos - 1 + 96 * t;
    if 1 + cn + 32 != n {
        dk_n_bad = dk_inc(dk_n_bad);
        return 0;
    }
    let sp = 1 + cn;
    if sp > n {
        rt_fatal(70);
        return 0;
    }
    if dk_take(d, mem_sl(m, n, 1, cn), cn, mem_sl(m, n, sp, 32)) == 0 {
        dk_n_bad = dk_inc(dk_n_bad);
        return 0;
    }
    dk_persist(d);
    dk_new = 1;
    dk_n_ack = dk_inc(dk_n_ack);
    return dk_put_ack(d);
}

@span(b, n) fn dk_replay(b: u64, n: u64) -> u64 {
    // a buffer in user space is below 2^47 bytes
    if n >= EP_AMAX {
        rt_fatal(70);
        return 0;
    }
    let k = 0;
    let got = 0;
    let it = 0;
    while k < n && it < 4096 fuel 4096 {
        let room = n - k;
        if room < 24 {
            return got;
        }
        let rec = mem_sl(b, n, k, room);
        let e = mem_get_le64(rec);
        let d = mem_get_le64(rec + 8);
        let pl = mem_get_le64(rec + 16);
        if pl > DK_PUBCAP || 24 + pl + 32 > room {
            return got;
        }
        let sp = 24 + pl;
        if sp > room {
            rt_fatal(70);
            return got;
        }
        let nd = dk_nd;
        if dk_on == 1 && e == dk_epoch && d < nd && d < DK_MAXD {
            if dk_got[d] == 0 {
                if dk_take(d, mem_sl(rec, room, 24, pl), pl, mem_sl(rec, room, sp, 32)) == 1 {
                    got = dk_inc(got);
                }
            }
        }
        k = k + 24 + pl + 32;
        it = it + 1;
    }
    // more than 4096 records ran out of fuel (trapped): halt
    if it >= 4096 && k < n {
        if n - k >= 24 {
            rt_fatal(70);
        }
    }
    return got;
}

@run @span(x, n) fn dk_on_log(x: u64, n: u64) -> u64 {
    // a log is at most 32 + 6149 + 1 + 5 + 2048 + 5 + 65 * 64 + 64 bytes: a
    // longer n never matched its length below
    if dk_on == 0 || n < 32 + 1 + 96 + 1 + 64 || n > DK_LOGCAP {
        return 0;
    }
    let d = dk_dfind(mem_sl(x, n, 0, 32));
    if d == U64_ALL {
        return 0;
    }
    if d >= DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    if dk_logseen[d] == 1 {
        return 0;
    }
    let t = dk_uint(x, 32, n);
    let pos = cw_pos;
    if cw_err != 0 || t == 0 || t > DK_MAXD || pos < 32 || pos > n {
        return 0;
    }
    let c = mem_at(x, n, 32);
    let cn = pos - 32 + 96 * t;
    let p = 32 + cn;
    if p >= n {
        return 0;
    }
    let tag = mem_ld8(x, n, p) & 255;
    p = p + 1;
    let kp = 0;
    let nk = 0;
    let vals = 0;
    if tag == 0 {
        nk = dk_uint(x, p, n);
        kp = cw_pos;
        if cw_err != 0 || nk > DK_MAXD || kp > n {
            return 0;
        }
        p = kp + 32 * nk;
        if p > n {
            return 0;
        }
        let nv = dk_uint(x, p, n);
        let vp = cw_pos;
        if cw_err != 0 || nv != nk || vp > n {
            return 0;
        }
        p = vp;
        vals = p;
        let i = 0;
        while i < nk fuel DK_MAXD {
            if p >= n {
                return 0;
            }
            let vt = mem_ld8(x, n, p) & 255;
            if vt == 0 {
                p = p + 65;
            } else if vt == 1 {
                p = p + 33;
            } else {
                return 0;
            }
            i = i + 1;
        }
    } else if tag != 1 {
        return 0;
    }
    // p + 64 == n below needs p <= n
    if p > n {
        return 0;
    }
    if p + 64 != n {
        return 0;
    }
    if p < 32 {
        rt_fatal(70);
        return 0;
    }
    dkx_tr_resume(dk_tr_m(), dk_sum_m(), TR_V0);
    dkx_tr_fork(dk_tr_m(), dk_llog, 3, dk_tr_m());
    let lp = p - 32;
    dkx_tr_commit(dk_tr_m(), mem_sl(x, n, 32, lp), lp);
    dkx_tr_summarize(dk_tr_m(), dk_tmp_m());
    if dkx_verify_ns(x, dk_tmp_m(), 0, dk_tmp_m(), 32, mem_sl(x, n, p, 64)) != 0 {
        dk_n_logbad = dk_inc(dk_n_logbad);
        return 0;
    }
    dk_n_logs = dk_inc(dk_n_logs);
    dk_logseen[d] = 1;
    ep_sha256(mem_sl(x, n, 32, cn), cn, dk_lph_m() + 32 * d);
    if tag == 0 {
        // the checks above hold here: nk <= DK_MAXD, kp <= n
        if nk > DK_MAXD {
            rt_fatal(70);
            return 0;
        }
        if kp > n {
            rt_fatal(70);
            return 0;
        }
        let i = 0;
        let q = vals;
        while i < nk fuel DK_MAXD {
            // the walk above kept every value inside the log
            if q >= n {
                rt_fatal(70);
                return 0;
            }
            let q1 = q + 1;
            let ko = kp + 32 * i;
            if q1 > n || ko > n {
                rt_fatal(70);
                return 0;
            }
            let vt = mem_ld8(x, n, q) & 255;
            if ep_eq(mem_sl(x, n, ko, 32), dk_pk_m(), 32) == 1 {
                if vt == 1 {
                    if dk_scalar_ok(mem_sl(x, n, q1, 32)) == 1 {
                        ep_cpy(dk_rev_m() + 32 * d, mem_sl(x, n, q1, 32), 32);
                        dk_hasrev[d] = 1;
                        dk_n_rev = dk_inc(dk_n_rev);
                    }
                } else {
                    dk_logack[d] = 1;
                    dk_n_logack = dk_inc(dk_n_logack);
                    if dk_got[d] == 1 && ep_eq(mem_sl(x, n, q1, 64), dk_ack_m() + 64 * d, 64) == 1 {
                        dk_logack[d] = 2;
                    }
                }
            }
            if vt == 0 {
                q = q + 65;
            } else {
                q = q + 33;
            }
            i = i + 1;
        }
    }
    return 1;
}

@span(coef, cn, dealers, dn, players, pn) fn dk_finish(coef: u64, cn: u64, t: u64, dealers: u64, dn: u64, nd: u64, players: u64, pn: u64, np: u64) -> u64 {
    dk_why = DkWhy.None;
    if dk_on == 0 {
        dk_why = DkWhy.Round;
        return 0;
    }
    let me = ep_set_find(players, pn, np, dk_pk_m());
    if me == U64_ALL || nd == 0 || nd > TH_MAX {
        dk_why = DkWhy.Noplayer;
        return 0;
    }
    // ep_set_find gives an index below EP_MAXSET
    if me >= EP_MAXSET {
        rt_fatal(70);
        return 0;
    }
    // the selected dealers' indices in the round's dealers
    let i = 0;
    while i < nd && i < DK_MAXD fuel DK_MAXD {
        let d = dk_dfind(ep_set_key(dealers, dn, i));
        if d == U64_ALL {
            dk_why = DkWhy.Dealer;
            return 0;
        }
        if d >= EP_MAXSET {
            rt_fatal(70);
            return 0;
        }
        th_x[i] = d + 1;
        i = i + 1;
    }
    // more than DK_MAXD dealers ran out of fuel (trapped): halt
    if nd > DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    if dk_full == 0 && dkx_lagrange0(nd) == 0 {
        dk_why = DkWhy.Lagrange;
        return 0;
    }
    dkx_fr_from_u64(DK_SUM, 0);
    i = 0;
    while i < nd fuel DK_MAXD {
        let xv = th_x[i];
        // th_x[i] = d + 1 for a round dealer d < DK_MAXD, from the loop above
        if xv == 0 || xv > DK_MAXD {
            rt_fatal(70);
            return 0;
        }
        let d = xv - 1;
        let s = 0;
        if dk_got[d] == 1 {
            s = dk_priv_m() + 32 * d;
            if dk_logseen[d] == 1 {
                ep_sha256(dk_pub_m() + DK_PUBCAP * d, dk_publen[d], dk_tmp_m());
                if ep_eq(dk_tmp_m(), dk_lph_m() + 32 * d, 32) == 0 {
                    s = 0;
                }
            }
        }
        if s == 0 && dk_hasrev[d] == 1 {
            s = dk_rev_m() + 32 * d;
            dk_n_used_rev = dk_inc(dk_n_used_rev);
        }
        if s == 0 {
            dk_why = DkWhy.Missing;
            return 0;
        }
        // s is d's private share slot or its revealed one
        if s == dk_rev_m() + 32 * d {
            cwv_load(DK_S, dk_rev_m() + 32 * d, 32);
        } else {
            cwv_load(DK_S, dk_priv_m() + 32 * d, 32);
        }
        dkx_fr_to_mont(DK_SM, DK_S);
        if dk_full == 0 {
            dkx_fr_mul(DK_PR, DK_SM, TH_LAM + i);
            dkx_fr_add(DK_SUM, DK_SUM, DK_PR);
        } else {
            dkx_fr_add(DK_SUM, DK_SUM, DK_SM);
        }
        i = i + 1;
    }
    dkx_fr_from_mont(DK_S, DK_SUM);
    cws_raw_bytes(DK_S, dk_share_m(), 32);
    if dk_g2_eval(coef, cn, t, me + 1, dk_e1_m()) == 0 {
        dk_why = DkWhy.Check;
        return 0;
    }
    dk_g2_base(dk_share_m(), dk_e2_m());
    if ep_eq(dk_e1_m(), dk_e2_m(), 96) == 0 {
        dk_why = DkWhy.Check;
        return 0;
    }
    return 1;
}

// --- dealing ------------------------------------------------------------------
//
// The dealer's side (commonware Dealer::start / receive_player_ack /
// finalize): a polynomial of degree quorum(players) - 1 whose constant term
// is our previous share (a fresh scalar for a full DKG), its commitment
// (each coefficient times G2), each player's evaluation at its index + 1,
// the players' acks (ed25519 over resume(summary).fork("ack").commit(our
// key).commit(commitment)) and the signed log (an ack for each player that
// sent one, the evaluation revealed for the others, or too many reveals
// past max_faults(players)). The coefficients come from sha256(secret key,
// epoch, index) (512 bits reduced mod r), so a restarted dealer deals the
// same polynomial again.
//   dk_deal_start(hs, share)    1 when we deal in this round (share: our
//                               previous share, 32 bytes BE, or 0)
//   dk_deal_msg(j)              the Dealer message for player j at
//                               dk_dmsg; its length
//   dk_on_ack(from, m, n)       a player's Ack: 1 accepted
//   dk_deal_log(out)            our SignedDealerLog at out (DK_LOGCAP
//                               bytes); its length

@slots(fe, 1) const DK_A = 8645;
@slots(fe, 1) const DK_B = 8646;
@slots(fe, 1) const DK_C = 8647;
@slots(fe, 1) const DK_XM = 8648;
@slots(fe, 1) const DK_T256 = 8649;
var dk_dtag: [u8; 24] = "tempolang dkg dealer";

var dk_d_on: u64;
var dk_d_me: u64;
var dk_dpoly: u64;
var dk_dcom: u64;
@range(DK_PUBCAP) var dk_dcomn: u64;
var dk_dpriv: u64;
var dk_dack: u64;
var dk_dacked: [u64; DK_MAXD];
var dk_dsum: u64;
var dk_dmsg: u64;
var dk_n_dacks: u64;
var dk_n_dackbad: u64;

// ct-secret: return
@span(return, DK_32N) fn dk_dpoly_m() -> u64 {
    if dk_dpoly == 0 { rt_fatal(70); return 0; }
    return dk_dpoly;
}
@span(return, DK_PUBCAP) fn dk_dcom_m() -> u64 {
    if dk_dcom == 0 { rt_fatal(70); return 0; }
    return dk_dcom;
}
// ct-secret: return
@span(return, DK_32N) fn dk_dpriv_m() -> u64 {
    if dk_dpriv == 0 { rt_fatal(70); return 0; }
    return dk_dpriv;
}
@span(return, DK_64N) fn dk_dack_m() -> u64 {
    if dk_dack == 0 { rt_fatal(70); return 0; }
    return dk_dack;
}
@span(return, DK_MSGN) fn dk_dmsg_m() -> u64 {
    if dk_dmsg == 0 { rt_fatal(70); return 0; }
    return dk_dmsg;
}

// Scalar i of the round's polynomial (32 bytes BE at out).
@span(out, 32) fn dk_rand(i: u64, out: u64) -> u64 {
    let b = dk_buf_m();
    ep_cpy(b, dk_sk_m(), 32);
    mem_put_le64(b + 32, dk_epoch);
    mem_put_le64(b + 40, i);
    ep_cpy(b + 48, dk_dtag, 20);
    mem_st8(b, DK_BUFN, 68, 0);
    ep_sha256(b, 69, b + 128);
    mem_st8(b, DK_BUFN, 68, 1);
    ep_sha256(b, 69, b + 160);
    // hi 2^256 + lo mod r, in Montgomery form: M(lo) + M(hi) M(2^256) / R
    dkx_fr_from_u64(DK_T256, 4294967296);
    dkx_fr_mul(DK_T256, DK_T256, DK_T256);
    dkx_fr_mul(DK_T256, DK_T256, DK_T256);
    dkx_fr_mul(DK_T256, DK_T256, DK_T256);
    cwv_load(DK_A, b + 128, 32);
    dkx_fr_to_mont(DK_A, DK_A);
    cwv_load(DK_B, b + 160, 32);
    dkx_fr_to_mont(DK_B, DK_B);
    dkx_fr_mul(DK_C, DK_A, DK_T256);
    dkx_fr_add(DK_C, DK_C, DK_B);
    dkx_fr_from_mont(DK_A, DK_C);
    cws_raw_bytes(DK_A, out, 32);
    return 0;
}

// Our polynomial at x (32 bytes BE into out): Horner over Fr.
@span(out, 32) fn dk_deval(x: u64, out: u64) -> u64 {
    let q = dk_q;
    // dk_deal_start dealt with 1 <= dk_q <= DK_MAXD
    if q == 0 || q > DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    let m = q - 1;
    dkx_fr_from_u64(DK_XM, x);
    cwv_load(DK_C, dk_dpoly_m() + 32 * m, 32);
    dkx_fr_to_mont(DK_C, DK_C);
    let k = m;
    let it = 0;
    while k > 0 && it < m fuel 256 {
        k = k - 1;
        // k counts down from m < DK_MAXD
        if k >= DK_MAXD {
            rt_fatal(70);
            return 0;
        }
        dkx_fr_mul(DK_C, DK_C, DK_XM);
        cwv_load(DK_A, dk_dpoly_m() + 32 * k, 32);
        dkx_fr_to_mont(DK_A, DK_A);
        dkx_fr_add(DK_C, DK_C, DK_A);
        it = it + 1;
    }
    dkx_fr_from_mont(DK_A, DK_C);
    cws_raw_bytes(DK_A, out, 32);
    return 0;
}

// ct-secret: share
@span(share, 32) fn dk_deal_start(hs: u64, share: u64) -> u64 {
    dk_d_on = 0;
    let q = dk_q;
    if dk_on == 0 || q == 0 || q > DK_MAXD {
        return 0;
    }
    let dme = dk_dfind(dk_pk_m());
    dk_d_me = dme;
    if dme == U64_ALL || (dk_full == 0 && hs == 0) {
        return 0;
    }
    // ep_set_find gives an index below dk_nd <= DK_MAXD
    if dme >= DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    if dk_dpoly == 0 {
        dk_dpoly = mem_alloc8(DK_32N);
        dk_dcom = mem_alloc8(DK_PUBCAP);
        dk_dpriv = mem_alloc8(DK_32N);
        dk_dack = mem_alloc8(DK_64N);
        dk_dsum = mem_alloc8(32);
        dk_dmsg = mem_alloc8(DK_MSGN);
    }
    let i = 0;
    while i < q fuel DK_MAXD {
        if i == 0 && dk_full == 0 {
            ep_cpy(dk_dpoly_m(), share, 32);
        } else {
            dk_rand(i, dk_dpoly_m() + 32 * i);
        }
        i = i + 1;
    }
    mem_st8(dk_dcom_m(), DK_PUBCAP, 0, q);
    i = 0;
    while i < q fuel DK_MAXD {
        dk_g2_base(dk_dpoly_m() + 32 * i, dk_dcom_m() + 1 + 96 * i);
        i = i + 1;
    }
    dk_dcomn = 1 + 96 * q;
    let np = dk_np;
    i = 0;
    while i < np fuel DK_MAXD {
        dk_deval(i + 1, dk_dpriv_m() + 32 * i);
        dk_dacked[i] = 0;
        i = i + 1;
    }
    dk_n_dacks = 0;
    dk_n_dackbad = 0;
    // the summary each player's ack signs
    dkx_tr_resume(dk_tr_m(), dk_sum_m(), TR_V0);
    dkx_tr_fork(dk_tr_m(), dk_lack, 3, dk_tr_m());
    dkx_tr_commit(dk_tr_m(), dk_pk_m(), 32);
    let dsn = dk_dcomn;
    dkx_tr_commit(dk_tr_m(), mem_sl(dk_dcom_m(), DK_PUBCAP, 0, dsn), dsn);
    dkx_tr_summarize(dk_tr_m(), dk_dsum_m());
    // our own player takes our dealing directly
    let me = dk_me;
    if me != U64_ALL {
        // ep_set_find gave an index below dk_np <= DK_MAXD
        if me >= DK_MAXD {
            rt_fatal(70);
            return 0;
        }
        if dk_got[dme] == 0 {
            let dcn = dk_dcomn;
            if dk_take(dme, dk_dcom_m(), dcn, dk_dpriv_m() + 32 * me) == 1 {
                dk_persist(dme);
            }
        }
        if dk_got[dme] == 1 {
            ep_cpy(dk_dack_m() + 64 * me, dk_ack_m() + 64 * dme, 64);
            dk_dacked[me] = 1;
            dk_n_dacks = dk_inc(dk_n_dacks);
        }
    }
    dk_d_on = 1;
    return 1;
}

fn dk_deal_msg(j: u64) -> u64 {
    let np = dk_np;
    if dk_d_on == 0 || j >= np {
        return 0;
    }
    let cn = dk_dcomn;
    mem_st8(dk_dmsg_m(), DK_MSGN, 0, 0);
    ep_cpy(dk_dmsg_m() + 1, dk_dcom_m(), cn);
    // ct-declassify: player j's share goes to j alone, sealed by the transport (ChaCha20-Poly1305 under the session key)
    ep_cpy(dk_dmsg_m() + 1 + cn, dk_dpriv_m() + 32 * j, 32);
    return 1 + cn + 32;
}

@run @span(from, 32, m, n) fn dk_on_ack(from: u64, m: u64, n: u64) -> u64 {
    if dk_d_on == 0 || n != 65 {
        return 0;
    }
    if mem_ld8(m, n, 0) != 1 {
        return 0;
    }
    let j = dk_pfind(from);
    if j == U64_ALL {
        dk_n_dackbad = dk_inc(dk_n_dackbad);
        return 0;
    }
    // ep_set_find gives an index below dk_np <= DK_MAXD
    if j >= DK_MAXD {
        rt_fatal(70);
        return 0;
    }
    if dk_dacked[j] == 1 {
        return 1;
    }
    if dkx_verify_ns(from, dk_tmp_m(), 0, dk_dsum_m(), 32, mem_sl(m, n, 1, 64)) != 0 {
        dk_n_dackbad = dk_inc(dk_n_dackbad);
        return 0;
    }
    ep_cpy(dk_dack_m() + 64 * j, mem_sl(m, n, 1, 64), 64);
    dk_dacked[j] = 1;
    dk_n_dacks = dk_inc(dk_n_dacks);
    return 1;
}

@span(out, DK_LOGCAP) fn dk_deal_log(out: u64) -> u64 {
    if dk_d_on == 0 {
        return 0;
    }
    let np = dk_np;
    let nda = dk_n_dacks;
    // a dealing round has a player, and at most one ack from each
    if np == 0 || nda > np {
        rt_fatal(70);
        return 0;
    }
    let cn = dk_dcomn;
    ep_cpy(out, dk_pk_m(), 32);
    ep_cpy(out + 32, dk_dcom_m(), cn);
    let p = 32 + cn;
    let reveals = np - nda;
    if reveals > (np - 1) / 3 {
        ep_put8(out, DK_LOGCAP, p, 1);
        p = p + 1;
    } else {
        ep_put8(out, DK_LOGCAP, p, 0);
        ep_put8(out, DK_LOGCAP, p + 1, np);
        p = p + 2;
        let kn = 32 * np;
        ep_cpy(mem_sl(out, DK_LOGCAP, p, kn), dk_pkn(kn), kn);
        p = p + 32 * np;
        ep_put8(out, DK_LOGCAP, p, np);
        p = p + 1;
        let j = 0;
        while j < np fuel DK_MAXD {
            // p <= 32 + 6145 + 2 + 2048 + 1 + 65 * j
            if p > DK_LOGP65 {
                rt_fatal(70);
                return 0;
            }
            if dk_dacked[j] == 1 {
                ep_put8(out, DK_LOGCAP, p, 0);
                ep_cpy(mem_sl(out, DK_LOGCAP, p + 1, 64), dk_dack_m() + 64 * j, 64);
                p = p + 65;
            } else {
                ep_put8(out, DK_LOGCAP, p, 1);
                // ct-declassify: a reveal: the log publishes the share of a player that did not acknowledge, as the protocol does
                ep_cpy(mem_sl(out, DK_LOGCAP, p + 1, 32), dk_dpriv_m() + 32 * j, 32);
                p = p + 33;
            }
            j = j + 1;
        }
    }
    if p < 32 {
        rt_fatal(70);
        return 0;
    }
    if p > DK_LOGP64 {
        rt_fatal(70);
        return 0;
    }
    dkx_tr_resume(dk_tr_m(), dk_sum_m(), TR_V0);
    dkx_tr_fork(dk_tr_m(), dk_llog, 3, dk_tr_m());
    let lp = p - 32;
    dkx_tr_commit(dk_tr_m(), mem_sl(out, DK_LOGCAP, 32, lp), lp);
    dkx_tr_summarize(dk_tr_m(), dk_tmp_m());
    dkx_sign_ns(dk_sk_m(), dk_tmp_m(), 0, dk_tmp_m(), 32, mem_sl(out, DK_LOGCAP, p, 64));
    return p + 64;
}

@deterministic;
