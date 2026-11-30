// commonware-stream 2026.10.0 in tl0: the SAKE handshake (commonware-
// cryptography handshake::sake, framed as stream/src/sake/protocol.rs) and
// the CUPS record layer (stream/src/cups/protocol.rs) over ChaCha20-Poly1305,
// for both dialer and listener. Tempo's consensus p2p pins SAKE V0 + CUPS V0
// (tempoxyz/tempo crates/consensus/src/network.rs); V1 of both is here too.
//
// Build: crypto/blake3.tl crypto/transcript.tl crypto/sha512.tl
//        crypto/ed25519.tl crypto/x25519.tl crypto/chacha20poly1305.tl
//        net/stream.tl YOURS.tl
//
// Wire (every handshake frame is varint_u32(len) || bytes, len exactly the
// message's fixed size, canonical varint):
//   dialer -> listener  prelude: dialer ed25519 public key (32)
//   dialer -> listener  Syn    = time_ms BE8 || epk 32 || sig 64      (104)
//   listener -> dialer  SynAck = time_ms BE8 || epk 32 || sig 64 || conf 32 (136)
//   dialer -> listener  Ack    = conf 32
// Transcript T (crypto/transcript.tl; version = SAKE version):
//   T = new(ns).fork(V0 "_COMMONWARE_CRYPTOGRAPHY_HANDSHAKE" |
//                    V1 "_COMMONWARE_CRYPTOGRAPHY_SAKE"); V1: commit([1])
//   commit(time_d BE8), commit(pk_l), [V1 commit(pk_d)], commit(epk_d);
//   dialer signs summarize() (ed25519 over 0x00 || summary: namespace "")
//   [V0 commit(pk_d)]; commit(time_l BE8), commit(epk_l); listener signs
//   commit(x25519 shared secret, all-zero rejected)
//   conf_l2d = fork("confirmation_l2d").summarize(), conf_d2l likewise.
// CUPS: V1 T = T.fork("_COMMONWARE_STREAM_CUPS"), commit([1]); keys =
//   first 32 bytes of T.noise("cipher_l2d") / ("cipher_d2l"); the dialer
//   sends with d2l. Nonce = 96-bit little-endian counter per direction from
//   0, empty AAD, 16-byte tag appended. Record:
//   V0: varint_u32(n + 16) || seal(m)             (one nonce)
//   V1: seal(BE32(n)) (20 bytes) || seal(m)       (two nonces)
// Timestamps: a peer's time must lie in [lo, hi) (the caller computes
//   now - max_handshake_age .. now + synchrony_bound, saturating).
//
// API: a connection lives in NS_BYTES of arena at c (arena_alloc(NS_BYTES)).
//   ns_init(c, sv, cv, sk32, time_ms, lo, hi, esk32)   keys and versions
//   ns_dial_start(c, ns, nsn, peer32, out) -> 104      Syn into out
//   ns_dial_end(c, synack, out) -> NsErr.None | another NsErr          Ack (32) into out
//   ns_listen_start(c, ns, nsn, peer32, syn, out) -> NsErr.None | another NsErr  SynAck (136)
//   ns_listen_end(c, ack) -> NsErr.None | another NsErr
//   ns_frame_s(out, on, msg, n) -> framed length       varint(n) || msg
//   ns_unframe(buf, n, want) -> offset of the message, or NS_FAIL
//   ns_seal(c, pt, n, out) -> record length (out may not overlap pt)
//   ns_hdr_len(c) -> bytes of record header to read first (V0: read the
//     varint byte by byte with ns_v0_len; V1: 20)
//   ns_v1_open_hdr(c, hdr) -> body length n (without tag) or NS_FAIL
//   ns_open_body(c, body, n16, out) -> plaintext length or NS_FAIL (n16
//     counts the tag)
//   ns_open(c, rec, n, out) -> plaintext length or NS_FAIL (a whole record)
// A record's plaintext is at most CP_NMAX bytes (crypto/chacha20poly1305.tl,
// net/peers.tl's NP_OCAP): ns_seal's n at most CP_NMAX, ns_open_body's n16
// and ns_open's n at most NS_RMAX, CP_NMAX + 16 (@pre).
// After any failed open the connection is dead (every later call fails),
// as CUPS requires. Names ns_ / NS_.

const NS_FAIL = 18446744073709551615;
enum NsErr {
    None,
    Time,
    Sig,
    Epk,
    Conf,
    Frame,
    Peer,
    Io,             // net/conn.tl: the socket failed
}

const NS_SYN = 104;
const NS_SYNACK = 136;
const NS_ACK = 32;
const NS_MAXMSG = 4294967279;

// connection layout
const NS_TR = 0;
const NS_SV = 4160;
const NS_CV = 4168;
const NS_TIME = 4176;
field NS_TIME: Millis;
const NS_LO = 4184;
const NS_HI = 4192;
const NS_SCTR = 4200;
const NS_RCTR = 4208;
const NS_DEAD = 4216;
const NS_ROLE = 4224;
const NS_SK = 4256;
const NS_PK = 4288;
const NS_PEER = 4320;
const NS_ESK = 4352;
const NS_EPK = 4384;
const NS_SKEY = 4416;
const NS_RKEY = 4448;
const NS_SUM = 4480;
const NS_CONF = 4512;
const NS_SS = 4544;
const NS_BYTES = 4608;
// NS_BYTES / 8: the connection's words
const NS_WORDS = 576;
// A record body with its tag: crypto/chacha20poly1305.tl's CP_NMAX + 16.
const NS_RMAX = 16842768;
// The old copy and compare loops' fuel.
const NS_CPMAX = 4294967296;

var ns_l_hs: [u8; 40] = "_COMMONWARE_CRYPTOGRAPHY_HANDSHAKE";
var ns_l_sake: [u8; 32] = "_COMMONWARE_CRYPTOGRAPHY_SAKE";
var ns_l_cups: [u8; 24] = "_COMMONWARE_STREAM_CUPS";
var ns_l_cl2d: [u8; 16] = "confirmation_l2d";
var ns_l_cd2l: [u8; 16] = "confirmation_d2l";
var ns_l_kl2d: [u8; 16] = "cipher_l2d";
var ns_l_kd2l: [u8; 16] = "cipher_d2l";
var ns_one: [u8; 8];
var ns_be: [u8; 8];
var ns_nonce: [u8; 16];
var ns_hdr: [u8; 32];
var ns_tmp: [u8; 4160];
var ns_sum2: [u8; 32];


// --- crypto calls (crypto/*.tl is not checked) -------------------------------

@trusted("call into crypto (transcript.tl)") fn ns_tr_new(t: u64, ns: u64, n: u64, ver: u64) -> u64 {
    return tr_new(t, ns, n, ver);
}

@trusted("call into crypto (transcript.tl)") fn ns_tr_fork(t: u64, label: u64, n: u64, dst: u64) -> u64 {
    return tr_fork(t, label, n, dst);
}

@trusted("call into crypto (transcript.tl)") fn ns_tr_commit(t: u64, data: u64, n: u64) -> u64 {
    return tr_commit(t, data, n);
}

@trusted("call into crypto (transcript.tl)") fn ns_tr_sum(t: u64, out: u64) -> u64 {
    return tr_summarize(t, out);
}

@trusted("call into crypto (transcript.tl)") fn ns_tr_noise(t: u64, label: u64, n: u64, out: u64, outn: u64) -> u64 {
    return tr_noise(t, label, n, out, outn);
}

@span(sk, 32, out, 32) fn ns_ed_pub(sk: u64, out: u64) -> u64 {
    return ed25519_pubkey(sk, out);
}

@trusted("call into crypto (ed25519.tl)") fn ns_ed_sign(sk: u64, msg: u64, n: u64, out: u64) -> u64 {
    return ed25519_sign_ns(sk, 0, 0, msg, n, out);
}

@trusted("call into crypto (ed25519.tl)") fn ns_ed_verify(pk: u64, msg: u64, n: u64, sig: u64) -> u64 {
    return ed25519_verify_ns(pk, 0, 0, msg, n, sig);
}

@span(out, 32, sk, 32) fn ns_x_base(out: u64, sk: u64) -> u64 {
    return x25519_base(out, sk);
}

@trusted("call into crypto (x25519.tl)") fn ns_x(out: u64, sk: u64, u: u64) -> u64 {
    return x25519(out, sk, u);
}

@trusted("call into crypto (chacha20poly1305.tl)") @pre(n <= CP_NMAX) fn ns_cp_seal(key: u64, nonce: u64, pt: u64, n: u64, out: u64) -> u64 {
    return cp_seal(key, nonce, 0, 0, pt, n, out, out + n);
}

@trusted("call into crypto (chacha20poly1305.tl)") @pre(n <= NS_RMAX) fn ns_cp_open(key: u64, nonce: u64, ct: u64, n: u64, out: u64) -> u64 {
    if n < 16 {
        return CP_FAIL;
    }
    return cp_open(key, nonce, 0, 0, ct, n - 16, ct + n - 16, out);
}

// --- the connection's fields and bytes ---------------------------------------

// The word at byte offset off (a multiple of 8) of connection c.
@span(c, NS_BYTES) @pre(off < 4608) fn ns_ld(c: u64, off: u64) -> u64 {
    return mem_ld64(c, NS_WORDS, off / 8);
}

@span(c, NS_BYTES) @pre(off < 4608) fn ns_st(c: u64, off: u64, v: u64) -> u64 {
    return mem_st64(c, NS_WORDS, off / 8, v);
}

// The address of byte off of connection c.
@span(c, NS_BYTES) @pre(off <= 4608) fn ns_at(c: u64, off: u64) -> u64 {
    return mem_at(c, NS_BYTES, off);
}

@span(a, 8) fn ns_put_be64(a: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        mem_st8(a, 8, i, (v >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

@span(d, n, s, n) fn ns_copy(d: u64, s: u64, n: u64) -> u64 {
    if n > NS_CPMAX {
        // the old loop ran out of fuel (trapped)
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 4294967296 {
        mem_st8(d, n, i, mem_ld8(s, n, i) & 255);
        i = i + 1;
    }
    return 0;
}

// 1 when the n bytes at a and b are equal (constant time in the data).
@span(a, n, b, n) fn ns_eq(a: u64, b: u64, n: u64) -> u64 {
    if n > NS_CPMAX {
        // the old loop ran out of fuel (trapped)
        rt_fatal(70);
        return 0;
    }
    let d = 0;
    let i = 0;
    while i < n fuel 4294967296 {
        d = d | (mem_ld8(a, n, i) ^ mem_ld8(b, n, i));
        i = i + 1;
    }
    return d == 0;
}

@total @span(c, NS_BYTES) fn ns_tr(c: u64) -> u64 {
    return ns_at(c, NS_TR);
}

@span(c, NS_BYTES) fn ns_commit_u64(c: u64, v: u64) -> u64 {
    ns_put_be64(ns_be, v);
    return ns_tr_commit(ns_tr(c), bufaddr(ns_be), 8);
}

// --- the key schedule, step by step (shared by both roles; the fixed.txt
// check drives these directly) ----------------------------------------------

// T = new(ns, sv).fork(label); V1: commit([1]).
@span(c, NS_BYTES) fn ns_ks_start(c: u64, ns: u64, nsn: u64) -> u64 {
    let sv = ns_ld(c, NS_SV);
    let t = ns_tr(c);
    ns_tr_new(t, ns, nsn, sv);
    if sv == 1 {
        ns_tr_fork(t, bufaddr(ns_l_sake), 29, t);
        ns_one[0] = 1;
        ns_tr_commit(t, bufaddr(ns_one), 1);
    } else {
        ns_tr_fork(t, bufaddr(ns_l_hs), 34, t);
    }
    return 0;
}

// The Syn part up to the signed summary (into c + NS_SUM).
@span(c, NS_BYTES) fn ns_ks_syn(c: u64, td: u64, pkl: u64, pkd: u64, epkd: u64) -> u64 {
    let t = ns_tr(c);
    ns_commit_u64(c, td);
    ns_tr_commit(t, pkl, 32);
    if ns_ld(c, NS_SV) == 1 {
        ns_tr_commit(t, pkd, 32);
    }
    ns_tr_commit(t, epkd, 32);
    // ct-declassify: the summary the dialer signs covers public handshake
    // fields only (the shared secret is committed later)
    return ns_tr_sum(t, ns_at(c, NS_SUM));
}

// After the Syn signature: V0 binds the dialer identity here.
@span(c, NS_BYTES) fn ns_ks_syn_post(c: u64, pkd: u64) -> u64 {
    if ns_ld(c, NS_SV) == 0 {
        ns_tr_commit(ns_tr(c), pkd, 32);
    }
    return 0;
}

// The SynAck part up to the signed summary (into c + NS_SUM).
@span(c, NS_BYTES) fn ns_ks_synack(c: u64, tl: u64, epkl: u64) -> u64 {
    ns_commit_u64(c, tl);
    ns_tr_commit(ns_tr(c), epkl, 32);
    // ct-declassify: the summary the listener signs covers public handshake
    // fields only (the shared secret is committed later)
    return ns_tr_sum(ns_tr(c), ns_at(c, NS_SUM));
}

// commit(shared secret); conf_l2d into l2d, conf_d2l into d2l.
@span(c, NS_BYTES) fn ns_ks_secret(c: u64, ss: u64, l2d: u64, d2l: u64) -> u64 {
    let t = ns_tr(c);
    let tmp = bufaddr(ns_tmp);
    ns_tr_commit(t, ss, 32);
    ns_tr_fork(t, bufaddr(ns_l_cl2d), 16, tmp);
    ns_tr_sum(tmp, l2d);
    ns_tr_fork(t, bufaddr(ns_l_cd2l), 16, tmp);
    ns_tr_sum(tmp, d2l);
    return 0;
}

// The CUPS keys into kl2d and kd2l (T is forked in place for V1).
@span(c, NS_BYTES) fn ns_ks_cups(c: u64, kl2d: u64, kd2l: u64) -> u64 {
    let t = ns_tr(c);
    if ns_ld(c, NS_CV) == 1 {
        ns_tr_fork(t, bufaddr(ns_l_cups), 23, t);
        ns_one[0] = 1;
        ns_tr_commit(t, bufaddr(ns_one), 1);
    }
    ns_tr_noise(t, bufaddr(ns_l_kl2d), 10, kl2d, 32);
    ns_tr_noise(t, bufaddr(ns_l_kd2l), 10, kd2l, 32);
    return 0;
}

// --- handshake --------------------------------------------------------------

// ct-secret: sk esk
@span(c, NS_BYTES, sk, 32, esk, 32) fn ns_init(c: u64, sv: u64, cv: u64, sk: u64, time: Millis, lo: u64, hi: u64, esk: u64) -> u64 {
    ns_st(c, NS_SV, sv);
    ns_st(c, NS_CV, cv);
    ns_st(c, NS_TIME, time);
    ns_st(c, NS_LO, lo);
    ns_st(c, NS_HI, hi);
    ns_st(c, NS_SCTR, 0);
    ns_st(c, NS_RCTR, 0);
    ns_st(c, NS_DEAD, 1);
    ns_copy(c + NS_SK, sk, 32);
    ns_copy(c + NS_ESK, esk, 32);
    ns_ed_pub(c + NS_SK, c + NS_PK);
    ns_x_base(c + NS_EPK, c + NS_ESK);
    return 0;
}

@span(c, NS_BYTES) fn ns_time_ok(c: u64, t: u64) -> u64 {
    return t >= ns_ld(c, NS_LO) && t < ns_ld(c, NS_HI);
}

@span(c, NS_BYTES, peer, 32, out, NS_SYN) fn ns_dial_start(c: u64, ns: u64, nsn: u64, peer: u64, out: u64) -> u64 {
    ns_st(c, NS_ROLE, 0);
    ns_copy(c + NS_PEER, peer, 32);
    ns_ks_start(c, ns, nsn);
    let td = ns_ld(c, NS_TIME);
    ns_ks_syn(c, td, ns_at(c, NS_PEER), ns_at(c, NS_PK), ns_at(c, NS_EPK));
    ns_put_be64(out, td);
    ns_copy(out + 8, c + NS_EPK, 32);
    ns_ed_sign(ns_at(c, NS_SK), ns_at(c, NS_SUM), 32, mem_at(out, NS_SYN, 40));
    ns_ks_syn_post(c, ns_at(c, NS_PK));
    return NS_SYN;
}

@span(c, NS_BYTES, m, NS_SYNACK) fn ns_dial_end(c: u64, m: u64, out: u64) -> NsErr {
    let tl = mem_get_be64(m);
    if ns_time_ok(c, tl) == 0 {
        return NsErr.Time;
    }
    ns_ks_synack(c, tl, mem_at(m, NS_SYNACK, 8));
    if ns_ed_verify(ns_at(c, NS_PEER), ns_at(c, NS_SUM), 32, mem_at(m, NS_SYNACK, 40)) != 0 {
        return NsErr.Sig;
    }
    if ns_x(ns_at(c, NS_SS), ns_at(c, NS_ESK), mem_at(m, NS_SYNACK, 8)) != 0 {
        return NsErr.Epk;
    }
    ns_ks_secret(c, ns_at(c, NS_SS), bufaddr(ns_sum2), out);
    // ct-declassify: the confirmation check's verdict
    if ns_eq(ns_sum2, m + 104, 32) == 0 {
        return NsErr.Conf;
    }
    // dialer: receives l2d, sends d2l
    ns_ks_cups(c, ns_at(c, NS_RKEY), ns_at(c, NS_SKEY));
    ns_st(c, NS_DEAD, 0);
    return NsErr.None;
}

@span(c, NS_BYTES, peer, 32, m, NS_SYN, out, NS_SYNACK) fn ns_listen_start(c: u64, ns: u64, nsn: u64, peer: u64, m: u64, out: u64) -> NsErr {
    ns_st(c, NS_ROLE, 1);
    ns_copy(c + NS_PEER, peer, 32);
    let td = mem_get_be64(m);
    if ns_time_ok(c, td) == 0 {
        return NsErr.Time;
    }
    ns_ks_start(c, ns, nsn);
    ns_ks_syn(c, td, ns_at(c, NS_PK), ns_at(c, NS_PEER), mem_at(m, NS_SYN, 8));
    if ns_ed_verify(ns_at(c, NS_PEER), ns_at(c, NS_SUM), 32, mem_at(m, NS_SYN, 40)) != 0 {
        return NsErr.Sig;
    }
    ns_ks_syn_post(c, ns_at(c, NS_PEER));
    let tl = ns_ld(c, NS_TIME);
    ns_ks_synack(c, tl, ns_at(c, NS_EPK));
    ns_put_be64(out, tl);
    ns_copy(out + 8, c + NS_EPK, 32);
    ns_ed_sign(ns_at(c, NS_SK), ns_at(c, NS_SUM), 32, mem_at(out, NS_SYNACK, 40));
    if ns_x(ns_at(c, NS_SS), ns_at(c, NS_ESK), mem_at(m, NS_SYN, 8)) != 0 {
        return NsErr.Epk;
    }
    ns_ks_secret(c, ns_at(c, NS_SS), mem_at(out, NS_SYNACK, 104), ns_at(c, NS_CONF));
    return NsErr.None;
}

@span(c, NS_BYTES, ack, 32) fn ns_listen_end(c: u64, ack: u64) -> NsErr {
    // ct-declassify: the confirmation check's verdict
    if ns_eq(c + NS_CONF, ack, 32) == 0 {
        return NsErr.Conf;
    }
    // listener: sends l2d, receives d2l
    ns_ks_cups(c, ns_at(c, NS_SKEY), ns_at(c, NS_RKEY));
    ns_st(c, NS_DEAD, 0);
    return NsErr.None;
}

// --- framing ------------------------------------------------------------------

// v's LEB128 at out (at most 10 bytes: a u64 needs at most 9 continuation
// bytes); its length.
@span(out, on) fn ns_varint(out: u64, on: u64, v: u64) -> u64 {
    let k = 0;
    let x = v;
    while k < 9 && x >= 128 fuel 9 {
        mem_st8(out, on, k, (x & 127) | 128);
        x = x >> 7;
        k = k + 1;
    }
    if x < 128 && k < 10 {
        mem_st8(out, on, k, x);
        return k + 1;
    }
    rt_fatal(70);
    return 0;
}

// The n bytes at s into the dn bytes at d (n <= dn, else it halts).
@span(d, dn, s, n) fn ns_copy2(d: u64, dn: u64, s: u64, n: u64) -> u64 {
    if n > NS_CPMAX {
        // the old loop ran out of fuel (trapped)
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n && i < dn fuel 4294967296 {
        mem_st8(d, dn, i, mem_ld8(s, n, i) & 255);
        i = i + 1;
    }
    if i < n {
        // the n bytes do not fit in d
        rt_fatal(70);
    }
    return 0;
}

// varint(n) || msg into out, a span of on bytes (halts when it does not fit).
@span(out, on, msg, n) fn ns_frame_s(out: u64, on: u64, msg: u64, n: u64) -> u64 {
    let k = ns_varint(out, on, n);
    if k <= on && n <= NS_CPMAX {
        ns_copy2(out + k, on - k, msg, n);
        return k + n;
    }
    // n > NS_CPMAX: the old copy ran out of fuel (trapped)
    rt_fatal(70);
    return 0;
}

// Canonical u32 LEB128 decoding, fed a byte at a time: ns_vstate tracks it.
var ns_vval: u64;
// 0, 7, 14, 21 or 28
@range(28) var ns_vshift: u64;
// 0 feed more, 1 done (value in ns_vval), 2 invalid
fn ns_vfeed(b: u64) -> u64 {
    let s = ns_vshift;
    if s == 28 && b > 15 {
        return 2;
    }
    if s > 0 && b == 0 {
        return 2;
    }
    ns_vval = ns_vval | ((b & 127) << s);
    if b < 128 {
        return 1;
    }
    // s < 28 here (at 28, b <= 15 returned above)
    if s <= 21 {
        ns_vshift = s + 7;
        return 0;
    }
    rt_fatal(70);
    return 2;
}
@total fn ns_vreset() -> u64 {
    ns_vval = 0;
    ns_vshift = 0;
    return 0;
}

// Offset of the message in buf[0..n] framed with length exactly want, or NS_FAIL.
@span(buf, n) fn ns_unframe(buf: u64, n: u64, want: u64) -> u64 {
    ns_vreset();
    let i = 0;
    while i < n && i < 5 fuel 5 {
        let r = ns_vfeed(mem_ld8(buf, n, i));
        if r == 2 {
            return NS_FAIL;
        }
        if r == 1 {
            // i + 1 bytes of varint, n - (i + 1) of message
            let j = i + 1;
            if j <= n {
                if ns_vval != want || n - j != want {
                    return NS_FAIL;
                }
                return j;
            }
            return NS_FAIL;
        }
        i = i + 1;
    }
    return NS_FAIL;
}

// --- records ------------------------------------------------------------------

@total fn ns_mknonce(ctr: u64) -> u64 {
    let i = 0;
    while i < 12 fuel 12 {
        ns_nonce[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        ns_nonce[i] = (ctr >> (8 * i)) & 255;
        i = i + 1;
    }
    return bufaddr(ns_nonce);
}

// seal n bytes at pt into out (ciphertext || tag) with the next send nonce.
@span(c, NS_BYTES) @pre(n <= CP_NMAX) fn ns_seal1(c: u64, pt: u64, n: u64, out: u64) -> u64 {
    let ctr = ns_ld(c, NS_SCTR);
    ns_st(c, NS_SCTR, mem_inc(ctr));
    return ns_cp_seal(ns_at(c, NS_SKEY), ns_mknonce(ctr), pt, n, out);
}

@span(c, NS_BYTES) @pre(n16 <= NS_RMAX) fn ns_open1(c: u64, ct: u64, n16: u64, out: u64) -> u64 {
    if ns_ld(c, NS_DEAD) != 0 || n16 < 16 {
        ns_st(c, NS_DEAD, 1);
        return NS_FAIL;
    }
    let ctr = ns_ld(c, NS_RCTR);
    ns_st(c, NS_RCTR, mem_inc(ctr));
    // ct-declassify: a record's plaintext is the peer's message, which the
    // protocol does not keep secret (the keys and the keystream stay so)
    let r = ns_cp_open(ns_at(c, NS_RKEY), ns_mknonce(ctr), ct, n16, out);
    if r == CP_FAIL {
        ns_st(c, NS_DEAD, 1);
        return NS_FAIL;
    }
    return r;
}

// Budget: today's static bound, ratchets down (two cp_seal at CP_NMAX: V1's 4-byte header seal counts at the cap too).
@insns(7560838379)
@span(c, NS_BYTES, out, 20) @pre(n <= CP_NMAX) fn ns_seal(c: u64, pt: u64, n: u64, out: u64) -> u64 {
    if n > NS_MAXMSG {
        // larger than a record (a u32 length with its tag)
        rt_fatal(70);
        return 0;
    }
    if ns_ld(c, NS_CV) == 0 {
        let k = ns_varint(out, 10, n + 16);
        if k <= 10 {
            let s = ns_seal1(c, pt, n, mem_at(out, 10, k));
            // s = n + 16, below 2^32
            if s <= 4294967295 {
                return k + s;
            }
        }
        rt_fatal(70);
        return 0;
    }
    ns_put_be64(ns_be, n);
    ns_seal1(c, mem_at(bufaddr(ns_be), 8, 4), 4, out);
    let s = ns_seal1(c, pt, n, mem_at(out, 20, 20));
    if s <= 4294967295 {
        return 20 + s;
    }
    rt_fatal(70);
    return 0;
}

@span(c, NS_BYTES) fn ns_hdr_len(c: u64) -> Len {
    if ns_ld(c, NS_CV) == 0 {
        return 0;
    }
    return 20;
}

// V0's prefix: the frame length (with tag) of buf[0..n] and its varint size
// in ns_vlen; NS_FAIL when invalid or incomplete.
@range(5) var ns_vlen: u64;
@untrusted @span(buf, n) fn ns_v0_len(buf: u64, n: u64) -> Len {
    ns_vreset();
    let i = 0;
    while i < n && i < 5 fuel 5 {
        let r = ns_vfeed(mem_ld8(buf, n, i));
        if r == 2 {
            return NS_FAIL;
        }
        if r == 1 {
            ns_vlen = i + 1;
            return ns_vval;
        }
        i = i + 1;
    }
    return NS_FAIL;
}

@untrusted @span(c, NS_BYTES) fn ns_v1_open_hdr(c: u64, hdr: u64) -> u64 {
    if ns_open1(c, hdr, 20, bufaddr(ns_hdr)) == NS_FAIL {
        return NS_FAIL;
    }
    let n = (ns_hdr[0] << 24) | (ns_hdr[1] << 16) | (ns_hdr[2] << 8) | ns_hdr[3];
    return n;
}

@span(c, NS_BYTES) @pre(n16 <= NS_RMAX) fn ns_open_body(c: u64, body: u64, n16: u64, out: u64) -> u64 {
    return ns_open1(c, body, n16, out);
}

// A whole record in rec[0..n] (exactly one record) into out.
// Budget: today's static bound, ratchets down (as ns_seal).
@insns(7604113836)
@span(c, NS_BYTES, rec, n) @pre(n <= NS_RMAX) fn ns_open(c: u64, rec: u64, n: u64, out: u64) -> u64 {
    if ns_ld(c, NS_CV) == 0 {
        let fl = ns_v0_len(rec, n);
        // ns_vlen <= n: ns_v0_len reads inside rec[0..n)
        let vl = ns_vlen;
        if fl == NS_FAIL || fl < 16 || vl > n {
            ns_st(c, NS_DEAD, 1);
            return NS_FAIL;
        }
        if vl <= n {
            if n - vl != fl {
                ns_st(c, NS_DEAD, 1);
                return NS_FAIL;
            }
            return ns_open1(c, mem_at(rec, n, vl), fl, out);
        }
        ns_st(c, NS_DEAD, 1);
        return NS_FAIL;
    }
    if n < 36 {
        ns_st(c, NS_DEAD, 1);
        return NS_FAIL;
    }
    let bl = ns_v1_open_hdr(c, rec);
    // n - 20 == bl + 16 (bl < 2^32): bl == n - 36
    if bl == NS_FAIL || bl != n - 36 {
        ns_st(c, NS_DEAD, 1);
        return NS_FAIL;
    }
    return ns_open1(c, mem_at(rec, n, 20), n - 20, out);
}

unitless ns_cp_seal.nonce "the address of the 12-byte ChaCha20-Poly1305 nonce ns_mknonce builds from the frame counter, not an account's Nonce";
unitless ns_cp_open.nonce "the address of the 12-byte ChaCha20-Poly1305 nonce ns_mknonce builds from the frame counter, not an account's Nonce";
unitless ns_ld.off "an Off into the connection record, kept u64: tl0c inlines ns_ld and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless ns_st.off "an Off into the connection record, kept u64: tl0c inlines ns_st and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless ns_at.off "an Off into the connection record, kept u64: tl0c inlines ns_at and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
