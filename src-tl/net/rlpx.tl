// RLPx (devp2p rlpx.md, EIP-8): the auth / auth-ack handshake, the session
// secrets and the frame codec. Both roles: the initiator is what a tl node
// uses to dial a reth-based tempo node; the recipient side reads auth and
// writes ack (the EIP-8 vectors and loopback tests).
//
// Build: rt.tl crypto/sha256.tl crypto/hmac_sha256.tl crypto/aes.tl
// crypto/aes_ctr.tl crypto/keccak.tl crypto/keccak_f.tl
// crypto/keccak_stream.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl
// rlp.tl net/ecies.tl net/rlpx.tl.
//
// A connection is an arena block of RX_SIZE bytes (rx_new, or one of
// net/dpeers.tl's slots, kept across connections): the keys and nonces at
// the RX_* offsets, the handshake packets, then the session: two
// AES-256-CTR streams under aes-secret (egress, ingress, IV zero), AES-256
// under mac-secret for the MAC updates and the two running keccak MACs.
// The session's contexts lie in the block itself (RX_XENC..RX_XKB), so a
// handshake allocates nothing; RX_ENC..RX_IMAC point at them.
//   rx_new(priv32, remote_pub64 or 0) -> c
//   rx_set_eph(c, eph32, nonce32)      the ephemeral key and nonce (random
//                                      in a client, fixed in tests)
//   rx_auth(c, rnd, pad) -> length     initiator: the auth packet at
//       c + RX_AUTH (rnd: 48 ECIES bytes then pad bytes of padding)
//   rx_read_ack(c, pkt, n) -> 0 | RX_E_*   initiator: takes ack, derives
//   rx_read_auth(c, pkt, n) -> 0 | RX_E_*  recipient: takes auth
//   rx_ack(c, rnd, pad) -> length      recipient: the ack packet at
//       c + RX_ACK, and derives
//   rx_seal(c, data, n, out) -> length  one frame of frame-data
//       (msg-id || msg-data): header, header-mac, body, frame-mac
//   rx_open_hdr(c, in32) -> frame-size | U64_ALL (bad MAC or header)
//   rx_body_len(size) -> bytes that follow the 32-byte header (padded
//       size + 16)
//   rx_open_body(c, in, size) -> 0 | U64_ALL   checks the frame MAC and
//       decrypts in place (frame-data at in[0..size])

enum RxErr {
    None,           // ok
    Ecies,
    Rlp,
    Sig,
    Key,
}

const RX_PRIV = 0;       // 32 static private key
const RX_PUB = 32;       // 64 static public key
const RX_RPUB = 96;      // 64 remote static public key
const RX_EPRIV = 160;    // 32 ephemeral private key
const RX_EPUB = 192;     // 64
const RX_NONCE = 256;    // 32 our nonce
const RX_REPUB = 288;    // 64 remote ephemeral public key
const RX_RNONCE = 352;   // 32 remote nonce
const RX_AESS = 384;     // 32 aes-secret
const RX_MACS = 416;     // 32 mac-secret
const RX_ENC = 448;      // u64 egress AES-CTR context
const RX_DEC = 456;      // u64 ingress AES-CTR context
const RX_MACC = 464;     // u64 AES context under mac-secret
const RX_EMAC = 472;     // u64 egress keccak
const RX_IMAC = 480;     // u64 ingress keccak
const RX_INIT = 488;     // u64 1 initiator, 0 recipient
const RX_AUTHN = 496;    // u64 auth packet length
const RX_ACKN = 504;     // u64 ack packet length
field RX_AUTHN: Len;
field RX_ACKN: Len;
const RX_SNAPPY = 512;   // u64 messages after Hello are snappy-compressed
const RX_AUTH = 520;     // auth packet (at most RX_PKT bytes)
const RX_ACK = 1544;     // ack packet
const RX_PKT = 1024;
// the fields and packets above; the session's contexts follow
const RX_DATA = 2568;
const RX_XENC = 2568;    // 1056 (crypto/aes_ctr.tl AX_SIZE) egress AES-CTR
const RX_XDEC = 3624;    // 1056 ingress AES-CTR
const RX_XMAC = 4680;    // 1056 AES under mac-secret
const RX_XKA = 5736;     // 344 (crypto/keccak_stream.tl KX_SIZE) a keccak MAC
const RX_XKB = 6080;     // 344 the other
const RX_SIZE = 6424;
// rnd (rx_auth, rx_ack): 48 ECIES bytes then at most RX_PAD padding bytes.
const RX_PAD = 200;
const RX_RND = 248;

// RX_SIZE / 8: the connection's words
const RX_WORDS = 803;
// The largest 3-byte frame header size, and the old frame length bound
// (rx_body_len's arithmetic overflowed, and trapped, past it).
const RX_SZMAX = 18446744073709551584;

var rx_pb: [u8; 1024];
var rx_h: [u8; 128];
var rx_sd: [u8; 32];
var rx_sig: [u8; 65];

// --- crypto calls (crypto/*.tl is not checked) -------------------------------

// An AES-256 context under key (IV zero) in x, one of the connection
// block's RX_X* contexts.
@trusted("call into crypto/aes_ctr.tl: ax_init of the AX_SIZE-byte context x (rx_derive passes a connection's RX_XENC, RX_XDEC or RX_XMAC) under a 32-byte key") @span(key, 32) fn rx_ax(x: u64, key: u64) -> u64 {
    return ax_init(x, key, 32, 0);
}

@trusted("call into crypto/aes_ctr.tl: one AES block, 16 bytes in and out") @span(src, 16, dst, 16) fn rx_ecb(x: u64, src: u64, dst: u64) -> u64 {
    return ax_ecb(x, src, dst);
}

// The keccak stream state at k (a connection's RX_XKA or RX_XKB), reset.
@trusted("call into crypto/keccak_stream.tl: kx_init of the KX_SIZE-byte state k (rx_derive passes a connection's RX_XKA or RX_XKB)") fn rx_kx(k: u64) -> u64 {
    kx_init(k);
    return k;
}

@trusted("call into crypto/keccak_stream.tl: absorb n caller bytes") @span(a, n) fn rx_kxu(k: u64, a: u64, n: u64) -> u64 {
    return kx_update(k, a, n);
}

// n bytes of (a, an) absorbed; halts unless they fit.
@span(a, an) fn rx_kxus(k: u64, a: u64, an: u64, n: u64) -> u64 {
    if n > an {
        rt_fatal(70);
        return 0;
    }
    return rx_kxu(k, a, n);
}

@trusted("call into crypto/keccak_stream.tl: the 32-byte digest") @span(out, 32) fn rx_kxd(k: u64, out: u64) -> u64 {
    return kx_digest(k, out);
}

@total @span(h, 32, k, 32, out, 65) fn rx_sign(h: u64, k: u64, out: u64) -> u64 {
    return sign_hash(h, k, out);
}

@total fn rx_recover(v: u64) -> u64 {
    return ecrecover_bytes(v);
}

// A fresh connection block (zeroed by rx_keys).
@span(return, RX_SIZE) fn rx_blk() -> u64 {
    return rt_alloc(RX_SIZE);
}

// --- the connection's fields and bytes ---------------------------------------

@span(c, RX_SIZE) @pre(off < 2568) fn rx_ld(c: u64, off: u64) -> u64 {
    return mem_ld64(c, RX_WORDS, off / 8);
}

@span(c, RX_SIZE) @pre(off < 2568) fn rx_st(c: u64, off: u64, v: u64) -> u64 {
    return mem_st64(c, RX_WORDS, off / 8, v);
}

// The address of byte off of connection c.
@pre(off <= 6424) fn rx_at(c: u64, off: u64) -> u64 {
    return mem_at(c, RX_SIZE, off);
}

@span(dst, n, src, n) fn rx_cp(dst: u64, src: u64, n: u64) -> u64 {
    if n > EI_MAX {
        // the old loop ran out of fuel (trapped)
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 1099511627776 {
        mem_st8(dst, n, i, mem_ld8(src, n, i) & 255);
        i = i + 1;
    }
    return 0;
}

// n bytes from (s, sn) to (d, dn); halts unless n fits both.
@span(d, dn, s, sn) fn rx_cps(d: u64, dn: u64, s: u64, sn: u64, n: u64) -> u64 {
    if n > dn || n > sn {
        rt_fatal(70);
        return 0;
    }
    return rx_cp(d, s, n);
}

// n bytes from s to byte doff of (d, dn); halts unless they fit.
@span(d, dn, s, n) fn rx_cpd(d: u64, dn: u64, doff: u64, s: u64, n: u64) -> u64 {
    if doff > dn {
        rt_fatal(70);
        return 0;
    }
    return rx_cps(d + doff, dn - doff, s, n, n);
}

// n bytes from byte so of (s, sn) to d; halts unless they fit.
@span(d, n, s, sn) fn rx_cpo(d: u64, s: u64, sn: u64, so: u64, n: u64) -> u64 {
    if so > sn {
        rt_fatal(70);
        return 0;
    }
    return rx_cps(d, n, s + so, sn - so, n);
}

// ct-secret: priv
@span(c, RX_SIZE, priv, 32, rpub, 64) fn rx_keys(c: u64, priv: u64, rpub: u64) -> u64 {
    let i = 0;
    while i < RX_AUTH fuel RX_AUTH {
        mem_st8(c, RX_SIZE, i, 0);
        i = i + 1;
    }
    rx_cp(c + RX_PRIV, priv, 32);
    ei_pub(rx_at(c, RX_PRIV), rx_at(c, RX_PUB));
    if rpub != 0 {
        rx_cp(c + RX_RPUB, rpub, 64);
    }
    return 0;
}

// A connection with static key priv (32 bytes) and remote key rpub (64
// bytes, or 0). Checked callers that need the block's span take rx_blk()
// and call rx_keys themselves.
@span(priv, 32, rpub, 64) fn rx_new(priv: u64, rpub: u64) -> u64 {
    let c = rx_blk();
    rx_keys(c, priv, rpub);
    return c;
}

// ct-secret: eph
@span(c, RX_SIZE, eph, 32, nonce, 32) fn rx_set_eph(c: u64, eph: u64, nonce: u64) -> u64 {
    rx_cp(c + RX_EPRIV, eph, 32);
    ei_pub(c + RX_EPRIV, rx_at(c, RX_EPUB));
    rx_cp(c + RX_NONCE, nonce, 32);
    return 0;
}

// rx_sd = static-shared-secret ^ nonce (the 32 bytes the auth signature
// signs); 0 when the remote key is bad.
@span(c, RX_SIZE, nonce, 32) fn rx_sigmsg(c: u64, nonce: u64) -> u64 {
    if ei_ecdh(rx_at(c, RX_PRIV), rx_at(c, RX_RPUB), rx_sd) == 0 {
        return 0;
    }
    let i = 0;
    while i < 32 fuel 32 {
        rx_sd[i] = rx_sd[i] ^ mem_ld8(nonce, 32, i);
        i = i + 1;
    }
    return 1;
}

// Write the 2-byte size prefix and the ECIES body of plain[0..n] to the
// remote static key at pkt; returns the packet's length.
// plain is the n bytes at b[off..] (b maps bl bytes); pkt is a RX_PKT-byte
// packet slot of c.
@span(c, RX_SIZE, b, bl, rnd, RX_RND, pkt, RX_PKT) fn rx_wrap(c: u64, b: u64, bl: u64, off: Off, n: u64, rnd: u64, pkt: u64) -> u64 {
    if off > bl {
        rt_fatal(70);
        return 0;
    }
    return rx_wrap_s(c, b + off, bl - off, n, rnd, pkt);
}

@span(c, RX_SIZE, plain, pl, rnd, RX_RND, pkt, RX_PKT) fn rx_wrap_s(c: u64, plain: u64, pl: u64, n: u64, rnd: u64, pkt: u64) -> u64 {
    if n > pl || n > RX_PKT - 2 - EI_OVER {
        // past the packet slot (the old code wrote past it)
        rt_fatal(70);
        return 0;
    }
    let sz = n + EI_OVER;
    let pn = sz + 2;
    mem_st8(pkt, RX_PKT, 0, (sz >> 8) & 255);
    mem_st8(pkt, RX_PKT, 1, sz & 255);
    if ei_encrypt(rx_at(c, RX_RPUB), plain, n, pkt, 2, rnd, pkt + 2, RX_PKT - 2) == 0 {
        return 0;
    }
    return pn;
}

// The handshake body in rx_pb: an RLP list of the ln payload bytes at
// rx_pb[3..3 + ln] then pad bytes from rnd + 48, ECIES-wrapped into the
// packet at c + at; returns the packet's length.
@span(c, RX_SIZE, rnd, RX_RND) fn rx_hs_end(c: u64, ln: u64, rnd: u64, pad: u64, at: u64) -> u64 {
    let h = rlp_hlen(ln);
    if h > 3 || ln > RX_PKT - 3 || pad > RX_PKT - 3 - ln || pad > RX_PAD {
        // past rx_pb (the old code wrote past its 1024 bytes)
        rt_fatal(70);
        return 0;
    }
    let off = 3 - h;
    rlp_put_hdr_s(rx_pb, RX_PKT, off, 0xc0, ln);
    rx_cpd(rx_pb, RX_PKT, 3 + ln, rnd + 48, pad);
    if at == RX_AUTH {
        return rx_wrap(c, rx_pb, RX_PKT, off, ln + h + pad, rnd, c + RX_AUTH);
    }
    if at != RX_ACK {
        rt_fatal(70);
        return 0;
    }
    return rx_wrap(c, rx_pb, RX_PKT, off, ln + h + pad, rnd, c + RX_ACK);
}

@span(c, RX_SIZE, rnd, RX_RND) fn rx_auth(c: u64, rnd: u64, pad: u64) -> u64 {
    rx_st(c, RX_INIT, 1);
    if rx_sigmsg(c, c + RX_NONCE) == 0 {
        return 0;
    }
    if rx_sign(rx_sd, c + RX_EPRIV, rx_sig) != 0 {
        return 0;
    }
    let p = 3;
    let w = 0;
    w = rlp_put_bytes_s(rx_pb, RX_PKT, p, rx_sig, 65);
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    w = p + w;
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    p = w;
    w = rlp_put_bytes_s(rx_pb, RX_PKT, p, mem_sl(c, RX_SIZE, RX_PUB, 64), 64);
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    w = p + w;
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    p = w;
    w = rlp_put_bytes_s(rx_pb, RX_PKT, p, mem_sl(c, RX_SIZE, RX_NONCE, 32), 32);
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    w = p + w;
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    p = w;
    w = rlp_put_u64_s(rx_pb, RX_PKT, p, 4);
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    w = p + w;
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    p = w;
    let n = rx_hs_end(c, p - 3, rnd, pad, RX_AUTH);
    rx_st(c, RX_AUTHN, n);
    return n;
}

@span(c, RX_SIZE, rnd, RX_RND) fn rx_ack(c: u64, rnd: u64, pad: u64) -> u64 {
    let p = 3;
    let w = 0;
    w = rlp_put_bytes_s(rx_pb, RX_PKT, p, mem_sl(c, RX_SIZE, RX_EPUB, 64), 64);
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    w = p + w;
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    p = w;
    w = rlp_put_bytes_s(rx_pb, RX_PKT, p, mem_sl(c, RX_SIZE, RX_NONCE, 32), 32);
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    w = p + w;
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    p = w;
    w = rlp_put_u64_s(rx_pb, RX_PKT, p, 4);
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    w = p + w;
    if w > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    p = w;
    let n = rx_hs_end(c, p - 3, rnd, pad, RX_ACK);
    rx_st(c, RX_ACKN, n);
    if n == 0 {
        return 0;
    }
    rx_derive(c);
    return n;
}

// Decrypt a handshake packet (size prefix and ECIES body) into rx_pb;
// returns the plaintext length or U64_ALL.
@span(c, RX_SIZE, pkt, n) fn rx_unwrap(c: u64, pkt: u64, n: u64) -> u64 {
    if n < 2 + EI_OVER || n > RX_PKT {
        return U64_ALL;
    }
    let sz = (mem_ld8(pkt, n, 0) << 8) | mem_ld8(pkt, n, 1);
    if sz + 2 != n {
        return U64_ALL;
    }
    // sz == n - 2
    return ei_decrypt(rx_at(c, RX_PRIV), pkt + 2, n - 2, pkt, 2, rx_pb, RX_PKT);
}

// rlp_list over the m plaintext bytes in rx_pb (m from rx_unwrap: at most
// RX_PKT).
fn rx_list(m: u64) -> u64 {
    if m > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    let b = bufaddr(rx_pb);
    return rlp_list(b, mem_at(b, RX_PKT, m));
}

// The n bytes at rd_off, which rlp_fixed checked inside the rx_pb list
// rx_list parsed, to dst; halts if rd_off is outside rx_pb.
@span(dst, n) fn rx_take(dst: u64, n: u64) -> u64 {
    let b = bufaddr(rx_pb);
    if rd_off < b || rd_off - b > RX_PKT {
        rt_fatal(70);
        return 0;
    }
    return rx_cpo(dst, rx_pb, RX_PKT, rd_off - b, n);
}

@span(c, RX_SIZE, pkt, n) fn rx_read_ack(c: u64, pkt: u64, n: u64) -> RxErr {
    let m = rx_unwrap(c, pkt, n);
    if m == U64_ALL {
        return RxErr.Ecies;
    }
    if n > RX_PKT {
        rt_fatal(70);
        return RxErr.None;
    }
    rx_cp(c + RX_ACK, pkt, n);
    rx_st(c, RX_ACKN, n);
    if rx_list(m) != 0 {
        return RxErr.Rlp;
    }
    let q = rd_off;
    let e = rd_end;
    if rlp_fixed(q, e, 64) != 0 {
        return RxErr.Rlp;
    }
    rx_take(c + RX_REPUB, 64);
    q = rd_end;
    if rlp_fixed(q, e, 32) != 0 {
        return RxErr.Rlp;
    }
    rx_take(c + RX_RNONCE, 32);
    return rx_derive(c);
}

@span(c, RX_SIZE, pkt, n) fn rx_read_auth(c: u64, pkt: u64, n: u64) -> RxErr {
    rx_st(c, RX_INIT, 0);
    let m = rx_unwrap(c, pkt, n);
    if m == U64_ALL {
        return RxErr.Ecies;
    }
    if n > RX_PKT {
        rt_fatal(70);
        return RxErr.None;
    }
    rx_cp(c + RX_AUTH, pkt, n);
    rx_st(c, RX_AUTHN, n);
    if rx_list(m) != 0 {
        return RxErr.Rlp;
    }
    let q = rd_off;
    let e = rd_end;
    if rlp_fixed(q, e, 65) != 0 {
        return RxErr.Rlp;
    }
    rx_take(rx_sig, 65);
    q = rd_end;
    if rlp_fixed(q, e, 64) != 0 {
        return RxErr.Rlp;
    }
    rx_take(c + RX_RPUB, 64);
    q = rd_end;
    if rlp_fixed(q, e, 32) != 0 {
        return RxErr.Rlp;
    }
    rx_take(c + RX_RNONCE, 32);
    if rx_sigmsg(c, c + RX_RNONCE) == 0 {
        return RxErr.Key;
    }
    // recover the initiator's ephemeral key from the signature
    let i = 0;
    while i < 32 fuel 32 {
        ec_in[i] = rx_sd[i];
        i = i + 1;
    }
    i = 0;
    while i < 64 fuel 64 {
        ec_in[32 + i] = rx_sig[i];
        i = i + 1;
    }
    if rx_sig[64] > 1 || rx_recover(rx_sig[64]) == 0 {
        return RxErr.Sig;
    }
    i = 0;
    while i < 64 fuel 64 {
        mem_st8(c, RX_SIZE, RX_REPUB + i, ec_out[i]);
        i = i + 1;
    }
    return RxErr.None;
}

// keccak256 of rx_h[0..n] into dst.
@total fn rx_kh(n: u64, dst: u64) -> u64 {
    keccak256(bufaddr(rx_h), n, dst);
    return 0;
}

// A MAC state: keccak.init((mac-secret ^ nonce) || pkt), in the state at
// k (reset first).
@span(c, RX_SIZE, nonce, 32) fn rx_macinit(c: u64, k: u64, nonce: u64, po: u64, n: u64) -> u64 {
    if po > RX_DATA {
        rt_fatal(70);
        return 0;
    }
    k = rx_kx(k);
    let i = 0;
    while i < 32 fuel 32 {
        rx_sd[i] = mem_ld8(c, RX_SIZE, RX_MACS + i) ^ mem_ld8(nonce, 32, i);
        i = i + 1;
    }
    rx_kxu(k, rx_sd, 32);
    rx_kxus(k, c + po, RX_DATA - po, n);
    return k;
}

@span(c, RX_SIZE) fn rx_derive(c: u64) -> RxErr {
    let h = bufaddr(rx_h);
    if ei_ecdh(c + RX_EPRIV, rx_at(c, RX_REPUB), rx_h) == 0 {
        return RxErr.Key;
    }
    // h = ephemeral-key || keccak(recipient-nonce || initiator-nonce)
    let ro = RX_RNONCE;
    let io = RX_NONCE;
    if rx_ld(c, RX_INIT) == 0 {
        ro = RX_NONCE;
        io = RX_RNONCE;
    }
    rx_cpd(rx_h, 128, 64, c + ro, 32);
    rx_cpd(rx_h, 128, 96, c + io, 32);
    keccak256(mem_at(h, 128, 64), 64, mem_at(h, 128, 32));
    rx_kh(64, mem_at(h, 128, 32));        // shared-secret
    rx_kh(64, c + RX_AESS);         // aes-secret
    rx_cpd(rx_h, 128, 32, c + RX_AESS, 32);
    rx_kh(64, c + RX_MACS);         // mac-secret
    rx_st(c, RX_ENC, rx_ax(rx_at(c, RX_XENC), c + RX_AESS));
    rx_st(c, RX_DEC, rx_ax(rx_at(c, RX_XDEC), c + RX_AESS));
    rx_st(c, RX_MACC, rx_ax(rx_at(c, RX_XMAC), c + RX_MACS));
    let a = rx_macinit(c, rx_at(c, RX_XKA), c + ro, RX_AUTH, rx_ld(c, RX_AUTHN));
    let k = rx_macinit(c, rx_at(c, RX_XKB), c + io, RX_ACK, rx_ld(c, RX_ACKN));
    if rx_ld(c, RX_INIT) == 1 {
        rx_st(c, RX_EMAC, a);
        rx_st(c, RX_IMAC, k);
    } else {
        rx_st(c, RX_EMAC, k);
        rx_st(c, RX_IMAC, a);
    }
    return RxErr.None;
}

// ---- frames ----

var rx_seed: [u8; 32];
var rx_dg: [u8; 32];

// header-mac: update the state with aes(mac, digest[:16]) ^ header-ct;
// the new digest's first 16 bytes land in rx_dg.
@span(c, RX_SIZE, ct, 16) fn rx_mac_hdr(c: u64, k: u64, ct: u64) -> u64 {
    rx_kxd(k, rx_dg);
    rx_ecb(rx_ld(c, RX_MACC), rx_dg, rx_seed);
    let i = 0;
    while i < 16 fuel 16 {
        rx_seed[i] = rx_seed[i] ^ mem_ld8(ct, 16, i);
        i = i + 1;
    }
    rx_kxu(k, rx_seed, 16);
    rx_kxd(k, rx_dg);
    return 0;
}

// frame-mac over the body ciphertext ct[0..n]; result in rx_dg[0..16].
@span(c, RX_SIZE, ct, cn) fn rx_mac_body(c: u64, k: u64, ct: u64, cn: u64, n: u64) -> u64 {
    rx_kxus(k, ct, cn, n);
    rx_kxd(k, rx_dg);
    rx_ecb(rx_ld(c, RX_MACC), rx_dg, rx_seed);
    let i = 0;
    while i < 16 fuel 16 {
        rx_seed[i] = rx_seed[i] ^ rx_dg[i];
        i = i + 1;
    }
    rx_kxu(k, rx_seed, 16);
    rx_kxd(k, rx_dg);
    return 0;
}

fn rx_body_len(size: u64) -> Len {
    if size > RX_SZMAX {
        // the old arithmetic overflowed (trapped)
        rt_fatal(70);
        return 0;
    }
    return ((size + 15) / 16) * 16 + 16;
}

// out maps on >= 32 + rx_body_len(n) bytes: header, header-mac, padded
// body, frame-mac; halts if it is shorter.
@span(c, RX_SIZE, data, n, out, on) fn rx_seal(c: u64, data: u64, n: u64, out: u64, on: u64) -> u64 {
    if n > EI_MAX {
        // the old body copy ran out of fuel (trapped)
        rt_fatal(70);
        return 0;
    }
    let pn = ((n + 15) / 16) * 16;
    let need = 32 + pn + 16;
    if need > on {
        rt_fatal(70);
        return 0;
    }
    return rx_seal_s(c, data, n, out, need);
}

// The zero padding body[n..pn], body mapping bn bytes (pn <= bn).
@span(body, bn) fn rx_pad(body: u64, bn: Len, n: u64, pn: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        let j = n + i;
        if j < pn && j < bn {
            mem_st8(body, bn, j, 0);
        }
        i = i + 1;
    }
    return 0;
}

@span(c, RX_SIZE, data, n, out, on) fn rx_seal_s(c: u64, data: u64, n: u64, out: u64, on: u64) -> u64 {
    if n > EI_MAX {
        rt_fatal(70);
        return 0;
    }
    let pn = ((n + 15) / 16) * 16;
    if on < 48 || pn > on - 48 {
        // rx_seal passes 32 + pn + 16
        rt_fatal(70);
        return 0;
    }
    // header: frame-size (24-bit), [0, 0] as c2 80 80, zero padding
    let i = 0;
    while i < 16 fuel 16 {
        mem_st8(out, on, i, 0);
        i = i + 1;
    }
    mem_st8(out, on, 0, (n >> 16) & 255);
    mem_st8(out, on, 1, (n >> 8) & 255);
    mem_st8(out, on, 2, n & 255);
    mem_st8(out, on, 3, 0xc2);
    mem_st8(out, on, 4, 0x80);
    mem_st8(out, on, 5, 0x80);
    let enc = rx_ld(c, RX_ENC);
    let k = rx_ld(c, RX_EMAC);
    // ct-declassify: the header ciphertext goes on the wire
    ei_ctr(enc, out, 16);
    rx_mac_hdr(c, k, out);
    // ct-declassify: the header-mac goes on the wire
    rx_cpd(out, on, 16, rx_dg, 16);
    let body = mem_at(out, on, 32);
    rx_cpd(out, on, 32, data, n);
    rx_pad(out + 32, on - 32, n, pn);
    // ct-declassify: the body ciphertext goes on the wire
    ei_ctr(enc, body, pn);
    let tp = 32 + pn;
    if tp > on {
        rt_fatal(70);
        return 0;
    }
    if 32 > on {
        rt_fatal(70);
        return 0;
    }
    rx_mac_body(c, k, out + 32, on - 32, pn);
    // ct-declassify: the frame-mac goes on the wire
    rx_cpd(out, on, tp, rx_dg, 16);
    return on;
}

@untrusted @span(c, RX_SIZE, in, 32) fn rx_open_hdr(c: u64, in: u64) -> u64 {
    let k = rx_ld(c, RX_IMAC);
    rx_mac_hdr(c, k, in);
    let d = 0;
    let i = 0;
    while i < 16 fuel 16 {
        // ct-declassify: only its zero test is used (the header-mac
        // check's verdict)
        d = d | (rx_dg[i] ^ mem_ld8(in, 32, 16 + i));
        i = i + 1;
    }
    if d != 0 {
        return U64_ALL;
    }
    // ct-declassify: a frame header's plaintext (its size) is public
    ei_ctr(rx_ld(c, RX_DEC), in, 16);
    return ((mem_ld8(in, 32, 0) & 255) << 16) | ((mem_ld8(in, 32, 1) & 255) << 8) | mem_ld8(in, 32, 2);
}

// in maps inl >= rx_body_len(size) bytes: the padded body and the
// frame-mac; halts if it is shorter.
@span(c, RX_SIZE, in, inl) fn rx_open_body(c: u64, in: u64, size: u64, inl: u64) -> u64 {
    if size > RX_SZMAX {
        // the old arithmetic overflowed (trapped)
        rt_fatal(70);
        return 0;
    }
    let pn = ((size + 15) / 16) * 16;
    let need = pn + 16;
    if need > inl {
        rt_fatal(70);
        return 0;
    }
    return rx_open_body_s(c, in, need, pn);
}

// 0 when the 16 bytes at t equal rx_dg[0..16].
@span(t, tn) fn rx_dgdiff(t: u64, tn: u64) -> u64 {
    if tn < 16 {
        rt_fatal(70);
        return 0;
    }
    let d = 0;
    let i = 0;
    while i < 16 fuel 16 {
        d = d | (rx_dg[i] ^ mem_ld8(t, tn, i));
        i = i + 1;
    }
    // ct-declassify: only its zero test is used (the frame-mac check's
    // verdict)
    return d;
}

@span(c, RX_SIZE, in, e) fn rx_open_body_s(c: u64, in: u64, e: u64, pn: u64) -> u64 {
    if pn > e {
        rt_fatal(70);
        return 0;
    }
    rx_mac_body(c, rx_ld(c, RX_IMAC), in, e, pn);
    if rx_dgdiff(in + pn, e - pn) != 0 {
        return U64_ALL;
    }
    // ct-declassify: a frame's plaintext is the peer's devp2p message
    // (public chain data; the keys and the keystream stay secret)
    ei_ctr(rx_ld(c, RX_DEC), in, pn);
    return 0;
}

unitless rx_set_eph.nonce "the address of the 32 random bytes of the RLPx handshake nonce, not an account's Nonce";
unitless rx_sigmsg.nonce "the address of the 32 random bytes of the RLPx handshake nonce, not an account's Nonce";
unitless rx_macinit.nonce "the address of the 32 random bytes of the RLPx handshake nonce, not an account's Nonce";
unitless rx_at.off "an Off into the connection record, kept u64: tl0c inlines rx_at and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless rx_st.off "an Off into the connection record, kept u64: tl0c inlines rx_st and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless rx_ld.off "an Off into the connection record, kept u64: tl0c inlines rx_ld and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
