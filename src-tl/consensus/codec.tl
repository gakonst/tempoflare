// commonware_consensus::simplex 2026.10.0 wire codec (tl0), as Tempo uses it:
// bls12381_threshold::vrf over MinSig, sha256-sized (32-byte) digests.
//
//   UInt         LEB128, canonical: no zero continuation byte after the
//                first, no bits beyond the type (u64 views/epochs, u32 signers)
//   Round        epoch UInt, view UInt
//   Proposal     Round, parent view UInt, payload 32 bytes
//   Attestation  signer UInt(u32), vote signature 48, seed signature 48
//   Vote         tag u8 (0 Notarize, 1 Nullify, 2 Finalize), then
//                Notarize = Proposal Attestation, Nullify = Round
//                Attestation, Finalize = Proposal Attestation
//   Certificate  tag u8 (0 Notarization, 1 Nullification, 2 Finalization),
//                then Proposal (or Round for a nullification) and the
//                recovered vote signature 48, seed signature 48
// Signed messages (verify.tl): the vote signature covers
// union_unique(ns || suffix, Proposal or Round bytes) with suffix _NOTARIZE,
// _NULLIFY or _FINALIZE; the seed signature covers the Round bytes under
// ns || _SEED (ns = "TEMPO" in Tempo).
//
// cw_decode_vote / cw_decode_cert parse a whole message (trailing bytes are
// an error) into the cw_* fields below, with the message slices the
// signatures cover; they return 1 on success, 0 on any malformed input.


var cw_kind: VoteKind;
var cw_cert: u64;
var cw_epoch: Epoch;
var cw_view: View;
var cw_parent: View;
var cw_signer: u64;
// Addresses into the decoded buffer.
var cw_payload: u64;
var cw_vsig: u64;
var cw_ssig: u64;
var cw_msg: u64;
var cw_msglen: u64;
var cw_round: u64;
var cw_roundlen: u64;
var cw_zero: u64;

var cw_pos: u64;
var cw_end: u64;
var cw_err: u64;
// Which decoded slices are whole: bit 0 cw_payload (32 bytes), bit 1 cw_vsig
// and bit 2 cw_ssig (48 bytes each).
var cw_sok: u64;
// The buffer cw_begin was given (its @span(buf, len)): every pointer the
// getters below return is checked to lie inside it.
var cw_base: u64;
var cw_blen: u64;

// No buffer offset reaches 2^62: the guards below on it halt (rt_fatal 70).
const CW_BIG = 4611686018427387904;

// [b + off, b + off + len) of the m-byte b, as a span.
@trusted("b has m bytes mapped (its @span, which callers prove); the check keeps [b + off, b + off + len) inside them") @span(b, m, return, len) fn cw_win(b: u64, m: u64, off: u64, len: u64) -> u64 {
    if off > m || m - off < len {
        rt_fatal(70);
        return 0;
    }
    return b + off;
}

fn cw_init() -> u64 {
    if cw_zero == 0 {
        cw_zero = mem_alloc8(64);
    }
    return 0;
}

// buf + p for an offset p <= cw_end of the buffer cw_begin was given (halts
// on another buffer or p > cw_end).
priv fn cw_addr(buf: u64, p: u64) -> u64 {
    let e = cw_end;
    if buf == cw_base && p <= e {
        return mem_at(buf, e, p);
    }
    rt_fatal(70);
    return buf;
}

// cw_pos - p0 for an earlier position p0.
fn cw_since(p0: u64) -> u64 {
    let p = cw_pos;
    if p0 <= p {
        return p - p0;
    }
    // cw_pos - p0 trapped
    rt_fatal(70);
    return 0;
}

// Canonical LEB128 of at most bits (64 or 32) bits at cw_pos of the n-byte
// buf (n is cw_end for every decoder; reading stops at the smaller).
@untrusted @span(buf, n) fn cw_uint_s(buf: u64, n: u64, bits: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 10 fuel 10 {
        let p = cw_pos;
        let e = cw_end;
        if p >= e || p >= n {
            cw_err = 1;
            return 0;
        }
        let b = mem_ld8(buf, n, p);
        cw_pos = p + 1;
        if b == 0 && i > 0 {
            cw_err = 1;
            return 0;
        }
        let sh = 7 * i;
        // sh < bits here: a 32-bit value ends by its fifth byte
        let rem = 0;
        if sh < bits {
            rem = bits - sh;
        }
        if rem <= 7 {
            if (b >> rem) != 0 {
                cw_err = 1;
                return 0;
            }
        }
        v = v | ((b & 127) << sh);
        if (b & 128) == 0 {
            return v;
        }
        i = i + 1;
    }
    cw_err = 1;
    return 0;
}

fn cw_take(n: u64) -> u64 {
    let p = cw_pos;
    let e = cw_end;
    // n past the end, or cw_pos + n past 2^64, is a malformed message
    let x = wadd(p, n);
    if x >= p && x <= e {
        cw_pos = x;
        return 1;
    }
    cw_err = 1;
    return 0;
}

@span(buf, n) priv fn cw_read_round(buf: u64, n: u64) -> u64 {
    cw_round = cw_addr(buf, cw_pos);
    let p0 = cw_pos;
    cw_epoch = cw_uint_s(buf, n, 64);
    cw_view = cw_uint_s(buf, n, 64);
    cw_roundlen = cw_since(p0);
    return 0;
}

@span(buf, n) priv fn cw_read_proposal(buf: u64, n: u64) -> u64 {
    let p0 = cw_pos;
    cw_read_round(buf, n);
    cw_parent = cw_uint_s(buf, n, 64);
    cw_payload = cw_addr(buf, cw_pos);
    cw_sok = cw_sok & 6;
    if cw_take(32) == 1 {
        cw_sok = cw_sok | 1;
    }
    cw_msg = cw_addr(buf, p0);
    cw_msglen = cw_since(p0);
    return 0;
}

priv fn cw_read_sigs(buf: u64) -> u64 {
    cw_vsig = cw_addr(buf, cw_pos);
    cw_sok = cw_sok & 1;
    if cw_take(48) == 1 {
        cw_sok = cw_sok | 2;
    }
    cw_ssig = cw_addr(buf, cw_pos);
    if cw_take(48) == 1 {
        cw_sok = cw_sok | 4;
    }
    return 0;
}

@span(buf, len) fn cw_begin(buf: u64, len: Len) -> u64 {
    cw_init();
    cw_base = buf;
    cw_blen = len;
    cw_pos = 0;
    cw_end = len;
    cw_err = 0;
    cw_parent = 0;
    cw_signer = 0;
    cw_payload = cw_zero;
    cw_sok = 0;
    if cw_zero != 0 {
        cw_sok = 1;
    }
    if len == 0 {
        cw_err = 1;
        return 0;
    }
    cw_kind = VoteKind(mem_ld8(buf, len, 0));
    cw_pos = 1;
    if cw_kind > VoteKind.Finalize {
        cw_err = 1;
    }
    return 0;
}

fn cw_finish() -> u64 {
    if cw_err != 0 || cw_pos != cw_end {
        return 0;
    }
    return 1;
}

@span(buf, len) fn cw_decode_vote(buf: u64, len: Len) -> u64 {
    cw_begin(buf, len);
    cw_cert = 0;
    if cw_err != 0 {
        return 0;
    }
    if cw_kind == VoteKind.Nullify {
        cw_read_round(buf, len);
        cw_msg = cw_round;
        cw_msglen = cw_roundlen;
    } else {
        cw_read_proposal(buf, len);
    }
    cw_signer = cw_uint_s(buf, len, 32);
    cw_read_sigs(buf);
    return cw_finish();
}

// The bytes of the last cw_decode_cert'd certificate (cwv_cert keeps them
// once they verify, for cwv_known).
var cw_cbuf: u64;
var cw_clen: u64;

@span(buf, len) fn cw_decode_cert(buf: u64, len: Len) -> u64 {
    cw_cbuf = buf;
    cw_clen = len;
    cw_begin(buf, len);
    cw_cert = 1;
    if cw_err != 0 {
        return 0;
    }
    if cw_kind == VoteKind.Nullify {
        cw_read_round(buf, len);
        cw_msg = cw_round;
        cw_msglen = cw_roundlen;
    } else {
        cw_read_proposal(buf, len);
    }
    cw_read_sigs(buf);
    return cw_finish();
}

// The decoded slices as spans. Each decoder (cw_decode_vote, cw_decode_cert)
// takes its buffer with @span(buf, len) and cw_end = len; cw_addr and
// cw_since keep every slice inside [buf, buf + cw_pos) with cw_pos <= cw_end.
// 1 when [p, p + n) lies inside the buffer cw_begin was given.
priv fn cw_inbuf(p: u64, n: u64) -> u64 {
    let b = cw_base;
    let m = cw_blen;
    if b != 0 && p >= b && n <= m && p - b <= m - n {
        return 1;
    }
    return 0;
}

@trusted("cw_payload is cw_zero (64 bytes) or the 32 bytes cw_take(32) checked inside the decoded buffer; cw_sok bit 0 says it is whole; halts unless it is cw_zero or inside the cw_begin buffer (cw_inbuf)") @span(return, 32) fn cw_payload_s() -> u64 {
    let p = cw_payload;
    if (cw_sok & 1) == 0 || p == 0 || (p != cw_zero && cw_inbuf(p, 32) == 0) {
        rt_fatal(70);
        return 0;
    }
    return cw_payload;
}

@trusted("cw_vsig is the 48 bytes cw_take(48) checked inside the decoded buffer when cw_sok bit 1 is set; halts unless it is inside the cw_begin buffer (cw_inbuf)") @span(return, 48) fn cw_vsig_s() -> u64 {
    if (cw_sok & 2) == 0 || cw_inbuf(cw_vsig, 48) == 0 {
        rt_fatal(70);
        return 0;
    }
    return cw_vsig;
}

@trusted("cw_ssig is the 48 bytes cw_take(48) checked inside the decoded buffer when cw_sok bit 2 is set; halts unless it is inside the cw_begin buffer (cw_inbuf)") @span(return, 48) fn cw_ssig_s() -> u64 {
    if (cw_sok & 4) == 0 || cw_inbuf(cw_ssig, 48) == 0 {
        rt_fatal(70);
        return 0;
    }
    return cw_ssig;
}

@trusted("cw_msg and cw_msglen are set together to bytes [p0, cw_pos) of the decoded buffer (cw_addr, cw_since); halts unless n is cw_msglen and the bytes are inside the cw_begin buffer (cw_inbuf)") @span(return, n) fn cw_msg_of(n: u64) -> u64 {
    if n != cw_msglen || cw_inbuf(cw_msg, n) == 0 {
        rt_fatal(70);
        return 0;
    }
    return cw_msg;
}

@trusted("cw_round and cw_roundlen are set together to bytes [p0, cw_pos) of the decoded buffer (cw_addr, cw_since); halts unless n is cw_roundlen and the bytes are inside the cw_begin buffer (cw_inbuf)") @span(return, n) fn cw_round_of(n: u64) -> u64 {
    if n != cw_roundlen || cw_inbuf(cw_round, n) == 0 {
        rt_fatal(70);
        return 0;
    }
    return cw_round;
}

@trusted("cw_cbuf and cw_clen are set together by cw_decode_cert from its @span(buf, len); halts unless n is cw_clen") @span(return, n) fn cw_cbuf_of(n: u64) -> u64 {
    if n != cw_clen {
        rt_fatal(70);
        return 0;
    }
    return cw_cbuf;
}

// --- encoding --------------------------------------------------------------

// The longest vote or certificate encoding: tag, three 10-byte UInts
// (epoch, view, parent), the 32-byte payload, a 10-byte signer and two
// 48-byte signatures (a certificate needs 10 bytes less).
const CW_VMAX = 169;

// v's LEB128 at out + pos of the n-byte out (at most 10 bytes, with 10 left);
// the position after it.
@span(out, n) fn cw_put_uint_s(out: u64, n: u64, pos: u64, v: u64) -> u64 {
    if pos > n || n - pos < 10 {
        rt_fatal(70);
        return pos;
    }
    let x = v;
    let i = 0;
    while i < 9 && x >= 128 fuel 9 {
        mem_st8(out + pos, 10, i, (x & 127) | 128);
        x = x >> 7;
        i = i + 1;
    }
    // x < 128 now: a u64 needs at most 9 continuation bytes
    if i < 10 {
        mem_st8(out + pos, 10, i, x & 127);
        return pos + i + 1;
    }
    return pos;
}

// The k bytes of src at out + pos of the n-byte out; the position after them.
@span(out, n, src, k) fn cw_put_bytes(out: u64, n: u64, pos: u64, src: u64, k: u64) -> u64 {
    if pos > n || n - pos < k || k > 4096 {
        // k > 4096: the old loop ran out of fuel (trapped)
        rt_fatal(70);
        return pos;
    }
    let d = cw_win(out, n, pos, k);
    let i = 0;
    while i < k fuel 4096 {
        mem_st8(d, k, i, mem_ld8(src, k, i) & 255);
        i = i + 1;
    }
    return pos + k;
}

@span(out, n) fn cw_encode_round(out: u64, n: u64, pos: u64, epoch: Epoch, view: View) -> u64 {
    let p = cw_put_uint_s(out, n, pos, epoch);
    return cw_put_uint_s(out, n, p, view);
}

@span(out, n, payload, 32) fn cw_encode_proposal(out: u64, n: u64, pos: u64, epoch: Epoch, view: View, parent: View, payload: u64) -> u64 {
    let p = cw_encode_round(out, n, pos, epoch, view);
    p = cw_put_uint_s(out, n, p, parent);
    return cw_put_bytes(out, n, p, payload, 32);
}

// Vote bytes into out (CW_VMAX bytes); returns the length. parent/payload
// unused for nullify.
@span(out, CW_VMAX, payload, 32, vsig, 48, ssig, 48)
fn cw_encode_vote(out: u64, kind: u64, epoch: Epoch, view: View, parent: View, payload: u64, signer: u64, vsig: u64, ssig: u64) -> u64 {
    if kind > 255 {
        rt_fatal(70);
    }
    mem_st8(out, CW_VMAX, 0, kind & 255);
    let p = 1;
    if kind == VoteKind.Nullify {
        p = cw_encode_round(out, CW_VMAX, p, epoch, view);
    } else {
        p = cw_encode_proposal(out, CW_VMAX, p, epoch, view, parent, payload);
    }
    p = cw_put_uint_s(out, CW_VMAX, p, signer);
    p = cw_put_bytes(out, CW_VMAX, p, vsig, 48);
    return cw_put_bytes(out, CW_VMAX, p, ssig, 48);
}

// Certificate bytes into out (CW_VMAX bytes); returns the length.
@span(out, CW_VMAX, payload, 32, vsig, 48, ssig, 48)
fn cw_encode_cert(out: u64, kind: u64, epoch: Epoch, view: View, parent: View, payload: u64, vsig: u64, ssig: u64) -> u64 {
    if kind > 255 {
        rt_fatal(70);
    }
    mem_st8(out, CW_VMAX, 0, kind & 255);
    let p = 1;
    if kind == VoteKind.Nullify {
        p = cw_encode_round(out, CW_VMAX, p, epoch, view);
    } else {
        p = cw_encode_proposal(out, CW_VMAX, p, epoch, view, parent, payload);
    }
    p = cw_put_bytes(out, CW_VMAX, p, vsig, 48);
    return cw_put_bytes(out, CW_VMAX, p, ssig, 48);
}

unitless cw_win.off "an Off into b, kept u64: tl0c inlines cw_win and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless cw_win.len "the window's Len, kept u64: tl0c inlines cw_win and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
