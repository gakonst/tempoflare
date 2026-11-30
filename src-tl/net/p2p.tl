// commonware-p2p 2026.10.0 authenticated::lookup wire messages (the
// payloads of each CUPS record once a peer connection is up) and the
// muxer's subchannel prefix (commonware_p2p::utils::mux), as Tempo's
// consensus network uses them. Build after rt.tl. Names pp_.
// (The stream handshake under lookup uses the configured namespace with
// "_STREAM" appended.)
//
//   Message = 0x00 Data: varint_u64(channel) || varint_u32(len) || payload
//           | 0x01 Ping (no payload; each side sends one every ping_frequency
//             when idle, and rate limits received pings to two per period)
//   Tempo channels (crates/consensus/src/config.rs): 0 votes, 1
//   certificates, 2 resolver, 3 broadcaster, 4 marshal, 5 dkg. Simplex's
//   votes, certificates and resolver channels (and DKG) run on per-epoch
//   muxers: their payload is varint_u64(epoch) || the consensus message
//   (consensus/codec.tl decodes the rest).
// Varints are canonical LEB128 (commonware_codec::varint: no trailing zero
// byte, no bits past the type).
//   pp_data_s(out, on, ch, msg, n) -> length; pp_ping(out) -> 1
//   pp_decode(buf, n, max) -> 1 ok / 0 malformed; pp_kind (0 data, 1 ping),
//     pp_ch, pp_off (payload offset in buf), pp_len
//   pp_mux(buf, n) -> 1 ok; pp_sub (the subchannel), pp_off, pp_len

var pp_kind: u64;
var pp_ch: u64;
var pp_off: Off;
var pp_len: Len;
var pp_sub: u64;
var pp_pos: u64;
var pp_err: u64;

// Writes v at out, a span of on bytes (at most 10 bytes): its length.
@span(out, on) fn pp_vput(out: u64, on: u64, v: u64) -> u64 {
    let k = 0;
    let x = v;
    // nine 7-bit groups leave x below 2: k < 9 never ends the loop early
    while k < 9 && x >= 128 fuel 10 {
        if k >= on {
            rt_fatal(70);
            return 0;
        }
        mem_st8(out, on, k, (x & 127) | 128);
        x = x >> 7;
        k = k + 1;
    }
    if k < 10 && x < 128 {
        if k >= on {
            rt_fatal(70);
            return 0;
        }
        mem_st8(out, on, k, x);
        return k + 1;
    }
    rt_fatal(70);
    return 0;
}

// Writes v at out (at most 10 bytes): its length.
@span(out, 10) fn pp_put_varint(out: u64, v: u64) -> u64 {
    return pp_vput(out, 10, v);
}

// The n bytes at s into the dn bytes at d (halts when they do not fit).
@span(d, dn, s, n) fn pp_cpy(d: u64, dn: u64, s: u64, n: u64) -> u64 {
    if n > dn || n > 4294967296 {
        // the frame does not fit in d
        rt_fatal(70);
        return 0;
    }
    // 8 bytes at a time (a block is megabytes), then the tail
    let i = 0;
    while i < n && n - i >= 8 fuel 536870912 {
        mem_st64(mem_sl(d, dn, i, 8), 1, 0, mem_ld64(mem_sl(s, n, i, 8), 1, 0));
        i = i + 8;
    }
    while i < n && i < dn fuel 4294967296 {
        mem_st8(d, dn, i, mem_ld8(s, n, i) & 255);
        i = i + 1;
    }
    return 0;
}

// A data frame of the n bytes at msg on channel ch into out, a span of on bytes (halts when the frame does not fit).
@span(out, on, msg, n) fn pp_data_s(out: u64, on: u64, ch: u64, msg: u64, n: u64) -> u64 {
    if n > 4294967296 || on == 0 {
        // the copy's fuel ran out
        rt_fatal(70);
        return 0;
    }
    mem_st8(out, on, 0, 0);
    let k1 = pp_vput(out + 1, on - 1, ch);
    if k1 > 10 || k1 >= on {
        rt_fatal(70);
        return 0;
    }
    let k = 1 + k1;
    let k2 = 0;
    if k <= on {
        k2 = pp_vput(out + k, on - k, n);
    }
    if k2 > 10 {
        rt_fatal(70);
        return 0;
    }
    let kk = k + k2;
    if kk > on {
        rt_fatal(70);
        return 0;
    }
    pp_cpy(out + kk, on - kk, msg, n);
    return kk + n;
}

@span(out, 1) fn pp_ping(out: u64) -> u64 {
    mem_st8(out, 1, 0, 1);
    return 1;
}

// Canonical varint of at most bits bits at buf[pp_pos..n]; pp_err = 1 when bad.
@untrusted @span(buf, n) @pre(bits <= 64) fn pp_varint(buf: u64, n: u64, bits: u64) -> u64 {
    pp_err = 1;
    let v = 0;
    let shift = 0;
    let p = pp_pos;
    let it = 0;
    // shift grows by 7 up to bits: at most 10 bytes
    while it < 10 && p < n fuel 10 {
        if shift >= bits {
            rt_fatal(70);
            return 0;
        }
        let b = mem_ld8(buf, n, p);
        p = p + 1;
        pp_pos = p;
        if shift > 0 && b == 0 {
            return 0;
        }
        let room = bits - shift;
        if room < 7 && (b & 127) >= (1 << room) {
            return 0;
        }
        v = v | ((b & 127) << shift);
        if b < 128 {
            pp_err = 0;
            return v;
        }
        shift = shift + 7;
        if shift >= bits {
            return 0;
        }
        it = it + 1;
    }
    return 0;
}

@span(buf, n) fn pp_decode(buf: u64, n: u64, max: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let t = mem_ld8(buf, n, 0);
    if t == 1 {
        pp_kind = 1;
        return n == 1;
    }
    if t != 0 {
        return 0;
    }
    pp_kind = 0;
    pp_pos = 1;
    let ch = pp_varint(buf, n, 64);
    if pp_err != 0 {
        return 0;
    }
    let len = pp_varint(buf, n, 32);
    let p = pp_pos;
    if p > n {
        rt_fatal(70);
        return 0;
    }
    if pp_err != 0 || len > max || n - p != len {
        return 0;
    }
    pp_ch = ch;
    pp_off = p;
    pp_len = len;
    return 1;
}

@span(buf, n) fn pp_mux(buf: u64, n: u64) -> u64 {
    pp_pos = 0;
    let s = pp_varint(buf, n, 64);
    if pp_err != 0 {
        return 0;
    }
    let p = pp_pos;
    if p > n {
        rt_fatal(70);
        return 0;
    }
    pp_sub = s;
    pp_off = p;
    pp_len = n - p;
    return 1;
}

@deterministic;
