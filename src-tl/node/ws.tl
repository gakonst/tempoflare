// WebSocket pieces (RFC 6455) shared by the follower's server
// (node/rpc_ws.tl) and the test client (drivers/ws_client.tl): the
// handshake's Sec-WebSocket-Accept and frame headers. Needs crypto/sha1.tl.
// Names rws_ (helpers) and wsf_ (frames).

@deterministic;

var rws_guid: [u8; 40] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
var rws_b64: [u8; 72] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var rws_kb: [u8; 128];
var rws_dg: [u8; 32];

// Base64 of the n bytes at p into dst (dn bytes); returns its length, cut
// short where dst is full.
@span(p, n, dst, dn) @pre(n <= 1048576) fn rws_base64(p: u64, n: u64, dst: u64, dn: u64) -> u64 {
    let o = 0;
    let i = 0;
    while i + 3 <= n && o + 4 <= dn && i < 1048576 fuel 1048576 {
        let v = (load8(p + i) << 16) | (load8(p + i + 1) << 8) | load8(p + i + 2);
        store8(dst + o, rws_b64[(v >> 18) & 63]);
        store8(dst + o + 1, rws_b64[(v >> 12) & 63]);
        store8(dst + o + 2, rws_b64[(v >> 6) & 63]);
        store8(dst + o + 3, rws_b64[v & 63]);
        o = o + 4;
        i = i + 3;
    }
    if o + 4 > dn || i + 3 <= n {
        return o;
    }
    if i + 1 < n {
        let v2 = (load8(p + i) << 16) | (load8(p + i + 1) << 8);
        store8(dst + o, rws_b64[(v2 >> 18) & 63]);
        store8(dst + o + 1, rws_b64[(v2 >> 12) & 63]);
        store8(dst + o + 2, rws_b64[(v2 >> 6) & 63]);
        store8(dst + o + 3, '=');
        return o + 4;
    }
    if i < n {
        let v1 = load8(p + i) << 16;
        store8(dst + o, rws_b64[(v1 >> 18) & 63]);
        store8(dst + o + 1, rws_b64[(v1 >> 12) & 63]);
        store8(dst + o + 2, '=');
        store8(dst + o + 3, '=');
        return o + 4;
    }
    return o;
}

// Sec-WebSocket-Accept for the key (k, n bytes) into dst: base64 of
// SHA-1(key . GUID); returns its length (28), 0 for a key over 64 bytes.
@span(k, n, dst, 28) fn rws_accept(k: u64, n: u64, dst: u64) -> u64 {
    if n > 64 {
        return 0;
    }
    let i = 0;
    while i < n fuel 64 {
        rws_kb[i] = load8(k + i);
        i = i + 1;
    }
    let j = 0;
    while j < 36 fuel 36 {
        rws_kb[n + j] = rws_guid[j];
        j = j + 1;
    }
    sha1_to(bufaddr(rws_kb), n + 36, bufaddr(rws_dg));
    return rws_base64(bufaddr(rws_dg), 20, dst, 28);
}

// A frame header for opcode op (FIN set) and payload length n into dst,
// masked with the key mk (its 4 bytes big-endian) unless mk is WSF_NOMASK;
// returns its length (at most 14).
const WSF_NOMASK = 4294967296;
@span(dst, 14) fn wsf_head(dst: u64, op: u64, n: u64, mk: u64) -> u64 {
    store8(dst, 128 | (op & 15));
    let m = 0;
    if mk < WSF_NOMASK {
        m = 128;
    }
    let o = 2;
    if n < 126 {
        store8(dst + 1, m | n);
    } else if n < 65536 {
        store8(dst + 1, m | 126);
        store8(dst + 2, n >> 8);
        store8(dst + 3, n & 255);
        o = 4;
    } else {
        store8(dst + 1, m | 127);
        let i = 0;
        while i < 8 fuel 8 {
            store8(dst + 2 + i, (n >> (56 - 8 * i)) & 255);
            i = i + 1;
        }
        o = 10;
    }
    if mk < WSF_NOMASK {
        store8(dst + o, (mk >> 24) & 255);
        store8(dst + o + 1, (mk >> 16) & 255);
        store8(dst + o + 2, (mk >> 8) & 255);
        store8(dst + o + 3, mk & 255);
        o = o + 4;
    }
    return o;
}

// The frame at p (n bytes available): when whole, sets wsf_fin, wsf_op,
// wsf_off (payload offset from p), wsf_len and wsf_mask (offset of the key,
// 0 none) and returns the frame's total length; 0 when incomplete.
var wsf_fin: u64;
var wsf_op: u64;
var wsf_off: Off;
var wsf_len: Len;
var wsf_mask: u64;
@total @span(p, 10) fn wsf_parse(p: u64, n: u64) -> u64 {
    if n < 2 {
        return 0;
    }
    let b0 = load8(p);
    let b1 = load8(p + 1);
    wsf_fin = b0 >> 7;
    wsf_op = b0 & 15;
    let len = b1 & 127;
    let o = 2;
    if len == 126 {
        if n < 4 {
            return 0;
        }
        len = (load8(p + 2) << 8) | load8(p + 3);
        o = 4;
    } else if len == 127 {
        if n < 10 {
            return 0;
        }
        len = 0;
        let i = 0;
        while i < 8 fuel 8 {
            len = (len << 8) | load8(p + 2 + i);
            i = i + 1;
        }
        o = 10;
    }
    wsf_mask = 0;
    if (b1 & 128) != 0 {
        wsf_mask = o;
        o = o + 4;
    }
    if len > 268435456 || n < o + len {
        return 0;
    }
    wsf_off = o;
    wsf_len = len;
    return o + len;
}

// Unmasks the parsed frame's payload at p (n bytes, the frame inside them)
// in place.
var wsf_mk: [u8; 4];
@span(p, n) fn wsf_unmask(p: u64, n: u64) -> u64 {
    let mo = wsf_mask;
    let off = wsf_off;
    let ln = wsf_len;
    if mo == 0 || mo + 4 > n || off > n || ln > 268435456 {
        return 0;
    }
    wsf_mk[0] = load8(p + mo);
    wsf_mk[1] = load8(p + mo + 1);
    wsf_mk[2] = load8(p + mo + 2);
    wsf_mk[3] = load8(p + mo + 3);
    let i = 0;
    while i < ln fuel 268435456 {
        let j = off + i;
        if j >= n {
            return 0;
        }
        store8(p + j, load8(p + j) ^ wsf_mk[i & 3]);
        i = i + 1;
    }
    return 0;
}
