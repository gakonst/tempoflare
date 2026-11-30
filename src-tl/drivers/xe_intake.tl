// xe intake front end (src-tl/xe/xe_fe.tl): its differential check and its
// offline bench (docs/engine/xe_intake.md section 5). Built with the
// follower's sources plus xe's (scripts/node-follow/build.sh with
// DRIVER="src-tl/xe/xe_rec.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl
// src-tl/xe/xe_fe.tl src-tl/drivers/xe_intake.tl")
// by tests/xe/fe.sh and scripts/engine/xe_intake_bench.sh, so the
// reference runs the node's own decoder, recovery and admission helpers.
//
// usage: xe_intake N RUNS MODE [CHAIN] < lines
// stdin: one signed transaction per line, its hex after the line's last
// "0x" (drivers/node_load.tl "X <sender> <kind> 0x<hex>" lines, the
// rpc_front fixture's "<label> 0x<hex>", or bare "0x<hex>"); the first N
// (at most XIT_MAXN; one over XIT_RAW bytes is skipped). Each is sent as
// txgen's bench send sends it (scripts/engine/decode_bench.sh's request:
// alloy's headers and key order, id = its index + 1). CHAIN (default
// 1337) is xe_fe_cfg's chain id; the gas constants are 21000, 4, 10 and
// HD_EXP_GAS.
//
// MODE 1, the check: every request staged by xe_fe_stage in batches of 256
// and completed by xe_fe_batch; each record against the reference path:
// keccak256 of the raw bytes, the codec's decode (dec_tx, as pl_decode
// runs it), recover_sender and tx_direct_secp (the sender flag set exactly
// when the sender is one secp256k1 recovery and it succeeded, the same
// address), the hot shape (af_shape, the chain id, hd_ft_admit's call
// shape with transferWithMemo too, the recipient and amount widths), its
// kind and calldata offset (flags), a hot record's fields against
// the decoded ones (af_gl, af_vb, af_tok's intrinsic gas, the fee fields,
// valid_after, the calldata's recipient and amount, the call's target),
// its replay hash (keccak of tx_sigenc's payload and the sender, as
// af_wfin) and seen slot (af_map(replay, 1)), zeros elsewhere, and the
// answer byte for byte against rpc_one's (rj_*) with fw_head's head. A
// transaction the codec refuses may be staged (as non-hot; the general
// tier refuses it) or not mine. Then, when transaction 0 is hot and its
// sender recovered, request shapes on it:
// key orders, whitespace, string and null ids, upper-case hex and header
// names (staged, same record); other methods, a bad or odd hex digit,
// trailing bytes after the transaction, an extra or missing key, a batch,
// Connection, Transfer-Encoding, GET (not mine); a cut body or head (more);
// two pipelined requests (the first staged, its length used). Prints
// "xe_fe FAIL <code> <tx>" per mismatch and
//   xe_fe check n=<txs> staged=<n> hot=<n> sender=<n> notmine=<n> lenient=<n> shapes=<n> memo=<n> fail=<n>
// and exits 1 on any failure.
//
// MODE 0, the bench: RUNS timed passes (after one warm-up) over all N
// requests, CPU time (CLOCK_PROCESS_CPUTIME_ID), per transaction:
//   fe_head      xfe_head (the HTTP head)
//   fe_json_hex  xfe_json (the body, the raw hex decoded)
//   fe_walk      the RLP walk into the record and the signing payload
//   fe_stage     xe_fe_stage (all of the above, the record staged)
//   fe_hash      xe_fe_batch_hash (tx and signing hashes, keccak256_many)
//   fe_recover   xe_fe_batch_recover (one batched recovery per 256)
//   fe_seen      xe_fe_batch_seen (replay hashes and seen slots)
//   fe_answer    xe_fe_answer
//   fe_keccak    fe_hash + fe_seen (the four keccaks)
//   fe_parse     fe_stage + fe_answer (HTTP, JSON, hex, decode, answer)
//   fe_total     everything, per transaction
// each "xe_intake <stage> <best ns/tx> <median ns/tx>", then
// "xe_intake check hot=<0|1> sender=<hex> hash=<hex>" for tx 0.
//
// Checked: the buffers are span globals of constant size (one nd_mmap
// each), read per transaction through mem_sl slices; the one @trusted
// function copies a command-line argument.

const XIT_MAXN = 32768;         // transactions at most
const XIT_RAW = 2048;           // bytes per raw transaction (XFE_MAXRAW)
const XIT_RAWB = 67108864;      // XIT_RAW * XIT_MAXN
const XIT_RQ = 4608;            // bytes per request
const XIT_RQB = 150994944;      // XIT_RQ * XIT_MAXN
const XIT_TXB = 2080;           // the reference decode's buffer (XIT_RAW + 32)
const XIT_HBN = 16384;          // scratch
const XIT_ANS = 4096;           // an answer

var xit_raw: u64;               // XIT_RAWB: the input's raw bytes
var xit_req: u64;               // XIT_RQB: the requests
var xit_dst: u64;               // XIT_RAWB: xe_fe_stage's raw destination
var xit_tb: u64;                // XIT_TXB: the reference decode's buffer
var xit_hb: u64;                // XIT_HBN: scratch (bodies, variants, the replay preimage)
var xit_ans: u64;               // XIT_ANS: xe_fe_answer's answer
var xit_hd: u64;                // XIT_ANS: the reference answer's head

var xit_rawn: [u64; XIT_MAXN];
var xit_reqn: [u64; XIT_MAXN];
var xit_st: [XfeStat; 256];     // a batch's staged statuses
var xit_tim: [u64; 64];
var xit_tt: [u64; 512];         // per stage (8) and run (64): accumulated ns
var xit_ts: [u8; 16];
var xit_arg: [u8; 24];
var xit_dg: [u8; 24];
var xit_rp: [u8; 32];           // the reference replay hash, seen slot, sender, hash
var xit_rs: [u8; 32];
var xit_rf: [u8; 32];
var xit_rh: [u8; 32];
var xit_n: u64;
var xit_runs: u64;
var xit_fail: u64;
var xit_cnt: [u64; 8];          // staged, hot, sender, notmine, lenient, shapes, memo

var xit_m_x: [u8; 16] = "xe_intake ";
var xit_m_f: [u8; 16] = "xe_fe FAIL ";
var xit_m_c: [u8; 32] = "xe_fe check n=";
var xit_m_c1: [u8; 16] = " staged=";
var xit_m_c2: [u8; 16] = " hot=";
var xit_m_c3: [u8; 16] = " sender=";
var xit_m_c4: [u8; 16] = " notmine=";
var xit_m_c5: [u8; 16] = " lenient=";
var xit_m_c6: [u8; 16] = " shapes=";
var xit_m_c7: [u8; 16] = " fail=";
var xit_m_c8: [u8; 16] = " memo=";
var xit_m_k: [u8; 16] = "check hot=";
var xit_m_h: [u8; 8] = " hash=";
var xit_s0: [u8; 16] = "fe_head";
var xit_s1: [u8; 16] = "fe_json_hex";
var xit_s2: [u8; 16] = "fe_walk";
var xit_s3: [u8; 16] = "fe_stage";
var xit_s4: [u8; 16] = "fe_hash";
var xit_s5: [u8; 16] = "fe_recover";
var xit_s6: [u8; 16] = "fe_seen";
var xit_s7: [u8; 16] = "fe_answer";
var xit_s8: [u8; 16] = "fe_keccak";
var xit_s9: [u8; 16] = "fe_parse";
var xit_s10: [u8; 16] = "fe_total";

// request shapes for the check (| CRLF, # the Content-Length, @ "0x" and the
// hex, $ the id)
var xit_v_h0: [u8; 128] = "POST / HTTP/1.1|content-type: application/json|accept: */*|host: 127.0.0.1:8545|content-length: #||";
var xit_v_h1: [u8; 128] = "POST / HTTP/1.1|Host: x|Content-Length: #|Content-Type: application/json|User-Agent: t|Accept-Encoding: gzip||";
var xit_v_h2: [u8; 128] = "POST / HTTP/1.1|content-type: application/json|connection: close|content-length: #||";
var xit_v_h3: [u8; 128] = "POST / HTTP/1.1|content-type: application/json|transfer-encoding: chunked|content-length: #||";
var xit_v_h4: [u8; 128] = "GET / HTTP/1.1|content-type: application/json|content-length: #||";
var xit_v_b0: [u8; 128] = "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\"],\"id\":$,\"jsonrpc\":\"2.0\"}";
var xit_v_b1: [u8; 128] = "{\"jsonrpc\":\"2.0\",\"id\":$,\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\"]}";
var xit_v_b2: [u8; 160] = " { \"params\" :\n[ \"@\" ] ,\t\"jsonrpc\" : \"2.0\" , \"id\" : $ , \"method\" : \"eth_sendRawTransaction\" }\r\n";
var xit_v_b3: [u8; 128] = "{\"jsonrpc\":\"2.0\",\"id\":\"ab-1\",\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\"]}";
var xit_v_b4: [u8; 128] = "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\"]}";
var xit_v_b5: [u8; 128] = "{\"method\":\"eth_sendTransaction\",\"params\":[\"@\"],\"id\":$,\"jsonrpc\":\"2.0\"}";
var xit_v_b6: [u8; 128] = "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\"],\"id\":$,\"jsonrpc\":\"2.0\",\"x\":1}";
var xit_v_b7: [u8; 128] = "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\"],\"jsonrpc\":\"2.0\"}";
var xit_v_b8: [u8; 128] = "[{\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\"],\"id\":$,\"jsonrpc\":\"2.0\"}]";
var xit_v_b9: [u8; 128] = "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"@\",1],\"id\":$,\"jsonrpc\":\"2.0\"}";

// ---- forwarders ----------------------------------------------------------------

@trusted("argv: copies command-line argument i (at most 23 bytes) into the 24-byte xit_arg") fn xit_argv(i: u64) -> u64 { return argv(i, xit_arg, 0, 23); }

// ---- buffers ---------------------------------------------------------------------

@span(return, XIT_RAW) fn xit_rawp(i: u64) -> u64 {
    if xit_raw == 0 { rt_fatal(97); }
    return mem_sl(xit_raw, XIT_RAWB, wmul(XIT_RAW, i), XIT_RAW);
}

@span(return, XIT_RAW) fn xit_dstp(i: u64) -> u64 {
    if xit_dst == 0 { rt_fatal(97); }
    return mem_sl(xit_dst, XIT_RAWB, wmul(XIT_RAW, i), XIT_RAW);
}

@span(return, XIT_RQ) fn xit_reqp(i: u64) -> u64 {
    if xit_req == 0 { rt_fatal(97); }
    return mem_sl(xit_req, XIT_RQB, wmul(XIT_RQ, i), XIT_RQ);
}

@span(return, XIT_TXB) fn xit_tbm() -> u64 {
    if xit_tb == 0 { rt_fatal(97); }
    return mem_sl(xit_tb, XIT_TXB, 0, XIT_TXB);
}

@span(return, XIT_HBN) fn xit_hbm() -> u64 {
    if xit_hb == 0 { rt_fatal(97); }
    return mem_sl(xit_hb, XIT_HBN, 0, XIT_HBN);
}

@span(return, XIT_ANS) fn xit_ansm() -> u64 {
    if xit_ans == 0 { rt_fatal(97); }
    return mem_sl(xit_ans, XIT_ANS, 0, XIT_ANS);
}

@span(return, XIT_ANS) fn xit_hdm() -> u64 {
    if xit_hd == 0 { rt_fatal(97); }
    return mem_sl(xit_hd, XIT_ANS, 0, XIT_ANS);
}

// ---- output ----------------------------------------------------------------------

fn xit_now() -> u64 {
    if syscall6(228, 2, bufaddr(xit_ts), 0, 0, 0, 0) != 0 {
        exit(90);
    }
    let p = bufaddr(xit_ts);
    return wadd(wmul(load64(p), 1000000000), load64(p + 8));
}

@span(s, sn) fn xit_puts(s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && load8(s + i) != 0 fuel 4096 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

@total fn xit_hexd(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    if v < 16 {
        return 'a' + v - 10;
    }
    return '?';
}

@span(p, n) fn xit_phex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        let c = load8(p + i);
        put(xit_hexd(c >> 4));
        put(xit_hexd(c & 15));
        i = i + 1;
    }
    return 0;
}

fn xit_bad(code: u64, i: u64) -> u64 {
    xit_puts(bufaddr(xit_m_f), 16);
    put_num(code);
    put(' ');
    put_num(i);
    put('\n');
    flush();
    xit_fail = wadd(xit_fail, 1);
    return 0;
}

@total fn xit_inc(k: u64) -> u64 {
    if k < 8 {
        xit_cnt[k] = wadd(xit_cnt[k], 1);
    }
    return 0;
}

// ---- input and requests ------------------------------------------------------------

@total fn xit_hv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

// Line p..e of stdin: its transaction into slot n; 1 when it had one.
fn xit_line_tx(p: u64, e: u64, n: u64) -> u64 {
    if e > len || e > MAX_SRC || p >= e || n >= XIT_MAXN {
        return 0;
    }
    let x = e;
    let q = p;
    while q < MAX_SRC && q + 1 < e fuel MAX_SRC {
        if src[q] == '0' && src[q + 1] == 'x' {
            x = q + 2;
        }
        q = q + 1;
    }
    if x >= e {
        return 0;
    }
    let y = x;
    while y < e && y < MAX_SRC && xit_hv(src[y]) < 16 fuel MAX_SRC {
        y = y + 1;
    }
    let d = wsub(y, x);
    if d % 2 != 0 || d == 0 || d / 2 > XIT_RAW {
        return 0;
    }
    let r = xit_rawp(n);
    let k = 0;
    while k < d / 2 && k < XIT_RAW fuel XIT_RAW {
        let z = x + 2 * k;
        if z + 1 >= len || z + 1 >= MAX_SRC {
            return 0;
        }
        store8(r + k, (xit_hv(src[z]) * 16 + xit_hv(src[z + 1])) & 255);
        k = k + 1;
    }
    xit_rawn[n] = d / 2;
    return 1;
}

// stdin: the first max transactions; how many.
fn xit_read(max: u64) -> u64 {
    if max > XIT_MAXN {
        return 0;
    }
    let p = 0;
    let n = 0;
    let i = 0;
    while i < len && i < MAX_SRC && n < max fuel MAX_SRC {
        if src[i] == '\n' {
            if i > p && xit_line_tx(p, i, n) == 1 {
                n = n + 1;
            }
            p = i + 1;
        }
        i = i + 1;
    }
    if n < max && i > p && xit_line_tx(p, i, n) == 1 {
        n = n + 1;
    }
    return n;
}

// v in decimal at d[o..]: the offset after it.
@span(d, dn) fn xit_dec(d: u64, dn: u64, o: u64, v: u64) -> u64 {
    let k = 0;
    let x = v;
    while k < 20 fuel 24 {
        xit_dg[k] = '0' + x % 10;
        x = x / 10;
        k = k + 1;
        if x == 0 {
            break;
        }
    }
    let q = o;
    while k > 0 && q < dn fuel 24 {
        k = k - 1;
        store8(d + q, xit_dg[k]);
        q = q + 1;
    }
    if k != 0 {
        rt_fatal(96);
    }
    return q;
}

// The hex of tx i at d[o..] ("0x" and its digits; hm 1 upper case, 2 a 'g'
// for its 10th digit, 3 one digit short, 4 with a trailing "00"): the
// offset after it.
@span(d, dn) fn xit_hexto(d: u64, dn: u64, o: u64, i: u64, hm: u64) -> u64 {
    if i >= XIT_MAXN || o >= dn || dn - o < 2 {
        rt_fatal(96);
        return o;
    }
    store8(d + o, '0');
    store8(d + o + 1, 'x');
    let q = o + 2;
    let r = xit_rawp(i);
    let n = xit_rawn[i];
    let k = 0;
    while k < n && k < XIT_RAW && q < dn && dn - q >= 2 fuel XIT_RAW {
        let c = load8(r + k);
        let a = xit_hexd(c >> 4);
        let b = xit_hexd(c & 15);
        if hm == 1 && a >= 'a' {
            a = a - 32;
        }
        if hm == 1 && b >= 'a' {
            b = b - 32;
        }
        store8(d + q, a);
        store8(d + q + 1, b);
        q = q + 2;
        k = k + 1;
    }
    if hm == 2 && q > o + 12 && o + 12 < dn {
        store8(d + o + 11, 'g');
    }
    if hm == 3 && q > o + 2 {
        q = q - 1;
    }
    if hm == 4 && q < dn && dn - q >= 2 {
        store8(d + q, '0');
        store8(d + q + 1, '0');
        q = q + 2;
    }
    return q;
}

// The template t (tn bytes, NUL-ended) expanded at d[o..]: | CRLF, @ the hex
// of tx i (hm as above), $ id, # the decimal cl. The offset after it.
@span(d, dn, t, tn) fn xit_tpl(d: u64, dn: u64, o: u64, t: u64, tn: u64, i: u64, hm: u64, id: u64, cl: u64) -> u64 {
    let q = o;
    let k = 0;
    while k < tn && load8(t + k) != 0 fuel 4096 {
        let c = load8(t + k);
        if c == '|' {
            if q >= dn || dn - q < 2 {
                rt_fatal(96);
                return q;
            }
            store8(d + q, 13);
            store8(d + q + 1, 10);
            q = q + 2;
        } else if c == '@' {
            q = xit_hexto(d, dn, q, i, hm);
        } else if c == '$' {
            q = xit_dec(d, dn, q, id);
        } else if c == '#' {
            q = xit_dec(d, dn, q, cl);
        } else {
            if q >= dn {
                rt_fatal(96);
                return q;
            }
            store8(d + q, c);
            q = q + 1;
        }
        k = k + 1;
    }
    return q;
}

// A request at d[0..dn) from head template h and body template b for tx i
// (id i + 1): its length. The body is built in the scratch first.
@span(d, dn, h, hn, b, bn) fn xit_mkreq(d: u64, dn: u64, h: u64, hn: u64, b: u64, bn: u64, i: u64, hm: u64) -> u64 {
    let hb = xit_hbm();
    let bl = xit_tpl(hb, XIT_HBN, 0, b, bn, i, hm, wadd(i, 1), 0);
    let hl = xit_tpl(d, dn, 0, h, hn, i, hm, wadd(i, 1), bl);
    if bl > XIT_HBN || hl > dn || bl > dn - hl {
        rt_fatal(96);
        return 0;
    }
    hd_copy(mem_sl(d, dn, hl, bl), mem_sl(hb, XIT_HBN, 0, bl), bl);
    return hl + bl;
}

// Request i as txgen sends it.
fn xit_build(i: u64) -> u64 {
    if i >= XIT_MAXN {
        return 0;
    }
    xit_reqn[i] = xit_mkreq(xit_reqp(i), XIT_RQ, bufaddr(xit_v_h0), 128, bufaddr(xit_v_b0), 128, i, 0);
    return 0;
}

// ---- the reference -----------------------------------------------------------------

var xit_chain: u64;
var xit_sn0: [u8; 32];          // tx 0's record: hash, sender, flags (the shape checks)
var xit_hs0: [u8; 32];
var xit_f0: u64;
var xit_bo: [u64; XIT_MAXN];     // body offsets (the bench)

// The codec's decode of tx i (dec_tx on its bytes under pl_decode's string
// head, in xit_tb): its pool slot, POOL when it does not decode. Between
// rs_pool_mark and rs_pool_release.
fn xit_refdec(i: u64) -> u64 {
    if i >= XIT_MAXN {
        return POOL;
    }
    let raw = xit_rawp(i);
    let m = xit_rawn[i];
    let tb = xit_tbm();
    if m < 2 || m > XIT_RAW {
        return POOL;
    }
    hd_copy(mem_sl(tb, XIT_TXB, 16, m), mem_sl(raw, XIT_RAW, 0, m), m);
    let s = 15;
    if load8(raw) >= 0xc0 {
        s = 16;                      // a legacy transaction: its list as it is
    } else if m <= 55 {
        store8(tb + 15, 0x80 + m);
    } else if m < 256 {
        store8(tb + 14, 0xb8);
        store8(tb + 15, m);
        s = 14;
    } else {
        store8(tb + 13, 0xb9);
        store8(tb + 14, (m >> 8) & 255);
        store8(tb + 15, m & 255);
        s = 13;
    }
    let tot = m + 16 - s;
    let t = pool_alloc(1);
    if t >= POOL {
        return POOL;
    }
    codec_err = 0;
    if dec_tx(DEC_DEP, t, mem_sl(tb, XIT_TXB, s, tot), tot) != 0 {
        return POOL;
    }
    return t;
}

// The hot kind of decoded tx t (0: not hot), from the codec's fields:
// af_shape (which sets af_tok, af_gl, af_vb), the chain id, hd_ft_admit's
// call (a TIP-20 target; 68 bytes of calldata with transfer's selector,
// XR_K_TRANSFER, or 100 with transferWithMemo's, XR_K_MEMO), the recipient
// word's 12 high bytes and the amount word's 16 zero, the recipient not
// virtual (pc_tip20.tl np_is_virtual).
fn xit_hot_ref(t: u64) -> u64 {
    if t >= POOL || af_shape(t) == 0 {
        return 0;
    }
    let s = pool_v(t);
    if pool_v(fld(s, 0)) != xit_chain || pool_v(fld(s, 9)) != 0 {
        return 0;                    // another chain, or valid_after set (the kernel takes 0 only)
    }
    let c = fld(fld(s, 4), 0);
    let tf = fld(c, 0);
    let df = fld(c, 2);
    let dl = pool_l(df);
    if pool_l(tf) != 20 || (dl != 68 && dl != 100) {
        return 0;
    }
    if hd_is_tip20(pool_span(tf, 20)) == 0 {
        return 0;
    }
    let dn = 68 + (dl & 32);         // dl: 68 or 100
    let dp = pool_span(df, dn);
    let sel = hd_get32be(dp);
    let kind = 0;
    if dl == 68 && sel == 0xa9059cbb {
        kind = XR_K_TRANSFER;
    } else if dl == 100 && sel == 0x95777d59 {
        kind = XR_K_MEMO;
    } else {
        return 0;
    }
    if hd_iszero(mem_sl(dp, 68, 4, 12), 12) == 0 || hd_iszero(mem_sl(dp, 68, 36, 16), 16) == 0 {
        return 0;
    }
    if np_is_virtual(mem_sl(dp, 68, 16, 20)) == 1 {
        return 0;                    // a TIP-1022 virtual recipient: the general tier
    }
    return kind;
}

// A u64 field of record r against v.
@span(r, XR_SZ) fn xit_eq64(r: u64, off: u64, v: u64, code: u64, i: u64) -> u64 {
    if off > XR_SZ - 8 {
        return xit_bad(99, i);
    }
    if load64(r + off) != v {
        return xit_bad(code, i);
    }
    return 0;
}

// n bytes of record r at off against b.
@span(r, XR_SZ, b, n) @pre(n <= 32) fn xit_eqb(r: u64, off: u64, b: u64, n: u64, code: u64, i: u64) -> u64 {
    if off > XR_SZ - n {
        return xit_bad(99, i);
    }
    if hd_eqs(mem_sl(r, XR_SZ, off, n), b, n) == 0 {
        return xit_bad(code, i);
    }
    return 0;
}

// n bytes of record r at off: 1 when all zero.
@span(r, XR_SZ) @pre(n <= 64) fn xit_zero(r: u64, off: u64, n: u64) -> u64 {
    if off > XR_SZ - n {
        return 0;
    }
    return hd_iszero(mem_sl(r, XR_SZ, off, n), n);
}

// Staged record k (tx i) against the reference path.
@grant(decode) fn xit_ref(i: u64, k: u64) -> u64 {
    if i >= XIT_MAXN {
        return 0;
    }
    let r = xe_fe_rec(k);
    let raw = xit_rawp(i);
    let m = xit_rawn[i];
    if m > XIT_RAW {
        return xit_bad(98, i);
    }
    keccak256(raw, m, bufaddr(xit_rh));
    xit_eqb(r, XR_HASH, bufaddr(xit_rh), 32, 10, i);
    xit_eq64(r, XR_LEN, m | (xr_igas(r) << 32), 11, i);
    xit_eq64(r, XR_IDX, 18446744073709551615, 12, i);
    let fl = xr_flags(r);
    if xr_token_col(r) != XR_NOCOL || xr_fee_col(r) != XR_NOCOL || (fl & 0xf000ff0c) != 0 || ((fl & 1) == 0 && (fl & 0x0fff00f0) != 0) {
        xit_bad(13, i);
    }
    if i == 0 {
        hd_copy(bufaddr(xit_hs0), mem_sl(r, XR_SZ, XR_HASH, 32), 32);
        hd_copy(mem_sl(bufaddr(xit_sn0), 32, 0, 20), mem_sl(r, XR_SZ, XR_SENDER, 20), 20);
        xit_f0 = fl;
    }
    xit_inc(0);
    rs_pool_mark();
    let t = xit_refdec(i);
    if t >= POOL {
        rs_pool_release();
        xit_inc(4);
        if (fl & XR_F_HOT) != 0 {
            xit_bad(14, i);
        }
        return 0;
    }
    // the sender
    let direct = tx_direct_secp(t);
    hd_zero(bufaddr(xit_rf), 32);
    let rc = recover_sender(t, bufaddr(xit_rf));
    let want = 0;
    if direct == 1 && rc == 0 {
        want = XR_F_SENDER;
    }
    if (fl & XR_F_SENDER) != want {
        xit_bad(15, i);
    }
    if want != 0 {
        xit_inc(2);
        xit_eqb(r, XR_SENDER, bufaddr(xit_rf), 20, 16, i);
    } else if xit_zero(r, XR_SENDER, 20) == 0 {
        xit_bad(17, i);
    }
    // the hot shape and its fields
    let kind = xit_hot_ref(t);
    let hot = 0;
    if kind != 0 {
        hot = 1;
    }
    if (fl & XR_F_HOT) != hot {
        xit_bad(18, i);
        rs_pool_release();
        return 0;
    }
    if hot == 0 {
        if xit_zero(r, XR_GAS, 48) == 0 || xit_zero(r, XR_VA, 8) == 0 || xit_zero(r, XR_REPLAY, 64) == 0 || xit_zero(r, XR_TO, 44) == 0 || xr_igas(r) != 0 {
            xit_bad(19, i);
        }
        rs_pool_release();
        return 0;
    }
    xit_inc(1);
    if kind == XR_K_MEMO {
        xit_inc(6);
    }
    if ((fl >> XR_K_SHIFT) & 15) != kind {
        xit_bad(35, i);
    }
    let s = pool_v(t);
    let fp = fld(s, 1);
    let fm = fld(s, 2);
    let pn = pool_l(fp);
    let mn = pool_l(fm);
    if pn > 8 || mn > 8 {
        xit_bad(20, i);
        rs_pool_release();
        return 0;
    }
    xit_eq64(r, XR_GAS, af_gl, 21, i);
    xit_eq64(r, XR_VB, af_vb, 22, i);
    xit_eq64(r, XR_PRIO, np_be(pool_span(fp, pn), pn), 23, i);
    xit_eq64(r, XR_MAXFEE, np_be(pool_span(fm, mn), mn), 24, i);
    xit_eq64(r, XR_VA, pool_v(fld(s, 9)), 25, i);
    let c = fld(fld(s, 4), 0);
    let cdn = 68 + 16 * (kind & 2);   // 68 for a transfer, 100 for a memo
    let dp = pool_span(fld(c, 2), cdn);
    // the calldata's offset in the raw bytes (copied to xit_tb + 16)
    if ((fl >> XR_CD_SHIFT) & 4095) != wsub(dp, wadd(xit_tbm(), 16)) {
        xit_bad(36, i);
    }
    xit_eq64(r, XR_AMT, mem_get_be64(mem_sl(dp, 68, 60, 8)), 26, i);
    xit_eq64(r, XR_AMT + 8, mem_get_be64(mem_sl(dp, 68, 52, 8)), 27, i);
    xit_eqb(r, XR_TO, mem_sl(dp, 68, 16, 20), 20, 28, i);
    xit_eqb(r, XR_TOKEN, pool_span(fld(c, 0), 20), 20, 29, i);
    let tok = af_tok;
    let need = wadd(wadd(21000, wmul(tok, 4)), HD_EXP_GAS);
    let flo = wadd(21000, wmul(10, tok));
    if flo > need {
        need = flo;
    }
    if xr_igas(r) != need {
        xit_bad(30, i);
    }
    // the replay hash (af_wfin: keccak(payload || sender)) and its seen slot
    if want != 0 {
        if tx_sigenc(t) != 0 || wp == 0 || wp > XIT_HBN - 20 {
            xit_bad(31, i);
            rs_pool_release();
            return 0;
        }
        let wn = wp;
        if wn == 0 || wn > XIT_HBN - 20 {
            rs_pool_release();
            return xit_bad(31, i);
        }
        let hb = xit_hbm();
        hd_copy(mem_sl(hb, XIT_HBN, 0, wn), enc_at(0, wn), wn);
        hd_copy(mem_sl(hb, XIT_HBN, wn, 20), mem_sl(bufaddr(xit_rf), 32, 0, 20), 20);
        keccak256(hb, wn + 20, bufaddr(xit_rp));
        af_map(bufaddr(xit_rs), bufaddr(xit_rp), 32, 1);
        xit_eqb(r, XR_REPLAY, bufaddr(xit_rp), 32, 32, i);
        xit_eqb(r, XR_SEEN, bufaddr(xit_rs), 32, 33, i);
    } else if xit_zero(r, XR_REPLAY, 64) == 0 {
        xit_bad(34, i);
    }
    rs_pool_release();
    return 0;
}

// The answer to staged record k (tx i, id i + 1) against rpc_one's (rj_*)
// under fw_head's keep-alive head.
fn xit_ans_ref(i: u64, k: u64) -> u64 {
    let a = xit_ansm();
    let n = xe_fe_answer(k, a, XIT_ANS);
    let hb = xit_hbm();
    let idn = xit_dec(hb, XIT_HBN, 0, wadd(i, 1));
    if idn > 32 || n > XIT_ANS {
        return xit_bad(43, i);
    }
    rj_init();
    rj_obj();
    rj_key(rk_jsonrpc); rj_strz(rk_v20);
    rj_key(rk_id); rj_json(mem_sl(hb, XIT_HBN, 0, idn), idn);
    rj_key(rk_result);
    rj_hex(mem_sl(xe_fe_rec(k), XR_SZ, XR_HASH, 32), 32);
    rj_end_obj();
    let hd = xit_hdm();
    let o = rh_crlf(hd, 256, bufaddr(rh_ok_ka), 80);
    o = xit_dec(hd, XIT_ANS, o, rj_n);
    if o > XIT_ANS - 4 {
        return xit_bad(40, i);
    }
    store8(hd + o, 13);
    store8(hd + o + 1, 10);
    store8(hd + o + 2, 13);
    store8(hd + o + 3, 10);
    o = o + 4;
    let bn = rj_n;
    if bn > XIT_ANS || o > XIT_ANS - bn || n != o + bn {
        return xit_bad(41, i);
    }
    hd_copy(mem_sl(hd, XIT_ANS, o, bn), mem_sl(rj_mem(), RJ_CAP, 0, bn), bn);
    if hd_eqs(mem_sl(a, XIT_ANS, 0, n), mem_sl(hd, XIT_ANS, 0, n), n) == 0 {
        return xit_bad(42, i);
    }
    return 0;
}

// A transaction xe_fe_stage did not take: the codec must refuse it too.
fn xit_notmine(i: u64) -> u64 {
    xit_inc(3);
    rs_pool_mark();
    let t = xit_refdec(i);
    rs_pool_release();
    if t < POOL {
        xit_bad(2, i);
    }
    return 0;
}

// The check over every transaction, 256 a batch.
fn xit_check() -> u64 {
    let n = xit_n;
    let i = 0;
    let bt = 0;
    while bt < 129 && i < n && i < XIT_MAXN fuel 129 {
        bt = bt + 1;
        let b = i;
        let k = 0;
        while k < 256 && i < n && i < XIT_MAXN fuel 256 {
            let rn = xit_reqn[i];
            if rn > XIT_RQ {
                rn = XIT_RQ;
            }
            let st = xe_fe_stage(xit_reqp(i), rn, xit_dstp(i), XIT_RAW);
            xit_st[k] = st;
            if st != XfeStat.Ok && st != XfeStat.NotMine {
                xit_bad(1, i);
            }
            if st == XfeStat.Ok && xe_fe_used() != rn {
                xit_bad(3, i);
            }
            i = i + 1;
            k = k + 1;
        }
        xe_fe_batch();
        let j = 0;
        let s = 0;
        while j < k && j < 256 fuel 256 {
            if xit_st[j] == XfeStat.Ok {
                xit_ref(b + j, s);
                xit_ans_ref(b + j, s);
                s = wadd(s, 1);
            } else {
                xit_notmine(b + j);
            }
            j = j + 1;
        }
        xe_fe_reset();
    }
    return 0;
}

// One request shape on tx 0 (head template h, body template b, hex mode
// hm, cut: 1 its last 7 bytes dropped, 2 the request twice, 3 only its
// first 40 bytes): its status must be want; a staged one must give tx 0's
// record.
@span(h, 128, b, bn) fn xit_shape(h: u64, b: u64, bn: u64, hm: u64, cut: u64, want: XfeStat, code: u64) -> u64 {
    let q = xit_reqp(XIT_MAXN - 1);
    let n = xit_mkreq(q, XIT_RQ, h, 128, b, bn, 0, hm);
    if n > XIT_RQ {
        return xit_bad(code, 103);
    }
    let full = n;
    if cut == 2 {
        if n > XIT_RQ / 2 {
            return xit_bad(code, 0);
        }
        hd_copy(mem_sl(q, XIT_RQ, n, n), mem_sl(q, XIT_RQ, 0, n), n);
        full = n + n;
    } else if cut == 1 && n > 7 {
        full = n - 7;
    } else if cut == 3 && n > 40 {
        full = 40;
    }
    xit_inc(5);
    if full > XIT_RQ {
        return xit_bad(code, 102);
    }
    let st = xe_fe_stage(q, full, xit_dstp(XIT_MAXN - 1), XIT_RAW);
    if st != want {
        xe_fe_reset();
        return xit_bad(code, st);
    }
    if st == XfeStat.Ok {
        if xe_fe_used() != n {
            xe_fe_reset();
            return xit_bad(code, 100);
        }
        xe_fe_batch();
        let r = xe_fe_rec(0);
        if hd_eqs(mem_sl(r, XR_SZ, XR_HASH, 32), bufaddr(xit_hs0), 32) == 0 || hd_eqs(mem_sl(r, XR_SZ, XR_SENDER, 20), mem_sl(bufaddr(xit_sn0), 32, 0, 20), 20) == 0 || xr_flags(r) != xit_f0 {
            xe_fe_reset();
            return xit_bad(code, 101);
        }
    }
    xe_fe_reset();
    return 0;
}

fn xit_shapes() -> u64 {
    if xit_n == 0 || xit_n >= XIT_MAXN - 1 || xit_rawn[0] > 1500 || (xit_f0 & 3) != 3 {
        return 0;
    }
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b1), 128, 0, 0, XfeStat.Ok, 50);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b2), 160, 0, 0, XfeStat.Ok, 51);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b3), 128, 0, 0, XfeStat.Ok, 52);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b4), 128, 0, 0, XfeStat.Ok, 53);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b0), 128, 1, 0, XfeStat.Ok, 54);
    xit_shape(bufaddr(xit_v_h1), bufaddr(xit_v_b0), 128, 0, 0, XfeStat.Ok, 55);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b0), 128, 0, 2, XfeStat.Ok, 56);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b5), 128, 0, 0, XfeStat.NotMine, 60);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b0), 128, 2, 0, XfeStat.NotMine, 61);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b0), 128, 3, 0, XfeStat.NotMine, 62);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b0), 128, 4, 0, XfeStat.NotMine, 63);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b6), 128, 0, 0, XfeStat.NotMine, 64);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b7), 128, 0, 0, XfeStat.NotMine, 65);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b8), 128, 0, 0, XfeStat.NotMine, 66);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b9), 128, 0, 0, XfeStat.NotMine, 67);
    xit_shape(bufaddr(xit_v_h2), bufaddr(xit_v_b0), 128, 0, 0, XfeStat.NotMine, 68);
    xit_shape(bufaddr(xit_v_h3), bufaddr(xit_v_b0), 128, 0, 0, XfeStat.NotMine, 69);
    xit_shape(bufaddr(xit_v_h4), bufaddr(xit_v_b0), 128, 0, 0, XfeStat.NotMine, 70);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b0), 128, 0, 1, XfeStat.More, 71);
    xit_shape(bufaddr(xit_v_h0), bufaddr(xit_v_b0), 128, 0, 3, XfeStat.More, 72);
    return 0;
}

// ---- the bench ---------------------------------------------------------------------

// The RLP walk of tx i (already hex-decoded at xit_dstp(i)) into staging slot i & 255.
fn xit_walk(i: u64) -> u64 {
    if i >= XIT_MAXN {
        return 0;
    }
    let m = xit_rawn[i];
    if m == 0 || m > XIT_RAW {
        return 0;
    }
    let s = i & 255;
    let r = mem_sl(xit_dstp(i), XIT_RAW, 0, m);
    let ty = load8(r);
    if ty == 0x76 {
        return xfe_t76(r, m, xe_fe_rec(s), xfe_pbp(s), xfe_slp(s));
    }
    if ty == 1 || ty == 2 || ty == 4 {
        return xfe_typed(r, m, ty, xe_fe_rec(s), xfe_pbp(s), xfe_slp(s));
    }
    return xfe_legacy(r, m, xe_fe_rec(s), xfe_pbp(s), xfe_slp(s));
}

// One pass of the per-request stage p (0 head, 1 json and hex, 2 walk).
fn xit_pass1(p: u64) -> u64 {
    let i = 0;
    while i < xit_n && i < XIT_MAXN fuel XIT_MAXN {
        let rn = xit_reqn[i];
        if rn > XIT_RQ {
            rn = XIT_RQ;
        }
        if p == 0 {
            xfe_head(xit_reqp(i), rn);
        } else if p == 1 {
            let bo = xit_bo[i];
            if bo < rn {
                xfe_json(xit_reqp(i), rn, bo, xit_dstp(i), XIT_RAW);
            }
        } else {
            xit_walk(i);
        }
        i = i + 1;
    }
    return 0;
}

// One pass of the staged pipeline, 256 a batch, its stages' times added to
// xit_tt[8 r ..]: stage, hash, recover, seen, answer.
fn xit_pass2(r: u64) -> u64 {
    if r >= 64 {
        return 0;
    }
    let a = xit_ansm();
    let i = 0;
    let bt = 0;
    while bt < 129 && i < xit_n && i < XIT_MAXN fuel 129 {
        bt = bt + 1;
        let t0 = xit_now();
        let k = 0;
        while k < 256 && i < xit_n && i < XIT_MAXN fuel 256 {
            let rn = xit_reqn[i];
            if rn > XIT_RQ {
                rn = XIT_RQ;
            }
            if xe_fe_stage(xit_reqp(i), rn, xit_dstp(i), XIT_RAW) != XfeStat.Ok {
                xit_bad(80, i);
            }
            i = i + 1;
            k = k + 1;
        }
        let t1 = xit_now();
        xe_fe_batch_hash();
        let t2 = xit_now();
        xe_fe_batch_recover();
        let t3 = xit_now();
        xe_fe_batch_seen();
        let t4 = xit_now();
        let j = 0;
        while j < k && j < 256 fuel 256 {
            xe_fe_answer(j, a, XIT_ANS);
            j = j + 1;
        }
        let t5 = xit_now();
        xe_fe_reset();
        let b = 8 * r;
        xit_tt[b] = wadd(xit_tt[b], wsub(t1, t0));
        xit_tt[b + 1] = wadd(xit_tt[b + 1], wsub(t2, t1));
        xit_tt[b + 2] = wadd(xit_tt[b + 2], wsub(t3, t2));
        xit_tt[b + 3] = wadd(xit_tt[b + 3], wsub(t4, t3));
        xit_tt[b + 4] = wadd(xit_tt[b + 4], wsub(t5, t4));
    }
    return 0;
}

fn xit_p10(v: u64) -> u64 {
    put_num(v / 10);
    put('.');
    put_num(v % 10);
    return 0;
}

// The best and median (x 10 per transaction) of the k times in xit_tim, printed.
@span(name, nn) fn xit_line(name: u64, nn: u64, k: u64) -> u64 {
    if k == 0 || k > 64 || xit_n == 0 {
        return 0;
    }
    let i = 1;
    while i < k fuel 64 {
        let v = xit_tim[i];
        let j = i;
        while j > 0 && xit_tim[j - 1] > v fuel 64 {
            xit_tim[j] = xit_tim[j - 1];
            j = j - 1;
        }
        xit_tim[j] = v;
        i = i + 1;
    }
    xit_puts(bufaddr(xit_m_x), 16);
    xit_puts(name, nn);
    put(' ');
    xit_p10(wmul(xit_tim[0], 10) / xit_n);
    put(' ');
    xit_p10(wmul(xit_tim[k / 2], 10) / xit_n);
    put('\n');
    flush();
    return 0;
}

// Stage p of xit_pass1: one warm-up pass, then xit_runs timed passes.
@span(name, nn) fn xit_bench1(p: u64, name: u64, nn: u64) -> u64 {
    xit_pass1(p);
    let r = 0;
    while r < xit_runs && r < 64 fuel 64 {
        let t0 = xit_now();
        xit_pass1(p);
        xit_tim[r] = wsub(xit_now(), t0);
        r = r + 1;
    }
    return xit_line(name, nn, xit_runs);
}

// xit_tt's stages a and b (b 8: none) summed per run into xit_tim, printed.
@span(name, nn) fn xit_out2(a: u64, b: u64, c: u64, name: u64, nn: u64) -> u64 {
    let r = 0;
    while r < xit_runs && r < 64 fuel 64 {
        let v = 0;
        let s = 0;
        while s < 8 fuel 8 {
            if s == a || s == b || s == c || (a == 8 && s < 5) {
                v = wadd(v, xit_tt[8 * r + s]);
            }
            s = s + 1;
        }
        xit_tim[r] = v;
        r = r + 1;
    }
    return xit_line(name, nn, xit_runs);
}

fn xit_bench() -> u64 {
    let i = 0;
    while i < xit_n && i < XIT_MAXN fuel XIT_MAXN {
        let rn = xit_reqn[i];
        if rn > XIT_RQ {
            rn = XIT_RQ;
        }
        let bo = xfe_head(xit_reqp(i), rn);
        if bo == 0 || bo >= rn {
            xit_bad(81, i);
            bo = 0;
        }
        xit_bo[i] = bo;
        i = i + 1;
    }
    xit_bench1(0, bufaddr(xit_s0), 16);
    xit_bench1(1, bufaddr(xit_s1), 16);
    xit_bench1(2, bufaddr(xit_s2), 16);
    xit_pass2(63);
    let z = 0;
    while z < 512 fuel 512 {
        xit_tt[z] = 0;
        z = z + 1;
    }
    let r = 0;
    while r < xit_runs && r < 63 fuel 63 {
        xit_pass2(r);
        r = r + 1;
    }
    xit_out2(0, 9, 9, bufaddr(xit_s3), 16);
    xit_out2(1, 9, 9, bufaddr(xit_s4), 16);
    xit_out2(2, 9, 9, bufaddr(xit_s5), 16);
    xit_out2(3, 9, 9, bufaddr(xit_s6), 16);
    xit_out2(4, 9, 9, bufaddr(xit_s7), 16);
    xit_out2(1, 3, 9, bufaddr(xit_s8), 16);
    xit_out2(0, 4, 9, bufaddr(xit_s9), 16);
    xit_out2(8, 9, 9, bufaddr(xit_s10), 16);
    // tx 0, staged and completed alone
    let rn = xit_reqn[0];
    if rn > XIT_RQ {
        rn = XIT_RQ;
    }
    if xe_fe_stage(xit_reqp(0), rn, xit_dstp(0), XIT_RAW) != XfeStat.Ok {
        return xit_bad(82, 0);
    }
    xe_fe_batch();
    let x = xe_fe_rec(0);
    xit_puts(bufaddr(xit_m_x), 16);
    xit_puts(bufaddr(xit_m_k), 16);
    put_num(xr_flags(x) & 1);
    xit_puts(bufaddr(xit_m_c3), 16);
    xit_phex(mem_sl(x, XR_SZ, XR_SENDER, 20), 20);
    xit_puts(bufaddr(xit_m_h), 8);
    xit_phex(mem_sl(x, XR_SZ, XR_HASH, 32), 32);
    put('\n');
    flush();
    xe_fe_reset();
    return 0;
}

// ---- main ---------------------------------------------------------------------------

fn xit_arg_num(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = xit_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 24 fuel 24 {
        let c = xit_arg[j];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        j = j + 1;
    }
    return v;
}

fn xit_count(k: u64) -> u64 {
    if k >= 8 {
        return 0;
    }
    return put_num(xit_cnt[k]);
}

fn main() -> u64 {
    hash_use_jit();
    tempo_schemas();
    pc_jit_init();
    sk_init();
    rpc_init();
    read_all();
    let want = xit_arg_num(1, 20000);
    xit_runs = xit_arg_num(2, 7);
    let mode = xit_arg_num(3, 0);
    xit_chain = xit_arg_num(4, 1337);
    if want == 0 || want > XIT_MAXN - 2 || xit_runs == 0 || xit_runs > 63 {
        exit(2);
    }
    xit_raw = nd_mmap(XIT_RAWB);
    xit_req = nd_mmap(XIT_RQB);
    xit_dst = nd_mmap(XIT_RAWB);
    xit_tb = nd_mmap(XIT_TXB);
    xit_hb = nd_mmap(XIT_HBN);
    xit_ans = nd_mmap(XIT_ANS);
    xit_hd = nd_mmap(XIT_ANS);
    xit_n = xit_read(want);
    if xit_n == 0 {
        exit(3);
    }
    let i = 0;
    while i < xit_n && i < XIT_MAXN fuel XIT_MAXN {
        xit_build(i);
        i = i + 1;
    }
    // the staging area from xe's startup allocator, as a node's front worker
    // gets it (region XM_R_FE); a private mapping when that fails
    if xe_fe_plan(1) != 0 || xm_open(XO_HUGETLB | XO_POP) != 0 || xe_fe_init_xm(0) != 0 {
        xe_fe_init();
    }
    xe_fe_cfg(xit_chain, 21000, 4, 10, HD_EXP_GAS);
    if mode == 1 {
        xit_check();
        xit_shapes();
        xit_puts(bufaddr(xit_m_c), 32);
        put_num(xit_n);
        xit_puts(bufaddr(xit_m_c1), 16);
        xit_count(0);
        xit_puts(bufaddr(xit_m_c2), 16);
        xit_count(1);
        xit_puts(bufaddr(xit_m_c3), 16);
        xit_count(2);
        xit_puts(bufaddr(xit_m_c4), 16);
        xit_count(3);
        xit_puts(bufaddr(xit_m_c5), 16);
        xit_count(4);
        xit_puts(bufaddr(xit_m_c6), 16);
        xit_count(5);
        xit_puts(bufaddr(xit_m_c8), 16);
        xit_count(6);
        xit_puts(bufaddr(xit_m_c7), 16);
        put_num(xit_fail);
        put('\n');
        flush();
        if xit_fail != 0 {
            exit(1);
        }
        return 0;
    }
    xit_bench();
    if xit_fail != 0 {
        exit(1);
    }
    return 0;
}
