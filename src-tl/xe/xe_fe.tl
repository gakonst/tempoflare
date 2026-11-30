// xe_fe.tl: xe's intake front end (docs/engine/xe_intake.md section 2.2
// item 1, section 5). A front worker hands it each eth_sendRawTransaction
// request's bytes (xe_fe_stage): a fixed-shape fast path parses the HTTP
// head and the JSON-RPC body, hex-decodes the raw transaction 16 digits a
// step straight into the caller's raw arena, walks its RLP once into a
// decoded record (XR, src-tl/xe/xe_rec.tl) in this file's staging area and
// slices its signing payload from the raw bytes (hd_ftp_sigpay's method:
// no codec pool, no re-encode). Once per loop the worker completes the
// staged batch (xe_fe_batch, up to 256): the four keccaks of every record
// (tx hash, signing hash, replay hash, seen slot) through keccak256_many,
// 8-way, and every sender through one batched recovery (crypto/hooks.tl
// srq_*). xe_fe_answer writes a record's answer (HTTP head and
// {"jsonrpc","id","result"}) without a JSON parse. Each transaction is
// decoded, hashed and recovered exactly once.
//
// Statuses of xe_fe_stage: XfeStat.Ok (staged: the record is slot
// xe_fe_count() - 1, the request took xe_fe_used() bytes), XfeStat.NotMine
// (not a request this path takes: the caller runs the existing path on
// it, which also answers every malformed one), XfeStat.More (the request is
// not complete yet: read more), XfeStat.Full (XFE_B records staged: run
// xe_fe_batch and xe_fe_reset first). Not mine is always safe, so the
// parser refuses anything outside the shapes below rather than guessing:
// - HTTP: "POST / HTTP/1.1", header names content-length (once, decimal),
//   content-type, host, accept, accept-encoding and user-agent (any case),
//   no others (so no Connection, Transfer-Encoding, Expect or Upgrade);
//   head and body at most XFE_MAXREQ bytes.
// - JSON: one object with exactly the keys jsonrpc ("2.0"), id (a number,
//   a string without escapes, or null; at most XFE_IDMAX bytes), method
//   ("eth_sendRawTransaction") and params (["0x<hex>"]), in any order, with
//   any JSON whitespace between tokens (alloy's and txgen's order is
//   method, params, id, jsonrpc).
// - The transaction: canonical RLP of a 0x76, 0x01, 0x02, 0x04 or legacy
//   transaction of at most XFE_MAXRAW bytes (the codec's item layout, each
//   header in its shortest form, integers without leading zeros).
//
// The record. Every staged record has raw_len, tx hash, flags and the
// account and column words set to XR_NOIDX and XR_NOCOL; pos and raw_ref
// are the caller's (it knows its ring position and arena offset). Flags
// bit 1 (XR_F_SENDER) and the sender when the sender is one secp256k1
// recovery of the signing hash and it succeeded (EIP-2 low s): a 0x76 with
// a 65-byte signature (sig_parse's SigType.Secp without a keychain user), and
// any EIP-1559, EIP-2930, EIP-7702 or legacy transaction with nonzero r
// and s; a keychain, P256, WebAuthn or configurable signature's sender
// stays admission's, as with node/rpc_workers.tl rfr_dispatch. Bit 0
// (XR_F_HOT) for the hot shape, af_shape's (node/adm_fast.tl) intersected
// with hd_ft_admit's (node/handler_ft.tl): a 0x76 with the chain id of
// xe_fe_cfg, one call to a TIP-20 (0x20c0 and 10 zero bytes) with value 0
// and calldata of 68 bytes starting with transfer's selector 0xa9059cbb
// (kind XR_K_TRANSFER) or 100 bytes starting with transferWithMemo's
// 0x95777d59 (XR_K_MEMO; the memo word any), whose recipient word has 12
// zero high bytes and amount word 16 (amount < 2^128), a recipient that is not a TIP-1022 virtual address (bytes 4..14 0xfd), an empty access list, nonce key 2^256 - 1, fee token pathUSD, no
// fee payer signature, an empty authorization list, no key authorization,
// a 65-byte signature with v giving parity 0 or 1, max fee and priority
// fee below 2^64, priority <= max fee, max fee and gas limit nonzero (so
// hd_spend's max fee is nonzero), valid_after 0 (the kernel's shape). A hot record's flags also hold its kind
// (bits 4-7, XR_K_SHIFT) and its calldata's offset in the raw bytes (bits
// 16-27, XR_CD_SHIFT: the memo is at raw + offset + 68). Only a hot record has gas_limit,
// valid_before, valid_after, the fees, amount, recipient, token and
// intrinsic gas (max(gtx + tokens * gzero + gexp, gtx + gfloor * tokens),
// af_hchk's with xe_fe_cfg's constants); and only a hot record whose
// sender was recovered has the replay hash (keccak(signing payload ||
// sender), hd_aa's T1B+ expiring-nonce hash) and its seen slot
// (keccak(replay hash || pad32(1)), af_map's NonceManager key). Every
// other field is 0. A non-hot record's sender is advisory: the general
// tier decodes and validates the transaction in full (a field this walk
// skips over may still be invalid).
//
// Budgets (bench box, us per transaction; docs/engine/xe_intake.md section
// 2.3): xe_fe_stage + xe_fe_answer 1.5 (HTTP, JSON, hex, decode, answer),
// xe_fe_batch's keccaks 0.35 plus the recovery's ~7.1. No node log line
// measures them yet (budget.py's fields are the node's P, PP, PD and F
// lines), so they are comments here, measured by
// scripts/engine/xe_intake_bench.sh (lines "xe_intake fe_* best median").

@deterministic;

const XFE_B = 256;           // records per batch (crypto/hooks.tl EB_MAX)
const XFE_MAXRAW = 2048;     // raw transaction bytes this path takes
const XFE_MAXREQ = 16384;    // request bytes (head and body) it takes
const XFE_IDMAX = 64;        // id bytes
const XFE_PBS = 2112;        // a slot's signing payload (<= raw + 16) and the sender after it
const XFE_PBB = 540672;      // XFE_PBS * XFE_B
const XFE_XRB = 65536;       // XR_SZ * XFE_B
const XFE_SLS = 256;         // a slot's small area (XFS_*)
const XFE_SLB = 65536;       // XFE_SLS * XFE_B
const XFE_STB = 671744;      // one front worker's staging: XFE_XRB + XFE_PBB + XFE_SLB
const XFE_BAD = 18446744073709551615;

enum XfeStat {
    Ok,
    NotMine,
    More,
    Full,
}

// A slot's small area: the signing hash, r and s (32 bytes each, big
// endian), the seen slot's preimage (the replay hash, then pad32(1)), the
// request's id bytes.
const XFS_SH = 0;
const XFS_R = 32;
const XFS_S = 64;
const XFS_SEEN = 96;
const XFS_ID = 160;

// span globals: 0 or one nd_mmap of their constant size (xe_fe_init)
var xfe_xr: u64;             // XFE_XRB: the staged records
var xfe_pb: u64;             // XFE_PBB: signing payloads
var xfe_sl: u64;             // XFE_SLB: small areas

@capacity(XFE_B, full) var xfe_n: u64;   // records staged
var xfe_raw: [u64; 256];     // a slot's raw bytes (the caller's), their length
var xfe_rn: [u64; 256];
var xfe_pn: [u64; 256];      // its signing payload's length (0: no sender to recover here)
var xfe_par: [u64; 256];     // the signature's y parity
var xfe_idn: [u64; 256];     // the id's length
var xfe_q: [u64; 256];       // its recovery's queue position (XFE_BAD: recovered at once)
var xfe_ks: [u8; 4096];      // keccak256_many's sources, lengths and digests (512 words each)
var xfe_kl: [u8; 4096];
var xfe_kd: [u8; 4096];
var xfe_st: [u64; 16];       // item starts of a typed or legacy list (15: its payload)

var xfe_used: u64;           // bytes the last staged request took
var xfe_chain: u64;          // xe_fe_cfg: the chain id, gp(GP_TX), gp(GP_TX_DATA_ZERO),
var xfe_gtx: u64;            // gp(GP_TX_FLOOR_PER_TOKEN) and the expiring nonce's gas
var xfe_gzero: u64;
var xfe_gfloor: u64;
var xfe_gexp: u64;
var xfe_ho: u64;             // xfe_hdr: the item's payload offset, length, kind (1 list)
var xfe_hl: u64;
var xfe_hk: u64;
var xfe_v: u64;              // xfe_uint: the integer (XFE_BAD when over 8 bytes)
var xfe_cl: u64;             // xfe_head: Content-Length
var xfe_he: u64;             // xfe_hex: the offset of the first non-digit
var xfe_ido: u64;            // xfe_json: the id's offset, its length, the raw byte count
var xfe_idl: u64;
var xfe_rawl: u64;
var xfe_pn_set: u64;         // the walks: the signing payload's length (0: none), the parity
var xfe_par_set: u64;
var xfe_okft: u64;           // 1: xfe_t76 takes a 0x76 that names no fee token as hot (the caller resolves it: src-tl/xe/xe_x3.tl); 0, the front end's shape: pathUSD named
var xfe_noft: u64;           // xfe_t76: 1 when the transaction named no fee token (and xfe_okft let it be hot)

var xfe_meth: [u8; 24] = "\"eth_sendRawTransaction\"";
var xfe_a0: [u8; 72] = "HTTP/1.1 200 OK|Content-Type: application/json|Content-Length: ";
var xfe_ah: [u8; 72];        // xfe_a0 with CRLFs (65 bytes), made by xe_fe_init
var xfe_a1: [u8; 24] = "{\"jsonrpc\":\"2.0\",\"id\":";
var xfe_a2: [u8; 16] = ",\"result\":\"0x";

// ---- setup and accessors ------------------------------------------------------

// Plans k front workers' staging (XFE_STB each) as region XM_R_FE of xe's
// startup allocator (src-tl/xe/xe_mem.tl), before xm_open: 0, or 1.
@insns(67)
fn xe_fe_plan(k: u64) -> u64 {
    if k == 0 || k > 64 {
        return 1;
    }
    return xm_plan(XM_R_FE, wmul(k, XFE_STB), 2097152);
}

// Front worker w's staging from region XM_R_FE (after xm_open and, in a
// forked worker, xm_attach), and the answer's head: 0, or 1 when the plan
// has no slab w (xe_fe_init's private mapping is the fallback).
@insns(1139)
fn xe_fe_init_xm(w: u64) -> u64 {
    if xfe_xr != 0 {
        return 0;
    }
    let n = xm_len(XM_R_FE);
    if xm_isopen() == 0 || w >= 64 || n > 43008000 || n < wmul(w + 1, XFE_STB) {
        return 1;
    }
    let b = xm_at(XM_R_FE, n);
    let o = w * XFE_STB;
    xfe_pb = mem_sl(b, n, o + XFE_XRB, XFE_PBB);
    xfe_sl = mem_sl(b, n, o + XFE_XRB + XFE_PBB, XFE_SLB);
    xfe_xr = mem_sl(b, n, o, XFE_XRB);
    return xfe_ahead();
}

// The staging area in a private mapping (one process: the offline bench and
// check; a node's workers take xe_fe_init_xm's), and the answer's head.
@insns(1076)
fn xe_fe_init() -> u64 {
    if xfe_xr != 0 {
        return 0;
    }
    xfe_pb = nd_mmap(XFE_PBB);
    xfe_sl = nd_mmap(XFE_SLB);
    xfe_xr = nd_mmap(XFE_XRB);
    return xfe_ahead();
}

// The answer's head (xfe_a0 with CRLFs) into xfe_ah; no record staged.
@insns(1028)
fn xfe_ahead() -> u64 {
    let i = 0;
    let k = 0;
    while i < 63 && k < 65 fuel 72 {
        let c = xfe_a0[i];
        if c == '|' {
            xfe_ah[k] = 13;
            xfe_ah[k + 1] = 10;
            k = k + 2;
        } else {
            xfe_ah[k] = c;
            k = k + 1;
        }
        i = i + 1;
    }
    xfe_n = 0;
    return 0;
}

// The head's facts the hot shape and the intrinsic gas take: the chain id,
// gp(GP_TX), gp(GP_TX_DATA_ZERO), gp(GP_TX_FLOOR_PER_TOKEN) (0: no floor)
// and the expiring nonce's gas (node/handler.tl HD_EXP_GAS).
@insns(20)
@total fn xe_fe_cfg(chain: u64, gtx: u64, gzero: u64, gfloor: u64, gexp: u64) -> u64 {
    xfe_chain = chain;
    xfe_gtx = gtx;
    xfe_gzero = gzero;
    xfe_gfloor = gfloor;
    xfe_gexp = gexp;
    return 0;
}

@insns(10)
@total fn xe_fe_count() -> u64 {
    return xfe_n;
}

@insns(10)
@total fn xe_fe_used() -> u64 {
    return xfe_used;
}

// Forgets the staged records (after the caller took them).
@insns(12)
@total fn xe_fe_reset() -> u64 {
    xfe_n = 0;
    return 0;
}

// Forgets the last staged record (a caller that takes only some shapes).
@insns(16)
@total fn xe_fe_drop_last() -> u64 {
    if xfe_n > 0 {
        xfe_n = xfe_n - 1;
    }
    return 0;
}

// Staged record i's id: its length (at most XFE_IDMAX), and its bytes.
@insns(14)
@total fn xe_fe_idn(i: u64) -> u64 {
    if i >= XFE_B {
        return 0;
    }
    return xfe_idn[i];
}

@insns(61)
@span(return, XFE_IDMAX) fn xe_fe_idp(i: u64) -> u64 {
    return mem_sl(xfe_slp(i), XFE_SLS, XFS_ID, XFE_IDMAX);
}

// Staged record i.
@insns(37)
@span(return, XR_SZ) fn xe_fe_rec(i: u64) -> u64 {
    if xfe_xr == 0 {
        rt_fatal(97);
    }
    return mem_sl(xfe_xr, XFE_XRB, wmul(XR_SZ, i & 255), XR_SZ);
}

@insns(37)
@span(return, XFE_PBS) fn xfe_pbp(i: u64) -> u64 {
    if xfe_pb == 0 {
        rt_fatal(97);
    }
    return mem_sl(xfe_pb, XFE_PBB, wmul(XFE_PBS, i & 255), XFE_PBS);
}

@insns(37)
@span(return, XFE_SLS) fn xfe_slp(i: u64) -> u64 {
    if xfe_sl == 0 {
        rt_fatal(97);
    }
    return mem_sl(xfe_sl, XFE_SLB, wmul(XFE_SLS, i & 255), XFE_SLS);
}

// The staged records as one block (record i at XR_SZ * i): admission's
// xe_adm_batch takes them in place.
@insns(23)
@span(return, XFE_XRB) fn xe_fe_recs() -> u64 {
    if xfe_xr == 0 {
        rt_fatal(97);
    }
    return mem_sl(xfe_xr, XFE_XRB, 0, XFE_XRB);
}

// Staged record i's producer position and raw bytes' offset (the caller's).
@insns(50)
fn xe_fe_set_ref(i: u64, pos: u64, raw_ref: u64) -> u64 {
    let x = xe_fe_rec(i);
    store64(x + XR_POS, pos);
    store64(x + XR_RAW, raw_ref);
    return 0;
}

// Record i (staged) copied to the 256 bytes at d (a ring slot).
@insns(4820)
@span(d, XR_SZ) fn xe_fe_copy(i: u64, d: u64) -> u64 {
    hd_copy(d, xe_fe_rec(i), XR_SZ);
    return 0;
}

// ---- bytes ----------------------------------------------------------------------

// Hex digit c's value, 16 when c is not one.
@insns(25)
@total fn xfe_hexd(c: u64) -> u64 {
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

// The 8 ASCII characters in x (the first in the low byte) as 4 bytes (the
// first two digits' byte lowest), or XFE_BAD when any is not a hex digit.
// Per byte b < 0x80 (no byte carries into the next): b >= L when bit 7 of
// b + (0x80 - L) is set, b <= H when bit 7 of b + (0x7f - H) is clear;
// l = b | 0x20 folds A-F onto a-f and leaves the digits; a digit's value
// is l & 15, plus 9 for a letter (bit 6 of l).
@insns(82)
@total fn xfe_hexw(x: u64) -> u64 {
    if (x & 0x8080808080808080) != 0 {
        return XFE_BAD;
    }
    let l = x | 0x2020202020202020;
    let dg = wadd(x, 0x5050505050505050) & (wadd(x, 0x4646464646464646) ^ 0xffffffffffffffff);
    let lt = wadd(l, 0x1f1f1f1f1f1f1f1f) & (wadd(l, 0x1919191919191919) ^ 0xffffffffffffffff);
    if ((dg | lt) & 0x8080808080808080) != 0x8080808080808080 {
        return XFE_BAD;
    }
    let v = wadd(l & 0x0f0f0f0f0f0f0f0f, wmul((l >> 6) & 0x0101010101010101, 9));
    let t = ((v & 0x00ff00ff00ff00ff) << 4) | ((v >> 8) & 0x00ff00ff00ff00ff);
    let u = (t | (t >> 8)) & 0x0000ffff0000ffff;
    return (u | (u >> 16)) & 0xffffffff;
}

// The hex digits at s[o..] decoded into d[0..dn) up to the first character
// that is not one (its offset in xfe_he): the byte count, or XFE_BAD when
// an odd digit is left. Sixteen digits a step while they are digits and d
// has 8 bytes left, then two at a time; a d too small stops early, leaving
// a digit at xfe_he.
@span(s, sn, d, dn) @pre(sn <= 16777216 && dn <= 16777216) fn xfe_hex(s: u64, sn: u64, o: u64, d: u64, dn: u64) -> u64 {
    let i = o;
    let k = 0;
    while i < sn && sn - i >= 16 && k < dn && dn - k >= 8 fuel 16777216 {
        let a = xfe_hexw(load64(s + i));
        if a == XFE_BAD {
            break;
        }
        let b = xfe_hexw(load64(s + i + 8));
        if b == XFE_BAD {
            break;
        }
        store64(d + k, a | (b << 32));
        i = i + 16;
        k = k + 8;
    }
    while i < sn && sn - i >= 2 && k < dn fuel 16777216 {
        let h = xfe_hexd(load8(s + i));
        if h > 15 {
            break;
        }
        let g = xfe_hexd(load8(s + i + 1));
        if g > 15 {
            xfe_he = i;
            return XFE_BAD;
        }
        store8(d + k, h * 16 + g);
        i = i + 2;
        k = k + 1;
    }
    xfe_he = i;
    return k;
}

// JSON whitespace at s[o..n): the offset after it.
@insns(21 + 19 * n)
@span(s, n) @pre(n <= 16777216) fn xfe_ws(s: u64, n: u64, o: u64) -> u64 {
    let i = o;
    while i < n fuel 16777216 {
        let c = load8(s + i);
        if c != ' ' && c != 9 && c != 10 && c != 13 {
            return i;
        }
        i = i + 1;
    }
    return i;
}

// Zeroes p[0..n).
@span(p, n) @pre(n <= 16777216) fn xfe_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && n - i >= 8 fuel 2097152 {
        store64(p + i, 0);
        i = i + 8;
    }
    let k = 0;
    while i < n && k < 8 fuel 8 {
        store8(p + i, 0);
        i = i + 1;
        k = k + 1;
    }
    return 0;
}

// ---- RLP -----------------------------------------------------------------------

// The canonical RLP item at p[o..n): its end offset, with its payload's
// offset, length and kind (0 string, 1 list) in xfe_ho, xfe_hl, xfe_hk;
// XFE_BAD when it is not one (past n, a long form that fits the short
// one, a length with a leading zero, a single byte below 0x80 in a string
// header).
@insns(113 + 20 * n)
@span(p, n) @pre(n <= 16777216) fn xfe_hdr(p: u64, n: u64, o: u64) -> u64 {
    if o >= n {
        return XFE_BAD;
    }
    let b = load8(p + o);
    if b < 0x80 {
        xfe_ho = o;
        xfe_hl = 1;
        xfe_hk = 0;
        return o + 1;
    }
    let off = o + 1;
    let len = 0;
    let k = 0;
    let ll = 0;
    if b < 0xb8 {
        len = b - 0x80;
        if len == 1 {
            if off >= n || load8(p + off) < 0x80 {
                return XFE_BAD;
            }
        }
    } else if b < 0xc0 {
        ll = b - 0xb7;
    } else if b < 0xf8 {
        k = 1;
        len = b - 0xc0;
    } else {
        k = 1;
        ll = b - 0xf7;
    }
    if ll != 0 {
        if ll > 3 || off >= n || n - off < ll || load8(p + off) == 0 {
            return XFE_BAD;
        }
        let j = 0;
        while j < ll && j < 3 && off < n fuel 3 {
            len = (len << 8) | load8(p + off);
            off = off + 1;
            j = j + 1;
        }
        if len < 56 {
            return XFE_BAD;
        }
    }
    if off > n || len > n - off {
        return XFE_BAD;
    }
    xfe_ho = off;
    xfe_hl = len;
    xfe_hk = k;
    return off + len;
}

// A canonical unsigned integer item of at most mx bytes at p[o..n): its end
// (XFE_BAD when not one), its value in xfe_v (XFE_BAD when over 8 bytes).
@insns(198 + 38 * n)
@span(p, n) @pre(n <= 16777216) fn xfe_uint(p: u64, n: u64, o: u64, mx: u64) -> u64 {
    let e = xfe_hdr(p, n, o);
    if e == XFE_BAD || xfe_hk != 0 || xfe_hl > mx {
        return XFE_BAD;
    }
    let a = xfe_ho;
    let l = xfe_hl;
    if a > n || l > n - a {
        return XFE_BAD;
    }
    if l > 0 && a < n && load8(p + a) == 0 {
        return XFE_BAD;
    }
    if l > 8 {
        xfe_v = XFE_BAD;
        return e;
    }
    let v = 0;
    let j = a;
    let z = a + l;
    let i = 0;
    while i < 8 && j < z && j < n fuel 8 {
        v = (v << 8) | load8(p + j);
        j = j + 1;
        i = i + 1;
    }
    xfe_v = v;
    return e;
}

// A list header for a payload of len bytes at p[o..n): the bytes written
// (0: no room, or len too long).
@insns(52)
@span(p, n) @pre(n <= 16777216) fn xfe_lhdr(p: u64, n: u64, o: u64, len: Len) -> u64 {
    if o >= n || n - o < 3 {
        return 0;
    }
    if len < 56 {
        store8(p + o, 0xc0 + len);
        return 1;
    }
    if len < 256 {
        store8(p + o, 0xf8);
        store8(p + o + 1, len);
        return 2;
    }
    if len < 65536 {
        store8(p + o, 0xf9);
        store8(p + o + 1, len >> 8);
        store8(p + o + 2, len & 255);
        return 3;
    }
    return 0;
}

// The integer string p[o..o + l) (l <= 32, big endian) left-padded into the
// 32 bytes at d.
@insns(1078)
@span(p, n, d, 32) @pre(n <= 16777216) fn xfe_pad32(p: u64, n: u64, o: u64, l: u64, d: u64) -> u64 {
    xfe_zero(d, 32);
    if l > 32 || o > n || l > n - o {
        return 0;
    }
    hd_copy(mem_sl(d, 32, 32 - l, l), mem_sl(p, n, o, l), l);
    return 0;
}

// sig_normalize_v (node/sig.tl): the y parity of v, 2 when invalid.
@insns(23)
@total fn xfe_parity(v: u64) -> u64 {
    if v == 0 || v == 27 {
        return 0;
    }
    if v == 1 || v == 28 {
        return 1;
    }
    if v >= 35 {
        return (v - 35) & 1;
    }
    return 2;
}

// The tokens of the n calldata bytes at a (a zero byte 1, any other 4),
// as node/handler_ft.tl hd_ft_tokens counts them, eight bytes a load.
@insns(723)
@span(a, n) @pre(n <= 128) fn xfe_tokens(a: u64, n: u64) -> u64 {
    let z = 0;
    let i = 0;
    let k = 0;
    while k < 16 && i + 8 <= n fuel 16 {
        let x = load64(a + i);
        let y = wadd(x & 0x7f7f7f7f7f7f7f7f, 0x7f7f7f7f7f7f7f7f) | x;
        let m = ((y ^ 0xffffffffffffffff) & 0x8080808080808080) >> 7;
        z = wadd(z, wmul(m, 0x0101010101010101) >> 56);
        i = i + 8;
        k = k + 1;
    }
    k = 0;
    while k < 8 && i < n fuel 8 {
        if load8(a + i) == 0 {
            z = wadd(z, 1);
        }
        i = i + 1;
        k = k + 1;
    }
    return wsub(wmul(n, 4), wmul(z, 3));
}

// ---- the transaction walks ------------------------------------------------------

// The 0x76 transaction raw[0..rn) into record x, its signing payload into
// pb and r, s into sl: 0, or 1 when it is not one this walk takes. Fields
// (node/tempo.tl S_TEMPO): 0 chain id, 1 priority fee, 2 max fee, 3 gas,
// 4 calls, 5 access list, 6 nonce key, 7 nonce, 8 valid_before,
// 9 valid_after, 10 fee token (empty or 20 bytes), 11 fee payer signature
// (empty, or a list), 12 authorization list, 13 key authorization (only
// when the next item is a list), 14 signature (the last item). The sender's
// signing payload is 0x76 || rlp list of fields 0..13 (node/sighash.tl
// tx_sigenc): the raw items as they are, except that with a fee payer the
// fee token becomes 0x80 and the fee payer slot 0x00.
@insns(85736 + 544 * rn)
@span(raw, rn, x, XR_SZ, pb, XFE_PBS, sl, XFE_SLS) @pre(rn <= XFE_MAXRAW) fn xfe_t76(raw: u64, rn: u64, x: u64, pb: u64, sl: u64) -> u64 {
    xfe_pn_set = 0;
    let e = xfe_hdr(raw, rn, 1);
    if e != rn || xfe_hk != 1 {
        return 1;
    }
    let lo = xfe_ho;
    let hot = 1;
    let o = xfe_uint(raw, rn, lo, 8);
    if o == XFE_BAD {
        return 1;
    }
    if xfe_v != xfe_chain {
        hot = 0;
    }
    o = xfe_uint(raw, rn, o, 16);
    if o == XFE_BAD {
        return 1;
    }
    let prio = xfe_v;
    o = xfe_uint(raw, rn, o, 16);
    if o == XFE_BAD {
        return 1;
    }
    let maxf = xfe_v;
    o = xfe_uint(raw, rn, o, 8);
    if o == XFE_BAD {
        return 1;
    }
    let gas = xfe_v;
    if prio == XFE_BAD || maxf == XFE_BAD || prio > maxf || maxf == 0 || gas == 0 {
        hot = 0;
    }
    // 4 calls: one, [to, value, input]
    o = xfe_hdr(raw, rn, o);
    if o == XFE_BAD || xfe_hk != 1 {
        return 1;
    }
    let ce = o;
    let cpo = xfe_ho;
    let to = 0;
    let ino = 0;
    let cdl = 0;
    let kind = 0;
    if hot == 1 {
        let c1 = xfe_hdr(raw, rn, cpo);
        if c1 != ce || xfe_hk != 1 {
            hot = 0;
        } else {
            let q = xfe_hdr(raw, rn, xfe_ho);
            if q == XFE_BAD || xfe_hk != 0 || xfe_hl != 20 {
                hot = 0;
            } else {
                to = xfe_ho;
                q = xfe_hdr(raw, rn, q);
                if q == XFE_BAD || xfe_hk != 0 || xfe_hl != 0 {
                    hot = 0;
                } else {
                    q = xfe_hdr(raw, rn, q);
                    if q != ce || xfe_hk != 0 || (xfe_hl != 68 && xfe_hl != 100) {
                        hot = 0;
                    } else {
                        ino = xfe_ho;
                        cdl = xfe_hl;
                    }
                }
            }
        }
    }
    if hot == 1 {
        if to > rn || rn - to < 20 || ino > rn || rn - ino < 68 {
            return 1;
        }
        let ta = mem_sl(raw, rn, to, 20);
        let ia = mem_sl(raw, rn, ino, 68);
        if load8(ta) != 0x20 || load8(ta + 1) != 0xc0 || load64(ta + 2) != 0 || load8(ta + 10) != 0 || load8(ta + 11) != 0 {
            hot = 0;
        }
        if cdl == 68 && load8(ia) == 0xa9 && load8(ia + 1) == 0x05 && load8(ia + 2) == 0x9c && load8(ia + 3) == 0xbb {
            kind = XR_K_TRANSFER;
        } else if cdl == 100 && load8(ia) == 0x95 && load8(ia + 1) == 0x77 && load8(ia + 2) == 0x7d && load8(ia + 3) == 0x59 {
            kind = XR_K_MEMO;
        } else {
            hot = 0;
        }
        if load64(ia + 4) != 0 || load64(ia + 8) != 0 || load64(ia + 36) != 0 || load64(ia + 44) != 0 {
            hot = 0;                     // recipient's high 12 bytes (4..16), amount's high 16 (36..52)
        }
        if load64(ia + 20) == 0xfdfdfdfdfdfdfdfd && load8(ia + 28) == 0xfd && load8(ia + 29) == 0xfd {
            hot = 0;                     // a TIP-1022 virtual recipient (address bytes 4..14 0xfd, pc_tip20.tl np_is_virtual)
        }
    }
    // 5 access list
    o = xfe_hdr(raw, rn, o);
    if o == XFE_BAD || xfe_hk != 1 {
        return 1;
    }
    if xfe_hl != 0 {
        hot = 0;
    }
    // 6 nonce key
    o = xfe_uint(raw, rn, o, 32);
    if o == XFE_BAD {
        return 1;
    }
    if xfe_hl != 32 {
        hot = 0;
    } else {
        let nk = xfe_ho;
        if nk > rn || rn - nk < 32 {
            return 1;
        }
        let na = mem_sl(raw, rn, nk, 32);
        if (load64(na) & load64(na + 8) & load64(na + 16) & load64(na + 24)) != 0xffffffffffffffff {
            hot = 0;
        }
    }
    // 7 nonce, 8 valid_before, 9 valid_after
    o = xfe_uint(raw, rn, o, 8);
    if o == XFE_BAD {
        return 1;
    }
    o = xfe_uint(raw, rn, o, 8);
    if o == XFE_BAD {
        return 1;
    }
    let vb = xfe_v;
    o = xfe_uint(raw, rn, o, 8);
    if o == XFE_BAD {
        return 1;
    }
    let va = xfe_v;
    if va != 0 {
        hot = 0;                     // the kernel takes valid_after 0 only
    }
    // 10 fee token
    let fto = o;
    o = xfe_hdr(raw, rn, o);
    if o == XFE_BAD || xfe_hk != 0 || (xfe_hl != 0 && xfe_hl != 20) {
        return 1;
    }
    let tk = xfe_ho;
    xfe_noft = 0;
    if xfe_hl != 20 {
        if xfe_okft == 1 {
            xfe_noft = 1;
        } else {
            hot = 0;
        }
    } else {
        if tk > rn || rn - tk < 20 {
            return 1;
        }
        let fa = mem_sl(raw, rn, tk, 20);
        if load8(fa) != 0x20 || load8(fa + 1) != 0xc0 || load64(fa + 2) != 0 || load64(fa + 10) != 0 || load8(fa + 18) != 0 || load8(fa + 19) != 0 {
            hot = 0;
        }
    }
    // 11 fee payer signature
    o = xfe_hdr(raw, rn, o);
    if o == XFE_BAD {
        return 1;
    }
    let fp = xfe_hk;
    if fp == 0 && xfe_hl != 0 {
        return 1;
    }
    if fp == 1 {
        hot = 0;
    }
    // 12 authorization list
    let auo = o;
    o = xfe_hdr(raw, rn, o);
    if o == XFE_BAD || xfe_hk != 1 {
        return 1;
    }
    if xfe_hl != 0 {
        hot = 0;
    }
    // 13 key authorization, when a list follows
    if o >= rn {
        return 1;
    }
    if load8(raw + o) >= 0xc0 {
        o = xfe_hdr(raw, rn, o);
        if o == XFE_BAD {
            return 1;
        }
        hot = 0;
    }
    // 14 signature
    let so = o;
    o = xfe_hdr(raw, rn, o);
    if o != rn || xfe_hk != 0 {
        return 1;
    }
    let sgo = xfe_ho;
    let sgl = xfe_hl;
    let par = 2;
    if sgl == 65 {
        if sgo > rn || rn - sgo < 65 {
            return 1;
        }
        par = xfe_parity(load8(mem_sl(raw, rn, sgo, 65) + 64));
    }
    if par > 1 {
        hot = 0;
    }
    // the record
    xfe_zero(x, XR_SZ);
    let fl = 0;
    let ig = 0;
    if hot == 1 {
        if to > rn || rn - to < 20 || ino > rn || rn - ino < 68 || ino > 4095 || (cdl != 68 && cdl != 100) {
            return 1;
        }
        let ib = mem_sl(raw, rn, ino, 68);
        let cn = cdl & 127;
        let tok = xfe_tokens(mem_sl(raw, rn, ino, cn), cn);
        ig = wadd(wadd(xfe_gtx, wmul(tok, xfe_gzero)), xfe_gexp);
        if xfe_gfloor != 0 {
            let fl2 = wadd(xfe_gtx, wmul(xfe_gfloor, tok));
            if fl2 > ig {
                ig = fl2;
            }
        }
        fl = XR_F_HOT | ((kind & 15) << XR_K_SHIFT) | (ino << XR_CD_SHIFT);
        store64(x + XR_GAS, gas);
        store64(x + XR_VB, vb);
        store64(x + XR_MAXFEE, maxf);
        store64(x + XR_PRIO, prio);
        store64(x + XR_AMT, bswap(load64(ib + 60)));
        store64(x + XR_AMT + 8, bswap(load64(ib + 52)));
        store64(x + XR_VA, va);
        hd_copy(mem_sl(x, XR_SZ, XR_TO, 20), mem_sl(raw, rn, ino + 16, 20), 20);
        hd_copy(mem_sl(x, XR_SZ, XR_TOKEN, 20), mem_sl(raw, rn, to, 20), 20);
    }
    xr_set_idx(x, XR_NOIDX, XR_NOIDX);
    xr_set_colf(x, XR_NOCOL, XR_NOCOL, fl);
    xr_set_len(x, rn, ig);
    if par > 1 {
        return 0;
    }
    // the signing payload: 0x76, the list header, fields 0..13
    if so < lo || fto < lo || so < auo || sgo > rn || rn - sgo < 64 {
        return 1;
    }
    let pl = 0;
    if fp == 0 {
        pl = so - lo;
    } else {
        pl = wadd(wadd(fto - lo, 2), so - auo);
    }
    if pl > XFE_MAXRAW {
        return 1;
    }
    let pk = pl;
    store8(pb, 0x76);
    let h = xfe_lhdr(pb, XFE_PBS, 1, pk);
    if h == 0 {
        return 1;
    }
    let w = 1 + h;
    if fp == 0 {
        hd_copy(mem_sl(pb, XFE_PBS, w, pk), mem_sl(raw, rn, lo, pk), pk);
    } else {
        let a = fto - lo;
        let c = so - auo;
        if a > XFE_MAXRAW || c > XFE_MAXRAW {
            return 1;
        }
        hd_copy(mem_sl(pb, XFE_PBS, w, a), mem_sl(raw, rn, lo, a), a);
        let w2 = w + a;
        if w2 > XFE_PBS - 2 {
            return 1;
        }
        store8(pb + w2, 0x80);
        store8(pb + w2 + 1, 0);
        hd_copy(mem_sl(pb, XFE_PBS, w2 + 2, c), mem_sl(raw, rn, auo, c), c);
    }
    hd_copy(mem_sl(sl, XFE_SLS, XFS_R, 32), mem_sl(raw, rn, sgo, 32), 32);
    hd_copy(mem_sl(sl, XFE_SLS, XFS_S, 32), mem_sl(raw, rn, sgo + 32, 32), 32);
    xfe_par_set = par;
    xfe_pn_set = w + pk;
    return 0;
}

// The r and s items at raw[ro..] and raw[so..] into sl: 1 when both are
// canonical nonzero integers of at most 32 bytes.
@span(raw, rn, sl, XFE_SLS) @pre(rn <= XFE_MAXRAW) fn xfe_rs(raw: u64, rn: u64, ro: u64, so: u64, sl: u64) -> u64 {
    let e = xfe_uint(raw, rn, ro, 32);
    if e == XFE_BAD || xfe_hl == 0 {
        return 0;
    }
    xfe_pad32(raw, rn, xfe_ho, xfe_hl, mem_sl(sl, XFE_SLS, XFS_R, 32));
    e = xfe_uint(raw, rn, so, 32);
    if e == XFE_BAD || xfe_hl == 0 {
        return 0;
    }
    xfe_pad32(raw, rn, xfe_ho, xfe_hl, mem_sl(sl, XFE_SLS, XFS_S, 32));
    return 1;
}

// The list at raw[s..rn) (exactly to the end): its items' starts into
// xfe_st (its payload's at 15), their count (XFE_BAD when it is not one,
// or over 15 items).
@insns(2141 + 320 * rn)
@span(raw, rn) @pre(rn <= XFE_MAXRAW) fn xfe_items(raw: u64, rn: u64, s: u64) -> u64 {
    let e = xfe_hdr(raw, rn, s);
    if e != rn || xfe_hk != 1 {
        return XFE_BAD;
    }
    let o = xfe_ho;
    xfe_st[15] = o;
    let k = 0;
    while o < rn && k < 15 fuel 15 {
        xfe_st[k] = o;
        o = xfe_hdr(raw, rn, o);
        if o == XFE_BAD {
            return XFE_BAD;
        }
        k = k + 1;
    }
    if o != rn {
        return XFE_BAD;
    }
    return k;
}

// A record with only raw_len (no hot shape).
@insns(600)
@span(x, XR_SZ) fn xfe_plain(x: u64, rn: u64) -> u64 {
    xfe_zero(x, XR_SZ);
    xr_set_idx(x, XR_NOIDX, XR_NOIDX);
    xr_set_colf(x, XR_NOCOL, XR_NOCOL, 0);
    xr_set_len(x, rn, 0);
    xfe_pn_set = 0;
    return 0;
}

// An EIP-2930 (1), EIP-1559 (2) or EIP-7702 (4) transaction: type || rlp
// [fields.., y_parity, r, s]; its signing payload type || rlp [fields..].
// 0, or 1 when it is not one this walk takes.
@span(raw, rn, x, XR_SZ, pb, XFE_PBS, sl, XFE_SLS) @pre(rn <= XFE_MAXRAW) fn xfe_typed(raw: u64, rn: u64, ty: u64, x: u64, pb: u64, sl: u64) -> u64 {
    let want = 11;
    if ty == 2 {
        want = 12;
    } else if ty == 4 {
        want = 13;
    }
    let k = xfe_items(raw, rn, 1);
    if k != want {
        return 1;
    }
    xfe_plain(x, rn);
    let lo = xfe_st[15];
    let yo = xfe_st[want - 3];
    let ro = xfe_st[want - 2];
    let so = xfe_st[want - 1];
    if xfe_uint(raw, rn, yo, 8) == XFE_BAD || xfe_v > 1 {
        return 0;
    }
    let par = xfe_v;
    if xfe_rs(raw, rn, ro, so, sl) == 0 {
        return 0;
    }
    if yo < lo || yo - lo > XFE_MAXRAW {
        return 1;
    }
    let pl = yo - lo;
    store8(pb, ty & 255);
    let h = xfe_lhdr(pb, XFE_PBS, 1, pl);
    if h == 0 {
        return 1;
    }
    hd_copy(mem_sl(pb, XFE_PBS, 1 + h, pl), mem_sl(raw, rn, lo, pl), pl);
    xfe_par_set = par;
    xfe_pn_set = 1 + h + pl;
    return 0;
}

// A legacy transaction rlp [nonce, gas price, gas, to, value, data, v, r,
// s]; its signing payload rlp [the first six, chain id, 0, 0] (EIP-155, v
// >= 35) or rlp [the first six] (v 27 or 28). 0, or 1 when it is not one
// this walk takes.
@span(raw, rn, x, XR_SZ, pb, XFE_PBS, sl, XFE_SLS) @pre(rn <= XFE_MAXRAW) fn xfe_legacy(raw: u64, rn: u64, x: u64, pb: u64, sl: u64) -> u64 {
    if xfe_items(raw, rn, 0) != 9 {
        return 1;
    }
    xfe_plain(x, rn);
    let lo = xfe_st[15];
    let vo = xfe_st[6];
    let ro = xfe_st[7];
    let so = xfe_st[8];
    if xfe_uint(raw, rn, vo, 8) == XFE_BAD || xfe_v == XFE_BAD {
        return 0;
    }
    let v = xfe_v;
    let par = 2;
    let chain = 0;
    let eip155 = 0;
    if v == 27 {
        par = 0;
    } else if v == 28 {
        par = 1;
    } else if v >= 35 {
        par = (v - 35) & 1;
        chain = (v - 35) >> 1;
        eip155 = 1;
    }
    if par > 1 || xfe_rs(raw, rn, ro, so, sl) == 0 {
        return 0;
    }
    if vo < lo || vo - lo > XFE_MAXRAW {
        return 1;
    }
    let a = vo - lo;
    // the chain id's item: 0x80, one byte below 0x80, or 0x80 + cb bytes
    let cn = 0;
    let cb = 0;
    if eip155 == 1 {
        let t = chain;
        while t != 0 && cb < 8 fuel 8 {
            cb = cb + 1;
            t = t >> 8;
        }
        cn = 1 + cb;
        if cb == 1 && chain < 0x80 {
            cn = 1;
        }
        cn = cn + 2;
    }
    let pl = a + cn;
    let h = xfe_lhdr(pb, XFE_PBS, 0, pl);
    if h == 0 || pl > XFE_PBS - h {
        return 1;
    }
    hd_copy(mem_sl(pb, XFE_PBS, h, a), mem_sl(raw, rn, lo, a), a);
    if eip155 == 1 {
        let w = h + a;
        if w > XFE_PBS - 11 {
            return 1;
        }
        if cb == 0 {
            store8(pb + w, 0x80);
            w = w + 1;
        } else if cb == 1 && chain < 0x80 {
            store8(pb + w, chain);
            w = w + 1;
        } else {
            store8(pb + w, 0x80 + cb);
            w = w + 1;
            let j = cb;
            while j > 0 && j <= 8 && w < XFE_PBS - 2 fuel 8 {
                j = j - 1;
                store8(pb + w, (chain >> (8 * j)) & 255);
                w = w + 1;
            }
        }
        if w > XFE_PBS - 2 {
            return 1;
        }
        store8(pb + w, 0x80);
        store8(pb + w + 1, 0x80);
    }
    xfe_par_set = par;
    xfe_pn_set = h + pl;
    return 0;
}

// ---- the request ------------------------------------------------------------------

// The request head q[0..n): the body's offset, Content-Length in xfe_cl;
// 0 when this path does not take it, XFE_BAD when the head is not complete.
@insns(6048 + 4160 * n)
@span(q, n) @pre(n <= 16777216) fn xfe_head(q: u64, n: u64) -> u64 {
    if n < 17 {
        if n >= 8 && load64(q) != 0x48202f2054534f50 {
            return 0;
        }
        return XFE_BAD;
    }
    // "POST / HTTP/1.1\r\n"
    if load64(q) != 0x48202f2054534f50 || load64(q + 8) != 0x0d312e312f505454 || load8(q + 16) != 10 {
        return 0;
    }
    let o = 17;
    let cl = XFE_BAD;
    let ln = 0;
    while ln < 32 fuel 32 {
        if o >= n || n - o < 2 {
            return XFE_BAD;
        }
        if load8(q + o) == 13 {
            if load8(q + o + 1) != 10 || cl == XFE_BAD {
                return 0;
            }
            xfe_cl = cl;
            return o + 2;
        }
        // the name, lowercased, packed into two words
        let w0 = 0;
        let w1 = 0;
        let j = 0;
        while o < n && j < 16 && load8(q + o) != ':' fuel 16 {
            let c = load8(q + o);
            if c != '-' && (c < 'A' || c > 'z' || (c > 'Z' && c < 'a')) {
                return 0;
            }
            c = c | 32;
            if j < 8 {
                w0 = w0 | (c << (8 * j));
            } else {
                w1 = w1 | (c << (8 * (j - 8)));
            }
            j = j + 1;
            o = o + 1;
        }
        if o >= n {
            return XFE_BAD;
        }
        if load8(q + o) != ':' {
            return 0;
        }
        o = o + 1;
        let vs = o;
        let t = 0;
        while t < 4096 && o < n && load8(q + o) != 13 fuel 4096 {
            o = o + 1;
            t = t + 1;
        }
        if o >= n || n - o < 2 {
            if t >= 4096 {
                return 0;
            }
            return XFE_BAD;
        }
        if load8(q + o) != 13 || load8(q + o + 1) != 10 {
            return 0;
        }
        if j == 14 && w0 == 0x2d746e65746e6f63 && w1 == 0x6874676e656c {
            // content-length: [ \t]* digits [ \t]*
            if cl != XFE_BAD {
                return 0;
            }
            let v = 0;
            let d = 0;
            let p = vs;
            let u = 0;
            while u < 4096 && p < o && p < n && (load8(q + p) == ' ' || load8(q + p) == 9) fuel 4096 {
                p = p + 1;
                u = u + 1;
            }
            while d < 8 && p < o && p < n && load8(q + p) >= '0' && load8(q + p) <= '9' fuel 8 {
                v = wsub(wadd(wmul(v, 10), load8(q + p)), '0');
                d = d + 1;
                p = p + 1;
            }
            u = 0;
            while u < 4096 && p < o && p < n && (load8(q + p) == ' ' || load8(q + p) == 9) fuel 4096 {
                p = p + 1;
                u = u + 1;
            }
            if d == 0 || p != o || v > XFE_MAXREQ {
                return 0;
            }
            cl = v;
        } else if j == 12 && w0 == 0x2d746e65746e6f63 && w1 == 0x65707974 {
            // content-type
        } else if j == 4 && w0 == 0x74736f68 {
            // host
        } else if j == 6 && w0 == 0x747065636361 {
            // accept
        } else if j == 10 && w0 == 0x6567612d72657375 && w1 == 0x746e {
            // user-agent
        } else if j == 15 && w0 == 0x652d747065636361 && w1 == 0x676e69646f636e {
            // accept-encoding
        } else {
            return 0;
        }
        o = o + 2;
        ln = ln + 1;
    }
    return 0;
}

// The JSON body q[b..n): 1 when it is one eth_sendRawTransaction call (its
// raw transaction hex-decoded into raw[0..rn), xfe_rawl bytes; its id at
// xfe_ido, xfe_idl bytes), else 0.
@span(q, n, raw, rn) @pre(n <= 16777216 && rn <= XFE_MAXRAW) fn xfe_json(q: u64, n: u64, b: u64, raw: u64, rn: u64) -> u64 {
    let o = xfe_ws(q, n, b);
    if o >= n || load8(q + o) != '{' {
        return 0;
    }
    o = o + 1;
    let seen = 0;
    let k = 0;
    while k < 4 fuel 4 {
        o = xfe_ws(q, n, o);
        if o >= n || load8(q + o) != '"' {
            return 0;
        }
        o = o + 1;
        let kw = 0;
        let j = 0;
        while o < n && j < 8 && load8(q + o) != '"' fuel 8 {
            kw = kw | (load8(q + o) << (8 * j));
            j = j + 1;
            o = o + 1;
        }
        if o >= n || load8(q + o) != '"' {
            return 0;
        }
        o = xfe_ws(q, n, o + 1);
        if o >= n || load8(q + o) != ':' {
            return 0;
        }
        o = xfe_ws(q, n, o + 1);
        if o >= n {
            return 0;
        }
        let bit = 0;
        if j == 7 && kw == 0x6370726e6f736a {
            // "jsonrpc": "2.0"
            bit = 1;
            if o >= n || n - o < 5 || load8(q + o) != '"' || load8(q + o + 1) != '2' || load8(q + o + 2) != '.' || load8(q + o + 3) != '0' || load8(q + o + 4) != '"' {
                return 0;
            }
            o = o + 5;
        } else if j == 2 && kw == 0x6469 {
            // "id": a number, a string without escapes, or null
            bit = 2;
            let s = o;
            if s >= n {
                return 0;
            }
            let c = load8(q + s);
            if c == '"' {
                o = o + 1;
                let t = 0;
                while t < XFE_IDMAX && o < n && load8(q + o) != '"' fuel XFE_IDMAX {
                    let d = load8(q + o);
                    if d < 32 || d == 92 {
                        return 0;
                    }
                    o = o + 1;
                    t = t + 1;
                }
                if o >= n || load8(q + o) != '"' {
                    return 0;
                }
                o = o + 1;
            } else if c == 'n' {
                if n - s < 4 || load8(q + s + 1) != 'u' || load8(q + s + 2) != 'l' || load8(q + s + 3) != 'l' {
                    return 0;
                }
                o = o + 4;
            } else {
                if c == '-' {
                    o = o + 1;
                }
                let d0 = o;
                let t = 0;
                while t < 24 && o < n && load8(q + o) >= '0' && load8(q + o) <= '9' fuel 24 {
                    o = o + 1;
                    t = t + 1;
                }
                if o == d0 {
                    return 0;
                }
            }
            if o < s || o - s > XFE_IDMAX {
                return 0;
            }
            xfe_ido = s;
            xfe_idl = o - s;
        } else if j == 6 && kw == 0x646f6874656d {
            // "method": "eth_sendRawTransaction"
            bit = 4;
            if o >= n || n - o < 24 {
                return 0;
            }
            let mm = bufaddr(xfe_meth);
            let mq = mem_sl(q, n, o, 24);
            if load64(mq) != load64(mm) || load64(mq + 8) != load64(mm + 8) || load64(mq + 16) != load64(mm + 16) {
                return 0;
            }
            o = o + 24;
        } else if j == 6 && kw == 0x736d61726170 {
            // "params": ["0x<hex>"]
            bit = 8;
            if o >= n || load8(q + o) != '[' {
                return 0;
            }
            o = xfe_ws(q, n, o + 1);
            if o >= n || n - o < 3 || load8(q + o) != '"' || load8(q + o + 1) != '0' || load8(q + o + 2) != 'x' {
                return 0;
            }
            let m = xfe_hex(q, n, o + 3, raw, rn);
            o = xfe_he;
            if m == XFE_BAD || m == 0 || o >= n || load8(q + o) != '"' {
                return 0;
            }
            xfe_rawl = m;
            o = xfe_ws(q, n, o + 1);
            if o >= n || load8(q + o) != ']' {
                return 0;
            }
            o = o + 1;
        } else {
            return 0;
        }
        if (seen & bit) != 0 {
            return 0;
        }
        seen = seen | bit;
        o = xfe_ws(q, n, o);
        if o >= n {
            return 0;
        }
        if k < 3 {
            if load8(q + o) != ',' {
                return 0;
            }
        } else if load8(q + o) != '}' {
            return 0;
        }
        o = o + 1;
        k = k + 1;
    }
    if seen != 15 || xfe_ws(q, n, o) != n {
        return 0;
    }
    return 1;
}

// Stages the request at req[0..n) (its first request, when several are
// pipelined): its raw transaction hex-decoded into raw[0..rcap) (the
// caller's arena: it stays there, unchanged, at least until xe_fe_batch
// returns), the record decoded (xe_fe_rec(xe_fe_count() - 1)). Statuses in
// the header.
// budget (comment): stage=fe_stage us_tx=1.5 with xe_fe_answer (the header)
@refines(rfxi_refview, rfxi_abs_intake) @must @span(req, n, raw, rcap) @pre(n <= 16777216 && rcap <= 16777216) fn xe_fe_stage(req: u64, n: u64, raw: u64, rcap: u64) -> XfeStat {
    if xfe_xr == 0 {
        return XfeStat.NotMine;
    }
    if xfe_n == XFE_B {
        return XfeStat.Full;
    }
    let s = xfe_n;
    let b = xfe_head(req, n);
    if b == 0 {
        return XfeStat.NotMine;
    }
    if b == XFE_BAD {
        if n >= XFE_MAXREQ {
            return XfeStat.NotMine;
        }
        return XfeStat.More;
    }
    let cl = xfe_cl;
    if b > XFE_MAXREQ || cl > XFE_MAXREQ - b {
        return XfeStat.NotMine;
    }
    if b > n || cl > n - b {
        return XfeStat.More;
    }
    let e = b + cl;
    let rm0 = rcap;
    if rm0 > XFE_MAXRAW {
        rm0 = XFE_MAXRAW;
    }
    let rm = rm0;
    if xfe_json(mem_sl(req, n, 0, e), e, b, mem_sl(raw, rcap, 0, rm), rm) == 0 {
        return XfeStat.NotMine;
    }
    let m = xfe_rawl;
    if m == 0 || m > rm {
        return XfeStat.NotMine;
    }
    let ido = xfe_ido;
    let idl = xfe_idl;
    if idl > XFE_IDMAX || ido > e || idl > e - ido {
        return XfeStat.NotMine;
    }
    let x = xe_fe_rec(s);
    let pb = xfe_pbp(s);
    let sl = xfe_slp(s);
    let r = mem_sl(raw, rcap, 0, m);
    let ty = load8(r);
    let w = 1;
    if ty == 0x76 {
        w = xfe_t76(r, m, x, pb, sl);
    } else if ty == 1 || ty == 2 || ty == 4 {
        w = xfe_typed(r, m, ty, x, pb, sl);
    } else if ty >= 0xc0 {
        w = xfe_legacy(r, m, x, pb, sl);
    }
    if w != 0 {
        return XfeStat.NotMine;
    }
    hd_copy(mem_sl(sl, XFE_SLS, XFS_ID, idl), mem_sl(req, n, ido, idl), idl);
    // the seen slot's preimage: the replay hash (xe_fe_batch), then pad32(1)
    xfe_zero(mem_sl(sl, XFE_SLS, XFS_SEEN + 32, 32), 32);
    store8(sl + XFS_SEEN + 63, 1);
    xfe_raw[s] = r;
    xfe_rn[s] = m;
    xfe_pn[s] = xfe_pn_set;
    xfe_par[s] = xfe_par_set;
    xfe_idn[s] = idl;
    xfe_used = e;
    xfe_n = s + 1;
    return XfeStat.Ok;
}

// ---- the batch ------------------------------------------------------------------

// keccak256_many's message m: s[0..l) into d.
@insns(30)
@total fn xfe_kset(m: u64, s: u64, l: u64, d: u64) -> u64 {
    if m >= 512 {
        return 0;
    }
    store64(bufaddr(xfe_ks) + 8 * m, s);
    store64(bufaddr(xfe_kl) + 8 * m, l);
    store64(bufaddr(xfe_kd) + 8 * m, d);
    return 0;
}

// Record x's flags |= f.
@insns(28)
@span(x, XR_SZ) fn xfe_flag(x: u64, f: u64) -> u64 {
    store64(x + XR_COLF, load64(x + XR_COLF) | ((f & 4294967295) << 32));
    return 0;
}

// Completes every staged record: tx hashes and signing hashes (one
// keccak256_many), senders (one batched recovery: srq_arm, queued
// secp256k1_recover, srq_flush; one at a time instead when the caller left
// recoveries queued), then the hot records' replay hashes and seen slots
// (one keccak256_many each). Returns the record count. The records stay
// staged until xe_fe_reset.
// budget (comment): stage=fe_keccak us_tx=0.35 (the keccaks), plus the recovery's (the header)
fn xe_fe_batch() -> u64 {
    xe_fe_batch_hash();
    xe_fe_batch_recover();
    xe_fe_batch_seen();
    return xfe_n;
}

// xe_fe_batch's first pass: the tx hashes and signing hashes.
fn xe_fe_batch_hash() -> u64 {
    let n = xfe_n;
    if n == 0 || xfe_xr == 0 {
        return 0;
    }
    let m = 0;
    let i = 0;
    while i < n && i < XFE_B && m <= 510 fuel XFE_B {
        let xa = xe_fe_rec(i);
        xfe_kset(m, xfe_raw[i], xfe_rn[i], wadd(xa, XR_HASH));
        m = m + 1;
        if xfe_pn[i] != 0 {
            xfe_kset(m, xfe_pbp(i), xfe_pn[i], wadd(xfe_slp(i), XFS_SH));
            m = m + 1;
        }
        i = i + 1;
    }
    keccak256_many(m, bufaddr(xfe_ks), bufaddr(xfe_kl), bufaddr(xfe_kd));
    return n;
}

// xe_fe_batch's second: the senders (after xe_fe_batch_hash).
fn xe_fe_batch_recover() -> u64 {
    let n = xfe_n;
    if n == 0 || xfe_xr == 0 {
        return 0;
    }
    let queue = 0;
    if srq_n == 0 {
        queue = 1;
    }
    let i = 0;
    while i < n && i < XFE_B fuel XFE_B {
        xfe_q[i] = XFE_BAD;
        if xfe_pn[i] != 0 {
            let xs = xe_fe_rec(i);
            let sls = xfe_slp(i);
            let d = mem_sl(xs, XR_SZ, XR_SENDER, 20);
            let pos = XFE_BAD;
            if queue == 1 {
                pos = srq_arm(d);
            }
            let rc = secp256k1_recover(mem_sl(sls, XFE_SLS, XFS_SH, 32), xfe_par[i], mem_sl(sls, XFE_SLS, XFS_R, 32), mem_sl(sls, XFE_SLS, XFS_S, 32), d);
            if queue == 1 {
                srq_disarm();
            }
            if queue == 1 && srq_n > pos {
                xfe_q[i] = pos;
            } else if rc == 0 {
                xfe_flag(xs, XR_F_SENDER);
            }
        }
        i = i + 1;
    }
    if queue == 1 {
        srq_flush();
        i = 0;
        while i < n && i < XFE_B fuel XFE_B {
            let ps = xfe_q[i];
            if ps < 256 && srq_rc[ps] == 0 {
                xfe_flag(xe_fe_rec(i), XR_F_SENDER);
            }
            i = i + 1;
        }
    }
    return n;
}

// xe_fe_batch's third: the hot records' replay hashes (keccak(signing
// payload || sender), into the seen slot's preimage), then their seen slots
// (keccak(replay hash || pad32(1))), after xe_fe_batch_recover.
fn xe_fe_batch_seen() -> u64 {
    let n = xfe_n;
    if n == 0 || xfe_xr == 0 {
        return 0;
    }
    let m = 0;
    let i = 0;
    while i < n && i < XFE_B && m < XFE_B fuel XFE_B {
        let xr = xe_fe_rec(i);
        let pnr = xfe_pn[i];
        if (xr_flags(xr) & 3) == 3 && pnr != 0 && pnr <= XFE_PBS - 20 {
            let pbr = xfe_pbp(i);
            hd_copy(mem_sl(pbr, XFE_PBS, pnr, 20), mem_sl(xr, XR_SZ, XR_SENDER, 20), 20);
            xfe_kset(m, pbr, wadd(pnr, 20), wadd(xfe_slp(i), XFS_SEEN));
            m = m + 1;
        }
        i = i + 1;
    }
    keccak256_many(m, bufaddr(xfe_ks), bufaddr(xfe_kl), bufaddr(xfe_kd));
    m = 0;
    i = 0;
    while i < n && i < XFE_B && m < XFE_B fuel XFE_B {
        let xe = xe_fe_rec(i);
        let pne = xfe_pn[i];
        if (xr_flags(xe) & 3) == 3 && pne != 0 && pne <= XFE_PBS - 20 {
            let sle = xfe_slp(i);
            hd_copy(mem_sl(xe, XR_SZ, XR_REPLAY, 32), mem_sl(sle, XFE_SLS, XFS_SEEN, 32), 32);
            xfe_kset(m, wadd(sle, XFS_SEEN), 64, wadd(xe, XR_SEEN));
            m = m + 1;
        }
        i = i + 1;
    }
    keccak256_many(m, bufaddr(xfe_ks), bufaddr(xfe_kl), bufaddr(xfe_kd));
    return n;
}

// ---- the answer -----------------------------------------------------------------

// The answer to staged record i's request at d[0..dn): HTTP/1.1 200 with
// {"jsonrpc":"2.0","id":<its id>,"result":"0x<tx hash>"} (the keep-alive
// head node/rpc_fw.tl fw_head writes). Its length, 0 when dn is too small.
@insns(5093)
@span(d, dn) @pre(dn <= 16777216) fn xe_fe_answer(i: u64, d: u64, dn: u64) -> u64 {
    if i >= XFE_B || i >= xfe_n {
        return 0;
    }
    let idn = xfe_idn[i];
    if idn > XFE_IDMAX {
        return 0;
    }
    return xe_fe_ans(mem_sl(xe_fe_rec(i), XR_SZ, XR_HASH, 32), mem_sl(xfe_slp(i), XFE_SLS, XFS_ID, idn), idn, d, dn);
}

// The answer for tx hash h and request id id[0..idn) at d[0..dn), as
// xe_fe_answer: its length, 0 when dn is too small.
@insns(4993)
@span(h, 32, id, idn, d, dn) @pre(idn <= XFE_IDMAX && dn <= 16777216) fn xe_fe_ans(h: u64, id: u64, idn: u64, d: u64, dn: u64) -> u64 {
    let bl = 101 + idn;              // 22 + id + 13 + 64 + 2
    if dn < 72 || dn - 72 < bl {     // the head: 65 + three digits + CRLF CRLF
        return 0;
    }
    hd_copy(mem_sl(d, dn, 0, 65), mem_sl(bufaddr(xfe_ah), 72, 0, 65), 65);
    store8(d + 65, '0' + bl / 100);
    store8(d + 66, '0' + (bl / 10) % 10);
    store8(d + 67, '0' + bl % 10);
    store8(d + 68, 13);
    store8(d + 69, 10);
    store8(d + 70, 13);
    store8(d + 71, 10);
    hd_copy(mem_sl(d, dn, 72, 22), mem_sl(bufaddr(xfe_a1), 24, 0, 22), 22);
    hd_copy(mem_sl(d, dn, 94, idn), id, idn);
    let o = 94 + idn;
    hd_copy(mem_sl(d, dn, o, 13), mem_sl(bufaddr(xfe_a2), 16, 0, 13), 13);
    o = o + 13;
    let q = mem_sl(d, dn, o, 66);
    let j = 0;
    while j < 32 fuel 32 {
        let c = load8(h + j);
        let a = c >> 4;
        let b = c & 15;
        let ca = a + '0';
        if a > 9 {
            ca = a + 87;
        }
        let cb = b + '0';
        if b > 9 {
            cb = b + 87;
        }
        store8(q + 2 * j, ca);
        store8(q + 2 * j + 1, cb);
        j = j + 1;
    }
    store8(q + 64, '"');
    store8(q + 65, '}');
    return o + 66;
}
