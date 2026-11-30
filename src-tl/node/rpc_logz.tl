// The JSON-RPC block store's receipt logs in a compact form (node/rpc.tl's
// records keep each executed tx's RLP log list; this file shrinks it).
//
// A TIP-20 transfer's receipt carries two logs (the transfer and the fee's
// transfer to the fee manager), about 320 bytes of RLP, most of it the same
// few values over and over: the token's address, the Transfer signature,
// the sender as a topic, the fee manager, and amounts that are mostly zero
// bytes. lz_enc writes a receipt's list as:
//   varint log count, then per log:
//     h: topic count (bits 0..2, at most 4), bit 3 address by dictionary id
//        (else its 20 bytes), bit 4 data as 32-byte words (else literal)
//     the address: varint id, or 20 bytes
//     k: 2 bits per topic, topic i at bits 2i: 0 its 32 bytes, 1 an
//        address (12 zero bytes, then these 20), 2 the tx's sender (padded,
//        no bytes), 3 a dictionary id (varint)
//     the topics' bytes, in order
//     data, words: varint word count, then per word its count z of leading
//        zero bytes and the 32 - z bytes after them; literal: varint length
//        and the bytes
// The dictionary holds 32-byte values (addresses left-padded): every log
// address and topic seen while it has room (LZ_DCAP), found through an
// open-addressed index. Values never leave it and ids never change, so a
// record decodes the same however old it is (a forked RPC worker's copy
// included: entries are written before the records naming them).
//
// lz_enc decodes what it wrote (lz_dec) and compares it with the original,
// for every list under TL_RPC_LZ_CHECK=1 (tests/node/rpc) and one in LZ_VS
// otherwise (the check doubles the encoder's time on the commit path): a
// receipt whose round trip is not byte-identical, that would not shrink, or
// whose list exceeds LZ_SCR, is kept raw. The record's length word
// carries LZ_ENC for an encoded list; node/rpc.tl's rs_logs gives every
// reader the RLP bytes either way.

@deterministic;

const LZ_DCAP = 1048576;     // dictionary values
const LZ_DB = 33554432;      // their bytes (32 each)
const LZ_HT = 2097152;       // index cells: id + 1 (0 empty)
const LZ_HTB = 16777216;     // its bytes
const LZ_PROBE = 32;
const LZ_SCR = 1048576;      // a decoded list at most (larger ones stay raw)
const LZ_SCRB = 1048592;     // a decode buffer: LZ_SCR and room for the list header
const LZ_ENC = 9223372036854775808;  // bit 63 of the stored length: encoded
const LZ_LEN = 9223372036854775807;  // the length bits
const LZ_NONE = 18446744073709551615;
const LZ_VS = 64;            // without TL_RPC_LZ_CHECK, one list in LZ_VS checks its round trip
const LZ_TXWB = 1048576;     // lz_txw: IMP_MAX_TX (65536) entries of 16 bytes

var lz_dict: u64;            // LZ_DB
var lz_ix: u64;              // LZ_HTB
var lz_n: u64;               // values in the dictionary
var lz_scr: u64;             // LZ_SCRB: rs_logs' decoded list
var lz_chk: u64;             // LZ_SCRB: lz_enc's round trip
var lz_eb: u64;              // LZ_SCRB: lz_enc's output
var lz_ib: u64;              // LZ_SCRB: lz_dec's input
var lz_stage: u64;           // IMP_KEPT_CAP: a block's lists as stored
var lz_txw: u64;             // LZ_TXWB: per tx its offset in lz_stage and length word
var lz_v: [u8; 32];          // a value being looked up
var lz_dp: u64;              // lz_dec: where the decoded list starts in its buffer
var lz_dn: u64;              // and its length
var lz_ep: u64;              // lz_elog: the next log
var lz_raw_b: u64;           // the stored lists' RLP bytes
var lz_enc_b: u64;           // the bytes the store keeps for them
var lz_n_raw: u64;           // lists kept raw (round trip, size or shape)
var lz_n_bad: u64;           // round trips that differed (never: a codec bug)
var lz_vall: u64;            // 1: every list's round trip (TL_RPC_LZ_CHECK=1)
var lz_vctr: u64;            // lists encoded
var lz_k_chk: [u8; 16] = "TL_RPC_LZ_CHECK=";

// A store of byte i of the n bytes at b (none past them; node/pc_abi.tl's
// pa_ch reads one, 0 past them).
@total @span(b, n) fn lz_s8(b: u64, n: u64, i: u64, v: u64) -> u64 {
    if i < n {
        store8(b + i, v & 255);
    }
    return 0;
}

// ---- dictionary --------------------------------------------------------------

@total @span(return, 32) fn lz_vp() -> u64 {
    return mem_sl(bufaddr(lz_v), 32, 0, 32);
}

@total fn lz_hash() -> u64 {
    return lz_hashp(lz_vp());
}

// The index hash of the 32-byte value at v.
@total @span(v, 32) fn lz_hashp(v: u64) -> u64 {
    let h = wmul(load64(mem_sl(v, 32, 24, 8)), 11400714819323198485);
    h = wmul(h ^ load64(mem_sl(v, 32, 16, 8)), 11400714819323198485);
    h = wmul(h ^ load64(mem_sl(v, 32, 8, 8)), 11400714819323198485);
    h = wmul(h ^ load64(mem_sl(v, 32, 0, 8)), 11400714819323198485);
    return h >> 20;
}

// ---- prefetch ------------------------------------------------------------------
//
// A transfer's recipient (the first log's third topic, bytes 95..127 of a
// 317-byte list of lz_xshape's shape) is the one value of its two logs the
// caches below miss, and its lookup reads a random index cell and then the
// dictionary entry it names: two cache misses a list. lz_pend_step asks for
// both ahead: list k + LZ_PF2's index cell (lz_pf_cell), then list
// k + LZ_PF1's entry from that cell, read by then (lz_pf_ent). Hints only:
// a wrong guess costs a load, never a different answer.
const LZ_PF1 = 2;
const LZ_PF2 = 4;
var lz_pfe: [u64; 8];        // per list (k & 7) its recipient's index cell + 1 (0: none)

// List k (n bytes at src): its recipient's index cell, prefetched.
@total @span(src, n) fn lz_pf_cell(k: u64, src: u64, n: u64) -> u64 {
    let e = 0;
    if n == 317 && lz_ix != 0 {
        let i = lz_hashp(mem_sl(src, n, 95, 32)) % LZ_HT;
        prefetch(wadd(lz_ix, i * 8));
        e = i + 1;
    }
    lz_pfe[k & 7] = e;
    return 0;
}

// List k's dictionary entry, from the cell lz_pf_cell prefetched.
@total fn lz_pf_ent(k: u64) -> u64 {
    let e = lz_pfe[k & 7];
    if e == 0 || e > LZ_HT || lz_ix == 0 || lz_dict == 0 {
        return 0;
    }
    let c = load64(mem_sl(lz_ix, LZ_HTB, (e - 1) * 8, 8));
    if c != 0 && c <= LZ_DCAP {
        prefetch(wadd(lz_dict, (c - 1) * 32));
    }
    return 0;
}

// lz_v's id: found, else added while the dictionary has room; LZ_NONE
// when neither.
@total fn lz_find() -> u64 {
    if lz_dict == 0 || lz_ix == 0 {
        return LZ_NONE;
    }
    let i = lz_hash() % LZ_HT;
    let j = 0;
    while j < LZ_PROBE fuel LZ_PROBE {
        let e = (i + j) % LZ_HT;
        let c = load64(mem_sl(lz_ix, LZ_HTB, e * 8, 8));
        if c == 0 {
            if lz_n >= LZ_DCAP {
                return LZ_NONE;
            }
            let id = lz_n;
            mem_copy(mem_sl(lz_dict, LZ_DB, id * 32, 32), lz_vp(), 32);
            store64(mem_sl(lz_ix, LZ_HTB, e * 8, 8), id + 1);
            lz_n = id + 1;
            return id;
        }
        let id = c - 1;
        if id < LZ_DCAP {
            if mem_eq(mem_sl(lz_dict, LZ_DB, id * 32, 32), lz_vp(), 32) == 1 {
                return id;
            }
        }
        j = j + 1;
    }
    return LZ_NONE;
}

// Dictionary value id (32 bytes; halts past the dictionary).
@halts("unreviewed") @span(return, 32) fn lz_val(id: u64) -> u64 {
    if lz_dict == 0 || id >= lz_n || id >= LZ_DCAP {
        rt_fatal(99);
    }
    return mem_sl(lz_dict, LZ_DB, id * 32, 32);
}

// lz_v = the 20 bytes at a, left-padded.
@total @span(a, 20) fn lz_pad(a: u64) -> u64 {
    let v = lz_vp();
    store64(mem_sl(v, 32, 0, 8), 0);
    store64(mem_sl(v, 32, 8, 8), 0);
    mem_copy(mem_sl(v, 32, 12, 20), a, 20);
    return 0;
}

// ---- encoder -------------------------------------------------------------------

var lz_op: u64;              // lz_enc's position in lz_eb
@total fn lz_put(v: u64) -> u64 {
    if lz_eb != 0 {
        lz_s8(lz_eb, LZ_SCRB, lz_op, v);
    }
    lz_op = wadd(lz_op, 1);
    return 0;
}
@total fn lz_putv(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while x >= 128 && i < 10 fuel 10 {
        lz_put((x & 127) | 128);
        x = x >> 7;
        i = i + 1;
    }
    lz_put(x);
    return 0;
}
@total @span(a, n) fn lz_putn(a: u64, n: u64) -> u64 {
    if lz_eb != 0 && lz_op <= LZ_SCRB && n <= LZ_SCRB - lz_op {
        mem_copy(mem_sl(lz_eb, LZ_SCRB, lz_op, n), a, n);
    }
    lz_op = wadd(lz_op, n);
    return 0;
}

// One topic (32 bytes at t) of a log whose tx sent s20: its 2-bit kind
// (lz_tid its dictionary id for kind 3, the value added when new).
var lz_tid: u64;
var lz_tj: u64;              // lz_ekind: the topic's position
var lz_li: u64;              // lz_eemit: the log's position in its list
// The values found last, so a repeated one costs no hash or probe: per
// log position (0..3, later logs share 3's) and topic position the last
// topic, and per log position the last two log addresses (a transfer's
// token, and its fee token in the next log). A hit gives the id lz_find
// would: a value enters the dictionary once and its id never changes.
var lz_lt: [u8; 512];        // 16 topics: log position * 4 + topic position
var lz_ltid: [u64; 16];      // and their ids + 1 (0: none)
var lz_la: [u8; 160];        // 8 addresses: log position * 2 + way
var lz_laid: [u64; 8];       // and their ids + 1
var lz_lar: [u64; 4];        // per log position the way the next miss replaces
var lz_tp: [u64; 4];         // lz_eemit: each topic's address and id
var lz_ti: [u64; 4];
@total @span(t, 32, s20, 20) fn lz_ekind(t: u64, s20: u64) -> u64 {
    let pad = 0;
    if load64(mem_sl(t, 32, 0, 8)) == 0 && (load64(mem_sl(t, 32, 8, 8)) & 4294967295) == 0 {
        pad = 1;
        if mem_eq(mem_sl(t, 32, 12, 20), s20, 20) == 1 {
            return 2;
        }
    }
    // the value this log and topic position held last (most logs repeat
    // the event's signature, the fee manager): no hash, no probe
    let j = ((lz_li & 3) << 2) | (lz_tj & 3);
    let lt = mem_sl(lz_ltp(), 512, j * 32, 32);
    if lz_ltid[j] != 0 && mem_eq(lt, t, 32) == 1 {
        lz_tid = wsub(lz_ltid[j], 1);
        return 3;
    }
    mem_copy(lz_vp(), t, 32);
    let id = lz_find();
    if id != LZ_NONE {
        lz_tid = id;
        mem_copy(lt, t, 32);
        lz_ltid[j] = wadd(id, 1);
        return 3;
    }
    return pad;
}

@total @span(return, 512) fn lz_ltp() -> u64 {
    return mem_sl(bufaddr(lz_lt), 512, 0, 512);
}

// The dictionary id of log address a (LZ_NONE: none) at log position
// lz_li: one of the two found last there, else lz_find.
@total @span(a, 20) fn lz_aid(a: u64) -> u64 {
    let i = lz_li & 3;
    let la = mem_sl(bufaddr(lz_la), 160, i * 40, 40);
    if lz_laid[2 * i] != 0 && mem_eq(mem_sl(la, 40, 0, 20), a, 20) == 1 {
        return wsub(lz_laid[2 * i], 1);
    }
    if lz_laid[2 * i + 1] != 0 && mem_eq(mem_sl(la, 40, 20, 20), a, 20) == 1 {
        return wsub(lz_laid[2 * i + 1], 1);
    }
    lz_pad(a);
    let id = lz_find();
    if id != LZ_NONE {
        let w = lz_lar[i] & 1;
        mem_copy(mem_sl(la, 40, w * 20, 20), a, 20);
        lz_laid[2 * i + w] = wadd(id, 1);
        lz_lar[i] = w ^ 1;
    }
    return id;
}

// 1 when the n-byte list at b is two logs of a TIP-20 transfer's shape
// (xe/xe_nb.tl xe_rt_xlog's layout, each 157 bytes: [0xf8 155, 0x94 address,
// [0xf8 99, 3 x (0xa0 topic)], 0xa0 data]), whose RLP walk (lz_enc, lz_elog)
// finds the address at +3, the topics at +26, +59, +92 and 32 data bytes
// at +125 of each log: lz_enc encodes it from those offsets, unwalked.
@total @span(b, n) fn lz_xshape(b: u64, n: u64) -> u64 {
    if n != 317 {
        return 0;
    }
    // f9 01 3a (a 314-byte list), then the first log's f8 9b 94
    if (load64(mem_sl(b, n, 0, 8)) & 281474976710655) != 163397605392889 {
        return 0;
    }
    if (load64(mem_sl(b, n, 160, 8)) & 16777215) != 9739256 {
        return 0;
    }
    let o = 3;
    let i = 0;
    while i < 2 fuel 2 {
        // f8 63 a0 (the topics' 99-byte list, the first topic), a0 a0, then a0 (the data)
        if (load64(mem_sl(b, n, o + 23, 8)) & 16777215) != 10511352 {
            return 0;
        }
        if load8(mem_sl(b, n, o + 58, 1)) != 160 || load8(mem_sl(b, n, o + 91, 1)) != 160 || load8(mem_sl(b, n, o + 124, 1)) != 160 {
            return 0;
        }
        o = o + 157;
        i = i + 1;
    }
    return 1;
}

// Encodes the n-byte RLP log list at b (a tx whose sender is s20) into
// lz_eb: the encoded length, or LZ_NONE when it must stay raw (a shape
// outside the form, no gain, or a round trip that differs).
@total @span(b, n, s20, 20) fn lz_enc(b: u64, n: u64, s20: u64) -> u64 {
    if lz_dict == 0 || lz_chk == 0 || lz_eb == 0 || n == 0 || n > LZ_SCR {
        return LZ_NONE;
    }
    if lz_xshape(b, n) == 1 {
        lz_op = 0;
        lz_putv(2);
        let o = 3;
        let i = 0;
        while i < 2 fuel 2 {
            let j = 0;
            while j < 3 fuel 3 {
                lz_tp[j] = wadd(b, o + 26 + 33 * j);
                j = j + 1;
            }
            lz_li = i;
            if lz_eemit(b, n, o + 3, 3, o + 125, 32, s20) != 0 {
                return LZ_NONE;
            }
            o = o + 157;
            i = i + 1;
        }
        return lz_enc_end(b, n, s20);
    }
    let lim = wadd(b, n);
    if rlp_list(b, lim) != 0 || rd_end != lim {
        return LZ_NONE;
    }
    let q0 = rd_off;
    let qe = rd_end;
    let c = 0;
    let q = q0;
    while q < qe && c < 1048576 fuel 1048576 {
        if rlp_list(q, qe) != 0 {
            return LZ_NONE;
        }
        q = rd_end;
        c = c + 1;
    }
    if q != qe {
        return LZ_NONE;
    }
    lz_op = 0;
    lz_putv(c);
    q = q0;
    let i = 0;
    while i < c && i < 1048576 fuel 1048576 {
        lz_li = i;
        if i > 3 {
            lz_li = 3;
        }
        if lz_elog(q, qe, s20, b, n) != 0 {
            return LZ_NONE;
        }
        q = lz_ep;
        i = i + 1;
    }
    return lz_enc_end(b, n, s20);
}

// lz_enc after the logs: the encoded length, or LZ_NONE when it would not
// shrink or its round trip (checked for one list in LZ_VS) differs.
@total @span(b, n, s20, 20) fn lz_enc_end(b: u64, n: u64, s20: u64) -> u64 {
    if lz_op >= n || lz_op > LZ_SCR || n > LZ_SCR {
        return LZ_NONE;
    }
    // the round trip: every list with TL_RPC_LZ_CHECK=1 (the tests), else
    // one in LZ_VS (a differing one stays raw and counts in lz_n_bad)
    lz_vctr = wadd(lz_vctr, 1);
    if lz_vall != 1 && (lz_vctr & (LZ_VS - 1)) != 0 {
        return lz_op;
    }
    if lz_eb == 0 || lz_chk == 0 {
        return LZ_NONE;
    }
    let m = lz_op;
    if lz_dec(mem_sl(lz_eb, LZ_SCRB, 0, m), m, s20, 1) != 0 || lz_dn != n || lz_dp > 16 || lz_chk == 0 {
        lz_n_bad = wadd(lz_n_bad, 1);
        return LZ_NONE;
    }
    let dp = lz_dp;
    if mem_eq(mem_sl(lz_chk, LZ_SCRB, dp, n), b, n) != 1 {
        lz_n_bad = wadd(lz_n_bad, 1);
        return LZ_NONE;
    }
    return m;
}

// One log at q (inside the list ending at qe, which lies in b..b+n): writes
// it, sets lz_ep to the next log; 1 for a shape outside the form.
@total @span(s20, 20, b, n) fn lz_elog(q: u64, qe: u64, s20: u64, b: u64, n: u64) -> u64 {
    if q < b || qe > wadd(b, n) {
        return 1;
    }
    if rlp_list(q, qe) != 0 {
        return 1;
    }
    let le = rd_end;
    lz_ep = le;
    if rlp_fixed(rd_off, le, 20) != 0 {
        return 1;
    }
    let a = mem_sl(b, n, wsub(rd_off, b), 20);
    if rlp_list(rd_end, le) != 0 {
        return 1;
    }
    let t0 = rd_off;
    let te = rd_end;
    let nt = 0;
    let t = t0;
    while t < te && nt < 5 fuel 5 {
        if rlp_fixed(t, te, 32) != 0 {
            return 1;
        }
        if nt < 4 {
            lz_tp[nt] = rd_off;
        }
        t = rd_end;
        nt = nt + 1;
    }
    if nt > 4 || t != te {
        return 1;
    }
    if rlp_str(te, le) != 0 || rd_end != le {
        return 1;
    }
    let d = rd_off;
    let dn = rd_len;
    if d < b || dn > n || d - b > n - dn {
        return 1;
    }
    return lz_eemit(b, n, wsub(a, b), nt, d - b, dn, s20);
}

// One log's encoding into lz_eb: its address at b + ao, its nt topics at
// lz_tp's addresses (inside b..b+n), its dn data bytes at b + dof; lz_li is
// its position in the list. 1 for a shape outside the form.
@total @span(b, n, s20, 20) fn lz_eemit(b: u64, n: u64, ao: u64, nt: u64, dof: u64, dn: u64, s20: u64) -> u64 {
    if nt > 4 || ao > n || n - ao < 20 || dof > n || dn > n - dof {
        return 1;
    }
    let a = mem_sl(b, n, ao, 20);
    let h = nt;
    let aid = lz_aid(a);
    if aid != LZ_NONE {
        h = h | 8;
    }
    let words = 0;
    if dn > 0 && dn % 32 == 0 {
        words = 1;
        h = h | 16;
    }
    lz_put(h);
    if aid != LZ_NONE {
        lz_putv(aid);
    } else {
        lz_putn(a, 20);
    }
    // the kinds (one dictionary lookup a topic), then the topics' bytes
    let k = 0;
    let j = 0;
    while j < nt && j < 4 fuel 4 {
        let tv = mem_sl(b, n, wsub(lz_tp[j], b), 32);
        lz_tj = j;
        let kj = lz_ekind(tv, s20);
        k = k | (kj << (2 * j));
        lz_ti[j] = lz_tid;
        j = j + 1;
    }
    lz_put(k);
    j = 0;
    while j < nt && j < 4 fuel 4 {
        let kj = (k >> (2 * j)) & 3;
        let tv = mem_sl(b, n, wsub(lz_tp[j], b), 32);
        if kj == 3 {
            lz_putv(lz_ti[j]);
        } else if kj == 1 {
            lz_putn(mem_sl(tv, 32, 12, 20), 20);
        } else if kj == 0 {
            lz_putn(tv, 32);
        }
        j = j + 1;
    }
    let dd = mem_sl(b, n, dof, dn);
    if words == 1 {
        let nw = dn / 32;
        lz_putv(nw);
        let w = 0;
        while w < nw && w < 33554432 fuel 33554432 {
            let wo = wmul(w, 32);
            let z = lz_wlz(mem_sl(dd, dn, wo, 32));
            let r = 32 - z;
            lz_put(z);
            lz_putn(mem_sl(dd, dn, wadd(wo, z), r), r);
            w = w + 1;
        }
    } else {
        lz_putv(dn);
        lz_putn(dd, dn);
    }
    return 0;
}

// The leading zero bytes of the 32-byte word at p (32 when all are).
@total @span(p, 32) fn lz_wlz(p: u64) -> u64 {
    let c = 0;
    while c < 4 fuel 4 {
        let v = bswap(load64(mem_sl(p, 32, c * 8, 8)));
        if v != 0 {
            let z = c * 8;
            if v < 4294967296 {
                z = z + 4;
                v = v << 32;
            }
            if v < 281474976710656 {
                z = z + 2;
                v = v << 16;
            }
            if v < 72057594037927936 {
                z = z + 1;
            }
            return z;
        }
        c = c + 1;
    }
    return 32;
}

// ---- decoder -------------------------------------------------------------------

var lz_in: u64;              // the encoded input (in lz_ib): length, position
var lz_ii: u64;
var lz_bad: u64;             // set when the input ran short or named an unknown value
var lz_wsel: u64;            // the output: lz_scr (0) or lz_chk (1); its position
var lz_wp: u64;
var lz_dry: u64;             // 1: count lz_wp, write nothing
@total fn lz_get() -> u64 {
    if lz_ii >= lz_in {
        lz_bad = 1;
        return 0;
    }
    let v = 0;
    if lz_ib != 0 {
        v = pa_ch(lz_ib, LZ_SCRB, lz_ii);
    }
    lz_ii = lz_ii + 1;
    return v;
}
@total fn lz_getv() -> u64 {
    let v = 0;
    let i = 0;
    while i < 10 fuel 10 {
        let x = lz_get();
        v = v | ((x & 127) << (7 * i));
        if x < 128 {
            return v;
        }
        i = i + 1;
    }
    lz_bad = 1;
    return v;
}
@total fn lz_wb(v: u64) -> u64 {
    if lz_dry == 0 {
        if lz_wsel == 0 {
            if lz_scr != 0 {
                lz_s8(lz_scr, LZ_SCRB, lz_wp, v);
            }
        } else if lz_chk != 0 {
            lz_s8(lz_chk, LZ_SCRB, lz_wp, v);
        }
    }
    lz_wp = wadd(lz_wp, 1);
    return 0;
}
@total @span(a, n) fn lz_wn(a: u64, n: u64) -> u64 {
    if lz_dry == 0 && lz_wp <= LZ_SCRB && n <= LZ_SCRB - lz_wp {
        if lz_wsel == 0 {
            if lz_scr != 0 {
                mem_copy(mem_sl(lz_scr, LZ_SCRB, lz_wp, n), a, n);
            }
        } else if lz_chk != 0 {
            mem_copy(mem_sl(lz_chk, LZ_SCRB, lz_wp, n), a, n);
        }
    }
    lz_wp = wadd(lz_wp, n);
    return 0;
}
// n input bytes copied out (counted while dry)
@total fn lz_wcp(n: u64) -> u64 {
    if lz_ib == 0 || lz_in > LZ_SCRB || lz_ii > lz_in || n > lz_in - lz_ii {
        lz_bad = 1;
        return 0;
    }
    lz_wn(mem_sl(lz_ib, LZ_SCRB, lz_ii, n), n);
    lz_ii = lz_ii + n;
    return 0;
}
@total fn lz_wz(n: u64) -> u64 {
    let i = 0;
    while i < n && i < 32 fuel 32 {
        lz_wb(0);
        i = i + 1;
    }
    return 0;
}
@total fn lz_hdrlen(n: u64) -> u64 {
    if n <= 55 {
        return 1;
    }
    let nl = 0;
    let x = n;
    while x > 0 && nl < 8 fuel 8 {
        nl = nl + 1;
        x = x >> 8;
    }
    return 1 + nl;
}
// An RLP header for a payload of n bytes (base 128 a string, 192 a list).
@total fn lz_whdr(base: u64, n: u64) -> u64 {
    if n <= 55 {
        lz_wb(wadd(base, n));
        return 0;
    }
    let nl = wsub(lz_hdrlen(n), 1);
    lz_wb(wadd(base, 55 + (nl & 7)));
    let j = 0;
    while j < nl && j < 8 fuel 8 {
        let i = wsub(wsub(nl, 1), j) & 7;
        lz_wb((n >> (8 * i)) & 255);
        j = j + 1;
    }
    return 0;
}

// One encoded log at lz_ii as its RLP item: dry 1 counts its bytes, dry 0
// writes it (a counting pass over the log first, for its header).
@total @span(s20, 20) fn lz_dlog(s20: u64, dry: u64) -> u64 {
    let start = lz_ii;
    let saved = lz_dry;
    lz_dry = 1;
    let w0 = lz_wp;
    lz_dlog_body(s20);
    let pl = wsub(lz_wp, w0);
    lz_wp = w0;
    lz_dry = saved;
    if dry == 1 {
        lz_wp = wadd(lz_wp, wadd(lz_hdrlen(pl), pl));
        return 0;
    }
    lz_ii = start;
    lz_whdr(192, pl);
    lz_dlog_body(s20);
    return 0;
}

@total @span(s20, 20) fn lz_dlog_body(s20: u64) -> u64 {
    let h = lz_get();
    let nt = h & 7;
    if nt > 4 || h > 31 {
        lz_bad = 1;
        return 0;
    }
    lz_wb(148);                 // a 20-byte string
    if (h & 8) != 0 {
        let id = lz_getv();
        if id >= lz_n {
            lz_bad = 1;
            return 0;
        }
        lz_wn(mem_sl(lz_val(id), 32, 12, 20), 20);
    } else {
        lz_wcp(20);
    }
    let k = lz_get();
    lz_whdr(192, nt * 33);
    let j = 0;
    while j < nt && j < 4 fuel 4 {
        let kj = (k >> (2 * j)) & 3;
        lz_wb(160);             // a 32-byte string
        if kj == 0 {
            lz_wcp(32);
        } else if kj == 1 {
            lz_wz(12);
            lz_wcp(20);
        } else if kj == 2 {
            lz_wz(12);
            lz_wn(s20, 20);
        } else {
            let id = lz_getv();
            if id >= lz_n {
                lz_bad = 1;
                return 0;
            }
            lz_wn(lz_val(id), 32);
        }
        j = j + 1;
    }
    if (h & 16) != 0 {
        let nw = lz_getv();
        if nw > LZ_SCR / 32 {
            lz_bad = 1;
            return 0;
        }
        lz_whdr(128, nw * 32);
        let w = 0;
        while w < nw && w < 32768 fuel 32768 {
            let z = lz_get();
            if z > 32 {
                lz_bad = 1;
                return 0;
            }
            lz_wz(z);
            lz_wcp(32 - z);
            w = w + 1;
        }
    } else {
        let dn = lz_getv();
        if dn > LZ_SCR {
            lz_bad = 1;
            return 0;
        }
        let b0 = 128;
        if lz_ib != 0 {
            b0 = pa_ch(lz_ib, LZ_SCRB, lz_ii);
        }
        if dn == 1 && lz_ii < lz_in && b0 < 128 {
            lz_wcp(1);
        } else {
            lz_whdr(128, dn);
            lz_wcp(dn);
        }
    }
    return 0;
}

// Decodes the n encoded bytes at p (a tx whose sender is s20) into lz_scr
// (sel 0) or lz_chk (sel 1): the RLP list is lz_dn bytes at lz_dp in it;
// 1 when malformed.
@total @span(p, n, s20, 20) fn lz_dec(p: u64, n: u64, s20: u64, sel: u64) -> u64 {
    if lz_ib == 0 || n > LZ_SCR {
        return 1;
    }
    mem_copy(mem_sl(lz_ib, LZ_SCRB, 0, n), p, n);
    lz_in = n;
    lz_ii = 0;
    lz_bad = 0;
    let c = lz_getv();
    if c > LZ_SCR {
        return 1;
    }
    // the payload's length, then the list after a gap its header ends
    lz_wsel = sel;
    lz_wp = 0;
    lz_dry = 1;
    let i = 0;
    while i < c && i < 1048576 && lz_bad == 0 fuel 1048576 {
        lz_dlog(s20, 1);
        i = i + 1;
    }
    let pl = lz_wp;
    lz_dry = 0;
    if lz_bad != 0 || pl > LZ_SCR {
        return 1;
    }
    lz_dp = wsub(16, lz_hdrlen(pl)) & 15;
    lz_wp = lz_dp;
    lz_whdr(192, pl);
    lz_ii = 0;
    lz_getv();
    i = 0;
    while i < c && i < 1048576 && lz_bad == 0 fuel 1048576 {
        lz_dlog(s20, 0);
        i = i + 1;
    }
    if lz_bad != 0 || lz_ii != n || lz_wp != 16 + pl {
        return 1;
    }
    lz_dn = wsub(16 + pl, lz_dp);
    return 0;
}

// ---- the store's readers ---------------------------------------------------------

var rs_lgn: u64;             // rs_logs_len: the list's length
var rs_lgenc: u64;           // 1: it is lz_scr's decoded copy (at lz_dp)

// The receipt logs of tx entry e (RS_TX bytes) of slot s as their RLP list:
// its length (0: no logs), decoding an encoded list into lz_scr, where
// rs_logs_at finds it until the next rs_logs_len.
@halts("unreviewed") @span(e, 128) fn rs_logs_len(s: u64, e: u64) -> Len {
    let w = load64(e + 120);
    let n = w & LZ_LEN;
    rs_lgn = n;
    rs_lgenc = 0;
    if (w & LZ_ENC) == 0 || n == 0 {
        return n;
    }
    let b = rs_at(s, load64(e + 112), n);
    if lz_dec(b, n, e, 0) != 0 || lz_dp > 16 || lz_dn > LZ_SCR {
        rt_fatal(99);               // never: lz_enc stored it after this round trip
        return 0;
    }
    rs_lgn = lz_dn;
    rs_lgenc = 1;
    return lz_dn;
}

// Its n bytes (n the length rs_logs_len gave for the same s and e; halts
// otherwise).
@halts("unreviewed") @span(e, 128, return, n) fn rs_logs_at(s: u64, e: u64, n: u64) -> u64 {
    if n != rs_lgn {
        rt_fatal(99);
    }
    if rs_lgenc == 1 {
        let dp = lz_dp;
        if lz_scr != 0 && dp <= 16 {
            return mem_sl(lz_scr, LZ_SCRB, dp, n);
        }
        rt_fatal(99);
    }
    return rs_at(s, load64(e + 112), n);
}

// The log count of tx entry e of slot s (an encoded list's first varint,
// else a walk of the RLP list).
@total @span(e, 128) fn rs_lcount(s: u64, e: u64) -> u64 {
    let w = load64(e + 120);
    let n = w & LZ_LEN;
    if n == 0 {
        return 0;
    }
    let b = rs_at(s, load64(e + 112), n);
    if (w & LZ_ENC) != 0 {
        let v = 0;
        let i = 0;
        while i < 10 fuel 10 {
            let x = pa_ch(b, n, i);
            v = v | ((x & 127) << (7 * i));
            if x < 128 {
                return v;
            }
            i = i + 1;
        }
        return v;
    }
    if rlp_list(b, wadd(b, n)) != 0 {
        return 0;
    }
    let qe = rd_end;
    let q = rd_off;
    let c = 0;
    while q < qe && c < 1048576 fuel 1048576 {
        if rlp_list(q, qe) != 0 {
            return c;
        }
        q = rd_end;
        c = c + 1;
    }
    return c;
}

// ---- the store's writer -----------------------------------------------------------
//
// node/rpc.tl stores a block's lists raw (a copy, as before this file) and
// marks the block pending; lz_pend_step encodes its lists into lz_stage a
// slice at a time, from the validator's idle loop (node/val_glue.tl
// node_idle: the encoder cost about 0.4 us a transfer, which on the commit
// path took 3% of the xe arm's tx/s; with blocks proposed back to back
// there is no idle time and the next block's rpc_after_block finishes it,
// so the encoder keeps its per-list work small: lz_xshape's lists skip the
// RLP walk, the caches above lz_ekind skip all lookups but the
// recipient's, and lz_pf_cell / lz_pf_ent fetch that one ahead), and
// once all are staged rewrites the record in place: the staged lists over
// the raw ones, the certificate
// moved down after them, each tx's offset and length word, and the ring's
// head pulled back to the record's new end. A record is rewritten only
// while it is the ring's newest (node/rpc.tl finishes a pending block,
// lz_pend_finish, before it stores the next one), and only bytes the
// readers no longer reach move: every reader runs on this thread.

const LZ_IDLE_TX = 2048;     // lists a lz_pend_step call encodes at most

var lz_pend_on: u64;         // a block's lists wait to be encoded
var lz_pend_s: u64;          // its slot, number + 1
var lz_pend_num: u64;
var lz_pend_k: u64;          // the next tx to stage, lz_stage's bytes so far
var lz_pend_u: u64;
var lz_n_pend: u64;          // blocks rewritten, and the blocks left raw (no longer the newest)
var lz_n_left: u64;

// Marks slot s (block num) pending (node/rpc.tl, after storing it raw).
@total fn lz_pend_set(s: u64, num: u64) -> u64 {
    lz_pend_on = 1;
    lz_pend_s = s;
    lz_pend_num = wadd(num, 1);
    lz_pend_k = 0;
    lz_pend_u = 0;
    return 0;
}

// Encodes up to budget of the pending block's lists; rewrites the record
// once all are staged. 1 while some remain.
fn lz_pend_step(budget: u64) -> u64 {
    if lz_pend_on == 0 {
        return 0;
    }
    let s = lz_pend_s;
    if s >= RS_SLOTS || rs_num[s] != lz_pend_num || lz_stage == 0 || lz_txw == 0 || lz_eb == 0 {
        lz_pend_on = 0;             // dropped by a reorg: nothing to rewrite
        return 0;
    }
    let ntx = load64(rs_rec(s) + 8);
    if ntx > IMP_MAX_TX {
        lz_pend_on = 0;
        return 0;
    }
    let k = lz_pend_k;
    let u = lz_pend_u;
    let c = 0;
    while k < ntx && c < budget && k < IMP_MAX_TX && c < IMP_MAX_TX fuel IMP_MAX_TX {
        let kf = k + LZ_PF2;
        if kf < ntx && kf < IMP_MAX_TX {
            let ef = rs_at(s, RS_HDR + kf * RS_TX, RS_TX);
            let nf = load64(ef + 120) & LZ_LEN;
            if nf == 317 {
                lz_pf_cell(kf, rs_at(s, load64(ef + 112), nf), nf);
            } else {
                lz_pfe[kf & 7] = 0;
            }
        }
        if k + LZ_PF1 < ntx {
            lz_pf_ent(k + LZ_PF1);
        }
        let e = rs_at(s, RS_HDR + k * RS_TX, RS_TX);
        let n = load64(e + 120) & LZ_LEN;
        let src = rs_at(s, load64(e + 112), n);
        let w = n;
        let m = LZ_NONE;
        if n > 0 && n <= LZ_SCR {
            m = lz_enc(src, n, mem_sl(e, RS_TX, 0, 20));
        }
        if m != LZ_NONE && m < n && m <= LZ_SCR && u <= IMP_KEPT_CAP && m <= IMP_KEPT_CAP - u && lz_stage != 0 && lz_eb != 0 {
            mem_copy(mem_sl(lz_stage, IMP_KEPT_CAP, u, m), mem_sl(lz_eb, LZ_SCRB, 0, m), m);
            w = m | LZ_ENC;
            u = u + m;
            lz_enc_b = wadd(lz_enc_b, m);
        } else {
            if u > IMP_KEPT_CAP || n > IMP_KEPT_CAP - u || lz_stage == 0 {
                lz_pend_on = 0;         // never: no list grows, so they fit as the kept ones did
                return 0;
            }
            mem_copy(mem_sl(lz_stage, IMP_KEPT_CAP, u, n), src, n);
            u = u + n;
            lz_enc_b = wadd(lz_enc_b, n);
            if n > 0 {
                lz_n_raw = wadd(lz_n_raw, 1);
            }
        }
        lz_raw_b = wadd(lz_raw_b, n);
        if lz_txw == 0 {
            lz_pend_on = 0;
            return 0;
        }
        let tw = mem_sl(lz_txw, LZ_TXWB, wmul(k, 16), 16);
        store64(tw, wsub(u, w & LZ_LEN));
        store64(tw + 8, w);
        k = k + 1;
        c = c + 1;
    }
    lz_pend_k = k;
    lz_pend_u = u;
    if k < ntx {
        return 1;
    }
    lz_pend_on = 0;
    lz_pend_apply(s, ntx, u);
    return 0;
}

// Rewrites slot s's record (ntx txs) with the u staged bytes of lists,
// while it is the ring's newest.
fn lz_pend_apply(s: u64, ntx: u64, u: u64) -> u64 {
    if s >= RS_SLOTS || ntx > IMP_MAX_TX || lz_stage == 0 || lz_txw == 0 {
        return 0;
    }
    let l = rs_len[s];
    let h = rs_rec(s);
    let lgo = wadd(RS_HDR + ntx * RS_TX, load64(h + 16));
    let co = load64(h + 64);        // the certificate: after the raw lists
    let cl = load64(h + 72);
    let rec = rs_at(s, 0, l);
    if wadd(rs_off[s], l) != rs_head_off || lgo > co || co > l || cl > l - co || u > co - lgo || u > IMP_KEPT_CAP {
        lz_n_left = wadd(lz_n_left, 1);
        return 0;                   // no longer the newest record (or never: its layout)
    }
    mem_copy(mem_sl(rec, l, lgo, u), mem_sl(lz_stage, IMP_KEPT_CAP, 0, u), u);
    if cl > 0 {
        mem_copy(mem_sl(rec, l, wadd(lgo, u), cl), mem_sl(rec, l, co, cl), cl);
    }
    let k = 0;
    while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
        let e = mem_sl(rec, l, RS_HDR + k * RS_TX, RS_TX);
        store64(e + 112, wadd(lgo, lz_toff(k)));
        store64(e + 120, lz_tlen(k));
        k = k + 1;
    }
    let nl = wadd(wadd(lgo, u), cl);
    store64(rs_rec(s) + 64, wadd(lgo, u));
    rs_len[s] = nl;
    rs_head_off = wadd(rs_off[s], nl);
    lz_n_pend = wadd(lz_n_pend, 1);
    return 0;
}

// The pending block's remaining lists, at once (before the next block is
// stored, so its record is still the newest).
fn lz_pend_finish() -> u64 {
    lz_pend_step(IMP_MAX_TX);
    return 0;
}

// Tx k's staged offset and length word (lz_pend_step's).
@total fn lz_toff(k: u64) -> u64 {
    if lz_txw == 0 || k >= IMP_MAX_TX {
        return 0;
    }
    return load64(mem_sl(lz_txw, LZ_TXWB, k * 16, 8));
}
@total fn lz_tlen(k: u64) -> u64 {
    if lz_txw == 0 || k >= IMP_MAX_TX {
        return 0;
    }
    return load64(mem_sl(lz_txw, LZ_TXWB, k * 16 + 8, 8));
}
