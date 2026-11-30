// node pc_nitro.tl: the ZoneVerifier precompile 0x5a56..00 (T13+) for
// the node (lane node2, child "pc"; storage context in node/pc.tl).
// Reference tempoxyz/tempo 123d4f7: crates/precompiles/src/zone_verifier/
// {dispatch,mod,attestation}.rs and crates/nitro-attestation/src/
// {lib,cbor,x509}.rs. verify() binds a zone batch to an AWS Nitro
// attestation: COSE_Sign1 (CBOR) document, X.509 chain from the pinned AWS
// root (ES384 / P-384 + SHA-384 from node/pc_p384.tl), approved PCR0-2,
// timestamp skew, and user_data == the EIP-712 hash of the batch.
// Gas: input cost, then 40000 before parsing and 150000 per signature
// (cabundle + 1) before the cryptographic checks; every failure is false.
//
// np_zv_abi copies what the checks read out of the call (the caller, the
// ABI head's words 0..14, the configuration's first byte and the proof, up
// to ZV_MAX_DOC bytes) into this file's buffers, so the parsers below work
// on offsets into zv_doc: every cursor and every parsed field is an offset
// @range(ZV_MAX_DOC), and every slice passed on is bounded against it.

@deterministic;

const ZV_BASE_GAS = 40000;
const ZV_SIG_GAS = 150000;
const ZV_MAX_DOC = 24576;
const ZV_MAX_PAYLOAD = 16384;
const ZV_MAX_CA = 32;
const ZV_MAX_PROT = 64;     // the protected header {1: -35} takes at most 27 bytes
const ZV_HEADN = 480;       // the call's ABI head words 0..14 (the batch's fields)
const ZV_SBN = 18432;       // scratch: Sig_structure (12 + 3 + ZV_MAX_PROT + 1 + 3 + ZV_MAX_PAYLOAD), a hashed or checked slice, the EIP-712 words

var zv_w_buf: [u8; 4096];   // 64-byte cells (zv_c)
var zv_doc: [u8; 24576];    // the proof (ZV_MAX_DOC bytes)
var zv_sb: [u8; 18432];     // Sig_structure, then the EIP-712 encoding
var zv_head: [u8; 480];
var zv_c20b: [u8; 20];
var zv_cfgb: [u8; 1];
// the call's arguments (zv_args)
var zv_cfgn: u64;
var zv_proofn: u64;
@range(ZV_MAX_DOC) var zv_docn: u64;
// parsed attestation (offsets into zv_doc)
@range(ZV_MAX_DOC) var zv_prot: u64;
@range(ZV_MAX_PROT) var zv_prot_n: u64;
@range(ZV_MAX_DOC) var zv_pay: u64;
@range(ZV_MAX_PAYLOAD) var zv_pay_n: u64;
@range(ZV_MAX_DOC) var zv_sig: u64;
var zv_ts: Millis;
@range(ZV_MAX_DOC) var zv_cert: u64;
@range(ZV_MAX_DOC) var zv_cert_n: u64;
@capacity(ZV_MAX_CA, drop) var zv_ncab: u64;
@range(ZV_MAX_DOC) var zv_cab: [u64; 32];
@range(ZV_MAX_DOC) var zv_cabn: [u64; 32];
@range(ZV_MAX_DOC) var zv_ud: u64;
@range(ZV_MAX_DOC) var zv_ud_n: u64;
@range(ZV_MAX_DOC) var zv_pcr: [u64; 3];     // offset of PCR0..2's value
@range(ZV_MAX_DOC) var zv_pcrn: [u64; 3];
var zv_pcrh: [u64; 3];                       // 1: present
// checked certificates (path: cabundle then the leaf)
@range(ZV_MAX_DOC) var zv_pk: [u64; 33];     // 97-byte SEC1 key offset
@range(ZV_MAX_DOC) var zv_tbs: [u64; 33];
@range(ZV_MAX_DOC) var zv_tbsn: [u64; 33];
@range(ZV_MAX_DOC) var zv_sg: [u64; 33];     // DER signature
@range(ZV_MAX_DOC) var zv_sgn: [u64; 33];
@range(ZV_MAX_DOC) var zv_iss: [u64; 33];
@range(ZV_MAX_DOC) var zv_issn: [u64; 33];
@range(ZV_MAX_DOC) var zv_sub: [u64; 33];
@range(ZV_MAX_DOC) var zv_subn: [u64; 33];
@range(256) var zv_plc: [u64; 33];           // path length constraint + 1 (0: none)
var zv_nver: u64;         // attestations fully verified
@range(ZV_MAX_DOC) var zv_xo: [u64; 32];     // extension OIDs seen in the current certificate
@range(ZV_MAX_DOC) var zv_xn: [u64; 32];

@total @span(return, 64) @pre(k <= 4) fn zv_c(k: u64) -> u64 {
    return bufaddr(zv_w_buf) + 64 * k;
}

// Byte o of the proof (0 past the buffer: every caller's offset is inside
// the slice it parses).
@total fn zv_db(o: u64) -> u64 {
    if o < ZV_MAX_DOC {
        return zv_doc[o];
    }
    return 0;
}

// x, at most ZV_MAX_DOC (every cursor sum stays inside the slice it
// parses, so this never clamps).
@total fn zv_lim(x: u64) -> u64 {
    if x > ZV_MAX_DOC {
        return ZV_MAX_DOC;
    }
    return x;
}

// The n (<= 8) bytes at o, big-endian.
@total @pre(n <= 8) fn zv_be(o: u64, n: u64) -> u64 {
    if o > ZV_MAX_DOC {
        return 0;
    }
    let v = 0;
    let i = 0;
    while i < n fuel 8 {
        v = (v << 8) | zv_db(o + i);
        i = i + 1;
    }
    return v;
}

// The proof's n (<= ZV_MAX_PAYLOAD) bytes at o into zv_sb[d..].
@total @pre(d <= 2048 && n <= ZV_MAX_PAYLOAD) fn zv_cpd(d: u64, o: u64, n: u64) -> u64 {
    if o > ZV_MAX_DOC {
        return 0;
    }
    let i = 0;
    while i < n fuel 16384 {
        zv_sb[d + i] = zv_db(o + i);
        i = i + 1;
    }
    return 0;
}

// sha384 of the proof's n bytes at o into dg (through zv_sb; a certificate
// is at most 1024 bytes).
@span(dg, 48) fn zv_sha(o: u64, n: u64, dg: u64) -> u64 {
    if n > ZV_MAX_PAYLOAD {
        return 0;
    }
    zv_cpd(0, o, n);
    return sha384(bufaddr(zv_sb), n, dg);
}

// The proof's n bytes at o are UTF-8 (through zv_sb; a payload field is at
// most ZV_MAX_PAYLOAD bytes).
fn zv_utf8(o: u64, n: u64) -> u64 {
    if n > ZV_MAX_PAYLOAD {
        return 0;
    }
    zv_cpd(0, o, n);
    return np_abi_utf8(bufaddr(zv_sb), n);
}

// 1 when the proof's n (<= 16) bytes at o are the first n big-endian bytes
// of the words a, b.
@total @pre(n <= 16) fn zv_is(o: u64, n: u64, a: u64, b: u64) -> u64 {
    if o > ZV_MAX_DOC {
        return 0;
    }
    let x = 0;
    let i = 0;
    while i < n fuel 16 {
        let w = a;
        let k = i & 7;
        if i >= 8 {
            w = b;
        }
        x = x | (zv_db(o + i) ^ ((w >> (56 - 8 * k)) & 255));
        i = i + 1;
    }
    return x == 0;
}

// The proof's slices (a, an) and (b, bn) are equal.
@total fn zv_eqd(a: u64, an: u64, b: u64, bn: Len) -> u64 {
    if an != bn {
        return 0;
    }
    if a > ZV_MAX_DOC || an > ZV_MAX_DOC - a {
        return 0;
    }
    if b > ZV_MAX_DOC || bn > ZV_MAX_DOC - b {
        return 0;
    }
    let x = 0;
    let i = 0;
    while i < an fuel 24576 {
        x = x | (zv_db(a + i) ^ zv_db(b + i));
        i = i + 1;
    }
    return x == 0;
}

// ---- CBOR (minicbor profile) -------------------------------------------------

@range(ZV_MAX_DOC) var cb_p: u64;
@range(ZV_MAX_DOC) var cb_e: u64;
var cb_major: u64;
var cb_val: u64;
var cb_indef: u64;

// One item head at cb_p: sets cb_major, cb_val, cb_indef; 0 on error.
@total fn cb_head() -> u64 {
    let p = cb_p;
    let e = cb_e;
    if p >= e {
        return 0;
    }
    let b = zv_doc[p];
    p = p + 1;
    cb_p = p;
    if p > e {
        return 0;                       // never: p was below e
    }
    cb_major = b >> 5;
    let ai = b & 31;
    cb_indef = 0;
    if ai < 24 {
        cb_val = ai;
        return 1;
    }
    if ai == 31 {
        if cb_major == 2 || cb_major == 3 || cb_major == 4 || cb_major == 5 || cb_major == 7 {
            cb_indef = 1;
            cb_val = 0;
            return 1;
        }
        return 0;
    }
    let nb = 0;
    if ai == 24 { nb = 1; }
    if ai == 25 { nb = 2; }
    if ai == 26 { nb = 4; }
    if ai == 27 { nb = 8; }
    if nb == 0 {
        return 0;
    }
    if nb > e - p {                     // cb_p + nb > cb_e
        return 0;
    }
    cb_val = zv_be(p, nb);
    cb_p = zv_lim(p + nb);
    return 1;
}

// A definite byte (major 2) or text (major 3) string: sets cb_sp / cb_sn
// (and cb_val) to its offset and length; 0 on error.
@range(ZV_MAX_DOC) var cb_sp: u64;
@range(ZV_MAX_DOC) var cb_sn: u64;
@total fn cb_str(major: u64) -> u64 {
    if cb_head() == 0 || cb_major != major || cb_indef == 1 {
        return 0;
    }
    let p = cb_p;
    let e = cb_e;
    let v = cb_val;
    if p > e {
        return 0;                       // never: cb_head keeps cb_p <= cb_e
    }
    if v > e - p {
        return 0;
    }
    cb_sp = p;
    cb_sn = v;
    cb_p = zv_lim(p + v);
    return 1;
}

// Break byte of an indefinite collection.
@total fn cb_brk() -> u64 {
    let p = cb_p;
    if p < cb_e && zv_doc[p] == 0xff {
        cb_p = p + 1;
        return 1;
    }
    return 0;
}

@total fn cb_is_null() -> u64 {
    let p = cb_p;
    if p < cb_e && zv_doc[p] == 0xf6 {
        cb_p = p + 1;
        return 1;
    }
    return 0;
}

// The text string (o, n) is the field name of len bytes, the big-endian
// bytes of the words a, b.
@total @pre(len <= 16) fn zv_name(o: u64, n: u64, a: u64, b: u64, len: u64) -> u64 {
    if n != len {
        return 0;
    }
    return zv_is(o, len, a, b);
}

// AttestationDocument fields of the payload (deny_unknown_fields, required
// fields, duplicate-free); 1 ok.
fn zv_parse_payload() -> u64 {
    let pe = zv_pay + zv_pay_n;
    if pe > ZV_MAX_DOC {
        return 0;
    }
    cb_p = zv_pay;
    cb_e = pe;
    if cb_head() == 0 || cb_major != 5 {
        return 0;
    }
    let indef = cb_indef;
    let left = cb_val;
    let seen = 0;
    zv_ud = 0;
    zv_ud_n = 0;
    zv_ncab = 0;
    zv_pcrh[0] = 0; zv_pcrh[1] = 0; zv_pcrh[2] = 0;
    let mid_n = 0;
    let npcr = 0;
    let it = 0;
    // at most 9 distinct fields: the tenth key is unknown or a duplicate
    while it < 64 fuel 64 {
        it = it + 1;
        if indef == 1 {
            if cb_brk() {
                break;
            }
        } else {
            if left == 0 {
                break;
            }
            left = left - 1;
        }
        if cb_str(3) == 0 {
            return 0;
        }
        let kp = cb_sp;
        let kn = cb_sn;
        let f = 0;
        if zv_name(kp, kn, 0x6d6f64756c655f69, 0x6400000000000000, 9) { f = 1; }        // module_id
        else if zv_name(kp, kn, 0x6469676573740000, 0, 6) { f = 2; }                  // digest
        else if zv_name(kp, kn, 0x74696d657374616d, 0x7000000000000000, 9) { f = 3; } // timestamp
        else if zv_name(kp, kn, 0x7063727300000000, 0, 4) { f = 4; }                  // pcrs
        else if zv_name(kp, kn, 0x6365727469666963, 0x6174650000000000, 11) { f = 5; } // certificate
        else if zv_name(kp, kn, 0x636162756e646c65, 0, 8) { f = 6; }                  // cabundle
        else if zv_name(kp, kn, 0x7075626c69635f6b, 0x6579000000000000, 10) { f = 7; } // public_key
        else if zv_name(kp, kn, 0x757365725f646174, 0x6100000000000000, 9) { f = 8; } // user_data
        else if zv_name(kp, kn, 0x6e6f6e6365000000, 0, 5) { f = 9; }                  // nonce
        if f == 0 {
            return 0;
        }
        let bit = 1 << f;
        if (seen & bit) != 0 {
            return 0;
        }
        seen = seen | bit;
        if f == 1 {
            // module_id: &str (minicbor str() runs str::from_utf8)
            if cb_str(3) == 0 { return 0; }
            if zv_utf8(cb_sp, cb_sn) == 0 { return 0; }
            mid_n = cb_sn;
        } else if f == 2 {
            if cb_str(3) == 0 { return 0; }
            if cb_sn != 6 || zv_is(cb_sp, 6, 0x5348413338340000, 0) == 0 { return 0; }   // SHA384
        } else if f == 3 {
            if cb_head() == 0 || cb_major != 0 || cb_val == 0 { return 0; }
            zv_ts = cb_val;
        } else if f == 4 {
            if cb_head() == 0 || cb_major != 5 { return 0; }
            let pind = cb_indef;
            let pleft = cb_val;
            let keys0 = 0; let keys1 = 0; let keys2 = 0; let keys3 = 0;
            let pit = 0;
            // at most 256 distinct indices
            while pit < 300 fuel 300 {
                pit = pit + 1;
                if pind == 1 {
                    if cb_brk() { break; }
                } else {
                    if pleft == 0 { break; }
                    pleft = pleft - 1;
                }
                if cb_head() == 0 || cb_major != 0 || cb_val > 255 { return 0; }
                let idx = cb_val;
                let kb = 1 << (idx & 63);
                let dup = 0;
                if idx < 64 { dup = (keys0 & kb) != 0; keys0 = keys0 | kb; }
                else if idx < 128 { dup = (keys1 & kb) != 0; keys1 = keys1 | kb; }
                else if idx < 192 { dup = (keys2 & kb) != 0; keys2 = keys2 | kb; }
                else { dup = (keys3 & kb) != 0; keys3 = keys3 | kb; }
                if dup { return 0; }
                if cb_str(2) == 0 { return 0; }
                if idx >= 32 { npcr = 1000; }
                if cb_sn != 32 && cb_sn != 48 && cb_sn != 64 { npcr = 1000; }
                if idx < 3 {
                    zv_pcr[idx] = cb_sp;
                    zv_pcrn[idx] = cb_sn;
                    zv_pcrh[idx] = 1;
                }
                if npcr < 1000 {
                    npcr = npcr + 1;
                }
            }
        } else if f == 5 {
            if cb_str(2) == 0 { return 0; }
            zv_cert = cb_sp;
            zv_cert_n = cb_sn;
        } else if f == 6 {
            if cb_head() == 0 || cb_major != 4 { return 0; }
            let aind = cb_indef;
            let aleft = cb_val;
            let ait = 0;
            // at most ZV_MAX_CA entries
            while ait < 40 fuel 40 {
                ait = ait + 1;
                if aind == 1 {
                    if cb_brk() { break; }
                } else {
                    if aleft == 0 { break; }
                    aleft = aleft - 1;
                }
                let k = zv_ncab;
                if k >= ZV_MAX_CA { return 0; }
                if cb_str(2) == 0 { return 0; }
                zv_cab[k] = cb_sp;
                zv_cabn[k] = cb_sn;
                zv_ncab = k + 1;
            }
        } else {
            if cb_is_null() == 0 {
                if cb_str(2) == 0 { return 0; }
                if f == 7 && (cb_sn == 0 || cb_sn > 1024) { return 0; }
                if f != 7 && cb_sn > 512 { return 0; }
                if f == 8 {
                    zv_ud = cb_sp;
                    zv_ud_n = cb_sn;
                }
            }
        }
    }
    if cb_p != cb_e {
        return 0;
    }
    // required fields
    if (seen & 0x7e) != 0x7e {
        return 0;
    }
    if mid_n == 0 || npcr == 0 || npcr >= 1000 {
        return 0;
    }
    if zv_cert_n == 0 || zv_cert_n > 1024 || zv_ncab == 0 {
        return 0;
    }
    let i = 0;
    while i < zv_ncab && i < ZV_MAX_CA fuel 32 {
        if zv_cabn[i] == 0 || zv_cabn[i] > 1024 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// parse_attestation of the proof's n bytes: tag 18 (optional), [protected
// {1: -35}, {}, payload, sig(96)].
@pre(n <= ZV_MAX_DOC) fn zv_parse(n: u64) -> u64 {
    cb_p = 0;
    cb_e = n;
    if n > 0 && (zv_doc[0] >> 5) == 6 {
        if cb_head() == 0 || cb_val != 18 {
            return 0;
        }
    }
    if cb_head() == 0 || cb_major != 4 || cb_indef == 1 || cb_val != 4 {
        return 0;
    }
    if cb_str(2) == 0 {
        return 0;
    }
    let prot = cb_sp;
    let protn = cb_sn;
    // unprotected: empty map (definite 0 or indefinite with break)
    if cb_head() == 0 || cb_major != 5 {
        return 0;
    }
    if cb_indef == 1 {
        if cb_brk() == 0 {
            return 0;
        }
    } else if cb_val != 0 {
        return 0;
    }
    if cb_str(2) == 0 {
        return 0;
    }
    let pay = cb_sp;
    let payn = cb_sn;
    if cb_str(2) == 0 {
        return 0;
    }
    zv_sig = cb_sp;
    let sn = cb_sn;
    if cb_p != cb_e {
        return 0;
    }
    // protected header {1: -35}
    let sp = cb_p;
    let se = cb_e;
    if protn > ZV_MAX_DOC - prot {
        return 0;
    }
    cb_p = prot;
    cb_e = zv_lim(prot + protn);
    if cb_head() == 0 || cb_major != 5 || cb_indef == 1 || cb_val != 1 {
        return 0;
    }
    if cb_head() == 0 || cb_major != 0 || cb_val != 1 {
        return 0;
    }
    if cb_head() == 0 || cb_major != 1 || cb_val != 34 {
        return 0;
    }
    if cb_p != cb_e {
        return 0;
    }
    cb_p = sp;
    cb_e = se;
    if payn == 0 || payn > ZV_MAX_PAYLOAD || sn != 96 {
        return 0;
    }
    if protn > ZV_MAX_PROT {
        return 0;                       // never: three heads of at most 9 bytes
    }
    zv_prot = prot;
    zv_prot_n = protn;
    zv_pay = pay;
    zv_pay_n = payn;
    return zv_parse_payload();
}

// ---- DER (x509-cert profile) -------------------------------------------------

@range(ZV_MAX_DOC) var dr_p: u64;
@range(ZV_MAX_DOC) var dr_e: u64;
@range(ZV_MAX_DOC) var dr_cp: u64;     // content of the last element
@range(ZV_MAX_DOC) var dr_cn: u64;
var dr_tag: u64;

// Next element at dr_p (single-byte tag, minimal definite length): sets
// dr_tag, dr_cp, dr_cn and advances dr_p past it; 0 on error.
@total fn dr_next() -> u64 {
    let q = dr_p;
    let e = dr_e;
    if q > e {                          // dr_p + 2 > dr_e
        return 0;
    }
    if 2 > e - q {
        return 0;
    }
    dr_tag = zv_db(q);
    if (dr_tag & 31) == 31 {
        return 0;
    }
    let l = zv_db(q + 1);
    let p = q + 2;
    let n = 0;
    if l < 128 {
        n = l;
    } else {
        let nb = l & 127;
        if nb == 0 || nb > 2 {
            return 0;
        }
        if p > e || nb > e - p {        // p + nb > dr_e
            return 0;
        }
        n = zv_be(p, nb);
        if zv_db(p) == 0 {
            return 0;
        }
        if nb == 1 && n < 128 {
            return 0;
        }
        p = p + nb;
    }
    if p > e || n > e - p {
        return 0;
    }
    dr_cp = zv_lim(p);
    dr_cn = zv_lim(n);
    dr_p = zv_lim(p + n);
    return 1;
}

@total fn dr_expect(tag: u64) -> u64 {
    if dr_next() == 0 || dr_tag != tag {
        return 0;
    }
    return 1;
}

// The end of the last element's content (dr_cp + dr_cn, inside dr_e).
@total fn dr_cend() -> u64 {
    let e = dr_cp + dr_cn;
    if e > ZV_MAX_DOC {
        return ZV_MAX_DOC;              // never: dr_next keeps it below dr_e
    }
    return e;
}

// Into the last element's content: dr_p, dr_e = its start, its end; returns
// the end.
@total fn dr_in() -> u64 {
    let e = dr_cend();
    dr_p = dr_cp;
    dr_e = e;
    return e;
}

// Minimal positive INTEGER content (UintRef): sets dr_cp/dr_cn to the
// magnitude without the sign byte; 0 if negative or non-minimal.
@total fn dr_uint() -> u64 {
    if dr_expect(2) == 0 || dr_cn == 0 {
        return 0;
    }
    let c = dr_cp;
    if zv_db(c) >= 0x80 {
        return 0;
    }
    if zv_db(c) == 0 {
        if dr_cn == 1 {
            return 1;
        }
        if zv_db(c + 1) < 0x80 {
            return 0;
        }
        if c >= ZV_MAX_DOC {
            return 0;                   // never: the content lies inside dr_e
        }
        dr_cp = c + 1;
        dr_cn = dr_cn - 1;
    }
    return 1;
}

// Two decimal digits at o (1000 when either is not a digit).
@total fn zv_dd(o: u64) -> u64 {
    let a = zv_db(o);
    let b = zv_db(o + 1);
    if a < 48 || a > 57 || b < 48 || b > 57 {
        return 1000;
    }
    return (a - 48) * 10 + (b - 48);
}

// Unix seconds of a UTCTime / GeneralizedTime content (Z form), or TP_MAX
// (der's DateTime: years from 1970).
@pre(p <= ZV_MAX_DOC && n <= ZV_MAX_DOC) fn zv_time(tag: u64, p: u64, n: u64) -> Timestamp {
    let y = 0;
    let q = p;
    if tag == 0x17 && n == 13 {
        y = zv_dd(q);
        if y > 99 {
            return TP_MAX;
        }
        if y >= 50 { y = y + 1900; } else { y = y + 2000; }
        if zv_db(p + 12) != 0x5a {
            return TP_MAX;
        }
        q = q + 2;
    } else if tag == 0x18 && n == 15 {
        let c = zv_dd(q);
        let yl = zv_dd(q + 2);
        if c > 99 || yl > 99 {
            return TP_MAX;
        }
        y = c * 100 + yl;
        if zv_db(p + 14) != 0x5a {
            return TP_MAX;
        }
        q = q + 4;
    } else {
        return TP_MAX;
    }
    if y < 1970 {
        return TP_MAX;
    }
    let mo = zv_dd(q);
    let d = zv_dd(q + 2);
    let h = zv_dd(q + 4);
    let mi = zv_dd(q + 6);
    let s = zv_dd(q + 8);
    if mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59 {
        return TP_MAX;
    }
    // days from civil (Howard Hinnant); y >= 1970 keeps every step >= 0
    let yy = y;
    if mo <= 2 { yy = yy - 1; }
    let era = yy / 400;
    let yoe = yy % 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = wsub(yoe * 365 + yoe / 4 + doy, yoe / 100);
    if doe > 146096 {
        return TP_MAX;                  // never: day of a 400-year era
    }
    let days = wsub(era * 146097 + doe, 719468);
    if days > 4000000 {
        return TP_MAX;                  // never: four-digit years end before day 2,932,897
    }
    return days * 86400 + h * 3600 + mi * 60 + s;
}

// OID content (o, n) is the constant k: 0 ecdsa-with-SHA384 2a8648ce3d040303,
// 1 id-ecPublicKey 2a8648ce3d0201, 2 secp384r1 2b81040022, 3 basicConstraints
// 551d13, 4 keyUsage 551d0f.
@total fn zv_oid_is(o: u64, n: u64, k: u64) -> u64 {
    if k == 0 {
        return n == 8 && zv_is(o, 8, 0x2a8648ce3d040303, 0);
    }
    if k == 1 {
        return n == 7 && zv_is(o, 7, 0x2a8648ce3d020100, 0);
    }
    if k == 2 {
        return n == 5 && zv_is(o, 5, 0x2b81040022000000, 0);
    }
    if k == 3 {
        return n == 3 && zv_is(o, 3, 0x551d130000000000, 0);
    }
    return n == 3 && zv_is(o, 3, 0x551d0f0000000000, 0);
}

// AlgorithmIdentifier content (the last element's) is exactly OID
// ecdsa-with-SHA384 (no params).
@total fn zv_alg_ok() -> u64 {
    let sp = dr_p;
    let se = dr_e;
    dr_in();
    let ok = dr_expect(6) && zv_oid_is(dr_cp, dr_cn, 0) && dr_p == dr_e;
    dr_p = sp;
    dr_e = se;
    return ok;
}

// check_certificate(der, n, index i, ca = 1 / leaf = 0) at block time now.
@pre(i <= ZV_MAX_CA) fn zv_cert_check(der: u64, n: u64, i: u64, ca: u64, now: u64) -> u64 {
    if der > ZV_MAX_DOC || n > ZV_MAX_DOC - der {
        return 0;
    }
    dr_p = der;
    dr_e = zv_lim(der + n);
    if dr_expect(0x30) == 0 || dr_p != dr_e {
        return 0;
    }
    dr_in();
    // tbsCertificate (raw DER kept for the signature digest)
    let tbs_start = dr_p;
    if dr_expect(0x30) == 0 {
        return 0;
    }
    let tbs_end = dr_p;
    if tbs_end < tbs_start {
        return 0;
    }
    zv_tbs[i] = tbs_start;
    zv_tbsn[i] = tbs_end - tbs_start;
    let tcp = dr_cp;
    let te = dr_cend();
    // signatureAlgorithm (outer) and signatureValue
    if dr_expect(0x30) == 0 || zv_alg_ok() == 0 {
        return 0;
    }
    let oalg = dr_cp;
    let oalgn = dr_cn;
    if dr_expect(0x03) == 0 || dr_cn < 2 || zv_db(dr_cp) != 0 || dr_p != dr_e {
        return 0;
    }
    if dr_cp >= ZV_MAX_DOC {
        return 0;
    }
    zv_sg[i] = zv_lim(dr_cp + 1);
    zv_sgn[i] = dr_cn - 1;
    // inside tbs
    dr_p = tcp;
    dr_e = te;
    // [0] EXPLICIT version v3
    if dr_expect(0xa0) == 0 || dr_cn != 3 || zv_db(dr_cp) != 2 || zv_db(dr_cp + 1) != 1 || zv_db(dr_cp + 2) != 2 {
        return 0;
    }
    // serialNumber
    if dr_expect(2) == 0 || dr_cn == 0 || dr_cn > 21 {
        return 0;
    }
    // signature (inner) == outer
    if dr_expect(0x30) == 0 || zv_alg_ok() == 0 || zv_eqd(dr_cp, dr_cn, oalg, oalgn) == 0 {
        return 0;
    }
    // issuer
    let ip = dr_p;
    if dr_expect(0x30) == 0 {
        return 0;
    }
    let ie = dr_p;
    if ie < ip {
        return 0;
    }
    zv_iss[i] = ip;
    zv_issn[i] = ie - ip;
    // validity
    if dr_expect(0x30) == 0 {
        return 0;
    }
    let vp = dr_p;
    let se = dr_e;
    let ve = dr_in();
    if dr_next() == 0 {
        return 0;
    }
    let nb = zv_time(dr_tag, dr_cp, dr_cn);
    if dr_next() == 0 || dr_p != ve {
        return 0;
    }
    let na = zv_time(dr_tag, dr_cp, dr_cn);
    if nb == TP_MAX || na == TP_MAX || now < nb || now > na {
        return 0;
    }
    dr_p = vp;
    dr_e = se;
    // subject
    let sp = dr_p;
    if dr_expect(0x30) == 0 {
        return 0;
    }
    let sbe = dr_p;
    if sbe < sp {
        return 0;
    }
    zv_sub[i] = sp;
    zv_subn[i] = sbe - sp;
    // subjectPublicKeyInfo
    if dr_expect(0x30) == 0 {
        return 0;
    }
    let kp = dr_p;
    let ke = dr_in();
    if dr_expect(0x30) == 0 {
        return 0;
    }
    let ap = dr_p;
    dr_in();
    if dr_expect(6) == 0 || zv_oid_is(dr_cp, dr_cn, 1) == 0 {
        return 0;
    }
    if dr_expect(6) == 0 || zv_oid_is(dr_cp, dr_cn, 2) == 0 || dr_p != dr_e {
        return 0;
    }
    dr_p = ap;
    dr_e = ke;
    if dr_expect(3) == 0 || dr_cn != 98 || zv_db(dr_cp) != 0 || zv_db(dr_cp + 1) != 4 || dr_p != ke {
        return 0;
    }
    if dr_cp >= ZV_MAX_DOC {
        return 0;
    }
    zv_pk[i] = zv_lim(dr_cp + 1);
    dr_p = kp;
    dr_e = te;
    // optional [1] / [2] unique ids, [3] extensions
    let bc_seen = 0;
    let bc_crit = 0;
    let bc_ca = 0;
    let bc_plc = 0;
    let ku_seen = 0;
    let ku_bits = 0;
    zv_plc[i] = 0;
    let nt = 0;
    // [1], [2], [3]: a fifth element is not DER's TBSCertificate
    while dr_p < te && nt < 4 fuel 4 {
        nt = nt + 1;
        if dr_next() == 0 {
            return 0;
        }
        if dr_tag == 0xa3 {
            let xe = dr_in();
            if dr_expect(0x30) == 0 || dr_p != xe {
                return 0;
            }
            let le = dr_in();
            let nx = 0;
            while dr_p < le && nx < 32 fuel 32 {
                if dr_expect(0x30) == 0 {
                    return 0;
                }
                let ne = dr_p;
                let ee = dr_in();
                if dr_expect(6) == 0 {
                    return 0;
                }
                let op = dr_cp;
                let on = dr_cn;
                let j = 0;
                while j < nx && j < 32 fuel 32 {
                    if zv_eqd(op, on, zv_xo[j], zv_xn[j]) {
                        return 0;
                    }
                    j = j + 1;
                }
                zv_xo[nx] = op;
                zv_xn[nx] = on;
                nx = nx + 1;
                let crit = 0;
                if dr_next() == 0 {
                    return 0;
                }
                if dr_tag == 1 {
                    if dr_cn != 1 || zv_db(dr_cp) != 0xff {
                        return 0;
                    }
                    crit = 1;
                    if dr_next() == 0 {
                        return 0;
                    }
                }
                if dr_tag != 4 || dr_p != ee {
                    return 0;
                }
                let isbc = zv_oid_is(op, on, 3);
                let isku = zv_oid_is(op, on, 4);
                if crit == 1 && isbc == 0 && isku == 0 {
                    return 0;
                }
                if isbc {
                    bc_seen = 1;
                    bc_crit = crit;
                    dr_in();
                    if dr_expect(0x30) == 0 || dr_p != dr_e {
                        return 0;
                    }
                    let be = dr_in();
                    if dr_p < be && zv_db(dr_p) == 1 {
                        dr_next();
                        if dr_cn != 1 || zv_db(dr_cp) != 0xff {
                            return 0;
                        }
                        bc_ca = 1;
                    }
                    if dr_p < be {
                        if dr_uint() == 0 || dr_cn > 1 {
                            return 0;
                        }
                        bc_plc = 1 + zv_db(dr_cp);
                    }
                    if dr_p != be {
                        return 0;
                    }
                }
                if isku {
                    ku_seen = 1;
                    dr_in();
                    if dr_expect(3) == 0 || dr_p != dr_e || dr_cn < 2 || zv_db(dr_cp) > 7 {
                        return 0;
                    }
                    ku_bits = zv_db(dr_cp + 1);
                }
                dr_p = ne;
                dr_e = le;
            }
            if dr_p < le {
                return 0;                       // more than 32 extensions
            }
            dr_p = xe;
            dr_e = te;
        } else if dr_tag != 0x81 && dr_tag != 0x82 && dr_tag != 0xa1 && dr_tag != 0xa2 {
            return 0;
        }
    }
    if dr_p != te {
        return 0;
    }
    if ca == 1 {
        if bc_seen == 0 || bc_crit == 0 || bc_ca == 0 {
            return 0;
        }
        if ku_seen == 0 || (ku_bits & 0x04) == 0 {
            return 0;
        }
        if bc_plc > 256 {
            return 0;                   // never: 1 + one byte
        }
        zv_plc[i] = bc_plc;
    } else {
        if bc_seen == 1 && (bc_ca == 1 || bc_plc != 0) {
            return 0;
        }
        if ku_seen == 0 || (ku_bits & 0x80) == 0 {
            return 0;
        }
    }
    // signature DER shape: SEQ { INTEGER r, INTEGER s }, each 1..48 bytes
    let g = zv_sg[i];
    let gn = zv_sgn[i];
    if gn > ZV_MAX_DOC - g {
        return 0;
    }
    dr_p = g;
    dr_e = zv_lim(g + gn);
    if dr_expect(0x30) == 0 || dr_p != dr_e {
        return 0;
    }
    dr_p = dr_cp;
    if dr_uint() == 0 || dr_cn > 48 {
        return 0;
    }
    if dr_uint() == 0 || dr_cn > 48 || dr_p != dr_e {
        return 0;
    }
    return 1;
}

// The last INTEGER's magnitude (at most 48 bytes) left-padded into d48.
@total @span(d48, 48) fn zv_rs48(d48: u64, c: u64, n: u64) -> u64 {
    if n > 48 || c > ZV_MAX_DOC {
        hd_zero(d48, 48);
        return 0;                       // never: zv_cert_check bounded it
    }
    let pad = 48 - n;
    let j = 0;
    while j < 48 fuel 48 {
        let v = 0;
        if j >= pad {
            v = zv_db(c + (j - pad));
        }
        store8(d48 + j, v);
        j = j + 1;
    }
    return 0;
}

// DER ECDSA signature (sig, n) -> 48-byte r and s (left-padded) into r48 / s48.
@span(r48, 48, s48, 48) fn zv_der_rs(sig: u64, n: u64, r48: u64, s48: u64) -> u64 {
    if sig > ZV_MAX_DOC || n > ZV_MAX_DOC - sig {
        return 0;
    }
    dr_p = sig;
    dr_e = zv_lim(sig + n);
    dr_expect(0x30);
    dr_p = dr_cp;
    dr_uint();
    zv_rs48(r48, dr_cp, dr_cn);
    dr_uint();
    zv_rs48(s48, dr_cp, dr_cn);
    return 0;
}

// p384_verify of digest dg and r48 / s48 under the key (97-byte SEC1) at
// pk; 0 valid.
@span(dg, 48, r48, 48, s48, 48) fn zv_p384(dg: u64, r48: u64, s48: u64, pk: u64) -> u64 {
    if pk > ZV_MAX_DOC - 97 {
        return 2;
    }
    let d = bufaddr(zv_doc);
    return p384_verify(dg, r48, s48, d + pk + 1, d + pk + 49);
}

// CBOR byte-string head for length n at zv_sb[o]; returns the end.
@total @pre(o <= 1024) fn zv_bhead(o: u64, n: u64) -> u64 {
    if n < 24 {
        zv_sb[o] = 0x40 + n;
        return o + 1;
    }
    if n < 256 {
        zv_sb[o] = 0x58;
        zv_sb[o + 1] = n;
        return o + 2;
    }
    zv_sb[o] = 0x59;
    zv_sb[o + 1] = (n >> 8) & 255;
    zv_sb[o + 2] = n & 255;
    return o + 3;
}

// validate_chain + the document signature (verify_parsed); 1 valid.
fn zv_verify_parsed(now: u64) -> u64 {
    // cabundle[0] is the pinned AWS Nitro root (533 bytes; keccak256 compared)
    let r0 = zv_cab[0];
    if zv_cabn[0] != 533 || r0 > ZV_MAX_DOC - 533 {
        return 0;
    }
    let h = zv_c(0);
    keccak256(bufaddr(zv_doc) + r0, 533, h);
    if np_be(h, 8) != 0x311d96fcd5c5e0cc || np_be(h + 8, 8) != 0xf72ef548e2ea7d4c || np_be(h + 16, 8) != 0x0cd53ad7c4cc49e6 || np_be(h + 24, 8) != 0x7471aed41d61f185 {
        return 0;
    }
    let ncab = zv_ncab;
    if ncab > ZV_MAX_CA {
        return 0;                       // never: zv_parse_payload caps it
    }
    let i = 0;
    while i < ncab fuel 32 {
        if zv_cert_check(zv_cab[i], zv_cabn[i], i, 1, now) == 0 {
            return 0;
        }
        i = i + 1;
    }
    if zv_cert_check(zv_cert, zv_cert_n, ncab, 0, now) == 0 {
        return 0;
    }
    let np = ncab + 1;
    let c = 1;
    while c < np fuel 33 {
        if zv_eqd(zv_iss[c], zv_issn[c], zv_sub[c - 1], zv_subn[c - 1]) == 0 {
            return 0;
        }
        c = c + 1;
    }
    let a = 0;
    while a < ncab fuel 32 {
        let pl = zv_plc[a];
        if pl != 0 {
            let below = 0;
            let bi = a + 1;
            while bi < ncab fuel 32 {
                if zv_eqd(zv_sub[bi], zv_subn[bi], zv_iss[bi], zv_issn[bi]) == 0 && below < 64 {
                    below = below + 1;
                }
                bi = bi + 1;
            }
            if below >= pl {            // below > pl - 1
                return 0;
            }
        }
        a = a + 1;
    }
    let dg = zv_c(1);
    let r48 = zv_c(2);
    let s48 = zv_c(3);
    let d = bufaddr(zv_doc);
    c = 1;
    while c < np fuel 33 {
        zv_sha(zv_tbs[c], zv_tbsn[c], dg);
        zv_der_rs(zv_sg[c], zv_sgn[c], r48, s48);
        if zv_p384(dg, r48, s48, zv_pk[c - 1]) != 0 {
            return 0;
        }
        c = c + 1;
    }
    // Sig_structure ["Signature1", protected, h'', payload]
    let b = bufaddr(zv_sb);
    zv_sb[0] = 0x84;
    zv_sb[1] = 0x6a;
    hd_put64be(b + 2, 0x5369676e61747572);  // Signature1
    zv_sb[10] = 0x65;
    zv_sb[11] = 0x31;
    let prn = zv_prot_n;
    let pan = zv_pay_n;
    let p = zv_bhead(12, prn);
    if p > 15 {
        return 0;                       // never: a head takes at most 3 bytes
    }
    zv_cpd(p, zv_prot, prn);
    p = p + prn;
    zv_sb[p] = 0x40;
    p = zv_bhead(p + 1, pan);
    if p > 1027 {
        return 0;                       // never: as above
    }
    zv_cpd(p, zv_pay, pan);
    p = p + pan;
    sha384(b, p, dg);
    let sg = zv_sig;
    if sg > ZV_MAX_DOC - 96 {
        return 0;
    }
    if zv_p384(dg, d + sg, d + sg + 48, zv_pk[ncab]) != 0 {
        return 0;
    }
    return 1;
}

// APPROVED_PCRS at T13 (pcrs.json): PCR0, PCR1, PCR2, 48 bytes each.
@total fn zv_pcr_is(k: u64, w0: u64, w1: u64, w2: u64, w3: u64, w4: u64, w5: u64) -> u64 {
    if k >= 3 || zv_pcrh[k] == 0 || zv_pcrn[k] != 48 {
        return 0;
    }
    let o = zv_pcr[k];
    return zv_is(o, 16, w0, w1) && zv_is(o + 16, 16, w2, w3) && zv_is(o + 32, 16, w4, w5);
}

@total fn zv_pcr_ok() -> u64 {
    if tempo_before(Fork.T13) {
        return 0;
    }
    return zv_pcr_is(0, 0xd64354677406bfda, 0x618e6f694528eec9, 0xe96c967296a40212, 0x49ad0153234f10f9, 0x5861cd13509fbb72, 0x40f7a6d38ce69302)
        && zv_pcr_is(1, 0x0cfa8adbf2c8842a, 0xffa4e9d2bf3cd59b, 0xa3782c538ca5086c, 0x203d2382ed8b9945, 0xf289537c86dcbe52, 0xac85057e8895fdbd)
        && zv_pcr_is(2, 0x7cde50b7d313a691, 0xc03106281a84f6ae, 0x3c7bcdcffc8063bd, 0x1729d5f4969f535c, 0x508553c7102475bc, 0x1f02b97432ab56b9);
}

// The Nitro checks of the call's non-empty proof under the Nitro
// configuration: np_flag, and their gas (verify_with_policy past its
// configuration checks).
fn zv_attest() -> PcStatus {
    np_flag = 0;
    let now = np_now;
    if zv_proofn > ZV_MAX_DOC {
        return PcStatus.Ok;
    }
    let r = np_use(ZV_BASE_GAS);
    if r != PcStatus.Ok {
        return r;
    }
    if zv_parse(zv_docn) == 0 {
        return PcStatus.Ok;
    }
    let ncab = zv_ncab;
    if ncab > ZV_MAX_CA {
        return PcStatus.Ok;                   // never: zv_parse_payload caps it
    }
    r = np_use((ncab + 1) * ZV_SIG_GAS);
    if r != PcStatus.Ok {
        return r;
    }
    if zv_verify_parsed(now) == 0 {
        return PcStatus.Ok;
    }
    zv_nver = wadd(zv_nver, 1);
    if zv_pcr_ok() == 0 {
        return PcStatus.Ok;
    }
    let maxts = TP_MAX;
    if now < 18446744073709000 {
        maxts = now * 1000 + 300000;
    }
    let ud = zv_ud;
    if zv_ts > maxts || zv_ud_n != 32 || ud > ZV_MAX_DOC - 32 {
        return PcStatus.Ok;
    }
    // EIP-712 hashStruct(NitroBatchAttestation)
    let b = bufaddr(zv_sb);
    hd_put64be(b, 0xb6f39555cba9bf38);
    hd_put64be(b + 8, 0x842c669ea0c90bca);
    hd_put64be(b + 16, 0x6aad793881d75a00);
    hd_put64be(b + 24, 0x34e33352fbecb25e);
    np_u64_32(b + 32, np_chain);
    hd_zero(b + 64, 32);
    zv_sb[76] = 0x5a;
    zv_sb[77] = 0x56;
    hd_copy(b + 96, bufaddr(zv_head), ZV_HEADN);
    keccak256(bufaddr(zv_cfgb), 1, b + 96 + ZV_HEADN);
    let cm = zv_c(4);
    keccak256(b, 19 * 32, cm);
    np_flag = hd_eqs(cm, bufaddr(zv_doc) + ud, 32);
    return PcStatus.Ok;
}

// What the host reads of the call: the caller, the ABI head's words 0..14,
// the configuration's length and first byte, and the proof (its length, and
// its bytes when at most ZV_MAX_DOC). Decoding fails only for calls the
// generated module rejects before its host runs.
@span(c20, 20, inp, n) fn zv_args(c20: u64, inp: u64, n: u64) -> u64 {
    zv_cfgn = 0;
    zv_cfgb[0] = 0;
    zv_proofn = 0;
    zv_docn = 0;
    hd_copy(bufaddr(zv_c20b), c20, 20);
    if n < 4 + 17 * 32 {
        return 0;
    }
    hd_copy(bufaddr(zv_head), inp + 4, ZV_HEADN);
    let co = np_arg_boff(inp, n, 15);
    if co == NP_NOFF {
        return 0;
    }
    zv_cfgn = np_dn;
    if np_dn != 0 && co < n {
        zv_cfgb[0] = load8(inp + co);
    }
    let po = np_arg_boff(inp, n, 16);
    if po == NP_NOFF {
        return 0;
    }
    let pn = np_dn;
    zv_proofn = pn;
    if po <= n {
        zv_docn = zv_cpin(inp + po, n - po, pn);
    }
    return 1;
}

// The proof's pn bytes at src (the call input past the proof's offset,
// len bytes) into zv_doc; its length, or 0 when it does not fit.
@span(src, len) fn zv_cpin(src: u64, len: Len, pn: u64) -> u64 {
    if pn > len {
        return 0;
    }
    if pn > ZV_MAX_DOC {
        return 0;
    }
    hd_copy(bufaddr(zv_doc), src, pn);
    return pn;
}

// 0x5a56.. ZoneVerifier: verify's calldata past the cap (a proof longer
// than MAX_DOCUMENT_SIZE) answers false after its input cost, before
// decoding; the rest is the generated module's (pc_lg_zone_verifier.tl,
// from examples/precompiles/zone_verifier.tl).
@span(caller20, 20, inp, n) fn np_zv_abi(caller20: u64, inp: u64, n: u64) -> PcStatus {
    if n > 4 + 17 * 32 + 64 + 32 + ZV_MAX_DOC && np_be(inp, 4) == 0xebb2ddc9 {
        let r = np_use(np_input_cost(n));
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret64(0);
    }
    zv_args(caller20, inp, n);
    return tlg_zone_verifier_abi(caller20, inp, n);
}

// The generated verify's host, after np_abi_ok decoded the call (strict
// from T11, and the verifier is T13+): its inputs, portal_of
// (portal_address(zoneId), the 0x5ad0 prefix and the zone id), the
// configuration and proof flags, and attested, the Nitro checks with their
// gas, run only when verify reads it.
@span(a, 64) fn np_zv_host(a: u64) -> PcStatus {
    let p = bufaddr(tlg_zone_verifier_in_portal_of);
    hd_zero(p, 20);
    store8(p, 0x5a);
    store8(p + 1, 0xd0);
    hd_put64be(p + 12, load64(a + 32));
    let cfgn = zv_cfgn;
    let c0 = zv_cfgb[0];
    let nitro = cfgn == 1 && c0 == 1;
    tlg_zone_verifier_in_config_nitro = nitro;
    tlg_zone_verifier_in_config_no_proof = cfgn == 1 && c0 == 2;
    tlg_zone_verifier_in_proof_empty = zv_proofn == 0;
    tlg_zone_verifier_in_attested = 0;
    if nitro && zv_proofn != 0 && hd_eqs(p, bufaddr(zv_c20b), 20) == 1 {
        let r = zv_attest();
        if r != PcStatus.Ok {
            return r;
        }
        tlg_zone_verifier_in_attested = np_flag;
    }
    return PcStatus.Ok;
}
unitless zv_name.len "a byte length kept u64: tl0c inlines this small helper and binds a constant argument only to a parameter spelled u64 (gen.tl il_pu64), so a unit here would change the code";
