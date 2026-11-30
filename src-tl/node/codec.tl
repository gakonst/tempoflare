// Schema-driven typed RLP codec (node glue). A schema is a row of fields
// (kind, arg); decoding a list against a schema fills the field pool with
// typed values (u64 values, spans of fixed bytes and integers, nested
// structs and lists), and encoding walks the pool back to bytes. Nothing is
// copied through raw: every header is recomputed from the decoded fields, so
// decode then encode reproduces the input only if it was canonical and the
// schema matches Tempo's types exactly.

enum FieldKind {
    U64 = 1,   // canonical integer <= 8 bytes (value in pv)
    Uint,      // canonical integer <= arg bytes (span)
    Fix,       // string of exactly arg bytes (span)
    Bytes,     // any string (span)
    OptFix,    // 0x80 (none: pv = 0) or exactly arg bytes (pv = 1)
    Struct,    // list decoded with schema arg
    ListOf,    // list whose items all have schema arg's first field
    OptStruct, // 0x80 (none) or FieldKind.Struct
    MaybeList, // present only if the next byte starts a list (>= 0xc0)
    Tree,      // any item, validated and re-encoded generically
    Bool,      // 0x80 or 0x01
    Tx,        // a transaction in a block: legacy list or typed string
    TOpt,      // alloy trailing(canonical) option: 0x80 = None only when
               // more payload follows; else the first field of schema arg
               // (pv = its slot). Trailing Nones are omitted.
    NzU64,     // canonical nonzero u64 (NonZeroU64); arg != 0: must equal arg
    Enum,      // canonical integer <= arg (u8 enums such as SignatureType)
    Sig,       // signature bytes checked by sig_check(dep, off, len, arg) (sig.tl)
    TxL,       // a block's transaction kept as its bytes (dec_lazy; po, pl its item): dec_txl decodes it
    TxB,       // the slot after a FieldKind.Tx slot's struct (dec_tx): its EIP-2718 bytes as they came (po, pl; dec_tx_raw)
}

@deterministic;

                      // more payload follows; else the first field of schema arg
                      // (pv = its slot). Trailing Nones are omitted.
const K_TXB = 18;     // the slot after a FieldKind.Tx slot's struct (dec_tx): its EIP-2718 bytes as they came (po, pl; dec_tx_raw)

const MAX_SCH = 64;
const MAX_SE = 512;
var sch_start: [u64; MAX_SCH];
var sch_n: [u64; MAX_SCH];   // fields
var sch_min: [u64; MAX_SCH]; // required fields; the rest are trailing options
var n_sch: u64;
var se_kind: [u64; MAX_SE];
var se_arg: [u64; MAX_SE];
var n_se: u64;

// Field pool: kind, value (or first child), span offset, span length (or
// child count), present flag.
const POOL = 4194304;        // IMP_MAX_TX (65,536) transactions at ~40 slots each, beside a block already decoded (the RPC store decodes each committed block after it)
var pk: [u64; POOL];
var pv: [u64; POOL];
var po: [u64; POOL];
var pl: [u64; POOL];
var pp: [u64; POOL];
var pn: u64;
// 1: dec_listof keeps each FieldKind.Tx item as its bytes (FieldKind.TxL), decoded when
// read (dec_txl): TL_PARX workers run ~1/12 of a block's transactions
// (exec/par_ahead.tl pax_dec).
var dec_lazy: u64;
// dec_lazy 2 (TL_PARX phase 2, which reads only its own transactions):
// dec_listof walks no FieldKind.Tx item; it takes dec_lz_n items, each a FieldKind.TxL of
// no bytes until dec_txl_at gives it the span phase 1 found (offset from
// the list's payload, dec_lz_p up to dec_lz_e, which every lazy decode
// sets).
var dec_lz_n: u64;
var dec_lz_p: u64;
var dec_lz_e: u64;

// Depth budgets of the decode cycle (dec_field, dec_field_strict, dec_struct,
// dec_listof, tempo.tl's dec_tx and sig.tl's sig_check chain, @rec) and of
// tree_check. Callers outside the cycle pass DEC_DEP; the deepest schema
// path (a block's Tempo tx, its key authorization's call scopes, or a
// configurable signature's primitive signatures) is under 40 calls, so the
// budget never runs out. TREE_DEP is 65 levels (depth > 64 fails).
const DEC_DEP = 64;
const TREE_DEP = 65;
var codec_err: u64;
var codec_err_at: u64;

@total fn sch_new(min: u64) -> u64 {
    let id = n_sch;
    if id >= MAX_SCH {
        return MAX_SCH;                 // never: the schemas are fixed at init
    }
    sch_start[id] = n_se;
    sch_n[id] = 0;
    sch_min[id] = min;
    n_sch = id + 1;
    return id;
}

// Adds a field to the schema created last.
@total fn sch_f(kind: FieldKind, arg: u64) -> u64 {
    let s = n_se;
    if s >= MAX_SE {
        return 0;                       // never: the schemas are fixed at init
    }
    se_kind[s] = kind;
    se_arg[s] = arg;
    n_se = s + 1;
    let h = n_sch;
    if h == 0 {
        return 0;
    }
    if h > MAX_SCH {
        return 0;
    }
    let j = h - 1;
    sch_n[j] = wadd(sch_n[j], 1);
    return 0;
}

// Makes a schema required = all fields (call after its fields).
@total fn sch_all() -> u64 {
    let h = n_sch;
    if h == 0 {
        return 0;
    }
    if h > MAX_SCH {
        return 0;
    }
    let j = h - 1;
    sch_min[j] = sch_n[j];
    return 0;
}

@total fn pool_alloc(n: u64) -> u64 {
    let s = pn;
    if s > POOL {                       // pn + n > POOL
        cap_hit(CapKind.Pool);
        return POOL;
    }
    let room = POOL - s;
    if n > room {
        cap_hit(CapKind.Pool);
        return POOL;
    }
    pn = s + n;
    return s;
}

// Child k of struct slot i (a constant-time read).
// Halts (99) on an index past the pool, in a body short enough to inline
// (tl0c/gen.tl IL_SMALL): a child past the pool halts at its first read.
@halts("unreviewed") @bound(16) fn fld(i: u64, k: u64) -> u64 {
    if i >= POOL { exit(99); }
    return wadd(pv[i], k);
}

// Slot i's value (or first child), span offset, span length (or child
// count) and present flag: an index past the pool halts where pv[i], po[i],
// pl[i] or pp[i] trapped.
@halts("unreviewed") @bound(16) fn pool_v(i: u64) -> u64 {
    if i >= POOL { exit(99); }
    return pv[i];
}
@halts("unreviewed") @bound(16) fn pool_o(i: u64) -> u64 {
    if i >= POOL { exit(99); }
    return po[i];
}
@untrusted @halts("unreviewed") @bound(16) fn pool_l(i: u64) -> u64 {
    if i >= POOL { exit(99); }
    return pl[i];
}
@halts("unreviewed") @bound(16) fn pool_p(i: u64) -> u64 {
    if i >= POOL { exit(99); }
    return pp[i];
}
@halts("unreviewed") @bound(16) fn pool_k(i: u64) -> FieldKind {
    if i >= POOL { exit(99); }
    return FieldKind(pk[i]);
}

// Slot t, a transaction dec_listof kept as its bytes (FieldKind.TxL), decoded in
// place as dec_listof would have (dec_field's FieldKind.Tx over its item): 0 when
// it decodes whole or was decoded already, else 1.
fn dec_txl(t: u64) -> u64 {
    if t >= POOL { exit(99); }
    if pk[t] != FieldKind.TxL {
        return 0;
    }
    let n = pl[t];
    let p = pool_span(t, n);
    let e = dec_field(DEC_DEP, FieldKind.Tx, 0, t, p, n);
    if e != 0 || rd_end != wadd(p, n) {
        return 1;
    }
    return 0;
}

// Slot t of a dec_lazy 2 list: the transaction of n bytes at offset o of
// the list's payload (dec_lz_p), kept as its bytes; 1 when that is not
// inside the payload.
fn dec_txl_at(t: u64, o: u64, n: u64) -> u64 {
    if t >= POOL { exit(99); }
    let m = wsub(dec_lz_e, dec_lz_p);
    if dec_lz_e < dec_lz_p || n < 2 || o > m || n > m - o {
        return 1;
    }
    pk[t] = FieldKind.TxL;
    po[t] = wadd(dec_lz_p, o);   // at most dec_lz_e (checked above)
    pl[t] = n;
    pp[t] = 1;
    pv[t] = dec_txl_tbyte(t);
    return 0;
}

// Slot t's span as dec_txl_at takes it, its offset from the list's
// payload << 24 | its length; 0 when it is not kept as bytes there.
fn dec_txl_off(t: u64) -> u64 {
    if t >= POOL { exit(99); }
    let o = po[t];
    let n = pl[t];
    if pk[t] != FieldKind.TxL || o < dec_lz_p || n >= 16777216 || o - dec_lz_p >= 1099511627776 {
        return 0;
    }
    return ((o - dec_lz_p) << 24) | n;
}

// Slot t, decoded first when it is a legacy transaction kept as its bytes
// (a system transaction is legacy: node/import.tl imp_is_system).
fn dec_txl_leg(t: u64) -> u64 {
    if dec_txl_type(t) == 0 && dec_txl(t) != 0 {
        return t;                // not decoding: never a system transaction
    }
    return t;
}

// Slot t, a transaction dec_listof kept as its bytes (FieldKind.TxL), into the
// encoder as the block carries its 2718 encoding: a typed one's string, a
// legacy list whole. rlp_hdr takes canonical headers only (dec_listof read
// this one's), so these are the bytes tempo.tl enc_tx_2718_2 writes for it
// decoded.
fn enc_txl(t: u64) -> u64 {
    if t >= POOL { exit(99); }
    let n = pl[t];
    let p = pool_span(t, n);
    if rlp_hdr(p, wadd(p, n)) != 0 || rd_list == 1 {
        return enc_copy(p, n);
    }
    let h = wsub(rd_off, p);
    let k = wsub(n, h);
    return enc_copy(mem_sl(p, n, h, k), k);
}

// A receipt's type for slot t's transaction: its type byte, 256 for a
// legacy one (node/import.tl imp_receipt_put).
fn dec_txl_rtype(t: u64) -> u64 {
    let ty = dec_txl_type(t);
    if ty == 0 {
        return 256;
    }
    return ty;
}

// The type byte of slot t's transaction (TxType: a list is legacy, 0): a
// decoded one's, or the one dec_listof kept beside a FieldKind.TxL slot's bytes;
// 256 when they hold no type byte.
fn dec_txl_type(t: u64) -> u64 {
    if t >= POOL { exit(99); }
    if pk[t] != FieldKind.TxL {
        return po[t];
    }
    return pv[t];
}

// 1 when FieldKind.TxL slot t holds a 0x76 transaction whose nonce key (its
// payload's field 6, node/import.tl T_NONCE_KEY) is 32 bytes of 0xff (an
// expiring nonce: import.tl imp_px_ltag's PX_TEXP), read from its bytes
// without decoding it; 0 otherwise, or when they do not parse that far
// (such a transaction fails where it is decoded).
fn dec_txl_texp(t: u64) -> u64 {
    if t >= POOL { exit(99); }
    if pk[t] != FieldKind.TxL || pv[t] != 0x76 {
        return 0;
    }
    let n = pl[t];
    let p = pool_span(t, n);
    let e = wadd(p, n);
    if rlp_hdr(p, e) != 0 || rd_list == 1 || rd_len < 2 {
        return 0;
    }
    if rlp_hdr(wadd(rd_off, 1), e) != 0 || rd_list == 0 {
        return 0;                // past the type byte: the payload list
    }
    let q = rd_off;
    let le = rd_end;
    let i = 0;
    while i < 6 fuel 6 {
        if rlp_hdr(q, le) != 0 {
            return 0;
        }
        q = rd_end;
        i = i + 1;
    }
    if rlp_hdr(q, le) != 0 || rd_list == 1 || rd_len != 32 {
        return 0;
    }
    let o = wsub(rd_off, p);
    if o > n || n - o < 32 {
        return 0;
    }
    let s = mem_sl(p, n, o, 32);
    let k = 0;
    while k < 32 fuel 32 {
        if mem_ld8(s, 32, k) != 255 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// The gas limit of FieldKind.TxL slot t's transaction, read from its bytes without
// decoding it: field 2 of a legacy list, 3 of a 0x01 or 0x76 payload, 4 of
// the others (the field node/import.tl imp_tx_gaslim reads of a decoded
// one). 2^64 - 1 when t is not a pool slot, they do not parse that far or the field is longer
// than 8 bytes (such a transaction fails where it is decoded).
fn dec_txl_gaslim(t: u64) -> u64 {
    let bad = 18446744073709551615;
    if t >= POOL {
        return bad;              // not a pool slot: the gas limit does not fit
    }
    if pk[t] != FieldKind.TxL {
        return bad;
    }
    let ty = pv[t];
    let n = pl[t];
    if n < 2 {
        return bad;
    }
    let p = pool_span(t, n);
    let e = wadd(p, n);
    let fi = 4;
    if ty == 0 {
        fi = 2;
        if rlp_hdr(p, e) != 0 || rd_list == 0 {
            return bad;
        }
    } else {
        if ty == 1 || ty == 0x76 {
            fi = 3;
        }
        if rlp_hdr(p, e) != 0 || rd_list == 1 || rd_len < 2 {
            return bad;
        }
        if rlp_hdr(wadd(rd_off, 1), e) != 0 || rd_list == 0 {
            return bad;              // past the type byte: the payload list
        }
    }
    let q = rd_off;
    let le = rd_end;
    let i = 0;
    while i < fi fuel 4 {
        if rlp_hdr(q, le) != 0 {
            return bad;
        }
        q = rd_end;
        i = i + 1;
    }
    if rlp_hdr(q, le) != 0 || rd_list == 1 || rd_len > 8 {
        return bad;
    }
    let m = rd_len;
    if m == 0 {
        return 0;
    }
    let o = wsub(rd_off, p);
    if o > n || n - o < m {
        return bad;
    }
    let s = mem_sl(p, n, o, m);
    let v = 0;
    let k = 0;
    while k < m fuel 8 {
        v = (v << 8) | mem_ld8(s, m, k);
        k = k + 1;
    }
    return v;
}

// The type byte read from FieldKind.TxL slot t's bytes (an item dec_listof's
// rlp_hdr checked) without decoding it; 256 when they hold no type byte.
fn dec_txl_tbyte(t: u64) -> u64 {
    if t >= POOL { exit(99); }
    let n = pl[t];
    if n < 2 {
        return 256;
    }
    let p = pool_span(t, n);
    let b = mem_ld8(p, n, 0);
    if b >= 0xc0 {
        return 0;
    }
    let o = 1;
    if b >= 0xb8 {
        o = b - 0xb6;            // past the 1 + (b - 0xb7) header bytes
    }
    if b < 0x80 || o >= n {
        return 256;
    }
    return mem_ld8(p, n, o);
}

// The n bytes of slot f's span (n must be pl[f]).
@trusted("dec_field sets po[f] and pl[f] together to bytes inside the [p, lim) it decodes (dec_txl_at inside the list payload dec_listof recorded), which the caller keeps mapped while it reads the pool; f >= POOL or n != pl[f] halts (checked here)") @span(return, n) fn pool_span(f: u64, n: u64) -> u64 {
    if f >= POOL || n != pl[f] { exit(99); }
    return po[f];
}

@total fn fail(e: u64, at: u64) -> u64 {
    if codec_err == 0 {
        codec_err = e;
        codec_err_at = at;
    }
    return e;
}

// Recursively validates the item at p (canonical headers everywhere); dep
// counts down from TREE_DEP.
@halts("unreviewed") @rec(TREE_DEP) fn tree_check(dep: u64, p: u64, lim: u64) -> u64 {
    if dep == 0 {
        return fail(RLP_E_CUSTOM, p);
    }
    let e = rlp_hdr(p, lim);
    if e != 0 {
        return fail(e, p);
    }
    if rd_list == 0 {
        return 0;
    }
    let q = rd_off;
    let end = rd_end;
    let t = 0;
    while t < 67108864 fuel 67108864 {
        if q >= end {
            break;
        }
        e = tree_check(dep - 1, q, end);
        if e != 0 {
            return e;
        }
        q = rd_end;
        t = t + 1;
    }
    if q < end {
        return fail(RLP_E_CAP, q);      // over 2^26 items
    }
    rd_end = end;
    return 0;
}

@halts("unreviewed") @rec(TREE_DEP) @span(p, n) fn tree_enc(dep: u64, p: u64, n: u64) -> u64 {
    if dep == 0 {
        exit(72);                       // never: tree_check bounds the depth
    }
    let e = rlp_hdr(p, p + n);
    let so = rd_off;
    let se = rd_end;
    if e != 0 || so < p || se < p {
        exit(72);                       // never: tree_check validated the item
    }
    let qo = so - p;                    // the payload as offsets [qo, eo) from p
    let eo = se - p;
    if eo > n || qo > eo {
        exit(72);                       // never: rlp_hdr's payload is in [p, p + n)
    }
    if rd_list == 0 {
        return enc_str(p + qo, eo - qo);
    }
    let s = enc_list_begin();
    let t = 0;
    while t < 67108864 fuel 67108864 {
        if qo >= eo {
            break;
        }
        tree_enc(dep - 1, p + qo, eo - qo);
        let r = rd_end;
        if r < p {
            exit(72);                   // never: tree_enc ends inside its span
        }
        qo = r - p;
        t = t + 1;
    }
    enc_list_end(s);
    rd_end = se;
    return 0;
}

// Decodes one field of kind/arg at p into pool slot i; sets rd_end to the
// next position. The field lies in the n bytes at p (the old lim is p + n).
@halts("unreviewed") @rec(DEC_DEP) @span(p, n) fn dec_field(dep: u64, kind: FieldKind, arg: u64, i: u64, p: u64, n: u64) -> u64 {
    if dep == 0 {
        return fail(RLP_E_CUSTOM, p);   // never: no schema nests DEC_DEP deep
    }
    if i >= POOL {
        return fail(RLP_E_CAP, p);      // never: slots come from pool_alloc
    }
    pk[i] = kind;
    pp[i] = 1;
    // Fast paths: the canonical short forms of the common leaves (a single
    // byte below 0x80, or a 0x80..0xb7 header whose payload fits), taken
    // only where the strict path below accepts the same bytes with the same
    // result; anything else (long forms, lists, every error) goes there.
    // Lists go straight to their decoders, as the strict path sends them.
    if kind == FieldKind.Struct {
        return dec_struct(dep - 1, arg, i, p, n);
    }
    if kind == FieldKind.ListOf {
        return dec_listof(dep - 1, arg, i, p, n);
    }
    if kind == FieldKind.Tx {
        return dec_tx(dep - 1, i, p, n);
    }
    if n > 0 {
        let b = load8(p);
        if kind == FieldKind.Fix {
            if arg >= 2 && arg <= 55 && arg < n && b == 0x80 + arg {
                po[i] = p + 1;
                pl[i] = arg;
                rd_end = p + 1 + arg;
                return 0;
            }
        } else if kind == FieldKind.U64 || kind == FieldKind.Uint || kind == FieldKind.Bytes {
            // (0x00 is no integer: zero is 0x80, RLP_E_LEADZERO)
            if b < 0x80 && (b != 0 || kind == FieldKind.Bytes) {
                if kind == FieldKind.U64 {
                    pv[i] = b;
                }
                po[i] = p;
                pl[i] = 1;
                rd_end = p + 1;
                return 0;
            }
            let m = 56;
            if b >= 0x80 {
                m = b - 0x80;
            }
            if m <= 55 && m < n {
                let q = p + 1;
                let ok = 1;
                if m == 1 && n > 1 && load8(p + 1) < 0x80 {
                    ok = 0;      // RLP_E_NONCANON1
                }
                if kind != FieldKind.Bytes {
                    let maxb = arg;
                    if kind == FieldKind.U64 {
                        maxb = 8;
                    }
                    if m > maxb || (m > 0 && n > 1 && load8(p + 1) == 0) {
                        ok = 0;  // RLP_E_TOOBIG, RLP_E_LEADZERO
                    }
                }
                if ok == 1 {
                    if kind == FieldKind.U64 {
                        let v = 0;
                        let k = 0;
                        while k < m && k < 8 && k + 1 < n fuel 8 {
                            v = (v << 8) | load8(p + 1 + k);
                            k = k + 1;
                        }
                        pv[i] = v;
                    }
                    po[i] = q;
                    pl[i] = m;
                    rd_end = q + m;
                    return 0;
                }
            }
        } else if kind == FieldKind.OptFix {
            if b == 0x80 {
                pp[i] = 0;
                po[i] = p + 1;
                pl[i] = 0;
                rd_end = p + 1;
                return 0;
            }
            if arg >= 2 && arg <= 55 && arg < n && b == 0x80 + arg {
                po[i] = p + 1;
                pl[i] = arg;
                rd_end = p + 1 + arg;
                return 0;
            }
        }
    }
    return dec_field_strict(dep - 1, kind, arg, i, p, n);
}

// dec_field without its fast paths: every kind through the strict decoder
// (drivers/node_dec_fast.tl checks the fast paths against it).
@halts("unreviewed") @rec(DEC_DEP) @span(p, n) fn dec_field_strict(dep: u64, kind: FieldKind, arg: u64, i: u64, p: u64, n: u64) -> u64 {
    if dep == 0 {
        return fail(RLP_E_CUSTOM, p);   // never: no schema nests DEC_DEP deep
    }
    if i >= POOL {
        return fail(RLP_E_CAP, p);      // never: slots come from pool_alloc
    }
    let lim = p + n;
    pk[i] = kind;
    pp[i] = 1;
    let e = 0;
    if kind == FieldKind.U64 {
        e = rlp_u64(p, lim);
        pv[i] = rd_val;
    } else if kind == FieldKind.Uint {
        e = rlp_uint(p, lim, arg);
    } else if kind == FieldKind.Fix {
        e = rlp_fixed(p, lim, arg);
    } else if kind == FieldKind.Bytes {
        e = rlp_str(p, lim);
    } else if kind == FieldKind.Bool {
        e = rlp_bool(p, lim);
        pv[i] = rd_val;
    } else if kind == FieldKind.OptFix {
        e = rlp_str(p, lim);
        if e == 0 {
            if rd_len == 0 {
                pp[i] = 0;
            } else if rd_len != arg {
                e = RLP_E_LENGTH;
            }
        }
    } else if kind == FieldKind.Struct {
        return dec_struct(dep - 1, arg, i, p, n);
    } else if kind == FieldKind.OptStruct {
        if n > 0 && load8(p) == 0x80 {
            pp[i] = 0;
            rd_end = p + 1;
            return 0;
        }
        return dec_struct(dep - 1, arg, i, p, n);
    } else if kind == FieldKind.MaybeList {
        if n > 0 && load8(p) >= 0xc0 {
            return dec_struct(dep - 1, arg, i, p, n);
        }
        pp[i] = 0;
        rd_end = p;
        return 0;
    } else if kind == FieldKind.ListOf {
        return dec_listof(dep - 1, arg, i, p, n);
    } else if kind == FieldKind.Tree {
        e = tree_check(TREE_DEP, p, lim);
        po[i] = p;
        let r = rd_end;
        pl[i] = 0;
        if r >= p {
            pl[i] = r - p;
        }
        return e;
    } else if kind == FieldKind.Tx {
        return dec_tx(dep - 1, i, p, n);
    } else if kind == FieldKind.NzU64 {
        e = rlp_u64(p, lim);
        pv[i] = rd_val;
        if e == 0 && (rd_val == 0 || (arg != 0 && rd_val != arg)) {
            e = RLP_E_CUSTOM;
        }
    } else if kind == FieldKind.Enum {
        e = rlp_u64(p, lim);
        pv[i] = rd_val;
        if e == 0 && rd_val > arg {
            e = RLP_E_CUSTOM;
        }
    } else if kind == FieldKind.Sig {
        e = rlp_str(p, lim);
        if e == 0 {
            let so = rd_off;
            let sl = rd_len;
            let se = rd_end;
            if so < p || se < p {
                return fail(RLP_E_CUSTOM, p);   // never: rlp_str's payload is in [p, lim)
            }
            let o = so - p;                     // the payload as offsets [o, eo) from p
            let eo = se - p;
            if eo > n || o > eo {
                return fail(RLP_E_CUSTOM, p);   // never, as above
            }
            e = sig_check(dep - 1, p + o, eo - o, arg);
            rd_off = so;
            rd_len = sl;
            rd_end = se;
        }
    } else if kind == FieldKind.TOpt {
        if n > 1 && load8(p) == 0x80 {
            pp[i] = 0;
            rd_end = p + 1;
            return 0;
        }
        let c = pool_alloc(1);
        if c >= POOL {
            return fail(RLP_E_CAP, p);
        }
        if arg >= MAX_SCH {
            return fail(RLP_E_CUSTOM, p);   // never: schema ids come from sch_new
        }
        let f0 = sch_start[arg];
        if f0 >= MAX_SE {
            return fail(RLP_E_CUSTOM, p);
        }
        e = dec_field(dep - 1, FieldKind(se_kind[f0]), se_arg[f0], c, p, n);
        pk[i] = FieldKind.TOpt;
        pv[i] = c;
        pp[i] = 1;
        return e;
    } else {
        e = RLP_E_CUSTOM;
    }
    if e != 0 {
        return fail(e, p);
    }
    po[i] = rd_off;
    pl[i] = rd_len;
    return 0;
}

// A list against schema sc into pool slot i (children allocated in the pool).
@halts("unreviewed") @rec(DEC_DEP) @span(p, n) fn dec_struct(dep: u64, sc: u64, i: u64, p: u64, n: u64) -> u64 {
    if dep == 0 {
        return fail(RLP_E_CUSTOM, p);   // never: no schema nests DEC_DEP deep
    }
    let e = rlp_list(p, p + n);
    if e != 0 {
        return fail(e, p);
    }
    let end = rd_end;
    let q = rd_off;
    if q < p || end < p {
        return fail(RLP_E_CUSTOM, p);   // never: rlp_list's payload is in [p, p + n)
    }
    let qo = q - p;                     // the payload as offsets [qo, eo) from p
    let eo = end - p;
    if eo > n || qo > eo {
        return fail(RLP_E_CUSTOM, p);   // never, as above
    }
    if sc >= MAX_SCH {
        return fail(RLP_E_CUSTOM, p);   // never: schema ids come from sch_new
    }
    if i >= POOL {
        return fail(RLP_E_CAP, p);      // never: slots come from pool_alloc
    }
    let nf = sch_n[sc];
    if nf > 256 {
        return fail(RLP_E_CUSTOM, p);   // never: no schema has 256 fields
    }
    let c = pool_alloc(nf);
    if c >= POOL {
        return fail(RLP_E_CAP, p);
    }
    pk[i] = FieldKind.Struct;
    pv[i] = c;
    po[i] = sc;
    let base = sch_start[sc];
    if base >= MAX_SE {
        return fail(RLP_E_CUSTOM, p);
    }
    let min = sch_min[sc];
    let k = 0;
    while k < nf fuel 256 {
        if qo == eo && k >= min {
            break;
        }
        let bk = base + k;
        if bk >= MAX_SE {
            return fail(RLP_E_CUSTOM, p);
        }
        let kind = FieldKind(se_kind[bk]);
        let arg = se_arg[bk];
        let s = c + k;
        if s >= POOL {
            return fail(RLP_E_CAP, p);  // never: pool_alloc(nf) reserved c .. c + nf
        }
        // dec_field's FieldKind.Fix fast path, inline (hashes, addresses); eo <= n
        if kind == FieldKind.Fix && arg >= 2 && arg <= 55 && qo < eo && qo < n && arg < eo - qo && load8(p + qo) == 0x80 + arg {
            pk[s] = FieldKind.Fix;
            pp[s] = 1;
            po[s] = p + qo + 1;
            pl[s] = arg;
            qo = qo + 1 + arg;
        } else {
            if qo > eo {
                return fail(RLP_E_CUSTOM, p);   // never: each field ends inside [qo, eo)
            }
            e = dec_field(dep - 1, kind, arg, s, p + qo, eo - qo);
            if e != 0 {
                return e;
            }
            let r = rd_end;
            if r < p {
                return fail(RLP_E_CUSTOM, p);   // never: dec_field ends inside its span
            }
            qo = r - p;
        }
        k = k + 1;
    }
    if qo != eo {
        return fail(RLP_E_LENGTH, wadd(p, qo));
    }
    pl[i] = k;
    rd_end = end;
    return 0;
}

@halts("unreviewed") @rec(DEC_DEP) @span(p, n) fn dec_listof(dep: u64, sc: u64, i: u64, p: u64, n: u64) -> u64 {
    if dep == 0 {
        return fail(RLP_E_CUSTOM, p);   // never: no schema nests DEC_DEP deep
    }
    if i >= POOL {
        return fail(RLP_E_CAP, p);      // never: slots come from pool_alloc
    }
    let e = rlp_list(p, p + n);
    if e != 0 {
        return fail(e, p);
    }
    let end = rd_end;
    let q = rd_off;
    if q < p || end < p {
        return fail(RLP_E_CUSTOM, p);   // never: rlp_list's payload is in [p, p + n)
    }
    let qo = q - p;                     // the payload as offsets [qo, eo) from p
    let eo = end - p;
    if eo > n || qo > eo {
        return fail(RLP_E_CUSTOM, p);   // never, as above
    }
    if sc >= MAX_SCH {
        return fail(RLP_E_CUSTOM, p);   // never: schema ids come from sch_new
    }
    let f0 = sch_start[sc];
    if f0 >= MAX_SE {
        return fail(RLP_E_CUSTOM, p);
    }
    let kind = FieldKind(se_kind[f0]);
    let arg = se_arg[f0];
    if dec_lazy != 0 && kind == FieldKind.Tx {
        dec_lz_p = q;
        dec_lz_e = end;
    }
    if dec_lazy == 2 && kind == FieldKind.Tx {
        // phase 1 walked these bytes: dec_lz_n items, each without its
        // span until dec_txl_at (one read before that does not decode)
        let c2 = pool_alloc(dec_lz_n);
        if c2 >= POOL {
            return fail(RLP_E_CAP, p);
        }
        pk[i] = FieldKind.ListOf;
        pv[i] = c2;
        po[i] = sc;
        pl[i] = dec_lz_n;
        pp[i] = 1;
        let j = 0;
        while j < dec_lz_n && j < POOL fuel POOL {
            let s2 = c2 + j;
            if s2 >= POOL {
                return fail(RLP_E_CAP, p);  // never: pool_alloc reserved c2 .. c2 + dec_lz_n
            }
            pk[s2] = FieldKind.TxL;
            pl[s2] = 0;
            pv[s2] = 256;
            j = j + 1;
        }
        rd_end = end;
        return 0;
    }
    if dec_lazy == 1 && kind == FieldKind.Tx {
        // phase 1 (TL_PARX): each item's header only, in one pass; the
        // pool is a bump allocator, so one slot at a time is contiguous
        let c1 = pn;
        let m = 0;
        while q < end && m < 67108864 fuel 67108864 {
            e = rlp_hdr(q, end);
            if e != 0 {
                return fail(e, q);
            }
            let s1 = pool_alloc(1);
            if s1 >= POOL || s1 != wadd(c1, m) {
                return fail(RLP_E_CAP, p);
            }
            pk[s1] = FieldKind.TxL;
            po[s1] = q;
            pl[s1] = wsub(rd_end, q);
            pp[s1] = 1;
            pv[s1] = dec_txl_tbyte(s1);   // its type, read while its bytes are in cache (dec_txl_type)
            q = rd_end;
            m = m + 1;
        }
        if q < end {
            return fail(RLP_E_CAP, q);  // over 2^26 items
        }
        pk[i] = FieldKind.ListOf;
        pv[i] = c1;
        po[i] = sc;
        pl[i] = m;
        pp[i] = 1;
        rd_end = end;
        return 0;
    }
    // Count the items first so the children are contiguous.
    let cnt = 0;
    while cnt < 67108864 fuel 67108864 {
        if q >= end {
            break;
        }
        e = rlp_hdr(q, end);
        if e != 0 {
            return fail(e, q);
        }
        q = rd_end;
        cnt = cnt + 1;
    }
    if q < end {
        return fail(RLP_E_CAP, q);      // over 2^26 items
    }
    let c = pool_alloc(cnt);
    if c >= POOL {
        return fail(RLP_E_CAP, p);
    }
    pk[i] = FieldKind.ListOf;
    pv[i] = c;
    po[i] = sc;
    pl[i] = cnt;
    pp[i] = 1;
    let k = 0;
    while k < cnt fuel 67108864 {
        let s = c + k;
        if s >= POOL || qo > eo {
            return fail(RLP_E_CAP, p);  // never: pool_alloc(cnt) reserved c .. c + cnt
        }
        e = dec_field(dep - 1, kind, arg, s, p + qo, eo - qo);
        if e != 0 {
            return e;
        }
        let r = rd_end;
        if r < p {
            return fail(RLP_E_CUSTOM, p);   // never: dec_field ends inside its span
        }
        qo = r - p;
        k = k + 1;
    }
    rd_end = end;
    return 0;
}

@halts("unreviewed") @rec(DEC_DEP) fn enc_field(dep: u64, i: u64) -> u64 {
    if dep == 0 || i >= POOL {
        exit(72);                       // never: pool trees nest under DEC_DEP
    }
    let kind = FieldKind(pk[i]);
    if kind == FieldKind.U64 || kind == FieldKind.NzU64 || kind == FieldKind.Enum {
        return enc_u64(pv[i]);
    }
    if kind == FieldKind.TOpt {
        if pp[i] == 0 {
            return enc_byte(0x80);
        }
        return enc_field(dep - 1, pv[i]);
    }
    if kind == FieldKind.Bool {
        return enc_bool(pv[i]);
    }
    if kind == FieldKind.OptFix && pp[i] == 0 {
        return enc_byte(0x80);
    }
    if kind == FieldKind.Uint || kind == FieldKind.Fix || kind == FieldKind.Bytes || kind == FieldKind.Sig || kind == FieldKind.OptFix {
        let ns = pl[i];
        let sa = pool_span(i, ns);
        return enc_str(sa, ns);
    }
    if kind == FieldKind.OptStruct || kind == FieldKind.MaybeList {
        if pp[i] == 0 {
            if kind == FieldKind.OptStruct {
                return enc_byte(0x80);
            }
            return 0;
        }
    }
    if kind == FieldKind.Tree {
        let nt = pl[i];
        let ta = pool_span(i, nt);
        return tree_enc(TREE_DEP, ta, nt);
    }
    if kind == FieldKind.Tx {
        return enc_tx(dep - 1, i);
    }
    // FieldKind.Struct, FieldKind.ListOf and present options: a list of the children.
    let s = enc_list_begin();
    let c = pv[i];
    let nc = pl[i];
    let k = 0;
    while k < nc && k < POOL fuel POOL {
        enc_field(dep - 1, wadd(c, k));
        k = k + 1;
    }
    return enc_list_end(s);
}

// ---- two-pass encoding ----
// enc_field writes each list's payload after a 9-byte reservation and moves
// it down when the list closes (enc_wrap_end), so a nested value moves once
// per enclosing list. enc_field2 writes the same bytes with no move: a first
// pass (enc_len) computes every list's payload length into enc_plen, and a
// second (enc_put) writes each header with its known length, then the
// payload in place. A fault armed (enc_fault, the canaries) changes header
// sizes, so then enc_field2 is enc_field.
var enc_plen: [u64; POOL];

// Encoded size of the RLP string of the n bytes at a (enc_str).
@total @span(a, n) fn str_len(a: u64, n: u64) -> Len {
    if n == 1 && load8(a) < 0x80 {
        return 1;
    }
    return wadd(hdr_size(n), n);
}

// Encoded size of tree_enc's output for the item at p.
@halts("unreviewed") @rec(TREE_DEP) @span(p, n) fn tree_len(dep: u64, p: u64, n: u64) -> Len {
    if dep == 0 {
        exit(72);                       // never: tree_check bounds the depth
    }
    let e = rlp_hdr(p, p + n);
    let so = rd_off;
    let se = rd_end;
    if e != 0 || so < p || se < p {
        exit(72);                       // never: tree_check validated the item
    }
    let qo = so - p;                    // the payload as offsets [qo, eo) from p
    let eo = se - p;
    if eo > n || qo > eo {
        exit(72);                       // never: rlp_hdr's payload is in [p, p + n)
    }
    if rd_list == 0 {
        return str_len(p + qo, eo - qo);
    }
    let s = 0;
    let t = 0;
    while t < 67108864 fuel 67108864 {
        if qo >= eo {
            break;
        }
        s = wadd(s, tree_len(dep - 1, p + qo, eo - qo));
        let r = rd_end;
        if r < p {
            exit(72);                   // never: tree_len ends inside its span
        }
        qo = r - p;
        t = t + 1;
    }
    rd_end = se;
    return wadd(hdr_size(s), s);
}

// Encoded size of slot i (what enc_field writes); a list's payload length
// goes to enc_plen.
@halts("unreviewed") @rec(DEC_DEP) fn enc_len(dep: u64, i: u64) -> Len {
    if dep == 0 || i >= POOL {
        exit(72);                       // never: pool trees nest under DEC_DEP
    }
    let kind = FieldKind(pk[i]);
    if kind == FieldKind.Fix || kind == FieldKind.Uint || kind == FieldKind.Bytes || kind == FieldKind.Sig {
        let n = pl[i];
        if n == 1 && load8(pool_span(i, 1)) < 0x80 {
            return 1;
        }
        if n <= 55 {
            return 1 + n;
        }
        return wadd(1 + be_len(n), n);
    }
    if kind == FieldKind.U64 || kind == FieldKind.NzU64 || kind == FieldKind.Enum {
        let v = pv[i];
        if v < 0x80 {
            return 1;
        }
        return 1 + be_len(v);
    }
    if kind == FieldKind.Bool {
        return 1;
    }
    if kind == FieldKind.OptFix {
        if pp[i] == 0 {
            return 1;
        }
        let no = pl[i];
        let oa = pool_span(i, no);
        return str_len(oa, no);
    }
    if kind == FieldKind.TOpt {
        if pp[i] == 0 {
            return 1;
        }
        return enc_len(dep - 1, pv[i]);
    }
    if kind == FieldKind.OptStruct || kind == FieldKind.MaybeList {
        if pp[i] == 0 {
            if kind == FieldKind.OptStruct {
                return 1;
            }
            return 0;
        }
    }
    if kind == FieldKind.Tree {
        let nt = pl[i];
        let ta = pool_span(i, nt);
        return tree_len(TREE_DEP, ta, nt);
    }
    if kind == FieldKind.Tx {
        return enc_tx_len(dep - 1, i);
    }
    let c = pv[i];
    let nc = pl[i];
    let s = 0;
    let k = 0;
    while k < nc && k < POOL fuel POOL {
        s = wadd(s, enc_len(dep - 1, wadd(c, k)));
        k = k + 1;
    }
    enc_plen[i] = s;
    if s <= 55 {
        return 1 + s;
    }
    return wadd(1 + be_len(s), s);
}

// A header for a payload of len bytes at wp, written straight to the buffer
// (enc_field2 checked the room first, enc_at halts past it; no fault:
// enc_field2 runs none).
@halts("unreviewed") fn enc_put_hdr(base: u64, len: Len) -> u64 {
    if base > 0xc0 {
        exit(72);                       // never: 0x80 or 0xc0
    }
    let w = wp;
    if len <= 55 {
        store8(enc_at(w, 1), base + len);
        wp = wadd(w, 1);
        return 0;
    }
    let nl = be_len(len);
    if nl > 8 {
        exit(72);                       // never: a u64 has 8 bytes
    }
    let m = 1 + nl;
    let d = enc_at(w, m);
    store8(d, base + 55 + nl);
    let j = 1;
    let sh = m - 1;                 // bytes left, big-endian
    while j < m && sh > 0 fuel 9 {
        sh = sh - 1;
        store8(d + j, (len >> (sh * 8)) & 255);
        j = j + 1;
    }
    wp = wadd(w, m);
    return 0;
}

// Writes slot i after enc_len(i): lists as a header of enc_plen bytes, then
// their children in place; leaves as enc_field writes them.
@halts("unreviewed") @rec(DEC_DEP) fn enc_put(dep: u64, i: u64) -> u64 {
    if dep == 0 || i >= POOL {
        exit(72);                       // never: pool trees nest under DEC_DEP
    }
    let kind = FieldKind(pk[i]);
    if kind == FieldKind.Fix || kind == FieldKind.Uint || kind == FieldKind.Bytes || kind == FieldKind.Sig || (kind == FieldKind.OptFix && pp[i] == 1) {
        let n = pl[i];
        let a = pool_span(i, n);
        if n == 1 && load8(a) < 0x80 {
            let w = wp;
            store8(enc_at(w, 1), load8(a));
            wp = wadd(w, 1);
            return 0;
        }
        if n <= 55 {                    // the common short form, one enc_at
            let ws = wp;                // (distinct names: span facts are keyed by name)
            store8(enc_at(ws, 1), 0x80 + n);
            let w1 = wadd(ws, 1);
            enc_mv(enc_at(w1, n), a, n);
            wp = wadd(w1, n);
            return 0;
        }
        if n > ENC_CAP {
            exit(72);                   // never: enc_field2 checked the room
        }
        enc_put_hdr(0x80, n);
        let w = wp;
        enc_mv(enc_at(w, n), a, n);
        wp = wadd(w, n);
        return 0;
    }
    if kind == FieldKind.U64 || kind == FieldKind.NzU64 || kind == FieldKind.Enum {
        let v = pv[i];
        let w = wp;
        if v == 0 {
            store8(enc_at(w, 1), 0x80);
            wp = wadd(w, 1);
            return 0;
        }
        if v < 0x80 {
            store8(enc_at(w, 1), v);
            wp = wadd(w, 1);
            return 0;
        }
        let nb = be_len(v);
        if nb > 8 {
            exit(72);                   // never: a u64 has 8 bytes
        }
        let m = 1 + nb;
        let d = enc_at(w, m);
        store8(d, 0x80 + nb);
        let j = 1;
        let sh = m - 1;                 // bytes left, big-endian
        while j < m && sh > 0 fuel 9 {
            sh = sh - 1;
            store8(d + j, (v >> (sh * 8)) & 255);
            j = j + 1;
        }
        wp = wadd(w, m);
        return 0;
    }
    if kind == FieldKind.Struct || kind == FieldKind.ListOf || ((kind == FieldKind.OptStruct || kind == FieldKind.MaybeList) && pp[i] == 1) {
        enc_put_hdr(0xc0, enc_plen[i]);
        let c = pv[i];
        let nc = pl[i];
        let k = 0;
        while k < nc && k < POOL fuel POOL {
            enc_put(dep - 1, wadd(c, k));
            k = k + 1;
        }
        return 0;
    }
    if kind == FieldKind.Tx {
        return enc_tx_put(dep - 1, i);
    }
    if kind == FieldKind.TOpt && pp[i] == 1 {
        return enc_put(dep - 1, pv[i]);
    }
    return enc_field(DEC_DEP, i);       // (enc_field's own cycle, from the top)
}

// The bytes enc_field(i) writes, written once each.
@total fn enc_field2(i: u64) -> u64 {
    if enc_fault != 0 {
        return enc_field(DEC_DEP, i);
    }
    let w = wp;
    if w > ENC_CAP || enc_len(DEC_DEP, i) > ENC_CAP - w {
        return enc_field(DEC_DEP, i);   // the checked writers mark the buffer full
    }
    return enc_put(DEC_DEP, i);
}

unitless dec_txl_off "a packed span word: the offset from the list payload << 24 | the length, neither one offset nor one length";
