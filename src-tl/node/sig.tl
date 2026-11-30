// TempoSignature, AccountSignature and PrimitiveSignature bytes as
// tempoxyz/tempo crates/primitives/src/transaction/tt_signature.rs and
// configurable_account/mod.rs decode them. sig_check is the codec's FieldKind.Sig
// hook; sig_parse leaves the typed fields of the last top-level parse in the
// sg_* globals and sig_encode writes them back.

enum SigMode {
    Tempo,   // TempoSignature: primitive, keychain or configurable
    Account, // AccountSignature: primitive or configurable, no keychain
    Prim,    // PrimitiveSignature
}

@deterministic;

const SIGM_PRIM = 2;     // PrimitiveSignature

enum SigType {
    Secp,      // 65 bytes r || s || v, no type byte
    P256,      // 0x01 r s x y pre_hash (129 bytes)
    WebAuthn,  // 0x02 webauthn_data r s x y (128..=2048 after the type)
    Keychain,  // 0x03 user_address inner (V1)
    Keychain2, // 0x04 user_address inner (V2)
    Config,    // 0x05 rlp(ConfigurableAccountSignature)
}

const SIG_E_EMPTY = 20;
const SIG_E_SHORT = 21;
const SIG_E_PARITY = 22;
const SIG_E_P256LEN = 23;
const SIG_E_WALEN = 24;
const SIG_E_TYPE = 25;
const SIG_E_KCSHORT = 26;
const SIG_E_KCNEST = 27;   // keychain inside a keychain or a key authorization
const SIG_E_KCV1CA = 28;   // configurable account inside a V1 keychain
const SIG_E_CA = 29;       // configurable account signature failed to decode or validate

const MAX_WEBAUTHN = 2048;

// Typed fields of a primitive signature (the inner one for a keychain).
var sg_type: SigType; // of the whole signature
var sg_prim: SigType; // SigType.Secp, SigType.P256, SigType.WebAuthn or SigType.Config for the approval
var sg_r: u64;        // address of r (32 bytes)
var sg_s: u64;        // address of s (32 bytes)
var sg_v: u64;        // secp256k1: the raw v byte
var sg_par: u64;      // secp256k1: y parity from v
var sg_x: u64;        // P256/WebAuthn: public key x, y
var sg_y: u64;
var sg_pre: u64;      // P256: pre_hash byte (nonzero = true)
var sg_wa: u64;       // WebAuthn data span
var sg_wa_len: Len;
var sg_user: u64;     // keychain: user_address
var sg_ca: u64;       // configurable: pool slot of the decoded struct
var sg_off: u64;      // the whole signature span
var sg_len: Len;
var sg_depth: u64;

// alloy normalize_v: parity 0/1, or 2 when v is not a primitive signature's
// accepted v. Legacy transaction envelopes have a different acceptance set.
@total fn sig_normalize_v(v: u64) -> u64 {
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

@total fn sig_secp(a: u64) -> u64 {
    let v = load8(a + 64);
    sg_prim = SigType.Secp;
    sg_r = a;
    sg_s = a + 32;
    sg_v = v;
    let par = sig_normalize_v(v);
    if par > 1 {
        return SIG_E_PARITY;
    }
    sg_par = par;
    return 0;
}

// PrimitiveSignature::from_bytes
@total @span(a, n) fn sig_prim(a: u64, n: u64) -> u64 {
    if n == 0 {
        return SIG_E_EMPTY;
    }
    if n == 65 {
        return sig_secp(a);
    }
    if n < 2 {
        return SIG_E_SHORT;
    }
    let t = SigType(load8(a));
    if t == SigType.P256 {
        if n != 130 {
            return SIG_E_P256LEN;
        }
        sg_prim = SigType.P256;
        sg_r = a + 1;
        sg_s = a + 33;
        sg_x = a + 65;
        sg_y = a + 97;
        sg_pre = load8(a + 129);
        return 0;
    }
    if t == SigType.WebAuthn {
        let m = n - 1;
        if m < 128 || m > MAX_WEBAUTHN {
            return SIG_E_WALEN;
        }
        sg_prim = SigType.WebAuthn;
        sg_wa = a + 1;
        sg_wa_len = m - 128;
        let q = a + 1 + m - 128;
        sg_r = q;
        sg_s = q + 32;
        sg_x = q + 64;
        sg_y = q + 96;
        return 0;
    }
    return SIG_E_TYPE;
}

// type_identifier: the first byte unless the input is 65 bytes or shorter than 2.
@total @span(a, n) fn sig_type_id(a: u64, n: u64) -> u64 {
    if n == 65 || n < 2 {
        return 256;
    }
    return load8(a);
}

// ConfigurableAccountSignature::decode (decode_exact) and validate_shape.
@total @rec(DEC_DEP) @span(a, n) fn sig_config(dep: u64, a: u64, n: u64) -> u64 {
    if dep == 0 {
        return SIG_E_CA;                // never: no signature nests DEC_DEP deep
    }
    let c = pool_alloc(1);
    let save_err = codec_err;
    let save_at = codec_err_at;
    let e = dec_field(dep - 1, FieldKind.Struct, S_CA_SIG, c, a, n);
    codec_err = save_err;
    codec_err_at = save_at;
    if e != 0 || rd_end != a + n {
        return SIG_E_CA;
    }
    e = ca_validate(c);
    sg_prim = SigType.Config;
    sg_ca = c;
    return e;
}

@total @span(a, 20) @pre(n <= 20) fn is_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

var ca_top: [u64; 8];

// ConfigurableAccountConfig::validate_inner(Some(account)) and the signature
// shape checks. TODO(node/tx): validate_for_account's derived-address checks
// for version 0 beyond AccountIsOwner, if any.
@total fn ca_validate(c: u64) -> u64 {
    let acct = pool_span(fld(c, 0), 20);
    if is_zero(acct, 20) == 1 {
        return SIG_E_CA;
    }
    let cfg = fld(c, 1);
    let version = pool_v(fld(cfg, 1));
    let threshold = pool_v(fld(cfg, 2));
    let owners = fld(cfg, 3);
    let no = pool_l(owners);
    if no == 0 || no > 48 || threshold == 0 {
        return SIG_E_CA;
    }
    let ob = pool_v(owners);
    let k = 0;
    while k < no fuel 64 {
        let oa = pool_span(fld(wadd(ob, k), 0), 20);
        if is_zero(oa, 20) == 1 {
            return SIG_E_CA;
        }
        if version == 0 && mem_eq(oa, acct, 20) == 1 {
            return SIG_E_CA;
        }
        k = k + 1;
    }
    let total = 0;
    let i = 0;
    while i < 8 fuel 8 {
        ca_top[i] = 0;
        i = i + 1;
    }
    k = 0;
    while k < no fuel 64 {
        let o = wadd(ob, k);
        let w = pool_v(fld(o, 1));
        if w == 0 {
            return SIG_E_CA;
        }
        if k > 0 && mem_cmp(pool_span(fld(wadd(ob, k - 1), 0), 20), pool_span(fld(o, 0), 20), 20) != 0 {
            return SIG_E_CA;   // duplicate or not ascending
        }
        total = wadd(total, w);
        // keep the 8 largest weights (ca_top ascending)
        if w > ca_top[0] {
            ca_top[0] = w;
            let j = 0;
            while j < 7 && ca_top[j] > ca_top[j + 1] fuel 8 {
                let t = ca_top[j];
                ca_top[j] = ca_top[j + 1];
                ca_top[j + 1] = t;
                j = j + 1;
            }
        }
        k = k + 1;
    }
    if total > 255 {
        return SIG_E_CA;
    }
    let reach = 0;
    i = 0;
    while i < 8 fuel 8 {
        reach = wadd(reach, ca_top[i]);
        i = i + 1;
    }
    if threshold > reach {
        return SIG_E_CA;
    }
    let sigs = fld(c, 2);
    let ns = pool_l(sigs);
    if ns == 0 || ns > 8 {
        return SIG_E_CA;
    }
    return 0;
}

// AccountSignature::from_bytes
@total @rec(DEC_DEP) @span(a, n) fn sig_account(dep: u64, a: u64, n: u64) -> u64 {
    if dep == 0 {
        return SIG_E_CA;                // never: no signature nests DEC_DEP deep
    }
    let t = sig_type_id(a, n);
    if t == SigType.Keychain || t == SigType.Keychain2 {
        return SIG_E_KCNEST;
    }
    if t == SigType.Config && n > 0 {        // (a type byte means n >= 2)
        return sig_config(dep - 1, a + 1, n - 1);
    }
    return sig_prim(a, n);
}

// TempoSignature::from_bytes
@total @rec(DEC_DEP) @span(a, n) fn sig_tempo(dep: u64, a: u64, n: u64) -> u64 {
    if dep == 0 {
        return SIG_E_CA;                // never: no signature nests DEC_DEP deep
    }
    if n == 0 {
        return SIG_E_EMPTY;
    }
    let t = sig_type_id(a, n);
    if t == SigType.Keychain || t == SigType.Keychain2 {
        if n < 21 {                     // n - 1 < 20
            return SIG_E_KCSHORT;
        }
        let e = sig_account(dep - 1, a + 21, n - 21);
        if e != 0 {
            return e;
        }
        if t == SigType.Keychain && sg_prim == SigType.Config {
            return SIG_E_KCV1CA;
        }
        sg_user = a + 1;
        return 0;
    }
    return sig_account(dep - 1, a, n);
}

// Parses signature bytes [a, a + n) in mode (a SigMode); on success sg_* hold it.
@total @rec(DEC_DEP) @span(a, n) fn sig_parse(dep: u64, a: u64, n: u64, mode: u64) -> u64 {
    if dep == 0 {
        return SIG_E_CA;                // never: no signature nests DEC_DEP deep
    }
    sg_off = a;
    sg_len = n;
    sg_user = 0;
    let e = 0;
    if mode == SigMode.Tempo {
        e = sig_tempo(dep - 1, a, n);
    } else if mode == SigMode.Account {
        e = sig_account(dep - 1, a, n);
    } else {
        e = sig_prim(a, n);
    }
    if e != 0 {
        return e;
    }
    sg_type = sg_prim;
    if sg_user != 0 && n > 0 {          // (a keychain has n >= 21)
        sg_type = SigType(load8(a));
    }
    return 0;
}

// Codec hook (FieldKind.Sig): nested configurable signatures re-enter sig_parse, so
// the globals are saved around it.
var sgs: [u64; 18];
@halts("unreviewed") @rec(DEC_DEP) @span(a, n) fn sig_check(dep: u64, a: u64, n: u64, mode: u64) -> u64 {
    let d0 = sg_depth;
    if d0 > 2 {
        return SIG_E_CA;
    }
    if dep == 0 {
        return fail(RLP_E_CUSTOM, a);   // never: no signature nests DEC_DEP deep
    }
    sgs[0] = sg_type; sgs[1] = sg_prim; sgs[2] = sg_r; sgs[3] = sg_s;
    sgs[4] = sg_v; sgs[5] = sg_par; sgs[6] = sg_x; sgs[7] = sg_y;
    sgs[8] = sg_pre; sgs[9] = sg_wa; sgs[10] = sg_wa_len; sgs[11] = sg_user;
    sgs[12] = sg_ca; sgs[13] = sg_off; sgs[14] = sg_len;
    let t0 = sgs[0]; let t1 = sgs[1]; let t2 = sgs[2]; let t3 = sgs[3];
    let t4 = sgs[4]; let t5 = sgs[5]; let t6 = sgs[6]; let t7 = sgs[7];
    let t8 = sgs[8]; let t9 = sgs[9]; let t10 = sgs[10]; let t11 = sgs[11];
    let t12 = sgs[12]; let t13 = sgs[13]; let t14 = sgs[14];
    sg_depth = d0 + 1;
    let e = sig_parse(dep - 1, a, n, mode);
    sg_depth = d0;                      // nested calls put it back to d0 + 1
    sg_type = SigType(t0); sg_prim = SigType(t1); sg_r = t2; sg_s = t3; sg_v = t4; sg_par = t5;
    sg_x = t6; sg_y = t7; sg_pre = t8; sg_wa = t9; sg_wa_len = t10; sg_user = t11;
    sg_ca = t12; sg_off = t13; sg_len = t14;
    if e != 0 {
        return fail(RLP_E_CUSTOM, a);
    }
    return 0;
}

// The k bytes at field address f of the last sig_parse, as a slice of its
// input span (a, n): every sg_* address lies inside it (mem_sl halts if not).
@total @span(a, n, return, k) fn sig_fld(a: u64, n: u64, f: u64, k: u64) -> u64 {
    return mem_sl(a, n, wsub(f, a), k);
}

// Writes the parsed approval as tt_signature.rs encode_bytes_into does
// (secp256k1 v as 27 + parity, pre_hash as 0/1). (a, n) is the span the
// last sig_parse read.
@total @span(a, n) fn sig_enc_prim(a: u64, n: u64) -> u64 {
    if sg_prim == SigType.Secp {
        enc_copy(sig_fld(a, n, sg_r, 32), 32);
        enc_copy(sig_fld(a, n, sg_s, 32), 32);
        if sg_par != 0 {
            return enc_byte(28);
        }
        return enc_byte(27);
    }
    if sg_prim == SigType.P256 {
        enc_byte(SigType.P256);
        enc_copy(sig_fld(a, n, sg_r, 32), 32);
        enc_copy(sig_fld(a, n, sg_s, 32), 32);
        enc_copy(sig_fld(a, n, sg_x, 32), 32);
        enc_copy(sig_fld(a, n, sg_y, 32), 32);
        if sg_pre != 0 {
            return enc_byte(1);
        }
        return enc_byte(0);
    }
    if sg_prim == SigType.WebAuthn {
        let w = sg_wa_len;
        enc_byte(SigType.WebAuthn);
        enc_copy(sig_fld(a, n, sg_wa, w), w);
        enc_copy(sig_fld(a, n, sg_r, 32), 32);
        enc_copy(sig_fld(a, n, sg_s, 32), 32);
        enc_copy(sig_fld(a, n, sg_x, 32), 32);
        return enc_copy(sig_fld(a, n, sg_y, 32), 32);
    }
    enc_byte(SigType.Config);
    return enc_field(DEC_DEP, sg_ca);
}

// Appends the signature bytes (no RLP header) of the last sig_parse, which
// read the span (a, n).
@total @span(a, n) fn sig_encode(a: u64, n: u64) -> u64 {
    if sg_user != 0 {
        enc_byte(sg_type);
        enc_copy(sig_fld(a, n, sg_user, 20), 20);
    }
    return sig_enc_prim(a, n);
}

unitless sg_off "the address where the parsed signature's bytes start (a pointer), not an offset";
