// Share keys and partial signatures of Tempo's bls12381_threshold::vrf
// (MinSig: signatures in G1, keys in G2), the signing side of
// consensus/verify.tl. Build after verify.tl (and codec.tl).
//
//   cws_poly(coef, t)        the DKG public polynomial: t compressed G2
//                            coefficients (96 bytes each) at coef, as
//                            genesis extraData and each DKG outcome carry
//                            them (coefficient 0 is the network identity)
//   cws_share_pk(i, out)     participant i's share key, the polynomial at
//                            x = i + 1 (Horner over G2), 96 bytes into out
//   cws_set_share(sk)        our share's 32-byte big-endian scalar
//   cws_my_pk(out)           sk * G2, to check the share against the
//                            polynomial
//   cws_sign(k, msg, mlen, out)
//                            48-byte partial signature into out over
//                            union_unique(ns || suffix_k, msg) (k as in
//                            cwv_init: 0 notarize, 1 nullify, 2 finalize,
//                            3 seed), deterministic, as commonware's
//                            partial_sign_message
//   cws_vote(out, kind, epoch, view, parent, dig, me)
//                            a signed Vote (vote and seed signatures) in
//                            commonware's encoding into out; its length
//
// Slots 8110..8149 (verify.tl uses 8150..8169 and 8180..8191).

@slots(fe, 6) const CWS_ACC = 8110;
@slots(fe, 6) const CWS_TMP = 8116;
@slots(fe, 4) const CWS_AFF = 8122;
@slots(fe, 2) const CWS_RAW = 8126;
@slots(fe, 1) const CWS_X = 8128;
@slots(fe, 1) const CWS_SK = 8130;
@slots(fe, 3) const CWS_G1 = 8132;
@slots(fe, 3) const CWS_G1B = 8135;
@slots(fe, 2) const CWS_G1A = 8138;
@slots(fe, 1) const CWS_G1R = 8140;

var cws_coef: u64;
var cws_cn: u64;
var cws_t: u64;
var cws_msg: u64;
var cws_have_sk: u64;

// cws_share_pk's Horner loop runs t - 1 <= 64 steps.
const CWS_MAXT = 65;

@span(coef, n) fn cws_poly(coef: u64, n: u64, t: u64) -> u64 {
    if t > CWS_MAXT || n != 96 * t {
        rt_fatal(70);
        return 0;
    }
    cws_coef = coef;
    cws_cn = n;
    cws_t = t;
    return 0;
}

// cws_coef as the n-byte span it is.
@trusted("cws_coef / cws_cn are set only by cws_poly from its @span(coef, n) with n == 96 * t (callers keep it mapped); halts unless n is cws_cn and 96 * cws_t") @span(return, n) fn cws_coef_of(n: u64) -> u64 {
    let t = cws_t;
    if t > CWS_MAXT || n != 96 * t || n != cws_cn || cws_coef == 0 {
        rt_fatal(70);
        return 0;
    }
    return cws_coef;
}

// Big-endian bytes of raw slot s (nb bytes, nb <= 48) into out.
@slots(fe, s)
@span(out, nb) @pre(nb <= 48) fn cws_raw_bytes(s: u64, out: u64, nb: u64) -> u64 {
    let b = 0;
    while b < nb fuel 48 {
        let b1 = b + 1;
        if b1 <= nb {
            mem_st8(out, nb, b, cwx_fp_raw_byte(s, nb - b1) & 255);
        }
        b = b + 1;
    }
    return 0;
}

// Decompress coefficient j (j < cws_t) into affine CWS_AFF; 1 ok.
fn cws_coef_load(j: u64) -> u64 {
    let t = cws_t;
    if t <= CWS_MAXT && j < t {
        // the coefficients: 96 t bytes at cws_coef
        let n = 96 * t;
        let o = 96 * j;
        let o2 = o + 48;
        if o <= n && o2 <= n {
            let c = cws_coef_of(n);
            cwv_load(CWS_RAW, cw_win(c, n, o, 48), 48);
            cwv_load(CWS_RAW + 1, cw_win(c, n, o2, 48), 48);
            if cwx_g2_decompress(CWS_AFF, CWS_RAW) != 1 {
                return 0;
            }
            return 1;
        }
    }
    // can't happen: j < cws_t <= CWS_MAXT at every call
    rt_fatal(70);
    return 0;
}

// Projective G2 point p compressed into 96 bytes at out.
@slots(fe, p)
@span(out, 96) fn cws_g2_out(p: u64, out: u64) -> u64 {
    // ct-declassify: the points it compresses are public keys (ours is the public polynomial at our index)
    let inf = cwx_ct_g2_to_affine(CWS_AFF, p);
    cwx_g2_compress(CWS_RAW, CWS_AFF, inf);
    cws_raw_bytes(CWS_RAW, out, 48);
    cws_raw_bytes(CWS_RAW + 1, out + 48, 48);
    return 0;
}

@span(out, 96) fn cws_share_pk(i: u64, out: u64) -> u64 {
    let t = cws_t;
    if t == 0 {
        return 0;
    }
    // can't happen (the old code trapped: loop fuel, i + 1 overflow)
    if t > CWS_MAXT || i == U64_ALL {
        rt_fatal(70);
        return 0;
    }
    cwx_fp_zero_raw(CWS_X);
    fe[CWS_X * NL] = i + 1;
    let t1 = t - 1;
    if cws_coef_load(t1) == 0 {
        return 0;
    }
    cwx_ct_g2_from_affine(CWS_ACC, CWS_AFF);
    let b = 0;
    while b < t1 fuel 64 {
        let b1 = b + 1;
        if b1 <= t1 {
            let j = t1 - b1;
            cwx_ct_g2_mul(CWS_ACC, CWS_ACC, CWS_X);
            if cws_coef_load(j) == 0 {
                return 0;
            }
            cwx_ct_g2_from_affine(CWS_TMP, CWS_AFF);
            cwx_ct_g2_add(CWS_TMP, CWS_ACC, CWS_TMP);
            cwx_ct_g2_copy(CWS_ACC, CWS_TMP);
        }
        b = b + 1;
    }
    cws_g2_out(CWS_ACC, out);
    return 1;
}

// ct-secret: sk
@span(sk, 32) fn cws_set_share(sk: u64) -> u64 {
    cwv_load(CWS_SK, sk, 32);
    cws_have_sk = 1;
    return 0;
}

// Our share's public key sk * G2 into out (96 bytes).
// ct-public-out: out
@span(out, 96) fn cws_my_pk(out: u64) -> u64 {
    cwx_ct_g2_from_affine(CWS_TMP, S_G2GEN);
    cwx_ct_g2_mul(CWS_ACC, CWS_TMP, CWS_SK);
    cws_g2_out(CWS_ACC, out);
    return 0;
}

// ct-public-out: out
@span(msg, mlen, out, 48) fn cws_sign(k: u64, msg: u64, mlen: u64, out: u64) -> u64 {
    if cws_have_sk == 0 {
        return 0;
    }
    // can't happen: k is a vote kind (0..2) or 3
    if k > 3 {
        rt_fatal(70);
        return 0;
    }
    cwv_hash(k, msg, mlen);
    cwx_ct_g1_from_affine(CWS_G1, H_T + 32);
    cwx_ct_g1_mul(CWS_G1B, CWS_G1, CWS_SK);
    // ct-declassify: the partial signature's affine point and infinity flag: the vote publishes them
    let inf = cwx_ct_g1_to_affine(CWS_G1A, CWS_G1B);
    cwx_g1_compress(CWS_G1R, CWS_G1A, inf);
    cws_raw_bytes(CWS_G1R, out, 48);
    return 1;
}

// The 256-byte scratch of cws_vote: messages at 0 and 64 (64 bytes each),
// signatures at 128 and 176.
@trusted("cws_msg is 0 or the 256-byte mapping made here (its only assignment)") @span(return, 256) fn cws_m() -> u64 {
    if cws_msg == 0 {
        cws_msg = mem_alloc8(256);
    }
    return cws_msg;
}

@span(out, CW_VMAX, dig, 32)
fn cws_vote(out: u64, kind: VoteKind, epoch: Epoch, view: View, parent: View, dig: u64, me: u64) -> u64 {
    let m = cws_m();
    let vs = m + 128;
    let ss = m + 176;
    let mlen = 0;
    if kind == VoteKind.Nullify {
        mlen = cw_encode_round(m, 64, 0, epoch, view);
    } else {
        mlen = cw_encode_proposal(m, 64, 0, epoch, view, parent, dig);
    }
    // both encodings fit their 64 bytes (cw_encode_* halt otherwise)
    if mlen > 64 {
        rt_fatal(70);
        return 0;
    }
    if cws_sign(kind, m, mlen, vs) == 0 {
        return 0;
    }
    let rm = m + 64;
    let rl = cw_encode_round(rm, 64, 0, epoch, view);
    if rl > 64 {
        rt_fatal(70);
        return 0;
    }
    cws_sign(3, rm, rl, ss);
    return cw_encode_vote(out, kind, epoch, view, parent, dig, me, vs, ss);
}

@deterministic;
