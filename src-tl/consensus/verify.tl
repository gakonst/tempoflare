// BLS verification of commonware simplex votes and certificates (tl0), over
// lane/crypto's MinSig primitives (crypto/bls12381_*.tl, read-only):
// Tempo's bls12381_threshold::vrf scheme signs every vote twice with the
// signer's share, the vote under namespace || suffix and the seed (the
// round) under namespace || "_SEED"; a certificate carries both recovered
// signatures, checked against the network identity (the group key).
//
// Build after the crypto files (rt, sha256, bls12381_consts,
// bls12381_h2c_consts, fp, fpmul, tower, curve, codec, pairing, h2c, fr) and
// consensus/codec.tl. Keys are compressed G2 points (96 bytes), at addresses.
//   cwv_init(ns, nslen)      once: crypto tables and the four namespaces
//   cwv_vote(pk)             the last cw_decode_vote'd vote, both signatures
//   cwv_cert(identity)       the last cw_decode_cert'd certificate
//   cwv_known(m, n)          1 for the bytes of one cwv_cert verified lately
//   cwv_seed(identity, epoch, view, seed)   a 48-byte seed signature alone
// Each returns 1 when both signatures verify. cwv_n counts pairings checks.
// The two signatures of an attestation share the signer's key, so they are
// checked together: e(s1 + r s2, g2) == e(H1 + r H2, pk) with r = b + c
// lambda bound to both signatures (32-bit b, c from sha256 of them; lambda
// = -x^2, phi's eigenvalue on G1), r s2 = b s2 + c phi(s2) in one chain of
// 32 doublings, one two-pairing check instead of two (cwv_n counts it
// once). cwv_both_lt(lt) is the same for the decoded certificate against a
// line table (node/fin.tl).
//   cwv_batch_reset()          an empty batch of certificates
//   cwv_batch_add() -> 1       adds the last cw_decode_cert'd certificate
//                              (0: a signature does not decode or is not
//                              in the subgroup)
//   cwv_batch_check(identity)  1 when every certificate added verifies
// A batch is one two-pairing check over all its certificates: each
// signature gets its own random coefficient a = b + c lambda (b, c 32-bit
// strings of window digits, getrandom, drawn at the check), and
// e(sum a_i s_i, g2) == e(h_eff sum a_i Q_i, identity) with Q_i its
// message's hash before cofactor clearing (clearing is linear, so it is
// done once, exactly); both sums are bucket-method multi-scalar
// multiplications over s, phi(s) and Q, phi(Q) (cwv_msm). Each signature
// is still decoded and subgroup-checked on its own in cwv_batch_add (a
// point of order 3 added to a signature is invisible to the pairings). A
// bad signature passes with probability at most 2^-64; why, and what is
// not batched: docs/ARCHITECTURE.md (catch-up). A failed batch says only
// that some certificate is bad (check them one by one). At most CWV_BMAX
// certificates (cwv_batch_add returns 0 past that). Message hashes are
// cached (cwv_hashq).

@slots(fe, 1) const CWV_SIG = 8100;
const CWV_SEED = 8101;
@slots(fe, 2) const CWV_PK = 8102;

var cwv_ns: u64;
var cwv_nslen: [u64; 4];
var cwv_n: u64;
var cwv_ready: u64;
var cwv_suffix: [u8; 40] = "_NOTARIZE_NULLIFY__FINALIZE_SEED________";

// --- crypto entry points (crypto/bls12381_*.tl: slot and raw-memory code the
// checker cannot follow), one trusted wrapper each; sign.tl uses them too.

@trusted("call into crypto (bls12381)") fn cwx_fp_zero_raw(d: u64) -> u64 {
    return fp_zero_raw(d);
}

@trusted("call into crypto (bls12381)") fn cwx_fp_push_hex(d: u64, h: u64) -> u64 {
    return fp_push_hex(d, h);
}

@trusted("call into crypto (bls12381)") fn cwx_fp_raw_byte(a: u64, j: u64) -> u64 {
    return fp_raw_byte(a, j);
}

@slots(fe, d, s)
@pre(d < BFP_NS4 && s < BFP_NS2)
@total fn cwx_g2_decompress(d: u64, s: u64) -> u64 {
    return g2_decompress(d, s);
}

@trusted("call into crypto (bls12381)") fn cwx_g2_compress(d: u64, a: u64, inf: u64) -> u64 {
    return g2_compress(d, a, inf);
}

@trusted("call into crypto (bls12381)") fn cwx_g1_compress(d: u64, a: u64, inf: u64) -> u64 {
    return g1_compress(d, a, inf);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g2_to_affine(d: u64, p: u64) -> u64 {
    return ct_g2_to_affine(d, p);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g2_from_affine(d: u64, a: u64) -> u64 {
    return ct_g2_from_affine(d, a);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g2_mul(d: u64, p: u64, k: u64) -> u64 {
    return ct_g2_mul(d, p, k);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g2_add(d: u64, p: u64, q: u64) -> u64 {
    return ct_g2_add(d, p, q);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g2_copy(d: u64, s: u64) -> u64 {
    return ct_g2_copy(d, s);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g1_from_affine(d: u64, a: u64) -> u64 {
    return ct_g1_from_affine(d, a);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g1_mul(d: u64, p: u64, k: u64) -> u64 {
    return ct_g1_mul(d, p, k);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g1_to_affine(d: u64, p: u64) -> u64 {
    return ct_g1_to_affine(d, p);
}

@trusted("call into crypto (bls12381)") @span(a1, l1, a2, l2, a3, l3, dst, dlen, out, n) fn cwx_xmd3(a1: u64, l1: u64, a2: u64, l2: u64, a3: u64, l3: u64, dst: u64, dlen: u64, n: u64, out: u64) -> u64 {
    return xmd3(a1, l1, a2, l2, a3, l3, dst, dlen, n, out);
}

@trusted("call into crypto (bls12381)") fn cwx_h2c_field_from_uniform(d: u64, ub: u64) -> u64 {
    return h2c_field_from_uniform(d, ub);
}

@trusted("call into crypto (bls12381)") fn cwx_h2c_finish(d: u64, u: u64) -> u64 {
    return h2c_finish(d, u);
}

@total fn cwx_bl_gen_lines() -> u64 {
    return bl_gen_lines();
}

@total fn cwx_bls_init() -> u64 {
    return bls_init();
}

@trusted("call into crypto (bls12381)") fn cwx_bls_pk_lines(pk: u64) -> u64 {
    return bls_pk_lines(pk);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_fp_copy(d: u64, a: u64) -> u64 {
    return ct_fp_copy(d, a);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_fp_eq(a: u64, b: u64) -> u64 {
    return ct_fp_eq(a, b);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_fp_inv(d: u64, a: u64) -> u64 {
    return ct_fp_inv(d, a);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_fp_is_zero(a: u64) -> u64 {
    return ct_fp_is_zero(a);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_fp_mul(d: u64, a: u64, b: u64) -> u64 {
    return ct_fp_mul(d, a, b);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_fp_neg(d: u64, a: u64) -> u64 {
    return ct_fp_neg(d, a);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_fp_sqr(d: u64, a: u64) -> u64 {
    return ct_fp_sqr(d, a);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g1_add(d: u64, p: u64, q: u64) -> u64 {
    return ct_g1_add(d, p, q);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g1_copy(d: u64, s: u64) -> u64 {
    return ct_g1_copy(d, s);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g1_dbl(d: u64, p: u64) -> u64 {
    return ct_g1_dbl(d, p);
}

@trusted("call into crypto (bls12381)") fn cwx_ct_g1_set_inf(d: u64) -> u64 {
    return ct_g1_set_inf(d);
}

@total fn cwx_curve_init() -> u64 {
    return curve_init();
}

@slots(fe, d, s)
@pre(d < BFP_NS2 && s < NSLOT)
@total fn cwx_g1_decompress(d: u64, s: u64) -> u64 {
    return g1_decompress(d, s);
}

@trusted("call into crypto (bls12381)") fn cwx_g1_mul_u64_pub(d: u64, p: u64, k: u64) -> u64 {
    return g1_mul_u64_pub(d, p, k);
}

@trusted("call into crypto (bls12381)") fn cwx_g1_mul_x2_jac(d: u64, a: u64, t: u64) -> u64 {
    return g1_mul_x2_jac(d, a, t);
}

@total fn cwx_h2c_init() -> u64 {
    return h2c_init();
}

@trusted("call into crypto (bls12381)") fn cwx_h2c_q(d: u64, u: u64) -> u64 {
    return h2c_q(d, u);
}

@slots(fe, sig, pk)
@pre(sig < NSLOT && pk < BFP_NS2)
@total @span(ns, nslen, msg, mlen) fn cwx_minsig_verify_ns(sig: u64, pk: u64, ns: u64, nslen: u64, msg: u64, mlen: u64) -> u64 {
    return minsig_verify_ns(sig, pk, ns, nslen, msg, mlen);
}

@total fn cwx_pairing_check_multi(n: u64) -> u64 {
    return pairing_check_multi(n);
}

@total fn cwx_pairing_init() -> u64 {
    return pairing_init();
}

@total @span(addr, len) fn cwx_sha256_mem(addr: u64, len: u64) -> u64 {
    return sha256_mem(addr, len);
}

// Namespace k (0 notarize, 1 nullify, 2 finalize, 3 seed) at cwv_ns + 64 k.

@span(ns, nslen) fn cwv_init(ns: u64, nslen: u64) -> u64 {
    // a namespace is at most 48 bytes (the old copy loop trapped past it)
    if nslen > 48 {
        rt_fatal(70);
        return 0;
    }
    if cwv_ready == 0 {
        cwx_bls_init();
        cwx_curve_init();
        cwx_pairing_init();
        cwx_h2c_init();
        cwv_ns = mem_alloc8(256);
        cwv_ready = 1;
    }
    // the cached hashes are under the namespaces being replaced
    cwv_hcache_clear();
    // nslen <= 48 (halted above)
    if nslen <= 48 {
        cwv_ns_set(ns, nslen);
    }
    return 0;
}

// The four 64-byte namespaces (ns || suffix k at 64 k).
@span(return, 256) fn cwv_nsp() -> u64 {
    if cwv_ns == 0 {
        rt_fatal(70);
        return 0;
    }
    return cwv_ns;
}

// Namespace k: the cwv_nslen[k] bytes at cwv_nsp() + 64 k.
@span(return, n) @pre(k <= 3) fn cwv_nsk(k: u64, n: u64) -> u64 {
    if n != cwv_nslen[k] || n > 64 {
        rt_fatal(70);
        return 0;
    }
    return cwv_nsp() + 64 * k;
}

// The four namespaces from the nl bytes at ns.
@span(ns, nl) @pre(nl <= 48) fn cwv_ns_set(ns: u64, nl: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let a = cwv_nsp() + 64 * k;
        let i = 0;
        while i < nl fuel 48 {
            mem_st8(a, 64, i, mem_ld8(ns, nl, i) & 255);
            i = i + 1;
        }
        // suffix k at 9 k in cwv_suffix, 9, 8, 9, 5 bytes long
        let off = 9 * k;
        let sl = 9 - (k & 1) * (1 + 3 * (k >> 1));
        let j = 0;
        while j < sl fuel 9 {
            mem_st8(a, 64, nl + j, cwv_suffix[off + j]);
            j = j + 1;
        }
        cwv_nslen[k] = nl + sl;
        k = k + 1;
    }
    return 0;
}

// Raw slot d from n big-endian bytes at a.
@slots(fe, d)
@span(a, n) @total @pre(n <= 48) fn cwv_load(d: u64, a: u64, n: u64) -> u64 {
    cwx_fp_zero_raw(d);
    let i = 0;
    while i < n fuel 48 {
        let b = mem_ld8(a, n, i);
        cwx_fp_push_hex(d, b >> 4);
        cwx_fp_push_hex(d, b & 15);
        i = i + 1;
    }
    return 0;
}

@span(sig, 48, pk, 96, msg, mlen) @pre(k <= 3) fn cwv_pair(sig: u64, pk: u64, k: u64, msg: u64, mlen: u64) -> u64 {
    cwv_load(CWV_SIG, sig, 48);
    cwv_load(CWV_PK, pk, 48);
    cwv_load(CWV_PK + 1, pk + 48, 48);
    cwv_n = mem_inc(cwv_n);
    let nslen = cwv_nslen[k];
    return cwx_minsig_verify_ns(CWV_SIG, CWV_PK, cwv_nsk(k, nslen), nslen, msg, mlen);
}

// H(union_unique(ns_k, msg)) into H_T + 32 (affine G1), as minsig_verify_ns.
@total @span(msg, mlen) @pre(k <= 3) fn cwv_hash(k: u64, msg: u64, mlen: u64) -> u64 {
    let ub = cwv_uniform(k, msg, mlen);
    cwx_h2c_field_from_uniform(H_T + 30, ub);
    cwx_h2c_finish(H_T + 32, H_T + 30);
    return 0;
}

// h2c's buffer (1024 bytes): the namespace length's varint at 512, the
// 128 uniform bytes at 256.
const CWV_H2CB = 1024;

// The 43-byte proof-of-possession DST (crypto/bls12381_h2c.tl).
@span(return, 43) fn cwv_dstp() -> u64 {
    if h2c_dstpop == 0 {
        rt_fatal(70);
        return 0;
    }
    return h2c_dstpop;
}

// h2c's scratch (crypto/bls12381_h2c.tl).
@trusted("h2c_buf is 0 or the 1024-byte arena_alloc of h2c's init (its only assignment); halts on 0") @span(return, CWV_H2CB) fn cwv_h2cb() -> u64 {
    if h2c_buf == 0 {
        rt_fatal(70);
        return 0;
    }
    return h2c_buf;
}

// The 128 uniform bytes of union_unique(ns_k, msg) (h2c_buf + 256).
@total @span(msg, mlen) @pre(k <= 3) fn cwv_uniform(k: u64, msg: u64, mlen: u64) -> u64 {
    let nslen = cwv_nslen[k];
    let ns = cwv_nsk(k, nslen);
    let hb = cwv_h2cb();
    let vb = hb + 512;
    // LEB128 of nslen: at most 10 bytes
    let v = nslen;
    let n = 0;
    let i = 0;
    while i < 10 fuel 10 {
        if v >= 128 {
            mem_st8(vb, 16, i, (v & 127) | 128);
            v = v >> 7;
            n = i + 1;
        }
        i = i + 1;
    }
    // n <= 10: the guard never fires
    let vlen = 1;
    if n < 16 {
        mem_st8(vb, 16, n, v & 255);
        vlen = n + 1;
    }
    let ub = hb + 256;
    cwx_xmd3(vb, vlen, ns, nslen, msg, mlen, cwv_dstp(), 43, 128, ub);
    return ub;
}

// --- hashes before cofactor clearing, cached ----------------------------------

// The last CWV_HCN distinct (k, msg) hashed by cwv_hashq with msg at most
// CWV_HCL bytes, with their points: every validator's vote on a proposal
// signs the same two messages (the proposal, and the round for the seed),
// and the notarization, nullification and finalization of a round share
// the seed's. A hit compares every byte of the message, so it gives exactly
// what hashing would. cwv_hchit counts hits; cwv_hcoff = 1 turns the
// cache off (benchmarks).
const CWV_HCN = 16;
const CWV_HCL = 128;
var cwv_hck: [u64; 16];
var cwv_hcm: [u8; 2048];
const CWV_HCMN = 2048;
// A slot index whose CWV_PW words fit fe (98304 words, NL per slot).
const CWV_DMAX = 16000;
// The same with room for a few slots past such an index.
const CWV_SMAX = 16100;
var cwv_hcq: [u64; 288];
@range(15) var cwv_hcnext: u64;
var cwv_hchit: u64;
var cwv_hcoff: u64;

@total @span(return, CWV_HCMN) fn cwv_hcmp() -> u64 {
    return bufaddr(cwv_hcm);
}

fn cwv_hcache_clear() -> u64 {
    let e = 0;
    while e < CWV_HCN fuel 16 {
        cwv_hck[e] = 0;
        e = e + 1;
    }
    return 0;
}

@span(a, n, b, n) @pre(n <= CWV_HCL) fn cwv_memeq(a: u64, b: u64, n: u64) -> u64 {
    // byte by byte: the checker cannot carry a scaled word window (n / 8
    // words) from cw_win to mem_ld64, and n is at most CWV_HCL
    let i = 0;
    while i < n fuel CWV_HCL {
        if mem_ld8(a, n, i) != mem_ld8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The same hash before cofactor clearing, projective at d (3 slots):
// map(u0) + map(u1), whose h_eff multiple is H.
@slots(fe, d)
@span(msg, mlen) @pre(k <= 3 && d < CWV_SMAX) fn cwv_hashq(k: u64, msg: u64, mlen: u64, d: u64) -> u64 {
    let key = (1 << 40) | (k << 32) | mlen;
    if mlen <= CWV_HCL && cwv_hcoff == 0 {
        let e = 0;
        while e < CWV_HCN fuel 16 {
            if cwv_hck[e] == key && cwv_memeq(cwv_hcmp() + CWV_HCL * e, msg, mlen) == 1 {
                let i = 0;
                while i < CWV_PW fuel 18 {
                    fe[d * NL + i] = cwv_hcq[e * CWV_PW + i];
                    i = i + 1;
                }
                cwv_hchit = mem_inc(cwv_hchit);
                return 0;
            }
            e = e + 1;
        }
    }
    let ub = cwv_uniform(k, msg, mlen);
    cwx_h2c_field_from_uniform(H_T + 30, ub);
    cwx_h2c_q(d, H_T + 30);
    if mlen <= CWV_HCL && cwv_hcoff == 0 {
        let e = cwv_hcnext;
        cwv_hck[e] = 0;
        let i = 0;
        let me = cwv_hcmp() + CWV_HCL * e;
        while i < mlen fuel 128 {
            mem_st8(me, CWV_HCL, i, mem_ld8(msg, mlen, i) & 255);
            i = i + 1;
        }
        i = 0;
        while i < CWV_PW fuel 18 {
            cwv_hcq[e * CWV_PW + i] = fe[d * NL + i];
            i = i + 1;
        }
        cwv_hck[e] = key;
        cwv_hcnext = (e + 1) % CWV_HCN;
    }
    return 0;
}

@slots(fe, 2) const CWV_S1 = 8150;
@slots(fe, 2) const CWV_S2 = 8152;
@slots(fe, 3) const CWV_J1 = 8154;
@slots(fe, 3) const CWV_J2 = 8157;
@slots(fe, 3) const CWV_J3 = 8160;
@slots(fe, 3) const CWV_Q2 = 8163;
@slots(fe, 2) const CWV_SA = 8166;
@slots(fe, 2) const CWV_HA = 8168;
@slots(fe, 3) const CWV_BS = 8180;
@slots(fe, 3) const CWV_BH = 8183;
@slots(fe, 3) const CWV_BT = 8186;
@slots(fe, 3) const CWV_BU = 8189;
// buckets, running and window sums: the threshold MSM's scratch slots
// (bls12381_fr.tl; only live inside one call of either); cwv_both's
// table for cwv_glv and its result in the same buckets
@slots(fe, 192, TH_BKT) const CWV_BKT = 6912;     // TH_BKT
@slots(fe, 3, TH_MSMT) const CWV_RUN = 7104;     // TH_MSMT
@slots(fe, 3, TH_MSMT) const CWV_SUM = 7107;     // TH_MSMT + 3
@slots(fe, 9, TH_BKT) const CWV_GT = 6912;       // TH_BKT
@slots(fe, 3, TH_BKT) const CWV_GA = 6921;       // TH_BKT + 9
const CWV_PW = 18;
var cwv_rb: [u8; 96];

// Subgroup check of the affine point a (on the curve, not infinity): the
// endomorphism test of g1_in_subgroup, sigma(a) = -x^2 a, with x^2 a in
// Jacobian coordinates (cheaper doublings) by one double-and-add chain over
// x^2 adding a in mixed form (g1_mul_x2_jac, which refuses the points that
// meet an exceptional addition: none of order r does). 1 ok.
@slots(fe, 10, T_SG) const CWV_SG = 6590;
@slots(fe, a)
@pre(a < CWV_DMAX) fn cwv_in_subgroup(a: u64) -> u64 {
    let x = CWV_SG;
    let y = CWV_SG + 1;
    let z = CWV_SG + 2;
    let t0 = CWV_SG + 3;
    let t1 = CWV_SG + 4;
    if cwx_g1_mul_x2_jac(x, a, t0) == 0 {
        return 0;
    }
    if cwx_ct_fp_is_zero(z) == 1 {
        return 0;
    }
    // x^2 a == (beta x_a, -y_a): X == beta x_a Z^2, Y == -y_a Z^3
    cwx_ct_fp_sqr(t0, z);
    cwx_ct_fp_mul(t1, a, S_BETA);
    cwx_ct_fp_mul(t1, t1, t0);
    if cwx_ct_fp_eq(x, t1) == 0 {
        return 0;
    }
    cwx_ct_fp_mul(t0, t0, z);
    cwx_ct_fp_neg(t1, a + 1);
    cwx_ct_fp_mul(t1, t1, t0);
    return cwx_ct_fp_eq(y, t1);
}

// Decompress and subgroup-check the 48-byte signature at sig into affine a
// and projective j; 1 ok.
@slots(fe, a, j)
@span(sig, 48) @pre(a < CWV_DMAX) fn cwv_g1(sig: u64, a: u64, j: u64) -> u64 {
    cwv_load(CWV_SIG, sig, 48);
    if cwx_g1_decompress(a, CWV_SIG) != 1 {
        return 0;
    }
    cwx_ct_g1_from_affine(j, a);
    return cwv_in_subgroup(a);
}

// phi(s) = (beta X : Y : Z) into d: the endomorphism of cwv_in_subgroup,
// [lambda] on G1 with lambda = -x^2 mod r (lambda^2 + lambda + 1 = 0 mod r).
@slots(fe, d, s)
@pre(d < CWV_SMAX && s < CWV_SMAX) fn cwv_phi(d: u64, s: u64) -> u64 {
    cwx_ct_fp_mul(d, s, S_BETA);
    cwx_ct_fp_copy(d + 1, s + 1);
    cwx_ct_fp_copy(d + 2, s + 2);
    return 0;
}

// d = b p + c phi(p) for the projective point p and public b, c < 2^32:
// one chain of 32 doublings over the joint bits of b and c, adding from
// the table p, phi(p), p + phi(p) at t (9 slots); d, p, t distinct. On G1
// that is (b + c lambda) p, a 64-bit-entropy multiplier for half the
// doublings of a 64-bit scalar.
@slots(fe, d, p, t)
@pre(d < CWV_DMAX && p < CWV_DMAX && t < CWV_DMAX) fn cwv_glv(d: u64, p: u64, b: u64, c: u64, t: u64) -> u64 {
    cwx_ct_g1_copy(t, p);
    cwv_phi(t + 3, p);
    cwx_ct_g1_add(t + 6, t, t + 3);
    cwx_ct_g1_set_inf(d);
    let have = 0;
    let q = 0;
    while q < 32 fuel 32 {
        let i = 31 - q;
        q = q + 1;
        if have == 1 {
            cwx_ct_g1_dbl(d, d);
        }
        let s = ((b >> i) & 1) | (((c >> i) & 1) << 1);
        if s >= 1 {
            if have == 1 {
                cwx_ct_g1_add(d, d, t + 3 * (s - 1));
            } else {
                cwx_ct_g1_copy(d, t + 3 * (s - 1));
                have = 1;
            }
        }
    }
    return 0;
}

// Affine a, b (2 slots each) of the projective points p, q with one
// inversion (Montgomery's trick: 1/(Zp Zq) times Zq and times Zp); 1 when
// either is infinity (nothing written). Temps CWV_BT..CWV_BT + 2.
@slots(fe, a, p, b, q)
@pre(a < CWV_DMAX && p < CWV_DMAX && b < CWV_DMAX && q < CWV_DMAX) fn cwv_aff2(a: u64, p: u64, b: u64, q: u64) -> u64 {
    if cwx_ct_fp_is_zero(p + 2) == 1 || cwx_ct_fp_is_zero(q + 2) == 1 {
        return 1;
    }
    let t = CWV_BT;
    cwx_ct_fp_mul(t, p + 2, q + 2);
    cwx_ct_fp_inv(t + 1, t);
    cwx_ct_fp_mul(t + 2, t + 1, q + 2);
    cwx_ct_fp_mul(t + 1, t + 1, p + 2);
    cwx_ct_fp_mul(a, p, t + 2);
    cwx_ct_fp_mul(a + 1, p + 1, t + 2);
    cwx_ct_fp_mul(b, q, t + 1);
    cwx_ct_fp_mul(b + 1, q + 1, t + 1);
    return 0;
}

// e(-sa, g2) e(ha, pk) == 1 for the affine CWV_SA, CWV_HA and pk's line
// table lt: one product of two pairings.
fn cwv_pcheck(lt: u64) -> u64 {
    cwx_ct_fp_copy(PAIR_P, CWV_SA);
    cwx_ct_fp_neg(PAIR_P + 1, CWV_SA + 1);
    cwx_ct_fp_copy(PAIR_P + 2, CWV_HA);
    cwx_ct_fp_copy(PAIR_P + 3, CWV_HA + 1);
    bl_lb[0] = cwx_bl_gen_lines();
    bl_lb[1] = lt;
    cwv_n = mem_inc(cwv_n);
    return cwx_pairing_check_multi(2);
}

// Both signatures of the decoded vote or certificate against the line
// table lt: r = b + c lambda from sha256 of the two signatures (b odd, so
// r != 0), S = s1 + r s2 = s1 + b s2 + c phi(s2) and H1 + r H2 = h_eff (Q1
// + b Q2 + c phi(Q2)) (phi commutes with h_eff, and is lambda on G1).
fn cwv_both_lt(lt: u64) -> u64 {
    if cwv_both_pts() != 1 {
        return 0;
    }
    cwx_g1_mul_u64_pub(CWV_BH, CWV_BH, H_EFF_G1);
    if cwv_aff2(CWV_SA, CWV_BS, CWV_HA, CWV_BH) == 1 {
        return 0;
    }
    return cwv_pcheck(lt);
}

// S = s1 + r s2 into CWV_BS and Q1 + r Q2 (before cofactor clearing) into
// CWV_BH for the decoded vote or certificate (cwv_both_lt); 0 when a
// signature does not decode or is not in the subgroup.
fn cwv_both_pts() -> u64 {
    let vs = cw_vsig_s();
    let ss = cw_ssig_s();
    if cwv_g1(vs, CWV_S1, CWV_J1) != 1 || cwv_g1(ss, CWV_S2, CWV_J2) != 1 {
        return 0;
    }
    let i = 0;
    while i < 48 fuel 48 {
        cwv_rb[i] = mem_ld8(vs, 48, i) & 255;
        cwv_rb[48 + i] = mem_ld8(ss, 48, i) & 255;
        i = i + 1;
    }
    cwx_sha256_mem(cwv_rb, 96);
    let b = 0;
    let c = 0;
    i = 0;
    while i < 4 fuel 4 {
        b = (b << 8) | s2out[i];
        c = (c << 8) | s2out[4 + i];
        i = i + 1;
    }
    b = b | 1;
    cwv_glv(CWV_GA, CWV_J2, b, c, CWV_GT);
    cwx_ct_g1_add(CWV_BS, CWV_J1, CWV_GA);
    let kind = cw_kind;
    // can't happen: a decoded kind is at most Finalize
    if kind > VoteKind.Finalize {
        rt_fatal(70);
        return 0;
    }
    let ml = cw_msglen;
    cwv_hashq(kind, cw_msg_of(ml), ml, CWV_J3);
    let rl = cw_roundlen;
    cwv_hashq(3, cw_round_of(rl), rl, CWV_Q2);
    cwv_glv(CWV_GA, CWV_Q2, b, c, CWV_GT);
    cwx_ct_g1_add(CWV_BH, CWV_J3, CWV_GA);
    return 1;
}

@span(pk, 96) fn cwv_both(pk: u64) -> u64 {
    cwv_load(CWV_PK, pk, 48);
    cwv_load(CWV_PK + 1, pk + 48, 48);
    let lt = cwx_bls_pk_lines(CWV_PK);
    if lt == 0 {
        return 0;
    }
    return cwv_both_lt(lt);
}

@span(pk, 96) fn cwv_vote(pk: u64) -> u64 {
    return cwv_both(pk);
}

// A CertOk is made only in this file: by cwv_cert when the decoded
// certificate verifies, or by cwv_known for bytes cwv_cert verified before.
sealed CertOk;

// The last CWV_KN certificates cwv_cert verified, as their bytes (at most
// CWV_KCAP each), so a path that got a certificate from one that checked
// it (the voter's store, a forward) shows it verified without a pairing.
// A batch (cwv_batch_check) that verifies keeps its certificates too, so
// the ring holds a whole catch-up batch.
const CWV_KN = 64;
const CWV_KCAP = 256;
var cwv_kbuf: [u8; 16384];
var cwv_klen: [u64; 64];
var cwv_knext: u64;

@span(m, n) fn cwv_kkeep(m: u64, n: u64) -> u64 {
    if m == 0 || n == 0 || n > CWV_KCAP {
        return 0;
    }
    let k = cwv_knext;
    // can't happen: cwv_knext is kept below CWV_KN
    if k >= CWV_KN {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel CWV_KCAP {
        let j = CWV_KCAP * k + i;
        if j < 16384 {
            cwv_kbuf[j] = mem_ld8(m, n, i) & 255;
        } else {
            rt_fatal(70);
        }
        i = i + 1;
    }
    cwv_klen[k] = n;
    cwv_knext = (k + 1) % CWV_KN;
    return 1;
}

@span(identity, 96) fn cwv_cert(identity: u64) -> CertOk {
    let ok = cwv_both(identity);
    if ok == 1 {
        let cl = cw_clen;
        cwv_kkeep(cw_cbuf_of(cl), cl);
    }
    return ok;
}

// 1 when the n bytes at m are a certificate cwv_cert verified (one of the
// last CWV_KN), else 0.
@span(m, n) fn cwv_known(m: u64, n: u64) -> CertOk {
    if n == 0 || n > CWV_KCAP {
        return 0;
    }
    let k = 0;
    while k < CWV_KN fuel CWV_KN {
        if cwv_klen[k] == n {
            let i = 0;
            let same = 1;
            while i < n && same == 1 fuel CWV_KCAP {
                let j = CWV_KCAP * k + i;
                if j >= 16384 || cwv_kbuf[j] != mem_ld8(m, n, i) {
                    same = 0;
                }
                i = i + 1;
            }
            if same == 1 {
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// A seed signature (48 bytes at seed) of round (epoch, view) against the
// identity: 1 when it verifies. A seed recovered from votes whose partials
// were not checked yet must pass this before it elects a leader.
var cwv_rnd: [u8; 32];
@span(identity, 96, seed, 48) fn cwv_seed(identity: u64, epoch: Epoch, view: View, seed: u64) -> u64 {
    let n = cw_encode_round(cwv_rnd, 32, 0, epoch, view);
    if n > 32 {
        rt_fatal(70);
        return 0;
    }
    return cwv_pair(seed, identity, 3, cwv_rnd, n);
}


// --- batches -------------------------------------------------------------------

// Per certificate i, points 4i .. 4i + 3 of side 0: s1, phi(s1), s2,
// phi(s2), and of side 1: Q1, phi(Q1), Q2, phi(Q2), projective, at element
// 256 side + p of cwv_bp (CWV_PW limbs each). Coefficient a = b + c lambda
// per signature, the same for its hash: b's digits weigh s and Q, c's
// phi(s) and phi(Q). Digits are drawn per window and point in
// cwv_batch_check (cwv_dg, window j's at j n).
const CWV_BMAX = 64;
@capacity(CWV_BMAX, full) var cwv_bn: Len;
var cwv_bp: [u64; 9216];
var cwv_dg: [u8; 8192];
@range(32) var cwv_bw: [u64; 32];
@range(32) var cwv_bj: u64;
var cwv_bke: [u64; 72];

fn cwv_batch_reset() -> u64 {
    cwv_bn = 0;
    return 0;
}

// Point slot s (3 slots) into array a at element e, and back.
@slots(fe, s)
@pre(e < 512 && s < CWV_SMAX) fn cwv_put(e: u64, s: u64) -> u64 {
    let i = 0;
    while i < CWV_PW fuel 18 {
        cwv_bp[e * CWV_PW + i] = fe[s * NL + i];
        i = i + 1;
    }
    return 0;
}

@slots(fe, s)
@pre(e < 512 && s < CWV_SMAX) fn cwv_get(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < CWV_PW fuel 18 {
        fe[s * NL + i] = cwv_bp[e * CWV_PW + i];
        i = i + 1;
    }
    return 0;
}

// Each added certificate's bytes, kept for cwv_known once the batch checks.
var cwv_bptr: [u64; 64];
var cwv_blen: [u64; 64];

// Certificate k of the batch.
@trusted("cwv_bptr[k] and cwv_blen[k] are set together from cw_cbuf and cw_clen (cwv_batch_add), a span cw_decode_cert got; halts unless n is cwv_blen[k]") @span(return, n) fn cwv_bptr_of(k: u64, n: u64) -> u64 {
    if k >= 64 || n != cwv_blen[k] {
        rt_fatal(70);
        return 0;
    }
    return cwv_bptr[k];
}

@must
fn cwv_batch_add() -> u64 {
    let bn = cwv_bn;
    if bn >= CWV_BMAX {
        return 0;
    }
    if cwv_g1(cw_vsig_s(), CWV_S1, CWV_J1) != 1 || cwv_g1(cw_ssig_s(), CWV_S2, CWV_J2) != 1 {
        return 0;
    }
    let kind = cw_kind;
    // can't happen: a decoded kind is at most Finalize
    if kind > VoteKind.Finalize {
        rt_fatal(70);
        return 0;
    }
    let ml = cw_msglen;
    cwv_hashq(kind, cw_msg_of(ml), ml, CWV_J3);
    let rl = cw_roundlen;
    cwv_hashq(3, cw_round_of(rl), rl, CWV_Q2);
    let e = 4 * bn;
    cwv_put(e, CWV_J1);
    cwv_phi(CWV_BT, CWV_J1);
    cwv_put(e + 1, CWV_BT);
    cwv_put(e + 2, CWV_J2);
    cwv_phi(CWV_BT, CWV_J2);
    cwv_put(e + 3, CWV_BT);
    cwv_put(256 + e, CWV_J3);
    cwv_phi(CWV_BT, CWV_J3);
    cwv_put(256 + e + 1, CWV_BT);
    cwv_put(256 + e + 2, CWV_Q2);
    cwv_phi(CWV_BT, CWV_Q2);
    cwv_put(256 + e + 3, CWV_BT);
    cwv_bptr[bn] = cw_cbuf;
    cwv_blen[bn] = cw_clen;
    cwv_bn = bn + 1;
    return 1;
}

// Additions (in 1/64ths) of one w-bit window over n points: n (1 - 2^-w)
// into buckets, about 2^(w-1) to combine them, one into the sum.
@pre(n <= 256 && w >= 1 && w <= 7) fn cwv_wcost(n: u64, w: u64) -> u64 {
    return ((n * ((1 << w) - 1)) << 6 >> w) + ((1 << (w - 1)) << 6) + 64;
}

// cwv_wcost is below 2^21: the guards on it below never fire.
const CWV_CBIG = 4294967296;

// The windows for n points: cwv_bj widths cwv_bw[j] from the least
// significant, 32 bits in all, each w but the top one (the rest), w
// minimizing the additions plus the doublings (about half an addition).
// (j - 1) w < 32 <= j w and the top width is at most w: the guards on them
// never fire.
@pre(n <= 256) fn cwv_windows(n: u64) -> u64 {
    let best = 0;
    let bw = 1;
    let q = 0;
    while q < 7 fuel 7 {
        let w = q + 1;
        let j = (32 + w - 1) / w;
        let pw = (j - 1) * w;
        if pw < 32 {
            let top = 32 - pw;
            if top <= 7 {
                let c1 = cwv_wcost(n, w);
                let c2 = cwv_wcost(n, top);
                if c1 < CWV_CBIG && c2 < CWV_CBIG {
                    let cost = (j - 1) * c1 + c2 + (32 - top) * 30;
                    if w == 1 || cost < best {
                        best = cost;
                        bw = w;
                    }
                }
            }
        }
        q = q + 1;
    }
    if bw >= 1 && bw <= 7 {
        // ceil(32 / bw)
        let j = 31 / bw + 1;
        let i = 0;
        while i < j fuel 32 {
            cwv_bw[i] = bw;
            i = i + 1;
        }
        if j >= 1 {
            let pw = (j - 1) * bw;
            if pw < 32 {
                cwv_bw[j - 1] = 32 - pw;
            }
        }
        cwv_bj = j;
    }
    return 0;
}

// The world seam of batch verification (tl0c/det.tl): its random
// coefficients.
world verify_rand { rand: cwv_getrandom, cwv_vb_rand; }

// getrandom(2) of k bytes into cwv_dg at off; the bytes it wrote.
@trusted("getrandom(2) into cwv_dg; a halting check keeps it inside") fn cwv_getrandom(off: Off, k: u64) -> u64 {
    if off > CWV_DGN || k > CWV_DGN - off {
        exit(70);
    }
    return syscall6(318, bufaddr(cwv_dg) + off, k, 0, 0, 0, 0);
}

const CWV_DGN = 8192;

// One random byte per window and point (getrandom); window j's low w bits
// v code the digit v - (2^(w-1) - 1), in [1 - 2^(w-1), 2^(w-1)]: a
// complete residue system mod 2^w, so distinct digit strings give distinct
// b (and c). 0 when getrandom fails, or when a signature's b and c are
// both 0 (probability 2^-64 each; a = b + c lambda is 0 only then): the
// batch then fails and its caller checks one by one, so no coefficient is
// ever 0. n is even.
@pre(n <= 256) fn cwv_digits(n: u64) -> u64 {
    let bj = cwv_bj;
    let total = bj * n;
    let off = 0;
    let it = 0;
    while it < 8192 fuel 8192 {
        if off < total {
            let rem = total - off;
            if rem > 256 {
                let got = cwv_getrandom(off, 256);
                if got == 0 || got > 256 {
                    return 0;
                }
                off = off + got;
            } else {
                let got = cwv_getrandom(off, rem);
                if got == 0 || got > rem {
                    return 0;
                }
                off = off + got;
            }
        } else {
            break;
        }
        it = it + 1;
    }
    // points 2i (b's digits) and 2i + 1 (c's) of signature i
    let p = 0;
    while p < n fuel 256 {
        let z = 1;
        let j = 0;
        while j < bj && z == 1 fuel 32 {
            let mask = (1 << cwv_bw[j]) - 1;
            let ix = j * n + p;
            // ix + 1 < bj n <= CWV_DGN (p + 1 < n)
            let ix1 = ix + 1;
            if ix1 < CWV_DGN {
                if (mem_ld8(cwv_dg, CWV_DGN, ix) & mask) != (mask >> 1) || (mem_ld8(cwv_dg, CWV_DGN, ix1) & mask) != (mask >> 1) {
                    z = 0;
                }
            } else {
                rt_fatal(70);
                return 0;
            }
            j = j + 1;
        }
        if z == 1 {
            return 0;
        }
        p = p + 2;
    }
    return 1;
}

// Add point e (negated when neg) into bucket g.
@pre(g >= 1 && g <= 64 && e < 512) fn cwv_bucket(g: u64, e: u64, neg: u64) -> u64 {
    let bk = CWV_BKT + 3 * (g - 1);
    if cwv_bke[g] == 0 {
        cwv_get(bk, e);
        if neg == 1 {
            cwx_ct_fp_neg(bk + 1, bk + 1);
        }
        cwv_bke[g] = 1;
    } else {
        cwv_get(CWV_BT, e);
        if neg == 1 {
            cwx_ct_fp_neg(CWV_BT + 1, CWV_BT + 1);
        }
        cwx_ct_g1_add(bk, bk, CWV_BT);
    }
    return 0;
}

// d = sum_p (b_p + c_p phi) P_p over side's points: windows from the top,
// each one's points added into 2^(w-1) buckets by the digit's magnitude
// (negated for a negative digit, skipped for 0) and the buckets combined
@slots(fe, d)
// by running sums, the window sums joined by w doublings each. Widths are
// 1..7 (cwv_windows): the halting check never fires.
@pre(side <= 1 && d < CWV_SMAX) fn cwv_msm(side: u64, d: u64) -> u64 {
    let n = 4 * cwv_bn;
    let have = 0;
    let bj = cwv_bj;
    let q = 0;
    while q < bj fuel 32 {
        let q1 = q + 1;
        if q1 <= bj {
            let j = bj - q1;
            let w = cwv_bw[j];
            if w >= 1 && w <= 7 {
                if have == 1 {
                    let k = 0;
                    while k < w fuel 8 {
                        cwx_ct_g1_dbl(d, d);
                        k = k + 1;
                    }
                }
                let nb = 1 << (w - 1);
                let half = nb - 1;
                let mask = (1 << w) - 1;
                let b = 0;
                while b < nb fuel 64 {
                    cwv_bke[b + 1] = 0;
                    b = b + 1;
                }
                let p = 0;
                while p < n fuel 256 {
                    let v = mem_ld8(cwv_dg, CWV_DGN, j * n + p) & mask;
                    let e = 256 * side + p;
                    // v <= mask = 2 nb - 1: 1 <= g <= nb
                    if v > half {
                        let g = v - half;
                        if g <= nb && g >= 1 && g <= 64 {
                            cwv_bucket(g, e, 0);
                        } else {
                            rt_fatal(70);
                            return 0;
                        }
                    } else if v < half {
                        let g = half - v;
                        if g >= 1 && g <= 64 {
                            cwv_bucket(g, e, 1);
                        } else {
                            rt_fatal(70);
                            return 0;
                        }
                    }
                    p = p + 1;
                }
                // sum_g g * bucket_g = sum over g of (bucket_nb + ... + bucket_g)
                let hr = 0;
                let hs = 0;
                let r = 0;
                while r < nb fuel 64 {
                    let bb = nb - r;
                    if bb >= 1 {
                        if cwv_bke[bb] == 1 {
                            if hr == 1 {
                                cwx_ct_g1_add(CWV_RUN, CWV_RUN, CWV_BKT + 3 * (bb - 1));
                            } else {
                                cwx_ct_g1_copy(CWV_RUN, CWV_BKT + 3 * (bb - 1));
                                hr = 1;
                            }
                        }
                    }
                    if hr == 1 {
                        if hs == 1 {
                            cwx_ct_g1_add(CWV_SUM, CWV_SUM, CWV_RUN);
                        } else {
                            cwx_ct_g1_copy(CWV_SUM, CWV_RUN);
                            hs = 1;
                        }
                    }
                    r = r + 1;
                }
                if hs == 1 {
                    if have == 1 {
                        cwx_ct_g1_add(d, d, CWV_SUM);
                    } else {
                        cwx_ct_g1_copy(d, CWV_SUM);
                        have = 1;
                    }
                }
            } else {
                rt_fatal(70);
                return 0;
            }
        }
        q = q + 1;
    }
    if have == 0 {
        cwx_ct_g1_set_inf(d);
    }
    return 0;
}

@span(identity, 96) fn cwv_batch_check(identity: u64) -> u64 {
    let bn = cwv_bn;
    if bn == 0 {
        return 0;
    }
    cwv_load(CWV_PK, identity, 48);
    cwv_load(CWV_PK + 1, identity + 48, 48);
    let lt = cwx_bls_pk_lines(CWV_PK);
    if lt == 0 {
        return 0;
    }
    cwv_windows(4 * bn);
    if cwv_digits(4 * bn) != 1 {
        return 0;
    }
    cwv_msm(0, CWV_BS);
    cwv_msm(1, CWV_BH);
    cwx_g1_mul_u64_pub(CWV_BH, CWV_BH, H_EFF_G1);
    if cwv_aff2(CWV_SA, CWV_BS, CWV_HA, CWV_BH) == 1 {
        return 0;
    }
    let ok = cwv_pcheck(lt);
    if ok == 1 {
        let k = 0;
        while k < cwv_bn && k < CWV_BMAX fuel CWV_BMAX {
            let bl = cwv_blen[k];
            cwv_kkeep(cwv_bptr_of(k, bl), bl);
            k = k + 1;
        }
    }
    return ok;
}

// --- vote batches ---------------------------------------------------------------

// Up to CWV_VBMAX decoded votes of one epoch, each against its signer's
// share key, as one product of pairings:
//   e(-sum a_i S_i, g2) prod_i e(a_i h_eff H_i, pk_i) == 1
// with S_i, H_i the vote's cwv_both_pts points (its two signatures, and
// their hashes, joined by its own r), a_0 = 1 and a_i = b_i + c_i lambda
// (b_i odd, b_i and c_i 32-bit, getrandom) for the others: one Miller loop
// over n + 1 pairs (every G2 side from a line table: bl_gen_lines and the
// keys' bls_pk_lines) and one final exponentiation, instead of a two-pair
// loop and a final exponentiation per vote. A batch holding a bad vote
// passes with probability about 2^-63 (as cwv_batch_check's); a failed
// batch says only that some vote is bad, so the caller checks them one by
// one (cwv_vote) and the verdict of every vote is the one-by-one verdict.
// pairing_check_multi takes at most 4 pairs, so 3 votes.
//   cwv_vb_reset()          an empty batch
//   cwv_vb_add(pk) -> 1     adds the last cw_decode_vote'd vote against the
//                           96-byte share key pk (0: full, a bad key, or a
//                           signature that does not decode or is not in
//                           the subgroup)
//   cwv_vb_check() -> 1     every vote added verifies (0 for an empty one)
const CWV_VBMAX = 3;
@range(3) var cwv_vbn: u64;
var cwv_vbp: [u64; 108];
var cwv_vba: [u64; 48];
var cwv_vbk: [u8; 288];
var cwv_vblt: [u64; 3];
var cwv_vbr: [u8; 24];
var cwv_vbat: u64;

fn cwv_vb_reset() -> u64 {
    cwv_vbn = 0;
    return 0;
}

// Projective point slot s into element e of cwv_vbp (S_i at 2i, H_i at
// 2i + 1), and back.
@pre(e < 6 && s < CWV_SMAX) fn cwv_vb_put(e: u64, s: u64) -> u64 {
    let i = 0;
    while i < CWV_PW fuel 18 {
        cwv_vbp[e * CWV_PW + i] = fe[s * NL + i];
        i = i + 1;
    }
    return 0;
}

@pre(e < 6 && s < CWV_SMAX) fn cwv_vb_get(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < CWV_PW fuel 18 {
        fe[s * NL + i] = cwv_vbp[e * CWV_PW + i];
        i = i + 1;
    }
    return 0;
}

// Affine of the projective point p into pair j of cwv_vba (2 slots), y
// negated when neg is 1; 0 when p is infinity.
@slots(fe, p)
@pre(j < 4 && p < CWV_DMAX) fn cwv_vb_aff(j: u64, p: u64, neg: u64) -> u64 {
    if cwx_ct_fp_is_zero(p + 2) == 1 {
        return 0;
    }
    cwx_ct_fp_inv(CWV_BT, p + 2);
    cwx_ct_fp_mul(CWV_BT + 1, p, CWV_BT);
    cwx_ct_fp_mul(CWV_BT + 2, p + 1, CWV_BT);
    if neg == 1 {
        cwx_ct_fp_neg(CWV_BT + 2, CWV_BT + 2);
    }
    let i = 0;
    while i < 12 fuel 12 {
        cwv_vba[j * 12 + i] = fe[(CWV_BT + 1) * NL + i];
        i = i + 1;
    }
    return 1;
}

@span(pk, 96) fn cwv_vb_add(pk: u64) -> u64 {
    let n = cwv_vbn;
    if n >= CWV_VBMAX {
        return 0;
    }
    cwv_load(CWV_PK, pk, 48);
    cwv_load(CWV_PK + 1, pk + 48, 48);
    if cwx_bls_pk_lines(CWV_PK) == 0 {
        return 0;
    }
    if cwv_both_pts() != 1 {
        return 0;
    }
    cwv_vb_put(2 * n, CWV_BS);
    cwv_vb_put(2 * n + 1, CWV_BH);
    let i = 0;
    while i < 96 fuel 96 {
        cwv_vbk[96 * n + i] = mem_ld8(pk, 96, i) & 255;
        i = i + 1;
    }
    cwv_vbn = n + 1;
    return 1;
}

// The keys' line tables, all live at once: a key found in the cache may sit
// in the entry a later key's miss replaces, so the tables are fetched until
// one pass changes none (a pass of hits replaces nothing). 1 when stable.
@total @span(return, 288) fn cwv_vbkp() -> u64 {
    return bufaddr(cwv_vbk);
}

fn cwv_vb_lines() -> u64 {
    let pass = 0;
    while pass < 4 fuel 4 {
        let same = 1;
        let i = 0;
        let n = cwv_vbn;
        while i < n fuel 3 {
            cwv_load(CWV_PK, cwv_vbkp() + 96 * i, 48);
            cwv_load(CWV_PK + 1, cwv_vbkp() + 96 * i + 48, 48);
            let lt = cwx_bls_pk_lines(CWV_PK);
            if lt == 0 {
                return 0;
            }
            if pass == 0 || cwv_vblt[i] != lt {
                same = 0;
            }
            cwv_vblt[i] = lt;
            i = i + 1;
        }
        if same == 1 {
            return 1;
        }
        pass = pass + 1;
    }
    return 0;
}

@pre(o <= 20) fn cwv_vb_u32(o: u64) -> u64 {
    return mem_ld8(cwv_vbr, 24, o) | (mem_ld8(cwv_vbr, 24, o + 1) << 8) | (mem_ld8(cwv_vbr, 24, o + 2) << 16) | (mem_ld8(cwv_vbr, 24, o + 3) << 24);
}

// getrandom(2) of the 24 bytes of cwv_vbr; the bytes it wrote.
@trusted("getrandom(2) into cwv_vbr, a fixed 24-byte buffer") fn cwv_vb_rand() -> u64 {
    return syscall6(318, bufaddr(cwv_vbr), 24, 0, 0, 0, 0);
}

fn cwv_vb_check() -> u64 {
    let n = cwv_vbn;
    if n == 0 {
        return 0;
    }
    if cwv_vb_rand() != 24 {
        return 0;
    }
    let gl = cwx_bl_gen_lines();
    if cwv_vb_lines() != 1 {
        return 0;
    }
    // sum a_i S_i into CWV_BS, a_i H_i back into element 2i + 1
    cwv_vb_get(CWV_BS, 0);
    let i = 1;
    while i < n fuel 3 {
        let b = cwv_vb_u32(8 * i) | 1;
        let c = cwv_vb_u32(8 * i + 4);
        cwv_vb_get(CWV_BU, 2 * i);
        cwv_glv(CWV_GA, CWV_BU, b, c, CWV_GT);
        cwx_ct_g1_add(CWV_BS, CWV_BS, CWV_GA);
        cwv_vb_get(CWV_BU, 2 * i + 1);
        cwv_glv(CWV_GA, CWV_BU, b, c, CWV_GT);
        cwv_vb_put(2 * i + 1, CWV_GA);
        i = i + 1;
    }
    if cwv_vb_aff(0, CWV_BS, 1) != 1 {
        return 0;
    }
    i = 0;
    while i < n fuel 3 {
        cwv_vb_get(CWV_BH, 2 * i + 1);
        cwx_g1_mul_u64_pub(CWV_BH, CWV_BH, H_EFF_G1);
        if cwv_vb_aff(i + 1, CWV_BH, 0) != 1 {
            return 0;
        }
        i = i + 1;
    }
    // n + 1 pairs of 2 NL = 12 words
    let kn = 12 * (n + 1);
    let k = 0;
    while k < kn fuel 48 {
        fe[PAIR_P * NL + k] = cwv_vba[k];
        k = k + 1;
    }
    bl_lb[0] = gl;
    i = 0;
    while i < n fuel 3 {
        bl_lb[i + 1] = cwv_vblt[i];
        i = i + 1;
    }
    cwv_n = mem_inc(cwv_n);
    cwv_vbat = mem_inc(cwv_vbat);
    return cwx_pairing_check_multi(n + 1);
}

unitless cwx_sha256_mem.len "the message's Len, kept u64: tl0c inlines cwx_sha256_mem and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
