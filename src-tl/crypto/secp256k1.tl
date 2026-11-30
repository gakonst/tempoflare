// secp256k1 in tl0: the base field Fp (p = 2^256 - 2^32 - 977), the scalar
// field mod n, Jacobian point arithmetic and Ethereum's ecrecover.
//
// Two representations. The 8 x 32 layer: a field element is a slot of the
// limb pool skf, eight 32-bit limbs held in u64 words, little-endian, always
// fully reduced (< p or < n); 32x32 products fit a u64, so a product is
// accumulated as split low/high halves without ever overflowing. Signing
// (secp256k1_sign.tl) runs on it, and ecrecover parses, range-checks and
// splits scalars there. The 64-bit engine (k6v, k6n; see its section) runs
// ecrecover's point arithmetic and r^-1 on four 64-bit limbs with the
// compiler's wmul, mulhi, adc, sbb and carry intrinsics.
//
// Constant time: every ct_ function follows the lane convention (no if,
// no && or ||, no / or %, no break/continue, a single return, fixed loop
// bounds, indices from counters and public slot numbers, masks for
// selection) and passes ctlint. The 8 x 32 field, scalar and doubling layers
// and the 64-bit field layer (ct_k6_*) are ct_; ec_split, the k6 point layer,
// k6_scinv and ec_recover work on public data and branch.
//
// ecrecover: u1 G + u2 R splits both scalars with the GLV endomorphism
// (ec_split, libsecp256k1's constants) into 128-bit halves and runs four
// wNAF streams in one pass of ~130 doublings: window 8 over the constant
// affine table of odd multiples of G (with lambda G = (beta x, y) and -y
// stored per entry; window 12 once k6_gbig has extended it to 1,024
// entries, which secp256k1_use_jit and ec_recover_batch do), window 5 over
// a per-call Jacobian table of R (likewise with beta X and -Y).
// ec_recover_batch recovers up to 256 signatures with one inversion mod n
// for every 1/r and one mod p for every result's 1/Z (Montgomery's trick). The doubling is one straight-line function with the
// field elements in locals; r^-1 is a Montgomery power mod n.
//
// Speed (process CPU time, tests/crypto/secp256k1/run.sh bench, same loaded
// host and session): ~2600 ecrecover/s on the 8 x 32 layer this replaced,
// ~4900/s on the 64-bit engine. One call is ~0.2 ms: ~130 doublings at
// ~0.47 us, ~28 mixed (~0.63 us) and ~42 Jacobian (~0.87 us) additions,
// r^-1 ~22 us, the square root and the final inversion ~12 us each.
// crypto/secp256k1_jit.tl (opt-in) runs the k6 point layer, the square root
// and both inversions on generated x86-64 instead (k6_pdbl, k6_pmadd,
// k6_pjadd, k6_v* dispatch to it): ~7.6k -> ~28k ecrecover/s on a Zen 5
// host, ~36 us a call (130 doublings ~70 ns, the additions ~110 / ~150 ns,
// the square root ~2.8 us, each inversion ~1.2 us). With the 1,024-entry
// G table a call is ~23.9 us and a batch of 16 to 256 ~22.2 us a signature
// (public keys only; crypto/drivers/ecrecover_batch_bench.tl, EPYC 9255).
//
// Names are prefixed (sk_, ct_fe_, ct_sc_, ct_sk_, ct_k6_, k6_, pt_, ec_) so
// this file can be concatenated with rt.tl, keccak.tl and others.

const SK_M32 = 4294967295;
const SK_M34 = 17179869183;
const SK_ONES = 18446744073709551615;
const SK_NSLOT = 512;
const SK_LIMBS = 4096;

// Constant slots.
@slots(skf, 1) const SK_P = 0;
@slots(skf, 1) const SK_N = 1;
@slots(skf, 1) const SK_ZERO = 2;
@slots(skf, 1) const SK_ONE = 3;
@slots(skf, 1) const SK_B7 = 4;
@slots(skf, 1) const SK_NM2 = 5;
@slots(skf, 1) const SK_CN = 6;
@slots(skf, 1) const SK_NH = 7;
@slots(skf, 1) const SK_GX = 8;
@slots(skf, 1) const SK_GY = 9;
// GLV endomorphism (lambda * (x, y) = (beta * x, y)) and libsecp256k1's
// split constants: g1, g2 = round(2^384 * b / n), minus_b1, minus_b2.
@slots(skf, 1) const SK_LAM = 10;
@slots(skf, 1) const SK_BETA = 11;
@slots(skf, 1) const SK_MB1 = 12;
@slots(skf, 1) const SK_MB2 = 13;
@slots(skf, 1) const SK_G1 = 14;
@slots(skf, 1) const SK_G2 = 15;
@slots(skf, 1) const SK_C1 = 16;
@slots(skf, 1) const SK_C2 = 17;

// Exponentiation chain temporaries (ct_fe_chain).
@slots(skf, 1) const SK_X2 = 40;
@slots(skf, 1) const SK_X3 = 41;
@slots(skf, 1) const SK_X6 = 42;
@slots(skf, 1) const SK_X9 = 43;
@slots(skf, 1) const SK_X11 = 44;
@slots(skf, 1) const SK_X22 = 45;
@slots(skf, 1) const SK_X44 = 46;
@slots(skf, 1) const SK_X88 = 47;
@slots(skf, 1) const SK_X176 = 48;
@slots(skf, 1) const SK_X220 = 49;
@slots(skf, 1) const SK_X223 = 50;
@slots(skf, 1) const SK_XT = 51;
@slots(skf, 1) const SK_ST = 52;
@slots(skf, 1) const SK_SR = 53;
@slots(skf, 30) const SK_TB = 100;

// ct_pt_dbl temporaries (points are three consecutive slots X, Y, Z; Z = 0
// is the point at infinity).
@slots(skf, 10) const PT_T = 90;

// GLV halves of u1 (G) and u2 (R), and the wNAF scan.
@slots(skf, 1) const EC_A1 = 130;
@slots(skf, 1) const EC_A2 = 131;
@slots(skf, 1) const EC_B1 = 132;
@slots(skf, 1) const EC_B2 = 133;
const EC_NBITS = 132;

// The affine table G, 3G, ..., 127G (constants; k6_init copies it).
@slots(skf, 128) const SK_GTAB = 256;

// ecrecover slots: inputs hash, r, s (raw 256-bit), outputs QX, QY.
@slots(skf, 1) const EC_Z = 20;
@slots(skf, 1) const EC_R = 21;
@slots(skf, 1) const EC_S = 22;
@slots(skf, 1) const EC_QX = 32;
@slots(skf, 1) const EC_QY = 33;
@slots(skf, 4) const EC_V = 26;    // ecrecover locals z, 1/r, u1, u2

@range(SK_M32) var skf: [u64; SK_LIMBS];
@range(SK_M32) var sk_t: [u64; 18];
var sk_u: [u64; 18];
// sk_s holds 32-bit limbs only; the top carry of a sum or fold is sk_sh.
@range(SK_M32) var sk_s: [u64; 8];
@range(SK_M34) var sk_sh: u64;
@range(SK_M32) var sk_d: [u64; 9];
var sk_ready: u64;
var ec_low_s: u64;
var ec_in: [u8; 96];
var ec_out: [u8; 64];

@slots(skf, d)
@pre(d < SK_NSLOT && l0 <= SK_M32 && l1 <= SK_M32 && l2 <= SK_M32 && l3 <= SK_M32 && l4 <= SK_M32 && l5 <= SK_M32 && l6 <= SK_M32 && l7 <= SK_M32)
fn sk_set(d: u64, l0: u64, l1: u64, l2: u64, l3: u64, l4: u64, l5: u64, l6: u64, l7: u64) -> u64 {
    skf[d * 8] = l0;
    skf[d * 8 + 1] = l1;
    skf[d * 8 + 2] = l2;
    skf[d * 8 + 3] = l3;
    skf[d * 8 + 4] = l4;
    skf[d * 8 + 5] = l5;
    skf[d * 8 + 6] = l6;
    skf[d * 8 + 7] = l7;
    return 0;
}

fn sk_init() -> u64 {
    if sk_ready == 1 {
        return 0;
    }
    sk_set(SK_P, 0xfffffc2f, 0xfffffffe, SK_M32, SK_M32, SK_M32, SK_M32, SK_M32, SK_M32);
    sk_set(SK_N, 0xd0364141, 0xbfd25e8c, 0xaf48a03b, 0xbaaedce6, 0xfffffffe, SK_M32, SK_M32, SK_M32);
    sk_set(SK_ZERO, 0, 0, 0, 0, 0, 0, 0, 0);
    sk_set(SK_ONE, 1, 0, 0, 0, 0, 0, 0, 0);
    sk_set(SK_B7, 7, 0, 0, 0, 0, 0, 0, 0);
    sk_set(SK_NM2, 0xd036413f, 0xbfd25e8c, 0xaf48a03b, 0xbaaedce6, 0xfffffffe, SK_M32, SK_M32, SK_M32);
    sk_set(SK_CN, 0x2fc9bebf, 0x402da173, 0x50b75fc4, 0x45512319, 1, 0, 0, 0);
    sk_set(SK_NH, 0x681b20a0, 0xdfe92f46, 0x57a4501d, 0x5d576e73, SK_M32, SK_M32, SK_M32, 0x7fffffff);
    sk_set(SK_GX, 0x16f81798, 0x59f2815b, 0x2dce28d9, 0x029bfcdb, 0xce870b07, 0x55a06295, 0xf9dcbbac, 0x79be667e);
    sk_set(SK_GY, 0xfb10d4b8, 0x9c47d08f, 0xa6855419, 0xfd17b448, 0x0e1108a8, 0x5da4fbfc, 0x26a3c465, 0x483ada77);
    sk_set(SK_LAM, 0x1b23bd72, 0xdf02967c, 0x20816678, 0x122e22ea, 0x8812645a, 0xa5261c02, 0xc05c30e0, 0x5363ad4c);
    sk_set(SK_BETA, 0x719501ee, 0xc1396c28, 0x12f58995, 0x9cf04975, 0xac3434e9, 0x6e64479e, 0x657c0710, 0x7ae96a2b);
    sk_set(SK_MB1, 0x0abfe4c3, 0x6f547fa9, 0x010e8828, 0xe4437ed6, 0x00000000, 0x00000000, 0x00000000, 0x00000000);
    sk_set(SK_MB2, 0x3db1562c, 0xd765cda8, 0x0774346d, 0x8a280ac5, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff);
    sk_set(SK_G1, 0x45dbb031, 0xe893209a, 0x71e8ca7f, 0x3daa8a14, 0x9284eb15, 0xe86c90e4, 0xa7d46bcd, 0x3086d221);
    sk_set(SK_G2, 0x8ac47f71, 0x1571b4ae, 0x9df506c6, 0x221208ac, 0x0abfe4c4, 0x6f547fa9, 0x010e8828, 0xe4437ed6);
    sk_init_gtab();
    sk_ready = 1;
    k6_init();
    return 0;
}

// The affine odd multiples (2j + 1) G, j < 64, x then y (once generated, now
// maintained as source).
fn sk_init_gtab() -> u64 {
    sk_set(SK_GTAB + 0, 0x16f81798, 0x59f2815b, 0x2dce28d9, 0x029bfcdb, 0xce870b07, 0x55a06295, 0xf9dcbbac, 0x79be667e);
    sk_set(SK_GTAB + 1, 0xfb10d4b8, 0x9c47d08f, 0xa6855419, 0xfd17b448, 0x0e1108a8, 0x5da4fbfc, 0x26a3c465, 0x483ada77);
    sk_set(SK_GTAB + 2, 0xbce036f9, 0x8601f113, 0x836f99b0, 0xb531c845, 0xf89d5229, 0x49344f85, 0x9258c310, 0xf9308a01);
    sk_set(SK_GTAB + 3, 0x84b8e672, 0x6cb9fd75, 0x34c2231b, 0x6500a999, 0x2a37f356, 0x0fe337e6, 0x632de814, 0x388f7b0f);
    sk_set(SK_GTAB + 4, 0xb240efe4, 0xcba8d569, 0xdc619ab7, 0xe88b84bd, 0x0a5c5128, 0x55b4a725, 0x1a072093, 0x2f8bde4d);
    sk_set(SK_GTAB + 5, 0xa6ac62d6, 0xdca87d3a, 0xab0d6840, 0xf788271b, 0xa6c9c426, 0xd4dba9dd, 0x36e5e3d6, 0xd8ac2226);
    sk_set(SK_GTAB + 6, 0xcac4f9bc, 0xe92bdded, 0x0330e39c, 0x3d419b7e, 0xf2ea7a0e, 0xa398f365, 0x6e5db4ea, 0x5cbdf064);
    sk_set(SK_GTAB + 7, 0x087264da, 0xa5082628, 0x13fde7b5, 0xa813d0b8, 0x861a54db, 0xa3178d6d, 0xba255960, 0x6aebca40);
    sk_set(SK_GTAB + 8, 0xfc27ccbe, 0xc35f110d, 0x4c57e714, 0xe0979697, 0x9f559abd, 0x09ad178a, 0xf0c7f653, 0xacd484e2);
    sk_set(SK_GTAB + 9, 0xc64f9c37, 0x05cc262a, 0x375f8e0f, 0xadd888a4, 0x763b61e9, 0x64380971, 0xb0a7d9fd, 0xcc338921);
    sk_set(SK_GTAB + 10, 0x5da008cb, 0xbbec1789, 0xe5c17891, 0x5649980b, 0x70c65aac, 0x5ef4246b, 0x58a9411e, 0x774ae7f8);
    sk_set(SK_GTAB + 11, 0xc953c61b, 0x301d74c9, 0xdff9d6a8, 0x372db1e2, 0xd7b7b365, 0x0243dd56, 0xeb6b5e19, 0xd984a032);
    sk_set(SK_GTAB + 12, 0x19405aa8, 0xdeeddf8f, 0x610e58cd, 0xb075fbc6, 0xc3748651, 0xc7d1d205, 0xd975288b, 0xf28773c2);
    sk_set(SK_GTAB + 13, 0xdb03ed81, 0x29b5cb52, 0x521fa91f, 0x3a1a06da, 0x65cdaf47, 0x758212eb, 0x8d880a89, 0x0ab0902e);
    sk_set(SK_GTAB + 14, 0xe27e080e, 0x44adbcf8, 0x3c85f79e, 0x31e5946f, 0x095ff411, 0x5a465ae3, 0x7d43ea96, 0xd7924d4f);
    sk_set(SK_GTAB + 15, 0xf6a26b58, 0xc504dc9f, 0xd896d3a5, 0xea40af2b, 0x28cc6def, 0x83842ec2, 0xa86c72a6, 0x581e2872);
    sk_set(SK_GTAB + 16, 0x4a2d4a34, 0x66e4faa0, 0x79b97687, 0xeb9898ae, 0x07eacf21, 0xa420fee8, 0xdb677750, 0xdefdea4c);
    sk_set(SK_GTAB + 17, 0x9e56eb77, 0xcfb199f6, 0x4a95c0f6, 0xced1f4a0, 0xd2a93dae, 0xe997b0ea, 0x94635168, 0x4211ab06);
    sk_set(SK_GTAB + 18, 0x38385b6c, 0x74756561, 0xd7e86d27, 0xf06acfeb, 0x444f4979, 0x93ef5cff, 0x97a443d2, 0x2b4ea0a7);
    sk_set(SK_GTAB + 19, 0xe5c09b7a, 0xb570c854, 0x50269763, 0x1a01f60c, 0x5a1c8613, 0xb343083b, 0x37945d93, 0x85e89bc0);
    sk_set(SK_GTAB + 20, 0x25be59d5, 0x81340aef, 0x71f81071, 0x1d9ad402, 0x2ce33330, 0x4f93fa33, 0x4cdd1256, 0x352bbf4a);
    sk_set(SK_GTAB + 21, 0xcf81998c, 0x67bd3d8b, 0x71b1039c, 0x4a1b3b2e, 0x9dda3e1f, 0xd59c1825, 0x5348f534, 0x321eb407);
    sk_set(SK_GTAB + 22, 0x4ecacc3f, 0xdc9cdadd, 0xeff5ff29, 0xe42ab8df, 0x59879124, 0x02300105, 0x6b38d11b, 0x2fa2104d);
    sk_set(SK_GTAB + 23, 0x532b7d67, 0x423ba76b, 0xfc882648, 0x181d70ec, 0x5bd5dd80, 0xb6456933, 0x295dd865, 0x02de1068);
    sk_set(SK_GTAB + 24, 0xf5453714, 0x69ca0cd7, 0xe09572e2, 0x263c3d84, 0x66edda83, 0xab21a9b0, 0x09b4d68d, 0x9248279b);
    sk_set(SK_GTAB + 25, 0x97cb3402, 0xe54a32ce, 0x887912ff, 0x3fc0de2a, 0xdea2b1ff, 0x5d1aa71b, 0xf234aade, 0x73016f7b);
    sk_set(SK_GTAB + 26, 0x3dee8729, 0x7e996d44, 0x4bf615c0, 0x2f570e14, 0xb0beb752, 0x8e70132f, 0xe3a8bf27, 0xdaed4f2b);
    sk_set(SK_GTAB + 27, 0x90be1c55, 0xab40e522, 0xf3afa726, 0x3f83c230, 0x7ef8d700, 0xd4a1aca8, 0x7d6c98e8, 0xa69dce4a);
    sk_set(SK_GTAB + 28, 0x7d22e7db, 0xe6a3b5e8, 0xfdf281b0, 0x11ecd9e9, 0xcbb19f90, 0x8acf28d7, 0x065d812e, 0xc44d12c7);
    sk_set(SK_GTAB + 29, 0x0e0e6482, 0xa039063f, 0x1edf61c5, 0x0e106e86, 0xc982fdac, 0x76c45926, 0xce326cdc, 0x2119a460);
    sk_set(SK_GTAB + 30, 0xd269e6b4, 0xb61c65cb, 0x36c28063, 0x152b6953, 0xded60853, 0xc89a20cf, 0xdc698504, 0x6a245bf6);
    sk_set(SK_GTAB + 31, 0x100d8a82, 0xfd5e6348, 0xd0423b6e, 0x8b33ba48, 0xf16a24ad, 0x8b3f5126, 0xc2bd4a70, 0xe022cf42);
    sk_set(SK_GTAB + 32, 0x0d0bd6a5, 0xf95ae57f, 0x0bec1146, 0xce13300b, 0xfe541084, 0xc077e3d2, 0xfd9de627, 0x1697ffa6);
    sk_set(SK_GTAB + 33, 0xd01b2396, 0xadee9d63, 0x9e498ae7, 0xa2cf1500, 0xe4557433, 0x27561506, 0x86806f5d, 0xb9c398f1);
    sk_set(SK_GTAB + 34, 0xf27a7479, 0xf982345e, 0xffb7f61d, 0x9deb8360, 0xe834cb0d, 0x986d0f07, 0x9981718b, 0x605bdb01);
    sk_set(SK_GTAB + 35, 0x056b8c49, 0x3b01e1e9, 0x4fb14db4, 0xc26bfae8, 0xec96fe23, 0x81a78d93, 0xe4f8d206, 0x02972d2d);
    sk_set(SK_GTAB + 36, 0xd87ff33d, 0xfe31c7e9, 0x4959b10c, 0xdcb01c35, 0x5a215e10, 0x7402fdc4, 0x4150bf49, 0x62d14dab);
    sk_set(SK_GTAB + 37, 0x83b25eaf, 0x35f56424, 0x67ab4722, 0x01aa1329, 0x50eed0db, 0x98088a19, 0x8cc5b010, 0x80fc06bd);
    sk_set(SK_GTAB + 38, 0x86308b6f, 0x5e555c2f, 0x6b9b8b42, 0x2c50e9f5, 0xc408e56b, 0xde5b4b06, 0x040f27da, 0x80c60ad0);
    sk_set(SK_GTAB + 39, 0x430bd57a, 0x1aa01f56, 0xbe7024eb, 0xa65eed4c, 0x7fe72f70, 0x26e66bad, 0x1cc5c30f, 0x1c38303f);
    sk_set(SK_GTAB + 40, 0xfa03c8fb, 0x9d5eabb0, 0x87d84704, 0x4cc5dc94, 0x8cc54d34, 0xaa74c634, 0x6167ad54, 0x7a9375ad);
    sk_set(SK_GTAB + 41, 0x224dc7f7, 0x02d499ec, 0x0c70ce2b, 0xbdc59ea1, 0x79269046, 0x09559e0d, 0xeca87269, 0x0d0e3fa9);
    sk_set(SK_GTAB + 42, 0x9bc3ffc9, 0x4bb51f45, 0x9b68df50, 0xbb408ec3, 0x45447a79, 0x907a9ed0, 0xb696b54c, 0xd528ecd9);
    sk_set(SK_GTAB + 43, 0x21409933, 0x063465b5, 0x5c520dbc, 0xbc434540, 0x81fd656e, 0x9966f218, 0x3136e5f9, 0xeecf4125);
    sk_set(SK_GTAB + 44, 0xf8b45963, 0x87231808, 0x4a7ecb13, 0x5266115e, 0xe8ecdad0, 0xea25f514, 0xb5f43412, 0x049370a4);
    sk_set(SK_GTAB + 45, 0x12949c9a, 0xb653052a, 0xbb5b6764, 0x54c3f3af, 0x512fd62a, 0x8b3081b0, 0xafd6ed42, 0x758f3f41);
    sk_set(SK_GTAB + 46, 0xfc345d74, 0xf1c13eb1, 0x0e1498e2, 0x881d811e, 0xd64702ef, 0xd73df930, 0x6ee88cbb, 0x77f23093);
    sk_set(SK_GTAB + 47, 0x671c60d6, 0xbe8eb3c7, 0xd97077cb, 0x96c95330, 0x9ba1b378, 0x0a08266e, 0x7886b640, 0x958ef42a);
    sk_set(SK_GTAB + 48, 0x7739f530, 0xeb28531b, 0xab9d4dba, 0x58c80074, 0x5c7c0bce, 0xea44887e, 0xcc4ce4b9, 0xf2dac991);
    sk_set(SK_GTAB + 49, 0x703a3c37, 0x1a117dba, 0x0598e4fd, 0x9eb5fbeb, 0xec2531df, 0x4da1f32d, 0x3b2f8dad, 0xe0dedc9b);
    sk_set(SK_GTAB + 50, 0xc690d45b, 0xbcba4850, 0xc9dae3de, 0x5a216cdf, 0xbe252012, 0x1b4be8fb, 0x662621fb, 0x463b3d9f);
    sk_set(SK_GTAB + 51, 0x1af7307e, 0x1cb377b0, 0x970a1de3, 0xc622e27c, 0xdd8622d7, 0x43114306, 0x8c296c35, 0x5ed430d7);
    sk_set(SK_GTAB + 52, 0x9998f247, 0xa32496b4, 0x4328a2d1, 0x6b98fac1, 0xff3b5997, 0x09232d4a, 0x44e46e2a, 0xf16f8042);
    sk_set(SK_GTAB + 53, 0xc4e31df6, 0xd6579962, 0x6e5cce26, 0x2a6c53c2, 0xdf4e33d9, 0x13d206fc, 0x82203f7e, 0xcedabd9b);
    sk_set(SK_GTAB + 54, 0x151d41d1, 0x369e15f7, 0xace27c65, 0x5d245315, 0x14311af5, 0xb0352b7a, 0x2dc84563, 0xcaf75427);
    sk_set(SK_GTAB + 55, 0x18a04476, 0xc32f9083, 0x962232a5, 0x5f4fa9b7, 0xa5e46057, 0xa41b643f, 0xef35f5f2, 0xcb474660);
    sk_set(SK_GTAB + 56, 0x6f082120, 0x24497bc8, 0xcb86d7c1, 0x44a09c07, 0x09979d8b, 0xf85d0f17, 0x282cb986, 0x2600ca4b);
    sk_set(SK_GTAB + 57, 0x5a7e4b40, 0x4b0be947, 0xab5f0ef4, 0x5ac6be74, 0xcddbb45d, 0xa693b03f, 0x53c15bd6, 0x4119b887);
    sk_set(SK_GTAB + 58, 0x6998e435, 0xc602a774, 0xe24f7dc8, 0x01c48685, 0xd12220bc, 0x338ec53c, 0xd7e8432c, 0x7635ca72);
    sk_set(SK_GTAB + 59, 0x2c5b9c61, 0xd9e76f30, 0xd57048ba, 0x4ecfc061, 0x0f78e6d7, 0x3d1d5e59, 0x09489d61, 0x091b6496);
    sk_set(SK_GTAB + 60, 0xbf56cc18, 0xc1a50743, 0x79d468fb, 0xb7f2b334, 0xdeee8a66, 0xdbbf4a87, 0xf325570c, 0x754e3239);
    sk_set(SK_GTAB + 61, 0x3c536683, 0x0c5d9809, 0x197a695d, 0x23ee33d0, 0x04ea49a0, 0xb3cd0ed3, 0xe5bda30f, 0x0673fb86);
    sk_set(SK_GTAB + 62, 0x91d9b9e8, 0x9fe26946, 0x1d1c952f, 0x33080066, 0x82d570f0, 0xff57859c, 0x71a1e96a, 0xe3e6bd10);
    sk_set(SK_GTAB + 63, 0x920e37f5, 0x67002af4, 0x93e90c41, 0xa5a22839, 0x379a3cb6, 0x40c0aa58, 0xa394e76f, 0x59c9e0bb);
    sk_set(SK_GTAB + 64, 0xf04aa6eb, 0x4cc47fdc, 0x2ba35f4b, 0xc4ccb1f3, 0x8f732985, 0x26ae73d8, 0x056a0338, 0x186b483d);
    sk_set(SK_GTAB + 65, 0x6e80888b, 0xa4a797f8, 0x895138b4, 0x21fb8090, 0x204180ab, 0x2e17446e, 0xc67cf77e, 0x3b952d32);
    sk_set(SK_GTAB + 66, 0x4ce0963f, 0x1a832172, 0xb737d9c9, 0x5442e6d2, 0xf4be4f72, 0x44c98561, 0xb9876ce5, 0xdf9d70a6);
    sk_set(SK_GTAB + 67, 0xf2ba2417, 0x17b8c45c, 0x20ef9da2, 0xb1572227, 0x5dc39d4a, 0x5f862b78, 0xd84d6ccd, 0x55eb2daf);
    sk_set(SK_GTAB + 68, 0x34ce7143, 0x5de64c5f, 0x849ed899, 0xab52554f, 0xd5dce0f8, 0x497ca815, 0x3c51e87a, 0x5edd5cc2);
    sk_set(SK_GTAB + 69, 0x7399a868, 0xcdc706ab, 0xd17a2905, 0xc13c66c0, 0x30c89ad0, 0x61e8cec0, 0xbc141306, 0xefae9c8d);
    sk_set(SK_GTAB + 70, 0x84614fba, 0x722d362f, 0xc355b17a, 0x7aa3fba1, 0x287e9e77, 0xda12fe02, 0xb6476830, 0x290798c2);
    sk_set(SK_GTAB + 71, 0x41943e7a, 0x6d003afd, 0xdb2a2314, 0x5b29c094, 0xf79af25d, 0x988d00bc, 0xcd440621, 0xe38da76d);
    sk_set(SK_GTAB + 72, 0xf4053b45, 0x62dfdece, 0xe3602573, 0xcd29552f, 0xa150ac39, 0x054754ef, 0x95d9f5b3, 0xaf3c423a);
    sk_set(SK_GTAB + 73, 0x498fd9c6, 0xbc2feded, 0x67a15581, 0xc8cd5aa6, 0xf35cfb40, 0x9a93b0e6, 0x31eb2b74, 0xf98a3fd8);
    sk_set(SK_GTAB + 74, 0xd884249a, 0x8d2fed50, 0x6dcf98df, 0x06bb66b2, 0x99bf2749, 0xcccaa28c, 0xd134e745, 0x766dbb24);
    sk_set(SK_GTAB + 75, 0xcbac5996, 0x2c924f97, 0xfa06cedd, 0x97584a65, 0x80da38b8, 0x8dcc8879, 0xeacbe5e3, 0x744b1152);
    sk_set(SK_GTAB + 76, 0x191abe3e, 0xce92e666, 0x6c596a58, 0x45f7b44f, 0x3784f416, 0xa21277c3, 0x8c94759b, 0x59dbf46f);
    sk_set(SK_GTAB + 77, 0x4a307f6e, 0xd85e216c, 0x7919798c, 0x42ce739a, 0x648309a0, 0x0f4ea6ce, 0x175fbc30, 0xc534ad44);
    sk_set(SK_GTAB + 78, 0x8cfd87b8, 0xb62dc601, 0x1a95e73c, 0xdd647e71, 0x74e9a4a8, 0x305e691e, 0x103c4537, 0xf13ada95);
    sk_set(SK_GTAB + 79, 0xdaf5733d, 0x0778419b, 0x6a75c257, 0x6949e21a, 0x08341f32, 0x63bf4bc8, 0x4ee14de6, 0xe13817b4);
    sk_set(SK_GTAB + 80, 0x5a88522c, 0x48855001, 0x6ebadfb6, 0xda1869c0, 0xc59cca4c, 0x6d4167a2, 0x0e8aced0, 0x7754b4fa);
    sk_set(SK_GTAB + 81, 0x841163a2, 0x37a48b57, 0x0b6cbcc5, 0x8d1e4e35, 0x3020b8fa, 0x224b967c, 0x4e669d82, 0x30e93e86);
    sk_set(SK_GTAB + 82, 0xe2262519, 0xa6828c99, 0xde8041d2, 0x01858f95, 0x6abef9d7, 0xaa3874d4, 0x5990e048, 0x948dcadf);
    sk_set(SK_GTAB + 83, 0x5347d57e, 0xcbba2cae, 0xbd2ef1d2, 0xdf9154ef, 0x24b1bc25, 0xd5d28a32, 0x37f6e597, 0xe491a425);
    sk_set(SK_GTAB + 84, 0x3d7c77ab, 0x70328a8a, 0xac0bfa15, 0xfb224cf5, 0x8202ec37, 0x89c7b48f, 0x50c76c16, 0x79624144);
    sk_set(SK_GTAB + 85, 0x9db83437, 0x60afa5b2, 0x1f04ac57, 0x12507a05, 0x33ef6f6b, 0x0d5c1fc1, 0xc4ffb476, 0x100b610e);
    sk_set(SK_GTAB + 86, 0x37ec47ca, 0xb0dd0851, 0x25b8847b, 0x5a169772, 0x44d91548, 0xb15b1606, 0x34964b54, 0x35140878);
    sk_set(SK_GTAB + 87, 0xde293311, 0x7e7d15a0, 0x15c2378b, 0x6039e77c, 0x8e8127fc, 0x8e1652c4, 0x05620544, 0xef0afbb2);
    sk_set(SK_GTAB + 88, 0x7b527eaf, 0x42943d3f, 0x8df787b4, 0x93e947eb, 0xdd8bc549, 0xc79ce2c9, 0x6b483e4b, 0xd3cc30ad);
    sk_set(SK_GTAB + 89, 0x4eede0a4, 0xafb34db0, 0x90358630, 0x3c2ad462, 0x8f9508ae, 0x89c5e9be, 0xd827278d, 0x8b378a22);
    sk_set(SK_GTAB + 90, 0xf4847610, 0x3975ba0f, 0xb913f649, 0x2b29823d, 0xbfefe08b, 0xce1c78fc, 0x80732860, 0x1624d847);
    sk_set(SK_GTAB + 91, 0x04078575, 0xcc06e2a4, 0x282be4c8, 0x896878f5, 0x6cd9d4ca, 0x0914448c, 0xb6da903e, 0x68651cf9);
    sk_set(SK_GTAB + 92, 0x5fc61cd4, 0x6df7b4fd, 0x5af207da, 0x5192474b, 0x33e62a98, 0x6902c956, 0xa955a8a2, 0x733ce80d);
    sk_set(SK_GTAB + 93, 0x1dc5ea1d, 0xc54673bc, 0x201e4578, 0x3e1ef8e0, 0x8db9fcce, 0x485a4d8b, 0xd2badf7d, 0xf5435a2b);
    sk_set(SK_GTAB + 94, 0xb81c045c, 0xef258dfa, 0x2171e699, 0x8966c509, 0xbbd3b49f, 0xcf1a1c33, 0x54945064, 0x15d94412);
    sk_set(SK_GTAB + 95, 0xefe4070d, 0xfc37bbe9, 0xcebfc685, 0x434800ba, 0x73b84177, 0x34f5137b, 0x69463e72, 0xd56eb30b);
    sk_set(SK_GTAB + 96, 0xd0717940, 0xac138599, 0x9d2b8aaa, 0x1c21417c, 0x5ce70d27, 0xb612136e, 0xec9de675, 0xa1d0fcf2);
    sk_set(SK_GTAB + 97, 0xc197a629, 0x19212d39, 0x4070f3d5, 0x641462a5, 0x309667f2, 0xb2e90737, 0xbcb5a3ca, 0xedd77f50);
    sk_set(SK_GTAB + 98, 0x1cb36980, 0xc7ca3733, 0xe8245c06, 0xa790bade, 0x5f84dbe9, 0x5780c073, 0xc0af8ccc, 0xe22fbe15);
    sk_set(SK_GTAB + 99, 0x7d31da06, 0xe43d06d7, 0x4964799b, 0xa3828915, 0x9f53a1a7, 0x88b430a6, 0xad5cd60c, 0x0a855bab);
    sk_set(SK_GTAB + 100, 0x46cfa9b3, 0x40094522, 0x4704eaa7, 0x69635e39, 0xc1155f5f, 0x0ee13473, 0x9860e8e2, 0x311091dd);
    sk_set(SK_GTAB + 101, 0x286d8374, 0xbd80f0b1, 0x4feee685, 0x871ec5a6, 0x88c06830, 0xffd1f047, 0x87d1f04f, 0x66db656f);
    sk_set(SK_GTAB + 102, 0x2ec2dbdf, 0x1867d423, 0x5a934078, 0x883928b4, 0xd3e6ac24, 0xb31c0442, 0xd301be89, 0x34c1fd04);
    sk_set(SK_GTAB + 103, 0xba73abee, 0xc5321857, 0xb487443d, 0xd57f1cee, 0x30174136, 0x54bd46f7, 0xe97b1b59, 0x09414685);
    sk_set(SK_GTAB + 104, 0x049b8d63, 0xcc2a5e6b, 0xbcd08aff, 0x8d13f3ab, 0x557eb42a, 0x1c14de5b, 0x6b54701c, 0xf219ea5d);
    sk_set(SK_GTAB + 105, 0x400766d1, 0xd8c2962a, 0x07b27fb8, 0xf4b08d3c, 0x4cccf6b1, 0xf73af454, 0xe83d40b0, 0x4cb95957);
    sk_set(SK_GTAB + 106, 0x69a0b448, 0x72369124, 0xbca62708, 0x543a5490, 0x8f45de26, 0xb1f683db, 0x74a8fbaa, 0xd7b8740f);
    sk_set(SK_GTAB + 107, 0xeaa4593b, 0x411e0315, 0xd3c049b3, 0xff15db5e, 0x7ad4717e, 0xe1010f33, 0x28d9c92e, 0xfa779681);
    sk_set(SK_GTAB + 108, 0x1aa824bf, 0x9fe4d309, 0xabdd9428, 0xad5bcd32, 0xd3a3335e, 0xf86f7c98, 0x2f8f6f0e, 0x32d31c22);
    sk_set(SK_GTAB + 109, 0x462e1661, 0x118d14b8, 0x6f26e961, 0x2e6dac9e, 0x15b9e1da, 0x9ccd3d79, 0x892156e3, 0x5f3032f5);
    sk_set(SK_GTAB + 110, 0xc18347b5, 0x340f86cb, 0xd59592c4, 0x8793d77c, 0x5d9831ea, 0x71045a15, 0x914ab326, 0x7461f371);
    sk_set(SK_GTAB + 111, 0xcc092ff6, 0xb39847b3, 0x0c986ea6, 0x2eee1ff5, 0x0aa44254, 0xcbdddcae, 0x8b96bec0, 0x8ec0ba23);
    sk_set(SK_GTAB + 112, 0xd7b2b2d6, 0x287698ba, 0x3e67453d, 0x6d716b2c, 0xaa38206a, 0x74356a25, 0x1df18600, 0xee079adb);
    sk_set(SK_GTAB + 113, 0xec1c8c1e, 0xebaac479, 0xf04c4e25, 0xa446989a, 0xecc5f9f6, 0x4c5f37e0, 0xafe3be5c, 0x8dc2412a);
    sk_set(SK_GTAB + 114, 0xba9da6b5, 0x2bfd8616, 0x874c9dc7, 0xe65de331, 0x2ee620f7, 0x467b1830, 0x47ec83f0, 0x16ec93e4);
    sk_set(SK_GTAB + 115, 0x25b0674d, 0x9626778e, 0x50e49713, 0x9d58186a, 0xca5804a3, 0xd0e8c2a7, 0x0e62fb40, 0x5e463115);
    sk_set(SK_GTAB + 116, 0xd537bd99, 0x85b96065, 0xf98b6aa4, 0xd8855897, 0xafa70b6b, 0x38978290, 0xc245f6f0, 0xeaa5f980);
    sk_set(SK_GTAB + 117, 0x4edc07dc, 0xb1804102, 0x7e6ea67f, 0xd784869d, 0x1c994624, 0x19a52839, 0x292c2e08, 0xf65f5d3e);
    sk_set(SK_GTAB + 118, 0x35a49f51, 0xa96c4b6b, 0x7151342e, 0x58ae0487, 0x0a024399, 0x692ee191, 0x544ac132, 0x078c9407);
    sk_set(SK_GTAB + 119, 0x94a3ddb4, 0x62b675f1, 0x3c064d24, 0xfa1fbd58, 0x539a5e68, 0xd5404795, 0x69eb9b85, 0xf3e03191);
    sk_set(SK_GTAB + 120, 0x702857a5, 0x726578d9, 0x7a6fc688, 0x01cdc8ae, 0x431aea00, 0x16dcd838, 0x19a1a770, 0x494f4be2);
    sk_set(SK_GTAB + 121, 0x880d562c, 0x55f4b031, 0xd767ed6e, 0xf925ce30, 0x5e36ba2a, 0x39ba7f07, 0x9283a5f3, 0x42242a96);
    sk_set(SK_GTAB + 122, 0x5c1fe9b5, 0xbf4c1e66, 0x58faa70e, 0xd28211ea, 0x144ea549, 0x6bc7f2f5, 0x0da6d86c, 0xa598a803);
    sk_set(SK_GTAB + 123, 0x2d864e6b, 0x10026dbd, 0x5b35f86a, 0x23fc63b6, 0x40737aec, 0x7e4b4a71, 0x84822c30, 0x204b5d6f);
    sk_set(SK_GTAB + 124, 0x58595997, 0x4dbadc3e, 0x12570a18, 0x208f020f, 0x2dbeafec, 0x09192f5f, 0x5abb2b5d, 0xc4191636);
    sk_set(SK_GTAB + 125, 0x58fa9913, 0xed16e96b, 0x0f34bfc0, 0xd5caf945, 0x28984989, 0x49d245b3, 0xd0087efa, 0x04f14351);
    sk_set(SK_GTAB + 126, 0x14742881, 0xe4c73a55, 0xe0a36acf, 0x92a2e0d2, 0xda03bc5b, 0x5a724604, 0xa586fa47, 0x841d6063);
    sk_set(SK_GTAB + 127, 0x1a8d6154, 0xe7a36de0, 0x744c169c, 0xe62562d6, 0xc7543698, 0x1904f9a1, 0x9c0659e8, 0x073867f5);
    return 0;
}

// ---- generic constant-time limb helpers ----

// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_sk_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        skf[d * 8 + i] = skf[a * 8 + i];
        i = i + 1;
    }
    return 0;
}

// d = flag ? a : d, for flag in {0, 1}.
// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_sk_cmov(d: u64, a: u64, flag: u64) -> u64 {
    let m = wsub(0, flag);
    let i = 0;
    while i < 8 fuel 8 {
        skf[d * 8 + i] = (skf[a * 8 + i] & m) | (skf[d * 8 + i] & (m ^ SK_ONES));
        i = i + 1;
    }
    return 0;
}

// 1 if a is zero, else 0.
// ct-public: a
@slots(skf, a)
@pre(a < SK_NSLOT)
fn ct_sk_iszero(a: u64) -> u64 {
    let acc = 0;
    let i = 0;
    while i < 8 fuel 8 {
        acc = acc | skf[a * 8 + i];
        i = i + 1;
    }
    return 1 ^ ((acc | wsub(0, acc)) >> 63);
}

// 1 if a == b, else 0.
// ct-public: a b
@slots(skf, a, b)
@pre(a < SK_NSLOT && b < SK_NSLOT)
fn ct_sk_eq(a: u64, b: u64) -> u64 {
    let acc = 0;
    let i = 0;
    while i < 8 fuel 8 {
        acc = acc | (skf[a * 8 + i] ^ skf[b * 8 + i]);
        i = i + 1;
    }
    return 1 ^ ((acc | wsub(0, acc)) >> 63);
}

// 1 if a < b (as 256-bit integers), else 0.
// ct-public: a b
@slots(skf, a, b)
@pre(a < SK_NSLOT && b < SK_NSLOT)
fn ct_sk_lt(a: u64, b: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < 8 fuel 8 {
        let t = wsub(wsub(skf[a * 8 + i], skf[b * 8 + i]), w);
        w = t >> 63;
        i = i + 1;
    }
    return w;
}

// d = sk_s (9 limbs, value < 2m) reduced once by modulus slot m.
// ct-public: d m
@slots(skf, d, m)
@pre(d < SK_NSLOT && m < SK_NSLOT)
fn ct_sk_csub(d: u64, m: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < 8 fuel 8 {
        let t = wsub(wsub(sk_s[i], skf[m * 8 + i]), w);
        sk_d[i] = t & SK_M32;
        w = t >> 63;
        i = i + 1;
    }
    let bw = wsub(sk_sh, w) >> 63;
    let mk = wsub(0, bw);
    i = 0;
    while i < 8 fuel 8 {
        skf[d * 8 + i] = (sk_s[i] & mk) | (sk_d[i] & (mk ^ SK_ONES));
        i = i + 1;
    }
    return 0;
}

// d = a + b mod m (a, b < m).
// ct-public: d a b m
@slots(skf, d, a, b, m)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT && m < SK_NSLOT)
fn ct_sk_add(d: u64, a: u64, b: u64, m: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < 8 fuel 8 {
        let v = skf[a * 8 + i] + skf[b * 8 + i] + c;
        sk_s[i] = v & SK_M32;
        c = v >> 32;
        i = i + 1;
    }
    sk_sh = c;
    ct_sk_csub(d, m);
    return 0;
}

// d = a - b mod m (a, b < m).
// ct-public: d a b m
@slots(skf, d, a, b, m)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT && m < SK_NSLOT)
fn ct_sk_sub(d: u64, a: u64, b: u64, m: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < 8 fuel 8 {
        let t = wsub(wsub(skf[a * 8 + i], skf[b * 8 + i]), w);
        sk_s[i] = t & SK_M32;
        w = t >> 63;
        i = i + 1;
    }
    let mk = wsub(0, w);
    let c = 0;
    i = 0;
    while i < 8 fuel 8 {
        let v = sk_s[i] + (skf[m * 8 + i] & mk) + c;
        skf[d * 8 + i] = v & SK_M32;
        c = v >> 32;
        i = i + 1;
    }
    return 0;
}

// sk_t[0..17] = a * b as normalized 32-bit limbs: straight-line column
// sums in locals (lk takes the low halves of column k, hk the high halves
// of column k - 1, each at most 8 terms below 2^32).
// ct-public: a b
@slots(skf, a, b)
@pre(a < SK_NSLOT && b < SK_NSLOT)
fn ct_sk_mulraw(a: u64, b: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let b0 = skf[b * 8 + 0];
    let b1 = skf[b * 8 + 1];
    let b2 = skf[b * 8 + 2];
    let b3 = skf[b * 8 + 3];
    let b4 = skf[b * 8 + 4];
    let b5 = skf[b * 8 + 5];
    let b6 = skf[b * 8 + 6];
    let b7 = skf[b * 8 + 7];
    let l0 = 0;
    let l1 = 0;
    let l2 = 0;
    let l3 = 0;
    let l4 = 0;
    let l5 = 0;
    let l6 = 0;
    let l7 = 0;
    let l8 = 0;
    let l9 = 0;
    let l10 = 0;
    let l11 = 0;
    let l12 = 0;
    let l13 = 0;
    let l14 = 0;
    let h1 = 0;
    let h2 = 0;
    let h3 = 0;
    let h4 = 0;
    let h5 = 0;
    let h6 = 0;
    let h7 = 0;
    let h8 = 0;
    let h9 = 0;
    let h10 = 0;
    let h11 = 0;
    let h12 = 0;
    let h13 = 0;
    let h14 = 0;
    let h15 = 0;
    let p = 0;
    p = a0 * b0;
    l0 = l0 + (p & SK_M32);
    h1 = h1 + (p >> 32);
    p = a0 * b1;
    l1 = l1 + (p & SK_M32);
    h2 = h2 + (p >> 32);
    p = a0 * b2;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a0 * b3;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a0 * b4;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a0 * b5;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a0 * b6;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a0 * b7;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a1 * b0;
    l1 = l1 + (p & SK_M32);
    h2 = h2 + (p >> 32);
    p = a1 * b1;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a1 * b2;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a1 * b3;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a1 * b4;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a1 * b5;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a1 * b6;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a1 * b7;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a2 * b0;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a2 * b1;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a2 * b2;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a2 * b3;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a2 * b4;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a2 * b5;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a2 * b6;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a2 * b7;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a3 * b0;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a3 * b1;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a3 * b2;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a3 * b3;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a3 * b4;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a3 * b5;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a3 * b6;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a3 * b7;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a4 * b0;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a4 * b1;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a4 * b2;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a4 * b3;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a4 * b4;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a4 * b5;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a4 * b6;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a4 * b7;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a5 * b0;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a5 * b1;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a5 * b2;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a5 * b3;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a5 * b4;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a5 * b5;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a5 * b6;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a5 * b7;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * b0;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a6 * b1;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a6 * b2;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a6 * b3;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a6 * b4;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a6 * b5;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a6 * b6;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * b7;
    l13 = l13 + (p & SK_M32);
    h14 = h14 + (p >> 32);
    p = a7 * b0;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a7 * b1;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a7 * b2;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a7 * b3;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a7 * b4;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a7 * b5;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a7 * b6;
    l13 = l13 + (p & SK_M32);
    h14 = h14 + (p >> 32);
    p = a7 * b7;
    l14 = l14 + (p & SK_M32);
    h15 = h15 + (p >> 32);
    let v = l0;
    sk_t[0] = v & SK_M32;
    let c = v >> 32;
    v = l1 + h1 + c;
    sk_t[1] = v & SK_M32;
    c = v >> 32;
    v = l2 + h2 + c;
    sk_t[2] = v & SK_M32;
    c = v >> 32;
    v = l3 + h3 + c;
    sk_t[3] = v & SK_M32;
    c = v >> 32;
    v = l4 + h4 + c;
    sk_t[4] = v & SK_M32;
    c = v >> 32;
    v = l5 + h5 + c;
    sk_t[5] = v & SK_M32;
    c = v >> 32;
    v = l6 + h6 + c;
    sk_t[6] = v & SK_M32;
    c = v >> 32;
    v = l7 + h7 + c;
    sk_t[7] = v & SK_M32;
    c = v >> 32;
    v = l8 + h8 + c;
    sk_t[8] = v & SK_M32;
    c = v >> 32;
    v = l9 + h9 + c;
    sk_t[9] = v & SK_M32;
    c = v >> 32;
    v = l10 + h10 + c;
    sk_t[10] = v & SK_M32;
    c = v >> 32;
    v = l11 + h11 + c;
    sk_t[11] = v & SK_M32;
    c = v >> 32;
    v = l12 + h12 + c;
    sk_t[12] = v & SK_M32;
    c = v >> 32;
    v = l13 + h13 + c;
    sk_t[13] = v & SK_M32;
    c = v >> 32;
    v = l14 + h14 + c;
    sk_t[14] = v & SK_M32;
    c = v >> 32;
    v = h15 + c;
    sk_t[15] = v & SK_M32;
    c = v >> 32;
    sk_t[16] = c;
    sk_t[17] = 0;
    return 0;
}

// ---- Fp: special-form reduction, 2^256 = 2^32 + 977 (mod p) ----

// Folds sk_sh back into sk_s[0..8].
fn ct_sk_foldp() -> u64 {
    let h = sk_sh;
    let v = sk_s[0] + h * 977;
    sk_s[0] = v & SK_M32;
    let c = v >> 32;
    v = sk_s[1] + h + c;
    sk_s[1] = v & SK_M32;
    c = v >> 32;
    let i = 2;
    while i < 8 fuel 6 {
        v = sk_s[i] + c;
        sk_s[i] = v & SK_M32;
        c = v >> 32;
        i = i + 1;
    }
    sk_sh = c;
    return 0;
}

// d = sk_t[0..16] mod p.
// ct-public: d
@slots(skf, d)
@pre(d < SK_NSLOT)
fn ct_sk_redp(d: u64) -> u64 {
    let c = 0;
    let prev = 0;
    let i = 0;
    while i < 8 fuel 8 {
        let h = sk_t[8 + i];
        let v = sk_t[i] + h * 977 + prev + c;
        sk_s[i] = v & SK_M32;
        c = v >> 32;
        prev = h;
        i = i + 1;
    }
    sk_sh = c + prev;
    ct_sk_foldp();
    ct_sk_foldp();
    ct_sk_csub(d, SK_P);
    return 0;
}



// Straight-line limb code (once generated, now maintained as source).
// ct-public: d a b
@slots(skf, d, a, b)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT)
fn ct_fe_mul(d: u64, a: u64, b: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let b0 = skf[b * 8 + 0];
    let b1 = skf[b * 8 + 1];
    let b2 = skf[b * 8 + 2];
    let b3 = skf[b * 8 + 3];
    let b4 = skf[b * 8 + 4];
    let b5 = skf[b * 8 + 5];
    let b6 = skf[b * 8 + 6];
    let b7 = skf[b * 8 + 7];
    let l0 = 0;
    let l1 = 0;
    let l2 = 0;
    let l3 = 0;
    let l4 = 0;
    let l5 = 0;
    let l6 = 0;
    let l7 = 0;
    let l8 = 0;
    let l9 = 0;
    let l10 = 0;
    let l11 = 0;
    let l12 = 0;
    let l13 = 0;
    let l14 = 0;
    let l15 = 0;
    let h0 = 0;
    let h1 = 0;
    let h2 = 0;
    let h3 = 0;
    let h4 = 0;
    let h5 = 0;
    let h6 = 0;
    let h7 = 0;
    let h8 = 0;
    let h9 = 0;
    let h10 = 0;
    let h11 = 0;
    let h12 = 0;
    let h13 = 0;
    let h14 = 0;
    let h15 = 0;
    let h16 = 0;
    let p = 0;
    p = a0 * b0;
    l0 = l0 + (p & SK_M32);
    h1 = h1 + (p >> 32);
    p = a0 * b1;
    l1 = l1 + (p & SK_M32);
    h2 = h2 + (p >> 32);
    p = a0 * b2;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a0 * b3;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a0 * b4;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a0 * b5;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a0 * b6;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a0 * b7;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a1 * b0;
    l1 = l1 + (p & SK_M32);
    h2 = h2 + (p >> 32);
    p = a1 * b1;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a1 * b2;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a1 * b3;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a1 * b4;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a1 * b5;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a1 * b6;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a1 * b7;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a2 * b0;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a2 * b1;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a2 * b2;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a2 * b3;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a2 * b4;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a2 * b5;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a2 * b6;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a2 * b7;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a3 * b0;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a3 * b1;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a3 * b2;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a3 * b3;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a3 * b4;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a3 * b5;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a3 * b6;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a3 * b7;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a4 * b0;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a4 * b1;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a4 * b2;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a4 * b3;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a4 * b4;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a4 * b5;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a4 * b6;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a4 * b7;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a5 * b0;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a5 * b1;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a5 * b2;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a5 * b3;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a5 * b4;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a5 * b5;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a5 * b6;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a5 * b7;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * b0;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a6 * b1;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a6 * b2;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a6 * b3;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a6 * b4;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a6 * b5;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a6 * b6;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * b7;
    l13 = l13 + (p & SK_M32);
    h14 = h14 + (p >> 32);
    p = a7 * b0;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a7 * b1;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a7 * b2;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a7 * b3;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a7 * b4;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a7 * b5;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a7 * b6;
    l13 = l13 + (p & SK_M32);
    h14 = h14 + (p >> 32);
    p = a7 * b7;
    l14 = l14 + (p & SK_M32);
    h15 = h15 + (p >> 32);
    let c = 0;
    let v = 0;
    v = l0 + h0 + c;
    let t0 = v & SK_M32;
    c = v >> 32;
    v = l1 + h1 + c;
    let t1 = v & SK_M32;
    c = v >> 32;
    v = l2 + h2 + c;
    let t2 = v & SK_M32;
    c = v >> 32;
    v = l3 + h3 + c;
    let t3 = v & SK_M32;
    c = v >> 32;
    v = l4 + h4 + c;
    let t4 = v & SK_M32;
    c = v >> 32;
    v = l5 + h5 + c;
    let t5 = v & SK_M32;
    c = v >> 32;
    v = l6 + h6 + c;
    let t6 = v & SK_M32;
    c = v >> 32;
    v = l7 + h7 + c;
    let t7 = v & SK_M32;
    c = v >> 32;
    v = l8 + h8 + c;
    let t8 = v & SK_M32;
    c = v >> 32;
    v = l9 + h9 + c;
    let t9 = v & SK_M32;
    c = v >> 32;
    v = l10 + h10 + c;
    let t10 = v & SK_M32;
    c = v >> 32;
    v = l11 + h11 + c;
    let t11 = v & SK_M32;
    c = v >> 32;
    v = l12 + h12 + c;
    let t12 = v & SK_M32;
    c = v >> 32;
    v = l13 + h13 + c;
    let t13 = v & SK_M32;
    c = v >> 32;
    v = l14 + h14 + c;
    let t14 = v & SK_M32;
    c = v >> 32;
    v = l15 + h15 + c;
    let t15 = v & SK_M32;
    c = v >> 32;
    c = 0;
    v = t0 + t8 * 977 + c;
    let r0 = v & SK_M32;
    c = v >> 32;
    v = t1 + t9 * 977 + t8 + c;
    let r1 = v & SK_M32;
    c = v >> 32;
    v = t2 + t10 * 977 + t9 + c;
    let r2 = v & SK_M32;
    c = v >> 32;
    v = t3 + t11 * 977 + t10 + c;
    let r3 = v & SK_M32;
    c = v >> 32;
    v = t4 + t12 * 977 + t11 + c;
    let r4 = v & SK_M32;
    c = v >> 32;
    v = t5 + t13 * 977 + t12 + c;
    let r5 = v & SK_M32;
    c = v >> 32;
    v = t6 + t14 * 977 + t13 + c;
    let r6 = v & SK_M32;
    c = v >> 32;
    v = t7 + t15 * 977 + t14 + c;
    let r7 = v & SK_M32;
    c = v >> 32;
    let r8 = c + t15;
    v = r0 + r8 * 977;
    r0 = v & SK_M32;
    c = v >> 32;
    v = r1 + r8 + c;
    r1 = v & SK_M32;
    c = v >> 32;
    v = r2 + c;
    r2 = v & SK_M32;
    c = v >> 32;
    v = r3 + c;
    r3 = v & SK_M32;
    c = v >> 32;
    v = r4 + c;
    r4 = v & SK_M32;
    c = v >> 32;
    v = r5 + c;
    r5 = v & SK_M32;
    c = v >> 32;
    v = r6 + c;
    r6 = v & SK_M32;
    c = v >> 32;
    v = r7 + c;
    r7 = v & SK_M32;
    c = v >> 32;
    r8 = c;
    v = r0 + r8 * 977;
    r0 = v & SK_M32;
    c = v >> 32;
    v = r1 + r8 + c;
    r1 = v & SK_M32;
    c = v >> 32;
    v = r2 + c;
    r2 = v & SK_M32;
    c = v >> 32;
    v = r3 + c;
    r3 = v & SK_M32;
    c = v >> 32;
    v = r4 + c;
    r4 = v & SK_M32;
    c = v >> 32;
    v = r5 + c;
    r5 = v & SK_M32;
    c = v >> 32;
    v = r6 + c;
    r6 = v & SK_M32;
    c = v >> 32;
    v = r7 + c;
    r7 = v & SK_M32;
    c = v >> 32;
    r8 = c;
    let w = 0;
    v = wsub(wsub(r0, 4294966319), w);
    let e0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r1, 4294967294), w);
    let e1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r2, 4294967295), w);
    let e2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r3, 4294967295), w);
    let e3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r4, 4294967295), w);
    let e4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r5, 4294967295), w);
    let e5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r6, 4294967295), w);
    let e6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r7, 4294967295), w);
    let e7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, wsub(r8, w) >> 63);
    let nk = mk ^ SK_ONES;
    skf[d * 8 + 0] = (r0 & mk) | (e0 & nk);
    skf[d * 8 + 1] = (r1 & mk) | (e1 & nk);
    skf[d * 8 + 2] = (r2 & mk) | (e2 & nk);
    skf[d * 8 + 3] = (r3 & mk) | (e3 & nk);
    skf[d * 8 + 4] = (r4 & mk) | (e4 & nk);
    skf[d * 8 + 5] = (r5 & mk) | (e5 & nk);
    skf[d * 8 + 6] = (r6 & mk) | (e6 & nk);
    skf[d * 8 + 7] = (r7 & mk) | (e7 & nk);
    return 0;
}

// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_fe_sqr(d: u64, a: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let l0 = 0;
    let l1 = 0;
    let l2 = 0;
    let l3 = 0;
    let l4 = 0;
    let l5 = 0;
    let l6 = 0;
    let l7 = 0;
    let l8 = 0;
    let l9 = 0;
    let l10 = 0;
    let l11 = 0;
    let l12 = 0;
    let l13 = 0;
    let l14 = 0;
    let l15 = 0;
    let h0 = 0;
    let h1 = 0;
    let h2 = 0;
    let h3 = 0;
    let h4 = 0;
    let h5 = 0;
    let h6 = 0;
    let h7 = 0;
    let h8 = 0;
    let h9 = 0;
    let h10 = 0;
    let h11 = 0;
    let h12 = 0;
    let h13 = 0;
    let h14 = 0;
    let h15 = 0;
    let h16 = 0;
    let p = 0;
    p = a0 * a0;
    l0 = l0 + (p & SK_M32);
    h1 = h1 + (p >> 32);
    p = a0 * a1;
    l1 = l1 + ((p & SK_M32) << 1);
    h2 = h2 + ((p >> 32) << 1);
    p = a0 * a2;
    l2 = l2 + ((p & SK_M32) << 1);
    h3 = h3 + ((p >> 32) << 1);
    p = a0 * a3;
    l3 = l3 + ((p & SK_M32) << 1);
    h4 = h4 + ((p >> 32) << 1);
    p = a0 * a4;
    l4 = l4 + ((p & SK_M32) << 1);
    h5 = h5 + ((p >> 32) << 1);
    p = a0 * a5;
    l5 = l5 + ((p & SK_M32) << 1);
    h6 = h6 + ((p >> 32) << 1);
    p = a0 * a6;
    l6 = l6 + ((p & SK_M32) << 1);
    h7 = h7 + ((p >> 32) << 1);
    p = a0 * a7;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a1 * a1;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a1 * a2;
    l3 = l3 + ((p & SK_M32) << 1);
    h4 = h4 + ((p >> 32) << 1);
    p = a1 * a3;
    l4 = l4 + ((p & SK_M32) << 1);
    h5 = h5 + ((p >> 32) << 1);
    p = a1 * a4;
    l5 = l5 + ((p & SK_M32) << 1);
    h6 = h6 + ((p >> 32) << 1);
    p = a1 * a5;
    l6 = l6 + ((p & SK_M32) << 1);
    h7 = h7 + ((p >> 32) << 1);
    p = a1 * a6;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a1 * a7;
    l8 = l8 + ((p & SK_M32) << 1);
    h9 = h9 + ((p >> 32) << 1);
    p = a2 * a2;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a2 * a3;
    l5 = l5 + ((p & SK_M32) << 1);
    h6 = h6 + ((p >> 32) << 1);
    p = a2 * a4;
    l6 = l6 + ((p & SK_M32) << 1);
    h7 = h7 + ((p >> 32) << 1);
    p = a2 * a5;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a2 * a6;
    l8 = l8 + ((p & SK_M32) << 1);
    h9 = h9 + ((p >> 32) << 1);
    p = a2 * a7;
    l9 = l9 + ((p & SK_M32) << 1);
    h10 = h10 + ((p >> 32) << 1);
    p = a3 * a3;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a3 * a4;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a3 * a5;
    l8 = l8 + ((p & SK_M32) << 1);
    h9 = h9 + ((p >> 32) << 1);
    p = a3 * a6;
    l9 = l9 + ((p & SK_M32) << 1);
    h10 = h10 + ((p >> 32) << 1);
    p = a3 * a7;
    l10 = l10 + ((p & SK_M32) << 1);
    h11 = h11 + ((p >> 32) << 1);
    p = a4 * a4;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a4 * a5;
    l9 = l9 + ((p & SK_M32) << 1);
    h10 = h10 + ((p >> 32) << 1);
    p = a4 * a6;
    l10 = l10 + ((p & SK_M32) << 1);
    h11 = h11 + ((p >> 32) << 1);
    p = a4 * a7;
    l11 = l11 + ((p & SK_M32) << 1);
    h12 = h12 + ((p >> 32) << 1);
    p = a5 * a5;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a5 * a6;
    l11 = l11 + ((p & SK_M32) << 1);
    h12 = h12 + ((p >> 32) << 1);
    p = a5 * a7;
    l12 = l12 + ((p & SK_M32) << 1);
    h13 = h13 + ((p >> 32) << 1);
    p = a6 * a6;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * a7;
    l13 = l13 + ((p & SK_M32) << 1);
    h14 = h14 + ((p >> 32) << 1);
    p = a7 * a7;
    l14 = l14 + (p & SK_M32);
    h15 = h15 + (p >> 32);
    let c = 0;
    let v = 0;
    v = l0 + h0 + c;
    let t0 = v & SK_M32;
    c = v >> 32;
    v = l1 + h1 + c;
    let t1 = v & SK_M32;
    c = v >> 32;
    v = l2 + h2 + c;
    let t2 = v & SK_M32;
    c = v >> 32;
    v = l3 + h3 + c;
    let t3 = v & SK_M32;
    c = v >> 32;
    v = l4 + h4 + c;
    let t4 = v & SK_M32;
    c = v >> 32;
    v = l5 + h5 + c;
    let t5 = v & SK_M32;
    c = v >> 32;
    v = l6 + h6 + c;
    let t6 = v & SK_M32;
    c = v >> 32;
    v = l7 + h7 + c;
    let t7 = v & SK_M32;
    c = v >> 32;
    v = l8 + h8 + c;
    let t8 = v & SK_M32;
    c = v >> 32;
    v = l9 + h9 + c;
    let t9 = v & SK_M32;
    c = v >> 32;
    v = l10 + h10 + c;
    let t10 = v & SK_M32;
    c = v >> 32;
    v = l11 + h11 + c;
    let t11 = v & SK_M32;
    c = v >> 32;
    v = l12 + h12 + c;
    let t12 = v & SK_M32;
    c = v >> 32;
    v = l13 + h13 + c;
    let t13 = v & SK_M32;
    c = v >> 32;
    v = l14 + h14 + c;
    let t14 = v & SK_M32;
    c = v >> 32;
    v = l15 + h15 + c;
    let t15 = v & SK_M32;
    c = v >> 32;
    c = 0;
    v = t0 + t8 * 977 + c;
    let r0 = v & SK_M32;
    c = v >> 32;
    v = t1 + t9 * 977 + t8 + c;
    let r1 = v & SK_M32;
    c = v >> 32;
    v = t2 + t10 * 977 + t9 + c;
    let r2 = v & SK_M32;
    c = v >> 32;
    v = t3 + t11 * 977 + t10 + c;
    let r3 = v & SK_M32;
    c = v >> 32;
    v = t4 + t12 * 977 + t11 + c;
    let r4 = v & SK_M32;
    c = v >> 32;
    v = t5 + t13 * 977 + t12 + c;
    let r5 = v & SK_M32;
    c = v >> 32;
    v = t6 + t14 * 977 + t13 + c;
    let r6 = v & SK_M32;
    c = v >> 32;
    v = t7 + t15 * 977 + t14 + c;
    let r7 = v & SK_M32;
    c = v >> 32;
    let r8 = c + t15;
    v = r0 + r8 * 977;
    r0 = v & SK_M32;
    c = v >> 32;
    v = r1 + r8 + c;
    r1 = v & SK_M32;
    c = v >> 32;
    v = r2 + c;
    r2 = v & SK_M32;
    c = v >> 32;
    v = r3 + c;
    r3 = v & SK_M32;
    c = v >> 32;
    v = r4 + c;
    r4 = v & SK_M32;
    c = v >> 32;
    v = r5 + c;
    r5 = v & SK_M32;
    c = v >> 32;
    v = r6 + c;
    r6 = v & SK_M32;
    c = v >> 32;
    v = r7 + c;
    r7 = v & SK_M32;
    c = v >> 32;
    r8 = c;
    v = r0 + r8 * 977;
    r0 = v & SK_M32;
    c = v >> 32;
    v = r1 + r8 + c;
    r1 = v & SK_M32;
    c = v >> 32;
    v = r2 + c;
    r2 = v & SK_M32;
    c = v >> 32;
    v = r3 + c;
    r3 = v & SK_M32;
    c = v >> 32;
    v = r4 + c;
    r4 = v & SK_M32;
    c = v >> 32;
    v = r5 + c;
    r5 = v & SK_M32;
    c = v >> 32;
    v = r6 + c;
    r6 = v & SK_M32;
    c = v >> 32;
    v = r7 + c;
    r7 = v & SK_M32;
    c = v >> 32;
    r8 = c;
    let w = 0;
    v = wsub(wsub(r0, 4294966319), w);
    let e0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r1, 4294967294), w);
    let e1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r2, 4294967295), w);
    let e2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r3, 4294967295), w);
    let e3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r4, 4294967295), w);
    let e4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r5, 4294967295), w);
    let e5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r6, 4294967295), w);
    let e6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(r7, 4294967295), w);
    let e7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, wsub(r8, w) >> 63);
    let nk = mk ^ SK_ONES;
    skf[d * 8 + 0] = (r0 & mk) | (e0 & nk);
    skf[d * 8 + 1] = (r1 & mk) | (e1 & nk);
    skf[d * 8 + 2] = (r2 & mk) | (e2 & nk);
    skf[d * 8 + 3] = (r3 & mk) | (e3 & nk);
    skf[d * 8 + 4] = (r4 & mk) | (e4 & nk);
    skf[d * 8 + 5] = (r5 & mk) | (e5 & nk);
    skf[d * 8 + 6] = (r6 & mk) | (e6 & nk);
    skf[d * 8 + 7] = (r7 & mk) | (e7 & nk);
    return 0;
}

// d = a * b mod n: schoolbook product, folds by c = 2^256 - n until the
// value is below 2^256, then one conditional subtraction.
// ct-public: d a b
@slots(skf, d, a, b)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT)
fn ct_sc_mul(d: u64, a: u64, b: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let b0 = skf[b * 8 + 0];
    let b1 = skf[b * 8 + 1];
    let b2 = skf[b * 8 + 2];
    let b3 = skf[b * 8 + 3];
    let b4 = skf[b * 8 + 4];
    let b5 = skf[b * 8 + 5];
    let b6 = skf[b * 8 + 6];
    let b7 = skf[b * 8 + 7];
    let l0 = 0;
    let l1 = 0;
    let l2 = 0;
    let l3 = 0;
    let l4 = 0;
    let l5 = 0;
    let l6 = 0;
    let l7 = 0;
    let l8 = 0;
    let l9 = 0;
    let l10 = 0;
    let l11 = 0;
    let l12 = 0;
    let l13 = 0;
    let l14 = 0;
    let l15 = 0;
    let h0 = 0;
    let h1 = 0;
    let h2 = 0;
    let h3 = 0;
    let h4 = 0;
    let h5 = 0;
    let h6 = 0;
    let h7 = 0;
    let h8 = 0;
    let h9 = 0;
    let h10 = 0;
    let h11 = 0;
    let h12 = 0;
    let h13 = 0;
    let h14 = 0;
    let h15 = 0;
    let h16 = 0;
    let p = 0;
    p = a0 * b0;
    l0 = l0 + (p & SK_M32);
    h1 = h1 + (p >> 32);
    p = a0 * b1;
    l1 = l1 + (p & SK_M32);
    h2 = h2 + (p >> 32);
    p = a0 * b2;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a0 * b3;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a0 * b4;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a0 * b5;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a0 * b6;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a0 * b7;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a1 * b0;
    l1 = l1 + (p & SK_M32);
    h2 = h2 + (p >> 32);
    p = a1 * b1;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a1 * b2;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a1 * b3;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a1 * b4;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a1 * b5;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a1 * b6;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a1 * b7;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a2 * b0;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a2 * b1;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a2 * b2;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a2 * b3;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a2 * b4;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a2 * b5;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a2 * b6;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a2 * b7;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a3 * b0;
    l3 = l3 + (p & SK_M32);
    h4 = h4 + (p >> 32);
    p = a3 * b1;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a3 * b2;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a3 * b3;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a3 * b4;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a3 * b5;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a3 * b6;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a3 * b7;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a4 * b0;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a4 * b1;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a4 * b2;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a4 * b3;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a4 * b4;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a4 * b5;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a4 * b6;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a4 * b7;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a5 * b0;
    l5 = l5 + (p & SK_M32);
    h6 = h6 + (p >> 32);
    p = a5 * b1;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a5 * b2;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a5 * b3;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a5 * b4;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a5 * b5;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a5 * b6;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a5 * b7;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * b0;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a6 * b1;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a6 * b2;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a6 * b3;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a6 * b4;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a6 * b5;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a6 * b6;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * b7;
    l13 = l13 + (p & SK_M32);
    h14 = h14 + (p >> 32);
    p = a7 * b0;
    l7 = l7 + (p & SK_M32);
    h8 = h8 + (p >> 32);
    p = a7 * b1;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a7 * b2;
    l9 = l9 + (p & SK_M32);
    h10 = h10 + (p >> 32);
    p = a7 * b3;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a7 * b4;
    l11 = l11 + (p & SK_M32);
    h12 = h12 + (p >> 32);
    p = a7 * b5;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a7 * b6;
    l13 = l13 + (p & SK_M32);
    h14 = h14 + (p >> 32);
    p = a7 * b7;
    l14 = l14 + (p & SK_M32);
    h15 = h15 + (p >> 32);
    let c = 0;
    let v = 0;
    v = l0 + h0 + c;
    let x0 = v & SK_M32;
    c = v >> 32;
    v = l1 + h1 + c;
    let x1 = v & SK_M32;
    c = v >> 32;
    v = l2 + h2 + c;
    let x2 = v & SK_M32;
    c = v >> 32;
    v = l3 + h3 + c;
    let x3 = v & SK_M32;
    c = v >> 32;
    v = l4 + h4 + c;
    let x4 = v & SK_M32;
    c = v >> 32;
    v = l5 + h5 + c;
    let x5 = v & SK_M32;
    c = v >> 32;
    v = l6 + h6 + c;
    let x6 = v & SK_M32;
    c = v >> 32;
    v = l7 + h7 + c;
    let x7 = v & SK_M32;
    c = v >> 32;
    v = l8 + h8 + c;
    let x8 = v & SK_M32;
    c = v >> 32;
    v = l9 + h9 + c;
    let x9 = v & SK_M32;
    c = v >> 32;
    v = l10 + h10 + c;
    let x10 = v & SK_M32;
    c = v >> 32;
    v = l11 + h11 + c;
    let x11 = v & SK_M32;
    c = v >> 32;
    v = l12 + h12 + c;
    let x12 = v & SK_M32;
    c = v >> 32;
    v = l13 + h13 + c;
    let x13 = v & SK_M32;
    c = v >> 32;
    v = l14 + h14 + c;
    let x14 = v & SK_M32;
    c = v >> 32;
    v = l15 + h15 + c;
    let x15 = v & SK_M32;
    c = v >> 32;
    p = x8 * 801750719;
    let q1_8_0 = p;
    p = x8 * 1076732275;
    let q1_8_1 = p;
    p = x8 * 1354194884;
    let q1_8_2 = p;
    p = x8 * 1162945305;
    let q1_8_3 = p;
    p = x9 * 801750719;
    let q1_9_0 = p;
    p = x9 * 1076732275;
    let q1_9_1 = p;
    p = x9 * 1354194884;
    let q1_9_2 = p;
    p = x9 * 1162945305;
    let q1_9_3 = p;
    p = x10 * 801750719;
    let q1_10_0 = p;
    p = x10 * 1076732275;
    let q1_10_1 = p;
    p = x10 * 1354194884;
    let q1_10_2 = p;
    p = x10 * 1162945305;
    let q1_10_3 = p;
    p = x11 * 801750719;
    let q1_11_0 = p;
    p = x11 * 1076732275;
    let q1_11_1 = p;
    p = x11 * 1354194884;
    let q1_11_2 = p;
    p = x11 * 1162945305;
    let q1_11_3 = p;
    p = x12 * 801750719;
    let q1_12_0 = p;
    p = x12 * 1076732275;
    let q1_12_1 = p;
    p = x12 * 1354194884;
    let q1_12_2 = p;
    p = x12 * 1162945305;
    let q1_12_3 = p;
    p = x13 * 801750719;
    let q1_13_0 = p;
    p = x13 * 1076732275;
    let q1_13_1 = p;
    p = x13 * 1354194884;
    let q1_13_2 = p;
    p = x13 * 1162945305;
    let q1_13_3 = p;
    p = x14 * 801750719;
    let q1_14_0 = p;
    p = x14 * 1076732275;
    let q1_14_1 = p;
    p = x14 * 1354194884;
    let q1_14_2 = p;
    p = x14 * 1162945305;
    let q1_14_3 = p;
    p = x15 * 801750719;
    let q1_15_0 = p;
    p = x15 * 1076732275;
    let q1_15_1 = p;
    p = x15 * 1354194884;
    let q1_15_2 = p;
    p = x15 * 1162945305;
    let q1_15_3 = p;
    c = 0;
    v = x0 + (q1_8_0 & SK_M32) + c;
    let y1_0 = v & SK_M32;
    c = v >> 32;
    v = x1 + (q1_8_1 & SK_M32) + (q1_9_0 & SK_M32) + (q1_8_0 >> 32) + c;
    let y1_1 = v & SK_M32;
    c = v >> 32;
    v = x2 + (q1_8_2 & SK_M32) + (q1_9_1 & SK_M32) + (q1_10_0 & SK_M32) + (q1_8_1 >> 32) + (q1_9_0 >> 32) + c;
    let y1_2 = v & SK_M32;
    c = v >> 32;
    v = x3 + (q1_8_3 & SK_M32) + (q1_9_2 & SK_M32) + (q1_10_1 & SK_M32) + (q1_11_0 & SK_M32) + (q1_8_2 >> 32) + (q1_9_1 >> 32) + (q1_10_0 >> 32) + c;
    let y1_3 = v & SK_M32;
    c = v >> 32;
    v = x4 + x8 + (q1_9_3 & SK_M32) + (q1_10_2 & SK_M32) + (q1_11_1 & SK_M32) + (q1_12_0 & SK_M32) + (q1_8_3 >> 32) + (q1_9_2 >> 32) + (q1_10_1 >> 32) + (q1_11_0 >> 32) + c;
    let y1_4 = v & SK_M32;
    c = v >> 32;
    v = x5 + x9 + (q1_10_3 & SK_M32) + (q1_11_2 & SK_M32) + (q1_12_1 & SK_M32) + (q1_13_0 & SK_M32) + (q1_9_3 >> 32) + (q1_10_2 >> 32) + (q1_11_1 >> 32) + (q1_12_0 >> 32) + c;
    let y1_5 = v & SK_M32;
    c = v >> 32;
    v = x6 + x10 + (q1_11_3 & SK_M32) + (q1_12_2 & SK_M32) + (q1_13_1 & SK_M32) + (q1_14_0 & SK_M32) + (q1_10_3 >> 32) + (q1_11_2 >> 32) + (q1_12_1 >> 32) + (q1_13_0 >> 32) + c;
    let y1_6 = v & SK_M32;
    c = v >> 32;
    v = x7 + x11 + (q1_12_3 & SK_M32) + (q1_13_2 & SK_M32) + (q1_14_1 & SK_M32) + (q1_15_0 & SK_M32) + (q1_11_3 >> 32) + (q1_12_2 >> 32) + (q1_13_1 >> 32) + (q1_14_0 >> 32) + c;
    let y1_7 = v & SK_M32;
    c = v >> 32;
    v = x12 + (q1_13_3 & SK_M32) + (q1_14_2 & SK_M32) + (q1_15_1 & SK_M32) + (q1_12_3 >> 32) + (q1_13_2 >> 32) + (q1_14_1 >> 32) + (q1_15_0 >> 32) + c;
    let y1_8 = v & SK_M32;
    c = v >> 32;
    v = x13 + (q1_14_3 & SK_M32) + (q1_15_2 & SK_M32) + (q1_13_3 >> 32) + (q1_14_2 >> 32) + (q1_15_1 >> 32) + c;
    let y1_9 = v & SK_M32;
    c = v >> 32;
    v = x14 + (q1_15_3 & SK_M32) + (q1_14_3 >> 32) + (q1_15_2 >> 32) + c;
    let y1_10 = v & SK_M32;
    c = v >> 32;
    v = x15 + (q1_15_3 >> 32) + c;
    let y1_11 = v & SK_M32;
    c = v >> 32;
    v = c;
    let y1_12 = v & SK_M32;
    c = v >> 32;
    p = y1_8 * 801750719;
    let q2_8_0 = p;
    p = y1_8 * 1076732275;
    let q2_8_1 = p;
    p = y1_8 * 1354194884;
    let q2_8_2 = p;
    p = y1_8 * 1162945305;
    let q2_8_3 = p;
    p = y1_9 * 801750719;
    let q2_9_0 = p;
    p = y1_9 * 1076732275;
    let q2_9_1 = p;
    p = y1_9 * 1354194884;
    let q2_9_2 = p;
    p = y1_9 * 1162945305;
    let q2_9_3 = p;
    p = y1_10 * 801750719;
    let q2_10_0 = p;
    p = y1_10 * 1076732275;
    let q2_10_1 = p;
    p = y1_10 * 1354194884;
    let q2_10_2 = p;
    p = y1_10 * 1162945305;
    let q2_10_3 = p;
    p = y1_11 * 801750719;
    let q2_11_0 = p;
    p = y1_11 * 1076732275;
    let q2_11_1 = p;
    p = y1_11 * 1354194884;
    let q2_11_2 = p;
    p = y1_11 * 1162945305;
    let q2_11_3 = p;
    p = y1_12 * 801750719;
    let q2_12_0 = p;
    p = y1_12 * 1076732275;
    let q2_12_1 = p;
    p = y1_12 * 1354194884;
    let q2_12_2 = p;
    p = y1_12 * 1162945305;
    let q2_12_3 = p;
    c = 0;
    v = y1_0 + (q2_8_0 & SK_M32) + c;
    let y2_0 = v & SK_M32;
    c = v >> 32;
    v = y1_1 + (q2_8_1 & SK_M32) + (q2_9_0 & SK_M32) + (q2_8_0 >> 32) + c;
    let y2_1 = v & SK_M32;
    c = v >> 32;
    v = y1_2 + (q2_8_2 & SK_M32) + (q2_9_1 & SK_M32) + (q2_10_0 & SK_M32) + (q2_8_1 >> 32) + (q2_9_0 >> 32) + c;
    let y2_2 = v & SK_M32;
    c = v >> 32;
    v = y1_3 + (q2_8_3 & SK_M32) + (q2_9_2 & SK_M32) + (q2_10_1 & SK_M32) + (q2_11_0 & SK_M32) + (q2_8_2 >> 32) + (q2_9_1 >> 32) + (q2_10_0 >> 32) + c;
    let y2_3 = v & SK_M32;
    c = v >> 32;
    v = y1_4 + y1_8 + (q2_9_3 & SK_M32) + (q2_10_2 & SK_M32) + (q2_11_1 & SK_M32) + (q2_12_0 & SK_M32) + (q2_8_3 >> 32) + (q2_9_2 >> 32) + (q2_10_1 >> 32) + (q2_11_0 >> 32) + c;
    let y2_4 = v & SK_M32;
    c = v >> 32;
    v = y1_5 + y1_9 + (q2_10_3 & SK_M32) + (q2_11_2 & SK_M32) + (q2_12_1 & SK_M32) + (q2_9_3 >> 32) + (q2_10_2 >> 32) + (q2_11_1 >> 32) + (q2_12_0 >> 32) + c;
    let y2_5 = v & SK_M32;
    c = v >> 32;
    v = y1_6 + y1_10 + (q2_11_3 & SK_M32) + (q2_12_2 & SK_M32) + (q2_10_3 >> 32) + (q2_11_2 >> 32) + (q2_12_1 >> 32) + c;
    let y2_6 = v & SK_M32;
    c = v >> 32;
    v = y1_7 + y1_11 + (q2_12_3 & SK_M32) + (q2_11_3 >> 32) + (q2_12_2 >> 32) + c;
    let y2_7 = v & SK_M32;
    c = v >> 32;
    v = y1_12 + (q2_12_3 >> 32) + c;
    let y2_8 = v & SK_M32;
    c = v >> 32;
    p = y2_8 * 801750719;
    let q3_8_0 = p;
    p = y2_8 * 1076732275;
    let q3_8_1 = p;
    p = y2_8 * 1354194884;
    let q3_8_2 = p;
    p = y2_8 * 1162945305;
    let q3_8_3 = p;
    c = 0;
    v = y2_0 + (q3_8_0 & SK_M32) + c;
    let y3_0 = v & SK_M32;
    c = v >> 32;
    v = y2_1 + (q3_8_1 & SK_M32) + (q3_8_0 >> 32) + c;
    let y3_1 = v & SK_M32;
    c = v >> 32;
    v = y2_2 + (q3_8_2 & SK_M32) + (q3_8_1 >> 32) + c;
    let y3_2 = v & SK_M32;
    c = v >> 32;
    v = y2_3 + (q3_8_3 & SK_M32) + (q3_8_2 >> 32) + c;
    let y3_3 = v & SK_M32;
    c = v >> 32;
    v = y2_4 + y2_8 + (q3_8_3 >> 32) + c;
    let y3_4 = v & SK_M32;
    c = v >> 32;
    v = y2_5 + c;
    let y3_5 = v & SK_M32;
    c = v >> 32;
    v = y2_6 + c;
    let y3_6 = v & SK_M32;
    c = v >> 32;
    v = y2_7 + c;
    let y3_7 = v & SK_M32;
    c = v >> 32;
    v = c;
    let y3_8 = v & SK_M32;
    c = v >> 32;
    p = y3_8 * 801750719;
    let q4_8_0 = p;
    p = y3_8 * 1076732275;
    let q4_8_1 = p;
    p = y3_8 * 1354194884;
    let q4_8_2 = p;
    p = y3_8 * 1162945305;
    let q4_8_3 = p;
    c = 0;
    v = y3_0 + (q4_8_0 & SK_M32) + c;
    let y4_0 = v & SK_M32;
    c = v >> 32;
    v = y3_1 + (q4_8_1 & SK_M32) + (q4_8_0 >> 32) + c;
    let y4_1 = v & SK_M32;
    c = v >> 32;
    v = y3_2 + (q4_8_2 & SK_M32) + (q4_8_1 >> 32) + c;
    let y4_2 = v & SK_M32;
    c = v >> 32;
    v = y3_3 + (q4_8_3 & SK_M32) + (q4_8_2 >> 32) + c;
    let y4_3 = v & SK_M32;
    c = v >> 32;
    v = y3_4 + y3_8 + (q4_8_3 >> 32) + c;
    let y4_4 = v & SK_M32;
    c = v >> 32;
    v = y3_5 + c;
    let y4_5 = v & SK_M32;
    c = v >> 32;
    v = y3_6 + c;
    let y4_6 = v & SK_M32;
    c = v >> 32;
    v = y3_7 + c;
    let y4_7 = v & SK_M32;
    c = v >> 32;
    let w = 0;
    v = wsub(wsub(y4_0, 3493216577), w);
    let e0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_1, 3218235020), w);
    let e1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_2, 2940772411), w);
    let e2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_3, 3132021990), w);
    let e3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_4, 4294967294), w);
    let e4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_5, 4294967295), w);
    let e5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_6, 4294967295), w);
    let e6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_7, 4294967295), w);
    let e7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, w);
    let nk = mk ^ SK_ONES;
    skf[d * 8 + 0] = (y4_0 & mk) | (e0 & nk);
    skf[d * 8 + 1] = (y4_1 & mk) | (e1 & nk);
    skf[d * 8 + 2] = (y4_2 & mk) | (e2 & nk);
    skf[d * 8 + 3] = (y4_3 & mk) | (e3 & nk);
    skf[d * 8 + 4] = (y4_4 & mk) | (e4 & nk);
    skf[d * 8 + 5] = (y4_5 & mk) | (e5 & nk);
    skf[d * 8 + 6] = (y4_6 & mk) | (e6 & nk);
    skf[d * 8 + 7] = (y4_7 & mk) | (e7 & nk);
    return 0;
}

// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_sc_sqr(d: u64, a: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let l0 = 0;
    let l1 = 0;
    let l2 = 0;
    let l3 = 0;
    let l4 = 0;
    let l5 = 0;
    let l6 = 0;
    let l7 = 0;
    let l8 = 0;
    let l9 = 0;
    let l10 = 0;
    let l11 = 0;
    let l12 = 0;
    let l13 = 0;
    let l14 = 0;
    let l15 = 0;
    let h0 = 0;
    let h1 = 0;
    let h2 = 0;
    let h3 = 0;
    let h4 = 0;
    let h5 = 0;
    let h6 = 0;
    let h7 = 0;
    let h8 = 0;
    let h9 = 0;
    let h10 = 0;
    let h11 = 0;
    let h12 = 0;
    let h13 = 0;
    let h14 = 0;
    let h15 = 0;
    let h16 = 0;
    let p = 0;
    p = a0 * a0;
    l0 = l0 + (p & SK_M32);
    h1 = h1 + (p >> 32);
    p = a0 * a1;
    l1 = l1 + ((p & SK_M32) << 1);
    h2 = h2 + ((p >> 32) << 1);
    p = a0 * a2;
    l2 = l2 + ((p & SK_M32) << 1);
    h3 = h3 + ((p >> 32) << 1);
    p = a0 * a3;
    l3 = l3 + ((p & SK_M32) << 1);
    h4 = h4 + ((p >> 32) << 1);
    p = a0 * a4;
    l4 = l4 + ((p & SK_M32) << 1);
    h5 = h5 + ((p >> 32) << 1);
    p = a0 * a5;
    l5 = l5 + ((p & SK_M32) << 1);
    h6 = h6 + ((p >> 32) << 1);
    p = a0 * a6;
    l6 = l6 + ((p & SK_M32) << 1);
    h7 = h7 + ((p >> 32) << 1);
    p = a0 * a7;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a1 * a1;
    l2 = l2 + (p & SK_M32);
    h3 = h3 + (p >> 32);
    p = a1 * a2;
    l3 = l3 + ((p & SK_M32) << 1);
    h4 = h4 + ((p >> 32) << 1);
    p = a1 * a3;
    l4 = l4 + ((p & SK_M32) << 1);
    h5 = h5 + ((p >> 32) << 1);
    p = a1 * a4;
    l5 = l5 + ((p & SK_M32) << 1);
    h6 = h6 + ((p >> 32) << 1);
    p = a1 * a5;
    l6 = l6 + ((p & SK_M32) << 1);
    h7 = h7 + ((p >> 32) << 1);
    p = a1 * a6;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a1 * a7;
    l8 = l8 + ((p & SK_M32) << 1);
    h9 = h9 + ((p >> 32) << 1);
    p = a2 * a2;
    l4 = l4 + (p & SK_M32);
    h5 = h5 + (p >> 32);
    p = a2 * a3;
    l5 = l5 + ((p & SK_M32) << 1);
    h6 = h6 + ((p >> 32) << 1);
    p = a2 * a4;
    l6 = l6 + ((p & SK_M32) << 1);
    h7 = h7 + ((p >> 32) << 1);
    p = a2 * a5;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a2 * a6;
    l8 = l8 + ((p & SK_M32) << 1);
    h9 = h9 + ((p >> 32) << 1);
    p = a2 * a7;
    l9 = l9 + ((p & SK_M32) << 1);
    h10 = h10 + ((p >> 32) << 1);
    p = a3 * a3;
    l6 = l6 + (p & SK_M32);
    h7 = h7 + (p >> 32);
    p = a3 * a4;
    l7 = l7 + ((p & SK_M32) << 1);
    h8 = h8 + ((p >> 32) << 1);
    p = a3 * a5;
    l8 = l8 + ((p & SK_M32) << 1);
    h9 = h9 + ((p >> 32) << 1);
    p = a3 * a6;
    l9 = l9 + ((p & SK_M32) << 1);
    h10 = h10 + ((p >> 32) << 1);
    p = a3 * a7;
    l10 = l10 + ((p & SK_M32) << 1);
    h11 = h11 + ((p >> 32) << 1);
    p = a4 * a4;
    l8 = l8 + (p & SK_M32);
    h9 = h9 + (p >> 32);
    p = a4 * a5;
    l9 = l9 + ((p & SK_M32) << 1);
    h10 = h10 + ((p >> 32) << 1);
    p = a4 * a6;
    l10 = l10 + ((p & SK_M32) << 1);
    h11 = h11 + ((p >> 32) << 1);
    p = a4 * a7;
    l11 = l11 + ((p & SK_M32) << 1);
    h12 = h12 + ((p >> 32) << 1);
    p = a5 * a5;
    l10 = l10 + (p & SK_M32);
    h11 = h11 + (p >> 32);
    p = a5 * a6;
    l11 = l11 + ((p & SK_M32) << 1);
    h12 = h12 + ((p >> 32) << 1);
    p = a5 * a7;
    l12 = l12 + ((p & SK_M32) << 1);
    h13 = h13 + ((p >> 32) << 1);
    p = a6 * a6;
    l12 = l12 + (p & SK_M32);
    h13 = h13 + (p >> 32);
    p = a6 * a7;
    l13 = l13 + ((p & SK_M32) << 1);
    h14 = h14 + ((p >> 32) << 1);
    p = a7 * a7;
    l14 = l14 + (p & SK_M32);
    h15 = h15 + (p >> 32);
    let c = 0;
    let v = 0;
    v = l0 + h0 + c;
    let x0 = v & SK_M32;
    c = v >> 32;
    v = l1 + h1 + c;
    let x1 = v & SK_M32;
    c = v >> 32;
    v = l2 + h2 + c;
    let x2 = v & SK_M32;
    c = v >> 32;
    v = l3 + h3 + c;
    let x3 = v & SK_M32;
    c = v >> 32;
    v = l4 + h4 + c;
    let x4 = v & SK_M32;
    c = v >> 32;
    v = l5 + h5 + c;
    let x5 = v & SK_M32;
    c = v >> 32;
    v = l6 + h6 + c;
    let x6 = v & SK_M32;
    c = v >> 32;
    v = l7 + h7 + c;
    let x7 = v & SK_M32;
    c = v >> 32;
    v = l8 + h8 + c;
    let x8 = v & SK_M32;
    c = v >> 32;
    v = l9 + h9 + c;
    let x9 = v & SK_M32;
    c = v >> 32;
    v = l10 + h10 + c;
    let x10 = v & SK_M32;
    c = v >> 32;
    v = l11 + h11 + c;
    let x11 = v & SK_M32;
    c = v >> 32;
    v = l12 + h12 + c;
    let x12 = v & SK_M32;
    c = v >> 32;
    v = l13 + h13 + c;
    let x13 = v & SK_M32;
    c = v >> 32;
    v = l14 + h14 + c;
    let x14 = v & SK_M32;
    c = v >> 32;
    v = l15 + h15 + c;
    let x15 = v & SK_M32;
    c = v >> 32;
    p = x8 * 801750719;
    let q1_8_0 = p;
    p = x8 * 1076732275;
    let q1_8_1 = p;
    p = x8 * 1354194884;
    let q1_8_2 = p;
    p = x8 * 1162945305;
    let q1_8_3 = p;
    p = x9 * 801750719;
    let q1_9_0 = p;
    p = x9 * 1076732275;
    let q1_9_1 = p;
    p = x9 * 1354194884;
    let q1_9_2 = p;
    p = x9 * 1162945305;
    let q1_9_3 = p;
    p = x10 * 801750719;
    let q1_10_0 = p;
    p = x10 * 1076732275;
    let q1_10_1 = p;
    p = x10 * 1354194884;
    let q1_10_2 = p;
    p = x10 * 1162945305;
    let q1_10_3 = p;
    p = x11 * 801750719;
    let q1_11_0 = p;
    p = x11 * 1076732275;
    let q1_11_1 = p;
    p = x11 * 1354194884;
    let q1_11_2 = p;
    p = x11 * 1162945305;
    let q1_11_3 = p;
    p = x12 * 801750719;
    let q1_12_0 = p;
    p = x12 * 1076732275;
    let q1_12_1 = p;
    p = x12 * 1354194884;
    let q1_12_2 = p;
    p = x12 * 1162945305;
    let q1_12_3 = p;
    p = x13 * 801750719;
    let q1_13_0 = p;
    p = x13 * 1076732275;
    let q1_13_1 = p;
    p = x13 * 1354194884;
    let q1_13_2 = p;
    p = x13 * 1162945305;
    let q1_13_3 = p;
    p = x14 * 801750719;
    let q1_14_0 = p;
    p = x14 * 1076732275;
    let q1_14_1 = p;
    p = x14 * 1354194884;
    let q1_14_2 = p;
    p = x14 * 1162945305;
    let q1_14_3 = p;
    p = x15 * 801750719;
    let q1_15_0 = p;
    p = x15 * 1076732275;
    let q1_15_1 = p;
    p = x15 * 1354194884;
    let q1_15_2 = p;
    p = x15 * 1162945305;
    let q1_15_3 = p;
    c = 0;
    v = x0 + (q1_8_0 & SK_M32) + c;
    let y1_0 = v & SK_M32;
    c = v >> 32;
    v = x1 + (q1_8_1 & SK_M32) + (q1_9_0 & SK_M32) + (q1_8_0 >> 32) + c;
    let y1_1 = v & SK_M32;
    c = v >> 32;
    v = x2 + (q1_8_2 & SK_M32) + (q1_9_1 & SK_M32) + (q1_10_0 & SK_M32) + (q1_8_1 >> 32) + (q1_9_0 >> 32) + c;
    let y1_2 = v & SK_M32;
    c = v >> 32;
    v = x3 + (q1_8_3 & SK_M32) + (q1_9_2 & SK_M32) + (q1_10_1 & SK_M32) + (q1_11_0 & SK_M32) + (q1_8_2 >> 32) + (q1_9_1 >> 32) + (q1_10_0 >> 32) + c;
    let y1_3 = v & SK_M32;
    c = v >> 32;
    v = x4 + x8 + (q1_9_3 & SK_M32) + (q1_10_2 & SK_M32) + (q1_11_1 & SK_M32) + (q1_12_0 & SK_M32) + (q1_8_3 >> 32) + (q1_9_2 >> 32) + (q1_10_1 >> 32) + (q1_11_0 >> 32) + c;
    let y1_4 = v & SK_M32;
    c = v >> 32;
    v = x5 + x9 + (q1_10_3 & SK_M32) + (q1_11_2 & SK_M32) + (q1_12_1 & SK_M32) + (q1_13_0 & SK_M32) + (q1_9_3 >> 32) + (q1_10_2 >> 32) + (q1_11_1 >> 32) + (q1_12_0 >> 32) + c;
    let y1_5 = v & SK_M32;
    c = v >> 32;
    v = x6 + x10 + (q1_11_3 & SK_M32) + (q1_12_2 & SK_M32) + (q1_13_1 & SK_M32) + (q1_14_0 & SK_M32) + (q1_10_3 >> 32) + (q1_11_2 >> 32) + (q1_12_1 >> 32) + (q1_13_0 >> 32) + c;
    let y1_6 = v & SK_M32;
    c = v >> 32;
    v = x7 + x11 + (q1_12_3 & SK_M32) + (q1_13_2 & SK_M32) + (q1_14_1 & SK_M32) + (q1_15_0 & SK_M32) + (q1_11_3 >> 32) + (q1_12_2 >> 32) + (q1_13_1 >> 32) + (q1_14_0 >> 32) + c;
    let y1_7 = v & SK_M32;
    c = v >> 32;
    v = x12 + (q1_13_3 & SK_M32) + (q1_14_2 & SK_M32) + (q1_15_1 & SK_M32) + (q1_12_3 >> 32) + (q1_13_2 >> 32) + (q1_14_1 >> 32) + (q1_15_0 >> 32) + c;
    let y1_8 = v & SK_M32;
    c = v >> 32;
    v = x13 + (q1_14_3 & SK_M32) + (q1_15_2 & SK_M32) + (q1_13_3 >> 32) + (q1_14_2 >> 32) + (q1_15_1 >> 32) + c;
    let y1_9 = v & SK_M32;
    c = v >> 32;
    v = x14 + (q1_15_3 & SK_M32) + (q1_14_3 >> 32) + (q1_15_2 >> 32) + c;
    let y1_10 = v & SK_M32;
    c = v >> 32;
    v = x15 + (q1_15_3 >> 32) + c;
    let y1_11 = v & SK_M32;
    c = v >> 32;
    v = c;
    let y1_12 = v & SK_M32;
    c = v >> 32;
    p = y1_8 * 801750719;
    let q2_8_0 = p;
    p = y1_8 * 1076732275;
    let q2_8_1 = p;
    p = y1_8 * 1354194884;
    let q2_8_2 = p;
    p = y1_8 * 1162945305;
    let q2_8_3 = p;
    p = y1_9 * 801750719;
    let q2_9_0 = p;
    p = y1_9 * 1076732275;
    let q2_9_1 = p;
    p = y1_9 * 1354194884;
    let q2_9_2 = p;
    p = y1_9 * 1162945305;
    let q2_9_3 = p;
    p = y1_10 * 801750719;
    let q2_10_0 = p;
    p = y1_10 * 1076732275;
    let q2_10_1 = p;
    p = y1_10 * 1354194884;
    let q2_10_2 = p;
    p = y1_10 * 1162945305;
    let q2_10_3 = p;
    p = y1_11 * 801750719;
    let q2_11_0 = p;
    p = y1_11 * 1076732275;
    let q2_11_1 = p;
    p = y1_11 * 1354194884;
    let q2_11_2 = p;
    p = y1_11 * 1162945305;
    let q2_11_3 = p;
    p = y1_12 * 801750719;
    let q2_12_0 = p;
    p = y1_12 * 1076732275;
    let q2_12_1 = p;
    p = y1_12 * 1354194884;
    let q2_12_2 = p;
    p = y1_12 * 1162945305;
    let q2_12_3 = p;
    c = 0;
    v = y1_0 + (q2_8_0 & SK_M32) + c;
    let y2_0 = v & SK_M32;
    c = v >> 32;
    v = y1_1 + (q2_8_1 & SK_M32) + (q2_9_0 & SK_M32) + (q2_8_0 >> 32) + c;
    let y2_1 = v & SK_M32;
    c = v >> 32;
    v = y1_2 + (q2_8_2 & SK_M32) + (q2_9_1 & SK_M32) + (q2_10_0 & SK_M32) + (q2_8_1 >> 32) + (q2_9_0 >> 32) + c;
    let y2_2 = v & SK_M32;
    c = v >> 32;
    v = y1_3 + (q2_8_3 & SK_M32) + (q2_9_2 & SK_M32) + (q2_10_1 & SK_M32) + (q2_11_0 & SK_M32) + (q2_8_2 >> 32) + (q2_9_1 >> 32) + (q2_10_0 >> 32) + c;
    let y2_3 = v & SK_M32;
    c = v >> 32;
    v = y1_4 + y1_8 + (q2_9_3 & SK_M32) + (q2_10_2 & SK_M32) + (q2_11_1 & SK_M32) + (q2_12_0 & SK_M32) + (q2_8_3 >> 32) + (q2_9_2 >> 32) + (q2_10_1 >> 32) + (q2_11_0 >> 32) + c;
    let y2_4 = v & SK_M32;
    c = v >> 32;
    v = y1_5 + y1_9 + (q2_10_3 & SK_M32) + (q2_11_2 & SK_M32) + (q2_12_1 & SK_M32) + (q2_9_3 >> 32) + (q2_10_2 >> 32) + (q2_11_1 >> 32) + (q2_12_0 >> 32) + c;
    let y2_5 = v & SK_M32;
    c = v >> 32;
    v = y1_6 + y1_10 + (q2_11_3 & SK_M32) + (q2_12_2 & SK_M32) + (q2_10_3 >> 32) + (q2_11_2 >> 32) + (q2_12_1 >> 32) + c;
    let y2_6 = v & SK_M32;
    c = v >> 32;
    v = y1_7 + y1_11 + (q2_12_3 & SK_M32) + (q2_11_3 >> 32) + (q2_12_2 >> 32) + c;
    let y2_7 = v & SK_M32;
    c = v >> 32;
    v = y1_12 + (q2_12_3 >> 32) + c;
    let y2_8 = v & SK_M32;
    c = v >> 32;
    p = y2_8 * 801750719;
    let q3_8_0 = p;
    p = y2_8 * 1076732275;
    let q3_8_1 = p;
    p = y2_8 * 1354194884;
    let q3_8_2 = p;
    p = y2_8 * 1162945305;
    let q3_8_3 = p;
    c = 0;
    v = y2_0 + (q3_8_0 & SK_M32) + c;
    let y3_0 = v & SK_M32;
    c = v >> 32;
    v = y2_1 + (q3_8_1 & SK_M32) + (q3_8_0 >> 32) + c;
    let y3_1 = v & SK_M32;
    c = v >> 32;
    v = y2_2 + (q3_8_2 & SK_M32) + (q3_8_1 >> 32) + c;
    let y3_2 = v & SK_M32;
    c = v >> 32;
    v = y2_3 + (q3_8_3 & SK_M32) + (q3_8_2 >> 32) + c;
    let y3_3 = v & SK_M32;
    c = v >> 32;
    v = y2_4 + y2_8 + (q3_8_3 >> 32) + c;
    let y3_4 = v & SK_M32;
    c = v >> 32;
    v = y2_5 + c;
    let y3_5 = v & SK_M32;
    c = v >> 32;
    v = y2_6 + c;
    let y3_6 = v & SK_M32;
    c = v >> 32;
    v = y2_7 + c;
    let y3_7 = v & SK_M32;
    c = v >> 32;
    v = c;
    let y3_8 = v & SK_M32;
    c = v >> 32;
    p = y3_8 * 801750719;
    let q4_8_0 = p;
    p = y3_8 * 1076732275;
    let q4_8_1 = p;
    p = y3_8 * 1354194884;
    let q4_8_2 = p;
    p = y3_8 * 1162945305;
    let q4_8_3 = p;
    c = 0;
    v = y3_0 + (q4_8_0 & SK_M32) + c;
    let y4_0 = v & SK_M32;
    c = v >> 32;
    v = y3_1 + (q4_8_1 & SK_M32) + (q4_8_0 >> 32) + c;
    let y4_1 = v & SK_M32;
    c = v >> 32;
    v = y3_2 + (q4_8_2 & SK_M32) + (q4_8_1 >> 32) + c;
    let y4_2 = v & SK_M32;
    c = v >> 32;
    v = y3_3 + (q4_8_3 & SK_M32) + (q4_8_2 >> 32) + c;
    let y4_3 = v & SK_M32;
    c = v >> 32;
    v = y3_4 + y3_8 + (q4_8_3 >> 32) + c;
    let y4_4 = v & SK_M32;
    c = v >> 32;
    v = y3_5 + c;
    let y4_5 = v & SK_M32;
    c = v >> 32;
    v = y3_6 + c;
    let y4_6 = v & SK_M32;
    c = v >> 32;
    v = y3_7 + c;
    let y4_7 = v & SK_M32;
    c = v >> 32;
    let w = 0;
    v = wsub(wsub(y4_0, 3493216577), w);
    let e0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_1, 3218235020), w);
    let e1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_2, 2940772411), w);
    let e2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_3, 3132021990), w);
    let e3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_4, 4294967294), w);
    let e4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_5, 4294967295), w);
    let e5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_6, 4294967295), w);
    let e6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(y4_7, 4294967295), w);
    let e7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, w);
    let nk = mk ^ SK_ONES;
    skf[d * 8 + 0] = (y4_0 & mk) | (e0 & nk);
    skf[d * 8 + 1] = (y4_1 & mk) | (e1 & nk);
    skf[d * 8 + 2] = (y4_2 & mk) | (e2 & nk);
    skf[d * 8 + 3] = (y4_3 & mk) | (e3 & nk);
    skf[d * 8 + 4] = (y4_4 & mk) | (e4 & nk);
    skf[d * 8 + 5] = (y4_5 & mk) | (e5 & nk);
    skf[d * 8 + 6] = (y4_6 & mk) | (e6 & nk);
    skf[d * 8 + 7] = (y4_7 & mk) | (e7 & nk);
    return 0;
}

// ct-public: d a b
@slots(skf, d, a, b)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT)
fn ct_fe_add(d: u64, a: u64, b: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let b0 = skf[b * 8 + 0];
    let b1 = skf[b * 8 + 1];
    let b2 = skf[b * 8 + 2];
    let b3 = skf[b * 8 + 3];
    let b4 = skf[b * 8 + 4];
    let b5 = skf[b * 8 + 5];
    let b6 = skf[b * 8 + 6];
    let b7 = skf[b * 8 + 7];
    let v = 0;
    let c = 0;
    v = a0 + b0 + c;
    let s0 = v & SK_M32;
    c = v >> 32;
    v = a1 + b1 + c;
    let s1 = v & SK_M32;
    c = v >> 32;
    v = a2 + b2 + c;
    let s2 = v & SK_M32;
    c = v >> 32;
    v = a3 + b3 + c;
    let s3 = v & SK_M32;
    c = v >> 32;
    v = a4 + b4 + c;
    let s4 = v & SK_M32;
    c = v >> 32;
    v = a5 + b5 + c;
    let s5 = v & SK_M32;
    c = v >> 32;
    v = a6 + b6 + c;
    let s6 = v & SK_M32;
    c = v >> 32;
    v = a7 + b7 + c;
    let s7 = v & SK_M32;
    c = v >> 32;
    let w = 0;
    v = wsub(wsub(s0, 4294966319), w);
    let e0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s1, 4294967294), w);
    let e1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s2, 4294967295), w);
    let e2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s3, 4294967295), w);
    let e3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s4, 4294967295), w);
    let e4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s5, 4294967295), w);
    let e5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s6, 4294967295), w);
    let e6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s7, 4294967295), w);
    let e7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, wsub(c, w) >> 63);
    let nk = mk ^ SK_ONES;
    skf[d * 8 + 0] = (s0 & mk) | (e0 & nk);
    skf[d * 8 + 1] = (s1 & mk) | (e1 & nk);
    skf[d * 8 + 2] = (s2 & mk) | (e2 & nk);
    skf[d * 8 + 3] = (s3 & mk) | (e3 & nk);
    skf[d * 8 + 4] = (s4 & mk) | (e4 & nk);
    skf[d * 8 + 5] = (s5 & mk) | (e5 & nk);
    skf[d * 8 + 6] = (s6 & mk) | (e6 & nk);
    skf[d * 8 + 7] = (s7 & mk) | (e7 & nk);
    return 0;
}

// ct-public: d a b
@slots(skf, d, a, b)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT)
fn ct_fe_sub(d: u64, a: u64, b: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let b0 = skf[b * 8 + 0];
    let b1 = skf[b * 8 + 1];
    let b2 = skf[b * 8 + 2];
    let b3 = skf[b * 8 + 3];
    let b4 = skf[b * 8 + 4];
    let b5 = skf[b * 8 + 5];
    let b6 = skf[b * 8 + 6];
    let b7 = skf[b * 8 + 7];
    let v = 0;
    let w = 0;
    v = wsub(wsub(a0, b0), w);
    let s0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a1, b1), w);
    let s1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a2, b2), w);
    let s2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a3, b3), w);
    let s3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a4, b4), w);
    let s4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a5, b5), w);
    let s5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a6, b6), w);
    let s6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a7, b7), w);
    let s7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, w);
    let c = 0;
    v = s0 + (4294966319 & mk) + c;
    skf[d * 8 + 0] = v & SK_M32;
    c = v >> 32;
    v = s1 + (4294967294 & mk) + c;
    skf[d * 8 + 1] = v & SK_M32;
    c = v >> 32;
    v = s2 + (4294967295 & mk) + c;
    skf[d * 8 + 2] = v & SK_M32;
    c = v >> 32;
    v = s3 + (4294967295 & mk) + c;
    skf[d * 8 + 3] = v & SK_M32;
    c = v >> 32;
    v = s4 + (4294967295 & mk) + c;
    skf[d * 8 + 4] = v & SK_M32;
    c = v >> 32;
    v = s5 + (4294967295 & mk) + c;
    skf[d * 8 + 5] = v & SK_M32;
    c = v >> 32;
    v = s6 + (4294967295 & mk) + c;
    skf[d * 8 + 6] = v & SK_M32;
    c = v >> 32;
    v = s7 + (4294967295 & mk) + c;
    skf[d * 8 + 7] = v & SK_M32;
    c = v >> 32;
    return 0;
}

// ct-public: d a b
@slots(skf, d, a, b)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT)
fn ct_sc_add(d: u64, a: u64, b: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let b0 = skf[b * 8 + 0];
    let b1 = skf[b * 8 + 1];
    let b2 = skf[b * 8 + 2];
    let b3 = skf[b * 8 + 3];
    let b4 = skf[b * 8 + 4];
    let b5 = skf[b * 8 + 5];
    let b6 = skf[b * 8 + 6];
    let b7 = skf[b * 8 + 7];
    let v = 0;
    let c = 0;
    v = a0 + b0 + c;
    let s0 = v & SK_M32;
    c = v >> 32;
    v = a1 + b1 + c;
    let s1 = v & SK_M32;
    c = v >> 32;
    v = a2 + b2 + c;
    let s2 = v & SK_M32;
    c = v >> 32;
    v = a3 + b3 + c;
    let s3 = v & SK_M32;
    c = v >> 32;
    v = a4 + b4 + c;
    let s4 = v & SK_M32;
    c = v >> 32;
    v = a5 + b5 + c;
    let s5 = v & SK_M32;
    c = v >> 32;
    v = a6 + b6 + c;
    let s6 = v & SK_M32;
    c = v >> 32;
    v = a7 + b7 + c;
    let s7 = v & SK_M32;
    c = v >> 32;
    let w = 0;
    v = wsub(wsub(s0, 3493216577), w);
    let e0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s1, 3218235020), w);
    let e1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s2, 2940772411), w);
    let e2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s3, 3132021990), w);
    let e3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s4, 4294967294), w);
    let e4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s5, 4294967295), w);
    let e5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s6, 4294967295), w);
    let e6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(s7, 4294967295), w);
    let e7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, wsub(c, w) >> 63);
    let nk = mk ^ SK_ONES;
    skf[d * 8 + 0] = (s0 & mk) | (e0 & nk);
    skf[d * 8 + 1] = (s1 & mk) | (e1 & nk);
    skf[d * 8 + 2] = (s2 & mk) | (e2 & nk);
    skf[d * 8 + 3] = (s3 & mk) | (e3 & nk);
    skf[d * 8 + 4] = (s4 & mk) | (e4 & nk);
    skf[d * 8 + 5] = (s5 & mk) | (e5 & nk);
    skf[d * 8 + 6] = (s6 & mk) | (e6 & nk);
    skf[d * 8 + 7] = (s7 & mk) | (e7 & nk);
    return 0;
}

// ct-public: d a b
@slots(skf, d, a, b)
@pre(d < SK_NSLOT && a < SK_NSLOT && b < SK_NSLOT)
fn ct_sc_sub(d: u64, a: u64, b: u64) -> u64 {
    let a0 = skf[a * 8 + 0];
    let a1 = skf[a * 8 + 1];
    let a2 = skf[a * 8 + 2];
    let a3 = skf[a * 8 + 3];
    let a4 = skf[a * 8 + 4];
    let a5 = skf[a * 8 + 5];
    let a6 = skf[a * 8 + 6];
    let a7 = skf[a * 8 + 7];
    let b0 = skf[b * 8 + 0];
    let b1 = skf[b * 8 + 1];
    let b2 = skf[b * 8 + 2];
    let b3 = skf[b * 8 + 3];
    let b4 = skf[b * 8 + 4];
    let b5 = skf[b * 8 + 5];
    let b6 = skf[b * 8 + 6];
    let b7 = skf[b * 8 + 7];
    let v = 0;
    let w = 0;
    v = wsub(wsub(a0, b0), w);
    let s0 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a1, b1), w);
    let s1 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a2, b2), w);
    let s2 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a3, b3), w);
    let s3 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a4, b4), w);
    let s4 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a5, b5), w);
    let s5 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a6, b6), w);
    let s6 = v & SK_M32;
    w = v >> 63;
    v = wsub(wsub(a7, b7), w);
    let s7 = v & SK_M32;
    w = v >> 63;
    let mk = wsub(0, w);
    let c = 0;
    v = s0 + (3493216577 & mk) + c;
    skf[d * 8 + 0] = v & SK_M32;
    c = v >> 32;
    v = s1 + (3218235020 & mk) + c;
    skf[d * 8 + 1] = v & SK_M32;
    c = v >> 32;
    v = s2 + (2940772411 & mk) + c;
    skf[d * 8 + 2] = v & SK_M32;
    c = v >> 32;
    v = s3 + (3132021990 & mk) + c;
    skf[d * 8 + 3] = v & SK_M32;
    c = v >> 32;
    v = s4 + (4294967294 & mk) + c;
    skf[d * 8 + 4] = v & SK_M32;
    c = v >> 32;
    v = s5 + (4294967295 & mk) + c;
    skf[d * 8 + 5] = v & SK_M32;
    c = v >> 32;
    v = s6 + (4294967295 & mk) + c;
    skf[d * 8 + 6] = v & SK_M32;
    c = v >> 32;
    v = s7 + (4294967295 & mk) + c;
    skf[d * 8 + 7] = v & SK_M32;
    c = v >> 32;
    return 0;
}

// d = a^(2^n), n public.
// ct-public: d a n
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT && n <= 256)
fn ct_fe_sqn(d: u64, a: u64, n: u64) -> u64 {
    ct_sk_copy(d, a);
    let i = 0;
    while i < n fuel 256 {
        ct_fe_sqr(d, d);
        i = i + 1;
    }
    return 0;
}

// The shared head of libsecp256k1's inversion and square-root chains:
// SK_Xk = a^(2^k - 1).
// ct-public: a
@slots(skf, a)
@pre(a < SK_NSLOT)
fn ct_fe_chain(a: u64) -> u64 {
    ct_fe_sqr(SK_X2, a);
    ct_fe_mul(SK_X2, SK_X2, a);
    ct_fe_sqr(SK_X3, SK_X2);
    ct_fe_mul(SK_X3, SK_X3, a);
    ct_fe_sqn(SK_X6, SK_X3, 3);
    ct_fe_mul(SK_X6, SK_X6, SK_X3);
    ct_fe_sqn(SK_X9, SK_X6, 3);
    ct_fe_mul(SK_X9, SK_X9, SK_X3);
    ct_fe_sqn(SK_X11, SK_X9, 2);
    ct_fe_mul(SK_X11, SK_X11, SK_X2);
    ct_fe_sqn(SK_X22, SK_X11, 11);
    ct_fe_mul(SK_X22, SK_X22, SK_X11);
    ct_fe_sqn(SK_X44, SK_X22, 22);
    ct_fe_mul(SK_X44, SK_X44, SK_X22);
    ct_fe_sqn(SK_X88, SK_X44, 44);
    ct_fe_mul(SK_X88, SK_X88, SK_X44);
    ct_fe_sqn(SK_X176, SK_X88, 88);
    ct_fe_mul(SK_X176, SK_X176, SK_X88);
    ct_fe_sqn(SK_X220, SK_X176, 44);
    ct_fe_mul(SK_X220, SK_X220, SK_X44);
    ct_fe_sqn(SK_X223, SK_X220, 3);
    ct_fe_mul(SK_X223, SK_X223, SK_X3);
    ct_fe_sqn(SK_XT, SK_X223, 23);
    ct_fe_mul(SK_XT, SK_XT, SK_X22);
    return 0;
}

// d = a^(p-2) = 1/a (0 for a = 0). a must not be a chain slot.
// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_fe_inv(d: u64, a: u64) -> u64 {
    ct_fe_chain(a);
    ct_fe_sqn(SK_XT, SK_XT, 5);
    ct_fe_mul(SK_XT, SK_XT, a);
    ct_fe_sqn(SK_XT, SK_XT, 3);
    ct_fe_mul(SK_XT, SK_XT, SK_X2);
    ct_fe_sqn(SK_XT, SK_XT, 2);
    ct_fe_mul(d, SK_XT, a);
    return 0;
}

// d = a^((p+1)/4), a square root of a when one exists (check d^2 == a).
// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_fe_sqrt(d: u64, a: u64) -> u64 {
    ct_fe_chain(a);
    ct_fe_sqn(SK_XT, SK_XT, 6);
    ct_fe_mul(SK_XT, SK_XT, SK_X2);
    ct_fe_sqn(d, SK_XT, 2);
    return 0;
}

// ---- scalars mod n: fold by c = 2^256 - n (129 bits) ----

// d = a mod n for any 256-bit a (one conditional subtraction).
// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_sc_reduce(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        sk_s[i] = skf[a * 8 + i];
        i = i + 1;
    }
    sk_sh = 0;
    ct_sk_csub(d, SK_N);
    return 0;
}

// d = a^(n-2) = 1/a mod n, fixed 4-bit windows: a table of a^0..a^15 in
// slots SK_TB.., each window's digit selected by a full masked scan.
// ct-public: d a
@slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
fn ct_sc_inv(d: u64, a: u64) -> u64 {
    ct_sk_copy(SK_TB, SK_ONE);
    let j = 1;
    while j < 16 fuel 15 {
        ct_sc_mul(SK_TB + j, SK_TB + j - 1, a);
        j = j + 1;
    }
    ct_sk_copy(SK_SR, SK_ONE);
    let i = 0;
    while i < 64 fuel 64 {
        let k = 63 - i;
        let digit = (skf[SK_NM2 * 8 + (k >> 3)] >> (4 * (k & 7))) & 15;
        ct_sc_sqr(SK_SR, SK_SR);
        ct_sc_sqr(SK_SR, SK_SR);
        ct_sc_sqr(SK_SR, SK_SR);
        ct_sc_sqr(SK_SR, SK_SR);
        ct_sk_copy(SK_ST, SK_ONE);
        j = 0;
        while j < 16 fuel 16 {
            let x = digit ^ j;
            ct_sk_cmov(SK_ST, SK_TB + j, 1 ^ ((x | wsub(0, x)) >> 63));
            j = j + 1;
        }
        ct_sc_mul(SK_SR, SK_SR, SK_ST);
        i = i + 1;
    }
    ct_sk_copy(d, SK_SR);
    return 0;
}

// ---- points: Jacobian (X, Y, Z), y^2 = x^3 + 7 ----

// q = 2p (dbl-2009-l). Branch-free; infinity (Z = 0) stays infinity, and
// secp256k1 has no point with Y = 0.
// ct-public: q p
@slots(skf, q, p)
@pre(q < 510 && p < 510)
fn ct_pt_dbl(q: u64, p: u64) -> u64 {
    let a = PT_T;
    let b = PT_T + 1;
    let c = PT_T + 2;
    let dd = PT_T + 3;
    let e = PT_T + 4;
    let f = PT_T + 5;
    let zz = PT_T + 6;
    let y3 = PT_T + 7;
    ct_fe_mul(zz, p + 1, p + 2);
    ct_fe_add(zz, zz, zz);
    ct_fe_sqr(a, p);
    ct_fe_sqr(b, p + 1);
    ct_fe_sqr(c, b);
    ct_fe_add(dd, p, b);
    ct_fe_sqr(dd, dd);
    ct_fe_sub(dd, dd, a);
    ct_fe_sub(dd, dd, c);
    ct_fe_add(dd, dd, dd);
    ct_fe_add(e, a, a);
    ct_fe_add(e, e, a);
    ct_fe_sqr(f, e);
    ct_fe_sub(q, f, dd);
    ct_fe_sub(q, q, dd);
    ct_fe_sub(y3, dd, q);
    ct_fe_mul(y3, y3, e);
    ct_fe_add(c, c, c);
    ct_fe_add(c, c, c);
    ct_fe_add(c, c, c);
    ct_fe_sub(q + 1, y3, c);
    ct_sk_copy(q + 2, zz);
    return 0;
}

@slots(skf, a)
@pre(a < SK_NSLOT && k < 256)
fn sk_bit(a: u64, k: u64) -> u64 {
    return (skf[a * 8 + (k >> 5)] >> (k & 31)) & 1;
}

// ---- wNAF double-scalar multiplication (public data) ----
//
// u1 * G uses window 8 over the constant affine table G, 3G, ..., 127G
// (sk_init_gtab), so its additions are mixed; u2 * R uses window 5 over
// R, 3R, ..., 15R in Jacobian form, built per call. Digits are odd and
// signed; a negative digit adds the point with Y negated.

// ec_naf_at sits just before ec_naf (as k6v_at before k6v), so
// secp256k1_jit.tl's shamir entry finds it.
var ec_naf_at: [u8; 8];
var ec_naf: [u64; 1056];

// wNAF of the low nb bits of slot a (a < 2^(nb - 2)) with window w into
// ec_naf[264 * which ..]: 0, or 2 * |digit| + (1 if digit < 0) at bit i.
// The scalar is read as 64-bit words (ec_w64) with the bit tests inline.
var ec_w64: [u64; 5];

// The positions each stream's last wNAF wrote (ec_naf_np[which] of them
// at ec_naf_pos[264 * which ..]): only those go back to zero, not all
// nb + 1 (the stream was all zero before its first wNAF).
var ec_naf_pos: [u64; 1056];
var ec_naf_np: [u64; 4];

@slots(skf, a)
@pre(a < SK_NSLOT)
@trusted("wNAF digit loop: bit skips and window steps keep bit <= nb <= 263 and words below 2^w, which the fuel and interval proofs do not see")
fn ec_wnaf(which: u64, a: u64, w: u64, nb: u64) -> u64 {
    let base = 264 * which;
    let i = 0;
    let np = ec_naf_np[which];
    while i < np fuel 264 {
        ec_naf[base + ec_naf_pos[base + i]] = 0;
        i = i + 1;
    }
    np = 0;
    i = 0;
    while i < 4 fuel 4 {
        ec_w64[i] = skf[a * 8 + 2 * i] | (skf[a * 8 + 2 * i + 1] << 32);
        i = i + 1;
    }
    ec_w64[4] = 0;
    let carry = 0;
    let bit = 0;
    while bit < nb fuel 512 {
        let sh = bit & 63;
        let x = ec_w64[bit >> 6] >> sh;
        if sh != 0 {
            x = x | (ec_w64[(bit >> 6) + 1] << (64 - sh));
        }
        if (x & 1) == carry {
            // a run of bits equal to carry adds no digit: skip it a nibble
            // or a byte at a time
            let y = x;
            if carry == 1 {
                y = x ^ 0xFFFFFFFFFFFFFFFF;
            }
            if (y & 255) == 0 {
                bit = bit + 8;
            } else if (y & 15) == 0 {
                bit = bit + 4;
            } else {
                bit = bit + 1;
            }
            continue;
        }
        let now = w;
        if now > nb - bit {
            now = nb - bit;
        }
        let word = (x & ((1 << now) - 1)) + carry;
        carry = (word >> (w - 1)) & 1;
        let code = word * 2;
        if carry == 1 {
            code = ((1 << w) - word) * 2 + 1;
        }
        ec_naf[base + bit] = code;
        ec_naf_pos[base + np] = bit;
        np = np + 1;
        bit = bit + now;
    }
    if carry == 1 {
        ec_naf[base + nb] = 2;
        ec_naf_pos[base + np] = nb;
        np = np + 1;
    }
    ec_naf_np[which] = np;
    return 0;
}

// k = r1 + r2 * lambda (mod n), as libsecp256k1's
// secp256k1_scalar_split_lambda, on 64-bit limbs: c1 = round(k g1 / 2^384),
// c2 = round(k g2 / 2^384), then exactly r1 = k - c1 a1 - c2 a2 and
// r2 = -c1 b1 - c2 b2 over the lattice basis (a1, b1), (a2, b2) of
// a + b lambda = 0 mod n (a1 = b2, b1 < 0), computed mod 2^256: both are
// below 2^128 in size, so a negative one is n - half mod n (libsecp256k1's
// value above n/2), and each is replaced by its absolute value, its bit in
// the result (1 for r1, 2 for r2) saying the point must be negated. The
// same halves as the mod-n form (drivers/secp256k1_jit_check.tl compares).
var ec_sk: [u64; 4];
var ec_sp: [u64; 8];
var ec_sc: [u64; 6];
var ec_sr: [u64; 8];

// ec_sc[o..o + 3] = round(ec_sk g / 2^384) for g = (g0, g1, g2, g3).
fn ec_mulshift64(o: u64, g0: u64, g1: u64, g2: u64, g3: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        ec_sp[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        let a = ec_sk[i];
        let c = 0;
        let j = 0;
        while j < 4 fuel 4 {
            let g = g0;
            if j == 1 { g = g1; }
            if j == 2 { g = g2; }
            if j == 3 { g = g3; }
            let lo = wmul(a, g);
            let hi = mulhi(a, g);
            let t = ec_sp[i + j];
            lo = adc(lo, c, 0);
            hi = wadd(hi, carry());
            t = adc(t, lo, 0);
            c = wadd(hi, carry());
            ec_sp[i + j] = t;
            j = j + 1;
        }
        ec_sp[i + 4] = c;
        i = i + 1;
    }
    let r = ec_sp[5] >> 63;
    let s6 = ec_sp[6];
    let s7 = ec_sp[7];
    s6 = adc(s6, r, 0);
    s7 = adc(s7, 0, carry());
    ec_sc[o + 2] = carry();
    ec_sc[o] = s6;
    ec_sc[o + 1] = s7;
    return 0;
}

// ec_sr[o..o + 3] (+)= or (-)= ec_sc[c..c + 2] (x0, x1, x2) mod 2^256
// (sub 1 subtracts).
fn ec_macc(o: u64, c: u64, x0: u64, x1: u64, x2: u64, sub: u64) -> u64 {
    let a0 = ec_sc[c];
    let a1 = ec_sc[c + 1];
    let a2 = ec_sc[c + 2];
    let p0 = wmul(a0, x0);
    let h00 = mulhi(a0, x0);
    let l01 = wmul(a0, x1);
    let h01 = mulhi(a0, x1);
    let l10 = wmul(a1, x0);
    let h10 = mulhi(a1, x0);
    let l02 = wmul(a0, x2);
    let h02 = mulhi(a0, x2);
    let l11 = wmul(a1, x1);
    let h11 = mulhi(a1, x1);
    let l20 = wmul(a2, x0);
    let h20 = mulhi(a2, x0);
    let l12 = wmul(a1, x2);
    let l21 = wmul(a2, x1);
    let p1 = adc(h00, l01, 0);
    let k1 = carry();
    p1 = adc(p1, l10, 0);
    k1 = k1 + carry();
    let p2 = adc(h01, h10, 0);
    let k2 = carry();
    p2 = adc(p2, l02, 0);
    k2 = k2 + carry();
    p2 = adc(p2, l11, 0);
    k2 = k2 + carry();
    p2 = adc(p2, l20, 0);
    k2 = k2 + carry();
    p2 = adc(p2, k1, 0);
    k2 = k2 + carry();
    let p3 = wadd(wadd(wadd(h02, h11), wadd(h20, l12)), wadd(l21, k2));
    let r0 = ec_sr[o];
    let r1 = ec_sr[o + 1];
    let r2 = ec_sr[o + 2];
    let r3 = ec_sr[o + 3];
    if sub == 1 {
        r0 = sbb(r0, p0, 0);
        r1 = sbb(r1, p1, carry());
        r2 = sbb(r2, p2, carry());
        r3 = sbb(r3, p3, carry());
    } else {
        r0 = adc(r0, p0, 0);
        r1 = adc(r1, p1, carry());
        r2 = adc(r2, p2, carry());
        r3 = adc(r3, p3, carry());
    }
    ec_sr[o] = r0;
    ec_sr[o + 1] = r1;
    ec_sr[o + 2] = r2;
    ec_sr[o + 3] = r3;
    return 0;
}

// skf slot d = |ec_sr[o..o + 3]|; 1 when it was negative.
@pre(d < SK_NSLOT && o <= 4)
@slots(skf, d) fn ec_sabs(d: u64, o: u64) -> u64 {
    let neg = ec_sr[o + 3] >> 63;
    if neg == 1 {
        let r0 = ec_sr[o];
        let r1 = ec_sr[o + 1];
        let r2 = ec_sr[o + 2];
        let r3 = ec_sr[o + 3];
        r0 = sbb(0, r0, 0);
        r1 = sbb(0, r1, carry());
        r2 = sbb(0, r2, carry());
        r3 = sbb(0, r3, carry());
        ec_sr[o] = r0;
        ec_sr[o + 1] = r1;
        ec_sr[o + 2] = r2;
        ec_sr[o + 3] = r3;
    }
    let i = 0;
    while i < 4 fuel 4 {
        skf[d * 8 + 2 * i] = ec_sr[o + i] & SK_M32;
        skf[d * 8 + 2 * i + 1] = ec_sr[o + i] >> 32;
        i = i + 1;
    }
    return neg;
}

@slots(skf, k, r1, r2)
@pre(k < SK_NSLOT && r1 < SK_NSLOT && r2 < SK_NSLOT)
fn ec_split(k: u64, r1: u64, r2: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        ec_sk[i] = skf[k * 8 + 2 * i] | (skf[k * 8 + 2 * i + 1] << 32);
        ec_sr[i] = ec_sk[i];
        ec_sr[4 + i] = 0;
        i = i + 1;
    }
    // g1, g2 (libsecp256k1's), then a1 = b2, a2, -b1
    ec_mulshift64(0, 0xe893209a45dbb031, 0x3daa8a1471e8ca7f, 0xe86c90e49284eb15, 0x3086d221a7d46bcd);
    ec_mulshift64(3, 0x1571b4ae8ac47f71, 0x221208ac9df506c6, 0x6f547fa90abfe4c4, 0xe4437ed6010e8828);
    ec_macc(0, 0, 0xe86c90e49284eb15, 0x3086d221a7d46bcd, 0, 1);
    ec_macc(0, 3, 0x57c1108d9d44cfd8, 0x14ca50f7a8e2f3f6, 1, 1);
    ec_macc(4, 0, 0x6f547fa90abfe4c3, 0xe4437ed6010e8828, 0, 0);
    ec_macc(4, 3, 0xe86c90e49284eb15, 0x3086d221a7d46bcd, 0, 1);
    let neg = ec_sabs(r1, 0);
    return neg | (ec_sabs(r2, 4) << 1);
}

// ---- 64-bit limb verification engine ----
//
// ecrecover's point arithmetic on four 64-bit limbs (the compiler's wmul,
// mulhi, adc, sbb, carry intrinsics): an element is a slot of k6v, limb i
// at k6v[s * 4 + i], least significant first, always fully reduced (< p).
// The field layer (ct_k6_*: mul and sqr reduce by 2^256 = 2^32 + 977 mod
// p) is constant time and passes ctlint; the point layer and the main loop
// work on public data and branch. Tables hold everything a wNAF addition
// needs so no addition copies or multiplies first: per odd multiple of G
// (affine, built once) x, beta x, y and -y; per odd multiple of R
// (Jacobian, per call) X, beta X, Y, -Y and Z. lambda (x, y) = (beta x, y).

const K6_C = 4294968273;
@slots(k6v, 1) const K6_ZERO = 0;
@slots(k6v, 1) const K6_ONE = 1;
@slots(k6v, 1) const K6_B7 = 2;
@slots(k6v, 1) const K6_BETA = 3;
// Exponentiation chain temporaries (k6_chain): a^(2^k - 1).
@slots(k6v, 1) const K6_X2 = 4;
@slots(k6v, 1) const K6_X3 = 5;
@slots(k6v, 1) const K6_X6 = 6;
@slots(k6v, 1) const K6_X9 = 7;
@slots(k6v, 1) const K6_X11 = 8;
@slots(k6v, 1) const K6_X22 = 9;
@slots(k6v, 1) const K6_X44 = 10;
@slots(k6v, 1) const K6_X88 = 11;
@slots(k6v, 1) const K6_X176 = 12;
@slots(k6v, 1) const K6_X220 = 13;
@slots(k6v, 1) const K6_X223 = 14;
@slots(k6v, 1) const K6_XT = 15;
@slots(k6v, 21) const K6_T = 16;      // point temporaries, 16..36 (37..39 are secp256k1_jit.tl's)
@slots(k6v, 16) const K6_V = 40;      // ecrecover locals, 40..55
@slots(k6v, 1, K6_V) const K6_AX = 47;     // k6_shamir's result in affine x, y (generated code)
@slots(k6v, 1, K6_V) const K6_AY = 48;
// the shamir entry's loop state, 32, and sign flips, 33 (K6_T's tl0
// temporaries, unused during the call)
@slots(k6v, 2, K6_T) const K6_SH = 32;
// 1: the shamir entry leaves K6_ACC Jacobian, without its own inversion
// (ec_recover_batch inverts every Z at once)
@slots(k6v, 1, K6_T) const K6_JF = 34;
@slots(k6v, 3) const K6_ACC = 56;    // accumulator X, Y, Z
@slots(k6v, 3) const K6_RP = 60;     // R: x, y, 1
@slots(k6v, 3) const K6_RD = 64;     // 2R
@slots(k6v, 40) const K6_RTAB = 68;   // (2j + 1) R at K6_RTAB + 5 j: X, beta X, Y, -Y, Z (j < 8)
// (2j + 1) G at K6_GTAB + 4 j: x, beta x, y, -y; j < 64 from the
// constants (k6_init), j < K6_GN once k6_gbig has run
@slots(k6v, 4096) const K6_GTAB = 128;
const K6_GN = 1024;
// ec_recover_batch: entry i at K6_BAT + 4 i (i < EB_MAX): X, Y, Z, prefix
@slots(k6v, 1024) const K6_BAT = 4224;
const K6_NSLOT = 5248;
const K6_WORDS = 20992;

// k6v_at / k6n_at sit just before k6v / k6n (tl0c lays globals out in
// declaration order), so secp256k1_jit.tl finds their addresses (bufaddr
// takes byte buffers only) and checks them before use.
var k6v_at: [u8; 8];
var k6v: [u64; K6_WORDS];
var k6_ready: u64;
var k6_inf: u64;
// Generated code (crypto/secp256k1_jit.tl's secp256k1_use_jit), 0 = the
// tl0 code below: entry addresses, and the k6v / k6n base addresses.
var k6j_dbl: u64;
var k6j_madd: u64;
var k6j_jadd: u64;
var k6j_mul: u64;
var k6j_sqrn: u64;
var k6j_binv: u64;
var k6j_rtab: u64;
var k6j_rtab2: u64;
var k6j_shamir: u64;
var k6j_naf: u64;
var k6j_vbase: u64;
var k6j_nbase: u64;
var k6j_ifma: u64;   // secp256k1_jit.tl's 8-lane IFMA engine (kv_build), 0: none
var k6j_kv: u64;     // its buffer, KV_MAP bytes
var k6j_vsqrt: u64;  // its 8-lane square root entry (kv_build), 0: none
var k6j_vninv0: u64; // its batched inversions mod n and mod p (pre, post)
var k6j_vninv1: u64;
var k6j_vzinv0: u64;
var k6j_vzinv1: u64;

// d = a * b mod p (d may alias a or b).
@slots(k6v, d, a, b)
// ct-public: d a b
@pre(d < K6_NSLOT && a < K6_NSLOT && b < K6_NSLOT)
fn ct_k6_mul(d: u64, a: u64, b: u64) -> u64 {
    let a0 = k6v[a * 4 + 0];
    let a1 = k6v[a * 4 + 1];
    let a2 = k6v[a * 4 + 2];
    let a3 = k6v[a * 4 + 3];
    let b0 = k6v[b * 4 + 0];
    let b1 = k6v[b * 4 + 1];
    let b2 = k6v[b * 4 + 2];
    let b3 = k6v[b * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = wmul(a0, b0);
    let hi = mulhi(a0, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b1);
    hi = mulhi(a0, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b0);
    hi = mulhi(a1, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b2);
    hi = mulhi(a0, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b1);
    hi = mulhi(a1, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b0);
    hi = mulhi(a2, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b3);
    hi = mulhi(a0, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b2);
    hi = mulhi(a1, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b1);
    hi = mulhi(a2, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b0);
    hi = mulhi(a3, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a1, b3);
    hi = mulhi(a1, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b2);
    hi = mulhi(a2, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b1);
    hi = mulhi(a3, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a2, b3);
    hi = mulhi(a2, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b2);
    hi = mulhi(a3, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a3, b3);
    hi = mulhi(a3, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r7 = c0;
    let l0 = wmul(r4, K6_C);
    let h0 = mulhi(r4, K6_C);
    let l1 = wmul(r5, K6_C);
    let h1 = mulhi(r5, K6_C);
    let l2 = wmul(r6, K6_C);
    let h2 = mulhi(r6, K6_C);
    let l3 = wmul(r7, K6_C);
    let h3 = mulhi(r7, K6_C);
    let s0 = adc(r0, l0, 0);
    let s1 = adc(r1, l1, carry());
    let s2 = adc(r2, l2, carry());
    let s3 = adc(r3, l3, carry());
    let s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    let t0 = adc(s0, K6_C, 0);
    let t1 = adc(s1, 0, carry());
    let t2 = adc(s2, 0, carry());
    let t3 = adc(s3, 0, carry());
    let m = wsub(0, carry());
    let n = not(m);
    k6v[d * 4 + 0] = (t0 & m) | (s0 & n);
    k6v[d * 4 + 1] = (t1 & m) | (s1 & n);
    k6v[d * 4 + 2] = (t2 & m) | (s2 & n);
    k6v[d * 4 + 3] = (t3 & m) | (s3 & n);
    return 0;
}

// d = a^2 mod p.
@slots(k6v, d, a)
// ct-public: d a
@pre(d < K6_NSLOT && a < K6_NSLOT)
fn ct_k6_sqr(d: u64, a: u64) -> u64 {
    let a0 = k6v[a * 4 + 0];
    let a1 = k6v[a * 4 + 1];
    let a2 = k6v[a * 4 + 2];
    let a3 = k6v[a * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = wmul(a0, a1);
    let hi = mulhi(a0, a1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a2);
    hi = mulhi(a0, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a3);
    hi = mulhi(a0, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a2);
    hi = mulhi(a1, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a1, a3);
    hi = mulhi(a1, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a2, a3);
    hi = mulhi(a2, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r6 = c0;
    let r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(a0, a0);
    hi = mulhi(a0, a0);
    let r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(a1, a1);
    hi = mulhi(a1, a1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(a2, a2);
    hi = mulhi(a2, a2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(a3, a3);
    hi = mulhi(a3, a3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    let l0 = wmul(r4, K6_C);
    let h0 = mulhi(r4, K6_C);
    let l1 = wmul(r5, K6_C);
    let h1 = mulhi(r5, K6_C);
    let l2 = wmul(r6, K6_C);
    let h2 = mulhi(r6, K6_C);
    let l3 = wmul(r7, K6_C);
    let h3 = mulhi(r7, K6_C);
    let s0 = adc(r0, l0, 0);
    let s1 = adc(r1, l1, carry());
    let s2 = adc(r2, l2, carry());
    let s3 = adc(r3, l3, carry());
    let s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    let t0 = adc(s0, K6_C, 0);
    let t1 = adc(s1, 0, carry());
    let t2 = adc(s2, 0, carry());
    let t3 = adc(s3, 0, carry());
    let m = wsub(0, carry());
    let n = not(m);
    k6v[d * 4 + 0] = (t0 & m) | (s0 & n);
    k6v[d * 4 + 1] = (t1 & m) | (s1 & n);
    k6v[d * 4 + 2] = (t2 & m) | (s2 & n);
    k6v[d * 4 + 3] = (t3 & m) | (s3 & n);
    return 0;
}

// d = a + b mod p (a, b < p).
@slots(k6v, d, a, b)
// ct-public: d a b
@pre(d < K6_NSLOT && a < K6_NSLOT && b < K6_NSLOT)
fn ct_k6_add(d: u64, a: u64, b: u64) -> u64 {
    let a0 = k6v[a * 4 + 0];
    let a1 = k6v[a * 4 + 1];
    let a2 = k6v[a * 4 + 2];
    let a3 = k6v[a * 4 + 3];
    let b0 = k6v[b * 4 + 0];
    let b1 = k6v[b * 4 + 1];
    let b2 = k6v[b * 4 + 2];
    let b3 = k6v[b * 4 + 3];
    let s0 = adc(a0, b0, 0);
    let s1 = adc(a1, b1, carry());
    let s2 = adc(a2, b2, carry());
    let s3 = adc(a3, b3, carry());
    let s4 = carry();
    let t0 = adc(s0, K6_C, 0);
    let t1 = adc(s1, 0, carry());
    let t2 = adc(s2, 0, carry());
    let t3 = adc(s3, 0, carry());
    let m = wsub(0, s4 | carry());
    let n = not(m);
    k6v[d * 4 + 0] = (t0 & m) | (s0 & n);
    k6v[d * 4 + 1] = (t1 & m) | (s1 & n);
    k6v[d * 4 + 2] = (t2 & m) | (s2 & n);
    k6v[d * 4 + 3] = (t3 & m) | (s3 & n);
    return 0;
}

// d = a - b mod p (a, b < p).
@slots(k6v, d, a, b)
// ct-public: d a b
@pre(d < K6_NSLOT && a < K6_NSLOT && b < K6_NSLOT)
fn ct_k6_sub(d: u64, a: u64, b: u64) -> u64 {
    let a0 = k6v[a * 4 + 0];
    let a1 = k6v[a * 4 + 1];
    let a2 = k6v[a * 4 + 2];
    let a3 = k6v[a * 4 + 3];
    let b0 = k6v[b * 4 + 0];
    let b1 = k6v[b * 4 + 1];
    let b2 = k6v[b * 4 + 2];
    let b3 = k6v[b * 4 + 3];
    let s0 = sbb(a0, b0, 0);
    let s1 = sbb(a1, b1, carry());
    let s2 = sbb(a2, b2, carry());
    let s3 = sbb(a3, b3, carry());
    let k = wsub(0, carry()) & K6_C;
    s0 = sbb(s0, k, 0);
    s1 = sbb(s1, 0, carry());
    s2 = sbb(s2, 0, carry());
    s3 = sbb(s3, 0, carry());
    k6v[d * 4 + 0] = s0;
    k6v[d * 4 + 1] = s1;
    k6v[d * 4 + 2] = s2;
    k6v[d * 4 + 3] = s3;
    return 0;
}

// d = a.
@slots(k6v, d, a)
// ct-public: d a
@pre(d < K6_NSLOT && a < K6_NSLOT)
fn ct_k6_copy(d: u64, a: u64) -> u64 {
    let a0 = k6v[a * 4 + 0];
    let a1 = k6v[a * 4 + 1];
    let a2 = k6v[a * 4 + 2];
    let a3 = k6v[a * 4 + 3];
    k6v[d * 4 + 0] = a0;
    k6v[d * 4 + 1] = a1;
    k6v[d * 4 + 2] = a2;
    k6v[d * 4 + 3] = a3;
    return 0;
}

// d = -a mod p.
@slots(k6v, d, a)
// ct-public: d a
@pre(d < K6_NSLOT && a < K6_NSLOT)
fn ct_k6_neg(d: u64, a: u64) -> u64 {
    ct_k6_sub(d, K6_ZERO, a);
    return 0;
}

// k6 slot d = skf slot s.
@slots(k6v, d, skf, s)
// ct-public: d s
@pre(d < K6_NSLOT && s < SK_NSLOT)
fn ct_k6_from32(d: u64, s: u64) -> u64 {
    k6v[d * 4 + 0] = skf[s * 8 + 0] | (skf[s * 8 + 1] << 32);
    k6v[d * 4 + 1] = skf[s * 8 + 2] | (skf[s * 8 + 3] << 32);
    k6v[d * 4 + 2] = skf[s * 8 + 4] | (skf[s * 8 + 5] << 32);
    k6v[d * 4 + 3] = skf[s * 8 + 6] | (skf[s * 8 + 7] << 32);
    return 0;
}

// skf slot s = k6 slot d.
@slots(k6v, d, skf, s)
// ct-public: s d
@pre(d < K6_NSLOT && s < SK_NSLOT)
fn ct_k6_to32(s: u64, d: u64) -> u64 {
    skf[s * 8 + 0] = k6v[d * 4 + 0] & SK_M32;
    skf[s * 8 + 1] = k6v[d * 4 + 0] >> 32;
    skf[s * 8 + 2] = k6v[d * 4 + 1] & SK_M32;
    skf[s * 8 + 3] = k6v[d * 4 + 1] >> 32;
    skf[s * 8 + 4] = k6v[d * 4 + 2] & SK_M32;
    skf[s * 8 + 5] = k6v[d * 4 + 2] >> 32;
    skf[s * 8 + 6] = k6v[d * 4 + 3] & SK_M32;
    skf[s * 8 + 7] = k6v[d * 4 + 3] >> 32;
    return 0;
}

// d = a^(2^n), n public.
@slots(k6v, d, a)
// ct-public: d a n
@pre(d < K6_NSLOT && a < K6_NSLOT && n <= 256)
fn ct_k6_sqn(d: u64, a: u64, n: u64) -> u64 {
    ct_k6_sqr(d, a);
    let i = 1;
    while i < n fuel 256 {
        ct_k6_sqr(d, d);
        i = i + 1;
    }
    return 0;
}

// libsecp256k1's inversion / square-root chain head: K6_Xk = a^(2^k - 1).
@slots(k6v, a)
// ct-public: a
@pre(a < K6_NSLOT)
fn ct_k6_chain(a: u64) -> u64 {
    ct_k6_sqr(K6_X2, a);
    ct_k6_mul(K6_X2, K6_X2, a);
    ct_k6_sqr(K6_X3, K6_X2);
    ct_k6_mul(K6_X3, K6_X3, a);
    ct_k6_sqn(K6_X6, K6_X3, 3);
    ct_k6_mul(K6_X6, K6_X6, K6_X3);
    ct_k6_sqn(K6_X9, K6_X6, 3);
    ct_k6_mul(K6_X9, K6_X9, K6_X3);
    ct_k6_sqn(K6_X11, K6_X9, 2);
    ct_k6_mul(K6_X11, K6_X11, K6_X2);
    ct_k6_sqn(K6_X22, K6_X11, 11);
    ct_k6_mul(K6_X22, K6_X22, K6_X11);
    ct_k6_sqn(K6_X44, K6_X22, 22);
    ct_k6_mul(K6_X44, K6_X44, K6_X22);
    ct_k6_sqn(K6_X88, K6_X44, 44);
    ct_k6_mul(K6_X88, K6_X88, K6_X44);
    ct_k6_sqn(K6_X176, K6_X88, 88);
    ct_k6_mul(K6_X176, K6_X176, K6_X88);
    ct_k6_sqn(K6_X220, K6_X176, 44);
    ct_k6_mul(K6_X220, K6_X220, K6_X44);
    ct_k6_sqn(K6_X223, K6_X220, 3);
    ct_k6_mul(K6_X223, K6_X223, K6_X3);
    ct_k6_sqn(K6_XT, K6_X223, 23);
    ct_k6_mul(K6_XT, K6_XT, K6_X22);
    return 0;
}

// d = a^(p-2) = 1/a (0 for a = 0); a is not a chain slot.
@slots(k6v, d, a)
// ct-public: d a
@pre(d < K6_NSLOT && a < K6_NSLOT)
fn ct_k6_inv(d: u64, a: u64) -> u64 {
    ct_k6_chain(a);
    ct_k6_sqn(K6_XT, K6_XT, 5);
    ct_k6_mul(K6_XT, K6_XT, a);
    ct_k6_sqn(K6_XT, K6_XT, 3);
    ct_k6_mul(K6_XT, K6_XT, K6_X2);
    ct_k6_sqn(K6_XT, K6_XT, 2);
    ct_k6_mul(d, K6_XT, a);
    return 0;
}

// d = a^((p+1)/4), a square root of a when one exists (check d^2 == a).
@slots(k6v, d, a)
// ct-public: d a
@pre(d < K6_NSLOT && a < K6_NSLOT)
fn ct_k6_sqrt(d: u64, a: u64) -> u64 {
    ct_k6_chain(a);
    ct_k6_sqn(K6_XT, K6_XT, 6);
    ct_k6_mul(K6_XT, K6_XT, K6_X2);
    ct_k6_sqn(d, K6_XT, 2);
    return 0;
}

@pre(a < K6_NSLOT)
@slots(k6v, a) fn k6_iszero(a: u64) -> u64 {
    return (k6v[a * 4] | k6v[a * 4 + 1] | k6v[a * 4 + 2] | k6v[a * 4 + 3]) == 0;
}

@pre(a < K6_NSLOT && b < K6_NSLOT)
@slots(k6v, a, b) fn k6_eq(a: u64, b: u64) -> u64 {
    return ((k6v[a * 4] ^ k6v[b * 4]) | (k6v[a * 4 + 1] ^ k6v[b * 4 + 1]) | (k6v[a * 4 + 2] ^ k6v[b * 4 + 2]) | (k6v[a * 4 + 3] ^ k6v[b * 4 + 3])) == 0;
}

@pre(d < K6_NSLOT)
@slots(k6v, d) fn k6_set(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    k6v[d * 4] = l0;
    k6v[d * 4 + 1] = l1;
    k6v[d * 4 + 2] = l2;
    k6v[d * 4 + 3] = l3;
    return 0;
}

// Constants and the G table (from sk_init's skf table), once.
fn k6_init() -> u64 {
    if k6_ready == 1 {
        return 0;
    }
    k6_set(K6_ZERO, 0, 0, 0, 0);
    k6_set(K6_ONE, 1, 0, 0, 0);
    k6_set(K6_B7, 7, 0, 0, 0);
    k6_gw = 8;
    ct_k6_from32(K6_BETA, SK_BETA);
    let j = 0;
    while j < 64 fuel 64 {
        let e = K6_GTAB + 4 * j;
        ct_k6_from32(e, SK_GTAB + 2 * j);
        ct_k6_mul(e + 1, e, K6_BETA);
        ct_k6_from32(e + 2, SK_GTAB + 2 * j + 1);
        ct_k6_neg(e + 3, e + 2);
        j = j + 1;
    }
    k6_ready = 1;
    return 0;
}

// q = 2p (dbl-2009-l, 2M + 5S), straight-line with the field elements in
// locals; q may be p. Infinity (Z = 0) stays infinity, and secp256k1 has no
// point with Y = 0.
@pre(q < 5246 && p < 5246)
@slots(k6v, q, p) fn k6_dbl(q: u64, p: u64) -> u64 {
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    let r0 = 0;
    let r1 = 0;
    let r2 = 0;
    let r3 = 0;
    let r4 = 0;
    let r5 = 0;
    let r6 = 0;
    let r7 = 0;
    let l0 = 0;
    let h0 = 0;
    let l1 = 0;
    let h1 = 0;
    let l2 = 0;
    let h2 = 0;
    let l3 = 0;
    let h3 = 0;
    let s0 = 0;
    let s1 = 0;
    let s2 = 0;
    let s3 = 0;
    let s4 = 0;
    let t0 = 0;
    let t1 = 0;
    let t2 = 0;
    let t3 = 0;
    let m = 0;
    let n = 0;
    let k = 0;
    let X_0 = 0;
    let X_1 = 0;
    let X_2 = 0;
    let X_3 = 0;
    let Y_0 = 0;
    let Y_1 = 0;
    let Y_2 = 0;
    let Y_3 = 0;
    let Z_0 = 0;
    let Z_1 = 0;
    let Z_2 = 0;
    let Z_3 = 0;
    let A_0 = 0;
    let A_1 = 0;
    let A_2 = 0;
    let A_3 = 0;
    let B_0 = 0;
    let B_1 = 0;
    let B_2 = 0;
    let B_3 = 0;
    let Z3_0 = 0;
    let Z3_1 = 0;
    let Z3_2 = 0;
    let Z3_3 = 0;
    let C_0 = 0;
    let C_1 = 0;
    let C_2 = 0;
    let C_3 = 0;
    let D_0 = 0;
    let D_1 = 0;
    let D_2 = 0;
    let D_3 = 0;
    let E_0 = 0;
    let E_1 = 0;
    let E_2 = 0;
    let E_3 = 0;
    let F_0 = 0;
    let F_1 = 0;
    let F_2 = 0;
    let F_3 = 0;
    let X3_0 = 0;
    let X3_1 = 0;
    let X3_2 = 0;
    let X3_3 = 0;
    let Y3_0 = 0;
    let Y3_1 = 0;
    let Y3_2 = 0;
    let Y3_3 = 0;
    let pb = p * 4;
    let qb = q * 4;
    X_0 = k6v[pb + 0];
    X_1 = k6v[pb + 1];
    X_2 = k6v[pb + 2];
    X_3 = k6v[pb + 3];
    Y_0 = k6v[pb + 4];
    Y_1 = k6v[pb + 5];
    Y_2 = k6v[pb + 6];
    Y_3 = k6v[pb + 7];
    Z_0 = k6v[pb + 8];
    Z_1 = k6v[pb + 9];
    Z_2 = k6v[pb + 10];
    Z_3 = k6v[pb + 11];
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(X_0, X_1);
    hi = mulhi(X_0, X_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_0, X_2);
    hi = mulhi(X_0, X_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_0, X_3);
    hi = mulhi(X_0, X_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_1, X_2);
    hi = mulhi(X_1, X_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_1, X_3);
    hi = mulhi(X_1, X_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_2, X_3);
    hi = mulhi(X_2, X_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(X_0, X_0);
    hi = mulhi(X_0, X_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(X_1, X_1);
    hi = mulhi(X_1, X_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(X_2, X_2);
    hi = mulhi(X_2, X_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(X_3, X_3);
    hi = mulhi(X_3, X_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    l0 = wmul(r4, K6_C);
    h0 = mulhi(r4, K6_C);
    l1 = wmul(r5, K6_C);
    h1 = mulhi(r5, K6_C);
    l2 = wmul(r6, K6_C);
    h2 = mulhi(r6, K6_C);
    l3 = wmul(r7, K6_C);
    h3 = mulhi(r7, K6_C);
    s0 = adc(r0, l0, 0);
    s1 = adc(r1, l1, carry());
    s2 = adc(r2, l2, carry());
    s3 = adc(r3, l3, carry());
    s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    A_0 = (t0 & m) | (s0 & n);
    A_1 = (t1 & m) | (s1 & n);
    A_2 = (t2 & m) | (s2 & n);
    A_3 = (t3 & m) | (s3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(Y_0, Y_1);
    hi = mulhi(Y_0, Y_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Y_2);
    hi = mulhi(Y_0, Y_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Y_3);
    hi = mulhi(Y_0, Y_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Y_2);
    hi = mulhi(Y_1, Y_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_1, Y_3);
    hi = mulhi(Y_1, Y_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_2, Y_3);
    hi = mulhi(Y_2, Y_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(Y_0, Y_0);
    hi = mulhi(Y_0, Y_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(Y_1, Y_1);
    hi = mulhi(Y_1, Y_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(Y_2, Y_2);
    hi = mulhi(Y_2, Y_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(Y_3, Y_3);
    hi = mulhi(Y_3, Y_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    l0 = wmul(r4, K6_C);
    h0 = mulhi(r4, K6_C);
    l1 = wmul(r5, K6_C);
    h1 = mulhi(r5, K6_C);
    l2 = wmul(r6, K6_C);
    h2 = mulhi(r6, K6_C);
    l3 = wmul(r7, K6_C);
    h3 = mulhi(r7, K6_C);
    s0 = adc(r0, l0, 0);
    s1 = adc(r1, l1, carry());
    s2 = adc(r2, l2, carry());
    s3 = adc(r3, l3, carry());
    s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    B_0 = (t0 & m) | (s0 & n);
    B_1 = (t1 & m) | (s1 & n);
    B_2 = (t2 & m) | (s2 & n);
    B_3 = (t3 & m) | (s3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(Y_0, Z_0);
    hi = mulhi(Y_0, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Z_1);
    hi = mulhi(Y_0, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Z_0);
    hi = mulhi(Y_1, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Z_2);
    hi = mulhi(Y_0, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Z_1);
    hi = mulhi(Y_1, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_2, Z_0);
    hi = mulhi(Y_2, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Z_3);
    hi = mulhi(Y_0, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Z_2);
    hi = mulhi(Y_1, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_2, Z_1);
    hi = mulhi(Y_2, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_3, Z_0);
    hi = mulhi(Y_3, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_1, Z_3);
    hi = mulhi(Y_1, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_2, Z_2);
    hi = mulhi(Y_2, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_3, Z_1);
    hi = mulhi(Y_3, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_2, Z_3);
    hi = mulhi(Y_2, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_3, Z_2);
    hi = mulhi(Y_3, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_3, Z_3);
    hi = mulhi(Y_3, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r7 = c0;
    l0 = wmul(r4, K6_C);
    h0 = mulhi(r4, K6_C);
    l1 = wmul(r5, K6_C);
    h1 = mulhi(r5, K6_C);
    l2 = wmul(r6, K6_C);
    h2 = mulhi(r6, K6_C);
    l3 = wmul(r7, K6_C);
    h3 = mulhi(r7, K6_C);
    s0 = adc(r0, l0, 0);
    s1 = adc(r1, l1, carry());
    s2 = adc(r2, l2, carry());
    s3 = adc(r3, l3, carry());
    s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    Z3_0 = (t0 & m) | (s0 & n);
    Z3_1 = (t1 & m) | (s1 & n);
    Z3_2 = (t2 & m) | (s2 & n);
    Z3_3 = (t3 & m) | (s3 & n);
    s0 = adc(Z3_0, Z3_0, 0);
    s1 = adc(Z3_1, Z3_1, carry());
    s2 = adc(Z3_2, Z3_2, carry());
    s3 = adc(Z3_3, Z3_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    Z3_0 = (t0 & m) | (s0 & n);
    Z3_1 = (t1 & m) | (s1 & n);
    Z3_2 = (t2 & m) | (s2 & n);
    Z3_3 = (t3 & m) | (s3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(B_0, B_1);
    hi = mulhi(B_0, B_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(B_0, B_2);
    hi = mulhi(B_0, B_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(B_0, B_3);
    hi = mulhi(B_0, B_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(B_1, B_2);
    hi = mulhi(B_1, B_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(B_1, B_3);
    hi = mulhi(B_1, B_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(B_2, B_3);
    hi = mulhi(B_2, B_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(B_0, B_0);
    hi = mulhi(B_0, B_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(B_1, B_1);
    hi = mulhi(B_1, B_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(B_2, B_2);
    hi = mulhi(B_2, B_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(B_3, B_3);
    hi = mulhi(B_3, B_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    l0 = wmul(r4, K6_C);
    h0 = mulhi(r4, K6_C);
    l1 = wmul(r5, K6_C);
    h1 = mulhi(r5, K6_C);
    l2 = wmul(r6, K6_C);
    h2 = mulhi(r6, K6_C);
    l3 = wmul(r7, K6_C);
    h3 = mulhi(r7, K6_C);
    s0 = adc(r0, l0, 0);
    s1 = adc(r1, l1, carry());
    s2 = adc(r2, l2, carry());
    s3 = adc(r3, l3, carry());
    s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    C_0 = (t0 & m) | (s0 & n);
    C_1 = (t1 & m) | (s1 & n);
    C_2 = (t2 & m) | (s2 & n);
    C_3 = (t3 & m) | (s3 & n);
    s0 = adc(X_0, B_0, 0);
    s1 = adc(X_1, B_1, carry());
    s2 = adc(X_2, B_2, carry());
    s3 = adc(X_3, B_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    D_0 = (t0 & m) | (s0 & n);
    D_1 = (t1 & m) | (s1 & n);
    D_2 = (t2 & m) | (s2 & n);
    D_3 = (t3 & m) | (s3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(D_0, D_1);
    hi = mulhi(D_0, D_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(D_0, D_2);
    hi = mulhi(D_0, D_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(D_0, D_3);
    hi = mulhi(D_0, D_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(D_1, D_2);
    hi = mulhi(D_1, D_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(D_1, D_3);
    hi = mulhi(D_1, D_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(D_2, D_3);
    hi = mulhi(D_2, D_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(D_0, D_0);
    hi = mulhi(D_0, D_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(D_1, D_1);
    hi = mulhi(D_1, D_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(D_2, D_2);
    hi = mulhi(D_2, D_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(D_3, D_3);
    hi = mulhi(D_3, D_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    l0 = wmul(r4, K6_C);
    h0 = mulhi(r4, K6_C);
    l1 = wmul(r5, K6_C);
    h1 = mulhi(r5, K6_C);
    l2 = wmul(r6, K6_C);
    h2 = mulhi(r6, K6_C);
    l3 = wmul(r7, K6_C);
    h3 = mulhi(r7, K6_C);
    s0 = adc(r0, l0, 0);
    s1 = adc(r1, l1, carry());
    s2 = adc(r2, l2, carry());
    s3 = adc(r3, l3, carry());
    s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    D_0 = (t0 & m) | (s0 & n);
    D_1 = (t1 & m) | (s1 & n);
    D_2 = (t2 & m) | (s2 & n);
    D_3 = (t3 & m) | (s3 & n);
    s0 = sbb(D_0, A_0, 0);
    s1 = sbb(D_1, A_1, carry());
    s2 = sbb(D_2, A_2, carry());
    s3 = sbb(D_3, A_3, carry());
    k = wsub(0, carry()) & K6_C;
    s0 = sbb(s0, k, 0);
    s1 = sbb(s1, 0, carry());
    s2 = sbb(s2, 0, carry());
    s3 = sbb(s3, 0, carry());
    D_0 = s0;
    D_1 = s1;
    D_2 = s2;
    D_3 = s3;
    s0 = sbb(D_0, C_0, 0);
    s1 = sbb(D_1, C_1, carry());
    s2 = sbb(D_2, C_2, carry());
    s3 = sbb(D_3, C_3, carry());
    k = wsub(0, carry()) & K6_C;
    s0 = sbb(s0, k, 0);
    s1 = sbb(s1, 0, carry());
    s2 = sbb(s2, 0, carry());
    s3 = sbb(s3, 0, carry());
    D_0 = s0;
    D_1 = s1;
    D_2 = s2;
    D_3 = s3;
    s0 = adc(D_0, D_0, 0);
    s1 = adc(D_1, D_1, carry());
    s2 = adc(D_2, D_2, carry());
    s3 = adc(D_3, D_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    D_0 = (t0 & m) | (s0 & n);
    D_1 = (t1 & m) | (s1 & n);
    D_2 = (t2 & m) | (s2 & n);
    D_3 = (t3 & m) | (s3 & n);
    s0 = adc(A_0, A_0, 0);
    s1 = adc(A_1, A_1, carry());
    s2 = adc(A_2, A_2, carry());
    s3 = adc(A_3, A_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    E_0 = (t0 & m) | (s0 & n);
    E_1 = (t1 & m) | (s1 & n);
    E_2 = (t2 & m) | (s2 & n);
    E_3 = (t3 & m) | (s3 & n);
    s0 = adc(E_0, A_0, 0);
    s1 = adc(E_1, A_1, carry());
    s2 = adc(E_2, A_2, carry());
    s3 = adc(E_3, A_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    E_0 = (t0 & m) | (s0 & n);
    E_1 = (t1 & m) | (s1 & n);
    E_2 = (t2 & m) | (s2 & n);
    E_3 = (t3 & m) | (s3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(E_0, E_1);
    hi = mulhi(E_0, E_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(E_0, E_2);
    hi = mulhi(E_0, E_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(E_0, E_3);
    hi = mulhi(E_0, E_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(E_1, E_2);
    hi = mulhi(E_1, E_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(E_1, E_3);
    hi = mulhi(E_1, E_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(E_2, E_3);
    hi = mulhi(E_2, E_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(E_0, E_0);
    hi = mulhi(E_0, E_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(E_1, E_1);
    hi = mulhi(E_1, E_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(E_2, E_2);
    hi = mulhi(E_2, E_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(E_3, E_3);
    hi = mulhi(E_3, E_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    l0 = wmul(r4, K6_C);
    h0 = mulhi(r4, K6_C);
    l1 = wmul(r5, K6_C);
    h1 = mulhi(r5, K6_C);
    l2 = wmul(r6, K6_C);
    h2 = mulhi(r6, K6_C);
    l3 = wmul(r7, K6_C);
    h3 = mulhi(r7, K6_C);
    s0 = adc(r0, l0, 0);
    s1 = adc(r1, l1, carry());
    s2 = adc(r2, l2, carry());
    s3 = adc(r3, l3, carry());
    s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    F_0 = (t0 & m) | (s0 & n);
    F_1 = (t1 & m) | (s1 & n);
    F_2 = (t2 & m) | (s2 & n);
    F_3 = (t3 & m) | (s3 & n);
    s0 = sbb(F_0, D_0, 0);
    s1 = sbb(F_1, D_1, carry());
    s2 = sbb(F_2, D_2, carry());
    s3 = sbb(F_3, D_3, carry());
    k = wsub(0, carry()) & K6_C;
    s0 = sbb(s0, k, 0);
    s1 = sbb(s1, 0, carry());
    s2 = sbb(s2, 0, carry());
    s3 = sbb(s3, 0, carry());
    X3_0 = s0;
    X3_1 = s1;
    X3_2 = s2;
    X3_3 = s3;
    s0 = sbb(X3_0, D_0, 0);
    s1 = sbb(X3_1, D_1, carry());
    s2 = sbb(X3_2, D_2, carry());
    s3 = sbb(X3_3, D_3, carry());
    k = wsub(0, carry()) & K6_C;
    s0 = sbb(s0, k, 0);
    s1 = sbb(s1, 0, carry());
    s2 = sbb(s2, 0, carry());
    s3 = sbb(s3, 0, carry());
    X3_0 = s0;
    X3_1 = s1;
    X3_2 = s2;
    X3_3 = s3;
    s0 = sbb(D_0, X3_0, 0);
    s1 = sbb(D_1, X3_1, carry());
    s2 = sbb(D_2, X3_2, carry());
    s3 = sbb(D_3, X3_3, carry());
    k = wsub(0, carry()) & K6_C;
    s0 = sbb(s0, k, 0);
    s1 = sbb(s1, 0, carry());
    s2 = sbb(s2, 0, carry());
    s3 = sbb(s3, 0, carry());
    Y3_0 = s0;
    Y3_1 = s1;
    Y3_2 = s2;
    Y3_3 = s3;
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(Y3_0, E_0);
    hi = mulhi(Y3_0, E_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y3_0, E_1);
    hi = mulhi(Y3_0, E_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_1, E_0);
    hi = mulhi(Y3_1, E_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y3_0, E_2);
    hi = mulhi(Y3_0, E_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_1, E_1);
    hi = mulhi(Y3_1, E_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_2, E_0);
    hi = mulhi(Y3_2, E_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y3_0, E_3);
    hi = mulhi(Y3_0, E_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_1, E_2);
    hi = mulhi(Y3_1, E_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_2, E_1);
    hi = mulhi(Y3_2, E_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_3, E_0);
    hi = mulhi(Y3_3, E_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y3_1, E_3);
    hi = mulhi(Y3_1, E_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_2, E_2);
    hi = mulhi(Y3_2, E_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_3, E_1);
    hi = mulhi(Y3_3, E_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y3_2, E_3);
    hi = mulhi(Y3_2, E_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y3_3, E_2);
    hi = mulhi(Y3_3, E_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y3_3, E_3);
    hi = mulhi(Y3_3, E_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r7 = c0;
    l0 = wmul(r4, K6_C);
    h0 = mulhi(r4, K6_C);
    l1 = wmul(r5, K6_C);
    h1 = mulhi(r5, K6_C);
    l2 = wmul(r6, K6_C);
    h2 = mulhi(r6, K6_C);
    l3 = wmul(r7, K6_C);
    h3 = mulhi(r7, K6_C);
    s0 = adc(r0, l0, 0);
    s1 = adc(r1, l1, carry());
    s2 = adc(r2, l2, carry());
    s3 = adc(r3, l3, carry());
    s4 = carry();
    s1 = adc(s1, h0, 0);
    s2 = adc(s2, h1, carry());
    s3 = adc(s3, h2, carry());
    s4 = s4 + h3 + carry();
    l0 = wmul(s4, K6_C);
    h0 = mulhi(s4, K6_C);
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, h0, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, 0, carry());
    l0 = wsub(0, carry()) & K6_C;
    s0 = adc(s0, l0, 0);
    s1 = adc(s1, 0, carry());
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    Y3_0 = (t0 & m) | (s0 & n);
    Y3_1 = (t1 & m) | (s1 & n);
    Y3_2 = (t2 & m) | (s2 & n);
    Y3_3 = (t3 & m) | (s3 & n);
    s0 = adc(C_0, C_0, 0);
    s1 = adc(C_1, C_1, carry());
    s2 = adc(C_2, C_2, carry());
    s3 = adc(C_3, C_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    C_0 = (t0 & m) | (s0 & n);
    C_1 = (t1 & m) | (s1 & n);
    C_2 = (t2 & m) | (s2 & n);
    C_3 = (t3 & m) | (s3 & n);
    s0 = adc(C_0, C_0, 0);
    s1 = adc(C_1, C_1, carry());
    s2 = adc(C_2, C_2, carry());
    s3 = adc(C_3, C_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    C_0 = (t0 & m) | (s0 & n);
    C_1 = (t1 & m) | (s1 & n);
    C_2 = (t2 & m) | (s2 & n);
    C_3 = (t3 & m) | (s3 & n);
    s0 = adc(C_0, C_0, 0);
    s1 = adc(C_1, C_1, carry());
    s2 = adc(C_2, C_2, carry());
    s3 = adc(C_3, C_3, carry());
    s4 = carry();
    t0 = adc(s0, K6_C, 0);
    t1 = adc(s1, 0, carry());
    t2 = adc(s2, 0, carry());
    t3 = adc(s3, 0, carry());
    m = wsub(0, s4 | carry());
    n = not(m);
    C_0 = (t0 & m) | (s0 & n);
    C_1 = (t1 & m) | (s1 & n);
    C_2 = (t2 & m) | (s2 & n);
    C_3 = (t3 & m) | (s3 & n);
    s0 = sbb(Y3_0, C_0, 0);
    s1 = sbb(Y3_1, C_1, carry());
    s2 = sbb(Y3_2, C_2, carry());
    s3 = sbb(Y3_3, C_3, carry());
    k = wsub(0, carry()) & K6_C;
    s0 = sbb(s0, k, 0);
    s1 = sbb(s1, 0, carry());
    s2 = sbb(s2, 0, carry());
    s3 = sbb(s3, 0, carry());
    Y3_0 = s0;
    Y3_1 = s1;
    Y3_2 = s2;
    Y3_3 = s3;
    k6v[qb + 0] = X3_0;
    k6v[qb + 1] = X3_1;
    k6v[qb + 2] = X3_2;
    k6v[qb + 3] = X3_3;
    k6v[qb + 4] = Y3_0;
    k6v[qb + 5] = Y3_1;
    k6v[qb + 6] = Y3_2;
    k6v[qb + 7] = Y3_3;
    k6v[qb + 8] = Z3_0;
    k6v[qb + 9] = Z3_1;
    k6v[qb + 10] = Z3_2;
    k6v[qb + 11] = Z3_3;
    return 0;
}

// The tail shared by the additions into K6_ACC: u1, s1 (K6_T + 10, + 12),
// h = u2 - u1, r = s2 - s1 (K6_T + 14, + 15) are ready and Z3 / h is in
// K6_ACC + 2 already; finishes X3, Y3, Z3 *= h, or doubles / goes to
// infinity when h = 0.
fn k6_addtail() -> u64 {
    let u1 = K6_T + 10;
    let s1 = K6_T + 12;
    let h = K6_T + 14;
    let r = K6_T + 15;
    let h2 = K6_T + 16;
    let h3 = K6_T + 17;
    let v = K6_T + 18;
    let x3 = K6_T + 19;
    if k6_iszero(h) == 1 {
        if k6_iszero(r) == 1 {
            // Z3 was not scaled yet: K6_ACC is still P1 (= P2).
            k6_dbl(K6_ACC, K6_ACC);
        } else {
            k6_inf = 1;
        }
        return 0;
    }
    ct_k6_sqr(h2, h);
    ct_k6_mul(h3, h, h2);
    ct_k6_mul(v, u1, h2);
    ct_k6_sqr(x3, r);
    ct_k6_sub(x3, x3, h3);
    ct_k6_sub(x3, x3, v);
    ct_k6_sub(x3, x3, v);
    ct_k6_mul(K6_ACC + 2, K6_ACC + 2, h);
    ct_k6_sub(v, v, x3);
    ct_k6_mul(v, v, r);
    ct_k6_mul(h3, s1, h3);
    ct_k6_sub(K6_ACC + 1, v, h3);
    ct_k6_copy(K6_ACC, x3);
    return 0;
}

// K6_ACC += the affine point (x, y) (add-1998-cmo-2 with Z2 = 1, 8M + 3S).
@pre(x < K6_NSLOT && y < K6_NSLOT)
@slots(k6v, x, y) fn k6_madd(x: u64, y: u64) -> u64 {
    if k6_inf == 1 {
        ct_k6_copy(K6_ACC, x);
        ct_k6_copy(K6_ACC + 1, y);
        ct_k6_copy(K6_ACC + 2, K6_ONE);
        k6_inf = 0;
        return 0;
    }
    let z1z1 = K6_T + 8;
    let u1 = K6_T + 10;
    let u2 = K6_T + 11;
    let s1 = K6_T + 12;
    let s2 = K6_T + 13;
    let h = K6_T + 14;
    let r = K6_T + 15;
    ct_k6_sqr(z1z1, K6_ACC + 2);
    ct_k6_mul(u2, x, z1z1);
    ct_k6_mul(s2, y, K6_ACC + 2);
    ct_k6_mul(s2, s2, z1z1);
    ct_k6_copy(u1, K6_ACC);
    ct_k6_copy(s1, K6_ACC + 1);
    ct_k6_sub(h, u2, u1);
    ct_k6_sub(r, s2, s1);
    k6_addtail();
    return 0;
}

// K6_ACC += the Jacobian point (x, y, z) (add-1998-cmo-2, 12M + 4S).
@pre(x < K6_NSLOT && y < K6_NSLOT && z < K6_NSLOT)
@slots(k6v, x, y, z) fn k6_jadd(x: u64, y: u64, z: u64) -> u64 {
    if k6_inf == 1 {
        ct_k6_copy(K6_ACC, x);
        ct_k6_copy(K6_ACC + 1, y);
        ct_k6_copy(K6_ACC + 2, z);
        k6_inf = 0;
        return 0;
    }
    let z1z1 = K6_T + 8;
    let z2z2 = K6_T + 9;
    let u1 = K6_T + 10;
    let u2 = K6_T + 11;
    let s1 = K6_T + 12;
    let s2 = K6_T + 13;
    let h = K6_T + 14;
    let r = K6_T + 15;
    ct_k6_sqr(z1z1, K6_ACC + 2);
    ct_k6_sqr(z2z2, z);
    ct_k6_mul(u1, K6_ACC, z2z2);
    ct_k6_mul(u2, x, z1z1);
    ct_k6_mul(s1, K6_ACC + 1, z);
    ct_k6_mul(s1, s1, z2z2);
    ct_k6_mul(s2, y, K6_ACC + 2);
    ct_k6_mul(s2, s2, z1z1);
    ct_k6_sub(h, u2, u1);
    ct_k6_sub(r, s2, s1);
    if k6_iszero(h) == 0 {
        ct_k6_mul(K6_ACC + 2, K6_ACC + 2, z);
    }
    k6_addtail();
    return 0;
}

// ---- dispatch to the generated code when it is on (public data) ----
//
// k6_pdbl / k6_pmadd / k6_pjadd and the k6_v* field helpers run
// secp256k1_jit.tl's code when secp256k1_use_jit() built it, else the tl0
// functions above; an addition whose h is 0 (doubling or infinity) and an
// accumulator at infinity always take the tl0 path. Argument words: k6v
// slot 39 (secp256k1_jit.tl's KJ_W).

@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @pre(q < K6_NSLOT && p < K6_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6v addresses")
@slots(k6v, q, p) fn k6_pdbl(q: u64, p: u64) -> u64 {
    if k6j_dbl != 0 {
        call2(k6j_dbl, k6j_vbase + 32 * p, k6j_vbase + 32 * q);
        return 0;
    }
    return k6_dbl(q, p);
}

@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @pre(x < K6_NSLOT && y < K6_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6v addresses")
@slots(k6v, x, y) fn k6_pmadd(x: u64, y: u64) -> u64 {
    if k6j_madd != 0 && k6_inf == 0 {
        if call2(k6j_madd, k6j_vbase + 32 * x, k6j_vbase + 32 * y) == 0 {
            return 0;
        }
    }
    return k6_madd(x, y);
}

@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @pre(x < K6_NSLOT && y < K6_NSLOT && z < K6_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6v addresses")
@slots(k6v, x, y, z) fn k6_pjadd(x: u64, y: u64, z: u64) -> u64 {
    if k6j_jadd != 0 && k6_inf == 0 {
        k6v[156] = k6j_vbase + 32 * z;
        if call2(k6j_jadd, k6j_vbase + 32 * x, k6j_vbase + 32 * y) == 0 {
            return 0;
        }
    }
    return k6_jadd(x, y, z);
}

// ct-trusted: secp256k1_jit.tl's field multiply (straight-line mulx/adx code, no branches; tests/jit_stores)
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @pre(d < K6_NSLOT && a < K6_NSLOT && b < K6_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6v addresses")
@slots(k6v, d, a, b) fn k6_vmul(d: u64, a: u64, b: u64) -> u64 {
    if k6j_mul != 0 {
        k6v[156] = k6j_vbase + 32 * b;
        call2(k6j_mul, k6j_vbase + 32 * d, k6j_vbase + 32 * a);
        return 0;
    }
    return ct_k6_mul(d, a, b);
}

// ct-trusted: secp256k1_jit.tl's field squarings (straight-line code, n a public count; tests/jit_stores)
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @pre(d < K6_NSLOT && a < K6_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6v addresses")
@slots(k6v, d, a) fn k6_vsqn(d: u64, a: u64, n: u64) -> u64 {
    if k6j_sqrn != 0 {
        k6v[157] = n;
        call2(k6j_sqrn, k6j_vbase + 32 * d, k6j_vbase + 32 * a);
        return 0;
    }
    return ct_k6_sqn(d, a, n);
}

// ct_k6_chain / ct_k6_inv / ct_k6_sqrt on k6_vmul and k6_vsqn.
@pre(a < K6_NSLOT)
@slots(k6v, a) fn k6_vchain(a: u64) -> u64 {
    k6_vsqn(K6_X2, a, 1);
    k6_vmul(K6_X2, K6_X2, a);
    k6_vsqn(K6_X3, K6_X2, 1);
    k6_vmul(K6_X3, K6_X3, a);
    k6_vsqn(K6_X6, K6_X3, 3);
    k6_vmul(K6_X6, K6_X6, K6_X3);
    k6_vsqn(K6_X9, K6_X6, 3);
    k6_vmul(K6_X9, K6_X9, K6_X3);
    k6_vsqn(K6_X11, K6_X9, 2);
    k6_vmul(K6_X11, K6_X11, K6_X2);
    k6_vsqn(K6_X22, K6_X11, 11);
    k6_vmul(K6_X22, K6_X22, K6_X11);
    k6_vsqn(K6_X44, K6_X22, 22);
    k6_vmul(K6_X44, K6_X44, K6_X22);
    k6_vsqn(K6_X88, K6_X44, 44);
    k6_vmul(K6_X88, K6_X88, K6_X44);
    k6_vsqn(K6_X176, K6_X88, 88);
    k6_vmul(K6_X176, K6_X176, K6_X88);
    k6_vsqn(K6_X220, K6_X176, 44);
    k6_vmul(K6_X220, K6_X220, K6_X44);
    k6_vsqn(K6_X223, K6_X220, 3);
    k6_vmul(K6_X223, K6_X223, K6_X3);
    k6_vsqn(K6_XT, K6_X223, 23);
    k6_vmul(K6_XT, K6_XT, K6_X22);
    return 0;
}

// Binary inversion when the generated code is on (k6v slot 37 holds p).
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @pre(d < K6_NSLOT && a < K6_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6v addresses")
@slots(k6v, d, a) fn k6_vinv(d: u64, a: u64) -> u64 {
    if k6j_binv != 0 && k6_iszero(a) == 0 {
        k6v[156] = k6j_vbase + 32 * 37;
        call2(k6j_binv, k6j_vbase + 32 * d, k6j_vbase + 32 * a);
        return 0;
    }
    k6_vchain(a);
    k6_vsqn(K6_XT, K6_XT, 5);
    k6_vmul(K6_XT, K6_XT, a);
    k6_vsqn(K6_XT, K6_XT, 3);
    k6_vmul(K6_XT, K6_XT, K6_X2);
    k6_vsqn(K6_XT, K6_XT, 2);
    k6_vmul(d, K6_XT, a);
    return 0;
}

@pre(d < K6_NSLOT && a < K6_NSLOT)
@slots(k6v, d, a) fn k6_vsqrt(d: u64, a: u64) -> u64 {
    k6_vchain(a);
    k6_vsqn(K6_XT, K6_XT, 6);
    k6_vmul(K6_XT, K6_XT, K6_X2);
    k6_vsqn(d, K6_XT, 2);
    return 0;
}

// ---- scalars mod n on 64-bit limbs: r^-1 for ecrecover (public) ----

const K6N_0 = 13822214165235122497;
const K6N_1 = 13451932020343611451;
const K6N_2 = 18446744073709551614;
const K6N_3 = 18446744073709551615;
const K6N_INV = 5408259542528602431;   // -n^-1 mod 2^64
const K6N_R2 = 0;     // 2^512 mod n
const K6N_ONE = 1;    // 1 (plain)
const K6N_A = 2;
const K6N_ACC = 3;
const K6N_TAB = 4;    // a^j 2^256 mod n, j < 16
const K6N_BAT = 20;   // ec_recover_batch: entry i at K6N_BAT + 2 i: r, then 1/r; prefix at + 1
const K6N_WORDS = 2128;

var k6n_at: [u8; 8];
var k6n: [u64; K6N_WORDS];

// d = a b 2^-256 mod n (Montgomery; a, b < n; d may alias a or b).
@pre(d < 532 && a < 532 && b < 532)
fn k6_nmul(d: u64, a: u64, b: u64) -> u64 {
    let a0 = k6n[a * 4 + 0];
    let a1 = k6n[a * 4 + 1];
    let a2 = k6n[a * 4 + 2];
    let a3 = k6n[a * 4 + 3];
    let b0 = k6n[b * 4 + 0];
    let b1 = k6n[b * 4 + 1];
    let b2 = k6n[b * 4 + 2];
    let b3 = k6n[b * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    lo = wmul(a0, b0);
    hi = mulhi(a0, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b1);
    hi = mulhi(a0, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b0);
    hi = mulhi(a1, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b2);
    hi = mulhi(a0, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b1);
    hi = mulhi(a1, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b0);
    hi = mulhi(a2, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b3);
    hi = mulhi(a0, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b2);
    hi = mulhi(a1, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b1);
    hi = mulhi(a2, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b0);
    hi = mulhi(a3, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a1, b3);
    hi = mulhi(a1, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b2);
    hi = mulhi(a2, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b1);
    hi = mulhi(a3, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a2, b3);
    hi = mulhi(a2, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b2);
    hi = mulhi(a3, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a3, b3);
    hi = mulhi(a3, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r7 = c0;
    let pend = 0;
    let ca = 0;
    let m = 0;
    m = wmul(r0, K6N_INV);
    lo = wmul(m, K6N_0);
    r0 = adc(r0, lo, 0);
    lo = wmul(m, K6N_1);
    r1 = adc(r1, lo, carry());
    lo = wmul(m, K6N_2);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, K6N_3);
    r3 = adc(r3, lo, carry());
    r4 = adc(r4, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r1 = adc(r1, hi, 0);
    hi = mulhi(m, K6N_1);
    r2 = adc(r2, hi, carry());
    hi = mulhi(m, K6N_2);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, K6N_3);
    r4 = adc(r4, hi, carry());
    pend = ca + carry();
    m = wmul(r1, K6N_INV);
    lo = wmul(m, K6N_0);
    r1 = adc(r1, lo, 0);
    lo = wmul(m, K6N_1);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, K6N_2);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, K6N_3);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r2 = adc(r2, hi, 0);
    hi = mulhi(m, K6N_1);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, K6N_2);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, K6N_3);
    r5 = adc(r5, hi, carry());
    pend = ca + carry();
    m = wmul(r2, K6N_INV);
    lo = wmul(m, K6N_0);
    r2 = adc(r2, lo, 0);
    lo = wmul(m, K6N_1);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, K6N_2);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, K6N_3);
    r5 = adc(r5, lo, carry());
    r6 = adc(r6, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r3 = adc(r3, hi, 0);
    hi = mulhi(m, K6N_1);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, K6N_2);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, K6N_3);
    r6 = adc(r6, hi, carry());
    pend = ca + carry();
    m = wmul(r3, K6N_INV);
    lo = wmul(m, K6N_0);
    r3 = adc(r3, lo, 0);
    lo = wmul(m, K6N_1);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, K6N_2);
    r5 = adc(r5, lo, carry());
    lo = wmul(m, K6N_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r4 = adc(r4, hi, 0);
    hi = mulhi(m, K6N_1);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, K6N_2);
    r6 = adc(r6, hi, carry());
    hi = mulhi(m, K6N_3);
    r7 = adc(r7, hi, carry());
    pend = ca + carry();
    let t0 = sbb(r4, K6N_0, 0);
    let t1 = sbb(r5, K6N_1, carry());
    let t2 = sbb(r6, K6N_2, carry());
    let t3 = sbb(r7, K6N_3, carry());
    let t4 = sbb(pend, 0, carry());
    m = wsub(0, carry());
    let nm = not(m);
    k6n[d * 4 + 0] = (r4 & m) | (t0 & nm);
    k6n[d * 4 + 1] = (r5 & m) | (t1 & nm);
    k6n[d * 4 + 2] = (r6 & m) | (t2 & nm);
    k6n[d * 4 + 3] = (r7 & m) | (t3 & nm);
    return 0;
}

// d = a^2 2^-256 mod n (Montgomery; a < n).
fn k6_nsqr(d: u64, a: u64) -> u64 {
    let a0 = k6n[a * 4 + 0];
    let a1 = k6n[a * 4 + 1];
    let a2 = k6n[a * 4 + 2];
    let a3 = k6n[a * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = wmul(a0, a1);
    let hi = mulhi(a0, a1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a2);
    hi = mulhi(a0, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a3);
    hi = mulhi(a0, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a2);
    hi = mulhi(a1, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a1, a3);
    hi = mulhi(a1, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a2, a3);
    hi = mulhi(a2, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r6 = c0;
    let r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(a0, a0);
    hi = mulhi(a0, a0);
    let r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(a1, a1);
    hi = mulhi(a1, a1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(a2, a2);
    hi = mulhi(a2, a2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(a3, a3);
    hi = mulhi(a3, a3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    let pend = 0;
    let ca = 0;
    let m = 0;
    m = wmul(r0, K6N_INV);
    lo = wmul(m, K6N_0);
    r0 = adc(r0, lo, 0);
    lo = wmul(m, K6N_1);
    r1 = adc(r1, lo, carry());
    lo = wmul(m, K6N_2);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, K6N_3);
    r3 = adc(r3, lo, carry());
    r4 = adc(r4, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r1 = adc(r1, hi, 0);
    hi = mulhi(m, K6N_1);
    r2 = adc(r2, hi, carry());
    hi = mulhi(m, K6N_2);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, K6N_3);
    r4 = adc(r4, hi, carry());
    pend = ca + carry();
    m = wmul(r1, K6N_INV);
    lo = wmul(m, K6N_0);
    r1 = adc(r1, lo, 0);
    lo = wmul(m, K6N_1);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, K6N_2);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, K6N_3);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r2 = adc(r2, hi, 0);
    hi = mulhi(m, K6N_1);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, K6N_2);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, K6N_3);
    r5 = adc(r5, hi, carry());
    pend = ca + carry();
    m = wmul(r2, K6N_INV);
    lo = wmul(m, K6N_0);
    r2 = adc(r2, lo, 0);
    lo = wmul(m, K6N_1);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, K6N_2);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, K6N_3);
    r5 = adc(r5, lo, carry());
    r6 = adc(r6, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r3 = adc(r3, hi, 0);
    hi = mulhi(m, K6N_1);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, K6N_2);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, K6N_3);
    r6 = adc(r6, hi, carry());
    pend = ca + carry();
    m = wmul(r3, K6N_INV);
    lo = wmul(m, K6N_0);
    r3 = adc(r3, lo, 0);
    lo = wmul(m, K6N_1);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, K6N_2);
    r5 = adc(r5, lo, carry());
    lo = wmul(m, K6N_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, pend, carry());
    ca = carry();
    hi = mulhi(m, K6N_0);
    r4 = adc(r4, hi, 0);
    hi = mulhi(m, K6N_1);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, K6N_2);
    r6 = adc(r6, hi, carry());
    hi = mulhi(m, K6N_3);
    r7 = adc(r7, hi, carry());
    pend = ca + carry();
    let t0 = sbb(r4, K6N_0, 0);
    let t1 = sbb(r5, K6N_1, carry());
    let t2 = sbb(r6, K6N_2, carry());
    let t3 = sbb(r7, K6N_3, carry());
    let t4 = sbb(pend, 0, carry());
    m = wsub(0, carry());
    let nm = not(m);
    k6n[d * 4 + 0] = (r4 & m) | (t0 & nm);
    k6n[d * 4 + 1] = (r5 & m) | (t1 & nm);
    k6n[d * 4 + 2] = (r6 & m) | (t2 & nm);
    k6n[d * 4 + 3] = (r7 & m) | (t3 & nm);
    return 0;
}

// skf slot d = 1/a mod n for public a in [1, n-1]: a^(n-2) with fixed 4-bit
// windows over the public exponent, in Montgomery form.
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @slots(skf, d, a)
@pre(d < SK_NSLOT && a < SK_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6n addresses")
fn k6_scinv(d: u64, a: u64) -> u64 {
    let i = 0;
    if k6j_binv != 0 {
        // binary inversion mod n (k6v slot 38 holds n)
        while i < 4 fuel 4 {
            k6n[K6N_A * 4 + i] = skf[a * 8 + 2 * i] | (skf[a * 8 + 2 * i + 1] << 32);
            i = i + 1;
        }
        k6v[156] = k6j_vbase + 32 * 38;
        call2(k6j_binv, k6j_nbase + 32 * K6N_ACC, k6j_nbase + 32 * K6N_A);
        i = 0;
        while i < 4 fuel 4 {
            skf[d * 8 + 2 * i] = k6n[K6N_ACC * 4 + i] & SK_M32;
            skf[d * 8 + 2 * i + 1] = k6n[K6N_ACC * 4 + i] >> 32;
            i = i + 1;
        }
        return 0;
    }
    k6n[K6N_R2 * 4] = 9902555850136342848;
    k6n[K6N_R2 * 4 + 1] = 8364476168144746616;
    k6n[K6N_R2 * 4 + 2] = 16616019711348246470;
    k6n[K6N_R2 * 4 + 3] = 11342065889886772165;
    k6n[K6N_ONE * 4] = 1;
    k6n[K6N_ONE * 4 + 1] = 0;
    k6n[K6N_ONE * 4 + 2] = 0;
    k6n[K6N_ONE * 4 + 3] = 0;
    i = 0;
    while i < 4 fuel 4 {
        k6n[K6N_A * 4 + i] = skf[a * 8 + 2 * i] | (skf[a * 8 + 2 * i + 1] << 32);
        i = i + 1;
    }
    k6_nmul(K6N_TAB + 1, K6N_A, K6N_R2);
    let j = 2;
    while j < 16 fuel 14 {
        k6_nmul(K6N_TAB + j, K6N_TAB + j - 1, K6N_TAB + 1);
        j = j + 1;
    }
    // the top digit of n - 2 is 15
    let acc = K6N_ACC;
    i = 0;
    while i < 4 fuel 4 {
        k6n[acc * 4 + i] = k6n[(K6N_TAB + 15) * 4 + i];
        i = i + 1;
    }
    i = 1;
    while i < 64 fuel 63 {
        let k = 63 - i;
        let digit = (skf[SK_NM2 * 8 + (k >> 3)] >> (4 * (k & 7))) & 15;
        k6_nsqr(acc, acc);
        k6_nsqr(acc, acc);
        k6_nsqr(acc, acc);
        k6_nsqr(acc, acc);
        if digit != 0 {
            k6_nmul(acc, acc, K6N_TAB + digit);
        }
        i = i + 1;
    }
    k6_nmul(acc, acc, K6N_ONE);
    i = 0;
    while i < 4 fuel 4 {
        skf[d * 8 + 2 * i] = k6n[acc * 4 + i] & SK_M32;
        skf[d * 8 + 2 * i + 1] = k6n[acc * 4 + i] >> 32;
        i = i + 1;
    }
    return 0;
}

// ---- the large G table ----
//
// u1 G's wNAF window: 8 over the 64 constant entries, K6_GWB once k6_gbig
// extended the table to K6_GN entries (128 KB), which leaves about 20
// instead of 28 G additions per ecrecover. secp256k1_use_jit and
// ec_recover_batch build it.
const K6_GWB = 12;
var k6_gw: u64;

// (2j + 1) G for 64 <= j < K6_GN: K6_ACC walks 129 G, 131 G, ... by mixed
// additions of 2G, each stored Jacobian (X at e, Z at e + 1, Y at e + 2,
// the running product of the Zs at e + 3), then every entry is made affine
// with one inversion (Montgomery's trick) and beta x, -y filled in.
// ct-public-fn: the generator table, multiples of the public G, in the field slots ECDH also uses
fn k6_gbig() -> u64 {
    sk_init();
    if k6_gw == K6_GWB {
        return 0;
    }
    let g2 = K6_V;
    let d = K6_V + 2;
    let u = K6_V + 5;
    let zi = K6_V + 6;
    let z2 = K6_V + 7;
    // 2G affine at g2, g2 + 1
    ct_k6_copy(d, K6_GTAB);
    ct_k6_copy(d + 1, K6_GTAB + 2);
    ct_k6_copy(d + 2, K6_ONE);
    k6_pdbl(d, d);
    k6_vinv(zi, d + 2);
    k6_vsqn(z2, zi, 1);
    k6_vmul(g2, d, z2);
    k6_vmul(z2, z2, zi);
    k6_vmul(g2 + 1, d + 1, z2);
    let e63 = K6_GTAB + 4 * 63;
    ct_k6_copy(K6_ACC, e63);
    ct_k6_copy(K6_ACC + 1, e63 + 2);
    ct_k6_copy(K6_ACC + 2, K6_ONE);
    k6_inf = 0;
    let j = 64;
    while j < K6_GN fuel 960 {
        k6_pmadd(g2, g2 + 1);
        let e = K6_GTAB + 4 * j;
        ct_k6_copy(e, K6_ACC);
        ct_k6_copy(e + 1, K6_ACC + 2);
        ct_k6_copy(e + 2, K6_ACC + 1);
        if j == 64 {
            ct_k6_copy(e + 3, e + 1);
        } else {
            k6_vmul(e + 3, K6_GTAB + 4 * (j - 1) + 3, e + 1);
        }
        j = j + 1;
    }
    k6_vinv(u, K6_GTAB + 4 * (K6_GN - 1) + 3);
    j = K6_GN - 1;
    while j >= 64 fuel 960 {
        let e = K6_GTAB + 4 * j;
        if j > 64 {
            k6_vmul(zi, u, K6_GTAB + 4 * (j - 1) + 3);
            k6_vmul(u, u, e + 1);
        } else {
            ct_k6_copy(zi, u);
        }
        k6_vsqn(z2, zi, 1);
        k6_vmul(e, e, z2);
        k6_vmul(z2, z2, zi);
        k6_vmul(e + 2, e + 2, z2);
        k6_vmul(e + 1, e, K6_BETA);
        ct_k6_neg(e + 3, e + 2);
        j = j - 1;
    }
    k6_inf = 1;
    k6_gw = K6_GWB;
    return 0;
}

// ---- u1 G + u2 R ----

// The R-table entry at slots e..e+4 from K6_ACC: X, beta X, Y, -Y, Z.
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @pre(e < K6_NSLOT)
@trusted("dispatches to JIT-generated code through call2 on k6v addresses")
@slots(k6v, e) fn k6_rtab(e: u64) -> u64 {
    if k6j_rtab != 0 {
        call2(k6j_rtab, k6j_vbase + 32 * e, 0);
        return 0;
    }
    ct_k6_copy(e, K6_ACC);
    ct_k6_mul(e + 1, K6_ACC, K6_BETA);
    ct_k6_copy(e + 2, K6_ACC + 1);
    ct_k6_neg(e + 3, K6_ACC + 1);
    return ct_k6_copy(e + 4, K6_ACC + 2);
}

// 1 when k6_shamir left its result's affine x, y in K6_AX, K6_AY too.
var k6_aff: u64;
// 1: k6_shamir leaves the result Jacobian only (ec_recover_batch).
var k6_jac: u64;
// Times the generated shamir loop handed an addition with h = 0 back
// (tests).
var k6_nbail: u64;
// The lambda halves' sign flips (ec_split's), streams 0..3 of ec_naf.
var k6_flip: [u64; 4];

// The additions of k6_shamir's loop at digit position k, streams j0..3.
@trusted("table offsets from ec_naf digits, which ec_wnaf keeps below 2^(w+1) but no @range states")
fn k6_adds(k: u64, j0: u64) -> u64 {
    let j = j0;
    while j < 4 fuel 4 {
        let c = ec_naf[264 * j + k];
        if c != 0 {
            let y = 2 + ((c & 1) ^ k6_flip[j]);
            if j < 2 {
                let e = K6_GTAB + 4 * (c >> 2);
                k6_pmadd(e + j, e + y);
            } else {
                let f = K6_RTAB + 5 * (c >> 2);
                k6_pjadd(f + j - 2, f + y, f + 4);
            }
        }
        j = j + 1;
    }
    return 0;
}

// k6_shamir's loop from digit position k down (doubling first when d).
@pre(k <= 132)
fn k6_steps(k: u64, d: u64) -> u64 {
    let i = 0;
    while i <= k fuel 133 {
        if (i > 0 || d == 1) && k6_inf == 0 {
            k6_pdbl(K6_ACC, K6_ACC);
        }
        k6_adds(k - i, 0);
        i = i + 1;
    }
    return 0;
}

// K6_ACC = u1 G + u2 R (skf scalar slots; R affine in K6_RP); returns 1 when
// the result is the point at infinity. GLV: u1 = a1 + a2 lambda and
// u2 = b1 + b2 lambda with halves of at most 128 bits, so one pass of ~130
// doublings adds the four wNAF streams a1 G, a2 (lambda G) (window 8 over
// the constant table) and b1 R, b2 (lambda R) (window 5 over the per-call
// table).
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @slots(skf, u1, u2)
@pre(u1 < SK_NSLOT && u2 < SK_NSLOT)
@trusted("runs the JIT-generated Shamir loop through call2 and counts bails in an unbounded counter")
fn k6_shamir(u1: u64, u2: u64) -> u64 {
    // one Z for the whole table (the generated shamir loop needs it)
    let gz = 0;
    if k6j_rtab2 != 0 {
        gz = 1 ^ call2(k6j_rtab2, 0, 0);
    }
    if gz == 0 {
        k6_pdbl(K6_RD, K6_RP);
        ct_k6_copy(K6_ACC, K6_RP);
        ct_k6_copy(K6_ACC + 1, K6_RP + 1);
        ct_k6_copy(K6_ACC + 2, K6_ONE);
        k6_inf = 0;
        k6_rtab(K6_RTAB);
        let j = 1;
        while j < 8 fuel 7 {
            // (2j + 1) R = (2j - 1) R + 2R: never a doubling or infinity
            // for the prime order n.
            k6_pjadd(K6_RD, K6_RD + 1, K6_RD + 2);
            k6_rtab(K6_RTAB + 5 * j);
            j = j + 1;
        }
    }
    let ng = ec_split(u1, EC_A1, EC_A2);
    let nr = ec_split(u2, EC_B1, EC_B2);
    ec_wnaf(0, EC_A1, k6_gw, EC_NBITS);
    ec_wnaf(1, EC_A2, k6_gw, EC_NBITS);
    ec_wnaf(2, EC_B1, 5, EC_NBITS);
    ec_wnaf(3, EC_B2, 5, EC_NBITS);
    let top = 0;
    let k = 0;
    while k <= EC_NBITS fuel 133 {
        if (ec_naf[k] | ec_naf[264 + k] | ec_naf[528 + k] | ec_naf[792 + k]) != 0 {
            top = k;
        }
        k = k + 1;
    }
    k6_inf = 1;
    k6_aff = 0;
    k6_flip[0] = ng & 1;
    k6_flip[1] = ng >> 1;
    k6_flip[2] = nr & 1;
    k6_flip[3] = nr >> 1;
    if k6j_shamir == 0 || top == 0 || gz == 0 {
        k6_steps(top, 0);
        return k6_inf;
    }
    // the generated code's shamir entry below the first position (the
    // additions into infinity there stay here)
    k6_adds(top, 0);
    if k6_inf == 1 {
        k6_steps(top - 1, 0);
        return k6_inf;
    }
    k6v[K6_SH * 4] = top;
    k6v[K6_SH * 4 + 3] = k6j_naf;
    k6v[K6_SH * 4 + 4] = k6_flip[0];
    k6v[K6_SH * 4 + 5] = k6_flip[1];
    k6v[K6_SH * 4 + 6] = k6_flip[2];
    k6v[K6_SH * 4 + 7] = k6_flip[3];
    k6v[K6_JF * 4] = k6_jac;
    let r = call2(k6j_shamir, k6j_naf, top);
    if r == 0 {
        k6_aff = 1 ^ k6_jac;
        return 0;
    }
    // an addition with h = 0: it and the rest on the dispatch above
    k6_nbail = k6_nbail + 1;
    k = (r - 1) >> 2;
    k6_adds(k, (r - 1) & 3);
    if k > 0 {
        k6_steps(k - 1, 1);
    }
    return k6_inf;
}

// Ethereum ecrecover on EC_Z (message hash), EC_R, EC_S and recid (v - 27,
// 0 or 1). Returns 1 with the public key in EC_QX, EC_QY, or 0 when the
// signature is invalid: r or s outside [1, n-1], recid > 1, r not the x
// coordinate of a curve point, or a result at infinity. ec_low_s is 1 when
// s <= n/2 (EIP-2), else 0.
// ct-public-fn: recovers a key from a public signature and hash in the field slots signing shares
fn ec_recover(recid: u64) -> u64 {
    sk_init();
    ec_low_s = 1 ^ ct_sk_lt(SK_NH, EC_S);
    if recid > 1 {
        return 0;
    }
    if ct_sk_iszero(EC_R) == 1 || ct_sk_lt(EC_R, SK_N) == 0 {
        return 0;
    }
    if ct_sk_iszero(EC_S) == 1 || ct_sk_lt(EC_S, SK_N) == 0 {
        return 0;
    }
    let rx = K6_V;
    let rhs = K6_V + 1;
    let y = K6_V + 2;
    let y2 = K6_V + 3;
    ct_k6_from32(rx, EC_R);
    k6_vsqn(rhs, rx, 1);
    k6_vmul(rhs, rhs, rx);
    ct_k6_add(rhs, rhs, K6_B7);
    k6_vsqrt(y, rhs);
    k6_vsqn(y2, y, 1);
    if k6_eq(y2, rhs) == 0 {
        return 0;
    }
    if (k6v[y * 4] & 1) != recid {
        ct_k6_neg(y, y);
    }
    ct_k6_copy(K6_RP, rx);
    ct_k6_copy(K6_RP + 1, y);
    ct_k6_copy(K6_RP + 2, K6_ONE);
    let z = EC_V;
    let rinv = EC_V + 1;
    let u1 = EC_V + 2;
    let u2 = EC_V + 3;
    ct_sc_reduce(z, EC_Z);
    k6_scinv(rinv, EC_R);
    ct_sc_mul(u1, z, rinv);
    ct_sc_sub(u1, SK_ZERO, u1);
    ct_sc_mul(u2, EC_S, rinv);
    if k6_shamir(u1, u2) == 1 {
        return 0;
    }
    if k6_aff == 1 {
        ct_k6_to32(EC_QX, K6_AX);
        ct_k6_to32(EC_QY, K6_AY);
        return 1;
    }
    let zi = K6_V + 4;
    let zi2 = K6_V + 5;
    let t = K6_V + 6;
    k6_vinv(zi, K6_ACC + 2);
    k6_vsqn(zi2, zi, 1);
    k6_vmul(t, K6_ACC, zi2);
    ct_k6_to32(EC_QX, t);
    k6_vmul(zi2, zi2, zi);
    k6_vmul(t, K6_ACC + 1, zi2);
    ct_k6_to32(EC_QY, t);
    return 1;
}

// ---- batched ecrecover ----
//
// ec_recover_batch(n) recovers n signatures at once, in four passes:
//   1. per entry: range checks, R = (r, y) from the square root;
//   2. every 1/r mod n from one inversion (Montgomery's trick on the
//      Montgomery product k6_nmul: with c_i = c_(i-1) r_i 2^-256 and u =
//      1/c_n, 1/r_i = M(u, c_(i-1)) and the next u = M(u, r_i), exactly,
//      3 products an entry);
//   3. per entry: u1 G + u2 R on the shared large G table (k6_gbig), the
//      result left Jacobian (k6_jac: the generated shamir loop skips its
//      own inversion);
//   4. every 1/Z mod p from one inversion, the same trick on k6_vmul.
// Two inversions an entry (~1 us each with the generated code) become ~6
// products. Inputs ecb_in, entry i at 97 i: hash || r || s (32 bytes each,
// big-endian) || recid (0 or 1); outputs ecb_ok[i] (1 recovered, 0 an
// invalid signature, as ec_recover), ecb_lows[i] (EIP-2's s <= n/2) and
// ecb_out at 64 i: X || Y. Results equal ec_recover's entry by entry.
const EB_MAX = 256;
var ecb_in: [u8; 24832];
var ecb_out: [u8; 16384];
var ecb_ok: [u64; 256];
var ecb_lows: [u64; 256];
@range(EB_MAX) var ecb_prev: [u64; 256];   // the previous valid entry + 1 (0: none)

// Big-endian 32 bytes of ecb_in at off -> skf slot d.
@slots(skf, d)
@pre(d < SK_NSLOT && off <= 24800)
fn ecb_load(d: u64, off: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = off + 28 - 4 * k;
        skf[d * 8 + k] = (ecb_in[o] << 24) | (ecb_in[o + 1] << 16) | (ecb_in[o + 2] << 8) | ecb_in[o + 3];
        k = k + 1;
    }
    return 0;
}

// skf slot a -> big-endian 32 bytes of ecb_out at off.
@slots(skf, a)
@pre(a < SK_NSLOT && off <= 16352)
fn ecb_store(a: u64, off: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = off + 28 - 4 * k;
        let x = skf[a * 8 + k];
        ecb_out[o] = (x >> 24) & 255;
        ecb_out[o + 1] = (x >> 16) & 255;
        ecb_out[o + 2] = (x >> 8) & 255;
        ecb_out[o + 3] = x & 255;
        k = k + 1;
    }
    return 0;
}

// k6n slot d = skf slot s (64-bit limbs), and back.
@pre(d < 532 && s < SK_NSLOT)
fn ecb_n_from(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6n[d * 4 + i] = skf[s * 8 + 2 * i] | (skf[s * 8 + 2 * i + 1] << 32);
        i = i + 1;
    }
    return 0;
}

@pre(s < SK_NSLOT && d < 532)
fn ecb_n_to(s: u64, d: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        skf[s * 8 + 2 * i] = k6n[d * 4 + i] & SK_M32;
        skf[s * 8 + 2 * i + 1] = k6n[d * 4 + i] >> 32;
        i = i + 1;
    }
    return 0;
}

@pre(d < 532 && a < 532)
fn ecb_n_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6n[d * 4 + i] = k6n[a * 4 + i];
        i = i + 1;
    }
    return 0;
}

// k6n slot d = 1/a mod n (public a in [1, n-1]; d != a).
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @trusted("dispatches to JIT-generated code through call2 on k6n addresses")
fn ecb_ninv(d: u64, a: u64) -> u64 {
    if k6j_binv != 0 {
        k6v[156] = k6j_vbase + 32 * 38;
        call2(k6j_binv, k6j_nbase + 32 * d, k6j_nbase + 32 * a);
        return 0;
    }
    ecb_n_to(EC_V + 2, a);
    k6_scinv(EC_V + 3, EC_V + 2);
    return ecb_n_from(d, EC_V + 3);
}

// Pass 1's checks for entry i: 1 with r in K6_BAT + 4 i (R's x) and at
// K6N_BAT + 2 i, 0 when r, s or recid is out of range.
@pre(i < EB_MAX)
fn ecb_range(i: u64) -> u64 {
    let off = 97 * i;
    let recid = ecb_in[off + 96];
    ecb_load(EC_R, off + 32);
    ecb_load(EC_S, off + 64);
    ecb_lows[i] = 1 ^ ct_sk_lt(SK_NH, EC_S);
    if recid > 1 {
        return 0;
    }
    if ct_sk_iszero(EC_R) == 1 || ct_sk_lt(EC_R, SK_N) == 0 {
        return 0;
    }
    if ct_sk_iszero(EC_S) == 1 || ct_sk_lt(EC_S, SK_N) == 0 {
        return 0;
    }
    ct_k6_from32(K6_BAT + 4 * i, EC_R);
    ecb_n_from(K6N_BAT + 2 * i, EC_R);
    return 1;
}

// Pass 1's square root for entry i past ecb_range: 1 with R's y in
// K6_BAT + 4 i + 1, 0 when r is no curve point's x.
@pre(i < EB_MAX)
fn ecb_root(i: u64) -> u64 {
    let recid = ecb_in[97 * i + 96];
    let rx = K6_BAT + 4 * i;
    let y = rx + 1;
    let rhs = K6_V + 1;
    let y2 = K6_V + 3;
    k6_vsqn(rhs, rx, 1);
    k6_vmul(rhs, rhs, rx);
    ct_k6_add(rhs, rhs, K6_B7);
    k6_vsqrt(y, rhs);
    k6_vsqn(y2, y, 1);
    if k6_eq(y2, rhs) == 0 {
        return 0;
    }
    if (k6v[y * 4] & 1) != recid {
        ct_k6_neg(y, y);
    }
    return 1;
}

// Pass 1 for entry i: 1 with R in K6_BAT + 4 i, r at K6N_BAT + 2 i.
@pre(i < EB_MAX)
fn ecb_point(i: u64) -> u64 {
    if ecb_range(i) == 0 {
        return 0;
    }
    return ecb_root(i);
}

// Pass 3 for entry i (1/r at K6N_BAT + 2 i): 1 with u1 G + u2 R Jacobian
// in K6_BAT + 4 i .. + 2, 0 at infinity.
@pre(i < EB_MAX)
fn ecb_mul(i: u64) -> u64 {
    let off = 97 * i;
    let e = K6_BAT + 4 * i;
    let z = EC_V;
    let rinv = EC_V + 1;
    let u1 = EC_V + 2;
    let u2 = EC_V + 3;
    ecb_load(EC_Z, off);
    ecb_load(EC_S, off + 64);
    ecb_n_to(rinv, K6N_BAT + 2 * i);
    ct_sc_reduce(z, EC_Z);
    ct_sc_mul(u1, z, rinv);
    ct_sc_sub(u1, SK_ZERO, u1);
    ct_sc_mul(u2, EC_S, rinv);
    ct_k6_copy(K6_RP, e);
    ct_k6_copy(K6_RP + 1, e + 1);
    ct_k6_copy(K6_RP + 2, K6_ONE);
    k6_jac = 1;
    let inf = k6_shamir(u1, u2);
    k6_jac = 0;
    if inf == 1 {
        return 0;
    }
    if k6_aff == 1 {
        ct_k6_copy(e, K6_AX);
        ct_k6_copy(e + 1, K6_AY);
        ct_k6_copy(e + 2, K6_ONE);
        return 1;
    }
    ct_k6_copy(e, K6_ACC);
    ct_k6_copy(e + 1, K6_ACC + 1);
    ct_k6_copy(e + 2, K6_ACC + 2);
    return 1;
}

// ---- eight recoveries at once on secp256k1_jit.tl's IFMA engine ----
//
// When secp256k1_use_jit built it (k6j_ifma != 0: the CPU has AVX-512
// IFMA), ec_recover_batch's pass 3 runs eight valid entries at a time
// through it: ecv_lane puts entry i's R (5 x 52-bit limbs) and the odd
// signed digits of its four GLV halves into lane l of kv (layout below,
// shared with secp256k1_jit.tl), the engine computes every lane's
// u1 G + u2 R Jacobian, and ecv_get reads lane l back into K6_BAT + 4 i.
// A lane whose half does not fit the windows, or whose result has Z = 0
// (an addition of equal or opposite points on the way, or infinity), goes
// to ecb_mul instead, so results equal the scalar code's entry by entry.
// Records (80 bytes at KV_REC + 80 r): lane l's table offset at 8 l, the
// lanes to negate at 64, the lanes to merge at 72 (corrections only).
// Record order: b1, b2 at position 25; then for positions 24..0: b1, b2,
// and at even positions a1, a2 (G digit p / 2); then the corrections b1,
// b2, a1, a2.
const KV_SL = 320;
const KV_AX = 0;        // accumulator X, Y, Z (slots 0..2)
const KV_AY = 1;
const KV_AZ = 2;
const KV_PX = 3;        // the point to add, affine
const KV_PY = 4;
const KV_NX = 5;        // corrections' sums, 5..7
const KV_T = 8;         // temporaries 8..23
const KV_ONE = 24;
const KV_BETA = 25;
const KV_KP0 = 26;      // K p in rows, K = 0, 2, 6, 16
const KV_KP2 = 27;
const KV_KP6 = 28;
const KV_KP16 = 29;
const KV_RX = 30;       // R affine (filled per group)
const KV_RY = 31;
const KV_Z2 = 34;
const KV_ZZ = 35;
const KV_ZZZ = 36;
const KV_S = 37;
const KV_S2 = 38;
const KV_S3 = 39;
const KV_ZR = 40;
const KV_ZR2 = 41;
const KV_ZR3 = 42;
const KV_OZ = 43;       // the result's true Z
const KV_HS = 43;       // H of table step j at slot 43 + j, j = 1..15
const KV_RT = 64;       // R table entry j: x, beta x, y at slots 64 + 3j ..
const KV_IZ = 333;      // inputs, 64-bit words in rows 0..3: z (the hash),
const KV_IS = 334;      // s,
const KV_IR = 335;      // 1/r mod n,
const KV_IX = 336;      // R's x and y
const KV_IY = 337;
const KV_ZN = 338;      // z, s, 1/r in 52-bit limbs
const KV_SN = 339;
const KV_RN = 340;
const KV_W = 341;       // (1/r) 2^260 mod n
const KV_U2 = 342;      // s / r and z / r mod n (below 2n)
const KV_U1 = 343;
const KV_H = 344;       // stream s's half |h| at 344 + s (rows 0..2), row 3 its sign
const KV_BADH = 348;     // row 0: lanes with a half of 2^129 or more
const KV_OW = 351;      // the result's Z as 64-bit words below p
const KV_QX = 352;      // square root: x, then y and y^2 - x^3 - 7 (64-bit words)
const KV_QY = 353;
const KV_QD = 354;
const KV_QT = 355;      // its temporaries 355..370
const KV_SEVEN = 371;
const KV_R2S = 372;     // 2^520 mod n
const KV_NI = 373;      // the batched inversions' eight values, 64-bit words
const KV_UN = 374;      // their running inverse
const KV_GA = 512;      // groups of eight: group g at 512 + 8 (g + 1) .. + 7
const KV_CST = 35840;   // u64: 2^52 - 1, 2^48 - 1, 0x1000003D1, 0x1000003D10
const KV_LANES = 36352; // u64 8 l for lanes l = 0..7
const KC_M48 = 1;       // kv constant k at KV_CST + 8 k
const KC_C = 2;
const KC_N = 4;         // n, 52-bit limbs
const KC_G1 = 9;        // g1, then g2
const KC_A1 = 19;       // a1 = b2, three limbs
const KC_R19 = 22;      // 2^19
const KC_E129 = 23;     // 2^25
const KC_A2 = 24;
const KC_MB1 = 29;      // -b1
const KC_NP = 34;       // -1/n mod 2^52
const KC_ONE = 35;
const KC_SIGN = 36;     // 2^63
const KC_H5 = 37;       // 16
const KC_H10 = 38;      // 512
const KC_M5 = 39;       // 31
const KC_M10 = 40;      // 1023
const KC_X960 = 41;     // 960 (an R table entry's bytes)
const KC_X120 = 42;     // 120 (a G table entry's bytes)
const KV_REC = 38400;   // 82 records of 80 bytes
const KV_GT = 45056;    // G table: 512 entries of 15 u64 (x, beta x, y)
const KV_MAP = 262144;

const ECV_NREC = 82;
const ECV_PAD = 3;          // groups with fewer entries: on the scalar code
const ECV_SPAD = 2;         // square roots: fewer than this, scalar code

@range(255) var ecb_vidx: [u64; 8];
var ecb_nvec: u64;          // lanes the engine recovered (tests)
var ecb_nfb: u64;           // lanes it handed to ecb_mul
var ecb_vec_off: u64;       // 1: passes 1 and 3 on the scalar code only (tests)

// Record of stream s (0 b1, 1 b2, 2 a1, 3 a2) at R position p.
@pre(s < 4 && p <= 25)
fn ecv_rec(s: u64, p: u64) -> u64 {
    if p == 25 {
        return s;
    }
    return 2 + 2 * (24 - p) + 2 * (12 - p / 2) + s;
}

// Entry i (valid after pass 2) into lane l: z and s (from ecb_in), 1/r
// and R as 64-bit words; the engine's prep does the rest.
@trusted("8-byte stores at k6j_kv + KV_IZ..KV_IY rows (KV_MAP bytes mmap'd by kv_build) for lane l < 8, entry i < EB_MAX from ec_recover_batch")
fn ecv_fill(l: u64, i: u64) -> u64 {
    let off = 97 * i;
    let e = K6_BAT + 4 * i;
    let nr = K6N_BAT + 2 * i;
    ecb_load(EC_Z, off);
    ecb_load(EC_S, off + 64);
    let p = k6j_kv + 8 * l;
    let j = 0;
    while j < 4 fuel 4 {
        let q = p + 64 * j;
        store64(q + KV_IZ * KV_SL, skf[EC_Z * 8 + 2 * j] | (skf[EC_Z * 8 + 2 * j + 1] << 32));
        store64(q + KV_IS * KV_SL, skf[EC_S * 8 + 2 * j] | (skf[EC_S * 8 + 2 * j + 1] << 32));
        store64(q + KV_IR * KV_SL, k6n[nr * 4 + j]);
        store64(q + KV_IX * KV_SL, k6v[e * 4 + j]);
        store64(q + KV_IY * KV_SL, k6v[(e + 1) * 4 + j]);
        j = j + 1;
    }
    return 0;
}

// ---- the IFMA path past pass 1 (ecv_batch) ----
//
// Valid entries go in groups of eight (ecb_gidx[8 g + l]; the last group
// padded with copies of its first entry), kept in kv's group slots
// (secp256k1_jit.tl kv_grp). Pass 2: every 1/r mod n by one chain per lane
// across the groups (vector Montgomery products, 3 per group) and one
// eight-value inversion here (ecv_inv8n); pass 3: groups of ECV_PAD or
// more entries on the engine, the rest and every lane it hands back on
// ecb_mul, written into their lanes (ecv_lane_put); pass 4: every 1/Z mod p
// the same way (ecv_inv8p), x = X / Z^2 and y = Y / Z^3 per lane in the
// vector code, then the bytes.
@range(255) var ecb_gidx: [u64; 256];

@trusted("IFMA engine helper: lane, slot and digit offsets stay inside the kv and ecv buffers sized for the 8-lane batch, bounds the interval prover does not keep")
fn ecv_gaddr(g: u64) -> u64 {
    return k6j_kv + (KV_GA + 8 * (g + 1)) * KV_SL;
}

// Lane l of group g's slot j: the k6v slot a (below p) in 52-bit limbs.
@trusted("8-byte stores into kv's group slots (KV_MAP bytes mmap'd by kv_build) for g below EB_MAX / 8, lane l < 8, slot j < 8; k6v slot a from ec_recover_batch's entries")
fn ecv_lane_put(g: u64, j: u64, l: u64, a: u64) -> u64 {
    let a0 = k6v[a * 4];
    let a1 = k6v[a * 4 + 1];
    let a2 = k6v[a * 4 + 2];
    let a3 = k6v[a * 4 + 3];
    let m = 4503599627370495;
    let o = ecv_gaddr(g) + j * KV_SL + 8 * l;
    store64(o, a0 & m);
    store64(o + 64, ((a0 >> 52) | (a1 << 12)) & m);
    store64(o + 128, ((a1 >> 40) | (a2 << 24)) & m);
    store64(o + 192, ((a2 >> 28) | (a3 << 36)) & m);
    store64(o + 256, a3 >> 16);
    return 0;
}

// Lane l of group g's slots 1..3 = lane k's.
@trusted("8-byte loads and stores in kv's group slots (KV_MAP bytes mmap'd by kv_build) for g below EB_MAX / 8, lanes l, k < 8")
fn ecv_lane_copy(g: u64, l: u64, k: u64) -> u64 {
    let o = ecv_gaddr(g) + KV_SL;
    let r = 0;
    while r < 15 fuel 15 {
        store64(o + 64 * r + 8 * l, load64(o + 64 * r + 8 * k));
        r = r + 1;
    }
    return 0;
}

// Entry i into lane l of group g on the scalar code: X, Y, Z (ecb_mul), or
// (0, 0, 1) at infinity (ecb_ok[i] = 0).
@pre(i < EB_MAX)
fn ecv_lane_mul(g: u64, l: u64, i: u64) -> u64 {
    let e = K6_BAT + 4 * i;
    ecb_ok[i] = ecb_mul(i);
    if ecb_ok[i] == 0 {
        ct_k6_copy(e, K6_ZERO);
        ct_k6_copy(e + 1, K6_ZERO);
        ct_k6_copy(e + 2, K6_ONE);
    }
    ecv_lane_put(g, 1, l, e);
    ecv_lane_put(g, 2, l, e + 1);
    return ecv_lane_put(g, 3, l, e + 2);
}

// 1 when lane l of the engine's last group is usable: its halves fit and
// its Z is not 0.
@trusted("8-byte loads at k6j_kv + KV_BADH and KV_OW rows (KV_MAP bytes mmap'd by kv_build) for lane l < 8")
fn ecv_got(l: u64) -> u64 {
    let p = k6j_kv + 8 * l;
    if load64(p + KV_BADH * KV_SL) != 0 {
        return 0;
    }
    let z = 0;
    let j = 0;
    while j < 4 fuel 4 {
        z = z | load64(p + KV_OW * KV_SL + 64 * j);
        j = j + 1;
    }
    if z == 0 {
        return 0;
    }
    return 1;
}

// Pass 3 for group g (cnt entries) on the engine; lanes past cnt copy lane
// 0, lanes it hands back go to ecb_mul.
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @trusted("runs the IFMA engine through call2 on k6j_kv and a group's address, counts lanes in unbounded counters")
fn ecv_run(g: u64, cnt: u64) -> u64 {
    let l = 0;
    while l < 8 fuel 8 {
        ecv_fill(l, ecb_gidx[8 * g + l]);
        l = l + 1;
    }
    call2(k6j_ifma, k6j_kv, ecv_gaddr(g));
    l = 0;
    while l < cnt fuel 8 {
        if ecv_got(l) == 1 {
            ecb_nvec = ecb_nvec + 1;
        } else {
            ecb_nfb = ecb_nfb + 1;
            ecv_lane_mul(g, l, ecb_gidx[8 * g + l]);
        }
        l = l + 1;
    }
    return 0;
}

// The eight values (below n, not 0) in KV_NI's words -> their inverses
// mod n there: Montgomery's trick on k6_nmul over k6n slots K6N_BAT .. +15
// (free in this path: r and 1/r live in kv) and one ecb_ninv.
@trusted("8-byte loads and stores at k6j_kv + KV_NI rows (KV_MAP bytes mmap'd by kv_build) for lanes below 8")
fn ecv_inv8n() -> u64 {
    let q = k6j_kv + KV_NI * KV_SL;
    let l = 0;
    while l < 8 fuel 8 {
        let a = K6N_BAT + 2 * l;
        let j = 0;
        while j < 4 fuel 4 {
            k6n[a * 4 + j] = load64(q + 64 * j + 8 * l);
            j = j + 1;
        }
        if l == 0 {
            ecb_n_copy(a + 1, a);
        } else {
            k6_nmul(a + 1, a - 1, a);
        }
        l = l + 1;
    }
    let u = K6N_A;
    let t = K6N_ACC;
    ecb_ninv(u, K6N_BAT + 15);
    l = 8;
    while l != 0 fuel 8 {
        l = l - 1;
        let a = K6N_BAT + 2 * l;
        if l != 0 {
            k6_nmul(t, u, a - 1);
            k6_nmul(u, u, a);
        } else {
            ecb_n_copy(t, u);
        }
        let j = 0;
        while j < 4 fuel 4 {
            store64(q + 64 * j + 8 * l, k6n[t * 4 + j]);
            j = j + 1;
        }
    }
    return 0;
}

// The same mod p on k6_vmul over k6v slots K6_BAT .. + 31 (free past pass
// 3: the groups hold every entry) and one k6_vinv.
@trusted("8-byte loads and stores at k6j_kv + KV_NI rows (KV_MAP bytes mmap'd by kv_build) for lanes below 8")
fn ecv_inv8p() -> u64 {
    let q = k6j_kv + KV_NI * KV_SL;
    let l = 0;
    while l < 8 fuel 8 {
        let a = K6_BAT + 4 * l;
        let j = 0;
        while j < 4 fuel 4 {
            k6v[a * 4 + j] = load64(q + 64 * j + 8 * l);
            j = j + 1;
        }
        if l == 0 {
            ct_k6_copy(a + 1, a);
        } else {
            k6_vmul(a + 1, a - 3, a);
        }
        l = l + 1;
    }
    let u = K6_V + 4;
    let t = K6_V + 5;
    k6_vinv(u, K6_BAT + 29);
    l = 8;
    while l != 0 fuel 8 {
        l = l - 1;
        let a = K6_BAT + 4 * l;
        if l != 0 {
            k6_vmul(t, u, a - 3);
            k6_vmul(u, u, a);
        } else {
            ct_k6_copy(t, u);
        }
        let j = 0;
        while j < 4 fuel 4 {
            store64(q + 64 * j + 8 * l, k6v[t * 4 + j]);
            j = j + 1;
        }
    }
    return 0;
}

// 32 big-endian bytes of ecb_out at off = the four 64-bit words at
// p, p + 64, p + 128, p + 192 (least significant first).
@span(p, 200)
@pre(off <= 16352)
fn ecv_out32(off: u64, p: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        let w = load64(p + 64 * j);
        let o = off + 24 - 8 * j;
        let k = 0;
        while k < 8 fuel 8 {
            ecb_out[o + 7 - k] = (w >> (8 * k)) & 255;
            k = k + 1;
        }
        j = j + 1;
    }
    return 0;
}

// Passes 2 to 4 for ecb_ok's valid entries (more than ECV_PAD - 1 of them)
// on the engine; returns how many recovered.
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @trusted("group and lane indices below EB_MAX / 8 and 8 from ecb_gidx, words at kv's group slots (KV_MAP bytes mmap'd by kv_build); runs the engine's inversions through call2")
@pre(n <= EB_MAX)
fn ecv_batch(n: u64) -> u64 {
    let ng = 0;
    let nv = 0;
    let i = 0;
    while i < n fuel EB_MAX {
        if ecb_ok[i] == 1 {
            ecb_gidx[8 * ng + nv] = i;
            nv = nv + 1;
            if nv == 8 {
                ng = ng + 1;
                nv = 0;
            }
        }
        i = i + 1;
    }
    let tail = 8;
    if nv != 0 {
        tail = nv;
        while nv < 8 fuel 8 {
            ecb_gidx[8 * ng + nv] = ecb_gidx[8 * ng];
            nv = nv + 1;
        }
        ng = ng + 1;
    }
    // 2: every 1/r
    let g = 0;
    while g < ng fuel 32 {
        let a = ecv_gaddr(g);
        let l = 0;
        while l < 8 fuel 8 {
            let r = K6N_BAT + 2 * ecb_gidx[8 * g + l];
            let j = 0;
            while j < 4 fuel 4 {
                store64(a + 64 * j + 8 * l, k6n[r * 4 + j]);
                j = j + 1;
            }
            l = l + 1;
        }
        g = g + 1;
    }
    call2(k6j_vninv0, k6j_kv, ng);
    ecv_inv8n();
    call2(k6j_vninv1, k6j_kv, ecv_gaddr(ng - 1));
    g = 0;
    while g < ng fuel 32 {
        let a = ecv_gaddr(g);
        let l = 0;
        while l < 8 fuel 8 {
            let r = K6N_BAT + 2 * ecb_gidx[8 * g + l];
            let j = 0;
            while j < 4 fuel 4 {
                k6n[r * 4 + j] = load64(a + 64 * j + 8 * l);
                j = j + 1;
            }
            l = l + 1;
        }
        g = g + 1;
    }
    // 3: u1 G + u2 R, Jacobian, into the groups
    g = 0;
    while g < ng fuel 32 {
        let cnt = 8;
        if g + 1 == ng {
            cnt = tail;
        }
        if cnt >= ECV_PAD {
            ecv_run(g, cnt);
        } else {
            let l = 0;
            while l < cnt fuel 8 {
                ecv_lane_mul(g, l, ecb_gidx[8 * g + l]);
                l = l + 1;
            }
        }
        let l = cnt;
        while l < 8 fuel 8 {
            ecv_lane_copy(g, l, 0);
            l = l + 1;
        }
        g = g + 1;
    }
    // 4: every 1/Z; x and y
    call2(k6j_vzinv0, k6j_kv, ng);
    ecv_inv8p();
    call2(k6j_vzinv1, k6j_kv, ecv_gaddr(ng - 1));
    let got = 0;
    g = 0;
    while g < ng fuel 32 {
        let cnt = 8;
        if g + 1 == ng {
            cnt = tail;
        }
        let a = ecv_gaddr(g);
        let l = 0;
        while l < cnt fuel 8 {
            i = ecb_gidx[8 * g + l];
            if ecb_ok[i] == 1 {
                ecv_out32(64 * i, a + 5 * KV_SL + 8 * l);
                ecv_out32(64 * i + 32, a + 6 * KV_SL + 8 * l);
                got = got + 1;
            }
            l = l + 1;
        }
        g = g + 1;
    }
    return got;
}

// Pass 1's square roots for the cnt (1..8) entries in ecb_vidx (past
// ecb_range) on the engine's 8-lane chain: ecb_ok[i] as ecb_root would
// set it, R's y in K6_BAT + 4 i + 1. Unused lanes repeat the first entry.
@modifies_assumed("secp256k1_jit.tl's pages store only through their arguments, their own stack and the arrays k6v, k6n, ec_naf (tests/jit_stores)") @trusted("8-byte loads and stores at k6j_kv + KV_QX..KV_QD rows (KV_MAP bytes mmap'd by kv_build) for lanes below 8, entries below EB_MAX from ec_recover_batch; runs the engine's square root through call2")
fn ecv_sqrt(cnt: u64) -> u64 {
    let l = 0;
    while l < 8 fuel 8 {
        let i = ecb_vidx[0];
        if l < cnt {
            i = ecb_vidx[l];
        }
        let rx = K6_BAT + 4 * i;
        let j = 0;
        while j < 4 fuel 4 {
            store64(k6j_kv + KV_QX * KV_SL + 64 * j + 8 * l, k6v[rx * 4 + j]);
            j = j + 1;
        }
        l = l + 1;
    }
    call2(k6j_vsqrt, k6j_kv, 0);
    l = 0;
    while l < cnt fuel 8 {
        let i = ecb_vidx[l];
        let y = K6_BAT + 4 * i + 1;
        let d = 0;
        let j = 0;
        while j < 4 fuel 4 {
            d = d | load64(k6j_kv + KV_QD * KV_SL + 64 * j + 8 * l);
            j = j + 1;
        }
        ecb_ok[i] = 0;
        if d == 0 {
            j = 0;
            while j < 4 fuel 4 {
                k6v[y * 4 + j] = load64(k6j_kv + KV_QY * KV_SL + 64 * j + 8 * l);
                j = j + 1;
            }
            if (k6v[y * 4] & 1) != ecb_in[97 * i + 96] {
                ct_k6_neg(y, y);
            }
            ecb_ok[i] = 1;
        }
        l = l + 1;
    }
    return 0;
}

// Recovers ecb_in's n entries (n <= EB_MAX); returns how many recovered.
// ct-public-fn: recovers keys from public signatures and hashes in the field slots signing shares
fn ec_recover_batch(n: u64) -> u64 {
    sk_init();
    k6_gbig();
    if n > EB_MAX {
        n = EB_MAX;
    }
    // 1: the points (square roots eight at a time on the IFMA engine when
    // there is one), then the running product of the r (Montgomery)
    let vec = 0;
    if k6j_ifma != 0 && ecb_vec_off == 0 {
        vec = 1;
    }
    let nv = 0;
    let i = 0;
    while i < n fuel EB_MAX {
        if vec == 1 {
            ecb_ok[i] = ecb_range(i);
            if ecb_ok[i] == 1 {
                ecb_vidx[nv] = i;
                nv = nv + 1;
                if nv == 8 {
                    ecv_sqrt(8);
                    nv = 0;
                }
            }
        } else {
            ecb_ok[i] = ecb_point(i);
        }
        i = i + 1;
    }
    if nv >= ECV_SPAD {
        ecv_sqrt(nv);
    } else if nv == 1 {
        ecb_ok[ecb_vidx[0]] = ecb_root(ecb_vidx[0]);
    }
    if vec == 1 {
        let cv = 0;
        i = 0;
        while i < n fuel EB_MAX {
            if ecb_ok[i] == 1 {
                cv = cv + 1;
            }
            i = i + 1;
        }
        if cv >= ECV_PAD {
            return ecv_batch(n);
        }
    }
    let last = 0;
    i = 0;
    while i < n fuel EB_MAX {
        if ecb_ok[i] == 1 {
            let c = K6N_BAT + 2 * i + 1;
            if last == 0 {
                ecb_n_copy(c, K6N_BAT + 2 * i);
            } else {
                k6_nmul(c, K6N_BAT + 2 * (last - 1) + 1, K6N_BAT + 2 * i);
            }
            ecb_prev[i] = last;
            last = i + 1;
        }
        i = i + 1;
    }
    if last == 0 {
        return 0;
    }
    // 2: every 1/r from one inversion (into the r slots)
    let u = K6N_A;
    let t = K6N_ACC;
    ecb_ninv(u, K6N_BAT + 2 * (last - 1) + 1);
    // (the valid entries from the last down, as their ecb_prev links run)
    let k = last;
    while k > 0 fuel EB_MAX {
        i = k - 1;
        if ecb_ok[i] == 1 {
            let p = ecb_prev[i];
            let ri = K6N_BAT + 2 * i;
            if p != 0 {
                k6_nmul(t, u, K6N_BAT + 2 * (p - 1) + 1);
                k6_nmul(u, u, ri);
                ecb_n_copy(ri, t);
            } else {
                ecb_n_copy(ri, u);
            }
        }
        k = k - 1;
    }
    // 3: u1 G + u2 R per entry, Jacobian, then the running product of the Z
    i = 0;
    while i < n fuel EB_MAX {
        if ecb_ok[i] == 1 {
            ecb_ok[i] = ecb_mul(i);
        }
        i = i + 1;
    }
    last = 0;
    i = 0;
    while i < n fuel EB_MAX {
        if ecb_ok[i] == 1 {
            let e = K6_BAT + 4 * i;
            if last == 0 {
                ct_k6_copy(e + 3, e + 2);
            } else {
                k6_vmul(e + 3, K6_BAT + 4 * (last - 1) + 3, e + 2);
            }
            ecb_prev[i] = last;
            last = i + 1;
        }
        i = i + 1;
    }
    if last == 0 {
        return 0;
    }
    // 4: every 1/Z from one inversion; x = X / Z^2, y = Y / Z^3
    let uz = K6_V + 4;
    let zi = K6_V + 5;
    let z2 = K6_V + 6;
    let tq = K6_V + 7;
    k6_vinv(uz, K6_BAT + 4 * (last - 1) + 3);
    let got = 0;
    k = last;
    while k > 0 fuel EB_MAX {
        i = k - 1;
        if ecb_ok[i] == 1 {
            let p = ecb_prev[i];
            let e = K6_BAT + 4 * i;
            if p != 0 {
                k6_vmul(zi, uz, K6_BAT + 4 * (p - 1) + 3);
                k6_vmul(uz, uz, e + 2);
            } else {
                ct_k6_copy(zi, uz);
            }
            k6_vsqn(z2, zi, 1);
            k6_vmul(tq, e, z2);
            ct_k6_to32(EC_QX, tq);
            k6_vmul(z2, z2, zi);
            k6_vmul(tq, e + 1, z2);
            ct_k6_to32(EC_QY, tq);
            ecb_store(EC_QX, 64 * i);
            ecb_store(EC_QY, 64 * i + 32);
            got = got + 1;
        }
        k = k - 1;
    }
    return got;
}

// Big-endian 32 bytes of ec_in at off -> slot d.
@slots(skf, d)
@pre(d < SK_NSLOT && off <= 64)
fn sk_load_be(d: u64, off: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = off + 28 - 4 * k;
        skf[d * 8 + k] = (ec_in[o] << 24) | (ec_in[o + 1] << 16) | (ec_in[o + 2] << 8) | ec_in[o + 3];
        k = k + 1;
    }
    return 0;
}

// Slot a -> big-endian 32 bytes of ec_out at off.
@slots(skf, a)
@pre(a < SK_NSLOT && off <= 32)
fn sk_store_be(a: u64, off: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = off + 28 - 4 * k;
        let x = skf[a * 8 + k];
        ec_out[o] = (x >> 24) & 255;
        ec_out[o + 1] = (x >> 16) & 255;
        ec_out[o + 2] = (x >> 8) & 255;
        ec_out[o + 3] = x & 255;
        k = k + 1;
    }
    return 0;
}

// Byte interface: ec_in = hash || r || s (32 bytes each, big-endian), v as
// in the precompile (27 or 28; 0 and 1 are accepted as recovery ids).
// Returns 1 with ec_out = X || Y (64 bytes), or 0 on failure.
fn ecrecover_bytes(v: u64) -> u64 {
    sk_init();
    let recid = v;
    if v == 27 || v == 28 {
        recid = v - 27;
    }
    sk_load_be(EC_Z, 0);
    sk_load_be(EC_R, 32);
    sk_load_be(EC_S, 64);
    if ec_recover(recid) == 0 {
        return 0;
    }
    sk_store_be(EC_QX, 0);
    sk_store_be(EC_QY, 32);
    return 1;
}
