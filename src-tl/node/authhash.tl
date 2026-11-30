// Authorization hashes and signers (tempoxyz/tempo crates/primitives/src/
// transaction: tt_authorization.rs, key_authorization.rs,
// configurable_account/mod.rs; alloy-eips eip7702), over decoded pool slots.
// Build after node/sig.tl and node/sighash.tl (uses approval_recover,
// secp256k1_recover, sha256, p256_verify, webauthn_verify, p256_address).
// Answers 0 ok, 1 unavailable (a crypto hook is a stub), 2 invalid.

@deterministic;

const AUTH_MAGIC = 0x05;
var ah_kc: [u8; 53];  // the V2 keychain preimage 0x04 || hash || user
var ah_h: [u8; 32];   // the signature hash
var ah_d: [u8; 32];   // keychain V2 hash
var ah_o: [u8; 20];   // recovered owner
// secp256k1n / 2 (EIP-2 / EIP-7702 low-s bound)
var ah_half: [u8; 64] = "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";

// Authorization::signature_hash: keccak(0x05 || rlp([chain_id, address,
// nonce])) for an EIP-7702 authorization slot (S_AUTH7702) or a Tempo one
// (S_TAUTH): both start with chain_id, address, nonce.
fn auth_sighash(a: u64, out32: u64) -> u64 {
    enc_init();
    enc_byte(AUTH_MAGIC);
    let l = enc_list_begin();
    enc_range(a, 0, 3);
    enc_list_end(l);
    keccak256(wb, wp, out32);
    return 0;
}

// 1 when the 32-byte s at p is above secp256k1n / 2.
@total @span(p, 32) fn ah_high_s(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let h = hex_val(ah_half[2 * i]) * 16 + hex_val(ah_half[2 * i + 1]);
        let b = load8(p + i);
        if b > h {
            return 1;
        }
        if b < h {
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

// Authority of an EIP-7702 authorization (S_AUTH7702: chain_id, address,
// nonce, y_parity, r, s): SignedAuthorization::recover_authority rejects a
// y parity above 1 and a high s.
@span(out20, 20) fn auth7702_authority(a: u64, out20: u64) -> u64 {
    sh_init();
    if sh_r == 0 || sh_s == 0 {
        return 2;                       // never: sh_init allocates them
    }
    let yp = fld(a, 3);
    let par = 0;
    if pool_l(yp) == 1 {
        par = mem_ld8(pool_span(yp, 1), 1, 0);
    }
    if par > 1 {
        return 2;
    }
    pad32(fld(a, 4), sh_r);
    pad32(fld(a, 5), sh_s);
    if ah_high_s(sh_s) == 1 {
        return 2;
    }
    let h = bufaddr(ah_h);
    auth_sighash(a, h);
    if sh_r == 0 || sh_s == 0 {
        return 2;                       // never: sh_init allocates them
    }
    return secp256k1_recover(h, par, sh_r, sh_s, out20);
}

// Authority of a Tempo authorization (S_TAUTH: chain_id, address, nonce,
// TempoSignature): TempoSignedAuthorization::recover_authority refuses a
// configurable account signature (bare or inside a keychain) and recovers
// the rest like the tx signature (a keychain names its user, after the access
// key's approval of the hash, wrapped for V2).
@span(out20, 20) fn tauth_authority(a: u64, out20: u64) -> u64 {
    sh_init();
    let h = bufaddr(ah_h);
    auth_sighash(a, h);
    let f = fld(a, 3);
    let n = pool_l(f);
    let s = pool_span(f, n);
    if sig_parse(DEC_DEP, s, n, SigMode.Tempo) != 0 {
        return 2;
    }
    if sg_prim == SigType.Config {
        return 2;
    }
    if sg_user == 0 {
        return approval_recover(DEC_DEP, s, n, h, out20);
    }
    let user = sig_fld(s, n, sg_user, 20);
    let e = 0;
    if sg_type == SigType.Keychain2 {
        ah_kc[0] = SigType.Keychain2;
        rlp_copy(mem_sl(bufaddr(ah_kc), 53, 1, 32), h, 32);
        rlp_copy(mem_sl(bufaddr(ah_kc), 53, 33, 20), user, 20);
        keccak256(bufaddr(ah_kc), 53, bufaddr(ah_d));
        e = approval_recover(DEC_DEP, s, n, bufaddr(ah_d), bufaddr(ah_o));
    } else {
        e = approval_recover(DEC_DEP, s, n, h, bufaddr(ah_o));
    }
    rlp_copy(out20, user, 20);
    return e;
}

// KeyAuthorization::signature_hash: keccak(rlp(authorization)) for a
// SignedKeyAuthorization slot (S_SKA: authorization, signature).
fn keyauth_sighash(ska: u64, out32: u64) -> u64 {
    enc_init();
    enc_field(DEC_DEP, fld(ska, 0));
    keccak256(wb, wp, out32);
    return 0;
}

// The account that signed a key authorization (an AccountSignature:
// primitive or configurable account) into out20.
@span(out20, 20) fn keyauth_signer(ska: u64, out20: u64) -> u64 {
    sh_init();
    let h = bufaddr(ah_h);
    keyauth_sighash(ska, h);
    let f = fld(ska, 1);
    let n = pool_l(f);
    let s = pool_span(f, n);
    if sig_parse(DEC_DEP, s, n, SigMode.Account) != 0 {
        return 2;
    }
    return approval_recover(DEC_DEP, s, n, h, out20);
}

// configurable_account_digest and the owner quorum (ca_digest, ca_verify)
// are in node/sighash.tl, which sender recovery links everywhere.
