// Signing hashes of Tempo's transaction types (tempoxyz/tempo
// crates/primitives/src/transaction: envelope.rs, tempo_transaction.rs
// encode_for_signing and fee_payer_signature_hash) over decoded tx pool slots,
// and the sender recovery hook. Needs codec.tl, tempo.tl, sig.tl, keccak.tl.
// Checked: pool slots through codec.tl's pool_* accessors, signature fields
// as slices of the span sig_parse read (sig_fld), scratch in this file's
// fixed arrays, and the buffers other files read (sh_r, sh_s, sh_buf) as
// span globals made once by sh_init.

@deterministic;

const FEE_PAYER_MAGIC = 0x78;

var sh_recid: u64;    // y parity of the sender signature (secp256k1 types)
var sh_chain: u64;    // legacy: EIP-155 chain id (0 = pre-EIP-155)
var sh_r: u64;        // 32 bytes: r, s left-padded (read by handler.tl,
var sh_s: u64;        // propose.tl, rpc.tl, authhash.tl)
var sh_buf: u64;      // 128 bytes: recover_sender's access key id at +64
var sh_hash: [u8; 32];  // recover_sender: the signing hash
var sh_h2: [u8; 32];    // the effective keychain hash
var sh_ph: [u8; 32];    // a P256 approval's sha256 pre-hash
var sh_kc: [u8; 53];    // the V2 keychain preimage 0x04 || hash || user
var sh_pk: [u8; 64];    // p256_address: x || y
var sh_pkh: [u8; 32];   // and its keccak256

@once fn sh_init() -> u64 {
    if sh_r == 0 {
        sh_r = nd_alloc(32);
        sh_s = nd_alloc(32);
        sh_buf = nd_alloc(128);
    }
    return 0;
}

// Left-pads integer span slot f (at most 32 bytes: halts otherwise) into dst.
@span(dst, 32) fn pad32(f: u64, dst: u64) -> u64 {
    let n = pool_l(f);
    if n > 32 {
        rt_fatal(99);
        return 0;
    }
    let z = 32 - n;
    let i = 0;
    while i < z fuel 32 {
        mem_st8(dst, 32, i, 0);
        i = i + 1;
    }
    rlp_copy(mem_sl(dst, 32, z, n), pool_span(f, n), n);
    return 0;
}

fn enc_range(s: u64, from: u64, to: u64) -> u64 {
    let k = from;
    while k < to fuel 64 {
        enc_field(DEC_DEP, fld(s, k));
        k = k + 1;
    }
    return 0;
}

// Fields before the signature in each typed tx's list.
@total fn unsigned_n(ty: TxType) -> u64 {
    if ty == TxType.Eip2930 {
        return 8;
    }
    if ty == TxType.Eip1559 {
        return 9;
    }
    if ty == TxType.Eip7702 {
        return 10;
    }
    return 6;
}

// Tempo fields: [0, 10) as encoded, then fee_token (0x80 when skipped); the
// caller writes the fee payer slot and enc_tempo_tail the rest.
fn enc_tempo_head(s: u64, skip_fee_token: u64) -> u64 {
    enc_range(s, 0, T_FEE_TOKEN);
    if skip_fee_token == 1 {
        return enc_byte(0x80);
    }
    return enc_field(DEC_DEP, fld(s, T_FEE_TOKEN));
}

// After the fee payer slot: the authorization list and key_authorization.
fn enc_tempo_tail(s: u64) -> u64 {
    enc_field(DEC_DEP, fld(s, T_AUTHS));
    return enc_field(DEC_DEP, fld(s, T_KEYAUTH));
}

// The hash the sender signs for tx slot t into out (32 bytes). Returns 0, or
// 2 for a legacy v the reference rejects. Sets sh_recid, sh_chain, sh_r, sh_s
// (secp256k1 types; for 0x76 r/s come from sig_parse).
@effect(decode) fn tx_sighash(t: u64, out: u64) -> u64 {
    let r = tx_sigenc(t);
    if r != 0 {
        return r;
    }
    keccak256(wb, wp, out);
    return 0;
}

// tx_sighash's payload: the bytes it hashes, encoded from wb (wp bytes),
// with its return value and the same sh_* fields set.
@effect(decode) fn tx_sigenc(t: u64) -> u64 {
    sh_init();
    if sh_r == 0 || sh_s == 0 {
        return 2;
    }
    let ty = TxType(pool_o(t));
    let s = pool_v(t);
    enc_init();
    sh_chain = 0;
    if ty == TxType.Legacy {
        let v = pool_v(fld(s, 6));
        let b = enc_list_begin();
        enc_range(s, 0, 6);
        if v >= 35 {
            sh_chain = (v - 35) / 2;
            sh_recid = (v - 35) % 2;
            enc_u64(sh_chain);
            enc_byte(0x80);
            enc_byte(0x80);
        } else if v == 27 {
            sh_recid = 0;
        } else if v == 28 {
            sh_recid = 1;
        } else {
            return 2;
        }
        enc_list_end(b);
        pad32(fld(s, 7), sh_r);
        pad32(fld(s, 8), sh_s);
    } else if ty == TxType.Tempo {
        let fp = pool_p(fld(s, T_FEE_PAYER));
        enc_byte(TxType.Tempo);
        let b2 = enc_list_begin();
        enc_tempo_head(s, fp);
        if fp == 1 {
            enc_byte(0);
        } else {
            enc_byte(0x80);
        }
        enc_tempo_tail(s);
        enc_list_end(b2);
    } else {
        enc_byte(ty);
        let b3 = enc_list_begin();
        let n = unsigned_n(ty);
        enc_range(s, 0, n);
        enc_list_end(b3);
        let sf = fld(s, n);
        sh_recid = pool_v(sf);
        pad32(wadd(sf, 1), sh_r);
        pad32(wadd(sf, 2), sh_s);
    }
    return 0;
}

// fee_payer_signature_hash(sender): 0x78 || rlp(fields with fee_token and the
// sender in the fee payer slot). Returns 1 when the tx has no fee payer
// signature. Sets sh_recid, sh_r, sh_s to the fee payer signature.
@span(sender, 20) fn tx_fee_payer_hash(t: u64, sender: u64, out: u64) -> u64 {
    sh_init();
    if sh_r == 0 || sh_s == 0 {
        return 1;
    }
    let s = pool_v(t);
    let fp = fld(s, T_FEE_PAYER);
    if TxType(pool_o(t)) != TxType.Tempo || pool_p(fp) == 0 {
        return 1;
    }
    sh_recid = pool_v(fld(fp, 0));
    pad32(fld(fp, 1), sh_r);
    pad32(fld(fp, 2), sh_s);
    enc_init();
    enc_byte(FEE_PAYER_MAGIC);
    let b = enc_list_begin();
    enc_tempo_head(s, 0);
    enc_str(sender, 20);
    enc_tempo_tail(s);
    enc_list_end(b);
    keccak256(wb, wp, out);
    return 0;
}

// Recovery hooks (secp256k1_recover, sha256, p256_verify,
// webauthn_verify; 0 ok, 1 unavailable, 2 invalid) come from the crypto
// lane's src-tl/crypto/hooks.tl (node/crypto_stub_p256.tl while P256 is
// missing).

// derive_p256_address: keccak256(x || y)[12..].
@span(x32, 32, y32, 32, out20, 20) fn p256_address(x32: u64, y32: u64, out20: u64) -> u64 {
    rlp_copy(mem_sl(sh_pk, 64, 0, 32), x32, 32);
    rlp_copy(mem_sl(sh_pk, 64, 32, 32), y32, 32);
    keccak256(bufaddr(sh_pk), 64, bufaddr(sh_pkh));
    return rlp_copy(out20, mem_sl(sh_pkh, 32, 12, 20), 20);
}

// The address of a 32-byte signing digest: what a signature signs (a
// transaction's or key authorization's signing hash), not the hash that
// names a transaction or block.
unit SigHash;

// Account that approved hash with the primitive or configurable approval in
// sg_* (PrimitiveSignature::recover_signer / AccountSignature::recover_account);
// (a, n) is the span the last sig_parse read.
@rec(DEC_DEP) @span(a, n, hash, 32, out20, 20) fn approval_recover(dep: u64, a: u64, n: u64, hash: SigHash, out20: u64) -> u64 {
    if dep == 0 {
        return 2;                       // never: approvals nest at most twice
    }
    if sg_prim == SigType.Secp {
        return secp256k1_recover(hash, sg_par, sig_fld(a, n, sg_r, 32), sig_fld(a, n, sg_s, 32), out20);
    }
    if sg_prim == SigType.P256 || sg_prim == SigType.WebAuthn {
        let r = sig_fld(a, n, sg_r, 32);
        let s = sig_fld(a, n, sg_s, 32);
        let x = sig_fld(a, n, sg_x, 32);
        let y = sig_fld(a, n, sg_y, 32);
        let e2 = 0;
        if sg_prim == SigType.WebAuthn {
            let w = sg_wa_len;
            e2 = webauthn_verify(sig_fld(a, n, sg_wa, w), w, hash, r, s, x, y);
        } else if sg_pre != 0 {
            let e = sha256(hash, 32, bufaddr(sh_ph));
            if e != 0 {
                return e;
            }
            e2 = p256_verify(sh_ph, r, s, x, y);
        } else {
            e2 = p256_verify(hash, r, s, x, y);
        }
        p256_address(x, y, out20);
        return e2;
    }
    let o = fld(sg_ca, 0);
    if pool_l(o) != 20 {
        return 2;
    }
    rlp_copy(out20, pool_span(o, 20), 20);
    return ca_verify(dep - 1, sg_ca, hash);
}

// configurable_account_digest(inner, account, version): keccak256(
// "tempo:configurable-account:signature" || inner || account || version be8)
// into sh_cdg.
var sh_cad: [u8; 96];   // the digest preimage
var sh_cdg: [u8; 32];   // the digest
var sh_cao: [u8; 20];   // recovered owner
var sh_cap: [u8; 20];   // previous owner
var sh_cadom: [u8; 36] = "tempo:configurable-account:signature";

@span(inner32, 32, acct20, 20) fn ca_digest(inner32: u64, acct20: u64, version: u64) -> u64 {
    let i = 0;
    while i < 36 fuel 36 {
        mem_st8(sh_cad, 96, i, sh_cadom[i]);
        i = i + 1;
    }
    rlp_copy(mem_sl(sh_cad, 96, 36, 32), inner32, 32);
    rlp_copy(mem_sl(sh_cad, 96, 68, 20), acct20, 20);
    i = 0;
    while i < 8 fuel 8 {
        mem_st8(sh_cad, 96, 88 + i, (version >> ((7 - i) * 8)) & 255);
        i = i + 1;
    }
    keccak256(bufaddr(sh_cad), 96, bufaddr(sh_cdg));
    return 0;
}

// ConfigurableAccountSignature::verify_approvals(inner) for the decoded
// S_CA_SIG slot c (shape checked by sig.tl ca_validate): each approval
// recovers a configured owner, owners strictly ascending, no approval once
// the threshold is met (ExcessSignatures, also when dropping the lightest
// approval would still meet it), and the weight reaches the threshold.
// 0 ok, 1 unavailable (a crypto hook), 2 invalid. The sg_* globals are kept.
@rec(DEC_DEP) @span(inner32, 32) fn ca_verify(dep: u64, c: u64, inner32: u64) -> u64 {
    if dep == 0 {
        return 2;
    }
    let t0 = sg_type; let t1 = sg_prim; let t2 = sg_r; let t3 = sg_s;
    let t4 = sg_v; let t5 = sg_par; let t6 = sg_x; let t7 = sg_y;
    let t8 = sg_pre; let t9 = sg_wa; let t10 = sg_wa_len; let t11 = sg_user;
    let t12 = sg_ca; let t13 = sg_off; let t14 = sg_len;
    let e = ca_verify_in(dep - 1, c, inner32);
    sg_type = t0; sg_prim = t1; sg_r = t2; sg_s = t3; sg_v = t4; sg_par = t5;
    sg_x = t6; sg_y = t7; sg_pre = t8; sg_wa = t9; sg_wa_len = t10; sg_user = t11;
    sg_ca = t12; sg_off = t13; sg_len = t14;
    return e;
}

@rec(DEC_DEP) @span(inner32, 32) fn ca_verify_in(dep: u64, c: u64, inner32: u64) -> u64 {
    if dep == 0 {
        return 2;
    }
    let ao = fld(c, 0);
    if pool_l(ao) != 20 {
        return 2;
    }
    let cfg = fld(c, 1);
    let version = pool_v(fld(cfg, 1));
    let threshold = pool_v(fld(cfg, 2));
    let owners = fld(cfg, 3);
    let sigs = fld(c, 2);
    let n = pool_l(sigs);
    if threshold == 0 || n == 0 || n > 8 {
        return 2;
    }
    ca_digest(inner32, pool_span(ao, 20), version);
    let no = pool_l(owners);
    if no > 64 {
        rt_fatal(99);               // ca_validate allows 48
        return 2;
    }
    let weight = 0;
    let minw = 256;
    let k = 0;
    while k < n fuel 8 {
        let sg = wadd(pool_v(sigs), k);
        let m = pool_l(sg);
        let sa = pool_span(sg, m);
        if sig_parse(DEC_DEP, sa, m, SigMode.Prim) != 0 {
            return 2;
        }
        let e = approval_recover(dep - 1, sa, m, sh_cdg, sh_cao);
        if e != 0 {
            return e;
        }
        let w = 0;
        let j = 0;
        while j < no fuel 64 {
            let o = wadd(pool_v(owners), j);
            let oa = fld(o, 0);
            if pool_l(oa) == 20 {
                if mem_eq(pool_span(oa, 20), sh_cao, 20) == 1 {
                    w = pool_v(fld(o, 1));
                }
            }
            j = j + 1;
        }
        if k > 0 && weight >= threshold {
            return 2;   // record_owner: ExcessSignatures
        }
        if w == 0 {
            return 2;   // SignerNotOwner
        }
        if k > 0 && mem_cmp(sh_cap, sh_cao, 20) != 0 {
            return 2;   // SignersNotAscending (mem_cmp: 0 when a < b)
        }
        rlp_copy(sh_cap, sh_cao, 20);
        weight = mem_add(weight, w);
        if w < minw {
            minw = w;
        }
        if weight >= threshold && k + 1 != n {
            return 2;   // ExcessSignatures
        }
        k = k + 1;
    }
    if weight < threshold {
        return 2;       // WeightBelowThreshold
    }
    if weight >= mem_add(threshold, minw) {
        return 2;       // finish: ExcessSignatures
    }
    return 0;
}

// 1 if tx slot t is legacy with an empty r and s (the system signature's
// shape).
fn sh_rs_empty(t: u64) -> u64 {
    let s = pool_v(t);
    if TxType(pool_o(t)) == TxType.Legacy && pool_l(fld(s, 7)) == 0 && pool_l(fld(s, 8)) == 0 {
        return 1;
    }
    return 0;
}

// A sender recovery's verdict (docs/TYPESTATE.md): recover_sender's code,
// valid when it is IfRes.Ok (its sender is in out20, or queued to the
// batched recovery under srq_arm), so a step that takes a SenderOk runs
// only past "rc != IfRes.Ok { ...; return ...; }" (or "rc != 0") on
// recover_sender's own result (116 without it; 115 for a code made anywhere
// else). Erased: the steps take it as a ghost.
sealed SenderOk = recover_sender == IfRes.Ok;

// Sender of tx slot t into out20. For a keychain signature the sender is its
// user_address (written even while verification is unavailable); the access
// key signs the hash itself (V1) or keccak256(0x04 || hash || user) (V2).
// The access key id goes to sh_buf + 64.
@grant(decode) @span(out20, 20) fn recover_sender(t: u64, out20: u64) -> SenderOk {
    if dec_txl(t) != 0 {
        return 2;                // kept as its bytes (codec.tl dec_lazy), not decoding
    }
    sh_init();
    if sh_r == 0 || sh_s == 0 {
        return 2;
    }
    if sh_rs_empty(t) == 1 {
        // The system signature (below) recovers without its signing hash:
        // only v's parity matters, as tx_sighash derives it.
        let s = pool_v(t);
        let v = pool_v(fld(s, 6));
        if v == 27 || (v >= 35 && (v - 35) % 2 == 0) {
            sh_recid = 0;
            sh_chain = 0;
            if v >= 35 {
                sh_chain = (v - 35) / 2;
            }
            pad32(fld(s, 7), sh_r);
            pad32(fld(s, 8), sh_s);
            let k = 0;
            while k < 20 fuel 20 {
                mem_st8(out20, 20, k, 0);
                k = k + 1;
            }
            return 0;
        }
    }
    let e = tx_sighash(t, bufaddr(sh_hash));
    if e != 0 {
        return e;
    }
    if sh_rs_empty(t) == 1 && sh_recid == 0 {
        // envelope.rs: TEMPO_SYSTEM_TX_SIGNATURE (r = s = 0, even parity)
        // recovers to TEMPO_SYSTEM_TX_SENDER, the zero address.
        let i = 0;
        while i < 20 fuel 20 {
            mem_st8(out20, 20, i, 0);
            i = i + 1;
        }
        return 0;
    }
    if TxType(pool_o(t)) != TxType.Tempo {
        if sh_r == 0 || sh_s == 0 {
            return 2;
        }
        return secp256k1_recover(sh_hash, sh_recid, sh_r, sh_s, out20);
    }
    if sh_buf == 0 {
        return 2;
    }
    let kid = mem_sl(sh_buf, 128, 64, 20);
    let f = fld(pool_v(t), T_SIG);
    let n = pool_l(f);
    let a = pool_span(f, n);
    if sig_parse(DEC_DEP, a, n, SigMode.Tempo) != 0 {
        return 2;
    }
    if sg_user == 0 {
        return approval_recover(DEC_DEP, a, n, sh_hash, out20);
    }
    let user = sig_fld(a, n, sg_user, 20);
    if sg_type == SigType.Keychain2 {
        mem_st8(sh_kc, 53, 0, SigType.Keychain2);
        rlp_copy(mem_sl(sh_kc, 53, 1, 32), sh_hash, 32);
        rlp_copy(mem_sl(sh_kc, 53, 33, 20), user, 20);
        keccak256(bufaddr(sh_kc), 53, bufaddr(sh_h2));
        e = approval_recover(DEC_DEP, a, n, sh_h2, kid);
    } else {
        e = approval_recover(DEC_DEP, a, n, sh_hash, kid);
    }
    rlp_copy(out20, user, 20);
    return e;
}

// 1 when tx slot t's sender is one secp256k1 recovery of its signing hash
// (recover_sender's): any type but Tempo, or a Tempo tx whose signature is a
// primitive secp256k1 one (no keychain), with sg_* as recover_sender's
// sig_parse leaves them. Front workers recover these senders in their batch
// (node/rpc_pool.tl rfr_dispatch) and admission takes them (rpc_pool.tl
// pl_admit); a keychain, P256, WebAuthn or configurable signature's sender
// (and its key id) stays admission's own recovery.
fn tx_direct_secp(t: u64) -> u64 {
    if TxType(pool_o(t)) != TxType.Tempo {
        return 1;
    }
    if dec_txl(t) != 0 {
        return 0;
    }
    let f = fld(pool_v(t), T_SIG);
    let n = pool_l(f);
    if sig_parse(DEC_DEP, pool_span(f, n), n, SigMode.Tempo) != 0 {
        return 0;
    }
    if sg_user == 0 && sg_prim == SigType.Secp {
        return 1;
    }
    return 0;
}

// KeyId: tx_keyid's verdict that out20 holds the signing access key's id
// (1), which only tx_keyid makes (115 elsewhere); 0 is unknown.
sealed KeyId = tx_keyid;

// keyId of Tempo tx t's keychain signature (KeychainSignature::key_id) into
// out20: the access key that signed the signing hash (V1) or
// keccak256(0x04 || hash || user) (V2): recovered for secp256k1, the address
// of the public key for P256 / WebAuthn, the account for a configurable
// account (V2 only). 1 when known; 0 for any other tx or signature.
var tk_h: [u8; 32];     // the signing hash
var tk_h2: [u8; 32];    // the V2 hash
@grant(decode) @span(out20, 20) fn tx_keyid(t: u64, out20: u64) -> KeyId {
    if TxType(pool_o(t)) != TxType.Tempo {
        return 0;
    }
    if tx_sighash(t, bufaddr(tk_h)) != 0 {
        return 0;
    }
    let f = fld(pool_v(t), T_SIG);
    let n = pool_l(f);
    let a = pool_span(f, n);
    if sig_parse(DEC_DEP, a, n, SigMode.Tempo) != 0 {
        return 0;
    }
    if sg_user == 0 {
        return 0;
    }
    if sg_type == SigType.Keychain2 {
        mem_st8(sh_kc, 53, 0, SigType.Keychain2);
        rlp_copy(mem_sl(sh_kc, 53, 1, 32), tk_h, 32);
        rlp_copy(mem_sl(sh_kc, 53, 33, 20), sig_fld(a, n, sg_user, 20), 20);
        keccak256(bufaddr(sh_kc), 53, bufaddr(tk_h2));
    } else {
        rlp_copy(tk_h2, tk_h, 32);
    }
    if sg_prim == SigType.Secp {
        if secp256k1_recover(tk_h2, sg_par, sig_fld(a, n, sg_r, 32), sig_fld(a, n, sg_s, 32), out20) != 0 {
            return 0;
        }
    } else if sg_prim == SigType.P256 || sg_prim == SigType.WebAuthn {
        p256_address(sig_fld(a, n, sg_x, 32), sig_fld(a, n, sg_y, 32), out20);
    } else {
        if sg_type != SigType.Keychain2 {
            return 0;
        }
        let o = fld(sg_ca, 0);
        if pool_l(o) != 20 {
            return 0;
        }
        rlp_copy(out20, pool_span(o, 20), 20);
    }
    return 1;
}
