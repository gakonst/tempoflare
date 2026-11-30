// node np_sys.tl: the system precompile state TIP-20 consults, as the
// TIP-20 precompile reads it (lane node2, child "pc"; see node/pc.tl).
// Reference tempoxyz/tempo 123d4f7 crates/precompiles:
//   tip403_registry/mod.rs  TIP403Registry: policy_id_counter 0,
//     policy_records 1 (base: policy_type u8 | admin; +1 compound: sender,
//     recipient, mint_recipient u64s), policy_set 2, receive_policies 3
//     (config: has u8 | sender_policy_id u64 | sender_policy_type u8 |
//     token_filter_id u64 | token_filter_type u8 | recovery_mode u8; +1
//     recovery address), token_transfer_policies 4 (policy_id u64 | is_set).
//   account_keychain/mod.rs AccountKeychain: keys 0 (signature_type u8 |
//     expiry u64 | enforce_limits | is_revoked | is_admin), spending_limits 1
//     (remaining; +1: max u128 | period u64 | period_end u64, lowest
//     first), transient transaction_key 4, tx_origin 5.
// Packed fields sit lowest-order first: byte offset o of a slot is
// big-endian index 31 - o.

@deterministic;

// The registry's AuthRole for is_authorized_as. Callers pass the role they
// mean at every fork: the registry asks every role as Transfer before T2
// (examples/precompiles/tip403_registry.tl, #674).
enum NpRole {
    Sender = 1,
    Recipient,
    Mint,
}

const NP_ROLE_MINT = 3;

@total @span(return, 32) @pre(k <= 63) fn np_pb(k: u64) -> u64 {
    return bufaddr(np_b_buf) + 32 * k;
}

// u64 v as a 32-byte big-endian word at p.
@total @span(p, 32) fn np_u64_32(p: u64, v: u64) -> u64 {
    store64(p, 0);
    store64(p + 8, 0);
    store64(p + 16, 0);
    store64(p + 24, bswap(v));
    return 0;
}

// ---- TIP-403 (tip403_registry/mod.rs) --------------------------------------

// ---- AccountKeychain (account_keychain/mod.rs) -----------------------------

// authorize_transfer(account, token, amount word): the transaction's access
// key spends from its limit when account is the tx origin.
@total @span(acct20, 20, tok20, 20) fn np_kc_authorize(acct20: u64, tok20: u64, amount: u64) -> PcStatus {
    let k = np_pb(30);
    let key = np_pb(31);
    np_u64_32(k, 4);
    let r = np_tload(np_a_kc, k, key);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(key, 32) {
        return PcStatus.Ok;
    }
    let org = np_pb(32);
    np_u64_32(k, 5);
    let r2 = np_tload(np_a_kc, k, org);
    if r2 != PcStatus.Ok {
        return r2;
    }
    if hd_eq(acct20, org + 12, 20) == 0 {
        return PcStatus.Ok;
    }
    return np_kc_spend(acct20, key + 12, tok20, amount);
}

// authorize_approve: only an increase of the allowance spends.
@total @span(acct20, 20, tok20, 20, old, 32, new, 32) fn np_kc_approve(acct20: u64, tok20: u64, old: u64, new: u64) -> PcStatus {
    let k = np_pb(30);
    let key = np_pb(31);
    np_u64_32(k, 4);
    let r = np_tload(np_a_kc, k, key);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(key, 32) {
        return PcStatus.Ok;
    }
    let org = np_pb(32);
    np_u64_32(k, 5);
    let r2 = np_tload(np_a_kc, k, org);
    if r2 != PcStatus.Ok {
        return r2;
    }
    if hd_eq(acct20, org + 12, 20) == 0 {
        return PcStatus.Ok;
    }
    if w_gt(new, old) == 0 {
        return PcStatus.Ok;
    }
    let inc = np_tw(30);
    w_sub(inc, new, old);
    return np_kc_spend(acct20, key + 12, tok20, inc);
}

// verify_and_update_spending(account, key, token, amount word). The block
// timestamp is kc_now (np_now, np_env's BE_TIMESTAMP).
@total @span(acct20, 20, key20, 20, tok20, 20) fn np_kc_spend(acct20: u64, key20: u64, tok20: u64, amount: u64) -> PcStatus {
    if hd_iszero(key20, 20) {
        return PcStatus.Ok;
    }
    let now = kc_now();
    let akc = bufaddr(np_akc);
    // load_active_key
    let s0 = np_pb(33);
    hd_map(s0, acct20, 20, 0);
    let ks = np_pb(34);
    hd_map2(ks, key20, 20, s0);
    let kv = np_pb(35);
    let r = np_sload(akc, ks, kv);
    if r != PcStatus.Ok {
        return r;
    }
    if load8(kv + 21) != 0 {
        return np_rev(0xcdf0b34f);           // KeyAlreadyRevoked()
    }
    let expiry = np_be(kv + 23, 8);
    if expiry == 0 {
        return np_rev(0x5f3f479c);           // KeyNotFound()
    }
    if now >= expiry {
        return np_rev(0x2572e3a9);           // KeyExpired()
    }
    if load8(kv + 22) == 0 {
        return PcStatus.Ok;                        // no limits enforced
    }
    let lk = np_pb(36);
    kc_ak(acct20, key20, lk);
    let l0 = np_pb(37);
    hd_map(l0, lk, 32, 1);
    let st = np_pb(38);
    hd_map2(st, tok20, 20, l0);
    let st1: Packed = np_pb(39);
    let sw = np_tw(31);
    w_from_be(sw, st, 0, 32);
    let one = np_tw(32);
    w_set64(one, 1);
    w_add(sw, sw, one);
    w_to_be(st1, 0, sw);
    let rem = np_pb(57);
    let r2 = np_sload(akc, st, rem);
    if r2 != PcStatus.Ok {
        return r2;
    }
    if tempo_before(Fork.T3) {
        // pre-T3: the row is only its remaining word, and no AccessKeySpend
        let r0 = np_tw(33);
        w_from_be(r0, rem, 0, 32);
        if w_gt(amount, r0) {
            return np_rev(0x8a9e71ea);       // SpendingLimitExceeded()
        }
        w_sub(r0, r0, amount);
        let o0 = np_pb(59);
        w_to_be(o0, 0, r0);
        return np_sstore(akc, st, o0);
    }
    let pk = np_pb(58);
    let r3 = np_sload(akc, st1, pk);
    if r3 != PcStatus.Ok {
        return r3;
    }
    let period = np_be(pk + 8, 8);
    let pend = np_be(pk, 8);
    let periodic = period != 0;
    let rw = np_tw(33);
    w_from_be(rw, rem, 0, 32);
    if period != 0 {                     // periodic
        if tempo_at(Fork.T7) && hd_is_max32(rem) {
            w_zero(rw);
        }
        if now >= pend {
            // compute_next_period_end (saturating)
            let elapsed = 0;
            if now > pend {
                elapsed = now - pend;
            }
            let np = wadd(elapsed / period, 1);
            let adv = TP_MAX;
            if np <= TP_MAX / period {
                adv = wmul(period, np);      // np <= TP_MAX / period
            }
            let ne = TP_MAX;
            if adv <= TP_MAX - pend {
                ne = wadd(pend, adv);        // adv <= TP_MAX - pend
            }
            pend = ne;
            w_zero(rw);
            w_from_be(rw, pk, 16, 16);       // remaining = max
            hd_put64be(pk, pend);
        }
    }
    if w_gt(amount, rw) {
        return np_rev(0x8a9e71ea);           // SpendingLimitExceeded()
    }
    w_sub(rw, rw, amount);
    let out = np_pb(59);
    w_to_be(out, 0, rw);
    let evd = bufaddr(np_evdb);
    w_to_be(evd, 0, amount);
    hd_copy(evd + 32, out, 32);
    if periodic {
        if tempo_at(Fork.T7) && w_is_zero(rw) {
            let i = 0;
            while i < 32 fuel 32 {
                store8(out + i, 255);
                i = i + 1;
            }
        }
        let r4 = np_sstore(akc, st, out);
        if r4 != PcStatus.Ok {
            return r4;
        }
        // pre-T4 the struct store loads the packed group (max, period,
        // period_end) before writing it
        let r5 = np_group_store(akc, st1, pk);
        if r5 != PcStatus.Ok {
            return r5;
        }
    } else {
        let r6 = np_sstore(akc, st, out);
        if r6 != PcStatus.Ok {
            return r6;
        }
    }
    // AccessKeySpend(account indexed, publicKey indexed, token indexed, amount, remainingLimit)
    let tp = bufaddr(np_evb);
    hd_copy(tp, bufaddr(np_topb) + 32 * NP_T_SPEND, 32);
    hd_zero(tp + 32, 96);
    hd_copy(tp + 44, acct20, 20);
    hd_copy(tp + 76, key20, 20);
    hd_copy(tp + 108, tok20, 20);
    return np_emit(akc, 4, tp, evd, 64);
}

// ---- other precompiles: not modelled yet -----------------------------------



// ---- ZoneFactory 0x5af2.. (zone_factory/, T10+) ---------------------------
// Layout: next_zone_id u32 | owner (slot 0), zones 1: ZoneInfoStorage
// { zone_id u32 | portal | access_mode | gateway_mode (+0), admin (+1),
// sequencers address[] (+2), threshold u8 | verifier (+3), rpc_url (+4) }.

// The view zones(), after tlg_zone_factory_abi charged the input, checked
// the selector's arguments and answered owner(), nextZoneId() and
// isZonePortal() (pc_zone.tl's np_zf_rest).
@total @span(inp, n) fn np_zone_factory(caller20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    let r = PcStatus.Ok;
    np_zf_a();
    let a = bufaddr(np_zfb);
    let k = np_pb(20);
    let v = np_pb(21);
    if sel == 0x90b7f6fd {
        // zones(uint32 id) -> ZoneInfo
        // uint32: the low 4 bytes (the rest must be zero from T11)
        if np_need(n, 1) == 0 {
            return np_rev_empty();
        }
        let kb = np_pb(22);
        hd_zero(kb, 28);
        let a0 = np_arg(inp, 0);
        hd_copy(kb + 28, a0 + 28, 4);
        let base = np_pb(23);
        hd_map(base, kb, 32, 1);
        let bw = np_tw(36);
        w_from_be(bw, base, 0, 32);
        let one = np_tw(37);
        w_set64(one, 1);
        let s0 = np_pb(24);
        r = np_sload(a, base, s0);
        if r != PcStatus.Ok {
            return r;
        }
        let s1 = np_pb(25);
        w_add(bw, bw, one);
        w_to_be(k, 0, bw);
        r = np_sload(a, k, s1);
        if r != PcStatus.Ok {
            return r;
        }
        let s2 = np_pb(26);
        w_add(bw, bw, one);
        w_to_be(k, 0, bw);
        let k2 = np_pb(27);
        hd_copy(k2, k, 32);
        r = np_sload(a, k, s2);
        if r != PcStatus.Ok {
            return r;
        }
        if hd_iszero(s2, 28) == 0 {
            return vc_panic(0x11);              // load_checked_len past u32
        }
        let ns = np_be(s2 + 24, 8);
        if ns > 65536 {
            // reading them takes over 137M gas (2100 a slot, or 1900 each
            // in an access list), past the 30M transaction cap (T1+)
            return PcStatus.Oog;
        }
        // head (9 words) | sequencers (1 + ns) | rpc_url
        let o = np_o();
        hd_zero(o, 32 * 11);
        store8(o + 31, 32);
        let h = o + 32;
        hd_copy(h + 28, s0 + 28, 4);           // zoneId
        hd_copy(h + 32 + 12, s0 + 8, 20);      // portal
        store8(h + 95, load8(s0 + 7) != 0);    // accessMode
        store8(h + 127, load8(s0 + 6) != 0);   // gatewayMode
        hd_copy(h + 128 + 12, s1 + 12, 20);    // admin
        hd_put64be(h + 160 + 24, 9 * 32);      // sequencers offset
        let seq = h + 9 * 32;
        hd_zero(seq, 32);
        hd_put64be(seq + 24, ns);
        let eb = np_pb(28);
        keccak256(k2, 32, eb);
        let ew = np_tw(39);
        w_from_be(ew, eb, 0, 32);
        let i = 0;
        while i < ns fuel 65536 {
            w_to_be(k, 0, ew);
            let ev = np_pb(29);
            r = np_sload(a, k, ev);
            if r != PcStatus.Ok {
                return r;
            }
            hd_copy(seq + 32 + 32 * i, ev, 32);
            store64(seq + 32 + 32 * i, 0);
            store64(seq + 32 + 32 * i + 4, 0);
            w_add(ew, ew, one);
            i = i + 1;
        }
        let s3 = np_pb(30);
        w_add(bw, bw, one);
        w_to_be(k, 0, bw);
        r = np_sload(a, k, s3);
        if r != PcStatus.Ok {
            return r;
        }
        hd_zero(h + 192, 64);
        store8(h + 223, load8(s3 + 31));        // threshold
        hd_copy(h + 224 + 12, s3 + 11, 20);    // verifier
        let toff = 9 * 32 + 32 + 32 * ns;      // rpc_url's offset in the head
        let tail = h + toff;
        hd_put64be(h + 256 + 24, toff);        // rpcUrl offset
        w_add(bw, bw, one);
        w_to_be(k, 0, bw);
        let sv = np_pb(31);
        r = np_sload(a, k, sv);
        if r != PcStatus.Ok {
            return r;
        }
        let last = load8(sv + 31);
        if (last & 1) != 0 {
            // load_bytes_like: a long string's chunks at keccak(slot) + i
            let ll = vc_long_len(sv);
            if ll > 0xffffffff {
                return vc_panic(0x11);          // calc_string_length UnderOverflow (vc_long_len's all-ones)
            }
            if ll > 32 * 65536 {
                return PcStatus.Oog;                  // over 65536 chunks, as for the sequencers above
            }
            let nch = (ll + 31) / 32;
            let pad = 0;
            if ll % 32 != 0 {
                pad = 32 - ll % 32;             // 32 * nch - ll
            }
            hd_zero(tail, 32);
            hd_put64be(tail + 24, ll);
            let cb = np_pb(32);
            keccak256(k, 32, cb);
            let cw = np_tw(38);
            w_from_be(cw, cb, 0, 32);
            let c = 0;
            while c < nch fuel 65536 {
                w_to_be(k, 0, cw);
                r = np_sload(a, k, tail + 32 + 32 * c);
                if r != PcStatus.Ok {
                    return r;
                }
                w_add(cw, cw, one);
                c = c + 1;
            }
            hd_zero(tail + 32 + ll, pad);
            np_out_len = 32 + toff + 32 + ll + pad;
            return PcStatus.Ok;
        }
        let sl = last / 2;
        if sl > 31 {
            // calc_string_length's Fatal; unreachable: rpc_url is written by
            // store_bytes_like, so a short form never says more than 31
            return np_uns(66);
        }
        hd_zero(tail, 64);
        hd_put64be(tail + 24, sl);
        hd_copy(tail + 32, sv, sl);
        np_out_len = 32 + toff + 32;
        if sl > 0 {
            np_out_len = np_out_len + 32;
        }
        return PcStatus.Ok;
    }
    return np_unknown_sel(sel);
}

// ---- fee collection reads (collect_fee_pre_tx) -----------------------------

// The storage collect_fee_pre_tx reads through the EVM storage provider
// before the transaction's frames run, which leaves those slots warm for
// them: validator_tokens[beneficiary], the token's transfer policy and the
// payer's sender authorization (T8+; transfer authorization to the fee
// manager before), and paused. handler.tl's hd_fee_pre calls this before
// it moves the fee (its own balance and keychain reads warm their slots).
// Unmetered: the gas counter is swapped for an unlimited one. Returns 0, or
// 1 when the fee token's policy forbids the payer (the transaction is
// invalid), or 2 when tl cannot model the policy lookup.
@total @span(tok20, 20, payer20, 20, coinbase20, 20) fn np_fee_warm(tok20: u64, payer20: u64, coinbase20: u64) -> u64 {
    np_init();
    let saved = cf_gas;
    cf_gas = TP_MAX;
    let k = np_pb(62);
    let v = np_pb(63);
    hd_map(k, coinbase20, 20, 0);
    @ignore("warms the slot for gas: only the access matters") np_sload(hd_afm(), k, v);
    let forbid = 0;
    if np_is_tip20(tok20) {
        // ensure_authorized_as(payer, sender) from T8, else
        // ensure_transfer_authorized(payer, fee manager) (T2+: the recipient
        // check is skipped once the sender fails): PolicyForbids or a policy
        // lookup error makes the transaction invalid (1); 2 when tl cannot
        // model the lookup (PcStatus.Uns).
        let r = tlg_tip403_registry_do_token_policy_id(tok20);
        let pid = tlg_tip403_registry_rd_view_out;
        if r == PcStatus.Ok {
            r = tlg_tip403_registry_do_is_authorized_as(pid, payer20, NpRole.Sender);
        }
        if r == PcStatus.Ok && tlg_tip403_registry_rd_auth_out == 0 {
            forbid = 1;
        }
        if r == PcStatus.Ok && tempo_before(Fork.T8) && (tempo_before(Fork.T2) || tlg_tip403_registry_rd_auth_out == 1) {
            r = tlg_tip403_registry_do_is_authorized_as(pid, hd_a_fm, NpRole.Recipient);
            if r == PcStatus.Ok && tlg_tip403_registry_rd_auth_out == 0 {
                forbid = 1;
            }
        }
        if r == PcStatus.Uns {
            forbid = 2;
        } else if r != PcStatus.Ok {
            forbid = 1;
        }
        @ignore("warms the pause slot for gas: only the access matters") np_t20_paused(tok20);
        if tempo_before(Fork.T8) {
            // transfer_fee_pre_tx's update_rewards(payer) reads (no state change modelled)
            let b = np_pb(61);
            hd_map(b, payer20, 20, 17);
            @ignore("warms the slot for gas: only the access matters") np_sload(tok20, b, v);
            np_slot_add(k, b, 1);
            @ignore("warms the slot for gas: only the access matters") np_sload(tok20, k, v);
            np_slot_add(k, b, 2);
            @ignore("warms the slot for gas: only the access matters") np_sload(tok20, k, v);
            np_u64_32(k, 15);
            @ignore("warms the slot for gas: only the access matters") np_sload(tok20, k, v);
        }
    }
    cf_gas = saved;
    return forbid;
}

// ---- SignatureVerifier 0x5165300000.. (signature_verifier/, T3+) ----------

// ABI dynamic bytes argument at head index i: sets np_dp / np_dn; 0 when
// the encoding is out of bounds (decode error -> empty revert).
var np_dp: u64;
var np_dn: u64;
const NP_MAXN = 4294967296;          // calldata bound for the offset proofs (2^32)

@total @span(inp, n) fn np_arg_bytes(inp: u64, n: u64, i: u64) -> u64 {
    let o = np_arg_boff(inp, n, i);
    if o > n {
        return 0;
    }
    np_dp = inp + o;
    return 1;
}

// np_arg_bytes as an offset: the bytes start at inp + o, np_dn long, with
// o + np_dn <= n; NP_NOFF when the encoding is out of bounds.
const NP_NOFF = 0xffffffffffffffff;

@total @span(inp, n) fn np_arg_boff(inp: u64, n: u64, i: u64) -> u64 {
    if n > NP_MAXN {
        return NP_NOFF;                 // unreachable: calldata stays far below 4 GiB
    }
    let ow = np_tw(34);
    w_from_be(ow, np_arg(inp, i), 0, 32);
    if w_fits64(ow) == 0 {
        return NP_NOFF;
    }
    let off = w_low64(ow);
    if off > n || 4 + off + 32 > n {
        return NP_NOFF;
    }
    let lw = np_tw(35);
    w_from_be(lw, inp + 4 + off, 0, 32);
    if w_fits64(lw) == 0 {
        return NP_NOFF;
    }
    let len = w_low64(lw);
    if len > n || 4 + off + 32 + len > n {
        return NP_NOFF;
    }
    np_dn = len;
    return 4 + off + 32;
}

// PrimitiveSignature::from_bytes + recover_signer over hash32 into out20
// (signature_verifier/mod.rs recover_primitive): secp256k1 (65 bytes, v
// 0/1/27/28/>=35) for 3000 gas, P256 (0x01 || r s x y pre_hash) for 8000,
// WebAuthn (0x02 || webauthn_data r s x y, 128..=2048 bytes after the type)
// for 8000 (base_verification_gas: no calldata cost for webauthn_data).
// A malformed signature reverts InvalidFormat() before any gas; a failed
// verification InvalidSignature() after it. np_sv_type: the parsed type.
var np_sv_type: u64;

@total @span(hash32, 32, sig, len, out20, 20) fn np_sig_recover(hash32: NpSigHash, sig: u64, len: Len, out20: u64) -> PcStatus {
    if len == 65 {
        let par = sig_normalize_v(load8(sig + 64));
        if par > 1 {
            return np_rev(0x257aa23b);         // InvalidFormat()
        }
        np_sv_type = 0;
        let r = np_use(3000);
        if r != PcStatus.Ok {
            return r;
        }
        if secp256k1_recover(hash32, par, sig, sig + 32, out20) != 0 {
            return np_rev(0x8baa579f);         // InvalidSignature()
        }
        return PcStatus.Ok;
    }
    if len < 2 {
        return np_rev(0x257aa23b);
    }
    let t = load8(sig);
    if t == 1 {
        if len != 130 {
            return np_rev(0x257aa23b);
        }
        np_sv_type = 1;
        let r2 = np_use(8000);
        if r2 != PcStatus.Ok {
            return r2;
        }
        let e = 0;
        if load8(sig + 129) != 0 {
            let h = np_pb(26);
            if sha256(hash32, 32, h) != 0 {
                return np_uns(63);              // unreachable: only node/crypto_stub.tl's sha256 fails
            }
            e = p256_verify(h, sig + 1, sig + 33, sig + 65, sig + 97);
        } else {
            e = p256_verify(hash32, sig + 1, sig + 33, sig + 65, sig + 97);
        }
        if e == 1 {
            return np_uns(63);                  // unreachable: only node/crypto_stub_p256.tl answers 1
        }
        if e != 0 {
            return np_rev(0x8baa579f);
        }
        return np_p256_addr(sig + 65, out20);
    }
    if t == 2 {
        let m = len - 1;
        if m < 128 || m > 2048 {
            return np_rev(0x257aa23b);
        }
        np_sv_type = 2;
        let r3 = np_use(8000);
        if r3 != PcStatus.Ok {
            return r3;
        }
        return np_sv_webauthn(hash32, sig + 1, len - 1, out20);
    }
    return np_rev(0x257aa23b);                  // unknown type identifier
}

// np_sig_recover's WebAuthn verification over the wn bytes at w (the
// signature past its type byte): webauthn_data, then r s x y.
@total @span(hash32, 32, w, wn, out20, 20) fn np_sv_webauthn(hash32: NpSigHash, w: u64, wn: u64, out20: u64) -> PcStatus {
    if wn < 128 {
        return np_rev(0x257aa23b);              // redundant: np_sig_recover checked 128 <= wn
    }
    let k = wn - 128;
    if k > wn {
        return np_rev(0x257aa23b);              // redundant, explicit for the span proof
    }
    return np_sv_wa(hash32, w, k, w + k, wn - k, out20);
}

// webauthn_data (k bytes at w) and r s x y (the qn >= 128 bytes at q).
@total @span(hash32, 32, w, k, q, qn, out20, 20) fn np_sv_wa(hash32: NpSigHash, w: u64, k: u64, q: u64, qn: u64, out20: u64) -> PcStatus {
    if qn < 128 {
        return np_rev(0x257aa23b);              // redundant: np_sv_webauthn passes 128
    }
    let e2 = webauthn_verify(w, k, hash32, q, q + 32, q + 64, q + 96);
    if e2 == 1 {
        return np_uns(63);                      // unreachable: only node/crypto_stub_p256.tl answers 1
    }
    if e2 != 0 {
        return np_rev(0x8baa579f);
    }
    return np_p256_addr(q + 64, out20);
}

// np_sig_recover over the len-byte signature at the start of the m bytes
// at q.
@total @span(hash32, 32, q, m, out20, 20) fn np_sig_at(hash32: NpSigHash, q: u64, m: u64, len: Len, out20: u64) -> PcStatus {
    let l = len;
    if l > m {
        return np_rev_empty();                  // redundant: the caller checked len <= m
    }
    return np_sig_recover(hash32, q, l, out20);
}

// derive_p256_address: keccak(x || y)[12..] of the 64 bytes at xy.
@total @span(xy, 64, out20, 20) fn np_p256_addr(xy: u64, out20: u64) -> PcStatus {
    let hh = np_pb(29);
    keccak256(xy, 64, hh);
    hd_copy(out20, hh + 12, 20);
    return PcStatus.Ok;
}

// verify_keychain / verify_keychain_admin (T6+) into np_flag for the
// TempoSignature at [sig, sig + len): only a V2 keychain signature
// (0x04 || user_address || primitive inner) passes recover_keychain_key,
// every other well- or malformed shape reverts InvalidFormat() before any
// gas. The inner signature recovers the key id over
// keccak(0x04 || hash || user_address) (KeychainSignature::signing_hash);
// false when user_address is not account or (T14) the key id is a retired
// root; admin: true for the root key itself; else the key must be active
// (load_active_key: not revoked, nonzero expiry, now < expiry), from T14 of
// the inner signature's type, and for admin stored as admin (never from
// T14). verifyKeychain with a ConfigurableAccount delegate (T14):
// np_sv_delegate, which the caller runs when np_sv_keychain returns PcStatus.Ok
// with np_sv_dg set.
var np_svp: [u8; 53];       // 0x04 || hash || user_address (signing_hash preimage)
var np_svh: [u8; 32];       // keccak of np_svp
var np_svk: [u8; 20];       // the recovered key id (np_sv_delegate: the delegate)
var np_svs: [u8; 32];       // the key's AccountKeychain slot
var np_svv: [u8; 32];       // the key row
var np_sv_dg: u64;

// np_sv_keychain over the len-byte signature at the start of the m bytes
// at q.
@total @span(acct20, 20, hash32, 32, q, m) fn np_sv_kc_at(acct20: u64, hash32: NpSigHash, q: u64, m: u64, len: Len, admin: u64) -> PcStatus {
    let l = len;
    if l > m {
        return np_rev_empty();                  // redundant: the caller checked len <= m
    }
    return np_sv_keychain(acct20, hash32, q, l, admin);
}

@total @span(acct20, 20, hash32, 32, sig, len) fn np_sv_keychain(acct20: u64, hash32: NpSigHash, sig: u64, len: Len, admin: u64) -> PcStatus {
    kc_init();
    np_flag = 0;
    np_sv_dg = 0;
    if len == 65 || len < 21 {
        return np_rev(0x257aa23b);               // not a V2 keychain signature
    }
    if load8(sig) != 4 {
        return np_rev(0x257aa23b);
    }
    if len != 21 + 65 && len >= 21 + 2 && load8(sig + 21) == 5 {
        if admin == 0 && tempo_at(Fork.T14) {
            np_sv_dg = 1;                       // the caller runs np_sv_delegate
            return PcStatus.Ok;
        }
        return np_rev(0x257aa23b);
    }
    let b = bufaddr(np_svp);
    store8(b, 4);
    hd_copy(b + 1, hash32, 32);
    hd_copy(b + 33, sig + 1, 20);
    let sh = bufaddr(np_svh);
    keccak256(b, 53, sh);
    let key = bufaddr(np_svk);
    let r = np_sig_recover(sh, sig + 21, len - 21, key);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_eq(sig + 1, acct20, 20) == 0 {
        return PcStatus.Ok;
    }
    let sigty = np_sv_type;
    r = np_retired_root(key);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag != 0 {
        np_flag = 0;
        return PcStatus.Ok;
    }
    if admin != 0 && hd_eq(key, acct20, 20) {
        np_flag = 1;
        return PcStatus.Ok;
    }
    let ks = bufaddr(np_svs);
    kc_key_slot(acct20, key, ks);
    let v = bufaddr(np_svv);
    r = np_sload(bufaddr(np_akc), ks, v);
    if r != PcStatus.Ok {
        return r;
    }
    let expiry = np_be(v + 23, 8);
    if load8(v + 21) != 0 || expiry == 0 || kc_now() >= expiry {
        return PcStatus.Ok;
    }
    if tempo_at(Fork.T14) && load8(v + 31) != sigty {
        return PcStatus.Ok;                            // SignatureTypeMismatch
    }
    if admin != 0 && (tempo_at(Fork.T14) || load8(v + 20) == 0) {
        return PcStatus.Ok;
    }
    np_flag = 1;
    return PcStatus.Ok;
}

// verify_keychain's T14 branch for a keychain signature whose inner
// signature is a ConfigurableAccount delegate's: TempoSignature::from_bytes
// (InvalidFormat()), false when user_address is not account, the delegate's
// owner quorum over keccak(0x04 || hash || account)
// (verify_configurable_signature: false when its witness does not hold),
// then the delegate's key row active (no type check) and stored as
// ConfigurableAccount or, primitive, with a nonzero delegate commitment.
// np_sv_delegate over the len-byte signature at the start of the m bytes
// at q.
@total @span(acct20, 20, hash32, 32, q, m) fn np_sv_dg_at(acct20: u64, hash32: NpSigHash, q: u64, m: u64, len: Len) -> PcStatus {
    let l = len;
    if l > m {
        return np_rev_empty();                  // redundant: the caller checked len <= m
    }
    return np_sv_delegate(acct20, hash32, q, l);
}

@total @span(acct20, 20, hash32, 32, sig, len) fn np_sv_delegate(acct20: u64, hash32: NpSigHash, sig: u64, len: Len) -> PcStatus {
    ca_init();
    if sig_parse(DEC_DEP, sig, len, SigMode.Tempo) != 0 || sg_user == 0 || sg_prim != SigType.Config {
        return np_rev(0x257aa23b);
    }
    let c = sg_ca;
    if len < 21 {
        return np_rev(0x257aa23b);              // redundant: a keychain signature is 0x04 || user || inner
    }
    if hd_eq(sig + 1, acct20, 20) == 0 {
        return PcStatus.Ok;
    }
    let b = bufaddr(np_svp);
    store8(b, 4);
    hd_copy(b + 1, hash32, 32);
    hd_copy(b + 33, acct20, 20);
    let sh = bufaddr(np_svh);
    keccak256(b, 53, sh);
    let deleg = bufaddr(np_svk);
    hd_copy(deleg, pool_span(fld(c, 0), 20), 20);
    let r = np_ca_vsig_c(deleg, sh, c);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag == 0 {
        return PcStatus.Ok;
    }
    np_flag = 0;
    let reg = hd_iszero(tp_cc_ptr(ca_slot), 32) == 0;
    let ks = bufaddr(np_svs);
    kc_key_slot(acct20, deleg, ks);
    let v = bufaddr(np_svv);
    r = np_sload(bufaddr(np_akc), ks, v);
    if r != PcStatus.Ok {
        return r;
    }
    let expiry = np_be(v + 23, 8);
    if load8(v + 21) != 0 || expiry == 0 || kc_now() >= expiry {
        return PcStatus.Ok;
    }
    if load8(v + 31) == 3 || reg {
        np_flag = 1;
    }
    return PcStatus.Ok;
}

@total @span(inp, n) fn np_sigver(caller20: u64, inp: u64, n: u64) -> PcStatus {
    let r = np_use(np_input_cost(n));
    if r != PcStatus.Ok {
        return r;
    }
    if n > 4 + 32 * 4 + 2080 {
        // T14: verifyKeychain / verifyConfigurableAccount input is bounded by its decoder
        let big = 0;
        if tempo_at(Fork.T14) && n >= 4 {
            let s0 = np_be(inp, 4);
            big = s0 == 0x6c0c731e || s0 == 0x8a4c1645;
        }
        if big == 0 {
            return np_rev(0x257aa23b);
        }
    }
    if n < 4 {
        return np_nosel();
    }
    let sel = np_be(inp, 4);
    let a = np_pb(25);
    if np_abi_ok(PA_SIGVER, inp, n) == 0 {
        return np_rev_empty();
    }
    if sel == 0x19045a25 {
        // recover(bytes32 hash, bytes signature) -> address
        if np_need(n, 2) == 0 {
            return np_rev_empty();
        }
        let o1 = np_arg_boff(inp, n, 1);
        let l1 = np_dn;
        if o1 > n || l1 > n - o1 {
            return np_rev_empty();
        }
        r = np_sig_at(np_arg(inp, 0), inp + o1, n - o1, l1, a);
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret_addr(a);
    }
    if sel == 0x1a86b550 {
        // verify(address signer, bytes32 hash, bytes signature) -> bool
        if np_need(n, 3) == 0 {
            return np_rev_empty();
        }
        let o2 = np_arg_boff(inp, n, 2);
        let l2 = np_dn;
        if o2 > n || l2 > n - o2 {
            return np_rev_empty();
        }
        r = np_sig_at(np_arg(inp, 1), inp + o2, n - o2, l2, a);
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret64(hd_eq(a, np_arg_addr(inp, 0), 20));
    }
    if (sel == 0x6c0c731e || sel == 0x5f6fc5b7) && tempo_at(Fork.T6) {
        // verifyKeychain / verifyKeychainAdmin(address account, bytes32 hash, bytes signature) -> bool
        if np_need(n, 3) == 0 {
            return np_rev_empty();
        }
        let o3 = np_arg_boff(inp, n, 2);
        let l3 = np_dn;
        if o3 > n || l3 > n - o3 {
            return np_rev_empty();
        }
        r = np_sv_kc_at(np_arg_addr(inp, 0), np_arg(inp, 1), inp + o3, n - o3, l3, sel == 0x5f6fc5b7);
        if r == PcStatus.Ok && np_sv_dg != 0 {
            r = np_sv_dg_at(np_arg_addr(inp, 0), np_arg(inp, 1), inp + o3, n - o3, l3);
        }
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret64(np_flag);
    }
    if sel == 0x8a4c1645 && tempo_at(Fork.T14) {
        // verifyConfigurableAccount(address account, bytes32 hash, bytes signature) -> bool (T14)
        if np_need(n, 3) == 0 {
            return np_rev_empty();
        }
        let o4 = np_arg_boff(inp, n, 2);
        let l4 = np_dn;
        if o4 > n || l4 > n - o4 {
            return np_rev_empty();
        }
        r = np_ca_vsig_at(np_arg_addr(inp, 0), np_arg(inp, 1), inp + o4, n - o4, l4);
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret64(np_flag);
    }
    return np_unknown_sel(sel);
}


var np_zf_addr: u64;      // np_zfa_at() once np_zf_a ran
var np_zf_ok: u64;        // 1 once np_zf_a ran
var np_zfab: [u8; 32];    // the account 0x5af2 00.. (20), then zeros
var np_zfb: [u8; 32];     // a copy of np_zf_addr's 32 bytes (np_zf_a), for checked readers

@total @span(return, 32) fn np_zfa_at() -> u64 {
    return bufaddr(np_zfab);
}

@once @total fn np_zf_a() -> u64 {
    if np_zf_ok == 0 {
        np_zf_ok = 1;
        np_put20(np_zfa_at(), 0x5af20000);
        np_zf_addr = np_zfa_at();
        np_put20(bufaddr(np_zfb), 0x5af20000);  // the same 20 bytes: 5a f2, then zeros
    }
    return np_zf_addr;
}

// ---- TIP403Registry mutators (tip403_registry/mod.rs) ------------------------

// The model's is_virtual input at the key word k0 (TIP-1022, from T3; the
// generated module's per-key host reading, node input ... host).
@total fn np_403_virtual(k0: u64) -> u64 {
    let p = np_pb(57);
    w_to_be(p, 0, k0);
    return tempo_at(Fork.T3) && np_is_virtual(p + 12);
}

// setReceivePolicy's host (the model's invalid_recovery_authority input):
// the recovery authority at a + 96 is a precompile or virtual.
@total fn np_403_recv_host(a: u64) -> PcStatus {
    let p = np_pb(57);
    w_to_be(p, 0, a + 96);
    tlg_tip403_registry_in_invalid_recovery_authority = tp_is_precompile(a + 96) || np_is_virtual(p + 12);
    tlg_tip403_registry_in_factory_is_tip20 = 0;
    return PcStatus.Ok;
}

// tokenTransferPolicyId's host (the model's factory_is_tip20 input):
// TIP20Factory::is_tip20 of the token at a, its prefix and then its code
// (a metered account load).
@total fn np_403_tip20(a: u64) -> PcStatus {
    let p = np_pb(57);
    w_to_be(p, 0, a);
    tlg_tip403_registry_in_factory_is_tip20 = 0;
    if np_is_tip20(p + 12) == 0 {
        return PcStatus.Ok;
    }
    let r = np_acct_code(p + 12);
    if r != PcStatus.Ok {
        return r;
    }
    tlg_tip403_registry_in_factory_is_tip20 = np_flag != 0;
    return PcStatus.Ok;
}

// Per-element input host for the source migration batch. k0 is the
// internal word key, NOT a pointer to ABI bytes. Consume it before any
// result write (the generated getter may pass the same word as d/k0).
// Guard the full TIP-20 prefix BEFORE the fallible metered account load;
// a prefix miss is ordinary false, not OOG, even with no account gas left.
// This helper needs no generated state; the scalar ABI host is separate.
@total fn np_403_migration_tip20(k0: u64) -> PcStatus {
    let p = np_pb(57);
    w_to_be(p, 0, k0);
    np_flag = 0;
    if np_is_tip20(p + 12) == 0 {
        return PcStatus.Ok;
    }
    return np_acct_code(p + 12);
}

// ---- TIP20Factory 0x20fc.. (tip20_factory/mod.rs, dispatch.rs) ------------
// createToken, createToken with logoURI (T5+, an empty logoURI only),
// isTIP20, getTokenAddress. The factory has no storage of its own; a token
// is deployed at 0x20c0 || 10 zero bytes || keccak(pad(sender) || salt)[..8]
// and initialized by TIP20Token::initialize (tip20/mod.rs): code 0xef
// (code deposit gas), name 2 / symbol 3 / currency 4 as Solidity strings
// (T5+ store_bytes_like reads the base slot first for tail cleanup),
// quote_token 6, next_quote_token at slot 7 offset 0 and, before T9,
// transfer_policy_id at slot 7 offset 20 (packed: read-modify-write), from
// T9 the TIP-403 token_transfer_policies[token] = { ALLOW_ALL, is_set },
// supply_cap 13 = u128 max, role_admins[UNGRANTABLE] = UNGRANTABLE, then
// roles[admin][DEFAULT_ADMIN] = true with RoleMembershipUpdated, and the
// factory's TokenCreated. Strings have no length cap (only the calldata
// bounds them); the verdicts only strict decoding (T11+) gives come from
// pc_abi.tl's decoder first, and answer PcStatus.Uns here.

const TF_E_RESERVED = 0x98387502;    // AddressReserved()
const TF_E_QUOTE = 0xd15b4fe2;       // InvalidQuoteToken()
const TF_E_EXISTS = 0x15ef3a57;      // TokenAlreadyExists(address)
const TF_MAXL = 16777216;            // longest string argument (NP_OUTCAP)
const TF_MAXW = 524288;              // its data words

var tf_inited: u64;
var tf_b: u64;           // scratch words tf_b + 32k, k < 32
var tf_b_buf: [u8; 1024];
var tf_spa: [u64; 8];    // decoded string argument i: data address, length
var tf_sla: [u64; 8];
var tf_sk: [u64; 8];     // where its bytes are: 0 the calldata at tf_so[i], 1 its lossy slot (tf_slot)
var tf_so: [u64; 8];
var tf_tc: [u8; 32];     // TokenCreated's topic
var tf_tr: [u8; 32];     // RoleMembershipUpdated's topic
var tf_tpb: [u8; 128];   // an event's topics
var tf_t_created: u64;
var tf_t_role: u64;
var tf_a: u64;           // factory address: bufaddr(tf_fab)
var tf_fab: [u8; 32];    // 0x20fc 00.. (20), then zeros

@total @span(return, 32) fn tf_fa_at() -> u64 {
    return bufaddr(tf_fab);
}

@once @total fn tf_init() -> u64 {
    if tf_inited == 1 {
        return 0;
    }
    tf_inited = 1;
    tf_b = bufaddr(tf_b_buf);
    np_put32(bufaddr(tf_tc), 0x44f7b8011db3e364, 0x7a530b4ff635726d, 0xe5fafc8fa8ad10f0, 0xf31c0eb9dd52fc65);
    np_put32(bufaddr(tf_tr), 0x4811f35680ba814b, 0xed6b0b926a2949c8, 0xa1000f4f2443cfe9, 0x978745d46a251aec);
    tf_t_created = bufaddr(tf_tc);
    tf_t_role = bufaddr(tf_tr);
    np_put20(tf_fa_at(), 0x20fc0000);
    tf_a = tf_fa_at();
    nd_pool_note(bufaddr(tf_lbb), TF_LBC, ND_P_TF_LP);
    return 0;
}

// The event data buffer, TF_MAXL bytes (np_emit's most), static (bss: only
// the pages written are backed).
var tf_dbb: [u8; TF_MAXL];
@total @span(return, TF_MAXL) fn tf_db() -> u64 {
    return bufaddr(tf_dbb);
}

// The lossy string slots: TF_MAXL bytes for each string argument i < 8,
// static (bss: only the pages a decode writes are backed; tf_init notes the
// pool).
const TF_LBC = 134217728;
var tf_lbb: [u8; TF_LBC];
@total @span(return, TF_LBC) fn tf_lb() -> u64 {
    return bufaddr(tf_lbb);
}

@total @span(return, TF_MAXL) @pre(i < 8) fn tf_slot(i: u64) -> u64 {
    let b = tf_lb();
    return b + TF_MAXL * i;
}

@total @span(return, 32) @pre(k <= 30) fn tf_w(k: u64) -> u64 {
    return bufaddr(tf_b_buf) + 32 * k;
}

// compute_tip20_address(sender, salt) into out20 (32 allocated); the id
// (first 8 hash bytes) is returned.
var tf_ab: [u8; 64];      // tf_addr's preimage: sender (left-padded), salt
@total @span(sender20, 20, salt32, 32, out20, 32) fn tf_addr(sender20: u64, salt32: u64, out20: u64) -> u64 {
    let b = bufaddr(tf_ab);
    hd_zero(b, 12);
    hd_copy(b + 12, sender20, 20);
    hd_copy(b + 32, salt32, 32);
    let h = tf_w(26);
    keccak256(b, 64, h);
    hd_zero(out20, 32);
    store8(out20, 0x20);
    store8(out20 + 1, 0xc0);
    hd_copy(out20 + 12, h, 8);
    return np_be(h, 8);
}



// One dynamic string argument i of inp (n bytes), decoded as alloy does
// (take_indirection, a length word, take_padded_slice): its data address
// into tf_sp and tf_spa[i], its length into tf_sl and tf_sla[i]. 1:
// decoded. 0: a decode error (empty revert): an offset or length word past
// usize, or data past the calldata. 2: a verdict only strict decoding
// (T11+) gives, which pc_abi.tl's decoder answers before this runs: the
// tail's padding past the calldata; also invalid UTF-8 (lossy before T11);
// and a string past TF_MAXL (calldata past 16 MB of memory) or a lossy one
// past it (over 5.5 MB of input; 30M gas buys under 4 MB of memory).
var tf_sp: u64;
var tf_sl: u64;
@total @span(inp, n) @pre(i < 8) fn tf_str(inp: u64, n: u64, i: u64) -> u64 {
    let o = np_arg(inp, i);
    if hd_iszero(o, 24) == 0 {
        return 0;
    }
    let off = np_be(o + 24, 8);
    if off > n {
        return 0;                               // the length word past the calldata
    }
    let c = tf_str_at(inp + off, n - off, i);
    if c == 1 {
        tf_so[i] = 36 + off;
    }
    return c;
}

// tf_str at the offset: q is the calldata less its selector at off (qn
// bytes to the calldata's end): the length word at q + 4, then the data.
@total @span(q, qn) @pre(i < 8) fn tf_str_at(q: u64, qn: u64, i: u64) -> u64 {
    if qn < 36 || hd_iszero(q + 4, 24) == 0 {
        return 0;                               // the length word past the calldata (4 + off + 32 > n)
    }
    let l = np_be(q + 28, 8);
    if l > qn - 36 {
        return 0;
    }
    if l > TF_MAXL {
        return 2;
    }
    if tempo_at(Fork.T11) && l + (32 - l % 32) % 32 > qn - 36 {
        return 2;
    }
    return tf_str_d(q + 36, qn - 36, l, i);
}

// The l data bytes at p (inside its pn): tf_sp / tf_sl and argument i.
@total @span(p, pn) @pre(i < 8 && l <= TF_MAXL) fn tf_str_d(p: u64, pn: u64, l: u64, i: u64) -> u64 {
    if l > pn {
        return 0;                               // unreachable: tf_str_at checked it
    }
    tf_sp = p;
    tf_sl = l;
    let k = 0;
    if tf_utf8(p, l) == 0 {
        if tempo_at(Fork.T11) {
            return 2;
        }
        // String detokenize before T11: String::from_utf8_lossy
        if tf_lossy(p, l, i) == 0 {
            return 2;
        }
        k = 1;
    }
    tf_spa[i] = tf_sp;
    tf_sla[i] = tf_sl;
    tf_sk[i] = k;
    return 1;
}

// String::from_utf8_lossy of p[0..l) into argument i's slot (tf_slot):
// each maximal invalid subpart (a byte that cannot start
// a sequence, or a sequence's valid prefix cut short by a bad or missing
// continuation byte) becomes U+FFFD (EF BF BD). Sets tf_sp / tf_sl; 0 when
// the result would pass TF_MAXL.
@total @span(p, l) @pre(i < 8) fn tf_lossy(p: u64, l: u64, i: u64) -> u64 {
    if l > TF_MAXL / 3 {
        return 0;
    }
    let o = tf_slot(i);
    let m = 0;
    let j = 0;
    let k = 0;                                  // steps: each takes a byte at least, so k <= j
    while j < l && k < l fuel TF_MAXL {
        let r = pa_utf8_step(p, j, l);
        if m > TF_MAXL - 3 {
            return 0;                           // unreachable: m <= 3 j < 3 l <= TF_MAXL
        }
        if (r >> 63) != 0 {
            store8(o + m, 0xef);
            store8(o + m + 1, 0xbf);
            store8(o + m + 2, 0xbd);
            m = m + 3;
            j = r & ((1 << 63) - 1);
        } else {
            let t = 0;
            while t < 4 && j < r && j < l && m < TF_MAXL fuel 4 {
                store8(o + m, load8(p + j));
                m = m + 1;
                j = j + 1;
                t = t + 1;
            }
            if j < r {
                return 0;                       // unreachable: a sequence is at most 4 bytes, inside p[0..l)
            }
        }
        k = k + 1;
    }
    if j < l {
        return 0;                               // unreachable: each step takes a byte
    }
    tf_sp = o;
    tf_sl = m;
    return 1;
}

// Whether p[0..l) is valid UTF-8 (Rust's str::from_utf8: no overlong forms,
// no surrogates, nothing past U+10FFFF). Mainnet block 10,226,008 creates
// a token named "Quoicou\u00e8rge".
// One byte per step: need is the continuation bytes the current sequence
// still expects, first whether the next is its first (bounded by lo/hi).
@total @span(p, l) @pre(l <= TF_MAXL) fn tf_utf8(p: u64, l: u64) -> u64 {
    let j = 0;
    let need = 0;
    let first = 1;
    let lo = 0x80;
    let hi = 0xbf;
    while j < l fuel TF_MAXL {
        let c = load8(p + j);
        if need > 0 {
            if first == 1 {
                if c < lo || c > hi { return 0; }
            } else {
                if c < 0x80 || c > 0xbf { return 0; }
            }
            need = need - 1;
            first = 0;
        } else {
            let k = 0;
            lo = 0x80;
            hi = 0xbf;
            if c < 0x80 {
                k = 0;
            } else if c >= 0xc2 && c <= 0xdf {
                k = 1;
            } else if c >= 0xe0 && c <= 0xef {
                k = 2;
                if c == 0xe0 { lo = 0xa0; }
                if c == 0xed { hi = 0x9f; }
            } else if c >= 0xf0 && c <= 0xf4 {
                k = 3;
                if c == 0xf0 { lo = 0x90; }
                if c == 0xf4 { hi = 0x8f; }
            } else {
                return 0;
            }
            if k > 0 && k >= l - j {        // j + k >= l
                return 0;
            }
            need = k;
            first = 1;
        }
        j = j + 1;
    }
    return 1;
}

// store_bytes_like(bytes, slot s of tok) for a string field of a token:
// np_store_str (pc.tl), FULL.
@total @span(tok, 20, p, l) fn tf_store_str(tok: u64, s: u64, p: u64, l: u64) -> PcStatus {
    let k = tf_w(0);
    np_u64_32(k, s);
    return np_store_str(tok, k, p, l, 1);
}

// One string into the TokenCreated data at d + at (dn bytes): length word
// and padded bytes, the l at p (inside its pn); returns the bytes written,
// 0 when they do not fit.
@total @span(d, dn, p, pn) fn tf_put_str(d: u64, dn: u64, at: u64, p: u64, pn: u64, l: u64) -> u64 {
    if at > dn {
        return 0;
    }
    return tf_put_at(d + at, dn - at, p, pn, l);
}

@total @span(q, qn, p, pn) fn tf_put_at(q: u64, qn: u64, p: u64, pn: u64, l: u64) -> u64 {
    if qn < 32 {
        return 0;
    }
    np_u64_32(q, l);
    let w = tf_put_bytes(q + 32, qn - 32, p, pn, l);
    if w == 0 && l > 0 {
        return 0;
    }
    return wadd(32, w);
}

// l bytes from p (inside its pn) at q (qn bytes), zero-padded to a word:
// the bytes written, 0 when they do not fit.
@total @span(q, qn, p, pn) fn tf_put_bytes(q: u64, qn: u64, p: u64, pn: u64, l: u64) -> u64 {
    if l > pn || l > qn || l > TF_MAXL {
        return 0;
    }
    let pad = (32 - l % 32) % 32;
    if pad > qn - l {
        return 0;
    }
    hd_copy(q, p, l);
    tf_zero_at(q + l, qn - l, pad);
    return l + pad;
}

@total @span(q, qn) fn tf_zero_at(q: u64, qn: u64, pad: u64) -> u64 {
    if pad > qn || pad > 32 {
        return 0;
    }
    return hd_zero(q, pad);
}

// Argument i (tf_str) as the l bytes at p inside its pn, for each use:
// its calldata bytes (inp, n) at tf_so[i], or its lossy slot.
@total @span(inp, n) @pre(i < 8) fn tf_arg_usd(inp: u64, n: u64, i: u64) -> u64 {
    let l = tf_sla[i];
    if tf_sk[i] != 0 {
        let s = tf_slot(i);
        return tf_usd_p(s, TF_MAXL, l);
    }
    let o = tf_so[i];
    if o > n {
        return 0;                               // unreachable: tf_str found it inside
    }
    return tf_usd_p(inp + o, n - o, l);
}

@total @span(p, pn) fn tf_usd_p(p: u64, pn: u64, l: u64) -> u64 {
    if l != 3 || pn < 3 {
        return 0;
    }
    return load8(p) == 0x55 && load8(p + 1) == 0x53 && load8(p + 2) == 0x44;
}

@total @span(tok, 20, inp, n) @pre(i < 8) fn tf_arg_store(tok: u64, s: u64, inp: u64, n: u64, i: u64) -> PcStatus {
    let l = tf_sla[i];
    if tf_sk[i] != 0 {
        let b = tf_slot(i);
        return tf_store_p(tok, s, b, TF_MAXL, l);
    }
    let o = tf_so[i];
    if o > n {
        return np_uns(72);                      // unreachable: tf_str found it inside
    }
    return tf_store_p(tok, s, inp + o, n - o, l);
}

@total @span(tok, 20, p, pn) fn tf_store_p(tok: u64, s: u64, p: u64, pn: u64, l: u64) -> PcStatus {
    if l > pn {
        return np_uns(72);                      // unreachable: tf_str found it inside
    }
    return tf_store_str(tok, s, p, l);
}

@total @span(d, dn, inp, n) @pre(i < 8) fn tf_arg_put(d: u64, dn: u64, at: u64, inp: u64, n: u64, i: u64) -> u64 {
    let l = tf_sla[i];
    if tf_sk[i] != 0 {
        let b = tf_slot(i);
        return tf_put_str(d, dn, at, b, TF_MAXL, l);
    }
    let o = tf_so[i];
    if o > n {
        return 0;                               // unreachable: tf_str found it inside
    }
    return tf_put_str(d, dn, at, inp + o, n - o, l);
}

// is_allowed_logo_uri of argument i (l <= 256).
@total @span(inp, n) @pre(i < 8) fn tf_arg_logo_ok(inp: u64, n: u64, i: u64) -> u64 {
    let l = tf_sla[i];
    if tf_sk[i] != 0 {
        let b = tf_slot(i);
        return tf_logo_ok_p(b, TF_MAXL, l);
    }
    let o = tf_so[i];
    if o > n {
        return 0;                               // unreachable: tf_str found it inside
    }
    return tf_logo_ok_p(inp + o, n - o, l);
}

@total @span(p, pn) fn tf_logo_ok_p(p: u64, pn: u64, l: u64) -> u64 {
    if l > pn || l > 256 {
        return 0;
    }
    return np_logo_ok(p, l);
}

// write_logo_uri of argument i (l <= 256) on tok (np_t20_write_logo).
@total @span(tok, 20, caller20, 20, inp, n) @pre(i < 8) fn tf_arg_logo_w(tok: Tip20Addr, caller20: u64, inp: u64, n: u64, i: u64) -> PcStatus {
    let l = tf_sla[i];
    if tf_sk[i] != 0 {
        let b = tf_slot(i);
        return tf_logo_w_p(tok, caller20, b, TF_MAXL, l);
    }
    let o = tf_so[i];
    if o > n {
        return np_uns(72);                      // unreachable: tf_str found it inside
    }
    return tf_logo_w_p(tok, caller20, inp + o, n - o, l);
}

@total @span(tok, 20, caller20, 20, p, pn) fn tf_logo_w_p(tok: Tip20Addr, caller20: u64, p: u64, pn: u64, l: u64) -> PcStatus {
    if l > pn || l > 256 {
        return np_uns(72);                      // unreachable: tf_str found it inside, np_factory_rest checked l
    }
    return np_t20_write_logo(tok, caller20, p, l);
}

// TIP20Token::initialize(sender, name, symbol, currency, quote, admin) at tok.
@total @span(tok, 20, sender20, 20, inp, n, quote20, 20, admin20, 20) fn tf_initialize(tok: u64, sender20: u64, inp: u64, n: u64, quote20: u64, admin20: u64) -> PcStatus {
    let r = np_use(gp(GP_CODE_DEPOSIT));
    if r != PcStatus.Ok {
        return r;
    }
    let aw = np_tw(29);
    w_from_be(aw, tok, 0, 20);
    let ai = sx_slot(aw);
    if ai >= SX_MAXA {
        return np_uns(74);                      // unreachable: sx_slot halts when full
    }
    let cb = sx_halloc(1);
    store8(cb, 0xef);
    sx_make_live(ai);
    sx_set_code(ai, cb, 1);
    let i = 0;
    while i < 3 fuel 3 {
        r = tf_arg_store(tok, 2 + i, inp, n, i);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    let k = tf_w(3);
    let v = tf_w(4);
    np_u64_32(k, 6);
    hd_zero(v, 12);
    hd_copy(v + 12, quote20, 20);
    r = np_sstore(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    np_u64_32(k, 7);
    r = np_sload(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(v + 12, quote20, 20);
    r = np_sstore(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    np_u64_32(k, 13);
    hd_zero(v, 16);
    let j = 16;
    while j < 32 fuel 16 {
        store8(v + j, 0xff);
        j = j + 1;
    }
    r = np_sstore(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    if tempo_at(Fork.T9) {
        hd_map(k, tok, 20, 4);
        hd_zero(v, 32);
        store8(v + 23, 1);
        store8(v + 31, 1);
        let a4 = tf_w(8);
        hd_zero(a4, 32);
        store8(a4, 0x40);
        store8(a4 + 1, 0x3c);
        r = np_sstore(a4, k, v);
    } else {
        np_u64_32(k, 7);
        r = np_sload(tok, k, v);
        if r != PcStatus.Ok {
            return r;
        }
        hd_zero(v + 4, 8);
        store8(v + 11, 1);
        r = np_sstore(tok, k, v);
    }
    if r != PcStatus.Ok {
        return r;
    }
    let ff = tf_w(5);
    j = 0;
    while j < 32 fuel 32 {
        store8(ff + j, 0xff);
        j = j + 1;
    }
    hd_map(k, ff, 32, 1);
    r = np_sstore(tok, k, ff);
    if r != PcStatus.Ok {
        return r;
    }
    let rb = tf_w(6);
    hd_map(rb, admin20, 20, 0);
    let z = tf_w(7);
    hd_zero(z, 32);
    hd_map2(k, z, 32, rb);
    np_u64_32(v, 1);
    r = np_sstore(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    let tp = bufaddr(tf_tpb);
    hd_copy(tp, bufaddr(tf_tr), 32);
    hd_zero(tp + 32, 32);
    hd_zero(tp + 64, 12);
    hd_copy(tp + 76, admin20, 20);
    hd_zero(tp + 96, 12);
    hd_copy(tp + 108, sender20, 20);
    return np_emit(tok, 4, tp, v, 32);
}

// Decodes the string arguments name, symbol, currency (and with lg the
// logoURI, argument 6) into tf_spa / tf_sla (tf_sk, tf_so): PcStatus.Ok, a decode error's empty
// revert, or PcStatus.Uns for a strict-only verdict (tf_str 2).
@total @span(inp, n) fn tf_args(inp: u64, n: u64, lg: u64) -> PcStatus {
    let c = 0;
    let bad = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let a = i;
        if i == 3 {
            a = 6;
        }
        if i < 3 || lg == 1 {
            c = tf_str(inp, n, a);
            if c == 0 {
                return np_rev_empty();
            }
            if c == 2 {
                bad = 1;
            }
        }
        i = i + 1;
    }
    if bad == 1 {
        return np_uns(71);                      // unreachable: pc_abi.tl rejects these first, or past TF_MAXL (tf_str)
    }
    return PcStatus.Ok;
}

@total @span(sender20, 20, inp, n) fn tf_create(sender20: u64, inp: u64, n: u64) -> PcStatus {
    if np_need(n, 6) == 0 {
        return np_rev_empty();
    }
    let i = 0;
    let ms = tf_args(inp, n, 0);
    if ms != PcStatus.Ok {
        return ms;
    }
    ms = np_mut();
    if ms != PcStatus.Ok {
        return ms;
    }
    let quote = np_arg_addr(inp, 3);
    let admin = np_arg_addr(inp, 4);
    let salt = np_arg(inp, 5);
    let tok = tf_w(10);
    let id = tf_addr(sender20, salt, tok);
    let r = np_acct_code(tok);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag == 1 {
        np_rev(TF_E_EXISTS);
        let npo1 = np_o();
        hd_zero(npo1 + 4, 12);
        hd_copy(npo1 + 16, tok, 20);
        np_out_len = 36;
        return PcStatus.Rev;
    }
    if np_is_tip20(quote) == 0 {
        return np_rev(TF_E_QUOTE);
    }
    r = np_acct_code(quote);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag == 0 {
        return np_rev(TF_E_QUOTE);
    }
    if tf_arg_usd(inp, n, 2) == 1 {
        r = np_t20_is_usd(quote);
        if r != PcStatus.Ok {
            return r;
        }
        if np_flag == 0 {
            return np_rev(TF_E_QUOTE);
        }
    }
    if id < 1024 {
        return np_rev(TF_E_RESERVED);
    }
    r = tf_initialize(tok, sender20, inp, n, quote, admin);
    if r != PcStatus.Ok {
        return r;
    }
    // TokenCreated(token indexed, name, symbol, currency, quoteToken, admin, salt)
    let d = tf_db();
    let at = 6 * 32;
    hd_zero(d, at);
    i = 0;
    while i < 3 fuel 3 {
        np_u64_32(d + 32 * i, at);
        let w = tf_arg_put(d, TF_MAXL, at, inp, n, i);
        if w == 0 {
            return np_uns(72);                  // unreachable: under 8 MB of calldata (30M gas) decode to under 16 MB
        }
        at = wadd(at, w);
        i = i + 1;
    }
    if at > TF_MAXL {
        return np_uns(72);                      // unreachable: tf_put_str keeps it inside
    }
    hd_copy(d + 96 + 12, quote, 20);
    hd_copy(d + 128 + 12, admin, 20);
    hd_copy(d + 160, salt, 32);
    let tp = bufaddr(tf_tpb);
    hd_copy(tp, bufaddr(tf_tc), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, tok, 20);
    let fa = tf_w(21);
    hd_zero(fa, 32);
    store8(fa, 0x20);
    store8(fa + 1, 0xfc);
    r = np_emit(fa, 2, tp, d, at);
    if r != PcStatus.Ok {
        return r;
    }
    return np_ret_addr(tok);
}

// getTokenAddress's host (the generated module's token_id input): the id
// of compute_tip20_address(sender at a, salt at a + 32).
@total fn tf_addr_host(a: u64) -> PcStatus {
    tf_init();
    let s20 = tf_w(28);
    w_to_be(s20, 0, a);
    let salt = tf_w(29);
    w_to_be(salt, 0, wadd(a, 32));         // a: the arguments, an arena pointer
    let t = tf_w(10);
    tlg_tip20_factory_node_in_token_id = tf_addr(s20 + 12, salt, t);
    return PcStatus.Ok;
}

// The factory's selectors the generated module (pc_lg_tip20_factory_node.tl,
// examples/precompiles/tip20_factory_node.tl: isTIP20, getTokenAddress) does
// not run: it has charged the input, checked the selector's ABI and found
// sel none of its own.
@total @span(caller20, 20, inp, n) fn np_factory_rest(caller20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    tf_init();
    let r = PcStatus.Ok;
    if sel == 0x68130445 {
        return tf_create(caller20, inp, n);
    }
    if sel == 0x5323d222 && tempo_at(Fork.T5) {
        // createToken(..., logoURI): an empty logoURI is createToken.
        if np_need(n, 7) == 0 {
            return np_rev_empty();
        }
        r = tf_args(inp, n, 1);
        if r != PcStatus.Ok {
            return r;
        }
        // mutate rejects a static call first; create_token_with_logo then
        // runs validate_logo_uri up front (no gas), create_token, and
        // write_logo_uri on the new token
        r = np_mut();
        if r != PcStatus.Ok {
            return r;
        }
        let ll = tf_sla[6];
        if ll > 256 {
            return np_rev(E_LOGO_LONG);
        }
        if ll > 0 && tf_arg_logo_ok(inp, n, 6) == 0 {
            return np_rev(E_LOGO_BAD);
        }
        r = tf_create(caller20, inp, n);
        if r != PcStatus.Ok || ll == 0 {
            return r;
        }
        let tok = tf_w(30);
        hd_copy(tok, np_o() + 12, 20);
        if np_is_tip20(tok) == 0 {
            // unreachable: tf_create returns a TIP-20 address; the check
            // proves tok a Tip20Addr (the reference's from_address)
            return np_rev_empty();
        }
        r = tf_arg_logo_w(tok, caller20, inp, n, 6);
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret_addr(tok);
    }
    // createToken(..., logoURI) before T5, or not in ITIP20Factory
    return np_unknown_sel(sel);
}

