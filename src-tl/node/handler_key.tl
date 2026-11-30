// The access-key keychain of the 0x76 handler: keychain slot loads and
// call scopes (hd_kload, hd_scopes), the transient keychain context and
// validation (hd_kc_transient, hd_kc_validate) and spending limits
// (hd_kc_row, hd_kc_spend, hd_kc_refund). Moved out of node/handler.tl,
// whose globals and helpers these use; checked (no @legacy).

@deterministic;

// SLOAD of keychain slot k32 into v32, metered.
@effect(rawstate) @span(k32, 32, v32, 32) fn hd_kload(k32: u64, v32: u64) -> u64 {
    let e = hd_ent(hd_akc(), k32);
    if sx_warm_slot(e) {
        hd_sc_gas = wadd(hd_sc_gas, gp(GP_COLD_SLOAD));
    } else {
        hd_sc_gas = wadd(hd_sc_gas, gp(GP_WARM));
    }
    w_to_be(v32, 0, sx_ent(e) + 40);
    return 0;
}

// Walks the calls of the current tx for (account20, hd_kid).
@grant(rawstate) @span(acct20, 20) fn hd_scopes(acct20: u64) -> u64 {
    hd_sc_gas = 0;
    hd_sc_fail = 0;
    let b = hd_bp() + 256;
    hd_copy(b, acct20, 20);
    hd_copy(b + 20, hd_kidp(), 20);
    let kh = hd_xw(14);
    keccak256(b, 40, kh);
    let base = hd_xw(15);
    hd_map(base, kh, 32, HD_KC_SCOPES);
    let v = hd_xw(16);
    let s1 = hd_xw(17);
    let s2 = hd_xw(18);
    let ts = hd_xw(19);
    let k = 0;
    while k < hd_ncalls && k < HD_MAXC fuel HD_MAXC {
        hd_kload(base, v);
        if load8(v + 31) != 0 {
            if hd_cto[k] == 0 {
                hd_sc_fail = 1;
                return 0;
            }
            let tg = hd_cto_at(k);
            hd_add32(s1, base, 2);
            hd_map2(s2, tg, 20, s1);
            hd_kload(s2, v);
            if hd_iszero(v, 32) {
                hd_sc_fail = 1;
                return 0;
            }
            hd_add32(s1, base, 3);
            hd_map2(ts, tg, 20, s1);
            hd_kload(ts, v);
            if hd_iszero(v, 32) == 0 {
                if hd_clen[k] < 4 {
                    hd_sc_fail = 1;
                    return 0;
                }
                let sel = hd_cdata_at(k, 4);
                hd_add32(s1, ts, 1);
                hd_map2(s2, sel, 4, s1);
                hd_kload(s2, v);
                if hd_iszero(v, 32) {
                    hd_sc_fail = 1;
                    return 0;
                }
                let ss = hd_xw(20);
                hd_add32(s1, ts, 2);
                hd_map2(ss, sel, 4, s1);
                hd_kload(ss, v);
                if hd_iszero(v, 32) == 0 {
                    if hd_clen[k] < 36 {
                        hd_sc_fail = 1;
                        return 0;
                    }
                    let sa = hd_cdata_at(k, 36);
                    if hd_iszero(sa + 4, 12) == 0 {
                        hd_sc_fail = 1;
                        return 0;
                    }
                    hd_add32(s1, ss, 1);
                    hd_map2(s2, sa + 16, 20, s1);
                    hd_kload(s2, v);
                    if hd_iszero(v, 32) {
                        hd_sc_fail = 1;
                        return 0;
                    }
                }
            }
        }
        k = k + 1;
    }
    return 0;
}

@span(return, 32) fn hd_kct() -> u64 {
    if hd_kc_topic == 0 { rt_fatal(95); return 0; }
    return hd_kc_topic;
}

@once fn hd_kc_init() -> u64 {
    if hd_kc_topic != 0 {
        return 0;
    }
    hd_kc_topic = nd_alloc(32);
    let t = hd_kct();
    hd_put64be(t, 0xe0815e3aaadddf4d);
    hd_put64be(t + 8, 0xd75bde97fc060f0c);
    hd_put64be(t + 16, 0x38afe18e87a169be);
    hd_put64be(t + 24, 0x86a3f5c28247f192);
    return 0;
}

// Transient keychain context the TIP-20 precompile reads (set_tx_origin in
// resolve_fee_context, set_transaction_key in prepare_keychain).
@grant(rawstate) @span(origin20, 20) fn hd_kc_transient(origin20: u64) -> u64 {
    let aw = hd_xw(13);
    w_from_be(aw, hd_a_kc, 0, 20);
    let ai = sx_slot(aw);
    let kw = hd_xw(12);
    let vw = hd_xw(11);
    w_set64(kw, HD_KC_ORIGIN);
    w_from_be(vw, origin20, 0, 20);
    let e = sx_sfind(1, ai, kw, 1);
    if e == 0 {
        rt_fatal(95); return 0;
    }
    if e > SX_MAXT {
        rt_fatal(95); return 0;
    }
    sx_t_write(e - 1, vw);
    if hd_kc_on == 1 {
        w_set64(kw, HD_KC_TKEY);
        w_from_be(vw, hd_kid, 0, 20);
        let e2 = sx_sfind(1, ai, kw, 1);
        if e2 == 0 {
            rt_fatal(95); return 0;
        }
        if e2 > SX_MAXT {
            rt_fatal(95); return 0;
        }
        sx_t_write(e2 - 1, vw);
        // prepare_keychain's validate_keychain_authorization loads
        // keys[origin][key] through the journal: the row is warm afterwards.
        let s0 = hd_xw(12);
        hd_map(s0, origin20, 20, HD_KC_KEYS);
        let ks = hd_xw(11);
        hd_map2(ks, hd_kidp(), 20, s0);
        hd_sload(hd_akc(), ks, hd_xw(10));
    }
    return 0;
}

// A key's generation (tl0c/taint.tl): revocation ends it. The keychain
// precompile's revokeKey is generated code (node/pc_lg_account_keychain.tl)
// reached only through the precompile dispatcher, so np_dispatch (every
// precompile call) is the ender. What hd_kc_row read of the key (whether it
// enforces limits, and where its limit row is) is a KcRow only hd_kc_row
// makes, and a KcRow read after a call that may reach a precompile is 212,
// kept in a global 213. Every use reads it again after the calls: the fee
// refund after the tx's calls (hd_fee_post) calls hd_kc_row anew, which
// sees a revoked key's record (revoke_key writes enforce_limits false) as
// one with no limits, as the reference's refund_spending_limit skips a
// revoked key.
gen KcKey ends by np_dispatch;
unit KcRow = hd_kc_row until KcKey;

// The limit row of (sender, hd_kid, token) into st32; returns 1 when the key
// enforces limits.
@grant(rawstate) @span(sender20, 20, token20, 20, st32, 32) fn hd_kc_row(sender20: u64, token20: u64, st32: u64) -> KcRow {
    let s0 = hd_xw(12);
    hd_map(s0, sender20, 20, HD_KC_KEYS);
    let ks = hd_xw(11);
    hd_map2(ks, hd_kidp(), 20, s0);
    let v = hd_xw(10);
    hd_sload(hd_akc(), ks, v);
    if load8(v + 22) == 0 {
        return 0;
    }
    let b = hd_bp() + 256;
    hd_copy(b, sender20, 20);
    hd_copy(b + 20, hd_kidp(), 20);
    let lk = hd_xw(9);
    keccak256(b, 40, lk);
    hd_map(s0, lk, 32, HD_KC_LIMITS);
    hd_map2(st32, token20, 20, s0);
    return 1;
}

// prepare_keychain's existing-key path (handler.rs; AccountKeychain
// validate_keychain_authorization / load_active_key): keys[sender][hd_kid]
// must not be revoked, must exist (expiry != 0) and be unexpired at now;
// from T1, or with a key authorization, its type must be the tx's signature
// type; with a key authorization (T6 admin delegation) it must be an admin
// key (from T14 no stored key acts as admin). Returns 0 or the hd_inv reason.
@grant(rawstate) @span(sender20, 20) fn hd_kc_validate(sender20: u64, now: u64, otype: u64, has_ka: u64) -> u64 {
    let s0 = hd_xw(12);
    hd_map(s0, sender20, 20, HD_KC_KEYS);
    let ks = hd_xw(11);
    hd_map2(ks, hd_kidp(), 20, s0);
    let v = hd_xw(10);
    hd_sload(hd_akc(), ks, v);
    if load8(v + 21) != 0 {
        return 60;                   // KeyAlreadyRevoked
    }
    let expiry = 0;
    let i = 23;
    while i < 31 fuel 8 {
        expiry = (expiry << 8) | load8(v + i);
        i = i + 1;
    }
    if expiry == 0 {
        return 61;                   // KeyNotFound
    }
    if now >= expiry {
        return 62;                   // KeyExpired
    }
    if (has_ka || tempo_at(Fork.T1)) && load8(v + 31) != otype {
        // accepts_signature_type: a primitive key also takes its migrated
        // delegate's owner quorum (a nonzero commitment, read now; T14)
        let kw = hd_xw(9);
        w_from_be(kw, hd_kid, 0, 20);
        if otype != 3 || load8(v + 31) == 3 || tp_root_key_retired(sx_slot(kw)) == 0 {
            return 63;               // SignatureTypeMismatch
        }
    }
    if has_ka {
        let adm = load8(v + 20) != 0;
        if tempo_at(Fork.T14) {
            adm = 0;
        }
        if adm == 0 {
            return 64;               // AccessKeyCannotAuthorizeOtherKeys
        }
        if hd_ka_deleg && load8(v + 31) != hd_ka_sigty {
            return 65;               // KeyAuthorizationNotSignedByRoot
        }
    }
    return 0;
}

// Spends amount (word) of token from the key's limit; 1 = SpendingLimitExceeded.
@grant(rawstate) @span(sender20, 20, token20, 20) fn hd_kc_spend(sender20: Addr20, token20: Addr20, amount: AmountW) -> u64 {
    hd_kc_init();
    let st = hd_xw(8);
    if hd_kc_row(sender20, token20, st) == 0 {
        return 0;
    }
    let rem = hd_xw(7);
    hd_sload(hd_akc(), st, rem);
    if tempo_before(Fork.T3) {
        // pre-T3 verify_and_update_spending: the row is only its remaining
        // word (no period) and no AccessKeySpend event is emitted
        let r0 = hd_xw(4);
        w_from_be(r0, rem, 0, 32);
        if w_gt(amount, r0) {
            return 1;
        }
        w_sub(r0, r0, amount);
        let o0 = hd_xw(3);
        w_to_be(o0, 0, r0);
        hd_sstore(hd_akc(), st, o0);
        return 0;
    }
    let st1 = hd_xw(6);
    hd_add32(st1, st, 1);
    let pk = hd_xw(5);
    hd_sload(hd_akc(), st1, pk);
    let periodic = hd_iszero(pk + 8, 8) == 0;
    let rw = hd_xw(4);
    w_from_be(rw, rem, 0, 32);
    if periodic {
        if tempo_at(Fork.T7) && hd_is_max32(rem) {
            w_zero(rw);
        }
        let pend = (load8(pk) << 56) | (load8(pk + 1) << 48) | (load8(pk + 2) << 40) | (load8(pk + 3) << 32) | (load8(pk + 4) << 24) | (load8(pk + 5) << 16) | (load8(pk + 6) << 8) | load8(pk + 7);
        let now = load64(hd_envp() + BE_TIMESTAMP);
        let period = (load8(pk + 8) << 56) | (load8(pk + 9) << 48) | (load8(pk + 10) << 40) | (load8(pk + 11) << 32) | (load8(pk + 12) << 24) | (load8(pk + 13) << 16) | (load8(pk + 14) << 8) | load8(pk + 15);
        if now >= pend && period != 0 {
            // compute_next_period_end (saturating): remaining = max,
            // period_end advances by whole periods past now
            let elapsed = now - pend;
            let np = elapsed / period;
            if np < TP_MAX {
                np = np + 1;
            }
            let adv = TP_MAX;
            if np <= TP_MAX / period {
                adv = period * np;
            }
            let ne = TP_MAX;
            if adv <= TP_MAX - pend {
                ne = pend + adv;
            }
            hd_put64be(pk, ne);
            hd_sstore(hd_akc(), st1, pk);
            w_zero(rw);
            w_from_be(rw, pk, 16, 16);
        }
    }
    if w_gt(amount, rw) {
        return 1;
    }
    w_sub(rw, rw, amount);
    let out = hd_xw(3);
    w_to_be(out, 0, rw);
    let ev = hd_bp() + 320;
    hd_copy(ev + 32, out, 32);
    if periodic && tempo_at(Fork.T7) && w_is_zero(rw) {
        let i = 0;
        while i < 32 fuel 32 {
            store8(out + i, 255);
            i = i + 1;
        }
    }
    hd_sstore(hd_akc(), st, out);
    // AccessKeySpend(account, publicKey, token indexed; amount, remainingLimit)
    let tp = hd_bp() + 384;
    hd_zero(tp, 128);
    hd_copy(tp, hd_kct(), 32);
    hd_copy(tp + 44, sender20, 20);
    hd_copy(tp + 76, hd_kidp(), 20);
    w_to_be(ev, 0, amount);
    let bf = hd_bufp();
    hd_copy(bf, tp, 96);
    hd_copy(bf + 96, token20, 0);
    hd_zero(bf + 96, 12);
    hd_copy(bf + 108, token20, 20);
    hd_lg_add(hd_akc(), 4, bf, ev, 64);
    return 0;
}

@grant(rawstate) @span(sender20, 20, token20, 20) fn hd_kc_refund(sender20: Addr20, token20: Addr20, amount: AmountW) -> u64 {
    if tempo_before(Fork.T1C) || w_is_zero(amount) {
        return 0;
    }
    let st = hd_xw(8);
    if hd_kc_row(sender20, token20, st) == 0 {
        return 0;
    }
    let rem = hd_xw(7);
    hd_sload(hd_akc(), st, rem);
    if tempo_before(Fork.T3) {
        // pre-T3 refund_spending_limit: remaining saturating_add amount
        let r0 = hd_xw(4);
        w_from_be(r0, rem, 0, 32);
        let c0 = hd_xw(3);
        w_add(c0, r0, amount);
        if w_lt(c0, r0) {
            store64(c0, TP_MAX); store64(c0 + 8, TP_MAX); store64(c0 + 16, TP_MAX); store64(c0 + 24, TP_MAX);
        }
        let o0 = hd_xw(1);
        w_to_be(o0, 0, c0);
        hd_sstore(hd_akc(), st, o0);
        return 0;
    }
    let st1 = hd_xw(6);
    hd_add32(st1, st, 1);
    let pk = hd_xw(5);
    hd_sload(hd_akc(), st1, pk);
    let periodic = hd_iszero(pk + 8, 8) == 0;
    let rw = hd_xw(4);
    w_from_be(rw, rem, 0, 32);
    if tempo_at(Fork.T7) && periodic && hd_is_max32(rem) {
        w_copy(rw, amount);
    } else {
        let c = hd_xw(3);
        w_add(c, rw, amount);
        if w_lt(c, rw) {
            store64(c, TP_MAX); store64(c + 8, TP_MAX); store64(c + 16, TP_MAX); store64(c + 24, TP_MAX);
        }
        w_copy(rw, c);
    }
    let mx = hd_xw(2);
    w_zero(mx);
    w_from_be(mx, pk, 16, 16);
    if w_is_zero(mx) == 0 && w_gt(rw, mx) {
        w_copy(rw, mx);
    }
    let out = hd_xw(1);
    w_to_be(out, 0, rw);
    hd_sstore(hd_akc(), st, out);
    return 0;
}
