// Transaction objects of the node's Ethereum JSON-RPC (eth_getTransactionBy*,
// eth_getBlockBy*(full=true)) exactly as the Rust tempo node serves them:
// alloy_rpc_types_eth::Transaction<TempoTxEnvelope> through serde_json, over
// a decoded tx pool slot (codec.tl, tempo.tl). Written with node/rpc_json.tl's
// rj_* writer as one value at its current position.
//
// The shapes (tempoxyz/tempo crates/primitives/src/transaction, alloy):
// - every type: the envelope's fields, then hash, blockHash, blockNumber,
//   transactionIndex, from, gasPrice (the effective price, only for types
//   without a gasPrice of their own: min(maxFeePerGas, baseFee +
//   maxPriorityFeePerGas)) and blockTimestamp;
// - legacy: chainId only with EIP-155, v as encoded (no yParity); 0x1, 0x2,
//   0x4: yParity and v (both the parity); 0x4: authorizationList entries
//   {chainId, address, nonce, yParity, r, s};
// - integers (U256 r and s included) are quantities; B256, addresses and bytes
//   are data;
// - 0x76: calls ({to, value, input, data: null}), nonceKey, feeToken,
//   feePayerSignature ({r, s, yParity, v}), validBefore / validAfter (null for
//   none), keyAuthorization (KeyAuthorization flattened with its signature;
//   limits / allowedCalls / witness / account null when absent, period 0x0
//   when absent, empty selectorRules and recipients omitted),
//   aaAuthorizationList ({chainId, address, nonce, signature}) and signature;
// - signatures: secp256k1 {type, r, s, yParity, v} (r, s quantities); p256
//   {type, r, s, pubKeyX, pubKeyY, preHash}; webAuthn {type, r, s, pubKeyX,
//   pubKeyY, webauthnData}; keychain {userAddress, signature, version: v1|v2,
//   keyId}; a configurable account signature is the hex of its RLP (without
//   the 0x05 type byte). keyId is KeychainSignature's cached access key: the
//   recovered key for the transaction's own signature (recovering the sender
//   computes it), null inside aaAuthorizationList (what a block read back from
//   storage serves: a node that validated the transaction in its own pool
//   serves the key it cached there until it restarts) and for a V1 keychain
//   over a configurable account (key_id() refuses it).
//
// Needs codec.tl, tempo.tl, sig.tl and rpc_json.tl;
// the caller sets rx_kid_ok = tx_keyid(t, rx_kid) (sighash.tl) first.

@deterministic;

var rx_k_type: [u8; 8] = "type";
var rx_k_chainid: [u8; 8] = "chainId";
var rx_k_nonce: [u8; 8] = "nonce";
var rx_k_gasprice: [u8; 16] = "gasPrice";
var rx_k_gas: [u8; 8] = "gas";
var rx_k_maxfee: [u8; 16] = "maxFeePerGas";
var rx_k_maxprio: [u8; 24] = "maxPriorityFeePerGas";
var rx_k_to: [u8; 8] = "to";
var rx_k_value: [u8; 8] = "value";
var rx_k_input: [u8; 8] = "input";
var rx_k_data: [u8; 8] = "data";
var rx_k_accesslist: [u8; 16] = "accessList";
var rx_k_address: [u8; 8] = "address";
var rx_k_storagekeys: [u8; 16] = "storageKeys";
var rx_k_authlist: [u8; 24] = "authorizationList";
var rx_k_r: [u8; 8] = "r";
var rx_k_s: [u8; 8] = "s";
var rx_k_v: [u8; 8] = "v";
var rx_k_yparity: [u8; 8] = "yParity";
var rx_k_hash: [u8; 8] = "hash";
var rx_k_blockhash: [u8; 16] = "blockHash";
var rx_k_blocknumber: [u8; 16] = "blockNumber";
var rx_k_txindex: [u8; 24] = "transactionIndex";
var rx_k_from: [u8; 8] = "from";
var rx_k_blockts: [u8; 16] = "blockTimestamp";
var rx_k_feetoken: [u8; 16] = "feeToken";
var rx_k_calls: [u8; 8] = "calls";
var rx_k_noncekey: [u8; 16] = "nonceKey";
var rx_k_feepayersig: [u8; 24] = "feePayerSignature";
var rx_k_validbefore: [u8; 16] = "validBefore";
var rx_k_validafter: [u8; 16] = "validAfter";
var rx_k_keyauth: [u8; 24] = "keyAuthorization";
var rx_k_aaauthlist: [u8; 24] = "aaAuthorizationList";
var rx_k_signature: [u8; 16] = "signature";
var rx_k_keytype: [u8; 8] = "keyType";
var rx_k_keyid: [u8; 8] = "keyId";
var rx_k_expiry: [u8; 8] = "expiry";
var rx_k_limits: [u8; 8] = "limits";
var rx_k_token: [u8; 8] = "token";
var rx_k_limit: [u8; 8] = "limit";
var rx_k_period: [u8; 8] = "period";
var rx_k_allowedcalls: [u8; 16] = "allowedCalls";
var rx_k_target: [u8; 8] = "target";
var rx_k_selrules: [u8; 16] = "selectorRules";
var rx_k_selector: [u8; 16] = "selector";
var rx_k_recipients: [u8; 16] = "recipients";
var rx_k_witness: [u8; 8] = "witness";
var rx_k_isadmin: [u8; 8] = "isAdmin";
var rx_k_account: [u8; 8] = "account";
var rx_k_pubkeyx: [u8; 8] = "pubKeyX";
var rx_k_pubkeyy: [u8; 8] = "pubKeyY";
var rx_k_prehash: [u8; 8] = "preHash";
var rx_k_wadata: [u8; 16] = "webauthnData";
var rx_k_useraddr: [u8; 16] = "userAddress";
var rx_k_version: [u8; 8] = "version";
// SignatureType names (serde camelCase): secp256k1, p256, webAuthn,
// configurableAccount.
var rx_ty_secp: [u8; 16] = "secp256k1";
var rx_ty_p256: [u8; 8] = "p256";
var rx_ty_wa: [u8; 16] = "webAuthn";
var rx_ty_ca: [u8; 24] = "configurableAccount";
var rx_v1: [u8; 4] = "v1";
var rx_v2: [u8; 4] = "v2";

// rx_eff_price's 32-byte operands and sum.
var rx_buf: [u8; 96];
// keyId of the transaction's own keychain signature (tx_keyid in sighash.tl,
// which the caller runs before rpc_tx_json) and whether it is known.
var rx_kid: [u8; 20];
var rx_kid_ok: KeyId;

// Pool field f's bytes as a hex string, and as a quantity.
fn rpc_span(f: u64) -> u64 {
    let n = pool_l(f);
    if n > 268435456 {
        rt_fatal(99);
        return 0;
    }
    return rj_hex(pool_span(f, n), n);
}
fn rpc_span_qty(f: u64) -> u64 {
    let n = pool_l(f);
    if n > 4096 {
        rt_fatal(99);
        return 0;
    }
    return rj_qty_be(pool_span(f, n), n);
}

// FieldKind.OptFix address slot: data or null.
fn rx_addr_opt(f: u64) -> u64 {
    if pool_p(f) == 0 {
        return rj_null();
    }
    return rpc_span(f);
}

// Child k of struct slot s when the struct decoded that far (trailing
// options past its length were never decoded) and it is present (a FieldKind.TOpt's
// inner slot); else POOL.
fn rx_opt(s: u64, k: u64) -> u64 {
    if k >= pool_l(s) {
        return POOL;
    }
    let f = fld(s, k);
    if pool_p(f) == 0 {
        return POOL;
    }
    if pool_k(f) == FieldKind.TOpt {
        return pool_v(f);
    }
    return f;
}

@total fn rx_sigty_name(t: u64) -> u64 {
    if t == 0 {
        return rj_strz(rx_ty_secp);
    }
    if t == 1 {
        return rj_strz(rx_ty_p256);
    }
    if t == 2 {
        return rj_strz(rx_ty_wa);
    }
    return rj_strz(rx_ty_ca);
}

// [{address, storageKeys}] from an S_ACCESS_LIST slot.
fn rx_access_list(l: u64) -> u64 {
    rj_arr();
    let i = 0;
    let n_i = pool_l(l);
    if n_i > 16777216 {
        rt_fatal(99);
        return 0;
    }
    while i < n_i fuel 16777216 {
        let it = wadd(pool_v(l), i);
        rj_obj();
        rj_key(rx_k_address);
        rpc_span(fld(it, 0));
        rj_key(rx_k_storagekeys);
        rj_arr();
        let ks = fld(it, 1);
        let j = 0;
        let n_j = pool_l(ks);
        if n_j > 16777216 {
            rt_fatal(99);
            return 0;
        }
        while j < n_j fuel 16777216 {
            rpc_span(wadd(pool_v(ks), j));
            j = j + 1;
        }
        rj_end_arr();
        rj_end_obj();
        i = i + 1;
    }
    return rj_end_arr();
}

// The parity as yParity and v (alloy Signature).
@total fn rx_par(par: u64) -> u64 {
    rj_key(rx_k_yparity);
    rj_qty(par);
    rj_key(rx_k_v);
    return rj_qty(par);
}

// r and s (quantities) from pool slots rf and sf, then the parity.
fn rx_rsv(rf: u64, sf: u64, par: u64) -> u64 {
    rj_key(rx_k_r);
    rpc_span_qty(rf);
    rj_key(rx_k_s);
    rpc_span_qty(sf);
    return rx_par(par);
}

// The primitive approval of the last sig_parse, which read the span (a, n)
// (sg_prim; not a configurable account), as its tagged object.
@span(a, n) fn rx_prim_json(a: u64, n: u64) -> u64 {
    rj_obj();
    rj_key(rx_k_type);
    rx_sigty_name(sg_prim);
    if sg_prim == SigType.Secp {
        rj_key(rx_k_r);
        rj_qty_be(sig_fld(a, n, sg_r, 32), 32);
        rj_key(rx_k_s);
        rj_qty_be(sig_fld(a, n, sg_s, 32), 32);
        rx_par(sg_par);
    } else {
        rj_key(rx_k_r);
        rj_hex(sig_fld(a, n, sg_r, 32), 32);
        rj_key(rx_k_s);
        rj_hex(sig_fld(a, n, sg_s, 32), 32);
        rj_key(rx_k_pubkeyx);
        rj_hex(sig_fld(a, n, sg_x, 32), 32);
        rj_key(rx_k_pubkeyy);
        rj_hex(sig_fld(a, n, sg_y, 32), 32);
        if sg_prim == SigType.P256 {
            rj_key(rx_k_prehash);
            rj_bool(sg_pre);
        } else {
            rj_key(rx_k_wadata);
            let w = sg_wa_len;
            if w > 268435456 {
                rt_fatal(99);
                return 0;
            }
            rj_hex(sig_fld(a, n, sg_wa, w), w);
        }
    }
    return rj_end_obj();
}

// The signature bytes of pool slot f in mode (a SigMode) as serde writes them;
// with_kid: a keychain's keyId is rx_kid when rx_kid_ok (else null).
fn rx_sig_json(f: u64, mode: SigMode, with_kid: u64) -> u64 {
    let n = pool_l(f);
    if n > 268435456 {
        rt_fatal(99);
        return 0;
    }
    let a = pool_span(f, n);
    let e = sig_parse(DEC_DEP, a, n, mode);
    if e != 0 {
        return rj_null();
    }
    if sg_user == 0 {
        if sg_prim == SigType.Config {
            if n < 1 {
                return rj_null();
            }
            let m1 = n - 1;
            return rj_hex(mem_sl(a, n, 1, m1), m1);
        }
        return rx_prim_json(a, n);
    }
    rj_obj();
    rj_key(rx_k_useraddr);
    rj_hex(sig_fld(a, n, sg_user, 20), 20);
    rj_key(rx_k_signature);
    if sg_prim == SigType.Config {
        if n < 22 {
            rt_fatal(99);
            return 0;
        }
        let m22 = n - 22;
        rj_hex(mem_sl(a, n, 22, m22), m22);
    } else {
        rx_prim_json(a, n);
    }
    rj_key(rx_k_version);
    if sg_type == SigType.Keychain2 {
        rj_strz(rx_v2);
    } else {
        rj_strz(rx_v1);
    }
    rj_key(rx_k_keyid);
    if with_kid == 1 && rx_kid_ok == 1 {
        rj_hex(rx_kid, 20);
    } else {
        rj_null();
    }
    return rj_end_obj();
}

// The big-endian integer of pool slot f (at most 32 bytes) left-padded into
// rx_buf at off.
@pre(off <= 64) fn rtx_pad(f: u64, off: Off) -> u64 {
    let n = pool_l(f);
    if n > 32 {
        rt_fatal(99);
        return 0;
    }
    let a = pool_span(f, n);
    let z = 32 - n;
    let i = 0;
    while i < 32 fuel 32 {
        let v = 0;
        if i >= z {
            let j = i - z;
            if j < n {
                v = mem_ld8(a, n, j);
            }
        }
        mem_st8(rx_buf, 96, off + i, v);
        i = i + 1;
    }
    return 0;
}

// gasPrice of a dynamic-fee tx: min(maxFee, baseFee + maxPriority), from the
// slots of maxFee (mf) and maxPriority (mp), 32-byte arithmetic in rx_buf.
fn rx_eff_price(mf: u64, mp: u64, basefee: u64) -> u64 {
    rtx_pad(mf, 0);
    rtx_pad(mp, 32);
    let i = 0;
    while i < 24 fuel 24 {
        mem_st8(rx_buf, 96, 64 + i, 0);
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        mem_st8(rx_buf, 96, 88 + i, (basefee >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    // rx_buf + 64 += maxPriority
    let c = 0;
    i = 32;
    while i > 0 fuel 32 {
        i = i - 1;
        let x = mem_ld8(rx_buf, 96, 64 + i) + mem_ld8(rx_buf, 96, 32 + i) + c;
        mem_st8(rx_buf, 96, 64 + i, x & 255);
        c = x >> 8;
    }
    let sum = mem_sl(rx_buf, 96, 64, 32);
    let fee = mem_sl(rx_buf, 96, 0, 32);
    if mem_cmp(sum, fee, 32) == 0 {
        return rj_qty_be(sum, 32);
    }
    return rj_qty_be(fee, 32);
}


// KeyAuthorization (S_SKA slot ska) with its signature.
fn rx_keyauth_json(ska: u64) -> u64 {
    let ka = fld(ska, 0);
    rj_obj();
    rj_key(rx_k_chainid);
    rj_qty(pool_v(fld(ka, 0)));
    rj_key(rx_k_keytype);
    rx_sigty_name(pool_v(fld(ka, 1)));
    rj_key(rx_k_keyid);
    rpc_span(fld(ka, 2));
    rj_key(rx_k_expiry);
    let f = rx_opt(ka, 3);
    if f == POOL {
        rj_null();
    } else {
        rj_qty(pool_v(f));
    }
    rj_key(rx_k_limits);
    f = rx_opt(ka, 4);
    if f == POOL {
        rj_null();
    } else {
        rj_arr();
        let i = 0;
        let n_i = pool_l(f);
        if n_i > 65536 {
            rt_fatal(99);
            return 0;
        }
        while i < n_i fuel 65536 {
            let tl = wadd(pool_v(f), i);
            rj_obj();
            rj_key(rx_k_token);
            rpc_span(fld(tl, 0));
            rj_key(rx_k_limit);
            rpc_span_qty(fld(tl, 1));
            rj_key(rx_k_period);
            let p = rx_opt(tl, 2);
            if p == POOL {
                rj_qty(0);
            } else {
                rj_qty(pool_v(p));
            }
            rj_end_obj();
            i = i + 1;
        }
        rj_end_arr();
    }
    rj_key(rx_k_allowedcalls);
    f = rx_opt(ka, 5);
    if f == POOL {
        rj_null();
    } else {
        rj_arr();
        let i2 = 0;
        let n_i2 = pool_l(f);
        if n_i2 > 65536 {
            rt_fatal(99);
            return 0;
        }
        while i2 < n_i2 fuel 65536 {
            let cs = wadd(pool_v(f), i2);
            rj_obj();
            rj_key(rx_k_target);
            rpc_span(fld(cs, 0));
            let rules = fld(cs, 1);
            if pool_l(rules) > 0 {
                rj_key(rx_k_selrules);
                rj_arr();
                let j = 0;
                let n_j = pool_l(rules);
                if n_j > 65536 {
                    rt_fatal(99);
                    return 0;
                }
                while j < n_j fuel 65536 {
                    let sr = wadd(pool_v(rules), j);
                    rj_obj();
                    rj_key(rx_k_selector);
                    rpc_span(fld(sr, 0));
                    let rc = fld(sr, 1);
                    if pool_l(rc) > 0 {
                        rj_key(rx_k_recipients);
                        rj_arr();
                        let m = 0;
                        let n_m = pool_l(rc);
                        if n_m > 65536 {
                            rt_fatal(99);
                            return 0;
                        }
                        while m < n_m fuel 65536 {
                            rpc_span(wadd(pool_v(rc), m));
                            m = m + 1;
                        }
                        rj_end_arr();
                    }
                    rj_end_obj();
                    j = j + 1;
                }
                rj_end_arr();
            }
            rj_end_obj();
            i2 = i2 + 1;
        }
        rj_end_arr();
    }
    rj_key(rx_k_witness);
    f = rx_opt(ka, 6);
    if f == POOL {
        rj_null();
    } else {
        rpc_span(f);
    }
    rj_key(rx_k_isadmin);
    rj_bool(rx_opt(ka, 7) != POOL);
    rj_key(rx_k_account);
    f = rx_opt(ka, 8);
    if f == POOL {
        rj_null();
    } else {
        rpc_span(f);
    }
    rj_key(rx_k_signature);
    let sf = fld(ska, 1);
    rx_sig_json(sf, SigMode.Account, 0);
    return rj_end_obj();
}

// The fields of a Tempo (0x76) transaction struct s.
fn rx_tempo_fields(s: u64) -> u64 {
    rj_key(rx_k_chainid);
    rj_qty(pool_v(fld(s, 0)));
    rj_key(rx_k_feetoken);
    rx_addr_opt(fld(s, T_FEE_TOKEN));
    rj_key(rx_k_maxprio);
    rpc_span_qty(fld(s, 1));
    rj_key(rx_k_maxfee);
    rpc_span_qty(fld(s, 2));
    rj_key(rx_k_gas);
    rj_qty(pool_v(fld(s, 3)));
    rj_key(rx_k_calls);
    rj_arr();
    let cl = fld(s, 4);
    let i = 0;
    let n_i = pool_l(cl);
    if n_i > 1048576 {
        rt_fatal(99);
        return 0;
    }
    while i < n_i fuel 1048576 {
        let c = wadd(pool_v(cl), i);
        rj_obj();
        rj_key(rx_k_to);
        rx_addr_opt(fld(c, 0));
        rj_key(rx_k_value);
        rpc_span_qty(fld(c, 1));
        rj_key(rx_k_input);
        rpc_span(fld(c, 2));
        rj_key(rx_k_data);
        rj_null();
        rj_end_obj();
        i = i + 1;
    }
    rj_end_arr();
    rj_key(rx_k_accesslist);
    rx_access_list(fld(s, 5));
    rj_key(rx_k_noncekey);
    rpc_span_qty(fld(s, 6));
    rj_key(rx_k_nonce);
    rj_qty(pool_v(fld(s, 7)));
    rj_key(rx_k_feepayersig);
    let fp = fld(s, T_FEE_PAYER);
    if pool_p(fp) == 0 {
        rj_null();
    } else {
        rj_obj();
        let fr = fld(fp, 1);
        let fs = fld(fp, 2);
        rx_rsv(fr, fs, pool_v(fld(fp, 0)));
        rj_end_obj();
    }
    rj_key(rx_k_validbefore);
    let vb = pool_v(fld(s, 8));
    if vb == 0 {
        rj_null();
    } else {
        rj_qty(vb);
    }
    rj_key(rx_k_validafter);
    let va = pool_v(fld(s, 9));
    if va == 0 {
        rj_null();
    } else {
        rj_qty(va);
    }
    rj_key(rx_k_keyauth);
    let ka = fld(s, T_KEYAUTH);
    if pool_p(ka) == 0 {
        rj_null();
    } else {
        rx_keyauth_json(ka);
    }
    rj_key(rx_k_aaauthlist);
    rj_arr();
    let al = fld(s, T_AUTHS);
    let j = 0;
    let n_j = pool_l(al);
    if n_j > 65536 {
        rt_fatal(99);
        return 0;
    }
    while j < n_j fuel 65536 {
        let a = wadd(pool_v(al), j);
        rj_obj();
        rj_key(rx_k_chainid);
        rpc_span_qty(fld(a, 0));
        rj_key(rx_k_address);
        rpc_span(fld(a, 1));
        rj_key(rx_k_nonce);
        rj_qty(pool_v(fld(a, 2)));
        rj_key(rx_k_signature);
        let sf = fld(a, 3);
        rx_sig_json(sf, SigMode.Tempo, 0);
        rj_end_obj();
        j = j + 1;
    }
    rj_end_arr();
    rj_key(rx_k_signature);
    let tf = fld(s, T_SIG);
    return rx_sig_json(tf, SigMode.Tempo, 1);
}

// The transaction object of the mined tx in pool slot t (pool_o(t) its type, pool_v(t)
// its struct): hash32 its hash, from20 its sender, bhash32 / number / ts the
// block's hash, number and timestamp (seconds), idx its index in the block,
// basefee the block's base fee (for the effective gasPrice).
@span(hash32, 32, from20, 20, bhash32, 32) fn rpc_tx_json(t: u64, hash32: TxHash, from20: u64, bhash32: BlockHash, number: BlockNum, ts: Timestamp, idx: u64, basefee: u64) -> u64 {
    let ty = TxType(pool_o(t));
    let s = pool_v(t);
    rj_obj();
    rj_key(rx_k_type);
    rj_qty(ty);
    let dyn = 0;
    if ty == TxType.Legacy {
        let v = pool_v(fld(s, 6));
        if v >= 35 {
            rj_key(rx_k_chainid);
            rj_qty((v - 35) / 2);
        }
        rj_key(rx_k_nonce);
        rj_qty(pool_v(fld(s, 0)));
        rj_key(rx_k_gasprice);
        rpc_span_qty(fld(s, 1));
        rj_key(rx_k_gas);
        rj_qty(pool_v(fld(s, 2)));
        rj_key(rx_k_to);
        rx_addr_opt(fld(s, 3));
        rj_key(rx_k_value);
        rpc_span_qty(fld(s, 4));
        rj_key(rx_k_input);
        rpc_span(fld(s, 5));
        rj_key(rx_k_r);
        rpc_span_qty(fld(s, 7));
        rj_key(rx_k_s);
        rpc_span_qty(fld(s, 8));
        rj_key(rx_k_v);
        rj_qty(v);
    } else if ty == TxType.Eip2930 {
        rj_key(rx_k_chainid);
        rj_qty(pool_v(fld(s, 0)));
        rj_key(rx_k_nonce);
        rj_qty(pool_v(fld(s, 1)));
        rj_key(rx_k_gasprice);
        rpc_span_qty(fld(s, 2));
        rj_key(rx_k_gas);
        rj_qty(pool_v(fld(s, 3)));
        rj_key(rx_k_to);
        rx_addr_opt(fld(s, 4));
        rj_key(rx_k_value);
        rpc_span_qty(fld(s, 5));
        rj_key(rx_k_accesslist);
        rx_access_list(fld(s, 7));
        rj_key(rx_k_input);
        rpc_span(fld(s, 6));
        let r = fld(s, 9);
        let ss = fld(s, 10);
        rx_rsv(r, ss, pool_v(fld(s, 8)));
    } else if ty == TxType.Eip1559 || ty == TxType.Eip7702 {
        dyn = 1;
        rj_key(rx_k_chainid);
        rj_qty(pool_v(fld(s, 0)));
        rj_key(rx_k_nonce);
        rj_qty(pool_v(fld(s, 1)));
        rj_key(rx_k_gas);
        rj_qty(pool_v(fld(s, 4)));
        rj_key(rx_k_maxfee);
        rpc_span_qty(fld(s, 3));
        rj_key(rx_k_maxprio);
        rpc_span_qty(fld(s, 2));
        rj_key(rx_k_to);
        if ty == TxType.Eip1559 {
            rx_addr_opt(fld(s, 5));
        } else {
            rpc_span(fld(s, 5));
        }
        rj_key(rx_k_value);
        rpc_span_qty(fld(s, 6));
        rj_key(rx_k_accesslist);
        rx_access_list(fld(s, 8));
        let k = 9;
        if ty == TxType.Eip7702 {
            rj_key(rx_k_authlist);
            rj_arr();
            let al = fld(s, 9);
            let i = 0;
            let n_i = pool_l(al);
            if n_i > 65536 {
                rt_fatal(99);
                return 0;
            }
            while i < n_i fuel 65536 {
                let a = wadd(pool_v(al), i);
                rj_obj();
                rj_key(rx_k_chainid);
                rpc_span_qty(fld(a, 0));
                rj_key(rx_k_address);
                rpc_span(fld(a, 1));
                rj_key(rx_k_nonce);
                rj_qty(pool_v(fld(a, 2)));
                rj_key(rx_k_yparity);
                rpc_span_qty(fld(a, 3));
                rj_key(rx_k_r);
                rpc_span_qty(fld(a, 4));
                rj_key(rx_k_s);
                rpc_span_qty(fld(a, 5));
                rj_end_obj();
                i = i + 1;
            }
            rj_end_arr();
            k = 10;
        }
        rj_key(rx_k_input);
        rpc_span(fld(s, 7));
        let r2 = fld(s, k + 1);
        let s2 = fld(s, k + 2);
        rx_rsv(r2, s2, pool_v(fld(s, k)));
    } else if ty == TxType.Tempo {
        dyn = 2;
        rx_tempo_fields(s);
    }
    rj_key(rx_k_hash);
    rj_hex(hash32, 32);
    rj_key(rx_k_blockhash);
    rj_hex(bhash32, 32);
    rj_key(rx_k_blocknumber);
    rj_qty(number);
    rj_key(rx_k_txindex);
    rj_qty(idx);
    rj_key(rx_k_from);
    rj_hex(from20, 20);
    if dyn == 1 {
        rj_key(rx_k_gasprice);
        rx_eff_price(fld(s, 3), fld(s, 2), basefee);
    } else if dyn == 2 {
        rj_key(rx_k_gasprice);
        rx_eff_price(fld(s, 2), fld(s, 1), basefee);
    }
    rj_key(rx_k_blockts);
    rj_qty(ts);
    return rj_end_obj();
}

// keccak256 of tx slot t's EIP-2718 bytes (its hash) into out32.
@grant(decode) fn rpc_tx_hash(t: u64, out32: u64) -> u64 {
    enc_init();
    enc_tx_2718(t);
    return keccak256(wb, wp, out32);
}

