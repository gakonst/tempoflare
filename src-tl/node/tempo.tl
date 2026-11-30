// Tempo's block, header and transaction types as codec schemas, mirroring
// tempoxyz/tempo crates/primitives: TempoHeader (header.rs), TempoTxEnvelope
// (transaction/envelope.rs: legacy 0x00, EIP-2930 0x01, EIP-1559 0x02,
// EIP-7702 0x04, Tempo 0x76) and TempoTransaction (tempo_transaction.rs).

@deterministic;

// A tx slot's po[] holds its type byte; TxType(po[t]) reads it as the enum.
enum TxType {
    Legacy = 0,
    Eip2930 = 1,
    Eip1559 = 2,
    Eip7702 = 4,
    Tempo = 0x76,
}

var S_CTX: u64;
var S_INNER: u64;
var S_HEADER: u64;
var S_ACCESS_ITEM: u64;
var S_ACCESS_LIST: u64;
var S_B32_LIST: u64;
var S_LEGACY: u64;
var S_2930: u64;
var S_1559: u64;
var S_7702: u64;
var S_AUTH7702: u64;
var S_AUTH7702_LIST: u64;
var S_CALL: u64;
var S_CALLS: u64;
var S_VRS: u64;
var S_TREE1: u64;
var S_ADDR_LIST: u64;
var S_SELRULE: u64;
var S_SELRULES: u64;
var S_CSCOPE: u64;
var S_CSCOPES: u64;
var S_W_NZ: u64;
var S_TOKLIM: u64;
var S_TOKLIMS: u64;
var S_W_LIMITS: u64;
var S_W_CALLS: u64;
var S_W_B32: u64;
var S_W_ONE: u64;
var S_W_ADDR: u64;
var S_KEYAUTH: u64;
var S_SKA: u64;
var S_TAUTH: u64;
var S_TAUTH_LIST: u64;
var S_CA_OWNER: u64;
var S_CA_OWNERS: u64;
var S_CA_CONFIG: u64;
var S_PRIM_LIST: u64;
var S_CA_SIG: u64;
var S_TEMPO: u64;
var S_TX1: u64;
var S_WITHDRAWAL: u64;
var S_WD1: u64;
var S_HDR1: u64;
var S_BLOCK: u64;

// Field positions used by block import.
const H_GENERAL_GAS = 0;
const H_SHARED_GAS = 1;
const H_MILLIS = 2;
const H_INNER = 3;
const H_CTX = 4;
const I_PARENT = 0;
const I_BENEFICIARY = 2;
const I_STATE_ROOT = 3;
const I_TX_ROOT = 4;
const I_RECEIPTS_ROOT = 5;
const I_NUMBER = 8;
const I_GAS_LIMIT = 9;
const I_GAS_USED = 10;
const I_TIMESTAMP = 11;
const I_BASE_FEE = 15;

@total fn tempo_schemas() -> u64 {
    // TempoConsensusContext { epoch, view, parent_view, proposer: ed25519 key }
    S_CTX = sch_new(0);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Fix, 32);
    sch_all();
    // alloy_consensus::Header: 15 required fields, then trailing options
    // (base fee, withdrawals root, blob gas used, excess blob gas, parent
    // beacon root, requests hash, block access list hash).
    S_INNER = sch_new(15);
    sch_f(FieldKind.Fix, 32); sch_f(FieldKind.Fix, 32); sch_f(FieldKind.Fix, 20); sch_f(FieldKind.Fix, 32);
    sch_f(FieldKind.Fix, 32); sch_f(FieldKind.Fix, 32); sch_f(FieldKind.Fix, 256); sch_f(FieldKind.Uint, 32);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0);
    sch_f(FieldKind.Bytes, 0); sch_f(FieldKind.Fix, 32); sch_f(FieldKind.Fix, 8);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.Fix, 32); sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0);
    sch_f(FieldKind.Fix, 32); sch_f(FieldKind.Fix, 32); sch_f(FieldKind.Fix, 32);
    // TempoHeader: [general_gas_limit, shared_gas_limit, timestamp_millis_part,
    // inner, consensus_context?]
    S_HEADER = sch_new(4);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Struct, S_INNER);
    sch_f(FieldKind.Struct, S_CTX);

    S_B32_LIST = sch_new(1);
    sch_f(FieldKind.Fix, 32);
    S_ACCESS_ITEM = sch_new(0);
    sch_f(FieldKind.Fix, 20); sch_f(FieldKind.ListOf, S_B32_LIST);
    sch_all();
    S_ACCESS_LIST = sch_new(1);
    sch_f(FieldKind.Struct, S_ACCESS_ITEM);

    S_LEGACY = sch_new(0);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.Uint, 16); sch_f(FieldKind.U64, 0); sch_f(FieldKind.OptFix, 20);
    sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Bytes, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Uint, 32);
    sch_f(FieldKind.Uint, 32);
    sch_all();
    S_2930 = sch_new(0);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Uint, 16); sch_f(FieldKind.U64, 0);
    sch_f(FieldKind.OptFix, 20); sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Bytes, 0);
    sch_f(FieldKind.ListOf, S_ACCESS_LIST); sch_f(FieldKind.Bool, 0); sch_f(FieldKind.Uint, 32);
    sch_f(FieldKind.Uint, 32);
    sch_all();
    S_1559 = sch_new(0);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Uint, 16); sch_f(FieldKind.Uint, 16);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.OptFix, 20); sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Bytes, 0);
    sch_f(FieldKind.ListOf, S_ACCESS_LIST); sch_f(FieldKind.Bool, 0); sch_f(FieldKind.Uint, 32);
    sch_f(FieldKind.Uint, 32);
    sch_all();
    // EIP-7702 SignedAuthorization { chain_id: U256, address, nonce, y_parity: u8, r, s }
    S_AUTH7702 = sch_new(0);
    sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Fix, 20); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Uint, 1);
    sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Uint, 32);
    sch_all();
    S_AUTH7702_LIST = sch_new(1);
    sch_f(FieldKind.Struct, S_AUTH7702);
    S_7702 = sch_new(0);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Uint, 16); sch_f(FieldKind.Uint, 16);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.Fix, 20); sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Bytes, 0);
    sch_f(FieldKind.ListOf, S_ACCESS_LIST); sch_f(FieldKind.ListOf, S_AUTH7702_LIST);
    sch_f(FieldKind.Bool, 0); sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Uint, 32);
    sch_all();
    // Tempo Call { to: TxKind, value: U256, input: Bytes }
    S_CALL = sch_new(0);
    sch_f(FieldKind.OptFix, 20); sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Bytes, 0);
    sch_all();
    S_CALLS = sch_new(1);
    sch_f(FieldKind.Struct, S_CALL);
    // fee payer signature as [v (bool), r, s]
    S_VRS = sch_new(0);
    sch_f(FieldKind.Bool, 0); sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Uint, 32);
    sch_all();
    S_TREE1 = sch_new(1);
    sch_f(FieldKind.Tree, 0);
    // key_authorization.rs. SelectorRule { selector: [u8; 4], recipients: Vec<Address> }
    S_ADDR_LIST = sch_new(1);
    sch_f(FieldKind.Fix, 20);
    S_SELRULE = sch_new(0);
    sch_f(FieldKind.Fix, 4); sch_f(FieldKind.ListOf, S_ADDR_LIST);
    sch_all();
    S_SELRULES = sch_new(1);
    sch_f(FieldKind.Struct, S_SELRULE);
    // CallScope { target, selector_rules }
    S_CSCOPE = sch_new(0);
    sch_f(FieldKind.Fix, 20); sch_f(FieldKind.ListOf, S_SELRULES);
    sch_all();
    S_CSCOPES = sch_new(1);
    sch_f(FieldKind.Struct, S_CSCOPE);
    // Wrappers: the inner field of a trailing(canonical) option.
    S_W_NZ = sch_new(1);
    sch_f(FieldKind.NzU64, 0);
    // TokenLimitWire trailing(canonical) { token, limit: U256, period?: NonZeroU64 }
    S_TOKLIM = sch_new(2);
    sch_f(FieldKind.Fix, 20); sch_f(FieldKind.Uint, 32); sch_f(FieldKind.TOpt, S_W_NZ);
    S_TOKLIMS = sch_new(1);
    sch_f(FieldKind.Struct, S_TOKLIM);
    S_W_LIMITS = sch_new(1);
    sch_f(FieldKind.ListOf, S_TOKLIMS);
    S_W_CALLS = sch_new(1);
    sch_f(FieldKind.ListOf, S_CSCOPES);
    S_W_B32 = sch_new(1);
    sch_f(FieldKind.Fix, 32);
    S_W_ONE = sch_new(1);
    sch_f(FieldKind.NzU64, 1);
    S_W_ADDR = sch_new(1);
    sch_f(FieldKind.Fix, 20);
    // KeyAuthorizationWire trailing(canonical) { chain_id: u64, key_type:
    // SignatureType (0..3), key_id, expiry?: NonZeroU64, limits?: [TokenLimit],
    // allowed_calls?: [CallScope], witness?: B256, is_admin?: NonZeroU64 == 1,
    // account?: Address }
    S_KEYAUTH = sch_new(3);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.Enum, 3); sch_f(FieldKind.Fix, 20); sch_f(FieldKind.TOpt, S_W_NZ);
    sch_f(FieldKind.TOpt, S_W_LIMITS); sch_f(FieldKind.TOpt, S_W_CALLS); sch_f(FieldKind.TOpt, S_W_B32);
    sch_f(FieldKind.TOpt, S_W_ONE); sch_f(FieldKind.TOpt, S_W_ADDR);
    // SignedKeyAuthorization { authorization, signature: AccountSignature bytes }
    S_SKA = sch_new(0);
    sch_f(FieldKind.Struct, S_KEYAUTH); sch_f(FieldKind.Sig, SigMode.Account);
    sch_all();
    // tt_authorization.rs TempoSignedAuthorization { chain_id: U256, address,
    // nonce: u64, signature: TempoSignature bytes }
    S_TAUTH = sch_new(0);
    sch_f(FieldKind.Uint, 32); sch_f(FieldKind.Fix, 20); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Sig, SigMode.Tempo);
    sch_all();
    S_TAUTH_LIST = sch_new(1);
    sch_f(FieldKind.Struct, S_TAUTH);
    // configurable_account: ConfigurableAccountSignature { account, config:
    // { salt, version: u64, threshold: u8, owners: [{ owner, weight: u8 }] },
    // signatures: [PrimitiveSignature bytes] }
    S_CA_OWNER = sch_new(0);
    sch_f(FieldKind.Fix, 20); sch_f(FieldKind.Enum, 255);
    sch_all();
    S_CA_OWNERS = sch_new(1);
    sch_f(FieldKind.Struct, S_CA_OWNER);
    S_CA_CONFIG = sch_new(0);
    sch_f(FieldKind.Fix, 32); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Enum, 255); sch_f(FieldKind.ListOf, S_CA_OWNERS);
    sch_all();
    S_PRIM_LIST = sch_new(1);
    sch_f(FieldKind.Sig, SigMode.Prim);
    S_CA_SIG = sch_new(0);
    sch_f(FieldKind.Fix, 20); sch_f(FieldKind.Struct, S_CA_CONFIG); sch_f(FieldKind.ListOf, S_PRIM_LIST);
    sch_all();
    // AASigned: [chain_id, max_priority_fee_per_gas, max_fee_per_gas,
    // gas_limit, calls, access_list, nonce_key, nonce, valid_before,
    // valid_after, fee_token?, fee_payer_signature?, tempo_authorization_list,
    // key_authorization? (only when the next byte starts a list), signature bytes]
    S_TEMPO = sch_new(0);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.Uint, 16); sch_f(FieldKind.Uint, 16); sch_f(FieldKind.U64, 0);
    sch_f(FieldKind.ListOf, S_CALLS); sch_f(FieldKind.ListOf, S_ACCESS_LIST); sch_f(FieldKind.Uint, 32);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.OptFix, 20);
    sch_f(FieldKind.OptStruct, S_VRS); sch_f(FieldKind.ListOf, S_TAUTH_LIST); sch_f(FieldKind.MaybeList, S_SKA);
    sch_f(FieldKind.Sig, SigMode.Tempo);
    sch_all();

    S_TX1 = sch_new(1);
    sch_f(FieldKind.Tx, 0);
    S_WITHDRAWAL = sch_new(0);
    sch_f(FieldKind.U64, 0); sch_f(FieldKind.U64, 0); sch_f(FieldKind.Fix, 20); sch_f(FieldKind.U64, 0);
    sch_all();
    S_WD1 = sch_new(1);
    sch_f(FieldKind.Struct, S_WITHDRAWAL);
    S_HDR1 = sch_new(1);
    sch_f(FieldKind.Struct, S_HEADER);
    // Block { header, body: [transactions, ommers, withdrawals?] }
    S_BLOCK = sch_new(3);
    sch_f(FieldKind.Struct, S_HEADER); sch_f(FieldKind.ListOf, S_TX1); sch_f(FieldKind.ListOf, S_HDR1);
    sch_f(FieldKind.ListOf, S_WD1);
    return 0;
}

// Tempo field positions (S_TEMPO) used by sighash.tl.
const T_FEE_TOKEN = 10;
const T_FEE_PAYER = 11;
const T_AUTHS = 12;
const T_KEYAUTH = 13;
const T_SIG = 14;

// A transaction inside a block's list. Pool slot i: pv = first child (the
// tx struct), po = type, pl = 1; the struct child holds the fields.
// tx_off/tx_len keep the EIP-2718 bytes of the last decoded tx for hashing.
@halts("unreviewed") @rec(DEC_DEP) @span(p, n) fn dec_tx(dep: u64, i: u64, p: u64, n: u64) -> u64 {
    if dep == 0 {
        return fail(RLP_E_CUSTOM, p);   // never: no schema nests DEC_DEP deep
    }
    if i >= POOL {
        return fail(RLP_E_CAP, p);      // never: slots come from pool_alloc
    }
    let e = rlp_hdr(p, p + n);
    if e != 0 {
        return fail(e, p);
    }
    let c = pool_alloc(2);              // the struct, then its FieldKind.TxB slot
    pk[i] = FieldKind.Tx;
    pv[i] = c;
    pl[i] = 1;
    pp[i] = 1;
    if rd_list == 1 {
        po[i] = TxType.Legacy;
        dec_tx_keep(c, p, wsub(rd_end, p));
        e = dec_struct(dep - 1, S_LEGACY, c, p, n);
        return e;
    }
    let end = rd_end;
    let q = rd_off;
    let qe = rd_end;
    if q >= qe {
        return fail(RLP_E_CUSTOM, p);
    }
    if q < p || qe < p {
        return fail(RLP_E_CUSTOM, p);   // never: rlp_hdr's payload is in [p, p + n)
    }
    let qo = q - p;                     // the payload as offsets [qo, eo) from p
    let eo = qe - p;
    if eo > n || qo >= n {
        return fail(RLP_E_CUSTOM, p);   // never, as above
    }
    let q1 = qo + 1;                    // after the type byte
    if q1 > eo {
        return fail(RLP_E_CUSTOM, p);   // never: q < qe
    }
    let ty = load8(p + qo);
    po[i] = ty;
    dec_tx_keep(c, q, qe - q);
    let sc = 0;
    match TxType(ty) {
        TxType.Eip2930 => {
            sc = S_2930;
        }
        TxType.Eip1559 => {
            sc = S_1559;
        }
        TxType.Eip7702 => {
            sc = S_7702;
        }
        TxType.Tempo => {
            sc = S_TEMPO;
        }
        _ => {
            return fail(RLP_E_CUSTOM, q);
        }
    }
    e = dec_struct(dep - 1, sc, c, p + q1, eo - q1);
    if e != 0 {
        return e;
    }
    if rd_end != qe {
        return fail(RLP_E_LENGTH, rd_end);
    }
    rd_end = end;
    return 0;
}

// Struct slot c's FieldKind.TxB slot (c + 1, which dec_tx's pool_alloc(2) gave it):
// the transaction's EIP-2718 bytes, the l at a (a legacy item whole, a
// typed item's string payload). Nothing when the pool is full (c is POOL,
// where dec_struct fails).
@total fn dec_tx_keep(c: u64, a: u64, l: u64) -> u64 {
    if c >= POOL - 1 {
        return 0;
    }
    pk[c + 1] = FieldKind.TxB;
    pv[c + 1] = 0;
    po[c + 1] = a;
    pl[c + 1] = l;
    pp[c + 1] = 1;
    return 0;
}

// The FieldKind.TxB slot of transaction slot t (dec_tx's: the bytes it came as,
// which hash to its hash and are the transactions root's value: dec_field
// takes canonical RLP only, so they are what enc_tx_2718 writes, as
// codec.tl enc_txl takes them); POOL when t holds none (not decoded by
// dec_tx: kept as its bytes, or built).
@halts("unreviewed") fn dec_tx_raw(t: u64) -> u64 {
    if t >= POOL { exit(99); }
    if pk[t] != FieldKind.Tx {
        return POOL;
    }
    let r = wadd(pv[t], 1);
    if r >= POOL || r == 0 || pk[r] != FieldKind.TxB {
        return POOL;
    }
    return r;
}

// enc_tx_2718_2 of tx slot i, from the bytes it came as when dec_tx kept
// them (dec_tx_raw): a copy instead of an encode.
@effect(decode) fn enc_tx_2718_k(i: u64) -> u64 {
    let r = dec_tx_raw(i);
    if r >= POOL {
        return enc_tx_2718_2(i);
    }
    let n = pool_l(r);
    return enc_copy(pool_span(r, n), n);
}

// Writes the EIP-2718 encoding of tx slot i (no block-list wrapping).
@effect(decode) @halts("unreviewed") fn enc_tx_2718(i: u64) -> u64 {
    if i >= POOL {
        exit(72);                       // never: a tx slot from the pool
    }
    if TxType(po[i]) != TxType.Legacy {
        enc_byte(po[i]);
    }
    return enc_field(DEC_DEP, pv[i]);
}

// enc_len of tx slot i in its block-list form (enc_tx: a typed tx wrapped
// as a string); enc_plen[i] = its EIP-2718 length.
@halts("unreviewed") @rec(DEC_DEP) fn enc_tx_len(dep: u64, i: u64) -> Len {
    if dep == 0 || i >= POOL {
        exit(72);                       // never: pool trees nest under DEC_DEP
    }
    let n = enc_len(dep - 1, pv[i]);
    if TxType(po[i]) == TxType.Legacy {
        enc_plen[i] = n;
        return n;
    }
    n = wadd(n, 1);
    enc_plen[i] = n;
    return wadd(hdr_size(n), n);
}

// enc_put of tx slot i after enc_tx_len: the bytes enc_tx writes.
@halts("unreviewed") @rec(DEC_DEP) fn enc_tx_put(dep: u64, i: u64) -> u64 {
    if dep == 0 || i >= POOL {
        exit(72);                       // never: pool trees nest under DEC_DEP
    }
    let ty = po[i];
    if TxType(ty) == TxType.Legacy {
        return enc_put(dep - 1, pv[i]);
    }
    if ty > 255 {
        exit(72);                       // never: dec_tx's type byte
    }
    enc_put_hdr(0x80, enc_plen[i]);
    let w = wp;
    store8(enc_at(w, 1), ty);
    wp = wadd(w, 1);
    return enc_put(dep - 1, pv[i]);
}

// 1 when decoded transaction t is a 0x76 on a subblock nonce key (field 6,
// T_NONCE_KEY, starting with SUBBLOCK_NONCE_PREFIX 0x5b): never in a block
// (node/import.tl ImpErr.SubblockTx), nor taken by a builder (node/propose.tl).
fn tx_sbn(t: u64) -> u64 {
    if pool_k(t) == FieldKind.TxL || pool_o(t) != 0x76 {
        return 0;
    }
    let nk = fld(pool_v(t), 6);
    if pool_l(nk) != 32 {
        return 0;
    }
    if mem_ld8(pool_span(nk, 32), 32, 0) == 0x5b {
        return 1;
    }
    return 0;
}

// The bytes enc_tx_2718(i) writes, two-pass (codec.tl enc_field2).
@effect(decode) @halts("unreviewed") fn enc_tx_2718_2(i: u64) -> u64 {
    if i >= POOL {
        exit(72);                       // never: a tx slot from the pool
    }
    if pk[i] == FieldKind.TxL {
        return enc_txl(i);              // kept as its bytes (codec.tl dec_lazy)
    }
    if enc_fault != 0 {
        return enc_tx_2718(i);
    }
    let w = wp;
    if w >= ENC_CAP || enc_len(DEC_DEP, pv[i]) > ENC_CAP - w - 1 {
        return enc_tx_2718(i);          // the checked writers mark the buffer full
    }
    let ty = po[i];
    if TxType(ty) != TxType.Legacy {
        if ty > 255 {
            exit(72);                   // never: dec_tx's type byte
        }
        store8(enc_at(w, 1), ty);
        wp = wadd(w, 1);
    }
    return enc_put(DEC_DEP, pv[i]);
}

@halts("unreviewed") @rec(DEC_DEP) fn enc_tx(dep: u64, i: u64) -> u64 {
    if dep == 0 || i >= POOL {
        exit(72);                       // never: pool trees nest under DEC_DEP
    }
    if TxType(po[i]) == TxType.Legacy {
        return enc_field(dep - 1, pv[i]);
    }
    let s = enc_list_begin();
    enc_byte(po[i]);
    enc_field(dep - 1, pv[i]);
    return enc_wrap_end(s, 0x80);
}
