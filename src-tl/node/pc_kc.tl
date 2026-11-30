// node pc_kc.tl: the AccountKeychain precompile 0xaaaaaaaa00.. as a callable
// contract at the node level. Reference: tempoxyz/tempo
// crates/precompiles/src/account_keychain/{mod.rs,dispatch.rs},
// crates/contracts/src/precompiles/account_keychain.rs (IAccountKeychain).
//
// Selectors and the forks they are dispatched in (dispatch.rs #[schedule]):
//   authorizeKey legacy 0x54063a55   all; from T3 reverts
//                                    LegacyAuthorizeKeySelectorChanged(0x980a6025)
//   authorizeKey 0x980a6025          T3+
//   authorizeKey +witness 0xe3c154d2 T5+
//   authorizeAdminKey 0x9a424307     T6..T14
//   burnKeyAuthorizationWitness      T5+
//   revokeKey, updateSpendingLimit, getKey, getTransactionKey   all
//   setAllowedCalls, removeAllowedCalls, getAllowedCalls        T3+
//   getRemainingLimit                until T3
//   getRemainingLimitWithPeriod      T3+
//   isKeyAuthorizationWitnessBurned  T5+
//   isAdminKey                       T6+
// A selector outside its window reverts UnknownFunctionSelector. Not
// modelled (PcStatus.Uns): call-scope rows left over from earlier keys or targets,
// and T14 (TIP-1113 retired roots, TIP-1137, ConfigurableAccount grants).
//
// Storage (#[contract] field order):
//   0 keys[account][key] = AuthorizedKey, one word right-aligned: byte 31
//     signature type, 23..30 expiry, 22 enforce_limits, 21 is_revoked,
//     20 is_admin
//   1 spending_limits[keccak(account || key)][token] = { remaining (+0),
//     max u128 | period u64 << 128 | period_end u64 << 192 (+1) }
//   2 key_scopes[keccak(account || key)] = { is_scoped (+0), targets Set
//     (+1 values, +2 positions), target_scopes (+3) }
//   3 key_authorization_witnesses[account][witness] = bool
//   transient: transaction_key 4, tx_origin 5.
// Before T4 every struct store loads its packed slot group first
// (np_group_load): AuthorizedKey and the second SpendingLimitState word.

@deterministic;

const KC_E_UNAUTHORIZED = 0x5c427cd9;    // UnauthorizedCaller()
const KC_E_NOT_FOUND = 0x5f3f479c;       // KeyNotFound()
const KC_E_EXISTS = 0xaa1ba2f8;          // KeyAlreadyExists()
const KC_E_REVOKED = 0xcdf0b34f;         // KeyAlreadyRevoked()
const KC_E_EXPIRED = 0x2572e3a9;         // KeyExpired()
const KC_E_BAD_LIMIT = 0x1761dd33;       // InvalidSpendingLimit()
const KC_E_BAD_SIGTYPE = 0x60cd402d;     // InvalidSignatureType()
const KC_E_ZERO_KEY = 0xb1eddc82;        // ZeroPublicKey()
const KC_E_PAST = 0x79955a10;            // ExpiryInPast()
const KC_E_BAD_SCOPE = 0x457cabe6;       // InvalidCallScope()
const KC_E_BAD_KEY_ID = 0xb0aeb53e;      // InvalidKeyId()
const KC_E_BURNED = 0xc96f8deb;          // KeyAuthorizationWitnessAlreadyBurned()
const KC_E_LEGACY_SEL = 0x5806c0fd;      // LegacyAuthorizeKeySelectorChanged(bytes4)

var kc_inited: u64;
var kc_b: u64;           // 24 scratch words
var kc_b_buf: [u8; 768];
var kc_t_revoked: u64;   // KeyRevoked(address,address)
var kc_t_auth: u64;      // KeyAuthorized(address,address,uint8,uint64)
var kc_t_admin: u64;     // AdminKeyAuthorized(address,address)
var kc_t_limit: u64;     // SpendingLimitUpdated(address,address,address,uint256)
var kc_t_wit: u64;       // KeyAuthorizationWitness(address,bytes32)
var kc_t_burn: u64;      // KeyAuthorizationWitnessBurned(address,bytes32)
var kc_tb: [u8; 192];    // the six topics above, 32 bytes each
var kc_len: Len;         // array length of the last kc_arr
var kc_ka_lw: u64;       // decoded authorizeKey: words per limit (2 legacy, 3 TokenLimit)
var kc_ka_calls: u64;    //   number of allowedCalls
var kc_ka_any: u64;      //   allowAnyCalls
var kc_ka_woff: u64;     //   witness (32 bytes): its offset in the input, or KC_NOF
var kc_ka_coff: u64;     //   allowedCalls (length word), an offset of it
var kc_ka_loff: u64;     //   limits (length word): its offset in the input, or KC_NOF

@total @once fn kc_init() -> u64 {
    if kc_inited == 1 {
        return 0;
    }
    kc_inited = 1;
    kc_b = bufaddr(kc_b_buf);
    np_put32(bufaddr(kc_tb), 0x14ce4f0c8c129364, 0x36b733974fb13d10, 0xfc13e8c41c06dc8e, 0x19d82001c93d7989);
    np_put32(bufaddr(kc_tb) + 32, 0x7c46af0758d3eca5, 0xe8195833bff1e515, 0x3f6249fc0f2968a8, 0x78fd28544315a03c);
    np_put32(bufaddr(kc_tb) + 64, 0x493bc0240c1da6c7, 0x92754dc5247d39ed, 0x76c71c99a43e1677, 0x7538687f8d05e88e);
    np_put32(bufaddr(kc_tb) + 96, 0x2ed96330c6ac81a9, 0x996d367bd5d4a227, 0xc02b9b3ca4c2b077, 0xcb943abc6342d00d);
    np_put32(bufaddr(kc_tb) + 128, 0x1f09d8956d18ea18, 0x5372a3f7f40aca24, 0xbb45f303920c37c5, 0xf0605f4871da41f6);
    np_put32(bufaddr(kc_tb) + 160, 0x90c05384a0773712, 0xc636a71fde10916a, 0xbfd2af82c26066b3, 0x3f082119b47786c2);
    kc_t_revoked = kc_tat(0);
    kc_t_auth = kc_tat(1);
    kc_t_admin = kc_tat(2);
    kc_t_limit = kc_tat(3);
    kc_t_wit = kc_tat(4);
    kc_t_burn = kc_tat(5);
    return 0;
}

// Topic k of kc_tb (a span return, so the kc_t_ globals are span globals).
@total @span(return, 32) @pre(k < 6) fn kc_tat(k: u64) -> u64 {
    return bufaddr(kc_tb) + 32 * k;
}

@total @span(return, 32) @pre(k <= 23) fn kc_w(k: u64) -> u64 {
    return bufaddr(kc_b_buf) + 32 * k;
}

@total fn kc_now() -> u64 {
    return np_now;
}

// The generated module's inputs: the block timestamp (its block_timestamp
// extern), set before revokeKey and burnKeyAuthorizationWitness run.
@total fn np_kc_host(a: u64) -> PcStatus {
    tlg_account_keychain_in_block_timestamp = kc_now();
    return PcStatus.Ok;
}

// updateSpendingLimit's inputs: the block timestamp and limit_key_of,
// spending_limit_key(sender, key_id) = keccak256(sender || key_id), from
// the call's arguments at a (sender, key_id, ...: words).
var np_klb: [u8; 104];   // np_kc_host_limit: the two words, then sender || key_id
@total fn np_kc_host_limit(a: u64) -> PcStatus {
    tlg_account_keychain_in_block_timestamp = kc_now();
    let p = bufaddr(np_klb);
    w_to_be(p, 0, a);
    w_to_be(p + 32, 0, wadd(a, 32));        // a: the arguments, an arena pointer
    hd_copy(p + 64, p + 12, 20);
    hd_copy(p + 84, p + 44, 20);
    keccak256(p + 64, 40, bufaddr(tlg_account_keychain_in_limit_key_of));
    return PcStatus.Ok;
}

// getRemainingLimit[WithPeriod]'s inputs (node abi get_remaining_limit
// witness limit_key = limit_key_of host np_kc_host_rl): np_kc_host_limit's
// (the block timestamp, limit_key_of from account and key_id at a), and
// next_end_of, compute_next_period_end of the row's word 1 (peeked:
// unmetered and unwarmed; the op reads the word metered): period_end +
// period * (elapsed / period + 1), each step saturating at u64::MAX; the
// op reads it only when the period is nonzero and now >= period_end.
@grant(rawstate) @total fn np_kc_host_rl(a: u64) -> PcStatus {
    @ignore("only the limit it reads into the keychain view; op checks the period itself") np_kc_host_limit(a);
    tlg_account_keychain_in_next_end_of = 0;
    let p = np_pb(57);
    w_to_be(p, 0, wadd(a, 64));             // a: the arguments, an arena pointer
    let s0 = np_pb(58);
    hd_map(s0, bufaddr(tlg_account_keychain_in_limit_key_of), 32, 1);
    let ls1 = np_pb(59);
    hd_map2(ls1, p + 12, 20, s0);
    np_slot_add(ls1, ls1, 1);
    let l1 = np_pb(60);
    hd_peek(bufaddr(np_akc), ls1, l1);
    let period = np_be(l1 + 8, 8);
    let pend = np_be(l1, 8);
    let now = kc_now();
    if period == 0 || now < pend {
        return PcStatus.Ok;
    }
    let elapsed = now - pend;
    let pe = elapsed / period;
    if pe != 0xffffffffffffffff {
        pe = wadd(pe, 1);             // no wrap: pe < u64::MAX
    }
    let adv = 0xffffffffffffffff;
    if pe <= 0xffffffffffffffff / period {
        adv = wmul(period, pe);       // no wrap: pe <= max / period
    }
    let next = 0xffffffffffffffff;
    if pend <= 0xffffffffffffffff - adv {
        next = wadd(pend, adv);       // no wrap: pend <= max - adv
    }
    tlg_account_keychain_in_next_end_of = next;
    return PcStatus.Ok;
}

// The generated module's retired_root[k0] (k0 an address word): np_flag set
// when the root key of k0 is retired (np_retired_root, metered).
@total fn np_kc_retired_root(k0: u64) -> PcStatus {
    let p = np_pb(57);
    w_to_be(p, 0, k0);
    return np_retired_root(p + 12);
}

// keys[account][key] slot into out32.
@total @span(acct20, 20, key20, 20, out32, 32) fn kc_key_slot(acct20: u64, key20: u64, out32: u64) -> u64 {
    let s0 = kc_w(23);
    hd_map(s0, acct20, 20, 0);
    hd_map2(out32, key20, 20, s0);
    return 0;
}

// keccak(account || key) into out32 (spending_limit_key). The 40-byte
// preimage has its own buffer: it used to be kc_w(21) and ran into kc_w(22).
var kc_akb: [u8; 40];

@total @span(acct20, 20, key20, 20, out32, 32) fn kc_ak(acct20: u64, key20: u64, out32: u64) -> u64 {
    let b = bufaddr(kc_akb);
    hd_copy(b, acct20, 20);
    hd_copy(b + 20, key20, 20);
    keccak256(b, 40, out32);
    return 0;
}

// spending_limits[keccak(account || key)][token] slot into out32.
@total @span(acct20, 20, key20, 20, tok20, 20, out32, 32) fn kc_limit_slot(acct20: u64, key20: u64, tok20: u64, out32: u64) -> u64 {
    let ak = kc_w(20);
    kc_ak(acct20, key20, ak);
    let s0 = kc_w(23);
    hd_map(s0, ak, 32, 1);
    hd_map2(out32, tok20, 20, s0);
    return 0;
}

// d32 = a32 + k (256-bit big-endian, k small).
@total fn kc_add(d32: u64, a32: u64, k: u64) -> u64 {
    let w = np_tw(58);
    let t = np_tw(59);
    w_from_be(w, a32, 0, 32);
    w_set64(t, k);
    w_add(w, w, t);
    w_to_be(d32, 0, w);
    return 0;
}

// Struct store of one packed word: the pre-T4 group load, then SSTORE.
@total @span(k32, 32, v32, 32) fn kc_put_group(k32: Packed, v32: u64) -> PcStatus {
    return np_group_store(bufaddr(np_akc), k32, v32);
}

// is_admin_key(account, key) into np_flag: the root key itself (no retired
// roots before T14), else an active stored key with is_admin (none from T14).
@total @span(acct20, 20, key20, 20) fn kc_is_admin(acct20: u64, key20: u64) -> PcStatus {
    if hd_eq(key20, acct20, 20) {
        let r0 = np_retired_root(acct20);
        if r0 != PcStatus.Ok {
            return r0;
        }
        if np_flag == 0 {
            np_flag = 1;
            return PcStatus.Ok;
        }
    }
    let ks = kc_w(4);
    kc_key_slot(acct20, key20, ks);
    let v = kc_w(5);
    let r = np_sload(bufaddr(np_akc), ks, v);
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = 0;
    let expiry = np_be(v + 23, 8);
    if load8(v + 21) != 0 || expiry == 0 || kc_now() >= expiry {
        return PcStatus.Ok;
    }
    if tempo_at(Fork.T14) {
        return PcStatus.Ok;
    }
    np_flag = load8(v + 20) != 0;
    return PcStatus.Ok;
}

// ensure_admin_caller(msg_sender).
@total @span(caller20, 20) fn kc_admin_caller(caller20: u64) -> PcStatus {
    let k = kc_w(0);
    np_u64_32(k, 4);
    let tk = kc_w(1);
    let r = np_tload(np_a_kc, k, tk);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(tk, 32) == 0 {
        if tempo_before(Fork.T6) {
            return np_rev(KC_E_UNAUTHORIZED);
        }
        r = kc_is_admin(caller20, tk + 12);
        if r != PcStatus.Ok {
            return r;
        }
        if np_flag == 0 {
            return np_rev(KC_E_UNAUTHORIZED);
        }
    }
    if tempo_at(Fork.T2) {
        np_u64_32(k, 5);
        let org = kc_w(2);
        r = np_tload(np_a_kc, k, org);
        if r != PcStatus.Ok {
            return r;
        }
        if hd_iszero(org, 32) || hd_eq(org + 12, caller20, 20) == 0 {
            return np_rev(KC_E_UNAUTHORIZED);
        }
    }
    return PcStatus.Ok;
}

// load_active_key(account, key, now): the row into v32 (slot ks32), or the
// revert KeyAlreadyRevoked / KeyNotFound / KeyExpired. From T14 (TIP-1137)
// the loaded copy has is_admin cleared, and update_spending_limit writes
// that copy back.
@total @span(acct20, 20, key20, 20, ks32, 32, v32, 32) fn kc_active(acct20: u64, key20: u64, ks32: u64, v32: u64) -> PcStatus {
    kc_key_slot(acct20, key20, ks32);
    let r = np_sload(bufaddr(np_akc), ks32, v32);
    if r != PcStatus.Ok {
        return r;
    }
    if load8(v32 + 21) != 0 {
        return np_rev(KC_E_REVOKED);
    }
    if tempo_at(Fork.T14) {
        store8(v32 + 20, 0);
    }
    let expiry = np_be(v32 + 23, 8);
    if expiry == 0 {
        return np_rev(KC_E_NOT_FOUND);
    }
    if kc_now() >= expiry {
        return np_rev(KC_E_EXPIRED);
    }
    return PcStatus.Ok;
}



// key_authorization_witnesses[account][witness] slot into out32.
@total @span(acct20, 20, wit32, 32, out32, 32) fn kc_wit_slot(acct20: u64, wit32: u64, out32: u64) -> u64 {
    let s0 = kc_w(23);
    hd_map(s0, acct20, 20, 3);
    hd_map2(out32, wit32, 32, s0);
    return 0;
}

// ensure_key_authorization_witness_not_burned; leaves the slot in kc_w(11).
@total @span(acct20, 20, wit32, 32) fn kc_wit_check(acct20: u64, wit32: u64) -> PcStatus {
    let ws = kc_w(11);
    kc_wit_slot(acct20, wit32, ws);
    let wv = kc_w(12);
    let r = np_sload(bufaddr(np_akc), ws, wv);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(wv, 32) == 0 {
        return np_rev(KC_E_BURNED);
    }
    return PcStatus.Ok;
}


// ---- ABI decoding of the authorize calls -----------------------------------

// Value words before T11 decode laxly (dispatch.rs: alloy without
// validation): an address keeps its low 20 bytes, a uint64 its low 8, a
// uint8 its low byte, a bytes4 its first 4, a bool is any nonzero word.
// From T11 strict decoding rejects a dirty word (empty revert): np_abi_ok
// has done that for the whole call before these run. Offsets and lengths
// are checked here at every fork (as_offset).
// A bool word: 1 when any byte is nonzero.
@total @span(p, 32) fn kc_boolw(p: u64) -> u64 {
    return hd_iszero(p, 32) == 0;
}

// The u64 of word p, or ~0 when its upper 24 bytes are not zero.
@total @span(p, 32) fn kc_u64w(p: u64) -> u64 {
    if hd_iszero(p, 24) == 0 {
        return 0xffffffffffffffff;
    }
    return np_be(p + 24, 8);
}

// Calldata offsets: the ABI walkers below read the call input as the span
// [p, p + n) of an @span(p, n) function (np_kc_rest's input, carried down)
// at offsets checked against n, so each word they read is proven inside the
// input; KC_NOF is "out of bounds". n is at most KC_MAXN (np_kc_rest halts
// a longer input with an empty revert: no call input comes near 4 GiB), so
// sums of offsets never wrap.
const KC_NOF = 0xffffffffffffffff;
const KC_MAXN = 4294967296;

// kc_u64w of the word at q when the m bytes at q hold it, else KC_NOF.
@total @span(q, m) fn kc_u64m(q: u64, m: u64) -> u64 {
    if m >= 32 {
        return kc_u64w(q);
    }
    return KC_NOF;
}

// kc_boolw of the word at q when the m bytes at q hold it, else 0.
@total @span(q, m) fn kc_boolm(q: u64, m: u64) -> u64 {
    if m >= 32 {
        return kc_boolw(q);
    }
    return 0;
}

// kc_u64w of the word at offset o of [p, p + n), or KC_NOF when it is not
// inside.
@total @span(p, n) fn kc_wd(p: u64, n: u64, o: u64) -> u64 {
    if o > n {
        return KC_NOF;
    }
    return kc_u64m(p + o, n - o);
}

// kc_boolw of the word at offset o of [p, p + n), or 0 when it is not
// inside.
@total @span(p, n) fn kc_bd(p: u64, n: u64, o: u64) -> u64 {
    if o > n {
        return 0;
    }
    return kc_boolm(p + o, n - o);
}

// Array at the offset in word base + w (relative to head base) inside
// [p, p + n): the offset of its length word with kc_len set, or KC_NOF when
// out of bounds (elw > 0: each element is elw words).
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_arr(p: u64, n: u64, base: u64, w: u64, elw: u64) -> u64 {
    if base > n || w > n {
        return KC_NOF;
    }
    let r = n - base;
    let off = kc_wd(p, n, base + w);
    if off > r {
        return KC_NOF;
    }
    let s = r - off;
    if s < 32 {
        return KC_NOF;
    }
    let a = base + off;
    let len = kc_wd(p, n, a);
    let room = (s - 32) / 32;
    if len > room {
        return KC_NOF;
    }
    if elw > 0 && len > room / elw {
        return KC_NOF;
    }
    kc_len = len;
    return a;
}

// The KeyRestrictions tuple at the offset in word w of the head at 4 of
// [p, p + n): sets kc_ka_*; returns its offset, or 0 when malformed.
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_restrictions(p: u64, n: u64, w: u64) -> u64 {
    if n < 4 || w > n {
        return 0;
    }
    let r = n - 4;
    let off = kc_wd(p, n, w);
    if off > r {
        return 0;
    }
    if r - off < 160 {
        return 0;
    }
    let c = 4 + off;
    let lim = kc_arr(p, n, c, 64, 3);
    if lim > n {
        return 0;
    }
    kc_ka_loff = lim;
    kc_ka_lw = 3;
    let calls = kc_arr(p, n, c, 128, 0);
    if calls > n {
        return 0;
    }
    kc_ka_calls = kc_len;
    kc_ka_any = kc_bd(p, n, c + 96);
    if kc_scopes_ok(p, n, calls) == 0 {
        return 0;
    }
    kc_ka_coff = calls;
    return c;
}

var kc_efh: u64;         // kc_efh_at() once kc_efh_once ran
var kc_efh_ok: u64;      // 1 once kc_efh_once ran
var kc_efhb: [u8; 33];   // keccak256([0xef]) (32), then the preimage byte

@total @span(return, 33) fn kc_efh_at() -> u64 {
    return bufaddr(kc_efhb);
}

// kc_efh, hashed on first use.
@total @once fn kc_efh_once() -> u64 {
    if kc_efh_ok == 0 {
        kc_efh_ok = 1;
        let h = kc_efh_at();
        store8(h + 32, 0xef);
        keccak256(h + 32, 1, h);
        kc_efh = kc_efh_at();
    }
    return 0;
}

// valid_account_code(code_hash, commitment) of slot i: no code without a
// commitment, else exactly [0xef]; for code the witness left out (its code
// hash is never the empty one), that hash against keccak256([0xef]). Shared
// with pc_ca.tl.
@halts("unreviewed") fn kc_code_ok(i: u64) -> u64 {
    if i >= SX_MAXA { exit(99); }   // an account slot
    if tp_cmiss[i] == 1 {
        if hd_iszero(tp_cc_ptr(i), 32) {
            return 0;
        }
        kc_efh_once();
        if kc_efh == 0 { exit(99); }   // kc_efh_once ran
        return hd_eqs(kc_efh, tp_cmiss_at(i), 32);
    }
    if hd_iszero(tp_cc_ptr(i), 32) {
        return acct_code_len(i) == 0;
    }
    return acct_code_len(i) == 1 && load8(ev_sxcode(i, 1)) == 0xef;
}

// authorize_key_internal(msg_sender, keyId, signatureType, expiry,
// enforceLimits, is_admin) for the call input [p, p + n): limits, witness
// and allowedCalls at the offsets in kc_ka_* (np_kc_rest decoded and
// bounded them: an out-of-range offset is unreachable, np_uns(96)).
@total @span(caller20, 20, key20, 20, p, n) @pre(n <= KC_MAXN) fn kc_authorize(caller20: u64, key20: u64, p: u64, n: u64, sigty: u64, expiry: u64, enforce: u64, is_admin: u64) -> PcStatus {
    let any = kc_ka_any;
    if enforce > 1 || is_admin > 1 || any > 1 {
        return np_uns(96);                  // unreachable: kc_boolw / kc_bd words are 0 or 1
    }
    let akc = bufaddr(np_akc);
    let r = kc_admin_caller(caller20);
    if r != PcStatus.Ok {
        return r;
    }
    if tempo_at(Fork.T14) {
        // with_warm_caller_info (no gas): a caller with a configuration
        // commitment must carry the configurable account code [0xef]
        let cw = kc_w(6);
        w_from_be(cw, caller20, 0, 20);
        let ci = sx_slot(cw);
        if ci >= SX_MAXA {
            return np_uns(96);              // unreachable: sx_slot returns an account slot
        }
        if tp_root_key_retired(ci) && kc_code_ok(ci) == 0 {
            return np_rev(KC_E_BAD_KEY_ID);
        }
    }
    // TIP-1111 delegate grant: a ConfigurableAccount keyId from T14
    let deleg = sigty == 3 && tempo_at(Fork.T14);
    if hd_iszero(key20, 20) {
        return np_rev(KC_E_ZERO_KEY);
    }
    if (is_admin == 1 || deleg) && hd_eq(key20, caller20, 20) {
        return np_rev(KC_E_BAD_KEY_ID);
    }
    if deleg {
        // valid_account (no read), then with_account_info's gas and
        // valid_account_code(code_hash, commitment)
        let dw = kc_w(6);
        w_from_be(dw, key20, 0, 20);
        if tp_valid_native_account(dw, gas_tempo) == 0 {
            return np_rev(KC_E_BAD_KEY_ID);
        }
        r = np_acct_code(key20);
        if r != PcStatus.Ok {
            return r;
        }
        if kc_code_ok(sx_slot(dw)) == 0 {
            return np_rev(KC_E_BAD_KEY_ID);
        }
    }
    // is_t0(): not under Genesis (gas_genesis), where an expiry of 0 or in
    // the past is stored as given
    if tempo_is_t0() && expiry <= kc_now() {
        return np_rev(KC_E_PAST);
    }
    let ks: Packed = kc_w(3);
    kc_key_slot(caller20, key20, ks);
    let v = kc_w(5);
    r = np_sload(akc, ks, v);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(v + 23, 8) == 0 {
        return np_rev(KC_E_EXISTS);
    }
    if load8(v + 21) != 0 {
        return np_rev(KC_E_REVOKED);
    }
    // TIP-1111: a migrated (retired) key only takes ConfigurableAccount grants
    if deleg == 0 {
        r = np_retired_root(key20);
        if r != PcStatus.Ok {
            return r;
        }
        if np_flag {
            return np_rev(KC_E_BAD_SIGTYPE);
        }
    }
    if sigty > 3 || (sigty == 3 && tempo_before(Fork.T14)) {
        return np_rev(KC_E_BAD_SIGTYPE);        // try_from / ConfigurableAccount before T14
    }
    // the limits: nlim elements of lw bytes after the length word at lo
    let lo = kc_ka_loff;
    let nlim = 0;
    let lb = 0;
    if lo != KC_NOF {
        if lo > n {
            return np_uns(96);              // unreachable: kc_arr's offsets lie inside the input
        }
        lb = lo;
        nlim = np_be(mem_sl(p, n, lo + 24, 8), 8);
        if nlim > n {
            return np_uns(96);              // unreachable: kc_arr bounds the length by the input
        }
    }
    let lw = 64;
    if kc_ka_lw == 3 {
        lw = 96;
    }
    if tempo_at(Fork.T3) {
        // T3+ limits come from kc_restrictions
        if enforce == 1 && lo != KC_NOF {
            let fdup = kc_first_dup(p, n, lb + 44, nlim, lw, 20);
            if fdup == KC_NOF {
                return np_uns(99);              // past KC_DDN keys: unreachable by gas
            }
            if fdup < nlim {
                return np_rev(KC_E_BAD_LIMIT);  // a token twice (HashSet)
            }
        }
        if any == 1 {
            if tempo_at(Fork.T5) && kc_ka_calls != 0 {
                return np_rev(KC_E_BAD_SCOPE);
            }
        }
    } else {
        let i2 = 0;
        while i2 < nlim fuel KC_FUEL {
            if lw == 96 && hd_iszero(mem_sl(p, n, lb + 32 + lw * i2 + 88, 8), 8) == 0 {
                return np_rev(KC_E_BAD_LIMIT);
            }
            i2 = i2 + 1;
        }
        if any == 0 || kc_ka_calls != 0 {
            return np_rev(KC_E_BAD_SCOPE);
        }
    }
    let wo = kc_ka_woff;
    if wo != KC_NOF {
        r = kc_wit_check(caller20, mem_sl(p, n, wo, 32));
        if r != PcStatus.Ok {
            return r;
        }
    }
    let row = kc_w(13);
    hd_zero(row, 32);
    store8(row + 31, sigty);
    hd_put64be(row + 23, expiry);
    store8(row + 22, enforce);
    store8(row + 20, is_admin);
    r = kc_put_group(ks, row);
    if r != PcStatus.Ok {
        return r;
    }
    if is_admin == 0 {
        let now = kc_now();
        if enforce == 1 {
            let i3 = 0;
            while i3 < nlim fuel KC_FUEL {
                let e = lb + 32 + lw * i3;
                let ls = kc_w(6);
                kc_limit_slot(caller20, key20, mem_sl(p, n, e + 12, 20), ls);
                let amt = mem_sl(p, n, e + 32, 32);
                if tempo_at(Fork.T3) {
                    if hd_iszero(amt, 16) == 0 {
                        return np_rev(KC_E_BAD_LIMIT);
                    }
                    let period = np_be(mem_sl(p, n, e + 88, 8), 8);
                    let pend = 0;
                    if period != 0 {
                        pend = 0xffffffffffffffff;
                        let room = 0xffffffffffffffff - period;
                        if now <= room {
                            pend = 0xffffffffffffffff - (room - now);   // now + period
                        }
                    }
                    r = np_sstore(akc, ls, amt);
                    if r != PcStatus.Ok {
                        return r;
                    }
                    let ls1: Packed = kc_w(8);
                    kc_add(ls1, ls, 1);
                    let l1 = kc_w(9);
                    hd_copy(l1, amt, 32);
                    hd_put64be(l1, pend);
                    hd_put64be(l1 + 8, period);
                    r = kc_put_group(ls1, l1);
                } else {
                    r = np_sstore(akc, ls, amt);
                }
                if r != PcStatus.Ok {
                    return r;
                }
                i3 = i3 + 1;
            }
        }
        if tempo_at(Fork.T3) {
            // replace_allowed_calls: clear_all_target_scopes (targets.read,
            // targets.delete), then is_scoped.write
            let ak = kc_w(14);
            kc_ak(caller20, key20, ak);
            let base = kc_w(15);
            hd_map(base, ak, 32, 2);
            kc_sw(0);
            hd_copy(bufaddr(kc_sbb), base, 32);
            r = kc_clear_all();
            if r != PcStatus.Ok {
                return r;
            }
            let sv = kc_w(18);
            r = np_sload(akc, base, sv);
            if r != PcStatus.Ok {
                return r;
            }
            store8(sv + 31, 1 - any);
            r = np_sstore(akc, base, sv);
            if r != PcStatus.Ok {
                return r;
            }
            if any == 0 && kc_ka_calls != 0 {
                kc_sw(0);
                hd_copy(bufaddr(kc_sbb), base, 32);
                let co = kc_ka_coff;
                r = kc_validate_scopes(p, n, co);
                if r != PcStatus.Ok {
                    return r;
                }
                let si = 0;
                while si < kc_ka_calls fuel KC_FUEL {
                    r = kc_upsert(p, n, kc_elem(p, n, co, si, 2));
                    if r != PcStatus.Ok {
                        return r;
                    }
                    si = si + 1;
                }
            }
        }
    }
    // the events' topics (3 words) and data (2 words)
    if kc_t_wit == 0 || kc_t_auth == 0 || kc_t_admin == 0 {
        return np_uns(96);                  // unreachable: kc_init set them
    }
    let tw = kc_t_wit;
    let ta = kc_t_auth;
    let tad = kc_t_admin;
    let tp = bufaddr(kc_evt);
    if wo != KC_NOF {
        hd_copy(tp, tw, 32);
        hd_zero(tp + 32, 32);
        hd_copy(tp + 44, caller20, 20);
        hd_copy(tp + 64, mem_sl(p, n, wo, 32), 32);
        r = np_emit(akc, 3, tp, tp, 0);
        if r != PcStatus.Ok {
            return r;
        }
    }
    // KeyAuthorized(account, publicKey indexed; signatureType, expiry)
    hd_copy(tp, ta, 32);
    hd_zero(tp + 32, 64);
    hd_copy(tp + 44, caller20, 20);
    hd_copy(tp + 76, key20, 20);
    let d = bufaddr(kc_evd);
    np_u64_32(d, sigty);
    np_u64_32(d + 32, expiry);
    r = np_emit(akc, 3, tp, d, 64);
    if r != PcStatus.Ok {
        return r;
    }
    if is_admin == 1 {
        hd_copy(tp, tad, 32);
        r = np_emit(akc, 3, tp, tp, 0);
    }
    np_out_len = 0;
    return r;
}
var kc_evt: [u8; 96];    // kc_authorize's event topics
var kc_evd: [u8; 64];    //   and data

// ---- views -----------------------------------------------------------------


// The fork window of each IAccountKeychain selector: 1 when dispatched now,
// 0 when outside it, 2 when not a selector of it.
@total fn kc_scheduled(sel: u64) -> u64 {
    let t = gas_tempo;
    if sel == 0x54063a55 || sel == 0x5ae7ab32 || sel == 0xcbbb4480 || sel == 0xbc298553 || sel == 0xb07fbc1a {
        return 1;
    }
    if sel == 0x980a6025 || sel == 0xf5456703 || sel == 0xf3941811 || sel == 0xa7f72cab || sel == 0x0163e7ec {
        return fork_at(t, Fork.T3);
    }
    if sel == 0xe3c154d2 || sel == 0xcff31c46 || sel == 0x8e6c7e11 {
        return fork_at(t, Fork.T5);
    }
    if sel == 0x9a424307 {
        return fork_at(t, Fork.T6) && fork_before(t, Fork.T14);
    }
    if sel == 0x9009a18d {
        return fork_at(t, Fork.T6);
    }
    if sel == 0x63b4290d {
        return fork_before(t, Fork.T3);
    }
    return 2;
}

// The selectors the generated module (pc_lg_account_keychain.tl, from
// examples/precompiles/account_keychain.tl) does not dispatch: it has charged
// the input, read the selector and checked its ABI (np_abi_ok PA_KC).
@total @span(caller20, 20, inp, n) fn np_kc_rest(caller20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    kc_init();
    if n > KC_MAXN {
        return np_rev_empty();
    }
    let r = PcStatus.Ok;
    let isauth = sel == 0x54063a55 || sel == 0x980a6025 || sel == 0xe3c154d2 || sel == 0x9a424307;
    if isauth && tempo_at(Fork.T11) && tempo_before(Fork.T14) && n >= 68 {
        // rejects_configurable_account_type: signatureType word == 3
        if hd_iszero(inp + 36, 31) && load8(inp + 67) == 3 {
            return np_rev_empty();
        }
    }
    let sch = kc_scheduled(sel);
    if sch != 1 {
        return np_unknown_sel(sel);
    }
    if np_abi_ok(PA_KC, inp, n) == 0 {
        return np_rev_empty();
    }
    if isauth {
        kc_ka_loff = KC_NOF;
        kc_ka_lw = 2;
        kc_ka_calls = 0;
        kc_ka_any = 1;
        kc_ka_woff = KC_NOF;
        let nh = 3;
        if sel == 0x54063a55 {
            nh = 5;
        } else if sel == 0xe3c154d2 {
            nh = 4;
        }
        if np_need(n, nh) == 0 {
            return np_rev_empty();
        }
        // before T11 the low byte; above 3 it is __Invalid, which reverts
        // InvalidSignatureType at try_from in kc_authorize
        let sigty = load8(np_arg(inp, 1) + 31);
        if tempo_at(Fork.T11) && sigty > 3 {
            return np_rev_empty();              // strict enum decoding
        }
        let expiry = 0xffffffffffffffff;
        let enforce = 0;
        let is_admin = 0;
        if sel == 0x54063a55 {
            expiry = np_be(np_arg(inp, 2) + 24, 8);
            enforce = kc_boolw(np_arg(inp, 3));
            // the limits array at the offset in word 4 of the head at 4
            let lim = kc_arr(inp, n, 4, 128, 2);
            if lim == KC_NOF {
                return np_rev_empty();
            }
            kc_ka_loff = lim;
            if tempo_at(Fork.T3) {
                r = np_rev(KC_E_LEGACY_SEL);
                let npo1 = np_o();
                hd_zero(npo1 + 4, 32);
                store8(npo1 + 4, 0x98);
                store8(npo1 + 5, 0x0a);
                store8(npo1 + 6, 0x60);
                store8(npo1 + 7, 0x25);
                np_out_len = 36;
                return r;
            }
        } else if sel == 0x9a424307 {
            kc_ka_woff = 68;                    // word 2
            is_admin = 1;
        } else {
            let co = kc_restrictions(inp, n, 68);
            if co == 0 {
                return np_rev_empty();
            }
            if co > n {
                return np_uns(96);              // unreachable: kc_restrictions's offsets lie inside the input
            }
            expiry = np_be(mem_sl(inp, n, co + 24, 8), 8);
            enforce = kc_boolw(mem_sl(inp, n, co + 32, 32));
            if sel == 0xe3c154d2 {
                kc_ka_woff = 100;               // word 3
            }
        }
        r = np_mut();
        if r != PcStatus.Ok {
            return r;
        }
        return kc_authorize(caller20, np_arg_addr(inp, 0), inp, n, sigty, expiry, enforce, is_admin);
    }
    if sel == 0x0163e7ec {
        // getAllowedCalls(address account, address keyId)
        if np_need(n, 2) == 0 {
            return np_rev_empty();
        }
        return kc_get_allowed(np_arg_addr(inp, 0), np_arg_addr(inp, 1));
    }
    if sel == 0xf5456703 {
        // setAllowedCalls(address keyId, CallScope[] scopes)
        if np_need(n, 2) == 0 {
            return np_rev_empty();
        }
        let lo = kc_arr(inp, n, 4, 32, 0);
        if lo == KC_NOF || kc_scopes_ok(inp, n, lo) == 0 {
            return np_rev_empty();
        }
        r = np_mut();
        if r != PcStatus.Ok {
            return r;
        }
        return kc_set_allowed(caller20, np_arg_addr(inp, 0), inp, n, lo);
    }
    // removeAllowedCalls(address keyId, address target)
    if np_need(n, 2) == 0 {
        return np_rev_empty();
    }
    r = np_mut();
    if r != PcStatus.Ok {
        return r;
    }
    return kc_remove_allowed(caller20, np_arg_addr(inp, 0), np_arg_addr(inp, 1));
}

// ---- call scopes (TIP-1011: replace_allowed_calls, set_allowed_calls) ------
// key_scopes[ak] at base: is_scoped (+0, bool byte 31), targets Set (values
// length +1, positions +2), target_scopes (+3): ts = map(target, base + 3)
// = { selectors Set (length ts, positions ts + 1), selector_scopes ts + 2 }:
// ss = map(selector, ts + 2) = { recipients Set (length ss, positions
// ss + 1) }. Set values sit at keccak(length slot) + i, bytes4 packed eight
// to a word from the right, addresses one per word.

var kc_s_buf: [u8; 512];
var kc_sbase: u64;       // key_scopes[ak] base slot: bufaddr(kc_sbb)
var kc_sbb: [u8; 32];

@total @span(return, 32) @pre(k <= 15) fn kc_sw(k: u64) -> u64 {
    kc_sbase = bufaddr(kc_sbb);
    return bufaddr(kc_s_buf) + 32 * k;
}

// The i-th element of an array of dynamic tuples (length word at offset arr)
// with at least hw head words, inside [p, p + n): its offset, or KC_NOF when
// out of bounds.
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_elem(p: u64, n: u64, arr: u64, i: u64, hw: u64) -> u64 {
    if arr > n || i > n / 32 || hw > 8 {
        return KC_NOF;
    }
    let base = arr + 32;
    if base > n {
        return KC_NOF;
    }
    let r = n - base;
    let off = kc_wd(p, n, base + 32 * i);
    if off > r {
        return KC_NOF;
    }
    if r - off < 32 * hw {
        return KC_NOF;
    }
    return base + off;
}

// Validates the ABI shape of a CallScope[] (length word at offset l of
// [p, p + n)): 1 when well-formed. Each loop runs at most once per element
// the input holds (KC_FUEL: the input's length, charged as gas, bounds it):
// the fuel is proven, so a smaller one (#71's 4,096, which large scope
// lists ran out of) is 65.
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_scopes_ok(p: u64, n: u64, l: u64) -> u64 {
    let c = kc_wd(p, n, l);
    let i = 0;
    while i < c fuel KC_FUEL {
        let sc = kc_elem(p, n, l, i, 2);
        if sc == KC_NOF {
            return 0;
        }
        let rules = kc_arr(p, n, sc, 32, 0);
        if rules == KC_NOF {
            return 0;
        }
        let nr = kc_len;
        let j = 0;
        while j < nr fuel KC_FUEL {
            let ru = kc_elem(p, n, rules, j, 2);
            if ru == KC_NOF {
                return 0;
            }
            let rc = kc_arr(p, n, ru, 32, 1);
            if rc == KC_NOF {
                return 0;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    return 1;
}

@total @span(sel4, 4) fn kc_is_constrained(sel4: u64) -> u64 {
    let s = np_be(sel4, 4);
    return s == 0xa9059cbb || s == 0x095ea7b3 || s == 0x95777d59;
}

// ---- duplicate detection: a heap sort of (key, index) entries ----------
// kc_dd_put(i, off) for i < cnt, then kc_dd_first: the index of the first
// key equal to an earlier one (where the pre-T11 HashSet insert fails), cnt
// when all are distinct. O(n log n). Keys are klen bytes at offsets of the
// call input [p, p + n) (n <= KC_MAXN); an entry is one word, the key's
// offset << 32 | its index, at 8 * i of a buffer of db bytes: np_out
// (kc_ddbuf), free while a call validates its input (nothing is written
// there until the result or a revert, after the sort). Past KC_DDN keys
// (2M: tens of megabytes of input, far past any block's gas) the call is
// np_uns(99), as getAllowedCalls past np_out.
const KC_DDN = 2097152;         // NP_OUTCAP / 8
const KC_DDMAX = 34359738368;   // 8 * KC_MAXN

@total @span(return, db) @pre(db <= NP_OUTCAP) fn kc_ddbuf(db: u64) -> u64 {
    return np_o();
}

@halts("unreviewed") @span(d, db) @pre(db <= KC_DDMAX) fn kc_dd_ld(d: u64, db: u64, i: u64) -> u64 {
    if i >= db {
        rt_fatal(97);                   // unreachable: callers index below db / 8
        return 0;
    }
    return mem_get_le64(mem_sl(d, db, 8 * i, 8));
}

@halts("unreviewed") @span(d, db) @pre(db <= KC_DDMAX) fn kc_dd_st(d: u64, db: u64, i: u64, v: u64) -> u64 {
    if i >= db {
        rt_fatal(97);                   // unreachable: callers index below db / 8
        return 0;
    }
    return mem_put_le64(mem_sl(d, db, 8 * i, 8), v);
}

// Entry i: the key at offset off.
@halts("unreviewed") @span(d, db) @pre(db <= KC_DDMAX) fn kc_dd_put(d: u64, db: u64, i: u64, off: Off) -> u64 {
    if off >= KC_MAXN || i >= KC_MAXN {
        rt_fatal(97);                   // unreachable: both are below n <= KC_MAXN
        return 0;
    }
    return kc_dd_st(d, db, i, off * KC_MAXN + i);
}

// The keys at offsets oa and ob compared: 0 / 1 / 2 as <, =, >.
@total @span(p, n) @pre(klen <= 32) fn kc_dd_cmp(p: u64, n: u64, oa: u64, ob: u64, klen: u64) -> u64 {
    return mem_cmp(mem_sl(p, n, oa, klen), mem_sl(p, n, ob, klen), klen);
}

// 1 when entry a orders before entry b: key bytes, then index.
@total @span(p, n, d, m) @pre(m <= KC_DDMAX && klen <= 32) fn kc_dd_lt(p: u64, n: u64, d: u64, m: u64, a: u64, b: u64, klen: u64) -> u64 {
    let ea = kc_dd_ld(d, m, a);
    let eb = kc_dd_ld(d, m, b);
    let c = kc_dd_cmp(p, n, ea >> 32, eb >> 32, klen);
    if c != 1 {
        return c == 0;
    }
    return (ea & 0xffffffff) < (eb & 0xffffffff);
}

@total @span(d, m) @pre(m <= KC_DDMAX) fn kc_dd_swap(d: u64, m: u64, a: u64, b: u64) -> u64 {
    let x = kc_dd_ld(d, m, a);
    kc_dd_st(d, m, a, kc_dd_ld(d, m, b));
    kc_dd_st(d, m, b, x);
    return 0;
}

@total @span(p, n, d, m) @pre(m <= KC_DDMAX && klen <= 32) fn kc_dd_sift(p: u64, n: u64, d: u64, m: u64, start: u64, end: u64, klen: u64) -> u64 {
    let root = start;
    while root < end fuel KC_FUEL {
        if root >= KC_MAXN {
            return 0;                   // unreachable: root < end <= m <= n
        }
        let c = 2 * root + 1;
        if c >= end {
            return 0;
        }
        if c + 1 < end && kc_dd_lt(p, n, d, m, c, c + 1, klen) {
            c = c + 1;
        }
        if kc_dd_lt(p, n, d, m, root, c, klen) == 0 {
            return 0;
        }
        kc_dd_swap(d, m, root, c);
        root = c;
    }
    return 0;
}

@total @span(p, n, d, m) @pre(m <= KC_DDMAX && klen <= 32) fn kc_dd_first(p: u64, n: u64, d: u64, m: u64, cnt: u64, klen: u64) -> u64 {
    if cnt < 2 {
        return cnt;
    }
    let s = cnt / 2;
    while s > 0 fuel KC_FUEL {
        s = s - 1;
        kc_dd_sift(p, n, d, m, s, cnt, klen);
    }
    let e = cnt;
    while e > 1 fuel KC_FUEL {
        e = e - 1;
        kc_dd_swap(d, m, 0, e);
        kc_dd_sift(p, n, d, m, 0, e, klen);
    }
    // sorted by (key, index): an entry equal to the one before it repeats
    // an earlier key; the smallest such index is the first repeat
    let best = cnt;
    let i = 1;
    while i < cnt fuel KC_FUEL {
        let ea = kc_dd_ld(d, m, i);
        if kc_dd_cmp(p, n, ea >> 32, kc_dd_ld(d, m, i - 1) >> 32, klen) == 1 {
            let idx = ea & 0xffffffff;
            if idx < best {
                best = idx;
            }
        }
        i = i + 1;
    }
    return best;
}

// The first repeat among cnt keys of klen bytes at offsets base, base +
// stride, ... of [p, p + n); KC_NOF past KC_DDN keys.
@halts("unreviewed") @span(p, n) @pre(n <= KC_MAXN && klen <= 32) fn kc_first_dup(p: u64, n: u64, base: u64, cnt: u64, stride: u64, klen: u64) -> u64 {
    if cnt < 2 {
        return cnt;
    }
    if cnt > n || stride > 4096 || base > n {
        rt_fatal(97);                   // unreachable: a validated array's keys
        return 0;
    }
    if cnt > KC_DDN {
        return KC_NOF;                  // np_uns(99) at the callers
    }
    let db = 8 * cnt;
    let d = kc_ddbuf(db);
    let i = 0;
    while i < cnt fuel KC_FUEL {
        kc_dd_put(d, db, i, base + stride * i);
        i = i + 1;
    }
    return kc_dd_first(p, n, d, db, cnt, klen);
}

// has_duplicates_metered: T11+ 20 gas per item; np_flag = 1 on a duplicate
// among cnt items of klen bytes at offsets base, base + stride, ...
@total @span(p, n) @pre(n <= KC_MAXN && klen <= 32) fn kc_dups(p: u64, n: u64, base: u64, cnt: u64, stride: u64, klen: u64) -> PcStatus {
    if tempo_at(Fork.T11) {
        if cnt > KC_USE20_MAX {
            return PcStatus.Oog;              // 20 * cnt past u64: out of gas
        }
        let r = np_use(20 * cnt);
        if r != PcStatus.Ok {
            return r;
        }
    }
    let f = kc_first_dup(p, n, base, cnt, stride, klen);
    if f == KC_NOF {
        return np_uns(99);              // past KC_DDN keys: unreachable by gas
    }
    np_flag = f < cnt;
    return PcStatus.Ok;
}

// The validators and upsert below walk a CallScope[] kc_scopes_ok already
// validated, at offsets of [p, p + n): kc_elem / kc_arr never fail there
// (KC_NOF is answered np_uns(97), unreachable).

// validate_call_scope(scope at offset sc): target != 0, then
// validate_selector_rules.
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_validate_scope(p: u64, n: u64, sc: u64) -> PcStatus {
    if sc > n {
        return np_uns(97);                  // unreachable: a kc_scopes_ok-validated CallScope[]
    }
    if hd_iszero(mem_sl(p, n, sc + 12, 20), 20) {
        return np_rev(KC_E_BAD_SCOPE);
    }
    let rules = kc_arr(p, n, sc, 32, 0);
    if rules == KC_NOF {
        return np_uns(97);                  // unreachable: a kc_scopes_ok-validated CallScope[]
    }
    let nr = kc_len;
    if nr == 0 {
        return PcStatus.Ok;
    }
    let r = PcStatus.Ok;
    if tempo_at(Fork.T11) {
        if nr > KC_USE20_MAX {
            return PcStatus.Oog;              // 20 * nr past u64: out of gas
        }
        r = np_use(20 * nr);
        if r != PcStatus.Ok {
            return r;
        }
    }
    if nr > n {
        return np_uns(97);                  // unreachable: a kc_scopes_ok-validated CallScope[]
    }
    if nr > KC_DDN {
        return np_uns(99);              // past KC_DDN keys: unreachable by gas
    }
    // the rules' selectors, at their element offsets
    let db = 8 * nr;
    let d = kc_ddbuf(db);
    let i = 0;
    while i < nr fuel KC_FUEL {
        let ru = kc_elem(p, n, rules, i, 2);
        if ru == KC_NOF {
            return np_uns(97);              // unreachable: a kc_scopes_ok-validated CallScope[]
        }
        kc_dd_put(d, db, i, ru);
        i = i + 1;
    }
    let fd = kc_dd_first(p, n, d, db, nr, 4);
    if fd < nr && tempo_at(Fork.T11) {
        return np_rev(KC_E_BAD_SCOPE);
    }
    // pre-T11: the duplicate is found when its second copy is reached
    return kc_validate_rules_upto(p, n, sc, rules, nr, fd);
}

// The per-rule checks of validate_selector_rules for rules 0..stop-1 (stop
// = a duplicate's index: revert there; nr: none) of the nr rules at
// offset rules.
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_validate_rules_upto(p: u64, n: u64, sc: u64, rules: u64, nr: u64, stop: u64) -> PcStatus {
    if sc > n {
        return np_uns(97);                  // unreachable: a kc_scopes_ok-validated CallScope[]
    }
    let tg = mem_sl(p, n, sc + 12, 20);
    let tip20 = 2;                  // unknown until asked
    let i = 0;
    while i < nr fuel KC_FUEL {
        if i == stop {
            return np_rev(KC_E_BAD_SCOPE);
        }
        let ru = kc_elem(p, n, rules, i, 2);
        if ru == KC_NOF {
            return np_uns(97);              // unreachable: a kc_scopes_ok-validated CallScope[]
        }
        let rc = kc_arr(p, n, ru, 32, 1);
        if rc == KC_NOF {
            return np_uns(97);              // unreachable: a kc_scopes_ok-validated CallScope[]
        }
        let k1 = kc_len;
        if k1 != 0 {
            if kc_is_constrained(mem_sl(p, n, ru, 4)) == 0 {
                return np_rev(KC_E_BAD_SCOPE);
            }
            if tip20 == 2 {
                tip20 = np_is_tip20(tg);
                if tip20 == 1 && tempo_before(Fork.T4) {
                    let r0 = np_acct_code(tg);
                    if r0 != PcStatus.Ok {
                        return r0;
                    }
                    tip20 = np_flag;
                }
            }
            if tip20 == 0 {
                return np_rev(KC_E_BAD_SCOPE);
            }
            if rc > n || k1 > n / 32 {
                return np_uns(97);          // unreachable: a kc_scopes_ok-validated CallScope[]
            }
            let k = 0;
            while k < k1 fuel KC_FUEL {
                if hd_iszero(mem_sl(p, n, rc + 44 + 32 * k, 20), 20) {
                    return np_rev(KC_E_BAD_SCOPE);
                }
                k = k + 1;
            }
            let r = kc_dups(p, n, rc + 44, k1, 32, 20);
            if r != PcStatus.Ok {
                return r;
            }
            if np_flag == 1 {
                return np_rev(KC_E_BAD_SCOPE);
            }
        }
        i = i + 1;
    }
    return PcStatus.Ok;
}

// validate_call_scopes(scopes at offset l): T11+ target duplicates then
// each scope; before T11 duplicates as they are reached, each scope
// validated there from T4 (before T4 inside upsert_target_scope).
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_validate_scopes(p: u64, n: u64, l: u64) -> PcStatus {
    let cnt = kc_wd(p, n, l);
    let r = PcStatus.Ok;
    if tempo_at(Fork.T11) {
        if cnt > KC_USE20_MAX {
            return PcStatus.Oog;              // 20 * cnt past u64: out of gas
        }
        r = np_use(20 * cnt);
        if r != PcStatus.Ok {
            return r;
        }
    }
    if cnt > n {
        return np_uns(97);                  // unreachable: a kc_scopes_ok-validated CallScope[]
    }
    if cnt > KC_DDN {
        return np_uns(99);              // past KC_DDN keys: unreachable by gas
    }
    let db = 8 * cnt;
    let d = kc_ddbuf(db);
    let i = 0;
    while i < cnt fuel KC_FUEL {
        let sc = kc_elem(p, n, l, i, 2);
        if sc > n {
            return np_uns(97);              // unreachable: a kc_scopes_ok-validated CallScope[]
        }
        kc_dd_put(d, db, i, sc + 12);
        i = i + 1;
    }
    let fd = kc_dd_first(p, n, d, db, cnt, 20);
    if fd < cnt && tempo_at(Fork.T11) {
        return np_rev(KC_E_BAD_SCOPE);
    }
    let i2 = 0;
    while i2 < cnt fuel KC_FUEL {
        let sc2 = kc_elem(p, n, l, i2, 2);
        if i2 == fd {
            return np_rev(KC_E_BAD_SCOPE);      // pre-T11: its second copy
        }
        if tempo_at(Fork.T4) {
            r = kc_validate_scope(p, n, sc2);
            if r != PcStatus.Ok {
                return r;
            }
        }
        i2 = i2 + 1;
    }
    return PcStatus.Ok;
}

// Set::insert(el) for the set whose length slot is len32 (klen-byte keys).
@total @span(len32, 32, el, klen) @pre(klen <= 32) fn kc_set_insert(len32: u64, el: u64, klen: u64) -> PcStatus {
    if klen == 0 {
        return np_uns(97);                      // unreachable: keys are bytes4 or addresses
    }
    let ps1 = kc_sw(10);
    kc_add(ps1, len32, 1);
    let ps = kc_sw(11);
    hd_map2(ps, el, klen, ps1);
    let v = kc_sw(12);
    let r = np_sload(bufaddr(np_akc), ps, v);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(v, 32) == 0 {
        return PcStatus.Ok;                           // already present
    }
    r = np_sload(bufaddr(np_akc), len32, v);
    if r != PcStatus.Ok {
        return r;
    }
    // load_checked_len past u32, then checked_position(len): UnderOverflow
    let len = np_be(v + 28, 4);
    if hd_iszero(v, 28) == 0 || len >= 0xffffffff {
        return vc_panic(0x11);                  // len is at most 0xffffffff
    }
    let pv = kc_sw(13);
    np_u64_32(pv, len + 1);
    r = np_sstore(bufaddr(np_akc), ps, pv);
    if r != PcStatus.Ok {
        return r;
    }
    // values.push(el)
    r = np_sload(bufaddr(np_akc), len32, v);
    if r != PcStatus.Ok {
        return r;
    }
    if klen <= 16 && len >= 0xffffffff / klen {
        // Rust's Fatal("Vec is at max capacity"), a block abort; unreachable:
        // a bytes4 set must first hold 2^30 - 1 selectors
        return np_uns(97);
    }
    let d = kc_sw(14);
    keccak256(len32, 32, d);
    let es = kc_sw(15);
    if klen <= 16 {
        if klen != 4 {
            return np_uns(97);                  // unreachable: keys are bytes4 or addresses
        }
        let per = 8;
        kc_add(es, d, len / per);
        r = np_sload(bufaddr(np_akc), es, v);
        if r != PcStatus.Ok {
            return r;
        }
        let off = (len % per) * klen;
        if off + klen > 32 {
            return np_uns(97);                  // unreachable: off + klen <= per * klen <= 32
        }
        let at = 32 - (off + klen);
        hd_copy(v + at, el, klen);
        r = np_sstore(bufaddr(np_akc), es, v);
    } else {
        if klen != 20 {
            return np_uns(97);                  // unreachable: keys are bytes4 or addresses
        }
        kc_add(es, d, len);
        hd_zero(v, 12);
        hd_copy(v + 12, el, 20);
        r = np_sstore(bufaddr(np_akc), es, v);
    }
    if r != PcStatus.Ok {
        return r;
    }
    return np_sstore(bufaddr(np_akc), len32, pv);
}

// upsert_target_scope(ak, scope at offset sc) under kc_sbb.
@total @span(p, n) @pre(n <= KC_MAXN) fn kc_upsert(p: u64, n: u64, sc: u64) -> PcStatus {
    let r = PcStatus.Ok;
    if tempo_before(Fork.T4) {
        r = kc_validate_scope(p, n, sc);
        if r != PcStatus.Ok {
            return r;
        }
    }
    if sc > n {
        return np_uns(97);                  // unreachable: a kc_scopes_ok-validated CallScope[]
    }
    let tg = mem_sl(p, n, sc + 12, 20);
    let tl = kc_sw(0);
    kc_add(tl, bufaddr(kc_sbb), 1);
    r = kc_set_insert(tl, tg, 20);
    if r != PcStatus.Ok {
        return r;
    }
    let t3 = kc_sw(1);
    kc_add(t3, bufaddr(kc_sbb), 3);
    let ts = kc_sw(2);
    hd_map2(ts, tg, 20, t3);
    r = kc_clear_target(tg);                    // clear_target_selectors
    if r != PcStatus.Ok {
        return r;
    }
    let rules = kc_arr(p, n, sc, 32, 0);
    if rules == KC_NOF {
        return np_uns(97);                  // unreachable: a kc_scopes_ok-validated CallScope[]
    }
    let nr = kc_len;
    let ts2 = kc_sw(3);
    kc_add(ts2, ts, 2);
    let i = 0;
    while i < nr fuel KC_FUEL {
        let ru = kc_elem(p, n, rules, i, 2);
        if ru == KC_NOF {
            return np_uns(97);              // unreachable: a kc_scopes_ok-validated CallScope[]
        }
        let sel = mem_sl(p, n, ru, 4);
        r = kc_set_insert(ts, sel, 4);
        if r != PcStatus.Ok {
            return r;
        }
        let ss = kc_sw(4);
        hd_map2(ss, sel, 4, ts2);
        let rc = kc_arr(p, n, ru, 32, 1);
        if rc == KC_NOF {
            return np_uns(97);              // unreachable: a kc_scopes_ok-validated CallScope[]
        }
        let k1 = kc_len;
        if k1 == 0 {
            if tempo_before(Fork.T4) {
                r = kc_set_delete(ss, 20);
                if r != PcStatus.Ok {
                    return r;
                }
            }
        } else {
            if rc > n || k1 > n / 32 {
                return np_uns(97);          // unreachable: a kc_scopes_ok-validated CallScope[]
            }
            // Set::write(recipients): the old values' positions cleared,
            // the new values and positions, the length, the stale tail
            let v = kc_sw(5);
            r = kc_vlen(ss);
            if r != PcStatus.Ok {
                return r;
            }
            let old = kc_n;
            let p1 = kc_sw(6);
            kc_add(p1, ss, 1);
            let d = kc_sw(7);
            keccak256(ss, 32, d);
            let z = kc_sw(15);
            hd_zero(z, 32);
            let k0 = 0;
            while k0 < old fuel KC_FUEL {
                r = kc_vget(ss, k0, 20, v);
                if r != PcStatus.Ok {
                    return r;
                }
                let ops = kc_sw(8);
                hd_map2(ops, v, 20, p1);
                r = np_sstore(bufaddr(np_akc), ops, z);
                if r != PcStatus.Ok {
                    return r;
                }
                k0 = k0 + 1;
            }
            let k = 0;
            while k < k1 fuel KC_FUEL {
                let rcp = mem_sl(p, n, rc + 44 + 32 * k, 20);
                let ps = kc_sw(8);
                hd_map2(ps, rcp, 20, p1);
                np_u64_32(v, k + 1);
                r = np_sstore(bufaddr(np_akc), ps, v);
                if r != PcStatus.Ok {
                    return r;
                }
                let es = kc_sw(9);
                kc_add(es, d, k);
                hd_zero(v, 12);                 // the address, canonical
                hd_copy(v + 12, rcp, 20);
                r = np_sstore(bufaddr(np_akc), es, v);
                if r != PcStatus.Ok {
                    return r;
                }
                k = k + 1;
            }
            np_u64_32(v, k1);
            r = np_sstore(bufaddr(np_akc), ss, v);
            if r != PcStatus.Ok {
                return r;
            }
            k = k1;
            while k < old fuel KC_FUEL {
                let ts9 = kc_sw(9);
                kc_add(ts9, d, k);
                r = np_sstore(bufaddr(np_akc), ts9, z);
                if r != PcStatus.Ok {
                    return r;
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
    return PcStatus.Ok;
}

// key_scopes[ak].is_scoped.write(true).
@total fn kc_set_scoped() -> PcStatus {
    let v = kc_sw(5);
    let r = np_sload(bufaddr(np_akc), bufaddr(kc_sbb), v);
    if r != PcStatus.Ok {
        return r;
    }
    store8(v + 31, 1);
    return np_sstore(bufaddr(np_akc), bufaddr(kc_sbb), v);
}

// set_allowed_calls(msg_sender, keyId, scopes at offset l of the input
// [p, p + n), kc_scopes_ok-validated).
@total @span(caller20, 20, key20, 20, p, n) @pre(n <= KC_MAXN) fn kc_set_allowed(caller20: u64, key20: u64, p: u64, n: u64, l: u64) -> PcStatus {
    let r = kc_admin_caller(caller20);
    if r != PcStatus.Ok {
        return r;
    }
    let ks: Packed = kc_w(3);
    let v = kc_w(5);
    r = kc_active(caller20, key20, ks, v);
    if r != PcStatus.Ok {
        return r;
    }
    if load8(v + 20) != 0 && tempo_before(Fork.T14) {
        return np_rev(KC_E_BAD_KEY_ID);
    }
    let ak = kc_w(14);
    kc_ak(caller20, key20, ak);
    kc_sw(0);
    hd_map(bufaddr(kc_sbb), ak, 32, 2);
    let cnt = kc_wd(p, n, l);
    if cnt == 0 {
        return np_rev(KC_E_BAD_SCOPE);
    }
    r = kc_validate_scopes(p, n, l);
    if r != PcStatus.Ok {
        return r;
    }
    let i = 0;
    while i < cnt fuel KC_FUEL {
        r = kc_upsert(p, n, kc_elem(p, n, l, i, 2));
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    r = kc_set_scoped();
    np_out_len = 0;
    return r;
}



// ---- removeAllowedCalls / getAllowedCalls (T3+) ----------------------------
// Set (storage/types/set.rs) over the slots above: len() = load_checked_len
// (u32), values[i] the packed / full element, positions u32 words.

var kc_r_buf: [u8; 640];
var kc_n: u64;           // length of the last kc_vlen

// Calldata and set loops: bounded by the calldata's length or by gas.
const KC_FUEL = 0xffffffffffffffff;
const KC_USE20_MAX = 922337203685477580;   // u64 max / 20

@total @span(return, 32) @pre(k <= 19) fn kc_rw(k: u64) -> u64 {
    return bufaddr(kc_r_buf) + 32 * k;
}

// VecHandler::len of the vector whose length slot is len32 into kc_n.
@total @span(len32, 32) fn kc_vlen(len32: u64) -> PcStatus {
    let v = kc_rw(0);
    let r = np_sload(bufaddr(np_akc), len32, v);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(v, 28) == 0 {
        return vc_panic(0x11);                    // load_checked_len: past u32
    }
    kc_n = np_be(v + 28, 4);
    return PcStatus.Ok;
}

// The current value of keychain slot k32 into out32, unmetered: a slot
// this call already read (a set element read again).
@grant(rawstate) @halts("unreviewed") @span(k32, 32, out32, 32) fn kc_peek(k32: u64, out32: u64) -> u64 {
    let e = hd_ent(bufaddr(np_akc), k32);
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    w_to_be(out32, 0, sx_ent(e) + 40);
    return 0;
}

// kc_vget without gas, for an element kc_vget already read.
@total @span(len32, 32, out, 20) @pre(klen <= 32) fn kc_vpeek(len32: u64, i: u64, klen: u64, out: u64) -> u64 {
    let d = kc_rw(16);
    keccak256(len32, 32, d);
    let es = kc_rw(17);
    let v = kc_rw(19);
    if klen == 4 {
        kc_add(es, d, i / 8);
        kc_peek(es, v);
        hd_copy(out, v + 28 - (i % 8) * 4, 4);
        return 0;
    }
    kc_add(es, d, i);
    kc_peek(es, v);
    hd_copy(out, v + 12, 20);
    return 0;
}

// values[i].read() of the set at len32 (klen 4: bytes4 packed eight to a
// word from the right; 20: an address per word) into out (klen bytes).
@total @span(len32, 32, out, 20) @pre(klen <= 32) fn kc_vget(len32: u64, i: u64, klen: u64, out: u64) -> PcStatus {
    let d = kc_rw(1);
    keccak256(len32, 32, d);
    let es = kc_rw(2);
    let v = kc_rw(3);
    if klen == 4 {
        kc_add(es, d, i / 8);
        let r = np_sload(bufaddr(np_akc), es, v);
        if r != PcStatus.Ok {
            return r;
        }
        hd_copy(out, v + 28 - (i % 8) * 4, 4);
        return PcStatus.Ok;
    }
    kc_add(es, d, i);
    let r2 = np_sload(bufaddr(np_akc), es, v);
    if r2 != PcStatus.Ok {
        return r2;
    }
    hd_copy(out, v + 12, 20);
    return PcStatus.Ok;
}

// SetHandler::delete of the set at len32: every position cleared, then the
// vector (Vec::delete: length re-read, zeroed, data slots zeroed).
@total @span(len32, 32) @pre(klen <= 32) fn kc_set_delete(len32: u64, klen: u64) -> PcStatus {
    let r = kc_vlen(len32);
    if r != PcStatus.Ok {
        return r;
    }
    let n = kc_n;
    let p1 = kc_rw(4);
    kc_add(p1, len32, 1);
    let e = kc_rw(5);
    let ps = kc_rw(6);
    let z = kc_rw(7);
    hd_zero(z, 32);
    let i = 0;
    while i < n fuel KC_FUEL {
        r = kc_vget(len32, i, klen, e);
        if r != PcStatus.Ok {
            return r;
        }
        hd_map2(ps, e, klen, p1);
        r = np_sstore(bufaddr(np_akc), ps, z);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    r = kc_vlen(len32);
    if r != PcStatus.Ok {
        return r;
    }
    let n2 = kc_n;
    r = np_sstore(bufaddr(np_akc), len32, z);
    if r != PcStatus.Ok {
        return r;
    }
    let slots = n2;
    if klen == 4 {
        slots = wadd(n2, 7) / 8;      // n2 < 2^32: no wrap
    }
    let d = kc_rw(8);
    keccak256(len32, 32, d);
    let es = kc_rw(9);
    i = 0;
    while i < slots fuel KC_FUEL {
        kc_add(es, d, i);
        r = np_sstore(bufaddr(np_akc), es, z);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    return PcStatus.Ok;
}

// target_scopes[target] base slot (selectors Set) under kc_sbase into ts32.
@total @span(target20, 20, ts32, 32) fn kc_ts_slot(target20: u64, ts32: u64) -> u64 {
    let t3 = kc_rw(10);
    kc_add(t3, kc_sbase, 3);
    hd_map2(ts32, target20, 20, t3);
    return 0;
}

// clear_target_selectors(ak, target): selectors.read(), each selector's
// recipients deleted, then the selectors set deleted.
@total @span(target20, 20) fn kc_clear_target(target20: u64) -> PcStatus {
    let ts = kc_rw(11);
    kc_ts_slot(target20, ts);
    let r = kc_vlen(ts);
    if r != PcStatus.Ok {
        return r;
    }
    let n = kc_n;
    let sel = kc_rw(18);
    let i = 0;
    while i < n fuel KC_FUEL {
        r = kc_vget(ts, i, 4, sel);             // Set::read
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    let ts2 = kc_rw(12);                        // ts + 2: selector_scopes
    kc_add(ts2, ts, 2);
    let ss = kc_rw(13);
    i = 0;
    while i < n fuel KC_FUEL {
        kc_vpeek(ts, i, 4, sel);
        hd_map2(ss, sel, 4, ts2);
        r = kc_set_delete(ss, 20);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    return kc_set_delete(ts, 4);
}

// clear_all_target_scopes under kc_sbase: targets.read() (length, each
// target), clear_target_selectors of each, then targets.delete().
@total fn kc_clear_all() -> PcStatus {
    let tl = kc_rw(14);
    kc_add(tl, kc_sbase, 1);
    let r = kc_vlen(tl);
    if r != PcStatus.Ok {
        return r;
    }
    let n = kc_n;
    let t = kc_rw(15);
    let i = 0;
    while i < n fuel KC_FUEL {
        r = kc_vget(tl, i, 20, t);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    i = 0;
    while i < n fuel KC_FUEL {
        kc_vpeek(tl, i, 20, t);
        r = kc_clear_target(t);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    return kc_set_delete(tl, 20);
}

// remove_allowed_calls(msg_sender, keyId, target).
@total @span(caller20, 20, key20, 20, target20, 20) fn kc_remove_allowed(caller20: u64, key20: u64, target20: u64) -> PcStatus {
    let r = kc_admin_caller(caller20);
    if r != PcStatus.Ok {
        return r;
    }
    let ks: Packed = kc_w(3);
    let v = kc_w(5);
    r = kc_active(caller20, key20, ks, v);
    if r != PcStatus.Ok {
        return r;
    }
    if load8(v + 20) != 0 && tempo_before(Fork.T14) {
        return np_rev(KC_E_BAD_KEY_ID);
    }
    np_out_len = 0;
    let ak = kc_w(14);
    kc_ak(caller20, key20, ak);
    kc_sw(0);
    hd_map(bufaddr(kc_sbb), ak, 32, 2);
    let sv = kc_rw(0);
    r = np_sload(bufaddr(np_akc), bufaddr(kc_sbb), sv);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(sv, 32) {
        return PcStatus.Ok;                           // not scoped
    }
    // targets.remove(&target): swap-and-pop
    let tl = kc_w(15);
    kc_add(tl, bufaddr(kc_sbb), 1);
    let tp = kc_w(16);
    kc_add(tp, bufaddr(kc_sbb), 2);
    let ps = kc_w(17);
    hd_map2(ps, target20, 20, tp);
    let pv = kc_w(18);
    r = np_sload(bufaddr(np_akc), ps, pv);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(pv, 32) {
        return PcStatus.Ok;
    }
    let pos = np_be(pv + 28, 4);
    r = kc_vlen(tl);
    if r != PcStatus.Ok {
        return r;
    }
    let len = kc_n;
    if len == 0 || pos > len || hd_iszero(pv, 28) == 0 {
        // a broken set invariant (Rust: a debug_assert); unreachable, only
        // this precompile writes these slots
        return np_uns(97);
    }
    if pos == 0 {
        return np_uns(97);      // unreachable: pv is nonzero and its top 28 bytes are zero
    }
    let last = len - 1;
    let d = kc_w(19);
    keccak256(tl, 32, d);
    let es = kc_w(20);
    let lv = kc_w(21);
    if pos - 1 != last {
        kc_add(es, d, last);
        r = np_sload(bufaddr(np_akc), es, lv);
        if r != PcStatus.Ok {
            return r;
        }
        let lps = kc_w(22);
        hd_map2(lps, lv + 12, 20, tp);
        r = np_sstore(bufaddr(np_akc), lps, pv);
        if r != PcStatus.Ok {
            return r;
        }
        let lcopy = kc_rw(5);
        hd_zero(lcopy, 12);
        hd_copy(lcopy + 12, lv + 12, 20);
        kc_add(es, d, pos - 1);
        r = np_sstore(bufaddr(np_akc), es, lcopy);
        if r != PcStatus.Ok {
            return r;
        }
    }
    let z = kc_rw(7);
    hd_zero(z, 32);
    kc_add(es, d, last);
    r = np_sstore(bufaddr(np_akc), es, z);
    if r != PcStatus.Ok {
        return r;
    }
    np_u64_32(lv, last);
    r = np_sstore(bufaddr(np_akc), tl, lv);
    if r != PcStatus.Ok {
        return r;
    }
    r = np_sstore(bufaddr(np_akc), ps, z);
    if r != PcStatus.Ok {
        return r;
    }
    r = kc_clear_target(target20);
    if r == PcStatus.Ok {
        np_out_len = 0;
    }
    return r;
}

// One word of np_out at offset x of [o, o + n): the u64 v (kc_owd), the
// address at a20 (kc_oadr) or the bytes4 at s4 left-aligned (kc_osel); 0
// when the word is not inside (the caller's room checks make that
// unreachable), else 1.
@total @span(o, n) fn kc_owd(o: u64, n: u64, x: u64, v: u64) -> u64 {
    if x > n {
        return 0;
    }
    if n - x < 32 {
        return 0;
    }
    np_u64_32(o + x, v);
    return 1;
}

@total @span(o, n, a20, 20) fn kc_oadr(o: u64, n: u64, x: u64, a20: u64) -> u64 {
    if x > n {
        return 0;
    }
    if n - x < 32 {
        return 0;
    }
    hd_zero(o + x, 12);
    hd_copy(o + x + 12, a20, 20);
    return 1;
}

@total @span(o, n, s4, 4) fn kc_osel(o: u64, n: u64, x: u64, s4: u64) -> u64 {
    if x > n {
        return 0;
    }
    if n - x < 32 {
        return 0;
    }
    hd_zero(o + x, 32);
    hd_copy(o + x, s4, 4);
    return 1;
}

// get_allowed_calls(account, keyId) -> (bool isScoped, CallScope[] scopes),
// ABI-encoded into np_out as it is read (targets, then per target its
// selectors, then per selector its recipients). Offsets into np_out: every
// word goes through kc_owd/kc_oadr/kc_osel, so each write is proven inside
// the NP_OUTCAP buffer; the room checks ahead of them keep the reads (and
// their gas) where they were.
@total @span(acct20, 20, key20, 20) fn kc_get_allowed(acct20: u64, key20: u64) -> PcStatus {
    let o = np_o();
    let cap = NP_OUTCAP;
    hd_zero(o, 96);
    store8(o + 63, 0x40);
    np_out_len = 96;
    if hd_iszero(key20, 20) {
        return PcStatus.Ok;                           // (false, [])
    }
    let ks: Packed = kc_w(3);
    kc_key_slot(acct20, key20, ks);
    let v = kc_w(5);
    let r = np_sload(bufaddr(np_akc), ks, v);
    if r != PcStatus.Ok {
        return r;
    }
    let expiry = np_be(v + 23, 8);
    if expiry == 0 || load8(v + 21) != 0 || kc_now() >= expiry {
        store8(o + 31, 1);                      // (true, [])
        return PcStatus.Ok;
    }
    let ak = kc_w(14);
    kc_ak(acct20, key20, ak);
    kc_sw(0);
    hd_map(bufaddr(kc_sbb), ak, 32, 2);
    let sv = kc_rw(0);
    r = np_sload(bufaddr(np_akc), bufaddr(kc_sbb), sv);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(sv, 32) {
        return PcStatus.Ok;                           // (false, [])
    }
    store8(o + 31, 1);
    let tl = kc_w(15);
    kc_add(tl, bufaddr(kc_sbb), 1);
    r = kc_vlen(tl);
    if r != PcStatus.Ok {
        return r;
    }
    let nt = kc_n;
    let heads = 96;
    if nt > (cap - heads) / 32 {
        // past the 16 MiB output buffer: unreachable, the ~524k words it
        // takes cost far more cold SLOADs than any transaction's gas
        return np_uns(99);
    }
    kc_owd(o, cap, 64, nt);
    // targets.read(): every target read (metered) first, each taken again
    // unmetered (kc_vpeek) as its scope is written
    let tg = kc_w(18);
    let sel = kc_w(19);
    let adr = kc_w(13);
    let i = 0;
    while i < nt fuel KC_FUEL {
        r = kc_vget(tl, i, 20, tg);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    let p = heads + 32 * nt;
    let ts = kc_rw(11);
    let ts2 = kc_w(16);
    let ss = kc_w(17);
    i = 0;
    while i < nt fuel KC_FUEL {
        if p > cap - 96 {
            return np_uns(99);                  // unreachable: see above
        }
        kc_vpeek(tl, i, 20, tg);
        kc_owd(o, cap, heads + 32 * i, p - heads);
        kc_oadr(o, cap, p, tg);
        kc_owd(o, cap, p + 32, 0x40);
        kc_ts_slot(tg, ts);
        r = kc_vlen(ts);
        if r != PcStatus.Ok {
            return r;
        }
        let m = kc_n;
        kc_owd(o, cap, p + 64, m);
        let rh = p + 96;
        if m > (cap - rh) / 32 {
            return np_uns(99);                  // unreachable: see above
        }
        let j = 0;
        while j < m fuel KC_FUEL {
            r = kc_vget(ts, j, 4, sel);         // selectors.read()
            if r != PcStatus.Ok {
                return r;
            }
            j = j + 1;
        }
        kc_add(ts2, ts, 2);
        let q = rh + 32 * m;
        j = 0;
        while j < m fuel KC_FUEL {
            if q > cap - 96 {
                return np_uns(99);              // unreachable: see above
            }
            kc_vpeek(ts, j, 4, sel);
            kc_owd(o, cap, rh + 32 * j, wsub(q, rh));     // q >= rh
            kc_osel(o, cap, q, sel);
            kc_owd(o, cap, q + 32, 0x40);
            hd_map2(ss, sel, 4, ts2);
            r = kc_vlen(ss);
            if r != PcStatus.Ok {
                return r;
            }
            let k = kc_n;
            kc_owd(o, cap, q + 64, k);
            if k > (cap - q - 96) / 32 {
                return np_uns(99);              // unreachable: see above
            }
            let x = 0;
            while x < k fuel KC_FUEL {
                r = kc_vget(ss, x, 20, adr);
                if r != PcStatus.Ok {
                    return r;
                }
                kc_oadr(o, cap, q + 96 + 32 * x, adr);
                x = x + 1;
            }
            q = q + 96 + 32 * k;
            j = j + 1;
        }
        p = q;
        i = i + 1;
    }
    np_out_len = p;
    return PcStatus.Ok;
}
