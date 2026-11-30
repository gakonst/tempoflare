// node pc_ca.tl: the ConfigurableAccount precompile 0xAACC00.. (T14+,
// TIP-1107 / TIP-1108 / TIP-1113 / TIP-1114) as tempoxyz/tempo
// crates/precompiles/src/configurable_account/{mod,dispatch}.rs has it:
//   deriveAccount(bytes32,uint8,(address,uint8)[])           view
//   getConfigCommitment(address)                             view
//   updateConfig((bytes32,uint64,uint8,(address,uint8)[]),uint8,(address,uint8)[])
//   upgradeAccount(uint8,(address,uint8)[]) returns (bytes32)
// The transient transaction context (tx_origin, directly_authorized_account,
// upgrade_eligibility) is seeded by the handler before execution (ca_seed:
// configurable_account/mod.rs seed_upgrade_authority, unmetered) and read
// with one TLOAD (100) per field. A commitment write (storage/evm.rs
// set_config_commitment, ConfigCommitmentWriteGas::Precompile) charges 5000,
// then NewAccountCost - 5000 for a first write and NewAccountCost again when
// the account is still empty; a first write installs the one-byte code
// [0xef] (code hash 0x309b88..). Both the code and the commitment go
// through the journal (state.tl JrKind.Code, tempo.tl tp_cc_set), so a revert of
// the call or the transaction undoes them.

enum CaElig {
    Authlist,
    NotRoot,
    Root,
}

@deterministic;

const CA_E_INVALID_ACCOUNT = 0x6d187b28;     // InvalidAccount()
const CA_E_INVALID_CONFIG = 0x35be3ac8;      // InvalidConfig()
const CA_E_THRESHOLD = 0xaabd5a09;           // InvalidThreshold()
const CA_E_OWNER = 0xfeb0f564;               // InvalidConfigurableAccountOwner()
const CA_E_WEIGHT = 0x585b9263;              // InvalidWeight()
const CA_E_TOO_MANY = 0x5e1459cc;            // TooManyOwners()
const CA_E_DUPLICATE = 0xbc7bc454;           // DuplicateOwner()
const CA_E_ORDER = 0xf523ff65;               // InvalidOwnerOrder()
const CA_E_UNAUTHORIZED = 0xe90dc344;        // UnauthorizedConfigurableAccountCaller()
const CA_E_PRIMITIVE_ROOT = 0x3bcb7111;      // PrimitiveRootRequired()
const CA_E_DIRECT = 0xfa376374;              // UpgradeMustBeDirectCall()
const CA_E_ALREADY = 0xf699bd5c;             // AccountAlreadyConfigurable()
const CA_E_HAS_CODE = 0xc58bc5b5;            // AccountHasCode()

const CA_MAX_OWNERS = 48;                    // MAX_CONFIGURABLE_ACCOUNT_OWNERS
const CA_MAX_APPROVALS = 8;                  // MAX_CONFIGURABLE_ACCOUNT_SIGNATURES
const CA_UPDATE_GAS = 5000;                  // CONFIG_COMMITMENT_UPDATE_GAS

// Transient fields (keys of 0xAACC's transient storage).
const CA_T_ORIGIN = 0;
const CA_T_DIRECT = 1;
const CA_T_ELIG = 2;
// UpgradeEligibility
const CA_ELIG_ROOT = 2;

var ca_inited: u64;
var ca_a: u64;           // 0xaacc00..: bufaddr(ca_ab)
var ca_ab: [u8; 32];
var ca_b: u64;           // preimage buffer: bufaddr(ca_bb)
var ca_bb: [u8; 1280];
var ca_ev: u64;          // event data: bufaddr(ca_evb)
var ca_evb: [u8; 4096];
var ca_code: u64;        // the one-byte account code [0xef]: bufaddr(ca_codeb)
var ca_codeb: [u8; 32];
var ca_t_upd: u64;       // ConfigurableAccountConfigUpdated topic: bufaddr(ca_tub)
var ca_tub: [u8; 32];
var ca_t_upg: u64;       // AccountUpgraded topic: bufaddr(ca_tgb)
var ca_tgb: [u8; 32];
var ca_tpb: [u8; 96];    // an event's topics (np_pb(0) is one 32-byte word)
var ca_n: u64;           // owner count of the last ca_arr
var ca_slot: u64;        // account slot of the last ca_acct
var ca_dom_acct: [u8; 34] = "tempo:configurable-account:account";
var ca_dom_cfg: [u8; 33] = "tempo:configurable-account:config";
var ca_dom_upg: [u8; 34] = "tempo:configurable-account:upgrade";
var ca_top8: [u64; 8];
var ca_xb: [u8; 256];   // ca_w scratch words
var ca_cob: [u8; 3072];  // updateConfig's current owners (CA_OWB)
var ca_nob: [u8; 3072];  // the call's owner array (CA_OWB)
var ca_cth: [u8; 128];   // updateConfig's current config head

@total @once fn ca_init() -> u64 {
    if ca_inited == 1 {
        return 0;
    }
    ca_inited = 1;
    np_init();
    np_put20(bufaddr(ca_ab), 0xaacc0000);
    ca_a = bufaddr(ca_ab);
    ca_b = bufaddr(ca_bb);
    ca_ev = bufaddr(ca_evb);
    ca_sarr = bufaddr(ca_sab);
    ca_sacct = bufaddr(ca_sactb);
    ca_ssalt = bufaddr(ca_saltb);
    ca_rh = bufaddr(ca_rhb);
    store8(bufaddr(ca_codeb), 0xef);
    ca_code = bufaddr(ca_codeb);
    np_put32(bufaddr(ca_tub), 0x30a5bc758053b4e2, 0xcab86cf2eb8332ad, 0x2abe9f2a115bf06d, 0xd8144b7ef20c70f8);
    ca_t_upd = bufaddr(ca_tub);
    np_put32(bufaddr(ca_tgb), 0xed7c30ef4cf895f1, 0x6a2829f39ee208ac, 0xe82cce15126bdf07, 0x160e27c5bc434007);
    ca_t_upg = bufaddr(ca_tgb);
    return 0;
}

@total @span(return, 32) @pre(k <= 7) fn ca_w(k: u64) -> u64 {
    return bufaddr(ca_xb) + 32 * k;
}

// The address of the 32-byte message digest a signature signs (a
// transaction's signature hash, a caller's message): the precompiles'
// signature checks here and in pc_sys.tl take one, never a block,
// transaction or code hash.
unit NpSigHash;

// keccak_gas(len): 30 + 6 per word.
@total @pre(len <= 140737488355328) fn ca_kgas(len: u64) -> u64 {
    return 30 + 6 * ((len + 31) / 32);
}

// ---- transient context ------------------------------------------------------

@grant(rawstate) @halts("unreviewed") fn ca_tset(key: u64, v20: u64, small: u64) -> u64 {
    let aw = ca_w(0);
    w_from_be(aw, ca_a, 0, 20);
    let ai = sx_slot(aw);
    let kw = ca_w(1);
    w_set64(kw, key);
    let vw = ca_w(2);
    if v20 != 0 {
        w_from_be(vw, v20, 0, 20);
    } else {
        w_set64(vw, small);
    }
    let e = sx_sfind(1, ai, kw, 1);
    if e == 0 {
        rt_fatal(95); return 0;
    }
    if e > SX_MAXT {
        rt_fatal(95); return 0;
    }
    sx_t_write(e - 1, vw);
    return 0;
}

// ConfigurableAccount::set_authority (unmetered): origin20, direct20 (the
// outer configurable signature's account, or 0 for none) and the
// UpgradeEligibility of the transaction. Only from T14.
@total fn ca_seed(origin20: u64, direct20: u64, elig: CaElig) -> u64 {
    if tempo_before(Fork.T14) {
        return 0;
    }
    ca_init();
    ca_tset(CA_T_ORIGIN, origin20, 0);
    if direct20 != 0 {
        ca_tset(CA_T_DIRECT, direct20, 0);
    } else {
        ca_tset(CA_T_DIRECT, 0, 0);
    }
    ca_tset(CA_T_ELIG, 0, elig);
    return 0;
}

// t_read of a transient field into out32 (TLOAD: 100).
@total fn ca_tread(key: u64, out32: u64) -> PcStatus {
    let k = ca_w(3);
    hd_zero(k, 32);
    store8(k + 31, key & 255);              // key: CA_T_* (0..2)
    return np_tload(bufaddr(ca_ab), k, out32);
}

// ---- ABI ---------------------------------------------------------------------

// The call input is the span [p, p + n) of an @span(p, n) function (np_ca's
// input, n <= KC_MAXN), read at offsets checked against n (pc_kc.tl's
// calldata offsets); an owner array's first CA_MAX_OWNERS entries are
// copied to a CA_OWB-byte buffer (ca_nob, or ca_cob for updateConfig's
// current config), which ca_check, the preimages and the events read.
const CA_OWB = 3072;                         // 64 * CA_MAX_OWNERS

// Element i (address word, uint8 word) of an owner array at q, the m bytes
// of the input left there: 1 when it is inside and canonical (address and
// uint8 words with zero high bytes), and then, for i < CA_MAX_OWNERS,
// copied to entry i of dst.
@total @span(q, m, dst, CA_OWB) fn ca_el(q: u64, m: u64, dst: u64, i: u64) -> u64 {
    if m < 64 {
        return 0;
    }
    if hd_iszero(q, 12) == 0 || hd_iszero(q + 32, 31) == 0 {
        return 0;
    }
    if i < CA_MAX_OWNERS {
        hd_copy(ca_ent(dst, CA_MAX_OWNERS, i), q, 64);
    }
    return 1;
}

// (address,uint8)[] at the offset in word base + w (relative to head base)
// of [p, p + n): the offset of its length word with ca_n set and its first
// CA_MAX_OWNERS entries in dst, or KC_NOF when malformed (out of bounds, or
// an element whose address or uint8 word is not canonical).
@total @span(p, n, dst, CA_OWB) @pre(n <= KC_MAXN) fn ca_arr(p: u64, n: u64, base: u64, w: u64, dst: u64) -> u64 {
    let a = kc_arr(p, n, base, w, 2);
    if a == KC_NOF {
        return KC_NOF;
    }
    let c = kc_len;
    let i = 0;
    while i < c fuel KC_FUEL {
        let e = wadd(wadd(a, 32), wmul(64, i));
        if e > n || ca_el(p + e, n - e, dst, i) == 0 {
            return KC_NOF;
        }
        i = i + 1;
    }
    ca_n = c;
    return a;
}

// Element i (address word, uint8 word) of the n owner pairs at el (an
// owner array past its length word), and its weight.
@total @span(el, n * 64, return, 64) @pre(i < n && n <= CA_MAX_OWNERS) fn ca_ent(el: u64, n: u64, i: u64) -> u64 {
    return el + 64 * i;
}

@total @span(el, n * 64) @pre(i < n && n <= CA_MAX_OWNERS) fn ca_weight(el: u64, n: u64, i: u64) -> u64 {
    return load8(ca_ent(el, n, i) + 63);
}

// Owner address i of the CA_MAX_OWNERS-entry buffer el (20 bytes).
@total @span(el, CA_OWB, return, 20) @pre(i < CA_MAX_OWNERS) fn ca_owner(el: u64, i: u64) -> u64 {
    return ca_ent(el, CA_MAX_OWNERS, i) + 12;
}

// ConfigurableAccountConfig::validate_inner over the n owners in the buffer
// el (ca_arr's dst): 0, or the precompile error selector its
// ConfigurableAccountConfigError maps to (error.rs). acct20 = 0 for
// validate(), else validate_for_account (the self-ownership check applies
// to version 0 only).
@total @span(el, CA_OWB) fn ca_check(el: u64, n: u64, threshold: u64, version: u64, acct20: u64) -> u64 {
    if n == 0 {
        return CA_E_OWNER;                   // EmptyOwners
    }
    if n > CA_MAX_OWNERS {
        return CA_E_TOO_MANY;
    }
    if threshold == 0 {
        return CA_E_THRESHOLD;               // ZeroThreshold
    }
    let i = 0;
    while i < n fuel 64 {
        let o = ca_owner(el, i);
        if hd_iszero(o, 20) {
            return CA_E_OWNER;               // ZeroOwner
        }
        if version == 0 && acct20 != 0 && hd_eq(o, acct20, 20) {
            return CA_E_OWNER;               // AccountIsOwner
        }
        i = i + 1;
    }
    i = 0;
    while i < n fuel 64 {
        if ca_weight(el, CA_MAX_OWNERS, i) == 0 {
            return CA_E_WEIGHT;              // ZeroWeight
        }
        i = i + 1;
    }
    let sorted = 1;
    i = 1;
    while i < n fuel 64 {
        if mem_cmp(ca_owner(el, i - 1), ca_owner(el, i), 20) != 0 {
            sorted = 0;
        }
        i = i + 1;
    }
    if sorted == 0 {
        i = 1;
        while i < n fuel 64 {
            let j = 0;
            while j < i fuel 64 {
                if hd_eq(ca_owner(el, j), ca_owner(el, i), 20) {
                    return CA_E_DUPLICATE;
                }
                j = j + 1;
            }
            i = i + 1;
        }
        return CA_E_ORDER;
    }
    let total = 0;
    i = 0;
    while i < 8 fuel 8 {
        ca_top8[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < n fuel 64 {
        let w = ca_weight(el, CA_MAX_OWNERS, i);
        total = wadd(total, w);
        if w > ca_top8[0] {
            ca_top8[0] = w;
            let j = 0;
            while j < 7 && ca_top8[j] > ca_top8[j + 1] fuel 8 {
                let t = ca_top8[j];
                ca_top8[j] = ca_top8[j + 1];
                ca_top8[j + 1] = t;
                j = j + 1;
            }
        }
        i = i + 1;
    }
    if total > 255 {
        return CA_E_WEIGHT;                  // TotalWeightExceedsMax
    }
    let reach = 0;
    i = 0;
    while i < 8 fuel 8 {
        reach = wadd(reach, ca_top8[i]);
        i = i + 1;
    }
    if threshold > reach {
        return CA_E_THRESHOLD;               // ThresholdExceedsWeight
    }
    return 0;
}

// The owner set of the n pairs at el as n (address, weight) records of 21
// bytes at q.
@total @span(q, n * 21, el, n * 64) @pre(n <= CA_MAX_OWNERS) fn ca_put_set(q: u64, el: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let e = ca_ent(el, n, i);
        hd_copy(q + 21 * i, e + 12, 20);
        store8(q + 21 * i + 20, load8(e + 63));
        i = i + 1;
    }
    return 0;
}

// commitment_preimage (n <= 48 owner pairs at el) into ca_b; returns its
// length.
@total @span(salt32, 32, el, n * 64) @pre(n <= CA_MAX_OWNERS) fn ca_cfg_pre(salt32: u64, version: u64, threshold: u64, el: u64, n: u64) -> u64 {
    let b = bufaddr(ca_bb);
    let i = 0;
    while i < 33 fuel 33 {
        store8(b + i, ca_dom_cfg[i]);
        i = i + 1;
    }
    hd_copy(b + 33, salt32, 32);
    hd_put64be(b + 65, version);
    store8(b + 73, threshold & 255);
    store8(b + 74, n);
    ca_put_set(b + 75, el, n);
    return 75 + 21 * n;
}

// account_preimage (n <= 48 owner pairs at el) into ca_b; returns its
// length.
@total @span(salt32, 32, el, n * 64) @pre(n <= CA_MAX_OWNERS) fn ca_acct_pre(salt32: u64, threshold: u64, el: u64, n: u64) -> u64 {
    let b = bufaddr(ca_bb);
    let i = 0;
    while i < 34 fuel 34 {
        store8(b + i, ca_dom_acct[i]);
        i = i + 1;
    }
    hd_copy(b + 34, salt32, 32);
    store8(b + 66, threshold & 255);
    store8(b + 67, n);
    ca_put_set(b + 68, el, n);
    return 68 + 21 * n;
}

// storage.keccak256 of the commitment preimage into out32 (metered).
// el: the n owner pairs (an owner array's arr + 32).
@total @span(salt32, 32, el, n * 64) @pre(n <= CA_MAX_OWNERS) fn ca_commit_hash(salt32: u64, version: u64, threshold: u64, el: u64, n: u64, out32: u64) -> PcStatus {
    ca_cfg_pre(salt32, version, threshold, el, n);
    let len = 75 + 21 * n;               // ca_cfg_pre's length
    let r = np_use(ca_kgas(len));
    if r != PcStatus.Ok {
        return r;
    }
    keccak256(bufaddr(ca_bb), len, out32);
    return PcStatus.Ok;
}

// ---- account state -------------------------------------------------------------

// with_loaded_account(a20) (warm read 100, cold 2500 more): sets ca_slot.
@total fn ca_acct(a20: u64) -> PcStatus {
    let r = np_acct_code(a20);
    if r != PcStatus.Ok {
        return r;
    }
    let aw = ca_w(4);
    w_from_be(aw, a20, 0, 20);
    ca_slot = sx_slot(aw);
    return PcStatus.Ok;
}

// AccountInfo::is_empty: nonce 0, balance 0, no code (code the witness
// left out is code).
@total @pre(i < SX_MAXA) fn ca_empty(i: u64) -> u64 {
    return sx_nonce[i] == 0 && w_is_zero(acct_balance(i)) && acct_code_len(i) == 0 && tp_cmiss[i] == 0;
}

// set_config_commitment(a20, h32, Precompile) on the loaded slot i.
@total fn ca_write(i: u64, h32: u64) -> PcStatus {
    if i >= SX_MAXA {
        return np_uns(161);                     // unreachable: account slots are below SX_MAXA
    }
    let r = np_use(CA_UPDATE_GAS);
    if r != PcStatus.Ok {
        return r;
    }
    let prev = tp_cc_ptr(i);
    let first = hd_iszero(prev, 32);
    let creates = ca_empty(i);
    let ga = gp(GP_NEW_ACCOUNT);
    if ga < CA_UPDATE_GAS {
        return np_uns(161);                     // unreachable: every schedule prices a new account at 25000
    }
    if first {
        r = np_use(ga - CA_UPDATE_GAS);
        if r != PcStatus.Ok {
            return r;
        }
    }
    if creates {
        r = np_use(gp(GP_NEW_ACCOUNT));
        if r != PcStatus.Ok {
            return r;
        }
    }
    if first {
        sx_set_code(i, bufaddr(ca_codeb), 1);
    }
    sx_make_live(i);
    tp_cc_set(i, h32);
    return PcStatus.Ok;
}

// Event data tail: the owner array at data offset off (length then owners):
// the length word at d, the n entries of el (the array past its length
// word, arr + 32) at o = d + 32.
@total @span(d, 32, o, n * 64, el, n * 64) @pre(n <= CA_MAX_OWNERS) fn ca_put_owners(d: u64, o: u64, el: u64, n: u64) -> u64 {
    np_u64_32(d, n);
    let i = 0;
    while i < n fuel 64 {
        hd_copy(o + 64 * i, ca_ent(el, n, i), 64);
        i = i + 1;
    }
    return 32 + 64 * n;
}

// ---- calls ---------------------------------------------------------------------

// The 128-byte head of updateConfig's current config tuple (salt, version,
// threshold, owners offset) at q, the m bytes of the input left there, into
// ca_cth: 1 when inside, and its version and threshold words canonical.
@total @span(q, m) fn ca_cur_head(q: u64, m: u64) -> u64 {
    if m < 128 {
        return 0;
    }
    if hd_iszero(q + 32, 24) == 0 || hd_iszero(q + 64, 31) == 0 {
        return 0;
    }
    hd_copy(bufaddr(ca_cth), q, 128);
    return 1;
}

@total @span(inp, n) fn ca_derive(inp: u64, n: u64) -> PcStatus {
    if n > KC_MAXN || np_need(n, 3) == 0 || hd_iszero(np_arg(inp, 1), 31) == 0 {
        return np_rev_empty();
    }
    let el = bufaddr(ca_nob);
    if ca_arr(inp, n, 4, 64, el) == KC_NOF {
        return np_rev_empty();
    }
    let cnt = ca_n;
    let thr = load8(np_arg(inp, 1) + 31);
    let salt = np_arg(inp, 0);
    let e = ca_check(el, cnt, thr, 0, 0);
    if e != 0 {
        return np_rev(e);
    }
    if cnt > CA_MAX_OWNERS {
        return np_uns(161);                     // unreachable: ca_check allows 48
    }
    let len = ca_acct_pre(salt, thr, el, cnt);
    let r = np_use(ca_kgas(len));
    if r != PcStatus.Ok {
        return r;
    }
    let h = ca_w(7);
    keccak256(bufaddr(ca_bb), len, h);
    let acct = h + 12;
    if hd_iszero(acct, 20) {
        return np_rev(CA_E_INVALID_ACCOUNT);    // DerivedAccountZero
    }
    let i = 0;
    while i < cnt fuel 64 {
        if hd_eq(ca_owner(el, i), acct, 20) {
            return np_rev(CA_E_OWNER);           // AccountIsOwner
        }
        i = i + 1;
    }
    let aw = ca_w(5);
    w_from_be(aw, acct, 0, 20);
    if tp_valid_native_account(aw, gas_tempo) == 0 {
        return np_rev(CA_E_INVALID_ACCOUNT);
    }
    return np_ret_addr(acct);
}

@total fn ca_get(inp: u64, n: u64) -> PcStatus {
    if np_need(n, 1) == 0 {
        return np_rev_empty();
    }
    let r = ca_acct(np_arg_addr(inp, 0));
    if r != PcStatus.Ok {
        return r;
    }
    return np_ret32(tp_cc_ptr(ca_slot));
}

@total @span(caller20, 20, inp, n) fn ca_update(caller20: u64, inp: u64, n: u64) -> PcStatus {
    if n > KC_MAXN || np_need(n, 3) == 0 || hd_iszero(np_arg(inp, 1), 31) == 0 {
        return np_rev_empty();
    }
    // current: (bytes32 salt, uint64 version, uint8 threshold, owners[]) at an offset
    let off = kc_u64w(np_arg(inp, 0));
    if n < 4 || off > n - 4 {
        return np_rev_empty();                  // (n < 4: redundant after np_need)
    }
    let t = 4 + off;
    if t > n {
        return np_rev_empty();                  // redundant: off <= n - 4
    }
    if ca_cur_head(inp + t, n - t) == 0 {
        return np_rev_empty();
    }
    let cel = bufaddr(ca_cob);
    if ca_arr(inp, n, t, 96, cel) == KC_NOF {
        return np_rev_empty();
    }
    let ccnt = ca_n;
    let nel = bufaddr(ca_nob);
    if ca_arr(inp, n, 4, 64, nel) == KC_NOF {
        return np_rev_empty();
    }
    let ncnt = ca_n;
    let r = np_mut();
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(caller20, 20) {
        return np_rev(CA_E_UNAUTHORIZED);
    }
    let d = ca_w(6);
    r = ca_tread(CA_T_DIRECT, d);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(d, 12) == 0 || hd_eq(d + 12, caller20, 20) == 0 {
        return np_rev(CA_E_UNAUTHORIZED);
    }
    r = ca_acct(caller20);
    if r != PcStatus.Ok {
        return r;
    }
    let si = ca_slot;
    let ch = bufaddr(ca_cth);
    let salt = ch;
    let version = np_be(ch + 56, 8);
    let cthr = load8(ch + 95);
    if ccnt > CA_MAX_OWNERS {
        return np_rev(CA_E_INVALID_CONFIG);      // commitment_preimage: TooManyOwners
    }
    let h = ca_w(7);
    r = ca_commit_hash(salt, version, cthr, cel, ccnt, h);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_eq(h, tp_cc_ptr(si), 32) == 0 {
        return np_rev(CA_E_INVALID_CONFIG);
    }
    if version == 0xffffffffffffffff {
        return np_rev(CA_E_INVALID_CONFIG);
    }
    let nthr = load8(np_arg(inp, 1) + 31);
    let e = ca_check(nel, ncnt, nthr, version + 1, caller20);
    if e != 0 {
        return np_rev(e);
    }
    if ncnt > CA_MAX_OWNERS {
        return np_uns(161);                     // unreachable: ca_check allows 48
    }
    r = ca_commit_hash(salt, version + 1, nthr, nel, ncnt, h);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(h, 32) {
        return np_rev(CA_E_INVALID_CONFIG);
    }
    r = ca_write(si, h);
    if r != PcStatus.Ok {
        return r;
    }
    // ConfigurableAccountConfigUpdated(account indexed, salt, version, threshold, owners)
    let tp = bufaddr(ca_tpb);
    hd_copy(tp, bufaddr(ca_tub), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, caller20, 20);
    let dd = bufaddr(ca_evb);
    hd_copy(dd, salt, 32);
    np_u64_32(dd + 32, version + 1);
    np_u64_32(dd + 64, nthr);
    np_u64_32(dd + 96, 128);
    ca_put_owners(dd + 128, dd + 160, nel, ncnt);
    let dl = 128 + 32 + 64 * ncnt;           // ca_put_owners' length
    r = np_emit(bufaddr(ca_ab), 2, tp, dd, dl);
    np_out_len = 0;
    return r;
}

@total @span(caller20, 20, inp, n) fn ca_upgrade(caller20: u64, inp: u64, n: u64) -> PcStatus {
    if n > KC_MAXN || np_need(n, 2) == 0 || hd_iszero(np_arg(inp, 0), 31) == 0 {
        return np_rev_empty();
    }
    let el = bufaddr(ca_nob);
    if ca_arr(inp, n, 4, 32, el) == KC_NOF {
        return np_rev_empty();
    }
    let cnt = ca_n;
    let thr = load8(np_arg(inp, 0) + 31);
    let r = np_mut();
    if r != PcStatus.Ok {
        return r;
    }
    let v = ca_w(6);
    r = ca_tread(CA_T_ORIGIN, v);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(v, 12) == 0 || hd_eq(v + 12, caller20, 20) == 0 {
        return np_rev(CA_E_DIRECT);
    }
    r = ca_tread(CA_T_ELIG, v);
    if r != PcStatus.Ok {
        return r;
    }
    let eg = load8(v + 31);
    if eg == CaElig.Authlist {
        return np_rev(CA_E_DIRECT);
    }
    if eg == CaElig.NotRoot {
        return np_rev(CA_E_PRIMITIVE_ROOT);
    }
    r = ca_acct(caller20);
    if r != PcStatus.Ok {
        return r;
    }
    let si = ca_slot;
    if si >= SX_MAXA {
        return np_uns(161);                     // unreachable: account slots are below SX_MAXA
    }
    // !is_empty_code_hash && !valid_account_code: code the witness left
    // out is judged by its code hash (kc_code_ok)
    let cc = tp_cc_ptr(si);
    let reg = hd_iszero(cc, 32) == 0;
    if (acct_code_len(si) != 0 || tp_cmiss[si] == 1) && kc_code_ok(si) == 0 {
        return np_rev(CA_E_HAS_CODE);
    }
    if reg {
        return np_rev(CA_E_ALREADY);
    }
    // salt = keccak256(UPGRADE_DOMAIN || sender), metered
    let b = bufaddr(ca_bb);
    let i = 0;
    while i < 34 fuel 34 {
        store8(b + i, ca_dom_upg[i]);
        i = i + 1;
    }
    hd_copy(b + 34, caller20, 20);
    r = np_use(ca_kgas(54));
    if r != PcStatus.Ok {
        return r;
    }
    let salt = ca_w(5);
    keccak256(b, 54, salt);
    if ca_check(el, cnt, thr, 1, caller20) != 0 {
        return np_rev(CA_E_INVALID_CONFIG);
    }
    if cnt > CA_MAX_OWNERS {
        return np_uns(161);                     // unreachable: ca_check allows 48
    }
    let h = ca_w(7);
    r = ca_commit_hash(salt, 1, thr, el, cnt, h);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(h, 32) {
        return np_rev(CA_E_INVALID_CONFIG);
    }
    r = ca_write(si, h);
    if r != PcStatus.Ok {
        return r;
    }
    // AccountUpgraded(account indexed, commitment indexed, salt, threshold, owners)
    let tp = bufaddr(ca_tpb);
    hd_copy(tp, bufaddr(ca_tgb), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, caller20, 20);
    hd_copy(tp + 64, h, 32);
    let dd = bufaddr(ca_evb);
    hd_copy(dd, salt, 32);
    np_u64_32(dd + 32, thr);
    np_u64_32(dd + 64, 96);
    ca_put_owners(dd + 96, dd + 128, el, cnt);
    let dl = 96 + 32 + 64 * cnt;             // ca_put_owners' length
    r = np_emit(bufaddr(ca_ab), 3, tp, dd, dl);
    if r != PcStatus.Ok {
        return r;
    }
    return np_ret32(h);
}

@total @span(caller20, 20, inp, n) fn np_ca(caller20: u64, inp: u64, n: u64) -> PcStatus {
    ca_init();
    let r = np_use(np_input_cost(n));
    if r != PcStatus.Ok {
        return r;
    }
    if n < 4 {
        return np_nosel();
    }
    let sel = np_be(inp, 4);
    if np_abi_ok(PA_CA, inp, n) == 0 {
        return np_rev_empty();
    }
    if sel == 0xce8e071c {
        return ca_derive(inp, n);
    }
    if sel == 0x5bd93359 {
        return ca_get(inp, n);
    }
    if sel == 0x64203645 {
        return ca_update(caller20, inp, n);
    }
    if sel == 0x5f5fdc31 {
        return ca_upgrade(caller20, inp, n);
    }
    return np_unknown_sel(sel);
}

// ---- configurable-account signatures (crates/evm/src/handler/configurable_account) ----

var ca_sarr: u64;        // owner array (ABI layout) of the last ca_sig_load: bufaddr(ca_sab)
var ca_sab: [u8; 3104];  // 32 + 64 * CA_MAX_OWNERS
var ca_sn: u64;
var ca_sthr: u64;
var ca_sver: u64;
var ca_ssalt: u64;       // bufaddr(ca_saltb): the config's salt
var ca_saltb: [u8; 32];
var ca_sacct: u64;       // bufaddr(ca_sactb): the signature's account
var ca_sactb: [u8; 20];

// The decoded S_CA_SIG slot c: its config's owners into ca_sarr (the
// layout ca_arr reads from calldata), ca_s* set (the account and salt
// copied out of the pool).
@total fn ca_sig_load(c: u64) -> u64 {
    ca_init();
    let cfg = fld(c, 1);
    let owners = fld(cfg, 3);
    let n = pool_l(owners);
    hd_copy(bufaddr(ca_sactb), pool_span(fld(c, 0), 20), 20);
    hd_copy(bufaddr(ca_saltb), pool_span(fld(cfg, 0), 32), 32);
    ca_sver = pool_v(fld(cfg, 1));
    ca_sthr = pool_v(fld(cfg, 2));
    ca_sn = n;
    let sa = bufaddr(ca_sab);
    np_u64_32(sa, n);
    let k = 0;
    while k < n && k < CA_MAX_OWNERS fuel 64 {
        let o = wadd(pool_v(owners), k);
        let e = ca_ent(sa + 32, CA_MAX_OWNERS, k);
        hd_zero(e, 12);
        hd_copy(e + 12, pool_span(fld(o, 0), 20), 20);
        np_u64_32(e + 32, pool_v(fld(o, 1)));
        k = k + 1;
    }
    return sa;
}

// Calldata gas of n bytes at p (tokens_in_calldata * STANDARD_TOKEN_COST).
@total @span(p, n) @pre(n <= ENC_CAP) fn ca_tokens_gas(p: u64, n: u64) -> Gas {
    let g = 0;
    let i = 0;
    while i < n fuel ENC_CAP {
        if load8(p + i) == 0 {
            g = wadd(g, 4);                     // g <= 16 * i: no wrap
        } else {
            g = wadd(g, 16);
        }
        i = i + 1;
    }
    return g;
}

// ConfigurableAccountSignature::verification_gas: each approval (secp256k1
// 3000, P256 8000, WebAuthn 8000 + its webauthn_data's calldata gas), the
// calldata gas of rlp(account) || rlp(config), and the hashes of the
// commitment and the approval digest preimages.
@halts("unreviewed") fn ca_sig_vgas(c: u64) -> u64 {
    ca_sig_load(c);
    let sigs = fld(c, 2);
    let ns = pool_l(sigs);
    let g = 0;
    let k = 0;
    while k < ns && k < 8 fuel 8 {
        let s = wadd(pool_v(sigs), k);
        let n = pool_l(s);
        g = wadd(g, ca_appr_gas(pool_span(s, n), n));   // 8 approvals of at most 8000 + 16 * 2048
        k = k + 1;
    }
    enc_init();
    enc_field(DEC_DEP, fld(c, 0));
    enc_field(DEC_DEP, fld(c, 1));
    let l = wp;
    if l > ENC_CAP {
        rt_fatal(99);                           // unreachable: wp <= ENC_CAP
        return 0;
    }
    g = wadd(g, ca_tokens_gas(enc_at(0, l), l));
    let sn = ca_sn;
    if sn > CA_MAX_OWNERS {
        rt_fatal(99);                           // unreachable: ca_validate allows 48
        return 0;
    }
    return wadd(wadd(g, ca_kgas(75 + 21 * sn)), ca_kgas(96));
}

// One approval's verification gas (n bytes at a, shape checked by
// sig_check: 65 bytes secp256k1, P256 130, WebAuthn 129..=2049).
@total @span(a, n) fn ca_appr_gas(a: u64, n: u64) -> Gas {
    if n == 65 {
        return 3000;
    }
    if n < 129 || load8(a) == SigType.P256 {
        return 8000;                            // (n < 129: never a WebAuthn shape)
    }
    return wadd(8000, ca_tg_at(a + 1, n - 1, n - 129));
}

// ca_tokens_gas over the first l of the m bytes at q.
// (l <= 2048: sig_check bounds WebAuthn at 2049 bytes.)
@total @span(q, m) fn ca_tg_at(q: u64, m: u64, l: u64) -> u64 {
    let k = l;
    if k > m || k > 2048 {
        return 0;                               // redundant: the caller passes l <= m, and l <= 2048
    }
    return ca_tokens_gas(q, k);
}

// validate_configurable_roles for the outer role of a 0x76 tx signed by
// the configurable signature c for its sender (slot si, the role account):
// valid native account, code matching the registration, the witness
// against the stored commitment or, unregistered, the initial derivation.
// Returns the extra intrinsic gas (unregistered: derivation, the
// commitment write priced as account creation and the registration event,
// and account creation when the sender is empty and no other charge pays
// for it: creation_paid), or TP_MAX when the tx is invalid. Sets ca_reg
// when register_commitments will register it.
var ca_reg: u64;
var ca_rh: u64;          // 32: the witness's commitment (bufaddr(ca_rhb))
var ca_rhb: [u8; 32];
var ca_hb: [u8; 32];     // ca_commit_ok's account hash

@halts("unreviewed") fn ca_role_gas(c: u64, si: u64, creation_paid: u64) -> Gas {
    ca_reg = 0;
    if si >= SX_MAXA {
        rt_fatal(99);                           // unreachable: account slots are below SX_MAXA
        return TP_MAX;
    }
    let arr = ca_sig_load(c);
    if tp_valid_native_account(acct_addr(si), gas_tempo) == 0 {
        return TP_MAX;                         // InvalidAccount
    }
    let cc = tp_cc_ptr(si);
    let reg = hd_iszero(cc, 32) == 0;
    if kc_code_ok(si) == 0 {
        return TP_MAX;                         // InvalidAccount: code
    }
    if ca_commit_ok(arr, cc) == 0 {
        return TP_MAX;                         // CommitmentMismatch / UnregisteredVersion / InitialAccountMismatch
    }
    if reg == 1 {
        return 0;
    }
    ca_reg = 1;
    let sn = ca_sn;
    if sn > CA_MAX_OWNERS {
        rt_fatal(99);                           // unreachable: ca_validate allows 48
        return TP_MAX;
    }
    let g = ca_kgas(34 + 32 + 2 + 21 * sn);
    g = wadd(g, wadd(gp(GP_NEW_ACCOUNT), 375 + 375 * 2 + 8 * (160 + 64 * sn)));
    if ca_empty(si) && creation_paid == 0 {
        g = wadd(g, gp(GP_NEW_ACCOUNT));
    }
    return g;
}

// ConfigurableAccount::register for the configurable signature c's account
// (slot si) at its initial config: the commitment ca_role_gas hashed and
// the [0xef] code (both journaled), and ConfigurableAccountConfigUpdated
// with version zero. Unmetered: the tx paid for it in intrinsic gas.
@halts("unreviewed") fn ca_register(c: u64, si: u64) -> u64 {
    if si >= SX_MAXA {
        rt_fatal(99);                           // unreachable: account slots are below SX_MAXA
        return 0;
    }
    ca_sig_load(c);
    let sn = ca_sn;
    if sn > CA_MAX_OWNERS {
        rt_fatal(99);                           // unreachable: ca_validate allows 48
        return 0;
    }
    sx_set_code(si, bufaddr(ca_codeb), 1);
    sx_make_live(si);
    tp_cc_set(si, bufaddr(ca_rhb));
    let tp = bufaddr(ca_tpb);
    hd_copy(tp, bufaddr(ca_tub), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, bufaddr(ca_sactb), 20);
    let dd = bufaddr(ca_evb);
    hd_copy(dd, bufaddr(ca_saltb), 32);
    np_u64_32(dd + 32, 0);
    np_u64_32(dd + 64, ca_sthr);
    np_u64_32(dd + 96, 128);
    ca_put_owners(dd + 128, dd + 160, bufaddr(ca_sab) + 32, sn);
    let dl = 128 + 32 + 64 * sn;             // ca_put_owners' length
    hd_lg_add(bufaddr(ca_ab), 2, tp, dd, dl);
    return 0;
}

// register_commitments for the configurable signature c's account (slot
// si): the witness's commitment into ca_rh (ca_commit_ok), then
// ca_register.
@halts("unreviewed") fn ca_register_commit(c: u64, si: u64) -> u64 {
    if si >= SX_MAXA {
        rt_fatal(99);                           // unreachable: account slots are below SX_MAXA
        return 0;
    }
    ca_commit_ok(ca_sig_load(c), tp_cc_ptr(si));
    return ca_register(c, si);
}


// ---- SignatureVerifier::verify_configurable_signature and the account shim ----

// validate_account_commitment of the signature ca_sig_load loaded against
// the stored commitment cc (32 bytes): 1 when the witness is the stored
// config or, unregistered, the version-zero config deriving the named
// account. Leaves the witness's commitment in ca_rh.
// (arr: ca_sig_load's result, the owner array at bufaddr(ca_sab).)
@halts("unreviewed") @span(cc, 32) fn ca_commit_ok(arr: u64, cc: u64) -> u64 {
    let n = ca_sn;
    if n > CA_MAX_OWNERS {
        rt_fatal(99);                           // unreachable: ca_validate allows 48
        return 0;
    }
    let el = bufaddr(ca_sab) + 32;
    let rh = bufaddr(ca_rhb);
    let len = ca_cfg_pre(bufaddr(ca_saltb), ca_sver, ca_sthr, el, n);
    keccak256(bufaddr(ca_bb), len, rh);
    if hd_iszero(rh, 32) {
        return 0;
    }
    if hd_iszero(cc, 32) == 0 {
        return hd_eq(cc, rh, 32);
    }
    if ca_sver != 0 {
        return 0;
    }
    len = ca_acct_pre(bufaddr(ca_saltb), ca_sthr, el, n);
    let h = bufaddr(ca_hb);
    keccak256(bufaddr(ca_bb), len, h);
    return hd_eq(h + 12, bufaddr(ca_sactb), 20);
}

// valid_account_code(code_hash, commitment) of slot i (pc_kc.tl, which
// also judges code the witness left out by its hash).
@total fn ca_code_ok(i: u64) -> u64 {
    return kc_code_ok(i);
}

// SignatureVerifier::verify_configurable_account(account, hash, bytes) for
// the signature bytes [sig, sig + len): a TempoSignature that is a bare
// configurable account signature (else InvalidFormat()), the account's info
// (100, 2500 more cold), the witness's verification gas (plus the initial
// derivation's when unregistered), then np_flag = 0 when the witness does
// not name this registered (or derivable) account, else its owner quorum
// over hash32 (InvalidSignature() when it fails) and np_flag = 1.
// np_ca_vsig over the len-byte signature at the start of the m bytes at q.
@total @span(acct20, 20, hash32, 32, q, m) fn np_ca_vsig_at(acct20: u64, hash32: NpSigHash, q: u64, m: u64, len: Len) -> PcStatus {
    let l = len;
    if l > m {
        return np_rev_empty();                  // redundant: the caller checked len <= m
    }
    return np_ca_vsig(acct20, hash32, q, l);
}

@total @span(acct20, 20, hash32, 32, sig, len) fn np_ca_vsig(acct20: u64, hash32: NpSigHash, sig: u64, len: Len) -> PcStatus {
    ca_init();
    if sig_parse(DEC_DEP, sig, len, SigMode.Tempo) != 0 || sg_prim != SigType.Config || sg_user != 0 {
        return np_rev(0x257aa23b);              // InvalidFormat()
    }
    return np_ca_vsig_c(acct20, hash32, sg_ca);
}

// verify_configurable_signature(acct20, hash32, c) for the decoded
// S_CA_SIG slot c (np_ca_vsig past the format check); on np_flag = 1 the
// account's commitment is at tp_cc_ptr(ca_slot).
@total @span(acct20, 20, hash32, 32) fn np_ca_vsig_c(acct20: u64, hash32: NpSigHash, c: u64) -> PcStatus {
    let r = ca_acct(acct20);
    if r != PcStatus.Ok {
        return r;
    }
    let si = ca_slot;
    let g = ca_sig_vgas(c);
    let arr = ca_sig_load(c);
    let sn = ca_sn;
    if sn > CA_MAX_OWNERS {
        return np_uns(161);                     // unreachable: ca_validate allows 48
    }
    if hd_iszero(tp_cc_ptr(si), 32) {
        g = wadd(g, ca_kgas(34 + 32 + 2 + 21 * sn));
    }
    r = np_use(g);
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = 0;
    let aw = ca_w(4);
    w_from_be(aw, acct20, 0, 20);
    if hd_eq(bufaddr(ca_sactb), acct20, 20) == 0 || tp_valid_native_account(aw, gas_tempo) == 0 || ca_code_ok(si) == 0 || ca_commit_ok(arr, tp_cc_ptr(si)) == 0 {
        return PcStatus.Ok;
    }
    let e = ca_verify(DEC_DEP, c, hash32);
    if e == 1 {
        // unreachable in the node build: a crypto hook is unavailable only
        // without crypto/hooks.tl (node/sources.sh then links
        // crypto_stub_p256.tl); the node build links crypto/p256.tl and
        // webauthn.tl, which never answer 1
        return np_uns(161);
    }
    if e != 0 {
        return np_rev(0x8baa579f);              // InvalidSignature()
    }
    np_flag = 1;
    return PcStatus.Ok;
}

// The protocol-installed account code [0xef] (configurable_account/shim.rs
// call, run by the 0xef instruction in account20's frame): the input's
// cost, then isValidSignature(bytes32,bytes) (ERC-1271: one more word of
// input cost, then the configurable signature check; the magic value or
// 0xffffffff) or onERC721Received(address,address,uint256,bytes) (its own
// selector); empty input returns nothing; anything else, or input the
// lenient decoder rejects, reverts with no data.
@total @span(account20, 20, inp, n) fn ca_shim(account20: u64, inp: u64, n: u64) -> PcStatus {
    ca_init();
    let r = np_use(np_input_cost(n));
    if r != PcStatus.Ok {
        return r;
    }
    np_out_len = 0;
    if n == 0 {
        return PcStatus.Ok;
    }
    if n < 4 {
        return np_rev_empty();
    }
    let sel = np_be(inp, 4);
    if np_abi_ok(PA_SHIM, inp, n) == 0 {
        return np_rev_empty();
    }
    if sel == 0x1626ba7e {
        if np_need(n, 2) == 0 {
            return np_rev_empty();
        }
        let so = np_arg_boff(inp, n, 1);
        let sl = np_dn;
        if so > n || sl > n - so {
            return np_rev_empty();
        }
        r = np_use(np_input_cost(32));
        if r != PcStatus.Ok {
            return r;
        }
        r = np_ca_vsig_at(account20, np_arg(inp, 0), inp + so, n - so, sl);
        if r != PcStatus.Ok {
            return r;
        }
        hd_zero(np_o(), 32);
        if np_flag == 1 {
            let npo1 = np_o();
            store8(npo1, 0x16);
            store8(npo1 + 1, 0x26);
            store8(npo1 + 2, 0xba);
            store8(npo1 + 3, 0x7e);
        } else {
            let npo2 = np_o();
            store8(npo2, 0xff);
            store8(npo2 + 1, 0xff);
            store8(npo2 + 2, 0xff);
            store8(npo2 + 3, 0xff);
        }
        np_out_len = 32;
        return PcStatus.Ok;
    }
    if sel == 0x150b7a02 {
        if np_need(n, 4) == 0 || np_arg_bytes(inp, n, 3) == 0 {
            return np_rev_empty();
        }
        let npo3 = np_o();
        hd_zero(npo3, 32);
        store8(npo3, 0x15);
        store8(npo3 + 1, 0x0b);
        store8(npo3 + 2, 0x7a);
        store8(npo3 + 3, 0x02);
        np_out_len = 32;
        return PcStatus.Ok;
    }
    return np_rev_empty();
}

unitless ca_kgas.len "a byte length kept u64: tl0c inlines this one-line helper and binds a constant argument only to a parameter spelled u64 (gen.tl il_pu64), so a unit here changes the code";
