//! account_keychain.tl against AccountKeychain
//! (crates/precompiles/src/account_keychain/mod.rs at the pinned rev).
//!
//! Cells come from the reference's raw storage (slots::*): the AuthorizedKey
//! row keys[account][key] (signature_type u8 at byte 0, expiry u64 at 1,
//! enforce_limits at 9, is_revoked at 10, is_admin at 11), the
//! SpendingLimitState at spending_limits[limit_key][token] (remaining: its
//! first slot; max u128, period u64 and period_end u64 packed in the second),
//! key_scopes[limit_key] (is_scoped at its first slot; the targets Set's
//! position mapping at its third: scope_target[limit_key][t] is a nonzero
//! position), key_authorization_witnesses, and the transient transaction_key
//! and tx_origin. tests/keychain_dex.rs checks the readers against the
//! reference's getters.
//!
//! - limit_key (bytes32) is spending_limit_key(account, key_id): the universe
//!   holds it for every (address, address) pair, so WITNESS fills it
//!   (update_spending_limit, set_allowed_calls, remove_allowed_calls from
//!   (sender, key_id); authorize_transfer, authorize_approve and
//!   refund_spending_limit from (account, transaction_key)) and apply_limit,
//!   whose limit_key is drawn, finds its (account, key_id) back.
//! - next_end (authorize_transfer, authorize_approve) is WITNESS: the
//!   reference's compute_next_period_end(now) of that limit (0 when the limit
//!   does not roll over).
//! - authorize_key / authorize_key_with_witness call authorize_key with
//!   KeyRestrictions { expiry, enforceLimits: enforce != 0, limits: [],
//!   allowAnyCalls: true, allowedCalls: [] }, except that ENV restrictions
//!   (below) can make the next one carry a duplicate token limit or a scope
//!   beside allow-any; invalid_duplicate_tokens / invalid_allow_any_with_scopes
//!   say so (the duplicate check runs only with enforce != 0, so the verdict
//!   is priced on the coming OP's words).
//! - apply_limit (one TokenLimit of the authorizing call; the reference's
//!   apply_key_authorization_restrictions is private) runs the reference's
//!   authorize_key for (account, key_id) with that one limit on a fresh
//!   genesis at the current time (a blank row, no ENV account edits), and
//!   keeps only the spending_limits[limit_key][token] slots it wrote: the
//!   reference computes period_end and the u128 cap (InvalidSpendingLimit).
//! - Externs are the reference's verdicts, probed under a reverted
//!   checkpoint: invalid_parent[a] (authorize_key(a, key 0) answers
//!   InvalidKeyId, not ZeroPublicKey), retired_root[k] (is_retired_root),
//!   valid_delegate[k] (a ConfigurableAccount grant of k passes the delegate
//!   check), scope_invalid[t] (set_allowed_calls with a scope on t answers
//!   InvalidCallScope).
//! - ENV kinds: genesis (a fresh genesis), restrictions (a = 1: the next
//!   authorize carries a duplicate token limit; b = 1: a scope beside
//!   allow-any; both cleared by that authorize), account (address a: b = 1
//!   migrates it, a configuration commitment with the configurable account
//!   code; 2 a commitment beside other code; 3 contract code without one).
//!   The verdicts are probed again on a genesis with the same edits, so
//!   retired_root, invalid_parent and valid_delegate follow them.

use alloy_primitives::{Address, B256, Bytes, U256};
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    account_keychain::{
        AccountKeychain, CallScope, KeyRestrictions, SignatureType, TokenLimit, removeAllowedCallsCall,
        revokeKeyCall, setAllowedCallsCall, getTransactionKeyCall, isKeyAuthorizationWitnessBurnedCall, slots, updateSpendingLimitCall, burnKeyAuthorizationWitnessCall,
    },
    storage::{ConfigCommitmentWriteGas, StorageCtx, hashmap::HashMapStorageProvider},
};
use crate::meta::Program;
use crate::word::U256 as TlU256;

use super::{Cell, FORK, Harness, Res, Universe, call_ref, field, mslot, sload, sstore, tl_addr, tl_bool, u, w};
use crate::{addr_to_tl, from_tl, full::{b256_to_tl, reason}, to_tl};

pub const T0: u64 = 1_750_000_000;
const ADDR: Address = ACCOUNT_KEYCHAIN_ADDRESS;
/// Actors (msg.sender candidates); the zero address and two non-actor key
/// addresses join them in the address domain.
pub const ACTORS: usize = 4;

fn akey(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

pub fn row_slot(account: Address, key: Address) -> U256 {
    mslot(akey(key), mslot(akey(account), slots::KEYS))
}

pub fn limit_slot(lk: U256, token: Address) -> U256 {
    mslot(akey(token), mslot(lk, slots::SPENDING_LIMITS))
}

pub fn scope_slot(lk: U256) -> U256 {
    mslot(lk, slots::KEY_SCOPES)
}

pub fn limit_key(account: Address, key: Address) -> TlU256 {
    b256_to_tl(AccountKeychain::spending_limit_key(account, key))
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> =
        (0..ACTORS).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
    addrs.push((Address::ZERO, "zero".into()));
    addrs.push((Address::repeat_byte(0xa7), "keyA".into()));
    addrs.push((Address::repeat_byte(0xb8), "keyB".into()));
    let mut words = vec![(TlU256::ZERO, "0".to_string())];
    for i in 1..4u8 {
        words.push((b256_to_tl(B256::repeat_byte(0xc0 + i)), format!("wit{i}")));
    }
    for (a, an) in &addrs {
        for (k, kn) in &addrs {
            words.push((limit_key(*a, *k), format!("lk({an},{kn})")));
        }
    }
    // Limit periods (u64 parameters): none, short, long, the u64 edge.
    let ids = vec![0, 1, 60, 3600, 86400, u64::MAX - 1, u64::MAX];
    Universe { addrs, words, ids }
}

pub struct Keychain {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub now: u64,
    /// ENV restrictions for the next authorize: (duplicate token limit, scope beside allow-any).
    pub restrict: (bool, bool),
    /// Probed extern verdicts by address: (invalid_parent, retired_root, valid_delegate, scope_invalid).
    pub verdicts: Vec<(bool, bool, bool, bool)>,
    /// ENV account edits since genesis, in order: (address, mode).
    pub edits: Vec<(Address, u8)>,
    /// What the last view returned (the spec's ghost cells out_addr and out_bool).
    out_addr: Address,
    out_bool: bool,
}

/// ENV account's edit of a's account (inside StorageCtx::enter): 1 a
/// configuration commitment (the configurable account code with it), 2 a
/// commitment beside other code, 3 contract code alone.
fn edit_account(a: Address, mode: u8) -> Result<(), String> {
    let commit = || {
        StorageCtx
            .set_config_commitment(a, B256::repeat_byte(0x5a), ConfigCommitmentWriteGas::Precompile)
            .map_err(|e| format!("commitment: {e:?}"))
    };
    let code = |c: &'static [u8]| StorageCtx.set_code(a, Bytes::from_static(c)).map_err(|e| format!("code: {e:?}"));
    match mode {
        1 => commit(),
        2 => commit().and_then(|()| code(&[0xfe])),
        3 => code(&[0x60, 0x00]),
        m => Err(format!("ENV account: no mode {m}")),
    }
}

fn genesis(now: u64) -> HashMapStorageProvider {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_timestamp(U256::from(now));
    StorageCtx::enter(&mut storage, || AccountKeychain::new().initialize()).expect("initialize");
    storage
}

fn sig_type(v: TlU256) -> SignatureType {
    match from_tl(v) {
        x if x == U256::ZERO => SignatureType::Secp256k1,
        x if x == U256::from(1) => SignatureType::P256,
        x if x == U256::from(2) => SignatureType::WebAuthn,
        x if x == U256::from(3) => SignatureType::ConfigurableAccount,
        _ => SignatureType::__Invalid,
    }
}

fn u64_arg(v: TlU256) -> Result<u64, String> {
    let x = from_tl(v);
    if x > U256::from(u64::MAX) { Err("AbiDecode".into()) } else { Ok(x.to::<u64>()) }
}

/// Run f under a checkpoint that is always reverted.
fn probe<R>(f: impl FnOnce() -> R) -> R {
    let _guard = StorageCtx.checkpoint();
    f()
}

fn set_tx(origin: Address, key: Address) {
    let mut kc = AccountKeychain::new();
    kc.set_tx_origin(origin).expect("set_tx_origin");
    kc.set_transaction_key(key).expect("set_transaction_key");
}

fn restrictions(expiry: u64, enforce: bool, limits: Vec<TokenLimit>, scope: bool) -> KeyRestrictions {
    KeyRestrictions {
        expiry,
        enforceLimits: enforce,
        limits,
        allowAnyCalls: true,
        allowedCalls: if scope {
            vec![CallScope { target: Address::repeat_byte(0x11), selectorRules: vec![] }]
        } else {
            vec![]
        },
    }
}

fn probe_verdicts(u: &Universe, edits: &[(Address, u8)]) -> Vec<(bool, bool, bool, bool)> {
    let mut storage = genesis(T0);
    let far = u64::MAX;
    let other = Address::repeat_byte(0x5c);
    StorageCtx::enter(&mut storage, || {
        for (a, mode) in edits {
            edit_account(*a, *mode).expect("ENV account edit");
        }
        u.addrs
            .iter()
            .map(|(a, _)| {
                let a = *a;
                let invalid_parent = probe(|| {
                    set_tx(a, Address::ZERO);
                    AccountKeychain::new()
                        .authorize_key(a, Address::ZERO, SignatureType::Secp256k1, restrictions(far, false, vec![], false), None)
                        .err()
                        .map(|e| reason(&e))
                        == Some("InvalidKeyId".into())
                });
                let retired = StorageCtx.is_retired_root(a).expect("is_retired_root");
                let delegate = !a.is_zero()
                    && probe(|| {
                        set_tx(other, Address::ZERO);
                        let r = AccountKeychain::new().authorize_key(
                            other,
                            a,
                            SignatureType::ConfigurableAccount,
                            restrictions(far, false, vec![], false),
                            None,
                        );
                        r.err().map(|e| reason(&e)) != Some("InvalidKeyId".into())
                    });
                let scope_invalid = probe(|| {
                    set_tx(other, Address::ZERO);
                    let key = Address::repeat_byte(0x6d);
                    let mut kc = AccountKeychain::new();
                    kc.authorize_key(other, key, SignatureType::Secp256k1, restrictions(far, false, vec![], false), None)
                        .expect("probe key");
                    kc.set_allowed_calls(
                        other,
                        setAllowedCallsCall { keyId: key, scopes: vec![CallScope { target: a, selectorRules: vec![] }] },
                    )
                    .err()
                    .map(|e| reason(&e))
                        == Some("InvalidCallScope".into())
                });
                (invalid_parent, retired, delegate, scope_invalid)
            })
            .collect()
    })
}

impl Keychain {
    pub fn new(seed: u64) -> Self {
        let now = T0 + seed % 4096;
        let u = universe();
        let verdicts = probe_verdicts(&u, &[]);
        Keychain {
            storage: genesis(now),
            u,
            now,
            restrict: (false, false),
            verdicts,
            edits: vec![],
            out_addr: Address::ZERO,
            out_bool: false,
        }
    }

    /// (account, key_id) of a universe limit key.
    fn pair_of(&self, lk: TlU256) -> Option<(Address, Address)> {
        for (a, _) in &self.u.addrs {
            for (k, _) in &self.u.addrs {
                if limit_key(*a, *k) == lk {
                    return Some((*a, *k));
                }
            }
        }
        None
    }
}

/// One of account_keychain.tl's cells, from raw storage.
pub fn cell(name: &str, k0: TlU256, k1: TlU256) -> TlU256 {
    let row = || sload(ADDR, row_slot(tl_addr(k0), tl_addr(k1)));
    let lim = |i: u64| sload(ADDR, limit_slot(from_tl(k0), tl_addr(k1)) + U256::from(i));
    match name {
        "key_sig_type" => w(field(row(), 0, 1)),
        "key_expiry" => w(field(row(), 1, 8)),
        "key_enforce" => w(field(row(), 9, 1)),
        "key_revoked" => w(field(row(), 10, 1)),
        "key_admin" => w(field(row(), 11, 1)),
        "limit_remaining" => w(lim(0)),
        "limit_max" => w(field(lim(1), 0, 16)),
        "limit_period" => w(field(lim(1), 16, 8)),
        "limit_period_end" => w(field(lim(1), 24, 8)),
        "is_scoped" => w(field(sload(ADDR, scope_slot(from_tl(k0))), 0, 1)),
        "scope_target" => {
            tl_bool(!sload(ADDR, mslot(akey(tl_addr(k1)), scope_slot(from_tl(k0)) + U256::from(2))).is_zero())
        }
        "witnesses" => w(field(
            sload(ADDR, mslot(from_tl(k1), mslot(akey(tl_addr(k0)), slots::KEY_AUTHORIZATION_WITNESSES))),
            0,
            1,
        )),
        "transaction_key" => addr_to_tl(Address::from_word(B256::from(
            StorageCtx.tload(ADDR, slots::TRANSACTION_KEY).expect("tload").to_be_bytes::<32>(),
        ))),
        "tx_origin" => addr_to_tl(Address::from_word(B256::from(
            StorageCtx.tload(ADDR, slots::TX_ORIGIN).expect("tload").to_be_bytes::<32>(),
        ))),
        other => panic!("no reference reader for account_keychain.tl state {other}"),
    }
}

fn tk_origin() -> (Address, Address) {
    let t = |s: U256| Address::from_word(B256::from(StorageCtx.tload(ADDR, s).expect("tload").to_be_bytes::<32>()));
    (t(slots::TRANSACTION_KEY), t(slots::TX_ORIGIN))
}

impl Harness for Keychain {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        let (oa, ob) = (self.out_addr, self.out_bool);
        StorageCtx::enter(&mut self.storage, || {
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "out_addr" => addr_to_tl(oa),
                    "out_bool" => tl_bool(ob),
                    name => cell(name, c.1, c.2),
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let keys: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &keys, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], opw: &[TlU256]) -> Vec<TlU256> {
        let op = opw.first().map(|n| crate::proto::unname(*n)).unwrap_or_default();
        // The duplicate-token check runs only when the call enforces limits.
        let enforce = match op.as_str() {
            "authorize_key" | "authorize_key_with_witness" => opw.get(5).is_some_and(|e| !from_tl(*e).is_zero()),
            _ => false,
        };
        keys.iter()
            .map(|k| {
                let i = self.u.addrs.iter().position(|a| addr_to_tl(a.0) == k.1);
                let v = |f: fn(&(bool, bool, bool, bool)) -> bool| tl_bool(i.is_some_and(|i| f(&self.verdicts[i])));
                match prog.states[k.0 as usize].name.as_str() {
                    "invalid_parent" => v(|x| x.0),
                    "retired_root" => v(|x| x.1),
                    "valid_delegate" => v(|x| x.2),
                    "scope_invalid" => v(|x| x.3),
                    "invalid_duplicate_tokens" => tl_bool(self.restrict.0 && enforce),
                    "invalid_allow_any_with_scopes" => tl_bool(self.restrict.1),
                    "block_timestamp" => u(self.now),
                    "pre_t2" => tl_bool(!FORK.is_t2()),
                    "pre_t3" => tl_bool(!FORK.is_t3()),
                    // update_spending_limit's witness source: its limit_key
                    // argument is spending_limit_key(sender, key_id) already
                    "limit_key_of" => match (opw.get(1), opw.get(2)) {
                        (Some(s), Some(k)) if op == "update_spending_limit" => limit_key(crate::full::tl_to_addr(*s), crate::full::tl_to_addr(*k)),
                        _ => TlU256::ZERO,
                    },
                    "pre_t6" => tl_bool(!FORK.is_t6()),
                    "pre_t14" => tl_bool(!FORK.is_t14()),
                    other => panic!("no reference source for account_keychain.tl extern {other}"),
                }
            })
            .collect()
    }

    fn witness(&mut self, _prog: &Program, op: &str, a: &mut [TlU256]) {
        let lk = |a: TlU256, k: TlU256| limit_key(tl_addr(a), tl_addr(k));
        match op {
            "update_spending_limit" | "set_allowed_calls" | "remove_allowed_calls" => a[2] = lk(a[0], a[1]),
            "authorize_transfer" | "authorize_approve" | "refund_spending_limit" => {
                let now = self.now;
                let (tk, _) = StorageCtx::enter(&mut self.storage, tk_origin);
                let account = tl_addr(a[0]);
                a[1] = limit_key(account, tk);
                if op != "refund_spending_limit" {
                    let ne = if op == "authorize_transfer" { 4 } else { 5 };
                    let s = limit_slot(from_tl(a[1]), tl_addr(a[2]));
                    let (period, end) = StorageCtx::enter(&mut self.storage, || {
                        let p = sload(ADDR, s + U256::ONE);
                        (field(p, 16, 8).to::<u64>(), field(p, 24, 8).to::<u64>())
                    });
                    a[ne] = if period == 0 || now < end {
                        TlU256::ZERO
                    } else {
                        // SpendingLimitState::compute_next_period_end.
                        let periods = (now.saturating_sub(end) / period).saturating_add(1);
                        u(end.saturating_add(period.saturating_mul(periods)))
                    };
                }
            }
            _ => {}
        }
    }

    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, _c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                self.storage = genesis(self.now);
                self.restrict = (false, false);
                if !self.edits.is_empty() {
                    self.edits.clear();
                    self.verdicts = probe_verdicts(&self.u, &[]);
                }
                Ok(())
            }
            "account" => {
                let (acct, mode) = (tl_addr(a), from_tl(b));
                let mode = if mode > U256::from(255) { 0 } else { mode.to::<u8>() };
                StorageCtx::enter(&mut self.storage, || edit_account(acct, mode))?;
                self.edits.push((acct, mode));
                self.verdicts = probe_verdicts(&self.u, &self.edits);
                Ok(())
            }
            "restrictions" => {
                self.restrict = (!from_tl(a).is_zero(), !from_tl(b).is_zero());
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn set_time(&mut self, ts: u64) {
        self.now = ts;
        self.storage.set_timestamp(U256::from(ts));
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let ad = |i: usize| tl_addr(a[i]);
        let b32 = |i: usize| B256::from(from_tl(a[i]).to_be_bytes::<32>());
        let restrict = self.restrict;
        match name {
            "authorize_key" | "authorize_key_with_witness" => {
                self.restrict = (false, false);
                let expiry = u64_arg(a[3])?;
                let enforce = !from_tl(a[4]).is_zero();
                let witness = (name == "authorize_key_with_witness").then(|| b32(5));
                let limits = if restrict.0 {
                    let t = Address::repeat_byte(0x20);
                    vec![
                        TokenLimit { token: t, amount: U256::from(1), period: 0 },
                        TokenLimit { token: t, amount: U256::from(2), period: 0 },
                    ]
                } else {
                    vec![]
                };
                let (s, k, st) = (ad(0), ad(1), sig_type(a[2]));
                call_ref(&mut self.storage, move || {
                    AccountKeychain::new().authorize_key(s, k, st, restrictions(expiry, enforce, limits, restrict.1), witness)
                })
            }
            "get_transaction_key" | "is_key_authorization_witness_burned" | "is_admin_key" => {
                let mut got: Option<(Address, bool)> = None;
                let r = if name == "is_admin_key" {
                    let (account, key) = (ad(0), ad(1));
                    call_ref(&mut self.storage, || {
                        got = Some((Address::ZERO, AccountKeychain::new().is_admin_key(account, key)?));
                        Ok(())
                    })
                } else if name == "get_transaction_key" {
                    call_ref(&mut self.storage, || {
                        got = Some((AccountKeychain::new().get_transaction_key(getTransactionKeyCall {}, Address::ZERO)?, false));
                        Ok(())
                    })
                } else {
                    let (account, witness) = (ad(0), b32(1));
                    call_ref(&mut self.storage, || {
                        let c = isKeyAuthorizationWitnessBurnedCall { account, witness };
                        got = Some((Address::ZERO, AccountKeychain::new().is_key_authorization_witness_burned(c)?));
                        Ok(())
                    })
                };
                match got.filter(|_| r.is_ok()) {
                    Some((k, _)) if name == "get_transaction_key" => self.out_addr = k,
                    Some((_, b)) => self.out_bool = b,
                    None => {}
                }
                r
            }
            "set_transaction_key" => {
                let k = ad(0);
                call_ref(&mut self.storage, move || AccountKeychain::new().set_transaction_key(k))
            }
            "set_tx_origin" => {
                let o = ad(0);
                call_ref(&mut self.storage, move || AccountKeychain::new().set_tx_origin(o))
            }
            "apply_limit" => {
                let (account, key) = self.pair_of(a[0]).ok_or("apply_limit: limit_key outside the universe")?;
                let (token, amount, period) = (ad(1), from_tl(a[2]), u64_arg(a[3])?);
                let lk = from_tl(a[0]);
                // The authorizing call, on a blank row of a fresh genesis at
                // this time (so ENV account's edits cannot fail it): only its
                // limit slots are kept.
                let mut scratch = genesis(self.now);
                let r = StorageCtx::enter(&mut scratch, || {
                    set_tx(account, Address::ZERO);
                    let r = AccountKeychain::new().authorize_key(
                        account,
                        key,
                        SignatureType::Secp256k1,
                        restrictions(u64::MAX, true, vec![TokenLimit { token, amount, period }], false),
                        None,
                    );
                    r.map(|()| (sload(ADDR, limit_slot(lk, token)), sload(ADDR, limit_slot(lk, token) + U256::ONE)))
                });
                StorageCtx::enter(&mut self.storage, || {
                    match r {
                        Ok((s0, s1)) => {
                            sstore(ADDR, limit_slot(lk, token), s0);
                            sstore(ADDR, limit_slot(lk, token) + U256::ONE, s1);
                            Ok(())
                        }
                        Err(e) => Err(reason(&e)),
                    }
                })
            }
            "burn_key_authorization_witness" => {
                let (s, wt) = (ad(0), b32(1));
                call_ref(&mut self.storage, move || {
                    AccountKeychain::new().burn_key_authorization_witness(s, burnKeyAuthorizationWitnessCall { witness: wt })
                })
            }
            "revoke_key" => {
                let (s, k) = (ad(0), ad(1));
                call_ref(&mut self.storage, move || AccountKeychain::new().revoke_key(s, revokeKeyCall { keyId: k }))
            }
            "update_spending_limit" => {
                let (s, k, t, n) = (ad(0), ad(1), ad(3), from_tl(a[4]));
                call_ref(&mut self.storage, move || {
                    AccountKeychain::new()
                        .update_spending_limit(s, updateSpendingLimitCall { keyId: k, token: t, newLimit: n })
                })
            }
            "set_allowed_calls" => {
                let (s, k, t) = (ad(0), ad(1), ad(3));
                call_ref(&mut self.storage, move || {
                    AccountKeychain::new().set_allowed_calls(
                        s,
                        setAllowedCallsCall { keyId: k, scopes: vec![CallScope { target: t, selectorRules: vec![] }] },
                    )
                })
            }
            "remove_allowed_calls" => {
                let (s, k, t) = (ad(0), ad(1), ad(3));
                call_ref(&mut self.storage, move || {
                    AccountKeychain::new().remove_allowed_calls(s, removeAllowedCallsCall { keyId: k, target: t })
                })
            }
            "authorize_transfer" => {
                let (acct, t, amt) = (ad(0), ad(2), from_tl(a[3]));
                call_ref(&mut self.storage, move || AccountKeychain::new().authorize_transfer(acct, t, amt))
            }
            "authorize_approve" => {
                let (acct, t, old, new) = (ad(0), ad(2), from_tl(a[3]), from_tl(a[4]));
                call_ref(&mut self.storage, move || AccountKeychain::new().authorize_approve(acct, t, old, new))
            }
            "refund_spending_limit" => {
                let (acct, t, amt) = (ad(0), ad(2), from_tl(a[3]));
                call_ref(&mut self.storage, move || AccountKeychain::new().refund_spending_limit(acct, t, amt))
            }
            other => Err(format!("no op {other}")),
        }
    }
}

#[allow(dead_code)]
fn _unused(v: U256) -> TlU256 {
    to_tl(v)
}

