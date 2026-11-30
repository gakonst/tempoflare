//! receive_policy_guard.tl against ReceivePolicyGuard
//! (crates/precompiles/src/receive_policy_guard/mod.rs at the pinned rev),
//! for the receipts of pathUSD.
//!
//! - nonce and balances[key] are the guard's raw storage (slots::NONCE,
//!   slots::BALANCES); escrowed is pathUSD's balanceOf(guard).
//! - store_blocked is pub(crate): the shim reaches it as TIP-20 does, by an
//!   inbound the recipient's receive policy blocks. For receipt nonce n and
//!   kind k the inbound is fixed (inbound()): the originator (actor 0, the
//!   issuer, for a mint; else actor n % 4), the recipient (another actor),
//!   its recovery authority (n % 3: originator, receiver, a third actor) and
//!   memo n (transfer_with_memo, mint_with_memo); reason 1 (TOKEN_FILTER) sets the recipient's token filter to
//!   the reject-all policy, reason 2 (RECEIVE_POLICY) its sender policy. A
//!   transfer first mints the amount to the originator (whose receive policy
//!   is set to allow all), and the op runs with the token unpaused under the
//!   allow-all transfer policy, both restored after, so only the guard's
//!   checks decide the outcome, as in tl. Invalid reasons and kinds cannot
//!   reach the guard through TIP-20; the driver never draws them.
//! - Receipts are content hashes and blocked_at is the block time, which this
//!   program keeps fixed (T0 + seed % 4096), so every receipt the session can
//!   store is known up front: the bytes32 domain holds the key of every
//!   (nonce in 1..=WINDOW or 2^64 - 2, reason, kind), and the shim keeps
//!   their receipts to claim and burn them. receipt_key[n] is the key of the
//!   receipt nonce max(n, 1) with the coming OP's reason and kind (EXTERNS2
//!   with the OP's words); key of store_blocked is WITNESS, that key.
//! - The nonce leaves the window as receipts are stored: ENV nonce (a raw
//!   storage edit) sets it back into 0..=WINDOW or to 2^64 - 2 / 2^64 - 1.
//!   The driver never stores at a nonce whose receipt is still unclaimed
//!   (the receipt would be the same, a raw-storage artefact).
//! - Externs (by the coming OP's receipt and destination): receipt_invalid
//!   (a key with no known receipt: the shim sends empty bytes, which fail to
//!   decode), receiver_invalid (resolve_recipient of the receipt's
//!   recipient), is_recovery_authority, token_paused, the destination's
//!   resolve and validate verdicts, release_forbidden (release_blocked_funds'
//!   TIP-403 and receive-policy checks for a reroute, the recipient check for
//!   a resume), spending_limit_exceeded (AccountKeychain::authorize_transfer,
//!   probed under a reverted checkpoint), may_burn_blocked (BURN_BLOCKED_ROLE)
//!   and owner_may_send (the policy subject authorized to send).
//! - The address domain: the actors, address(0), the guard, a virtual
//!   address whose master (test_util's VIRTUAL_MASTER) is registered, one
//!   whose master is not, and pathUSD. pathUSD's transfer policy is a
//!   blacklist; ENV black (a = actor, b = 1/0) edits it, ENV pause (a = 1/0)
//!   pauses the token, ENV genesis starts over.
//! - ENV akey (a = account, b = limit) authorizes a fresh access key of a
//!   with a one-time pathUSD spending limit b and makes it the transaction's
//!   key (tx_origin a), so a reroute claim by a meters it; a = 0 goes back
//!   to the main key. store_blocked runs with the main key (the inbound is
//!   another transaction).

use std::collections::HashMap;

use alloy_primitives::{Address, B256, Bytes, U256, fixed_bytes, keccak256};
use alloy_sol_types::SolValue;
use tempo_precompiles::{
    PATH_USD_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS,
    account_keychain::{AccountKeychain, KeyRestrictions, SignatureType, TokenLimit},
    address_registry::{AddressRegistry, MasterId},
    error::TempoPrecompileError,
    receive_policy_guard::{IReceivePolicyGuard::ClaimReceiptV1, InboundKind, ReceivePolicyGuard, slots},
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
    test_util::{TIP20Setup, VIRTUAL_MASTER, VIRTUAL_SALT, register_virtual_master},
    tip20::{ITIP20, TIP20Token},
    tip403_registry::{AuthRole, ITIP403Registry, TIP403Registry},
};
use tempo_primitives::TempoAddressExt;

use super::tip20_factory::tl_b256;
use super::{Cell, FORK, Harness, Res, Universe, call_ref, field, mslot, sload, sstore_field, tl_addr, tl_bool, tl_u64, u, w};
use crate::meta::Program;
use crate::word::U256 as TlU256;
use crate::{from_tl, full::{b256_to_tl, reason}, to_tl};

pub const T0: u64 = 1_750_000_000;
pub const ACTORS: usize = 4;
/// Receipt nonces kept in the universe: 1..=WINDOW, and 2^64 - 2.
pub const WINDOW: u64 = 10;
const GUARD: Address = RECEIVE_POLICY_GUARD_ADDRESS;
const TOKEN: Address = PATH_USD_ADDRESS;

fn actor(i: usize) -> Address {
    Address::repeat_byte(0x11 * (i as u8 + 1))
}

fn kind_of(k: u64) -> InboundKind {
    if k == 1 { InboundKind::MINT } else { InboundKind::TRANSFER }
}

/// The inbound that stores receipt nonce n of kind k: (originator, recipient,
/// the recovery authority the recipient configures, the receipt's).
pub fn inbound(n: u64, k: u64) -> (Address, Address, Address, Address) {
    let oi = if k == 1 { 0 } else { (n % 4) as usize };
    let ri = (oi + 1 + ((n / 4) % 3) as usize) % 4;
    let (orig, recip) = (actor(oi), actor(ri));
    match n % 3 {
        0 => (orig, recip, Address::ZERO, Address::ZERO),
        1 => (orig, recip, recip, recip),
        _ => {
            let ti = (0..4).find(|i| *i != oi && *i != ri).expect("a third actor");
            (orig, recip, actor(ti), actor(ti))
        }
    }
}

pub fn receipt(now: u64, n: u64, r: u64, k: u64) -> ClaimReceiptV1 {
    let (orig, recip, _, rec) = inbound(n, k);
    ClaimReceiptV1::new(TOKEN, rec, orig, recip, now, n, r as u8, kind_of(k), B256::from(U256::from(n)))
}

pub fn receipt_key(rc: &ClaimReceiptV1) -> B256 {
    keccak256(rc.abi_encode())
}

fn nonces() -> Vec<u64> {
    let mut v: Vec<u64> = (1..=WINDOW).collect();
    v.push(u64::MAX - 1);
    v
}

pub struct Guard {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub now: u64,
    pub blacklist: u64,
    pub receipts: HashMap<B256, ClaimReceiptV1>,
    /// The transaction's (origin, access key) set by ENV akey, and the keys made.
    pub akey: Option<(Address, Address)>,
    pub nkeys: u32,
    /// The ghost cell balance_out: what the last balance_of returned.
    pub out: U256,
}

fn set_tx(origin: Address, key: Address) -> Result<(), TempoPrecompileError> {
    let mut kc = AccountKeychain::new();
    kc.set_tx_origin(origin)?;
    kc.set_transaction_key(key)
}

fn genesis(now: u64) -> (HashMapStorageProvider, u64) {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_timestamp(U256::from(now));
    let a0 = actor(0);
    let pol = StorageCtx::enter(&mut storage, || {
        TIP20Setup::path_usd(a0)
            .with_issuer(a0)
            .with_role(a0, TIP20Token::pause_role())
            .with_role(a0, TIP20Token::unpause_role())
            .with_role(actor(1), TIP20Token::burn_blocked_role())
            .apply()?;
        let mut ar = AddressRegistry::new();
        ar.initialize()?;
        register_virtual_master(&mut ar)?;
        ReceivePolicyGuard::new().initialize()?;
        AccountKeychain::new().initialize()?;
        let p = TIP403Registry::new().create_policy(
            a0,
            ITIP403Registry::createPolicyCall { admin: a0, policyType: ITIP403Registry::PolicyType::BLACKLIST },
        )?;
        TIP20Token::from_address(TOKEN)?
            .change_transfer_policy_id(a0, ITIP20::changeTransferPolicyIdCall { newPolicyId: p })?;
        Ok::<_, TempoPrecompileError>(p)
    })
    .expect("guard genesis");
    storage.events.clear();
    (storage, pol)
}

impl Guard {
    pub fn new(seed: u64) -> Self {
        let now = T0 + seed % 4096;
        let mut addrs: Vec<(Address, String)> = (0..ACTORS).map(|i| (actor(i), format!("actor{i}"))).collect();
        addrs.push((Address::ZERO, "zero".into()));
        addrs.push((GUARD, "guard".into()));
        let (st, blacklist) = genesis(now);
        // The virtual address genesis registered (test_util's VIRTUAL_MASTER).
        let vreg = {
            let h = keccak256([VIRTUAL_MASTER.as_slice(), &VIRTUAL_SALT[..]].concat());
            Address::new_virtual(MasterId::from_slice(&h[4..8]), fixed_bytes!("010203040506"))
        };
        addrs.push((vreg, "virtual".into()));
        addrs.push((Address::new_virtual(MasterId::from([0xde, 0xad, 0xbe, 0xef]), fixed_bytes!("010203040506")), "virtual_unreg".into()));
        addrs.push((TOKEN, "pathUSD".into()));
        let mut words = vec![(TlU256::ZERO, "0".to_string()), (b256_to_tl(B256::repeat_byte(0xdd)), "junk".to_string())];
        let mut receipts = HashMap::new();
        for n in nonces() {
            for r in 1..=2u64 {
                for k in 0..=1u64 {
                    let rc = receipt(now, n, r, k);
                    let key = receipt_key(&rc);
                    words.push((b256_to_tl(key), format!("rc{n}.{r}.{k}")));
                    receipts.insert(key, rc);
                }
            }
        }
        let mut ids: Vec<u64> = (0..=WINDOW + 1).collect();
        ids.extend([u64::MAX - 1, u64::MAX]);
        Guard { storage: st, u: Universe { addrs, words, ids }, now, blacklist, receipts, akey: None, nkeys: 0, out: U256::ZERO }
    }
}

fn raw_nonce() -> u64 {
    field(sload(GUARD, slots::NONCE), slots::NONCE_OFFSET, 8).to::<u64>()
}

fn bytes_of(receipts: &HashMap<B256, ClaimReceiptV1>, key: TlU256) -> Bytes {
    receipts.get(&tl_b256(key)).map(|r| Bytes::from(r.abi_encode())).unwrap_or_default()
}

/// The recovery facts of a receipt: (receiver, originator mode, authority,
/// policy subject).
fn recovery(rc: &ClaimReceiptV1) -> Option<(Address, bool, Address, Address)> {
    let receiver = AddressRegistry::new().resolve_recipient(rc.recipient).ok()?;
    let orig_mode = rc.recoveryAuthority == Address::ZERO;
    let authority = if orig_mode { rc.originator } else { rc.recoveryAuthority };
    let subject = if orig_mode { rc.originator } else { receiver };
    Some((receiver, orig_mode, authority, subject))
}

impl Harness for Guard {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        let out = self.out;
        StorageCtx::enter(&mut self.storage, || {
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "nonce" => u(raw_nonce()),
                    "balances" => w(sload(GUARD, mslot(from_tl(c.1), slots::BALANCES))),
                    "balance_out" => to_tl(out),
                    "escrowed" => to_tl(
                        TIP20Token::from_address(TOKEN)
                            .and_then(|t| t.balance_of(ITIP20::balanceOfCall { account: GUARD }))
                            .expect("balanceOf"),
                    ),
                    other => panic!("no reference reader for receive_policy_guard.tl state {other}"),
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let k2: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &k2, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], opw: &[TlU256]) -> Vec<TlU256> {
        let op = opw.first().map(|n| crate::proto::unname(*n)).unwrap_or_default();
        // (reason, kind) of a coming store_blocked; (to, key) of a claim, key of a burn.
        let (r, k) = if op == "store_blocked" && opw.len() >= 5 {
            let (r, k) = (from_tl(opw[3]), from_tl(opw[4]));
            if (r == U256::from(1) || r == U256::from(2)) && k <= U256::from(1) {
                (r.to::<u64>(), k.to::<u64>())
            } else {
                (1, 0)
            }
        } else {
            (1, 0)
        };
        let (to, key) = match op.as_str() {
            "claim" if opw.len() >= 4 => (Some(tl_addr(opw[2])), Some(opw[3])),
            "burn_blocked_receipt" if opw.len() >= 3 => (None, Some(opw[2])),
            "balance_of" if opw.len() >= 2 => (None, Some(opw[1])),
            _ => (None, None),
        };
        let rc = key.and_then(|k| self.receipts.get(&tl_b256(k)).cloned());
        let now = self.now;
        StorageCtx::enter(&mut self.storage, || {
            let t = TIP20Token::from_address(TOKEN).expect("token");
            let reg = TIP403Registry::new();
            let ar = AddressRegistry::new();
            let policy = t.transfer_policy_id().expect("policy");
            let rec = rc.as_ref().and_then(recovery);
            let amount = key.map(|k| sload(GUARD, mslot(from_tl(k), slots::BALANCES))).unwrap_or_default();
            // release_blocked_funds' policy verdict for destination d.
            let forbidden = |d: Address| -> bool {
                let Some((receiver, orig_mode, _, subject)) = rec else { return false };
                let Ok(target) = ar.resolve_recipient(d) else { return false };
                if orig_mode || d != receiver {
                    !t.is_transfer_authorized(subject, target).expect("auth")
                        || reg.validate_receive_policy(TOKEN, subject, target).expect("receive policy").is_some()
                } else {
                    !reg.is_authorized_as(policy, target, AuthRole::recipient()).expect("auth")
                }
            };
            keys.iter()
                .map(|kk| match prog.states[kk.0 as usize].name.as_str() {
                    "receipt_key" => b256_to_tl(receipt_key(&receipt(now, tl_u64(kk.1).max(1), r, k))),
                    "receipt_invalid" => tl_bool(key.is_some() && rc.is_none()),
                    "receiver_invalid" => tl_bool(rc.as_ref().is_some_and(|rc| ar.resolve_recipient(rc.recipient).is_err())),
                    "is_recovery_authority" => tl_bool(rec.is_some_and(|x| x.2 == tl_addr(kk.1))),
                    "token_paused" => tl_bool(t.paused().expect("paused")),
                    "virtual_destination_invalid" => tl_bool(ar.resolve_recipient(tl_addr(kk.1)).is_err()),
                    "destination_invalid" => tl_bool(
                        ar.resolve_recipient(tl_addr(kk.1)).is_ok_and(|d| d.is_zero() || d.is_tip20()),
                    ),
                    "release_forbidden" => tl_bool(forbidden(tl_addr(kk.1))),
                    "spending_limit_exceeded" => {
                        let over = match (rec, to) {
                            (Some((receiver, orig_mode, authority, _)), Some(to)) if orig_mode || to != receiver => {
                                // spending_account: originator and receiver modes meter the authority.
                                let meters = orig_mode || authority == receiver;
                                meters && {
                                    let _g = StorageCtx.checkpoint();
                                    AccountKeychain::new().authorize_transfer(authority, TOKEN, amount).is_err()
                                }
                            }
                            _ => false,
                        };
                        tl_bool(over)
                    }
                    "may_burn_blocked" => tl_bool(
                        t.has_role_internal(tl_addr(kk.1), TIP20Token::burn_blocked_role()).expect("role"),
                    ),
                    "owner_may_send" => tl_bool(rec.is_some_and(|x| {
                        reg.is_authorized_as(policy, x.3, AuthRole::sender()).expect("auth")
                    })),
                    other => panic!("no reference source for receive_policy_guard.tl extern {other}"),
                })
                .collect()
        })
    }

    /// key of store_blocked: the key of the receipt this call stores.
    fn witness(&mut self, _prog: &Program, op: &str, args: &mut [TlU256]) {
        if op == "store_blocked" {
            let (r, k) = (from_tl(args[2]), from_tl(args[3]));
            if (r == U256::from(1) || r == U256::from(2)) && k <= U256::from(1) {
                let n = StorageCtx::enter(&mut self.storage, raw_nonce).max(1);
                args[0] = b256_to_tl(receipt_key(&receipt(self.now, n, r.to::<u64>(), k.to::<u64>())));
            }
        }
    }

    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, _c: TlU256) -> Result<(), String> {
        let a0 = actor(0);
        let r = match kind {
            "genesis" => {
                let (s, p) = genesis(self.now);
                self.storage = s;
                self.blacklist = p;
                self.akey = None;
                return Ok(());
            }
            "nonce" => {
                let v = from_tl(a);
                if v > U256::from(u64::MAX) {
                    return Err("a nonce above 2^64 - 1".into());
                }
                StorageCtx::enter(&mut self.storage, || sstore_field(GUARD, slots::NONCE, slots::NONCE_OFFSET, 8, v));
                return Ok(());
            }
            "pause" => {
                let on = tl_u64(a) == 1;
                StorageCtx::enter(&mut self.storage, || {
                    let mut t = TIP20Token::from_address(TOKEN)?;
                    if on { t.pause(a0, ITIP20::pauseCall {}) } else { t.unpause(a0, ITIP20::unpauseCall {}) }
                })
            }
            "black" => {
                let (acct, on, p) = (tl_addr(a), tl_u64(b) == 1, self.blacklist);
                StorageCtx::enter(&mut self.storage, || {
                    TIP403Registry::new().modify_policy_blacklist(
                        a0,
                        ITIP403Registry::modifyPolicyBlacklistCall { policyId: p, account: acct, restricted: on },
                    )
                })
            }
            "akey" => {
                let (acct, limit) = (tl_addr(a), from_tl(b));
                if acct.is_zero() {
                    self.akey = None;
                    StorageCtx::enter(&mut self.storage, || set_tx(Address::ZERO, Address::ZERO))
                } else {
                    self.nkeys += 1;
                    let mut kb = [0xa5u8; 20];
                    kb[16..].copy_from_slice(&self.nkeys.to_be_bytes());
                    let key = Address::from(kb);
                    self.akey = Some((acct, key));
                    StorageCtx::enter(&mut self.storage, || {
                        set_tx(acct, Address::ZERO)?;
                        let lim = KeyRestrictions {
                            expiry: u64::MAX,
                            enforceLimits: true,
                            limits: vec![TokenLimit { token: TOKEN, amount: limit, period: 0 }],
                            allowAnyCalls: true,
                            allowedCalls: vec![],
                        };
                        AccountKeychain::new().authorize_key(acct, key, SignatureType::Secp256k1, lim, None)?;
                        set_tx(acct, key)
                    })
                }
            }
            k => return Err(format!("unknown ENV kind {k}")),
        };
        self.storage.events.clear();
        r.map_err(|e| format!("ENV {kind}: {}", reason(&e)))
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        if name == "balance_of" {
            let mut got = U256::ZERO;
            let rc = bytes_of(&self.receipts, a[0]);
            let r = call_ref(&mut self.storage, || {
                got = ReceivePolicyGuard::new().balance_of(rc)?;
                Ok(())
            });
            if r.is_ok() {
                self.out = got;
            }
            return r;
        }
        let name = name.to_string();
        let a = a.to_vec();
        let a0 = actor(0);
        let receipts = self.receipts.clone();
        let akey = self.akey;
        call_ref(&mut self.storage, move || match name.as_str() {
            "store_blocked" => {
                // The inbound is its own transaction, with the main key.
                if akey.is_some() {
                    set_tx(Address::ZERO, Address::ZERO)?;
                }
                let r = store(a0, &a);
                if let Some((o, k)) = akey {
                    set_tx(o, k)?;
                }
                r
            }
            "claim" => ReceivePolicyGuard::new().claim(tl_addr(a[0]), tl_addr(a[1]), bytes_of(&receipts, a[2])),
            "burn_blocked_receipt" => ReceivePolicyGuard::new().burn_blocked_receipt(tl_addr(a[0]), bytes_of(&receipts, a[1])),
            other => panic!("no reference entry point for receive_policy_guard.tl op {other}"),
        })
    }
}

/// store_blocked through TIP-20: the inbound of receipt nonce max(nonce, 1).
fn store(a0: Address, a: &[TlU256]) -> Result<(), TempoPrecompileError> {
    let (amount, r, k) = (from_tl(a[1]), tl_u64(a[2]), tl_u64(a[3]));
    assert!((r == 1 || r == 2) && k <= 1, "store_blocked takes reason 1..2 and kind 0..1");
    let n = raw_nonce().max(1);
    let (orig, recip, auth, _) = inbound(n, k);
    let mut t = TIP20Token::from_address(TOKEN)?;
    let mut reg = TIP403Registry::new();
    let (pol, paused) = (t.transfer_policy_id()?, t.paused()?);
    if pol != 1 {
        t.change_transfer_policy_id(a0, ITIP20::changeTransferPolicyIdCall { newPolicyId: 1 })?;
    }
    if paused {
        t.unpause(a0, ITIP20::unpauseCall {})?;
    }
    if k == 0 {
        reg.set_receive_policy(
            orig,
            ITIP403Registry::setReceivePolicyCall { senderPolicyId: 1, tokenFilterId: 1, recoveryAuthority: Address::ZERO },
        )?;
        t.mint(a0, ITIP20::mintCall { to: orig, amount })?;
    }
    let (sp, tf) = if r == 1 { (1, 0) } else { (0, 1) };
    reg.set_receive_policy(
        recip,
        ITIP403Registry::setReceivePolicyCall { senderPolicyId: sp, tokenFilterId: tf, recoveryAuthority: auth },
    )?;
    let memo = B256::from(U256::from(n));
    if k == 1 {
        t.mint_with_memo(a0, ITIP20::mintWithMemoCall { to: recip, amount, memo })?;
    } else {
        t.transfer_with_memo(orig, ITIP20::transferWithMemoCall { to: recip, amount, memo })?;
    }
    if paused {
        t.pause(a0, ITIP20::pauseCall {})?;
    }
    if pol != 1 {
        t.change_transfer_policy_id(a0, ITIP20::changeTransferPolicyIdCall { newPolicyId: pol })?;
    }
    Ok(())
}
