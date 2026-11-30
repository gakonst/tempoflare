//! storage_credits.tl against StorageCredits and the TIP-1060 SSTORE hook
//! (crates/precompiles/src/storage_credits/{mod,accounting}.rs).
//!
//! - set_mode / set_budget are the precompile's public entry points (a mode
//!   above 2 is the ABI enum's invalid value, which TryFrom<Mode> answers
//!   InvalidMode); end_budget is with_budget(owner, 1, || Ok(())): its
//!   set_budget, then its reset to Preserve with the pending refunds kept, the
//!   half the program models.
//! - sstore_clear(owner, slot) / sstore_create(owner) are real SSTOREs on the
//!   provider (HashMapStorageProvider runs sstore_storage_credits after each
//!   one, as the EVM2 hook does): the slot is first made nonzero (clear) or a
//!   scratch slot zero (create) with TIP-1060 accounting switched off, the
//!   write that crosses zero runs with it on, and the slot's previous value is
//!   put back with it off again.
//! - Cells: credits[a] is the persistent word at uint256(a) of the
//!   precompile; credit_mode, budget and pending_refunds are limbs 0, 1 and 3
//!   of its transient word there.
//! - Externs: non_creditable[o][s] is the provider's NonCreditableSlots
//!   verdict (StorageCreditsBackend::is_non_creditable_slot); minting_enabled
//!   is the backend's tip1060_storage_credit_minting_enabled.
//! - Universe: the four actors, the precompile itself, the fee token
//!   (pathUSD) and the account keychain; bytes32 slots 0, 1, 0x33, the fee
//!   token balance slot of each actor and each actor's keychain spending-limit
//!   slot of KEY on the fee token (the two kinds of non-creditable slot).
//! - ENV kinds: feectx (a = the fee payer, b = 1 with KEY as the keychain
//!   fee key, c = 1 with no fee token at all), credits (a = account, b = its
//!   persistent balance, such as 2^64 - 1), pending (a = account, b = its
//!   pending refunds), endtx (the transient words clear, as at the end of a
//!   transaction).

use alloy_primitives::{Address, U256};
use tempo_contracts::precompiles::IStorageCredits::Mode;
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, PATH_USD_ADDRESS, STORAGE_CREDITS_ADDRESS,
    account_keychain::AccountKeychain,
    storage::{PrecompileStorageProvider, StorageCtx, hashmap::HashMapStorageProvider},
    storage_credits::{NonCreditableSlots, StorageCredits, StorageCreditsBackend},
    tip20::TIP20Token,
};
use crate::meta::Program;
use crate::word::U256 as TlU256;

use super::{Cell, FORK, Harness, Res, Universe, call_ref, tl_addr, tl_bool, tl_u64, w};
use crate::{from_tl, to_tl};

const SC: Address = STORAGE_CREDITS_ADDRESS;
/// The keychain fee key of the non-creditable spending-limit slots.
const KEY: Address = Address::repeat_byte(0x6b);
/// sstore_create's scratch slot (not address-shaped, so never a credit word).
const SCRATCH: U256 = U256::from_limbs([u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX]);

pub fn actor(i: usize) -> Address {
    Address::repeat_byte(0x11 * (i as u8 + 1))
}

fn limit_slot(payer: Address) -> U256 {
    let limit_key = AccountKeychain::spending_limit_key(payer, KEY);
    AccountKeychain::new().spending_limits[limit_key][PATH_USD_ADDRESS].remaining.slot()
}

fn balance_slot(payer: Address) -> U256 {
    TIP20Token::from_address_unchecked(PATH_USD_ADDRESS).balances[payer].slot()
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> = (0..4).map(|i| (actor(i), format!("actor{i}"))).collect();
    addrs.push((SC, "storage_credits".into()));
    addrs.push((PATH_USD_ADDRESS, "fee_token".into()));
    addrs.push((ACCOUNT_KEYCHAIN_ADDRESS, "keychain".into()));
    let mut words = vec![
        (TlU256::ZERO, "slot0".to_string()),
        (TlU256::from_u64(1), "slot1".to_string()),
        (TlU256::from_u64(0x33), "slot33".to_string()),
    ];
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    StorageCtx::enter(&mut storage, || {
        for i in 0..4 {
            words.push((to_tl(balance_slot(actor(i))), format!("fee_balance{i}")));
        }
        for i in 0..4 {
            words.push((to_tl(limit_slot(actor(i))), format!("key_limit{i}")));
        }
    });
    Universe { addrs, words, ids: vec![] }
}

pub struct Credits {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
}

fn fee_ctx(payer: Address, key: bool, no_token: bool) -> NonCreditableSlots {
    let mut s = NonCreditableSlots::empty();
    if !no_token {
        s.initialize(payer, PATH_USD_ADDRESS, key.then_some(KEY));
    }
    s
}

fn slot_of(a: Address) -> U256 {
    StorageCredits::slot(a)
}

impl Credits {
    pub fn new(_seed: u64) -> Self {
        let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
        StorageCtx::enter(&mut storage, || StorageCredits::new().initialize()).expect("initialize");
        storage.set_non_creditable_slots(fee_ctx(actor(0), true, false));
        storage.events.clear();
        Credits { storage, u: universe() }
    }

    /// A raw persistent write with TIP-1060 accounting off.
    fn raw_sstore(&mut self, addr: Address, slot: U256, v: U256) {
        self.storage.set_tip1060_storage_credits(false);
        PrecompileStorageProvider::sstore(&mut self.storage, addr, slot, v).expect("sstore");
        self.storage.set_tip1060_storage_credits(true);
    }

    fn raw_sload(&mut self, addr: Address, slot: U256) -> U256 {
        StorageCreditsBackend::sload(&mut self.storage, addr, slot, false).expect("sload").value
    }

    /// An SSTORE of v at owner[slot] with accounting on, from the present
    /// value `from` (set with accounting off); the slot's old value is put
    /// back after, with accounting off.
    fn crossing(&mut self, owner: Address, slot: U256, from: U256, v: U256) -> Res {
        let old = self.raw_sload(owner, slot);
        self.raw_sstore(owner, slot, from);
        let r = PrecompileStorageProvider::sstore(&mut self.storage, owner, slot, v)
            .map_err(|e| crate::full::reason(&e));
        self.raw_sstore(owner, slot, old);
        r
    }
}

impl Harness for Credits {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        cells
            .iter()
            .map(|c| {
                let key = slot_of(tl_addr(c.1));
                match prog.states[c.0 as usize].name.as_str() {
                    "credits" => w(self.raw_sload(SC, key)),
                    name => {
                        let t = StorageCreditsBackend::tload(&mut self.storage, SC, key);
                        let l = t.as_limbs();
                        match name {
                            "credit_mode" => TlU256::from_u64(l[0]),
                            "budget" => TlU256::from_u64(l[1]),
                            "pending_refunds" => TlU256::from_u64(l[3]),
                            other => panic!("no reference reader for storage_credits.tl state {other}"),
                        }
                    }
                }
            })
            .collect()
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let two: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &two, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], _opw: &[TlU256]) -> Vec<TlU256> {
        keys.iter()
            .map(|k| match prog.states[k.0 as usize].name.as_str() {
                "non_creditable" => tl_bool(StorageCreditsBackend::is_non_creditable_slot(
                    &mut self.storage,
                    tl_addr(k.1),
                    from_tl(k.2),
                )),
                "minting_enabled" => tl_bool(self.storage.tip1060_storage_credit_minting_enabled()),
                other => panic!("no reference source for storage_credits.tl extern {other}"),
            })
            .collect()
    }

    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, c: TlU256) -> Result<(), String> {
        let small = |v: TlU256| -> Result<u64, String> {
            let x = from_tl(v);
            if x > U256::from(u64::MAX) { Err("a value above 2^64 - 1".into()) } else { Ok(x.to::<u64>()) }
        };
        match kind {
            "feectx" => {
                let s = fee_ctx(tl_addr(a), from_tl(b) == U256::ONE, from_tl(c) == U256::ONE);
                self.storage.set_non_creditable_slots(s);
                Ok(())
            }
            "credits" => {
                let v = small(b)?;
                self.raw_sstore(SC, slot_of(tl_addr(a)), U256::from(v));
                Ok(())
            }
            "pending" => {
                let v = small(b)?;
                let key = slot_of(tl_addr(a));
                let mut l = *StorageCreditsBackend::tload(&mut self.storage, SC, key).as_limbs();
                l[3] = v;
                StorageCreditsBackend::tstore(&mut self.storage, SC, key, U256::from_limbs(l)).expect("tstore");
                Ok(())
            }
            "endtx" => {
                self.storage.clear_transient();
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        self.storage.events.clear();
        match name {
            "sstore_clear" => self.crossing(tl_addr(a[0]), from_tl(a[1]), U256::ONE, U256::ZERO),
            "sstore_create" => self.crossing(tl_addr(a[0]), SCRATCH, U256::ZERO, U256::ONE),
            _ => {
                let name = name.to_string();
                let a = a.to_vec();
                call_ref(&mut self.storage, move || {
                    let mut sc = StorageCredits::new();
                    let sender = tl_addr(a[0]);
                    match name.as_str() {
                        "set_mode" => {
                            let m = from_tl(a[1]);
                            let mode = match m.saturating_to::<u64>() {
                                0 => Mode::Refund,
                                1 => Mode::Preserve,
                                2 => Mode::Direct,
                                _ => Mode::__Invalid,
                            };
                            sc.set_mode(sender, mode)
                        }
                        "set_budget" => sc.set_budget(sender, tl_u64(a[1])),
                        "end_budget" => sc.with_budget(sender, 1, || Ok(())).map(|_| ()),
                        other => panic!("no reference entry point for storage_credits.tl op {other}"),
                    }
                })
            }
        }
    }
}
