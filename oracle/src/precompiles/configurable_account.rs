//! configurable_account.tl against ConfigurableAccount
//! (crates/precompiles/src/configurable_account/mod.rs at the pinned rev).
//!
//! - update_config and upgrade_account are private: the shim calls them
//!   through the precompile's ABI dispatch (Precompile::call with msg.sender)
//!   and names a revert by its IConfigurableAccount error. set_authority and
//!   register are public entry points (register's commitment is the config's
//!   keccak256, as the handler computes it).
//! - configurable[a] is the account's TIP-1108 commitment (the provider's
//!   config_commitment) being nonzero; config_version[a] is the version of
//!   the config the shim installed for a (its book: salt, version, threshold,
//!   owners per account), checked by hashing that config against the stored
//!   commitment (2^255 when they disagree, which no tl value equals). The
//!   transient tx_origin, directly_authorized_account and
//!   upgrade_eligibility are read with tload at slots::*.
//! - The configs the shim sends: current = the book's config at the call's
//!   current_version (ENV mode b = 1: with an owner weight changed, so it no
//!   longer hashes to the commitment); next = a valid two-owner config, or
//!   (ENV mode a = 1..9) one that validate_for_account rejects: zero
//!   threshold, zero weight, duplicate owner, owners out of order, no owners,
//!   a zero owner, threshold above the weight, weights summing past 255, 49
//!   owners. The externs say which: current_matches, next_config_invalid,
//!   and per reported variant next_bad_owner (InvalidConfigurableAccountOwner),
//!   next_too_many_owners, next_bad_threshold, next_bad_weight,
//!   next_duplicate_owner, next_bad_order; next_hash_invalid (the next
//!   commitment hashes to zero) is computed and never holds. invalid_code is
//!   upgrade_account's code verdict on the account as it stands.
//! - ENV kinds: genesis; mode (a = next config, b = stale current); code
//!   (a = account, b = 0 no code, 1 code 0xfe, 2 the configurable account
//!   marker code).

use std::collections::HashMap;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolInterface};
use tempo_contracts::precompiles::{ConfigurableAccountError, IConfigurableAccount};
use tempo_precompiles::{
    CONFIGURABLE_ACCOUNT_ADDRESS, Precompile,
    configurable_account::{CONFIGURABLE_ACCOUNT_CODE, ConfigurableAccount, UpgradeEligibility, slots, valid_account_code},
    error::TempoPrecompileError,
    storage::{StorageCtx, account_config_commitment, hashmap::HashMapStorageProvider},
};
use tempo_primitives::transaction::{
    ConfigurableAccountConfig, ConfigurableAccountOwner, configurable_account::CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN,
};

use super::{Cell, FORK, Harness, Res, Universe, field, tl_addr, tl_bool, tl_u64, u, w};
use crate::meta::Program;
use crate::word::U256 as TlU256;
use crate::full::reason;

pub const T0: u64 = 1_750_000_000;
pub const ACTORS: usize = 4;
const ADDR: Address = CONFIGURABLE_ACCOUNT_ADDRESS;

fn owner(b: u8, weight: u8) -> ConfigurableAccountOwner {
    ConfigurableAccountOwner { owner: Address::repeat_byte(b), weight }
}

fn cfg(salt: B256, version: u64, threshold: u8, owners: Vec<ConfigurableAccountOwner>) -> ConfigurableAccountConfig {
    ConfigurableAccountConfig { salt, version, threshold, owners }
}

/// The installed config's hash (the commitment the reference stores).
fn hash(c: &ConfigurableAccountConfig) -> Option<B256> {
    c.commitment_preimage().ok().map(keccak256)
}

/// The next config's (threshold, owners) for ENV mode m.
fn next_parts(m: u64) -> (u8, Vec<ConfigurableAccountOwner>) {
    match m {
        1 => (0, vec![owner(0x99, 1), owner(0xaa, 1)]),
        2 => (1, vec![owner(0x99, 0), owner(0xaa, 1)]),
        3 => (1, vec![owner(0x99, 1), owner(0x99, 1)]),
        4 => (1, vec![owner(0xaa, 1), owner(0x99, 1)]),
        5 => (1, vec![]),
        6 => (1, vec![ConfigurableAccountOwner { owner: Address::ZERO, weight: 1 }, owner(0x99, 1)]),
        7 => (5, vec![owner(0x99, 1), owner(0xaa, 1)]),
        8 => (1, vec![owner(0x99, 200), owner(0xaa, 100)]),
        9 => (1, (0..49u8).map(|i| owner(0x30 + i, 1)).collect()),
        _ => (2, vec![owner(0x99, 1), owner(0xaa, 1)]),
    }
}

fn abi_owners(o: &[ConfigurableAccountOwner]) -> Vec<IConfigurableAccount::ConfigurableAccountOwner> {
    o.iter().map(|x| IConfigurableAccount::ConfigurableAccountOwner { owner: x.owner, weight: x.weight }).collect()
}

fn upgrade_salt(a: Address) -> B256 {
    keccak256([CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN, a.as_slice()].concat())
}

pub struct Accounts {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub book: HashMap<Address, ConfigurableAccountConfig>,
    /// ENV mode: (next config, stale current).
    pub mode: (u64, bool),
}

fn genesis(now: u64) -> HashMapStorageProvider {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_timestamp(U256::from(now));
    StorageCtx::enter(&mut storage, || ConfigurableAccount::new().initialize()).expect("configurable account genesis");
    storage.events.clear();
    storage
}

impl Accounts {
    pub fn new(seed: u64) -> Self {
        let mut addrs: Vec<(Address, String)> =
            (0..ACTORS).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
        addrs.push((Address::ZERO, "zero".into()));
        let u = Universe { addrs, words: vec![(TlU256::ZERO, "0".into())], ids: vec![0] };
        Accounts { storage: genesis(T0 + seed % 4096), u, book: HashMap::new(), mode: (0, false) }
    }

    /// The current config the shim sends for a at version v.
    fn current(&self, a: Address, v: u64) -> ConfigurableAccountConfig {
        let mut c = self.book.get(&a).cloned().unwrap_or_else(|| cfg(B256::ZERO, v, 1, vec![owner(0x99, 1)]));
        c.version = v;
        if self.mode.1 {
            c.owners[0].weight = c.owners[0].weight.wrapping_add(1).max(1);
        }
        c
    }

    fn next(&self, a: Address) -> ConfigurableAccountConfig {
        let (t, o) = next_parts(self.mode.0);
        let salt = self.book.get(&a).map(|c| c.salt).unwrap_or_else(|| upgrade_salt(a));
        cfg(salt, self.book.get(&a).map(|c| c.version.saturating_add(1)).unwrap_or(1), t, o)
    }
}

fn commitment(a: Address) -> B256 {
    StorageCtx.config_commitment(a).expect("config_commitment")
}

/// Run an ABI call of the precompile as sender under a checkpoint: Ok, or
/// the reverted IConfigurableAccount error's name.
fn dispatch(storage: &mut HashMapStorageProvider, sender: Address, input: Vec<u8>) -> Res {
    storage.events.clear();
    StorageCtx::enter(storage, || {
        let guard = StorageCtx.checkpoint();
        let b = match ConfigurableAccount::new().call(&input, sender) {
            Ok(_) => {
                guard.commit();
                return Ok(());
            }
            Err(evm2::precompiles::PrecompileError::Revert(b)) => b,
            Err(e) => return Err(format!("halt {e:?}")),
        };
        match ConfigurableAccountError::abi_decode(&b) {
            Ok(e) => {
                let d = format!("{e:?}");
                Err(d[..d.find(['(', ' ', '{']).unwrap_or(d.len())].to_string())
            }
            Err(_) => Err(format!("revert {b}")),
        }
    })
}

impl Harness for Accounts {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        let book = self.book.clone();
        StorageCtx::enter(&mut self.storage, || {
            let t = |slot: U256, off: usize, len: usize| field(StorageCtx.tload(ADDR, slot).expect("tload"), off, len);
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "configurable" => tl_bool(!commitment(tl_addr(c.1)).is_zero()),
                    "config_version" => {
                        let a = tl_addr(c.1);
                        let stored = commitment(a);
                        if stored.is_zero() {
                            u(0)
                        } else {
                            match book.get(&a) {
                                Some(cf) if hash(cf) == Some(stored) => u(cf.version),
                                _ => w(U256::ONE << 255),
                            }
                        }
                    }
                    "tx_origin" => w(t(slots::TX_ORIGIN, slots::TX_ORIGIN_OFFSET, 20)),
                    "directly_authorized_account" => {
                        w(t(slots::DIRECTLY_AUTHORIZED_ACCOUNT, slots::DIRECTLY_AUTHORIZED_ACCOUNT_OFFSET, 20))
                    }
                    "upgrade_eligibility" => w(t(slots::UPGRADE_ELIGIBILITY, slots::UPGRADE_ELIGIBILITY_OFFSET, 1)),
                    other => panic!("no reference reader for configurable_account.tl state {other}"),
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let vals: Vec<(String, Address)> =
            keys.iter().map(|k| (prog.states[k.0 as usize].name.clone(), tl_addr(k.1))).collect();
        let mut out = Vec::with_capacity(vals.len());
        let nexts: HashMap<Address, ConfigurableAccountConfig> =
            vals.iter().map(|(_, a)| (*a, self.next(*a))).collect();
        let currents: HashMap<Address, Option<ConfigurableAccountConfig>> = vals
            .iter()
            .map(|(_, a)| (*a, self.book.get(a).map(|c| self.current(*a, c.version))))
            .collect();
        StorageCtx::enter(&mut self.storage, || {
            let spec = StorageCtx.spec();
            for (name, a) in &vals {
                let next = &nexts[a];
                let verdict = next.validate_for_account(*a).err().map(|e| reason(&TempoPrecompileError::from(e)));
                let is = |v: &str| tl_bool(verdict.as_deref() == Some(v));
                out.push(match name.as_str() {
                    "current_matches" => tl_bool(
                        currents[a].as_ref().is_some_and(|c| hash(c) == Some(commitment(*a)) && !commitment(*a).is_zero()),
                    ),
                    "next_config_invalid" => tl_bool(verdict.is_some()),
                    "next_bad_owner" => is("InvalidConfigurableAccountOwner"),
                    "next_too_many_owners" => is("TooManyOwners"),
                    "next_bad_threshold" => is("InvalidThreshold"),
                    "next_bad_weight" => is("InvalidWeight"),
                    "next_duplicate_owner" => is("DuplicateOwner"),
                    "next_bad_order" => is("InvalidOwnerOrder"),
                    "next_hash_invalid" => tl_bool(verdict.is_none() && hash(next).is_some_and(|h| h.is_zero())),
                    "invalid_code" => tl_bool(
                        StorageCtx
                            .with_account_info(*a, |info| {
                                let c = account_config_commitment(info, spec)?;
                                Ok(!info.is_empty_code_hash() && !valid_account_code(info.code_hash, c))
                            })
                            .expect("account info"),
                    ),
                    other => panic!("no reference source for configurable_account.tl extern {other}"),
                });
            }
        });
        out
    }

    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, _c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                self.storage = genesis(T0);
                self.book.clear();
                Ok(())
            }
            "mode" => {
                let (m, s) = (tl_u64(a), tl_u64(b));
                if m > 9 || s > 1 {
                    return Err("mode: next 0..9, stale 0..1".into());
                }
                self.mode = (m, s == 1);
                Ok(())
            }
            "code" => {
                let (acct, k) = (tl_addr(a), tl_u64(b));
                let code = match k {
                    0 => Bytes::new(),
                    1 => Bytes::from_static(&[0xfe]),
                    _ => CONFIGURABLE_ACCOUNT_CODE.clone(),
                };
                StorageCtx::enter(&mut self.storage, || StorageCtx.set_code(acct, code)).map_err(|e| format!("code: {e:?}"))
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        match name {
            "update_config" => {
                let (sender, v) = (tl_addr(a[0]), tl_u64(a[1]));
                let cur = self.current(sender, v);
                let next = self.next(sender);
                let input = IConfigurableAccount::updateConfigCall {
                    current: IConfigurableAccount::ConfigurableAccountConfig {
                        salt: cur.salt,
                        version: cur.version,
                        threshold: cur.threshold,
                        owners: abi_owners(&cur.owners),
                    },
                    threshold: next.threshold,
                    owners: abi_owners(&next.owners),
                }
                .abi_encode();
                let r = dispatch(&mut self.storage, sender, input);
                if r.is_ok() {
                    let mut n = next;
                    n.version = v + 1;
                    n.salt = cur.salt;
                    self.book.insert(sender, n);
                }
                r
            }
            "upgrade_account" => {
                let sender = tl_addr(a[0]);
                let next = self.next(sender);
                let input =
                    IConfigurableAccount::upgradeAccountCall { threshold: next.threshold, owners: abi_owners(&next.owners) }
                        .abi_encode();
                let r = dispatch(&mut self.storage, sender, input);
                if r.is_ok() {
                    self.book.insert(sender, cfg(upgrade_salt(sender), 1, next.threshold, next.owners));
                }
                r
            }
            "set_authority" => {
                let (o, d, e) = (tl_addr(a[0]), tl_addr(a[1]), tl_u64(a[2]));
                let elig = match e {
                    0 => UpgradeEligibility::HasAuthorizationList,
                    1 => UpgradeEligibility::NotPrimitiveRoot,
                    2 => UpgradeEligibility::PrimitiveRoot,
                    _ => panic!("set_authority takes eligibility 0..2"),
                };
                super::call_ref(&mut self.storage, || ConfigurableAccount::new().set_authority(o, d, elig))
            }
            "register" => {
                let (acct, v) = (tl_addr(a[0]), tl_u64(a[1]));
                let c = cfg(keccak256([b"register".as_slice(), acct.as_slice()].concat()), v, 1, vec![owner(0x99, 1)]);
                let h = hash(&c).expect("a registrable config");
                let fresh = StorageCtx::enter(&mut self.storage, || commitment(acct).is_zero());
                let c2 = c.clone();
                let r = super::call_ref(&mut self.storage, move || ConfigurableAccount::new().register(acct, &c2, h));
                if r.is_ok() && fresh {
                    self.book.insert(acct, c);
                }
                r
            }
            other => panic!("no reference entry point for configurable_account.tl op {other}"),
        }
    }
}
