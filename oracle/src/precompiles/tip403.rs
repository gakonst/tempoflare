//! tip403_registry.tl against TIP403Registry
//! (crates/precompiles/src/tip403_registry/mod.rs).
//!
//! Cells are read from the reference's raw storage at the slots its
//! #[contract] layout publishes in tip403_registry::slots (the record
//! structs' fields are private); tests/precompiles.rs checks those reads
//! against the public getters (policy_data, compound_policy_data,
//! receive_policy, token_transfer_policy_id):
//!
//! - policy_id_counter: the stored counter (0 until the first create);
//! - policy_type[id], compound_*[id]: policy_records[id] (base, compound);
//! - policy_type[id], policy_admin[id]: the packed base word (type byte 0,
//!   admin bytes 1..21);
//! - receive_policies[a]: the packed config word's fields and
//!   recv_recovery_address, the word after it; token_transfer_policies[token]
//!   (including its high 23 reserved bytes);
//! - legacy_transfer_policy_id[token]: the token's own transfer_policy_id
//!   field, promoted to compared mutable state because migration deletes it.
//!
//! Externs come from the reference: is_virtual (TempoAddressExt),
//! invalid_recovery_authority (is_precompile at the fork, or virtual, as
//! set_receive_policy tests it), factory_is_tip20 and migration_is_tip20
//! (TIP20Factory::is_tip20: prefix and deployed code), and pre_t2, pre_t4,
//! pre_t6, pre_t9 (the forks).
//!
//! Entry points: the public mod.rs functions; migrate_transfer_policy_ids
//! forwards the whole trailing address array in ONE reference call, with
//! its returned count into view_out. The singular migrate_transfer_policy_id
//! is compatibility with one token and leaves view_out unchanged.
//! set_token_transfer_policy is
//! pub(crate), so it runs as TIP-20's change_transfer_policy_id (T9+), by the
//! token's admin, which calls it after checking the policy exists: the
//! generator draws it only for the harness's own tokens and existing policies
//! (the callers' preconditions; tl's op has no checks of its own).
//!
//! Genesis: two TIP-20 tokens created at T8 keep a legacy (token-stored)
//! policy id, so migration has work; a third is created at T15 (bound by the
//! registry). Every other genesis also creates two policies first, so both
//! of tl's counter branches (stored counter below 2 or not) run. The harness
//! starts a fresh genesis when the counter leaves the universe's ids, and
//! sometimes sets the stored counter to 2^64 - 2 or 2^64 - 1 (an edit), so
//! creates reach UnderOverflow. ENV legacy (a = a created policy's id)
//! stores its type as 255, the record create_policy wrote for COMPOUND and
//! __Invalid before T1.

use alloy_primitives::{Address, B256, U256};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_precompiles::{
    PATH_USD_ADDRESS, TIP_FEE_MANAGER_ADDRESS, TIP403_REGISTRY_ADDRESS,
    storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
    test_util::TIP20Setup,
    tip20::{self, ITIP20, TIP20Token},
    tip20_factory::TIP20Factory,
    tip403_registry::{AuthRole, ITIP403Registry, TIP403Registry, slots},
};
use tempo_primitives::TempoAddressExt;
use crate::meta::Program;
use crate::word::U256 as TlU256;

use super::{
    Cell, FORK, Harness, Res, Universe, call_ref, field, mslot, sload, sstore_field, tl_addr, tl_bool, tl_u64, u,
    w,
};
use crate::from_tl;

/// Policy ids 0..CAP are in the universe, with 2^64 - 2 and 2^64 - 1.
pub const CAP: u64 = 24;
const REG: Address = TIP403_REGISTRY_ADDRESS;
pub const T0: u64 = 1_750_000_000;

pub fn actor(i: usize) -> Address {
    Address::repeat_byte(0x11 * (i as u8 + 1))
}

pub fn virtual_addr() -> Address {
    let mut b = [0u8; 20];
    b[..4].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    b[4..14].copy_from_slice(&<Address as TempoAddressExt>::VIRTUAL_MAGIC);
    b[14..].copy_from_slice(&[0, 0, 0, 0, 0, 7]);
    Address::from(b)
}

/// A fresh reference: (storage, [legacy token A, legacy token B, bound token]).
pub fn genesis(episode: u64) -> (HashMapStorageProvider, [Address; 3]) {
    let a0 = actor(0);
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T8);
    storage.set_timestamp(U256::from(T0));
    let (la, lb) = StorageCtx::enter(&mut storage, || {
        TIP403Registry::new().initialize()?;
        let la = TIP20Setup::create("LegacyA", "LA", a0).with_salt(B256::repeat_byte(0x71)).apply()?.address();
        let lb = TIP20Setup::create("LegacyB", "LB", a0).with_salt(B256::repeat_byte(0x72)).apply()?.address();
        let mut reg = TIP403Registry::new();
        let policy = if episode % 2 == 1 {
            reg.create_policy(
                a0,
                ITIP403Registry::createPolicyCall { admin: a0, policyType: ITIP403Registry::PolicyType::WHITELIST },
            )?;
            reg.create_policy(
                a0,
                ITIP403Registry::createPolicyCall {
                    admin: actor(1),
                    policyType: ITIP403Registry::PolicyType::BLACKLIST,
                },
            )?
        } else {
            0
        };
        TIP20Token::from_address(la)?
            .change_transfer_policy_id(a0, ITIP20::changeTransferPolicyIdCall { newPolicyId: policy })?;
        Ok::<_, tempo_precompiles::error::TempoPrecompileError>((la, lb))
    })
    .expect("legacy tokens");
    storage.set_spec(FORK);
    let bound = StorageCtx::enter(&mut storage, || {
        TIP20Setup::create("Bound", "BD", a0).with_salt(B256::repeat_byte(0x73)).apply().map(|t| t.address())
    })
    .expect("bound token");
    storage.events.clear();
    (storage, [la, lb, bound])
}

pub fn universe(tokens: &[Address; 3]) -> Universe {
    let mut addrs: Vec<(Address, String)> = (0..4).map(|i| (actor(i), format!("actor{i}"))).collect();
    addrs.push((Address::ZERO, "zero".into()));
    addrs.push((virtual_addr(), "virtual".into()));
    addrs.push((TIP_FEE_MANAGER_ADDRESS, "feeManager".into()));
    addrs.push((PATH_USD_ADDRESS, "pathUSD".into()));
    addrs.push((tokens[0], "legacyA".into()));
    addrs.push((tokens[1], "legacyB".into()));
    addrs.push((tokens[2], "bound".into()));
    let mut ids: Vec<u64> = (0..CAP).collect();
    ids.extend([u64::MAX - 1, u64::MAX]);
    Universe { addrs, words: vec![(TlU256::ZERO, "0".into())], ids }
}

pub struct Tip403 {
    pub storage: HashMapStorageProvider,
    pub tokens: [Address; 3],
    pub u: Universe,
    pub episode: u64,
    /// The ghost cell auth_out: what the last is_authorized_as answered.
    pub out: bool,
    /// The ghost cells view_out and admin_out: what the last view answered
    /// (its first word, and policyData's admin).
    pub view: U256,
    pub admin: Address,
    /// The ghost cell created_out: the id the last create_policy,
    /// create_policy_with_accounts or create_compound_policy
    /// made.
    pub created: u64,
}

impl Tip403 {
    pub fn new(seed: u64) -> Self {
        let episode = seed;
        let (storage, tokens) = genesis(episode);
        Tip403 { storage, tokens, u: universe(&tokens), episode, out: false, view: U256::ZERO, admin: Address::ZERO, created: 0 }
    }
}

pub fn stored_counter() -> u64 {
    field(sload(REG, slots::POLICY_ID_COUNTER), slots::POLICY_ID_COUNTER_OFFSET, 8).to::<u64>()
}

fn record(id: U256) -> U256 {
    mslot(id, slots::POLICY_RECORDS)
}

pub fn receive_word(a: Address) -> U256 {
    sload(REG, mslot(U256::from_be_slice(a.as_slice()), slots::RECEIVE_POLICIES))
}

pub fn binding_word(t: Address) -> U256 {
    sload(REG, mslot(U256::from_be_slice(t.as_slice()), slots::TOKEN_TRANSFER_POLICIES))
}

pub fn admin_of(id: u64) -> Address {
    let wd = sload(REG, record(U256::from(id)));
    Address::from_slice(&field(wd, 1, 20).to_be_bytes::<32>()[12..])
}

/// One of tip403_registry.tl's cells, from the reference's raw storage.
pub fn cell(name: &str, k0: TlU256, k1: TlU256, counter: u64) -> TlU256 {
    let id = from_tl(k0);
    let base = || sload(REG, record(id));
    let compound = |off: usize| w(field(sload(REG, record(id) + U256::ONE), off, 8));
    let recv = |off: usize, len: usize| w(field(receive_word(tl_addr(k0)), off, len));
    match name {
        "policy_id_counter" => u(counter),
        "policy_type" => w(field(base(), 0, 1)),
        "policy_admin" => w(field(base(), 1, 20)),
        "policy_set" => w(field(sload(REG, mslot(from_tl(k1), mslot(id, slots::POLICY_SET))), 0, 1)),
        "compound_sender" => compound(0),
        "compound_recipient" => compound(8),
        "compound_mint_recipient" => compound(16),
        // ReceivePolicyConfig, packed: has(1) sender_id(8) sender_type(1)
        // filter_id(8) filter_type(1) recovery_mode(1).
        "has_receive_policy" => recv(0, 1),
        "recv_sender_policy_id" => recv(1, 8),
        "recv_sender_policy_type" => recv(9, 1),
        "recv_token_filter_id" => recv(10, 8),
        "recv_token_filter_type" => recv(18, 1),
        "recv_recovery_mode" => recv(19, 1),
        "recv_recovery_address" => w(field(
            sload(REG, mslot(U256::from_be_slice(tl_addr(k0).as_slice()), slots::RECEIVE_POLICIES) + U256::ONE),
            0,
            20,
        )),
        // TokenTransferPolicy, packed: policy_id(8) is_set(1); its 23 high
        // bytes, zero-filled by the reference's struct write from T4, are
        // tip403_registry.tl's node pad, checked by tests/node/pcvec.
        "binding_policy_id" => w(field(binding_word(tl_addr(k0)), 0, 8)),
        "binding_is_set" => w(field(binding_word(tl_addr(k0)), 8, 1)),
        // Slot 7, bytes 4..11 from the big-endian end of the token word;
        // the reference's offset constant counts from its low end.
        "legacy_transfer_policy_id" => w(field(
            sload(tl_addr(k0), tip20::slots::TRANSFER_POLICY_ID),
            tip20::slots::TRANSFER_POLICY_ID_OFFSET,
            8,
        )),
        other => panic!("no reference reader for tip403_registry.tl state {other}"),
    }
}

fn policy_type(v: TlU256) -> ITIP403Registry::PolicyType {
    match from_tl(v) {
        x if x == U256::ZERO => ITIP403Registry::PolicyType::WHITELIST,
        x if x == U256::ONE => ITIP403Registry::PolicyType::BLACKLIST,
        x if x == U256::from(2) => ITIP403Registry::PolicyType::COMPOUND,
        _ => ITIP403Registry::PolicyType::__Invalid,
    }
}

impl Harness for Tip403 {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let counter = stored_counter();
            let out = self.out;
            let (view, admin, created) = (self.view, self.admin, self.created);
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "auth_out" => tl_bool(out),
                    "view_out" => w(view),
                    "admin_out" => w(U256::from_be_slice(admin.as_slice())),
                    "created_out" => w(U256::from(created)),
                    n => cell(n, c.1, c.2, counter),
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let spec = StorageCtx.spec();
            let factory = TIP20Factory::new();
            keys.iter()
                .map(|k| {
                    let a = tl_addr(k.1);
                    match prog.states[k.0 as usize].name.as_str() {
                        "pre_t2" => tl_bool(!spec.is_t2()),
                        "pre_t4" => tl_bool(!spec.is_t4()),
                        "pre_t6" => tl_bool(!spec.is_t6()),
                        "pre_t9" => tl_bool(!spec.is_t9()),
                        "is_virtual" => tl_bool(a.is_virtual()),
                        "invalid_recovery_authority" => tl_bool(a.is_precompile(spec) || a.is_virtual()),
                        "factory_is_tip20" | "migration_is_tip20" => tl_bool(factory.is_tip20(a).expect("isTIP20")),
                        other => panic!("no reference source for tip403_registry.tl extern {other}"),
                    }
                })
                .collect()
        })
    }

    /// Edge states the live driver asks for (src-tl/oracle/gen_tip403_registry.tl):
    /// `genesis` (a fresh reference genesis, a = its episode: an odd one
    /// creates two policies first) and `counter` (the stored policy counter
    /// set to a, such as 2^64 - 2, so creates reach UnderOverflow).
    fn env(&mut self, kind: &str, a: TlU256, _b: TlU256, _c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                self.episode = tl_u64(a);
                let (storage, tokens) = genesis(self.episode);
                assert_eq!(tokens, self.tokens, "genesis tokens are deterministic");
                self.storage = storage;
                Ok(())
            }
            "counter" => {
                let to = from_tl(a);
                if to > U256::from(u64::MAX) {
                    return Err("a policy counter above 2^64 - 1".into());
                }
                StorageCtx::enter(&mut self.storage, || {
                    sstore_field(REG, slots::POLICY_ID_COUNTER, slots::POLICY_ID_COUNTER_OFFSET, 8, to)
                });
                Ok(())
            }
            "legacy" => {
                // A pre-T2 record: create_policy before T1 stored COMPOUND
                // and __Invalid as policy type 255.
                let id = from_tl(a);
                if id < U256::from(2) || id >= U256::from(StorageCtx::enter(&mut self.storage, stored_counter).max(2)) {
                    return Err("legacy: no such policy".into());
                }
                StorageCtx::enter(&mut self.storage, || sstore_field(REG, record(id), 0, 1, U256::from(255)));
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        if name == "migrate_transfer_policy_ids" {
            // a[0] is sender (the permissionless reference method has no
            // sender argument). Every remaining frame word is an element,
            // including duplicates, in order. Do not emulate this with
            // singular calls: rollback and the returned count are per batch.
            // replay.tl currently requires at least one element on the wire;
            // empty-array ABI coverage needs a different frame encoding.
            let tokens: Vec<Address> = a[1..].iter().copied().map(tl_addr).collect();
            let mut migrated = U256::ZERO;
            let r = call_ref(&mut self.storage, || {
                migrated = TIP403Registry::new()
                    .migrate_transfer_policy_ids(ITIP403Registry::migrateTransferPolicyIdsCall { tokens })?;
                Ok(())
            });
            if r.is_ok() {
                self.view = migrated;
            }
            return r;
        }
        if name == "is_authorized_as" {
            let mut got = false;
            let (id, user) = (tl_u64(a[0]), tl_addr(a[1]));
            let role = match tl_u64(a[2]) {
                1 => AuthRole::Sender,
                2 => AuthRole::Recipient,
                3 => AuthRole::MintRecipient,
                4 => AuthRole::Transfer,
                r => panic!("is_authorized_as: role {r} is not one of tip403_registry.tl's"),
            };
            let r = call_ref(&mut self.storage, || {
                got = TIP403Registry::new().is_authorized_as(id, user, role)?;
                Ok(())
            });
            if r.is_ok() {
                self.out = got;
            }
            return r;
        }
        if matches!(name, "get_policy_id_counter" | "policy_exists" | "policy_data" | "compound_policy_data") {
            // The views (ITIP403Registry's policyIdCounter, policyExists,
            // policyData and compoundPolicyData): their answer into the
            // ghosts view_out (and admin_out) when they succeed.
            use ITIP403Registry as I;
            let mut got = (U256::ZERO, Address::ZERO);
            let id = if a.is_empty() { 0 } else { tl_u64(a[0]) };
            let r = call_ref(&mut self.storage, || {
                let reg = TIP403Registry::new();
                got = match name {
                    "get_policy_id_counter" => (U256::from(reg.policy_id_counter()?), Address::ZERO),
                    "policy_exists" => {
                        (U256::from(reg.policy_exists(I::policyExistsCall { policyId: id })? as u8), Address::ZERO)
                    }
                    "policy_data" => {
                        let d = reg.policy_data(I::policyDataCall { policyId: id })?;
                        (U256::from(d.policyType as u8), d.admin)
                    }
                    _ => {
                        let d = reg.compound_policy_data(I::compoundPolicyDataCall { policyId: id })?;
                        (U256::from(d.senderPolicyId), Address::ZERO)
                    }
                };
                Ok(())
            });
            if r.is_ok() {
                // admin_out is policyData's alone: the other views keep it.
                self.view = got.0;
                if name == "policy_data" {
                    self.admin = got.1;
                }
            }
            return r;
        }
        if name == "token_policy_id" || name == "token_transfer_policy_id" {
            // TIP20Token::transfer_policy_id (every transfer, mint, fee and
            // DEX check: the view_out ghost) and tokenTransferPolicyId
            // (isSet into auth_out too).
            let token = tl_addr(a[0]);
            let mut got = (false, 0u64);
            let r = call_ref(&mut self.storage, || {
                got = if name == "token_policy_id" {
                    (self.out, TIP20Token::from_address(token).expect("token_policy_id: a TIP-20").transfer_policy_id()?)
                } else {
                    let d = TIP403Registry::new()
                        .token_transfer_policy_id(ITIP403Registry::tokenTransferPolicyIdCall { token })?;
                    (d.isSet, d.policyId)
                };
                Ok(())
            });
            if r.is_ok() {
                self.out = got.0;
                self.view = U256::from(got.1);
            }
            return r;
        }
        if name == "receive_policy" {
            // receivePolicy: its recovery authority into admin_out (the
            // config's fields are the state cells).
            let account = tl_addr(a[0]);
            let mut got = Address::ZERO;
            let r = call_ref(&mut self.storage, || {
                got = TIP403Registry::new().receive_policy(account)?.recoveryAuthority;
                Ok(())
            });
            if r.is_ok() {
                self.admin = got;
            }
            return r;
        }
        if name == "check_receive_policy" {
            // validateReceivePolicy: authorized into auth_out, the blocked
            // reason into view_out and, when blocked, the recovery
            // authority (receivePolicy's) into admin_out.
            let (token, sender, receiver) = (tl_addr(a[0]), tl_addr(a[1]), tl_addr(a[2]));
            let mut got = (true, 0u64, Address::ZERO);
            let r = call_ref(&mut self.storage, || {
                let reg = TIP403Registry::new();
                got = match reg.validate_receive_policy(token, sender, receiver)? {
                    None => (true, 0, Address::ZERO),
                    Some(why) => (false, why as u64, reg.receive_policy(receiver)?.recoveryAuthority),
                };
                Ok(())
            });
            if r.is_ok() {
                self.out = got.0;
                self.view = U256::from(got.1);
                self.admin = got.2;
            }
            return r;
        }
        if matches!(name, "create_policy" | "create_policy_with_accounts") {
            // the new id into the ghost created_out, the stored type (255
            // for a type past BLACKLIST, before T2) into view_out
            let mut got = 0u64;
            let (sender, admin, ty) = (tl_addr(a[0]), tl_addr(a[1]), a[2]);
            // its word, then the frame's words after the arguments: the
            // array's elements (src-tl/oracle/replay.tl's encoding)
            let accounts: Vec<Address> = (3..a.len()).map(|i| tl_addr(a[i])).collect();
            let with = name == "create_policy_with_accounts";
            let r = call_ref(&mut self.storage, || {
                use ITIP403Registry as I;
                let mut reg = TIP403Registry::new();
                got = if with {
                    reg.create_policy_with_accounts(
                        sender,
                        I::createPolicyWithAccountsCall { admin, policyType: policy_type(ty), accounts },
                    )?
                } else {
                    reg.create_policy(sender, I::createPolicyCall { admin, policyType: policy_type(ty) })?
                };
                Ok(())
            });
            if r.is_ok() {
                self.created = got;
                let t = from_tl(ty);
                self.view = if t <= U256::from(2) { t } else { U256::from(255) };
            }
            return r;
        }
        if name == "create_compound_policy" {
            // its new id into the ghost created_out when it succeeds
            let mut got = 0u64;
            let (sp, rp, mp) = (tl_u64(a[1]), tl_u64(a[2]), tl_u64(a[3]));
            let sender = tl_addr(a[0]);
            let r = call_ref(&mut self.storage, || {
                got = TIP403Registry::new().create_compound_policy(
                    sender,
                    ITIP403Registry::createCompoundPolicyCall {
                        senderPolicyId: sp,
                        recipientPolicyId: rp,
                        mintRecipientPolicyId: mp,
                    },
                )?;
                Ok(())
            });
            if r.is_ok() {
                self.created = got;
            }
            return r;
        }
        let name = name.to_string();
        let a = a.to_vec();
        call_ref(&mut self.storage, move || {
            let ad = |i: usize| tl_addr(a[i]);
            let id = |i: usize| tl_u64(a[i]);
            let on = |i: usize| !from_tl(a[i]).is_zero();
            let mut reg = TIP403Registry::new();
            use ITIP403Registry as I;
            match name.as_str() {
                "set_policy_admin" => {
                    reg.set_policy_admin(ad(0), I::setPolicyAdminCall { policyId: id(1), admin: ad(2) })
                }
                "modify_policy_whitelist" => reg.modify_policy_whitelist(
                    ad(0),
                    I::modifyPolicyWhitelistCall { policyId: id(1), account: ad(2), allowed: on(3) },
                ),
                "modify_policy_blacklist" => reg.modify_policy_blacklist(
                    ad(0),
                    I::modifyPolicyBlacklistCall { policyId: id(1), account: ad(2), restricted: on(3) },
                ),
                "set_receive_policy" => reg.set_receive_policy(
                    ad(0),
                    I::setReceivePolicyCall { senderPolicyId: id(1), tokenFilterId: id(2), recoveryAuthority: ad(3) },
                ),
                "migrate_transfer_policy_id" => {
                    reg.migrate_transfer_policy_ids(I::migrateTransferPolicyIdsCall { tokens: vec![ad(1)] }).map(|_| ())
                }
                // pub(crate): through TIP-20's change_transfer_policy_id (T9+), by the token's admin.
                // Its struct write also clears the binding word's unused
                // bytes from T4 (gen0's node pad ... whole).
                "set_token_transfer_policy" => TIP20Token::from_address(ad(0))?
                    .change_transfer_policy_id(actor(0), ITIP20::changeTransferPolicyIdCall { newPolicyId: id(1) }),
                other => panic!("no reference entry point for tip403_registry.tl op {other}"),
            }
        })
    }
}
