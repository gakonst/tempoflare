//! validator_config.tl against ValidatorConfig (V1,
//! crates/precompiles/src/validator_config/mod.rs).
//!
//! The program's states are the reference's stored fields, so the cells are
//! read from raw storage at the slots the reference (and the node's
//! src-tl/node/pc_vc.tl) uses: owner 0; validators_array's length at 1 and
//! element i at keccak(1) + i; the record of a at b = keccak(pad(a) . 2),
//! public key at b, the packed group at b + 1 (active byte 31, index bytes
//! 23..30, validator_address bytes 3..22), the strings at b + 2 and b + 3;
//! next_dkg_ceremony 3. Each record read is checked against the reference's
//! validators(a) getter, so a layout this reader got wrong fails loudly.
//!
//! - A string's id (v_inbound, v_outbound, the string arguments) is
//!   keccak256 of its bytes, the empty string's 0 (what an empty or deleted
//!   string slot reads as). The strings come from STRINGS; the strings
//!   themselves are read through the getter.
//! - ip_port_invalid is the reference's own verdict (ensure_address_is_ip_port
//!   is pub(crate)): each of STRINGS runs once through add_validator on a
//!   scratch registry as inboundAddress and once as outboundAddress, with a
//!   known-good partner, and the two verdicts (NotHostPort, NotIpPort) agree.
//! - pre_t1 is the fork.
//! - Adds can outrun the universe's addresses (a rotation frees an address to
//!   add again), so the driver asks a fresh genesis (ENV genesis) once
//!   validator_count reaches CAP. The draw is the tl0 live driver's
//!   (src-tl/oracle/gen_validator_config.tl).

use crate::meta::Program;
use crate::word::U256 as TlU256;
use alloy_primitives::{Address, B256, U256, keccak256};
use std::sync::OnceLock;
use tempo_precompiles::{
    VALIDATOR_CONFIG_ADDRESS,
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
    validator_config::{IValidatorConfig, ValidatorConfig, slots},
};

use super::{Cell, FORK, Harness, Res, Universe, call_ref, field, mslot, sload, tl_addr, tl_bool, tl_u64, w};
use crate::{from_tl, full::b256_to_tl};

/// Fresh genesis once this many validators were added.
pub const CAP: u64 = 10;
/// Actors (the zero address joins them): more than CAP, so adds keep
/// finding free addresses until the genesis resets.
pub const ACTORS: usize = 12;
/// Valid strings the generator mostly draws (the first VALID of STRINGS).
pub const VALID: usize = 5;

/// inboundAddress / outboundAddress strings the generator draws from: VALID
/// valid ones first, then refused ones (the empty string is the universe's
/// word 0, not listed here).
pub const STRINGS: [&str; 9] = [
    "10.0.0.1:8000",
    "10.0.0.1:9000",
    "[2001:db8::1]:30303",
    "127.0.0.1:0",
    "0.0.0.0:65535",
    "validator.tempo.xyz:8000",
    "10.0.0.4",
    "10.0.0.6:99999",
    "[2001:db8::1]",
];

/// A string's id: keccak256 of its bytes, 0 for the empty string.
pub fn str_id(s: &str) -> TlU256 {
    if s.is_empty() { TlU256::ZERO } else { b256_to_tl(keccak256(s.as_bytes())) }
}

fn str_of(id: TlU256) -> &'static str {
    if id == TlU256::ZERO {
        return "";
    }
    STRINGS.iter().copied().find(|s| str_id(s) == id).expect("a string id is the id of one of STRINGS")
}

/// Whether the reference refuses each of "" and STRINGS (in that order).
pub fn verdicts() -> &'static [bool] {
    static V: OnceLock<Vec<bool>> = OnceLock::new();
    V.get_or_init(|| {
        let good = "1.1.1.1:1";
        let owner = Address::repeat_byte(0xee);
        let run = |inbound: &str, outbound: &str| -> Res {
            let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
            StorageCtx::enter(&mut storage, || ValidatorConfig::new().initialize(owner)).expect("initialize");
            let (i, o) = (inbound.to_string(), outbound.to_string());
            call_ref(&mut storage, move || {
                ValidatorConfig::new().add_validator(
                    owner,
                    IValidatorConfig::addValidatorCall {
                        newValidatorAddress: Address::repeat_byte(0x01),
                        publicKey: B256::repeat_byte(0x01),
                        active: true,
                        inboundAddress: i,
                        outboundAddress: o,
                    },
                )
            })
        };
        assert_eq!(run(good, good), Ok(()), "the partner address is valid on both sides");
        std::iter::once("")
            .chain(STRINGS.iter().copied())
            .map(|s| {
                let a = run(s, good);
                let b = run(good, s);
                assert!(a.is_ok() || a.as_ref().err().map(String::as_str) == Some("NotHostPort"), "inbound {s}: {a:?}");
                assert!(b.is_ok() || b.as_ref().err().map(String::as_str) == Some("NotIpPort"), "outbound {s}: {b:?}");
                assert_eq!(a.is_err(), b.is_err(), "one verdict per string: {s}");
                a.is_err()
            })
            .collect()
    })
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> =
        (0..ACTORS).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
    addrs.push((Address::ZERO, "zero".into()));
    let mut words = vec![(TlU256::ZERO, "0".to_string())];
    for i in 1..4u8 {
        words.push((b256_to_tl(B256::repeat_byte(0xe0 + i)), format!("pk{i}")));
    }
    for (n, s) in STRINGS.iter().enumerate() {
        words.push((str_id(s), format!("str{n}")));
    }
    let mut ids: Vec<u64> = (0..CAP + 2).collect();
    ids.push(u64::MAX);
    Universe { addrs, words, ids }
}

pub struct Validators {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
}

fn genesis() -> HashMapStorageProvider {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    StorageCtx::enter(&mut storage, || ValidatorConfig::new().initialize(Address::repeat_byte(0x11)))
        .expect("initialize");
    storage
}

impl Validators {
    pub fn new(_seed: u64) -> Self {
        assert_eq!(
            [slots::OWNER, slots::VALIDATORS_ARRAY, slots::VALIDATORS, slots::NEXT_DKG_CEREMONY],
            [U256::ZERO, U256::from(1), U256::from(2), U256::from(3)],
            "ValidatorConfig's slots as validator_config.tl and pc_vc.tl lay them out"
        );
        verdicts();
        Validators { storage: genesis(), u: universe() }
    }
}

const A: Address = VALIDATOR_CONFIG_ADDRESS;

/// The record of a's base slot: keccak(pad(a) . 2).
fn base(a: Address) -> U256 {
    mslot(U256::from_be_slice(a.as_slice()), slots::VALIDATORS)
}

/// validators_array's element i: keccak(1) + i.
fn elem(i: U256) -> U256 {
    U256::from_be_bytes(keccak256(slots::VALIDATORS_ARRAY.to_be_bytes::<32>()).0).wrapping_add(i)
}

/// One of validator_config.tl's cells, from raw storage.
pub fn cell(vc: &ValidatorConfig, name: &str, k0: TlU256) -> TlU256 {
    let rec = |k: TlU256| {
        let a = tl_addr(k);
        let b = base(a);
        let (pk, group) = (sload(A, b), sload(A, b + U256::from(1)));
        let v = vc.validators(a).expect("validators");
        assert_eq!(B256::from(pk.to_be_bytes::<32>()), v.publicKey, "public_key at b + 0");
        assert_eq!(field(group, 0, 1), U256::from(v.active as u8), "active at byte 31 of b + 1");
        assert_eq!(field(group, 1, 8), U256::from(v.index), "index at bytes 23..30 of b + 1");
        assert_eq!(field(group, 9, 20), U256::from_be_slice(v.validatorAddress.as_slice()), "address at bytes 3..22");
        assert_eq!(field(group, 29, 3), U256::ZERO, "bytes 0..2 of b + 1");
        (pk, group, v)
    };
    match name {
        "owner" => w(sload(A, slots::OWNER)),
        "validator_count" => {
            let n = sload(A, slots::VALIDATORS_ARRAY);
            assert_eq!(n, U256::from(vc.validator_count().expect("validatorCount")), "the Vec length at 1");
            w(n)
        }
        "validators_array" => w(sload(A, elem(from_tl(k0)))),
        "v_pubkey" => w(rec(k0).0),
        "v_active" => w(field(rec(k0).1, 0, 1)),
        "v_index" => w(field(rec(k0).1, 1, 8)),
        "v_address" => w(field(rec(k0).1, 9, 20)),
        "v_inbound" => str_id(&rec(k0).2.inboundAddress),
        "v_outbound" => str_id(&rec(k0).2.outboundAddress),
        "next_dkg_ceremony" => w(sload(A, slots::NEXT_DKG_CEREMONY)),
        other => panic!("no reference reader for validator_config.tl state {other}"),
    }
}

impl Harness for Validators {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let vc = ValidatorConfig::new();
            cells.iter().map(|c| cell(&vc, &prog.states[c.0 as usize].name, c.1)).collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let v = verdicts();
        keys.iter()
            .map(|k| match prog.states[k.0 as usize].name.as_str() {
                "ip_port_invalid" => {
                    let n = if k.1 == TlU256::ZERO {
                        Some(0)
                    } else {
                        STRINGS.iter().position(|s| str_id(s) == k.1).map(|n| n + 1)
                    };
                    tl_bool(n.is_some_and(|n| v[n]))
                }
                "pre_t1" => tl_bool(!FORK.is_t1()),
                other => panic!("no reference source for validator_config.tl extern {other}"),
            })
            .collect()
    }

    /// `genesis`: a fresh genesis (the live driver asks it once
    /// validator_count reaches CAP, src-tl/oracle/gen_validator_config.tl).
    fn env(&mut self, kind: &str, _a: TlU256, _b: TlU256, _c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                self.storage = genesis();
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let name = name.to_string();
        let a = a.to_vec();
        call_ref(&mut self.storage, move || {
            let ad = |i: usize| tl_addr(a[i]);
            let b = |i: usize| B256::from(from_tl(a[i]).to_be_bytes::<32>());
            let on = |i: usize| !from_tl(a[i]).is_zero();
            let s = |i: usize| str_of(a[i]).to_string();
            let mut vc = ValidatorConfig::new();
            match name.as_str() {
                "initialize" => vc.initialize(ad(0)),
                "add_validator" => vc.add_validator(
                    ad(0),
                    IValidatorConfig::addValidatorCall {
                        newValidatorAddress: ad(1),
                        publicKey: b(2),
                        active: on(5),
                        inboundAddress: s(3),
                        outboundAddress: s(4),
                    },
                ),
                "update_validator" => vc.update_validator(
                    ad(0),
                    IValidatorConfig::updateValidatorCall {
                        newValidatorAddress: ad(1),
                        publicKey: b(2),
                        inboundAddress: s(3),
                        outboundAddress: s(4),
                    },
                ),
                "change_validator_status" => vc.change_validator_status(
                    ad(0),
                    IValidatorConfig::changeValidatorStatusCall { validator: ad(1), active: on(2) },
                ),
                "change_validator_status_by_index" => vc.change_validator_status_by_index(
                    ad(0),
                    IValidatorConfig::changeValidatorStatusByIndexCall { index: tl_u64(a[1]), active: on(2) },
                ),
                "change_owner" => vc.change_owner(ad(0), IValidatorConfig::changeOwnerCall { newOwner: ad(1) }),
                "set_next_full_dkg_ceremony" => vc.set_next_full_dkg_ceremony(
                    ad(0),
                    IValidatorConfig::setNextFullDkgCeremonyCall { epoch: tl_u64(a[1]) },
                ),
                other => panic!("no reference entry point for validator_config.tl op {other}"),
            }
        })
    }
}
