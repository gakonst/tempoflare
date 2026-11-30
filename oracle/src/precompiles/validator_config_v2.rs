//! validator_config_v2.tl against ValidatorConfigV2
//! (crates/precompiles/src/validator_config_v2/mod.rs), with ValidatorConfig
//! (V1) in the same storage as the source migration reads.
//!
//! Words (the bytes32 domain, in this order; the generator relies on it):
//! - 0;
//! - public keys: GOOD Ed25519 keys (the shim holds their private keys and
//!   signs each add and rotate message validly), then BADSIG (signed by
//!   another key), BADFMT (a 63-byte signature) and NOTPOINT (bytes that do
//!   not decode as a point, signed in a well-formed 64 bytes);
//! - ingresses, one per ENDPOINTS entry: ingress_key of the string (the
//!   reference's keccak of the parsed socket address) where it parses as one,
//!   else keccak256("ingress\n" ++ string);
//! - egresses, one per EGRESS string: keccak256("egress\n" ++ string).
//! The call maps each word back to its string. An ENDPOINTS entry pairs its
//! ingress with an egress string, and endpoint_error[ingress] is the
//! reference's verdict on that pair; the generator sends that entry's
//! egress where it is invalid (entries IN_BAD_EGRESS) and a valid one
//! otherwise, so the verdict holds for every call it draws.
//!
//! Verdicts are the reference's own (validate_endpoints and
//! verify_validator_signature are private): addValidator on a scratch
//! genesis with a passing partner, one side at a time, as validator_config.rs
//! does for V1.
//!
//! Cells, through the public getters where there is one:
//! v_pubkey/v_ingress/v_egress/v_fee/v_deactivated from validatorByIndex
//! (v_ingress as ingress_key of the string, v_egress as its word, v_fee as
//! the address's word); v_active_idx from getActiveValidators' order (the
//! active_indices vector); v_live is 1 for an index below validatorCount
//! whose deactivatedAtHeight is 0; addr_index and pubkey_index from
//! validatorByAddress / validatorByPublicKey (index + 1, 0 when not found);
//! addr_active is that record being active; ingress_holder[k] is index + 1
//! of the active record whose ingress key is k, checked against the raw
//! active_ingress_ips[k] (a disagreement reads MISMATCH); cfg[V1_COUNT] and
//! cfg[SKIPPED] are config's packed v1_validator_count and
//! migration_skipped_count (raw slot), cfg[NEXT_EPOCH] the getter. Fields the
//! program leaves out read 0: a rotation snapshot's public key, ingress,
//! egress and fee recipient, and a migrated record's egress until
//! set_ip_addresses or rotate_validator writes one (the shim notes which
//! indices those are as their calls succeed).
//!
//! Externs: env[0] is the block number (ENV block); V1's from its getters
//! (v1_record's codes from V1's record as migrate_validator reads it).
//!
//! WITNESS: validator is record idx's validatorAddress; moved is the index
//! of the record holding the last active slot; migrate_validator's
//! validator, public key and ingress are V1 record idx's address, key and
//! ingress key.
//!
//! ENV genesis (a = V1 records, b = seed): a fresh V2 (uninitialized, owner
//! zero) over a V1 initialized by actor0 with a records drawn from b
//! (addresses among the actors, keys mostly GOOD, now and then NOTPOINT or
//! an earlier record's, ingresses the valid ENDPOINTS, now and then an
//! earlier record's, a quarter inactive; one in ten has its ingress, one in
//! twelve its outbound address, rewritten in raw storage to what V1's checks
//! no longer let in but older state holds: the hostname, an IP without a
//! port) and its next DKG epoch; the driver then initializes V2 directly or migrates. ENV block a:
//! the block number (never 0: the program reads activeness from v_live).
//!
//! The draw is the tl0 live driver's (src-tl/oracle/gen_validator_config_v2.tl).

use crate::meta::Program;
use crate::word::U256 as TlU256;
use alloy_primitives::{Address, B256, Bytes, Keccak256, U256, keccak256};
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{
    Signer,
    ed25519::{PrivateKey, PublicKey},
};
use std::collections::HashSet;
use std::sync::OnceLock;
use tempo_precompiles::{
    VALIDATOR_CONFIG_ADDRESS, VALIDATOR_CONFIG_V2_ADDRESS,
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
    validator_config::{IValidatorConfig, ValidatorConfig, slots as v1_slots},
    validator_config_v2::{IValidatorConfigV2, VALIDATOR_NS_ADD, VALIDATOR_NS_ROTATE, ValidatorConfigV2, slots},
};

use super::{Cell, FORK, Harness, Res, Universe, call_ref, field, mslot, sload, sstore, tl_addr, tl_bool, tl_u64, u};
use crate::{addr_to_tl, from_tl, full::b256_to_tl};

pub const ACTORS: usize = 8;
/// The driver asks a fresh genesis once validatorCount reaches CAP.
pub const CAP: u64 = 8;
pub const GOOD: usize = 10;
/// Word indices.
pub const W_PK: usize = 1;
pub const W_BADSIG: usize = W_PK + GOOD;
pub const W_BADFMT: usize = W_BADSIG + 1;
pub const W_NOTPOINT: usize = W_BADFMT + 1;
pub const W_ING: usize = W_NOTPOINT + 1;
pub const W_EGR: usize = W_ING + 13;
/// Read where the raw active_ingress_ips disagrees with the active records.
pub const MISMATCH: u64 = 0xbad;

/// (ingress, paired egress).
pub fn endpoints() -> &'static [(String, &'static str)] {
    static E: OnceLock<Vec<(String, &'static str)>> = OnceLock::new();
    E.get_or_init(|| {
        let mut e: Vec<(String, &'static str)> = vec![
            ("10.0.0.1:8000".into(), "10.0.0.1"),
            ("10.0.0.2:8000".into(), "10.0.0.2"),
            ("10.0.0.3:8000".into(), "10.0.0.1"),
            ("10.0.0.4:8000".into(), "10.0.0.2"),
            ("10.0.0.5:8000".into(), "10.0.0.1"),
            ("[2001:db8::1]:30303".into(), "2001:db8::2"),
            ("10.0.0.6:8001".into(), "10.0.0.2"),
            // valid ingress, invalid egress: NotIp, InvalidIp (IPv4-mapped)
            ("10.0.1.1:8000".into(), "10.0.1.1:9000"),
            ("10.0.1.2:8000".into(), "::ffff:10.0.1.2"),
            // invalid ingress: no port, a hostname (NotIpPort), IPv4-mapped,
            // past 255 bytes (InvalidIp)
            ("10.0.0.9".into(), "10.0.0.1"),
            ("validator.tempo.xyz:8000".into(), "10.0.0.1"),
            ("[::ffff:10.0.0.7]:8000".into(), "10.0.0.1"),
        ];
        e.push(("1".repeat(256), "10.0.0.1"));
        assert_eq!(W_ING + e.len(), W_EGR);
        e
    })
}

/// Egress strings: valid, then the two invalid ones ENDPOINTS pairs.
pub const EGRESS: [&str; 5] = ["10.0.0.1", "10.0.0.2", "2001:db8::2", "10.0.1.1:9000", "::ffff:10.0.1.2"];
/// The hostname ingress (V1 accepts it; migration answers NotIpPort).
pub const HOSTNAME: usize = 10;

/// The reference's ingress_key (mod.rs), or None where the string is not a
/// socket address.
pub fn ingress_key(s: &str) -> Option<B256> {
    let sa = s.parse::<std::net::SocketAddr>().ok()?;
    let mut h = Keccak256::new();
    match sa {
        std::net::SocketAddr::V4(v4) => {
            h.update(v4.ip().octets());
            h.update(v4.port().to_be_bytes());
        }
        std::net::SocketAddr::V6(v6) => {
            h.update(v6.ip().octets());
            h.update(v6.scope_id().to_be_bytes());
            h.update(v6.port().to_be_bytes());
        }
    }
    Some(h.finalize())
}

pub fn ingress_word(s: &str) -> TlU256 {
    match ingress_key(s) {
        Some(k) => b256_to_tl(k),
        None => b256_to_tl(keccak256(format!("ingress\n{s}"))),
    }
}

pub fn egress_word(s: &str) -> TlU256 {
    b256_to_tl(keccak256(format!("egress\n{s}")))
}

fn key(i: u64) -> PrivateKey {
    PrivateKey::from_seed(i)
}

fn pk_bytes(k: &PrivateKey) -> B256 {
    B256::from_slice(&k.public_key().encode())
}

/// Bytes that do not decode as an Ed25519 public key.
fn notpoint() -> B256 {
    static N: OnceLock<B256> = OnceLock::new();
    *N.get_or_init(|| {
        (1u8..=255)
            .map(|i| {
                let mut b = [i; 32];
                b[31] = 0x7f;
                B256::from(b)
            })
            .find(|b| PublicKey::decode(commonware_codec::Copying(b.as_slice())).is_err())
            .expect("a non-point")
    })
}

/// The public keys, by word index (W_PK..=W_NOTPOINT).
pub fn pubkeys() -> &'static [B256] {
    static P: OnceLock<Vec<B256>> = OnceLock::new();
    P.get_or_init(|| {
        let mut v: Vec<B256> = (0..GOOD as u64).map(|i| pk_bytes(&key(100 + i))).collect();
        v.push(pk_bytes(&key(200)));
        v.push(pk_bytes(&key(202)));
        v.push(notpoint());
        v
    })
}

/// The signature the shim sends for public key pk over msg.
fn signature(pk: B256, ns: &[u8], msg: &[u8]) -> Bytes {
    let n = pubkeys().iter().position(|p| *p == pk);
    let (signer, cut) = match n {
        Some(i) if i < GOOD => (key(100 + i as u64), false),
        Some(i) if i == GOOD => (key(201), false),
        Some(i) if i == GOOD + 1 => (key(202), true),
        _ => (key(203), false),
    };
    let mut s = signer.sign(ns, msg).encode().to_vec();
    if cut {
        s.pop();
    }
    Bytes::from(s)
}

/// The signed message (mod.rs verify_validator_signature).
fn message(validator: Address, ingress: &str, egress: &str, fee: Option<Address>) -> Vec<u8> {
    let mut h = Keccak256::new();
    h.update(1u64.to_be_bytes());
    h.update(VALIDATOR_CONFIG_V2_ADDRESS.as_slice());
    h.update(validator.as_slice());
    h.update([ingress.len() as u8]);
    h.update(ingress.as_bytes());
    h.update([egress.len() as u8]);
    h.update(egress.as_bytes());
    if let Some(f) = fee {
        h.update(f.as_slice());
    }
    h.finalize().to_vec()
}

fn actor(i: usize) -> Address {
    Address::repeat_byte(0x11 * (i as u8 + 1))
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> = (0..ACTORS).map(|i| (actor(i), format!("actor{i}"))).collect();
    addrs.push((Address::ZERO, "zero".into()));
    let mut words = vec![(TlU256::ZERO, "0".to_string())];
    for (i, p) in pubkeys().iter().enumerate() {
        let n = match i {
            i if i < GOOD => format!("pk{}", i + 1),
            i if i == GOOD => "pk_badsig".into(),
            i if i == GOOD + 1 => "pk_badfmt".into(),
            _ => "pk_notpoint".into(),
        };
        words.push((b256_to_tl(*p), n));
    }
    for (i, (s, _)) in endpoints().iter().enumerate() {
        words.push((ingress_word(s), format!("in{i}")));
    }
    for (i, s) in EGRESS.iter().enumerate() {
        words.push((egress_word(s), format!("eg{i}")));
    }
    let mut ids: Vec<u64> = (0..CAP + 3).collect();
    ids.push(u64::MAX);
    Universe { addrs, words, ids }
}

fn ingress_of(w: TlU256) -> String {
    endpoints().iter().find(|(s, _)| ingress_word(s) == w).map(|e| e.0.clone()).expect("an ingress word")
}

fn egress_of(w: TlU256) -> String {
    EGRESS.iter().find(|s| egress_word(s) == w).map(|s| s.to_string()).expect("an egress word")
}

fn b32(w: TlU256) -> B256 {
    B256::from(from_tl(w).to_be_bytes::<32>())
}

/// splitmix64, for genesis draws.
fn mix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

/// A fresh V2 over a V1 with n records drawn from seed.
fn genesis(n: u64, seed: u64, block: u64) -> HashMapStorageProvider {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_block_number(block);
    let owner = actor(0);
    StorageCtx::enter(&mut storage, || {
        let mut v1 = ValidatorConfig::new();
        v1.initialize(owner).expect("v1 initialize");
        let mut r = seed;
        v1.set_next_full_dkg_ceremony(
            owner,
            IValidatorConfig::setNextFullDkgCeremonyCall { epoch: mix(&mut r) % 1000 },
        )
        .expect("v1 dkg");
        let mut order: Vec<usize> = (0..ACTORS).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, (mix(&mut r) % (i as u64 + 1)) as usize);
        }
        let mut keys: Vec<B256> = vec![];
        let mut ins: Vec<String> = vec![];
        for i in 0..n as usize {
            let x = mix(&mut r);
            let pk = if x % 8 == 0 {
                notpoint()
            } else if x % 8 == 1 && !keys.is_empty() {
                keys[(x >> 8) as usize % keys.len()]
            } else {
                pubkeys()[(i + (seed as usize % GOOD)) % GOOD]
            };
            let y = mix(&mut r);
            let inbound = if y % 6 == 1 && !ins.is_empty() {
                ins[(y >> 8) as usize % ins.len()].clone()
            } else {
                endpoints()[(i + (seed as usize >> 8)) % 7].0.clone()
            };
            let active = mix(&mut r) % 4 != 0;
            let outbound = format!("10.9.0.{}:9000", i + 1);
            let a = actor(order[i]);
            let res = call_v1(&mut v1, owner, a, pk, inbound.clone(), outbound.clone(), active);
            if res.is_ok() {
                keys.push(pk);
                ins.push(inbound.clone());
                // Records V1's own checks no longer let in, as older state
                // holds them: a hostname ingress (migration answers
                // NotIpPort), an outbound address without a port (skipped).
                if y % 10 == 0 {
                    v1_restring(a, &inbound, &endpoints()[HOSTNAME].0);
                }
                if mix(&mut r) % 12 == 0 {
                    v1_restring(a, &outbound, &format!("10.9.0.{}", i + 1));
                }
            }
        }
    });
    storage.events.clear();
    storage
}

/// A short string as the reference stores it (Solidity's layout: the
/// bytes, then twice the length in the low byte).
fn short_str(s: &str) -> U256 {
    assert!(s.len() < 32, "a short string");
    let mut b = [0u8; 32];
    b[..s.len()].copy_from_slice(s.as_bytes());
    b[31] = (s.len() * 2) as u8;
    U256::from_be_bytes(b)
}

/// Rewrite one string field (holding old) of V1's record of a in raw
/// storage, checked through V1's getter.
fn v1_restring(a: Address, old: &str, new: &str) {
    let base = mslot(U256::from_be_slice(a.as_slice()), v1_slots::VALIDATORS);
    let at = (0..8u64)
        .map(|k| base + U256::from(k))
        .find(|s| sload(VALIDATOR_CONFIG_ADDRESS, *s) == short_str(old))
        .expect("the string's slot");
    sstore(VALIDATOR_CONFIG_ADDRESS, at, short_str(new));
    let v = ValidatorConfig::new().validators(a).expect("v1 validators");
    assert!(v.inboundAddress == new || v.outboundAddress == new, "the rewritten string reads back");
}

fn call_v1(
    v1: &mut ValidatorConfig,
    owner: Address,
    a: Address,
    pk: B256,
    inbound: String,
    outbound: String,
    active: bool,
) -> Result<(), tempo_precompiles::error::TempoPrecompileError> {
    let cp = StorageCtx.checkpoint();
    let r = v1.add_validator(
        owner,
        IValidatorConfig::addValidatorCall {
            newValidatorAddress: a,
            publicKey: pk,
            active,
            inboundAddress: inbound,
            outboundAddress: outbound,
        },
    );
    if r.is_ok() {
        cp.commit();
    }
    r
}

/// A scratch genesis with V2 initialized by actor0, and addValidator there.
fn scratch_add(pk: B256, ingress: &str, egress: &str) -> Res {
    let mut s = genesis(0, 0, 1);
    StorageCtx::enter(&mut s, || ValidatorConfigV2::new().initialize(actor(0))).expect("initialize");
    let (i, e) = (ingress.to_string(), egress.to_string());
    let v = actor(1);
    let fee = actor(2);
    let sig = signature(pk, VALIDATOR_NS_ADD, &message(v, &i, &e, Some(fee)));
    call_ref(&mut s, move || {
        ValidatorConfigV2::new()
            .add_validator(
                actor(0),
                IValidatorConfigV2::addValidatorCall {
                    validatorAddress: v,
                    publicKey: pk,
                    ingress: i,
                    egress: e,
                    feeRecipient: fee,
                    signature: sig,
                },
            )
            .map(|_| ())
    })
}

fn err(r: &Res) -> &str {
    r.as_ref().err().map(String::as_str).unwrap_or("")
}

/// endpoint_error per ENDPOINTS entry, by the reference.
pub fn endpoint_verdicts() -> &'static [u64] {
    static V: OnceLock<Vec<u64>> = OnceLock::new();
    V.get_or_init(|| {
        let pk = pubkeys()[0];
        let (gi, ge) = ("1.1.1.1:1", "1.1.1.1");
        assert_eq!(scratch_add(pk, gi, ge), Ok(()), "the partner endpoints and key pass");
        endpoints()
            .iter()
            .map(|(i, e)| {
                let a = scratch_add(pk, i, ge);
                let code = match err(&a) {
                    "" => {
                        let b = scratch_add(pk, gi, e);
                        match err(&b) {
                            "" => 0,
                            "InvalidIp" => 3,
                            "NotIp" => 4,
                            x => panic!("egress {e}: {x}"),
                        }
                    }
                    "InvalidIp" => 1,
                    "NotIpPort" => 2,
                    x => panic!("ingress {i}: {x}"),
                };
                code
            })
            .collect()
    })
}

/// signature_error per public key (W_PK..), by the reference.
pub fn signature_verdicts() -> &'static [u64] {
    static V: OnceLock<Vec<u64>> = OnceLock::new();
    V.get_or_init(|| {
        pubkeys()
            .iter()
            .map(|pk| match err(&scratch_add(*pk, "1.1.1.1:1", "1.1.1.1")) {
                "" => 0,
                "InvalidSignatureFormat" => 1,
                "InvalidPublicKey" => 2,
                "InvalidSignature" => 3,
                x => panic!("signature: {x}"),
            })
            .collect()
    })
}

pub struct V2 {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub block: u64,
    /// Indices of rotation snapshots and of migrated records.
    pub snapshots: HashSet<u64>,
    pub migrated: HashSet<u64>,
}

impl V2 {
    pub fn new(seed: u64) -> Self {
        endpoint_verdicts();
        signature_verdicts();
        let block = 1 + seed % 1000;
        V2 { storage: genesis(0, seed, block), u: universe(), block, snapshots: HashSet::new(), migrated: HashSet::new() }
    }
}

const V2A: Address = VALIDATOR_CONFIG_V2_ADDRESS;

fn config_word() -> U256 {
    sload(V2A, slots::CONFIG)
}

struct View {
    count: u64,
    recs: Vec<IValidatorConfigV2::Validator>,
    active: Vec<u64>,
}

fn view(vc: &ValidatorConfigV2) -> View {
    let count = vc.validator_count().expect("validatorCount");
    let recs = (0..count).map(|i| vc.validator_by_index(i).expect("validatorByIndex")).collect();
    let active = vc.get_active_validators().expect("getActiveValidators").iter().map(|v| v.index).collect();
    View { count, recs, active }
}

impl V2 {
    fn cell(&self, vw: &View, vc: &ValidatorConfigV2, name: &str, k0: TlU256) -> TlU256 {
        let idx = || {
            let i = from_tl(k0);
            (i < U256::from(vw.count)).then(|| i.to::<u64>())
        };
        let rec = || idx().map(|i| &vw.recs[i as usize]);
        let snap = || idx().is_some_and(|i| self.snapshots.contains(&i));
        let cfg = config_word();
        match name {
            "owner" => addr_to_tl(vc.owner().expect("owner")),
            "is_init" => tl_bool(vc.is_initialized().expect("isInitialized")),
            "validator_count" => u(vw.count),
            "active_count" => u(vw.active.len() as u64),
            "v_pubkey" => rec().filter(|_| !snap()).map(|r| b256_to_tl(r.publicKey)).unwrap_or(TlU256::ZERO),
            "v_ingress" => rec()
                .filter(|_| !snap())
                .map(|r| ingress_key(&r.ingress).map(b256_to_tl).unwrap_or(TlU256::from_u64(MISMATCH)))
                .unwrap_or(TlU256::ZERO),
            "v_egress" => rec()
                .filter(|_| !snap() && !idx().is_some_and(|i| self.migrated.contains(&i)))
                .map(|r| egress_word(&r.egress))
                .unwrap_or(TlU256::ZERO),
            "v_fee" => rec().filter(|_| !snap()).map(|r| addr_to_tl(r.feeRecipient)).unwrap_or(TlU256::ZERO),
            "v_active_idx" => idx()
                .and_then(|i| vw.active.iter().position(|a| *a == i))
                .map(|p| u(p as u64 + 1))
                .unwrap_or(TlU256::ZERO),
            "v_deactivated" => rec().map(|r| u(r.deactivatedAtHeight)).unwrap_or(TlU256::ZERO),
            "v_live" => tl_bool(rec().is_some_and(|r| r.deactivatedAtHeight == 0)),
            "addr_index" => {
                vc.validator_by_address(tl_addr(k0)).map(|v| u(v.index + 1)).unwrap_or(TlU256::ZERO)
            }
            "addr_active" => tl_bool(
                vc.validator_by_address(tl_addr(k0)).is_ok_and(|v| vw.recs[v.index as usize].deactivatedAtHeight == 0),
            ),
            "pubkey_index" => vc.validator_by_public_key(b32(k0)).map(|v| u(v.index + 1)).unwrap_or(TlU256::ZERO),
            "ingress_holder" => {
                let k = b32(k0);
                let holder = vw
                    .active
                    .iter()
                    .find(|i| ingress_key(&vw.recs[**i as usize].ingress) == Some(k))
                    .map(|i| i + 1)
                    .unwrap_or(0);
                let raw = !sload(V2A, mslot(from_tl(k0), slots::ACTIVE_INGRESS_IPS)).is_zero();
                if raw != (holder != 0) { u(MISMATCH) } else { u(holder) }
            }
            "cfg" => match from_tl(k0) {
                x if x == U256::from(0) => crate::to_tl(field(cfg, 30, 1)),
                x if x == U256::from(2) => {
                    u(vc.get_next_network_identity_rotation_epoch().expect("nextNetworkIdentityRotationEpoch"))
                }
                x if x == U256::from(3) => crate::to_tl(field(cfg, 29, 1)),
                _ => TlU256::ZERO,
            },
            other => panic!("no reference reader for validator_config_v2.tl state {other}"),
        }
    }
}

/// V1 record i (below its count), as migrate_validator reads it.
fn v1_rec(v1: &ValidatorConfig, i: u64) -> Option<(Address, IValidatorConfig::Validator)> {
    if i >= v1.validator_count().expect("v1 validatorCount") {
        return None;
    }
    let a = v1.validators_array(i).expect("v1 validatorsArray");
    Some((a, v1.validators(a).expect("v1 validators")))
}

impl Harness for V2 {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        let mut storage = std::mem::replace(&mut self.storage, HashMapStorageProvider::new(1));
        let out = StorageCtx::enter(&mut storage, || {
            let vc = ValidatorConfigV2::new();
            let vw = view(&vc);
            cells.iter().map(|c| self.cell(&vw, &vc, &prog.states[c.0 as usize].name, c.1)).collect()
        });
        self.storage = storage;
        out
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let two: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &two, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], _opw: &[TlU256]) -> Vec<TlU256> {
        let block = self.block;
        let ev = endpoint_verdicts();
        let sv = signature_verdicts();
        StorageCtx::enter(&mut self.storage, || {
            let v1 = ValidatorConfig::new();
            let n1 = v1.validator_count().expect("v1 validatorCount");
            let recs: Vec<(Address, IValidatorConfig::Validator)> = (0..n1).filter_map(|i| v1_rec(&v1, i)).collect();
            let v1_owner = v1.owner().expect("v1 owner");
            keys.iter()
                .map(|k| {
                    let i = from_tl(k.1);
                    let rec = (i < U256::from(recs.len())).then(|| &recs[i.to::<usize>()]);
                    match prog.states[k.0 as usize].name.as_str() {
                        "env" => u(if i.is_zero() { block } else { 0 }),
                        "endpoint_error" => u(endpoints()
                            .iter()
                            .position(|(s, _)| ingress_word(s) == k.1)
                            .map(|n| ev[n])
                            .unwrap_or(0)),
                        "signature_error" => {
                            u(pubkeys().iter().position(|p| b256_to_tl(*p) == k.1).map(|n| sv[n]).unwrap_or(0))
                        }
                        "v1_config" => match i {
                            x if x.is_zero() => u(n1 as u8 as u64),
                            x if x == U256::from(1) => u(v1.get_next_full_dkg_ceremony().expect("v1 dkg")),
                            _ => TlU256::ZERO,
                        },
                        "v1_is_owner" => tl_bool(v1_owner == tl_addr(k.1)),
                        "v1_at" => tl_bool(rec.is_some_and(|r| r.0 == tl_addr(k.2))),
                        "v1_ingress_is" => tl_bool(
                            rec.is_some_and(|r| ingress_key(&r.1.inboundAddress).map(b256_to_tl) == Some(k.2)),
                        ),
                        "v1_record" => u(match rec {
                            Some((_, r)) if b256_to_tl(r.publicKey) == k.2 => {
                                let decodes = PublicKey::decode(commonware_codec::Copying(r.publicKey.as_slice())).is_ok();
                                if !decodes || r.outboundAddress.parse::<std::net::SocketAddr>().is_err() {
                                    1
                                } else if ingress_key(&r.inboundAddress).is_none() {
                                    2
                                } else if r.active {
                                    3
                                } else {
                                    4
                                }
                            }
                            _ => 0,
                        }),
                        other => panic!("no reference source for validator_config_v2.tl extern {other}"),
                    }
                })
                .collect()
        })
    }

    fn witness(&mut self, _prog: &Program, op: &str, args: &mut [TlU256]) {
        StorageCtx::enter(&mut self.storage, || {
            let vc = ValidatorConfigV2::new();
            let vw = view(&vc);
            let addr_of = |w: TlU256| {
                let i = from_tl(w);
                if i < U256::from(vw.count) { addr_to_tl(vw.recs[i.to::<usize>()].validatorAddress) } else { TlU256::ZERO }
            };
            match op {
                "deactivate_validator" => {
                    args[2] = addr_of(args[1]);
                    args[3] = vw.active.last().map(|i| u(*i)).unwrap_or(TlU256::ZERO);
                }
                "rotate_validator" => args[5] = addr_of(args[1]),
                "set_fee_recipient" | "transfer_validator_ownership" => args[3] = addr_of(args[1]),
                "set_ip_addresses" => args[4] = addr_of(args[1]),
                "migrate_validator" => {
                    let v1 = ValidatorConfig::new();
                    let i = from_tl(args[1]);
                    let rec = (i <= U256::from(u64::MAX)).then(|| v1_rec(&v1, i.to::<u64>())).flatten();
                    args[2] = rec.as_ref().map(|r| addr_to_tl(r.0)).unwrap_or(TlU256::ZERO);
                    args[3] = rec.as_ref().map(|r| b256_to_tl(r.1.publicKey)).unwrap_or(TlU256::ZERO);
                    args[4] = rec
                        .as_ref()
                        .and_then(|r| ingress_key(&r.1.inboundAddress))
                        .map(b256_to_tl)
                        .unwrap_or(TlU256::ZERO);
                }
                _ => {}
            }
        })
    }

    /// genesis (a = V1 records, b = seed) and block (a = the block number).
    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, _c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                let n = from_tl(a);
                if n > U256::from(ACTORS) {
                    return Err("at most ACTORS V1 records".into());
                }
                self.storage = genesis(n.to::<u64>(), from_tl(b).to::<u64>(), self.block);
                self.snapshots.clear();
                self.migrated.clear();
                Ok(())
            }
            "block" => {
                let v = from_tl(a);
                if v.is_zero() || v > U256::from(u64::MAX) {
                    return Err("block is a nonzero u64".into());
                }
                self.block = v.to::<u64>();
                self.storage.set_block_number(self.block);
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, args: &[TlU256]) -> Res {
        let mut a = [TlU256::ZERO; 8];
        a[..args.len()].copy_from_slice(args);
        let ad = move |i: usize| tl_addr(a[i]);
        let before = StorageCtx::enter(&mut self.storage, || ValidatorConfigV2::new().validator_count().expect("count"));
        // The record's address, for the rotate message.
        let rec_addr = |s: &mut HashMapStorageProvider, idx: u64| {
            StorageCtx::enter(s, || {
                ValidatorConfigV2::new().validator_by_index(idx).map(|v| v.validatorAddress).unwrap_or(Address::ZERO)
            })
        };
        let r = match name {
            "initialize" => call_ref(&mut self.storage, move || ValidatorConfigV2::new().initialize(ad(0))),
            "add_validator" => {
                let (pk, i, e, fee) = (b32(a[2]), ingress_of(a[3]), egress_of(a[4]), ad(5));
                let sig = signature(pk, VALIDATOR_NS_ADD, &message(ad(1), &i, &e, Some(fee)));
                call_ref(&mut self.storage, move || {
                    ValidatorConfigV2::new()
                        .add_validator(
                            ad(0),
                            IValidatorConfigV2::addValidatorCall {
                                validatorAddress: ad(1),
                                publicKey: pk,
                                ingress: i,
                                egress: e,
                                feeRecipient: fee,
                                signature: sig,
                            },
                        )
                        .map(|_| ())
                })
            }
            "transfer_ownership" => call_ref(&mut self.storage, move || {
                ValidatorConfigV2::new()
                    .transfer_ownership(ad(0), IValidatorConfigV2::transferOwnershipCall { newOwner: ad(1) })
            }),
            "set_network_identity_rotation_epoch" => call_ref(&mut self.storage, move || {
                ValidatorConfigV2::new().set_network_identity_rotation_epoch(
                    ad(0),
                    IValidatorConfigV2::setNetworkIdentityRotationEpochCall { epoch: tl_u64(a[1]) },
                )
            }),
            "deactivate_validator" => call_ref(&mut self.storage, move || {
                ValidatorConfigV2::new()
                    .deactivate_validator(ad(0), IValidatorConfigV2::deactivateValidatorCall { idx: tl_u64(a[1]) })
            }),
            "rotate_validator" => {
                let idx = tl_u64(a[1]);
                let (pk, i, e) = (b32(a[2]), ingress_of(a[3]), egress_of(a[4]));
                let v = rec_addr(&mut self.storage, idx);
                let sig = signature(pk, VALIDATOR_NS_ROTATE, &message(v, &i, &e, None));
                call_ref(&mut self.storage, move || {
                    ValidatorConfigV2::new().rotate_validator(
                        ad(0),
                        IValidatorConfigV2::rotateValidatorCall { idx, publicKey: pk, ingress: i, egress: e, signature: sig },
                    )
                })
            }
            "set_fee_recipient" => {
                let fee = tl_addr(a[2]);
                call_ref(&mut self.storage, move || {
                    ValidatorConfigV2::new().set_fee_recipient(
                        ad(0),
                        IValidatorConfigV2::setFeeRecipientCall { idx: tl_u64(a[1]), feeRecipient: fee },
                    )
                })
            }
            "set_ip_addresses" => {
                let (i, e) = (ingress_of(a[2]), egress_of(a[3]));
                call_ref(&mut self.storage, move || {
                    ValidatorConfigV2::new().set_ip_addresses(
                        ad(0),
                        IValidatorConfigV2::setIpAddressesCall { idx: tl_u64(a[1]), ingress: i, egress: e },
                    )
                })
            }
            "transfer_validator_ownership" => call_ref(&mut self.storage, move || {
                ValidatorConfigV2::new().transfer_validator_ownership(
                    ad(0),
                    IValidatorConfigV2::transferValidatorOwnershipCall { idx: tl_u64(a[1]), newAddress: ad(2) },
                )
            }),
            "migrate_validator" => call_ref(&mut self.storage, move || {
                ValidatorConfigV2::new()
                    .migrate_validator(ad(0), IValidatorConfigV2::migrateValidatorCall { idx: tl_u64(a[1]) })
            }),
            "initialize_if_migrated" => {
                call_ref(&mut self.storage, move || ValidatorConfigV2::new().initialize_if_migrated(ad(0)))
            }
            other => panic!("no reference entry point for validator_config_v2.tl op {other}"),
        };
        let after = StorageCtx::enter(&mut self.storage, || ValidatorConfigV2::new().validator_count().expect("count"));
        // set_ip_addresses and rotate_validator write the egress in place:
        // a migrated record's egress is the program's from then on.
        if r.is_ok() && matches!(name, "set_ip_addresses" | "rotate_validator") {
            self.migrated.remove(&tl_u64(a[1]));
        }
        if r.is_ok() && after > before {
            match name {
                "rotate_validator" => {
                    self.snapshots.insert(before);
                }
                "migrate_validator" => {
                    self.migrated.insert(before);
                }
                _ => {}
            }
        }
        r
    }
}
