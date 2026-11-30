//! signature_verifier.tl against SignatureVerifier (TIP-1020,
//! crates/precompiles/src/signature_verifier/{mod,dispatch}.rs at the pinned
//! rev), through its ABI dispatch (Precompile::call with msg.sender).
//!
//! - The ops are views: recover's address and the bools of verify,
//!   verify_keychain and verify_keychain_admin are kept here as the ghost
//!   cells signer and verdict, updated by every call that returns; a revert
//!   (its SignatureVerifierError's name) leaves them.
//! - key_sig_type, key_expiry and key_revoked are AccountKeychain's raw
//!   AuthorizedKey rows (account_keychain::row_slot); retired[a] is
//!   is_retired_root(a), a nonzero configuration commitment.
//! - Signatures are u64 ids into SIGS, byte strings made here: keychain V2
//!   signatures of every (actor, key) over H1 (the key the actor's own root
//!   or keyA, keyB, keyP), V1 ones, primitive secp256k1 and P256 signatures,
//!   and malformed bytes (empty, wrong lengths, unknown type, a truncated
//!   keychain, r = s = 0, a P256 signature off the curve), and last a
//!   keychain V2 whose inner signature is a configurable account. The externs are
//!   what the reference's parsers and recovery make of them: prim_* through
//!   PrimitiveSignature::from_bytes and recover_signer, the rest through
//!   TempoSignature::from_bytes, its keychain parts and the inner
//!   signature's recovery on KeychainSignature::signing_hash(hash, user).
//! - The universe: four actors (secp256k1 keys, so their roots sign), the
//!   zero address, keyA and keyB (secp256k1) and keyP (P256); bytes32 words
//!   0, H1 (what the universe's signatures sign), H2 and H3; u64 ids the
//!   signature ids.
//! - ENV kinds: genesis (fresh storage), key (a = account, b = key, c = the
//!   raw AuthorizedKey word: type at byte 0, expiry at 1..9, enforce_limits
//!   at 9, is_revoked at 10, is_admin at 11), retire (a = an address: a
//!   nonzero configuration commitment, through set_config_commitment).
//!   TIME sets the block timestamp.
//!
//! The draw is the tl0 live driver's (src-tl/oracle/gen_signature_verifier.tl).

use alloy_primitives::{Address, B256, U256, keccak256};
use std::collections::HashMap;
use alloy_sol_types::{SolCall, SolInterface};
use k256::ecdsa::SigningKey;
use tempo_contracts::precompiles::{ISignatureVerifier, SignatureVerifierError};
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, Precompile,
    account_keychain::AccountKeychain,
    signature_verifier::SignatureVerifier,
    storage::{ConfigCommitmentWriteGas, StorageCtx, hashmap::HashMapStorageProvider},
};
use tempo_primitives::transaction::configurable_account::{
    ConfigurableAccountConfig, ConfigurableAccountOwner, ConfigurableAccountSignature, configurable_account_digest,
};
use tempo_primitives::transaction::tt_signature::{
    AccountSignature, KeychainSignature, PrimitiveSignature, SIGNATURE_TYPE_KEYCHAIN_V2, SIGNATURE_TYPE_P256,
    SIGNATURE_TYPE_WEBAUTHN, TempoSignature, derive_p256_address, normalize_p256_s,
};

use super::account_keychain::row_slot;
use super::{Cell, FORK, Harness, Res, Universe, field, sload, sstore, tl_addr, tl_bool, tl_u64, u, w};
use crate::full::{actor_key, b256_to_tl, key_address};
use crate::meta::Program;
use crate::word::U256 as TlU256;
use crate::{addr_to_tl, from_tl};

pub const T0: u64 = 1_750_000_000;
pub const ACTORS: usize = 4;

fn h(i: u8) -> B256 {
    B256::repeat_byte(0x50 + i)
}

fn secp(i: u8) -> SigningKey {
    let mut b = [0u8; 32];
    b[31] = 0xa0 + i;
    b[0] = 0x1e;
    SigningKey::from_bytes(&b.into()).expect("nonzero scalar")
}

fn p256_key() -> p256::ecdsa::SigningKey {
    let mut b = [0x42u8; 32];
    b[0] = 0x2f;
    p256::ecdsa::SigningKey::from_bytes(&b.into()).expect("nonzero scalar")
}

fn p256_addr() -> Address {
    let p = p256_key().verifying_key().to_sec1_point(false);
    derive_p256_address(&B256::from_slice(p.x().expect("x")), &B256::from_slice(p.y().expect("y")))
}

/// A signer of the universe: a secp256k1 key or the P256 key.
enum Signer {
    Secp(SigningKey),
    P256,
}

impl Signer {
    fn addr(&self) -> Address {
        match self {
            Signer::Secp(k) => key_address(k.verifying_key()),
            Signer::P256 => p256_addr(),
        }
    }

    fn sign(&self, digest: B256) -> PrimitiveSignature {
        match self {
            Signer::Secp(k) => {
                let (sig, recid) = k.sign_prehash_recoverable(digest.as_slice()).expect("sign");
                let r = U256::from_be_slice(&sig.r().to_bytes());
                let s = U256::from_be_slice(&sig.s().to_bytes());
                PrimitiveSignature::Secp256k1(alloy_primitives::Signature::new(r, s, recid.is_y_odd()))
            }
            Signer::P256 => {
                let key = p256_key();
                let (sig, _) = key.sign_prehash_recoverable(digest.as_slice());
                let p = key.verifying_key().to_sec1_point(false);
                let s = normalize_p256_s(&sig.s().to_bytes()).expect("normalized s");
                let mut b = vec![SIGNATURE_TYPE_P256];
                b.extend_from_slice(&sig.r().to_bytes());
                b.extend_from_slice(s.as_slice());
                b.extend_from_slice(p.x().expect("x"));
                b.extend_from_slice(p.y().expect("y"));
                b.push(0);
                PrimitiveSignature::from_bytes(&b).expect("a P256 signature")
            }
        }
    }
}

fn signers() -> Vec<(Signer, String)> {
    let mut out: Vec<(Signer, String)> =
        (0..ACTORS).map(|i| (Signer::Secp(actor_key(i)), format!("actor{i}"))).collect();
    out.push((Signer::Secp(secp(1)), "keyA".into()));
    out.push((Signer::Secp(secp(2)), "keyB".into()));
    out.push((Signer::P256, "keyP".into()));
    out
}

fn keychain(user: Address, k: &Signer, hash: B256) -> Vec<u8> {
    let inner = k.sign(KeychainSignature::signing_hash(hash, user));
    TempoSignature::Keychain(KeychainSignature::new(user, inner)).to_bytes().to_vec()
}

/// The signatures the ops name by id, with labels.
pub fn sigs() -> Vec<(Vec<u8>, String)> {
    let ss = signers();
    let mut out = Vec::new();
    // Keychain V2: every actor with its root, keyA, keyB and keyP, over H1.
    for a in 0..ACTORS {
        let user = ss[a].0.addr();
        for k in [a, ACTORS, ACTORS + 1, ACTORS + 2] {
            out.push((keychain(user, &ss[k].0, h(1)), format!("kc({},{})", ss[a].1, ss[k].1)));
        }
    }
    // Keychain V1 (legacy).
    for (a, k) in [(0, ACTORS), (1, ACTORS + 1)] {
        let user = ss[a].0.addr();
        let inner = ss[k].0.sign(KeychainSignature::signing_hash(h(1), user));
        out.push((
            TempoSignature::Keychain(KeychainSignature::new_v1(user, inner)).to_bytes().to_vec(),
            format!("kc1({},{})", ss[a].1, ss[k].1),
        ));
    }
    // Keychain V2 over H2.
    out.push((keychain(ss[0].0.addr(), &ss[ACTORS].0, h(2)), "kc(actor0,keyA)@H2".into()));
    out.push((keychain(ss[1].0.addr(), &ss[ACTORS + 2].0, h(2)), "kc(actor1,keyP)@H2".into()));
    // Primitive signatures.
    for (k, hh, l) in [(ACTORS, 1, "keyA"), (0, 1, "actor0"), (ACTORS + 2, 1, "keyP"), (ACTORS, 2, "keyA@H2")] {
        out.push((ss[k].0.sign(h(hh)).to_bytes().to_vec(), format!("prim({l})")));
    }
    // Malformed.
    out.push((vec![], "empty".into()));
    out.push((vec![0u8; 64], "zero64".into()));
    let mut rs0 = vec![0u8; 65];
    rs0[64] = 27;
    out.push((rs0, "rs0".into()));
    let mut unk = vec![0x05u8];
    unk.extend_from_slice(&[0u8; 129]);
    out.push((unk, "type5".into()));
    let mut p_short = vec![SIGNATURE_TYPE_P256];
    p_short.extend_from_slice(&[1u8; 128]);
    out.push((p_short, "p256short".into()));
    let mut wa_short = vec![SIGNATURE_TYPE_WEBAUTHN];
    wa_short.extend_from_slice(&[0u8; 127]);
    out.push((wa_short, "webauthn_short".into()));
    let mut trunc = keychain(ss[0].0.addr(), &ss[ACTORS].0, h(1));
    trunc.truncate(trunc.len() - 10);
    out.push((trunc, "kc_truncated".into()));
    let mut off = vec![SIGNATURE_TYPE_KEYCHAIN_V2];
    off.extend_from_slice(ss[2].0.addr().as_slice());
    off.push(SIGNATURE_TYPE_P256);
    off.extend_from_slice(&[0x33u8; 129]);
    out.push((off, "kc_p256_off_curve".into()));
    // Keychain V2 of actor0 whose inner signature is a configurable account
    // (owner keyA), over H1: verifyKeychainAdmin's InvalidFormat for a
    // non-primitive inner signature. The generator never sends it to
    // verifyKeychain (its T14 delegate path is not modelled).
    out.push((keychain_configurable(ss[0].0.addr(), &ss[ACTORS].0, h(1)), "kc(actor0,cfg(keyA))".into()));
    out
}

fn keychain_configurable(user: Address, owner: &Signer, hash: B256) -> Vec<u8> {
    let config = ConfigurableAccountConfig {
        salt: B256::ZERO,
        version: 0,
        threshold: 1,
        owners: vec![ConfigurableAccountOwner { owner: owner.addr(), weight: 1 }],
    };
    let account = config.derive_account().expect("a configurable account");
    let digest = configurable_account_digest(KeychainSignature::signing_hash(hash, user), account, 0);
    let inner = ConfigurableAccountSignature::try_new(account, config, vec![owner.sign(digest)]).expect("a configurable signature");
    TempoSignature::Keychain(KeychainSignature::new(user, inner)).to_bytes().to_vec()
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> = signers().iter().take(ACTORS).map(|(s, l)| (s.addr(), l.clone())).collect();
    addrs.push((Address::ZERO, "zero".into()));
    for (s, l) in signers().into_iter().skip(ACTORS) {
        addrs.push((s.addr(), l));
    }
    let mut words = vec![(TlU256::ZERO, "0".to_string())];
    for i in 1..4u8 {
        words.push((b256_to_tl(h(i)), format!("H{i}")));
    }
    let ids = (0..sigs().len() as u64).collect();
    Universe { addrs, words, ids }
}

/// What the reference's parsers make of one signature.
#[derive(Default, Clone)]
struct Parsed {
    prim: Option<PrimitiveSignature>,
    tempo_ok: bool,
    keychain: bool,
    legacy: bool,
    inner: Option<PrimitiveSignature>,
    inner_type: u8,
    user: Address,
}

fn parse(b: &[u8]) -> Parsed {
    let mut p = Parsed { prim: PrimitiveSignature::from_bytes(b).ok(), ..Default::default() };
    if let Ok(t) = TempoSignature::from_bytes(b) {
        p.tempo_ok = true;
        if let Some(k) = t.as_keychain() {
            p.keychain = true;
            p.legacy = k.is_legacy();
            p.user = k.user_address;
            if let AccountSignature::Primitive(s) = &k.signature {
                p.inner_type = s.signature_type().into();
                p.inner = Some(s.clone());
            }
        }
    }
    p
}

pub struct Verifier {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub now: u64,
    sigs: Vec<Vec<u8>>,
    parsed: Vec<Parsed>,
    /// Recoveries by (signature, hash): (recover_signer, the inner keychain signature's).
    recovered: HashMap<(usize, B256), (Option<Address>, Option<Address>)>,
    /// The last returned values: recover's address, the bools' 0 or 1.
    signer: Address,
    verdict: bool,
}

fn genesis(now: u64) -> HashMapStorageProvider {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_timestamp(U256::from(now));
    StorageCtx::enter(&mut storage, || {
        AccountKeychain::new().initialize()?;
        SignatureVerifier::new().initialize()
    })
    .expect("initialize");
    storage
}

impl Verifier {
    pub fn new(seed: u64) -> Self {
        let now = T0 + seed % 4096;
        let sigs: Vec<Vec<u8>> = sigs().into_iter().map(|s| s.0).collect();
        let parsed = sigs.iter().map(|b| parse(b)).collect();
        Verifier { storage: genesis(now), u: universe(), now, sigs, parsed, recovered: HashMap::new(), signer: Address::ZERO, verdict: false }
    }

    fn sig(&self, v: TlU256) -> Vec<u8> {
        let i = tl_u64(v) as usize;
        self.sigs.get(i).cloned().unwrap_or_default()
    }
}

/// Run calldata through the precompile; Ok(output) or Err(the revert's name).
fn dispatch(storage: &mut HashMapStorageProvider, sender: Address, input: Vec<u8>) -> Result<Vec<u8>, String> {
    storage.events.clear();
    StorageCtx::enter(storage, || match SignatureVerifier::new().call(&input, sender) {
        Ok(out) => Ok(out.bytes().to_vec()),
        Err(evm2::precompiles::PrecompileError::Revert(b)) => Err(revert_name(&b)),
        Err(e) => Err(format!("halt {e:?}")),
    })
}

fn revert_name(b: &[u8]) -> String {
    match SignatureVerifierError::abi_decode(b) {
        Ok(e) => {
            let d = format!("{e:?}");
            d[..d.find(['(', ' ', '{']).unwrap_or(d.len())].to_string()
        }
        Err(_) => format!("revert {}", alloy_primitives::hex::encode(b)),
    }
}

impl Harness for Verifier {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        let (signer, verdict) = (self.signer, self.verdict);
        StorageCtx::enter(&mut self.storage, || {
            cells
                .iter()
                .map(|c| {
                    let row = || sload(ACCOUNT_KEYCHAIN_ADDRESS, row_slot(tl_addr(c.1), tl_addr(c.2)));
                    match prog.states[c.0 as usize].name.as_str() {
                        "key_sig_type" => w(field(row(), 0, 1)),
                        "key_expiry" => w(field(row(), 1, 8)),
                        "key_revoked" => w(field(row(), 10, 1)),
                        "retired" => {
                            tl_bool(!StorageCtx.config_commitment(tl_addr(c.1)).expect("commitment").is_zero())
                        }
                        "signer" => addr_to_tl(signer),
                        "verdict" => tl_bool(verdict),
                        other => panic!("no reference reader for signature_verifier.tl state {other}"),
                    }
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let two: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &two, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], _opw: &[TlU256]) -> Vec<TlU256> {
        let now = self.now;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let name = prog.states[k.0 as usize].name.as_str();
            if name == "block_timestamp" {
                out.push(u(now));
                continue;
            }
            let i = tl_u64(k.1) as usize;
            let p = self.parsed.get(i).cloned().unwrap_or_default();
            let hash = B256::from(from_tl(k.2).to_be_bytes::<32>());
            let (prim, kc) = *self.recovered.entry((i, hash)).or_insert_with(|| {
                (
                    p.prim.as_ref().and_then(|s| s.recover_signer(&hash).ok()),
                    p.inner.as_ref().and_then(|s| s.recover_signer(&KeychainSignature::signing_hash(hash, p.user)).ok()),
                )
            });
            out.push(match name {
                "prim_ok" => tl_bool(p.prim.is_some()),
                "prim_recovers" => tl_bool(prim.is_some()),
                "prim_signer" => addr_to_tl(prim.unwrap_or_default()),
                "tempo_ok" => tl_bool(p.tempo_ok),
                "keychain" => tl_bool(p.keychain),
                "legacy" => tl_bool(p.legacy),
                "inner_primitive" => tl_bool(p.inner.is_some()),
                "inner_type" => u(p.inner_type as u64),
                "user" => addr_to_tl(p.user),
                "kc_recovers" => tl_bool(kc.is_some()),
                "kc_key" => addr_to_tl(kc.unwrap_or_default()),
                other => panic!("no reference source for signature_verifier.tl extern {other}"),
            });
        }
        out
    }

    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                self.storage = genesis(self.now);
                Ok(())
            }
            "key" => {
                StorageCtx::enter(&mut self.storage, || {
                    sstore(ACCOUNT_KEYCHAIN_ADDRESS, row_slot(tl_addr(a), tl_addr(b)), from_tl(c))
                });
                Ok(())
            }
            "retire" => {
                let who = tl_addr(a);
                let commitment = keccak256(who.as_slice());
                StorageCtx::enter(&mut self.storage, || {
                    StorageCtx.set_config_commitment(who, commitment, ConfigCommitmentWriteGas::Precompile)
                })
                .map_err(|e| format!("retire: {e:?}"))
            }
            other => Err(format!("unknown ENV kind {other}")),
        }
    }

    fn set_time(&mut self, ts: u64) {
        self.now = ts;
        self.storage.set_timestamp(U256::from(ts));
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let sender = tl_addr(a[0]);
        let input = match name {
            "recover" => ISignatureVerifier::recoverCall { hash: tl_b256(a[1]), signature: self.sig(a[2]).into() }.abi_encode(),
            "verify" => ISignatureVerifier::verifyCall {
                signer: tl_addr(a[1]),
                hash: tl_b256(a[2]),
                signature: self.sig(a[3]).into(),
            }
            .abi_encode(),
            "verify_keychain" => ISignatureVerifier::verifyKeychainCall {
                account: tl_addr(a[1]),
                hash: tl_b256(a[2]),
                signature: self.sig(a[3]).into(),
            }
            .abi_encode(),
            "verify_keychain_admin" => ISignatureVerifier::verifyKeychainAdminCall {
                account: tl_addr(a[1]),
                hash: tl_b256(a[2]),
                signature: self.sig(a[3]).into(),
            }
            .abi_encode(),
            other => panic!("no reference entry point for signature_verifier.tl op {other}"),
        };
        let out = dispatch(&mut self.storage, sender, input)?;
        match name {
            "recover" => {
                self.signer = ISignatureVerifier::recoverCall::abi_decode_returns(&out).map_err(|e| format!("returns: {e}"))?
            }
            "verify" => {
                self.verdict = ISignatureVerifier::verifyCall::abi_decode_returns(&out).map_err(|e| format!("returns: {e}"))?
            }
            "verify_keychain" => {
                self.verdict =
                    ISignatureVerifier::verifyKeychainCall::abi_decode_returns(&out).map_err(|e| format!("returns: {e}"))?
            }
            _ => {
                self.verdict = ISignatureVerifier::verifyKeychainAdminCall::abi_decode_returns(&out)
                    .map_err(|e| format!("returns: {e}"))?
            }
        }
        Ok(())
    }
}

fn tl_b256(v: TlU256) -> B256 {
    B256::from(from_tl(v).to_be_bytes::<32>())
}
