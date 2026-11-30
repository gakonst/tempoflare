//! zone_verifier.tl against ZoneVerifier (TIP-1098,
//! crates/precompiles/src/zone_verifier/{mod,dispatch}.rs at the pinned rev),
//! through its ABI dispatch (Precompile::call with msg.sender as the portal).
//!
//! - verdict is a ghost: verify's bool, kept here from the last call that
//!   returned.
//! - The batch's fields are fixed (the reference's own test batch) but for
//!   zoneId; CONFIGS and PROOFS are the byte strings the u64 ids config and
//!   proof name: configurations empty, [1] (Nitro V1), [2] (no proof), [1, 0]
//!   and [3]; proofs empty, one byte, a CBOR-looking tag, 4 KB of zeros, one
//!   past MAX_DOCUMENT_SIZE (the dispatch's calldata cap) and (id 5) a real
//!   AWS Nitro attestation: the proof of the verify call zone 1's portal made
//!   on mainnet in transaction
//!   0xe7ad4f294b85f2e16ebadd886b522f737f93bb585017dbeae524a0705441d909
//!   (block 47250843, time 1793718001), which answered true. Its calldata is
//!   zone_verifier_mainnet.hex; with that proof a batch carries that call's
//!   fields (but for zoneId and the configuration), and the chain id is
//!   mainnet's, so at that block time the attestation verifies for zone 1
//!   under the Nitro configuration.
//! - Externs: portal_of[z] is zone_factory::portal_address(z); config_nitro,
//!   config_no_proof and proof_empty compare the bytes; attested[z][p] is
//!   the reference's own verify from z's portal with the Nitro configuration
//!   and proof p (no universe proof attests, so false).
//! - The universe: four actors, the zero address and the portals of zones
//!   1, 7 and 2^32 - 1; u64 ids 0..5, 7 and 2^32 - 1 (zone ids, and the
//!   configuration and proof ids among them).
//!
//! The draw is the tl0 live driver's (src-tl/oracle/gen_zone_verifier.tl).

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;
use tempo_contracts::zones::{BlockTransition, DepositQueueTransition, IZoneVerifier, TokenEnablementTransition};
use tempo_precompiles::{
    Precompile,
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
    zone_factory::portal_address,
    zone_verifier::ZoneVerifier,
};

use super::{Cell, FORK, Harness, Res, Universe, tl_addr, tl_bool, tl_u64};
use std::collections::HashMap;
use crate::addr_to_tl;
use crate::meta::Program;
use crate::word::U256 as TlU256;

pub const T0: u64 = 1_750_000_000;
/// Mainnet's chain id, which the batch commitment of the recorded attestation names.
const CHAIN_ID: u64 = 4217;

/// The verify call of zone_verifier_mainnet.hex (mainnet, accepted).
pub fn mainnet() -> IZoneVerifier::verifyCall {
    let bytes = alloy_primitives::hex::decode(include_str!("zone_verifier_mainnet.hex").trim()).expect("fixture hex");
    IZoneVerifier::verifyCall::abi_decode(&bytes).expect("fixture verify call")
}
const ZONES: [u32; 3] = [1, 7, u32::MAX];
/// tempo_nitro_attestation::MAX_DOCUMENT_SIZE.
const MAX_DOCUMENT_SIZE: usize = 24_576;

pub fn configs() -> Vec<Vec<u8>> {
    vec![vec![], vec![1], vec![2], vec![1, 0], vec![3]]
}

pub fn proofs() -> Vec<Vec<u8>> {
    let mut tag = vec![0x84u8, 0x44, 0xa1, 0x01, 0x38, 0x22];
    tag.extend_from_slice(&[0u8; 58]);
    vec![vec![], vec![0], tag, vec![0u8; 4096], vec![7u8; MAX_DOCUMENT_SIZE + 4096], mainnet().proof.to_vec()]
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> =
        (0..4).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
    addrs.push((Address::ZERO, "zero".into()));
    for z in ZONES {
        addrs.push((portal_address(z), format!("portal{z}")));
    }
    let ids = vec![0, 1, 2, 3, 4, 5, 7, u32::MAX as u64];
    Universe { addrs, words: vec![(TlU256::ZERO, "0".to_string())], ids }
}

fn batch(zone: u32, config: Vec<u8>, proof: Vec<u8>) -> IZoneVerifier::verifyCall {
    let m = mainnet();
    if proof == m.proof.as_ref() {
        return IZoneVerifier::verifyCall { zoneId: zone, verifierConfig: Bytes::from(config), ..m };
    }
    IZoneVerifier::verifyCall {
        zoneId: zone,
        tempoBlockNumber: 1,
        anchorBlockNumber: 1,
        anchorBlockHash: B256::ZERO,
        expectedWithdrawalBatchIndex: 0,
        nextZoneHeight: U256::ZERO,
        blockTransition: BlockTransition { prevBlockHash: B256::ZERO, nextBlockHash: B256::ZERO },
        depositQueueTransition: DepositQueueTransition {
            prevProcessedHash: B256::ZERO,
            nextProcessedHash: B256::ZERO,
            prevDepositNumber: 0,
            nextDepositNumber: 0,
        },
        tokenEnablementTransition: TokenEnablementTransition { prevProcessedTokenCount: 0, nextProcessedTokenCount: 0 },
        withdrawalQueueHash: B256::ZERO,
        verifierConfig: Bytes::from(config),
        proof: proof.into(),
    }
}

pub struct Verifier {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    now: u64,
    verdict: bool,
    /// attested by (zone, proof, block timestamp).
    attested: HashMap<(u32, u64, u64), bool>,
}

impl Verifier {
    pub fn new(seed: u64) -> Self {
        let now = T0 + seed % 4096;
        let mut storage = HashMapStorageProvider::new_with_spec(CHAIN_ID, FORK);
        storage.set_timestamp(U256::from(now));
        Verifier { storage, u: universe(), now, verdict: false, attested: HashMap::new() }
    }
}

fn item(v: &[Vec<u8>], i: TlU256) -> Vec<u8> {
    v.get(tl_u64(i) as usize).cloned().unwrap_or_default()
}

fn zone(v: TlU256) -> u32 {
    u32::try_from(tl_u64(v)).expect("a zone id within uint32")
}

/// The precompile's answer to verify, or the revert/halt it gave instead.
fn call_verify(storage: &mut HashMapStorageProvider, sender: Address, input: Vec<u8>) -> Result<bool, String> {
    storage.events.clear();
    StorageCtx::enter(storage, || match ZoneVerifier::new().call(&input, sender) {
        Ok(out) => IZoneVerifier::verifyCall::abi_decode_returns(out.bytes()).map_err(|e| format!("returns: {e}")),
        Err(evm2::precompiles::PrecompileError::Revert(b)) => Err(format!("revert {}", alloy_primitives::hex::encode(&b))),
        Err(e) => Err(format!("halt {e:?}")),
    })
}

impl Harness for Verifier {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        cells
            .iter()
            .map(|c| match prog.states[c.0 as usize].name.as_str() {
                "verdict" => tl_bool(self.verdict),
                other => panic!("no reference reader for zone_verifier.tl state {other}"),
            })
            .collect()
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let two: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &two, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], _opw: &[TlU256]) -> Vec<TlU256> {
        let (cs, ps) = (configs(), proofs());
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let i = tl_u64(k.1);
            out.push(match prog.states[k.0 as usize].name.as_str() {
                "portal_of" => match u32::try_from(i) {
                    Ok(z) => addr_to_tl(portal_address(z)),
                    Err(_) => TlU256::ZERO,
                },
                "config_nitro" => tl_bool(item(&cs, k.1) == [1u8]),
                "config_no_proof" => tl_bool(item(&cs, k.1) == [2u8]),
                "proof_empty" => tl_bool(item(&ps, k.1).is_empty()),
                "attested" => match u32::try_from(i) {
                    Ok(z) => {
                        let key = (z, tl_u64(k.2), self.now);
                        let storage = &mut self.storage;
                        tl_bool(*self.attested.entry(key).or_insert_with(|| {
                            let input = batch(z, vec![1], item(&ps, k.2)).abi_encode();
                            call_verify(storage, portal_address(z), input).unwrap_or(false)
                        }))
                    }
                    Err(_) => tl_bool(false),
                },
                other => panic!("no reference source for zone_verifier.tl extern {other}"),
            });
        }
        out
    }

    fn set_time(&mut self, ts: u64) {
        self.now = ts;
        self.storage.set_timestamp(U256::from(ts));
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        assert_eq!(name, "verify", "no reference entry point for zone_verifier.tl op {name}");
        let input = batch(zone(a[1]), item(&configs(), a[2]), item(&proofs(), a[3])).abi_encode();
        self.verdict = call_verify(&mut self.storage, tl_addr(a[0]), input)?;
        Ok(())
    }
}
