//! zone_factory.tl against ZoneFactory (TIP-1091,
//! crates/precompiles/src/zone_factory/mod.rs).
//!
//! - Genesis is the protocol's: slot 0 = initial_zone_factory_config(owner)
//!   (next_zone_id 1, owner actor0), with pathUSD and three TIP-20 tokens
//!   from the TIP20Factory: TOKENS[0] bound to a TIP-403 transfer policy,
//!   TOKENS[1] unbound (created under T8, before tokens were bound at
//!   creation), TOKENS[2] bound with a name past MAX_TOKEN_METADATA_BYTES.
//! - config (bytes32) is the id of one of CONFIGS (createZone's params but
//!   the token): keccak256 of their bytes. zone_config[id] reads the
//!   reference's zones(id): 0 for an empty record, the id of the config whose
//!   fields the record holds (modes, admin, sequencers, threshold, rpc URL;
//!   each config's rpc URL is its own) when its zoneId, portal and verifier
//!   are those of zone id, else UNMATCHED.
//! - Externs: is_tip20 is TIP20Factory::is_tip20; transfer_policy_set is
//!   TIP403Registry::token_transfer_policy_id's isSet; metadata_too_long,
//!   closed_loop_invalid and sequencer_set_invalid are the reference's own
//!   verdicts (its validators are private): createZone on a scratch genesis
//!   with a passing partner (CONFIGS[0], TOKENS[0]); for the sequencer set,
//!   the config with no accounts or gateways and a nonzero admin, where
//!   InvalidClosedLoopConfig (T11's duplicate check over the sequencers too)
//!   or InvalidSequencerSet say it fails. admin_zero is admin.is_zero().
//! - ENV genesis: a fresh genesis (the driver asks it once next_zone_id
//!   leaves the universe's low ids); ENV next_zone_id a: next_zone_id = a
//!   (raw storage), so the u32 counter's end is reached.
//!
//! The draw is the tl0 live driver's (src-tl/oracle/gen_zone_factory.tl).

use crate::meta::Program;
use crate::word::U256 as TlU256;
use alloy_primitives::{Address, U256, keccak256};
use std::sync::OnceLock;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::{IZoneFactory, initial_zone_factory_config};
use tempo_precompiles::{
    PATH_USD_ADDRESS, ZONE_FACTORY_ADDRESS, ZONE_MESSENGER_ADDRESS, ZONE_VERIFIER_ADDRESS,
    error::TempoPrecompileError,
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
    test_util::TIP20Setup,
    tip20::{ITIP20, TIP20Token},
    tip20_factory::TIP20Factory,
    tip403_registry::{ITIP403Registry, TIP403Registry},
    zone_factory::{ZoneFactory, portal_address},
};

use super::{Cell, FORK, Harness, Res, Universe, call_ref, sstore, sstore_field, tl_addr, tl_bool};
use crate::{addr_to_tl, from_tl, full::b256_to_tl};

pub const ACTORS: usize = 4;
/// Zone ids the universe keeps at the low end; the driver asks a fresh
/// genesis once next_zone_id passes CAP.
pub const CAP: u64 = 8;

fn actor(i: usize) -> Address {
    Address::repeat_byte(0x11 * (i as u8 + 1))
}

fn token(i: u8) -> Address {
    let mut b = [0u8; 20];
    b[0] = 0x20;
    b[1] = 0xc0;
    b[19] = i;
    Address::from(b)
}

/// The created tokens: bound, unbound, bound with a long name.
pub fn tokens() -> [Address; 3] {
    [token(1), token(2), token(3)]
}

/// A config's id (and its record's, by the fields a record holds).
pub const UNMATCHED: u64 = 0xbad;

/// createZone's params but the token.
#[derive(Clone)]
pub struct Config {
    pub access: bool,
    pub gateway: bool,
    pub allowed: Vec<Address>,
    pub gateways: Vec<Address>,
    pub admin: Address,
    pub sequencers: Vec<Address>,
    pub threshold: u8,
    pub rpc: String,
}

fn a(b: u8) -> Address {
    Address::repeat_byte(b)
}

pub fn configs() -> &'static [Config] {
    static C: OnceLock<Vec<Config>> = OnceLock::new();
    C.get_or_init(|| {
        let c = |access, gateway, allowed: Vec<Address>, gateways: Vec<Address>, admin, sequencers: Vec<Address>, threshold| {
            (access, gateway, allowed, gateways, admin, sequencers, threshold)
        };
        let raw = vec![
            // valid
            c(true, false, vec![a(0xa1)], vec![a(0xb1)], a(0xad), vec![a(0x51)], 1),
            c(false, true, vec![], vec![], a(0xae), vec![a(0x51), a(0x52), a(0x53)], 2),
            c(true, true, vec![a(0xa1), a(0xa2)], vec![], actor(1), vec![a(0x51), a(0x52)], 2),
            // closed loop: the messenger as an account; an account as a
            // sequencer; a gateway as an account; duplicate sequencers
            c(true, false, vec![ZONE_MESSENGER_ADDRESS], vec![], a(0xad), vec![a(0x51)], 1),
            c(true, false, vec![a(0x51)], vec![], a(0xad), vec![a(0x51)], 1),
            c(true, false, vec![a(0xa1)], vec![a(0xa1)], a(0xad), vec![a(0x51)], 1),
            c(false, false, vec![], vec![], a(0xad), vec![a(0x51), a(0x51)], 1),
            // admin zero; admin zero with a bad sequencer set
            c(false, false, vec![], vec![], Address::ZERO, vec![a(0x51)], 1),
            c(false, false, vec![], vec![], Address::ZERO, vec![a(0x51)], 0),
            // sequencer sets: threshold 0, threshold past the set, nine
            // sequencers, a zero sequencer, none, eight (the maximum)
            c(false, false, vec![], vec![], a(0xad), vec![a(0x51)], 0),
            c(false, false, vec![], vec![], a(0xad), vec![a(0x51), a(0x52)], 3),
            c(false, false, vec![], vec![], a(0xad), (0x51..0x5a).map(a).collect(), 1),
            c(false, false, vec![], vec![], a(0xad), vec![a(0x51), Address::ZERO], 1),
            c(false, false, vec![], vec![], a(0xad), vec![], 1),
            c(false, false, vec![], vec![], a(0xad), (0x51..0x59).map(a).collect(), 8),
        ];
        raw.into_iter()
            .enumerate()
            .map(|(i, (access, gateway, allowed, gateways, admin, sequencers, threshold))| Config {
                access,
                gateway,
                allowed,
                gateways,
                admin,
                sequencers,
                threshold,
                rpc: format!("https://zone{i}.example"),
            })
            .collect()
    })
}

pub fn config_id(c: &Config) -> TlU256 {
    let mut b = vec![c.access as u8, c.gateway as u8, c.threshold];
    for l in [&c.allowed, &c.gateways, &c.sequencers] {
        b.extend_from_slice(&(l.len() as u32).to_be_bytes());
        for x in l {
            b.extend_from_slice(x.as_slice());
        }
    }
    b.extend_from_slice(c.admin.as_slice());
    b.extend_from_slice(c.rpc.as_bytes());
    b256_to_tl(keccak256(&b))
}

fn config_of(id: TlU256) -> Option<&'static Config> {
    configs().iter().find(|c| config_id(c) == id)
}

fn params(c: &Config, token: Address) -> IZoneFactory::CreateZoneParams {
    IZoneFactory::CreateZoneParams {
        initialToken: token,
        accessMode: c.access,
        gatewayMode: c.gateway,
        allowedAccounts: c.allowed.clone(),
        zoneGateways: c.gateways.clone(),
        admin: c.admin,
        sequencers: c.sequencers.clone(),
        threshold: c.threshold,
        rpcUrl: c.rpc.clone(),
    }
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> = (0..ACTORS).map(|i| (actor(i), format!("actor{i}"))).collect();
    for (i, t) in tokens().iter().enumerate() {
        addrs.push((*t, format!("token{}", i + 1)));
    }
    addrs.push((PATH_USD_ADDRESS, "pathUSD".into()));
    addrs.push((Address::ZERO, "zero".into()));
    let words = configs().iter().enumerate().map(|(i, c)| (config_id(c), format!("config{i}"))).collect();
    let mut ids: Vec<u64> = (0..CAP + 2).collect();
    let top = u32::MAX as u64;
    ids.extend([top - 3, top - 2, top - 1, top, u64::MAX]);
    Universe { addrs, words, ids }
}

fn genesis() -> HashMapStorageProvider {
    let admin = Address::repeat_byte(0xad);
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_block_number(1);
    let [t1, t2, t3] = tokens();
    // TOKENS[1] predates T9: its transfer policy is token-local, with no
    // TIP-403 binding (a token from T9 on is always bound).
    storage.set_spec(TempoHardfork::T8);
    StorageCtx::enter(&mut storage, || {
        TIP20Setup::path_usd(admin).with_issuer(admin).apply()?;
        TIP20Setup::factory()?
            .create_token_reserved_address(t2, "Unbound Dollar", "UUSD", "USD", PATH_USD_ADDRESS, admin)?;
        Ok::<_, TempoPrecompileError>(())
    })
    .expect("pre-T9 token");
    storage.set_spec(FORK);
    StorageCtx::enter(&mut storage, || {
        let mut f = TIP20Setup::factory()?;
        f.create_token_reserved_address(t1, "Zone Dollar", "ZUSD", "USD", PATH_USD_ADDRESS, admin)?;
        f.create_token_reserved_address(
            t3,
            "A Dollar Whose Name Runs Past Thirty One Bytes",
            "LUSD",
            "USD",
            PATH_USD_ADDRESS,
            admin,
        )?;
        let pa = Address::repeat_byte(0xa0);
        let p = TIP403Registry::new().create_policy(
            pa,
            ITIP403Registry::createPolicyCall { admin: pa, policyType: ITIP403Registry::PolicyType::BLACKLIST },
        )?;
        for t in [t1, t3] {
            TIP20Token::from_address(t)?
                .change_transfer_policy_id(admin, ITIP20::changeTransferPolicyIdCall { newPolicyId: p })?;
        }
        sstore(ZONE_FACTORY_ADDRESS, U256::ZERO, initial_zone_factory_config(actor(0)));
        Ok::<_, TempoPrecompileError>(())
    })
    .expect("zone factory genesis");
    storage.events.clear();
    storage
}

fn err(r: &Res) -> &str {
    r.as_ref().err().map(String::as_str).unwrap_or("")
}

/// createZone(token, c) by the owner on a fresh genesis.
fn scratch(token: Address, c: &Config) -> Res {
    let mut s = genesis();
    let p = params(c, token);
    call_ref(&mut s, move || {
        ZoneFactory::new().create_zone(actor(0), IZoneFactory::createZoneCall { params: p }).map(|_| ())
    })
}

/// (closed loop invalid, sequencer set invalid) per config, by the reference.
fn config_verdicts() -> &'static [(bool, bool)] {
    static V: OnceLock<Vec<(bool, bool)>> = OnceLock::new();
    V.get_or_init(|| {
        let good = tokens()[0];
        assert_eq!(scratch(good, &configs()[0]), Ok(()), "the partner config and token pass");
        configs()
            .iter()
            .map(|c| {
                let cl = scratch(good, c);
                let mut bare = c.clone();
                bare.allowed.clear();
                bare.gateways.clear();
                bare.admin = Address::repeat_byte(0xad);
                let sq = scratch(good, &bare);
                let sq_bad = matches!(err(&sq), "InvalidClosedLoopConfig" | "InvalidSequencerSet");
                assert!(sq.is_ok() || sq_bad, "sequencer verdict {sq:?}");
                (err(&cl) == "InvalidClosedLoopConfig", sq_bad)
            })
            .collect()
    })
}

/// metadata too long per token of the universe, by the reference.
fn metadata_verdict(t: Address) -> bool {
    static V: OnceLock<Vec<(Address, bool)>> = OnceLock::new();
    let v = V.get_or_init(|| {
        tokens()
            .iter()
            .map(|t| (*t, err(&scratch(*t, &configs()[0])) == "TokenMetadataTooLong"))
            .collect()
    });
    v.iter().find(|x| x.0 == t).map(|x| x.1).unwrap_or(false)
}

pub struct Zones {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
}

impl Zones {
    pub fn new(_seed: u64) -> Self {
        config_verdicts();
        Zones { storage: genesis(), u: universe() }
    }
}

fn zone_cell(zf: &ZoneFactory, id: TlU256) -> TlU256 {
    let id = from_tl(id);
    if id > U256::from(u32::MAX) {
        return TlU256::ZERO;
    }
    let id = id.to::<u32>();
    let z = zf.zone(id).expect("zones");
    if z.portal.is_zero()
        && z.zoneId == 0
        && z.admin.is_zero()
        && z.sequencers.is_empty()
        && z.threshold == 0
        && z.verifier.is_zero()
        && z.rpcUrl.is_empty()
        && !z.accessMode
        && !z.gatewayMode
    {
        return TlU256::ZERO;
    }
    if z.zoneId != id || z.portal != portal_address(id) || z.verifier != ZONE_VERIFIER_ADDRESS {
        return TlU256::from_u64(UNMATCHED);
    }
    configs()
        .iter()
        .find(|c| {
            c.access == z.accessMode
                && c.gateway == z.gatewayMode
                && c.admin == z.admin
                && c.sequencers == z.sequencers
                && c.threshold == z.threshold
                && c.rpc == z.rpcUrl
        })
        .map(config_id)
        .unwrap_or(TlU256::from_u64(UNMATCHED))
}

impl Harness for Zones {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let zf = ZoneFactory::new();
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "owner" => addr_to_tl(zf.owner().expect("owner")),
                    "next_zone_id" => TlU256::from_u64(zf.next_zone_id().expect("nextZoneId") as u64),
                    "zone_config" => zone_cell(&zf, c.1),
                    other => panic!("no reference reader for zone_factory.tl state {other}"),
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let cv = config_verdicts();
        StorageCtx::enter(&mut self.storage, || {
            keys.iter()
                .map(|k| {
                    let t = tl_addr(k.1);
                    let n = configs().iter().position(|c| config_id(c) == k.1);
                    let tip20 = || TIP20Factory::new().is_tip20(t).expect("is_tip20");
                    tl_bool(match prog.states[k.0 as usize].name.as_str() {
                        "is_tip20" => tip20(),
                        "transfer_policy_set" => {
                            tip20()
                                && TIP403Registry::new()
                                    .token_transfer_policy_id(ITIP403Registry::tokenTransferPolicyIdCall { token: t })
                                    .expect("tokenTransferPolicyId")
                                    .isSet
                        }
                        "metadata_too_long" => metadata_verdict(t),
                        "closed_loop_invalid" => n.is_some_and(|n| cv[n].0),
                        "admin_zero" => config_of(k.1).is_some_and(|c| c.admin.is_zero()),
                        "sequencer_set_invalid" => n.is_some_and(|n| cv[n].1),
                        other => panic!("no reference source for zone_factory.tl extern {other}"),
                    })
                })
                .collect()
        })
    }

    /// genesis: a fresh genesis; next_zone_id a: the counter at a.
    fn env(&mut self, kind: &str, a: TlU256, _b: TlU256, _c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                self.storage = genesis();
                Ok(())
            }
            "next_zone_id" => {
                let v = from_tl(a);
                if v > U256::from(u32::MAX) {
                    return Err("next_zone_id is a u32".into());
                }
                StorageCtx::enter(&mut self.storage, || sstore_field(ZONE_FACTORY_ADDRESS, U256::ZERO, 0, 4, v));
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let name = name.to_string();
        let a = a.to_vec();
        call_ref(&mut self.storage, move || {
            let mut zf = ZoneFactory::new();
            match name.as_str() {
                "transfer_ownership" => zf
                    .transfer_ownership(tl_addr(a[0]), IZoneFactory::transferOwnershipCall { newOwner: tl_addr(a[1]) }),
                "create_zone" => {
                    let c = config_of(a[2]).expect("config is the id of one of CONFIGS");
                    zf.create_zone(tl_addr(a[0]), IZoneFactory::createZoneCall { params: params(c, tl_addr(a[1])) })
                        .map(|_| ())
                }
                other => panic!("no reference entry point for zone_factory.tl op {other}"),
            }
        })
    }
}
