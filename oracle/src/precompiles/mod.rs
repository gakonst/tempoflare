//! The precompile programs of examples/precompiles/ against Tempo's Rust
//! precompiles (tempo-precompiles, pinned in Cargo.toml):
//!
//!   tip403_registry.tl   TIP403Registry   ([tip403])
//!   nonce.tl             NonceManager     ([nonce])
//!   validator_config.tl  ValidatorConfig  ([validator_config])
//!
//! Each Harness is the shim of one program (proto_programs.rs serves it;
//! the tl0 drivers compare tl with it): the reference's public entry
//! points, each call under a storage checkpoint reverted on error, as the
//! precompile's call frame would be.
//!
//! Generic over the program: the compared cells are every cell of
//! prog.states (non-extern) over a per-program key universe; reference
//! readers and extern sources are looked up by state name. Each program's
//! [Harness] supplies the reference's values for the program's WITNESS
//! parameters (arguments its requires pin to a cell the language cannot key
//! by yet) and serves the ENV edges the live driver asks for: raw-storage
//! edits to reach edge states (a nonce at 2^64 - 1, the expiring-nonce ring
//! at its wrap, a policy counter near 2^64) or a fresh genesis, which the
//! next CELLS carries to both tl sides. Sessions are drawn by the tl0 live
//! driver (src-tl/oracle/gen_<program>.tl); the shim draws nothing.

pub mod account_keychain;
pub mod address_registry;
pub mod configurable_account;
pub mod current_committee;
pub mod nonce;
pub mod receive_policy_guard;
pub mod signature_verifier;
pub mod stablecoin_dex;
pub mod storage_credits;
pub mod tip20_channel_reserve;
pub mod tip20_factory;
pub mod tip403;
pub mod validator_config;
pub mod validator_config_v2;
pub mod zone_factory;
pub mod zone_verifier;

use alloy_primitives::{Address, U256, keccak256};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_precompiles::{
    error::TempoPrecompileError,
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
};
use crate::meta::{Program, StateKind, Ty};
use crate::word::U256 as TlU256;

use crate::{addr_to_tl, from_tl, full::reason, to_tl};

/// The fork the programs model: the latest at the pinned reference.
pub const FORK: TempoHardfork = TempoHardfork::T15;

/// The programs, by name (ORACLE_PROGRAM).
pub const PROGRAMS: [&str; 16] = [
    "tip403_registry",
    "nonce",
    "validator_config",
    "stablecoin_dex",
    "account_keychain",
    "tip20_factory",
    "address_registry",
    "receive_policy_guard",
    "configurable_account",
    "current_committee",
    "zone_factory",
    "validator_config_v2",
    "storage_credits",
    "tip20_channel_reserve",
    "signature_verifier",
    "zone_verifier",
];

pub type Res = Result<(), String>;
/// (state, k0, k1); for an extern, (state, key, value).
pub type Cell = (u8, TlU256, TlU256);

/// A precompile program's states and ops (src/tables.rs).
pub fn load(program: &str) -> Program {
    assert!(PROGRAMS.contains(&program), "no precompile program {program}");
    crate::meta::program(program).expect("table")
}

// ------------------------------------------------------------ the universe

/// The key values of one run, by key type, with labels for reports.
#[derive(Clone, Default)]
pub struct Universe {
    pub addrs: Vec<(Address, String)>,
    pub words: Vec<(TlU256, String)>,
    pub ids: Vec<u64>,
}

impl Universe {
    pub fn domain(&self, ty: Ty) -> Vec<TlU256> {
        match ty {
            Ty::Address => self.addrs.iter().map(|a| addr_to_tl(a.0)).collect(),
            Ty::Bytes32 => self.words.iter().map(|w| w.0).collect(),
            Ty::U64 => self.ids.iter().map(|i| TlU256::from_u64(*i)).collect(),
            Ty::U256 => vec![TlU256::ZERO],
        }
    }

    /// Every distinct key value, for the native store's pool.
    pub fn keys(&self) -> Vec<TlU256> {
        let mut out = vec![TlU256::ZERO];
        for ty in [Ty::Address, Ty::Bytes32, Ty::U64] {
            for v in self.domain(ty) {
                if !out.contains(&v) {
                    out.push(v);
                }
            }
        }
        out
    }

    pub fn label(&self, ty: Ty, v: TlU256) -> String {
        match ty {
            Ty::Address => {
                let a = Address::from_slice(&from_tl(v).to_be_bytes::<32>()[12..]);
                self.addrs.iter().find(|x| x.0 == a).map(|x| x.1.clone()).unwrap_or_else(|| format!("{a}"))
            }
            Ty::Bytes32 => self
                .words
                .iter()
                .find(|x| x.0 == v)
                .map(|x| x.1.clone())
                .unwrap_or_else(|| format!("{:#x}", from_tl(v))),
            _ => format!("{}", from_tl(v)),
        }
    }

    pub fn addr(&self, i: usize) -> Address {
        self.addrs[i].0
    }
}

/// Every cell of a program's own (non-extern) state over the universe.
pub fn cell_list(prog: &Program, u: &Universe) -> Vec<Cell> {
    let mut out = Vec::new();
    for (i, s) in prog.states.iter().enumerate() {
        if s.ext {
            continue;
        }
        let d0 = if s.kind == StateKind::Scalar { vec![TlU256::ZERO] } else { u.domain(s.keys[0]) };
        let d1 = if s.kind == StateKind::Map2 { u.domain(s.keys[1]) } else { vec![TlU256::ZERO] };
        for k0 in &d0 {
            for k1 in &d1 {
                out.push((i as u8, *k0, *k1));
            }
        }
    }
    out
}

/// Every (extern state, key, key) the harness must source, over the universe
/// (k1 is 0 for a scalar or a one-key extern).
pub fn extern_keys(prog: &Program, u: &Universe) -> Vec<(u8, TlU256, TlU256)> {
    let mut out = Vec::new();
    for (i, s) in prog.states.iter().enumerate() {
        if !s.ext {
            continue;
        }
        let d0 = if s.kind == StateKind::Scalar { vec![TlU256::ZERO] } else { u.domain(s.keys[0]) };
        let d1 = if s.kind == StateKind::Map2 { u.domain(s.keys[1]) } else { vec![TlU256::ZERO] };
        for k0 in &d0 {
            for k1 in &d1 {
                out.push((i as u8, *k0, *k1));
            }
        }
    }
    out
}

pub fn cell_name(prog: &Program, u: &Universe, c: Cell) -> String {
    let s = &prog.states[c.0 as usize];
    match s.kind {
        StateKind::Scalar => s.name.clone(),
        StateKind::Map1 => format!("{}[{}]", s.name, u.label(s.keys[0], c.1)),
        StateKind::Map2 => format!("{}[{}][{}]", s.name, u.label(s.keys[0], c.1), u.label(s.keys[1], c.2)),
    }
}

// ------------------------------------------------------------ raw storage

/// A mapping entry's slot: keccak256(bytes32(key) ++ bytes32(base)), the
/// reference's StorageKey::mapping_slot for unsigned, address and bytes32 keys.
pub fn mslot(key: U256, base: U256) -> U256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&key.to_be_bytes::<32>());
    buf[32..].copy_from_slice(&base.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(buf).0)
}

/// A packed field: bytes [offset, offset + len) counted from the low end of
/// the word, as the reference (and Solidity) packs them.
pub fn field(word: U256, offset: usize, len: usize) -> U256 {
    let v = word >> (offset * 8);
    if len >= 32 { v } else { v & ((U256::ONE << (len * 8)) - U256::ONE) }
}

pub fn sload(addr: Address, slot: U256) -> U256 {
    StorageCtx.sload(addr, slot).expect("sload")
}

pub fn sstore(addr: Address, slot: U256, v: U256) {
    StorageCtx.sstore(addr, slot, v).expect("sstore")
}

/// Replace bytes [offset, offset + len) of a stored word.
pub fn sstore_field(addr: Address, slot: U256, offset: usize, len: usize, v: U256) {
    let w = sload(addr, slot);
    let mask = ((U256::ONE << (len * 8)) - U256::ONE) << (offset * 8);
    sstore(addr, slot, (w & !mask) | ((v << (offset * 8)) & mask));
}

pub fn tl_addr(v: TlU256) -> Address {
    Address::from_slice(&from_tl(v).to_be_bytes::<32>()[12..])
}

pub fn tl_u64(v: TlU256) -> u64 {
    let v = from_tl(v);
    assert!(v <= U256::from(u64::MAX), "a u64 argument above 2^64 - 1");
    v.to::<u64>()
}

pub fn tl_bool(b: bool) -> TlU256 {
    TlU256::from_u64(b as u64)
}

pub fn u(v: u64) -> TlU256 {
    TlU256::from_u64(v)
}

pub fn w(v: U256) -> TlU256 {
    to_tl(v)
}

/// Run f on the reference under a checkpoint, committed only on success,
/// with the provider's event log cleared first (events are not state, and the
/// provider clones them on every checkpoint).
pub fn call_ref<F>(storage: &mut HashMapStorageProvider, f: F) -> Res
where
    F: FnOnce() -> Result<(), TempoPrecompileError>,
{
    storage.events.clear();
    StorageCtx::enter(storage, || {
        let guard = StorageCtx.checkpoint();
        match f() {
            Ok(()) => {
                guard.commit();
                Ok(())
            }
            Err(e) => Err(reason(&e)),
        }
    })
}

/// ENV whale (inside StorageCtx::enter): when sweep, every one of others'
/// balances of token moves to holder (raw balance slots, total supply
/// unchanged), then admin mints holder the room left under the supply cap,
/// so the token's supply is exactly its cap (u128::MAX unless set lower) and
/// holder holds all of it that others and the rest of the chain do not.
pub fn whale(
    token: Address,
    holder: Address,
    others: &[Address],
    sweep: bool,
    admin: Address,
) -> Result<(), TempoPrecompileError> {
    use tempo_precompiles::tip20::{ITIP20, TIP20Token};
    let mut t = TIP20Token::from_address(token)?;
    if sweep {
        for a in others.iter().filter(|a| **a != holder) {
            let b = t.balance_of(ITIP20::balanceOfCall { account: *a })?;
            if !b.is_zero() {
                t.decrement_balance(*a, b)?;
                t.increment_balance(holder, b)?;
            }
        }
    }
    let room = t.supply_cap()? - t.total_supply()?;
    if room.is_zero() { Ok(()) } else { t.mint(admin, ITIP20::mintCall { to: holder, amount: room }) }
}

// ------------------------------------------------------------ the harness

/// One program's reference.
pub trait Harness {
    fn universe(&self) -> &Universe;
    /// The reference's value of each of the program's own cells.
    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256>;
    /// The reference's value of each extern (state, key).
    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256>;
    /// The reference's value of each extern (state, k0, k1), priced on the
    /// coming OP's words when EXTERNS2 carries them (empty otherwise).
    /// Programs whose externs are one-key and need no OP words keep the
    /// default.
    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], _opw: &[TlU256]) -> Vec<TlU256> {
        let one: Vec<(u8, TlU256)> = keys.iter().map(|k| (k.0, k.1)).collect();
        self.externs(prog, &one)
    }
    /// WITNESS: replace the program's WITNESS arguments of op (args without
    /// the op name) by the reference's values. The default leaves them to
    /// proto_programs' static WITNESSES table (one cell read each).
    fn witness(&mut self, _prog: &Program, _op: &str, _args: &mut [TlU256]) {}
    /// ENV: an edge-state edit the live driver asks for (a raw-storage edit
    /// or a fresh genesis, docs/ARCHITECTURE.md, Oracle); Err for an unknown kind.
    fn env(&mut self, kind: &str, _a: TlU256, _b: TlU256, _c: TlU256) -> Result<(), String> {
        Err(format!("unknown ENV kind {kind}"))
    }
    /// TIME: the block timestamp the reference runs at.
    fn set_time(&mut self, _ts: u64) {}
    /// NEW's first reply word: the token a program's TOKEN constant names
    /// (the replay driver sets TOKEN from it), 0 for programs without one.
    fn token(&self) -> TlU256 {
        TlU256::ZERO
    }
    /// Run tl operation name with tl's arguments on the reference.
    fn call(&mut self, name: &str, args: &[TlU256]) -> Res;
}

pub fn harness(program: &str, seed: u64) -> Box<dyn Harness> {
    match program {
        "tip403_registry" => Box::new(tip403::Tip403::new(seed)),
        "nonce" => Box::new(nonce::Nonce::new(seed)),
        "validator_config" => Box::new(validator_config::Validators::new(seed)),
        "stablecoin_dex" => Box::new(stablecoin_dex::Dex::new(seed)),
        "account_keychain" => Box::new(account_keychain::Keychain::new(seed)),
        "tip20_factory" => Box::new(tip20_factory::Factory::new(seed)),
        "address_registry" => Box::new(address_registry::Registry::new(seed)),
        "receive_policy_guard" => Box::new(receive_policy_guard::Guard::new(seed)),
        "configurable_account" => Box::new(configurable_account::Accounts::new(seed)),
        "current_committee" => Box::new(current_committee::Committee::new(seed)),
        "zone_factory" => Box::new(zone_factory::Zones::new(seed)),
        "validator_config_v2" => Box::new(validator_config_v2::V2::new(seed)),
        "storage_credits" => Box::new(storage_credits::Credits::new(seed)),
        "tip20_channel_reserve" => Box::new(tip20_channel_reserve::Reserve::new(seed)),
        "signature_verifier" => Box::new(signature_verifier::Verifier::new(seed)),
        "zone_verifier" => Box::new(zone_verifier::Verifier::new(seed)),
        other => panic!("no precompile program {other}"),
    }
}
