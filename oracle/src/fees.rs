//! The fee_manager shim: Tempo's Rust TipFeeManager precompile
//! (tempo-precompiles, pinned in Cargo.toml) over real TIP-20 tokens created
//! through the TIP20Factory and a real TIP-403 registry, read and driven as
//! examples/fees.tl's state and operations (proto_programs.rs serves it;
//! the tl0 drivers compare tl with it).
//!
//! The reference runs as its unit tests run it (HashMapStorageProvider +
//! StorageCtx::enter); each call runs under a storage checkpoint reverted on
//! error, as the precompile's call frame would be. The two protocol hooks go
//! through the entry points the transaction handler calls
//! (TipFeeManager::collect_fee_pre_tx / collect_fee_post_tx), and the
//! generator drives them as the handler does: a transaction is pre_tx, then
//! any fee-manager calls the transaction makes, then post_tx with refund +
//! actual_spending == max_amount, then the transient storage is cleared on
//! both sides (HashMapStorageProvider::clear_transient; tl zeroes its
//! reservation, two_hop and hop cells).
//!
//! fees.tl's state maps to the reference as:
//!
//! | fees.tl | reference |
//! |---|---|
//! | validator_tokens[a] | raw slot validator_tokens (slot 0) [a] (0 when unset, not the pathUSD default) |
//! | user_tokens[a] | user_tokens(a) |
//! | collected_fees[v][t] | raw slot collected_fees (slot 2) [v][t] |
//! | reserve_user[u][v], reserve_validator[u][v] | get_pool(u, v) |
//! | lp_supply[p] | get_total_supply(p) |
//! | lp_balance[p][a] | get_liquidity_balances(p, a) |
//! | reservation[u][v] | transient pending_fee_swap_reservation (slot 6) [pool_id(u, v)] |
//! | two_hop[t], hop[t] | transient two_hop_intermediate (slot 7), for t = the open transaction's fee token |
//! | balance[t][a] | TIP20Token(t).balanceOf(a) (0 for a non-token t) |
//! | fm_balance[t] | TIP20Token(t).balanceOf(FEE_MANAGER) |
//!
//! fee_escrow and token_supply are tl ghosts: not compared (proto_programs
//! answers their between-transaction values).
//!
//! Externs are filled before every step from the reference itself: is_tip20
//! (TIP20Factory::is_tip20), usd (currency), token_paused, may_send /
//! may_receive (TIP403Registry::is_authorized_as under each token's policy,
//! FEE_MANAGER included), invalid_recipient / reserved_recipient (rebuilt from
//! the public constants Recipient::validate reads, as full.rs does),
//! spending_limit_exceeded (always false: no access keys are provisioned, so
//! AccountKeychain::authorize_transfer passes), quote_token / no_hop, and the
//! price externs computed with the reference's own formulas (amm.rs) on the
//! pre-call state for this call's arguments.
//!
//! The fee manager as a holder (fees.tl's holder model): FEE_MANAGER is in
//! every address key domain and is_fee_manager[a] is a == FEE_MANAGER. The
//! reference's balanceOf(t, FEE_MANAGER) is read as fees.tl splits it:
//! fm_balance[t] = the fee manager's obligations in t (pool reserves in t,
//! fees collected in t, and the fee escrow, tracked here from successful
//! pre_tx / post_tx calls), balance[t][FEE_MANAGER] = the rest (the surplus).
//! Their sum is the reference's balance; comparing the parts also checks
//! fees.tl's per-token solvency. FEE_MANAGER is drawn as a recipient about 1
//! time in 8 (distribute_fees validator, mint / burn / rebalance_swap to). As
//! a payer (mint and rebalance_swap sender, pre_tx fee_payer, 1 in 24) and as
//! post_tx's fee_payer (whose escrow it never has, 1 in 8) it is a probe: the
//! handler's caller contract refuses it ahead of the precompile
//! (FeeRef::op answers FeeManagerPays / FeeAccounting without calling the
//! reference, which would not revert), tl must refuse it the same way, and
//! the step counts as known.

use alloy_primitives::{Address, B256, U256, keccak256};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_precompiles::{
    RECEIVE_POLICY_GUARD_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
    error::TempoPrecompileError,
    storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
    test_util::TIP20Setup,
    tip_fee_manager::{
        IFeeManager, TipFeeManager,
        amm::{Pool, PoolKey, compute_amount_out},
    },
    tip20::{ITIP20, TIP20Token, is_tip20_prefix},
    tip20_factory::TIP20Factory,
    tip403_registry::{AuthRole, ITIP403Registry, TIP403Registry},
};
use crate::meta::{Program, StateKind, Ty};
use crate::word::U256 as TlU256;

use crate::full::{Res, b256_to_tl, reason, tl_to_addr, tl_to_b256};
use crate::{addr_to_tl, from_tl, to_tl};

/// fees.tl's states and ops (src/tables.rs).
pub fn load_fees() -> Program {
    crate::tables::FEE_MANAGER.program()
}

pub const GHOSTS: [&str; 2] = ["fee_escrow", "token_supply"];
pub const TRANSIENT: [&str; 3] = ["reservation", "two_hop", "hop"];

fn tl_bool(b: bool) -> TlU256 {
    TlU256::from_u64(b as u64)
}

pub fn pool_id(u: Address, v: Address) -> B256 {
    PoolKey::new(u, v).get_id()
}

/// Solidity mapping slot: keccak256(key . slot).
fn mslot(key: [u8; 32], slot: U256) -> U256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&key);
    b[32..].copy_from_slice(&slot.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

fn akey(a: Address) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[12..].copy_from_slice(a.as_slice());
    k
}

// TipFeeManager's storage layout (tip_fee_manager/mod.rs field order).
const SLOT_VALIDATOR_TOKENS: u64 = 0;
const SLOT_COLLECTED_FEES: u64 = 2;
const SLOT_RESERVATION: u64 = 6;
const SLOT_TWO_HOP: u64 = 7;

// ------------------------------------------------------------- universe

pub struct FeeUniverse {
    /// Actors, then probes (zero, the receive-policy guard), then tokens.
    pub addrs: Vec<Address>,
    pub n_actors: usize,
    /// pathUSD, A (USD, quoted in pathUSD), B (USD, quoted in A), E (EUR).
    pub tokens: Vec<Address>,
    /// pool_id over every ordered token pair (identical pairs included).
    pub pools: Vec<(B256, Address, Address)>,
}

impl FeeUniverse {
    pub fn keys(&self) -> Vec<TlU256> {
        let mut out = vec![TlU256::ZERO];
        let mut add = |v: TlU256| {
            if !out.contains(&v) {
                out.push(v)
            }
        };
        for a in &self.addrs {
            add(addr_to_tl(*a));
        }
        add(addr_to_tl(TIP_FEE_MANAGER_ADDRESS));
        for p in &self.pools {
            add(b256_to_tl(p.0));
        }
        out
    }

    /// Key domain of compared state cells (FEE_MANAGER included: a holder).
    pub fn domain(&self, ty: Ty) -> Vec<TlU256> {
        match ty {
            Ty::Address => {
                let mut d: Vec<TlU256> = self.addrs.iter().map(|a| addr_to_tl(*a)).collect();
                d.push(addr_to_tl(TIP_FEE_MANAGER_ADDRESS));
                d
            }
            Ty::Bytes32 => self.pools.iter().map(|p| b256_to_tl(p.0)).collect(),
            _ => vec![TlU256::ZERO],
        }
    }

    /// Key domain of extern cells: the state domain.
    pub fn ext_domain(&self, ty: Ty) -> Vec<TlU256> {
        self.domain(ty)
    }

    pub fn label(&self, ty: Ty, v: TlU256) -> String {
        match ty {
            Ty::Address => {
                let a = tl_to_addr(v);
                if a == TIP_FEE_MANAGER_ADDRESS {
                    return "FEE_MANAGER".into();
                }
                if let Some(i) = self.tokens.iter().position(|t| *t == a) {
                    return ["pathUSD", "tokA", "tokB", "tokEUR"][i].into();
                }
                match self.addrs.iter().position(|x| *x == a) {
                    Some(i) if i < self.n_actors => format!("actor{i}"),
                    _ if a.is_zero() => "zero".into(),
                    _ if a == RECEIVE_POLICY_GUARD_ADDRESS => "guard".into(),
                    _ => format!("{a}"),
                }
            }
            Ty::Bytes32 => match self.pools.iter().find(|p| b256_to_tl(p.0) == v) {
                Some(p) => format!(
                    "pool({},{})",
                    self.label(Ty::Address, addr_to_tl(p.1)),
                    self.label(Ty::Address, addr_to_tl(p.2))
                ),
                None => format!("{:?}", tl_to_b256(v)),
            },
            _ => format!("{}", from_tl(v)),
        }
    }
}

pub type Cell = (u8, TlU256, TlU256);

/// (compared cells, ghost cells) of fees.tl over the universe.
pub fn cell_lists(prog: &Program, u: &FeeUniverse) -> (Vec<Cell>, Vec<Cell>) {
    let (mut cmp, mut ghost) = (Vec::new(), Vec::new());
    for (i, s) in prog.states.iter().enumerate() {
        if s.ext {
            continue;
        }
        let d0 = if s.kind == StateKind::Scalar { vec![TlU256::ZERO] } else { u.domain(s.keys[0]) };
        let d1 = if s.kind == StateKind::Map2 { u.domain(s.keys[1]) } else { vec![TlU256::ZERO] };
        let out = if GHOSTS.contains(&s.name.as_str()) { &mut ghost } else { &mut cmp };
        for k0 in &d0 {
            for k1 in &d1 {
                out.push((i as u8, *k0, *k1));
            }
        }
    }
    (cmp, ghost)
}

pub fn cell_name(prog: &Program, u: &FeeUniverse, c: Cell) -> String {
    let s = &prog.states[c.0 as usize];
    match s.kind {
        StateKind::Scalar => s.name.clone(),
        StateKind::Map1 => format!("{}[{}]", s.name, u.label(s.keys[0], c.1)),
        StateKind::Map2 => format!("{}[{}][{}]", s.name, u.label(s.keys[0], c.1), u.label(s.keys[1], c.2)),
    }
}

// ------------------------------------------------------------- reference

pub struct FeeRef {
    pub storage: HashMapStorageProvider,
    pub fork: TempoHardfork,
    pub tokens: Vec<Address>,
    pub admin: Address,
    pub policy_admin: Address,
    /// The blacklist policy tokens A and B use.
    pub blacklist: u64,
    /// The open transaction's fee token (between a successful pre_tx and its post_tx).
    pub tx_token: Option<Address>,
    /// fees.tl's fee_escrow ghost summed per token (index into tokens): what
    /// successful pre_tx calls moved to the fee manager, less what successful
    /// post_tx calls settled. Part of the fee manager's obligations.
    pub escrow: Vec<U256>,
    /// Every address that can hold collected fees (the universe's addresses).
    pub holders: Vec<Address>,
}

#[derive(Clone, Copy, Debug)]
pub enum FeeEnv {
    /// Blacklist (set) or un-blacklist an account (actor index, or None = FEE_MANAGER).
    Blacklist { account: Option<usize>, set: bool },
    /// Pause or unpause token i.
    Pause { token: usize, pause: bool },
    /// Token i's supply filled to its cap, minted to actor holder, after
    /// (sweep) moving every other actor's balance of it to holder
    /// (precompiles::whale).
    Whale { token: usize, holder: usize, sweep: bool },
}

impl FeeRef {
    pub fn new(fork: TempoHardfork, actors: &[Address]) -> Self {
        let admin = actors[0];
        let policy_admin = Address::repeat_byte(0xa0);
        let mut storage = HashMapStorageProvider::new_with_spec(1, fork);
        let (tokens, blacklist) = StorageCtx::enter(&mut storage, || {
            let mut path = TIP20Setup::path_usd(admin)
                .with_issuer(admin)
                .with_role(admin, TIP20Token::pause_role())
                .with_role(admin, TIP20Token::unpause_role());
            let mut a = TIP20Setup::create("TokA", "TKA", admin)
                .with_salt(B256::repeat_byte(0xa1))
                .with_issuer(admin)
                .with_role(admin, TIP20Token::pause_role())
                .with_role(admin, TIP20Token::unpause_role());
            for (i, who) in actors.iter().enumerate() {
                path = path.with_mint(*who, U256::from(1_000_000_000u64 * (i as u64 + 1)));
                a = a.with_mint(*who, U256::from(2_000_000_000u64 + i as u64 * 7));
            }
            let path = path.apply()?.address();
            let a = a.apply()?.address();
            let mut b = TIP20Setup::create("TokB", "TKB", admin)
                .with_salt(B256::repeat_byte(0xb1))
                .quote_token(a)
                .with_issuer(admin)
                .with_role(admin, TIP20Token::pause_role())
                .with_role(admin, TIP20Token::unpause_role());
            let mut e = TIP20Setup::create("TokE", "TKE", admin)
                .with_salt(B256::repeat_byte(0xe1))
                .currency("EUR")
                .with_issuer(admin);
            for (i, who) in actors.iter().enumerate() {
                b = b.with_mint(*who, U256::from(3_000_000_000u64 + i as u64 * 13));
                e = e.with_mint(*who, U256::from(500_000_000u64));
            }
            let b = b.apply()?.address();
            let e = e.apply()?.address();
            let mut reg = TIP403Registry::new();
            let blacklist = reg.create_policy(
                policy_admin,
                ITIP403Registry::createPolicyCall {
                    admin: policy_admin,
                    policyType: ITIP403Registry::PolicyType::BLACKLIST,
                },
            )?;
            for t in [a, b] {
                TIP20Token::from_address(t)?
                    .change_transfer_policy_id(admin, ITIP20::changeTransferPolicyIdCall { newPolicyId: blacklist })?;
            }
            // Seed pools: (A -> pathUSD), (B -> A), (pathUSD -> A), so direct
            // and two-hop (B -> A -> pathUSD) routes exist from the start.
            let mut fm = TipFeeManager::new();
            for (u, v, amt) in [(a, path, 400_000_000u64), (b, a, 300_000_000), (path, a, 200_000_000)] {
                fm.mint(admin, u, v, U256::from(amt), actors[1 % actors.len()])?;
            }
            // Actor 3 prefers token A.
            if actors.len() > 3 {
                fm.set_validator_token(
                    actors[3],
                    IFeeManager::setValidatorTokenCall { token: a },
                    Address::repeat_byte(0xbe),
                )?;
            }
            Ok::<_, TempoPrecompileError>((vec![path, a, b, e], blacklist))
        })
        .expect("fees reference genesis");
        storage.events.clear();
        FeeRef { storage, fork, tokens, admin, policy_admin, blacklist, tx_token: None, escrow: vec![U256::ZERO; 4], holders: Vec::new() }
    }

    pub fn env(&mut self, e: FeeEnv, actors: &[Address]) -> Res {
        let (admin, pa, bl, tokens) = (self.admin, self.policy_admin, self.blacklist, self.tokens.clone());
        StorageCtx::enter(&mut self.storage, || {
            let guard = StorageCtx.checkpoint();
            let r = match e {
                FeeEnv::Blacklist { account, set } => TIP403Registry::new().modify_policy_blacklist(
                    pa,
                    ITIP403Registry::modifyPolicyBlacklistCall {
                        policyId: bl,
                        account: account.map(|i| actors[i]).unwrap_or(TIP_FEE_MANAGER_ADDRESS),
                        restricted: set,
                    },
                ),
                FeeEnv::Pause { token, pause } => TIP20Token::from_address(tokens[token]).and_then(|mut t| {
                    if pause { t.pause(admin, ITIP20::pauseCall {}) } else { t.unpause(admin, ITIP20::unpauseCall {}) }
                }),
                FeeEnv::Whale { token, holder, sweep } => {
                    crate::precompiles::whale(tokens[token], actors[holder], actors, sweep, admin)
                }
            };
            match r {
                Ok(()) => {
                    guard.commit();
                    Ok(())
                }
                Err(e) => Err(reason(&e)),
            }
        })
    }

    pub fn clear_transient(&mut self) {
        self.storage.clear_transient();
        self.tx_token = None;
    }

    /// get_validator_token(beneficiary).
    pub fn validator_token(&mut self, beneficiary: Address) -> Address {
        StorageCtx::enter(&mut self.storage, || TipFeeManager::new().get_validator_token(beneficiary))
            .expect("validator token")
    }

    /// One op; args in fees.tl's parameter order. beneficiary: the block's
    /// beneficiary for pre_tx (the hook resolves the validator token from it).
    pub fn op(&mut self, name: &str, a: &[TlU256], beneficiary: Address) -> Res {
        self.storage.events.clear();
        let ad = |i: usize| tl_to_addr(a[i]);
        let am = |i: usize| from_tl(a[i]);
        // The handler's caller contract, ahead of the precompile (fees.tl's
        // FeeManagerPays and FeeAccounting): the fee manager never pays (no
        // transaction is signed by or sponsored from it, and it never calls
        // its own ABI), and it never holds a fee escrow to settle. The chain
        // never produces these inputs; the reference is not called.
        let fm = TIP_FEE_MANAGER_ADDRESS;
        match name {
            "mint" | "rebalance_swap" | "collect_fee_pre_tx" if ad(0) == fm => return Err("FeeManagerPays".into()),
            "collect_fee_post_tx" if ad(0) == fm && !(am(4).is_zero() && am(5).is_zero()) => {
                return Err("FeeAccounting".into());
            }
            _ => {}
        }
        let r = StorageCtx::enter(&mut self.storage, || {
            let guard = StorageCtx.checkpoint();
            let mut fm = TipFeeManager::new();
            let r = match name {
                "set_validator_token" => {
                    fm.set_validator_token(ad(0), IFeeManager::setValidatorTokenCall { token: ad(1) }, ad(2))
                }
                "set_user_token" => fm.set_user_token(ad(0), IFeeManager::setUserTokenCall { token: ad(1) }),
                "distribute_fees" => fm.distribute_fees(ad(0), ad(1)),
                "mint" => fm.mint(ad(0), ad(1), ad(2), am(4), ad(5)).map(|_| ()),
                "burn" => fm.burn(ad(0), ad(1), ad(2), am(4), ad(5)).map(|_| ()),
                "rebalance_swap" => fm.rebalance_swap(ad(0), ad(1), ad(2), am(3), ad(4)).map(|_| ()),
                "collect_fee_pre_tx" => {
                    fm.collect_fee_pre_tx(ad(0), ad(1), am(3), beneficiary, !am(4).is_zero()).map(|_| ())
                }
                "collect_fee_post_tx" => fm.collect_fee_post_tx(ad(0), am(4), am(5), ad(1), ad(3)).map(|_| ()),
                other => panic!("no reference op {other}"),
            };
            match r {
                Ok(()) => {
                    guard.commit();
                    Ok(())
                }
                Err(e) => Err(reason(&e)),
            }
        });
        if name == "collect_fee_pre_tx" && r.is_ok() {
            self.tx_token = Some(ad(1));
            if let Some(i) = self.tokens.iter().position(|t| *t == ad(1)) {
                self.escrow[i] += am(3);
            }
        }
        if name == "collect_fee_post_tx"
            && r.is_ok()
            && let Some(i) = self.tokens.iter().position(|t| *t == ad(1))
        {
            self.escrow[i] = self.escrow[i].wrapping_sub(am(4) + am(5));
        }
        r
    }

    pub fn snapshot(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        let tokens = self.tokens.clone();
        let tx = self.tx_token;
        let (escrow, holders) = (self.escrow.clone(), self.holders.clone());
        StorageCtx::enter(&mut self.storage, || {
            let fm = TipFeeManager::new();
            let fmaddr = TIP_FEE_MANAGER_ADDRESS;
            // The fee manager's obligations per token: pool reserves in it,
            // fees collected in it, and the fee escrow (fees.tl's solvent,
            // per token). fees.tl splits balanceOf(t, FEE_MANAGER) into
            // fm_balance[t] (the obligations' backing) and
            // balance[t][FEE_MANAGER] (the surplus): read that split here.
            let owed: Vec<U256> = tokens
                .iter()
                .enumerate()
                .map(|(i, &t)| {
                    let mut o = escrow[i];
                    for &x in &tokens {
                        let p = fm.get_pool(tempo_precompiles::tip_fee_manager::ITIPFeeAMM::getPoolCall { userToken: t, validatorToken: x }).expect("getPool");
                        o += U256::from(p.reserve_user_token);
                        let p = fm.get_pool(tempo_precompiles::tip_fee_manager::ITIPFeeAMM::getPoolCall { userToken: x, validatorToken: t }).expect("getPool");
                        o += U256::from(p.reserve_validator_token);
                    }
                    for &v in &holders {
                        let inner = mslot(akey(v), U256::from(SLOT_COLLECTED_FEES));
                        o += StorageCtx.sload(fmaddr, mslot(akey(t), inner)).expect("sload");
                    }
                    o
                })
                .collect();
            let owed_in = |t: Address| tokens.iter().position(|x| *x == t).map(|i| owed[i]).unwrap_or(U256::ZERO);
            let hop = Address::from_slice(
                &StorageCtx.tload(fmaddr, U256::from(SLOT_TWO_HOP)).expect("tload").to_be_bytes::<32>()[12..],
            );
            let bal = |t: Address, who: Address| -> TlU256 {
                if tokens.contains(&t) {
                    to_tl(
                        TIP20Token::from_address(t)
                            .unwrap()
                            .balance_of(ITIP20::balanceOfCall { account: who })
                            .expect("balanceOf"),
                    )
                } else {
                    TlU256::ZERO
                }
            };
            cells
                .iter()
                .map(|c| {
                    let (k0, k1) = (c.1, c.2);
                    match prog.states[c.0 as usize].name.as_str() {
                        "validator_tokens" => to_tl(
                            StorageCtx
                                .sload(fmaddr, mslot(akey(tl_to_addr(k0)), U256::from(SLOT_VALIDATOR_TOKENS)))
                                .expect("sload"),
                        ),
                        "user_tokens" => addr_to_tl(
                            fm.user_tokens(IFeeManager::userTokensCall { user: tl_to_addr(k0) }).expect("userTokens"),
                        ),
                        "collected_fees" => {
                            let inner = mslot(akey(tl_to_addr(k0)), U256::from(SLOT_COLLECTED_FEES));
                            to_tl(StorageCtx.sload(fmaddr, mslot(akey(tl_to_addr(k1)), inner)).expect("sload"))
                        }
                        "reserve_user" | "reserve_validator" => {
                            let p: Pool = fm
                                .get_pool(tempo_precompiles::tip_fee_manager::ITIPFeeAMM::getPoolCall {
                                    userToken: tl_to_addr(k0),
                                    validatorToken: tl_to_addr(k1),
                                })
                                .expect("getPool");
                            let v = if prog.states[c.0 as usize].name == "reserve_user" {
                                p.reserve_user_token
                            } else {
                                p.reserve_validator_token
                            };
                            to_tl(U256::from(v))
                        }
                        "lp_supply" => to_tl(fm.get_total_supply(tl_to_b256(k0)).expect("totalSupply")),
                        "lp_balance" => {
                            to_tl(fm.get_liquidity_balances(tl_to_b256(k0), tl_to_addr(k1)).expect("liquidityBalances"))
                        }
                        "reservation" => {
                            let id = pool_id(tl_to_addr(k0), tl_to_addr(k1));
                            to_tl(StorageCtx.tload(fmaddr, mslot(id.0, U256::from(SLOT_RESERVATION))).expect("tload"))
                        }
                        "two_hop" => tl_bool(!hop.is_zero() && tx == Some(tl_to_addr(k0))),
                        "hop" => {
                            if tx == Some(tl_to_addr(k0)) {
                                addr_to_tl(hop)
                            } else {
                                TlU256::ZERO
                            }
                        }
                        // The fee manager's whole balance is fm_balance's (see ref_view).
                        "balance" if tl_to_addr(k1) == fmaddr => {
                            let t = tl_to_addr(k0);
                            to_tl(from_tl(bal(t, fmaddr)).wrapping_sub(owed_in(t)))
                        }
                        "balance" => bal(tl_to_addr(k0), tl_to_addr(k1)),
                        "fm_balance" => to_tl(owed_in(tl_to_addr(k0))),
                        other => panic!("no reference reader for fees.tl state {other}"),
                    }
                })
                .collect()
        })
    }

    /// Every extern cell of fees.tl for the next call: (state, k0, k1, value).
    pub fn externs(&mut self, prog: &Program, u: &FeeUniverse, price: &Price) -> Vec<(u8, TlU256, TlU256, TlU256)> {
        let fork = self.fork;
        StorageCtx::enter(&mut self.storage, || {
            let reg = TIP403Registry::new();
            let factory = TIP20Factory::new();
            let tok = |a: Address| if is_tip20_prefix(a) { TIP20Token::from_address(a).ok() } else { None };
            let auth = |t: Address, a: Address, role: AuthRole| -> bool {
                match tok(t) {
                    Some(t) => {
                        let p = t.transfer_policy_id().expect("policy");
                        reg.is_authorized_as(p, a, role).unwrap_or(false)
                    }
                    None => false,
                }
            };
            let quote = |t: Address| tok(t).map(|t| t.quote_token().expect("quote")).unwrap_or(Address::ZERO);
            let mut out = Vec::new();
            for (i, s) in prog.states.iter().enumerate() {
                if !s.ext {
                    continue;
                }
                let d0 = if s.kind == StateKind::Scalar { vec![TlU256::ZERO] } else { u.ext_domain(s.keys[0]) };
                let d1 = if s.kind == StateKind::Map2 { u.ext_domain(s.keys[1]) } else { vec![TlU256::ZERO] };
                for k0 in &d0 {
                    for k1 in &d1 {
                        let (a, b) = (tl_to_addr(*k0), tl_to_addr(*k1));
                        let v = match s.name.as_str() {
                            "is_fee_manager" => tl_bool(a == TIP_FEE_MANAGER_ADDRESS),
                            "is_tip20" => tl_bool(factory.is_tip20(a).expect("isTIP20")),
                            "usd" => tl_bool(tok(a).is_some_and(|t| t.currency().map(|c| c == "USD").unwrap_or(false))),
                            "token_paused" => tl_bool(tok(a).is_some_and(|t| t.paused().unwrap_or(false))),
                            "may_send" => tl_bool(auth(a, b, AuthRole::sender())),
                            "may_receive" => tl_bool(auth(a, b, AuthRole::recipient())),
                            "invalid_recipient" => tl_bool(a.is_zero() || is_tip20_prefix(a)),
                            "reserved_recipient" => tl_bool(fork.is_t6() && a == RECEIVE_POLICY_GUARD_ADDRESS),
                            "spending_limit_exceeded" => TlU256::ZERO,
                            "quote_token" => addr_to_tl(quote(a)),
                            "no_hop" => {
                                let q = quote(a);
                                tl_bool(q.is_zero() || q == b)
                            }
                            "price_out" => to_tl(price.out),
                            "price_out2" => to_tl(price.out2),
                            "rebalance_in" => to_tl(price.rebalance_in),
                            "lp_minted" => to_tl(price.lp_minted),
                            "lp_burn_user" => to_tl(price.burn_user),
                            "lp_burn_validator" => to_tl(price.burn_validator),
                            "lp_calc_fails" => tl_bool(price.calc_fails),
                            other => panic!("no reference source for extern {other}"),
                        };
                        out.push((i as u8, *k0, *k1, v));
                    }
                }
            }
            out
        })
    }

    /// The price externs for one call, by the reference's own formulas on
    /// the state before the call.
    pub fn price(&mut self, name: &str, a: &[TlU256]) -> Price {
        let ad = |i: usize| tl_to_addr(a[i]);
        let am = |i: usize| from_tl(a[i]);
        let cao = |x: U256| compute_amount_out(x).unwrap_or(U256::ZERO);
        let n = U256::from(9985u64);
        let scale = U256::from(10000u64);
        let mut p = Price::default();
        match name {
            "collect_fee_pre_tx" => {
                p.out = cao(am(3));
                p.out2 = cao(p.out);
            }
            "collect_fee_post_tx" => {
                p.out = cao(am(4));
                p.out2 = cao(p.out);
            }
            "rebalance_swap" => {
                p.rebalance_in = am(3)
                    .checked_mul(n)
                    .map(|x| x / scale)
                    .and_then(|x| x.checked_add(U256::ONE))
                    .unwrap_or(U256::ZERO);
            }
            "mint" | "burn" => {
                let (u, v) = (ad(1), ad(2));
                let id = pool_id(u, v);
                let (pool, ts) = StorageCtx::enter(&mut self.storage, || {
                    let fm = TipFeeManager::new();
                    let pool = fm
                        .get_pool(tempo_precompiles::tip_fee_manager::ITIPFeeAMM::getPoolCall {
                            userToken: u,
                            validatorToken: v,
                        })
                        .expect("getPool");
                    (pool, fm.get_total_supply(id).expect("totalSupply"))
                });
                let (ru, rv) = (U256::from(pool.reserve_user_token), U256::from(pool.reserve_validator_token));
                let amount = am(4);
                if name == "mint" {
                    if ru.is_zero() && rv.is_zero() {
                        p.lp_minted = (amount / U256::from(2u64)).saturating_sub(U256::from(1000u64));
                    } else {
                        let denom = rv + n * ru / scale;
                        if !denom.is_zero() {
                            match amount.checked_mul(ts) {
                                Some(x) => p.lp_minted = x / denom,
                                None => p.calc_fails = true,
                            }
                        }
                    }
                } else {
                    let q = |r: U256| amount.checked_mul(r).and_then(|x| x.checked_div(ts));
                    match (q(ru), q(rv)) {
                        (Some(x), Some(y)) => {
                            p.burn_user = x;
                            p.burn_validator = y;
                        }
                        _ => p.calc_fails = true,
                    }
                }
            }
            _ => {}
        }
        p
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Price {
    pub out: U256,
    pub out2: U256,
    pub rebalance_in: U256,
    pub lp_minted: U256,
    pub burn_user: U256,
    pub burn_validator: U256,
    pub calc_fails: bool,
}

// ------------------------------------------------------------- genesis
// The shim's universe and genesis; sessions are drawn by the tl0 live
// driver (src-tl/oracle/gen_fee_manager.tl).

pub fn universe(fork: TempoHardfork, actors: usize) -> (FeeUniverse, FeeRef) {
    // Plain repeated-byte addresses (none is zero, has the TIP-20 prefix,
    // is virtual or is a system precompile).
    let acts: Vec<Address> = (0..actors).map(|i| Address::repeat_byte(0x11 * (i as u8 + 1))).collect();
    let mut rf = FeeRef::new(fork, &acts);
    let mut addrs = acts.clone();
    addrs.push(Address::ZERO);
    addrs.push(RECEIVE_POLICY_GUARD_ADDRESS);
    addrs.extend(rf.tokens.iter().copied());
    rf.holders = addrs.clone();
    rf.holders.push(TIP_FEE_MANAGER_ADDRESS);
    let mut pools = Vec::new();
    for &x in &rf.tokens {
        for &y in &rf.tokens {
            pools.push((pool_id(x, y), x, y));
        }
    }
    (FeeUniverse { addrs, n_actors: actors, tokens: rf.tokens.clone(), pools }, rf)
}
