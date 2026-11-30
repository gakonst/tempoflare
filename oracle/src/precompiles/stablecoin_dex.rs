//! stablecoin_dex.tl (v1, the checked program) against StablecoinDEX
//! (crates/precompiles/src/stablecoin_dex/ at the pinned rev).
//!
//! Genesis: pathUSD (QUOTE, 0x20c0..00) and three tokens at reserved factory
//! addresses: BASE 0x20c0..01 and 0x20c0..02 (USD, quote pathUSD) and
//! 0x20c0..03 (EUR); actors hold wallet balances of BASE and pathUSD; BASE
//! and pathUSD each have their own TIP-403 blacklist policy; the DEX is
//! initialized with no book.
//!
//! Cells (tl's model of one book, BASE against pathUSD, order key = order id
//! - 1):
//! - base_bal / quote_bal: balance_of(user, BASE / pathUSD); the _total
//!   cells sum them over the universe;
//! - ask_rem / bid_rem[k], order_maker[k][a], order_flip[k]: get_order(k + 1)
//!   (an ask's / a bid's remaining, maker == a, is_flip; 0 when the order
//!   does not exist); ask_total sums ask_rem;
//! - bid_escrow[k] is not reference state (the DEX keeps no per-order escrow):
//!   the shim's ghost, base_to_quote(amount, tick, Up) at placement, minus each
//!   fill's quote paid to a taker, 0 once the order goes; bid_total sums it;
//! - order_seq = max(next_order_id, 1) - 1; book_keys_len = book_keys.len();
//!   book_pos[w] = the raw 1-based book_id of book word w's book (0: none).
//!   Book words: w = 1, 2, 3 is the book of token 0x20c0..0w against its
//!   quote (BOOK = 1 is BASE/pathUSD); any other word has no book.
//!
//! WITNESS (filled by the reference): create_pair book (the base's book word);
//! place_bid / place_flip_bid quote_amount = base_to_quote(amount, tick, Up)
//! (2^128 when None); cancel / cancel_stale_order refund =
//! base_to_quote(remaining, tick, Up) of a bid (0 otherwise) and
//! cancel_stale_order maker = the order's maker; swap_exact_in_bid (maker, id,
//! quote_out) = the best bid's head order and step_exact_in's output;
//! swap_exact_out_ask (maker, id, amount_in) = the best ask's head and
//! step_exact_out's input (2^128 when None). An empty side leaves id and
//! maker 0.
//!
//! Externs: paused[a] (TIP-20 paused()); base_ok / quote_ok[from][to]
//! (ensure_transfer_authorized on BASE / pathUSD); *_may_send / *_may_receive
//! (the registry's is_authorized_as under the token's policy, as
//! is_maker_authorized asks); *_wallet_short[u]: the coming OP (EXTERNS2's
//! words) pulls more of the token from u's wallet than it holds; is_tip20
//! (TIP20Factory); pair_not_usd[a] (create_pair(a) answers InvalidCurrency,
//! probed under a reverted checkpoint); price_ok is 1 (the price witnesses are
//! the reference's own values); misaligned[t] ((t - 32768) % 10 != 0).
//!
//! Modelling bounds the program names (oracle/PROTOCOL.md): a swap that would
//! walk past the head order (MultiOrderWalk) or fully fill a flip order
//! (FlipNotModelled) is answered with that name, after the checks tl makes
//! before it (evaluated on the reference: pause, pair, the taker's policy and
//! balance), without calling the reference. A swap into an empty side, the
//! reference's InsufficientLiquidity, is tl's WitnessMismatch (no head order).
//!
//! ENV kinds: genesis; pause (a = token, b = 1 pause, 0 unpause); blacklist
//! (a = token, BASE or pathUSD; b = account; c = 1 restrict, 0 clear); whale
//! (a = token, BASE or pathUSD; b = holder; c = 1: first sweep every actor's
//! wallet balance of it to the holder): the token's supply filled to its
//! u128::MAX cap, minted to the holder (precompiles::whale).

use std::collections::HashMap;

use alloy_primitives::{Address, B256, U256};
use tempo_precompiles::{
    PATH_USD_ADDRESS, STABLECOIN_DEX_ADDRESS,
    error::TempoPrecompileError,
    stablecoin_dex::{
        StablecoinDEX, slots,
        orderbook::{RoundingDirection, base_to_quote, compute_book_key, step_exact_in, step_exact_out},
    },
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
    test_util::TIP20Setup,
    tip20::{ITIP20, TIP20Token},
    tip20_factory::TIP20Factory,
    tip403_registry::{AuthRole, ITIP403Registry, TIP403Registry},
};
use crate::meta::Program;
use crate::word::U256 as TlU256;

use super::{Cell, FORK, Harness, Res, Universe, call_ref, field, mslot, sload, tl_addr, tl_bool, u, w};
use crate::{addr_to_tl, from_tl, full::reason, to_tl};

pub const T0: u64 = 1_750_000_000;
const DEX: Address = STABLECOIN_DEX_ADDRESS;
pub const ACTORS: usize = 4;
/// Order keys the universe holds; the driver asks a fresh genesis before order_seq reaches it.
pub const CAP: u64 = 40;
/// tl's tick offset: t = tick + 32768.
pub const TICK0: u64 = 32768;

pub fn token(i: u8) -> Address {
    let mut b = [0u8; 20];
    b[0] = 0x20;
    b[1] = 0xc0;
    b[19] = i;
    Address::from(b)
}

pub fn base() -> Address {
    token(1)
}

/// A book word's book key (words 1..3: token 0x20c0..0w against pathUSD).
pub fn book_key(word: TlU256) -> B256 {
    let x = from_tl(word);
    if x >= U256::from(1) && x <= U256::from(3) {
        compute_book_key(token(x.to::<u8>()), PATH_USD_ADDRESS)
    } else {
        B256::from(x.to_be_bytes::<32>())
    }
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> =
        (0..ACTORS).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
    addrs.push((DEX, "dex".into()));
    addrs.push((PATH_USD_ADDRESS, "pathUSD".into()));
    for i in 1..4u8 {
        addrs.push((token(i), format!("token{i}")));
    }
    addrs.push((Address::ZERO, "zero".into()));
    let words = (0..5u64).map(|i| (TlU256::from_u64(i), format!("book{i}"))).collect();
    let mut ids: Vec<u64> = (0..CAP + 2).collect();
    // Ticks (offset): the bounds, aligned and misaligned, past the bounds, 0.
    for t in [30758u64, 30768, 30778, 32000, 32763, 32768, 32778, 32788, 32808, 33768, 34758, 34768, 34778, 65535] {
        if !ids.contains(&t) {
            ids.push(t);
        }
    }
    ids.push(u64::MAX);
    Universe { addrs, words, ids }
}

pub struct Dex {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub now: u64,
    pub admin: Address,
    pub policy_admin: Address,
    /// The blacklist policies of BASE and pathUSD.
    pub policies: (u64, u64),
    /// bid_escrow's ghost, by order key.
    pub escrow: HashMap<u64, U256>,
}

fn genesis(now: u64) -> (HashMapStorageProvider, (u64, u64)) {
    let admin = Address::repeat_byte(0xad);
    let pa = Address::repeat_byte(0xa0);
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_timestamp(U256::from(now));
    let actors: Vec<Address> = (0..ACTORS).map(|i| Address::repeat_byte(0x11 * (i as u8 + 1))).collect();
    let pol = StorageCtx::enter(&mut storage, || {
        let mut path = TIP20Setup::path_usd(admin)
            .with_issuer(admin)
            .with_role(admin, TIP20Token::pause_role())
            .with_role(admin, TIP20Token::unpause_role());
        for (i, a) in actors.iter().enumerate() {
            path = path.with_mint(*a, U256::from(2_000_000_000u64 + 700_000_000 * i as u64));
        }
        path.apply()?;
        let mut f = TIP20Setup::factory()?;
        for (i, cur) in [(1u8, "USD"), (2, "USD"), (3, "EUR")] {
            let q = if cur == "USD" { PATH_USD_ADDRESS } else { Address::ZERO };
            f.create_token_reserved_address(token(i), "T", "T", cur, q, admin)?;
        }
        let mut b = TIP20Setup::config(base())
            .with_issuer(admin)
            .with_role(admin, TIP20Token::pause_role())
            .with_role(admin, TIP20Token::unpause_role());
        for (i, a) in actors.iter().enumerate() {
            b = b.with_mint(*a, U256::from(1_500_000_000u64 + 900_000_000 * i as u64));
        }
        b.apply()?;
        let mut reg = TIP403Registry::new();
        let mut pols = vec![];
        for t in [base(), PATH_USD_ADDRESS] {
            let p = reg.create_policy(
                pa,
                ITIP403Registry::createPolicyCall { admin: pa, policyType: ITIP403Registry::PolicyType::BLACKLIST },
            )?;
            TIP20Token::from_address(t)?
                .change_transfer_policy_id(admin, ITIP20::changeTransferPolicyIdCall { newPolicyId: p })?;
            pols.push(p);
        }
        StablecoinDEX::new().initialize()?;
        Ok::<_, TempoPrecompileError>((pols[0], pols[1]))
    })
    .expect("dex genesis");
    storage.events.clear();
    (storage, pol)
}

fn u128_of(v: TlU256) -> Option<u128> {
    let x = from_tl(v);
    (x <= U256::from(u128::MAX)).then(|| x.to::<u128>())
}

fn tick_of(v: TlU256) -> Option<i16> {
    let x = from_tl(v);
    (x <= U256::from(65535u64)).then(|| (x.to::<u64>() as i64 - TICK0 as i64) as i16)
}

fn over_u128() -> TlU256 {
    to_tl(U256::from(u128::MAX) + U256::ONE)
}

/// The head order of the best bid (is_bid) or ask of BASE/pathUSD.
fn head(is_bid: bool) -> Option<tempo_precompiles::stablecoin_dex::Order> {
    let dex = StablecoinDEX::new();
    let key = compute_book_key(base(), PATH_USD_ADDRESS);
    let slot = mslot(U256::from_be_bytes(key.0), slots::BOOKS) + U256::from(4);
    let word = sload(DEX, slot);
    let tick = field(word, if is_bid { 0 } else { 2 }, 2).to::<u16>() as i16;
    if (is_bid && tick == i16::MIN) || (!is_bid && tick == i16::MAX) || dex.books(key).ok()?.base.is_zero() {
        return None;
    }
    let level = dex.get_price_level(base(), tick, is_bid).ok()?;
    dex.get_order(level.links.head).ok()
}

fn order(key: TlU256) -> Option<tempo_precompiles::stablecoin_dex::Order> {
    let id = from_tl(key).to::<u128>() + 1;
    let o = StablecoinDEX::new().get_order(id).ok()?;
    (o.book_key() == compute_book_key(base(), PATH_USD_ADDRESS)).then_some(o)
}

fn wallet(t: Address, a: Address) -> U256 {
    TIP20Token::from_address(t).and_then(|t| t.balance_of(ITIP20::balanceOfCall { account: a })).unwrap_or_default()
}

fn internal(a: Address, t: Address) -> U256 {
    U256::from(StablecoinDEX::new().balance_of(a, t).expect("balance_of"))
}

fn authorized(t: Address, from: Address, to: Address) -> bool {
    TIP20Token::from_address(t).and_then(|t| t.ensure_transfer_authorized(from, to)).is_ok()
}

fn auth_as(t: Address, a: Address, role: AuthRole) -> bool {
    let Ok(p) = TIP20Token::from_address(t).and_then(|t| t.transfer_policy_id()) else { return false };
    TIP403Registry::new().is_authorized_as(p, a, role).unwrap_or(false)
}

fn paused(t: Address) -> bool {
    TIP20Factory::new().is_tip20(t).unwrap_or(false) && TIP20Token::from_address(t).and_then(|t| t.paused()).unwrap_or(false)
}

/// The token and amount the coming op pulls from the sender's wallet (beyond its internal balance).
fn pull(op: &str, a: &[TlU256]) -> Option<(Address, U256)> {
    let (t, i) = match op {
        "place_ask" | "place_flip_ask" => (base(), 1),
        "swap_exact_in_bid" => (base(), 3),
        "place_bid" => (PATH_USD_ADDRESS, 3),
        "place_flip_bid" => (PATH_USD_ADDRESS, 4),
        "swap_exact_out_ask" => (PATH_USD_ADDRESS, 5),
        _ => return None,
    };
    Some((t, from_tl(*a.get(i)?)))
}

/// One of stablecoin_dex.tl's cells (escrow: the ghost).
pub fn cell(name: &str, k0: TlU256, k1: TlU256, uni: &Universe, escrow: &HashMap<u64, U256>) -> TlU256 {
    let dex = StablecoinDEX::new();
    let sum = |t: Address| {
        let mut s = U256::ZERO;
        for (a, _) in &uni.addrs {
            s += internal(*a, t);
        }
        w(s)
    };
    let small = |k: TlU256| from_tl(k) <= U256::from(u64::MAX);
    let ord = |k: TlU256| if small(k) { order(k) } else { None };
    let esc = |k: TlU256| if small(k) { escrow.get(&from_tl(k).to::<u64>()).copied().unwrap_or_default() } else { U256::ZERO };
    match name {
        "base_bal" => w(internal(tl_addr(k0), base())),
        "quote_bal" => w(internal(tl_addr(k0), PATH_USD_ADDRESS)),
        "base_bal_total" => sum(base()),
        "quote_bal_total" => sum(PATH_USD_ADDRESS),
        "ask_rem" => ord(k0).filter(|o| !o.is_bid()).map(|o| w(U256::from(o.remaining()))).unwrap_or(TlU256::ZERO),
        "bid_rem" => ord(k0).filter(|o| o.is_bid()).map(|o| w(U256::from(o.remaining()))).unwrap_or(TlU256::ZERO),
        "bid_escrow" => w(esc(k0)),
        "ask_total" => {
            let mut s = U256::ZERO;
            for i in &uni.ids {
                if let Some(o) = ord(TlU256::from_u64(*i)).filter(|o| !o.is_bid()) {
                    s += U256::from(o.remaining());
                }
            }
            w(s)
        }
        "bid_total" => {
            let mut s = U256::ZERO;
            for i in &uni.ids {
                s += esc(TlU256::from_u64(*i));
            }
            w(s)
        }
        "order_maker" => tl_bool(ord(k0).is_some_and(|o| addr_to_tl(o.maker()) == k1)),
        "order_flip" => tl_bool(ord(k0).is_some_and(|o| o.is_flip())),
        "order_seq" => {
            let n = field(sload(DEX, slots::NEXT_ORDER_ID), slots::NEXT_ORDER_ID_OFFSET, 16);
            w(n.max(U256::ONE) - U256::ONE)
        }
        "book_keys_len" => u(dex.get_book_keys().expect("book_keys").len() as u64),
        "book_pos" => {
            let slot = mslot(U256::from_be_bytes(book_key(k0).0), slots::BOOKS) + U256::from(4);
            w(field(sload(DEX, slot), 4, 4))
        }
        other => panic!("no reference reader for stablecoin_dex.tl state {other}"),
    }
}

impl Dex {
    pub fn new(seed: u64) -> Self {
        let now = T0 + seed % 4096;
        let (storage, policies) = genesis(now);
        Dex {
            storage,
            u: universe(),
            now,
            admin: Address::repeat_byte(0xad),
            policy_admin: Address::repeat_byte(0xa0),
            policies,
            escrow: HashMap::new(),
        }
    }

    /// The checks tl makes before a modelling bound, on the reference.
    fn pre_bound(op: &str, a: &[TlU256]) -> Option<String> {
        let sender = tl_addr(a[0]);
        let key = compute_book_key(base(), PATH_USD_ADDRESS);
        let no_book = StablecoinDEX::new().books(key).map(|b| b.base.is_zero()).unwrap_or(true);
        let short = |t: Address, amt: U256| {
            let have = internal(sender, t);
            amt > have && wallet(t, sender) < amt - have
        };
        if op == "swap_exact_in_bid" {
            if paused(base()) {
                return Some("ContractPaused".into());
            }
            if no_book {
                return Some("PairDoesNotExist".into());
            }
            if !authorized(base(), sender, DEX) {
                return Some("PolicyForbids".into());
            }
            if short(base(), from_tl(a[3])) {
                return Some("InsufficientBalance".into());
            }
        } else {
            if paused(PATH_USD_ADDRESS) {
                return Some("ContractPaused".into());
            }
            if no_book {
                return Some("PairDoesNotExist".into());
            }
        }
        None
    }
}

fn liquidity(r: Res) -> Res {
    match r {
        Err(e) if e == "InsufficientLiquidity" => Err("WitnessMismatch".into()),
        r => r,
    }
}

impl Harness for Dex {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        let (u, esc) = (&self.u, &self.escrow);
        StorageCtx::enter(&mut self.storage, || {
            cells.iter().map(|c| cell(&prog.states[c.0 as usize].name, c.1, c.2, u, esc)).collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let keys: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &keys, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], opw: &[TlU256]) -> Vec<TlU256> {
        // The coming op's words, witness-filled as the OP will carry them.
        let mut words = opw.to_vec();
        let op = opw.first().map(|n| crate::proto::unname(*n)).unwrap_or_default();
        if !op.is_empty() {
            self.witness(prog, &op, &mut words[1..]);
        }
        let pulled = pull(&op, &words[1.min(words.len())..]);
        let sender = words.get(1).map(|s| tl_addr(*s));
        StorageCtx::enter(&mut self.storage, || {
            let short = |t: Address, who: TlU256| match (pulled, sender) {
                (Some((pt, amt)), Some(s)) if pt == t && addr_to_tl(s) == who => {
                    let have = internal(s, t);
                    amt > have && wallet(t, s) < amt - have
                }
                _ => false,
            };
            keys.iter()
                .map(|k| {
                    let (a, b) = (tl_addr(k.1), tl_addr(k.2));
                    let small = from_tl(k.1) <= U256::from(65535u64);
                    tl_bool(match prog.states[k.0 as usize].name.as_str() {
                        "paused" => paused(a),
                        "base_ok" => authorized(base(), a, b),
                        "quote_ok" => authorized(PATH_USD_ADDRESS, a, b),
                        "base_may_send" => auth_as(base(), a, AuthRole::sender()),
                        "base_may_receive" => auth_as(base(), a, AuthRole::recipient()),
                        "quote_may_send" => auth_as(PATH_USD_ADDRESS, a, AuthRole::sender()),
                        "quote_may_receive" => auth_as(PATH_USD_ADDRESS, a, AuthRole::recipient()),
                        "base_wallet_short" => short(base(), k.1),
                        "quote_wallet_short" => short(PATH_USD_ADDRESS, k.1),
                        "is_tip20" => TIP20Factory::new().is_tip20(a).unwrap_or(false),
                        "pair_not_usd" => {
                            let _g = StorageCtx.checkpoint();
                            StablecoinDEX::new().create_pair(a).err().map(|e| reason(&e)) == Some("InvalidCurrency".into())
                        }
                        "price_ok" => true,
                        "misaligned" => !small || (from_tl(k.1).to::<u64>() as i64 - TICK0 as i64) % 10 != 0,
                        other => panic!("no reference source for stablecoin_dex.tl extern {other}"),
                    })
                })
                .collect()
        })
    }

    fn witness(&mut self, _prog: &Program, op: &str, a: &mut [TlU256]) {
        let up = |amt: TlU256, tick: TlU256| match (u128_of(amt), tick_of(tick)) {
            (Some(x), Some(t)) => base_to_quote(x, t, RoundingDirection::Up).map(|q| w(U256::from(q))).unwrap_or_else(over_u128),
            _ => over_u128(),
        };
        StorageCtx::enter(&mut self.storage, || match op {
            "create_pair" => {
                let b = tl_addr(a[0]);
                a[1] = (1..4u8).find(|i| token(*i) == b).map(|i| TlU256::from_u64(i as u64)).unwrap_or(TlU256::ZERO);
            }
            "place_bid" => a[3] = up(a[1], a[2]),
            "place_flip_bid" => a[4] = up(a[1], a[2]),
            "cancel" | "cancel_stale_order" => {
                let (ki, mi, ri) = if op == "cancel" { (1, None, 2) } else { (0, Some(1), 2) };
                let small = from_tl(a[ki]) <= U256::from(u64::MAX);
                let o = if small { order(a[ki]) } else { None };
                a[ri] = match &o {
                    Some(o) if o.is_bid() => base_to_quote(o.remaining(), o.tick(), RoundingDirection::Up)
                        .map(|q| w(U256::from(q)))
                        .unwrap_or_else(over_u128),
                    _ => TlU256::ZERO,
                };
                if let Some(mi) = mi {
                    a[mi] = o.map(|o| addr_to_tl(o.maker())).unwrap_or(TlU256::ZERO);
                }
            }
            "swap_exact_in_bid" | "swap_exact_out_ask" => {
                let bid = op == "swap_exact_in_bid";
                match head(bid) {
                    Some(o) => {
                        a[1] = addr_to_tl(o.maker());
                        a[2] = TlU256::from_u64((o.order_id() - 1) as u64);
                        let step = u128_of(a[3]).and_then(|x| if bid { step_exact_in(x, &o, true) } else { step_exact_out(x, &o, false) });
                        a[5] = step.map(|s| w(U256::from(s.accumulate))).unwrap_or_else(over_u128);
                    }
                    None => {
                        a[1] = TlU256::ZERO;
                        a[2] = TlU256::ZERO;
                        a[5] = TlU256::ZERO;
                    }
                }
            }
            _ => {}
        })
    }

    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                let (s, p) = genesis(self.now);
                self.storage = s;
                self.policies = p;
                self.escrow.clear();
                Ok(())
            }
            "pause" => {
                let (t, on, admin) = (tl_addr(a), !from_tl(b).is_zero(), self.admin);
                call_ref(&mut self.storage, move || {
                    let mut tok = TIP20Token::from_address(t)?;
                    if on { tok.pause(admin, ITIP20::pauseCall {}) } else { tok.unpause(admin, ITIP20::unpauseCall {}) }
                })
            }
            "blacklist" => {
                let t = tl_addr(a);
                let p = if t == base() {
                    self.policies.0
                } else if t == PATH_USD_ADDRESS {
                    self.policies.1
                } else {
                    return Err("blacklist: token is BASE or pathUSD".into());
                };
                let (acct, on, pa) = (tl_addr(b), !from_tl(c).is_zero(), self.policy_admin);
                call_ref(&mut self.storage, move || {
                    TIP403Registry::new().modify_policy_blacklist(
                        pa,
                        ITIP403Registry::modifyPolicyBlacklistCall { policyId: p, account: acct, restricted: on },
                    )
                })
            }
            "whale" => {
                let t = tl_addr(a);
                if t != base() && t != PATH_USD_ADDRESS {
                    return Err("whale: token is BASE or pathUSD".into());
                }
                let (h, sweep, admin) = (tl_addr(b), !from_tl(c).is_zero(), self.admin);
                let actors: Vec<Address> = (0..ACTORS).map(|i| Address::repeat_byte(0x11 * (i as u8 + 1))).collect();
                call_ref(&mut self.storage, move || super::whale(t, h, &actors, sweep, admin))
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn set_time(&mut self, ts: u64) {
        self.now = ts;
        self.storage.set_timestamp(U256::from(ts));
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let ad = |i: usize| tl_addr(a[i]);
        let amt = |i: usize| u128_of(a[i]).ok_or_else(|| "AbiDecode".to_string());
        let tick = |i: usize| tick_of(a[i]).ok_or_else(|| "AbiDecode".to_string());
        let clamp = |i: usize| u128_of(a[i]).unwrap_or(u128::MAX);
        // Order keys are u64 (order id - 1 <= 2^64 - 1: ids are u128).
        let key = |i: usize| -> Result<u64, String> {
            let x = from_tl(a[i]);
            if x > U256::from(u64::MAX) { Err("AbiDecode".into()) } else { Ok(x.to::<u64>()) }
        };
        match name {
            "create_pair" => {
                let b = ad(0);
                call_ref(&mut self.storage, move || StablecoinDEX::new().create_pair(b).map(|_| ()))
            }
            "set_book_index" => {
                let x = from_tl(a[0]);
                if x > U256::from(u32::MAX) {
                    return Err("PairDoesNotExist".into());
                }
                let i = x.to::<u32>();
                call_ref(&mut self.storage, move || StablecoinDEX::new().set_book_index(i))
            }
            "place_ask" | "place_bid" | "place_flip_ask" | "place_flip_bid" => {
                let bid = name.ends_with("bid");
                let flip = name.contains("flip");
                let (s, x, t) = (ad(0), amt(1)?, tick(2)?);
                let ft = if flip { Some(tick(3)?) } else { None };
                let mut id = 0u128;
                let idr = &mut id;
                let r = call_ref(&mut self.storage, move || {
                    let mut dex = StablecoinDEX::new();
                    *idr = match ft {
                        Some(ft) => dex.place_flip(s, base(), x, bid, t, ft, false)?,
                        None => dex.place(s, base(), x, bid, t)?,
                    };
                    Ok(())
                });
                if r.is_ok() && bid {
                    let q = base_to_quote(x, t, RoundingDirection::Up).expect("escrowed");
                    self.escrow.insert((id - 1) as u64, U256::from(q));
                }
                r
            }
            "cancel" | "cancel_stale_order" => {
                let (k, s) = if name == "cancel" { (key(1)?, Some(ad(0))) } else { (key(0)?, None) };
                let r = call_ref(&mut self.storage, move || {
                    let mut dex = StablecoinDEX::new();
                    match s {
                        Some(s) => dex.cancel(s, k as u128 + 1),
                        None => dex.cancel_stale_order(k as u128 + 1),
                    }
                });
                if r.is_ok() {
                    self.escrow.remove(&k);
                }
                r
            }
            "withdraw_base" | "withdraw_quote" => {
                let t = if name == "withdraw_base" { base() } else { PATH_USD_ADDRESS };
                let (s, Some(x)) = (ad(0), u128_of(a[1])) else { return Err("InsufficientBalance".into()) };
                call_ref(&mut self.storage, move || StablecoinDEX::new().withdraw(s, t, x))
            }
            "swap_exact_in_bid" | "swap_exact_out_ask" => {
                let bid = name == "swap_exact_in_bid";
                let (s, x, lim) = (ad(0), amt(3)?, clamp(4));
                // The modelling bounds: a walk past the head, a full fill of a flip order.
                let (bound, head_o) = StorageCtx::enter(&mut self.storage, || {
                    let h = head(bid);
                    let b = match &h {
                        Some(o) if x > o.remaining() => Some("MultiOrderWalk"),
                        Some(o) if x == o.remaining() && o.is_flip() => {
                            // tl checks the price witness before FlipNotModelled.
                            let p = if bid { step_exact_in(x, o, true) } else { step_exact_out(x, o, false) };
                            if p.is_none() { Some("WitnessMismatch") } else { Some("FlipNotModelled") }
                        }
                        _ => None,
                    };
                    (b.map(|b| (b, Dex::pre_bound(name, a))), h)
                });
                if let Some((b, pre)) = bound {
                    return Err(pre.unwrap_or_else(|| b.to_string()));
                }
                let r = liquidity(call_ref(&mut self.storage, move || {
                    let mut dex = StablecoinDEX::new();
                    if bid {
                        dex.swap_exact_amount_in(s, base(), PATH_USD_ADDRESS, x, lim).map(|_| ())
                    } else {
                        dex.swap_exact_amount_out(s, PATH_USD_ADDRESS, base(), x, lim).map(|_| ())
                    }
                }));
                if let (true, Some(o)) = (r.is_ok() && bid, head_o) {
                    let k = (o.order_id() - 1) as u64;
                    let out = step_exact_in(x, &o, true).map(|s| s.accumulate).unwrap_or(0);
                    if x == o.remaining() {
                        self.escrow.remove(&k);
                    } else if let Some(e) = self.escrow.get_mut(&k) {
                        *e -= U256::from(out);
                    }
                }
                r
            }
            other => Err(format!("no op {other}")),
        }
    }
}

