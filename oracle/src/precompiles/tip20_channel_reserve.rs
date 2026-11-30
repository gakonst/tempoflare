//! tip20_channel_reserve.tl against TIP20ChannelReserve
//! (crates/precompiles/src/tip20_channel_reserve/mod.rs) over a real TIP-20
//! token, the TIP-403 registry and TIP-1060 storage credits.
//!
//! Genesis: pathUSD, then the channel token TOKEN (0x20c0..01, USD, quote
//! pathUSD) from the factory, issuer and pause roles with ADMIN, each actor
//! minted 10^12; TOKEN's transfer policy is a blacklist (POLICY); actors 0 and
//! 2 have a TIP-1028 receive policy whose sender policy is a second blacklist
//! (RBLOCK) and whose token filter is an empty blacklist; the reserve and
//! StorageCredits are initialized. Every call runs as the dispatcher runs it:
//! preserve_storage_credits(reserve) first, under a checkpoint reverted on
//! error.
//!
//! Universe: actors 0..3 (key-derived, they sign vouchers), the zero
//! address, TOKEN, the reserve, RECEIVE_POLICY_GUARD_ADDRESS and two signer
//! keys K1, K2 (key-derived; K2 can be retired). The bytes32 words are the
//! sixteen channel ids of fixed descriptors (channel i: payer actor i / 4,
//! variant i % 4; src-tl/oracle/gen_tip20_channel_reserve.tl derives the same
//! descriptors from the index), all with expiringNonceHash CTX, the context
//! hash the shim seeds before every open (unless open_context_unset):
//!   v0: payee actor p+1, no operator, no signer, salt 0;
//!   v1: payee actor p+2, operator actor p+3, signer K1, salt 1;
//!   v2: payee actor p+1, operator actor p+3, signer K2, salt 2;
//!   v3: payee zero (p 0), TOKEN (p 1), the guard (p 2) or the payer itself
//!       (p 3), operator actor p+1, no signer, salt 3.
//!
//! Cells: balance[a] is TOKEN's balance_of(a), but 0 for the reserve, whose
//! balance is reserve_balance; held is total_supply - reserve_balance;
//! ch_open, settled, escrow (deposit - settled), headroom (U96_MAX - deposit
//! while open, else 0) and close_requested_at come from getChannelState;
//! opened_this_tx is the transient word; storage_credits is
//! storageCredits(payer).
//!
//! Externs are the reference's verdicts: paused (TOKEN's), may_receive (the
//! mint-recipient role of POLICY), transfer_forbidden (!is_transfer_authorized),
//! receive_blocked (validate_receive_policy), invalid_recipient (zero or
//! TIP-20 prefix: Recipient::validate), reserved_recipient (the guard),
//! invalid_payee (open's payee rule), is_zero, signer_retired
//! (is_retired_root of the expected signer), open_context_unset (the shim's
//! seeding), now (the timestamp, saturated to u64). voucher_ok[c] and
//! capture_above_voucher[c] are priced on the coming OP's words (EXTERNS2):
//! the voucher the shim signs for that op over (c, cumulative), checked with
//! SignatureVerifier::recover against the descriptor's expected signer; 0 for
//! every other channel.
//!
//! ENV kinds: pause (b = 1 pause, 0 unpause), blacklist (a, b: POLICY),
//! rblock (a, b: RBLOCK, the receive policies' sender blacklist), retire (a:
//! a configuration commitment, TIP-1113; once), newtx (transient storage
//! clears: opened_this_tx), context (a = sender, b = 1: the next opens of
//! that sender find no context hash), voucher (a = 0 a valid voucher, 1
//! signed by another key, 2 malformed; c = 1: b is close's
//! cumulativeAmount, else it is the capture), credits (a = payer, b =
//! channel_storage_credits[payer], raw, with the reserve's own TIP-1060
//! balance moved by the same count less one, as the reserve keeps it).
//!
//! Modelling bounds: no virtual addresses (Recipient::resolve is the
//! identity here); nobody mints to the reserve or the guard and no
//! descriptor pays the reserve; the issuer is never in RBLOCK, so a mint is
//! never diverted to the guard.

use std::collections::HashSet;

use alloy_primitives::{Address, B256, Bytes, U256, aliases::U96};
use k256::ecdsa::SigningKey;
use tempo_precompiles::{
    error::TempoPrecompileError,
    PATH_USD_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, STORAGE_CREDITS_ADDRESS, TIP20_CHANNEL_RESERVE_ADDRESS,
    preserve_storage_credits,
    signature_verifier::SignatureVerifier,
    storage::{ConfigCommitmentWriteGas, PrecompileStorageProvider, StorageCtx, hashmap::HashMapStorageProvider},
    storage_credits::StorageCredits,
    test_util::TIP20Setup,
    tip20::{ITIP20, TIP20Token, is_tip20_prefix},
    tip20_channel_reserve::{ITIP20ChannelReserve as R, TIP20ChannelReserve, slots},
    tip403_registry::{AuthRole, ITIP403Registry, TIP403Registry},
};
use tempo_primitives::TempoAddressExt;
use crate::meta::Program;
use crate::word::U256 as TlU256;

use super::{Cell, FORK, Harness, Res, Universe, call_ref, mslot, tl_addr, tl_bool, w};
use crate::full::{actor_key, key_address, reason};
use crate::{from_tl, to_tl};

pub const T0: u64 = 1_750_000_000;
const RESERVE: Address = TIP20_CHANNEL_RESERVE_ADDRESS;
const ADMIN: Address = Address::repeat_byte(0xad);
const POLICY_ADMIN: Address = Address::repeat_byte(0xa0);
pub const ACTORS: usize = 4;
pub const CHANNELS: usize = 16;
const CTX: B256 = B256::repeat_byte(0xc7);

pub fn token() -> Address {
    let mut b = [0u8; 20];
    b[0] = 0x20;
    b[1] = 0xc0;
    b[19] = 1;
    Address::from(b)
}

fn u96_max() -> U256 {
    (U256::ONE << 96) - U256::ONE
}

fn key(i: usize) -> SigningKey {
    actor_key(i)
}

pub fn actor(i: usize) -> Address {
    key_address(key(i).verifying_key())
}

/// The signer keys K1, K2.
pub fn signer(j: usize) -> Address {
    actor(10 + j)
}

/// The key of a universe signer, if it has one.
fn key_of(a: Address) -> Option<SigningKey> {
    (0..ACTORS).chain([10, 11]).find(|i| actor(*i) == a).map(key)
}

/// Channel i's descriptor (without the id), as the generator derives it.
pub fn descriptor(i: usize) -> R::ChannelDescriptor {
    let p = i / 4;
    let a = |k: usize| actor(k % ACTORS);
    let (payee, operator, signer_, salt) = match i % 4 {
        0 => (a(p + 1), Address::ZERO, Address::ZERO, 0u8),
        1 => (a(p + 2), a(p + 3), signer(0), 1),
        2 => (a(p + 1), a(p + 3), signer(1), 2),
        _ => {
            let payee = match p {
                0 => Address::ZERO,
                1 => token(),
                2 => RECEIVE_POLICY_GUARD_ADDRESS,
                _ => a(p),
            };
            (payee, a(p + 1), Address::ZERO, 3)
        }
    };
    R::ChannelDescriptor {
        payer: a(p),
        payee,
        operator,
        token: token(),
        salt: B256::with_last_byte(salt),
        authorizedSigner: signer_,
        expiringNonceHash: CTX,
    }
}

fn channel_id(d: &R::ChannelDescriptor) -> B256 {
    TIP20ChannelReserve::new()
        .compute_channel_id(R::computeChannelIdCall {
            payer: d.payer,
            payee: d.payee,
            operator: d.operator,
            token: d.token,
            salt: d.salt,
            authorizedSigner: d.authorizedSigner,
            expiringNonceHash: d.expiringNonceHash,
        })
        .expect("computeChannelId")
}

pub struct Reserve {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub policy: u64,
    pub rblock: u64,
    /// The channel ids, by index.
    pub ids: Vec<B256>,
    /// Senders whose opens find no context hash.
    pub unset: HashSet<Address>,
    /// The next voucher: (mode, close's cumulative).
    pub voucher: (u8, Option<U256>),
    /// The voucher signed for the coming op: (channel, cumulative, signature).
    pub signed: Option<(B256, U256, Bytes)>,
}

fn genesis(now: u64) -> (HashMapStorageProvider, u64, u64) {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_timestamp(U256::from(now));
    let (p, rb) = StorageCtx::enter(&mut storage, || {
        TIP20Setup::path_usd(ADMIN).with_issuer(ADMIN).apply()?;
        let mut f = TIP20Setup::factory()?;
        f.create_token_reserved_address(token(), "T", "T", "USD", PATH_USD_ADDRESS, ADMIN)?;
        let mut t = TIP20Setup::config(token())
            .with_issuer(ADMIN)
            .with_role(ADMIN, TIP20Token::pause_role())
            .with_role(ADMIN, TIP20Token::unpause_role());
        for i in 0..ACTORS {
            t = t.with_mint(actor(i), U256::from(1_000_000_000_000u64));
        }
        t.apply()?;
        let mut reg = TIP403Registry::new();
        let blacklist = |reg: &mut TIP403Registry| {
            reg.create_policy(
                POLICY_ADMIN,
                ITIP403Registry::createPolicyCall {
                    admin: POLICY_ADMIN,
                    policyType: ITIP403Registry::PolicyType::BLACKLIST,
                },
            )
        };
        let p = blacklist(&mut reg)?;
        TIP20Token::from_address(token())?
            .change_transfer_policy_id(ADMIN, ITIP20::changeTransferPolicyIdCall { newPolicyId: p })?;
        let rb = blacklist(&mut reg)?;
        let filter = blacklist(&mut reg)?;
        for i in [0, 2] {
            reg.set_receive_policy(
                actor(i),
                ITIP403Registry::setReceivePolicyCall {
                    senderPolicyId: rb,
                    tokenFilterId: filter,
                    recoveryAuthority: Address::ZERO,
                },
            )?;
        }
        StorageCredits::new().initialize()?;
        TIP20ChannelReserve::new().initialize()?;
        Ok::<_, TempoPrecompileError>((p, rb))
    })
    .expect("channel reserve genesis");
    storage.events.clear();
    (storage, p, rb)
}

pub fn universe(ids: &[B256]) -> Universe {
    let mut addrs: Vec<(Address, String)> = (0..ACTORS).map(|i| (actor(i), format!("actor{i}"))).collect();
    addrs.push((Address::ZERO, "zero".into()));
    addrs.push((token(), "token".into()));
    addrs.push((RESERVE, "reserve".into()));
    addrs.push((RECEIVE_POLICY_GUARD_ADDRESS, "guard".into()));
    addrs.push((signer(0), "k1".into()));
    addrs.push((signer(1), "k2".into()));
    let words = ids.iter().enumerate().map(|(i, id)| (to_tl(U256::from_be_bytes(id.0)), format!("ch{i}"))).collect();
    Universe { addrs, words, ids: vec![] }
}

fn b32(v: TlU256) -> B256 {
    B256::from(from_tl(v).to_be_bytes::<32>())
}

fn balance(a: Address) -> U256 {
    TIP20Token::from_address(token())
        .and_then(|t| t.balance_of(ITIP20::balanceOfCall { account: a }))
        .expect("balanceOf")
}

fn expected_signer(d: &R::ChannelDescriptor) -> Address {
    if d.authorizedSigner.is_zero() { d.payer } else { d.authorizedSigner }
}

/// A voucher over (id, cumulative): valid (mode 0), signed by another key
/// (1) or malformed (2).
fn sign_voucher(d: &R::ChannelDescriptor, id: B256, cumulative: U256, mode: u8) -> Bytes {
    if mode == 2 {
        return Bytes::from(vec![0x01u8; 3]);
    }
    let digest = TIP20ChannelReserve::new()
        .get_voucher_digest(R::getVoucherDigestCall { channelId: id, cumulativeAmount: U96::from(cumulative) })
        .expect("voucher digest");
    let signer_ = expected_signer(d);
    let k = if mode == 0 {
        key_of(signer_).unwrap_or_else(|| key(20))
    } else {
        let other = (0..ACTORS).map(actor).find(|a| *a != signer_).expect("another actor");
        key_of(other).expect("actor key")
    };
    let (sig, recid) = k.sign_prehash_recoverable(digest.as_slice()).expect("sign");
    let mut out = sig.to_bytes().to_vec();
    out.push(27 + recid.is_y_odd() as u8);
    Bytes::from(out)
}

const OPS_WITH_VOUCHER: [&str; 2] = ["settle", "close"];

impl Reserve {
    pub fn new(seed: u64) -> Self {
        let now = T0 + seed % 4096;
        let (mut storage, policy, rblock) = genesis(now);
        let ids: Vec<B256> =
            StorageCtx::enter(&mut storage, || (0..CHANNELS).map(|i| channel_id(&descriptor(i))).collect());
        let u = universe(&ids);
        Reserve { storage, u, policy, rblock, ids, unset: HashSet::new(), voucher: (0, None), signed: None }
    }

    fn index(&self, id: B256) -> Option<usize> {
        self.ids.iter().position(|x| *x == id)
    }

    /// The descriptor of channel id with the fields the op names replaced by
    /// its arguments (a mismatch computes another id, as the reference would).
    fn desc(&self, id: B256, payer: Address, payee: Option<Address>, operator: Option<Address>, signer_: Option<Address>) -> R::ChannelDescriptor {
        let mut d = self.index(id).map(descriptor).unwrap_or_else(|| descriptor(0));
        d.payer = payer;
        if let Some(p) = payee {
            d.payee = p;
        }
        if let Some(o) = operator {
            d.operator = o;
        }
        if let Some(s) = signer_ {
            d.authorizedSigner = s;
        }
        d
    }

    /// The descriptor and the voucher's cumulative amount of a settle or close.
    fn voucher_of(&self, op: &str, a: &[TlU256]) -> Option<(R::ChannelDescriptor, B256, U256)> {
        if !OPS_WITH_VOUCHER.contains(&op) || a.len() < 6 {
            return None;
        }
        let id = b32(a[4]);
        let d = self.desc(id, tl_addr(a[1]), Some(tl_addr(a[2])), Some(tl_addr(a[3])), None);
        let x = from_tl(a[5]);
        let cumulative = if op == "settle" { x } else { self.voucher.1.unwrap_or(x) };
        if cumulative > u96_max() {
            return None;
        }
        Some((d, id, cumulative))
    }

    /// Sign the coming op's voucher (once per op).
    fn prepare(&mut self, op: &str, a: &[TlU256]) {
        let Some((d, id, cumulative)) = self.voucher_of(op, a) else {
            self.signed = None;
            return;
        };
        let mode = self.voucher.0;
        let sig = StorageCtx::enter(&mut self.storage, || sign_voucher(&d, id, cumulative, mode));
        self.signed = Some((id, cumulative, sig));
    }

    fn raw_sstore(&mut self, addr: Address, slot: U256, v: U256) {
        self.storage.set_tip1060_storage_credits(false);
        PrecompileStorageProvider::sstore(&mut self.storage, addr, slot, v).expect("sstore");
        self.storage.set_tip1060_storage_credits(true);
    }
}

fn state_of(id: B256) -> R::ChannelState {
    TIP20ChannelReserve::new().get_channel_state(R::getChannelStateCall { channelId: id }).expect("getChannelState")
}

impl Harness for Reserve {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let reserve = TIP20ChannelReserve::new();
            cells
                .iter()
                .map(|c| {
                    let a = tl_addr(c.1);
                    let id = b32(c.1);
                    match prog.states[c.0 as usize].name.as_str() {
                        "balance" => w(if a == RESERVE { U256::ZERO } else { balance(a) }),
                        "held" => {
                            let t = TIP20Token::from_address(token()).and_then(|t| t.total_supply()).expect("supply");
                            w(t - balance(RESERVE))
                        }
                        "reserve_balance" => w(balance(RESERVE)),
                        "ch_open" => tl_bool(!state_of(id).deposit.is_zero()),
                        "settled" => w(U256::from(state_of(id).settled)),
                        "escrow" => {
                            let s = state_of(id);
                            w(U256::from(s.deposit) - U256::from(s.settled))
                        }
                        "headroom" => {
                            let s = state_of(id);
                            w(if s.deposit.is_zero() { U256::ZERO } else { u96_max() - U256::from(s.deposit) })
                        }
                        "close_requested_at" => w(U256::from(state_of(id).closeRequestedAt)),
                        "opened_this_tx" => {
                            let v = StorageCtx.tload(RESERVE, mslot(U256::from_be_bytes(id.0), slots::OPENED_THIS_TX));
                            tl_bool(!v.expect("tload").is_zero())
                        }
                        "storage_credits" => w(U256::from(reserve.storage_credits(a).expect("storageCredits"))),
                        other => panic!("no reference reader for tip20_channel_reserve.tl state {other}"),
                    }
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let two: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &two, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], opw: &[TlU256]) -> Vec<TlU256> {
        let op = opw.first().map(|n| crate::proto::unname(*n)).unwrap_or_default();
        let args = if opw.len() > 1 { &opw[1..] } else { &[][..] };
        self.prepare(&op, args);
        let vouch = self.voucher_of(&op, args);
        let capture = if op == "close" && args.len() >= 6 { Some(from_tl(args[5])) } else { None };
        let signed = self.signed.clone();
        let unset = self.unset.clone();
        let (policy, tok) = (self.policy, token());
        StorageCtx::enter(&mut self.storage, || {
            let t = TIP20Token::from_address(tok).expect("token");
            let reg = TIP403Registry::new();
            let ok_voucher = match (&vouch, &signed) {
                (Some((d, id, _)), Some((sid, cum, sig))) if sid == id => {
                    let digest = TIP20ChannelReserve::new()
                        .get_voucher_digest(R::getVoucherDigestCall {
                            channelId: *id,
                            cumulativeAmount: U96::from(*cum),
                        })
                        .expect("digest");
                    SignatureVerifier::new().recover(digest, sig).ok() == Some(expected_signer(d))
                }
                _ => false,
            };
            keys.iter()
                .map(|k| {
                    let (a, b) = (tl_addr(k.1), tl_addr(k.2));
                    let id = b32(k.1);
                    let this = vouch.as_ref().is_some_and(|v| v.1 == id);
                    match prog.states[k.0 as usize].name.as_str() {
                        "now" => w(U256::from(StorageCtx.timestamp().saturating_to::<u64>())),
                        name => tl_bool(match name {
                            "paused" => a == tok && t.paused().expect("paused"),
                            "may_receive" => reg.is_authorized_as(policy, a, AuthRole::mint_recipient()).expect("auth"),
                            "transfer_forbidden" => !t.is_transfer_authorized(a, b).expect("auth"),
                            "receive_blocked" => reg.validate_receive_policy(tok, a, b).expect("receive").is_some(),
                            "invalid_recipient" => a.is_zero() || a.is_tip20(),
                            "reserved_recipient" => a == RECEIVE_POLICY_GUARD_ADDRESS,
                            "invalid_payee" => {
                                a.is_zero() || is_tip20_prefix(a) || (a.is_virtual() && (b.is_zero() || b.is_virtual()))
                            }
                            "is_zero" => a.is_zero(),
                            "signer_retired" => {
                                StorageCtx.is_retired_root(if b.is_zero() { a } else { b }).expect("retired")
                            }
                            "open_context_unset" => unset.contains(&a),
                            "voucher_ok" => this && ok_voucher,
                            "capture_above_voucher" => {
                                this && capture.zip(vouch.as_ref().map(|v| v.2)).is_some_and(|(c, cum)| c > cum)
                            }
                            other => panic!("no reference source for tip20_channel_reserve.tl extern {other}"),
                        }),
                    }
                })
                .collect()
        })
    }

    fn set_time(&mut self, ts: u64) {
        self.storage.set_timestamp(U256::from(ts));
    }

    /// The channel token: the program's TOKEN.
    fn token(&self) -> TlU256 {
        crate::addr_to_tl(token())
    }

    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, c: TlU256) -> Result<(), String> {
        let on = from_tl(b) == U256::ONE;
        let (policy, rblock) = (self.policy, self.rblock);
        let edit = |s: &mut HashMapStorageProvider, f: &dyn Fn() -> Result<(), TempoPrecompileError>| {
            call_ref(s, f)
        };
        match kind {
            "pause" => edit(&mut self.storage, &|| {
                let mut t = TIP20Token::from_address(token())?;
                if on {
                    t.pause(ADMIN, ITIP20::pauseCall {})
                } else {
                    t.unpause(ADMIN, ITIP20::unpauseCall {})
                }
            }),
            "blacklist" | "rblock" => {
                let p = if kind == "blacklist" { policy } else { rblock };
                let acct = tl_addr(a);
                edit(&mut self.storage, &|| {
                    TIP403Registry::new().modify_policy_blacklist(
                        POLICY_ADMIN,
                        ITIP403Registry::modifyPolicyBlacklistCall { policyId: p, account: acct, restricted: on },
                    )
                })
            }
            "retire" => {
                let acct = tl_addr(a);
                if self.storage.config_commitment(acct).map_err(|e| reason(&e))?.is_zero() {
                    self.storage
                        .set_config_commitment(acct, B256::repeat_byte(0x77), ConfigCommitmentWriteGas::Intrinsic)
                        .map_err(|e| reason(&e))?;
                }
                Ok(())
            }
            "newtx" => {
                self.storage.clear_transient();
                Ok(())
            }
            "context" => {
                if on {
                    self.unset.insert(tl_addr(a));
                } else {
                    self.unset.remove(&tl_addr(a));
                }
                Ok(())
            }
            "voucher" => {
                let mode = from_tl(a);
                if mode > U256::from(2u8) {
                    return Err("voucher mode above 2".into());
                }
                let cum = from_tl(b);
                if from_tl(c) == U256::ONE && cum > u96_max() {
                    return Err("a cumulative amount above 2^96 - 1".into());
                }
                self.voucher = (mode.to::<u8>(), (from_tl(c) == U256::ONE).then_some(cum));
                Ok(())
            }
            "credits" => {
                let payer = tl_addr(a);
                let v = from_tl(b);
                if v > U256::from(u64::MAX >> 2) {
                    return Err("credits above 2^62".into());
                }
                let slot = mslot(U256::from_be_slice(payer.as_slice()), slots::CHANNEL_STORAGE_CREDITS);
                let rslot = StorageCredits::slot(RESERVE);
                let old = StorageCtx::enter(&mut self.storage, || StorageCtx.sload(RESERVE, slot)).expect("sload");
                let held = StorageCtx::enter(&mut self.storage, || StorageCtx.sload(STORAGE_CREDITS_ADDRESS, rslot))
                    .expect("sload");
                let backed = |x: U256| x.saturating_sub(U256::ONE);
                let r = held + backed(v) - backed(old).min(held + backed(v));
                self.raw_sstore(RESERVE, slot, v);
                self.raw_sstore(STORAGE_CREDITS_ADDRESS, rslot, r);
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let name = name.to_string();
        let a = a.to_vec();
        let over = |i: usize| from_tl(a[i]) > u96_max();
        // uint96 ABI fields: the decoder rejects them before any check.
        let abi = match name.as_str() {
            "open" | "top_up" | "settle" | "close" => over(5),
            _ => false,
        };
        if abi {
            self.signed = None;
            self.voucher = (0, None);
            return Err("AbiDecodeError".into());
        }
        // The voucher of a settle or close (signed now unless EXTERNS2 did).
        let want = self.voucher_of(&name, &a).map(|v| (v.1, v.2));
        if want.is_some() && self.signed.as_ref().map(|s| (s.0, s.1)) != want {
            self.prepare(&name, &a);
        }
        let sig = self.signed.take().map(|s| s.2).unwrap_or_default();
        let cumulative = want.map(|v| v.1).unwrap_or_default();
        self.voucher = (0, None);
        let id = if a.len() > 4 { b32(a[4]) } else { B256::ZERO };
        let ctx = |s: Address| if self.unset.contains(&s) { B256::ZERO } else { CTX };
        let u96 = |v: TlU256| U96::from(from_tl(v));
        match name.as_str() {
            "mint" => {
                let (to, amount) = (tl_addr(a[0]), from_tl(a[1]));
                call_ref(&mut self.storage, move || {
                    TIP20Token::from_address(token())?.mint(ADMIN, ITIP20::mintCall { to, amount })
                })
            }
            "open" => {
                let sender = tl_addr(a[0]);
                let d = self.desc(id, sender, Some(tl_addr(a[1])), Some(tl_addr(a[2])), Some(tl_addr(a[3])));
                let hash = ctx(sender);
                let call = R::openCall {
                    payee: d.payee,
                    operator: d.operator,
                    token: d.token,
                    deposit: u96(a[5]),
                    salt: d.salt,
                    authorizedSigner: d.authorizedSigner,
                };
                call_ref(&mut self.storage, move || {
                    let mut r = TIP20ChannelReserve::new();
                    r.set_channel_open_context_hash(hash)?;
                    preserve_storage_credits(RESERVE)?;
                    if r.open(sender, call)? != id {
                        return Err(TempoPrecompileError::Fatal("open computed another channel id".into()));
                    }
                    Ok(())
                })
            }
            "settle" => {
                let d = self.desc(id, tl_addr(a[1]), Some(tl_addr(a[2])), Some(tl_addr(a[3])), None);
                let sender = tl_addr(a[0]);
                let call = R::settleCall { descriptor: d, cumulativeAmount: U96::from(cumulative), signature: sig };
                call_ref(&mut self.storage, move || {
                    preserve_storage_credits(RESERVE)?;
                    TIP20ChannelReserve::new().settle(sender, call)
                })
            }
            "top_up" => {
                let d = self.desc(id, tl_addr(a[1]), Some(tl_addr(a[2])), None, Some(tl_addr(a[3])));
                let sender = tl_addr(a[0]);
                let call = R::topUpCall { descriptor: d, additionalDeposit: u96(a[5]) };
                call_ref(&mut self.storage, move || {
                    preserve_storage_credits(RESERVE)?;
                    TIP20ChannelReserve::new().top_up(sender, call)
                })
            }
            "request_close" | "withdraw" => {
                let id = b32(a[2]);
                let d = self.desc(id, tl_addr(a[1]), None, None, None);
                let sender = tl_addr(a[0]);
                let close = name == "request_close";
                call_ref(&mut self.storage, move || {
                    preserve_storage_credits(RESERVE)?;
                    let mut r = TIP20ChannelReserve::new();
                    if close {
                        r.request_close(sender, R::requestCloseCall { descriptor: d })
                    } else {
                        r.withdraw(sender, R::withdrawCall { descriptor: d })
                    }
                })
            }
            "close" => {
                let d = self.desc(id, tl_addr(a[1]), Some(tl_addr(a[2])), Some(tl_addr(a[3])), None);
                let sender = tl_addr(a[0]);
                let call = R::closeCall {
                    descriptor: d,
                    cumulativeAmount: U96::from(cumulative),
                    captureAmount: u96(a[5]),
                    signature: sig,
                };
                call_ref(&mut self.storage, move || {
                    preserve_storage_credits(RESERVE)?;
                    TIP20ChannelReserve::new().close(sender, call)
                })
            }
            other => panic!("no reference entry point for tip20_channel_reserve.tl op {other}"),
        }
    }
}
