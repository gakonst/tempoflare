//! tip20_factory.tl against TIP20Factory
//! (crates/precompiles/src/tip20_factory/mod.rs at the pinned rev).
//!
//! - is_tip20[id] is TIP20Factory::is_tip20 of TIP20_PREFIX || id (prefix and
//!   code). The u64 ids are pathUSD (0), reserved ids 1, 2, 3 and 1023, the
//!   first unreserved id 1024, 2^64 - 1, and the derived id of every (actor,
//!   salt) pair, so every token a session creates is a compared cell.
//! - token_id of create_token and create_token_with_logo is WITNESS: the
//!   reference's compute_tip20_address(sender, salt) id (derived_id).
//! - Strings are bytes32 words, their keccak256: the currencies "USD", "EUR"
//!   and "", and logo URIs (valid, an unknown scheme, no scheme, 257 bytes);
//!   the shim maps each word back to its string for the call.
//! - Address modes (ENV mode: a = the quote token, b = the reserved target):
//!   0 TIP20_PREFIX || id, 1 the same bytes without the prefix (its first
//!   byte flipped), 2 address(0) (quote only). quote_has_prefix,
//!   quote_is_zero and target_has_prefix say which.
//! - usd_token[id] reads the token's own currency(); logo_uri_too_long and
//!   logo_uri_invalid are TIP20Token::validate_logo_uri's rules (length above
//!   256 bytes; a scheme outside https, http, ipfs, data) by the URI's word.
//! - New tokens are named "T", with sender (create ops) or actor 0 (reserved
//!   ops) as admin; their own state is tip20.tl's, not compared here.
//! - ENV genesis: a fresh factory (every derived id is created at most once
//!   per genesis, so the driver restarts it).

use std::collections::HashMap;

use alloy_primitives::{Address, B256, U256, keccak256};
use tempo_precompiles::{
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
    tip20::TIP20Token,
    tip20_factory::{TIP20Factory, compute_tip20_address, createTokenCall, createTokenWithLogoCall},
    tip403_registry::TIP403Registry,
};
use tempo_primitives::TempoAddressExt;

use super::{Cell, FORK, Harness, Res, Universe, call_ref, tl_addr, tl_bool, tl_u64, u};
use crate::meta::Program;
use crate::word::U256 as TlU256;
use crate::{from_tl, full::b256_to_tl};

pub const T0: u64 = 1_750_000_000;
pub const ACTORS: usize = 4;
pub const SALTS: usize = 5;

pub fn tl_b256(v: TlU256) -> B256 {
    B256::from(from_tl(v).to_be_bytes::<32>())
}

/// The strings the universe's words stand for.
pub fn strings() -> Vec<(String, &'static str)> {
    vec![
        ("USD".into(), "usd"),
        ("EUR".into(), "eur"),
        (String::new(), "empty"),
        ("https://tempo.xyz/logo.png".into(), "uri_ok"),
        ("ftp://tempo.xyz/logo.png".into(), "uri_scheme"),
        ("no scheme".into(), "uri_bare"),
        (format!("https://{}", "a".repeat(249)), "uri_long"),
    ]
}

pub fn universe() -> Universe {
    let addrs: Vec<(Address, String)> =
        (0..ACTORS).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
    let mut words: Vec<(TlU256, String)> = (0..SALTS)
        .map(|i| (b256_to_tl(B256::repeat_byte(0xe1 + i as u8)), format!("salt{i}")))
        .collect();
    for (s, label) in strings() {
        words.push((b256_to_tl(keccak256(s.as_bytes())), label.to_string()));
    }
    let mut ids: Vec<u64> = vec![0, 1, 2, 3, 1023, 1024, u64::MAX];
    for (a, _) in &addrs {
        for (s, _) in words.iter().take(SALTS) {
            let id = compute_tip20_address(*a, tl_b256(*s)).1;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    Universe { addrs, words, ids }
}

pub struct Factory {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub strings: HashMap<B256, String>,
    /// ENV mode: (quote token mode, reserved target mode).
    pub mode: (u64, u64),
}

fn genesis(now: u64) -> HashMapStorageProvider {
    let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
    storage.set_timestamp(U256::from(now));
    StorageCtx::enter(&mut storage, || {
        TIP403Registry::new().initialize()?;
        TIP20Factory::new().initialize()
    })
    .expect("factory genesis");
    storage.events.clear();
    storage
}

/// The address of id in mode (0 prefixed, 1 unprefixed, 2 zero).
fn addr_of(id: u64, mode: u64) -> Address {
    match mode {
        0 => Address::new_tip20(id),
        1 => {
            let mut b = Address::new_tip20(id).0.0;
            b[0] ^= 0xff;
            Address::from(b)
        }
        _ => Address::ZERO,
    }
}

impl Factory {
    pub fn new(seed: u64) -> Self {
        let strings = strings().into_iter().map(|(s, _)| (keccak256(s.as_bytes()), s)).collect();
        Factory { storage: genesis(T0 + seed % 4096), u: universe(), strings, mode: (0, 0) }
    }

    fn string(&self, w: TlU256) -> String {
        let b = tl_b256(w);
        self.strings.get(&b).cloned().unwrap_or_else(|| format!("{b:#x}"))
    }
}

/// TIP20Token::validate_logo_uri's verdicts on a URI: (too long, invalid).
fn logo_verdicts(s: Option<&String>) -> (bool, bool) {
    match s {
        None => (false, false),
        Some(s) => {
            let long = s.len() > TIP20Token::MAX_LOGO_URI_BYTES;
            let ok = match s.split_once(':') {
                None => false,
                Some((scheme, _)) => {
                    scheme.bytes().next().is_some_and(|c| c.is_ascii_alphabetic())
                        && scheme.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
                        && TIP20Token::ALLOWED_LOGO_URI_SCHEMES.iter().any(|a| scheme.eq_ignore_ascii_case(a))
                }
            };
            (long, !s.is_empty() && !ok)
        }
    }
}

impl Harness for Factory {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let f = TIP20Factory::new();
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "is_tip20" => tl_bool(f.is_tip20(Address::new_tip20(tl_u64(c.1))).expect("is_tip20")),
                    other => panic!("no reference reader for tip20_factory.tl state {other}"),
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        let k2: Vec<(u8, TlU256, TlU256)> = keys.iter().map(|k| (k.0, k.1, TlU256::ZERO)).collect();
        self.externs_op(prog, &k2, &[])
    }

    fn externs_op(&mut self, prog: &Program, keys: &[(u8, TlU256, TlU256)], _opw: &[TlU256]) -> Vec<TlU256> {
        let (qm, tm) = self.mode;
        let strings = self.strings.clone();
        StorageCtx::enter(&mut self.storage, || {
            keys.iter()
                .map(|k| match prog.states[k.0 as usize].name.as_str() {
                    "derived_id" => u(compute_tip20_address(tl_addr(k.1), tl_b256(k.2)).1),
                    "quote_has_prefix" => tl_bool(qm == 0),
                    "quote_is_zero" => tl_bool(qm == 2),
                    "target_has_prefix" => tl_bool(tm == 0),
                    "usd_token" => {
                        let t = Address::new_tip20(tl_u64(k.1));
                        let usd = TIP20Factory::new().is_tip20(t).expect("is_tip20")
                            && TIP20Token::from_address(t).and_then(|t| t.currency()).expect("currency") == "USD";
                        tl_bool(usd)
                    }
                    "logo_uri_too_long" => tl_bool(logo_verdicts(strings.get(&tl_b256(k.1))).0),
                    "logo_uri_invalid" => tl_bool(logo_verdicts(strings.get(&tl_b256(k.1))).1),
                    other => panic!("no reference source for tip20_factory.tl extern {other}"),
                })
                .collect()
        })
    }

    /// token_id of the create ops: the id the reference derives from (sender, salt).
    fn witness(&mut self, _prog: &Program, op: &str, args: &mut [TlU256]) {
        if op == "create_token" || op == "create_token_with_logo" {
            args[2] = u(compute_tip20_address(tl_addr(args[0]), tl_b256(args[1])).1);
        }
    }

    /// genesis (a fresh factory) and mode (a = the quote token's address
    /// mode, b = the reserved target's: 0 prefixed, 1 unprefixed, 2 zero).
    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, _c: TlU256) -> Result<(), String> {
        match kind {
            "genesis" => {
                self.storage = genesis(T0);
                Ok(())
            }
            "mode" => {
                let (q, t) = (tl_u64(a), tl_u64(b));
                if q > 2 || t > 1 {
                    return Err("mode: quote 0..2, target 0..1".into());
                }
                self.mode = (q, t);
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let name = name.to_string();
        let a = a.to_vec();
        let (qm, tm) = self.mode;
        let admin = self.u.addr(0);
        let (cur, logo) = match name.as_str() {
            "create_token_reserved_address" => (self.string(a[2]), String::new()),
            "create_token_with_logo" => (self.string(a[4]), self.string(a[5])),
            _ => (self.string(a[4]), String::new()),
        };
        call_ref(&mut self.storage, move || {
            let mut f = TIP20Factory::new();
            match name.as_str() {
                "create_token" => f
                    .create_token(
                        tl_addr(a[0]),
                        createTokenCall {
                            name: "T".into(),
                            symbol: "T".into(),
                            currency: cur,
                            quoteToken: addr_of(tl_u64(a[3]), qm),
                            admin: tl_addr(a[0]),
                            salt: tl_b256(a[1]),
                        },
                    )
                    .map(|_| ()),
                "create_token_with_logo" => f
                    .create_token_with_logo(
                        tl_addr(a[0]),
                        createTokenWithLogoCall {
                            name: "T".into(),
                            symbol: "T".into(),
                            currency: cur,
                            quoteToken: addr_of(tl_u64(a[3]), qm),
                            admin: tl_addr(a[0]),
                            salt: tl_b256(a[1]),
                            logoURI: logo,
                        },
                    )
                    .map(|_| ()),
                "create_token_reserved_address" => f
                    .create_token_reserved_address(
                        addr_of(tl_u64(a[0]), tm),
                        "T",
                        "T",
                        &cur,
                        addr_of(tl_u64(a[1]), qm),
                        admin,
                    )
                    .map(|_| ()),
                other => panic!("no reference entry point for tip20_factory.tl op {other}"),
            }
        })
    }
}
