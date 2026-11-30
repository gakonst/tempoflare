//! The reference behind tl-ref (src/bin/tl-ref.rs, protocol in
//! docs/ARCHITECTURE.md, Oracle): Tempo's Rust TIP-20 precompile with a real TIP-403
//! registry (tempo-precompiles, pinned in Cargo.toml), set up the way its own
//! unit tests run it, and driven only through its public entry points. The
//! drivers, the generator and the comparison with examples/tip20.tl live in
//! tempolang (src-tl/oracle/live.tl, replay.tl).
//!
//! tip20.tl reads the world it does not own through extern maps: TIP-403
//! verdicts (may_send, may_receive, may_mint_to), policy_exists, the
//! recipient predicate and the protected custody set, permit signatures,
//! the block timestamp, logo URI and quote token verdicts. Reference::externs
//! answers them from the reference itself: the verdicts are
//! TIP403Registry::is_authorized_as under the token's effective policy, so they
//! follow whitelist and blacklist edits, new and compound policies, policy
//! changes and the registry's always-authorized addresses; policy_exists is the
//! registry's own answer. Recipient::validate and check_burn_address are
//! pub(crate) in the reference, so those two predicates are rebuilt from the
//! public constants they read (zero, the TIP-20 prefix; PROTECTED, the token's
//! own address from T5, the zone portal prefix from T12).
//!
//! Between token operations a driver edits the registry as a policy admin
//! would (Reference::env: create simple and compound policies, add and remove
//! whitelist and blacklist members), which tl only sees through its externs.

use alloy_primitives::{Address, B256, U256};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use std::sync::OnceLock;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_precompiles::{
    PATH_USD_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
    error::TempoPrecompileError,
    storage::{ConfigCommitmentWriteGas, ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
    test_util::TIP20Setup,
    tip20::{IRolesAuth, ITIP20, PERMIT_TYPEHASH, PROTECTED, TIP20Token, is_tip20_prefix},
    tip20_factory::TIP20Factory,
    tip403_registry::{AuthRole, ITIP403Registry, TIP403Registry},
};
use tempo_primitives::TempoAddressExt;
use crate::meta::{Program, StateKind, Ty};
use crate::word::U256 as TlU256;

use crate::{addr_to_tl, from_tl, to_tl};

/// Role ids in the order UNIVERSE lists them; 0 is DEFAULT_ADMIN_ROLE.
pub fn role_ids() -> Vec<B256> {
    vec![
        B256::ZERO,
        TIP20Token::pause_role(),
        TIP20Token::unpause_role(),
        TIP20Token::issuer_role(),
        TIP20Token::burn_blocked_role(),
        TIP20Token::burn_at_role(),
        B256::repeat_byte(0xff),
    ]
}

/// Policy ids the generator draws: the built-ins 0 and 1, the ids the harness
/// can create (2..=9), and 10..=11, which never exist.
pub const POLICY_IDS: u64 = 12;

/// Everything a run draws keys from.
pub struct Universe {
    /// Actors first (actor 0 is the token admin), then the out-of-model probes.
    pub addrs: Vec<Address>,
    pub n_actors: usize,
    pub roles: Vec<B256>,
    pub policies: Vec<u64>,
    /// The token (an address with the TIP-20 prefix, protected from T5).
    pub token: Address,
    /// Admin of every policy the harness creates.
    pub policy_admin: Address,
}

pub fn b256_to_tl(b: B256) -> TlU256 {
    to_tl(U256::from_be_bytes(b.0))
}

pub fn tl_to_addr(v: TlU256) -> Address {
    Address::from_slice(&from_tl(v).to_be_bytes::<32>()[12..])
}

pub fn tl_to_b256(v: TlU256) -> B256 {
    B256::from(from_tl(v).to_be_bytes::<32>())
}

fn tl_bool(b: bool) -> TlU256 {
    TlU256::from_u64(b as u64)
}

impl Universe {
    /// The key values of one key type.
    pub fn domain(&self, ty: Ty) -> Vec<TlU256> {
        match ty {
            Ty::Address => self.addrs.iter().map(|a| addr_to_tl(*a)).collect(),
            // Role ids, then the logo URI ids (logo_uri_* are keyed by them).
            Ty::Bytes32 => {
                let mut d: Vec<TlU256> = self.roles.iter().map(|r| b256_to_tl(*r)).collect();
                for (id, _) in logo_uris() {
                    if !d.contains(id) {
                        d.push(*id);
                    }
                }
                d
            }
            Ty::U64 => self.policies.iter().map(|p| TlU256::from_u64(*p)).collect(),
            Ty::U256 => vec![TlU256::ZERO],
        }
    }
}

/// Out-of-model addresses: zero, pathUSD (TIP-20 prefix), the fee manager
/// (protected), the receive-policy guard (protected and, from T6, always
/// authorized by TIP-403), and a zone portal (protected from T12).
pub fn probes() -> Vec<Address> {
    let mut portal = [0u8; 20];
    portal[..12].copy_from_slice(&<Address as TempoAddressExt>::ZONE_PORTAL_PREFIX);
    portal[19] = 0x42;
    vec![Address::ZERO, PATH_USD_ADDRESS, TIP_FEE_MANAGER_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, Address::from(portal)]
}

// ------------------------------------------------------------- one cell list

/// Every cell of a program's own (non-extern) state over the universe, in a
/// fixed order: (state, k0, k1).
pub fn cell_list(prog: &Program, u: &Universe) -> Vec<(u8, TlU256, TlU256)> {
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

// --------------------------------------------------------------- the calls

/// A registry edit as the policy admin (docs/ARCHITECTURE.md's Oracle section, ENV).
#[derive(Clone, Copy, Debug)]
pub enum Env {
    CreatePolicy { whitelist: bool },
    CreateCompound { sender: u64, recipient: u64, mint: u64 },
    Modify { policy: u64, account: usize, set: bool },
}

/// Ok, or the revert reason's name.
pub type Res = Result<(), String>;

/// The reference's revert reason as a name comparable with tl's error names.
/// A checked-arithmetic Panic(0x11) is tl's UnderOverflow.
pub fn reason(err: &TempoPrecompileError) -> String {
    fn variant(d: String) -> String {
        let end = d.find(['(', ' ', '{']).unwrap_or(d.len());
        d[..end].to_string()
    }
    match err {
        TempoPrecompileError::TIP20(e) => variant(format!("{e:?}")),
        TempoPrecompileError::RolesAuthError(e) => variant(format!("{e:?}")),
        TempoPrecompileError::Panic(k) => {
            let k = format!("{k:?}");
            if k == "UnderOverflow" { k } else { format!("Panic({k})") }
        }
        // Other precompiles' errors, such as ReceivePolicyGuardError(AddressReserved(..)):
        // the inner variant's name.
        other => {
            let d = format!("{other:?}");
            match d.find('(') {
                Some(i) => variant(d[i + 1..].to_string()),
                None => d,
            }
        }
    }
}

pub struct Reference {
    pub storage: HashMapStorageProvider,
    pub token: Address,
    pub fork: TempoHardfork,
    /// (policy id, is whitelist) of every simple policy the harness created.
    pub simple: Vec<(u64, bool)>,
    /// Other factory tokens, candidates for the quote token: a USD token
    /// quoted in pathUSD, a USD token quoted in this token (completing to it
    /// cycles), and a EUR token (refused as a USD token's quote).
    pub quote_tokens: Vec<Address>,
    /// Signing keys of the actors that have one (actor_key), for permits.
    pub keys: Vec<(Address, SigningKey)>,
    /// The signature prepare_permit made for the next permit: (args, v, r, s).
    pub permit: Option<(Vec<TlU256>, u8, B256, B256)>,
}

/// How the harness signs a permit (prepare_permit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitSig {
    /// The owner's key over the exact digest the reference will build.
    Valid,
    /// Another actor's key.
    WrongKey,
    /// The owner's key over nonce + 1.
    WrongNonce,
    /// The owner's key over deadline + 1.
    WrongDeadline,
    /// The right (r, s) with v outside 27/28 (0, 1 or 29).
    BadV(u8),
    /// The right (r, s) with the other parity.
    FlipV,
}

/// The block timestamp a run starts from (the harness moves it forward).
pub const T0: u64 = 1_750_000_000;

/// The secp256k1 key of actor i, so its permits can be signed.
pub fn actor_key(i: usize) -> SigningKey {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&(0x0ac7_0000_0000_0000u64 + i as u64 + 1).to_be_bytes());
    SigningKey::from_bytes(&b.into()).expect("nonzero scalar")
}

/// The Ethereum address of a public key.
pub fn key_address(k: &VerifyingKey) -> Address {
    let p = k.to_encoded_point(false);
    Address::from_slice(&alloy_primitives::keccak256(&p.as_bytes()[1..])[12..])
}

/// The URIs set_logo_uri is called with, by tl's id (uri_id): valid ones of
/// each allowed scheme, the empty URI, bad schemes and over-long ones.
pub fn logo_uris() -> &'static [(TlU256, String)] {
    static URIS: OnceLock<Vec<(TlU256, String)>> = OnceLock::new();
    URIS.get_or_init(|| {
        let list = [
            String::new(),
            "https://tempo.xyz/logo.png".into(),
            "http://a".into(),
            "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into(),
            "data:image/png;base64,iVBORw0KGgo=".into(),
            "HTTPS://EXAMPLE.COM/A.SVG".into(),
            "javascript:alert(1)".into(),
            "ftp://x/y.png".into(),
            "no-scheme".into(),
            ":empty-scheme".into(),
            "1https://x".into(),
            "ht_tp://x".into(),
            format!("https://{}", "a".repeat(TIP20Token::MAX_LOGO_URI_BYTES - 8)),
            format!("https://{}", "a".repeat(TIP20Token::MAX_LOGO_URI_BYTES - 7)),
            format!("javascript:{}", "a".repeat(300)),
        ];
        list.into_iter().map(|u| (uri_id(&u), u)).collect()
    })
}

/// The URI string behind tl's id, if the table has it.
pub fn logo_uri_str(id: TlU256) -> Option<String> {
    logo_uris().iter().find(|(i, _)| *i == id).map(|(_, u)| u.clone())
}

/// validate_logo_uri's verdicts (tip20/mod.rs, pub(crate)), rebuilt from the
/// public MAX_LOGO_URI_BYTES and ALLOWED_LOGO_URI_SCHEMES: (too long, invalid).
pub fn logo_uri_verdicts(uri: &str) -> (bool, bool) {
    let too_long = uri.len() > TIP20Token::MAX_LOGO_URI_BYTES;
    let allowed = || {
        let Some((scheme, _)) = uri.split_once(':') else { return false };
        let mut b = scheme.bytes();
        let Some(first) = b.next() else { return false };
        first.is_ascii_alphabetic()
            && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
            && TIP20Token::ALLOWED_LOGO_URI_SCHEMES.iter().any(|a| scheme.eq_ignore_ascii_case(a))
    };
    (too_long, !too_long && !uri.is_empty() && !allowed())
}

fn word(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    w
}

/// The EIP-712 permit digest, as TIP20Token::permit builds it (inside a
/// StorageCtx; domain_separator is the token's public getter).
fn permit_digest(t: &TIP20Token, owner: Address, spender: Address, value: U256, nonce: U256, deadline: U256) -> B256 {
    let mut enc = Vec::with_capacity(192);
    enc.extend_from_slice(PERMIT_TYPEHASH.as_slice());
    enc.extend_from_slice(&word(owner));
    enc.extend_from_slice(&word(spender));
    enc.extend_from_slice(&value.to_be_bytes::<32>());
    enc.extend_from_slice(&nonce.to_be_bytes::<32>());
    enc.extend_from_slice(&deadline.to_be_bytes::<32>());
    let struct_hash = alloy_primitives::keccak256(&enc);
    let domain = t.domain_separator().expect("domainSeparator");
    alloy_primitives::keccak256([&[0x19u8, 0x01][..], domain.as_slice(), struct_hash.as_slice()].concat())
}

fn sign(key: &SigningKey, digest: B256) -> (u8, B256, B256) {
    let (sig, recid) = key.sign_prehash_recoverable(digest.as_slice()).expect("sign");
    let b = sig.to_bytes();
    (27 + recid.is_y_odd() as u8, B256::from_slice(&b[..32]), B256::from_slice(&b[32..]))
}

/// ECDSA recovery as the precompile accepts it (only v = 27/28), with k256
/// rather than the reference's own recover_signer.
fn recover(digest: B256, v: u8, r: B256, s: B256) -> Option<Address> {
    if v != 27 && v != 28 {
        return None;
    }
    let sig = Signature::from_scalars(r.0, s.0).ok()?;
    let key = VerifyingKey::recover_from_prehash(digest.as_slice(), &sig, RecoveryId::new(v == 28, false)).ok()?;
    Some(key_address(&key)).filter(|a| !a.is_zero())
}

impl Reference {
    /// A token created through the factory, admin = actor 0, with the other
    /// roles spread over actors 0..3, then two simple policies and a compound
    /// one in the registry.
    pub fn new(fork: TempoHardfork, actors: &[Address], policy_admin: Address) -> Self {
        let admin = actors[0];
        let at = |i: usize| actors[i % actors.len()];
        let mut storage = HashMapStorageProvider::new_with_spec(1, fork);
        storage.set_timestamp(U256::from(T0));
        let (token, quote_tokens) = StorageCtx::enter(&mut storage, || {
            let token = TIP20Setup::create("Oracle", "ORC", admin)
                .with_salt(B256::repeat_byte(0x5b))
                .with_issuer(admin)
                .with_issuer(at(1))
                .with_role(at(1), TIP20Token::pause_role())
                .with_role(at(2), TIP20Token::unpause_role())
                .with_role(at(2), TIP20Token::burn_blocked_role())
                .with_role(at(3), TIP20Token::burn_at_role())
                .apply()?
                .address();
            let other = |name: &'static str, salt: u8, currency: &str, quote: Address| {
                TIP20Setup::create(name, name, admin)
                    .with_salt(B256::repeat_byte(salt))
                    .currency(currency)
                    .quote_token(quote)
                    .apply()
                    .map(|t| t.address())
            };
            let quoted_in_path = other("QA", 0x61, "USD", PATH_USD_ADDRESS)?;
            let quoted_in_token = other("QB", 0x62, "USD", token)?;
            let eur = other("QE", 0x63, "EUR", PATH_USD_ADDRESS)?;
            Ok::<_, TempoPrecompileError>((token, vec![quoted_in_path, quoted_in_token, eur]))
        })
        .expect("reference token setup");
        // Frozen rewards: opt-ins and a distribution run before T7 (from T7
        // distributeReward and setRewardRecipient return at once, from T8
        // update_rewards is a no-op), so reward_balance and the token's own
        // balance hold what claimRewards pays at the fork under test. Actor 2
        // opts in to itself, actor 3 delegates to actor 0; actor 1 holds
        // nothing (tests/shim.rs counts on it).
        if actors.len() >= 4 {
            storage.set_spec(TempoHardfork::T6);
            StorageCtx::enter(&mut storage, || {
                let mut t = TIP20Token::from_address(token)?;
                // A token created from T9 keeps its policy in the registry;
                // before T9 it reads its own slot, so give it allow-all there.
                t.change_transfer_policy_id(admin, ITIP20::changeTransferPolicyIdCall { newPolicyId: 1 })?;
                for (to, amount) in [(admin, 5_000_000u64), (at(2), 1_000_003), (at(3), 2_000_000)] {
                    t.mint(admin, ITIP20::mintCall { to, amount: U256::from(amount) })?;
                }
                t.set_reward_recipient(at(2), ITIP20::setRewardRecipientCall { recipient: at(2) })?;
                t.set_reward_recipient(at(3), ITIP20::setRewardRecipientCall { recipient: admin })?;
                t.distribute_reward(admin, ITIP20::distributeRewardCall { amount: U256::from(777_777u64) })?;
                t.update_rewards(at(2))?;
                t.update_rewards(at(3))?;
                Ok::<_, TempoPrecompileError>(())
            })
            .expect("reward setup");
            storage.set_spec(fork);
            // From T14 a configuration commitment retires a root key: actor 3's.
            if fork.is_t14() {
                StorageCtx::enter(&mut storage, || {
                    StorageCtx.set_config_commitment(
                        at(3),
                        B256::repeat_byte(0x7c),
                        ConfigCommitmentWriteGas::Intrinsic,
                    )
                })
                .expect("retire actor 3's root key");
            }
        }
        let keys = (0..actors.len())
            .map(actor_key)
            .zip(actors)
            .filter(|(k, a)| key_address(k.verifying_key()) == **a)
            .map(|(k, a)| (*a, k))
            .collect();
        let mut r = Reference { storage, token, fork, simple: Vec::new(), quote_tokens, keys, permit: None };
        r.env(Env::CreatePolicy { whitelist: true }, actors, policy_admin).expect("whitelist policy");
        r.env(Env::CreatePolicy { whitelist: false }, actors, policy_admin).expect("blacklist policy");
        r.env(Env::CreateCompound { sender: 3, recipient: 2, mint: 2 }, actors, policy_admin).expect("compound policy");
        r.storage.events.clear();
        r
    }

    /// An environment step, as the policy admin. Failures (a compound policy
    /// over a compound one, a full counter) leave no write and are ignored.
    pub fn env(&mut self, e: Env, accounts: &[Address], policy_admin: Address) -> Res {
        self.storage.events.clear();
        let simple = &mut self.simple;
        StorageCtx::enter(&mut self.storage, || {
            let guard = StorageCtx.checkpoint();
            let mut reg = TIP403Registry::new();
            let r = match e {
                Env::CreatePolicy { whitelist } => {
                    let policy_type = if whitelist {
                        ITIP403Registry::PolicyType::WHITELIST
                    } else {
                        ITIP403Registry::PolicyType::BLACKLIST
                    };
                    reg.create_policy(
                        policy_admin,
                        ITIP403Registry::createPolicyCall { admin: policy_admin, policyType: policy_type },
                    )
                    .map(|id| simple.push((id, whitelist)))
                }
                Env::CreateCompound { sender, recipient, mint } => reg
                    .create_compound_policy(
                        policy_admin,
                        ITIP403Registry::createCompoundPolicyCall {
                            senderPolicyId: sender,
                            recipientPolicyId: recipient,
                            mintRecipientPolicyId: mint,
                        },
                    )
                    .map(|_| ()),
                Env::Modify { policy, account, set } => {
                    let whitelist = simple.iter().find(|p| p.0 == policy).map(|p| p.1).unwrap_or(true);
                    let account = accounts[account];
                    if whitelist {
                        reg.modify_policy_whitelist(
                            policy_admin,
                            ITIP403Registry::modifyPolicyWhitelistCall { policyId: policy, account, allowed: set },
                        )
                    } else {
                        reg.modify_policy_blacklist(
                            policy_admin,
                            ITIP403Registry::modifyPolicyBlacklistCall { policyId: policy, account, restricted: set },
                        )
                    }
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

    /// Set the block timestamp (HashMapStorageProvider::set_timestamp).
    pub fn set_timestamp(&mut self, ts: U256) {
        self.storage.set_timestamp(ts);
    }

    pub fn timestamp(&mut self) -> U256 {
        StorageCtx::enter(&mut self.storage, || StorageCtx.timestamp())
    }

    /// Sign the next permit (args as tl passes them: owner, spender, value,
    /// deadline) the way sig says, against the token's current nonce and
    /// domain separator. op("permit") then passes this (v, r, s), and
    /// externs answers permit_signature_ok by recovering it. Without a
    /// prepared signature permit carries (0, 0, 0) and the extern is false.
    pub fn prepare_permit(&mut self, args: &[TlU256], sig: PermitSig) {
        let (owner, spender, value, deadline) =
            (tl_to_addr(args[0]), tl_to_addr(args[1]), from_tl(args[2]), from_tl(args[3]));
        let token = self.token;
        let key = |a: Address| self.keys.iter().find(|k| k.0 == a).map(|k| k.1.clone());
        let owner_key =
            key(owner).unwrap_or_else(|| self.keys.first().map(|k| k.1.clone()).unwrap_or_else(|| actor_key(99)));
        let other_key = match self.keys.iter().position(|k| k.0 == owner) {
            Some(i) if self.keys.len() > 1 => self.keys[(i + 1) % self.keys.len()].1.clone(),
            _ => actor_key(98),
        };
        let (v, r, s) = StorageCtx::enter(&mut self.storage, || {
            let t = TIP20Token::from_address(token).expect("token");
            let nonce = t.nonces(ITIP20::noncesCall { owner }).expect("nonces");
            let d = |nonce: U256, deadline: U256| permit_digest(&t, owner, spender, value, nonce, deadline);
            match sig {
                PermitSig::Valid => sign(&owner_key, d(nonce, deadline)),
                PermitSig::WrongKey => sign(&other_key, d(nonce, deadline)),
                PermitSig::WrongNonce => sign(&owner_key, d(nonce.wrapping_add(U256::from(1)), deadline)),
                PermitSig::WrongDeadline => sign(&owner_key, d(nonce, deadline.wrapping_add(U256::from(1)))),
                PermitSig::BadV(v) => {
                    let (_, r, s) = sign(&owner_key, d(nonce, deadline));
                    (v, r, s)
                }
                PermitSig::FlipV => {
                    let (v, r, s) = sign(&owner_key, d(nonce, deadline));
                    (55 - v, r, s)
                }
            }
        });
        self.permit = Some((args.to_vec(), v, r, s));
    }

    pub fn policy_counter(&mut self) -> u64 {
        StorageCtx::enter(&mut self.storage, || TIP403Registry::new().policy_id_counter().expect("counter"))
    }

    /// A tl operation by name, through the reference's public entry point
    /// (the one tip20/dispatch.rs calls for that selector).
    pub fn op(&mut self, name: &str, a: &[TlU256]) -> Res {
        let token = self.token;
        self.storage.events.clear();
        // permit: the signature prepare_permit made for these arguments.
        let permit_sig = match self.permit.take() {
            Some((args, v, r, s)) if args == a => (v, r, s),
            _ => (0, B256::ZERO, B256::ZERO),
        };
        // setLogoURI takes the string; tl passes its id.
        let uri = if name == "set_logo_uri" {
            match logo_uri_str(a[1]) {
                Some(u) => u,
                None => return Err("Fault(logo URI id not in full::logo_uris)".into()),
            }
        } else {
            String::new()
        };
        let ad = |i: usize| tl_to_addr(a[i]);
        let am = |i: usize| from_tl(a[i]);
        let b = |i: usize| tl_to_b256(a[i]);
        StorageCtx::enter(&mut self.storage, || {
            let guard = StorageCtx.checkpoint();
            let mut t = TIP20Token::from_address(token).expect("token");
            let r = match name {
                "transfer" => t.transfer(ad(0), ITIP20::transferCall { to: ad(1), amount: am(2) }).map(|_| ()),
                "transfer_with_memo" => {
                    t.transfer_with_memo(ad(0), ITIP20::transferWithMemoCall { to: ad(1), amount: am(2), memo: b(3) })
                }
                "transfer_from" => t
                    .transfer_from(ad(0), ITIP20::transferFromCall { from: ad(1), to: ad(2), amount: am(3) })
                    .map(|_| ()),
                "transfer_from_with_memo" => t
                    .transfer_from_with_memo(
                        ad(0),
                        ITIP20::transferFromWithMemoCall { from: ad(1), to: ad(2), amount: am(3), memo: b(4) },
                    )
                    .map(|_| ()),
                "approve" => t.approve(ad(0), ITIP20::approveCall { spender: ad(1), amount: am(2) }).map(|_| ()),
                "mint" => t.mint(ad(0), ITIP20::mintCall { to: ad(1), amount: am(2) }),
                "mint_with_memo" => {
                    t.mint_with_memo(ad(0), ITIP20::mintWithMemoCall { to: ad(1), amount: am(2), memo: b(3) })
                }
                "burn" => t.burn(ad(0), ITIP20::burnCall { amount: am(1) }),
                "burn_with_memo" => t.burn_with_memo(ad(0), ITIP20::burnWithMemoCall { amount: am(1), memo: b(2) }),
                // tip20/dispatch.rs: burnBlocked => burn_blocked(sender, from, amount, true)
                "burn_blocked" => t.burn_blocked(ad(0), ad(1), am(2), true),
                "burn_at" => t.burn_at(ad(0), ITIP20::burnAtCall { from: ad(1), amount: am(2) }),
                "set_supply_cap" => t.set_supply_cap(ad(0), ITIP20::setSupplyCapCall { newSupplyCap: am(1) }),
                "pause" => t.pause(ad(0), ITIP20::pauseCall {}),
                "unpause" => t.unpause(ad(0), ITIP20::unpauseCall {}),
                "change_transfer_policy_id" => t.change_transfer_policy_id(
                    ad(0),
                    ITIP20::changeTransferPolicyIdCall { newPolicyId: am(1).to::<u64>() },
                ),
                "grant_role" => t.grant_role(ad(0), IRolesAuth::grantRoleCall { role: b(1), account: ad(2) }),
                "revoke_role" => t.revoke_role(ad(0), IRolesAuth::revokeRoleCall { role: b(1), account: ad(2) }),
                "renounce_role" => t.renounce_role(ad(0), IRolesAuth::renounceRoleCall { role: b(1) }),
                "set_role_admin" => {
                    t.set_role_admin(ad(0), IRolesAuth::setRoleAdminCall { role: b(1), adminRole: b(2) })
                }
                // tip20/dispatch.rs: permit => self.permit(call) (no msg.sender).
                "permit" => t.permit(ITIP20::permitCall {
                    owner: ad(0),
                    spender: ad(1),
                    value: am(2),
                    deadline: am(3),
                    v: permit_sig.0,
                    r: permit_sig.1,
                    s: permit_sig.2,
                }),
                "set_logo_uri" => t.set_logo_uri(ad(0), ITIP20::setLogoURICall { newLogoURI: uri }),
                "set_next_quote_token" => {
                    t.set_next_quote_token(ad(0), ITIP20::setNextQuoteTokenCall { newQuoteToken: ad(1) })
                }
                "complete_quote_token_update" => {
                    t.complete_quote_token_update(ad(0), ITIP20::completeQuoteTokenUpdateCall {})
                }
                "distribute_reward" => t.distribute_reward(ad(0), ITIP20::distributeRewardCall { amount: am(1) }),
                "set_reward_recipient" => {
                    t.set_reward_recipient(ad(0), ITIP20::setRewardRecipientCall { recipient: ad(1) })
                }
                "claim_rewards" => t.claim_rewards(ad(0)).map(|_| ()),
                other => panic!("no reference entry point for tl op {other}"),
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

    /// Re-grant DEFAULT_ADMIN_ROLE to the admin (a harness step, so long runs
    /// do not end with nobody able to grant): written straight to storage.
    pub fn regrant_admin(&mut self, admin: Address) {
        let token = self.token;
        StorageCtx::enter(&mut self.storage, || {
            let mut t = TIP20Token::from_address(token).expect("token");
            t.grant_role_internal(admin, B256::ZERO).expect("grant");
        });
    }

    /// One cell of tip20.tl's state, read through the reference's getters.
    fn cell(t: &TIP20Token, name: &str, k0: TlU256, k1: TlU256) -> TlU256 {
        match name {
            "balance" => to_tl(t.balance_of(ITIP20::balanceOfCall { account: tl_to_addr(k0) }).expect("balanceOf")),
            "allowance" => to_tl(
                t.allowance(ITIP20::allowanceCall { owner: tl_to_addr(k0), spender: tl_to_addr(k1) })
                    .expect("allowance"),
            ),
            "total_supply" => to_tl(t.total_supply().expect("totalSupply")),
            "supply_cap" => to_tl(t.supply_cap().expect("supplyCap")),
            "paused" => tl_bool(t.paused().expect("paused")),
            "transfer_policy_id" => TlU256::from_u64(t.transfer_policy_id().expect("transferPolicyId")),
            "roles" => tl_bool(
                t.has_role(IRolesAuth::hasRoleCall { account: tl_to_addr(k0), role: tl_to_b256(k1) }).expect("hasRole"),
            ),
            "role_admins" => {
                b256_to_tl(t.get_role_admin(IRolesAuth::getRoleAdminCall { role: tl_to_b256(k0) }).expect("roleAdmin"))
            }
            "permit_nonces" => to_tl(t.nonces(ITIP20::noncesCall { owner: tl_to_addr(k0) }).expect("nonces")),
            "logo_uri" => uri_id(&t.logo_uri().expect("logoURI")),
            "next_quote_token" => addr_to_tl(t.next_quote_token().expect("nextQuoteToken")),
            "quote_token" => addr_to_tl(t.quote_token().expect("quoteToken")),
            "reward_balance" => to_tl(t.get_user_reward_info(tl_to_addr(k0)).expect("rewardInfo").reward_balance),
            other => panic!("no reference reader for tl state {other}"),
        }
    }

    pub fn snapshot(&mut self, prog: &Program, cells: &[(u8, TlU256, TlU256)]) -> Vec<TlU256> {
        let token = self.token;
        StorageCtx::enter(&mut self.storage, || {
            let t = TIP20Token::from_address(token).expect("token");
            cells.iter().map(|c| Self::cell(&t, &prog.states[c.0 as usize].name, c.1, c.2)).collect()
        })
    }

    /// The extern cells of tip20.tl as the reference stands now:
    /// (state, k0, value) for every key of the universe.
    pub fn externs(&mut self, prog: &Program, u: &Universe) -> Vec<(u8, TlU256, TlU256)> {
        let (token, fork) = (self.token, self.fork);
        let permit = self.permit.clone();
        StorageCtx::enter(&mut self.storage, || {
            let t = TIP20Token::from_address(token).expect("token");
            let policy = t.transfer_policy_id().expect("transferPolicyId");
            let reg = TIP403Registry::new();
            let auth = |a: Address, role: AuthRole| reg.is_authorized_as(policy, a, role).unwrap_or(false);
            let mut out = Vec::new();
            for (i, s) in prog.states.iter().enumerate() {
                if !s.ext {
                    continue;
                }
                let keys = if s.kind == StateKind::Scalar { vec![TlU256::ZERO] } else { u.domain(s.keys[0]) };
                for k in keys {
                    let a = tl_to_addr(k);
                    let v = match s.name.as_str() {
                        "may_send" => tl_bool(auth(a, AuthRole::sender())),
                        "may_receive" => tl_bool(auth(a, AuthRole::recipient())),
                        "may_mint_to" => tl_bool(auth(a, AuthRole::mint_recipient())),
                        // Recipient::validate (tip20/mod.rs, pub(crate)).
                        "invalid_recipient" => tl_bool(a.is_zero() || is_tip20_prefix(a)),
                        // check_burn_address (tip20/mod.rs, private).
                        "protected" => tl_bool(
                            PROTECTED.iter().any(|(hf, list)| fork >= *hf && list.contains(&a))
                                || (fork.is_t5() && a == token)
                                || (fork.is_t12()
                                    && a.as_slice().starts_with(&<Address as TempoAddressExt>::ZONE_PORTAL_PREFIX)),
                        ),
                        // validate_inbound_or_block (tip20/mod.rs, T6+): the
                        // receive-policy guard is no recipient.
                        "reserved_recipient" => tl_bool(fork.is_t6() && a == RECEIVE_POLICY_GUARD_ADDRESS),
                        "policy_exists" => tl_bool(
                            reg.policy_exists(ITIP403Registry::policyExistsCall { policyId: from_tl(k).to::<u64>() })
                                .expect("policyExists"),
                        ),
                        // The storage provider's block timestamp (permit reads it).
                        "block_timestamp" => to_tl(StorageCtx.timestamp()),
                        // Recovery of the prepared (v, r, s) over the digest of
                        // the prepared arguments and the current nonce.
                        "permit_signature_ok" => tl_bool(permit.as_ref().is_some_and(|(args, v, r, s)| {
                            let owner = tl_to_addr(args[0]);
                            let nonce = t.nonces(ITIP20::noncesCall { owner }).expect("nonces");
                            let d = permit_digest(
                                &t,
                                owner,
                                tl_to_addr(args[1]),
                                from_tl(args[2]),
                                nonce,
                                from_tl(args[3]),
                            );
                            recover(d, *v, *r, *s) == Some(owner)
                        })),
                        // StorageCtx::is_retired_root (pub): T14+ and a nonzero
                        // configuration commitment.
                        "root_key_retired" => tl_bool(StorageCtx.is_retired_root(a).expect("isRetiredRoot")),
                        "logo_uri_too_long" => tl_bool(logo_uri_str(k).is_some_and(|s| logo_uri_verdicts(&s).0)),
                        "logo_uri_invalid" => tl_bool(logo_uri_str(k).is_some_and(|s| logo_uri_verdicts(&s).1)),
                        // set_next_quote_token's checks after the role check:
                        // not pathUSD, factory is_tip20 (pub), USD needs USD.
                        "valid_quote_token" => tl_bool(
                            token != PATH_USD_ADDRESS
                                && TIP20Factory::new().is_tip20(a).expect("isTIP20")
                                && (t.currency().expect("currency") != "USD"
                                    || TIP20Token::from_address(a).and_then(|q| q.currency()).expect("currency")
                                        == "USD"),
                        ),
                        // complete_quote_token_update's walk from next_quote_token
                        // over the public quote_token getters.
                        "quote_update_cycles" => {
                            let mut cur = t.next_quote_token().expect("nextQuoteToken");
                            let mut cycles = false;
                            for _ in 0..64 {
                                if cur == PATH_USD_ADDRESS {
                                    break;
                                }
                                if cur == token {
                                    cycles = true;
                                    break;
                                }
                                cur = TIP20Token::from_address(cur).and_then(|q| q.quote_token()).expect("quoteToken");
                            }
                            tl_bool(cycles)
                        }
                        other => panic!("no reference source for extern {other}"),
                    };
                    out.push((i as u8, k, v));
                }
            }
            out
        })
    }
}

pub fn universe(fork: TempoHardfork, actors: usize) -> (Universe, Reference) {
    // Actors are key-derived, so their permits can be signed.
    let mut addrs: Vec<Address> = (0..actors).map(|i| key_address(actor_key(i).verifying_key())).collect();
    for a in &addrs {
        assert!(!a.is_zero() && !is_tip20_prefix(*a) && !a.is_virtual(), "actor {a} is a plain address");
    }
    let policy_admin = Address::repeat_byte(0xa0);
    let rf = Reference::new(fork, &addrs, policy_admin);
    let n_actors = addrs.len();
    addrs.extend(probes());
    addrs.push(rf.token);
    addrs.extend(rf.quote_tokens.iter().copied());
    let u = Universe {
        addrs,
        n_actors,
        roles: role_ids(),
        policies: (0..POLICY_IDS).collect(),
        token: rf.token,
        policy_admin,
    };
    (u, rf)
}

/// A logo URI as tl's bytes32: 0 for the empty URI, else keccak256 of it.
pub fn uri_id(uri: &str) -> TlU256 {
    if uri.is_empty() { TlU256::ZERO } else { b256_to_tl(alloy_primitives::keccak256(uri.as_bytes())) }
}

/// tip20.tl's states and ops (src/tables.rs). The drivers set the
/// program's TOKEN constant to the token NEW returns; the shim never reads tl.
pub fn load_full() -> Program {
    crate::tables::TIP20.program()
}
