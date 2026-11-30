//! tl-evm-ref: runs cases given in a line protocol on Tempo's EVM and prints a
//! canonical state dump. No comparison happens here: src-tl/exec/drivers/diff.tl
//! compares this output with the tl0 EVM's (src-tl/exec/drivers/statedump.tl).
//!
//! Input, one command per line (numbers are 0x hex unless noted; "-" = empty):
//!   case <label...>              starts a case (resets everything), echoed
//!   fork <Cancun|Prague|Osaka|Genesis|T0..T15>
//!   env <coinbase|number|timestamp|gaslimit|basefee|prevrandao|difficulty|excessblobgas> <v>
//!   acct <addr> <nonce> <balance> <code>
//!   slot <addr> <key> <value>
//!   tx <type|from|to|value|gas|gasprice|maxfee|maxprio|nonce|maxblobfee|data|access|key|blob|chainid> <v>
//!       (to "-" creates; "key" adds a storage key to the last "access" address;
//!       chainid: the tx's chain id, by default 1 for typed txs and none for
//!       legacy, against the chain's 1)
//!   tx auth <chain> <addr> <nonce> <y> <r> <s>   one EIP-7702 tuple (type 4 txs)
//!   run                          executes and prints the dump
//! Output per case:
//!   case <label...>
//!   invalid | status <0 ok|1 revert|2 halt> / gas <dec> / logs <dec> / log <addr> <topics..> : <data>
//!   acct <addr> <nonce dec> <balance> <codehash>      (live accounts, address order)
//!   slot <addr> <key> <value>                          (non-zero, key order)
//!   end
use alloy_consensus::{
    SignableTransaction, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy,
    transaction::{Recovered, TxEip4844Variant},
};
use alloy_eips::{
    eip2930::{AccessList, AccessListItem},
    eip7702::{Authorization, SignedAuthorization},
    eip7840::BlobParams,
};
use alloy_primitives::{Address, B256, Bytes, Log, Signature, TxKind, U256, hex, keccak256};
use evm2::{
    BaseEvmTypes, Evm, Precompiles, SpecId,
    bytecode::Bytecode,
    env::BlockEnvExt,
    ethereum::{LazyTxEip7702, TxEnvelope, ethereum_tx_registry},
    evm::{AccountInfo, InMemoryDB},
    interpreter::InstrStop,
};
use reth_evm::BlockExecutorFactory;
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufWriter, Write},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_evm::{TempoBlockExt, TempoEvmConfig, TempoEvmEnv, TempoTxEnv, tempo_execution_config};
use tempo_primitives::TempoTxEnvelope;

#[derive(Default)]
struct Tx {
    ty: u8,
    from: Address,
    to: Option<Address>,
    value: U256,
    gas: U256,
    gasprice: U256,
    maxfee: U256,
    maxprio: U256,
    nonce: U256,
    maxblobfee: U256,
    data: Bytes,
    access: Vec<AccessListItem>,
    blobs: Vec<B256>,
    auths: Vec<SignedAuthorization>,
    /// "tx chainid": the transaction's chain id (default: 1 typed, none legacy)
    chain: Option<U256>,
    /// an authorization field does not fit its type (nonce > u64, y > u8): invalid tx
    bad_auth: bool,
}

#[derive(Default)]
struct Case {
    label: String,
    fork: String,
    block: BlockEnvExt<()>,
    excess: u64,
    accts: BTreeMap<Address, (u64, U256, Bytes)>,
    slots: Vec<(Address, U256, U256)>,
    tx: Tx,
}

/// (status, gas used, logs), or None when the transaction is invalid.
type Outcome = Option<(u8, u64, Vec<Log>)>;

fn num(s: &str) -> U256 {
    let d = s.trim_start_matches("0x");
    if d.is_empty() || s == "-" { U256::ZERO } else { U256::from_str_radix(d, 16).expect("hex number") }
}
fn addr(s: &str) -> Address {
    Address::from_word(B256::from(num(s).to_be_bytes::<32>()))
}
fn bytes(s: &str) -> Bytes {
    if s == "-" { Bytes::new() } else { hex::decode(s.trim_start_matches("0x")).expect("hex bytes").into() }
}
fn u64_of(v: U256) -> Option<u64> { v.try_into().ok() }
fn u128_of(v: U256) -> Option<u128> { v.try_into().ok() }

/// The typed tx's chain id: "tx chainid" (None when it does not fit u64), else 1.
fn chain_of(t: &Tx) -> Option<u64> {
    t.chain.map_or(Some(1), u64_of)
}

fn eth_tx(t: &Tx) -> Option<TxEnvelope> {
    let (to, gas_limit, nonce, value, input) =
        (t.to.map_or(TxKind::Create, TxKind::Call), u64_of(t.gas)?, u64_of(t.nonce)?, t.value, t.data.clone());
    let access_list = AccessList(t.access.clone());
    let legacy_chain = match t.chain { None => None, Some(v) => Some(u64_of(v)?) };
    Some(match t.ty {
        0 => TxEnvelope::Legacy(TxLegacy { chain_id: legacy_chain, nonce, gas_price: u128_of(t.gasprice)?, gas_limit, to, value, input }),
        1 => TxEnvelope::Eip2930(TxEip2930 { chain_id: chain_of(t)?, nonce, gas_price: u128_of(t.gasprice)?, gas_limit, to, value, access_list, input }),
        2 => TxEnvelope::Eip1559(TxEip1559 {
            chain_id: chain_of(t)?, nonce, gas_limit, max_fee_per_gas: u128_of(t.maxfee)?,
            max_priority_fee_per_gas: u128_of(t.maxprio)?, to, value, access_list, input,
        }),
        3 => TxEnvelope::Eip4844(TxEip4844Variant::TxEip4844(TxEip4844 {
            chain_id: 1, nonce, gas_limit, max_fee_per_gas: u128_of(t.maxfee)?,
            max_priority_fee_per_gas: u128_of(t.maxprio)?, to: t.to?, value, access_list,
            blob_versioned_hashes: t.blobs.clone(), max_fee_per_blob_gas: u128_of(t.maxblobfee)?, input,
        })),
        4 => TxEnvelope::Eip7702(LazyTxEip7702::from_signed_authorizations(tx7702(t)?)),
        _ => return None,
    })
}

fn tx7702(t: &Tx) -> Option<TxEip7702> {
    if t.bad_auth {
        return None;
    }
    Some(TxEip7702 {
        chain_id: chain_of(t)?, nonce: u64_of(t.nonce)?, gas_limit: u64_of(t.gas)?, max_fee_per_gas: u128_of(t.maxfee)?,
        max_priority_fee_per_gas: u128_of(t.maxprio)?, to: t.to?, value: t.value,
        access_list: AccessList(t.access.clone()), authorization_list: t.auths.clone(), input: t.data.clone(),
    })
}

fn tempo_tx(tx: TxEnvelope, t: &Tx) -> Option<TempoTxEnv> {
    let (sig, from) = (Signature::test_signature(), t.from);
    let env = match tx {
        TxEnvelope::Legacy(t) => TempoTxEnvelope::Legacy(t.into_signed(sig)),
        TxEnvelope::Eip2930(t) => TempoTxEnvelope::Eip2930(t.into_signed(sig)),
        TxEnvelope::Eip1559(t) => TempoTxEnvelope::Eip1559(t.into_signed(sig)),
        TxEnvelope::Eip7702(_) => TempoTxEnvelope::Eip7702(tx7702(t)?.into_signed(sig)),
        _ => return None,
    };
    Some(TempoTxEnv::from(Recovered::new_unchecked(env, from)))
}

macro_rules! execute {
    ($evm:expr, $tx:expr, $post:expr) => {
        match $evm.transact($tx) {
            Ok(pending) => {
                let Ok(r) = pending.commit_with($post);
                let status = if r.status { 0 } else if matches!(r.stop, InstrStop::Revert) { 1 } else { 2 };
                Some((status, r.tx_gas_used(), r.logs.clone()))
            }
            Err(e) => {
                eprintln!("invalid: {e}");
                None
            }
        }
    };
}

fn run(c: &Case, out: &mut impl Write) -> io::Result<()> {
    let mut db = InMemoryDB::default();
    for (a, (nonce, balance, code)) in &c.accts {
        let mut info = AccountInfo::default().with_code(Bytecode::from_stored(code.clone()));
        info.nonce = *nonce;
        info.balance = *balance;
        db.insert_account_info(a, info);
    }
    for (a, k, v) in &c.slots {
        db.insert_account_storage(a, k, v);
    }
    let mut post = db.clone();
    let tx = eth_tx(&c.tx);
    let outcome: Outcome = match c.fork.as_str() {
        "Cancun" | "Prague" | "Osaka" => {
            let (spec, bp) = match c.fork.as_str() {
                "Cancun" => (SpecId::CANCUN, BlobParams::cancun()),
                "Prague" => (SpecId::PRAGUE, BlobParams::prague()),
                _ => (SpecId::OSAKA, BlobParams::osaka()),
            };
            let mut block = c.block;
            block.blob_basefee = U256::from(bp.calc_blob_fee(c.excess));
            let mut evm = Evm::<BaseEvmTypes>::new(spec, block, ethereum_tx_registry(spec), db, Precompiles::base(spec));
            match tx {
                Some(tx) => execute!(evm, &Recovered::new_unchecked(tx, c.tx.from), &mut post),
                None => None,
            }
        }
        f => {
            // Tempo hardforks, configured as the node's TempoEvmConfig::resolved_env does.
            let spec: TempoHardfork = f.parse().unwrap_or_else(|_| panic!("unknown fork {f}"));
            let mut version = *tempo_execution_config(spec, 1).version();
            version.tx_gas_limit_cap = spec.tx_gas_limit_cap().unwrap_or(u64::MAX);
            let block = c.block.with_ext(TempoBlockExt::default());
            let mut evm = TempoEvmConfig::moderato().evm_with_env(db, TempoEvmEnv { spec, version, block });
            match tx.and_then(|tx| tempo_tx(tx, &c.tx)) {
                Some(tx) => execute!(evm, &Recovered::new_unchecked(tx, c.tx.from), &mut post),
                None => None,
            }
        }
    };
    writeln!(out, "case {}", c.label)?;
    match outcome {
        None => writeln!(out, "invalid")?,
        Some((status, gas, logs)) => {
            writeln!(out, "status {status}\ngas {gas}\nlogs {}", logs.len())?;
            for l in &logs {
                write!(out, "log {}", hex::encode(l.address))?;
                for t in l.topics() {
                    write!(out, " {}", hex::encode(t))?;
                }
                writeln!(out, " : {}", hex::encode(&l.data.data))?;
            }
        }
    }
    let empty = keccak256([]);
    let accounts: BTreeMap<_, _> =
        post.cache.accounts.iter().filter_map(|(a, i)| i.as_ref().map(|i| (*a, i))).collect();
    for (a, info) in accounts {
        let ch = if info.code_hash == B256::ZERO { empty } else { info.code_hash };
        writeln!(out, "acct {} {} {:#x} {}", hex::encode(a), info.nonce, info.balance, hex::encode(ch))?;
        let slots: BTreeMap<U256, U256> = post.cache.storage.get(&a).into_iter()
            .flat_map(|s| s.slots.iter()).filter(|(_, v)| !v.is_zero()).map(|(k, v)| (*k, *v)).collect();
        for (k, v) in slots {
            writeln!(out, "slot {} {k:#x} {v:#x}", hex::encode(a))?;
        }
    }
    writeln!(out, "end")
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = BufWriter::new(io::stdout().lock());
    let mut c = Case::default();
    for line in stdin.lock().lines() {
        let line = line?;
        let w: Vec<&str> = line.split_whitespace().collect();
        let Some(&cmd) = w.first() else { continue };
        let arg = |i: usize| w.get(i).copied().unwrap_or("-");
        match cmd {
            "case" => c = Case { label: w[1..].join(" "), ..Case::default() },
            "fork" => c.fork = arg(1).to_string(),
            "env" => {
                let v = num(arg(2));
                let b = &mut c.block;
                match arg(1) {
                    "coinbase" => b.beneficiary = addr(arg(2)),
                    "number" => b.number = v,
                    "timestamp" => b.timestamp = v,
                    "gaslimit" => b.gas_limit = v,
                    "basefee" => b.basefee = v,
                    "prevrandao" => b.prevrandao = v,
                    "difficulty" => b.difficulty = v,
                    "excessblobgas" => c.excess = u64_of(v).unwrap_or(u64::MAX),
                    k => panic!("unknown env {k}"),
                }
            }
            "acct" => {
                c.accts.insert(addr(arg(1)), (u64_of(num(arg(2))).expect("nonce"), num(arg(3)), bytes(arg(4))));
            }
            "slot" => c.slots.push((addr(arg(1)), num(arg(2)), num(arg(3)))),
            "tx" => {
                let (t, s) = (&mut c.tx, arg(2));
                match arg(1) {
                    "type" => t.ty = u64_of(num(s)).unwrap_or(255).min(255) as u8,
                    "from" => t.from = addr(s),
                    "to" => t.to = (s != "-").then(|| addr(s)),
                    "value" => t.value = num(s),
                    "gas" => t.gas = num(s),
                    "gasprice" => t.gasprice = num(s),
                    "maxfee" => t.maxfee = num(s),
                    "maxprio" => t.maxprio = num(s),
                    "nonce" => t.nonce = num(s),
                    "maxblobfee" => t.maxblobfee = num(s),
                    "data" => t.data = bytes(s),
                    "access" => t.access.push(AccessListItem { address: addr(s), storage_keys: vec![] }),
                    "key" => t.access.last_mut().expect("key before access").storage_keys.push(B256::from(num(s).to_be_bytes::<32>())),
                    "blob" => t.blobs.push(B256::from(num(s).to_be_bytes::<32>())),
                    "chainid" => t.chain = Some(num(s)),
                    "auth" => {
                        let (nonce, y) = (u64_of(num(arg(4))), u64_of(num(arg(5))).filter(|y| *y <= 255));
                        t.bad_auth |= nonce.is_none() || y.is_none();
                        let inner = Authorization { chain_id: num(arg(2)), address: addr(arg(3)), nonce: nonce.unwrap_or(0) };
                        t.auths.push(SignedAuthorization::new_unchecked(inner, y.unwrap_or(0) as u8, num(arg(6)), num(arg(7))));
                    }
                    k => panic!("unknown tx field {k}"),
                }
            }
            "run" => {
                run(&c, &mut out)?;
                out.flush()?;
            }
            k => panic!("unknown command {k}"),
        }
    }
    Ok(())
}
