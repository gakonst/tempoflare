//! tl-trie: alloy-trie's HashBuilder (the root Tempo and reth compute)
//! behind the line protocol of src-tl/store/drivers/trie.tl, for the store
//! tests. Copies stdin to stdout with each `R <root|->` line rewritten to
//! alloy's root, so `gen | tl-trie | trie` checks mpt.tl with the
//! comparison in tl; an input root other than `-` is also checked here.
//!
//!   T <name> | S | P <key> <val> | D <key> | A <addr> <nonce> <bal> <code> |
//!   K <slot> <val> | R <root|->     (hex, optional 0x, `-` empty)
//!
//! Block mode (drivers/v2_dst.tl oracle), pre-hashed keys, state kept
//! across R lines and rooted from scratch at each:
//!   H <hkey> <nonce> <bal> <codehash>   set account fields (slots kept)
//!   X <hkey>                            destroy account and its storage
//!   Z <hkey> <hslot> <val>              set slot (zero deletes)
//! Plain tries need prefix-free keys (HashBuilder has no branch values).
//! Last stderr line: `oracle roots=<n> storage_roots=<s> input_mismatch=<m>`.
use alloy_primitives::{keccak256, B256, U256};
use alloy_trie::{HashBuilder, Nibbles, TrieAccount, EMPTY_ROOT_HASH};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};

fn unhex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s == "-" {
        return Vec::new();
    }
    let s = if s.len() % 2 == 1 { format!("0{s}") } else { s.to_string() };
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn word(s: &str) -> U256 {
    let b = unhex(s);
    assert!(b.len() <= 32, "word too long");
    U256::from_be_slice(&b)
}

/// Root of sorted (key, value) leaves; None when one key prefixes another.
fn root(m: &BTreeMap<Vec<u8>, Vec<u8>>) -> Option<B256> {
    let mut hb = HashBuilder::default();
    let mut prev: Option<&Vec<u8>> = None;
    for (k, v) in m {
        if prev.is_some_and(|p| k.starts_with(p)) {
            return None;
        }
        hb.add_leaf(Nibbles::unpack(k), v);
        prev = Some(k);
    }
    Some(hb.root())
}

#[derive(Default)]
struct Acct {
    nonce: u64,
    balance: U256,
    code_hash: B256,
    slots: BTreeMap<Vec<u8>, U256>, // hashed slot -> value
}

#[derive(Default)]
struct Test {
    secure: bool,
    kv: BTreeMap<Vec<u8>, Vec<u8>>,
    accts: BTreeMap<Vec<u8>, Acct>, // hashed address -> account
    last: Option<Vec<u8>>,
    accounts: bool,
    block: bool,
}

impl Test {
    fn key(&self, k: Vec<u8>) -> Vec<u8> {
        if self.secure { keccak256(&k).to_vec() } else { k }
    }
    fn root(&self, sroots: &mut u64) -> Option<B256> {
        if !self.accounts {
            return root(&self.kv);
        }
        let mut st = BTreeMap::new();
        for (hk, a) in &self.accts {
            let s: BTreeMap<_, _> =
                a.slots.iter().filter(|(_, v)| !v.is_zero()).map(|(k, v)| (k.clone(), alloy_rlp::encode(v))).collect();
            let storage_root = root(&s)?;
            if storage_root != EMPTY_ROOT_HASH {
                *sroots += 1;
            }
            let acct = TrieAccount::new(a.nonce, a.balance, storage_root, a.code_hash);
            st.insert(hk.clone(), alloy_rlp::encode(acct));
        }
        root(&st)
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let (mut t, mut name) = (Test::default(), String::new());
    let (mut n, mut sroots, mut bad) = (0u64, 0u64, 0u64);
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let mut it = line.split_whitespace();
        let mut f = || it.next().expect("field");
        match line.split_whitespace().next() {
            Some("T") => {
                t = Test::default();
                name = line.trim_start()[1..].trim().to_string();
            }
            Some("S") => t.secure = true,
            Some("P") | Some("D") => {
                f();
                let k = t.key(unhex(f()));
                let v = line.split_whitespace().nth(2).map(unhex).unwrap_or_default();
                if v.is_empty() {
                    t.kv.remove(&k);
                } else {
                    t.kv.insert(k, v);
                }
            }
            Some("A") => {
                f();
                t.accounts = true;
                let addr = unhex(f());
                assert_eq!(addr.len(), 20, "address");
                let hk = keccak256(&addr).to_vec();
                let nonce: u64 = word(f()).try_into().expect("nonce fits u64");
                let balance = word(f());
                let code_hash = keccak256(unhex(f()));
                t.accts.insert(hk.clone(), Acct { nonce, balance, code_hash, slots: BTreeMap::new() });
                t.last = Some(hk);
            }
            Some("K") => {
                f();
                let slot = keccak256(word(f()).to_be_bytes::<32>()).to_vec();
                let v = word(f());
                let a = t.last.clone().expect("K before A");
                t.accts.get_mut(&a).unwrap().slots.insert(slot, v);
            }
            Some("H") => {
                f();
                (t.accounts, t.block) = (true, true);
                let a = t.accts.entry(unhex(f())).or_default();
                a.nonce = word(f()).try_into().expect("nonce fits u64");
                a.balance = word(f());
                a.code_hash = B256::from_slice(&unhex(f()));
            }
            Some("X") => {
                f();
                (t.accounts, t.block) = (true, true);
                t.accts.remove(&unhex(f()));
            }
            Some("Z") => {
                f();
                (t.accounts, t.block) = (true, true);
                let a = t.accts.get_mut(&unhex(f())).expect("Z before H");
                a.slots.insert(unhex(f()), word(f()));
            }
            Some("R") => {
                let want = line.split_whitespace().nth(1).unwrap_or("-");
                match t.root(&mut sroots) {
                    Some(r) => {
                        n += 1;
                        if want != "-" && unhex(want) != r.to_vec() {
                            bad += 1;
                            eprintln!("oracle mismatch {name}: input {want} alloy {r:x}");
                        }
                        writeln!(out, "R {r:x}").unwrap();
                    }
                    None => {
                        eprintln!("oracle skip {name}: a key prefixes another");
                        writeln!(out, "{line}").unwrap();
                    }
                }
                // trie.tl keeps the test (name, S) and empties the trie;
                // block mode keeps the state
                if !t.block {
                    t = Test { secure: t.secure, ..Test::default() };
                }
                continue;
            }
            _ => {}
        }
        writeln!(out, "{line}").unwrap();
    }
    out.flush().unwrap();
    eprintln!("oracle roots={n} storage_roots={sroots} input_mismatch={bad}");
}
