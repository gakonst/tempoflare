//! current_committee.tl against CurrentCommittee (TIP-1070,
//! crates/precompiles/src/current_committee/mod.rs).
//!
//! - ids (bytes32) is the id of a committee from LISTS: 0 for the empty list
//!   (genesis), else keccak256 of the public keys' concatenation. The cell is
//!   read through get_committee_members and hashed the same way, so a list
//!   outside LISTS still compares by content.
//! - The universe's bytes32 words are the ids of LISTS (the empty list's
//!   first); its u64 ids are epochs at the edges, which the generator draws.
//!
//! The draw is the tl0 live driver's (src-tl/oracle/gen_current_committee.tl).

use crate::meta::Program;
use crate::word::U256 as TlU256;
use alloy_primitives::{Address, B256, keccak256};
use tempo_precompiles::{
    current_committee::{CurrentCommittee, ICurrentCommittee},
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
};

use super::{Cell, FORK, Harness, Res, Universe, call_ref, tl_addr, tl_u64, u};
use crate::full::b256_to_tl;

fn key(i: u8) -> B256 {
    B256::repeat_byte(0xc0 + i)
}

/// The committees the generator draws from, by public-key bytes.
pub fn lists() -> Vec<Vec<B256>> {
    vec![
        vec![],
        vec![key(1)],
        vec![key(1), key(2)],
        vec![key(2), key(1)],
        vec![key(1), key(1)],
        vec![key(1), key(2), key(3), key(4), key(5)],
        vec![B256::ZERO],
    ]
}

/// A committee's id: 0 when empty, else keccak256(k0 ++ k1 ++ ...).
pub fn list_id(l: &[B256]) -> TlU256 {
    if l.is_empty() {
        return TlU256::ZERO;
    }
    let mut b = Vec::with_capacity(32 * l.len());
    for k in l {
        b.extend_from_slice(k.as_slice());
    }
    b256_to_tl(keccak256(&b))
}

pub fn universe() -> Universe {
    let mut addrs: Vec<(Address, String)> =
        (0..4).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
    addrs.push((Address::ZERO, "zero".into()));
    let words = lists().iter().enumerate().map(|(i, l)| (list_id(l), format!("list{i}"))).collect();
    let ids = vec![0, 1, 2, 7, 1 << 32, u64::MAX - 1, u64::MAX];
    Universe { addrs, words, ids }
}

pub struct Committee {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
}

impl Committee {
    pub fn new(_seed: u64) -> Self {
        let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
        storage.set_block_number(1);
        Committee { storage, u: universe() }
    }
}

impl Harness for Committee {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let m = CurrentCommittee::new().get_committee_members().expect("getCommitteeMembers");
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "epoch" => u(m.epoch),
                    "ids" => list_id(&m.publicKeys),
                    other => panic!("no reference reader for current_committee.tl state {other}"),
                })
                .collect()
        })
    }

    fn externs(&mut self, _prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        assert!(keys.is_empty(), "current_committee.tl has no externs");
        vec![]
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        let name = name.to_string();
        let a = a.to_vec();
        call_ref(&mut self.storage, move || match name.as_str() {
            "set_committee_members" => {
                let keys = lists()
                    .into_iter()
                    .find(|l| list_id(l) == a[2])
                    .expect("public_keys is the id of one of LISTS");
                CurrentCommittee::new().set_committee_members(
                    tl_addr(a[0]),
                    ICurrentCommittee::setCommitteeMembersCall { epoch: tl_u64(a[1]), publicKeys: keys },
                )
            }
            other => panic!("no reference entry point for current_committee.tl op {other}"),
        })
    }
}
