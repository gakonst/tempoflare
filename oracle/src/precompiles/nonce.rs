//! nonce.tl against NonceManager (crates/precompiles/src/nonce/mod.rs).
//!
//! Both of the program's operations are the node's internal entry points
//! (the ABI has only the getNonce view): increment_nonce and
//! check_and_mark_expiring_nonce. Cells are read from the reference's raw
//! storage (its fields are private) at the slots its #[contract] layout
//! publishes in nonce::slots; tests/precompiles.rs checks those reads against
//! the public getters.
//!
//! - WITNESS idx of check_and_mark_expiring_nonce is the reference's
//!   expiring_nonce_ring_ptr before the call.
//! - block_timestamp is the storage provider's timestamp: it moves 0..20 s
//!   on one op in three and jumps 200..700 s on one in fifty, so ring entries
//!   expire (TIME).
//! - The ring has 3,000,000 slots; the universe keeps the first and last
//!   WINDOW of them, and the driver moves the pointer back into one of them
//!   (ENV ring_ptr, a raw-storage edit) whenever it leaves, so wraps and
//!   evictions of live entries (ExpiringNonceSetFull) happen in short runs.
//! - ENV nonce sets a nonce cell (to 2^64 - 1 or 2^64 - 2), so NonceOverflow
//!   is reached.
//!
//! The draw is the tl0 live driver's (src-tl/oracle/gen_nonce.tl).

use crate::meta::Program;
use crate::word::U256 as TlU256;
use alloy_primitives::{Address, B256, U256};
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS,
    nonce::{INonce, NonceManager, slots},
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
};

use super::{Cell, FORK, Harness, Res, Universe, call_ref, field, mslot, sload, sstore_field, tl_addr, u, w};
use crate::{from_tl, to_tl};

/// expiring_nonce_set_capacity() from T11.
pub const CAPACITY: u64 = 3_000_000;
/// Ring slots kept at each end of the ring.
pub const WINDOW: u64 = 6;
pub const T0: u64 = 1_750_000_000;
const ADDR: Address = NONCE_PRECOMPILE_ADDRESS;

pub fn universe() -> Universe {
    let addrs = (0..4).map(|i| (Address::repeat_byte(0x11 * (i as u8 + 1)), format!("actor{i}"))).collect();
    // Hashes and nonce keys share the bytes32 domain: zero, then seven words.
    let mut words = vec![(TlU256::ZERO, "0".to_string())];
    for i in 1..8u8 {
        let b = B256::repeat_byte(0x40 + i);
        words.push((to_tl(U256::from_be_bytes(b.0)), format!("h{i}")));
    }
    // A small nonce key too (keys are uint256 in the reference).
    words.push((TlU256::from_u64(5), "key5".to_string()));
    let mut ids: Vec<u64> = (0..WINDOW).collect();
    ids.extend(CAPACITY - WINDOW..CAPACITY);
    Universe { addrs, words, ids }
}

pub struct Nonce {
    pub storage: HashMapStorageProvider,
    pub u: Universe,
    pub now: u64,
    /// The ghost cell nonce_out: what the last get_nonce returned.
    pub out: u64,
}

impl Nonce {
    pub fn new(seed: u64) -> Self {
        let mut storage = HashMapStorageProvider::new_with_spec(1, FORK);
        let now = T0 + seed % 4096;
        storage.set_timestamp(U256::from(now));
        StorageCtx::enter(&mut storage, || NonceManager::new().initialize()).expect("initialize");
        Nonce { storage, u: universe(), now, out: 0 }
    }
}

fn read_ptr() -> u64 {
    field(sload(ADDR, slots::EXPIRING_NONCE_RING_PTR), slots::EXPIRING_NONCE_RING_PTR_OFFSET, 4).to::<u64>()
}

pub fn nonce_slot(account: Address, key: U256) -> U256 {
    mslot(key, mslot(U256::from_be_slice(account.as_slice()), slots::NONCES))
}

/// One of nonce.tl's cells, from the reference's raw storage.
pub fn cell(name: &str, k0: TlU256, k1: TlU256) -> TlU256 {
    match name {
        "nonces" => w(field(sload(ADDR, nonce_slot(tl_addr(k0), from_tl(k1))), slots::NONCES_OFFSET, 8)),
        "expiring_nonce_seen" => {
            w(field(sload(ADDR, mslot(from_tl(k0), slots::EXPIRING_NONCE_SEEN)), slots::EXPIRING_NONCE_SEEN_OFFSET, 8))
        }
        "expiring_nonce_ring" => w(sload(ADDR, mslot(from_tl(k0), slots::EXPIRING_NONCE_RING))),
        "expiring_nonce_ring_ptr" => u(read_ptr()),
        other => panic!("no reference reader for nonce.tl state {other}"),
    }
}

impl Harness for Nonce {
    fn universe(&self) -> &Universe {
        &self.u
    }

    fn read(&mut self, prog: &Program, cells: &[Cell]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            let out = self.out;
            cells
                .iter()
                .map(|c| match prog.states[c.0 as usize].name.as_str() {
                    "nonce_out" => u(out),
                    n => cell(n, c.1, c.2),
                })
                .collect()
        })
    }

    fn externs(&mut self, prog: &Program, keys: &[(u8, TlU256)]) -> Vec<TlU256> {
        StorageCtx::enter(&mut self.storage, || {
            keys.iter()
                .map(|k| match prog.states[k.0 as usize].name.as_str() {
                    "block_timestamp" => to_tl(StorageCtx.timestamp()),
                    other => panic!("no reference source for nonce.tl extern {other}"),
                })
                .collect()
        })
    }

    fn set_time(&mut self, ts: u64) {
        self.now = ts;
        self.storage.set_timestamp(U256::from(ts));
    }

    /// Edge states the live driver asks for (src-tl/oracle/gen_nonce.tl):
    /// `ring_ptr` (a = the ring pointer: back into a window of the ring) and
    /// `nonce` (nonces[a][b] = c, such as 2^64 - 1), raw-storage edits.
    fn env(&mut self, kind: &str, a: TlU256, b: TlU256, c: TlU256) -> Result<(), String> {
        match kind {
            "ring_ptr" => {
                let to = from_tl(a);
                if to >= U256::from(CAPACITY) {
                    return Err("ring_ptr above the capacity".into());
                }
                StorageCtx::enter(&mut self.storage, || {
                    sstore_field(ADDR, slots::EXPIRING_NONCE_RING_PTR, slots::EXPIRING_NONCE_RING_PTR_OFFSET, 4, to)
                });
                Ok(())
            }
            "nonce" => {
                let v = from_tl(c);
                if v > U256::from(u64::MAX) {
                    return Err("a nonce above 2^64 - 1".into());
                }
                let (acct, key) = (tl_addr(a), from_tl(b));
                StorageCtx::enter(&mut self.storage, || {
                    sstore_field(ADDR, nonce_slot(acct, key), slots::NONCES_OFFSET, 8, v)
                });
                Ok(())
            }
            k => Err(format!("unknown ENV kind {k}")),
        }
    }

    fn call(&mut self, name: &str, a: &[TlU256]) -> Res {
        if name == "get_nonce" {
            let mut got = 0;
            let (acct, key) = (tl_addr(a[0]), from_tl(a[1]));
            let r = call_ref(&mut self.storage, || {
                got = NonceManager::new().get_nonce(INonce::getNonceCall { account: acct, nonceKey: key })?;
                Ok(())
            });
            if r.is_ok() {
                self.out = got;
            }
            return r;
        }
        let name = name.to_string();
        let a = a.to_vec();
        call_ref(&mut self.storage, move || {
            let mut m = NonceManager::new();
            match name.as_str() {
                "increment_nonce" => m.increment_nonce(tl_addr(a[0]), from_tl(a[1])).map(|_| ()),
                "check_and_mark_expiring_nonce" => {
                    let vb = from_tl(a[1]);
                    assert!(vb <= U256::from(u64::MAX), "valid_before is a uint64 in the reference");
                    m.check_and_mark_expiring_nonce(B256::from(from_tl(a[0]).to_be_bytes::<32>()), vb.to::<u64>())
                }
                other => panic!("no reference entry point for nonce.tl op {other}"),
            }
        })
    }
}
