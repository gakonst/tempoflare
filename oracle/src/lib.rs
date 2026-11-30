//! The reference shim of tempolang's differential oracle: Tempo's Rust
//! TIP-20 precompile and TIP-403 registry (tempoxyz/tempo, pinned in
//! Cargo.toml) behind the binary protocol of docs/ARCHITECTURE.md, Oracle.
//!
//! - full: the reference (full::Reference) and the key universe it is set
//!   up over;
//! - proto: the frames and proto::Server, which answers them;
//! - src/bin/tl-ref.rs: the Server on stdin/stdout;
//! - meta, tables: what the shim knows of each tl program (state and op
//!   names, shapes, key types) as static tables; it never parses tl;
//! - word: the protocol's 256-bit word.
//!
//! The crate stands alone (no tempolang dependency): it builds from a copy
//! of oracle/ by itself.
//!
//! Everything else (the generator, the drivers, the comparison with
//! examples/tip20.tl) is tempolang: src-tl/oracle/live.tl spawns tl-ref and
//! src-tl/oracle/replay.tl replays recorded sessions.

pub mod fees;
pub mod full;
pub mod meta;
pub mod precompiles;
pub mod proto;
pub mod proto_programs;
pub mod tables;
pub mod word;

use alloy_primitives::{Address, U256};
use word::U256 as TlU256;

pub fn to_tl(v: U256) -> TlU256 {
    TlU256(*v.as_limbs())
}

pub fn from_tl(v: TlU256) -> U256 {
    U256::from_limbs(v.0)
}

pub fn addr_to_tl(a: Address) -> TlU256 {
    to_tl(U256::from_be_slice(a.as_slice()))
}
