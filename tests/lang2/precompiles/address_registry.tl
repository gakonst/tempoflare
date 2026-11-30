// TIP-1022 virtual address registry as a tl-ledger program: the
// state-changing surface of crates/precompiles/src/address_registry/
// {mod,dispatch}.rs in tempoxyz/tempo at 18679029 (T3+).
//
// Ops -> reference (mod.rs):
//   register_virtual_master   AddressRegistry::register_virtual_master (+ write_master)
//
// Layout: data[master_id].master_address is master_address[id], an
// address-valued map keyed by the 4-byte id (a u64); an id is
// registered when its master is not address(0). Registration is write-once
// (the guard once proves it).
//
// Conventions (as tip20.tl): sender is msg.sender; checks in the reference's
// order; events are not state; the hash verdicts are extern.
//
// masterId is bytes [4:8] of keccak256(abi.encodePacked(sender, salt)), which
// the ledger cannot compute: it stays the extern master_id_of[sender][salt],
// and the op keys master_address by that cell directly (a lang2 KEY_NODE), so
// it takes no witness.
//
// lang2 version (docs/ARCHITECTURE.md: address values in maps, map2 cells as keys,
// opaque equality on cells): checked by the tl0 tlc built from lane/lang2
// once its check.tl lands. examples/precompiles/address_registry.tl is the
// version the frozen Rust tlc checks (master_id as a WITNESS parameter).
//
// Left out: register_virtual_master_unchecked (test-utils only), the reserved
// bytes and type tag (always zero), resolve_* (views).

ledger address_registry;

state master_address: map[u64] address;

// TempoAddressExt::is_valid_master: not zero, not virtual, not TIP-20.
extern valid_master: map[address] bool;
// The registration hash keccak256(abi.encodePacked(sender, salt)): its first
// 4 bytes are zero (32-bit proof of work), and its bytes [4:8] (u64-valued
// extern: it keys master_address with no fit proof).
extern pow_ok: map[address][bytes32] bool;
extern master_id_of: map[address][bytes32] u64;

guard valid: valid_master[sender] before master_address;
guard work: pow_ok[sender][salt] before master_address;
guard once: master_address[master_id_of[sender][salt]] == 0 before master_address;

op register_virtual_master(sender: address, salt: bytes32) {
    require valid_master[sender] else InvalidMasterAddress;
    require pow_ok[sender][salt] else ProofOfWorkFailed;
    require master_address[master_id_of[sender][salt]] == 0 else MasterIdCollision;
    master_address[master_id_of[sender][salt]] = sender;
}
