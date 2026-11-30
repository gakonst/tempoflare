// ZoneFactory (TIP-1091) as a tl-ledger program: the state-changing surface of
// Tempo's reference node, crates/precompiles/src/zone_factory/mod.rs in
// tempoxyz/tempo at 18679029.
//
// Ops, each mirroring the reference function's checks in its order:
//   transfer_ownership  mod.rs:transfer_ownership
//   create_zone         mod.rs:create_zone (+ portal.rs:ZonePortalStorage::initialize)
//
// Conventions (as in tip20.tl): a parameter named sender is msg.sender;
// events are not state; error names are ZoneFactoryError's (UnderOverflow is
// TempoPrecompileError's).
//
// Owner: the owner address scalar, compared with the caller as the reference
// does. Its initial value is written by the protocol at genesis or the T10
// boundary (tips/tip-1091.md), not by a function: until then it is the zero
// address, as here.
//
// A zone's record (ZoneInfoStorage: modes, admin, sequencers, threshold, rpc
// URL; portal and verifier are derived or constant) and the portal storage
// create_zone initializes from the same parameters are opaque: config is the
// keccak of createZone's params, and the checks on them are extern verdicts
// by that hash (validate_closed_loop_config, admin.is_zero(),
// validate_sequencer_set), as are the other precompiles' answers (TIP20Factory
// is_tip20, TIP403Registry's registered transfer policy, the token's metadata
// lengths).
//
// The new zone's record is keyed by next_zone_id itself, written before the
// counter moves.
//
// Left out: deduct_gas(ZONE_CREATION_GAS) (gas is not state); the portal's
// token enablement hash (keccak over the token's metadata, written into the
// portal's storage; an extern's value cannot be copied into a map cell); the
// portal's runtime code.

ledger zone_factory;

state owner: address;
state next_zone_id: u256;
state zone_config: map[u64] bytes32;
// isZonePortal's answer (a ghost, not storage)
state portal_out: u256;

extern is_tip20: map[address] bool;
extern transfer_policy_set: map[address] bool;
extern metadata_too_long: map[address] bool;
extern closed_loop_invalid: map[bytes32] bool;
extern admin_zero: map[bytes32] bool;
extern sequencer_set_invalid: map[bytes32] bool;

// Zone ids are u32.
invariant zone_id_bound: next_zone_id <= 4294967295;
// Step invariants (docs/PROPERTIES.md): hold across every op.
invariant zone_id_mono: old(next_zone_id) <= next_zone_id;

guard owner_only: sender == owner before owner, next_zone_id, zone_config;

// mod.rs:transfer_ownership: the current owner hands the role to new_owner;
// nothing else changes.
op transfer_ownership(sender: address, new_owner: address)
    modifies owner
    ensures old(owner) == sender && owner == new_owner
    // Liveness (mod.rs:transfer_ownership): the owner's call never reverts.
    completes when sender == owner
    reverts when sender != owner
{
    require sender == owner else NotOwner;
    owner = new_owner;
}

// mod.rs:create_zone: only the owner; the new zone takes id next_zone_id,
// its record holds the call's config, and the counter moves by exactly one.
// The owner and every other zone record are left alone. A zone is created
// only from validated inputs: a TIP-20 token with a registered transfer
// policy and metadata within MAX_TOKEN_METADATA_BYTES, a valid closed-loop
// config, a non-zero admin and a valid sequencer set.
// (The new record's value, zone_config[old next_zone_id] == config, is not
// stateable yet: tl reads an ensures cell key at its pre-state value and
// refuses a key whose scalar the op writes.)
op create_zone(sender: address, token: address, config: bytes32)
    modifies zone_config[next_zone_id], next_zone_id
    ensures old(owner) == sender && owner == old(owner)
    ensures is_tip20[token] && transfer_policy_set[token] && !metadata_too_long[token]
    ensures !closed_loop_invalid[config] && !admin_zero[config] && !sequencer_set_invalid[config]
    ensures next_zone_id == old(next_zone_id) + 1
    // Liveness (mod.rs:create_zone): every check of the reference, one reverts
    // clause each; the u32 counter's checked_add(1) fails only at u32::MAX.
    completes when sender == owner && is_tip20[token] && transfer_policy_set[token] && !closed_loop_invalid[config] && !admin_zero[config] && !sequencer_set_invalid[config] && !metadata_too_long[token] && next_zone_id < 4294967295
    reverts when sender != owner
    reverts when !is_tip20[token]
    reverts when !transfer_policy_set[token]
    reverts when closed_loop_invalid[config]
    reverts when admin_zero[config]
    reverts when sequencer_set_invalid[config]
    reverts when metadata_too_long[token]
    reverts when next_zone_id >= 4294967295
{
    require sender == owner else NotOwner;
    require is_tip20[token] else InvalidToken;
    require transfer_policy_set[token] else TokenTransferPolicyNotSet;
    require !closed_loop_invalid[config] else InvalidClosedLoopConfig;
    require !admin_zero[config] else InvalidAdmin;
    require !sequencer_set_invalid[config] else InvalidSequencerSet;
    require !metadata_too_long[token] else TokenMetadataTooLong;
    require next_zone_id < 4294967295 else UnderOverflow;
    zone_config[next_zone_id] = config;
    next_zone_id += 1;
}

// mod.rs:is_zone_portal(addr): a portal address is 0x5ad0, ten zero bytes,
// then a zone id (u64, big-endian) below next_zone_id; id 0 is no zone. The
// address arrives as its number (arg p uint160), so the 8 bytes above the id
// are top = p / 2^64 and the prefix check is top == 0x5ad0 * 2^80; only a
// portal-shaped address reads next_zone_id.
op is_zone_portal(p: u256) {
    let top = p / 18446744073709551616;
    let id = p - top * 18446744073709551616;
    if top == 28105107454400899053569179648 && id != 0 {
        if id < next_zone_id {
            portal_out = 1;
        } else {
            portal_out = 0;
        }
    } else {
        portal_out = 0;
    }
}

// The node's binding (gen0, src-tl/node/pc_lg_zone_factory.tl). Slot 0
// packs next_zone_id (u32, bytes 28..31) and owner (bytes 8..27); bytes
// 0..7 are unused and every write of the word keeps them (the reference
// stores each field alone). zone_config stands for the 5-word zones record
// at slot 1; owner() and nextZoneId() are views of the two fields;
// isZonePortal() is generated too; createZone and zones() stay hand-written
// (pc_zone.tl's np_zf_rest), so the inputs below are never read by a
// generated call.
node checked;
node account np_zf_addr;
node slot owner = 0 field 8 20;
node slot next_zone_id = 0 field 28 4;
node pad 0 field 0 8 kept;
node slot zone_config = 1;
node ghost portal_out;
node input is_tip20;
node input transfer_policy_set;
node input metadata_too_long;
node input closed_loop_invalid;
node input admin_zero;
node input sequencer_set_invalid;
node event transfer_ownership = 0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0 (sender, new_owner);
node abi_group PA_ZF else np_zf_rest;
node abi transfer_ownership = 0xf2fde38b caller sender mut;
node view owner = 0x8da5cb5b;
node view next_zone_id = 0x266db436;
node abi is_zone_portal = 0x01b290d3 arg p uint160 returns portal_out;
node revert NotOwner = 0x30cd7471;
node revert InvalidToken = 0xc1ab6dc1;
node revert TokenTransferPolicyNotSet = 0x8074d401;
node revert InvalidClosedLoopConfig = 0xa1eaf730;
node revert InvalidAdmin = 0xb5eba9f0;
node revert InvalidSequencerSet = 0x52013e33;
node revert TokenMetadataTooLong = 0x524d4f38;
node revert UnderOverflow = panic 0x11;
