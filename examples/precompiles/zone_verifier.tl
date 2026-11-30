// Zone verifier (TIP-1098) as a tl-ledger program: the surface of Tempo's
// reference node, crates/precompiles/src/zone_verifier/{mod,dispatch}.rs in
// tempoxyz/tempo at 123d4f71 (latest fork, T15).
//
// Ops and their reference functions:
//   verify -> mod.rs:ZoneVerifier::verify (ABI verify; a view, msg.sender is
//             the portal)
//
// Conventions (as in examples/tip20.tl): sender is msg.sender.
//
// Modelling. verify changes no state and never reverts on a decoded call,
// so it writes its bool to the ghost cell verdict (0 or 1), and the shim
// reads the reference's return value there. The batch's fields are fixed
// but for the zone id; the verifier configuration and the proof are u64 ids
// of byte strings of the shim's universe. Extern: portal_of[zone]
// (zone_factory::portal_address), config_nitro[c] / config_no_proof[c] (the
// configuration is NITRO_VERIFIER_CONFIG_V1 / NO_PROOF_FALLBACK_VERIFIER),
// proof_empty[p], and attested[zone][p]: the Nitro checks of a non-empty
// proof under the Nitro configuration (the attestation verified against
// AWS's root at the block's time, the approved PCRs of the fork, its
// timestamp at most 300 s ahead, and its user data the batch's EIP-712
// commitment), which tl cannot compute.
//
// Left out: the calldata cap (a proof past MAX_DOCUMENT_SIZE answers false
// before decoding, as the Nitro checks would); gas. The node's host does
// both (below).

ledger zone_verifier;

state verdict: u256;

extern portal_of: map[u64] address;
extern config_nitro: map[u64] bool;
extern config_no_proof: map[u64] bool;
extern proof_empty: map[u64] bool;
extern attested: map[u64][u64] bool;

// Properties (docs/PROPERTIES.md), from mod.rs:verify_with_policy: the
// verdict is a bool; a caller that is not the zone's canonical portal gets
// false; an empty proof is accepted exactly under the NoProof config; a
// non-empty proof needs the Nitro config and a valid attestation (proof,
// PCRs, timestamp skew and batch commitment, folded into attested). Nothing
// but the verdict is written.
op verify(sender: address, zone_id: u64, config: u64, proof: u64)
    modifies verdict
    ensures verdict <= 1
    ensures verdict == 0 when sender != portal_of[zone_id]
    ensures verdict == 1 when sender == portal_of[zone_id] && proof_empty[proof] && config_no_proof[config]
    ensures verdict == 0 when proof_empty[proof] && !config_no_proof[config]
    ensures verdict == 0 when !proof_empty[proof] && !config_nitro[config]
    ensures verdict == 1 when sender == portal_of[zone_id] && !proof_empty[proof] && config_nitro[config] && attested[zone_id][proof]
    ensures verdict == 0 when !attested[zone_id][proof] && !proof_empty[proof]
{
    verdict = 0;
    if sender == portal_of[zone_id] {
        if config_nitro[config] && !proof_empty[proof] {
            if attested[zone_id][proof] {
                verdict = 1;
            }
        } else {
            if config_no_proof[config] && proof_empty[proof] {
                verdict = 1;
            }
        }
    }
}

// How the node runs it (gen0's node bindings, node/pc_lg_zone_verifier.tl):
// verify(...) -> bool, the configuration and proof the constant ids 0 the
// host's inputs describe. pc_nitro.tl's np_zv_abi answers false past the
// calldata cap before decoding. np_abi_ok checks the call's ABI (strict
// from T11; the verifier is T13+), and the host np_zv_host sets portal_of,
// the configuration and proof flags, and runs the Nitro checks, charging
// their gas, only when verify reads attested (the portal calls with the
// Nitro configuration and a proof).
node checked;
node account np_a_zv;
node ghost verdict;
node input portal_of;
node input config_nitro;
node input config_no_proof;
node input proof_empty;
node input attested;
node abi_group PA_ZV;
node abi verify = 0xebb2ddc9 caller sender arg config = 0 arg proof = 0 host np_zv_host returns verdict;
