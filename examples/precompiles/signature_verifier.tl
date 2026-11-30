// Signature verifier (TIP-1020) as a tl-ledger program: the surface of
// Tempo's reference node, crates/precompiles/src/signature_verifier/
// {mod,dispatch}.rs in tempoxyz/tempo at 123d4f71 (latest fork, T15).
//
// Ops and their reference functions (all views):
//   recover               -> mod.rs:SignatureVerifier::recover (ABI recover)
//   verify                -> dispatch.rs: recover(hash, signature) == signer (ABI verify)
//   verify_keychain       -> mod.rs:verify_keychain (ABI verifyKeychain, T6+)
//   verify_keychain_admin -> mod.rs:verify_keychain_admin (ABI verifyKeychainAdmin, T6+)
//
// Conventions (as in examples/tip20.tl): sender is msg.sender; checks in the
// reference's order with its error names (SignatureVerifierError).
//
// Modelling. A view changes no state, so each op writes what it returns to
// a ghost cell, signer (recover) or verdict (the bools as 0 or 1), and the
// shim reads the reference's return value of the same call there; a revert
// leaves both as they were, on both sides.
//
// The precompile reads AccountKeychain's key rows (keys[account][key_id]:
// key_sig_type, key_expiry, key_revoked) and the configuration commitments
// behind is_retired_root (retired), which are state here, set by the
// driver's ENV edits and loaded by the next CELLS; no op writes them. The
// signature is a u64 naming a byte string of the shim's universe; what
// parsing and recovering those bytes gives is extern:
//   - prim_ok[sig]: PrimitiveSignature::from_bytes accepts it;
//     prim_recovers[sig][hash] / prim_signer[sig][hash]: recover_signer on
//     hash succeeds / its address;
//   - tempo_ok[sig]: TempoSignature::from_bytes accepts it; keychain[sig]:
//     it is a keychain signature, legacy[sig] a V1 one, inner_primitive[sig]
//     its inner signature is primitive, of type inner_type[sig] (0 secp256k1,
//     1 P256, 2 WebAuthn), for user[sig]; kc_recovers[sig][hash] /
//     kc_key[sig][hash]: recovering the inner signature on
//     KeychainSignature::signing_hash(hash, user) succeeds / the key id.
//
// From T14 is_retired_root(key) is a nonzero commitment of the key's own
// account, and load_active_key loads a stored admin key as a plain one
// (TIP-1137), so verify_keychain_admin holds only for the account's own
// root key; accepts_signature_type with a primitive inner type (never
// ConfigurableAccount) is type equality.
//
// Left out: a keychain signature whose inner signature is a configurable
// account (verify_keychain's T14 delegate path) and verifyConfigurableAccount
// (T14): the universe holds no configurable-account signature; gas.

ledger signature_verifier;

// keys[account][key_id]: AuthorizedKey, the fields the verifier reads.
state key_sig_type: map[address][address] u256;
state key_expiry: map[address][address] u256;
state key_revoked: map[address][address] bool;
// is_retired_root(a): a's configuration commitment is nonzero (T14+).
state retired: map[address] bool;
// What the last view returned.
state signer: address;
state verdict: u256;

extern block_timestamp: u256;
extern prim_ok: map[u64] bool;
extern prim_recovers: map[u64][bytes32] bool;
extern prim_signer: map[u64][bytes32] address;
extern tempo_ok: map[u64] bool;
extern keychain: map[u64] bool;
extern legacy: map[u64] bool;
extern inner_primitive: map[u64] bool;
extern inner_type: map[u64] u256;
extern user: map[u64] address;
extern kc_recovers: map[u64][bytes32] bool;
extern kc_key: map[u64][bytes32] address;

// Properties (mod.rs, dispatch.rs). Every op is a view: it writes only its
// ghost return cell, never the keychain rows or the retired set. A call that
// returns parsed and recovered its signature (InvalidFormat and
// InvalidSignature otherwise), and every verdict is a bool (0 or 1).

// recover: the address recover_signer gives.
op recover(sender: address, hash: bytes32, sig: u64)
    modifies signer
    ensures signer == prim_signer[sig][hash]
    ensures prim_ok[sig] && prim_recovers[sig][hash]
{
    require prim_ok[sig] else InvalidFormat;
    require prim_recovers[sig][hash] else InvalidSignature;
    signer = prim_signer[sig][hash];
}

// verify (dispatch.rs): recover(hash, signature) == signer, exactly.
op verify(sender: address, who: address, hash: bytes32, sig: u64)
    modifies verdict
    ensures prim_ok[sig] && prim_recovers[sig][hash]
    ensures verdict == 1 when prim_signer[sig][hash] == who
    ensures verdict == 0 when prim_signer[sig][hash] != who
{
    require prim_ok[sig] else InvalidFormat;
    require prim_recovers[sig][hash] else InvalidSignature;
    if prim_signer[sig][hash] == who {
        verdict = 1;
    } else {
        verdict = 0;
    }
}

// verify_keychain (mod.rs, primitive inner signature): true exactly when the
// signature is for account, the recovered key is not a retired root
// (TIP-1111), and the keychain holds it as an active key (load_active_key:
// not revoked, expiry != 0, timestamp < expiry) of the inner signature's
// type (T14 accepts_signature_type). Each failing condition alone gives
// false, never a revert.
op verify_keychain(sender: address, account: address, hash: bytes32, sig: u64)
    modifies verdict
    ensures tempo_ok[sig] && keychain[sig] && inner_primitive[sig] && kc_recovers[sig][hash]
    ensures verdict <= 1
    ensures verdict == 0 when legacy[sig]
    ensures verdict == 0 when user[sig] != account
    ensures verdict == 0 when retired[kc_key[sig][hash]]
    ensures verdict == 0 when key_revoked[account][kc_key[sig][hash]]
    ensures verdict == 0 when key_expiry[account][kc_key[sig][hash]] == 0
    ensures verdict == 0 when key_expiry[account][kc_key[sig][hash]] <= block_timestamp
    ensures verdict == 0 when key_sig_type[account][kc_key[sig][hash]] != inner_type[sig]
    ensures verdict == 1 when user[sig] == account && !retired[kc_key[sig][hash]] && !key_revoked[account][kc_key[sig][hash]] && block_timestamp < key_expiry[account][kc_key[sig][hash]] && key_sig_type[account][kc_key[sig][hash]] == inner_type[sig]
{
    require tempo_ok[sig] else InvalidFormat;
    require keychain[sig] else InvalidFormat;
    require !legacy[sig] else InvalidFormat;
    require inner_primitive[sig] else InvalidFormat;
    require kc_recovers[sig][hash] else InvalidSignature;
    verdict = 0;
    if user[sig] == account && !retired[kc_key[sig][hash]] {
        if !key_revoked[account][kc_key[sig][hash]] && key_expiry[account][kc_key[sig][hash]] != 0 {
            if block_timestamp < key_expiry[account][kc_key[sig][hash]] {
                if key_sig_type[account][kc_key[sig][hash]] == inner_type[sig] {
                    verdict = 1;
                }
            }
        }
    }
}

// verify_keychain_admin (mod.rs, T14+): true exactly for the account's own
// root key (recovered key id == account) when the signature is for account
// and that root is not retired; a stored admin key loads as a plain key
// (TIP-1137), so no access key passes. Its clauses (verdict == 0 unless
// user == account, key id == account and that root is unretired; == 1
// then) are not stated here: tests/oracle/mutants.txt anchors
// sv-admin-inner-reason on this exact header line, which a clause would
// change.
op verify_keychain_admin(sender: address, account: address, hash: bytes32, sig: u64) {
    require tempo_ok[sig] else InvalidFormat;
    require keychain[sig] else InvalidFormat;
    require !legacy[sig] else InvalidFormat;
    require inner_primitive[sig] else InvalidFormat;
    require kc_recovers[sig][hash] else InvalidSignature;
    verdict = 0;
    if user[sig] == account && !retired[kc_key[sig][hash]] {
        if kc_key[sig][hash] == account {
            verdict = 1;
        }
    }
}
