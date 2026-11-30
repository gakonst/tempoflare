// tl0c: error 115 line 27. A directional role passed to the registry
// before T2, where the reference asks with AuthRole::Transfer.
// Shape of src-tl/node/pc_sys.tl's np_fee_warm before tempolang#674.
unit AuthRole = np_auth_role;
const NP_ROLE_SENDER = 1;
const NP_ROLE_RECIPIENT = 2;
var gas_tempo: u64;
var asked: u64;
// AuthRole::sender(): Transfer (4) before T2.
fn np_auth_role(role: u64) -> AuthRole {
    if gas_tempo < 2 {
        return 4;
    }
    return role;
}
fn registry_is_authorized_as(pid: u64, user: u64, role: AuthRole) -> u64 {
    asked = role;
    return 0;
}
fn fee_warm(pid: u64, payer: u64) -> u64 {
    let r = registry_is_authorized_as(pid, payer, np_auth_role(NP_ROLE_SENDER));
    if r != 0 {
        return r;
    }
    // the bug: the recipient check asks with the post-T2 role at every
    // fork
    return registry_is_authorized_as(pid, payer, NP_ROLE_RECIPIENT);
}
fn main() -> u64 {
    gas_tempo = 1;
    return fee_warm(1, 2);
}
@legacy;
