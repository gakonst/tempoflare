// Fixed shape of reject_auth_role.tl: every role the registry is asked
// with comes from np_auth_role, directly or through a helper that takes
// an AuthRole (no 0 check: every role is valid). Runs: exit 0.
unit AuthRole = np_auth_role;
const NP_ROLE_SENDER = 1;
const NP_ROLE_RECIPIENT = 2;
var gas_tempo: u64;
var asked: u64;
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
fn auth1(pid: u64, user: u64, role: AuthRole) -> u64 {
    return registry_is_authorized_as(pid, user, role);
}
fn fee_warm(pid: u64, payer: u64) -> u64 {
    let r = registry_is_authorized_as(pid, payer, np_auth_role(NP_ROLE_SENDER));
    if r != 0 {
        return r;
    }
    let role = np_auth_role(NP_ROLE_RECIPIENT);
    return auth1(pid, payer, role);
}
fn main() -> u64 {
    gas_tempo = 1;
    let r = fee_warm(1, 2);
    if asked != 4 {
        return 1;
    }
    return r;
}
@legacy;
