// A sealed type whose valid value is the validator's success code: rec's
// recovery returns IfRes.Ok (0) when it recovered the sender and an error
// otherwise, so its 0 is the valid case, not the invalid one ("sealed NAME
// = f == K;"). admit takes the SenderOk as a ghost parameter (erased: this
// program compiles to the bytes of the same program without it), and a
// caller passes one only under "rc == IfRes.Ok" or past a leaving
// "rc != IfRes.Ok" (or "!= 0", the same value). Runs: exit 0.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
}
sealed SenderOk = rec == IfRes.Ok;
var snd: u64;
var admitted: u64;
fn rec(t: u64) -> SenderOk {
    if t == 0 {
        return IfRes.Invalid;
    }
    snd = t + 1;
    return IfRes.Ok;
}
@ghost(ok) fn admit(t: u64, ok: SenderOk) -> u64 {
    admitted = admitted + t;
    return 0;
}
// passes on what its caller checked
@ghost(ok) fn admit2(t: u64, ok: SenderOk) -> u64 {
    return admit(t, ok);
}
fn pool_add(t: u64) -> u64 {
    let rc = rec(t);
    if rc != IfRes.Ok {
        return 1;
    }
    return admit(t, rc);
}
fn pool_add_then(t: u64) -> u64 {
    let rc = rec(t);
    if rc == IfRes.Ok {
        return admit2(t, rc);
    }
    return 2;
}
fn pool_add_else(t: u64) -> u64 {
    let rc = rec(t);
    if rc != 0 {
        return 3;
    } else {
        admit(t, rc);
    }
    return 0;
}
fn main() -> u64 {
    if pool_add(0) != 1 || pool_add_then(0) != 2 || pool_add_else(0) != 3 {
        return 1;
    }
    if pool_add(1) != 0 || pool_add_then(2) != 0 || pool_add_else(3) != 0 || admitted != 6 {
        return 2;
    }
    return 0;
}
@legacy;
