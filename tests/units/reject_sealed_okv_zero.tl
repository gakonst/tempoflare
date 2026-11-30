// tl0c: error 116 line 31. A success-coded verdict checked the way a
// non-zero token is: rec returns IfRes.Ok (0) when it recovered the
// sender, so "rc != 0" is its failure, and admitting under it admits the
// transactions whose recovery failed (the fixed shape is ok_sealed_okv.tl).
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
fn pool_add(t: u64) -> u64 {
    let rc = rec(t);
    if rc == 0 {
        return 1;
    }
    // rc != 0 here: the recovery failed
    let a = t;
    return admit(a, rc);
}
fn main() -> u64 {
    return pool_add(1);
}
@legacy;
