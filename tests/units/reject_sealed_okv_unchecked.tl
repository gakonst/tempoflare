// tl0c: error 116 line 25. Admission without looking at the recovery's
// verdict: rec's result is passed on whatever it was (the fixed shape is
// ok_sealed_okv.tl).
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
    return admit(t, rc);
}
fn main() -> u64 {
    return pool_add(1);
}
@legacy;
