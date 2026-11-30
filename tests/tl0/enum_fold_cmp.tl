// expect: error 89
// A gate on a folded variant: Genesis runs as Fork.T0 with gas_genesis set,
// so gas_tempo >= Fork.T0 holds under Genesis too and cannot be the T0 gate
// (#104: the keychain's expiry check ran under Genesis). It goes through the
// predicate instead (tempo_is_t0).
enum Fork { None, T0 folded, T1, T2, }
var gas_tempo: Fork;
fn f(expiry: u64, now: u64) -> u64 {
    if gas_tempo >= Fork.T0 && expiry <= now {
        return 1;
    }
    return 0;
}
fn main() -> u64 {
    gas_tempo = Fork.T1;
    return f(1, 2);
}
