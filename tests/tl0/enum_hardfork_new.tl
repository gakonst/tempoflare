// expect: error match on Hardfork misses Hardfork.T15
// The Zone EVM's TempoHardfork -> Fork mapping (spf/zevm.tl zv_tempo_of) is a match
// with no _ arm, so a hardfork added to the SPFW config's variant list (T15 after a
// zones bump) cannot fall through to another fork's rules: it fails to compile until
// it names its Fork. The old code cast the ordinal and capped its search at 18.
enum Fork { None, T0, T1, T14, T15, }
enum Hardfork { Genesis, T0, T1, T14, T15, }
fn tempo_of(h: Hardfork) -> Fork {
    let f = Fork.T0;
    match h {
        Hardfork.Genesis | Hardfork.T0 => {
            f = Fork.T0;
        }
        Hardfork.T1 => {
            f = Fork.T1;
        }
        Hardfork.T14 => {
            f = Fork.T14;
        }
    }
    return f;
}
fn main() -> u64 {
    return tempo_of(Hardfork.T15);
}
