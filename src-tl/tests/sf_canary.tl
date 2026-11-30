// @test_only
// sf_canary.tl: node/state_full.tl's overlay canaries, in place of
// node/state_full_canary_none.tl in the test drivers' builds. Never linked
// into a node: the first line marks it test-only (scripts/testonly.sh).
//   sf_canary  set by the driver: 1 a seal loses a record; 2 a drop leaves
//              the dropped writes applied; 3 a read of the lazy head never
//              puts it back; 4 a lazy read tests only the top overlay
@trusted("test-only canaries: the overlay bugs the state_full drivers set");

var sf_canary: u64;

fn tsf_seal() -> u64 {
    if sf_canary == 1 {
        return 1;
    }
    return 0;
}

fn tsf_drop() -> u64 {
    if sf_canary == 2 {
        return 1;
    }
    return 0;
}

fn tsf_lazy() -> u64 {
    if sf_canary == 3 {
        return 1;
    }
    return 0;
}

fn tsf_top() -> u64 {
    if sf_canary == 4 {
        return 1;
    }
    return 0;
}
