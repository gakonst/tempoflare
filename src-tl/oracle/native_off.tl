// The oracle's replay with no native side: interp.tl against the reference
// alone. It gives oracle/replay.tl and oracle/live.tl the native side's API
// with every entry a no-op, and NAT_ON = 0, which the drivers copy into
// rp_native, so no "native:" line is printed. A shared build: the planted
// source bugs (tests/oracle/mutants.txt, source and live) and the
// oracle_replay goldens replay their programs with it, while the program's
// own replay links gen0's module through oracle/native_g0.tl.
//
// Build after rt.tl u256.tl lex.tl parse.tl num.tl prover.tl check.tl
// interp.tl sys.tl oracle/trc.tl, in place of oracle/native_g0.tl and the
// module.

const NAT_ON = 0;
const NAT_FAULT = 4;

var nat_ready: u64;
var nat_stop_s: u64;
var nat_stop_e: u64;

@total fn nat_init() -> u64 {
    return 0;
}

@total fn nat_reset() -> u64 {
    return 0;
}

// Never ready: 1 (no module).
@total fn nat_compile() -> u64 {
    return 1;
}

@total fn nat_call(op: u64) -> u64 {
    return NAT_FAULT;
}

@total fn nat_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    return 0;
}

@total fn nat_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 {
    return 0;
}
