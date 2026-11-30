// expect: exit 0
// @refines(REF, ABS) and @unrefined("reason") on functions (an engine step
// and the reference step it refines under an abstraction; or why it has no
// refinement proof): neither changes the code, so REF and ABS need not be
// in the build (src-tl/tests/refck_*.tl discharges them;
// scripts/meter.sh counts them).
@refines(rs_commit, rfa_state) fn step(x: u64) -> u64 { return x + 1; }
@refines(rs_root) @total fn root() -> u64 { return 2; }
@unrefined("no checker drives it yet") fn other() -> u64 { return 3; }
fn main() -> u64 { return step(1) + root() + other() - 7; }
