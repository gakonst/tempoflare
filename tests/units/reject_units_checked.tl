// tl0c: error 112 line 12. A Timestamp passed where Gas goes, in a checked
// function (no @legacy, checks on by default): units run from sf_passes
// (tl0c/checked.tl) and the error comes through sf_viol, so tlc check0
// lists it among the violations.
unit Gas;
unit Timestamp;
fn charge(g: Gas) -> u64 {
    return 0;
}
fn main() -> u64 {
    let t: Timestamp = 5;
    return charge(t);
}
