// tl0c: error 116 line 15. "if X == 0 || ... {" rules X's 0 out only where
// the decision was false (its else, past a then block that leaves): in the
// then block X may still be 0 (the other disjunct may be what held).
sealed Ready = ready_of;
var tab: u64;
fn ready_of() -> Ready {
    return tab;
}
fn facts_put(r: Ready, b: u64) -> u64 {
    return r + b;
}
fn main() -> u64 {
    let r = ready_of();
    if r == 0 || tab == 0 {
        return facts_put(r, 1);
    }
    return 0;
}
@legacy;
