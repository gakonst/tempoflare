// expect: error 237
// An error result thrown away: res_put returns an IfRes (its first variant
// is Ok), and a call statement drops a failure on the floor.
enum IfRes { Ok, Unavailable, Invalid, }
var g: u64;
fn res_put(x: u64) -> IfRes {
    if x > 7 {
        return IfRes.Invalid;
    }
    g = x;
    return IfRes.Ok;
}
fn main() -> u64 {
    res_put(9);
    return g;
}
