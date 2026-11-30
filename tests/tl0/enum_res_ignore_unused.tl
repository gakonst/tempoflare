// expect: error 237
// An @ignore that covers no dropped or falling-through error result is an
// error too, so the counted escapes stay honest.
enum IfRes { Ok, Invalid, }
fn f(x: u64) -> IfRes {
    if x == 0 {
        return IfRes.Invalid;
    }
    return IfRes.Ok;
}
fn main() -> u64 {
    @ignore("nothing here to ignore")
    if f(1) != IfRes.Ok {
        return 1;
    }
    return 0;
}
