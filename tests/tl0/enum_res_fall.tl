// expect: error 237
// imp_body's transactions-root check before 764af903 (#782): a positive
// test of success in an else-if with no else, whose branch does not leave,
// so when the root cannot be computed the chain falls through and the block
// goes on with its root unchecked.
enum IfRes { Ok, Unavailable, Invalid, }
var checked: u64;
fn list_root(n: u64) -> u64 {
    if n == 0 {
        return IfRes.Invalid;
    }
    return IfRes.Ok;
}
fn body(n: u64, have: u64) -> u64 {
    if have == 0 {
        return 1;
    } else if list_root(n) == IfRes.Ok {
        if n == 3 { return 2; }
        checked = 1;
    }
    return 0;
}
fn main() -> u64 {
    return body(0, 1) + checked;
}
