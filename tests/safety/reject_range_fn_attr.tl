// @range on a var takes no function attribute beside it: @range(10)
// @total before a var is an attribute error (60), not a later parse
// error. The rule mutation test (the check needing both a function
// attribute and @once) accepted the attribute and failed later with 14;
// the regression suite did not notice.
// Expected: tl0c: error 60 line 7
@range(10) @total var x: u64 = 0;
fn main() -> u64 {
    return x;
}
