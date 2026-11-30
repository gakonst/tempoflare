// Fixed shape of reject_wrap_order.tl (42062a1a): the epochs are compared
// first, and the views only beside the epochs' equality. Runs: exit 0.
unit Round;
unit View = Round & 4294967295;
var last_view: View;
var last_epoch: u64;
var any: u64;
fn want(v: View, epoch: u64) -> u64 {
    if epoch < last_epoch || (epoch == last_epoch && any == 1 && v <= last_view) {
        return 0;
    }
    return 1;
}
fn main() -> u64 {
    return want(0, 1) - 1;
}
@legacy;
