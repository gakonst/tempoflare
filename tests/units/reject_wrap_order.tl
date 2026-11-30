// tl0c: error 147 line 15. node/val_glue.tl vg_spec_want before 42062a1a:
// a view number restarts at 0 every epoch, so a later epoch's low views
// ordered below the last epoch's last view and speculative builds stayed
// off. A view is the epoch's low part of a consensus position: ordering two
// of them decides nothing unless a conjunct has settled the epochs.
unit Round;
unit View = Round & 4294967295;
var last_view: View;
var last_epoch: u64;
var any: u64;
fn want(v: View, epoch: u64) -> u64 {
    if any == 0 {
        return 1;
    }
    if v < last_view || (v == last_view && last_epoch == epoch) {
        return 0;
    }
    return 1;
}
fn main() -> u64 {
    return want(0, 1) - 1;
}
@legacy;
