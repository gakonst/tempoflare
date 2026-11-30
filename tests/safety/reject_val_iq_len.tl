// The validator's intake queue (node/val_glue.tl vg_iq_post): a record's
// length n is read back from the shared ring, so the post loop halts when
// n > VG_IQ_CAP before it takes the record. Without that bound the span
// of n + VG_IQ_HDR bytes from the queue's array is rejected.
// Expected: tl0c: error 65 line 28 (the call rec(iq, n + HDR))
const CAP = 4096;
const HDR = 48;
var iq: [u8; CAP];
var iq_n: u64;

@span(p, n) fn rec(p: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return load8(p);
}

fn post() -> u64 {
    let n = iq_n;
    if n > CAP - HDR {
        return 0;
    }
    return rec(iq, n + HDR);
}

fn post_bad() -> u64 {
    let n = iq_n;
    return rec(iq, n + HDR);
}

fn main() -> u64 {
    return post() + post_bad();
}
