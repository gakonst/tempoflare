ledger prop_step_scalar;
// Rejected: rewind moves the sequence number back.
const U64_MAX: u256 = 18446744073709551615;
state seq: u256;

invariant seq_mono: old(seq) <= seq;

op next() {
    require seq < U64_MAX else Full;
    seq += 1;
}

op rewind() {
    require seq >= 1 else Empty;
    seq -= 1;
}
