// Codec test without BLS verification (no crypto files linked).
fn cwt_verify_on() -> u64 {
    return 0;
}

fn cwt_verify_init() -> u64 {
    return 0;
}

@span(pk, 96) fn cwt_verify_vote(pk: u64) -> u64 {
    return 1;
}

@span(identity, 96) fn cwt_verify_cert(identity: u64) -> u64 {
    return 1;
}
