// Codec test with BLS verification (link after the crypto files and
// consensus/verify.tl).
var cwt_tempo: [u8; 8] = "TEMPO";

fn cwt_verify_on() -> u64 {
    return 1;
}

fn cwt_verify_init() -> u64 {
    cwv_init(mem_sl(bufaddr(cwt_tempo), 8, 0, 5), 5);
    return 0;
}

@span(pk, 96) fn cwt_verify_vote(pk: u64) -> u64 {
    return cwv_vote(pk);
}

@span(identity, 96) fn cwt_verify_cert(identity: u64) -> u64 {
    return cwv_cert(identity);
}
