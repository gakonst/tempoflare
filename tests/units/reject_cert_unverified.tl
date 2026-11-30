// tl0c: error 115 line 27. A certificate sent once it decodes, before its
// aggregate signature is verified: only cwv_cert makes a CertOk.
// Shape of src-tl/consensus/certs.tl's cct_try (tl0c/units.tl).
sealed CertOk = cwv_cert;
var sig_good: u64;
var sent: u64;
fn cw_decode_cert() -> u64 {
    return 1;
}
fn cwv_cert(identity: u64) -> CertOk {
    if sig_good == 0 {
        return 0;
    }
    return 1;
}
fn cct_keep(ok: CertOk, len: u64) -> u64 {
    sent = sent + len;
    return 1;
}
fn cct_try(identity: u64, len: u64) -> u64 {
    if cw_decode_cert() == 1 {
        let ok = cwv_cert(identity);
        if ok == 1 {
            return cct_keep(ok, len);
        }
        // a second path that skips the verify
        return cct_keep(1, len);
    }
    return 0;
}
fn main() -> u64 {
    return cct_try(7, 200) - 1;
}
@legacy;
