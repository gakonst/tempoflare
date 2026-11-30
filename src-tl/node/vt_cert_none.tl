// Finalization certificates unchecked (link node/fin.tl's vt_cert_ok for
// the BLS check): every certificate is accepted.
@deterministic;
@total fn vt_cert_ok(digest: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    return 1;
}

