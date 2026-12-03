// What src-tl/cf/ingest.tl reads of cf/hist.tl in a core without the state
// history (scripts/cf-ingest-core.sh: no store): no tf_status fields.

@total fn hs_status() -> u64 {
    return 0;
}
