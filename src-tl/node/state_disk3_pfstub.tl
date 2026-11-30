// state_disk3_pfstub.tl: STATE_FILES=disk3 builds without the handler
// (node/sources.sh; the state drivers, tests/node/state_disk/build.sh):
// node/state_disk3_pftx.tl (where the handler and node/import.tl link) has
// no block and no transaction fields to derive keys from.

@deterministic;

// No block to read ahead (drivers call node/state_disk3_pfb.tl's
// d3_prefetch themselves, src-tl/tests/d3pf_front.tl).
@total fn d3pf_block() -> u64 {
    return 0;
}

@total fn d3pf_nocut() -> u64 {
    return 0;
}

@total fn d3pf_ntx() -> u64 {
    return 0;
}

@total @span(snd, 20) fn v3k_from_tx(tx: u64, snd: u64) -> u64 {
    return 0;
}

@total @span(snd, 20, out, 32) fn v3k_exph(tx: u64, snd: u64, out: u64) -> u64 {
    return 0;
}

// node/handler.tl's seen slot keys noted, which node/state_disk3_hot.tl
// d3h_noted reads: none here (no handler; the state drivers note their own,
// tests/node/state_disk/build.sh).
var hd_snk: [u8; 2097152];

// node/handler_ft.tl's ring hint for node/state_disk3_hot.tl d3h_ring_at:
// never set without the handler.
var hd_ringh: u64;
var hd_ringk: [u8; 32];
