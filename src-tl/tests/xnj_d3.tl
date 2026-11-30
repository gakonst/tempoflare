// xnj_d3.tl: what the disk3 build's fronts (tests/d3pf_front.tl,
// d3c_front.tl) read of drivers/node_state_disk.tl, for
// drivers/xe_nst_j.tl, which this build links in its place: the same
// declarations, never set (d_addrs 0: the fronts draw nothing). The checker
// takes a pool pointer's span from its assignments (rt_alloc of D_ADDRB and
// D_GSB bytes): xnj_pools is never called.

var d_rng: u64;
var d_writes: u64;
var d_addrs: u64;
const D_NADDR = 256;
const D_NGS = 512;
const D_ADDRB = 5120;
const D_GSB = 26624;
var d_sum: u64;
var d_gs: u64;
@capacity(D_NGS, drop) var d_gsn: u64;

fn xnj_pools() -> u64 {
    d_addrs = rt_alloc(D_ADDRB);
    d_gs = rt_alloc(D_GSB);
    return 0;
}

// node/handler.tl's hd_seen_note, which xe_nst_d3.tl's xn_seen_note calls
// (x3's candidates' seen slots): this build links no handler, and its
// driver notes nothing.
@span(k32, 32) fn hd_seen_note(k32: u64) -> u64 {
    return 0;
}
