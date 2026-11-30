// v2_sim_batch.tl: v2d_read_batch for store/v2_sim.tl (the simulated
// device of the DSTs): store/v2_file_batch.tl's call, page by page through
// v2d_read. Returns how many pages could not be read (left zero).

@deterministic;

const V2DB_MAX = 65536;
var v2db_batches: u64;
var v2db_pages: u64;

// store/v2_file_batch.tl's setup: nothing to set up here.
@total fn v2d_batch_open() -> u64 {
    return 0;
}

@span(offs, n * 8, pages, cap) fn v2d_read_batch(offs: u64, pages: u64, cap: u64, n: u64) -> u64 {
    if n > V2DB_MAX || n > cap / 4096 {
        exit(74);
    }
    if v2d_isopen == 0 {
        return n;
    }
    v2db_batches = wadd(v2db_batches, 1);
    v2db_pages = wadd(v2db_pages, n);
    let bad = 0;
    let i = 0;
    while i < n fuel V2DB_MAX {
        let pg = mpt_sl(pages, cap, i * 4096, 4096);
        if v2d_read(load64(offs + i * 8), pg, 4096) != 0 {
            pf_zero(pg, 4096);
            bad = wadd(bad, 1);
        }
        i = i + 1;
    }
    return bad;
}
