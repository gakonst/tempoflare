// v2_file_batch.tl: v2d_read_batch for store/v2_file.tl, the batched page
// read store/v3_pf.tl issues: n whole 4 KiB pages at offs[i] into page i
// of the contiguous n-page area pages, through store/uring.tl's ring on the
// datadir's fd (one ring per process; its pread fallback when the ring is
// off). Link after v2_file.tl and uring.tl; store/v2_sim_batch.tl is the
// same call on the simulated device. Returns how many pages could not be
// read whole (their bytes past what was read are zero, so the page check
// the caller makes fails for them); an unopened datadir reads none.
// v2d_read_batch never sets the ring up (node/state_disk3_pfb.tl calls it
// from the block path, a @run path that may not reach mmap: tl0c error 61):
// the process that reads calls v2d_batch_open first (at store open), else
// it reads by pread.

@deterministic;

const V2DB_MAX = 65536;
const V2DB_BB = 524288;           // V2DB_MAX * 8
var v2db_bufs: u64;               // V2DB_BB: page i's address, for ur_get_batch
var v2db_batches: u64;
var v2db_pages: u64;
var v2db_ready: u64;

@once fn v2db_init() -> u64 {
    if v2db_ready == 1 {
        return 0;
    }
    v2db_bufs = mpt_block(V2DB_BB, 1);
    v2db_ready = 1;
    return 0;
}

// This process's batched reads set up: the page list and the ring
// (store/uring.tl's ur_on; its pread fallback when the kernel refuses).
fn v2d_batch_open() -> u64 {
    v2db_init();
    return ur_on();
}

@span(offs, n * 8, pages, cap) fn v2d_read_batch(offs: u64, pages: u64, cap: u64, n: u64) -> u64 {
    if n > V2DB_MAX || n > cap / 4096 {
        exit(74);
    }
    if v2d_isopen == 0 {
        return n;
    }
    v2db_init();
    if v2db_bufs == 0 {
        exit(74);
    }
    let i = 0;
    while i < n fuel V2DB_MAX {
        pf_w64(v2db_bufs, V2DB_BB, i * 8, wadd(pages, wmul(i, 4096)));
        i = i + 1;
    }
    v2db_batches = wadd(v2db_batches, 1);
    v2db_pages = wadd(v2db_pages, n);
    return ur_get_batch_up(v2d_fd, offs, mpt_slw(v2db_bufs, V2DB_BB, 0, n), n);
}
