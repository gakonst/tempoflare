// cf/pg_wasm.tl: the cf store's device in a wasm core (scripts/cf-tlc.sh
// links it in place of cf/pg_sim.tl, the x86 device). The pg_* calls are
// the host's imports (cf/follow_wasm.tl: the Durable Object's SQLite); what
// the x86 glue (cf/state_cf.tl, cf/snap_cf.tl) asks of the device besides
// them is answered here: no device file, stats or diff file, the clock from
// the host's now(), and no files (a U line's snapshot cannot be opened: a
// wasm core gets its snapshot from the host, not a path).

@total fn ps_stat(i: u64) -> u64 {
    return 0;
}

// cf/pg_sim.tl's TL_CF_DEV / TL_CF_STATS / TL_CF_DIFF: none here.
@total fn cf_dev_open() -> u64 {
    return 0;
}

@total fn cf_now_us() -> u64 {
    return tf_now() / 1000;
}

// -ENOENT: there is no file system.
@total fn cf_file_open(path: u64) -> u64 {
    return wsub(0, 2);
}

@total fn cf_file_read(fd: u64, p: u64, n: u64, off: u64) -> u64 {
    return wsub(0, 9);
}

@total fn cf_file_close(fd: u64) -> u64 {
    return 0;
}

@total fn cf_diff_out(p: u64, n: u64) -> u64 {
    return 0;
}

// No write-back table here: every write goes to the host, so nothing may
// be written early in a step without its own sync (src-tl/cf/rpc.tl
// tfr_fetch refuses a load that would need it).
@total fn ov_fits(n: u64, b: u64) -> u64 {
    return 0;
}
