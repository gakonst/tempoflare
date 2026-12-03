// cf/dev_wasm.tl: the cf store's device glue in the full-state core
// (scripts/cf-full-core.sh), in cf/pg_sim.tl's place: the four pg_*
// calls are the host's imports (cf/full_wasm.tl), so what is left of
// pg_sim.tl's world is answered here. No device file (the DO's SQLite is
// the device), no per-commit stats lines, no diff file (the TLDIFF01
// diffs are off: no replicas follow this core), no snapshot file (the
// snapshot arrives as admin events, cf/full.tl), and the clock is the
// host's now().

world cfw { env: cf_dev_open; clock: cf_now_us; disk: cf_file_open, cf_file_read, cf_file_close, cf_diff_out; }

// stats off (bit 0), diffs off (bit 1)
@total fn cf_dev_open() -> u64 {
    return 0;
}

@total fn cf_now_us() -> u64 {
    return tf_now() / 1000;
}

@total fn cf_file_open(path: u64) -> u64 {
    return 18446744073709551615;
}

@total fn cf_file_read(fd: u64, p: u64, n: u64, off: u64) -> u64 {
    return 0;
}

@total fn cf_file_close(fd: u64) -> u64 {
    return 0;
}

@total fn cf_diff_out(p: u64, n: u64) -> u64 {
    return 0;
}

// cf/pg_sim.tl's counters (state_cf.tl's stats lines, never printed here)
@total fn ps_stat(i: u64) -> u64 {
    return 0;
}
