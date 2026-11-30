// v2_wal_sim.tl: store/v2_wal.tl's device over store/simdisk.tl (prefix
// v2wd_): the WAL ring is the last v2d_resv bytes of the one simulated
// device (store/v2_sim.tl keeps the state file below them), so a power
// loss tears, drops and reorders WAL writes with the state's.

@deterministic;

var v2wd_isopen: u64;
var v2wd_ctr: u64;

@total fn v2wd_dev() -> u64 {
    return sd_size;
}

// 0 opened (the region keeps what it holds), 7 when no region is reserved.
@span(path, 4096) fn v2wd_open(path: u64, create: u64) -> u64 {
    if v2d_resv == 0 || v2d_resv > v2wd_dev() {
        return 7;
    }
    v2wd_isopen = 1;
    return 0;
}

@total fn v2wd_size() -> u64 {
    return v2d_resv;
}

// The region has a fixed size: 0 when size fits it, else 1.
// The simulated device reads zeros where nothing was written: nothing to
// pre-write (store/v2_wal_file.tl's v2wd_prewrite).
@total fn v2wd_prewrite(n: u64) -> u64 {
    return 0;
}

@total fn v2wd_prewritten() -> u64 {
    return 0;
}

@total fn v2wd_grow(size: u64) -> u64 {
    if size > v2d_resv {
        return 1;
    }
    return 0;
}

@total @span(dst, n) fn v2wd_read(off: Off, dst: u64, n: u64) -> u64 {
    if off > v2d_resv || n > v2d_resv - off || v2d_resv > sd_size {
        return 1;
    }
    sd_read(wadd(sd_size - v2d_resv, off), dst, n);
    return 0;
}

@total @span(src, n) fn v2wd_write(off: Off, src: u64, n: u64) -> u64 {
    if off > v2d_resv || n > v2d_resv - off || v2d_resv > sd_size {
        return 1;
    }
    sd_write(wadd(sd_size - v2d_resv, off), src, n);
    return 0;
}

@total fn v2wd_sync() -> u64 {
    sd_fsync();
    return 0;
}

// The simulated syncer: the sync runs at the wait, so a crash between
// the send and the wait loses what a real syncer may not have synced yet.
var v2wd_sfly: u64;

@total fn v2wd_sync_send() -> u64 {
    if v2wd_isopen == 0 {
        return 0;
    }
    v2wd_sfly = 1;
    return 1;
}

fn v2wd_sync_wait() -> u64 {
    if v2wd_sfly == 0 {
        return 0;
    }
    v2wd_sfly = 0;
    if v2w_canary == 10 {
        // canary: acknowledged without the sync (must be caught)
        return 0;
    }
    return v2wd_sync();
}

@total fn v2wd_close() -> u64 {
    v2wd_isopen = 0;
    v2wd_sfly = 0;
    return 0;
}

// A fresh WAL id (deterministic: the DST replays a seed exactly).
@total fn v2wd_nonce() -> u64 {
    v2wd_ctr = wadd(v2wd_ctr, 0x9E3779B97F4A7C15);
    return v2wd_ctr | 1;
}

// The WAL region: the device's last n bytes (before v2w_open).
@total fn v2wd_reserve(n: u64) -> u64 {
    v2d_resv = n / 512 * 512;
    return 0;
}

// --- processes: the simulated device is this process's memory, so merges
// run in-line (store/v2_merge.tl) and nothing forks ---

const V2WD_RUN = 18446744073709551615;

@total fn v2wd_can_fork() -> u64 {
    return 0;
}

@halts("halt primitive: stops the process") fn v2wd_fork() -> ! {
    exit(78);
    return 0;
}

@total fn v2wd_wait(pid: u64, nohang: u64) -> u64 {
    return 255;
}

@total fn v2wd_kill(pid: u64) -> u64 {
    return 0;
}

@total fn v2wd_getpid() -> u64 {
    return 1;
}

@total fn v2wd_pdeath(ppid: u64) -> u64 {
    return 0;
}

@halts("halt primitive: stops the process") fn v2wd_exit(code: u64) -> ! {
    exit(code & 255);
    return 0;
}

@span(return, n) fn v2wd_shm(n: u64) -> u64 {
    return mpt_block(n, 1);
}

@total fn v2wd_nap(us: u64) -> u64 {
    return 0;
}

unitless v2wd_nonce "a random WAL id (a counter's mix), not an account nonce";
