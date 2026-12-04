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

// Per-block state cache vs DO SQLite summary emitted right after cs_commit():
// stx <head> <ah> <am> <sh> <sm> <se> <ch> <cm> <nh> <nm> <nw> <nu> <aw> <sw> <sd> <tr> <ea> <es> <en>
var cfw_st0: [u64; 24];
var cfw_sb: [u8; 256];
var cfw_dd: [u8; 20];

@total fn cfw_put(k: u64, c: u64) -> u64 {
    if k < 256 {
        cfw_sb[k] = c & 255;
        return k + 1;
    }
    return k;
}

@total fn cfw_sp_dec(k: u64, v: u64) -> u64 {
    let o = cfw_put(k, ' ');
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        cfw_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    while j < 20 && o < 256 fuel 20 {
        cfw_sb[o] = cfw_dd[j];
        o = o + 1;
        j = j + 1;
    }
    return o;
}

@total @pre(idx < 24) fn cfw_delta(k: u64, idx: u64) -> u64 {
    let v = cs_stat(idx);
    let d = wsub(v, cfw_st0[idx]);
    cfw_st0[idx] = v;
    return cfw_sp_dec(k, d);
}

@trusted("emits stx block state-cache telemetry via tf_log") fn cf_on_commit(blk_num: u64) -> u64 {
    let o = 0;
    o = cfw_put(o, 's'); o = cfw_put(o, 't'); o = cfw_put(o, 'x');
    o = cfw_sp_dec(o, blk_num);
    o = cfw_delta(o, 0);
    o = cfw_delta(o, 1);
    o = cfw_delta(o, 2);
    o = cfw_delta(o, 3);
    o = cfw_delta(o, 4);
    o = cfw_delta(o, 17);
    o = cfw_delta(o, 18);
    o = cfw_delta(o, 5);
    o = cfw_delta(o, 6);
    o = cfw_delta(o, 7);
    o = cfw_delta(o, 10);
    o = cfw_delta(o, 12);
    o = cfw_delta(o, 13);
    o = cfw_delta(o, 14);
    o = cfw_delta(o, 16);
    o = cfw_delta(o, 21);
    o = cfw_delta(o, 22);
    o = cfw_delta(o, 23);
    if o > 256 { o = 256; }
    tf_log(bufaddr(cfw_sb), o);
    return 0;
}
