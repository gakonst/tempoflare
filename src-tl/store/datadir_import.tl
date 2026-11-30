// ---- TEMPOSB v1 ----

@deterministic;

var dd_sbmagic: [u8; 8] = "TEMPOSB";
var dd_st: [u8; 256];        // fstat's struct stat (dd_sys_fsize)

// The TEMPOSB reader's file syscalls.
world datadir_import_os { disk: dd_sys_open_ro, dd_sys_close, dd_sys_fsize, dd_sys_pread; }

// Its open fd, or a negative errno; path is NUL-terminated in its 4200 bytes.
@trusted("raw syscall: open(path, O_RDONLY) of a path datadir_tool's dt_arg NUL-terminates within 4200 bytes") @span(path, 4200) fn dd_sys_open_ro(path: u64) -> u64 {
    return syscall6(2, path, 0, 0, 0, 0, 0);
}

@total fn dd_sys_close(fd: u64) -> u64 {
    return syscall6(3, fd, 0, 0, 0, 0, 0);
}

// The open file's size (0 when fstat fails).
@total fn dd_sys_fsize(fd: u64) -> u64 {
    if syscall6(5, fd, bufaddr(dd_st), 0, 0, 0, 0) != 0 {
        return 0;
    }
    return load64(bufaddr(dd_st) + 48);
}

@total @span(p, n) fn dd_sys_pread(fd: u64, p: u64, n: u64, off: Off) -> u64 {
    return syscall6(17, fd, p, n, off, 0, 0);
}

// n bytes at off (fewer at the end of the file or on an error).
@span(buf, n) @pre(n <= 8192) fn dd_pread(fd: u64, buf: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    let t = 0;
    while t < 4294967296 && k < n fuel 4294967296 {
        t = t + 1;
        let room = n - k;
        let r = dd_sys_pread(fd, mpt_sl(buf, n, k, room), room, wadd(off, k));
        if r == 0 {
            return k;
        }
        if slt(r, 0) == 1 {
            if r != wsub(0, 4) {
                return k;
            }
        } else {
            if r > room {
                exit(70);
            }
            k = wadd(k, r);
            if k > n {
                exit(70);
            }
        }
    }
    return k;
}

@span(h, 40) fn dd_check_header(h: u64) -> u64 {
    if eng_eq(h, bufaddr(dd_sbmagic), 8) == 0 {
        dd_fail(4, 3);
    }
    if load8(h + 8) != 0 || load8(h + 9) != 1 {
        dd_fail(5, 3);
    }
    if load8(h + 10) != 0 || load8(h + 11) != 0 {
        dd_fail(6, 3);
    }
    let pairs = dd_get_be64(h + 32);
    if pairs == 0 {
        dd_fail(7, 3);
    }
    if dd_set_get(h + 12) == 0 {
        dd_fail_hex(10, h + 12, 20, 3);
    }
    return pairs;
}

// Walks every block header (pread) and checks the whole dump as
// format.rs's read_dump and import.rs's account check would, before
// anything is written. Returns the pair count; blocks in dd_blocks.
fn dd_sb_validate(fd: u64, size: u64) -> u64 {
    let off = 0;
    let pairs = 0;
    let blocks = 0;
    // every block moves off past at least its 40-byte header
    while blocks < 4294967296 && off < size fuel 4294967296 {
        let rest0 = size - off;
        if rest0 < 40 {
            dd_fail(3, 3);
        }
        if dd_pread(fd, bufaddr(dd_x), 40, off) != 40 {
            dd_fail(3, 3);
        }
        let p = dd_check_header(bufaddr(dd_x));
        let rest = rest0 - 40;
        if p > rest / 64 {
            dd_fail(8, 3);
        }
        // p * 64 <= rest: the block ends inside the dump
        off = wadd(wadd(off, 40), wmul(p, 64));
        pairs = wadd(pairs, p);
        blocks = blocks + 1;
    }
    if blocks == 0 || off < size {
        dd_fail(9, 3);
    }
    dd_blocks = blocks;
    return pairs;
}

var dd_rb: u64;              // 0 or DD_RBUF bytes (dd_rbp)
@range(DD_RBUF) var dd_rpos: u64;
@range(DD_RBUF) var dd_rend: u64;
var dd_rfd: u64;

@span(return, DD_RBUF) fn dd_rbp() -> u64 {
    if dd_rb == 0 {
        exit(70);
    }
    return dd_rb;
}

// The unread bytes: dd_rend - dd_rpos.
fn dd_rleft() -> u64 {
    let pos = dd_rpos;
    let end = dd_rend;
    if pos > end {
        exit(70);
    }
    return end - pos;
}

// At least n bytes at dd_rb + dd_rpos (moves the tail down and reads more).
@pre(n <= 64) fn dd_fill(n: u64) -> u64 {
    let left = dd_rleft();
    if left >= n {
        return 1;
    }
    let rb = dd_rbp();
    let pos = dd_rpos;
    if pos > 0 {
        // dst below src: rlp_copy's ascending copy keeps the tail intact
        rlp_copy(mpt_sl(rb, DD_RBUF, 0, left), mpt_sl(rb, DD_RBUF, pos, left), left);
        dd_rpos = 0;
        dd_rend = left;
    }
    let t = 0;
    while t < 4294967296 && dd_rend < n fuel 4294967296 {
        t = t + 1;
        let have = dd_rend;
        let room = DD_RBUF - have;
        let r = dd_sys_read(dd_rfd, mpt_sl(rb, DD_RBUF, have, room), room);
        if r == 0 {
            return 0;
        }
        if slt(r, 0) == 1 {
            if r != wsub(0, 4) {
                return 0;
            }
        } else {
            if r > room {
                exit(70);
            }
            dd_rend = DD_RBUF - (room - r);
        }
    }
    if dd_rend < n {
        return 0;
    }
    return 1;
}

// The next block's header at the read position: its account in dd_cur and
// its pair count (the position moves past it).
fn dd_sb_header() -> u64 {
    if dd_fill(40) == 0 {
        dd_fail(3, 3);
    }
    let h = mpt_sl(dd_rbp(), DD_RBUF, dd_rpos, 40);
    let left = dd_check_header(h);
    rlp_copy(bufaddr(dd_cur), h + 12, 20);
    let pos = dd_rpos;
    if pos > DD_RBUF - 40 {
        exit(70);
    }
    dd_rpos = pos + 40;
    return left;
}

// How many of a block's left pairs are buffered (at least one; reads more).
fn dd_sb_run(left: u64) -> u64 {
    if dd_fill(64) == 0 {
        dd_fail(8, 3);
    }
    let k = dd_rleft() / 64;
    if k > left {
        k = left;
    }
    return k;
}

// Pair j of the k buffered pairs at the read position.
@span(return, 64) fn dd_sb_pair(j: u64) -> u64 {
    if j >= DD_RBUF / 64 {
        exit(70);
    }
    return mpt_sl(dd_rbp(), DD_RBUF, dd_rpos + j * 64, 64);
}

// Moves the read position past k pairs.
fn dd_sb_skip(k: u64) -> u64 {
    let left = dd_rleft();
    if k > left / 64 || k > DD_RBUF / 64 {
        exit(70);
    }
    let room = DD_RBUF - dd_rpos;
    let adv = k * 64;
    if adv > room {
        exit(70);
    }
    dd_rpos = DD_RBUF - (room - adv);
    return 0;
}

// ---- keys the dump repeats (RUST_SEMANTICS.md 3.1) ----
// Rust's ETL keeps the numerically larger value of a key the dump repeats.
// The engine's bulk import does the same whatever the order (eng_bulk_finish
// keeps the larger value of equal keys, #759), so the stream puts every
// non-genesis pair once and needs no second pass. A dump value of a genesis
// slot is raised into the genesis slot table instead (dd_gs), which
// dd_gen(DD_GEN_BULK) puts after the dump.

const DD_PAIRS_MAX = 1099511627776;   // 64 TiB of pairs

// Streams the (validated) dump into eng_bulk_slot; returns non-zero entries.
fn dd_sb_stream(fd: u64) -> u64 {
    if dd_rb == 0 {
        dd_rb = mpt_block(DD_RBUF, 1);
    }
    dd_rfd = fd;
    dd_rpos = 0;
    dd_rend = 0;
    let entries = 0;
    let t = 0;
    while t < 4294967296 && dd_fill(1) == 1 fuel 4294967296 {
        t = t + 1;
        let left = dd_sb_header();
        let gst = dd_set_has_storage(bufaddr(dd_cur));
        let u = 0;
        while u < DD_PAIRS_MAX && left > 0 fuel DD_PAIRS_MAX {
            u = u + 1;
            let k = dd_sb_run(left);
            let j = 0;
            while j < k fuel 262144 {
                let p = dd_sb_pair(j);
                if eng_is0(p + 32, 32) == 0 {
                    entries = wadd(entries, 1);
                    let g = 0;
                    if gst == 1 {
                        g = dd_gs_find(bufaddr(dd_cur), p, 0);
                    }
                    if g == 0 {
                        eng_bulk_slot(bufaddr(dd_cur), p, p + 32);
                    } else {
                        dd_gs_hits = wadd(dd_gs_hits, 1);
                        let e = dd_gse(g - 1);
                        if dd_cmp(p + 32, e + 64, 32) == 2 {
                            rlp_copy(e + 64, p + 32, 32);
                        }
                    }
                }
                j = j + 1;
            }
            dd_sb_skip(k);
            if k > left {
                exit(70);
            }
            left = left - k;
        }
    }
    return entries;
}

fn dd_peak_rss_kib() -> u64 {
    let fd = dd_sys_open_ro(bufaddr(dd_procst));
    if slt(fd, 0) == 1 {
        return 0;
    }
    let n = dd_sys_read(fd, bufaddr(dd_x), 8000);
    dd_sys_close(fd);
    if slt(n, 1) == 1 || n > 8000 {
        return 0;
    }
    let i = 0;
    while i < 8000 && i + 6 < n fuel 8000 {
        if eng_eq(bufaddr(dd_x) + i, bufaddr(dd_hwm), 6) == 1 {
            let p = i + 6;
            let v = 0;
            while p < 8000 && p < n fuel 8000 {
                let c = load8(bufaddr(dd_x) + p);
                if c >= '0' && c <= '9' {
                    v = wadd(wmul(v, 10), c - '0');
                } else if c != ' ' && c != 9 {
                    break;
                }
                p = p + 1;
            }
            return v;
        }
        i = i + 1;
    }
    return 0;
}

var dd_procst: [u8; 4200] = "/proc/self/status";
var dd_hwm: [u8; 8] = "VmHWM:";

@span(dump, 4200) fn dd_cmd_import(path: u64, dump: u64, ram_mib: u64) -> u64 {
    // size the arena from the dump (64 B per entry) before any allocation
    let sfd = dd_sys_open_ro(dump);
    let est = 0;
    if slt(sfd, 0) == 0 {
        est = dd_sys_fsize(sfd) / 64;
        dd_sys_close(sfd);
    }
    dd_bulk_config(ram_mib, est + 1048576);
    dd_init();
    let t0 = dd_now_ms();
    dd_read_stdin();
    dd_gen(0);
    dd_gs_alloc(wadd(dd_gslots, 1));
    dd_gen(DD_GEN_SET | DD_GEN_GS);
    let fd = dd_sys_open_ro(dump);
    if slt(fd, 0) == 1 {
        dd_fail(2, 3);
    }
    let size = dd_sys_fsize(fd);
    let pairs = dd_sb_validate(fd, size);
    let blocks = dd_blocks;
    let t1 = dd_now_ms();
    eng_bulk_begin(path, wadd(wadd(pairs, dd_gslots), 1));
    // an engine that imports the dump itself (datadir v2, store/v2_eng.tl:
    // in parallel) answers 1; datadir v1 (eng.tl) takes it pair by pair
    let entries = 0;
    if eng_bulk_dump(fd, size) == 1 {
        entries = eng_bulk_entries();
    } else {
        entries = dd_sb_stream(fd);
    }
    dd_sys_close(fd);
    let t2 = dd_now_ms();
    // genesis after the dump (import.rs appends genesis storage after it)
    dd_gen(DD_GEN_SR | DD_GEN_BULK);
    dd_meta_build(entries, pairs, size, 1);
    let rc = eng_bulk_finish(bufaddr(dd_meta), DD_META_LEN, bufaddr(dd_root));
    if rc != 0 {
        dd_fail_num(11, rc, 4);
    }
    eng_close();
    let t3 = dd_now_ms();
    let ms = wsub(t3, t0);
    put('i');
    put('m');
    put('p');
    put('o');
    put('r');
    put('t');
    dd_kv(6);
    put_num(blocks);
    dd_kv(7);
    put_num(pairs);
    dd_kv(8);
    put_num(entries);
    dd_kv(9);
    put_num(size);
    dd_kv(5);
    dd_put_ms(ms);
    dd_kv(10);
    if ms == 0 {
        ms = 1;
    }
    put_num(wmul(entries, 1000) / ms);
    dd_kv(17);
    put_num(dd_gs_hits);
    dd_kv(11);
    put_num(dd_peak_rss_kib());
    dd_kv(3);
    dd_put0x(bufaddr(dd_aroot), 32);
    dd_kv(4);
    dd_put0x(bufaddr(dd_root), 32);
    put('\n');
    put('i');
    put('m');
    put('p');
    put('o');
    put('r');
    put('t');
    put('_');
    put('m');
    put('s');
    put(' ');
    put('v');
    put('a');
    put('l');
    put('i');
    put('d');
    put('a');
    put('t');
    put('e');
    put('=');
    put_num(wsub(t1, t0));
    put(' ');
    put('s');
    put('t');
    put('r');
    put('e');
    put('a');
    put('m');
    put('=');
    put_num(wsub(t2, t1));
    put(' ');
    put('f');
    put('i');
    put('n');
    put('i');
    put('s');
    put('h');
    put('=');
    put_num(wsub(t3, t2));
    put('\n');
    flush();
    return 0;
}
