// cf/pg_sim.tl: the simulated Durable Object SQLite device behind the host
// ABI's page imports (README.md, "The host ABI": pg_get, pg_put,
// pg_del, pg_sync), for the x86 builds of the cf store (cf/store.tl): the
// DST driver (drivers/cf_store_dst.tl) and the follower with
// STATE_FILES=cf. The wasm build links the host's imports in this file's
// place; the store calls the same four functions through the same world.
//
// The device is what the Durable Object gives: a key-value table per
// small table number, read-your-writes inside a step, and pg_sync the
// transaction boundary: every write since the last pg_sync becomes durable
// at once, or (a crash) none does. No torn writes, no reordering.
//
// Built as a log of records and an index (prefix ps_):
//   record   u32 vlen (PS_DEL: a delete) | u8 table | u8 klen | u8 magic
//            | u8 0 | key | value, padded to 8 bytes; a commit marker is
//            table 0 with an 8-byte value (the sync's sequence number)
//   index    PS_IX cells, linear probing on a hash of (table, key): the
//            record's offset / 8 + 1 in the low 40 bits, a 24-bit
//            fingerprint above; never deleted (a delete is a record)
//   modes    0 memory (the log in PS_MEM bytes of bss: the DST), 1 a file
//            (appended through a PS_WB write buffer, read with pread: the
//            follower's runs), opened with ps_open
//   crash    ps_crash(): the log is cut back to the last commit (file mode:
//            ftruncate) and the index rebuilt by scanning it, as a reopen
//            after a real crash does (ps_open of an existing file stops at
//            its last commit marker and cuts the rest)
//   faults   ps_die_after(n): after n more puts or deletes the device is
//            dead (every write dropped, pg_sync fails with 1), a crash in
//            the middle of a commit
// Counters (ps_stat): gets, get hits, get bytes, puts, put bytes, deletes,
// syncs, log bytes, records, index cells used.

@nondeterministic("the simulated device's file mode reads and writes a log file (open, pread, pwrite, ftruncate): the device's contents depend only on the writes the store made");
@trusted("the simulated device (x86 test builds only): raw log, index and file syscalls, every offset checked against PS_MEM, PS_WB or the file's length (halts otherwise)");

const PS_MEM = 1073741824;       // memory-mode log bytes (bss: touched as used)
const PS_IX = 33554432;          // index cells (a power of two)
const PS_IXM = 33554431;
const PS_WB = 16777216;          // file mode: write buffer bytes
const PS_RB = 4096;              // file mode: one read
const PS_DEL = 4294967295;       // vlen of a delete record
const PS_MAGIC = 167;
const PS_KMAX = 255;
const PS_VMAX = 8388608;         // the largest value (README.md: rows up to ~2 MB; code needs more in the sim)
const PS_ITER = 4294967296;      // bound of a scan of the log (records)

world cf { disk: pg_get, pg_put, pg_del, pg_sync, cf_file_open, cf_file_read, cf_file_close, cf_diff_out; env: cf_dev_open; clock: cf_now_us; }

var ps_mode: u64;
var ps_fd: u64;
var ps_mem: [u8; PS_MEM];
var ps_ix: [u64; PS_IX];
var ps_wb: [u8; PS_WB];
var ps_rb: [u8; PS_RB];
var ps_end: u64;                 // log bytes (committed and not)
var ps_cend: u64;                // log bytes up to the last commit marker
var ps_fend: u64;                // file mode: bytes written to the file (the write buffer holds ps_fend..ps_end)
var ps_seq: u64;                 // syncs since the log began
var ps_dead: u64;                // 1: the device died (ps_die_after)
var ps_die_n: u64;               // writes left before it dies (0: never)
var ps_used: u64;                // index cells in use
var ps_nrec: u64;
var ps_st: [u64; 16];
var ps_path: [u8; 4096];
var ps_hdr: [u8; 64];
var ps_kb: [u8; 256];

@total fn ps_stat(i: u64) -> u64 {
    if i == 7 {
        return ps_end;
    }
    if i == 8 {
        return ps_nrec;
    }
    if i == 9 {
        return ps_used;
    }
    if i < 16 {
        return ps_st[i];
    }
    return 0;
}

fn ps_stat_reset() -> u64 {
    let i = 0;
    while i < 7 fuel 7 {
        ps_st[i] = 0;
        i = i + 1;
    }
    return 0;
}

fn ps_hash(table: u64, k: u64, kl: u64) -> u64 {
    let h = wmul(wadd(table, 0x9e3779b97f4a7c15) ^ kl, 0xbf58476d1ce4e5b9);
    let i = 0;
    while i + 8 <= kl fuel PS_KMAX {
        h = wmul(h ^ load64(k + i), 0x94d049bb133111eb);
        h = h ^ (h >> 29);
        i = i + 8;
    }
    while i < kl fuel 8 {
        h = wmul(h ^ load8(k + i), 0x100000001b3);
        i = i + 1;
    }
    h = h ^ (h >> 31);
    h = wmul(h, 0x94d049bb133111eb);
    return h ^ (h >> 29);
}

fn ps_cpy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i + 8 <= n fuel PS_VMAX {
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    while i < n fuel 8 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// The address of n bytes of the log at off (memory mode, or the write
// buffer's part in file mode); file mode reads at most PS_RB bytes of the
// file into ps_rb.
fn ps_at(off: u64, n: u64) -> u64 {
    if ps_mode == 0 {
        if off > PS_MEM || n > PS_MEM - off {
            exit(150);
        }
        return bufaddr(ps_mem) + off;
    }
    if off >= ps_fend {
        if off - ps_fend > PS_WB || n > PS_WB - (off - ps_fend) {
            exit(150);
        }
        return bufaddr(ps_wb) + (off - ps_fend);
    }
    if n > PS_RB {
        exit(150);
    }
    let r = syscall6(17, ps_fd, bufaddr(ps_rb), n, off, 0, 0);
    if r != n {
        exit(151);
    }
    return bufaddr(ps_rb);
}

// Copies n bytes of the log at off to dst.
fn ps_read(dst: u64, off: u64, n: u64) -> u64 {
    if ps_mode == 0 || off >= ps_fend {
        ps_cpy(dst, ps_at(off, n), n);
        return 0;
    }
    // file: the part in the file by pread, the rest from the buffer
    let inf = n;
    if off + n > ps_fend {
        inf = ps_fend - off;
    }
    let r = syscall6(17, ps_fd, dst, inf, off, 0, 0);
    if r != inf {
        exit(151);
    }
    if inf < n {
        let p = ps_at(ps_fend, n - inf);
        let i = 0;
        while i < n - inf fuel PS_VMAX {
            store8(dst + inf + i, load8(p + i));
            i = i + 1;
        }
    }
    return 0;
}

fn ps_flush() -> u64 {
    if ps_mode == 0 || ps_end == ps_fend {
        return 0;
    }
    let n = ps_end - ps_fend;
    let w = 0;
    while w < n fuel 1048576 {
        let r = syscall6(18, ps_fd, bufaddr(ps_wb) + w, n - w, ps_fend + w, 0, 0);
        if slt(r, 1) == 1 {
            exit(152);
        }
        w = w + r;
    }
    ps_fend = ps_end;
    return 0;
}

// Appends a record; returns its offset.
fn ps_append(table: u64, k: u64, kl: u64, v: u64, vl: u64) -> u64 {
    let body = vl;
    if vl == PS_DEL {
        body = 0;
    }
    let n = (8 + kl + body + 7) / 8 * 8;
    if ps_mode == 1 && ps_end - ps_fend + n > PS_WB {
        ps_flush();
    }
    if ps_mode == 0 && ps_end + n > PS_MEM {
        exit(153);
    }
    let off = ps_end;
    let p = ps_at(off, n);
    store32(p, vl);
    store8(p + 4, table);
    store8(p + 5, kl);
    store8(p + 6, PS_MAGIC);
    store8(p + 7, 0);
    ps_cpy(p + 8, k, kl);
    ps_cpy(p + 8 + kl, v, body);
    let i = 8 + kl + body;
    while i < n fuel 8 {
        store8(p + i, 0);
        i = i + 1;
    }
    ps_end = ps_end + n;
    ps_nrec = ps_nrec + 1;
    return off;
}

// The index cell of (table, key): the cell holding it, or the empty cell
// where it goes.
fn ps_find(table: u64, k: u64, kl: u64, h: u64) -> u64 {
    let fp = h >> 40;
    let i = h & PS_IXM;
    let n = 0;
    while n < PS_IX fuel PS_IX {
        let c = ps_ix[i];
        if c == 0 {
            return i;
        }
        if (c >> 40) == fp {
            let off = ((c & 1099511627775) - 1) * 8;
            let p = ps_at(off, 8 + kl);
            if load8(p + 4) == table && load8(p + 5) == kl && ps_eqn(p + 8, k, kl) == 1 {
                return i;
            }
        }
        i = (i + 1) & PS_IXM;
        n = n + 1;
    }
    exit(154);
    return 0;
}

fn ps_eqn(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i + 8 <= n fuel PS_KMAX {
        if load64(a + i) != load64(b + i) {
            return 0;
        }
        i = i + 8;
    }
    while i < n fuel 8 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The index cell i (ps_find's answer for hash h) to the record at off.
fn ps_index_at(i: u64, h: u64, off: u64) -> u64 {
    if ps_ix[i] == 0 {
        ps_used = ps_used + 1;
        if ps_used > PS_IX / 4 * 3 {
            exit(155);
        }
    }
    ps_ix[i] = ((h >> 40) << 40) | (off / 8 + 1);
    return 0;
}

fn ps_index(table: u64, k: u64, kl: u64, off: u64) -> u64 {
    let h = ps_hash(table, k, kl);
    return ps_index_at(ps_find(table, k, kl, h), h, off);
}

// The log from scratch: the index of every record before the last commit
// marker, and the log cut there.
fn ps_rebuild() -> u64 {
    let i = 0;
    while i < PS_IX fuel PS_IX {
        ps_ix[i] = 0;
        i = i + 1;
    }
    ps_used = 0;
    ps_nrec = 0;
    // pass 1: the last commit marker
    let off = 0;
    let last = 0;
    let n = 0;
    while off + 8 <= ps_end && n < PS_ITER fuel PS_ITER {
        ps_read(bufaddr(ps_hdr), off, 8);
        let hp = bufaddr(ps_hdr);
        if load8(hp + 6) != PS_MAGIC {
            break;
        }
        let vl = load32(hp);
        let kl = load8(hp + 5);
        let body = vl;
        if vl == PS_DEL {
            body = 0;
        }
        let rn = (8 + kl + body + 7) / 8 * 8;
        if off + rn > ps_end {
            break;
        }
        if load8(hp + 4) == 0 {
            last = off + rn;
            if body == 8 {
                ps_read(bufaddr(ps_hdr) + 8, off + 8 + kl, 8);
                ps_seq = load64(bufaddr(ps_hdr) + 8);
            }
        }
        off = off + rn;
        n = n + 1;
    }
    ps_end = last;
    ps_cend = last;
    if ps_mode == 1 {
        if syscall6(77, ps_fd, last, 0, 0, 0, 0) != 0 {
            exit(156);
        }
        ps_fend = last;
    }
    // pass 2: the index
    off = 0;
    n = 0;
    let kb = bufaddr(ps_kb);
    while off < last && n < PS_ITER fuel PS_ITER {
        ps_read(bufaddr(ps_hdr), off, 8);
        let hp = bufaddr(ps_hdr);
        let vl = load32(hp);
        let kl = load8(hp + 5);
        let t = load8(hp + 4);
        let body = vl;
        if vl == PS_DEL {
            body = 0;
        }
        if t != 0 {
            ps_read(kb, off + 8, kl);
            ps_index(t, kb, kl, off);
        }
        ps_nrec = ps_nrec + 1;
        off = off + (8 + kl + body + 7) / 8 * 8;
        n = n + 1;
    }
    return 0;
}

// Opens the device: mode 0 (memory, empty) or 1 (the file at the
// NUL-terminated path, created when missing, its log replayed up to the
// last commit). Returns the syncs the log holds.
fn ps_open(mode: u64, path: u64) -> u64 {
    ps_mode = mode;
    ps_end = 0;
    ps_cend = 0;
    ps_fend = 0;
    ps_seq = 0;
    ps_dead = 0;
    ps_die_n = 0;
    if mode == 1 {
        let i = 0;
        while i < 4095 fuel 4095 {
            let c = load8(path + i);
            ps_path[i] = c;
            if c == 0 {
                break;
            }
            i = i + 1;
        }
        let fd = syscall6(2, bufaddr(ps_path), 524354, 420, 0, 0, 0);
        if slt(fd, 0) == 1 {
            exit(158);
        }
        ps_fd = fd;
        // the file's size: lseek to the end
        let sz = syscall6(8, fd, 0, 2, 0, 0, 0);
        if slt(sz, 0) == 1 {
            exit(158);
        }
        ps_end = sz;
        ps_fend = sz;
    }
    ps_rebuild();
    return ps_seq;
}

// A crash: the writes since the last pg_sync are gone (the reopen's scan).
fn ps_crash() -> u64 {
    if ps_mode == 1 {
        ps_flush();
    }
    ps_end = ps_cend;
    if ps_mode == 1 {
        ps_fend = ps_cend;
    }
    ps_dead = 0;
    ps_die_n = 0;
    return ps_rebuild();
}

fn ps_die_after(n: u64) -> u64 {
    ps_die_n = n;
    return 0;
}

fn ps_write_ok() -> u64 {
    if ps_dead == 1 {
        return 0;
    }
    if ps_die_n > 0 {
        ps_die_n = ps_die_n - 1;
        if ps_die_n == 0 {
            ps_dead = 1;
            return 0;
        }
    }
    return 1;
}

// The device of a node build (cf/state_cf.tl's first state call): the
// file named by TL_CF_DEV when the environment has it, else memory.
// Returns 1 when TL_CF_STATS=1 (per-block stats lines). The wasm build's
// host file defines it as nothing (the Durable Object's SQLite is open).
var ps_env: [u8; 65536];
var ps_envp: [u8; 24] = "/proc/self/environ";
var ps_k1: [u8; 16] = "TL_CF_DEV=";
var ps_k2: [u8; 16] = "TL_CF_STATS=1";
var ps_k3: [u8; 16] = "TL_CF_DIFF=";
var ps_dpath: [u8; 4096];
var ps_dfd: u64;
var ps_dw: [u8; 16];
fn ps_env_has(i: u64, k: u64, kl: u64) -> u64 {
    let j = 0;
    while j < kl fuel 16 {
        if i + j >= 65536 || ps_env[i + j] != load8(k + j) {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}
fn cf_dev_open() -> u64 {
    let n = 0;
    let fd = syscall6(2, bufaddr(ps_envp), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 0 {
        while n < 65535 fuel 1024 {
            let r = syscall6(0, fd, bufaddr(ps_env) + n, 65535 - n, 0, 0, 0);
            if slt(r, 1) == 1 {
                break;
            }
            n = n + r;
        }
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    let stats = 0;
    let mode = 0;
    let i = 0;
    while i < n fuel 65536 {
        if ps_env_has(i, bufaddr(ps_k1), 10) == 1 {
            let j = 0;
            while i + 10 + j < n && ps_env[i + 10 + j] != 0 && j < 4095 fuel 4095 {
                ps_path[j] = ps_env[i + 10 + j];
                j = j + 1;
            }
            ps_path[j] = 0;
            mode = 1;
        }
        if ps_env_has(i, bufaddr(ps_k2), 13) == 1 {
            stats = stats | 1;
        }
        if ps_env_has(i, bufaddr(ps_k3), 11) == 1 {
            let j = 0;
            while i + 11 + j < n && ps_env[i + 11 + j] != 0 && j < 4095 fuel 4095 {
                ps_dpath[j] = ps_env[i + 11 + j];
                j = j + 1;
            }
            ps_dpath[j] = 0;
            let fd = syscall6(2, bufaddr(ps_dpath), 577, 420, 0, 0, 0);
            if slt(fd, 0) == 1 {
                exit(158);
            }
            ps_dfd = fd;
            stats = stats | 2;
        }
        // the next variable
        while i < n && ps_env[i] != 0 fuel 65536 {
            i = i + 1;
        }
        i = i + 1;
    }
    let path = bufaddr(ps_tmp_path);
    let j = 0;
    while j < 4096 fuel 4096 {
        store8(path + j, ps_path[j]);
        j = j + 1;
    }
    ps_open(mode, path);
    return stats;
}
var ps_tmp_path: [u8; 4096];

var ps_ts: [u8; 16];
// Microseconds on the monotonic clock (the stats lines' timings only).
fn cf_now_us() -> u64 {
    syscall6(228, 1, bufaddr(ps_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(ps_ts)), 1000000), load64(bufaddr(ps_ts) + 8) / 1000);
}

// A file read whole by the x86 tools (a snapshot, a diff log): open(2)
// O_RDONLY of the NUL-terminated path, pread(2), close(2). On Cloudflare
// the same bytes come as BLOB events.
fn cf_file_open(path: u64) -> u64 {
    return syscall6(2, path, 0, 0, 0, 0, 0);
}
fn cf_file_read(fd: u64, p: u64, n: u64, off: u64) -> u64 {
    return syscall6(17, fd, p, n, off, 0, 0);
}
fn cf_file_close(fd: u64) -> u64 {
    return syscall6(3, fd, 0, 0, 0, 0, 0);
}

// A block's diff appended to the TL_CF_DIFF file: its length (u64), its
// bytes (the Chain DO's BLOB_PUT of diff/<number> on Cloudflare).
fn cf_diff_out(p: u64, n: u64) -> u64 {
    store64(bufaddr(ps_dw), n);
    let w = syscall6(1, ps_dfd, bufaddr(ps_dw), 8, 0, 0, 0);
    let k = 0;
    while k < n fuel 1048576 {
        let r = syscall6(1, ps_dfd, p + k, n - k, 0, 0, 0);
        if slt(r, 1) == 1 {
            exit(152);
        }
        k = k + r;
    }
    return w;
}

// ---- the host ABI (README.md) ----

// The value of (table, key) into vptr (at most vcap bytes): its length,
// or PS_ABSENT (-1) when there is none. A value longer than vcap is an
// error of the caller (halts).
fn pg_get(table: u64, kptr: u64, klen: u64, vptr: u64, vcap: u64) -> u64 {
    ps_st[0] = ps_st[0] + 1;
    if table == 0 || klen > PS_KMAX {
        exit(159);
    }
    let i = ps_find(table, kptr, klen, ps_hash(table, kptr, klen));
    let c = ps_ix[i];
    if c == 0 {
        return 18446744073709551615;
    }
    let off = ((c & 1099511627775) - 1) * 8;
    ps_read(bufaddr(ps_hdr), off, 8);
    let vl = load32(bufaddr(ps_hdr));
    if vl == PS_DEL {
        return 18446744073709551615;
    }
    if vl > vcap {
        return vl;              // too long for the caller's buffer: its length, nothing copied
    }
    ps_read(vptr, off + 8 + klen, vl);
    ps_st[1] = ps_st[1] + 1;
    ps_st[2] = ps_st[2] + vl;
    return vl;
}

fn pg_put(table: u64, kptr: u64, klen: u64, vptr: u64, vlen: u64) -> u64 {
    ps_st[3] = ps_st[3] + 1;
    ps_st[4] = ps_st[4] + vlen;
    if table == 0 || klen > PS_KMAX || vlen > PS_VMAX {
        exit(161);
    }
    if ps_write_ok() == 0 {
        return 0;
    }
    let h = ps_hash(table, kptr, klen);
    let i = ps_find(table, kptr, klen, h);
    let off = ps_append(table, kptr, klen, vptr, vlen);
    ps_index_at(i, h, off);
    return 0;
}

fn pg_del(table: u64, kptr: u64, klen: u64) -> u64 {
    ps_st[5] = ps_st[5] + 1;
    if table == 0 || klen > PS_KMAX {
        exit(162);
    }
    if ps_write_ok() == 0 {
        return 0;
    }
    let h = ps_hash(table, kptr, klen);
    let i = ps_find(table, kptr, klen, h);
    if ps_ix[i] == 0 {
        return 0;               // never written: nothing to delete
    }
    let off = ps_append(table, kptr, klen, 0, PS_DEL);
    ps_index_at(i, h, off);
    return 0;
}

// Commits every write since the last sync: 0, or 1 when the device died.
fn pg_sync() -> u64 {
    ps_st[6] = ps_st[6] + 1;
    if ps_dead == 1 {
        return 1;
    }
    ps_seq = ps_seq + 1;
    store64(bufaddr(ps_hdr) + 32, ps_seq);
    ps_append(0, 0, 0, bufaddr(ps_hdr) + 32, 8);
    if ps_mode == 1 {
        ps_flush();
    }
    ps_cend = ps_end;
    return 0;
}

@total fn cf_on_commit(blk_num: u64) -> u64 { return 0; }
