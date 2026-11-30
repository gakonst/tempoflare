// The validator's block store: an append-only file of finalized blocks, each
// with its finalization certificate's bytes (commonware Finalization: the
// proposal and the recovered signatures, without the Certificate enum tag)
// when the validator holds one, indexed in memory by height and by digest.
// Build after net/sock.tl. Names bs_.
//
// Record (little-endian), BS_HDR bytes of header then the body:
//   0  u32 magic "TLBS"      4  u32 certlen      8  u32 blocklen
//   12 u32 0                 16 u64 height       24 digest[32]
//   56 u64 FNV-1a 64 of header[0..56) and the body
//   body = cert (certlen bytes) || block (blocklen bytes)
// A later record for a height or a digest supersedes an earlier one (a block
// stored first without its certificate, then with it).
//
// Index: open-addressing hash tables (height -> entry, digest -> entry),
// never a scan over all heights. At most bs_cap entries are indexed: when it
// is full the older half is dropped from the index (the records stay in the
// file; a restart indexes the newest ones again), so memory is bounded by
// the capacity given to bs_open.
//
//   bs_open(path, cap) -> 1 ok     opens (creates) the file and re-indexes
//                                  it: a torn tail (a short header, a short
//                                  body, or a bad checksum on the last
//                                  record) is truncated away
//   bs_put(h, d, c, cl, b, bl)     appends block b (bl bytes, digest d,
//                                  height h) with certificate c (cl bytes, 0
//                                  none); 1 stored, 0 already held as well
//                                  (same height and digest, with a
//                                  certificate when this one has one) or
//                                  refused
//   bs_by_height(h) / bs_by_dig(d) entry index or U64_ALL
//   bs_read(e, dst, dn) -> 1 ok    the entry's record at dst (header, then
//                                  the body at dst + BS_HDR), checksum
//                                  verified; bs_cl, bs_bl its lengths
//   bs_ecl(e) / bs_ebl(e) / bs_eh(e)  an entry's certificate and block
//                                  lengths and height
//   bs_sync()                      fdatasync (the raw call; 0 ok)
//   bs_durable() -> 0 ok           every record bs_put stored is on disk:
//                                  the forked writer drained (bs_wdrain),
//                                  then one fdatasync, skipped when the file
//                                  has not grown since the last one; else
//                                  the failed fdatasync's result (the
//                                  caller stops: the kernel may have dropped
//                                  the dirty pages). bs_nsyncs counts them,
//                                  bs_sync_ns their time (the resolver's
//                                  stats line: " store syncs N/us")
//   bs_wstart() -> 1 forked        the writes on a forked writer from here on
//                                  (below); bs_wstop() / bs_wdrain()
// bs_n entries indexed, bs_size the file's length, bs_trunc the bytes cut
// off a torn tail at open, bs_puts records appended since.
//
// The forked writer (bs_wstart, the validator with TL_BS_W=1: node/
// val_glue.tl node_start, before the state loads). bs_put on the process
// that forked it builds the record in a shared byte ring instead of
// bs_wbuf (one copy of the block, with the checksum word 0), indexes it at
// its file offset and returns 1 at once; the writer process takes the
// ring's entries in order, sums each one (the same FNV-1a over the same
// bytes, so the file is byte-identical) and pwrites it at that offset,
// then publishes the file's written end. bs_read of a record past that end
// waits for it, so every reader sees what bs_put stored. The file and the
// write order are the same as without it; what changes is when the bytes
// reach the kernel: a few ms after bs_put rather than inside it. The writer
// has no death signal: when its parent dies it drains the ring first, and
// it holds an exclusive flock on the file (shared with the parent's open
// file), which bs_open waits on (up to 10 s), so a restart never opens the
// store while the old writer still appends. A failed write halts the
// producer at its next bs_put or bs_read (without the writer bs_put
// returned 0 and the record was cut at the next open). A process forked
// from the producer later (bs_wme is not its pid) writes as before.

const BS_HDR = 64;
const BS_MAGIC = 1396855892;
const BS_CMAX = 1024;
// A block up to the proposer's cap (node/propose.tl PR_CAP, 8 MiB): a larger
// one was never stored, so peers could not serve it to a validator catching up.
const BS_BMAX = 8388608;
// BS_HDR + BS_CMAX + BS_BMAX: the largest record, the size of bs_wbuf
const BS_RMAX = 8389696;
// BS_CMAX + BS_BMAX: the largest body
const BS_BODYMAX = 8389632;
const BS_FNV0 = 14695981039346656037;
const BS_FNVP = 1099511628211;
const BS_GOLD = 11400714819323198485;
// The largest capacity bs_open takes (2^39; a larger one could not be
// allocated) and so the largest hash table (2^40 slots).
const BS_CAPMAX = 549755813888;
const BS_HSMAX = 1099511627776;
const BS_HMMAX = 1099511627775;
// No file offset reaches 2^62 (lseek returns below 2^63).
const BS_FMAX = 4611686018427387904;
// The old record scans' fuel.
const BS_SCAN = 4294967296;

var bs_fd: u64;
@range(549755813888) var bs_cap: u64;
@range(549755813888) var bs_n: u64;
var bs_size: u64;
var bs_trunc: u64;
var bs_puts: u64;
var bs_dsize: u64;          // bs_size at the last bs_durable fdatasync (0 at open: what the file held is synced once)
var bs_nsyncs: u64;         // fdatasyncs bs_durable ran
var bs_sync_ns: u64;        // ns bs_durable spent in them (the drain and the fdatasync)
var bs_cl: u64;
var bs_bl: u64;
@range(1099511627775) var bs_hmask: u64;
@range(1099511627776) var bs_hs: u64;
@range(40) var bs_hbits: u64;
// entries: spans of bs_cap words (bs_edig: bs_cap digests of 32 bytes)
var bs_eht: u64;
var bs_eoff: u64;
var bs_elen: u64;
var bs_edig: u64;
// hash tables: spans of bs_hs words, entry index + 1, 0 empty
var bs_th: u64;
var bs_td: u64;
var bs_hdr: u64;
var bs_wbuf: u64;

// The word tables bs_open maps with mem_alloc64 (each global's only
// assignment): k 0 bs_eht, 1 bs_eoff, 2 bs_elen (bs_cap words), 3 bs_th,
// 4 bs_td (bs_hs words). Halts unless table k is mapped and i is a word in it.
fn bs_tab(k: u64, i: u64) -> u64 {
    let b = 0;
    let n = 0;
    if k == 0 { b = bs_eht; n = bs_cap; }
    if k == 1 { b = bs_eoff; n = bs_cap; }
    if k == 2 { b = bs_elen; n = bs_cap; }
    if k == 3 { b = bs_th; n = bs_hs; }
    if k == 4 { b = bs_td; n = bs_hs; }
    if b == 0 || i >= n {
        rt_fatal(70);
        return 0;
    }
    return b;
}

@trusted("bs_tab halts unless word i is inside word table k (a bs_open mem_alloc64 span of its length)") fn bs_tld(k: u64, i: u64) -> u64 {
    return load64(bs_tab(k, i) + i * 8);
}

@trusted("bs_tab halts unless word i is inside word table k (a bs_open mem_alloc64 span of its length)") fn bs_tst(k: u64, i: u64, v: u64) -> u64 {
    store64(bs_tab(k, i) + i * 8, v);
    return 0;
}

// bs_hdr and bs_wbuf are span globals (tl0c/region.tl): each one's only
// assignment is a mem_alloc8 of a constant length, so past the guard the
// checker knows their spans.
@span(return, BS_HDR) fn bs_g_hdr() -> u64 {
    if bs_hdr == 0 {
        exit(70);
    }
    return bs_hdr;
}

@span(return, BS_RMAX) fn bs_g_wbuf() -> u64 {
    if bs_wbuf == 0 {
        exit(70);
    }
    return bs_wbuf;
}

@span(dst, n, src, n) @pre(n <= 8389632) fn bs_cpy(dst: u64, src: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4294967296 {
        mem_st8(dst, n, i, mem_ld8(src, n, i) & 255);
        i = i + 1;
    }
    return n;
}

// bs_cpy 8 bytes at a time: dst and src do not overlap (a record buffer and
// the caller's bytes, or two buffers of the resolver).
@span(dst, n, src, n) @pre(n <= 8389632) fn bs_mv(dst: u64, src: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048704 {
        if n - i < 8 {
            break;
        }
        store64(dst + i, load64(src + i));
        i = i + 8;
    }
    while i < n fuel 8389632 {
        store8(dst + i, load8(src + i));
        i = i + 1;
    }
    return n;
}

@span(a, 4) fn bs_put32(a: u64, v: u64) -> u64 {
    mem_st8(a, 4, 0, v & 255);
    mem_st8(a, 4, 1, (v >> 8) & 255);
    mem_st8(a, 4, 2, (v >> 16) & 255);
    mem_st8(a, 4, 3, (v >> 24) & 255);
    return 4;
}

@span(a, 4) fn bs_get32(a: u64) -> u64 {
    return mem_ld8(a, 4, 0) | (mem_ld8(a, 4, 1) << 8) | (mem_ld8(a, 4, 2) << 16) | (mem_ld8(a, 4, 3) << 24);
}

@span(a, 8) fn bs_put64(a: u64, v: u64) -> u64 {
    bs_put32(a, v & 4294967295);
    bs_put32(a + 4, v >> 32);
    return 8;
}

@span(a, 8) fn bs_get64(a: u64) -> u64 {
    return bs_get32(a) | (bs_get32(a + 4) << 32);
}

@span(a, n) @pre(n <= 8389632) fn bs_fnv(h: u64, a: u64, n: u64) -> u64 {
    let x = h;
    let i = 0;
    while i < n fuel 4294967296 {
        x = wmul(x ^ mem_ld8(a, n, i), BS_FNVP);
        i = i + 1;
    }
    return x;
}

// Checksum of a record at r (header, then body bytes of body).
@span(r, BS_RMAX) @pre(body <= 8389632) fn bs_sum(r: u64, body: u64) -> u64 {
    return bs_fnv(bs_fnv(BS_FNV0, r, 56), r + BS_HDR, body);
}

// --- index -----------------------------------------------------------------------

fn bs_hh(h: u64) -> u64 {
    let hb = bs_hbits;
    if hb == 0 {
        // the shift by 64 trapped
        rt_fatal(70);
        return 0;
    }
    return wmul(h, BS_GOLD) >> (64 - hb);
}

@span(d, 32) fn bs_hd(d: u64) -> u64 {
    return bs_get64(d) & bs_hmask;
}

// (s + 1) & bs_hmask for a slot s <= bs_hmask.
fn bs_next(s: u64) -> u64 {
    let m = bs_hmask;
    return ((s & m) + 1) & m;
}

fn bs_eh(e: u64) -> u64 {
    let c = bs_cap;
    if e < c {
        return bs_tld(0, e);
    }
    rt_fatal(70);
    return 0;
}

// Entry e's lengths word: certlen << 32 | blocklen.
fn bs_elw(e: u64) -> u64 {
    let c = bs_cap;
    if e < c {
        return bs_tld(2, e);
    }
    rt_fatal(70);
    return 0;
}

fn bs_ecl(e: u64) -> u64 {
    return bs_elw(e) >> 32;
}

fn bs_ebl(e: u64) -> u64 {
    return bs_elw(e) & 4294967295;
}

// The address of entry e's digest.
@trusted("entry e's 32 bytes in bs_edig, the 32*bs_cap-byte mem_alloc8 span bs_open made when it set bs_cap (its only assignment); halts unless e < bs_cap") @span(return, 32) fn bs_ed(e: u64) -> u64 {
    let c = bs_cap;
    if e < c {
        let j = 32 * e;
        let n = 32 * c;
        if j <= n {
            return mem_at(bs_edig, n, j);
        }
    }
    rt_fatal(70);
    return bs_edig;
}

// The slot of height h in bs_th: the one holding its entry, else the empty
// slot that ends its probe run. The table is at most half full, so a run
// ends within bs_hs slots.
fn bs_hslot(h: u64) -> u64 {
    let s = bs_hh(h);
    let k = 0;
    while k < BS_HSMAX fuel 1099511627776 {
        let v = bs_tld(3, s);
        if v == 0 {
            return s;
        }
        if bs_eh(v - 1) == h {
            return s;
        }
        s = bs_next(s);
        k = k + 1;
    }
    rt_fatal(70);
    return 0;
}

// The slot of digest d in bs_td, as bs_hslot.
@span(d, 32) fn bs_dslot(d: u64) -> u64 {
    let s = bs_hd(d);
    let k = 0;
    while k < BS_HSMAX fuel 1099511627776 {
        let v = bs_tld(4, s);
        if v == 0 {
            return s;
        }
        if mem_eq(bs_ed(v - 1), d, 32) == 1 {
            return s;
        }
        s = bs_next(s);
        k = k + 1;
    }
    rt_fatal(70);
    return 0;
}

fn bs_by_height(h: BlockNum) -> u64 {
    if bs_cap == 0 {
        return U64_ALL;
    }
    let n = bs_hs;
    let v = bs_tld(3, bs_hslot(h));
    if v == 0 {
        return U64_ALL;
    }
    return v - 1;
}

@span(d, 32) fn bs_by_dig(d: u64) -> u64 {
    if bs_cap == 0 {
        return U64_ALL;
    }
    let n = bs_hs;
    let v = bs_tld(4, bs_dslot(d));
    if v == 0 {
        return U64_ALL;
    }
    return v - 1;
}

// Point the height and digest slots of entry e at it (a later entry for the
// same key replaces the earlier one).
fn bs_link(e: u64) -> u64 {
    let c = bs_cap;
    if e < c {
        let n = bs_hs;
        bs_tst(3, bs_hslot(bs_eh(e)), e + 1);
        bs_tst(4, bs_dslot(bs_ed(e)), e + 1);
        return 0;
    }
    rt_fatal(70);
    return 0;
}

fn bs_clear_tables() -> u64 {
    let n = bs_hs;
    let i = 0;
    while i < n fuel 1099511627776 {
        bs_tst(3, i, 0);
        bs_tst(4, i, 0);
        i = i + 1;
    }
    return 0;
}

// Keep the newer half of the entries (append order) and rebuild the tables.
fn bs_prune() -> u64 {
    let c = bs_cap;
    let n = bs_n;
    let keep = c / 2;
    if keep > n {
        // bs_n - keep trapped
        rt_fatal(70);
        return 0;
    }
    let from = n - keep;
    let i = 0;
    while i < keep fuel 4294967296 {
        let j = from + i;
        if j < c && i < c {
            bs_tst(0, i, bs_tld(0, j));
            bs_tst(1, i, bs_tld(1, j));
            bs_tst(2, i, bs_tld(2, j));
            bs_cpy(bs_ed(i), bs_ed(j), 32);
        } else {
            rt_fatal(70);
        }
        i = i + 1;
    }
    bs_n = keep;
    bs_clear_tables();
    i = 0;
    while i < keep fuel 4294967296 {
        bs_link(i);
        i = i + 1;
    }
    return 0;
}

// Index the record whose header is at hdr, stored at file offset off.
@span(hdr, BS_HDR) fn bs_index(hdr: u64, off: Off) -> u64 {
    if bs_n == bs_cap {
        bs_prune();
    }
    let c = bs_cap;
    let e = bs_n;
    if e < c {
        bs_n = e + 1;
        bs_tst(0, e, bs_get64(hdr + 16));
        bs_tst(1, e, off);
        bs_tst(2, e, (bs_get32(hdr + 4) << 32) | bs_get32(hdr + 8));
        bs_cpy(bs_ed(e), hdr + 24, 32);
        bs_link(e);
        return e;
    }
    rt_fatal(70);
    return 0;
}

// --- file ------------------------------------------------------------------------

// The world seam of the block store's file (tl0c/det.tl).
world bstore { disk: bs_pread, bs_pwrite, bs_sync, bs_sys_end, bs_sys_open, bs_sys_trunc; }

@span(dst, n) fn bs_pread(dst: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    let it = 0;
    while k < n && it < 1048576 fuel 1048576 {
        it = it + 1;
        let r = syscall6(17, bs_fd, dst + k, n - k, wadd(off, k), 0, 0);
        if sk_bad(r) || r == 0 || r > n - k {
            return 0;
        }
        k = k + r;
    }
    return 1;
}

@span(src, n) fn bs_pwrite(src: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    let it = 0;
    while k < n && it < 1048576 fuel 1048576 {
        it = it + 1;
        let r = syscall6(18, bs_fd, src + k, n - k, wadd(off, k), 0, 0);
        if sk_bad(r) || r == 0 || r > n - k {
            return 0;
        }
        k = k + r;
    }
    return 1;
}

// open(path, O_RDWR | O_CREAT, 0644)
@trusted("open(2) syscall") fn bs_sys_open(path: u64) -> u64 {
    return syscall6(SYS_OPEN, path, 66, 420, 0, 0, 0);
}

// lseek(fd, 0, SEEK_END)
@total fn bs_sys_end(fd: u64) -> u64 {
    return syscall6(8, fd, 0, 2, 0, 0, 0);
}

@total fn bs_sys_trunc(fd: u64, off: u64) -> u64 {
    return syscall6(77, fd, off, 0, 0, 0, 0);
}

// A plausible header at hdr for a record at off in a file of size bytes:
// the record's total length, else 0.
@span(hdr, BS_HDR) fn bs_hdr_ok(hdr: u64, off: Off, size: u64) -> u64 {
    if bs_get32(hdr) != BS_MAGIC || bs_get32(hdr + 12) != 0 {
        return 0;
    }
    let cl = bs_get32(hdr + 4);
    let bl = bs_get32(hdr + 8);
    if cl > BS_CMAX || bl == 0 || bl > BS_BMAX {
        return 0;
    }
    let len = BS_HDR + cl + bl;
    // off + len > size
    if off > size {
        return 0;
    }
    if len > size - off {
        return 0;
    }
    return len;
}

// The total length of the record whose header is at hdr: one bs_open's first
// pass found whole (a length past the limits halts).
@span(hdr, BS_HDR) fn bs_rlen(hdr: u64) -> u64 {
    let cl = bs_get32(hdr + 4);
    let bl = bs_get32(hdr + 8);
    if cl <= BS_CMAX && bl <= BS_BMAX {
        return BS_HDR + cl + bl;
    }
    rt_fatal(70);
    return BS_HDR;
}

fn bs_open(path: u64, cap: u64) -> u64 {
    // this process's writer drained and gone before the tables change
    bs_wstop();
    if cap > BS_CAPMAX {
        // the tables could not be allocated
        rt_fatal(70);
        return 0;
    }
    let hb = 1;
    while hb < 40 && (1 << hb) < 2 * cap fuel 40 {
        hb = hb + 1;
    }
    if hb > 40 {
        rt_fatal(70);
        return 0;
    }
    let hs = 1 << hb;
    if hs > BS_HSMAX || hs == 0 {
        rt_fatal(70);
        return 0;
    }
    bs_hbits = hb;
    bs_hs = hs;
    bs_hmask = hs - 1;
    bs_cap = cap;
    bs_n = 0;
    bs_trunc = 0;
    bs_puts = 0;
    bs_dsize = 0;
    bs_eht = mem_alloc64(cap);
    bs_eoff = mem_alloc64(cap);
    bs_elen = mem_alloc64(cap);
    bs_edig = mem_alloc8(32 * cap);
    bs_th = mem_alloc64(hs);
    bs_td = mem_alloc64(hs);
    bs_hdr = mem_alloc8(BS_HDR);
    // one write buffer for every open (BS_RMAX is 8 MiB: a process that
    // opens stores again, as cons_fuzz's peers do, must not take one each)
    if bs_wbuf == 0 {
        bs_wbuf = mem_alloc8(BS_RMAX);
    }
    bs_clear_tables();
    let hd = bs_g_hdr();
    let wb = bs_g_wbuf();
    let fd = bs_sys_open(path);
    if sk_bad(fd) {
        bs_cap = 0;
        return 0;
    }
    // an earlier process's writer still draining holds the file's flock:
    // wait for it (10 s at most), then let go of the probe
    let lk = 0;
    while bs_flock(fd, 6) != 0 && lk < 1000 fuel 1000 {
        bs_nap(10000);
        lk = lk + 1;
    }
    bs_flock(fd, 8);
    bs_fd = fd;
    let size = bs_sys_end(fd);
    if sk_bad(size) {
        size = 0;
    }
    if size > BS_FMAX {
        rt_fatal(70);
        return 0;
    }
    // pass 1: the end of the last whole record, and where that record starts
    let off = 0;
    let last = U64_ALL;
    let k = 0;
    let more = 1;
    while more == 1 && k < BS_SCAN fuel 4294967296 {
        more = 0;
        if off <= size && BS_HDR <= size - off {
            if bs_pread(hd, BS_HDR, off) == 1 {
                let len = bs_hdr_ok(hd, off, size);
                if len != 0 && len <= BS_RMAX && off <= BS_FMAX {
                    last = off;
                    off = off + len;
                    more = 1;
                }
            }
        }
        k = k + 1;
    }
    if more == 1 && off <= size && BS_HDR <= size - off {
        // the scan's fuel ran out
        rt_fatal(70);
        return 0;
    }
    // the last record's checksum (a crash can leave its body unwritten)
    if last != U64_ALL {
        bs_pread(hd, BS_HDR, last);
        let len = bs_rlen(hd);
        if len >= BS_HDR && len <= BS_RMAX {
            if bs_pread(wb, len, last) == 0 || bs_sum(wb, len - BS_HDR) != bs_get64(wb + 56) {
                off = last;
            }
        }
    }
    if off < size {
        bs_trunc = size - off;
        bs_sys_trunc(fd, off);
    }
    bs_size = off;
    // pass 2: index
    let p = 0;
    k = 0;
    while k < BS_SCAN fuel 4294967296 {
        if p >= off || p > BS_FMAX {
            return 1;
        }
        bs_pread(hd, BS_HDR, p);
        bs_index(hd, p);
        let len = bs_rlen(hd);
        if len > BS_RMAX {
            rt_fatal(70);
            return 0;
        }
        p = p + len;
        k = k + 1;
    }
    if p < off {
        // the scan's fuel ran out
        rt_fatal(70);
    }
    return 1;
}

@span(d, 32, c, cl, b, bl) fn bs_put(h: u64, d: u64, c: u64, cl: u64, b: u64, bl: u64) -> u64 {
    if bs_cap == 0 || cl > BS_CMAX || bl == 0 || bl > BS_BMAX {
        return 0;
    }
    let e = bs_by_height(h);
    if e != U64_ALL && mem_eq(bs_ed(e), d, 32) == 1 && (cl == 0 || bs_ecl(e) != 0) {
        return 0;
    }
    if bs_wpid != 0 && bs_wmine() == 1 {
        return bs_wput(h, d, c, cl, b, bl);
    }
    let r = bs_g_wbuf();
    bs_put32(r, BS_MAGIC);
    bs_put32(r + 4, cl);
    bs_put32(r + 8, bl);
    bs_put32(r + 12, 0);
    bs_put64(r + 16, h);
    bs_cpy(r + 24, d, 32);
    bs_cpy(r + BS_HDR, c, cl);
    bs_mv(r + BS_HDR + cl, b, bl);
    bs_put64(r + 56, bs_sum(r, cl + bl));
    let len = BS_HDR + cl + bl;
    let sz = bs_size;
    if sz > BS_FMAX {
        rt_fatal(70);
        return 0;
    }
    if bs_pwrite(r, len, sz) == 0 {
        // a partial record is cut off at the next open
        return 0;
    }
    bs_index(r, sz);
    bs_size = sz + len;
    let np = bs_puts;
    if np == U64_ALL {
        rt_fatal(70);
        return 0;
    }
    bs_puts = np + 1;
    return 1;
}

// Entry e's record (BS_HDR + certlen + blocklen bytes) into dst, a span of
// dn bytes; 1 ok. Halts when the record does not fit in dn.
@span(dst, dn) fn bs_read(e: u64, dst: u64, dn: u64) -> u64 {
    let w = bs_elw(e);
    let cl = w >> 32;
    let bl = w & 4294967295;
    let c = bs_cap;
    if e >= c {
        return 0;
    }
    if cl > BS_CMAX || bl > BS_BMAX {
        // indexed records were checked against the limits
        rt_fatal(70);
        return 0;
    }
    let body = cl + bl;
    if body + BS_HDR > dn {
        rt_fatal(70);
        return 0;
    }
    let len = BS_HDR + body;
    if len > dn {
        rt_fatal(70);
        return 0;
    }
    let off = bs_tld(1, e);
    bs_wsee(wadd(off, len));
    if bs_pread(dst, len, off) == 0 {
        return 0;
    }
    bs_cl = bs_get32(dst + 4);
    bs_bl = bs_get32(dst + 8);
    if bs_get32(dst) != BS_MAGIC || bs_cl != cl || bs_bl != bl {
        return 0;
    }
    if bs_fnv(bs_fnv(BS_FNV0, dst, 56), mem_sl(dst, dn, BS_HDR, body), body) != bs_get64(dst + 56) {
        return 0;
    }
    return 1;
}

@trusted("fdatasync(2) syscall") fn bs_sync() -> u64 {
    if bs_fd != 0 {
        return syscall6(75, bs_fd, 0, 0, 0, 0, 0);
    }
    return 0;
}

// The block store durable up to bs_size (see the header): the state commit
// that includes a block (node/val_glue.tl vg_fin_state) and the drop of a
// kept proposal (node/pipe_cand.tl ppc_drop) are @after(bs_durable).
fn bs_durable() -> u64 {
    if bs_fd == 0 {
        return 0;
    }
    let sz = bs_size;
    if sz == bs_dsize {
        return 0;
    }
    let t0 = bs_clock();
    bs_wdrain();
    let r = bs_sync();
    if sk_bad(r) {
        return r;
    }
    bs_dsize = sz;
    bs_nsyncs = wadd(bs_nsyncs, 1);
    bs_sync_ns = wadd(bs_sync_ns, wsub(bs_clock(), t0));
    return 0;
}

// --- the forked writer -----------------------------------------------------------

// The shared ring: BS_WRN bytes of entries, each BS_WE bytes (file offset
// @0, record length @8; length U64_ALL: skip to the ring's start) then the
// record, rounded up to 64 bytes. An entry starts only where a largest
// record fits before the ring's end, so a record is never split.
const BS_WRN = 67108864;
const BS_WE = 16;
// BS_WE + BS_RMAX: an entry's span
const BS_WSPAN = 8389712;
// control page words (each written by one side)
const BS_W_HEAD = 0;       // ring bytes published (producer)
const BS_W_TAIL = 64;      // ring bytes released (writer)
const BS_W_END = 128;      // the file's written end: every record below it written (writer)
const BS_W_ERR = 192;      // a write failed (writer)
const BS_W_STOP = 256;     // drain and exit (producer)
const BS_W_N = 320;        // records written (writer)
const BS_W_NS = 328;       // ns the writer spent summing and writing (writer)

var bs_wc: u64;            // the control page (shared, 4096 bytes) or 0
var bs_wr: u64;            // the ring (shared, BS_WRN bytes) or 0
var bs_wpid: u64;          // the writer's pid while it runs
var bs_wme: u64;           // the producer's pid
var bs_whead: u64;         // the producer's head
var bs_wwaits: u64;        // producer: naps for room in the ring
var bs_wsees: u64;         // producer: naps in bs_read for a record not yet written
var bs_wts: [u8; 16];
var bs_wst: [u8; 8];       // wait4's status (unused)

// The forked writer's seams (tl0c/det.tl): its process, shared memory and
// futex calls, its lock, and its naps and clock.
world bstore_writer { spawn: bs_sysc, bs_shm, bs_fx; disk: bs_flock; clock: bs_nap, bs_clock; }

// Scalar syscalls tl0c proves (docs/ARCHITECTURE.md, "Typed syscalls"):
// fork 57, wait4 61 (status into bs_wst, no rusage), getpid 39, getppid
// 110, exit_group 231; any other halts.
fn bs_sysc(nr: u64, a: u64, b: u64) -> u64 {
    if nr == 61 {
        return syscall6(61, a, bufaddr(bs_wst), 0, 0, 0, 0);
    }
    if nr == 57 {
        return syscall6(57, 0, 0, 0, 0, 0, 0);
    }
    if nr == 39 {
        return syscall6(39, 0, 0, 0, 0, 0, 0);
    }
    if nr == 110 {
        return syscall6(110, 0, 0, 0, 0, 0, 0);
    }
    if nr == 231 {
        return syscall6(231, a, 0, 0, 0, 0, 0);
    }
    rt_fatal(70);
    return 0;
}

@trusted("raw syscall: flock(fd, op) on scalar arguments, no buffers; raw kernel result") fn bs_flock(fd: u64, op: u64) -> u64 {
    return syscall6(73, fd, op, 0, 0, 0, 0);
}

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE), halting when it fails: the result maps n bytes shared with the processes forked after it") @span(return, n) fn bs_shm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if p > 18446744073709547520 {
        rt_fatal(70);
    }
    return p;
}

// The control page and the ring: span globals (tl0c/region.tl), each one's
// only assignment a bs_shm of a constant length in bs_wstart, so past the
// guard the checker knows their spans.
@span(return, 4096) fn bs_wcp() -> u64 {
    if bs_wc == 0 {
        exit(70);
    }
    return bs_wc;
}

@span(return, BS_WRN) fn bs_wrg() -> u64 {
    if bs_wr == 0 {
        exit(70);
    }
    return bs_wr;
}

// Control word k (a multiple of 8 below 4096).
fn bs_wcr(k: u64) -> u64 {
    if k >= 4096 {
        rt_fatal(70);
        return 0;
    }
    return mem_ld64(bs_wcp(), 512, k / 8);
}

fn bs_wcw(k: u64, v: u64) -> u64 {
    if k >= 4096 {
        rt_fatal(70);
        return 0;
    }
    mem_st64(bs_wcp(), 512, k / 8, v);
    return 0;
}

// The ring entry at pos (with a largest entry's room before the ring's
// end), and the 16-byte head of one; mem_sl halts past the end.
@span(return, BS_WSPAN) fn bs_wslot(pos: u64) -> u64 {
    return mem_sl(bs_wrg(), BS_WRN, pos, BS_WSPAN);
}

@span(return, BS_WE) fn bs_wat(pos: u64) -> u64 {
    return mem_sl(bs_wrg(), BS_WRN, pos, BS_WE);
}

// a syscall tl0c proves (its own static buffer)
fn bs_nap(us: u64) -> u64 {
    store64(bufaddr(bs_wts), 0);
    store64(bufaddr(bs_wts) + 8, (us % 1000000) * 1000);
    syscall6(35, bufaddr(bs_wts), 0, 0, 0, 0, 0);
    return 0;
}

// a syscall tl0c proves (its own static buffer)
fn bs_clock() -> u64 {
    syscall6(228, 1, bufaddr(bs_wts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(bs_wts)), 1000000000), load64(bufaddr(bs_wts) + 8));
}

@trusted("raw syscall: futex on the 8-byte word at a (its declared span), shared (not FUTEX_PRIVATE): FUTEX_WAIT while its low 32 bits are v (op 0) with the relative timeout its caller bs_futex set in its own 16-byte bs_wts, or FUTEX_WAKE of all (any other op)") @span(a, 8) fn bs_fx(a: u64, op: u64, v: u64) -> u64 {
    if op != 0 {
        return syscall6(202, a, 1, 2147483647, 0, 0, 0);
    }
    return syscall6(202, a, 0, v, bufaddr(bs_wts), 0, 0);
}

// futex on control word k (shared, so not FUTEX_PRIVATE): op 0 waits while
// its low 32 bits are v, 1 ms at most; any other op wakes every waiter.
fn bs_futex(k: u64, op: u64, v: u64) -> u64 {
    if k > 4088 {
        rt_fatal(70);
        return 0;
    }
    let w = mem_sl(bs_wcp(), 4096, k, 8);
    if op == 0 {
        store64(bufaddr(bs_wts), 0);
        store64(bufaddr(bs_wts) + 8, 1000000);
    }
    return bs_fx(w, op, v);
}

// An entry's ring bytes for a record of len bytes.
fn bs_wneed(len: Len) -> u64 {
    if len > BS_RMAX {
        rt_fatal(70);
        return 0;
    }
    return (BS_WE + len + 63) & 18446744073709551552;
}

// 1 when this process forked the running writer (a later fork's child
// shares the ring but writes as before).
fn bs_wmine() -> u64 {
    if bs_wpid == 0 || bs_sysc(39, 0, 0) != bs_wme {
        return 0;
    }
    return 1;
}

fn bs_werr() -> u64 {
    if bs_wcr(BS_W_ERR) != 0 {
        // the writer failed a write (it exited): the store lost a record
        rt_fatal(70);
    }
    return 0;
}

// Producer: until the ring has room for n more bytes past head hd.
fn bs_wroom(hd: u64, n: u64) -> u64 {
    let k = 0;
    while wsub(wadd(hd, n), bs_wcr(BS_W_TAIL)) > BS_WRN && k < 100000000 fuel 100000000 {
        bs_werr();
        bs_wwaits = wadd(bs_wwaits, 1);
        bs_nap(20);
        k = k + 1;
    }
    if wsub(wadd(hd, n), bs_wcr(BS_W_TAIL)) > BS_WRN {
        rt_fatal(70);
    }
    return 0;
}

// bs_put on the producer of a running writer: the record into the ring
// (checksum word 0, summed by the writer), indexed at its file offset.
@span(d, 32, c, cl, b, bl) fn bs_wput(h: u64, d: u64, c: u64, cl: u64, b: u64, bl: u64) -> u64 {
    if cl > BS_CMAX || bl == 0 || bl > BS_BMAX {
        return 0;
    }
    bs_werr();
    let len = BS_HDR + cl + bl;
    let sz = bs_size;
    if sz > BS_FMAX {
        rt_fatal(70);
        return 0;
    }
    let need = bs_wneed(len);
    let hd = bs_whead;
    let pos = hd % BS_WRN;
    if pos > BS_WRN - BS_WSPAN {
        // too near the end for a largest entry: a skip, the record at 0
        let skip = BS_WRN - pos;
        bs_wroom(hd, wadd(skip, need));
        let at = bs_wat(pos);
        bs_put64(at, 0);
        bs_put64(at + 8, U64_ALL);
        hd = wadd(hd, skip);
        pos = 0;
    } else {
        bs_wroom(hd, need);
    }
    let s = bs_wslot(pos);
    let r = mem_sl(s, BS_WSPAN, BS_WE, BS_RMAX);
    bs_put32(r, BS_MAGIC);
    bs_put32(r + 4, cl);
    bs_put32(r + 8, bl);
    bs_put32(r + 12, 0);
    bs_put64(r + 16, h);
    bs_cpy(r + 24, d, 32);
    bs_put64(r + 56, 0);
    bs_cpy(r + BS_HDR, c, cl);
    bs_mv(r + BS_HDR + cl, b, bl);
    bs_put64(s, sz);
    bs_put64(s + 8, len);
    bs_index(r, sz);
    bs_size = sz + len;
    let np = bs_puts;
    if np == U64_ALL {
        rt_fatal(70);
        return 0;
    }
    bs_puts = np + 1;
    // the entry's bytes are stored before the head (x86 keeps stores in order)
    hd = wadd(hd, need);
    bs_whead = hd;
    bs_wcw(BS_W_HEAD, hd);
    bs_futex(BS_W_HEAD, 1, 0);
    return 1;
}

// bs_read: until the writer has written the file below end.
fn bs_wsee(end: u64) -> u64 {
    if bs_wpid == 0 || bs_wc == 0 {
        return 0;
    }
    let k = 0;
    while bs_wcr(BS_W_END) < end && k < 100000000 fuel 100000000 {
        bs_werr();
        bs_wsees = wadd(bs_wsees, 1);
        bs_nap(20);
        k = k + 1;
    }
    if bs_wcr(BS_W_END) < end {
        rt_fatal(70);
    }
    return 0;
}

// The writer: entries in order until told to stop or orphaned, and the
// ring drained either way. Returns its exit code.
@run fn bs_wloop(ppid: u64) -> u64 {
    let tail = bs_wcr(BS_W_TAIL);
    let it = 0;
    while it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        let hd = bs_wcr(BS_W_HEAD);
        if hd == tail {
            if bs_wcr(BS_W_STOP) == 1 || bs_sysc(110, 0, 0) != ppid {
                return 0;
            }
            bs_futex(BS_W_HEAD, 0, hd & 4294967295);
        } else {
            let pos = tail % BS_WRN;
            let at = bs_wat(pos);
            let len = bs_get64(at + 8);
            if len == U64_ALL {
                tail = wadd(tail, BS_WRN - pos);
            } else {
                let off = bs_get64(at);
                if len < BS_HDR || len > BS_RMAX || off > BS_FMAX {
                    bs_wcw(BS_W_ERR, 2);
                    return 75;
                }
                let t0 = bs_clock();
                let s = bs_wslot(pos);
                let r = mem_sl(s, BS_WSPAN, BS_WE, BS_RMAX);
                bs_put64(r + 56, bs_sum(r, len - BS_HDR));
                if bs_pwrite(mem_sl(r, BS_RMAX, 0, len), len, off) == 0 {
                    bs_wcw(BS_W_ERR, 1);
                    return 75;
                }
                bs_wcw(BS_W_END, off + len);
                bs_wcw(BS_W_N, wadd(bs_wcr(BS_W_N), 1));
                bs_wcw(BS_W_NS, wadd(bs_wcr(BS_W_NS), wsub(bs_clock(), t0)));
                tail = wadd(tail, bs_wneed(len));
            }
            bs_wcw(BS_W_TAIL, tail);
        }
    }
    return 0;
}

// Fork the writer for the open store; 1 when it runs (already or now).
// Fork it early: the writer keeps the pages the producer had at the fork.
fn bs_wstart() -> u64 {
    if bs_cap == 0 || bs_fd == 0 {
        return 0;
    }
    if bs_wpid != 0 {
        return 1;
    }
    if bs_wc == 0 {
        bs_wc = bs_shm(4096);
    }
    if bs_wr == 0 {
        bs_wr = bs_shm(BS_WRN);
        // its pages present now (zero), not faulted in by bs_put
        let p = bs_wrg();
        let i = 0;
        while i < BS_WRN fuel 16384 {
            mem_st8(p, BS_WRN, i, 0);
            i = i + 4096;
        }
    }
    bs_wcw(BS_W_HEAD, 0);
    bs_wcw(BS_W_TAIL, 0);
    bs_wcw(BS_W_END, bs_size);
    bs_wcw(BS_W_ERR, 0);
    bs_wcw(BS_W_STOP, 0);
    bs_wcw(BS_W_N, 0);
    bs_wcw(BS_W_NS, 0);
    bs_whead = 0;
    // LOCK_EX | LOCK_NB: bs_open waited for any other holder
    if bs_flock(bs_fd, 6) != 0 {
        return 0;
    }
    flush();
    let me = bs_sysc(39, 0, 0);
    let pid = bs_sysc(57, 0, 0);
    if pid == 0 {
        ly_child();
        bs_sysc(231, bs_wloop(me), 0);
        return 0;
    }
    if sk_bad(pid) {
        bs_flock(bs_fd, 8);
        return 0;
    }
    bs_wme = me;
    bs_wpid = pid;
    return 1;
}

// Producer: until every record bs_put stored is written.
fn bs_wdrain() -> u64 {
    if bs_wmine() == 1 {
        bs_wsee(bs_size);
    }
    return 0;
}

// Producer: the writer drained, stopped and reaped, the flock let go.
fn bs_wstop() -> u64 {
    if bs_wpid == 0 {
        return 0;
    }
    if bs_wmine() == 1 {
        bs_wsee(bs_size);
        bs_wcw(BS_W_STOP, 1);
        bs_futex(BS_W_HEAD, 1, 0);
        bs_sysc(61, bs_wpid, 0);
        if bs_fd != 0 {
            bs_flock(bs_fd, 8);
        }
    }
    bs_wpid = 0;
    return 0;
}

// Counters: 0 running (this process's), 1 records written, 2 writer ms,
// 3 producer naps for ring room, 4 naps in bs_read.
fn bs_wstat(i: u64) -> u64 {
    if i == 0 {
        return bs_wmine();
    }
    if i == 3 {
        return bs_wwaits;
    }
    if i == 4 {
        return bs_wsees;
    }
    if bs_wc == 0 {
        return 0;
    }
    if i == 1 {
        return bs_wcr(BS_W_N);
    }
    return bs_wcr(BS_W_NS) / 1000000;
}

unitless bs_by_height "returns the block's entry index in the store's tables (or U64_ALL), not a height; its parameter h is the BlockNum";
unitless bs_sys_trunc.off "the Off to cut the file at, kept u64: tl0c inlines bs_sys_trunc and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF (node/pipe_cand.tl passes 0)";
@deterministic;
