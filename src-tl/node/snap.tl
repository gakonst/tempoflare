// Snapshots of the full-state follower (node lane): the whole committed
// state of node/state_full.tl (tl-store's state.tl tables) plus what
// node/import.tl needs to take the snapshot's block as the parent of the
// next one and node/fin.tl's identities and last verified round, in one
// binary file, loaded back instead of the genesis. Build after node/fin.tl,
// node/import.tl and node/follow.tl, with STATE_FILES=full
// (scripts/node-follow/build.sh links node/snap_stub.tl otherwise).
//
//   snap_get_path(load)  the path token of the current input line: the
//       file snap_write writes (load 0) or snap_load reads (load 1)
//   snap_write(epoch_len)  the state as of the last committed block
//       (imp_p_*: its number, hash, state root, timestamp, gas, base fee,
//       blob fields) to <path>.tmp, fsync, then rename to <path> (atomic).
//       Prints "snapshot <number> bytes= accounts= slots= codes= us=
//       root=".
//       0 written, 1 failed (prints write_fail).
//   snap_load()  reads <path> into the empty state (before any block):
//       accounts, nonzero slots and code through st_load_*, the parent
//       fields, the fin state; rebuilds every trie and checks the state
//       root against the snapshot's header root. Prints "snapshot_load
//       <number> accounts= slots= codes= bytes= us= root=
//       snapshot_root=ok|bad".
//       0 ok (imp_have_parent = 1), 1 bad (root, code hash, chain, magic,
//       a truncated file or full slabs).
//
// File, little-endian u64 words:
//   header (SN_HDR bytes): magic "TLSNAP02" ("TLSNAP01" still loads:
//     accounts without the commitment), chain, number, timestamp ms,
//     gas limit, gas used, base fee, excess blob gas, blob gas used, epoch
//     length, accounts, slots, codes, fin seen, fin round epoch, fin round
//     view, fin next slot, fin valid[8], fin epoch[8], block hash (32),
//     state root (32), fin identities (8 x 96)
//   accounts (existing ones): address (32, zero padded), nonce, balance
//     (32), code hash (32), TIP-1108 config commitment (32, zero when
//     none), slot count; then its nonzero slots: slot (32), value (32)
//   codes (every code entry): hash (32), length, bytes (padded to 8)
//   trailer: magic "TLSNAPEN", total bytes before it
// Account and slot trie keys are re-hashed on load (not stored), so the
// root check covers addresses and slots too; code is checked against its
// hash.

@deterministic;

// Checked: the buffers are span globals of constant size (sn_init), taken
// through sn_b, sn_s and the other getters; every record of the state is
// read through store/state.tl's halting readers (st_arec, st_sr, st_crec,
// st_cbuf), its change bitmaps through sn_trk, a loaded snapshot through
// mem_sl slices of its one mapping (sn_map_ro), with the walk's offsets
// checked against the file's size before each slice, and an image's
// regions through sn_reg.

const SN_HDR = 1096;
const SN_BUF = 67108864;
const SN_ACC = 144;
const SN_ACC1 = 112;   // TLSNAP01: no commitment
const SN_PATH = 4096;  // a path buffer: NUL-terminated, at most 4005 bytes used
const SN_MAXF = 140737488355328;   // 2^47: a larger snapshot or image region is refused

var sn_ready: u64;
const SN_KB = 4096;    // slot keys hashed per keccak256_many call on load
const SN_KW = 32768;   // 8 * SN_KB: the key word arrays
const SN_KO = 131072;  // 32 * SN_KB: the hashed keys
var sn_ksrc: u64;
var sn_klen: u64;
var sn_kdst: u64;
var sn_kout: u64;
var sn_kcell: u64;      // the slots' table cell indexes (st_sent), read ahead
var sn_touch: u64;     // the read-ahead loads xored, kept so they stay
var sn_buf: u64;       // write buffer
var sn_n: u64;
var sn_fd: u64;
var sn_err: u64;
var sn_total: u64;
var sn_path: u64;      // arena 4096: NUL-terminated path
var sn_tmp: u64;       // arena 4096: path.tmp
var sn_lpath: u64;     // arena 4096: the snapshot to load
var sn_scr: u64;       // arena 256
var sn_st: [u8; 144];  // struct stat (sn_fsize)
var sn_epoch_len: Len; // from the last snap_load
var sn_par: u64;       // the U line's workers: tries built in that many processes
var sn_split: u64;     // and its split size (0: the default)
var sn_w: [u8; 160] = "snapshot snapshot_load bytes accounts slots codes us snapshot_root ok bad write_fail read_fail root yoff trie_us workers image image_fail ";
var sn_keep: u64;      // P's keep flag: each snapshot to <path>.<number> (2: deltas)
var sn_plen: u64;      // the length of P's path
var sn_yoff: u64;      // a Y file's offset after the last block, plus 1 (0: none)
var sn_cna: u64;       // the accounts, slots and codes the last snapshot body wrote
var sn_cns: u64;
var sn_cnc: u64;

@total fn sn_init() -> u64 {
    if sn_ready == 1 {
        return 0;
    }
    sn_ksrc = nd_mmap(SN_KW);
    sn_klen = nd_mmap(SN_KW);
    sn_kdst = nd_mmap(SN_KW);
    sn_kout = nd_mmap(SN_KO);
    sn_kcell = nd_mmap(SN_KW);
    sn_buf = nd_mmap(SN_BUF); nd_pool_note(sn_buf, SN_BUF, ND_P_SN_BUF);
    sn_path = nd_alloc(SN_PATH);
    sn_tmp = nd_alloc(SN_PATH);
    sn_lpath = nd_alloc(SN_PATH);
    sn_scr = nd_alloc(256);
    sn_ready = 1;
    return 0;
}

// The buffers sn_init made, as spans (halt before it).
@span(return, SN_BUF) fn sn_b() -> u64 {
    if sn_buf == 0 {
        exit(81);
    }
    return sn_buf;
}

@span(return, 256) fn sn_s() -> u64 {
    if sn_scr == 0 {
        exit(81);
    }
    return sn_scr;
}

@span(return, SN_PATH) fn sn_pp() -> u64 {
    if sn_path == 0 {
        exit(81);
    }
    return sn_path;
}

@span(return, SN_PATH) fn sn_tp() -> u64 {
    if sn_tmp == 0 {
        exit(81);
    }
    return sn_tmp;
}

@span(return, SN_PATH) fn sn_lp() -> u64 {
    if sn_lpath == 0 {
        exit(81);
    }
    return sn_lpath;
}

@span(return, SN_KW) fn sn_ks() -> u64 {
    if sn_ksrc == 0 {
        exit(81);
    }
    return sn_ksrc;
}

@span(return, SN_KW) fn sn_kl() -> u64 {
    if sn_klen == 0 {
        exit(81);
    }
    return sn_klen;
}

@span(return, SN_KW) fn sn_kd() -> u64 {
    if sn_kdst == 0 {
        exit(81);
    }
    return sn_kdst;
}

@span(return, SN_KW) fn sn_kc() -> u64 {
    if sn_kcell == 0 {
        exit(81);
    }
    return sn_kcell;
}

@span(return, SN_KO) fn sn_ko() -> u64 {
    if sn_kout == 0 {
        exit(81);
    }
    return sn_kout;
}


// ---- syscalls: each a typed site (tl0c/safety.tl sf_sys_ok), paths in
// their 4096 bytes ----

// the world seam: thin syscall wrappers a simulation world replaces
world snap_disk { disk: sn_open, sn_close, sn_commit, sn_fsize, sn_pread, sn_write, sn_map_ro, sn_map_at, sn_pread_data; }

// open(2) of the NUL-terminated path in its 4096 bytes: to write (w 1:
// O_WRONLY | O_CREAT | O_TRUNC, mode 0644) or to read (w 0). The fd or a
// negative errno.
@total @span(path, 4096) fn sn_open(path: u64, w: u64) -> u64 {
    if w == 1 {
        return syscall6(2, path, 577, 420, 0, 0, 0);
    }
    return syscall6(2, path, 0, 0, 0, 0, 0);
}

@total fn sn_close(fd: u64) -> u64 {
    return syscall6(3, fd, 0, 0, 0, 0, 0);
}

// fsync(2) of fd (keep 0: ftruncate(2) to off instead) and close(2);
// then, when bad is 0 and that succeeded, rename(2) of the NUL-terminated
// from to to, each in its 4096 bytes. 0 when all of it succeeded, else 1.
@total @span(from, 4096, to, 4096) fn sn_commit(fd: u64, keep: u64, off: u64, bad: u64, from: u64, to: u64) -> u64 {
    let r = 0;
    if keep == 0 {
        r = syscall6(77, fd, off, 0, 0, 0, 0);
    } else {
        r = syscall6(74, fd, 0, 0, 0, 0, 0);
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if bad != 0 || r != 0 {
        return 1;
    }
    return syscall6(82, from, to, 0, 0, 0, 0) != 0;
}

// The open file's size from fstat(2) (0 when it fails).
@total fn sn_fsize(fd: u64) -> u64 {
    if syscall6(5, fd, bufaddr(sn_st), 0, 0, 0, 0) != 0 {
        return 0;
    }
    return load64(bufaddr(sn_st) + 48);
}

@total @span(p, n) fn sn_pread(fd: u64, p: u64, n: u64, off: u64) -> u64 {
    return syscall6(17, fd, p, n, off, 0, 0);
}

// The n bytes at p written to fd whole (write(2), or pwrite(2) at file
// offset off when at is 1), retried on EINTR and short writes: 0 ok, 1
// failed.
@total @span(p, n) fn sn_write(fd: u64, p: u64, n: u64, at: u64, off: Off) -> u64 {
    let k = 0;
    let it = 0;
    while k < n && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = 0;
        if at == 1 {
            r = syscall6(18, fd, p + k, n - k, wadd(off, k), 0, 0);
        } else {
            r = syscall6(1, fd, p + k, n - k, 0, 0, 0);
        }
        if slt(r, 0) == 1 || r == 0 {
            if r != wsub(0, 4) {
                return 1;
            }
        } else if r > n - k {
            return 1;
        } else {
            k = k + r;
        }
    }
    return k < n;
}

// The n bytes of fd (n its size from sn_fsize, at least 1) mapped
// read-only, private and populated: its page cache pages, no copy and no
// zeroed memory (sn_lmapped 1). Where mapping fails, fresh memory with as
// much of the file as read(2) gives (sn_lmapped 0, sn_lgot the bytes
// read). Either way n bytes, which sf_unmap(h, n) unmaps.
@total @span(return, n) fn sn_map_ro(fd: u64, n: u64) -> u64 {
    let h = syscall6(9, 0, n, 1, 32770, fd, 0);
    if h < 140737488355328 {
        sn_lmapped = 1;
        sn_lgot = n;
        return h;
    }
    sn_lmapped = 0;
    let b = nd_mmap(n);
    let got = 0;
    let it = 0;
    while got < n && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = syscall6(0, fd, b + got, n - got, 0, 0, 0);
        if slt(r, 0) == 1 {
            if r != wsub(0, 4) {
                break;
            }
        } else if r == 0 || r > n - got {
            break;
        } else {
            got = got + r;
        }
    }
    sn_lgot = got;
    return b;
}

// mmap(2) MAP_PRIVATE | MAP_FIXED of len bytes of fd at file offset fo
// over the region's len bytes at a: a, or a negative errno.
@total @span(a, len) fn sn_map_at(a: u64, len: Len, fd: u64, fo: u64) -> u64 {
    return syscall6(9, a, len, 3, 18, fd, fo);
}

@total fn sn_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 160 fuel 160 {   // k is always below the word count
        if sn_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 160 && sn_w[i] != ' ' fuel 160 {
        put(sn_w[i]);
        i = i + 1;
    }
    return 0;
}

// " root=0x<32 bytes at p>"
@span(p, 32) fn sn_root(p: u64) -> u64 {
    put(' ');
    sn_word(12);
    put('=');
    put('0');
    put('x');
    let i = 0;
    while i < 32 fuel 32 {
        let b = load8(p + i);
        let d = b / 16;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
        d = b % 16;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
        i = i + 1;
    }
    return 0;
}

@total fn sn_kv(k: u64, v: u64) -> u64 {
    put(' ');
    sn_word(k);
    put('=');
    put_num(v);
    return 0;
}

// The path token of the current input line: the snapshot to write
// (load 0: sn_path, and <path>.tmp in sn_tmp) or to load (load 1:
// sn_lpath); its length.
fn snap_get_path(load: u64) -> u64 {
    sn_init();
    skip_sp();
    let lp = sn_lp();
    let pp = sn_pp();
    let tp = sn_tp();
    let e = in_len;
    if e > IN_CAP {
        exit(5);
    }
    let p = ip;
    let n = 0;
    while p < e && inb[p] != ' ' && inb[p] != '\n' && inb[p] != '\r' && n < 4000 fuel IN_CAP {
        if load == 1 {
            store8(lp + n, inb[p]);
        } else {
            store8(pp + n, inb[p]);
            store8(tp + n, inb[p]);
        }
        p = p + 1;
        n = n + 1;
    }
    ip = p;
    if load == 1 {
        store8(lp + n, 0);
        return n;
    }
    sn_plen = n;
    return sn_ends(n);
}

// sn_path's n bytes NUL-terminated, and sn_tmp's with ".tmp"; n.
@pre(n <= 4000) fn sn_ends(n: u64) -> u64 {
    let pp = sn_pp();
    let tp = sn_tp();
    store8(pp + n, 0);
    store8(tp + n, '.');
    store8(tp + n + 1, 't');
    store8(tp + n + 2, 'm');
    store8(tp + n + 3, 'p');
    store8(tp + n + 4, 0);
    return n;
}

// The snapshot path for node/val_glue.tl's node_stop: the pn bytes at
// path, up to a NUL and at most 4000 of them, as sn_path and <path>.tmp
// as sn_tmp (snap_write's paths, as snap_get_path sets them for a P line).
@span(path, pn) fn snap_set_path(path: u64, pn: u64) -> u64 {
    sn_init();
    let pp = sn_pp();
    let tp = sn_tp();
    let n = 0;
    while n < 4000 && n < pn && load8(path + n) != 0 fuel 4096 {
        store8(pp + n, load8(path + n));
        store8(tp + n, load8(path + n));
        n = n + 1;
    }
    return sn_ends(n);
}

// The k bytes of the write buffer at sn_n (halts past it: sn_room keeps
// sn_n + k within SN_BUF).
@span(return, k) fn sn_at(k: u64) -> u64 {
    return mem_sl(sn_b(), SN_BUF, sn_n, k);
}

fn sn_flush() -> u64 {
    let n = sn_n;
    if sn_write(sn_fd, mem_sl(sn_b(), SN_BUF, 0, n), n, 0, 0) != 0 {
        sn_err = 1;
        sn_n = 0;
        return 0;
    }
    sn_total = wadd(sn_total, n);
    sn_n = 0;
    return 0;
}

fn sn_room(n: u64) -> u64 {
    let u = sn_n;
    if u > SN_BUF {                     // sn_n + n > SN_BUF
        sn_flush();
    } else if n > SN_BUF - u {
        sn_flush();
    }
    return 0;
}

fn sn_u64(v: u64) -> u64 {
    sn_room(8);
    store64(sn_at(8), v);
    sn_n = wadd(sn_n, 8);
    return 0;
}

@span(p, 32) fn sn_b32(p: u64) -> u64 {
    sn_room(32);
    st_cp32(sn_at(32), p);
    sn_n = wadd(sn_n, 32);
    return 0;
}

// n bytes at p, padded with zeros to a multiple of 8.
@span(p, n) fn sn_bytes(p: u64, n: u64) -> u64 {
    let k = 0;
    let it = 0;
    while k < n && it < ST_LIST_MAX fuel ST_LIST_MAX {
        it = it + 1;
        let r = n - k;
        if r > SN_BUF / 2 {
            r = SN_BUF / 2;
        }
        let c = r;
        sn_room(c + 8);
        rlp_copy(sn_at(c), mem_sl(p, n, k, c), c);
        sn_n = wadd(sn_n, c);
        k = k + c;
    }
    let pad = (8 - (sn_n & 7)) & 7;
    let z = sn_at(pad);
    let j = 0;
    while j < pad fuel 8 {
        store8(z + j, 0);
        j = j + 1;
    }
    sn_n = wadd(sn_n, pad);
    return 0;
}

// The nonzero slots of account record a.
@span(a, ST_A_SIZE) fn sn_nslots(a: u64) -> u64 {
    let c = 0;
    let it = 0;
    let s = load64(a + ST_A_SLOTS);
    while s != 0 && it < ST_LIST_MAX fuel ST_LIST_MAX {
        it = it + 1;
        let r = st_sr(s);
        if st_is_zero32(r + ST_S_VAL) == 0 {
            c = wadd(c, 1);
        }
        s = load64(r + ST_S_NEXT);
    }
    return c;
}

// "TLSNAP01" (last 0) or "TLSNAPEN" (last 1) at p.
@total @span(p, 8) fn sn_magic(p: u64, last: u64) -> u64 {
    store8(p, 'T');
    store8(p + 1, 'L');
    store8(p + 2, 'S');
    store8(p + 3, 'N');
    store8(p + 4, 'A');
    store8(p + 5, 'P');
    if last == 0 {
        store8(p + 6, '0');
        store8(p + 7, '2');
    } else if last == 2 {
        store8(p + 6, '0');
        store8(p + 7, '1');
    } else if last == 3 {
        store8(p + 6, 'D');
        store8(p + 7, '1');
    } else {
        store8(p + 6, 'E');
        store8(p + 7, 'N');
    }
    return 0;
}

// P's keep flag: sn_path and sn_tmp become <path>.<number> and
// <path>.<number>.tmp for the block being snapshotted (imp_p_number).
fn sn_kept_path() -> u64 {
    let d = sn_s() + 128;
    let v = imp_p_number;
    let k = 0;
    while (k == 0 || v > 0) && k < 24 fuel 24 {
        store8(d + k, '0' + v % 10);
        v = v / 10;
        k = k + 1;
    }
    let n = sn_plen;
    if n > 4000 {                       // snap_get_path keeps it below 4000
        exit(81);
    }
    let pp = sn_pp();
    let tp = sn_tp();
    store8(pp + n, '.');
    n = n + 1;
    while k > 0 && n < 4090 fuel 24 {
        k = k - 1;
        store8(pp + n, load8(d + k));
        n = n + 1;
    }
    rlp_copy(tp, pp, n);
    store8(pp + n, 0);
    store8(tp + n, '.');
    store8(tp + n + 1, 't');
    store8(tp + n + 2, 'm');
    store8(tp + n + 3, 'p');
    store8(tp + n + 4, 0);
    return 0;
}

// The header (sn_buf, before any body) of a snapshot (kind 0) or delta
// (kind 3) of the last committed block.
fn sn_header(epoch_len: Len, na: u64, ns: u64, nc: u64, kind: u64) -> u64 {
    let h = sn_b();
    let i = 0;
    while i < SN_HDR fuel SN_HDR {
        store64(h + i, 0);
        i = i + 8;
    }
    sn_magic(h, kind);
    store64(h + 8, imp_chain);
    store64(h + 16, imp_p_number);
    store64(h + 24, imp_p_ms);
    store64(h + 32, imp_p_gas_limit);
    store64(h + 40, imp_p_gas_used);
    store64(h + 48, imp_p_base_fee);
    store64(h + 56, imp_p_excess);
    store64(h + 64, imp_p_blob_used);
    store64(h + 72, epoch_len);
    store64(h + 80, na);
    store64(h + 88, ns);
    store64(h + 96, nc);
    store64(h + 104, nfin_seen);
    store64(h + 112, nfin_r_epoch);
    store64(h + 120, nfin_r_view);
    store64(h + 128, nfin_next);
    i = 0;
    while i < NFIN_SLOTS fuel NFIN_SLOTS {
        store64(h + 136 + 8 * i, nfin_valid[i]);
        store64(h + 200 + 8 * i, nfin_ep[i]);
        i = i + 1;
    }
    st_cp32(h + 264, imp_p_hash_m());
    st_cp32(h + 296, imp_p_sroot_m());
    rlp_copy(h + 328, nfin_idsp(), 96 * NFIN_SLOTS);
    return 0;
}

// Code entry e: hash, length, bytes.
@span(e, ST_C_SIZE) fn sn_code(e: u64) -> u64 {
    sn_b32(e);
    let len = load64(e + 40);
    sn_u64(len);
    sn_bytes(st_cbuf(load64(e + 32), len), len);
    return 0;
}

fn sn_full_body(epoch_len: Len) -> u64 {
    let na = 0;
    let ns = 0;
    let i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let a = st_arec(i);
        if load64(a + ST_A_EXISTS) == 1 {
            na = wadd(na, 1);
            ns = wadd(ns, sn_nslots(a));
        }
        i = i + 1;
    }
    sn_header(epoch_len, na, ns, st_cn, 0);
    sn_n = SN_HDR;
    i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let a = st_arec(i);
        if load64(a + ST_A_EXISTS) == 1 {
            sn_b32(a + ST_A_ADDR);
            sn_u64(load64(a + ST_A_NONCE));
            sn_b32(a + ST_A_BAL);
            sn_b32(a + ST_A_CH);
            sn_b32(a + ST_A_CC);
            sn_u64(sn_nslots(a));
            let s = load64(a + ST_A_SLOTS);
            let it = 0;
            while s != 0 && it < ST_LIST_MAX fuel ST_LIST_MAX {
                it = it + 1;
                let r = st_sr(s);
                if st_is_zero32(r + ST_S_VAL) == 0 {
                    sn_room(64);
                    let d = sn_at(64);
                    st_cp32(d, r + ST_S_RAW);
                    st_cp32(d + 32, r + ST_S_VAL);
                    sn_n = wadd(sn_n, 64);
                }
                s = load64(r + ST_S_NEXT);
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < st_cn && i < ST_LIST_MAX fuel ST_LIST_MAX {
        sn_code(st_crec(i));
        i = i + 1;
    }
    sn_cna = na;
    sn_cns = ns;
    sn_cnc = st_cn;
    return 0;
}

fn snap_write(epoch_len: Len) -> u64 {
    imp_st_mark(ST_COMMIT);
    sn_init();
    sf_init();
    let t0 = fol_now_us();
    if st_in_block == 1 {
        state_abort();
    }
    sn_err = 0;
    sn_total = 0;
    sn_n = 0;
    if sn_keep != 0 {
        sn_kept_path();
    }
    sn_fd = sn_open(sn_tp(), 1);
    if slt(sn_fd, 0) == 1 {
        sn_word(10);
        put('\n');
        flush();
        return 1;
    }
    let na = 0;
    let ns = 0;
    let nc = 0;
    if sn_keep == 2 {
        sn_delta_body(epoch_len);
    } else {
        sn_full_body(epoch_len);
    }
    na = sn_cna;
    ns = sn_cns;
    nc = sn_cnc;
    sn_room(16);
    let t = sn_at(16);
    sn_magic(t, 1);
    store64(t + 8, wadd(sn_total, sn_n));
    sn_n = wadd(sn_n, 16);
    sn_flush();
    sn_err = sn_commit(sn_fd, 1, 0, sn_err, sn_tp(), sn_pp());
    if sn_err == 1 {
        sn_word(10);
        put('\n');
        flush();
        return 1;
    }
    sn_word(0);
    put(' ');
    put_num(imp_p_number);
    sn_kv(2, sn_total);
    sn_kv(3, na);
    sn_kv(4, ns);
    sn_kv(5, nc);
    sn_kv(6, wsub(fol_now_us(), t0));
    sn_root(imp_p_sroot_m());
    if sn_yoff != 0 {
        sn_kv(13, sn_yoff - 1);
    }
    put('\n');
    flush();
    imp_st_mark(ST_SNAP);
    return 0;
}

// ---- load ----

@total fn sn_bad(at: u64) -> u64 {
    sn_word(1);
    put(' ');
    put_num(at);
    put(' ');
    sn_word(7);
    put('=');
    sn_word(9);
    put('\n');
    flush();
    return 1;
}

// A loaded snapshot's (or delta's) header: its block becomes the parent
// of the next one (imp_have_parent = ok), the fin state as it was.
@span(h, SN_HDR) fn sn_apply_header(h: u64, ok: u64) -> u64 {
    let num = load64(h + 16);
    let i = 0;
    // the snapshot's block as the parent of the next one
    imp_have_parent = ok;
    imp_p_number = num;
    imp_p_ms = load64(h + 24);
    imp_p_gas_limit = load64(h + 32);
    imp_p_gas_used = load64(h + 40);
    imp_p_base_fee = load64(h + 48);
    imp_p_excess = load64(h + 56);
    imp_p_blob_used = load64(h + 64);
    sn_epoch_len = load64(h + 72);
    st_cp32(imp_p_hash_m(), h + 264);
    st_cp32(imp_p_sroot_m(), h + 296);
    nfin_seen = load64(h + 104);
    nfin_r_epoch = load64(h + 112);
    nfin_r_view = load64(h + 120);
    nfin_next = load64(h + 128);
    while i < NFIN_SLOTS fuel NFIN_SLOTS {
        nfin_valid[i] = load64(h + 136 + 8 * i);
        nfin_ep[i] = load64(h + 200 + 8 * i);
        i = i + 1;
    }
    rlp_copy(nfin_idsp(), h + 328, 96 * NFIN_SLOTS);
    return 0;
}

// The snapshot_load line of a load whose header is h (image: 1 for an
// image, with trie_us tt and the workers when not); 0 when the state root
// matched the header's, else 1.
@span(h, SN_HDR) fn sn_loaded(h: u64, ok: u64, na: u64, ns: u64, nc: u64, size: u64, t0: u64, tt: u64, image: u64) -> u64 {
    sn_apply_header(h, ok);
    sn_word(1);
    put(' ');
    put_num(load64(h + 16));
    sn_kv(3, na);
    sn_kv(4, ns);
    sn_kv(5, nc);
    sn_kv(2, size);
    sn_kv(6, wsub(fol_now_us(), t0));
    if image == 1 {
        sn_kv(16, 1);
    } else if image == 0 {
        sn_kv(14, tt);
        if sn_par > 1 {
            sn_kv(15, sn_par);
        }
    }
    sn_root(h + 296);
    put(' ');
    sn_word(7);
    put('=');
    if ok == 1 {
        sn_word(8);
    } else {
        sn_word(9);
    }
    put('\n');
    flush();
    return 1 - (ok & 1);
}

// Opens sn_lpath and takes its size (sn_lsize): the fd, or a negative
// errno when it cannot be opened (prints read_fail). The size is the
// memory bound's "snapshot" input: where the file cannot be mapped,
// sn_map_ro reads it into an anonymous mapping of that size.
@mem_input("snapshot") var sn_lsize: u64;
var sn_lgot: u64;
var sn_lmapped: u64;   // sn_map_ro mapped the file (munmap size) instead of reading it
fn sn_lopen() -> u64 {
    let fd = sn_open(sn_lp(), 0);
    if slt(fd, 0) == 1 {
        sn_word(11);
        put('\n');
        flush();
        return fd;
    }
    sn_lsize = sn_fsize(fd);
    return fd;
}

// Loads the code entries of a snapshot or delta: nc of them at offset o
// of the size-byte file at h, ending at end. The offset after them, or
// SN_MAXF when one is bad (a truncated entry, a hash that does not match
// its bytes, full slabs).
@span(h, size) fn sn_load_codes(h: u64, size: u64, o: u64, end: u64, nc: u64) -> u64 {
    if end > size || size >= SN_MAXF {
        return SN_MAXF;
    }
    let hk = sn_s() + 32;
    let i = 0;
    while i < nc && i < ST_LIST_MAX fuel ST_LIST_MAX {
        if o > end {
            return SN_MAXF;
        }
        let rem = end - o;
        if rem < 40 {
            return SN_MAXF;
        }
        let pc = mem_sl(h, size, o, 40);
        let cl = load64(pc + 32);
        if cl > rem - 40 {
            return SN_MAXF;
        }
        let cb = mem_sl(h, size, o + 40, cl);
        st_keccak256(cb, cl, hk);
        if st_eq(hk, pc, 32) == 0 {
            return SN_MAXF;
        }
        let d = st_load_code(pc, cl);
        if d == 0 {
            return SN_MAXF;
        }
        rlp_copy(st_cbuf(d, cl), cb, cl);
        o = o + 40 + ((cl + 7) / 8) * 8;
        i = i + 1;
    }
    return o;
}

// snap_load's first call (1 once it ran): a snapshot loads into the
// empty state once per process, so the second U line fails (exit 9)
// instead of mapping and loading over the state loaded
var sn_lonce: u64;
fn snap_load() -> u64 {
    if sn_lonce == 1 {
        return 1;
    }
    sn_lonce = 1;
    sn_init();
    sf_init();
    let t0 = fol_now_us();
    let s = sn_s();
    // an image (TLIMG001) is mapped, not read
    let ifd = sn_open(sn_lp(), 0);
    if slt(ifd, 0) == 0 {
        store64(s, 0);
        if sn_pread(ifd, s, 8, 0) == 8 && st_eq(s, bufaddr(sn_imagic), 8) == 1 {
            return sn_load_image(ifd, t0);
        }
        sn_close(ifd);
    }
    let fd = sn_lopen();
    if slt(fd, 0) == 1 {
        return 1;
    }
    let size = sn_lsize;
    if size < SN_HDR + 16 || size >= SN_MAXF {
        sn_close(fd);
        return sn_bad(0);
    }
    let h = sn_map_ro(fd, size);
    sn_close(fd);
    let got = sn_lgot;
    let hd = mem_sl(h, size, 0, SN_HDR);
    let mg = sn_s();
    sn_magic(mg, 0);
    let acc = SN_ACC;
    if st_eq(hd, mg, 8) == 0 {
        sn_magic(mg, 2);
        acc = SN_ACC1;
    }
    if got != size || st_eq(hd, mg, 8) == 0 {
        return sn_bad(0);
    }
    let num = load64(hd + 16);
    let end = size - 16;
    let tr = mem_sl(h, size, end, 16);
    sn_magic(mg, 1);
    if st_eq(tr, mg, 8) == 0 || load64(tr + 8) != end {
        return sn_bad(num);
    }
    if load64(hd + 8) != imp_chain {
        return sn_bad(num);
    }
    let na = load64(hd + 80);
    let ns = load64(hd + 88);
    let nc = load64(hd + 96);
    let o = SN_HDR;
    let hk = sn_s() + 32;
    // with workers the slots' trie keys are hashed in them (st_compact),
    // over the slot slab shared while the load runs
    let nohash = 0;
    if sn_par > 1 && st_share_slab() == 0 {
        nohash = 1;
        st_need_hash = 1;
    }
    let i = 0;
    while i < na && i < ST_LIST_MAX fuel ST_LIST_MAX {
        if o > end || end - o < acc {
            return sn_bad(num);
        }
        let p = mem_sl(h, size, o, SN_ACC1);
        st_keccak256(p, 20, hk);
        let a = st_load_acct(p, hk, load64(p + 32), p + 40, p + 72);
        if a == 0 {
            return sn_bad(num);
        }
        let k = load64(p + 104);
        if acc == SN_ACC {
            k = load64(mem_sl(h, size, o + 136, 8));
        }
        if sn_par > 1 {
            st_load_count(a, k);
        }
        if acc == SN_ACC {
            st_load_cc(a, mem_sl(h, size, o + 104, 32));
        }
        o = o + acc;
        if o > end || k > (end - o) / 64 {
            return sn_bad(num);
        }
        // the slots' trie keys hashed SN_KB at a time (keccak256_many)
        let kc = sn_kc();
        let ks = sn_ks();
        let kl = sn_kl();
        let kd = sn_kd();
        let ko = sn_ko();
        let j = 0;
        let jt = 0;
        while j < k && jt < ST_LIST_MAX fuel ST_LIST_MAX {
            jt = jt + 1;
            let m = k - j;
            if m > SN_KB {
                m = SN_KB;
            }
            // each slot's table cell read ahead of its insert, the reads
            // overlapping each other and the keys' hashing (sn_touch)
            let q = 0;
            let tc = 0;
            while q < m fuel SN_KB {
                let c = st_hidx(st_skey(a, mem_sl(h, size, wadd(o, 64 * q), 64)), 40) & wsub(st_scap, 1);
                store64(kc + 8 * q, c);
                tc = tc ^ st_sent(c);
                q = q + 1;
            }
            q = 0;
            while q < m fuel SN_KB {
                store64(ks + 8 * q, mem_sl(h, size, wadd(o, 64 * q), 64));
                store64(kl + 8 * q, 32);
                store64(kd + 8 * q, mem_sl(ko, SN_KO, 32 * q, 32));
                q = q + 1;
            }
            if nohash == 0 {
                keccak256_many(m, ks, kl, kd);
            }
            // and the records already in those cells (probe compares keys)
            q = 0;
            while q < m fuel SN_KB {
                let e = st_sent(load64(kc + 8 * q));
                if e != 0 {
                    tc = tc ^ load64(st_sr(e));
                }
                q = q + 1;
            }
            sn_touch = sn_touch ^ tc;
            q = 0;
            while q < m fuel SN_KB {
                let sp = mem_sl(h, size, o, 64);
                if st_load_slot(a, sp, ko + 32 * q, sp + 32) == 0 {
                    return sn_bad(num);
                }
                o = wadd(o, 64);
                q = q + 1;
            }
            j = j + m;
        }
        i = i + 1;
    }
    o = sn_load_codes(h, size, o, end, nc);
    if o != end {
        return sn_bad(num);
    }
    sf_gen = 0;
    let t1 = fol_now_us();
    // (no output buffered across the workers' fork)
    flush();
    st_par_w = sn_par;
    st_par_split = sn_split;
    st_load_done(num);
    st_par_w = 0;
    let root = sn_s() + 64;
    state_root(root);
    let tt = wsub(fol_now_us(), t1);
    let ok = st_eq(root, hd + 296, 32);
    let r = sn_loaded(hd, ok, na, ns, nc, size, t0, tt, 0);
    sf_unmap(h, size);
    return r;
}


// ---- deltas ----
// "P <every> <path> 2" after a U line: a delta to <path>.<number> after
// every block <every> blocks past the loaded snapshot's: magic "TLSNAPD1",
// the same header (accounts, slots and codes counting the delta's), then
// every account record written since the load (st_track_begin): address
// (32), nonce, balance (32), code hash (32), config commitment (32),
// exists; every slot record written since: its account's address (32),
// slot (32), value (32, zero included); every code entry created since,
// as in a snapshot; the trailer. Applied over the state of that load (a
// follower forked after it, drivers/node_follow.tl X lines) it gives the
// state of <number>, which the load checks against the header's root.
const SN_DACC = 144;
const SN_DSLOT = 96;

// Word w of the n-word bitmap m, 0 past it.
@span(m, n * 8) fn sn_bitw(m: u64, n: u64, w: u64) -> u64 {
    if w >= n {
        return 0;
    }
    return load64(m + 8 * w);
}

// Word w of the account (s 0) or slot (s 1) change bitmap (st_track_begin),
// 0 past it or before tracking starts.
fn sn_trk(s: u64, w: u64) -> u64 {
    if s == 0 {
        if st_trk_a == 0 {
            return 0;
        }
        return sn_bitw(st_trk_a, st_awl, w);
    }
    if st_trk_s == 0 {
        return 0;
    }
    return sn_bitw(st_trk_s, st_swl, w);
}

// The set bits below n of the account (s 0) or slot (s 1) change bitmap.
fn sn_bits(s: u64, n: u64) -> u64 {
    let c = 0;
    let i = 0;
    let it = 0;
    while i < n && it < ST_LIST_MAX fuel ST_LIST_MAX {
        it = it + 1;
        let w = sn_trk(s, i >> 6);
        if w == 0 {
            i = wadd(i | 63, 1);
        } else {
            c = wadd(c, (w >> (i & 63)) & 1);
            i = i + 1;
        }
    }
    return c;
}

fn sn_delta_body(epoch_len: Len) -> u64 {
    let na = sn_bits(0, st_an);
    let ns = sn_bits(1, st_sn);
    sn_header(epoch_len, na, ns, wsub(st_cn, st_trk_cn), 3);
    sn_n = SN_HDR;
    let i = 0;
    let it0 = 0;
    while i < st_an && it0 < ST_LIST_MAX fuel ST_LIST_MAX {
        it0 = it0 + 1;
        let w = sn_trk(0, i >> 6);
        if w == 0 {
            i = wadd(i | 63, 1);
        } else {
            if ((w >> (i & 63)) & 1) == 1 {
                let a = st_arec(i);
                sn_b32(a + ST_A_ADDR);
                sn_u64(load64(a + ST_A_NONCE));
                sn_b32(a + ST_A_BAL);
                sn_b32(a + ST_A_CH);
                sn_b32(a + ST_A_CC);
                sn_u64(load64(a + ST_A_EXISTS));
            }
            i = i + 1;
        }
    }
    i = 0;
    let it1 = 0;
    while i < st_sn && it1 < ST_LIST_MAX fuel ST_LIST_MAX {
        it1 = it1 + 1;
        let w = sn_trk(1, i >> 6);
        if w == 0 {
            i = wadd(i | 63, 1);
        } else {
            if ((w >> (i & 63)) & 1) == 1 {
                let s = st_srec(i);
                sn_b32(st_ar(load64(s + ST_S_ACCT)) + ST_A_ADDR);
                sn_b32(s + ST_S_RAW);
                sn_b32(s + ST_S_VAL);
            }
            i = i + 1;
        }
    }
    i = st_trk_cn;
    while i < st_cn && i < ST_LIST_MAX fuel ST_LIST_MAX {
        sn_code(st_crec(i));
        i = i + 1;
    }
    sn_cna = na;
    sn_cns = ns;
    sn_cnc = wsub(st_cn, st_trk_cn);
    return 0;
}

// U's state plus the delta at sn_lpath (snap_get_path(1)): applied as
// writes, the state root checked against the delta's header; its block
// becomes the parent. Prints the snapshot_load line. 0 ok, 1 bad.
fn snap_load_delta() -> u64 {
    sn_init();
    let t0 = fol_now_us();
    let fd = sn_lopen();
    if slt(fd, 0) == 1 {
        return 1;
    }
    let size = sn_lsize;
    if size < SN_HDR + 16 || size >= SN_MAXF {
        sn_close(fd);
        return sn_bad(0);
    }
    let h = sn_map_ro(fd, size);
    sn_close(fd);
    let hd = mem_sl(h, size, 0, SN_HDR);
    let mg = sn_s();
    sn_magic(mg, 3);
    if sn_lgot != size || st_eq(hd, mg, 8) == 0 {
        return sn_bad(0);
    }
    let num = load64(hd + 16);
    let end = size - 16;
    let tr = mem_sl(h, size, end, 16);
    sn_magic(mg, 1);
    if st_eq(tr, mg, 8) == 0 || load64(tr + 8) != end || load64(hd + 8) != imp_chain {
        return sn_bad(num);
    }
    let na = load64(hd + 80);
    let ns = load64(hd + 88);
    let nc = load64(hd + 96);
    let o = SN_HDR;
    if na > (end - o) / SN_DACC {
        return sn_bad(num);
    }
    let i = 0;
    while i < na && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let p = mem_sl(h, size, o, SN_DACC);
        if st_delta_acct(p, load64(p + 136) & 1, load64(p + 32), p + 40, p + 72, p + 104) == 0 {
            return sn_bad(num);
        }
        o = wadd(o, SN_DACC);
        i = i + 1;
    }
    if o > end || ns > (end - o) / SN_DSLOT {
        return sn_bad(num);
    }
    let last = sn_s() + 128;
    st_zero32(last);
    let a = 0;
    i = 0;
    while i < ns && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let p = mem_sl(h, size, o, SN_DSLOT);
        if a == 0 || st_eq(last, p, 32) == 0 {
            a = st_aget(p);
            if a == 0 {
                return sn_bad(num);
            }
            st_cp32(last, p);
        }
        if st_delta_slot(a, p + 32, p + 64) == 0 {
            return sn_bad(num);
        }
        o = wadd(o, SN_DSLOT);
        i = i + 1;
    }
    o = sn_load_codes(h, size, o, end, nc);
    if o != end {
        return sn_bad(num);
    }
    let root = sn_s() + 64;
    state_root(root);
    let ok = st_eq(root, hd + 296, 32);
    let r = sn_loaded(hd, ok, na, ns, nc, size, t0, 0, 2);
    sf_unmap(h, size);
    return r;
}

// P's keep 2: record what changes from here on (the state as loaded).
fn snap_track_begin() -> u64 {
    st_track_begin();
    return 0;
}


// ---- memory images ----
// "I <path>" (right after a U line, or between blocks): the state as a
// memory image (store/state.tl st_img_*) at <path> (written to
// <path>.tmp, then renamed): page 0 holds the magic "TLIMG001", the state's
// ST_IMG_W words at 8, each region's file offset at 1024 and the snapshot
// header (as a snapshot's) at 2048; each region's used bytes follow from
// its offset (4096-aligned), with 1 MiB runs of zeros left as holes. A U
// line naming an image loads it instead of a snapshot, with no parse, no
// hashing and no trie build: the tables and small slabs are read into the
// state's own memory (huge pages, holes skipped) and the slot slab and the
// node pool mapped copy on write (st_img_mapped), so the load takes a few
// hundred milliseconds and pages fault in as blocks touch them; with split 1
// ("U <image> <workers> 1") every region is read. The state root is the
// account trie's cached one, checked against the header like a snapshot's. An
// image only loads into a build of the same state layout (st_img_same:
// otherwise snapshot_root=bad, exit 9 as for any bad snapshot); every
// block after it is checked as after a snapshot. Prints "image <number>
// bytes= us=" or image_fail; 0 written, 1 not.
const SN_IMG_HDR = 4096;
const SN_IMG_RUN = 1048576;
var sn_imagic: [u8; 8] = "TLIMG001";
var sn_itmp: u64;      // arena 4096: the image's path.tmp

@span(return, SN_PATH) fn sn_it() -> u64 {
    if sn_itmp == 0 {
        exit(81);
    }
    return sn_itmp;
}

@total fn sn_img_fail() -> u64 {
    sn_word(17);
    put('\n');
    flush();
    return 1;
}

// Region i's mapping size (st_img_words' order: the account table and
// slab, the slot table and slab, the code table and slab, the code bytes,
// the node pool).
fn sn_rcap(i: u64) -> u64 {
    if i == 0 {
        return wmul(8, st_acap);
    } else if i == 1 {
        return st_abytes;
    } else if i == 2 {
        return wmul(8, st_scap);
    } else if i == 3 {
        return st_sbytes;
    } else if i == 4 {
        return wmul(8, st_ccap);
    } else if i == 5 {
        return st_cebytes;
    } else if i == 6 {
        return st_cblim;
    }
    return mm_cap;
}

// The first n bytes of the account, slot or code table t of c cells.
@trusted("sn_reg's calls only: t is st_atab, st_stab or st_ctab, which st_init maps for 8 * c bytes (c its cell count st_acap, st_scap or st_ccap; st_fmap halts unless it maps them) and nothing unmaps; halts on 0 or n past 8 * c") @span(return, n) fn sn_tab(t: u64, c: u64, n: u64) -> u64 {
    if t == 0 || n > wmul(8, c) {
        exit(81);
    }
    return t;
}

// The first n bytes of region i (halts past its mapping).
@span(return, n) fn sn_reg(i: u64, n: u64) -> u64 {
    if i == 1 {
        if st_aslab == 0 {
            exit(81);
        }
        return st_sl(st_aslab, st_abytes, 0, n);
    } else if i == 3 {
        if st_sslab == 0 {
            exit(81);
        }
        return st_sl(st_sslab, st_sbytes, 0, n);
    } else if i == 5 {
        if st_cslab == 0 {
            exit(81);
        }
        return st_sl(st_cslab, st_cebytes, 0, n);
    } else if i == 6 {
        if st_cbytes == 0 {
            exit(81);
        }
        return st_sl(st_cbytes, st_cblim, 0, n);
    } else if i == 7 {
        return mm_at(mm_pool, n);
    } else if i == 2 {
        return sn_tab(st_stab, st_scap, n);
    } else if i == 4 {
        return sn_tab(st_ctab, st_ccap, n);
    }
    return sn_tab(st_atab, st_acap, n);
}

// Region i's length in the image, from its used bytes u: whole pages, but
// no more than its mapping; SN_MAXF when u is not below SN_MAXF.
fn sn_rlen(i: u64, u: u64) -> u64 {
    if u >= SN_MAXF {
        return SN_MAXF;
    }
    let len = (u + 4095) / 4096 * 4096;
    let cap = sn_rcap(i);
    if len > cap {
        len = cap;
    }
    return len;
}

// 1 when the n bytes at p are all zero.
@span(p, n) fn sn_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    let it = 0;
    while i < n && n - i >= 32 && it < ST_LIST_MAX fuel ST_LIST_MAX {
        it = it + 1;
        if (load64(p + i) | load64(p + i + 8) | load64(p + i + 16) | load64(p + i + 24)) != 0 {
            return 0;
        }
        i = i + 32;
    }
    let t = 0;
    while i < n && t < 32 fuel 32 {
        t = t + 1;
        if load8(p + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn snap_image_write(epoch_len: Len) -> u64 {
    imp_st_mark(ST_COMMIT);
    sn_init();
    sf_init();
    let t0 = fol_now_us();
    if st_in_block == 1 {
        state_abort();
    }
    state_root(sn_s() + 64);
    if sr3_img_ready() == 0 {
        return sn_img_fail();
    }
    if sn_itmp == 0 {
        sn_itmp = nd_alloc(SN_PATH);
    }
    let it = sn_it();
    let lp = sn_lp();
    let n = 0;
    while n < 4000 && load8(lp + n) != 0 fuel 4096 {
        store8(it + n, load8(lp + n));
        n = n + 1;
    }
    store8(it + n, '.');
    store8(it + n + 1, 't');
    store8(it + n + 2, 'm');
    store8(it + n + 3, 'p');
    store8(it + n + 4, 0);
    // page 0: the snapshot header (sn_header writes at sn_buf) moved to 2048
    sn_header(epoch_len, st_an, st_sn, st_cn, 0);
    let b = sn_b();
    let h = b + SN_IMG_HDR;
    rlp_copy(h + 2048, b, SN_HDR);
    let i = 0;
    while i < 2048 fuel 2048 {
        store64(h + i, 0);
        i = i + 8;
    }
    rlp_copy(h, bufaddr(sn_imagic), 8);
    let w = h + 8;
    st_img_words(w);
    let rt = w + 8 * (ST_IMG_FP + ST_IMG_G);
    let off = SN_IMG_HDR;
    i = 0;
    while i < ST_IMG_R fuel ST_IMG_R {
        let u = load64(rt + 16 * i + 8);
        if u >= SN_MAXF {
            return sn_img_fail();
        }
        store64(h + 1024 + 8 * i, off);
        off = wadd(off, (u + 4095) / 4096 * 4096);
        i = i + 1;
    }
    let fd = sn_open(it, 1);
    if slt(fd, 0) == 1 {
        return sn_img_fail();
    }
    let bad = sn_write(fd, h, SN_IMG_HDR, 1, 0);
    i = 0;
    while i < ST_IMG_R && bad == 0 fuel ST_IMG_R {
        let len = sn_rlen(i, load64(rt + 16 * i + 8));
        let a = sn_reg(i, len);
        let fo = load64(h + 1024 + 8 * i);
        let k = 0;
        let kt = 0;
        while k < len && bad == 0 && kt < ST_LIST_MAX fuel ST_LIST_MAX {
            kt = kt + 1;
            let r = len - k;
            if r > SN_IMG_RUN {
                r = SN_IMG_RUN;
            }
            let m = r;
            let c = mem_sl(a, len, k, m);
            if sn_zero(c, m) == 0 {
                bad = sn_write(fd, c, m, 1, wadd(fo, k));
            }
            k = k + m;
        }
        i = i + 1;
    }
    // the file's length past trailing holes (ftruncate)
    bad = sn_commit(fd, 0, off, bad, it, sn_lp());
    if bad == 1 {
        return sn_img_fail();
    }
    sn_word(16);
    put(' ');
    put_num(imp_p_number);
    sn_kv(2, off);
    sn_kv(6, wsub(fol_now_us(), t0));
    put('\n');
    flush();
    return 0;
}

// The data of file bytes [off, off + n) read into p (holes skipped: p is
// zero there already, SEEK_DATA / SEEK_HOLE); 0 ok.
// An off past 2^62 or n past 2^62 is refused (1): file offsets are below
// 2^63, and the walk's own offsets then never wrap.
@span(p, n) fn sn_pread_data(fd: u64, p: u64, n: u64, off: Off) -> u64 {
    if off >= 4611686018427387904 || n >= 4611686018427387904 {
        return 1;
    }
    let end = off + n;
    let k = 0;
    let it = 0;
    while k < n && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let d = syscall6(8, fd, off + k, 3, 0, 0, 0);
        if slt(d, 0) == 1 || d >= end {
            return 0;
        }
        if d < off + k {
            return 1;
        }
        let e = syscall6(8, fd, d, 4, 0, 0, 0);
        if slt(e, 0) == 1 || e > end || e <= d {
            e = end;
        }
        if e < off || d < off {
            return 1;
        }
        let q = d - off;
        let qe = e - off;
        if qe > n {
            return 1;
        }
        let jt = 0;
        while q < qe && jt < 1073741824 fuel 1073741824 {
            jt = jt + 1;
            let w = qe - q;
            let r = sn_pread(fd, mem_sl(p, n, q, w), w, wadd(off, q));
            if slt(r, 0) == 1 || r == 0 {
                if r != wsub(0, 4) {
                    return 1;
                }
            } else if r > qe - q {
                return 1;
            } else {
                q = q + r;
            }
        }
        if q < qe {
            return 1;
        }
        k = qe;
    }
    return k < n;
}

// U of an image (fd open on it, its magic checked): the regions read or
// mapped over the empty state, the globals taken, the root checked against the
// header. Prints the snapshot_load line (image=1). 0 ok, 1 bad.
fn sn_load_image(fd: u64, t0: u64) -> u64 {
    let h = sn_b();
    let size = sn_fsize(fd);
    if size < SN_IMG_HDR || sn_pread(fd, h, SN_IMG_HDR, 0) != SN_IMG_HDR {
        sn_close(fd);
        return sn_bad(0);
    }
    let sh = h + 2048;
    let num = load64(sh + 16);
    let w = h + 8;
    if st_img_same(w) != 0 || load64(sh + 8) != imp_chain {
        sn_close(fd);
        return sn_bad(num);
    }
    let rt = w + 8 * (ST_IMG_FP + ST_IMG_G);
    let i = 0;
    while i < ST_IMG_R fuel ST_IMG_R {
        let u = load64(rt + 16 * i + 8);
        let fo = load64(h + 1024 + 8 * i);
        if u >= SN_MAXF {
            sn_close(fd);
            return sn_bad(num);
        }
        let pl = (u + 4095) / 4096 * 4096;
        if pl > 0 {
            if fo > size || pl > size - fo {
                sn_close(fd);
                return sn_bad(num);
            }
            let len = sn_rlen(i, u);
            let a = sn_reg(i, len);
            if sn_split != 1 && st_img_mapped(i) == 1 {
                // MAP_PRIVATE | MAP_FIXED over the region's first len bytes
                if sn_map_at(a, len, fd, fo) != a {
                    sn_close(fd);
                    return sn_bad(num);
                }
            } else if sn_pread_data(fd, a, len, fo) != 0 {
                sn_close(fd);
                return sn_bad(num);
            }
        }
        i = i + 1;
    }
    sn_close(fd);
    st_img_take(w);
    sf_gen = 0;
    let root = sn_s() + 64;
    state_root(root);
    let ok = st_eq(root, sh + 296, 32);
    return sn_loaded(sh, ok, st_an, st_sn, st_cn, size, t0, 0, 1);
}


unitless sn_pread.off "a file offset, kept u64: this one-line pread(2) wrapper is inlined, and tl0c binds a literal or lone-local argument only to a parameter spelled u64 (a unit here changes the ELF)";
unitless sn_commit.off "the file size to truncate to (ftruncate's length); kept u64: this small helper is inlined, and tl0c binds a literal or lone-local argument only to a parameter spelled u64 (a unit here changes the ELF)";
