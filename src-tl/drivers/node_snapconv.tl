// State dump to follower snapshot (node lane): reads a whole state as text
// lines (and tempo's changeset static files for the preimages a hashed
// state lacks) and writes it as a node/snap.tl snapshot (TLSNAP02), so the
// follower can start at a block another node holds the state of ("U
// <path>"), not only at blocks it imported itself. Built with the
// follower's sources (scripts/node-follow/build.sh with
// DRIVER=src-tl/drivers/node_snapconv.tl, STATE_FILES=full); used by
// scripts/node-replay/bench-later.sh on a tempo datadir from a snapshot
// download.
//
// Lines (C, E, M, P before anything else; R before W):
//   C <chain id>               (default 4217)
//   E <epoch length>           (default 21600, presto's)
//   M <accounts> <slots> <codes> <code bytes>   slab sizes (store/state.tl
//                              st_config; 0 keeps a default)
//   P <preimages>              initial size of the preimage table (X / Z
//                              lines; it doubles when 3/4 full)
//   R <block hex>              the snapshot's block (debug_getRawBlock): its
//                              number, hash, state root and the fields the
//                              next block's header checks take
// Plain state (keys as they are):
//   A <address> <nonce> <balance> <code hash | ->   ("-": no code)
//   S <address> <slot> <value>   after its A line; zero values skipped
//   a <address> <balance> <nonce> <code>   an account with its code, in
//                              node/fetch.sh's A-line order (a genesis
//                              alloc: tests/node/snapconv/run.sh)
// Hashed state (tempo's storage v2 keeps no plain state: HashedAccounts
// and HashedStorages are keyed by keccak(address) and keccak(slot)); the
// preimages come from the changesets, which hold every address and slot
// ever written, plain:
//   X <path>                   an account-change-sets static file (reth
//                              NippyJar, uncompressed; its row offsets in
//                              <path>.off): every row's address (its first
//                              20 bytes) goes into the preimage table
//   Z <path>                   a storage-change-sets static file: every
//                              row's slot (bytes 20..52)
//   H <keccak(address)> <nonce> <balance> <code hash | ->
//   s <keccak(address)> <keccak(slot)> <value>   after its H line
// Both:
//   K <code>                   a code blob (keyed by its keccak)
//   W <path>                   rebuild every trie, check the state root
//                              against the R block's and write the
//                              snapshot to <path> (snap_write: <path>.tmp,
//                              then renamed)
// Numbers in hex take any length up to 32 bytes (right-aligned). Prints
//   preimages files=<n> rows=<n> distinct=<n>   (at the first H line)
//   snapconv <number> accounts=<n> slots=<n> codes=<distinct> us=<us>
//       root=0x<computed> root_ok=ok|bad
// then snap_write's "snapshot ..." line. Exit 0 written; 4 an unknown
// line; 5 a bad hex number; 7 a slot before its account; 8 a full slab
// (raise M); 9 the root does not match (nothing
// written); 10 the R line does not decode; 11 a write failed; 12 W before
// R; 13 a static file that cannot be read or is not as described; 14 a
// hashed key with no preimage (printed: "no_preimage 0x.."); 15 an MDBX
// file ("T") not as described.
//
// Or, instead of the H / s / K lines (and before X / Z):
//   T <mdbx.dat> [workers]     the hashed tables read from tempo's MDBX
//                              file itself (below, at tm_open)

var cv_w: [u8; 128] = "snapconv accounts slots codes us root root_ok ok bad preimages files rows distinct no_preimage ";
var cv_na: u64;
var cv_ns: u64;
var cv_nfiles: u64;
var cv_nrows: u64;
var cv_said: u64;
var cv_path: [u8; 4096];
var cv_stat: [u8; 256];
var cv_fsz: u64;       // the size of the file cv_open opened
// A file at most this big (a changeset or its .off file, read whole).
const CV_FMAX = 1099511627776;
// Preimage table: 64-byte entries, hash 32 | preimage 32, cvp_cap of them
// (a power of two) in one of two reserved ranges (cvp_cur): cvp_grow
// rehashes into the other one and gives the old one's pages back.
const CVP_MAXC = 4294967296;
const CVP_RES = 274877906944;   // 64 * CVP_MAXC
var cvp_ra: u64;
var cvp_rb: u64;
var cvp_cur: u64;
var cvp_used: [u64; 2];  // the entries a table in each range last used
var cvp_cap: u64;
var cvp_n: u64;
var cvp_want: u64;

@total fn cv_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 128 fuel 128 {
        if cv_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 128 && cv_w[i] != ' ' fuel 128 {
        put(cv_w[i]);
        i = i + 1;
    }
    return 0;
}

fn cv_kv(k: u64, v: u64) -> u64 {
    put(' ');
    cv_word(k);
    put('=');
    put_num(v);
    return 0;
}

// A hex number of up to 64 digits (an optional 0x, any length) into 32
// bytes at dst, right-aligned; "-" or "null" is keccak("") (no code).
@span(dst, 32) fn cv_hex32(dst: u64) -> u64 {
    skip_sp();
    if hexv_ready == 0 {
        hexv_init();
    }
    let len = in_len;
    if len > IN_CAP {
        exit(5);
    }
    let p = ip;
    if p > len {
        st_zero32(dst);
        return 0;
    }
    if p < len && (inb[p] == '-' || inb[p] == 'n') {
        let c = 0;
        while c < 8 && p < len && inb[p] != ' ' && inb[p] != '\n' fuel 8 {
            p = p + 1;
            c = c + 1;
        }
        if c == 8 && p < len && inb[p] != ' ' && inb[p] != '\n' {
            exit(5);
        }
        ip = p;
        st_cp32(dst, bufaddr(st_keb));
        return 0;
    }
    if p + 1 < len && inb[p] == '0' && inb[p + 1] == 'x' {
        p = p + 2;
    }
    let s = p;
    let n = 0;
    while n < 128 && p < len && inb[p] != ' ' && inb[p] != '\n' && inb[p] != '\r' fuel 128 {
        p = p + 1;
        n = n + 1;
    }
    ip = p;
    if n > 64 {
        exit(5);
    }
    st_zero32(dst);
    let k = 0;
    let q = p;
    while k < n fuel 64 {
        if q == 0 || q > len {
            exit(5);
        }
        q = q - 1;
        let v = hexv_t[inb[q]];
        if v > 15 {
            exit(5);
        }
        let o = 31 - k / 2;
        if k % 2 == 0 {
            store8(dst + o, v);
        } else {
            store8(dst + o, load8(dst + o) | (v << 4));
        }
        k = k + 1;
    }
    return 0;
}

// The account record of a 20-byte address, 0 when none was loaded.
@span(addr20, 20) fn cv_acct(addr20: u64) -> u64 {
    st_akey(addr20);
    if st_atab == 0 {
        exit(81);
    }
    let h = st_probe_a(st_atab, st_acap, bufaddr(st_tb));
    return st_aent(h);
}

// Preimage range k (0 or 1).
@span(return, CVP_RES) fn cvp_reg(k: u64) -> u64 {
    if k == 0 {
        if cvp_ra == 0 {
            exit(8);
        }
        return cvp_ra;
    }
    if cvp_rb == 0 {
        exit(8);
    }
    return cvp_rb;
}

fn cvp_init() -> u64 {
    if cvp_ra != 0 {
        return 0;
    }
    let want = cvp_want;
    if want == 0 {
        want = 1048576;
    }
    if want > CVP_MAXC / 2 {
        exit(8);
    }
    cvp_cap = st_pow2(2 * want);
    // two ranges of CVP_RES bytes, no swap reserved (pages exist once
    // written)
    cvp_ra = nd_mmap_shared(CVP_RES);
    cvp_rb = nd_mmap_shared(CVP_RES);
    cvp_cur = 0;
    cvp_used[0] = cvp_cap;
    return 0;
}

// Entry i of a table of cap entries in range r.
@span(r, CVP_RES, return, 64) fn cvp_ent(r: u64, cap: u64, i: u64) -> u64 {
    if cap > CVP_MAXC || i >= cap {
        exit(8);
    }
    return mem_sl(r, CVP_RES, 64 * i, 64);
}

@total @span(e, 64) fn cvp_empty(e: u64) -> u64 {
    return load64(e) == 0 && load64(e + 8) == 0 && load64(e + 16) == 0 && load64(e + 24) == 0;
}

// Twice the slots, every entry moved over into the other range (the table
// is kept under 3/4 full), after clearing what an earlier table left there.
fn cvp_grow() -> u64 {
    let oc = cvp_cap;
    if oc > CVP_MAXC / 2 {
        exit(8);
    }
    let ok = cvp_cur & 1;
    let nk = 1 - ok;
    let old = cvp_reg(ok);
    let nt = cvp_reg(nk);
    let nc = 2 * oc;
    let u = cvp_used[nk];
    if u > CVP_MAXC {
        exit(8);
    }
    let z = 0;
    while z < u fuel CVP_MAXC {
        let e = cvp_ent(nt, u, z);
        store64(e, 0);
        store64(e + 8, 0);
        store64(e + 16, 0);
        store64(e + 24, 0);
        z = z + 1;
    }
    cvp_used[nk] = nc;
    let i = 0;
    while i < oc fuel CVP_MAXC {
        let e = cvp_ent(old, oc, i);
        if cvp_empty(e) == 0 {
            let d = cvp_find(nt, nc, e);
            rlp_copy(d, e, 64);
        }
        i = i + 1;
    }
    cvp_cap = nc;
    cvp_cur = nk;
    return 0;
}

// The entry of hash h32 in the table of cap entries in range r: its slot
// (an empty one when absent).
@span(r, CVP_RES, h32, 32, return, 64) fn cvp_find(r: u64, cap: u64, h32: u64) -> u64 {
    if cap == 0 || cap > CVP_MAXC {
        exit(8);
    }
    let m = cap - 1;
    let i = load64(h32) & m;
    let n = 0;
    while n < cap fuel CVP_MAXC {
        let e = cvp_ent(r, cap, i);
        if cvp_empty(e) == 1 {
            return e;
        }
        if st_eq(e, h32, 32) == 1 {
            return e;
        }
        i = (i + 1) & m;
        n = n + 1;
    }
    exit(8);
    return cvp_ent(r, cap, 0);
}

// Entry e (empty) given hash h32 and preimage pre.
@span(e, 64, h32, 32, pre, n) @pre(n <= 32) fn cvp_fill(e: u64, h32: u64, pre: u64, n: u64) -> u64 {
    st_cp32(e, h32);
    rlp_copy(mem_sl(e, 64, 32, n), pre, n);
    return 0;
}

@span(h32, 32, pre, n) @pre(n <= 32) fn cvp_put(h32: u64, pre: u64, n: u64) -> u64 {
    let e = cvp_find(cvp_reg(cvp_cur), cvp_cap, h32);
    if cvp_empty(e) == 0 {
        return 0;
    }
    let k = cvp_n;
    if k >= CVP_MAXC {
        exit(8);
    }
    if 4 * (k + 1) > 3 * cvp_cap {
        cvp_grow();
        cvp_fill(cvp_find(cvp_reg(cvp_cur), cvp_cap, h32), h32, pre, n);
    } else {
        cvp_fill(e, h32, pre, n);
    }
    cvp_n = k + 1;
    return 0;
}

// Prints "no_preimage 0x<h32>" and exits 14.
@span(h32, 32) fn cv_nopre(h32: u64) -> ! {
    flush();
    cv_word(13);
    sn_root(h32);
    put('\n');
    flush();
    exit(14);
    return 0;
}

// The preimage of h32 (address: its first 20 bytes); exits 14 when none.
@span(h32, 32, return, 32) fn cvp_get(h32: u64) -> u64 {
    if cvp_ra == 0 {
        cv_nopre(h32);
    }
    let e = cvp_find(cvp_reg(cvp_cur), cvp_cap, h32);
    if cvp_empty(e) == 1 {
        cv_nopre(h32);
    }
    return mem_sl(e, 64, 32, 32);
}

// The path token of the current line into cv_path (NUL-terminated): its
// length, at most 4000.
fn cv_get_path() -> u64 {
    skip_sp();
    let len = in_len;
    if len > IN_CAP {
        exit(5);
    }
    let p = ip;
    let n = 0;
    while p < len && inb[p] != ' ' && inb[p] != '\n' && inb[p] != '\r' && n < 4000 fuel 4096 {
        cv_path[n] = inb[p];
        p = p + 1;
        n = n + 1;
    }
    ip = p;
    cv_path[n] = 0;
    return n;
}

// ".off" after the n bytes of cv_path (a path cv_get_path read).
fn cv_path_off(n: u64) -> u64 {
    if n > 4000 {
        exit(13);
    }
    cv_path[n] = '.';
    cv_path[n + 1] = 'o';
    cv_path[n + 2] = 'f';
    cv_path[n + 3] = 'f';
    cv_path[n + 4] = 0;
    return 0;
}

// cv_path opened read-only: its descriptor (its size in cv_fsz); exits 13
// when it cannot be opened.
fn cv_open() -> u64 {
    let fd = syscall6(2, bufaddr(cv_path), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        exit(13);
    }
    syscall6(5, fd, bufaddr(cv_stat), 0, 0, 0, 0);
    cv_fsz = load64(bufaddr(cv_stat) + 48);
    return fd;
}

// The size bytes of fd into b, then fd closed; exits 13 when they cannot
// all be read.
@span(b, size) fn cv_fill(fd: u64, b: u64, size: u64) -> u64 {
    let got = 0;
    let it = 0;
    while got < size && it < CV_FMAX fuel CV_FMAX {
        it = it + 1;
        let r = syscall6(0, fd, b + got, size - got, 0, 0, 0);
        if slt(r, 0) == 1 {
            if r != wsub(0, 4) {
                break;
            }
        } else if r == 0 || r > size - got {
            break;
        } else {
            got = got + r;
        }
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if got != size {
        exit(13);
    }
    return 0;
}

// Offset i of a .off file (ob, osz bytes: a width byte w, then
// little-endian offsets of that width).
@span(ob, osz) fn cv_off(ob: u64, osz: u64, w: u64, i: u64) -> u64 {
    if w > 8 || osz > CV_FMAX || i >= osz {
        exit(13);
    }
    let p = mem_sl(ob, osz, 1 + w * i, w);
    let v = 0;
    let k = 0;
    while k < w fuel 8 {
        v = v | (load8(p + k) << (8 * k));
        k = k + 1;
    }
    return v;
}

// X (slot 0) / Z (slot 1): every row's address or slot into the table.
@span(hk, 32) fn cv_changesets(slot: u64, hk: u64) -> u64 {
    cvp_init();
    let n = cv_get_path();
    let fd = cv_open();
    let dsz = cv_fsz;
    if dsz > CV_FMAX {
        exit(13);
    }
    let fl = dsz + 8;
    let fm = nd_mmap(fl);
    let fb = mem_sl(fm, fl, 0, dsz);
    cv_fill(fd, fb, dsz);
    cv_path_off(n);
    let fo = cv_open();
    let osz = cv_fsz;
    if osz > CV_FMAX {
        exit(13);
    }
    let ol = osz + 8;
    let om = nd_mmap(ol);
    let ob = mem_sl(om, ol, 0, osz);
    cv_fill(fo, ob, osz);
    let w = 8;
    if osz > 0 {
        w = load8(ob);
    }
    if w == 0 || w > 8 || (osz > 0 && (osz - 1) % w != 0) {
        exit(13);
    }
    let no = 0;
    if osz > 0 {
        no = (osz - 1) / w;
    }
    let need = 20;
    if slot == 1 {
        need = 52;
    }
    let i = 0;
    let last = 0;
    while i + 1 < no && i < CV_FMAX fuel CV_FMAX {
        let a = cv_off(ob, osz, w, i);
        let b = cv_off(ob, osz, w, i + 1);
        if a > b || b - a < need || b > dsz || a > CV_FMAX {
            exit(13);
        }
        if slot == 0 {
            let p = mem_sl(fb, dsz, a, 20);
            st_keccak256(p, 20, hk);
            cvp_put(hk, p, 20);
        } else {
            let p = mem_sl(fb, dsz, a + 20, 32);
            if last == 0 || st_eq(mem_sl(fb, dsz, wadd(last, 20), 32), p, 32) == 0 {
                // a slot written in many blocks in a row is hashed once
                st_keccak256(p, 32, hk);
                cvp_put(hk, p, 32);
            }
        }
        last = a;
        i = i + 1;
    }
    cv_nrows = wadd(cv_nrows, i);
    cv_nfiles = wadd(cv_nfiles, 1);
    sf_unmap(fm, fl);
    sf_unmap(om, ol);
    return 0;
}

@span(slot32, 32, hslot32, 32, val32, 32) fn cv_slot(a: u64, slot32: u64, hslot32: u64, val32: u64) -> u64 {
    if a == 0 {
        exit(7);
    }
    if st_is_zero32(val32) == 0 {
        if st_load_slot(a, slot32, hslot32, val32) == 0 {
            exit(8);
        }
        cv_ns = wadd(cv_ns, 1);
    }
    return 0;
}

@span(addr20, 20, hk, 32, bal, 32, ch, 32) fn cv_account(addr20: u64, hk: u64, nonce: u64, bal: u64, ch: u64) -> u64 {
    let e = st_load_acct(addr20, hk, nonce, bal, ch);
    if e == 0 {
        exit(8);
    }
    cv_na = wadd(cv_na, 1);
    return e;
}

// The n code bytes at src stored under their keccak (into h32); exits 8
// when the code slab is full.
@span(src, n, h32, 32) @pre(n <= 16777216) fn cv_code(src: u64, n: u64, h32: u64) -> u64 {
    st_keccak256(src, n, h32);
    let d = st_load_code(h32, n);
    if d == 0 {
        exit(8);
    }
    rlp_copy(st_cbuf(d, n), src, n);
    return 0;
}


// --- T: tempo's MDBX read directly (no "db list", no text lines) ---
// T <mdbx.dat> [workers] maps tempo's database file read-only and walks
// its HashedAccounts, HashedStorages and Bytecodes b-trees (libmdbx's
// on-disk format: 20-byte page headers, 8-byte nodes, DUPSORT values in
// sub-pages or nested trees, large values on overflow pages; reth's
// Compact encodings). Every hashed key goes into a table first; X / Z
// lines after T only record their files, and at W workers hash the
// changeset rows (a row range each) and write the preimage of each key
// the table holds (a shared mapping: two rows of one key write the same
// bytes). Then accounts, slots and codes load in table order, as the
// H / s / K lines of the same tables would (state-lines.sh), so the
// snapshot is byte for byte the same (tests/node/snapconv). One T line per
// run. Prints
//   mdbx accounts=<n> slots=<n> codes=<n> keys=<n> us=<us>   (after T)
//   preimages files=<n> rows=<n> found=<n> us=<us>           (at W)
// Exit 15: the file is not as described (an unknown page or node, a
// value that does not decode, a read past the mapped files).
//
// The database and the changeset files map one after another (each at a
// page boundary) into one reserved read-only range, tm_reg: the walk
// reads them by offset into it, every read checked against the range.

var tm_w: [u8; 112] = "mdbx accounts slots codes keys us preimages files rows found HashedAccounts HashedStorages Bytecodes ";
const TM_MAXF = 4096;
const TM_MAXW = 64;
const TM_B = 256;
const TM_REG = 4398046511104;   // 4 TiB of address space for the files
const TM_DEP = 65;              // b-tree levels walked (exit 15 past them)
var tm_on: u64;
var tm_reg: u64;           // the reserved range
var tm_top: u64;           // its next free offset
var tm_lsz: u64;           // the size of the file tm_mapf mapped last
var tm_db: u64;            // the database's offset in it
var tm_np: u64;            // its pages
var tm_ps: u64;            // page size
var tm_tr: [u8; 256];      // the trees (accounts, storages, codes): 64 bytes each
var tm_nw: u64;
var tm_mode: u64;
var tm_cur: u64;           // the current account (mode 4)
var tm_hk: [u8; 256];      // scratch
var tm_code: u64;          // 16 MiB
var tm_vn: u64;            // the size of the value tm_val found
var tm_na: u64;
var tm_ns: u64;
var tm_ncc: u64;           // accounts with a config commitment (account-ext)
var tk_tab: u64;           // hashed keys: 64-byte entries, hash 32 | preimage 32
var tk_fl: u64;            // per entry: 0 empty, 1 a key, 2 its preimage written
var tk_cap: u64;
var tk_once: u64;
var tk_n: u64;
var tm_nf: u64;            // the changeset files
var tm_fb: [u64; 4096];    // its offset in tm_reg
var tm_fo: [u64; 4096];    // its .off file's
var tm_fw: [u64; 4096];    // offset width
var tm_fr: [u64; 4096];    // rows
var tm_fs: [u64; 4096];    // 0 accounts, 1 storages
var tm_pid: [u64; 64];

@total fn tm_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 112 fuel 112 {
        if tm_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 112 && tm_w[i] != ' ' fuel 112 {
        put(tm_w[i]);
        i = i + 1;
    }
    return 0;
}

fn tm_kv(k: u64, v: u64) -> u64 {
    put(' ');
    tm_word(k);
    put('=');
    put_num(v);
    return 0;
}

// The k bytes at offset o of tm_reg; exits 15 past it.
@span(return, k) fn tm_at(o: u64, k: u64) -> u64 {
    if tm_reg == 0 || o > TM_REG || k > TM_REG - o {
        exit(15);
    }
    return mem_sl(tm_reg, TM_REG, o, k);
}

fn tm_u8(o: u64) -> u64 {
    return load8(tm_at(o, 1));
}

fn tm_u16(o: u64) -> u64 {
    let p = tm_at(o, 2);
    return (load8(p) | (load8(p + 1) << 8)) & 65535;
}

fn tm_u32(o: u64) -> u64 {
    let p = tm_at(o, 4);
    return (load8(p) | (load8(p + 1) << 8) | (load8(p + 2) << 16) | (load8(p + 3) << 24)) & 4294967295;
}

fn tm_le64(o: u64) -> u64 {
    let p = tm_at(o, 8);
    let v = 0;
    let i = 8;
    while i > 0 fuel 8 {
        i = i - 1;
        v = (v << 8) | load8(p + i);
    }
    return v;
}

fn tm_be(o: u64, n: u64) -> u64 {
    if n > 8 {
        exit(15);
    }
    let p = tm_at(o, n);
    let v = 0;
    let i = 0;
    while i < n fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// Little-endian n bytes at o of tm_tr.
fn tm_trv(o: u64, n: u64) -> u64 {
    if n > 8 || o > 248 {
        exit(15);
    }
    let v = 0;
    let i = n;
    while i > 0 fuel 8 {
        i = i - 1;
        v = (v << 8) | tm_tr[o + i];
    }
    return v;
}

// Page pg of the database: its offset.
fn tm_page(pg: u64) -> u64 {
    let ps = tm_ps;
    if pg >= tm_np || ps > 65536 || pg > TM_REG || tm_db > TM_REG {
        exit(15);
    }
    return wadd(tm_db, wmul(ps, pg));
}

// cv_path mapped read-only at tm_reg's next page boundary: its offset (its
// size in tm_lsz); exits 13 when it cannot be read or does not fit.
fn tm_mapf() -> u64 {
    if tm_reg == 0 {
        // the range: shared, no swap reserved; the files map over it
        // read-only (MAP_PRIVATE | MAP_FIXED)
        tm_reg = nd_mmap_shared(TM_REG);
    }
    let fd = cv_open();
    let size = cv_fsz;
    let o = tm_top;
    if o > TM_REG || size > TM_REG - o {
        exit(13);
    }
    if size > 0 {
        let m = tm_map_at(tm_at(o, size), size, fd);
        if m >= 140737488355328 {
            exit(13);
        }
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    tm_top = (o + size + 4095) & 18446744073709547520;
    tm_lsz = size;
    return o;
}

// mmap(2) MAP_PRIVATE | MAP_FIXED, read-only, of the first len bytes of fd
// over the len bytes at a: a, or a negative errno.
@total @span(a, len) fn tm_map_at(a: u64, len: u64, fd: u64) -> u64 {
    return syscall6(9, a, len, 1, 18, fd, 0);
}

// The key table: cap entries for n keys and more, once.
@once fn tk_alloc(n: u64) -> u64 {
    if tk_once == 1 {
        return 0;
    }
    tk_once = 1;
    if n > ST_CAP_MAX / 4 {
        exit(15);
    }
    tk_cap = st_pow2(n) & ST_CAP_MASK;
    tk_tab = nd_mmap_shared(64 * tk_cap);
    tk_fl = nd_mmap_shared(tk_cap);
    return 0;
}

fn tk_flag(i: u64) -> u64 {
    if tk_fl == 0 || i >= tk_cap {
        exit(15);
    }
    return load8(tk_fl + i);
}

fn tk_setf(i: u64, v: u64) -> u64 {
    if tk_fl == 0 || i >= tk_cap {
        exit(15);
    }
    store8(tk_fl + i, v);
    return 0;
}

// Entry i of the key table.
@span(return, 64) fn tk_ent(i: u64) -> u64 {
    if tk_tab == 0 || i >= tk_cap {
        exit(15);
    }
    return tk_tab + 64 * i;
}

// The key table's entry of hash h32 (an empty one when absent).
@span(h32, 32) fn tk_find(h32: u64) -> u64 {
    let cap = tk_cap;
    if cap == 0 || cap > ST_CAP_MAX {
        exit(15);
    }
    let m = cap - 1;
    let i = load64(h32) & m;
    let n = 0;
    while n < cap fuel ST_CAP_MAX {
        if tk_flag(i) == 0 {
            return i;
        }
        if st_eq(tk_ent(i), h32, 32) == 1 {
            return i;
        }
        i = (i + 1) & m;
        n = n + 1;
    }
    exit(15);
    return 0;
}

@span(h32, 32) fn tk_add(h32: u64) -> u64 {
    let i = tk_find(h32);
    if tk_flag(i) == 0 {
        let n = tk_n;
        if n >= ST_CAP_MAX || 4 * (n + 1) > 3 * tk_cap {
            exit(15);
        }
        st_cp32(tk_ent(i), h32);
        tk_setf(i, 1);
        tk_n = n + 1;
    }
    return 0;
}

// The preimage of h32; exits 14 when none (as cvp_get).
@span(h32, 32, return, 32) fn tk_get(h32: u64) -> u64 {
    let i = tk_find(h32);
    if tk_flag(i) != 2 {
        flush();
        cv_word(13);
        sn_root(h32);
        put('\n');
        flush();
        exit(14);
    }
    return mem_sl(tk_ent(i), 64, 32, 32);
}

// tm_code's 16 MiB.
@span(return, 16777216) fn tm_codeb() -> u64 {
    if tm_code == 0 {
        exit(15);
    }
    return tm_code;
}

// A leaf node's value: its offset (its size in tm_vn); a large value
// lives on overflow pages.
fn tm_val(nd: u64) -> u64 {
    if nd > TM_REG {
        exit(15);
    }
    let ks = tm_u16(nd + 6);
    let d = nd + 8 + ks;
    let vn = tm_u32(nd);
    tm_vn = vn;
    if (tm_u8(nd + 4) & 1) == 1 {
        let pg = tm_u32(d);
        let p = tm_page(pg);
        if p > TM_REG || pg >= tm_np || (tm_u16(p + 10) & 4) == 0 || wmul(tm_ps, tm_np - pg) < vn + 20 {
            exit(15);
        }
        return p + 20;
    }
    return d;
}

// One value of tm_mode's table (key at offset k, 32 bytes; value at v, n
// bytes).
fn tm_item(k: u64, v: u64, n: u64) -> u64 {
    let pb = bufaddr(tm_hk) + 64;
    let pc = bufaddr(tm_hk) + 128;
    if k > TM_REG || v > TM_REG {
        exit(15);
    }
    let kp = tm_at(k, 32);
    if tm_mode == 1 {
        tk_add(kp);
        tm_na = wadd(tm_na, 1);
    } else if tm_mode == 3 {
        // reth's Account: 2 flag bytes (nonce length 4 bits, balance
        // length 6, code hash present 1), nonce, balance, code hash
        if n < 2 {
            exit(15);
        }
        let f = tm_u16(v);
        let nl = f & 15;
        let bl = (f >> 4) & 63;
        let hc = (f >> 10) & 1;
        // then, with reth's account-ext (T14+), u16 (big-endian) 33 and the
        // extension: TIP-1108's config commitment, tag 0x00 and its hash
        let base = 2 + nl + bl + 32 * hc;
        if nl > 8 || bl > 32 || (base != n && base + 35 != n) {
            exit(15);
        }
        let nonce = tm_be(v + 2, nl);
        st_zero32(pb);
        rlp_copy(pb + 32 - bl, tm_at(v + 2 + nl, bl), bl);
        if hc == 1 {
            st_cp32(pc, tm_at(v + 2 + nl + bl, 32));
        } else {
            st_cp32(pc, bufaddr(st_keb));
        }
        let e = cv_account(tk_get(kp), kp, nonce, pb, pc);
        if base != n {
            if tm_be(v + base, 2) != 33 || tm_u8(v + base + 2) != 0 {
                exit(15);
            }
            st_load_cc(e, tm_at(v + base + 3, 32));
            tm_ncc = wadd(tm_ncc, 1);
        }
    } else if tm_mode == 5 {
        // reth's Bytecode: u32 length, bytes, kind (2: analyzed, then
        // the original length; 4: EIP-7702)
        if n < 5 || n > TM_REG {
            exit(15);
        }
        let l = tm_be(v, 4);
        if l > n || n - l < 5 {
            exit(15);
        }
        let id = tm_u8(v + 4 + l);
        let cl = l;
        if id == 2 {
            if n - l < 13 {
                exit(15);
            }
            cl = tm_be(v + 5 + l, 8);
            if cl > l {
                exit(15);
            }
        } else if id != 4 {
            exit(15);
        }
        if cl > 16777216 {
            exit(8);
        }
        let cn = cl;
        let cb = tm_codeb();
        rlp_copy(cb, tm_at(v + 4, cn), cn);
        cv_code(cb, cn, pc);
    }
    return 0;
}

// One storage entry (a DUPSORT value at offset v: hashed slot 32 |
// compact value).
fn tm_dup(v: u64, n: u64) -> u64 {
    if n < 32 || n > 64 || v > TM_REG {
        exit(15);
    }
    let vp = tm_at(v, 32);
    if tm_mode == 2 {
        tk_add(vp);
        tm_ns = wadd(tm_ns, 1);
    } else {
        let pc = bufaddr(tm_hk) + 128;
        st_zero32(pc);
        let vl = n - 32;
        let dv = mem_sl(bufaddr(tm_hk), 256, 192 - n, vl);
        let sv = tm_at(v + 32, vl);
        rlp_copy(dv, sv, vl);
        cv_slot(tm_cur, tk_get(vp), vp, pc);
    }
    return 0;
}

// The main tree's node of a table (name at offset k, ks bytes; d its tree
// record).
fn tm_name(k: u64, ks: u64, d: u64) -> u64 {
    let t = 0;
    while t < 3 fuel 3 {
        let i = 0;
        let w = t + 10;
        while w > 0 && i < 112 fuel 112 {
            if tm_w[i] == ' ' {
                w = w - 1;
            }
            i = i + 1;
        }
        let j = 0;
        while j < ks && j < 64 fuel 64 {
            let x = i + j;
            if x >= 112 {
                break;
            }
            if tm_w[x] != tm_u8(wadd(k, j)) {
                break;
            }
            j = j + 1;
        }
        let x = i + j;
        if j == ks && x < 112 && tm_w[x] == ' ' {
            rlp_copy(bufaddr(tm_tr) + 64 * t, tm_at(d, 48), 48);
            store64(bufaddr(tm_tr) + 64 * t + 56, 1);
        }
        t = t + 1;
    }
    return 0;
}

// Every value under the page at offset p, in key order; dup: p is a
// duplicates tree or sub-page (its keys are the values). dep: the levels
// left (exit 15 below them).
@rec(TM_DEP) fn tm_walk(dep: u64, p: u64, dup: u64) -> u64 {
    if dep == 0 || p > TM_REG {
        exit(15);
    }
    let fl = tm_u16(p + 10) & 0x67;
    let nk = tm_u16(p + 12) >> 1;
    let i = 0;
    if (fl & 0x20) != 0 {
        // DUPFIX: fixed-size values packed after the header
        let ks = tm_u16(p + 8);
        if dup == 0 {
            exit(15);
        }
        while i < nk fuel 32768 {
            tm_dup(p + 20 + ks * i, ks);
            i = i + 1;
        }
        return 0;
    }
    while i < nk fuel 32768 {
        let nd = p + 20 + tm_u16(p + 20 + 2 * i);
        if (fl & 1) != 0 {
            tm_walk(dep - 1, tm_page(tm_u32(nd)), dup);
        } else if (fl & 2) == 0 {
            exit(15);
        } else if dup == 1 {
            tm_dup(nd + 8, tm_u16(nd + 6));
        } else {
            let nf = tm_u8(nd + 4);
            let ks = tm_u16(nd + 6);
            let k = nd + 8;
            let d = nd + 8 + ks;
            if tm_mode == 0 {
                if (nf & 2) == 2 && tm_u32(nd) == 48 {
                    tm_name(k, ks, d);
                }
            } else if ks != 32 {
                exit(15);
            } else if tm_mode == 2 || tm_mode == 4 {
                let c0 = cv_ns;
                if tm_mode == 4 {
                    tm_cur = cv_acct(tk_get(tm_at(k, 32)));
                }
                if (nf & 6) == 6 {
                    let r = tm_u32(d + 8);
                    if r != 4294967295 {
                        tm_walk(dep - 1, tm_page(r), 1);
                    }
                } else if (nf & 4) == 4 {
                    tm_walk(dep - 1, d, 1);
                } else {
                    let v = tm_val(nd);
                    tm_dup(v, tm_vn);
                }
                // its slots, for st_compact_par's tasks
                if tm_mode == 4 && tm_nw > 1 && cv_ns > c0 {
                    st_load_count(tm_cur, cv_ns - c0);
                }
            } else {
                let v = tm_val(nd);
                tm_item(k, v, tm_vn);
            }
        }
        i = i + 1;
    }
    return 0;
}

fn tm_tree(t: u64, dup: u64) -> u64 {
    if t > 2 {
        exit(15);
    }
    let r = tm_trv(64 * t + 8, 4);
    if r != 4294967295 {
        tm_walk(TM_DEP, tm_page(r), dup);
    }
    return 0;
}

// T <path> [workers]
fn tm_open() -> u64 {
    if tm_on != 0 {
        exit(15);
    }
    let t0 = fol_now_us();
    cv_get_path();
    let nw = get_dec();
    if nw > TM_MAXW {
        nw = TM_MAXW;
    }
    tm_nw = nw;
    let o = tm_mapf();
    let size = tm_lsz;
    tm_db = o;
    if size < 3 * 4096 {
        exit(15);
    }
    // the page size is the free tree's dupfix_size in the first meta
    let ps = tm_u32(o + 64);
    if ps < 256 || ps > 65536 || (ps & (ps - 1)) != 0 {
        exit(15);
    }
    tm_ps = ps;
    tm_np = size / ps;
    // the newest of the three meta pages whose two txnids agree
    let best = 3;
    let bt = 0;
    let m = 0;
    while m < 3 fuel 3 {
        let p = o + ps * m;
        let a = tm_le64(p + 28);
        if (tm_u16(p + 10) & 8) == 8 && a == tm_le64(p + 196) && (best == 3 || a > bt) {
            best = m;
            bt = a;
        }
        m = m + 1;
    }
    if best == 3 {
        exit(15);
    }
    tm_code = rt_mmap(16777216);
    // the main tree (its record at 108 in the meta) names the tables
    tm_mode = 0;
    let r = tm_u32(o + ps * best + 116);
    if r != 4294967295 {
        tm_walk(TM_DEP, tm_page(r), 0);
    }
    if tm_trv(56, 8) == 0 || tm_trv(120, 8) == 0 || tm_trv(184, 8) == 0 {
        exit(15);
    }
    let na = tm_trv(32, 8);
    let ns = tm_trv(96, 8);
    if na > ST_CAP_MAX / 16 || ns > ST_CAP_MAX / 16 {
        exit(15);
    }
    tk_alloc(2 * (na + ns + 1));
    tm_mode = 1;
    tm_tree(0, 0);
    tm_mode = 2;
    tm_tree(1, 0);
    tm_on = 1;
    tm_word(0);
    tm_kv(1, tm_na);
    tm_kv(2, tm_ns);
    tm_kv(3, tm_trv(160, 8));
    tm_kv(4, tk_n);
    tm_kv(5, wsub(fol_now_us(), t0));
    put('\n');
    flush();
    return 0;
}

// Offset i of the .off file at offset ob of tm_reg (width w).
fn tm_off(ob: u64, w: u64, i: u64) -> u64 {
    if w > 8 || ob > TM_REG || i > TM_REG {
        exit(13);
    }
    let p = tm_at(ob + 1 + w * i, w);
    let v = 0;
    let k = 0;
    while k < w fuel 8 {
        v = v | (load8(p + k) << (8 * k));
        k = k + 1;
    }
    return v;
}

// X / Z after T: the file and its offsets mapped and checked, for tm_load.
fn tm_file(slot: u64) -> u64 {
    let f = tm_nf;
    if f >= TM_MAXF || slot > 1 {
        exit(13);
    }
    let n = cv_get_path();
    let b = tm_mapf();
    let dsz = tm_lsz;
    cv_path_off(n);
    let ob = tm_mapf();
    let osz = tm_lsz;
    let w = 8;
    if osz > 0 {
        w = tm_u8(ob);
    }
    if w == 0 || w > 8 || (osz > 0 && (osz - 1) % w != 0) {
        exit(13);
    }
    let no = 0;
    if osz > 0 {
        no = (osz - 1) / w;
    }
    let need = 20 + 32 * slot;
    let i = 0;
    while i + 1 < no && i < TM_REG fuel TM_REG {
        let a = tm_off(ob, w, i);
        let e = tm_off(ob, w, i + 1);
        if a > e || e - a < need || e > dsz {
            exit(13);
        }
        i = i + 1;
    }
    tm_fb[f] = b;
    tm_fo[f] = ob;
    tm_fw[f] = w;
    tm_fr[f] = i;
    tm_fs[f] = slot;
    tm_nf = f + 1;
    cv_nrows = wadd(cv_nrows, i);
    cv_nfiles = wadd(cv_nfiles, 1);
    return 0;
}

// Rows lo .. hi of all the files (counted across them, in order): hashed
// in batches, each held key's preimage written.
fn tm_rows(lo: u64, hi: u64) -> u64 {
    let blk = rt_mmap(64 * TM_B);
    let src = blk;
    let len = blk + 8 * TM_B;
    let dst = blk + 16 * TM_B;
    let ofs = blk + 24 * TM_B;
    let hs = blk + 32 * TM_B;
    let base = 0;
    let f = 0;
    let it = 0;
    while f < tm_nf && f < TM_MAXF fuel TM_MAXF {
        let r0 = tm_fr[f];
        let i = lo;
        if i < base {
            i = base;
        }
        let e = hi;
        if e > wadd(base, r0) {
            e = wadd(base, r0);
        }
        let fo = tm_fo[f];
        let w = tm_fw[f];
        let s = tm_fs[f];
        if s > 1 {
            exit(13);
        }
        let fb = wadd(tm_fb[f], 20 * s);
        let n = 20 + 12 * s;
        let have = 0;
        let last = 0;
        let ot = 0;
        while i < e && ot < TM_REG fuel TM_REG {
            ot = ot + 1;
            let m = 0;
            while m < TM_B && i < e && it < TM_REG fuel TM_REG {
                it = it + 1;
                let o = wadd(fb, tm_off(fo, w, wsub(i, base)));
                let p = tm_at(o, n);
                // a slot written in many blocks in a row is hashed once
                if s == 0 || have == 0 || st_eq(tm_at(last, 32), tm_at(o, 32), 32) == 0 {
                    store64(src + 8 * m, p);
                    store64(len + 8 * m, n);
                    store64(dst + 8 * m, hs + 32 * m);
                    store64(ofs + 8 * m, o);
                    m = m + 1;
                }
                have = 1;
                last = o;
                i = i + 1;
            }
            keccak256_many(m, src, len, dst);
            let j = 0;
            while j < m fuel 256 {
                let k = tk_find(hs + 32 * j);
                if tk_flag(k) == 1 {
                    rlp_copy(mem_sl(tk_ent(k), 64, 32, n), tm_at(load64(ofs + 8 * j), n), n);
                    tk_setf(k, 2);
                }
                j = j + 1;
            }
        }
        base = wadd(base, r0);
        f = f + 1;
    }
    return 0;
}

// At W after T: the preimages (tm_nw workers), then every account, slot
// and code into the slabs in table order.
fn tm_load() -> u64 {
    let t0 = fol_now_us();
    flush();
    let rows = cv_nrows;
    let nw = tm_nw;
    if rows > 72057594037927936 || nw > TM_MAXW {
        exit(13);
    }
    if nw < 2 {
        tm_rows(0, rows);
    } else {
        let w = 0;
        while w < nw fuel TM_MAXW {
            let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
            if pid == 0 {
                tm_rows(rows * w / nw, rows * (w + 1) / nw);
                syscall6(231, 0, 0, 0, 0, 0, 0);
            }
            if slt(pid, 0) == 1 {
                exit(13);
            }
            tm_pid[w] = pid;
            w = w + 1;
        }
        let st = bufaddr(tm_hk) + 192;
        w = 0;
        while w < nw fuel TM_MAXW {
            store64(st, 0);
            let k = 0;
            while k < 1048576 && syscall6(61, tm_pid[w], st, 0, 0, 0, 0) == wsub(0, 4) fuel 1048576 {
                k = k + 1;
            }
            if (load64(st) & 65535) != 0 {
                exit(13);
            }
            w = w + 1;
        }
    }
    let found = 0;
    let i = 0;
    let cap = tk_cap;
    if cap > ST_CAP_MAX {
        exit(15);
    }
    while i < cap fuel ST_CAP_MAX {
        if tk_flag(i) == 2 {
            found = wadd(found, 1);
        }
        i = i + 1;
    }
    cv_word(9);
    tm_kv(7, tm_nf);
    tm_kv(8, rows);
    tm_kv(9, found);
    tm_kv(5, wsub(fol_now_us(), t0));
    put('\n');
    flush();
    tm_mode = 3;
    tm_tree(0, 0);
    tm_mode = 4;
    tm_tree(1, 0);
    tm_mode = 5;
    tm_tree(2, 0);
    tm_on = 2;
    return 0;
}

fn main() -> u64 {
    hash_use_jit();
    tempo_schemas();
    let rb = rt_alloc(RAW_CAP);
    raw = rb;
    tmp = rt_alloc(64);
    let pa = rt_alloc(64);
    let pb = rt_alloc(64);
    let pc = rt_alloc(64);
    let hk = rt_alloc(64);
    let h2 = rt_alloc(64);
    let code = rt_alloc(16777216);
    nfin_init();
    let chain = 4217;
    nfin_chain = chain;
    let epoch_len = 21600;
    fol_init();
    let inited = 0;
    let have_r = 0;
    let t0 = fol_now_us();
    let nl = 0;
    while nl < 1099511627776 fuel 1099511627776 {
        nl = nl + 1;
        if fol_line() == 0 {
            break;
        }
        let tag = get_tag();
        if tag == 'C' {
            chain = get_dec();
            nfin_chain = chain;
        } else if tag == 'V' {
            // the genesis chainspec's fork lines (node/genesis.sh): dropping
            // them ran the chain id's built-in schedule (ba7b200d's class)
            if imp_v_line() != 0 {
                exit(41);
            }
        } else if tag == 'E' {
            epoch_len = get_dec();
        } else if tag == 'M' {
            let a = get_dec();
            let s = get_dec();
            let c = get_dec();
            st_config(a, s, c, get_dec());
        } else if tag == 'P' {
            cvp_want = get_dec();
        } else if tag == '#' {
            skip_line();
        } else {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                sf_init();
                inited = 1;
            }
            if tag == 'R' {
                let rawlen = get_hex(rb, RAW_CAP);
                if rawlen > RAW_CAP {
                    exit(10);
                }
                pn = 1;
                codec_err = 0;
                let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, rb, rawlen);
                if e != 0 || rd_end != rb + rawlen {
                    exit(10);
                }
                imp_seal(0);
                imp_advance(0);
                have_r = 1;
            } else if tag == 'A' {
                get_hex(pa, 64);
                let nonce = get_dec();
                cv_hex32(pb);
                cv_hex32(pc);
                st_keccak256(pa, 20, hk);
                cv_account(pa, hk, nonce, pb, pc);
            } else if tag == 'S' {
                get_hex(pa, 64);
                cv_hex32(pb);
                cv_hex32(pc);
                st_keccak256(pb, 32, hk);
                cv_slot(cv_acct(pa), pb, hk, pc);
            } else if tag == 'a' {
                get_hex(pa, 64);
                cv_hex32(pb);
                let nonce = get_dec();
                let cl = get_hex(code, 16777216);
                if cl > 16777216 {
                    exit(5);
                }
                if cl > 0 {
                    cv_code(code, cl, pc);
                } else {
                    st_keccak256(code, cl, pc);
                }
                st_keccak256(pa, 20, hk);
                cv_account(pa, hk, nonce, pb, pc);
            } else if tag == 'T' {
                tm_open();
            } else if tag == 'X' {
                if tm_on == 1 {
                    tm_file(0);
                } else {
                    cv_changesets(0, hk);
                }
            } else if tag == 'Z' {
                if tm_on == 1 {
                    tm_file(1);
                } else {
                    cv_changesets(1, hk);
                }
            } else if tag == 'H' {
                if cv_said == 0 {
                    cv_said = 1;
                    cv_word(9);
                    cv_kv(10, cv_nfiles);
                    cv_kv(11, cv_nrows);
                    cv_kv(12, cvp_n);
                    put('\n');
                    flush();
                }
                cv_hex32(hk);
                let nonce = get_dec();
                cv_hex32(pb);
                cv_hex32(pc);
                cv_account(cvp_get(hk), hk, nonce, pb, pc);
            } else if tag == 's' {
                cv_hex32(h2);
                cv_hex32(hk);
                cv_hex32(pc);
                let a = cv_acct(cvp_get(h2));
                cv_slot(a, cvp_get(hk), hk, pc);
            } else if tag == 'K' {
                let cl = get_hex(code, 16777216);
                if cl > 16777216 {
                    exit(5);
                }
                cv_code(code, cl, hk);
            } else if tag == 'W' {
                if have_r == 0 {
                    exit(12);
                }
                if tm_on == 1 {
                    tm_load();
                }
                snap_get_path(0);
                sf_gen = 0;
                // workers rebuild the storage tries (no output buffered
                // across their fork)
                flush();
                if tm_nw > 1 {
                    st_par_w = tm_nw;
                }
                st_load_done(imp_p_number);
                st_par_w = 0;
                let root = hk + 32;
                state_root(root);
                let ok = st_eq(root, imp_p_sroot_m(), 32);
                cv_word(0);
                put(' ');
                put_num(imp_p_number);
                cv_kv(1, cv_na);
                cv_kv(2, cv_ns);
                cv_kv(3, st_cn);
                cv_kv(4, wsub(fol_now_us(), t0));
                sn_root(root);
                put(' ');
                cv_word(6);
                put('=');
                if ok == 1 {
                    cv_word(7);
                } else {
                    cv_word(8);
                }
                put('\n');
                flush();
                if ok == 0 {
                    exit(9);
                }
                if snap_write(epoch_len) != 0 {
                    exit(11);
                }
                flush();
            } else {
                exit(4);
            }
        }
    }
    flush();
    return 0;
}
