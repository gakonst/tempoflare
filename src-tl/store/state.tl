// The node's state seam (src-tl/node/iface.tl: state_*) over tl-store, in
// tl0. Prefix st_ (and the iface's state_* names). Build after
// store/keccak.tl, store/rlp.tl, store/mpt.tl, store/mpt_mem.tl,
// store/state_root.tl and after a file declaring IfRes.Ok, IfRes.Unavailable,
// IfRes.Invalid, if_nonce, if_code and if_code_len (node/iface.tl minus its
// state_* stubs, or a driver's shim). Memory only: the persisted path
// (store/state_kv.tl) and its stub (drivers/state_kv_stub.tl) were deleted.
//
// Tables, journal, root and semantics: docs/ARCHITECTURE.md, "State
// tables (store/state.tl)".

@deterministic;

// hot fields first: a read touches bytes 0..112
const ST_A_ADDR = 0;      // table key: the address, zero padded to 32
const ST_A_EXISTS = 32;
const ST_A_NONCE = 40;
field ST_A_NONCE: Nonce;
const ST_A_BAL = 48;      // 32
const ST_A_CH = 80;       // 32
const ST_A_CC = 112;      // 32: TIP-1108 config commitment, zero when none
const ST_A_HKEY = 144;    // 32: keccak(address), the account trie key
const ST_A_SNODE = 176;   // storage trie (mpt_mem node, memory mode)
const ST_A_DIRTY = 184;
const ST_A_SLOTS = 192;   // slot record list head
const ST_A_PSEQ = 200;    // persist pass that last listed it (state_kv.tl)
const ST_A_WIPED = 208;   // destroyed this block (journaled)
const ST_A_DSL = 216;     // persist pass: changed slot list head
const ST_A_MPEND = 224;   // 1: on the tries' catch-up list (r3 roots: store/state_r3.tl)
const ST_A_JEP = 232;     // journal epoch of its last journal entry
const ST_A_SROOT = 240;   // 32: committed storage root (persisted mode)
const ST_A_SRNEW = 272;   // 32: storage root as of the last persist pass
const ST_A_SIZE = 304;

// key and value adjacent: a read touches two cache lines
const ST_S_ACCT = 0;      // table key (40 bytes): account record, slot
const ST_S_RAW = 8;       // 32: the slot itself
const ST_S_VAL = 40;      // 32
const ST_S_HSLOT = 72;    // 32: keccak(slot), the storage trie key
const ST_S_DIRTY = 104;
const ST_S_NEXT = 112;
const ST_S_PSEQ = 120;    // persist pass that last listed it (state_kv.tl)
const ST_S_DNEXT = 128;   // persist pass: next on the account's DSL list
const ST_S_MPEND = 136;   // 1: on the tries' catch-up list (r3 roots: store/state_r3.tl)
const ST_S_JEP = 144;     // journal epoch of its last journal entry
const ST_S_SIZE = 152;

const ST_C_SIZE = 48;     // hash 32, addr, len

const ST_J_REC = 128;     // kind, rec, nonce, exists|wiped<<1, 32, 32, commitment 32
// journal and dirty-list entries: 256Ki each in wasm's static memory
const ST_J_CAP = 4194304 - TL_WASM * (4194304 - 262144);
const ST_D_CAP = 4194304 - TL_WASM * (4194304 - 262144);
const ST_CN_CAP = 65536;  // code entries created since the last commit
const ST_FULL = 0;        // record allocators: slab full
// The fixed-size mappings' bytes (span globals: a single constant each)
const ST_J_B = ST_J_REC * ST_J_CAP;
const ST_D_B = 8 * ST_D_CAP;
const ST_CN_B = 524288;       // 8 * ST_CN_CAP
const ST_SCNT_B = 524288;     // 8 * 65536
const ST_Q_B = 1572864;       // 16 * ST_QCAP + 16 * ST_QMAX
const ST_X_B = 33554432 - TL_WASM * (33554432 - 2097152);      // 8 * ST_XCAP
const ST_HB_B = 98304;        // 24 * ST_HB

var st_ready: u64;
var st_canary: u64;
var st_eip161: u64;
// 1: the tables are a cache over a disk store (node/state_disk.tl): a miss
// asks st_back (ST_BK_*) for the record, writes and new code are reported
// to it (node/state_disk3_stub.tl's). 0 in every build that links this
// file: st_back, below, is never called.
var st_fetch: u64;
// Forked readers of a persisted store (node/state_disk.tl): 0 none, 1 the
// store serves them, 3 in the split mempool process forked over it
// (node/spv.tl), which reads it as one.
var st_fork_rd: u64;
enum StBack {
    Acct = 1,            // (addr20, cell): the account's record, created from the store
    Slot,                // (a, e): fill new slot record e from the store
    LoadAll,             // (a, wipe): every stored slot of a into the tables
    Code,                // (ch32, cell): the code entry from the store, or 0
    DirtyA,              // (a): account record a was written
    DirtyS,              // (s): slot record s was written
    NewCode,             // (e): code entry e was created by a write
    Final,               // (block): the state as it stands is final: commit it
    Block,               // (): the store's last committed block
    Warm,                // (out, 0, 0) a reader's entries taken; (0, p, n) the owner keeps them (store/warm.tl)
    Idle,                // (): a commit is over (st_commit_one, node/state_full.tl ovl_commit): disk2 may empty the tables
}
// The table caps (st_acap, st_scap, st_ccap: powers of two at least twice
// their slab's records) stay below ST_CAP_MAX, so the configured record
// counts stay at most ST_CFG_MAX (st_init halts with exit 84 otherwise).
// Each cap is set once, in st_init, before its table is mapped, so the
// table is a span of 8 * cap bytes (docs/ARCHITECTURE.md, Runtime-sized
// span globals).
const ST_CAP_MAX = 1099511627776;   // 2^40
const ST_CAP_MASK = 1099511627775;
const ST_CFG_MAX = 274877906944;    // 2^38
const ST_LIST_MAX = 1099511627776;  // 2^40: an account's slot list is shorter (at most ST_CFG_MAX records)

// The table capacities from the node input's L line or the state dump's
// size (node/state_full.tl prestate_bloat_presize): inputs that size st_init's
// slabs and tables, so tlc mem0's bound names them (tl0c/mem.tl).
@mem_input("accounts") var st_cfg_acc: u64;
@mem_input("slots") var st_cfg_slots: u64;
@mem_input("codes") var st_cfg_codes: u64;
@mem_input("code_bytes") var st_cfg_cbytes: u64;
// The slabs' record capacities and bytes, fixed once by st_init before it
// maps them (the configured counts plus one; SIZE * lim bytes), so each
// slab is a span of its bytes and a record address in it is checked by two
// compares (st_ar, st_sr, st_cr: st_sl); the code bytes' slab is st_cblim
// bytes, the tracking bitmaps st_awl / st_swl words.
var st_alim: u64;
var st_slim: u64;
var st_clim: u64;
var st_abytes: u64;
var st_sbytes: u64;
var st_cebytes: u64;
var st_cblim: u64;
var st_awl: u64;
var st_swl: u64;
var st_atab: u64;
@range(ST_CAP_MAX) var st_acap: u64;
var st_an: u64;
var st_aslab: u64;
var st_stab: u64;
@range(ST_CAP_MAX) var st_scap: u64;
var st_sn: u64;
var st_sslab: u64;
var st_ctab: u64;
@range(ST_CAP_MAX) var st_ccap: u64;
var st_cn: u64;
var st_cslab: u64;
var st_cbytes: u64;   // code byte slab
var st_cbn: u64;      // bytes used
var st_j: u64;
@capacity(ST_J_CAP, fatal) var st_jn: u64;
var st_jmax: u64;             // the longest journal a block reached (stats)
var st_da: u64;       // dirty accounts
@capacity(ST_D_CAP, fatal) var st_dan: u64;
var st_ds: u64;       // dirty slots
@capacity(ST_D_CAP, fatal) var st_dsn: u64;
var st_tmp: u64;      // scratch (st_tb, for the store backends)
var st_kempty: u64;   // keccak("") (st_keb)
var st_tb: [u8; 4096];
var st_keb: [u8; 32];
var st_root: StateRoot;     // cached root (st_rootb, for the store backends)
var st_rootb: [u8; 32];
var st_nibb: [u8; 64];
var st_erb: [u8; 32];    // mpt_eroot, the empty trie's root
var st_atrie: u64;    // account trie root node
var st_root_ok: u64;  // 1: st_rootb is the tables' root; 2: r3's posted root will be (store/state_r3.tl sr3_post: nothing changed since); 0: neither
var st_tgen: u64;     // bumped whenever the tries change (node/state_full.tl sf_tpos)
// 1: state_root's root comes from the r3 engine (store/state_r3.tl
// sr3_root, TL_FULL_R3): the dirty records are streamed to its workers
// instead of inserted and hashed here, and the mpt_mem tries stay at r3's
// base until something reads them (sr3_mm_cur). "The tries" of st_tgen and
// of the dirty marks are then r3's: a record not marked dirty holds the
// value r3 last took. Builds without the engine link store/state_r3_none.tl.
var st_r3: u64;
var st_in_block: u64;
var st_number: BlockNum;
var st_cnew: u64;     // code entries created since the last commit
@capacity(ST_CN_CAP, drop) var st_cnewn: u64;
var st_nwiped: u64;   // bk_state_destroy calls this block
var st_n_full: u64;   // writes refused for a full slab
var st_srt: u64;      // st_compact: an account's slot records
var st_srt2: u64;     // the same grouped by trie key (st_put_slots)
var st_scnt: u64;     // 65536 counts
var st_dsrt: u64;     // st_sync: the dirty records ordered by trie key
// st_track_begin: records written since (bit i of st_trk_a / st_trk_s for
// account / slot record i), and the code entries from st_trk_cn on: what
// a delta snapshot (node/snap.tl) holds
var st_trk: u64;
var st_trk_a: u64;
var st_trk_s: u64;
var st_trk_cn: u64;
var st_jep: u64;      // journal epoch
var st_nojr: u64;     // 1 while a TL_PARX worker replays the committer's log (exec/par_ahead.tl pax_follow): its writes are never undone, so neither journaled nor marked dirty
// last account looked up and its address words
var st_mem_a: u64;
var st_mem_k0: u64;
var st_mem_k1: u64;
var st_mem_k2: u64;

// Slab sizes for st_init (0 keeps the default); call before st_init.
@total fn st_config(accounts: u64, slots: u64, codes: u64, code_bytes: u64) -> u64 {
    st_cfg_acc = accounts;
    st_cfg_slots = slots;
    st_cfg_codes = codes;
    st_cfg_cbytes = code_bytes;
    return 0;
}

@total @pre(n <= ST_CAP_MAX) fn st_pow2(n: u64) -> u64 {
    let c = 16;
    let k = 0;
    while c < n && k < 64 fuel 64 {
        c = 2 * c;
        k = k + 1;
    }
    return c;
}

// --- fixed addresses (memory images) -----------------------------------------
// st_init maps the node pool at ST_FIX and the tables and slabs after it,
// each on a 1 GiB boundary (MAP_FIXED_NOREPLACE), so every pointer they
// hold means the same in every process of the same layout and the clean
// state is its own memory image (st_img_*, node/snap.tl's I and U lines).
// Where the kernel refuses an address, st_fix is 0 and there are no images.
const ST_FIX = 35184372088832;    // 0x200000000000
const ST_FIX_AL = 1073741824;
var st_fix: u64;
var st_fixp: u64;

// The store's memory and process system calls, each the syscall(s) with
// argument and result handling only: anonymous and memfd mappings shared
// with forked rebuild workers, munmap, prctl(PR_SET_PDEATHSIG) and wait4
// (retried on EINTR).
world state_os { spawn: st_mapat, st_shm_over, st_shm_back, st_shmap, st_unmap, st_pdeath, st_wait; }

// n zeroed bytes (MAP_NORESERVE) at address a, else anywhere.
@trusted("mmap(2) of n read-write private anonymous MAP_NORESERVE bytes at a with MAP_FIXED_NOREPLACE (never over an existing mapping; one the kernel placed elsewhere is unmapped), else the mmap builtin, which halts when the mapping fails: maps at least n bytes") @span(return, n) fn st_mapat(a: u64, n: u64) -> u64 {
    let p = syscall6(9, a, n, 3, 0x104022, wsub(0, 1), 0);
    if p == a {
        return p;
    }
    if slt(p, 0) == 0 {
        syscall6(11, p, n, 0, 0, 0, 0);
    }
    return mmap(n);
}

// n zeroed bytes at the next fixed address, else anywhere (st_fix cleared).
@total @span(return, n) fn st_fmap(n: u64) -> u64 {
    if st_fix == 0 {
        return st_mapat(0, n);
    }
    let p = st_mapat(st_fixp, n);
    if p == st_fixp {
        st_fixp = wadd(p, wmul(wadd(n, ST_FIX_AL - 1) / ST_FIX_AL, ST_FIX_AL));
    } else {
        st_fix = 0;
    }
    return p;
}

// The forked rebuilds' shared memory (st_share_slab, st_compact_par).
var st_mfn: [u8; 16];      // a memfd's name
@trusted("memfd_create(2) named by the 16-byte st_mfn, ftruncate(2) to len and mmap(2) MAP_SHARED | MAP_FIXED of it over [at, at + len), a range the caller mapped (the slot slab, the node pool): the range stays mapped, by the memfd's len bytes or, when a step fails (the fd closed, 0 returned), by its old mapping") fn st_shm_over(at: u64, len: Len, name: u64) -> u64 {
    store64(bufaddr(st_mfn), name);
    store64(bufaddr(st_mfn) + 8, 0);
    let fd = syscall6(319, bufaddr(st_mfn), 0, 0, 0, 0, 0);
    if slt(fd, 1) == 1 {
        return 0;
    }
    if syscall6(77, fd, len, 0, 0, 0, 0) != 0 || syscall6(9, at, len, 3, 0x11, fd, 0) != at {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        return 0;
    }
    return fd;
}

@trusted("mmap(2) MAP_PRIVATE | MAP_FIXED | MAP_NORESERVE of memfd fd over [at, at + len), the range st_shm_over mapped from it: the same pages, copy on write, so it stays mapped; close(2) of fd, madvise(2) MADV_HUGEPAGE (a hint)") fn st_shm_back(at: u64, len: Len, fd: u64) -> u64 {
    syscall6(9, at, len, 3, 0x4012, fd, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    syscall6(28, at, len, 14, 0, 0, 0);
    return 0;
}

@trusted("mmap(2) MAP_SHARED | MAP_ANONYMOUS of n bytes, shared with forked workers: n bytes mapped, or 0 when the mapping fails (callers test it before use)") @span(return, n) fn st_shmap(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 0x21, wsub(0, 1), 0);
    if slt(p, 0) == 1 {
        return 0;
    }
    return p;
}

@trusted("munmap(2) of the n bytes at p that st_shmap mapped (callers drop p)") fn st_unmap(p: u64, n: u64) -> u64 {
    syscall6(11, p, n, 0, 0, 0, 0);
    return 0;
}

// In a forked worker, first: SIGKILL when its parent pp dies
// (PR_SET_PDEATHSIG), and exit when pp died before the prctl.
@trusted("prctl(2) PR_SET_PDEATHSIG SIGKILL and getppid(2) take no memory; exit_group(2) when the parent is gone") fn st_pdeath(pp: u64) -> u64 {
    syscall6(157, 1, 9, 0, 0, 0, 0);
    if syscall6(110, 0, 0, 0, 0, 0, 0) != pp {
        syscall6(231, 9, 0, 0, 0, 0, 0);
    }
    return 0;
}

// Every allocation of state.tl, once.
@once fn st_init() -> u64 {
    if st_ready == 1 {
        return 0;
    }
    mpt_init();
    // every slab, table and the node pool at fixed addresses (st_fmap)
    st_fix = 1;
    st_fixp = ST_FIX + mm_map();
    if mm_pool == 0 {
        mm_fix_at = ST_FIX;
    }
    mm_init();
    if mm_pool != ST_FIX {
        st_fix = 0;
    }
    sr_init();
    // the defaults: 64Ki accounts, 256Ki slots, 16Ki codes and 64 MiB of
    // code in wasm's static memory (tl0c/parse.tl TL_WASM)
    if st_cfg_acc == 0 {
        st_cfg_acc = 4194304 - TL_WASM * (4194304 - 65536);
    }
    if st_cfg_slots == 0 {
        st_cfg_slots = 16777216 - TL_WASM * (16777216 - 262144);
    }
    if st_cfg_codes == 0 {
        st_cfg_codes = 262144 - TL_WASM * (262144 - 16384);
    }
    if st_cfg_cbytes == 0 {
        st_cfg_cbytes = 1073741824 - TL_WASM * (1073741824 - 67108864);
    }
    if st_cfg_acc > ST_CFG_MAX || st_cfg_slots > ST_CFG_MAX || st_cfg_codes > ST_CFG_MAX || st_cfg_cbytes > ST_CFG_MAX {
        exit(84);
    }
    st_alim = st_cfg_acc + 1;
    st_slim = st_cfg_slots + 1;
    st_clim = st_cfg_codes + 1;
    st_abytes = ST_A_SIZE * st_alim;
    st_sbytes = ST_S_SIZE * st_slim;
    st_cebytes = ST_C_SIZE * st_clim;
    st_cblim = st_cfg_cbytes + 8;
    st_awl = st_cfg_acc / 64 + 2;
    st_swl = st_cfg_slots / 64 + 2;
    // st_pow2 of at most 2^39 is below 2^40: the mask keeps the value and bounds it for tl0c.
    st_acap = st_pow2(2 * st_cfg_acc) & ST_CAP_MASK;
    st_atab = st_fmap(8 * st_acap);
    st_aslab = st_fmap(st_abytes);
    st_scap = st_pow2(2 * st_cfg_slots) & ST_CAP_MASK;
    st_stab = st_fmap(8 * st_scap);
    st_sslab = st_fmap(st_sbytes);
    // the hash tables are probed at random: huge pages where the kernel
    // has them (madvise MADV_HUGEPAGE; ignored without)
    mm_madv(st_atab, 8 * st_acap, 14);
    mm_madv(st_aslab, st_abytes, 14);
    mm_madv(st_stab, 8 * st_scap, 14);
    mm_madv(st_sslab, st_sbytes, 14);
    st_ccap = st_pow2(2 * st_cfg_codes) & ST_CAP_MASK;
    st_ctab = st_fmap(8 * st_ccap);
    st_cslab = st_fmap(st_cebytes);
    st_cbytes = st_fmap(st_cblim);
    st_j = mpt_block(ST_J_B, 1);
    st_da = mpt_block(ST_D_B, 1);
    st_qmem = mpt_block(ST_Q_B, 1);
    st_ds = mpt_block(ST_D_B, 1);
    st_dsrt = mpt_block(ST_D_B, 1);
    st_tmp = bufaddr(st_tb);
    st_kempty = bufaddr(st_keb);
    st_root = bufaddr(st_rootb);
    st_cnew = mpt_block(ST_CN_B, 0);
    st_cnewn = 0;
    // st_compact's slot lists (virtual until a long one touches them)
    st_srt = mpt_block(8 * st_slim, 1);
    st_srt2 = mpt_block(8 * st_slim, 1);
    st_scnt = mpt_block(ST_SCNT_B, 1);
    // st_load_count's slot counts and st_track_begin's bitmaps (virtual
    // until a loader or a delta snapshot writes them)
    st_pcnt = mpt_block(8 * st_alim, 1);
    st_trk_a = mpt_block(8 * st_awl, 1);
    st_trk_s = mpt_block(8 * st_swl, 1);
    st_hsrc = mpt_block(ST_HB_B, 1);
    st_keccak256(bufaddr(st_tb), 0, bufaddr(st_keb));
    if mpt_eroot == 0 {
        exit(84);
    }
    st_cp32(bufaddr(st_erb), mpt_eroot);
    st_atrie = 0;
    st_root_ok = 0;
    st_jep = 1;
    st_mem_a = 0;
    st_ready = 1;
    return 0;
}

// Zeroed arena memory (drivers' and init-time use only).
@span(return, n) fn st_zalloc(n: u64) -> u64 {
    let p = mpt_block(n, 0);
    st_zero(p, n);
    return p;
}

// n bytes at p zeroed (n a multiple of 8).
@span(p, n) fn st_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i + 8 <= n fuel 17592186044416 {
        store64(p + i, 0);
        i = i + 8;
    }
    return 0;
}

@total @span(p, 32) fn st_zero32(p: u64) -> u64 {
    vzero(p, 32);
    return 0;
}

// Front to back a word at a time; when d is before s, or 32 bytes or
// more past it (wsub(d, s) >= 32), that is vcopy's memmove.
@total @span(d, 32, s, 32) fn st_cp32(d: u64, s: u64) -> u64 {
    if wsub(d, s) >= 32 {
        vcopy(d, s, 32);
        return 0;
    }
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

@total @span(p, 32) fn st_is_zero32(p: u64) -> u64 {
    return viszero(p, 32);
}

// n bytes equal (n a multiple of 8, at most 512)
@span(a, n, b, n) @pre(n <= 512) fn st_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i + 8 <= n fuel 64 {
        if load64(a + i) != load64(b + i) {
            return 0;
        }
        i = i + 8;
    }
    return 1;
}

// ---- records ----------------------------------------------------------------
// A record pointer read from a table cell, a list link or the journal is
// taken through st_ar / st_sr / st_cr: the slab's record that holds it, or a
// halt past the slab (each slab is SIZE * lim bytes: st_alim and the others,
// fixed by st_init before the slab is mapped). Functions given a record
// declare its span.

// Cell h of the n-cell table t (halts unless h < n).
@span(t, n * 8, return, 8) fn st_cell(t: u64, n: u64, h: u64) -> u64 {
    if h >= n {
        exit(81);
    }
    return t + 8 * h;
}

// k bytes at p, which lie in the n-byte span at p (halts unless k <= n).
@span(p, n, return, k) fn st_first(p: u64, n: u64, k: u64) -> u64 {
    if k > n {
        exit(81);
    }
    return p;
}

// base[off..off + k) of the n-byte span base (halts unless inside it).
@span(base, n, return, k) fn st_sl(base: u64, n: u64, off: u64, k: u64) -> u64 {
    if off > n {
        exit(81);
    }
    return st_first(base + off, n - off, k);
}

// The record at address a of the account slab (its ST_A_SIZE bytes in the
// slab, else a halt), of the slot slab, of the code entry slab.
@span(return, ST_A_SIZE) fn st_ar(a: u64) -> u64 {
    if st_aslab == 0 {
        exit(81);
    }
    return st_sl(st_aslab, st_abytes, wsub(a, st_aslab), ST_A_SIZE);
}

@span(return, ST_S_SIZE) fn st_sr(s: u64) -> u64 {
    if st_sslab == 0 {
        exit(81);
    }
    return st_sl(st_sslab, st_sbytes, wsub(s, st_sslab), ST_S_SIZE);
}

@span(return, ST_C_SIZE) fn st_cr(e: u64) -> u64 {
    if st_cslab == 0 {
        exit(81);
    }
    return st_sl(st_cslab, st_cebytes, wsub(e, st_cslab), ST_C_SIZE);
}

// Account record i, slot record i, code entry i of their slabs.
@span(return, ST_A_SIZE) fn st_arec(i: u64) -> u64 {
    if st_aslab == 0 {
        exit(81);
    }
    return st_sl(st_aslab, st_abytes, wmul(ST_A_SIZE, i), ST_A_SIZE);
}

@span(return, ST_S_SIZE) fn st_srec(i: u64) -> u64 {
    if st_sslab == 0 {
        exit(81);
    }
    return st_sl(st_sslab, st_sbytes, wmul(ST_S_SIZE, i), ST_S_SIZE);
}

@span(return, ST_C_SIZE) fn st_crec(i: u64) -> u64 {
    if st_cslab == 0 {
        exit(81);
    }
    return st_sl(st_cslab, st_cebytes, wmul(ST_C_SIZE, i), ST_C_SIZE);
}

// The n code bytes at p in the code byte slab (halts past it).
@span(return, n) fn st_cbuf(p: u64, n: u64) -> u64 {
    if st_cbytes == 0 {
        exit(81);
    }
    return st_sl(st_cbytes, st_cblim, wsub(p, st_cbytes), n);
}

// The address of cell h of the accounts / slots table (0 past it), for
// prefetches (store/trie_async.tl ta_apply).
@total fn st_acell(h: u64) -> u64 {
    if st_atab == 0 || h >= st_acap {
        return 0;
    }
    return st_atab + 8 * h;
}

// The record in cell h of the accounts table (0: empty, or h past it).
@total fn st_aent(h: u64) -> u64 {
    if st_atab == 0 || h >= st_acap {
        return 0;
    }
    return load64(st_atab + 8 * h);
}

// The record in cell h of the slots / codes table (0: empty, or h past it).
@total fn st_sent(h: u64) -> u64 {
    if st_stab == 0 || h >= st_scap {
        return 0;
    }
    return load64(st_stab + 8 * h);
}

@total fn st_cent(h: u64) -> u64 {
    if st_ctab == 0 || h >= st_ccap {
        return 0;
    }
    return load64(st_ctab + 8 * h);
}

// Cell h of the accounts / codes table := record e (no store past it).
@total fn st_aput(h: u64, e: u64) -> u64 {
    if st_atab == 0 || h >= st_acap {
        return 0;
    }
    store64(st_atab + 8 * h, e);
    return 0;
}

@total fn st_cput(h: u64, e: u64) -> u64 {
    if st_ctab == 0 || h >= st_ccap {
        return 0;
    }
    store64(st_ctab + 8 * h, e);
    return 0;
}

@total fn st_scell(h: u64) -> u64 {
    if st_stab == 0 || h >= st_scap {
        return 0;
    }
    return st_stab + 8 * h;
}

@span(key, kl) @pre(kl <= 64) fn st_hidx(key: u64, kl: u64) -> u64 {
    let h = 0x6A09E667F3BCC908;
    let i = 0;
    while i < kl && i + 8 <= kl fuel 8 {
        h = wmul(h ^ load64(key + i), 0x9E3779B97F4A7C15);
        h = h ^ (h >> 29);
        i = i + 8;
    }
    return st_hfold(h);
}

// Index of key's record in tab, or of the empty cell where it belongs
// (tables stay at most half full, so an empty cell always exists). The
// 32- and 40-byte keys (accounts, codes; slots) hash and compare as
// unrolled words held in registers: st_hidx's hash, st_eq's test. Each
// table's probe reads its own records (st_probe_a, st_probe_s, st_probe_c);
// st_probe picks one by the key's length and table. Every hash ends in
// st_hfold: a word's last mix spreads a change only upward, so without it
// slots 0, 1, 2, ... of one account (big-endian, the same low bits) shared
// a home cell and its cluster, which every probe of them walked.
@span(tab, cap * 8, key, kl) fn st_probe(tab: u64, cap: u64, key: u64, kl: u64) -> u64 {
    if kl == 40 {
        return st_probe_s(tab, cap, key);
    }
    if kl != 32 {
        exit(81);
    }
    if tab == st_ctab {
        return st_probe_c(tab, cap, key);
    }
    return st_probe_a(tab, cap, key);
}

// The first hash word of a 32-byte key k0..k3.
@total fn st_h4(k0: u64, k1: u64, k2: u64, k3: u64) -> u64 {
    let h = wmul(0x6A09E667F3BCC908 ^ k0, 0x9E3779B97F4A7C15);
    h = h ^ (h >> 29);
    h = wmul(h ^ k1, 0x9E3779B97F4A7C15);
    h = h ^ (h >> 29);
    h = wmul(h ^ k2, 0x9E3779B97F4A7C15);
    h = h ^ (h >> 29);
    h = wmul(h ^ k3, 0x9E3779B97F4A7C15);
    h = h ^ (h >> 29);
    return h;
}

// The last step of every state-table hash: a multiply and a fold of its
// high half, so the bits under the mask depend on every key word.
@total fn st_hfold(h: u64) -> u64 {
    let x = wmul(h, 0x9E3779B97F4A7C15);
    return x ^ (x >> 32);
}

// The cells a table probe walks before it continues in its _far function
// (@event: counted, outside @insns budgets): the tables are kept at most
// half full, so a probe this long is a clustering the counter shows (as
// disk3's record table's V3T_MAXP).
const ST_MAXP = 1024;
var st_n_far: u64;               // probes continued past ST_MAXP cells

// The far probes since the last take (the validator's P line's far=, with
// tl-exec's sx_far_take).
@total fn bk_state_far_take() -> u64 {
    let v = st_n_far;
    st_n_far = 0;
    return v;
}

// A probe past ST_MAXP cells (st_pa, st_pc, st_ps: key length kl, record
// size es) continues here from cell h0, n0 cells walked: a table that
// clustered this far, counted in st_n_far. Not budgeted (@event): at most
// half full with st_hfold's spread, no probe reached it in any run.
@event("probe overflow: counted, not budgeted") @span(tab, cap * 8, key, kl, slab, sb) @pre(kl >= 32 && kl <= 40 && es >= 40 && es <= 4096) fn st_p_far(tab: u64, cap: u64, key: u64, kl: u64, slab: u64, sb: u64, es: u64, h0: u64, n0: u64) -> u64 {
    let k0 = load64(key);
    let k1 = load64(key + 8);
    let k2 = load64(key + 16);
    let k3 = load64(key + 24);
    let k4 = 0;
    if kl == 40 {
        k4 = load64(key + 32);
    }
    let m = wsub(cap, 1);
    let h = h0 & m;
    let n = n0;
    st_n_far = wadd(st_n_far, 1);
    while n < cap fuel 17592186044416 {
        if h >= cap {
            exit(81);
        }
        let c = load64(tab + 8 * h);
        if c == 0 {
            return h;
        }
        let e = st_sl(slab, sb, wsub(c, slab), es);
        if load64(e) == k0 && load64(e + 8) == k1 && load64(e + 16) == k2 && load64(e + 24) == k3 && (kl == 32 || load64(e + 32) == k4) {
            return h;
        }
        h = wadd(h, 1) & m;
        n = n + 1;
    }
    exit(81);
    return 0;
}

// st_probe over the accounts table (a 32-byte key).
@insns(66665)
@span(tab, cap * 8, key, 32, slab, sb) fn st_pa(tab: u64, cap: u64, key: u64, slab: u64, sb: u64) -> u64 {
    let k0 = load64(key);
    let k1 = load64(key + 8);
    let k2 = load64(key + 16);
    let k3 = load64(key + 24);
    let m = wsub(cap, 1);
    let h = st_hfold(st_h4(k0, k1, k2, k3)) & m;
    let n = 0;
    while n < ST_MAXP fuel ST_MAXP {
        if h >= cap {
            exit(81);
        }
        let c = load64(tab + 8 * h);
        if c == 0 {
            return h;
        }
        let e = st_sl(slab, sb, wsub(c, slab), ST_A_SIZE);
        if load64(e) == k0 && load64(e + 8) == k1 && load64(e + 16) == k2 && load64(e + 24) == k3 {
            return h;
        }
        h = wadd(h, 1) & m;
        n = n + 1;
    }
    if n >= cap {
        exit(81);
    }
    return st_p_far(tab, cap, key, 32, slab, sb, ST_A_SIZE, h, n);
}

@span(tab, cap * 8, key, 32) fn st_probe_a(tab: u64, cap: u64, key: u64) -> u64 {
    if st_aslab == 0 {
        exit(81);
    }
    return st_pa(tab, cap, key, st_aslab, st_abytes);
}

// st_probe over the codes table (a 32-byte key).
@insns(66665)
@span(tab, cap * 8, key, 32, slab, sb) fn st_pc(tab: u64, cap: u64, key: u64, slab: u64, sb: u64) -> u64 {
    let k0 = load64(key);
    let k1 = load64(key + 8);
    let k2 = load64(key + 16);
    let k3 = load64(key + 24);
    let m = wsub(cap, 1);
    let h = st_hfold(st_h4(k0, k1, k2, k3)) & m;
    let n = 0;
    while n < ST_MAXP fuel ST_MAXP {
        if h >= cap {
            exit(81);
        }
        let c = load64(tab + 8 * h);
        if c == 0 {
            return h;
        }
        let e = st_sl(slab, sb, wsub(c, slab), ST_C_SIZE);
        if load64(e) == k0 && load64(e + 8) == k1 && load64(e + 16) == k2 && load64(e + 24) == k3 {
            return h;
        }
        h = wadd(h, 1) & m;
        n = n + 1;
    }
    if n >= cap {
        exit(81);
    }
    return st_p_far(tab, cap, key, 32, slab, sb, ST_C_SIZE, h, n);
}

@span(tab, cap * 8, key, 32) fn st_probe_c(tab: u64, cap: u64, key: u64) -> u64 {
    if st_cslab == 0 {
        exit(81);
    }
    return st_pc(tab, cap, key, st_cslab, st_cebytes);
}

// st_probe over a slots table (the big one, the overlay or a small one: a
// 40-byte key, the account record and the slot).
@insns(72820)
@span(tab, cap * 8, key, 40, slab, sb) fn st_ps(tab: u64, cap: u64, key: u64, slab: u64, sb: u64) -> u64 {
    let k0 = load64(key);
    let k1 = load64(key + 8);
    let k2 = load64(key + 16);
    let k3 = load64(key + 24);
    let k4 = load64(key + 32);
    let m = wsub(cap, 1);
    let h = wmul(st_h4(k0, k1, k2, k3) ^ k4, 0x9E3779B97F4A7C15);
    h = st_hfold(h ^ (h >> 29)) & m;
    let n = 0;
    while n < ST_MAXP fuel ST_MAXP {
        if h >= cap {
            exit(81);
        }
        let c = load64(tab + 8 * h);
        if c == 0 {
            return h;
        }
        let e = st_sl(slab, sb, wsub(c, slab), ST_S_SIZE);
        if load64(e) == k0 && load64(e + 8) == k1 && load64(e + 16) == k2 && load64(e + 24) == k3 && load64(e + 32) == k4 {
            return h;
        }
        h = wadd(h, 1) & m;
        n = n + 1;
    }
    if n >= cap {
        exit(81);
    }
    return st_p_far(tab, cap, key, 40, slab, sb, ST_S_SIZE, h, n);
}

@span(tab, cap * 8, key, 40) fn st_probe_s(tab: u64, cap: u64, key: u64) -> u64 {
    if st_sslab == 0 {
        exit(81);
    }
    return st_ps(tab, cap, key, st_sslab, st_sbytes);
}

@span(addr20, 20) fn st_akey(addr20: u64) -> u64 {
    let t = bufaddr(st_tb);
    store64(t, load64(addr20));
    store64(t + 8, load64(addr20 + 8));
    store64(t + 16, load64(addr20 + 12) >> 32);
    store64(t + 24, 0);
    return 0;
}

@total @span(addr20, 20) fn st_mem_hit(addr20: u64) -> u64 {
    if st_mem_a != 0 && load64(addr20) == st_mem_k0 && load64(addr20 + 8) == st_mem_k1 && (load64(addr20 + 12) >> 32) == st_mem_k2 {
        return 1;
    }
    return 0;
}

@total fn st_mem_set(a: u64) -> u64 {
    let t = bufaddr(st_tb);
    st_mem_k0 = load64(t);
    st_mem_k1 = load64(t + 8);
    st_mem_k2 = load64(t + 16);
    st_mem_a = a;
    return 0;
}

// ---- record hints (node/handler.tl px_hints) -----------------------------
// A parallel worker notes, in its record of each account or slot read, the
// address of the record its own tables gave for the key (state_hint_find).
// Workers are forks of the committer, so a record that existed at the fork
// sits at the same address in both; the committer offers that address
// (state_hint_set) to its next bk_state_account, bk_state_sload, bk_state_set_account
// or bk_state_sstore, which takes it
// when it is a record of its own slab holding that very key, without the
// table probes. Records are never freed or moved (st_tab_reset clears the
// counts, so its old records fall outside the slab's range), and a key has
// one record, so a record holding the key is the one the probe would find;
// any other address (a record made after the fork, at an address where the
// committer keeps another key) is refused and the probe runs as before.
var st_want: u64;     // the record offered to the next read (0: none)
var st_hint_n: u64;   // offers taken

// 1 when a is an account record of the slab whose key is addr20.
@span(addr20, 20) fn st_hint_acct(a: u64, addr20: u64) -> u64 {
    if st_aslab == 0 || a < st_aslab {
        return 0;
    }
    let i = (a - st_aslab) / ST_A_SIZE;
    if i >= st_an || a - st_aslab != ST_A_SIZE * i {
        return 0;
    }
    let r = st_arec(i);
    if load64(r) != load64(addr20) || load64(r + 8) != load64(addr20 + 8) || load64(r + 16) != (load64(addr20 + 12) >> 32) {
        return 0;
    }
    return 1;
}

// 1 when s is a slot record of the slab whose key is (addr20's account, slot32).
@span(addr20, 20, slot32, 32) fn st_hint_slot(s: u64, addr20: u64, slot32: u64) -> u64 {
    if st_sslab == 0 || s < st_sslab {
        return 0;
    }
    let i = (s - st_sslab) / ST_S_SIZE;
    if i >= st_sn || s - st_sslab != ST_S_SIZE * i {
        return 0;
    }
    let r = st_srec(i);
    if veq(r + 8, slot32, 32) == 0 {
        return 0;
    }
    return st_hint_acct(load64(r), addr20);
}

// The last account looked up is a (st_aget's cache), its key at a.
@span(a, ST_A_SIZE) fn st_mem_rec(a: u64) -> u64 {
    st_mem_k0 = load64(a);
    st_mem_k1 = load64(a + 8);
    st_mem_k2 = load64(a + 16);
    st_mem_a = a;
    return 0;
}

// The record of addr20's account (slot32 0) or of its slot slot32; 0 when
// there is none. slot32 is 32 bytes when not 0 (0 is never read).
@span(addr20, 20, slot32, 32) fn state_hint_find(addr20: u64, slot32: u64) -> u64 {
    if st_ready == 0 {
        return 0;
    }
    let a = st_aget(addr20);
    if a == 0 || slot32 == 0 {
        return a;
    }
    return st_sget(st_ar(a), slot32);
}

// Offers record h to the next bk_state_account / bk_state_sload.
@total fn state_hint_set(h: u64) -> u64 {
    st_want = h;
    return 0;
}

// A prefetch ahead of a read or write of slot slot32 of addr20's account
// (TL_XE=3's loops over many cold slots, src-tl/xe/xe_nst.tl xn_spf):
// stage 0 the cells where st_sfind's probes of the key start (the big
// table's, and the overlay's while new entries go there: st_xon), stage 1
// the records the first two cells of each name (the cells read, fetched by
// stage 0 some keys before). Hints only: it finds the account as st_aget
// does (its one-entry cache is all it can change) and writes nothing
// else; 0 and nothing done with a fetching store or when the account does
// not exist. (TL_PAR's small tables, st_qmem, are not prefetched.)
@span(addr20, 20, slot32, 32) fn bk_state_sprefetch(addr20: u64, slot32: u64, stage: u64) -> u64 {
    if st_ready == 0 || st_stab == 0 || st_fetch != 0 || st_scap == 0 {
        return 0;
    }
    let a = st_aget(addr20);
    if a == 0 {
        return 0;
    }
    let h = wmul(st_h4(a, load64(slot32), load64(slot32 + 8), load64(slot32 + 16)) ^ load64(slot32 + 24), 0x9E3779B97F4A7C15);
    h = st_hfold(h ^ (h >> 29));
    st_spf_tab(st_stab, st_scap, h, stage);
    if st_xon == 1 && st_xmem != 0 {
        st_spf_tab(st_xmem, ST_XCAP, h, stage);
    }
    return 1;
}

// bk_state_sprefetch in one slots table of cap cells, hv the key's hash
// before st_ps's mask.
@span(tab, cap * 8) fn st_spf_tab(tab: u64, cap: u64, hv: u64, stage: u64) -> u64 {
    if cap == 0 {
        return 0;
    }
    let m = wsub(cap, 1);
    let h = hv & m;
    let c = st_cell(tab, cap, h);
    if stage == 0 {
        prefetch(c);
        return 0;
    }
    let e = load64(c);
    if e != 0 {
        // a probe compares the key with each record of the cell's cluster:
        // the first two's
        prefetch(e);
        let e2 = load64(st_cell(tab, cap, wadd(h, 1) & m));
        if e2 != 0 {
            prefetch(e2);
        }
    }
    return 0;
}

// A new slot record's trie key, offered by the write-back (exec/tempo.tl
// tp_hk, which hashes a block's new slots eight at once): the key
// (st_hs_b 0..32) and its keccak (32..64), which st_hslot_o takes for that
// very key instead of hashing it. A memo, never cleared: the key it holds
// always maps to its own hash.
var st_hs_b: [u8; 64];
var st_hs_v: u64;      // 1: st_hs_b holds an offer
var st_hs_n: u64;      // stats: offers taken

@total @span(k32, 32, h32, 32) fn bk_state_hslot_offer(k32: u64, h32: u64) -> u64 {
    let b = bufaddr(st_hs_b);
    st_cp32(b, k32);
    st_cp32(b + 32, h32);
    st_hs_v = 1;
    return 1;
}

// st_hslot (the trie key of slot32 into dst), from the offer when it is
// slot32's.
@total @span(slot32, 32, dst, 32) fn st_hslot_o(slot32: u64, dst: u64) -> u64 {
    if st_hlazy == 1 {
        return 0;
    }
    let b = bufaddr(st_hs_b);
    if st_hs_v == 1 && veq(b, slot32, 32) {
        store64(dst, load64(b + 32));
        store64(dst + 8, load64(b + 40));
        store64(dst + 16, load64(b + 48));
        store64(dst + 24, load64(b + 56));
        st_hs_n = wadd(st_hs_n, 1);
        return 0;
    }
    return st_hslot(slot32, dst);
}

// The offers taken so far (i 0); the slot slab's base (1) and its
// records' end (2) in memory mode, where a record stays at its address
// for good (0 under a disk store: st_back's tables may be emptied).
@total fn state_hint_info(i: u64) -> u64 {
    if i == 0 {
        return st_hint_n;
    }
    if st_ready == 0 || st_fetch != 0 || i > 2 {
        return 0;
    }
    if i == 1 {
        return st_sslab;
    }
    return wadd(st_sslab, wmul(ST_S_SIZE, st_sn));
}

// The account record of addr20, 0 when there is none.
@span(addr20, 20) fn st_aget(addr20: u64) -> u64 {
    if st_mem_hit(addr20) == 1 {
        return st_mem_a;
    }
    st_akey(addr20);
    if st_atab == 0 {
        exit(81);
    }
    let h = st_probe_a(st_atab, st_acap, bufaddr(st_tb));
    let e = st_aent(h);
    if e == 0 && st_fetch == 1 {
        e = st_back(StBack.Acct, addr20, h, 0);
    }
    if e != 0 {
        st_mem_set(e);
    }
    return e;
}

// A zeroed account record from the slab for the key at st_tb, entered at
// cell h; ST_FULL when the slab is used up.
// The slabs' pages ahead of the next record are faulted in by one
// MADV_POPULATE_WRITE per ST_POP bytes instead of one fault per page.
// The advice leaves the contents as they are (a page still absent reads
// as zero, a page shared with a forked process gets its private copy), so
// a kernel without it, or a slab remapped since, only faults as before.
const ST_POP = 2097152;
var st_apopd: u64;          // the account slab is populated below this address
var st_spopd: u64;          // the slot slab's

fn st_pop_ahead(e: u64, popd: u64, lim: u64) -> u64 {
    let lo = e & 18446744073709547520;
    if popd > lo {
        lo = popd;
    }
    let hi = wadd(e, ST_POP) & 18446744073709547520;
    if hi > (lim & 18446744073709547520) {
        hi = lim & 18446744073709547520;
    }
    if hi <= lo {
        return popd;
    }
    mm_madv(lo, hi - lo, 23);
    return hi;
}

// A TL_PAR pool worker (node/fpx.tl), once after its fork: both hash
// tables faulted in by one MADV_POPULATE_WRITE each. The worker replays
// every insert of the committer at the same random slots, so it touches
// most of their pages anyway, each first write a fault of its own.
fn st_pop_tabs() -> u64 {
    if st_atab != 0 {
        mm_madv(st_atab, 8 * st_acap, 23);
    }
    if st_stab != 0 {
        mm_madv(st_stab, 8 * st_scap, 23);
    }
    return 0;
}

// The committer after it forked the TL_PAR pool (node/fpx.tl fpx_start):
// every page of its hash tables and of the slabs' populated tails is now
// shared with the workers, so its first write to each is a write fault of
// its own. st_pop_step, called while the committer waits on a worker
// (node/import.tl), takes those pages in ST_PSTEP batches of
// MADV_POPULATE_WRITE instead, with the slabs' ahead marks moved back to
// where their records end.
const ST_PSTEP = 262144;
var st_cpop: u64;           // the committer's next table byte to populate, 0 when none
var st_cpop_end: u64;       // 8 * st_acap + 8 * st_scap

fn st_pop_arm() -> u64 {
    if st_atab == 0 || st_stab == 0 {
        return 0;
    }
    st_cpop = 1;
    st_cpop_end = 8 * st_acap + 8 * st_scap + 1;
    st_apopd = wadd(st_aslab, wmul(ST_A_SIZE, st_an)) & 18446744073709547520;
    st_spopd = wadd(st_sslab, wmul(ST_S_SIZE, st_sn)) & 18446744073709547520;
    return 1;
}

// One batch of st_pop_arm's tables; 0 once both are done.
fn st_pop_step() -> u64 {
    if st_cpop == 0 {
        return 0;
    }
    let o = st_cpop - 1;
    let n = ST_PSTEP;
    let ae = 8 * st_acap;
    if o < ae {
        if n > ae - o {
            n = ae - o;
        }
        mm_madv(wadd(st_atab, o), n, 23);
    } else {
        let so = o - ae;
        let se = 8 * st_scap;
        if so < se && n > se - so {
            n = se - so;
        }
        mm_madv(wadd(st_stab, so), n, 23);
    }
    st_cpop = wadd(st_cpop, n);
    if st_cpop >= st_cpop_end {
        st_cpop = 0;
    }
    return 1;
}

fn st_anew(h: u64) -> u64 {
    if st_an >= st_cfg_acc {
        st_n_full = wadd(st_n_full, 1);
        return ST_FULL;
    }
    let cap = wmul(ST_A_SIZE, st_cfg_acc);
    st_apc = st_ahead(st_aslab, cap, wadd(wmul(ST_A_SIZE, st_an), ST_A_SIZE - 8), st_apc);
    let e = st_arec(st_an);
    if wadd(e, ST_A_SIZE) > st_apopd {
        st_apopd = st_pop_ahead(e, st_apopd, wadd(st_aslab, cap));
    }
    st_zero(e, ST_A_SIZE);
    st_cp32(e + ST_A_ADDR, bufaddr(st_tb));
    st_cp32(e + ST_A_CH, bufaddr(st_keb));
    st_cp32(e + ST_A_SROOT, bufaddr(st_erb));
    st_aput(h, e);
    st_an = st_an + 1;
    return e;
}

// The account record of addr20, created (not existing, defaults) if new;
// ST_FULL when there is no room.
@span(addr20, 20) fn st_amk(addr20: u64) -> u64 {
    if st_mem_hit(addr20) == 1 {
        return st_mem_a;
    }
    st_akey(addr20);
    if st_atab == 0 {
        exit(81);
    }
    let h = st_probe_a(st_atab, st_acap, bufaddr(st_tb));
    let e = st_aent(h);
    if e == 0 && st_fetch == 1 {
        e = st_back(StBack.Acct, addr20, h, 0);
    }
    if e != 0 {
        st_mem_set(e);
        return e;
    }
    e = st_anew(h);
    if e != ST_FULL {
        let r = st_ar(e);
        st_keccak256(addr20, 20, r + ST_A_HKEY);
        st_mem_set(e);
    }
    return e;
}

// The slot table key of (account record a, slot32), at st_tb + 64.
@span(slot32, 32, return, 40) fn st_skey(a: u64, slot32: u64) -> u64 {
    let k = bufaddr(st_tb) + 64;
    store64(k, a);
    st_cp32(k + 8, slot32);
    return k;
}

// Slot slot32's record of account record a, 0 when there is none.
@span(a, ST_A_SIZE, slot32, 32) fn st_sget(a: u64, slot32: u64) -> u64 {
    let k = st_skey(a, slot32);
    let e = load64(st_sfind(k, 0));
    if e == 0 && st_fetch == 1 && load64(a + ST_A_PSEQ) == 0 {
        // not cached and the account's stored slots are not all here
        e = st_smk(a, slot32);
    }
    return e;
}

// The overlay for long-lived forks (TL_NOCOW; st_x_on below).
const ST_XCAP = 4194304 - TL_WASM * (4194304 - 262144);   // cells (32 MiB, populated after the fork; 2 MiB in wasm)
const ST_XMAX = 2097152;   // entries (half full at most)
var st_nocow: u64;         // TL_NOCOW (import.tl imp_init): 1 unless 0; 2: canary, overlay entries never found
var st_xmem: u64;
var st_xon: u64;           // 1: new entries go in the overlay
@capacity(ST_XMAX, drop) var st_xn: u64;   // its entries (past ST_XMAX: the big table)

// The slots table's overlay (TL_PAR). Forked workers share the big table's
// pages copy-on-write, so a new entry there costs a page fault and a 4 KiB
// copy, on a random page each time. While a parallel block runs, its new
// entries go in a small table instead (st_qmem, two of them), whose few
// pages fault once. At the next block's fork the new table becomes the old
// one, which every process still reads after the big table, and the
// committer moves the old table's entries into the big table while it
// waits for the workers (st_q_step), off the commit path. Entries never
// move between slabs: a cell holds the same entry in either table.
const ST_QCAP = 65536;     // cells of each small table
const ST_QMAX = 32768;     // entries of each (half full at most)
var st_qmem: u64;          // two tables, then two logs of their used cells
var st_qon: u64;           // 1: new entries go in the new table
@range(1) var st_qo: u64;  // which table is the old one (0 or 1)
var st_qm: u64;            // old table's log entries already moved
var st_qn: [u64; 2];       // log entries of each table

@span(return, 8 * ST_QCAP) fn st_q_tab(t: u64) -> u64 {
    if st_qmem == 0 || t > 1 {
        exit(81);
    }
    if t == 0 {
        return st_qmem;
    }
    return st_qmem + 8 * ST_QCAP;
}

@span(return, 8 * ST_QMAX) fn st_q_log(t: u64) -> u64 {
    if st_qmem == 0 || t > 1 {
        exit(81);
    }
    if t == 0 {
        return st_qmem + 16 * ST_QCAP;
    }
    return st_qmem + 16 * ST_QCAP + 8 * ST_QMAX;
}

// The other small table.
@total fn st_q_new() -> u64 {
    if st_qo == 1 {
        return 0;
    }
    return 1;
}

// The cell of slot key k: its entry's in the big table or a small one,
// else (mk 1) where a new entry goes.
@span(k, 40, return, 8) fn st_sfind(k: u64, mk: u64) -> u64 {
    if st_stab == 0 {
        exit(81);
    }
    let c = st_cell(st_stab, st_scap, st_probe_s(st_stab, st_scap, k));
    if load64(c) != 0 || (st_qmem == 0 && st_xon == 0) {
        return c;
    }
    if st_xon == 1 && st_xmem != 0 {
        let x = st_cell(st_xmem, ST_XCAP, st_probe_s(st_xmem, ST_XCAP, k));
        if load64(x) != 0 && st_nocow != 2 {
            return x;
        }
        if mk == 1 && st_xn < ST_XMAX && st_qn[0] == 0 && st_qn[1] == 0 {
            st_xn = st_xn + 1;
            return x;
        }
        if st_qmem == 0 {
            return c;
        }
    }
    if st_qmem == 0 {
        return c;
    }
    let t = 0;
    while t < 2 fuel 2 {
        if st_qn[t] != 0 && (st_canary != 5 || t != st_qo) {
            let qt = st_q_tab(t);
            let q = st_cell(qt, ST_QCAP, st_probe_s(qt, ST_QCAP, k));
            if load64(q) != 0 {
                return q;
            }
        }
        t = t + 1;
    }
    t = 1;
    if st_qo == 1 {
        t = 0;
    }
    let qn = st_qn[t];
    if mk == 1 && st_qon == 1 && qn < ST_QMAX {
        let nt = st_q_tab(t);
        let nq = st_cell(nt, ST_QCAP, st_probe_s(nt, ST_QCAP, k));
        store64(st_q_log(t) + 8 * qn, nq);
        st_qn[t] = qn + 1;
        return nq;
    }
    return c;
}

// The table cell at address q, a small table's cell its log names (halts
// past both small tables).
@span(return, 8) fn st_q_cell(q: u64) -> u64 {
    if st_qmem == 0 {
        exit(81);
    }
    return st_cell(st_qmem, 2 * ST_QCAP, wsub(q, st_qmem) / 8);
}

// Moves up to n of the old table's entries into the big table; how many
// it looked at (0: none left).
fn st_q_step(n: u64) -> u64 {
    if st_qmem == 0 || st_stab == 0 {
        return 0;
    }
    let t = st_qo;
    let lg = st_q_log(t);
    let qn = st_qn[t];
    let m = st_qm;
    let j = 0;
    while j < n && m < qn && m < ST_QMAX && j < ST_QMAX fuel ST_QMAX {
        let e = load64(st_q_cell(load64(lg + 8 * m)));
        if e != 0 {
            let c = st_cell(st_stab, st_scap, st_probe_s(st_stab, st_scap, st_sr(e)));
            if load64(c) == 0 {
                store64(c, e);
            }
        }
        m = m + 1;
        j = j + 1;
    }
    st_qm = m;
    return j;
}

// The old table's entries all in the big table, and the old table empty.
fn st_q_drain() -> u64 {
    let t = st_qo;
    st_q_step(ST_QMAX);
    let lg = st_q_log(t);
    let i = 0;
    while i < st_qn[t] && i < ST_QMAX fuel ST_QMAX {
        store64(st_q_cell(load64(lg + 8 * i)), 0);
        i = i + 1;
    }
    st_qn[t] = 0;
    st_qm = 0;
    return 0;
}

// Before a parallel block's fork: the new table becomes the old one, and
// the block's new entries go in the emptied one.
fn st_q_turn() -> u64 {
    if st_qmem == 0 {
        return 0;                // mapped by st_init (a @run path maps nothing)
    }
    st_q_drain();
    st_qo = st_q_new();
    st_qon = 1;
    return 0;
}

// The slots table's overlay under long-lived forks (TL_NOCOW, default on):
// the follower's root verifier and its TL_PARX workers are forked once and
// live for the whole replay, so every new slot entry in the big table
// would cost its process a copy-on-write fault on a random page of it (one
// per entry: about one in two transactions on Moderato). From st_x_on
// (called before those forks) new entries go in an overlay table of fresh
// pages instead, each process its own, read after the big table, and stay
// there until st_q_flush moves them (before the big table is read whole or
// reset). Up to ST_XMAX entries; past them the big table again. While the
// TL_PAR small tables hold entries the overlay takes none, so a key has
// one cell.
// (st_xmem: declared with the TL_PAR tables above)

@total fn st_nocow_set(on: u64) -> u64 {
    st_nocow = on;
    return 0;
}

// Before forking processes that live on: new slot entries in the overlay.
fn st_x_on() -> u64 {
    if st_nocow == 0 || st_ready == 0 || st_xon == 1 {
        return 0;
    }
    if st_xmem == 0 {
        st_xmem = mpt_block(ST_X_B, 1);
    }
    st_xon = 1;
    return 0;
}

// Right after the TL_PARX workers' fork (in the committer and each worker):
// the overlay's pages present and this process's own in one call (madvise
// MADV_POPULATE_WRITE), not a read and a write fault per page as probes and
// new entries first touch them at random.
fn st_x_fresh() -> u64 {
    if st_xon == 1 {
        mm_madv(st_xmem, 8 * ST_XCAP, 23);
        mm_madv(st_aslab, wmul(wadd(wmul(ST_A_SIZE, st_an), 4095) / 4096, 4096), 23);   // and the records so far:
        mm_madv(st_sslab, wmul(wadd(wmul(ST_S_SIZE, st_sn), 4095) / 4096, 4096), 23);   // no copy-on-write fault as journals first write them
    }
    return 0;
}

@total fn st_x_count() -> u64 {
    return st_xn;
}

// Every overlay entry in the big table, the overlay empty and off.
fn st_x_flush() -> u64 {
    if st_xon == 0 {
        return 0;
    }
    if st_xmem != 0 && st_stab != 0 {
        let i = 0;
        while i < ST_XCAP && st_xn > 0 fuel ST_XCAP {
            let x = st_xmem + 8 * i;
            let e = load64(x);
            if e != 0 {
                let c = st_cell(st_stab, st_scap, st_probe_s(st_stab, st_scap, st_sr(e)));
                if load64(c) == 0 {
                    store64(c, e);
                }
                store64(x, 0);
            }
            i = i + 1;
        }
    }
    st_xn = 0;
    st_xon = 0;
    return 0;
}

// TL_NOCOW: the 2 MiB chunk of [base, base + cap) holding byte off made
// present and writable in one call (madvise MADV_POPULATE_WRITE) when off
// left chunk pc - 1, so a region written in order takes one call per 2 MiB
// instead of a fault per 4 KiB page; the chunk + 1 (pc unchanged when off).
@total fn st_ahead(base: u64, cap: u64, off: Off, pc: u64) -> u64 {
    if st_nocow == 0 || off >= cap {
        return pc;
    }
    let c = off / ST_AHEAD;
    if wadd(c, 1) == pc {
        return pc;
    }
    let at = wmul(ST_AHEAD, c);
    let n = ST_AHEAD;
    if n > wsub(cap, at) {
        n = wsub(cap, at);
    }
    mm_madv(wadd(base, at), wmul(wadd(n, 4095) / 4096, 4096), 23);
    return wadd(c, 1);
}
const ST_AHEAD = 2097152;
var st_apc: u64;           // st_ahead's chunks: account slab, slot slab
var st_spc: u64;

// Every entry in the big table (before it is read whole or reset).
fn st_q_flush() -> u64 {
    st_x_flush();
    if st_qmem != 0 {
        st_q_drain();
        st_qo = st_q_new();
        st_q_drain();
    }
    return 0;
}

// A zeroed slot record of account a for slot32 at table cell c; ST_FULL
// when the slab is used up.
@span(a, ST_A_SIZE, slot32, 32, c, 8) fn st_snew(a: u64, slot32: u64, c: u64) -> u64 {
    if st_sn >= st_cfg_slots {
        st_n_full = wadd(st_n_full, 1);
        return ST_FULL;
    }
    let cap = wmul(ST_S_SIZE, st_cfg_slots);
    st_spc = st_ahead(st_sslab, cap, wadd(wmul(ST_S_SIZE, st_sn), ST_S_SIZE - 8), st_spc);
    let e = st_srec(st_sn);
    if wadd(e, ST_S_SIZE) > st_spopd {
        st_spopd = st_pop_ahead(e, st_spopd, wadd(st_sslab, cap));
    }
    st_zero(e, ST_S_SIZE);
    store64(e + ST_S_ACCT, a);
    st_cp32(e + ST_S_RAW, slot32);
    store64(e + ST_S_NEXT, load64(a + ST_A_SLOTS));
    store64(a + ST_A_SLOTS, e);
    store64(c, e);
    st_sn = st_sn + 1;
    return e;
}

@span(a, ST_A_SIZE, slot32, 32) fn st_smk(a: u64, slot32: u64) -> u64 {
    let k = st_skey(a, slot32);
    let c = st_sfind(k, 1);
    let e = load64(c);
    if e != 0 {
        return e;
    }
    e = st_snew(a, slot32, c);
    if e != ST_FULL {
        st_hslot_o(slot32, st_sr(e) + ST_S_HSLOT);
        if st_fetch == 1 && load64(a + ST_A_PSEQ) == 0 {
            st_back(StBack.Slot, a, e, 0);
        }
    }
    return e;
}

// st_smk with the slot's trie key hslot32 given (not hashed again).
@span(a, ST_A_SIZE, slot32, 32, hslot32, 32) fn st_smk_h(a: u64, slot32: u64, hslot32: u64) -> u64 {
    let k = st_skey(a, slot32);
    let c = st_sfind(k, 1);
    let e = load64(c);
    if e != 0 {
        return e;
    }
    e = st_snew(a, slot32, c);
    if e != ST_FULL {
        st_cp32(st_sr(e) + ST_S_HSLOT, hslot32);
        if st_fetch == 1 && load64(a + ST_A_PSEQ) == 0 {
            st_back(StBack.Slot, a, e, 0);
        }
    }
    return e;
}

// A code entry for hash ch32 with room for len bytes, entered at cell h;
// ST_FULL when the code slabs are used up.
@span(ch32, 32) fn st_cnew_ent(ch32: u64, len: Len, h: u64) -> u64 {
    let n8 = wadd(len, 7) / 8 * 8;
    if n8 < len || st_cn >= st_cfg_codes || st_cbn > st_cfg_cbytes || n8 > st_cfg_cbytes - st_cbn {
        st_n_full = wadd(st_n_full, 1);
        return ST_FULL;
    }
    let e = st_crec(st_cn);
    st_cp32(e, ch32);
    store64(e + 32, wadd(st_cbytes, st_cbn));
    store64(e + 40, len);
    st_cbn = st_cbn + n8;
    st_cput(h, e);
    st_cn = st_cn + 1;
    return e;
}

// Bit i of the n-word bitmap m set (halts past it).
@span(m, n * 8) fn st_bit_set(m: u64, n: u64, i: u64) -> u64 {
    let w = i >> 6;
    if w >= n {
        exit(81);
    }
    let p = m + 8 * w;
    store64(p, load64(p) | (1 << (i & 63)));
    return 0;
}

@span(a, ST_A_SIZE) fn st_dirty_a(a: u64) -> u64 {
    st_root_ok = 0;
    if st_trk == 1 && st_trk_a != 0 {
        st_bit_set(st_trk_a, st_awl, wsub(a, st_aslab) / ST_A_SIZE);
    }
    if load64(a + ST_A_DIRTY) == 0 && st_nojr == 0 {
        if st_dan == ST_D_CAP || st_da == 0 {
            exit(83);
        }
        store64(a + ST_A_DIRTY, 1);
        store64(st_da + 8 * st_dan, a);
        st_dan = st_dan + 1;
    }
    return 0;
}

@span(s, ST_S_SIZE) fn st_dirty_s(s: u64) -> u64 {
    st_root_ok = 0;
    if st_trk == 1 && st_trk_s != 0 {
        st_bit_set(st_trk_s, st_swl, wsub(s, st_sslab) / ST_S_SIZE);
    }
    if load64(s + ST_S_DIRTY) == 0 && st_nojr == 0 {
        if st_dsn == ST_D_CAP || st_ds == 0 {
            exit(83);
        }
        store64(s + ST_S_DIRTY, 1);
        store64(st_ds + 8 * st_dsn, s);
        st_dsn = st_dsn + 1;
    }
    return 0;
}

@span(return, ST_J_REC) fn st_jrec() -> u64 {
    if st_jn == ST_J_CAP || st_j == 0 {
        exit(82);
    }
    let r = st_j + ST_J_REC * st_jn;
    st_jn = st_jn + 1;
    if st_jn > st_jmax {
        st_jmax = st_jn;
    }
    return r;
}

// Journal entry i (halts past the journal).
@span(return, ST_J_REC) fn st_jent(i: u64) -> u64 {
    if i >= ST_J_CAP || st_j == 0 {
        exit(82);
    }
    return st_j + ST_J_REC * i;
}

@span(a, ST_A_SIZE) fn st_jacct(a: u64) -> u64 {
    if load64(a + ST_A_JEP) == st_jep || st_nojr == 1 {
        return 0;
    }
    store64(a + ST_A_JEP, st_jep);
    let r = st_jrec();
    store64(r, 1);
    store64(r + 8, a);
    store64(r + 16, load64(a + ST_A_NONCE));
    store64(r + 24, load64(a + ST_A_EXISTS) | (load64(a + ST_A_WIPED) << 1));
    st_cp32(r + 32, a + ST_A_BAL);
    st_cp32(r + 64, a + ST_A_CH);
    st_cp32(r + 96, a + ST_A_CC);
    return 0;
}

@span(s, ST_S_SIZE) fn st_jslot(s: u64) -> u64 {
    if load64(s + ST_S_JEP) == st_jep || st_nojr == 1 {
        return 0;
    }
    store64(s + ST_S_JEP, st_jep);
    let r = st_jrec();
    store64(r, 2);
    store64(r + 8, s);
    st_cp32(r + 32, s + ST_S_VAL);
    return 0;
}

@span(r, ST_J_REC) fn st_undo(r: u64) -> u64 {
    if load64(r) == 1 {
        let e = st_ar(load64(r + 8));
        store64(e + ST_A_NONCE, load64(r + 16));
        store64(e + ST_A_EXISTS, load64(r + 24) & 1);
        store64(e + ST_A_WIPED, load64(r + 24) >> 1);
        st_cp32(e + ST_A_BAL, r + 32);
        st_cp32(e + ST_A_CH, r + 64);
        st_cp32(e + ST_A_CC, r + 96);
        st_dirty_a(e);
    } else {
        if st_canary == 1 {
            return 0;
        }
        let s = st_sr(load64(r + 8));
        st_cp32(s + ST_S_VAL, r + 32);
        st_dirty_s(s);
    }
    return 0;
}

// Make a missing account exist (journaled), with default fields.
@span(a, ST_A_SIZE) fn st_touch(a: u64) -> u64 {
    if load64(a + ST_A_EXISTS) == 1 {
        return 0;
    }
    st_jacct(a);
    store64(a + ST_A_EXISTS, 1);
    store64(a + ST_A_NONCE, 0);
    st_zero32(a + ST_A_BAL);
    st_cp32(a + ST_A_CH, bufaddr(st_keb));
    st_zero32(a + ST_A_CC);
    st_dirty_a(a);
    return 0;
}

// --- the iface ------------------------------------------------------------

// st_begin_one without a parent root to check.
fn st_begin_any(number: BlockNum) -> u64 {
    if st_ready == 0 || st_in_block == 1 {
        return IfRes.Invalid;
    }
    st_in_block = 1;
    st_number = number;
    st_jn = 0;
    st_jep = wadd(st_jep, 1);
    st_nwiped = 0;
    return IfRes.Ok;
}

// Block number opens over the state whose root is the 32 bytes at
// parent_root32 (0: no check, never read).
@span(parent_root32, 32) fn st_begin_one(number: BlockNum, parent_root32: StateRoot) -> u64 {
    if st_ready == 0 || st_in_block == 1 {
        return IfRes.Invalid;
    }
    // (a process forked after r3's start cannot root: store/state_r3.tl)
    if parent_root32 != 0 && sr3_here() == 1 {
        let t = bufaddr(st_tb) + 256;
        state_root(t);
        if st_eq(t, parent_root32, 32) == 0 {
            return IfRes.Invalid;
        }
    }
    return st_begin_any(number);
}

@unspecced("if_nonce is the account nonce the store holds: no term names a stored record") @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let a = 0;
    if st_want != 0 && st_hint_acct(st_want, addr20) == 1 {
        a = st_want;
        st_mem_rec(st_ar(a));
        st_hint_n = wadd(st_hint_n, 1);
    } else {
        a = st_aget(addr20);
    }
    st_want = 0;
    if a == 0 {
        if_nonce = 0;
        st_zero32(bal32);
        st_cp32(codehash32, bufaddr(st_keb));
        return IfRes.Ok;
    }
    let r = st_ar(a);
    if load64(r + ST_A_EXISTS) == 0 {
        if_nonce = 0;
        st_zero32(bal32);
        st_cp32(codehash32, bufaddr(st_keb));
        return IfRes.Ok;
    }
    if_nonce = load64(r + ST_A_NONCE);
    st_cp32(bal32, r + ST_A_BAL);
    st_cp32(codehash32, r + ST_A_CH);
    return IfRes.Ok;
}

@refines(rs_set_account, rk_check_all) @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let h = st_want;
    st_want = 0;
    if st_eip161 == 1 && nonce == 0 && st_is_zero32(bal32) == 1 && st_eq(codehash32, bufaddr(st_keb), 32) == 1 {
        return state_delete_account(addr20);
    }
    if h != 0 && st_hint_acct(h, addr20) == 1 {
        if_rec = h;
        st_mem_rec(st_ar(h));
        st_hint_n = wadd(st_hint_n, 1);
    } else {
        if_rec = st_amk(addr20);
    }
    if if_rec == ST_FULL {
        return IfRes.Unavailable;
    }
    let a = st_ar(if_rec);
    st_jacct(a);
    store64(a + ST_A_EXISTS, 1);
    store64(a + ST_A_NONCE, nonce);
    st_cp32(a + ST_A_BAL, bal32);
    st_cp32(a + ST_A_CH, codehash32);
    st_dirty_a(a);
    return IfRes.Ok;
}

@span(addr20, 20, slot32, 32, out32, 32) fn bk_state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let s = 0;
    if st_want != 0 && st_hint_slot(st_want, addr20, slot32) == 1 {
        s = st_want;
        st_mem_rec(st_ar(load64(st_sr(s))));
        st_hint_n = wadd(st_hint_n, 1);
        st_want = 0;
    } else {
        st_want = 0;
        let a = st_aget(addr20);
        if a == 0 {
            st_zero32(out32);
            return IfRes.Ok;
        }
        s = st_sget(st_ar(a), slot32);
    }
    if s == 0 {
        st_zero32(out32);
        return IfRes.Ok;
    }
    st_cp32(out32, st_sr(s) + ST_S_VAL);
    return IfRes.Ok;
}

@refines(rs_sstore, rk_check_all) @span(addr20, 20, slot32, 32, val32, 32) fn bk_state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let h = st_want;
    st_want = 0;
    let a0 = 0;
    if h != 0 && st_hint_slot(h, addr20, slot32) == 1 {
        if_rec = h;
        a0 = load64(st_sr(h));
        st_mem_rec(st_ar(a0));
        st_hint_n = wadd(st_hint_n, 1);
    } else {
        a0 = st_amk(addr20);
        if a0 == ST_FULL {
            return IfRes.Unavailable;
        }
        if_rec = st_smk(st_ar(a0), slot32);
        if if_rec == ST_FULL {
            return IfRes.Unavailable;
        }
    }
    let a = st_ar(a0);
    let s = st_sr(if_rec);
    if load64(a + ST_A_EXISTS) == 1 && st_eq(s + ST_S_VAL, val32, 32) == 1 {
        return IfRes.Ok;
    }
    st_touch(a);
    st_jslot(s);
    st_cp32(s + ST_S_VAL, val32);
    st_dirty_s(s);
    return IfRes.Ok;
}

// bk_state_sstore of a slot whose trie key hslot32 the caller already
// hashed (TL_XE=3's new seen entries and ring slots, src-tl/xe/xe_nst.tl
// xn_wr_h): the record st_smk_h makes takes it, where bk_state_sstore
// would take it from bk_state_hslot_offer's memo; no record hint.
@span(addr20, 20, slot32, 32, val32, 32, hslot32, 32) fn bk_state_sstore_h(addr20: u64, slot32: u64, val32: u64, hslot32: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    st_want = 0;
    let a0 = st_amk(addr20);
    if a0 == ST_FULL {
        return IfRes.Unavailable;
    }
    if_rec = st_smk_h(st_ar(a0), slot32, hslot32);
    if if_rec == ST_FULL {
        return IfRes.Unavailable;
    }
    let a = st_ar(a0);
    let s = st_sr(if_rec);
    if load64(a + ST_A_EXISTS) == 1 && st_eq(s + ST_S_VAL, val32, 32) == 1 {
        return IfRes.Ok;
    }
    st_touch(a);
    st_jslot(s);
    st_cp32(s + ST_S_VAL, val32);
    st_dirty_s(s);
    return IfRes.Ok;
}

@span(codehash32, 32) fn bk_state_code(codehash32: CodeHash) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    if st_eq(codehash32, bufaddr(st_keb), 32) == 1 {
        if_code = st_kempty;
        if_code_len = 0;
        return IfRes.Ok;
    }
    if st_ctab == 0 {
        exit(81);
    }
    let ch = st_probe_c(st_ctab, st_ccap, codehash32);
    let e = st_cent(ch);
    if e == 0 && st_fetch == 1 {
        e = st_back(StBack.Code, codehash32, ch, 0);
    }
    if e == 0 {
        if_code = 0;
        if_code_len = 0;
        return IfRes.Invalid;
    }
    let r = st_cr(e);
    if_code = load64(r + 32);
    if_code_len = load64(r + 40);
    return IfRes.Ok;
}

// 1 when account record a already has exactly this code: empty code under
// the empty code hash, or the code table's entry for its code hash holding
// these bytes (every entry is stored under its bytes' keccak).
@span(a, ST_A_SIZE, code, code_len) fn st_code_same(a: u64, code: u64, code_len: Len) -> u64 {
    if load64(a + ST_A_EXISTS) == 0 {
        return 0;
    }
    if code_len == 0 {
        return st_eq(a + ST_A_CH, bufaddr(st_keb), 32);
    }
    if st_ctab == 0 {
        exit(81);
    }
    let e = st_cent(st_probe_c(st_ctab, st_ccap, a + ST_A_CH));
    if e == 0 {
        return 0;
    }
    let r = st_cr(e);
    if load64(r + 40) != code_len {
        return 0;
    }
    let c = st_cbuf(load64(r + 32), code_len);
    let i = 0;
    while i < code_len && i + 8 <= code_len fuel 17592186044416 {
        if load64(c + i) != load64(code + i) {
            return 0;
        }
        i = i + 8;
    }
    let j = 0;
    while i < code_len && j < 8 fuel 8 {
        if load8(c + i) != load8(code + i) {
            return 0;
        }
        i = i + 1;
        j = j + 1;
    }
    return 1;
}

@refines(rs_set_code, rk_check_all) @span(addr20, 20, code, code_len) fn bk_state_set_code(addr20: u64, code: u64, code_len: Len) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let a0 = st_amk(addr20);
    if a0 == ST_FULL {
        return IfRes.Unavailable;
    }
    let a = st_ar(a0);
    let ch = bufaddr(st_tb) + 320;
    if st_code_same(a, code, code_len) == 1 {
        // the account's code again (exec writes back every account it
        // loaded): its hash, without hashing the code again
        st_cp32(ch, a + ST_A_CH);
    } else {
        st_keccak256(code, code_len, ch);
    }
    if code_len > 0 {
        if st_ctab == 0 {
            exit(81);
        }
        let h = st_probe_c(st_ctab, st_ccap, ch);
        if st_cent(h) == 0 {
            let e = st_cnew_ent(ch, code_len, h);
            if e == ST_FULL {
                return IfRes.Unavailable;
            }
            rlp_copy(st_cbuf(load64(st_cr(e) + 32), code_len), code, code_len);
            if st_fetch == 1 {
                st_back(StBack.NewCode, e, 0, 0);
            }
            if st_cnewn < ST_CN_CAP && st_cnew != 0 {
                store64(st_cnew + 8 * st_cnewn, e);
                st_cnewn = st_cnewn + 1;
            }
        }
    }
    st_touch(a);
    st_jacct(a);
    st_cp32(a + ST_A_CH, ch);
    st_dirty_a(a);
    return IfRes.Ok;
}

// TIP-1108 config commitment (node/iface.tl): zero for a missing account.
// The tables only hold what this node wrote, so there is nothing to
// validate here (the extension rule applies where a leaf is decoded).
@span(addr20, 20, out32, 32) fn bk_state_config_commitment(addr20: u64, out32: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let a = st_aget(addr20);
    if a == 0 {
        st_zero32(out32);
        return IfRes.Ok;
    }
    let r = st_ar(a);
    if load64(r + ST_A_EXISTS) == 0 {
        st_zero32(out32);
        return IfRes.Ok;
    }
    st_cp32(out32, r + ST_A_CC);
    return IfRes.Ok;
}

@refines(rs_set_cc, rk_check_all) @span(addr20, 20, h32, 32) fn bk_state_set_config_commitment(addr20: u64, h32: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let a0 = st_amk(addr20);
    if a0 == ST_FULL {
        return IfRes.Unavailable;
    }
    let a = st_ar(a0);
    st_touch(a);
    st_jacct(a);
    st_cp32(a + ST_A_CC, h32);
    st_dirty_a(a);
    return IfRes.Ok;
}

// The account leaf's extension item (alloy-trie account-ext, Tempo's
// encode_config_commitment): nothing for a zero commitment, else the RLP
// string 0x00 || cc32 (0xa1, 0x00, 32 bytes). Returns the bytes written.
@span(p, 34, cc32, 32) fn st_put_ext(p: u64, cc32: u64) -> u64 {
    if st_is_zero32(cc32) == 1 {
        return 0;
    }
    store8(p, 0xa1);
    store8(p + 1, 0);
    st_cp32(p + 2, cc32);
    return 34;
}

// SELFDESTRUCT: remove addr20's account and all of its storage (see the
// header). A missing account is left alone.
@refines(rs_destroy, rk_check_all) @span(addr20, 20) fn bk_state_destroy(addr20: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    let a0 = st_aget(addr20);
    if a0 == 0 {
        return IfRes.Ok;
    }
    let a = st_ar(a0);
    if load64(a + ST_A_EXISTS) == 0 {
        return IfRes.Ok;
    }
    if st_fetch == 1 {
        // the stored slots first, so the loop below clears every one
        st_back(StBack.LoadAll, a, 1, 0);
    }
    st_jacct(a);
    store64(a + ST_A_EXISTS, 0);
    store64(a + ST_A_WIPED, 1);
    store64(a + ST_A_NONCE, 0);
    st_zero32(a + ST_A_BAL);
    st_cp32(a + ST_A_CH, bufaddr(st_keb));
    st_zero32(a + ST_A_CC);
    st_dirty_a(a);
    st_nwiped = wadd(st_nwiped, 1);
    if st_canary == 4 {
        return IfRes.Ok;
    }
    let s = load64(a + ST_A_SLOTS);
    let n = 0;
    while s != 0 && n < ST_LIST_MAX fuel ST_LIST_MAX {
        let r = st_sr(s);
        if st_is_zero32(r + ST_S_VAL) == 0 {
            st_jslot(r);
            st_zero32(r + ST_S_VAL);
            st_dirty_s(r);
        }
        s = load64(r + ST_S_NEXT);
        n = n + 1;
    }
    return IfRes.Ok;
}

// EIP-161: delete a touched empty account (and anything in its storage).
@span(addr20, 20) fn state_delete_account(addr20: u64) -> u64 {
    return bk_state_destroy(addr20);
}

@refines(rs_checkpoint, rk_check_all) @total fn state_checkpoint() -> u64 {
    st_jep = wadd(st_jep, 1);
    return st_jn;
}

@refines(rs_revert, rk_check_all) fn state_revert(cp: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    if cp > st_jn {
        return IfRes.Invalid;
    }
    while st_jn > cp fuel 1099511627776 {
        st_jn = st_jn - 1;
        st_undo(st_jent(st_jn));
    }
    st_jep = wadd(st_jep, 1);
    return IfRes.Ok;
}

// Around the forks of workers that never touch the tries (node/import.tl
// imp_px_start): store/mpt_mem.tl mm_fork_skip. The other state backends
// have no trie pool and do nothing.
fn state_fork_skip(on: u64) -> u64 {
    return mm_fork_skip(on);
}

// A forked builder (node/propose.tl pr_fx_child): its trie inserts copy
// the paths they change into fresh pages instead of writing the ones it
// shares with its parent (store/mpt_mem.tl mm_cow_mark), and its new slot
// entries go in the overlay (st_x_on): each in the big table cost the
// builder a copy-on-write fault and a 4 KiB copy on a random page of it
// (one a new slot, ~8% of a build's time at 60k tx/s offered).
fn state_cow_own() -> u64 { st_x_on(); return mm_cow_mark(); }

// The disk3 seam's early close (node/state_disk3.tl): nothing here.
fn state_root_pre() -> u64 {
    return 0;
}

@run @refines(rs_root, rk_check_all) @span(out32, 32) fn state_root(out32: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    if st_root_ok != 1 {
        if st_r3 == 1 {
            sr3_root();
        } else {
            st_root_mm();
        }
    }
    st_cp32(out32, bufaddr(st_rootb));
    return IfRes.Ok;
}

// The root from the mpt_mem tries: the dirty records inserted, the changed
// nodes hashed (st_rootb, st_root_ok).
fn st_root_mm() -> u64 {
    if wsub(wsub(mm_pp, mm_pool), mm_gap) > mm_pool_size() / 4 * 3 {
        st_compact();
    }
    let saved = mpt_node_max;
    mpt_node_max = 1024;
    st_sync();
    mm_root_node = st_atrie;
    mm_root(bufaddr(st_rootb));
    mpt_node_max = saved;
    st_root_ok = 1;
    return 0;
}

fn st_commit_one() -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    if st_nwiped > 0 {
        let j = 0;
        while j < st_jn fuel 1099511627776 {
            let r = st_jent(j);
            if load64(r) == 1 {
                store64(st_ar(load64(r + 8)) + ST_A_WIPED, 0);
            }
            j = j + 1;
        }
    }
    st_nwiped = 0;
    st_cnewn = 0;
    st_jn = 0;
    st_jep = wadd(st_jep, 1);
    st_in_block = 0;
    if st_fetch == 1 { st_back(StBack.Idle, 0, 0, 0); }
    return IfRes.Ok;
}

@refines(rs_abort, rk_check_all) fn bk_state_abort() -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    if st_canary == 2 && st_jn > 0 {
        st_jn = st_jn - 1;
    }
    state_revert(0);
    st_nwiped = 0;
    st_in_block = 0;
    return IfRes.Ok;
}

// --- incremental root (memory mode) -----------------------------------------

// 32 bytes at p as 64 nibbles at st_nibb.
// Four bytes at a time: each byte spread to a 16-bit lane, then its high
// nibble into the lane's low byte and its low nibble into the high byte.
@span(p, 32, return, 64) fn st_nibbles(p: u64) -> u64 {
    let nb = bufaddr(st_nibb);
    let w0 = load64(p);
    st_nib4(nb, w0 & 0xffffffff);
    st_nib4(nb + 8, w0 >> 32);
    let w1 = load64(p + 8);
    st_nib4(nb + 16, w1 & 0xffffffff);
    st_nib4(nb + 24, w1 >> 32);
    let w2 = load64(p + 16);
    st_nib4(nb + 32, w2 & 0xffffffff);
    st_nib4(nb + 40, w2 >> 32);
    let w3 = load64(p + 24);
    st_nib4(nb + 48, w3 & 0xffffffff);
    st_nib4(nb + 56, w3 >> 32);
    return nb;
}

@total @span(out, 8) fn st_nib4(out: u64, x: u64) -> u64 {
    x = (x | (x << 16)) & 0x0000ffff0000ffff;
    x = (x | (x << 8)) & 0x00ff00ff00ff00ff;
    store64(out, ((x >> 4) & 0x000f000f000f000f) | ((x & 0x000f000f000f000f) << 8));
    return 0;
}

// Slot record s's value as its trie leaf's RLP at st_tb + 512: its
// length, 0 for a zero value (out of the trie).
@span(s, ST_S_SIZE) fn st_slot_rlp(s: u64) -> u64 {
    let t = bufaddr(st_tb);
    let w = rlp_put_uint_be_s(t, 1024, 512, s + ST_S_VAL, 32);
    if w == 1 && load8(t + 512) == 0x80 {
        return 0;
    }
    return w;
}

// Slot record s into its account's storage trie (zero deletes).
@span(s, ST_S_SIZE) fn st_put_slot(s: u64) -> u64 {
    let t = bufaddr(st_tb);
    let a = st_ar(load64(s + ST_S_ACCT));
    let w = st_slot_rlp(s);
    mm_root_node = load64(a + ST_A_SNODE);
    mm_put(st_nibbles(s + ST_S_HSLOT), 64, st_sl(t, 4096, 512, w), w);
    store64(a + ST_A_SNODE, mm_root_node);
    return 0;
}

// The account leaf of existing record a at buf[off..] of the span
// buf[0..cap); returns its length. Its
// storage root comes from the storage trie root's cached reference, so an
// account whose storage did not change re-encodes nothing there.
@span(a, ST_A_SIZE, buf, cap) fn st_acct_enc(a: u64, buf: u64, cap: u64, off: Off) -> u64 {
    let t = bufaddr(st_tb);
    let sroot = t + 1024;
    mm_root_at(load64(a + ST_A_SNODE), sroot);
    // the payload in st_tb[1088..1280)
    let o = 1088;
    o = wadd(o, rlp_put_u64_s(t, 1280, o, load64(a + ST_A_NONCE)));
    o = wadd(o, rlp_put_uint_be_s(t, 1280, o, a + ST_A_BAL, 32));
    o = wadd(o, rlp_put_bytes_s(t, 1280, o, sroot, 32));
    o = wadd(o, rlp_put_bytes_s(t, 1280, o, a + ST_A_CH, 32));
    o = wadd(o, st_put_ext(st_sl(t, 1280, o, 34), a + ST_A_CC));
    let pl = wsub(o, 1088);
    return mpt_wrap_s(buf, cap, off, st_sl(t, 4096, 1088, pl), pl);
}

// Account record a into the account trie (missing deletes).
@span(a, ST_A_SIZE) fn st_put_acct(a: u64) -> u64 {
    let t = bufaddr(st_tb);
    if load64(a + ST_A_EXISTS) == 1 {
        let l = st_acct_enc(a, t, 1536, 1280);
        mm_root_node = st_atrie;
        mm_put(st_nibbles(a + ST_A_HKEY), 64, st_sl(t, 4096, 1280, l), l);
    } else {
        mm_root_node = st_atrie;
        mm_put(st_nibbles(a + ST_A_HKEY), 64, t + 1280, 0);
    }
    st_atrie = mm_root_node;
    return 0;
}

@span(s, ST_S_SIZE) fn st_pw_slot(s: u64) -> u64 {
    return mm_pw_add(load64(st_ar(load64(s + ST_S_ACCT)) + ST_A_SNODE), s + ST_S_HSLOT);
}

const ST_SYNC_POP = 256;      // pool bytes an insert may take (a new leaf)

// The dirty lists (st_init maps them).
@span(return, ST_D_B) fn st_da_s() -> u64 {
    if st_da == 0 {
        exit(81);
    }
    return st_da;
}

@span(return, ST_D_B) fn st_ds_s() -> u64 {
    if st_ds == 0 {
        exit(81);
    }
    return st_ds;
}

fn st_sync() -> u64 {
    st_tgen = wadd(st_tgen, 1);
    let i = 0;
    let dn = st_dsn;
    if dn > ST_D_CAP {
        exit(83);
    }
    let ds = st_sync_order(st_ds_s(), dn, ST_S_HSLOT);
    // the pool pages the inserts below may take, faulted in at once
    mm_prefault(wmul(ST_SYNC_POP, wadd(st_dsn, st_dan)));
    // prefetch walks MM_PW_D - 1 inserts ahead (mm_pw_add)
    mm_pw_reset();
    while i < dn && i < MM_PW_D fuel MM_PW_D {
        if i + 1 < MM_PW_D {
            st_pw_slot(st_sr(load64(ds + 8 * i)));
        }
        i = i + 1;
    }
    i = 0;
    while i < dn fuel ST_D_CAP {
        let ja = i + MM_PW_D - 1;
        if ja < dn {
            st_pw_slot(st_sr(load64(ds + 8 * ja)));
        }
        let s = st_sr(load64(ds + 8 * i));
        store64(s + ST_S_DIRTY, 0);
        st_put_slot(s);
        if st_canary != 3 {
            st_dirty_a(st_ar(load64(s + ST_S_ACCT)));
        }
        i = i + 1;
    }
    st_dsn = 0;
    // every changed storage trie's dirty nodes, hashed together
    mm_flush_begin();
    let an = st_dan;
    if an > ST_D_CAP {
        exit(83);
    }
    let dl = st_da_s();
    i = 0;
    while i < an fuel ST_D_CAP {
        let fa = st_ar(load64(dl + 8 * i));
        if load64(fa + ST_A_EXISTS) == 1 {
            mm_flush_add(load64(fa + ST_A_SNODE));
        }
        i = i + 1;
    }
    mm_flush_run();
    i = 0;
    let da = st_sync_order(dl, an, ST_A_HKEY);
    mm_pw_reset();
    while i < an && i < MM_PW_D fuel MM_PW_D {
        if i + 1 < MM_PW_D {
            mm_pw_add(st_atrie, st_ar(load64(da + 8 * i)) + ST_A_HKEY);
        }
        i = i + 1;
    }
    i = 0;
    while i < an fuel ST_D_CAP {
        let jb = i + MM_PW_D - 1;
        if jb < an {
            mm_pw_add(st_atrie, st_ar(load64(da + 8 * jb)) + ST_A_HKEY);
        }
        let a = st_ar(load64(da + 8 * i));
        store64(a + ST_A_DIRTY, 0);
        st_put_acct(a);
        i = i + 1;
    }
    st_dan = 0;
    return 0;
}

// The paths of slot records l[i..i + MM_PFW) (at most n) in their storage
// tries, and of account records into the account trie, walked together
// ahead of their inserts (mpt_mem.tl mm_pfw_go): prefetches only (the
// split-root processes' inserts, store/trie_async.tl).
@span(l, n * 8) fn st_pf_slots(l: u64, i: u64, n: u64) -> u64 {
    let j = i;
    let k = 0;
    while j < n && k < MM_PFW fuel MM_PFW {
        let s = st_sr(load64(l + 8 * j));
        mm_pfw_add(load64(st_ar(load64(s + ST_S_ACCT)) + ST_A_SNODE), s + ST_S_HSLOT);
        j = j + 1;
        k = k + 1;
    }
    mm_pfw_go();
    return 0;
}

@span(l, n * 8) fn st_pf_accts(l: u64, i: u64, n: u64) -> u64 {
    let j = i;
    let k = 0;
    while j < n && k < MM_PFW fuel MM_PFW {
        mm_pfw_add(st_atrie, st_ar(load64(l + 8 * j)) + ST_A_HKEY);
        j = j + 1;
        k = k + 1;
    }
    mm_pfw_go();
    return 0;
}

// The trie key of record e: a slot record's (off ST_S_HSLOT), else an
// account record's.
@span(return, 32) fn st_rkey(e: u64, off: Off) -> u64 {
    if off == ST_S_HSLOT {
        return st_sr(e) + ST_S_HSLOT;
    }
    return st_ar(e) + ST_A_HKEY;
}

// The n records at src in the order of their trie keys' first 12 bits (the
// key at offset off of each record: ST_S_HSLOT for slot records, else
// account records'), at st_dsrt, or src itself when n is small.
// Consecutive inserts then walk the trie's shared top levels while
// they are in the cache and its lower levels in address order (a trie
// loaded or compacted from sorted keys keeps neighbours close); the trie is
// the same in any order.
const ST_SYNC_SORT = 512;
@span(src, n * 8, return, n * 8) @pre(n <= ST_D_CAP) fn st_sync_order(src: u64, n: u64, off: Off) -> u64 {
    if n < ST_SYNC_SORT {
        return src;
    }
    if st_scnt == 0 || st_dsrt == 0 {
        exit(81);
    }
    st_zero(st_scnt, 8 * 4096);
    let j = 0;
    while j < n fuel ST_D_CAP {
        let r1 = st_rkey(load64(src + 8 * j), off);
        let b1 = (load8(r1) << 4) | (load8(r1 + 1) >> 4);
        store64(st_scnt + 8 * b1, wadd(load64(st_scnt + 8 * b1), 1));
        j = j + 1;
    }
    let acc = 0;
    j = 0;
    while j < 4096 fuel 4096 {
        let c = load64(st_scnt + 8 * j);
        store64(st_scnt + 8 * j, acc);
        acc = wadd(acc, c);
        j = j + 1;
    }
    j = 0;
    while j < n fuel ST_D_CAP {
        let e = load64(src + 8 * j);
        let r = st_rkey(e, off);
        let b = (load8(r) << 4) | (load8(r + 1) >> 4);
        let at = load64(st_scnt + 8 * b);
        store64(st_cell(st_dsrt, ST_D_CAP, at), e);
        store64(st_scnt + 8 * b, wadd(at, 1));
        j = j + 1;
    }
    return st_dsrt;
}

// Entry j of st_compact's slot lists st_srt / st_srt2 (halts past them).
@span(return, 8) fn st_srt_at(j: u64) -> u64 {
    if st_srt == 0 {
        exit(81);
    }
    return st_cell(st_srt, st_slim, j);
}

@span(return, 8) fn st_srt2_at(j: u64) -> u64 {
    if st_srt2 == 0 {
        exit(81);
    }
    return st_cell(st_srt2, st_slim, j);
}

// The slot records of account record a in st_srt, each marked clean when
// clean is 1; how many.
@span(a, ST_A_SIZE) fn st_list_slots(a: u64, clean: u64) -> u64 {
    let s = load64(a + ST_A_SLOTS);
    let n = 0;
    while s != 0 && n < ST_LIST_MAX fuel ST_LIST_MAX {
        let r = st_sr(s);
        if clean == 1 {
            store64(r + ST_S_DIRTY, 0);
        }
        store64(st_srt_at(n), s);
        n = n + 1;
        s = load64(r + ST_S_NEXT);
    }
    return n;
}

// The 16-bit group of slot record s's trie key.
@total @span(s, ST_S_SIZE) fn st_g16(s: u64) -> u64 {
    return (load8(s + ST_S_HSLOT) << 8) | load8(s + ST_S_HSLOT + 1);
}

// The n slot records at st_srt grouped by the first 16 bits of their trie
// key (a counting sort) into st_srt2.
fn st_group16(n: u64) -> u64 {
    if st_scnt == 0 {
        exit(81);
    }
    st_zero(st_scnt, ST_SCNT_B);
    let j = 0;
    while j < n && j < ST_LIST_MAX fuel ST_LIST_MAX {
        let b = st_g16(st_sr(load64(st_srt_at(j))));
        store64(st_scnt + 8 * b, wadd(load64(st_scnt + 8 * b), 1));
        j = j + 1;
    }
    let acc = 0;
    j = 0;
    while j < 65536 fuel 65536 {
        let c = load64(st_scnt + 8 * j);
        store64(st_scnt + 8 * j, acc);
        acc = wadd(acc, c);
        j = j + 1;
    }
    j = 0;
    while j < n && j < ST_LIST_MAX fuel ST_LIST_MAX {
        let s = load64(st_srt_at(j));
        let b = st_g16(st_sr(s));
        let at = load64(st_scnt + 8 * b);
        store64(st_srt2_at(at), s);
        store64(st_scnt + 8 * b, wadd(at, 1));
        j = j + 1;
    }
    return 0;
}

// The n slot records at st_srt into their account's storage trie. A large
// trie takes them grouped by the first 16 bits of their trie key (a
// counting sort), so the inserts of a group walk the same nodes below the
// top levels while those are in the cache; the trie is the same in any
// order.
const ST_SORT_MIN = 4096;
fn st_put_slots(n: u64) -> u64 {
    let j = 0;
    if n < ST_SORT_MIN {
        while j < n fuel ST_SORT_MIN {
            st_put_slot(st_sr(load64(st_srt_at(j))));
            j = j + 1;
        }
        return 0;
    }
    st_group16(n);
    while j < n && j < ST_LIST_MAX fuel ST_LIST_MAX {
        st_put_slot(st_sr(load64(st_srt2_at(j))));
        j = j + 1;
    }
    return 0;
}

// Rebuild every trie from the tables in a fresh mpt_mem pool (mpt_mem never
// frees: replaced values and nodes stay allocated). Safe at any point, also
// mid-block: the journal holds records, not trie nodes. state_root calls it
// when the pool is three quarters full. Memory mode only.
fn st_compact() -> u64 {
    st_tgen = wadd(st_tgen, 1);
    let saved = mpt_node_max;
    mpt_node_max = 1024;
    mm_reset();
    st_atrie = 0;
    st_dan = 0;
    st_dsn = 0;
    if st_need_hash == 1 {
        if st_par_w < 2 || st_sfd == 0 || st_par_hash(st_par_w) != 0 {
            st_hash_range(0, st_sn);
        }
        st_need_hash = 0;
    }
    if st_par_w > 1 && st_pcnt_on != 0 && st_compact_par() == 0 {
        let j = 0;
        while j < st_an && j < ST_LIST_MAX fuel ST_LIST_MAX {
            let pa = st_arec(j);
            if load64(pa + ST_A_EXISTS) == 1 {
                st_put_acct(pa);
            }
            j = j + 1;
        }
        mpt_node_max = saved;
        st_root_ok = 0;
        return 0;
    }
    mm_reset();
    // every storage trie first, then all of their dirty nodes hashed as
    // one flush (8 at a time across tries), then the accounts
    mm_flush_begin();
    let i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let a = st_arec(i);
        store64(a + ST_A_DIRTY, 0);
        store64(a + ST_A_SNODE, 0);
        let n = st_list_slots(a, 1);
        if load64(a + ST_A_EXISTS) == 1 {
            st_put_slots(n);
            mm_flush_add(load64(a + ST_A_SNODE));
        }
        i = i + 1;
    }
    mm_flush_run();
    i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let ta = st_arec(i);
        if load64(ta + ST_A_EXISTS) == 1 {
            st_put_acct(ta);
        }
        i = i + 1;
    }
    mpt_node_max = saved;
    st_root_ok = 0;
    return 0;
}

// --- parallel rebuild (memory mode, a snapshot load) ------------------------
// st_par_w > 1 workers (set by a loader that gave every account's slot count
// with st_load_count) make the next st_compact build the storage tries in
// forked processes: the node pool is mapped shared (a memfd) over
// [mm_pool, mm_pool + the regions) while they run, each worker inserts and
// hashes its tasks' tries in a region of its own, and the parent then maps
// the same pages private again (copy on write from here on, as for the
// forked replay chunks) and takes each trie's root from a shared result.
// A task is one account's trie, or one of the 16 subtries under the root
// branch of an account with ST_PAR_SPLIT slots or more (its keys without
// their first nibble: the same nodes as in the whole trie, whose root the
// parent makes as a branch over them), handed to the least loaded worker.
// The account trie is built after them in the parent. A failed worker (a
// full region) falls back to the serial build; the tries are the same.
// The tasks (4 words each: account, nibble (16: whole), owner, root) and
// then the workers' results (8 per worker, bytes used + 1, 0: failed) are a
// shared mapping of tsz bytes at tk, which st_compact_par passes along.
const ST_PAR_SPLIT = 65536;
var st_par_split: u64;      // the split size (0: ST_PAR_SPLIT; tests use small ones)
const ST_PAR_MAX = 64;
const ST_PAR_BPS = 640;     // pool bytes per slot a region gets (about 2x)
var st_par_w: u64;
var st_pcnt: u64;           // 8 per account record: its slot count
var st_pcnt_on: u64;        // 1 once a loader gave the counts
var st_tkn: u64;
var st_preg: [u64; 64];     // region starts
var st_plen: [u64; 64];
var st_ppid: [u64; 64];
var st_pload: [u64; 64];  // slots per worker

// A loader that leaves the slots' trie keys unhashed (st_need_hash, the
// parallel path) has them hashed by st_compact first: in st_par_w forked
// workers over contiguous ranges of the slot slab, which st_share_slab
// maps shared (a memfd) before the load's first slot, or here in one
// process. The slab is mapped private again after the rebuild.
var st_need_hash: u64;
var st_sfd: u64;            // the slab's memfd while shared (0: private)
var st_slen: u64;
var st_hsrc: u64;           // 3 x ST_HB words: keccak256_many's sources, lengths, results
const ST_HB = 4096;

// 0: the slot slab is shared until st_unshare_slab; 1: not (left private).
// The slab's whole pages: st_init's mapping, from a page boundary.
fn st_share_slab() -> u64 {
    if st_sfd != 0 || st_sn != 0 || st_sslab == 0 {
        return 1;
    }
    let len = (st_sbytes + 4095) / 4096 * 4096;
    let fd = st_shm_over(st_sslab, len, 0x62616c7374736c74);
    if fd == 0 {
        return 1;
    }
    st_sfd = fd;
    st_slen = len;
    return 0;
}

fn st_unshare_slab() -> u64 {
    if st_sfd == 0 || st_sslab == 0 {
        return 0;
    }
    // MAP_PRIVATE | MAP_FIXED | MAP_NORESERVE: the same pages, copy on write
    st_shm_back(st_sslab, st_slen, st_sfd);
    if st_nocow == 1 && st_sn > 0 {
        // TL_NOCOW: every loaded record's page mapped now (MADV_POPULATE_READ), not one fault per
        // 64 KiB as blocks first read them, and one page written so the mapping has its anonymous
        // side and forks copy its page tables: the root verifier and TL_PARX workers fault none in
        mm_madv(st_sslab, wmul(ST_S_SIZE, st_sn), 22);
        let s = st_srec(0);
        store64(s + ST_S_NEXT, load64(s + ST_S_NEXT));
    }
    st_sfd = 0;
    return 0;
}

// keccak(slot) into the slot records lo..hi of the slab.
@span(return, ST_HB_B) fn st_hb() -> u64 {
    if st_hsrc == 0 {
        exit(81);
    }
    return st_hsrc;
}

@run(report) fn st_hash_range(lo: u64, hi: u64) -> u64 {
    let hs = st_hb();
    let i = lo;
    let it = 0;
    while i < hi && it < ST_LIST_MAX fuel ST_LIST_MAX {
        let m = hi - i;
        if m > ST_HB {
            m = ST_HB;
        }
        let q = 0;
        while q < m fuel ST_HB {
            let s = st_srec(wadd(i, q));
            store64(hs + 8 * q, s + ST_S_RAW);
            store64(hs + 8 * ST_HB + 8 * q, 32);
            store64(hs + 16 * ST_HB + 8 * q, s + ST_S_HSLOT);
            q = q + 1;
        }
        keccak256_many(m, hs, hs + 8 * ST_HB, hs + 16 * ST_HB);
        i = wadd(i, m);
        it = it + 1;
    }
    return 0;
}

// wait4(2) on pid, again after each EINTR; its status word (0: none).
fn st_wait(pid: u64) -> u64 {
    let st = bufaddr(st_tb) + 1600;
    store64(st, 0);
    let k = 0;
    while k < 1048576 && syscall6(61, pid, st, 0, 0, 0, 0) == wsub(0, 4) fuel 1048576 {
        k = k + 1;
    }
    return load64(st);
}

// 0: every slot hashed by nw workers.
@nondeterministic("forks the slot-key hashing workers (getpid, fork, exit_group inline); each hashes a fixed contiguous range of the slot slab and a failed worker makes the caller hash in one process, so the keys are the same") fn st_par_hash(nw0: u64) -> u64 {
    let nw = nw0;
    if nw > ST_PAR_MAX {
        nw = ST_PAR_MAX;
    }
    if nw == 0 {
        return 1;
    }
    let ok = 1;
    let w = 0;
    let me = syscall6(39, 0, 0, 0, 0, 0, 0);
    while w < nw fuel ST_PAR_MAX {
        let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
        if pid == 0 {
            st_pdeath(me);
            st_hash_range(wmul(st_sn, w) / nw, wmul(st_sn, w + 1) / nw);
            syscall6(231, 0, 0, 0, 0, 0, 0);
        }
        if slt(pid, 0) == 1 {
            ok = 0;
            st_ppid[w] = 0;
        } else {
            st_ppid[w] = pid;
        }
        w = w + 1;
    }
    w = 0;
    while w < nw fuel ST_PAR_MAX {
        if st_ppid[w] != 0 {
            if (st_wait(st_ppid[w]) & 65535) != 0 {
                ok = 0;
            }
        }
        w = w + 1;
    }
    return 1 - ok;
}

@span(return, 8) fn st_pcnt_at(i: u64) -> u64 {
    if st_pcnt == 0 {
        exit(81);
    }
    return st_cell(st_pcnt, st_alim, i);
}

// Account record a has k slots (a loader, for st_compact_par).
fn st_load_count(a: u64, k: u64) -> u64 {
    store64(st_pcnt_at(wsub(a, st_aslab) / ST_A_SIZE), k);
    st_pcnt_on = 1;
    return 0;
}

// Task t of the tasks at tk (tsz bytes).
@span(tk, tsz, return, 32) fn st_task(tk: u64, tsz: u64, t: u64) -> u64 {
    return st_sl(tk, tsz, wmul(32, t), 32);
}

// Slots of account a whose trie key's first nibble is in mask (bit g) into
// subtries keyed by the other 63 nibbles; task t0 + g gets subtrie g's root.
@span(a, ST_A_SIZE, tk, tsz) fn st_put_sub(a: u64, mask: u64, t0: u64, tk: u64, tsz: u64) -> u64 {
    let n = 0;
    let s = load64(a + ST_A_SLOTS);
    let k = 0;
    while s != 0 && k < ST_LIST_MAX fuel ST_LIST_MAX {
        let r = st_sr(s);
        if ((mask >> (load8(r + ST_S_HSLOT) >> 4)) & 1) == 1 {
            store64(st_srt_at(n), s);
            n = wadd(n, 1);
        }
        s = load64(r + ST_S_NEXT);
        k = k + 1;
    }
    // grouped by the first 16 bits of the key (so by the first nibble)
    st_group16(n);
    let t = bufaddr(st_tb);
    let cur = 16;
    mm_root_node = 0;
    let j = 0;
    while j < n && j < ST_LIST_MAX fuel ST_LIST_MAX {
        let s2 = st_sr(load64(st_srt2_at(j)));
        let g = load8(s2 + ST_S_HSLOT) >> 4;
        if g != cur {
            if cur != 16 {
                store64(st_task(tk, tsz, wadd(t0, cur)) + 24, mm_root_node);
            }
            cur = g;
            mm_root_node = 0;
        }
        let w = st_slot_rlp(s2);
        mm_put(st_nibbles(s2 + ST_S_HSLOT) + 1, 63, st_sl(t, 4096, 512, w), w);
        j = j + 1;
    }
    if cur != 16 {
        store64(st_task(tk, tsz, wadd(t0, cur)) + 24, mm_root_node);
    }
    return 0;
}

// Worker w: its tasks' tries in its region, hashed in one flush; its bytes
// used + 1 into pres (8 per worker).
@run(report) @span(tk, tsz, pres, 8 * ST_PAR_MAX) @pre(w < ST_PAR_MAX) fn st_par_work(w: u64, tk: u64, tsz: u64, pres: u64) -> u64 {
    mm_pp = st_preg[w];
    mm_hw = mm_pp;
    mm_lim = wadd(mm_pp, st_plen[w]);
    mm_flush_begin();
    let t = 0;
    let it = 0;
    while t < st_tkn && it < ST_LIST_MAX fuel ST_LIST_MAX {
        it = it + 1;
        let e = st_task(tk, tsz, t);
        let a = st_ar(load64(e));
        if load64(e + 8) == 16 {
            if load64(e + 16) == w {
                store64(a + ST_A_SNODE, 0);
                st_put_slots(st_list_slots(a, 0));
                store64(e + 24, load64(a + ST_A_SNODE));
                mm_flush_add(load64(a + ST_A_SNODE));
            }
            t = t + 1;
        } else {
            // the 16 tasks of a split account, together
            let mask = 0;
            let g = 0;
            while g < 16 fuel 16 {
                if load64(st_task(tk, tsz, wadd(t, g)) + 16) == w {
                    mask = mask | (1 << g);
                }
                g = g + 1;
            }
            if mask != 0 {
                st_put_sub(a, mask, t, tk, tsz);
                g = 0;
                while g < 16 fuel 16 {
                    let r = load64(st_task(tk, tsz, wadd(t, g)) + 24);
                    if ((mask >> g) & 1) == 1 && r != 0 {
                        mm_flush_add(r);
                    }
                    g = g + 1;
                }
            }
            t = wadd(t, 16);
        }
    }
    mm_flush_run();
    store64(pres + 8 * w, wadd(wsub(mm_pp, st_preg[w]), 1));
    return 0;
}

// 0 done; 1 not done (nothing changed that st_compact does not redo).
// Once a process (a snapshot load's rebuild): a later call is not done, so
// st_compact builds serially.
var st_par_ran: u64;
@nondeterministic("forks the parallel storage-trie rebuild workers (getpid, fork, exit_group inline); tasks go to workers by a fixed least-loaded order over the account records, roots come from each trie's contents, and a failed worker falls back to the serial build") @once fn st_compact_par() -> u64 {
    if st_par_ran == 1 {
        return 1;
    }
    st_par_ran = 1;
    let nw = st_par_w;
    if nw > ST_PAR_MAX {
        nw = ST_PAR_MAX;
    }
    if nw < 1 {
        return 1;
    }
    let split = st_par_split;
    if split == 0 {
        split = ST_PAR_SPLIT;
    }
    // the tasks
    let nt = 0;
    let i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let ca = st_arec(i);
        let ck = load64(st_pcnt_at(i));
        store64(ca + ST_A_DIRTY, 0);
        store64(ca + ST_A_SNODE, 0);
        if load64(ca + ST_A_EXISTS) == 1 && ck > 0 {
            if ck >= split {
                nt = wadd(nt, 16);
            } else {
                nt = wadd(nt, 1);
            }
        }
        i = i + 1;
    }
    // MAP_SHARED | MAP_ANONYMOUS
    let tsz = wadd(wmul(32, nt), 8 * ST_PAR_MAX + 64);
    let tk = st_shmap(tsz);
    if tk == 0 {
        return 1;
    }
    let pres = st_sl(tk, tsz, wmul(32, nt), 8 * ST_PAR_MAX);
    let w = 0;
    while w < nw fuel ST_PAR_MAX {
        st_pload[w] = 0;
        w = w + 1;
    }
    // each task to the least loaded worker, in record order
    st_tkn = 0;
    i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let a = st_arec(i);
        let k = load64(st_pcnt_at(i));
        if load64(a + ST_A_EXISTS) == 1 && k > 0 {
            let parts = 1;
            if k >= split {
                parts = 16;
            }
            let g = 0;
            while g < parts fuel 16 {
                let best = 0;
                let bl = st_pload[0];
                w = 1;
                while w < nw fuel ST_PAR_MAX {
                    if st_pload[w] < bl {
                        best = w;
                        bl = st_pload[w];
                    }
                    w = w + 1;
                }
                if best >= ST_PAR_MAX {
                    exit(81);
                }
                st_pload[best] = wadd(bl, wadd(k / parts, 1));
                let e = st_task(tk, tsz, st_tkn);
                store64(e, a);
                if parts == 1 {
                    store64(e + 8, 16);
                } else {
                    store64(e + 8, g);
                }
                store64(e + 16, best);
                store64(e + 24, 0);
                st_tkn = wadd(st_tkn, 1);
                g = g + 1;
            }
        }
        i = i + 1;
    }
    // the regions, at most the pool (mm_pool_size) in all
    let tot = 0;
    w = 0;
    while w < nw fuel ST_PAR_MAX {
        st_preg[w] = wadd(mm_pool, tot);
        let len = wadd(wmul(st_pload[w], ST_PAR_BPS), 16777216) / 2097152 * 2097152;
        st_plen[w] = len;
        tot = wadd(tot, len);
        w = w + 1;
    }
    if tot > mm_pool_size() {
        st_unmap(tk, tsz);
        return 1;
    }
    // a memfd mapped shared over the pool's start
    let fd = st_shm_over(mm_pool, tot, 0x6c6f6f706d6d6c74);
    if fd == 0 {
        st_unmap(tk, tsz);
        return 1;
    }
    let ok = 1;
    w = 0;
    let me = syscall6(39, 0, 0, 0, 0, 0, 0);
    while w < nw fuel ST_PAR_MAX {
        let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
        if pid == 0 {
            st_pdeath(me);
            st_par_work(w, tk, tsz, pres);
            syscall6(231, 0, 0, 0, 0, 0, 0);
        }
        if slt(pid, 0) == 1 {
            ok = 0;
            st_ppid[w] = 0;
        } else {
            st_ppid[w] = pid;
        }
        w = w + 1;
    }
    w = 0;
    while w < nw fuel ST_PAR_MAX {
        if st_ppid[w] != 0 {
            if (st_wait(st_ppid[w]) & 65535) != 0 || load64(pres + 8 * w) == 0 {
                ok = 0;
            }
        }
        w = w + 1;
    }
    // the same pages private again: MAP_PRIVATE | MAP_FIXED | MAP_NORESERVE
    st_shm_back(mm_pool, tot, fd);
    if ok == 0 {
        // the pool past tot is untouched; mm_reset in st_compact starts over
        mm_hw = wadd(mm_pool, tot);
        st_unmap(tk, tsz);
        return 1;
    }
    // the parent's allocations after the last region's used bytes
    let gap = 0;
    w = 0;
    let nm = nw - 1;
    while w < nm fuel ST_PAR_MAX {
        gap = wadd(gap, wsub(st_plen[w], wsub(load64(pres + 8 * w), 1)));
        w = w + 1;
    }
    let last = nw - 1;
    mm_pp = wsub(wadd(st_preg[last], load64(pres + 8 * last)), 1);
    mm_gap = gap;
    if st_nocow == 1 {
        // TL_NOCOW: the regions' nodes mapped now (MADV_POPULATE_READ), as
        // for the slot slab (st_unshare_slab): otherwise this process and
        // every one it forks (the root processes, store/trie_async.tl)
        // fault each 64 KiB of the memfd's pages in as a flush first reads
        // them; one word written gives the mapping its anonymous side, so
        // forks copy these page tables
        w = 0;
        while w < nw fuel ST_PAR_MAX {
            let u = wadd(wsub(load64(pres + 8 * w), 1), 4095) / 4096 * 4096;
            if u > 0 {
                mm_madv(st_preg[w], u, 22);
            }
            w = w + 1;
        }
        let p0 = mm_at(mm_pool, 8);
        store64(p0, load64(p0));
    }
    if mm_hw < wadd(mm_pool, tot) {
        mm_hw = wadd(mm_pool, tot);
    }
    // every storage trie's root: a whole trie's, or a branch over 16 subtries
    mm_flush_begin();
    let t = 0;
    let it = 0;
    while t < st_tkn && it < ST_LIST_MAX fuel ST_LIST_MAX {
        it = it + 1;
        let te = st_task(tk, tsz, t);
        let ra = st_ar(load64(te));
        if load64(te + 8) == 16 {
            store64(ra + ST_A_SNODE, load64(te + 24));
            t = t + 1;
        } else {
            let all = 1;
            let g = 0;
            while g < 16 fuel 16 {
                if load64(st_task(tk, tsz, wadd(t, g)) + 24) == 0 {
                    all = 0;
                }
                g = g + 1;
            }
            if all == 1 {
                let b = mm_node(MmKind.Branch);
                g = 0;
                while g < 16 fuel 16 {
                    mm_set(b, MM_CH + g, load64(st_task(tk, tsz, wadd(t, g)) + 24));
                    g = g + 1;
                }
                mm_set(b, MM_DM, 65535);
                store64(ra + ST_A_SNODE, b);
            } else {
                // a nibble with no slot: the whole trie here
                store64(ra + ST_A_SNODE, 0);
                st_put_slots(st_list_slots(ra, 0));
            }
            mm_flush_add(load64(ra + ST_A_SNODE));
            t = wadd(t, 16);
        }
    }
    mm_flush_run();
    st_unmap(tk, tsz);
    return 0;
}

// The same root recomputed from scratch over the tables (state_root.tl).
@span(out32, 32) fn state_root_full(out32: u64) -> u64 {
    if st_ready == 0 {
        return IfRes.Unavailable;
    }
    sr_begin();
    let i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        let a = st_arec(i);
        if load64(a + ST_A_EXISTS) == 1 {
            sr_account(a + ST_A_ADDR, load64(a + ST_A_NONCE), a + ST_A_BAL, a + ST_A_CH);
            sr_account_ext(a + ST_A_CC);
            let s = load64(a + ST_A_SLOTS);
            let n = 0;
            while s != 0 && n < ST_LIST_MAX fuel ST_LIST_MAX {
                let r = st_sr(s);
                sr_slot(r + ST_S_RAW, r + ST_S_VAL);
                s = load64(r + ST_S_NEXT);
                n = n + 1;
            }
        }
        i = i + 1;
    }
    sr_root(out32);
    return IfRes.Ok;
}

// Counts for reports: accounts and slot records held, writes refused.
@halts("unreviewed") fn st_stats_accounts() -> u64 { return st_an; }
@total fn st_stats_slots() -> u64 { return st_sn; }
@total fn st_stats_full() -> u64 { return st_n_full; }

// The disk store's hook: no build links a store under this file (st_fetch
// stays 0), so st_back is never called; node/val_rpc.tl and
// node/state_full.tl name it. (The persistence hooks st_persist_root,
// st_persist_block and st_persist_abort, and st_pmode, were datadir v1's and
// disk2's, both deleted.)
fn st_back(op: StBack, x: u64, y: u64, z: u64)-> ! {
    exit(88);
    return 0;
}

// Clear the cell of table tab (cap) holding record e (its key the kl bytes
// at e): scans from its home cell without stopping at holes, so cells can
// be cleared in any order.
@span(tab, cap * 8, e, kl) @pre(kl <= 64) fn st_unlink(tab: u64, cap: u64, e: u64, kl: u64) -> u64 {
    let m = wsub(cap, 1);
    let h = st_hidx(e, kl) & m;
    let n = 0;
    while n < cap fuel 17592186044416 {
        if h >= cap {
            return 0;
        }
        if load64(tab + 8 * h) == e {
            store64(tab + 8 * h, 0);
            return 0;
        }
        h = wadd(h, 1) & m;
        n = n + 1;
    }
    return 0;
}

// Back to an empty state, reusing every slab and table (a store reopened
// in the same process, as the crash DST does after each power loss):
// clears only the table cells the records use.
fn st_tab_reset() -> u64 {
    if st_ready == 0 {
        return st_init();
    }
    st_q_flush();
    if st_atab == 0 || st_stab == 0 || st_ctab == 0 {
        exit(81);
    }
    let i = 0;
    while i < st_an && i < ST_LIST_MAX fuel ST_LIST_MAX {
        st_unlink(st_atab, st_acap, st_arec(i), 32);
        i = i + 1;
    }
    i = 0;
    while i < st_sn && i < ST_LIST_MAX fuel ST_LIST_MAX {
        st_unlink(st_stab, st_scap, st_srec(i), 40);
        i = i + 1;
    }
    i = 0;
    while i < st_cn && i < ST_LIST_MAX fuel ST_LIST_MAX {
        st_unlink(st_ctab, st_ccap, st_crec(i), 32);
        i = i + 1;
    }
    st_an = 0;
    st_sn = 0;
    st_cn = 0;
    st_cbn = 0;
    st_jn = 0;
    st_jep = wadd(st_jep, 1);
    st_mem_a = 0;
    st_dan = 0;
    st_dsn = 0;
    st_cnewn = 0;
    st_nwiped = 0;
    mm_reset();
    st_atrie = 0;
    st_tgen = wadd(st_tgen, 1);
    st_root_ok = 0;
    st_in_block = 0;
    st_number = 0;
    return 0;
}

// Loaders for state_open: an existing account (its trie key already known,
// so no hashing), a slot of account record a, a code blob. No journal, no
// dirty marks: the caller runs st_load_done() once everything is loaded.
// Each returns ST_FULL (0) when its slab is used up.
@span(addr20, 20, hkey32, 32, bal32, 32, ch32, 32) fn st_load_acct(addr20: u64, hkey32: u64, nonce: Nonce, bal32: u64, ch32: u64) -> u64 {
    st_akey(addr20);
    if st_atab == 0 {
        exit(81);
    }
    let h = st_probe_a(st_atab, st_acap, bufaddr(st_tb));
    let e = st_aent(h);
    if e == 0 {
        e = st_anew(h);
        if e == ST_FULL {
            return ST_FULL;
        }
    }
    let r = st_ar(e);
    st_cp32(r + ST_A_HKEY, hkey32);
    store64(r + ST_A_EXISTS, 1);
    store64(r + ST_A_NONCE, nonce);
    st_cp32(r + ST_A_BAL, bal32);
    st_cp32(r + ST_A_CH, ch32);
    st_zero32(r + ST_A_CC);
    return e;
}

// The config commitment of a record st_load_acct returned (loaders only:
// no journal, no dirty mark).
@span(cc32, 32) fn st_load_cc(e: u64, cc32: u64) -> u64 {
    st_cp32(st_ar(e) + ST_A_CC, cc32);
    return 0;
}

@span(slot32, 32, hslot32, 32, val32, 32) fn st_load_slot(a: u64, slot32: u64, hslot32: u64, val32: u64) -> u64 {
    let ar = st_ar(a);
    let k = st_skey(ar, slot32);
    let c = st_sfind(k, 1);
    let e = load64(c);
    if e == 0 {
        e = st_snew(ar, slot32, c);
        if e == ST_FULL {
            return ST_FULL;
        }
    }
    let s = st_sr(e);
    st_cp32(s + ST_S_HSLOT, hslot32);
    st_cp32(s + ST_S_VAL, val32);
    return e;
}

// A code entry of len bytes for hash ch32; returns where to copy the code,
// 0 when full.
@span(ch32, 32) fn st_load_code(ch32: u64, len: Len) -> u64 {
    if st_ctab == 0 {
        exit(81);
    }
    let h = st_probe_c(st_ctab, st_ccap, ch32);
    let e = st_cent(h);
    if e != 0 {
        return load64(st_cr(e) + 32);
    }
    e = st_cnew_ent(ch32, len, h);
    if e == ST_FULL {
        return 0;
    }
    return load64(st_cr(e) + 32);
}

// Loading done: block number; memory mode rebuilds every trie.
fn st_load_done(number: BlockNum) -> u64 {
    // r3's posted root read before the rebuild rewrites the tries its
    // workers read (store/state_r3.tl)
    if st_r3 == 1 {
        sr3_wait();
    }
    st_number = number;
    st_jn = 0;
    st_jep = wadd(st_jep, 1);
    st_in_block = 0;
    st_compact();
    st_unshare_slab();
    st_root_ok = 0;
    // r3's state is not the loaded one: it starts again over these tries
    if st_r3 == 1 {
        sr3_rebase();
    }
    return 0;
}

// --- deltas (memory mode): what changed since a point --------------------
// st_track_begin() starts recording every account and slot record a write
// or revert marks dirty (st_dirty_a / st_dirty_s) and the code entries
// created from now on; node/snap.tl writes them as a delta snapshot, and
// st_delta_acct / st_delta_slot apply one over the same base state, as
// writes the next state_root folds into the tries.

// (the bitmaps: st_init maps them)
@total fn st_track_begin() -> u64 {
    st_trk = 1;
    st_trk_cn = st_cn;
    return 0;
}

// Account addr20's fields as given (exists 0: missing), marked dirty; the
// record, 0 when the slab is full.
@span(addr20, 20, bal32, 32, ch32, 32, cc32, 32) fn st_delta_acct(addr20: u64, exists: u64, nonce: Nonce, bal32: u64, ch32: u64, cc32: u64) -> u64 {
    let a0 = st_amk(addr20);
    if a0 == ST_FULL {
        return 0;
    }
    let a = st_ar(a0);
    store64(a + ST_A_EXISTS, exists);
    store64(a + ST_A_NONCE, nonce);
    st_cp32(a + ST_A_BAL, bal32);
    st_cp32(a + ST_A_CH, ch32);
    st_cp32(a + ST_A_CC, cc32);
    st_dirty_a(a);
    return a0;
}

// Slot slot32 of account record a set to val32 (zero: out of the trie),
// marked dirty; 0 when the slab is full.
@span(slot32, 32, val32, 32) fn st_delta_slot(a: u64, slot32: u64, val32: u64) -> u64 {
    let ar = st_ar(a);
    let s0 = st_smk(ar, slot32);
    if s0 == ST_FULL {
        return 0;
    }
    let s = st_sr(s0);
    st_cp32(s + ST_S_VAL, val32);
    st_dirty_s(s);
    st_dirty_a(ar);
    return s0;
}

// --- memory images (memory mode) ---------------------------------------------
// With st_fix, the state between blocks is its regions' used bytes plus a
// few words: st_img_words(w) writes ST_IMG_W words at w (the layout's
// fingerprint, the globals, then each region's address and used bytes),
// node/snap.tl writes the regions after them; a process whose fingerprint
// matches (st_img_same) reads or maps (st_img_mapped) the regions back
// over its own and st_img_take sets the globals. Nothing is parsed, hashed or rebuilt: the tries come
// back with their cached references, and the state root the caller then
// asks for is the account trie root's. ST_IMG_VER changes with the meaning
// of any record or node word (the sizes alone are in the fingerprint).
const ST_IMG_VER = 1;
const ST_IMG_FP = 16;     // fingerprint words
const ST_IMG_G = 16;      // globals
const ST_IMG_R = 8;       // regions: account and slot tables and slabs, code table, slab and bytes, node pool
const ST_IMG_W = 64;      // ST_IMG_FP + ST_IMG_G + 2 * ST_IMG_R
const ST_IMG_B = 512;     // 8 * ST_IMG_W

// 1 for the regions an image load maps (copy on write, faulted in from
// the page cache as blocks touch them) instead of reading: the slot slab
// and the node pool, the bulk of it; the tables, probed at random, are
// read into their huge-page memory.
@total fn st_img_mapped(r: u64) -> u64 {
    if r == 3 || r == 7 {
        return 1;
    }
    return 0;
}

// 1 when the state can be imaged now: fixed addresses, memory mode,
// between blocks, every trie hashed and nothing dirty.
@total fn st_img_ready() -> u64 {
    if st_ready == 0 || st_fix == 0 || st_in_block != 0 || st_sfd != 0 {
        return 0;
    }
    if st_jn != 0 || st_dan != 0 || st_dsn != 0 || st_root_ok != 1 {
        return 0;
    }
    return 1;
}

@total @span(w, 128) fn st_img_fp(w: u64) -> u64 {
    store64(w, ST_IMG_VER);
    store64(w + 8, ST_A_SIZE);
    store64(w + 16, ST_S_SIZE);
    store64(w + 24, ST_C_SIZE);
    store64(w + 32, st_acap);
    store64(w + 40, st_scap);
    store64(w + 48, st_ccap);
    store64(w + 56, st_cfg_acc);
    store64(w + 64, st_cfg_slots);
    store64(w + 72, st_cfg_codes);
    store64(w + 80, st_cfg_cbytes);
    store64(w + 88, mm_map());
    store64(w + 96, ST_FIX);
    store64(w + 104, st_fix);
    store64(w + 112, 0);
    store64(w + 120, 0);
    return 0;
}

@span(w, ST_IMG_B) fn st_img_words(w: u64) -> u64 {
    st_q_flush();
    st_img_fp(w);
    let g = w + 8 * ST_IMG_FP;
    store64(g, st_an);
    store64(g + 8, st_sn);
    store64(g + 16, st_cn);
    store64(g + 24, st_cbn);
    store64(g + 32, st_atrie);
    store64(g + 40, st_number);
    store64(g + 48, st_jep);
    store64(g + 56, mm_pp);
    // the pool past mm_pp is written as zero (mm_node reads a fresh node
    // there as zeroed), so the image ends at mm_pp
    store64(g + 64, mm_pp);
    store64(g + 72, mm_gap);
    st_cp32(g + 80, bufaddr(st_rootb));
    store64(g + 112, 0);
    store64(g + 120, 0);
    let r = g + 8 * ST_IMG_G;
    store64(r, st_atab);
    store64(r + 8, 8 * st_acap);
    store64(r + 16, st_aslab);
    store64(r + 24, wmul(ST_A_SIZE, st_an));
    store64(r + 32, st_stab);
    store64(r + 40, 8 * st_scap);
    store64(r + 48, st_sslab);
    store64(r + 56, wmul(ST_S_SIZE, st_sn));
    store64(r + 64, st_ctab);
    store64(r + 72, 8 * st_ccap);
    store64(r + 80, st_cslab);
    store64(r + 88, wmul(ST_C_SIZE, st_cn));
    store64(r + 96, st_cbytes);
    store64(r + 104, st_cbn);
    store64(r + 112, mm_pool);
    store64(r + 120, 0);
    if mm_pp > mm_pool {
        store64(r + 120, mm_pp - mm_pool);
    }
    return 0;
}

// 0 when the words at w were written by this layout, into an empty state
// whose regions are where they say and big enough; 1 otherwise.
@span(w, ST_IMG_B) fn st_img_same(w: u64) -> u64 {
    if st_ready == 0 || st_fix == 0 || st_an != 0 || st_sn != 0 || st_cn != 0 {
        return 1;
    }
    let mine = bufaddr(st_tb) + 2048;
    st_img_words(mine);
    let i = 0;
    while i < ST_IMG_FP fuel ST_IMG_FP {
        if load64(w + 8 * i) != load64(mine + 8 * i) {
            return 1;
        }
        i = i + 1;
    }
    let r = 8 * (ST_IMG_FP + ST_IMG_G);
    i = 0;
    while i < ST_IMG_R fuel ST_IMG_R {
        if load64(w + r + 16 * i) != load64(mine + r + 16 * i) {
            return 1;
        }
        i = i + 1;
    }
    let g = w + 8 * ST_IMG_FP;
    if load64(g) > st_cfg_acc || load64(g + 8) > st_cfg_slots || load64(g + 16) > st_cfg_codes || load64(g + 24) > st_cfg_cbytes {
        return 1;
    }
    if load64(g + 56) < mm_pool || load64(g + 64) < load64(g + 56) || load64(g + 64) > wadd(mm_pool, mm_map()) {
        return 1;
    }
    return 0;
}

// The globals of the words at w (st_img_same 0), once the regions are
// mapped; the root is computed again by the next state_root.
@span(w, ST_IMG_B) fn st_img_take(w: u64) -> u64 {
    let g = w + 8 * ST_IMG_FP;
    st_an = load64(g);
    st_sn = load64(g + 8);
    st_cn = load64(g + 16);
    st_cbn = load64(g + 24);
    st_atrie = load64(g + 32);
    st_tgen = wadd(st_tgen, 1);
    st_number = load64(g + 40);
    st_jep = wadd(load64(g + 48), 1);
    mm_pp = load64(g + 56);
    mm_hw = load64(g + 64);
    mm_gap = load64(g + 72);
    mm_lim = wadd(mm_pool, mm_map());
    mm_root_node = 0;
    // the rest of mm_pp's page came from the image: zero, as past mm_hw
    let n = wsub(4096, mm_pp & 4095) & 4095;
    if n > 0 {
        st_zero8(mm_at(mm_pp, n), n);
    }
    st_mem_a = 0;
    st_jn = 0;
    st_dan = 0;
    st_dsn = 0;
    st_cnewn = 0;
    st_nwiped = 0;
    st_in_block = 0;
    st_root_ok = 0;
    // the image's tries hold its state, r3 does not
    if st_r3 == 1 {
        sr3_rebase();
    }
    return 0;
}

// n bytes at p zeroed, one at a time (n below a page).
@span(p, n) @pre(n <= 4096) fn st_zero8(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

// st_delta_slot with the slot's trie key hslot32 given.
@span(slot32, 32, hslot32, 32, val32, 32) fn st_delta_slot_h(a: u64, slot32: u64, hslot32: u64, val32: u64) -> u64 {
    let ar = st_ar(a);
    let s0 = st_smk_h(ar, slot32, hslot32);
    if s0 == ST_FULL {
        return 0;
    }
    let s = st_sr(s0);
    st_cp32(s + ST_S_VAL, val32);
    st_dirty_s(s);
    st_dirty_a(ar);
    return s0;
}

unitless st_root_ok "a flag (0, 1 or 2): whether st_rootb holds the tables' root, not a root";
unitless st_need_hash "a flag: the loaded slots' trie keys are still to hash";
unitless st_sl.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
