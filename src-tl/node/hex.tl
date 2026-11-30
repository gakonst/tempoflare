// Hex helpers for node drivers (input lines of hex, output of hashes).

@deterministic;

@total fn hex_val(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 255;
}

// Big-endian u64 of n <= 8 bytes at p.
@total @span(p, n) @pre(n <= 8) fn np_be(p: u64, n: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < n fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// Copies n bytes from s to d, front to back: a word at a time unless d
// is less than 8 bytes past s (a forward copy that repeats the pattern).
// A constant n of 32, 64, 20 or 16 (an inlined call's argument) with d
// before s, or at least n bytes past it (wsub(d, s) >= n: one compare),
// folds to vcopy (its chunks all read before any is written: the same
// bytes as front to back when the copy never reads a byte it wrote); 8 to
// one word. Any other d (s itself, or 1 to n - 1 bytes past it) takes
// hd_copy_n's loop.
@modifies(d)
@total @span(d, n, s, n) @pre(n <= 16777216) fn hd_copy(d: u64, s: u64, n: u64) -> u64 {
    if n == 32 && wsub(d, s) >= 32 {
        vcopy(d, s, 32);
        return 0;
    }
    if n == 64 && wsub(d, s) >= 64 {
        vcopy(d, s, 64);
        return 0;
    }
    if n == 20 && wsub(d, s) >= 20 {
        vcopy(d, s, 20);
        return 0;
    }
    if n == 16 && wsub(d, s) >= 16 {
        vcopy(d, s, 16);
        return 0;
    }
    if n == 8 && (d <= s || d - s >= 8) {
        store64(d, load64(s));
        return 0;
    }
    return hd_copy_n(d, s, n);
}

// d[0..32] = s[0..32] a word at a time, front to back; vcopy (the same
// bytes) when d is before s or 32 bytes or more past it.
@total @span(d, 32, s, 32) fn hd_cp32(d: u64, s: u64) -> u64 {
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

// hd_copy for any n: 32 bytes a step (vcopy) when d is before s or 32
// bytes or more past it, then words, then bytes. A step reads only bytes
// no step wrote or an earlier step wrote, so every form gives the bytes
// of a front-to-back copy.
@modifies(d)
@total @span(d, n, s, n) @pre(n <= 16777216) fn hd_copy_n(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    if wsub(d, s) >= 32 {
        while i < n && n - i >= 32 fuel 524288 {
            vcopy(d + i, s + i, 32);
            i = i + 32;
        }
    }
    if d <= s || d - s >= 8 {
        while i < n && n - i >= 8 fuel 2097152 {
            store64(d + i, load64(s + i));
            i = i + 8;
        }
    }
    while i < n fuel 16777216 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// Decodes hex digits at src (n digits, even) into dst (dn bytes); returns
// bytes or 0xffffffff on a bad digit or when n / 2 bytes do not fit.
@span(src, n, dst, dn) fn hex_decode(src: u64, n: u64, dst: u64, dn: u64) -> u64 {
    if n % 2 != 0 || n / 2 > dn || n > 268435456 {
        return 4294967295;
    }
    let i = 0;
    let j = 0;
    while i + 1 < n && j < dn && i < 268435456 fuel 268435456 {
        let h = hex_val(load8(src + i));
        let l = hex_val(load8(src + i + 1));
        if h > 15 || l > 15 {
            return 4294967295;
        }
        store8(dst + j, h * 16 + l);
        i = i + 2;
        j = j + 1;
    }
    return n / 2;
}

// The lowercase hex digit of d (the node's one nibble encoder).
@total @pre(d <= 15) fn hex_nib(d: u64) -> u64 {
    if d < 10 {
        return '0' + d;
    }
    return 'a' + d - 10;
}

@total fn put_hex_byte(b: u64) -> u64 {
    put(hex_nib((b >> 4) & 15));
    put(hex_nib(b & 15));
    return 0;
}

@span(a, n) @pre(n <= 268435456) fn put_hex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 268435456 {
        put_hex_byte(load8(a + i));
        i = i + 1;
    }
    return 0;
}


// The node's one allocation primitive for checked code: a buffer from the
// arena (nd_alloc, zeroed, 8-aligned) or its own mapping (nd_mmap). Both
// runtime intrinsics halt when they cannot allocate, so a caller never sees a
// failed allocation; @total callers (first-use and @once initializers) call
// these instead of the intrinsics.
@span(return, n) fn nd_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

@span(return, n) fn nd_mmap(n: u64) -> u64 {
    return mmap(n);
}

// Shared anonymous mappings of at least ND_HUGE bytes ask for transparent
// huge pages (madvise MADV_HUGEPAGE): the rings, staging and logs the
// forked workers share are written and read at random across many MiB, and
// 4 KiB pages cost a TLB miss per touch. The kernel gives shared anonymous
// memory huge pages only when /sys/kernel/mm/transparent_hugepage/
// shmem_enabled is advise (scripts/bench-box/setup.sh sets it) or always;
// at its default (never) the hint changes nothing.
const ND_HUGE = 2097152;

// The node's startup mappings: n zeroed read-write bytes, MAP_SHARED (sh 1:
// the processes forked after the call share them, node/rpc_memo.tl's
// partitions, the workers' rings) or MAP_PRIVATE (sh 0: each fork gets its
// copy on write); 0 when the mapping fails. Mappings of ND_HUGE or more ask
// for huge pages (4 KiB pages under nd_mmap_sparse). The one mmap behind
// nd_mmap_shared, nd_mmap_sparse and nd_shm.
var nd_shm_sparse: u64;       // 1 while nd_mmap_sparse or nd_mmap_4k maps: nd_map's advice is MADV_NOHUGEPAGE (15)
@trusted("mmap(2) of n read-write MAP_ANONYMOUS and MAP_NORESERVE bytes, MAP_SHARED when sh is 1 and MAP_PRIVATE otherwise; 0 when the mapping fails; then madvise(2) MADV_HUGEPAGE of a mapping of 2 MiB or more (ND_HUGE), MADV_NOHUGEPAGE under nd_mmap_sparse (nd_shm_sparse 1), a hint that changes no contents") @span(return, n) fn nd_map(n: u64, sh: u64) -> u64 {
    let m = syscall6(9, 0, n, 3, 16418 - (sh == 1), 18446744073709551615, 0);
    if m > 18446744073709547520 { return 0; }
    if n >= ND_HUGE { syscall6(28, m, n, 14 + (nd_shm_sparse & 1), 0, 0, 0); }
    return m;
}

// The same mapping kept on 4 KiB pages (madvise MADV_NOHUGEPAGE), for
// buffers touched sparsely: a front worker's per-connection request and
// answer buffers (node/rpc_fw.tl fw_ib, fw_ob: 1 MiB and 64 KiB a
// connection, a few KiB of each used). On huge pages each touched
// connection took a whole 2 MiB page: 264 MB of fw_ib per worker, 2.1 GB
// over 8 front workers at 72k tx/s.
@total @span(return, n) fn nd_mmap_sparse(n: u64) -> u64 {
    nd_shm_sparse = 1;
    let m = nd_mmap_shared(n);
    nd_shm_sparse = 0;
    return m;
}

// nd_mmap_sparse's private form: a MAP_PRIVATE mapping on 4 KiB pages, for
// a table of fixed-size records of which a run touches a few pages each
// (node/rpc_pool.tl pl_bigm: a longer transaction's slot). When it fails,
// nd_mmap's (which halts when that fails too).
@total @span(return, n) fn nd_mmap_4k(n: u64) -> u64 {
    nd_shm_sparse = 1;
    let m = nd_map(n, 0);
    nd_shm_sparse = 0;
    if m == 0 {
        return nd_mmap(n);
    }
    return m;
}

// A shared anonymous mapping, made before a fork so the children share it;
// halts (97) when the mapping fails.
@halts("unreviewed") @span(return, n) fn nd_mmap_shared(n: u64) -> u64 {
    let m = nd_map(n, 1);
    if m == 0 {
        rt_fatal(97);
    }
    return m;
}

// Pre-faulting (docs/ENGINE.md, "Static allocation"): the pages of
// [a, a + n) made present and writable now, so the block path takes no
// first-touch fault on them. madvise(2) MADV_POPULATE_WRITE (Linux 5.14+)
// faults the whole pages over the range in, contents kept, in one call.
// touch 1: on a kernel without that advice (EINVAL or ENOSYS) rewrite the
// first byte of every page in the range with its own value instead, which
// only a caller that mapped the n bytes read-write itself and shares them
// with no running writer (before its forks) may ask; touch 0: no fallback
// (the madvise fails harmlessly past mapped pages); touch 2: the touch only
// (tests). Returns 1 when the madvise did it, 0 when the touch did, 2 when
// neither. A private mapping pre-faulted before a fork is present in the
// child too (its page tables are copied); a shared one is not (the kernel
// copies no page tables of a shared mapping at fork): each process that
// reads a shared mapping on its hot path calls this after its fork, which
// maps the pages the parent faulted in without copying them.
const ND_EINVAL = 18446744073709551594;
const ND_ENOSYS = 18446744073709551578;
const ND_PMASK = 18446744073709547520;  // a page's start: address & ND_PMASK
@trusted("madvise(2) MADV_POPULATE_WRITE (23) of the whole pages over [a, a + n): it only faults in pages already mapped read-write, contents kept, and fails harmlessly past them; with touch 1 (after EINVAL or ENOSYS) or 2, rewrites the byte at a and at every 4 KiB page start in (a, a + n) with its own value, which callers that ask pass only for n bytes at a they mapped read-write and no other process writes yet") fn nd_prefault(a: u64, n: u64, touch: u64) -> u64 {
    let r = ND_EINVAL;
    if touch != 2 { r = syscall6(28, a & ND_PMASK, ((a + n + 4095) & ND_PMASK) - (a & ND_PMASK), 23, 0, 0, 0); }
    if r == 0 { return 1; }
    if touch == 0 || (r != ND_EINVAL && r != ND_ENOSYS) { return 2; }
    let p = a;
    while p < a + n fuel 68719476736 { store8(p, load8(p)); p = (p & ND_PMASK) + 4096; }
    return 0;
}

// A region for the block path, mapped and pre-faulted at startup (before
// the forks): nd_map(n, sh), then nd_prefault of all of it; 0 when the
// mapping fails.
@total @span(return, n) fn nd_region(n: u64, sh: u64) -> u64 {
    let m = nd_map(n, sh);
    if m != 0 {
        nd_prefault(m, n, 1);
    }
    return m;
}

// ---- named pools (the node's startup log of its large mappings) ----
//
// A large buffer mapped through nd_mmapt / nd_mmap_sharedt (or noted by the
// validator with nd_pool_note for the ones the runtime maps) is recorded
// with its tag: node/val_glue.tl's stats line prints each new one once,
// "node: pool <name> <address> <bytes>", in every STATE_FILES mode, so a
// mapping in /proc/<pid>/smaps (VMAs merge) can be named by its range.
const ND_P_RS_MEM = 1;
const ND_P_IMP_PX_MEM = 2;
const ND_P_SF_POOL = 3;
const ND_P_RJM_MEM = 4;
const ND_P_FW_IB = 5;
const ND_P_SFH_POOL = 6;
const ND_P_RJC_MEM = 7;
const ND_P_PR_DK = 8;
const ND_P_FW_RING = 9;
const ND_P_IMP_PX_KMEM = 10;
const ND_P_CR_MAP = 11;
const ND_P_XE_M = 12;
const ND_P_XI_ACC = 13;
const ND_P_SPV_SB = 14;
const ND_P_SF_MLBUF = 15;
const ND_P_IMP_RQ_BUF = 16;
const ND_P_HD_OUT = 17;
const ND_P_RJ_BUF = 18;
const ND_P_PL_TMP = 19;
const ND_P_X3_ACCM_P = 20;
const ND_P_TF_LP = 21;
const ND_P_PR_FX = 22;
const ND_P_PL_RAW = 23;
const ND_P_PXS_ARR = 24;
const ND_P_FW_OB = 25;
const ND_P_RCW_BASE = 26;
const ND_P_XSV_RAWA = 27;
const ND_P_SN_BUF = 28;
const ND_P_SF_SET_KEY = 29;
const ND_P_SF_SET_EP = 30;
const ND_P_RW_BUF = 31;
const ND_P_RW_ASM = 32;
const ND_P_IMP_KEPT_LOGS = 33;
const ND_P_RJC_META = 34;
const ND_P_FW_SB = 35;
const ND_P_EV_FH = 36;
const ND_P_JS_IN = 37;
const ND_P_JS_SCRATCH = 38;
const ND_P_J_NODES = 39;
const ND_P_J_HEXC = 40;
const ND_P_J_STK = 41;
const ND_P_J_KIDS = 42;
const ND_P_VPX_PAY = 43;
const ND_P_VPX_BUF = 44;
const ND_P_ST_ATAB = 45;
const ND_P_ST_ASLAB = 46;
const ND_P_ST_STAB = 47;
const ND_P_ST_SSLAB = 48;
const ND_P_ST_CTAB = 49;
const ND_P_ST_CSLAB = 50;
const ND_P_ST_CBYTES = 51;
const ND_P_MM_POOL = 52;
const ND_P_FW_PA = 53;
const ND_PMAX = 64;
var nd_sfh_mb: u64;           // node/state_full.tl's history ring in MiB (TL_SFH_MB, node/val_glue.tl), 0: its default
const ND_PNAMES = 433;
var nd_pnames: [u8; 433] = "|rs_mem|imp_px_mem|sf_pool|rjm_mem|fw_ib|sfh_pool|rjc_mem|pr_dk|fw_ring|imp_px_kmem|cr_map|xe_m|xi_acc|spv_sb|sf_mlbuf|imp_rq_buf|hd_out|rj_buf|pl_tmp|x3_accm_p|tf_lp|pr_fx|pl_raw|pxs_arr|fw_ob|rcw_base|xsv_rawa|sn_buf|sf_set_key|sf_set_ep|rw_buf|rw_asm|imp_kept_logs|rjc_meta|fw_sb|ev_fh|js_in|js_scratch|j_nodes|j_hexc|j_stk|j_kids|vpx_pay|vpx_buf|st_atab|st_aslab|st_stab|st_sslab|st_ctab|st_cslab|st_cbytes|mm_pool|fw_pa|";
var nd_pa: [u64; 64];         // registered pools: address (0: a free entry), bytes, tag
var nd_pn: [u64; 64];
var nd_pt: [u64; 64];
var nd_pp: [u8; 64];          // 1 once val_glue.tl printed the entry

// Pool (a, n) under tag t, once, in the first free entry (none left: not
// recorded).
@total fn nd_pool_note(a: u64, n: u64, t: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    let i = 0;
    while i < ND_PMAX fuel 64 {
        if nd_pa[i] == a && nd_pt[i] == t {
            return 0;
        }
        if nd_pa[i] == 0 {
            nd_pa[i] = a;
            nd_pn[i] = n;
            nd_pt[i] = t;
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

// nd_mmap and nd_mmap_shared with the pool recorded under tag t.
@total @span(return, n) fn nd_mmapt(n: u64, t: u64) -> u64 {
    let p = nd_mmap(n);
    nd_pool_note(p, n, t);
    return p;
}

@total @span(return, n) fn nd_mmap_sharedt(n: u64, t: u64) -> u64 {
    let p = nd_mmap_shared(n);
    nd_pool_note(p, n, t);
    return p;
}

// Byte k of tag t's name (0 past its end): the names are "|" separated in
// tag order.
@total fn nd_pool_namec(t: u64, k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < ND_PNAMES && w < t fuel ND_PNAMES {
        if nd_pnames[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    let j = wadd(i, k);
    if w != t || k >= 32 || j >= ND_PNAMES {
        return 0;
    }
    let c = nd_pnames[j];
    if c == '|' {
        return 0;
    }
    return c;
}

// The process ids forked workers compare to find their parent gone.
@total fn nd_getpid() -> u64 { return syscall6(39, 0, 0, 0, 0, 0, 0); }
@total fn nd_getppid() -> u64 { return syscall6(110, 0, 0, 0, 0, 0, 0); }

// Process control for the forked workers (node/vpx.tl, node/spv.tl,
// node/fpx.tl, exec/par_ahead.tl, node/val_glue.tl): one copy each.
@total @span(return, n) fn nd_shm(n: u64) -> u64 {
    return nd_map(n, 1);
}
@total fn nd_fork() -> u64 { return syscall6(57, 0, 0, 0, 0, 0, 0); }

// The node's listening sockets, which a forked worker must not keep: a
// worker holding one outlives its parent's exit by a moment (until its
// death signal), and a validator started on that port then fails to listen
// (drivers/sx_validator.tl: fail 8). Kinds: ND_LFD_CONS (1) the consensus
// listener (net/peers.tl np_listen, registered by node/val_glue.tl
// node_start), ND_LFD_RPC (2) the RPC's (registered by node/val_rpc.tl
// vr_listen). nd_lfd_drop(kinds) in a worker's child, right after
// imp_pdeath (node/import.tl imp_pdeath_lfd), closes those of the given kinds
// in it (a fork's own fd table: the parent keeps them). Never in a child
// cloned with CLONE_FILES (node/rpc_workers.tl's): it shares the parent's
// table, so a close there closes the parent's listener.
const ND_LFD_CONS = 1;
const ND_LFD_RPC = 2;
const ND_LFD_N = 8;
var nd_lfd: [u64; 8];
var nd_lfk: [u64; 8];
@range(8) var nd_lfd_n: u64;
@total fn nd_lfd_add(fd: u64, kind: u64) -> u64 {
    if nd_lfd_n < ND_LFD_N {
        nd_lfd[nd_lfd_n] = fd;
        nd_lfk[nd_lfd_n] = kind;
        nd_lfd_n = nd_lfd_n + 1;
    }
    return 0;
}
@total fn nd_lfd_drop(kinds: u64) -> u64 {
    let i = 0;
    while i < nd_lfd_n && i < ND_LFD_N fuel 8 {
        if (nd_lfk[i] & kinds) != 0 {
            syscall6(3, nd_lfd[i], 0, 0, 0, 0, 0);
            nd_lfk[i] = 0;
        }
        i = i + 1;
    }
    return 0;
}
@total fn nd_yield() -> u64 { return syscall6(24, 0, 0, 0, 0, 0, 0); }
@total @span(m, 128) fn nd_getaff(m: u64) -> u64 {
    return syscall6(204, 0, 128, m, 0, 0, 0);
}
// kill(2) SIGKILL to the worker pid, then wait4(2) for it, its status into
// the 16-byte st, again while wait4 returns -EINTR (typed syscalls).
@total @span(st, 16) fn nd_reap(pid: u64, st: u64) -> u64 {
    syscall6(62, pid, 9, 0, 0, 0, 0);
    let r = syscall6(61, pid, st, 0, 0, 0, 0);
    let k = 0;
    while r == wsub(0, 4) && k < 1048576 fuel 1048576 {
        r = syscall6(61, pid, st, 0, 0, 0, 0);
        k = k + 1;
    }
    return 0;
}


// ---- keyed hashing (tl0c/det.tl's @keyed tables) ----

// SipHash-1-3 (Rust's std hasher) of the one 8-byte message m, little-endian,
// under the key (k0, k1): the home of a key in a keyed table, so the layout
// is not a fixed function of the key's own bits (the mempool's and the RPC
// pool's indexes used a transaction hash's low bits, so keys with equal low
// bits shared one probe chain). tests/node/keyed checks it against the
// reference's vectors.
@total fn nd_sip13(k0: u64, k1: u64, m: u64) -> u64 {
    let v0 = k0 ^ 0x736f6d6570736575;
    let v1 = k1 ^ 0x646f72616e646f6d;
    let v2 = k0 ^ 0x6c7967656e657261;
    let v3 = k1 ^ 0x7465646279746573 ^ m;
    // the message block: one round
    v0 = wadd(v0, v1); v1 = rotl(v1, 13); v1 = v1 ^ v0; v0 = rotl(v0, 32);
    v2 = wadd(v2, v3); v3 = rotl(v3, 16); v3 = v3 ^ v2;
    v0 = wadd(v0, v3); v3 = rotl(v3, 21); v3 = v3 ^ v0;
    v2 = wadd(v2, v1); v1 = rotl(v1, 17); v1 = v1 ^ v2; v2 = rotl(v2, 32);
    // the length block (8 in the top byte): one round
    v0 = v0 ^ m;
    v3 = v3 ^ 576460752303423488;
    v0 = wadd(v0, v1); v1 = rotl(v1, 13); v1 = v1 ^ v0; v0 = rotl(v0, 32);
    v2 = wadd(v2, v3); v3 = rotl(v3, 16); v3 = v3 ^ v2;
    v0 = wadd(v0, v3); v3 = rotl(v3, 21); v3 = v3 ^ v0;
    v2 = wadd(v2, v1); v1 = rotl(v1, 17); v1 = v1 ^ v2; v2 = rotl(v2, 32);
    v0 = v0 ^ 576460752303423488;
    // finalization: three rounds
    v2 = v2 ^ 255;
    v0 = wadd(v0, v1); v1 = rotl(v1, 13); v1 = v1 ^ v0; v0 = rotl(v0, 32);
    v2 = wadd(v2, v3); v3 = rotl(v3, 16); v3 = v3 ^ v2;
    v0 = wadd(v0, v3); v3 = rotl(v3, 21); v3 = v3 ^ v0;
    v2 = wadd(v2, v1); v1 = rotl(v1, 17); v1 = v1 ^ v2; v2 = rotl(v2, 32);
    v0 = wadd(v0, v1); v1 = rotl(v1, 13); v1 = v1 ^ v0; v0 = rotl(v0, 32);
    v2 = wadd(v2, v3); v3 = rotl(v3, 16); v3 = v3 ^ v2;
    v0 = wadd(v0, v3); v3 = rotl(v3, 21); v3 = v3 ^ v0;
    v2 = wadd(v2, v1); v1 = rotl(v1, 17); v1 = v1 ^ v2; v2 = rotl(v2, 32);
    v0 = wadd(v0, v1); v1 = rotl(v1, 13); v1 = v1 ^ v0; v0 = rotl(v0, 32);
    v2 = wadd(v2, v3); v3 = rotl(v3, 16); v3 = v3 ^ v2;
    v0 = wadd(v0, v3); v3 = rotl(v3, 21); v3 = v3 ^ v0;
    v2 = wadd(v2, v1); v1 = rotl(v1, 17); v1 = v1 ^ v2; v2 = rotl(v2, 32);
    return v0 ^ v1 ^ v2 ^ v3;
}

// A keyed table's home for key k under table key hk (n a power of two):
// SipHash-1-3 with (hk, hk ^ a constant) as its key.
@pre(n >= 1) @total fn nd_khome(hk: u64, k: u64, n: u64) -> u64 {
    return nd_sip13(hk, hk ^ 0x9e3779b97f4a7c15, k) & (n - 1);
}

// 64 random bits from getrandom(2), once per keyed table at its init (the
// node's rand seam: the simulation world derives them from its seed).
var nd_rb: [u8; 8];
@halts("unreviewed") fn nd_random64() -> u64 {
    let it = 0;
    while it < 64 fuel 64 {
        let r = syscall6(318, bufaddr(nd_rb), 8, 0, 0, 0, 0);
        if r == 8 {
            return load64(bufaddr(nd_rb));
        }
        it = it + 1;
    }
    rt_fatal(97);
    return 0;
}

// The node's world seam (tl0c/det.tl): stdout and stdin (as world/os.tl's,
// repeated so every node build has them), its process model (forked
// workers over shared memory) and its randomness.
world node_os {
    out: flush;
    env: read_all;
    spawn: nd_fork, nd_shm, nd_mmap_shared, nd_map, nd_getpid, nd_getppid, nd_yield, nd_getaff, nd_reap, nd_lfd_drop;
    rand: nd_random64;
}
