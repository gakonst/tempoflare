// xe_mem.tl: xe's one startup allocator (prefix xm_). Every hot table and
// ring of the engine is a region of one shared mapping, planned from the
// node's config at startup (xm_plan), mapped once before any fork
// (xm_open) and never grown, freed or remapped: no allocation and no page
// fault on any hot path (docs/EXEC_ENGINE.md, "Allocation and layout").
//
//   plan   xm_plan(id, bytes, align): region id gets bytes at an offset
//          aligned to align (64 B: a cache line, no line shared with the
//          region before it; 2 MiB: its own huge pages). xm_node(id, n)
//          prefers NUMA node n for it.
//   open   xm_open(opt): one mmap of the whole plan, MAP_SHARED, with
//          1 GiB (XO_HUGE1G) or 2 MiB hugetlb pages when the pool has them,
//          else plain pages with MADV_HUGEPAGE (shared memory gets THP only
//          when shmem_enabled allows it; the bench box has it off, so a box
//          run reserves vm.nr_hugepages first); mbind of the regions with a
//          node; MADV_POPULATE_WRITE of everything (XO_POP); mlock
//          (XM_LOCK) where RLIMIT_MEMLOCK allows. xm_report prints what it
//          got.
//   use    xm_at(id, n): region id's address, as an n-byte span (n at most
//          its size: a halt otherwise).
//   attach xm_attach(mask) / xm_attach_all() in every process forked after
//          xm_open, before its hot loop. Linux does not copy a MAP_SHARED
//          mapping's page tables at fork: a child's first touch of every
//          page (4 KiB, or 2 MiB on hugetlb) is a minor fault, prefaulted
//          parent or not. Attaching prefaults the child's own page tables
//          over the regions it uses (no page is allocated: they exist),
//          and writes 64 KiB of stack below the caller (xo_stack): the
//          child's stack pages are copy-on-write, so its first deeper call
//          in a block would fault otherwise.
//   meter  xm_fault_begin() / xm_fault_end() around each block: this
//          process's page faults in it (getrusage ru_minflt + ru_majflt).
//          After xm_fault_warm(w)'s first w blocks every block must take 0:
//          xm_fault_bad() counts the ones that did. tests/xe_mem fails on
//          any.
//
// Layout rules for the regions (the hot tables' constants stay in their
// own files, set through the files' owners): struct-of-arrays columns, each
// column 64-byte aligned and a whole number of lines, so a line holds one
// column's cells; a shard's slice of a column starts on a line (cells of
// 16 B: shard boundaries at multiples of 4), so no line is written by two
// cores; a region that one CCD's cores use is touched only by them (the
// bench box's CPUs 0-7 span two CCDs on one NUMA node, so locality is
// which cores touch a line, not where its page sits; xm_node matters only
// on a machine with NUMA per CCD).

@deterministic;

const XM_HALT = 86;
const XM_RMAX = 32;
const XM_MAXB = 549755813888;     // 512 GiB: the largest plan
const XM_LOCK = 64;               // xm_open option: mlock the mapping (with XO_* bits)

// Region ids. The hot tables (owner of their layout in brackets).
const XM_R_KERN = 0;    // xe_kern.tl's state, XE_BYTES (SCHED): balance columns, flags, ring, seen, misc
const XM_R_RECS = 1;    // the decoded-record (XR) slab (ADMIT)
const XM_R_WS = 2;      // the kernel's write-set buffers, one per executor (SCHED)
const XM_R_AIX = 3;     // the account index: address -> u32 idx (ALLOC)
const XM_R_KT = 4;      // xe_st.tl's key table (IFACE)
const XM_R_KIX = 5;     // xe_st.tl's key index (IFACE)
const XM_R_WR = 6;      // xe_st.tl's write-set ring (IFACE)
const XM_R_CTL = 7;     // xe_st.tl's 4 KiB control page (IFACE)
const XM_R_WO = 8;      // xe_st.tl's write-set old values (IFACE)
const XM_R_PAR = 9;     // xe_par.tl's shard arenas, P x XY_ARB (X-M2)
const XM_R_PDC = 10;    // xe_par.tl's debit/credit columns, XY_DCB (X-M2)
const XM_R_PWS = 11;    // xe_par.tl's write-set slices, P x XY_SLB (X-M2)
const XM_R_DRV = 12;    // a driver's own region (xe_parbench.tl's records)
const XM_R_FE = 13;     // the front workers' staging, XFE_STB each (xe_fe.tl, FE)
const XM_R_FP = 14;     // general-tier footprints: a count column, then 1 KiB entry slots (IFACE)
const XM_R_STG = 15;    // TL_XE=4's stage region (xe_stage.tl, SCHED)
const XM_R_RING = 16;   // rings between stages: 16 .. 31 (TPC)

var xm_roff: [u64; 32];           // region offsets in the mapping
var xm_rlen: [u64; 32];           // region bytes as planned (0: not planned)
var xm_rnode: [u64; 32];          // preferred NUMA node + 1 (0: none)
@range(549755813888) var xm_total: u64;   // the plan's end (bytes)
var xm_base: u64;                 // the mapping (0: not open); set once by xm_open
@range(549755813888) var xm_size: u64;    // its bytes: xm_total rounded up to 2 MiB
var xm_got: XoGot;                // what the mapping got
var xm_pop: u64;                  // 1: MADV_POPULATE_WRITE did the prefault
var xm_lock: u64;                 // 0: locked; else mlock's negative errno (1: not asked)
var xm_nbind: u64;                // regions mbind accepted
@range(1073741824) var xm_amax: u64;      // the largest alignment planned
var xm_map0: u64;                 // the mmap's own address (xm_base rounds it up)

var xm_f0: u64;                   // faults at xm_fault_begin
var xm_fblk: u64;                 // blocks metered
var xm_fwarm: u64;                // blocks before the steady state
var xm_fbad: u64;                 // steady-state blocks that faulted
var xm_fsum: u64;                 // faults in metered blocks
var xm_flast: u64;                // faults in the last block

// Plan region id: n bytes at an offset aligned to align (a power of two,
// 64 B to 1 GiB), after every region planned before it. Only before
// xm_open. 0, or 1 (open already, id out of range or planned twice, a bad
// size or alignment, or the plan past XM_MAXB).
fn xm_plan(id: u64, n: u64, align: u64) -> u64 {
    if xm_base != 0 || id >= XM_RMAX || n == 0 || n >= XM_MAXB {
        return 1;
    }
    if align < 64 || align > 1073741824 || (align & (align - 1)) != 0 {
        return 1;
    }
    if xm_rlen[id] != 0 {
        return 1;
    }
    let off = (xm_total + align - 1) / align * align;
    let end = off + (n + 63) / 64 * 64;
    if end >= XM_MAXB {
        return 1;
    }
    xm_roff[id] = off;
    xm_rlen[id] = n;
    xm_total = end;
    if align > xm_amax {
        xm_amax = align;
    }
    return 0;
}

// Prefer NUMA node for region id's pages (before xm_open). 0, or 1.
fn xm_node(id: u64, node: u64) -> u64 {
    if xm_base != 0 || id >= XM_RMAX || node >= 63 {
        return 1;
    }
    xm_rnode[id] = node + 1;
    return 0;
}

// Region id's n bytes (n at most its planned size).
@insns(34) @trusted("xm_base is 0 or xm_open's shared mapping of xm_size + pad bytes rounded up to the pad (its only assignment, never unmapped), so xm_size bytes from it are mapped; id is checked below XM_RMAX and planned, n checked at most its planned length, and every planned region lies inside xm_total <= xm_size bytes (xm_plan), so the n bytes at xm_base + its offset are mapped; halts otherwise") @span(return, n) fn xm_at(id: u64, n: u64) -> u64 {
    if xm_base == 0 || id >= XM_RMAX {
        exit(XM_HALT);
    }
    if xm_rlen[id] == 0 || n > xm_rlen[id] {
        exit(XM_HALT);
    }
    return xm_base + xm_roff[id];
}

// 1 once xm_open mapped the plan.
@total fn xm_isopen() -> u64 {
    if xm_base == 0 {
        return 0;
    }
    return 1;
}

// Region id's planned bytes (0: not planned).
@total fn xm_len(id: u64) -> Len {
    if id >= XM_RMAX {
        return 0;
    }
    return xm_rlen[id];
}

// The mapping's first n bytes (n at most xm_size).
@trusted("xm_base is 0 or xm_open's shared mapping of xm_size + pad bytes rounded up to the pad (both set once there, never unmapped), so xm_size bytes from it are mapped; n is checked at most xm_size; halts otherwise") @span(return, n) fn xm_all(n: u64) -> u64 {
    if xm_base == 0 || n > xm_size {
        exit(XM_HALT);
    }
    return xm_base;
}

// Map the plan: opt is XO_HUGETLB | XO_HUGE1G | XO_THP | XO_NOTHP page
// choices, XO_POP to prefault, XM_LOCK to mlock. The mapping is padded by
// the largest alignment planned (at least 2 MiB) and its base rounded up
// to it: plain mmap returns 4 KiB-aligned addresses, and THP backs only
// 2 MiB-aligned ranges. Regions with a node are bound before the prefault.
// The opener's stack is written 64 KiB below the caller (xo_stack), as
// xm_attach does for a forked process.
// 0, or 1 (opened already, or nothing planned).
fn xm_open(opt: u64) -> u64 {
    if xm_base != 0 || xm_total == 0 {
        return 1;
    }
    let n = xo_r2m(xm_total);
    let pad = 2097152;
    if xm_amax > pad {
        pad = xm_amax;
    }
    if n >= XM_MAXB {
        return 1;
    }
    let p = xo_map(n + pad, opt & (XO_HUGETLB | XO_HUGE1G | XO_THP | XO_NOTHP));
    xm_got = xo_got;
    xm_map0 = p;
    xm_base = (p + pad - 1) / pad * pad;
    xm_size = n;
    let id = 0;
    while id < XM_RMAX fuel XM_RMAX {
        let len = xm_rlen[id];
        let nd1 = xm_rnode[id];
        if len != 0 && len < XM_MAXB && nd1 != 0 {
            let nd = nd1 - 1;
            if nd < 64 {
                let a = xm_at(id, len);
                if xo_mbind(a, len, nd) == 0 {
                    xm_nbind = wadd(xm_nbind, 1);
                }
            }
        }
        id = id + 1;
    }
    let all = xm_all(n);
    xm_pop = 0;
    if (opt & XO_POP) != 0 {
        xm_pop = xo_populate(all, n);
    }
    xm_lock = 1;
    if (opt & XM_LOCK) != 0 {
        xm_lock = xo_mlock(all, n);
    }
    return xo_stack(XO_STKF);
}

// In a process forked after xm_open: prefault this process's page tables
// over the regions whose bit is set in mask (bit id), before its hot loop.
fn xm_attach(mask: u64) -> u64 {
    let id = 0;
    while id < XM_RMAX fuel XM_RMAX {
        let len = xm_rlen[id];
        if ((mask >> id) & 1) != 0 && len != 0 && len < XM_MAXB {
            let a = xm_at(id, len);
            xo_populate(a, len);
        }
        id = id + 1;
    }
    return xo_stack(XO_STKF);
}

fn xm_attach_all() -> u64 {
    let n = xm_size;
    let a = xm_all(n);
    xo_populate(a, n);
    return xo_stack(XO_STKF);
}

// ---- the fault meter ----

// Start metering: the first w blocks are warm-up (their faults are counted,
// not judged).
@total fn xm_fault_warm(w: u64) -> u64 {
    xm_fwarm = w;
    xm_fblk = 0;
    xm_fbad = 0;
    xm_fsum = 0;
    xm_flast = 0;
    xm_f0 = xo_faults();
    return 0;
}

// Budgets: the meter's own code per block (getrusage's kernel side is not
// counted), once per block, not per transaction. The largest bound over
// the builds that link it (xe_r3's addresses its globals with longer code).
@insns(47) @total fn xm_fault_begin() -> u64 {
    xm_f0 = xo_faults();
    return 0;
}

// The block's faults; a steady-state block with any counts as bad.
@insns(68) @total fn xm_fault_end() -> u64 {
    let d = wsub(xo_faults(), xm_f0);
    xm_flast = d;
    xm_fsum = wadd(xm_fsum, d);
    if xm_fblk >= xm_fwarm && d != 0 {
        xm_fbad = wadd(xm_fbad, 1);
    }
    xm_fblk = wadd(xm_fblk, 1);
    return d;
}

@total fn xm_fault_bad() -> u64 {
    return xm_fbad;
}

@total fn xm_fault_sum() -> u64 {
    return xm_fsum;
}

// ---- layout helpers ----

// n rounded up to whole 64-byte lines.
@total @pre(n < XM_MAXB) fn xm_lines(n: u64) -> u64 {
    return (n + 63) / 64 * 64;
}

// The first index of part k of n items split into parts parts, each
// boundary a multiple of g (g items fill a line: 4 for 16-byte cells), so
// no line holds two parts' items. Part parts - 1 ends at n.
@total @pre(parts > 0 && parts <= 1024 && g > 0 && g <= 4096 && n < 4294967296) fn xm_split(n: u64, parts: u64, k: u64, g: u64) -> u64 {
    if k >= parts {
        return n;
    }
    let lines = (n + g - 1) / g;
    let b = lines * k / parts * g;
    if b > n {
        return n;
    }
    return b;
}

// ---- report ----

var xm_words: [u8; 96] = "xe_mem total=| mapped=| got=| pop=| lock=| bind=| faults=| bad=|";

@total fn xm_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 96 && w < k fuel 96 {
        if xm_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 96 && xm_words[i] != '|' fuel 96 {
        put(xm_words[i]);
        i = i + 1;
    }
    return 0;
}

// One line: what the plan asked for and what the mapping got.
@total fn xm_report() -> u64 {
    xm_word(0); put_num(xm_total);
    xm_word(1); put_num(xm_size);
    xm_word(2); put_num(xm_got);
    xm_word(3); put_num(xm_pop);
    xm_word(4);
    if xm_lock == 0 {
        put('1');
    } else {
        put('0');
    }
    xm_word(5); put_num(xm_nbind);
    xm_word(6); put_num(xm_fsum);
    xm_word(7); put_num(xm_fbad);
    put(10);
    return 0;
}
