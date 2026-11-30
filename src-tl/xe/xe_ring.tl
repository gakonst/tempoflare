// xe_ring.tl: the cross-core handoffs of the xe engine (prefix xq_): SPSC
// rings of fixed-size entries, a byte arena ring for variable-length bytes,
// and a generation-epoch barrier, all in shared memory mapped once before
// the engine's processes are forked (src-tl/xe/xe_sys.tl xo_map), every
// shared word written by one process only.
//
// Platform: no threads, atomics or CAS. Each core is a long-lived process
// forked once at startup and pinned. x86 is TSO and tl0c emits every load
// and store it is given (xe_sys.tl), so a producer writes the payload and
// then the index word, and a consumer reads the index word and then the
// payload. The one reordering TSO allows, a later load passing an earlier
// store, matters only to the sleep/wake handshake, which puts xo_fence
// between the store and the load on both sides; every futex sleep also has
// a timeout (the backstop, default 200 us) and is counted, so a lost wake
// costs at most one backstop and shows in the counters.
//
// A region (ring, arena or barrier) has a plain id (0, 1, ...: the order
// xq_new, xq_anew and xq_bnew made them, the same in every process forked
// after) and its own mapping:
//
//   line 0  @0    head: entries (arena: bytes) published, monotonic; producer
//   line 1  @64   tail: entries (bytes) released, monotonic; consumer
//   line 2  @128  consumer sleeping flag | sleeps @136 | timeouts @144; consumer
//   line 3  @192  producer waiting-for-room flag | sleeps @200 | timeouts @208; producer
//   line 4  @256  read-only header: kind | cap | esz | producer role | consumer role | options
//   line 5  @320  producer: wakes sent to the consumer
//   line 6  @384  consumer: wakes sent to the producer
//   entries from 4096: cap * esz bytes (arena: cap bytes)
//
// Each end keeps a private cached copy of the other side's index (the
// producer the tail, the consumer the head) and reads the shared line only
// when its cache says full or empty, so a batch costs one line transfer per
// side, not one per entry, and one head store (or tail store) per batch.
//
// Endpoints: a process holds a role (xq_set_role, called by the topology
// right after its fork; the word lives in a MADV_WIPEONFORK page, so every
// fork's child starts with none). The producer's token XqP and the
// consumer's XqC are minted in the process that owns that end, from the
// plain ring id, by xq_prod and xq_cons, which check the ring's role ids
// against the caller's role and halt (exit XQ_HALT, a message naming pid,
// role and site) on a mismatch. A token holds only until a fork (tl0c 118):
// each process mints its own after its last fork.
//
// A batch is a session (docs/TYPESTATE.md): the producer reserves a run of
// free entries (RgFree), writes them through xq_slot and publishes them
// once (xq_pub); the consumer peeks a run of published entries (RgFull),
// reads them through xq_at and releases them once (xq_rel). A reservation
// never published, a run released twice or read after its release does not
// compile (124, 123).

@deterministic;

const XQ_HALT = 94;
const XQ_MAX = 1024;              // regions per process tree
const XQ_HDR = 4096;              // entries start one page in
const XQ_CAPMAX = 268435456;      // entries per ring, at most 2^28
const XQ_ESZMAX = 4096;
const XQ_AMAX = 4294967296;       // arena bytes, at most 4 GiB
const XQ_NONE = 18446744073709551615;
const XQ_ETIMEDOUT = 18446744073709551506;  // -110
const XQ_FUEL = 1099511627776;
const XQ_PMAX = 65536;            // polls of one wait step at most (larger: clamped)
const XQ_RUNMAX = 1048576;        // xq_putn's bytes at most
const XQ_NTLMAX = 4032;           // a non-temporal arena copy's bytes at most (whole lines <= XO_NTMAX)

// region kinds (header @256)
enum XqKind {
    Ring = 1,
    Arena,
    Bar,
}

// ring options (xq_new opt)
const XQ_O_NOFENCE = 1;           // no mfence before reading the sleep flag (the
                                  // futex value check and the backstop cover the gap)
const XQ_O_NT = 2;                // xq_put / xq_acopy write the payload with
                                  // non-temporal stores (a ring whose ends sit on
                                  // different CCDs), and the next publish sfences first

// barrier kinds (xq_bnew)
const XQ_FLAT = 0;                // everyone waits for every word
const XQ_CENTRAL = 1;             // participant 0 gathers, then stores a release word
const XQ_BMAX = 16;

// shared offsets
const XQ_HEAD = 0;
const XQ_TAIL = 64;
const XQ_CSL = 128;
const XQ_CWAITS = 136;
const XQ_CTOUT = 144;
const XQ_PSL = 192;
const XQ_PWAITS = 200;
const XQ_PTOUT = 208;
const XQ_KIND = 256;
const XQ_CAP = 264;
const XQ_ESZ = 272;
const XQ_PROLE = 280;
const XQ_CROLE = 288;
const XQ_OPT = 296;
const XQ_PWAKES = 320;
const XQ_CWAKES = 384;

// barrier offsets: participant i's block at XQ_BP + 128 i, past the
// region header (generation @0, sleep flag @8, sleeps @16, timeouts @24,
// wakes sent @32), the release word at XQ_BREL, the barrier's header (kind
// @0, n @8, role0 @16, kind of barrier @24) at XQ_BHDR.
const XQ_BP = 512;
const XQ_BREL = 2560;
const XQ_BHDR = 2688;

// per-process view of every region (set by its creator before any fork)
var xq_base: [u64; 1024];
var xq_mask: [u64; 1024];         // cap - 1 (cap a power of two)
var xq_esh: [u64; 1024];          // log2 esz
var xq_kind: [XqKind; 1024];
var xq_opt: [u64; 1024];
var xq_bytes: [u64; 1024];        // the mapping's length
@range(1024) var xq_n: u64;
// private cached indexes: the producer's head and cached tail, the
// consumer's tail and cached head (a barrier participant's generation in xq_ph)
var xq_ph: [u64; 1024];
var xq_pct: [u64; 1024];
var xq_ct: [u64; 1024];
var xq_cch: [u64; 1024];

var xq_bs: u64;                   // futex backstop (ns), 0: XQ_BS0
const XQ_BS0 = 200000;
var xq_ntpend: u64;               // 1 after a non-temporal copy not yet fenced (xq_pub fences)
var xq_canary: u64;               // tests: 1 peek releases at once, 2 arena never pads, 3 flat barrier skips the last word

var xq_rp0: u64;                  // the role page (xo_wof)
var xq_m_role: [u8; 40] = "\nxe_ring: endpoint outside its role: ";
var xq_m_set: [u8; 40] = "\nxe_ring: role set twice: ";

// ---- halts ----

@halts("halt primitive: stops the process") fn xq_die() -> ! {
    exit(XQ_HALT);
    return 0;
}

@total fn xq_puts(m: u64) -> u64 {
    let i = 0;
    while i < 40 fuel 40 {
        let c = 0;
        if m == 0 {
            c = xq_m_role[i];
        } else {
            c = xq_m_set[i];
        }
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

// ---- memory ----

// n bytes shared with every later fork, faulted in now: 2 MiB hugetlb pages
// when n is at least 2 MiB (rounded up to a whole number of them; plain
// pages with the THP hint when none are reserved), else plain pages.
@span(return, n) @pre(n < XO_MAXB) fn xq_shm(n: u64) -> u64 {
    if n >= 2097152 {
        return xo_map(n, XO_HUGETLB | XO_POP);
    }
    return xo_map(n, XO_POP);
}

// Region q's header page.
@trusted("xq_base[q] is 0 or the shared mapping of at least XQ_HDR bytes xq_mk made for q (its only assignment); q is checked below xq_n; halts on 0") @span(return, 4096) fn xq_reg(q: u64) -> u64 {
    if q >= xq_n || q >= XQ_MAX {
        exit(XQ_HALT);
    }
    let b = xq_base[q];
    if b == 0 {
        exit(XQ_HALT);
    }
    return b;
}

// Entry idx (monotonic, masked) of ring q, k <= esz bytes of it.
@trusted("ring q maps XQ_HDR + (xq_mask[q] + 1) << xq_esh[q] bytes (xq_mk); idx is masked by xq_mask[q] and k is checked against 1 << xq_esh[q] (halts otherwise), so the k bytes lie inside entry idx") @span(return, k) fn xq_ent(q: u64, idx: u64, k: u64) -> u64 {
    let b = xq_reg(q);
    if xq_kind[q] != XqKind.Ring || k > (1 << xq_esh[q]) {
        exit(XQ_HALT);
    }
    return b + XQ_HDR + ((idx & xq_mask[q]) << xq_esh[q]);
}

// The bytes [idx, idx + bytes / esz) of ring q from entry idx (monotonic,
// masked), which must not run past the ring's end (a run never wraps).
@trusted("ring q maps XQ_HDR + (xq_mask[q] + 1) << xq_esh[q] bytes (xq_mk); (idx & mask) << esh + bytes <= (mask + 1) << esh is checked (halts otherwise), so the bytes lie inside the entries") @span(return, bytes) fn xq_runp(q: u64, idx: u64, bytes: u64) -> u64 {
    let b = xq_reg(q);
    if xq_kind[q] != XqKind.Ring {
        exit(XQ_HALT);
    }
    let sh = xq_esh[q];
    let all = (xq_mask[q] + 1) << sh;
    let at = (idx & xq_mask[q]) << sh;
    if bytes > all || at > all - bytes {
        exit(XQ_HALT);
    }
    return b + XQ_HDR + at;
}

// Bytes [off, off + len) of arena a, which must not straddle its end.
@trusted("arena a maps XQ_HDR + xq_mask[a] + 1 bytes (xq_mk); (off & mask) + len <= mask + 1 is checked (halts otherwise), so the len bytes lie inside it") @span(return, len) fn xq_abyte(a: u64, off: u64, len: u64) -> u64 {
    let b = xq_reg(a);
    let m = xq_mask[a];
    if xq_kind[a] != XqKind.Arena || len > m + 1 || (off & m) > m + 1 - len {
        exit(XQ_HALT);
    }
    return b + XQ_HDR + (off & m);
}

// Region q's whole mapping, n <= its length.
@trusted("xq_base[q] maps xq_bytes[q] bytes (xq_mk sets both, their only assignment); q is checked below xq_n and n against xq_bytes[q] (halts otherwise)") @span(return, n) fn xq_regn(q: u64, n: u64) -> u64 {
    let b = xq_reg(q);
    if n > xq_bytes[q] {
        exit(XQ_HALT);
    }
    return b;
}

// Fault every region's pages, and the stack below the caller (xo_stack),
// into this process's page tables. Linux does not copy a shared mapping's
// page tables at fork, so a child would take a minor fault on its first
// touch of every page (prefaulted in the parent or not); xq_set_role does
// this, right after the fork.
fn xq_attach() -> u64 {
    let q = 0;
    while q < xq_n && q < XQ_MAX fuel XQ_MAX {
        let n = xq_bytes[q];
        if n != 0 && n < XO_MAXB {
            xo_populate(xq_regn(q, n), n);
        }
        q = q + 1;
    }
    return xo_stack(XO_STKF);
}

@span(base, 4096, return, 8) @pre(off <= 4088) fn xq_sl8(base: u64, off: u64) -> u64 {
    return base + off;
}

// A word of region q's header page, as a futex address.
@span(return, 8) @pre(off <= 4088) fn xq_word(q: u64, off: u64) -> u64 {
    return xq_sl8(xq_reg(q), off);
}

@total fn xq_backstop() -> u64 {
    if xq_bs == 0 {
        return XQ_BS0;
    }
    return xq_bs;
}

// The futex timeout of every sleep from now on (ns; 0: the default 200 us).
@total fn xq_set_backstop(ns: u64) -> u64 {
    xq_bs = ns;
    return 0;
}

// Tests: plant a bug (1 peek releases what it peeks at once, 2 the arena
// never pads at its end, 3 the flat barrier skips the last participant's
// word); 0 none.
@total fn xq_set_canary(c: u64) -> u64 {
    xq_canary = c;
    return 0;
}

// ---- roles ----

@span(return, 4096) fn xq_rp() -> u64 {
    if xq_rp0 == 0 {
        exit(XQ_HALT);
    }
    return xq_rp0;
}

// This process's role, 0 when none (every fork's child until it sets one).
@total fn xq_role() -> u64 {
    if xq_rp0 == 0 {
        return 0;
    }
    return load64(xq_rp());
}

// Map the role page now (before any fork), so a child inherits it
// zero-filled rather than mapping its own.
@total fn xq_roleinit() -> u64 {
    if xq_rp0 == 0 {
        xq_rp0 = xo_wof();
    }
    return 0;
}

// Give this process role r (r >= 1), once: right after its fork (the
// topology), or in the process that forks the rest, before it does; then
// attach every region (xq_attach). Halts when r is 0 or the process
// already has a role.
fn xq_set_role(r: u64) -> u64 {
    xq_roleinit();
    if r == 0 || load64(xq_rp()) != 0 {
        flush();
        xq_puts(1);
        put_num(xo_getpid());
        put(' '); put('h'); put('a'); put('s'); put(' ');
        put_num(load64(xq_rp()));
        put(' '); put('w'); put('a'); put('n'); put('t'); put(' ');
        put_num(r);
        put(10);
        flush();
        return xq_die();
    }
    store64(xq_rp(), r);
    xq_attach();
    return 0;
}

@halts("halt primitive: stops the process") fn xq_badrole(want: u64, site: u64) -> ! {
    flush();
    xq_puts(0);
    put('p'); put('i'); put('d'); put(' ');
    put_num(xo_getpid());
    put(' '); put('r'); put('o'); put('l'); put('e'); put(' ');
    put_num(xq_role());
    put(' '); put('w'); put('a'); put('n'); put('t'); put(' ');
    put_num(want);
    put(' '); put('s'); put('i'); put('t'); put('e'); put(' ');
    put_num(site);
    put(10);
    flush();
    return xq_die();
}

// ---- making regions (before any fork) ----

@total fn xq_log2(x: u64) -> u64 {
    let k = 0;
    while k < 63 && (1 << k) < x fuel 64 {
        k = k + 1;
    }
    return k;
}

@total fn xq_pow2(x: u64) -> u64 {
    if x == 0 || (x & wsub(x, 1)) != 0 {
        return 0;
    }
    return 1;
}

// A new region of kind k: cap (a power of two) entries of esz bytes, the
// producer's and consumer's roles. Its id, or XQ_NONE when the table is
// full.
fn xq_mk(kind: XqKind, cap: u64, esz: u64, prole: u64, crole: u64, opt: u64) -> u64 {
    if xq_n >= XQ_MAX || cap > XQ_AMAX || esz > XQ_ESZMAX {
        return XQ_NONE;
    }
    let bytes = XQ_HDR + cap * esz;
    if bytes >= XO_MAXB {
        return XQ_NONE;
    }
    let q = xq_n;
    xq_roleinit();
    xo_jit_init();
    xq_base[q] = xq_shm(bytes);
    xq_bytes[q] = bytes;
    xq_mask[q] = wsub(cap, 1);
    xq_esh[q] = xq_log2(esz);
    xq_kind[q] = kind;
    xq_opt[q] = opt;
    xq_ph[q] = 0;
    xq_pct[q] = 0;
    xq_ct[q] = 0;
    xq_cch[q] = 0;
    xq_n = q + 1;
    let r = xq_reg(q);
    store64(r + XQ_KIND, kind);
    store64(r + XQ_CAP, cap);
    store64(r + XQ_ESZ, esz);
    store64(r + XQ_PROLE, prole);
    store64(r + XQ_CROLE, crole);
    store64(r + XQ_OPT, opt);
    return q;
}

// A ring of cap entries (a power of two, 2..2^28) of esz bytes (a power of
// two, 4..4096), produced by the process with role prole and consumed by
// the one with role crole; opt XQ_O_NOFENCE or 0. Its id, or XQ_NONE.
fn xq_new(cap: u64, esz: u64, prole: u64, crole: u64, opt: u64) -> u64 {
    if cap < 2 || cap > XQ_CAPMAX || xq_pow2(cap) == 0 || esz < 4 || esz > XQ_ESZMAX || xq_pow2(esz) == 0 {
        return XQ_NONE;
    }
    return xq_mk(XqKind.Ring, cap, esz, prole, crole, opt);
}

// A byte arena of size bytes (a power of two, 4096..4 GiB), written by the
// process with role prole and released by the one with role rrole. Its
// id, or XQ_NONE.
fn xq_anew(size: u64, prole: u64, rrole: u64, opt: u64) -> u64 {
    if size < 4096 || size > XQ_AMAX || xq_pow2(size) == 0 {
        return XQ_NONE;
    }
    return xq_mk(XqKind.Arena, size, 1, prole, rrole, opt);
}

// A barrier of n participants (2..16): participant i is the process with
// role role0 + i. kind XQ_FLAT or XQ_CENTRAL. Its id, or XQ_NONE.
fn xq_bnew(n: u64, role0: u64, kind: u64) -> u64 {
    if n < 2 || n > XQ_BMAX || kind > XQ_CENTRAL || role0 == 0 || role0 > 4294967295 {
        return XQ_NONE;
    }
    let b = xq_mk(XqKind.Bar, 1, 1, role0, role0, kind);
    if b == XQ_NONE {
        return XQ_NONE;
    }
    let r = xq_reg(b);
    store64(r + XQ_BHDR, XqKind.Bar);
    store64(r + XQ_BHDR + 8, n);
    store64(r + XQ_BHDR + 16, role0);
    store64(r + XQ_BHDR + 24, kind);
    return b;
}

// Region q's capacity (entries; arena bytes; barrier participants) and entry size.
@total fn xq_cap(q: u64) -> u64 {
    let r = xq_reg(q);
    if load64(r + XQ_KIND) == XqKind.Bar {
        return load64(r + XQ_BHDR + 8);
    }
    return load64(r + XQ_CAP);
}

@total fn xq_esz(q: u64) -> u64 {
    return load64(xq_reg(q) + XQ_ESZ);
}

// Counters of ring or arena q: 0 consumer sleeps, 1 of them timed out, 2
// wakes the producer sent, 3 producer sleeps waiting for room, 4 of them
// timed out, 5 wakes the consumer sent; 6 head, 7 tail.
@total fn xq_stat(q: u64, k: u64) -> u64 {
    let r = xq_reg(q);
    if k == 0 { return load64(r + XQ_CWAITS); }
    if k == 1 { return load64(r + XQ_CTOUT); }
    if k == 2 { return load64(r + XQ_PWAKES); }
    if k == 3 { return load64(r + XQ_PWAITS); }
    if k == 4 { return load64(r + XQ_PTOUT); }
    if k == 5 { return load64(r + XQ_CWAKES); }
    if k == 6 { return load64(r + XQ_HEAD); }
    return load64(r + XQ_TAIL);
}

// ---- endpoint tokens ----

unit XqP = xq_prod until fork;
unit XqC = xq_cons until fork;
unit XqB = xq_btok until fork;

// The producer's token of ring (or arena) q, for the caller at site (a
// number its file lists): q + 1. Halts outside the producer's role.
@halts("unreviewed") fn xq_prod(q: u64, site: u64) -> XqP {
    let r = xq_reg(q);
    let want = load64(r + XQ_PROLE);
    if load64(r + XQ_KIND) == XqKind.Bar || q >= XQ_MAX {
        return xq_die();
    }
    if want == 0 || xq_role() != want {
        return xq_badrole(want, site);
    }
    return q + 1;
}

// The consumer's (arena: the releaser's) token of q: q + 1. Halts outside
// the consumer's role.
@halts("unreviewed") fn xq_cons(q: u64, site: u64) -> XqC {
    let r = xq_reg(q);
    let want = load64(r + XQ_CROLE);
    if load64(r + XQ_KIND) == XqKind.Bar || q >= XQ_MAX {
        return xq_die();
    }
    if want == 0 || xq_role() != want {
        return xq_badrole(want, site);
    }
    return q + 1;
}

// A barrier participant's token: b + 1 + 65536 i, i = role - role0. Halts
// in a process whose role is not a participant's.
@halts("unreviewed") fn xq_btok(b: u64, site: u64) -> XqB {
    let r = xq_reg(b);
    if load64(r + XQ_KIND) != XqKind.Bar || b >= 65535 {
        return xq_die();
    }
    let r0 = load64(r + XQ_BHDR + 16);
    let n = load64(r + XQ_BHDR + 8);
    let me = xq_role();
    if me < r0 {
        return xq_badrole(r0, site);
    }
    let i = me - r0;
    if i >= n || i >= XQ_BMAX {
        return xq_badrole(r0, site);
    }
    return b + 1 + 65536 * i;
}

// The region id of a ring or arena token (halts unless it names a region of
// this kind).
@halts("unreviewed") fn xq_qof(t: u64, kind: XqKind) -> u64 {
    let q = wsub(t, 1);
    if q >= xq_n || q >= XQ_MAX {
        return xq_die();
    }
    if xq_kind[q] != kind {
        return xq_die();
    }
    return q;
}

// ---- sleep and wake ----

// Wake the sleeper on word off of region q when its flag at fl is set
// (read after a fence, unless the region's options skip it); counts the
// wake at cnt.
// Budget: 225 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: one fence (call2 today) and one read of the sleeper's flag; the wake syscall only when it is set.
@insns(225) @halts("unreviewed") @pre(off <= 4088 && fl <= 4088 && cnt <= 4088) fn xq_kick(q: u64, off: Off, fl: u64, cnt: u64) -> u64 {
    if q >= XQ_MAX {
        return xq_die();
    }
    if (xq_opt[q] & XQ_O_NOFENCE) == 0 {
        xo_fence();
    }
    let r = xq_reg(q);
    if load64(r + fl) != 0 {
        xo_wake(xq_word(q, off), 2147483647);
        store64(r + cnt, wadd(load64(r + cnt), 1));
    }
    return 0;
}

// Sleep on word off of region q while its low 32 bits hold seen's: set the
// flag at fl to flv, fence, read the word again and futex-wait (at most
// the backstop) if it still holds them; counts the sleep at wc and a
// timeout at tc. 1 when it slept.
// Budget: 288 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: the flag store, a fence, one futex wait: the slow path.
@insns(288) @total @pre(off <= 4088 && fl <= 4088 && wc <= 4088 && tc <= 4088) fn xq_sleep(q: u64, off: Off, seen: u64, fl: u64, flv: u64, wc: u64, tc: u64) -> u64 {
    let r = xq_reg(q);
    store64(r + fl, flv);
    xo_fence();
    let slept = 0;
    if (load64(r + off) & 4294967295) == (seen & 4294967295) {
        store64(r + wc, wadd(load64(r + wc), 1));
        let e = xo_wait(xq_word(q, off), seen, xq_backstop());
        if e == XQ_ETIMEDOUT {
            store64(r + tc, wadd(load64(r + tc), 1));
        }
        slept = 1;
    }
    store64(r + fl, 0);
    return slept;
}

// ---- the producer ----

session XqBatch {
    -> RgFree by xq_reserve;
    RgFree: xq_slot;
    RgFree: xq_free_n;
    RgFree: xq_put;
    RgFree: xq_wseg;
    RgFree: xq_wbase;
    RgFree: xq_putn;
    RgFree -> by xq_pub;
    -> RgFull by xq_peek;
    RgFull: xq_at;
    RgFull: xq_full_n;
    RgFull: xq_rseg;
    RgFull: xq_rbase;
    RgFull -> by xq_rel;
}

// Free entries (arena: bytes), at most want: from the cached tail, and from
// the shared tail only when the cache says short.
@halts("unreviewed") fn xq_free(q: u64, want: u64) -> u64 {
    if q >= XQ_MAX {
        return 0;
    }
    let cap = wadd(xq_mask[q], 1);
    let h = xq_ph[q];
    let used = wsub(h, xq_pct[q]);
    if used > cap {
        return xq_die();
    }
    if cap - used < want {
        xq_pct[q] = load64(xq_reg(q) + XQ_TAIL);
    }
    let u2 = wsub(h, xq_pct[q]);
    if u2 > cap {
        return xq_die();
    }
    let f = cap - u2;
    if f > want {
        return want;
    }
    return f;
}

// Reserve up to want free entries of p's ring: their count n (0: full).
// Budget: 92 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~40: the cached tail, the shared tail line only when the cache says short.
@insns(92) @total fn xq_reserve(p: XqP, want: u64) -> RgFree {
    let q = xq_qof(p, XqKind.Ring);
    return xq_free(q, want);
}

@total fn xq_free_n(f: RgFree) -> u64 {
    return f + 0;
}

// Entry i (< n) of the reservation f, k bytes of it (k <= the ring's esz).
// Budget: 76 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~15: one masked entry address.
@insns(76) @halts("unreviewed") @span(return, k) fn xq_slot(p: XqP, f: RgFree, i: u64, k: u64) -> u64 {
    let q = xq_qof(p, XqKind.Ring);
    if i >= f {
        xq_die();
    }
    return xq_ent(q, wadd(xq_ph[q], i), k);
}

// Copy k bytes (k <= XQ_ESZMAX: an entry or an arena record) from s to d
// for region q: with non-temporal stores when it has XQ_O_NT (whole words;
// the tail plainly), marking a fence due before the next publish; else
// plain stores, a line (8 words) per step.
// Budget: 197 + 1363 * k / 64 instructions on the longest path (tlc check0, the largest over the builds that link this file): the 64-byte loop steps j by 64, so its body counts once per 64 bytes of k; the word and byte tails are constant.
@insns(197 + 1363 * k / 64) @total @span(d, k, s, k) @pre(k <= XQ_ESZMAX) fn xq_cp(q: u64, d: u64, s: u64, k: u64) -> u64 {
    let j = 0;
    if q < XQ_MAX && (xq_opt[q] & XQ_O_NT) != 0 && k >= 8 {
        xo_ntcpy(d, s, k);
        xq_ntpend = 1;
        j = k - (k & 7);
    } else {
        while j < k && j + 64 <= k fuel 64 {
            store64(d + j, load64(s + j));
            store64(d + j + 8, load64(s + j + 8));
            store64(d + j + 16, load64(s + j + 16));
            store64(d + j + 24, load64(s + j + 24));
            store64(d + j + 32, load64(s + j + 32));
            store64(d + j + 40, load64(s + j + 40));
            store64(d + j + 48, load64(s + j + 48));
            store64(d + j + 56, load64(s + j + 56));
            j = j + 64;
        }
        let w = 0;
        while w < 7 && j + 8 <= k fuel 7 {
            store64(d + j, load64(s + j));
            j = j + 8;
            w = w + 1;
        }
    }
    let t = 0;
    while t < 7 && j < k fuel 7 {
        store8(d + j, load8(s + j));
        j = j + 1;
        t = t + 1;
    }
    return 0;
}

// Copy k bytes (k <= XQ_RUNMAX: a piece of a batch) as xq_cp does, in
// steps of XQ_ESZMAX (4096) bytes; a piece over 4096 bytes that does not
// end on a step ends with one more step over its last 4096 bytes, which
// writes again the same bytes of the step before (a sub-span of constant
// length the checker proves, so no trusted sub-span leaf).
// Budget: 87473 + 43723 * k / 2048 instructions on the longest path (tlc check0, the largest over the builds that link this file): one xq_cp of 4096 bytes per 4096 bytes of k, plus the closing step's 4096 bytes.
@insns(87473 + 43723 * k / 2048) @total @span(d, k, s, k) @pre(k <= XQ_RUNMAX) fn xq_copy(q: u64, d: u64, s: u64, k: u64) -> u64 {
    if k <= XQ_ESZMAX {
        xq_cp(q, d, s, k);
    } else {
        let j = 0;
        while j < k && j + 4096 <= k fuel 256 {
            xq_cp(q, d + j, s + j, 4096);
            j = j + 4096;
        }
        let e = k - 4096;
        if j < k && e + 4096 <= k {
            xq_cp(q, d + e, s + e, 4096);
        }
    }
    return 0;
}

// Write entry i (< n) of the reservation f from the k bytes at src (k <=
// the ring's esz): non-temporal stores when the ring has XQ_O_NT.
// Budget: 306 + 1363 * k / 64 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: <= 24 per 64-byte entry (8 load/store pairs) beside the slot; today ~21 per byte (codegen), as xq_cp.
@insns(306 + 1363 * k / 64) @total @span(src, k) @pre(k <= XQ_ESZMAX) fn xq_put(p: XqP, f: RgFree, i: u64, src: u64, k: u64) -> u64 {
    let q = xq_qof(p, XqKind.Ring);
    let e = xq_slot(p, f, i, k);
    return xq_cp(q, e, src, k);
}

// The entries contiguous in memory from entry i of a run of n starting at
// monotonic index h of ring q: up to the run's end or the ring's end,
// whichever comes first (0 when i >= n).
@total fn xq_seg(q: u64, h: u64, n: u64, i: u64) -> u64 {
    if q >= XQ_MAX || i >= n {
        return 0;
    }
    let m = xq_mask[q];
    let left = wsub(wadd(m, 1), wadd(h, i) & m);
    let r = n - i;
    if r < left {
        return r;
    }
    return left;
}

// Runs: a reservation (or a peeked run) is at most two contiguous pieces,
// split where the ring wraps. xq_wseg gives the piece's length from entry
// i (i = 0, then i = that length while i < n), xq_wbase its address for
// bytes = entries * esz, so a producer writes a piece with plain loads and
// stores at base + k * esz: no call and no check per entry.
// Budget: 50 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~20: where the piece ends (the run or the ring).
@insns(50) @total fn xq_wseg(p: XqP, f: RgFree, i: u64) -> u64 {
    let q = xq_qof(p, XqKind.Ring);
    return xq_seg(q, xq_ph[q], f + 0, i);
}

// The address of entries [i, i + bytes / esz) of the reservation f; bytes
// at most xq_wseg(p, f, i) * esz.
// Budget: 119 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~30: the piece's address, checked once for the whole piece.
@insns(119) @halts("unreviewed") @span(return, bytes) fn xq_wbase(p: XqP, f: RgFree, i: u64, bytes: u64) -> u64 {
    let q = xq_qof(p, XqKind.Ring);
    let seg = xq_seg(q, xq_ph[q], f + 0, i);
    if seg > XQ_CAPMAX || bytes > (seg << xq_esh[q]) {
        xq_die();
    }
    return xq_runp(q, wadd(xq_ph[q], i), bytes);
}

// Write a piece from the bytes at src (bytes as xq_wbase): one copy, with
// non-temporal stores when the ring has XQ_O_NT.
// Budget: 87615 + 43723 * bytes / 2048 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: <= 24 per 64 bytes; today ~21 per byte (codegen), as xq_copy.
@insns(87615 + 43723 * bytes / 2048) @total @span(src, bytes) @pre(bytes <= XQ_RUNMAX) fn xq_putn(p: XqP, f: RgFree, i: u64, src: u64, bytes: u64) -> u64 {
    let q = xq_qof(p, XqKind.Ring);
    let d = xq_wbase(p, f, i, bytes);
    return xq_copy(q, d, src, bytes);
}

// Publish the first k (<= n) entries of the reservation f: an sfence when
// non-temporal stores are pending, one store of the head, then a wake when
// the consumer sleeps. The entries published.
// Budget: 408 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: ~40-60 beside one fence: one head store, then the consumer's sleep flag.
@insns(408) @halts("unreviewed") fn xq_pub(p: XqP, f: RgFree, k: u64) -> u64 {
    let q = xq_qof(p, XqKind.Ring);
    if k > f {
        return xq_die();
    }
    if xq_ntpend != 0 {
        xo_sfence();
        xq_ntpend = 0;
    }
    let h = wadd(xq_ph[q], k);
    xq_ph[q] = h;
    store64(xq_reg(q) + XQ_HEAD, h);
    xq_kick(q, XQ_HEAD, XQ_CSL, XQ_PWAKES);
    return k;
}

// Wait until p's ring has want free entries (at most cap): polls reads of
// the tail with a pause each, then one futex sleep on the tail (at most the
// backstop). The free entries, at most want (fewer when the sleep ended
// first: the caller loops).
// Budget: 514 + 168 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file); target: <= XQ_PMAX polls of (pause + the cached tail), then one futex sleep.
@insns(514 + 168 * polls) @total fn xq_wait_room(p: XqP, want: u64, polls: u64) -> u64 {
    let q = xq_qof(p, XqKind.Ring);
    return xq_room_wait(q, want, polls);
}

// Budget: 486 + 168 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file).
@insns(486 + 168 * polls) @total fn xq_room_wait(q: u64, want: u64, polls: u64) -> u64 {
    if q >= XQ_MAX {
        return 0;
    }
    let cap = wadd(xq_mask[q], 1);
    let w = want;
    if w > cap {
        w = cap;
    }
    let f = xq_free(q, w);
    let i = 0;
    while f < w && i < polls && i < XQ_PMAX fuel XQ_PMAX {
        xo_pause();
        f = xq_free(q, w);
        i = i + 1;
    }
    if f >= w {
        return f;
    }
    xq_sleep(q, XQ_TAIL, xq_pct[q], XQ_PSL, 1, XQ_PWAITS, XQ_PTOUT);
    return xq_free(q, w);
}

// ---- the consumer ----

// Published entries not yet released: from the cached head, and from the
// shared head only when the cache says none.
@halts("unreviewed") fn xq_have(q: u64) -> u64 {
    if q >= XQ_MAX {
        return 0;
    }
    let cap = wadd(xq_mask[q], 1);
    let t = xq_ct[q];
    let a = wsub(xq_cch[q], t);
    if a == 0 {
        xq_cch[q] = load64(xq_reg(q) + XQ_HEAD);
        a = wsub(xq_cch[q], t);
    }
    if a > cap {
        return xq_die();
    }
    return a;
}

// Entries the consumer c may peek now (no token).
@total fn xq_avail(c: XqC) -> u64 {
    return xq_have(xq_qof(c, XqKind.Ring));
}

// Peek up to max published entries of c's ring: their count n (0: empty).
// Budget: 113 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~40: the cached head, the shared head line only when the cache says empty.
@insns(113) @total fn xq_peek(c: XqC, max: u64) -> RgFull {
    let q = xq_qof(c, XqKind.Ring);
    let a = xq_have(q);
    if a > max {
        a = max;
    }
    if xq_canary == 1 && a > 0 {
        // planted: the run is released before it is read
        store64(xq_reg(q) + XQ_TAIL, wadd(xq_ct[q], a));
    }
    return a;
}

@total fn xq_full_n(f: RgFull) -> u64 {
    return f + 0;
}

// Entry i (< n) of the run f, k bytes of it (k <= the ring's esz).
// Budget: 76 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~15: one masked entry address.
@insns(76) @halts("unreviewed") @span(return, k) fn xq_at(c: XqC, f: RgFull, i: u64, k: u64) -> u64 {
    let q = xq_qof(c, XqKind.Ring);
    if i >= f {
        xq_die();
    }
    return xq_ent(q, wadd(xq_ct[q], i), k);
}

// The consumer's pieces, as xq_wseg and xq_wbase.
// Budget: 50 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~20: where the piece ends (the run or the ring).
@insns(50) @total fn xq_rseg(c: XqC, f: RgFull, i: u64) -> u64 {
    let q = xq_qof(c, XqKind.Ring);
    return xq_seg(q, xq_ct[q], f + 0, i);
}

// Budget: 119 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~30: the piece's address, checked once for the whole piece.
@insns(119) @halts("unreviewed") @span(return, bytes) fn xq_rbase(c: XqC, f: RgFull, i: u64, bytes: u64) -> u64 {
    let q = xq_qof(c, XqKind.Ring);
    let seg = xq_seg(q, xq_ct[q], f + 0, i);
    if seg > XQ_CAPMAX || bytes > (seg << xq_esh[q]) {
        xq_die();
    }
    return xq_runp(q, wadd(xq_ct[q], i), bytes);
}

// Release the first k (<= n) entries of the run f: one store of the tail,
// then a wake when the producer waits for room. The entries released.
// Budget: 287 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: ~40-60 beside one fence: one tail store, then the producer's sleep flag.
@insns(287) @halts("unreviewed") fn xq_rel(c: XqC, f: RgFull, k: u64) -> u64 {
    let q = xq_qof(c, XqKind.Ring);
    if k > f {
        return xq_die();
    }
    let t = wadd(xq_ct[q], k);
    xq_ct[q] = t;
    store64(xq_reg(q) + XQ_TAIL, t);
    xq_kick(q, XQ_TAIL, XQ_PSL, XQ_CWAKES);
    return k;
}

// Wait for published entries: polls reads of the head with a pause each,
// then one futex sleep on the head (at most the backstop). The entries
// available (0 when the sleep ended with none: the caller loops, and may
// look at other work between).
// Budget: 446 + 148 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file); target: <= XQ_PMAX polls of (pause + the cached head), then one futex sleep.
@insns(446 + 148 * polls) @total fn xq_wait(c: XqC, polls: u64) -> u64 {
    let q = xq_qof(c, XqKind.Ring);
    let a = xq_have(q);
    let i = 0;
    while a == 0 && i < polls && i < XQ_PMAX fuel XQ_PMAX {
        xo_pause();
        a = xq_have(q);
        i = i + 1;
    }
    if a != 0 {
        return a;
    }
    xq_sleep(q, XQ_HEAD, xq_ct[q], XQ_CSL, 1, XQ_CWAITS, XQ_CTOUT);
    return xq_have(q);
}

// ---- the byte arena ----
//
// Monotonic byte offsets: xq_aput reserves len contiguous bytes, never
// straddling the arena's end (when the bytes left before the end are too
// few they are skipped as padding, and the reservation starts the next
// lap); the producer writes them through xq_aw, and the offset travels in a
// fixed record of a ring, whose head store publishes the bytes with the
// record (stores stay in order). A reader reads them through xq_ar. The
// releaser frees every byte before an offset (a record's end) with
// xq_arel, in order; padding goes with the record after it.

// The padding before len bytes at offset h of arena a: 0 when they fit
// before its end, else the bytes left before it.
@total fn xq_apad(a: u64, h: u64, len: Len) -> u64 {
    if a >= XQ_MAX {
        return 0;
    }
    let m = xq_mask[a];
    let s = wadd(m, 1);
    let at = h & m;
    if xq_canary == 2 || len > s || at > s {
        return 0;
    }
    if at <= s - len {
        return 0;
    }
    return s - at;
}

// The bytes a reservation of len takes in arena a: len, or on an XQ_O_NT
// arena len rounded up to whole 64-byte lines (so every reservation starts
// on a line and its non-temporal stores write whole lines: a partial line
// costs the memory a read-modify-write).
@total fn xq_alen(a: u64, len: Len) -> u64 {
    if a < XQ_MAX && (xq_opt[a] & XQ_O_NT) != 0 && len <= XQ_AMAX {
        return (len + 63) & 18446744073709551552;
    }
    return len;
}

// The offset of len (1..size) contiguous bytes of p's arena, XQ_NONE when
// the arena has no room for them (and their padding) now.
// Budget: 186 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~40: the padding, the cached tail, one head store.
@insns(186) @halts("unreviewed") fn xq_aput(p: XqP, len: Len) -> u64 {
    let a = xq_qof(p, XqKind.Arena);
    let sz = wadd(xq_mask[a], 1);
    if len == 0 || len > sz {
        return xq_die();
    }
    let l2 = xq_alen(a, len);
    if l2 > sz {
        return xq_die();
    }
    let h = xq_ph[a];
    let need = wadd(xq_apad(a, h, l2), l2);
    if xq_free(a, need) < need {
        return XQ_NONE;
    }
    let off = wsub(wadd(h, need), l2);
    xq_ph[a] = wadd(h, need);
    store64(xq_reg(a) + XQ_HEAD, xq_ph[a]);
    return off;
}

// Wait until len bytes (with their padding) fit, as xq_wait_room: 1 when
// they fit.
// Budget: 572 + 168 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file); target: <= XQ_PMAX polls of (pause + the cached tail), then one futex sleep.
@insns(572 + 168 * polls) @total fn xq_await(p: XqP, len: Len, polls: u64) -> u64 {
    let a = xq_qof(p, XqKind.Arena);
    let l2 = xq_alen(a, len);
    let need = wadd(xq_apad(a, xq_ph[a], l2), l2);
    if xq_room_wait(a, need, polls) >= need {
        return 1;
    }
    return 0;
}

// The producer's view of bytes [off, off + len) it reserved.
// Budget: 87 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~20: the reserved bytes' address.
@insns(87) @halts("unreviewed") @span(return, len) fn xq_aw(p: XqP, off: Off, len: Len) -> u64 {
    let a = xq_qof(p, XqKind.Arena);
    let back = wsub(xq_ph[a], off);
    if back > wadd(xq_mask[a], 1) || back < len {
        xq_die();
    }
    return xq_abyte(a, off, len);
}

// Write the reserved bytes [off, off + len) from the len bytes at src:
// non-temporal stores when the arena has XQ_O_NT (the record ring's next
// xq_pub fences them).
// Budget: 958 + 1363 * len / 64 instructions on the longest path (tlc check0, the largest over the builds that link this file): the larger of xq_cp's and xq_ntlines' forms; target: <= 24 per 64 bytes (whole lines; non-temporal on an XQ_O_NT arena).
@insns(958 + 1363 * len / 64) @total @span(src, len) @pre(len <= XQ_ESZMAX) fn xq_acopy(p: XqP, off: Off, src: u64, len: Len) -> u64 {
    let a = xq_qof(p, XqKind.Arena);
    let w = xq_aw(p, off, len);
    if (xq_opt[a] & XQ_O_NT) != 0 && len <= XQ_NTLMAX {
        xq_ntlines(xq_abyte(a, off, xq_alen(a, len)), src, len);
        xq_ntpend = 1;
    } else {
        xq_cp(a, w, src, len);
    }
    return 0;
}

var xq_tw: [u8; 8];
var xq_z64: [u8; 64];

// Whole lines at d (its len rounded up to 64 bytes, which an XQ_O_NT
// arena reserved) from the len bytes at s, all with non-temporal stores:
// the words, the tail bytes as one word, then zeros to the line's end.
// xo_ntcpy is passed len (it copies len & ~7 = w bytes either way) and
// the zeros r & 63 (r <= 56), so the budget is linear in len.
// Budget: 757 + len instructions on the longest path (tlc check0, the largest over the builds that link this file): xo_ntcpy's 8 + len over the words, the tail bytes and at most 56 bytes of zeros.
@insns(757 + len) @pre(len <= XQ_NTLMAX) @trusted("d maps (len + 63) & ~63 bytes (xq_abyte over the line-rounded reservation xq_aput made) and s maps len (the caller's span): xo_ntcpy writes d[0, len & ~7) from s, then one word built in the 8-byte xq_tw from s's last len & 7 bytes at d + (len & ~7), then zeros from the 64-byte xq_z64 up to the rounded end; reads s only below len") fn xq_ntlines(d: u64, s: u64, len: Len) -> u64 {
    let w = len - (len & 7);
    xo_ntcpy(d, s, len);
    let e = w;
    if (len & 7) != 0 {
        store64(bufaddr(xq_tw), 0);
        let j = 0;
        while j < (len & 7) && j < 8 fuel 8 {
            store8(bufaddr(xq_tw) + j, load8(s + w + j));
            j = j + 1;
        }
        xo_ntcpy(d + w, bufaddr(xq_tw), 8);
        e = w + 8;
    }
    let r = ((len + 63) & 18446744073709551552) - e;
    xo_ntcpy(d + e, bufaddr(xq_z64), r & 63);
    return 0;
}

// A reader's view of bytes [off, off + len) of arena a (any process, after
// it read the record that carried off).
// Budget: 63 instructions on the longest path (tlc build0 insns, the largest over the builds that link this file); target ~15: the record's bytes' address.
@insns(63) @total @span(return, len) fn xq_ar(a: u64, off: u64, len: u64) -> u64 {
    return xq_abyte(a, off, len);
}

// Release every byte of c's arena before offset e (a record's end, in
// order): one store of the tail, then a wake when the producer waits.
// Budget: 288 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: ~40-60 beside one fence: one tail store, then the producer's sleep flag.
@insns(288) @halts("unreviewed") fn xq_arel(c: XqC, e: u64) -> u64 {
    let a = xq_qof(c, XqKind.Arena);
    let r = xq_reg(a);
    if e < xq_ct[a] || e > load64(r + XQ_HEAD) {
        return xq_die();
    }
    xq_ct[a] = e;
    store64(r + XQ_TAIL, e);
    xq_kick(a, XQ_TAIL, XQ_PSL, XQ_CWAKES);
    return 0;
}

// ---- the barrier ----
//
// A generation epoch: participant i's word holds the last generation it
// arrived at, written by i alone. Flat: each participant waits until every
// word reaches g. Central: participant 0 waits for every word, then stores
// the release word = g; the others wait for the release word. A waiter
// spins, then sleeps on the word it waits for with its flag set to
// g * 32 + (that participant + 1, or 17 for the release word); whoever
// stores that word then fences and wakes it.

@halts("unreviewed") fn xq_bof(t: u64) -> u64 {
    let b = wsub(t & 65535, 1);
    if b >= xq_n || b >= XQ_MAX {
        return xq_die();
    }
    if xq_kind[b] != XqKind.Bar {
        return xq_die();
    }
    return b;
}

@halts("unreviewed") fn xq_bme(t: u64) -> u64 {
    let i = t >> 16;
    if i >= XQ_BMAX {
        return xq_die();
    }
    return i;
}

// Arrive at the next generation: its number g.
// Budget: 1852 instructions on the longest path (tlc check0, the largest over the builds that link this file); target: ~10 beside one fence: one generation store, then the waiters' flags (n <= 16).
@insns(1852) @halts("unreviewed") fn xq_barrive(t: XqB) -> u64 {
    let b = xq_bof(t);
    let i = xq_bme(t);
    let r = xq_reg(b);
    let n = load64(r + XQ_BHDR + 8);
    let g = wadd(xq_ph[b], 1);
    if g >= 576460752303423488 || n > XQ_BMAX || i >= XQ_BMAX {
        return xq_die();
    }
    xq_ph[b] = g;
    store64(r + XQ_BP + 128 * i, g);
    xo_fence();
    let want = g * 32 + i + 1;
    let woke = 0;
    let j = 0;
    while j < n && j < XQ_BMAX && woke == 0 fuel 16 {
        if j != i && load64(r + XQ_BP + 128 * j + 8) == want {
            xo_wake(xq_word(b, XQ_BP + 128 * i), 2147483647);
            store64(r + XQ_BP + 128 * i + 32, wadd(load64(r + XQ_BP + 128 * i + 32), 1));
            woke = 1;
        }
        j = j + 1;
    }
    return g;
}

// Wait until word off of barrier b reaches g: polls spins, then sleeps
// with flag value flv (each at most the backstop). Sleeps taken.
// Budget: 354042744143934 + 112 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file). The constant is the XQ_FUEL sleeps of a wait until g arrives; xq_bstep is the bounded step.
@insns(354042744143934 + 112 * polls) @total @pre(off <= 4088 && i < XQ_BMAX) fn xq_bspin(b: u64, i: u64, off: Off, g: u64, flv: u64, polls: u64) -> u64 {
    let r = xq_reg(b);
    let x = load64(r + off);
    let k = 0;
    while x < g && k < polls && k < XQ_PMAX fuel XQ_PMAX {
        xo_pause();
        x = load64(r + off);
        k = k + 1;
    }
    let sl = 0;
    while x < g && sl < XQ_FUEL fuel XQ_FUEL {
        xq_sleep(b, off, x, XQ_BP + 128 * i + 8, flv, XQ_BP + 128 * i + 16, XQ_BP + 128 * i + 24);
        sl = sl + 1;
        x = load64(r + off);
    }
    return sl;
}

// Wait until every participant arrived at g (xq_barrive's). Sleeps taken.
// Budget: 6018726650448973 + 1904 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file). The constant is xq_bspin's XQ_FUEL sleeps per participant; xq_bstep is the bounded step.
@insns(6018726650448973 + 1904 * polls) @halts("unreviewed") fn xq_bawait(t: XqB, g: u64, polls: u64) -> u64 {
    let b = xq_bof(t);
    let i = xq_bme(t);
    let r = xq_reg(b);
    let n = load64(r + XQ_BHDR + 8);
    let kind = load64(r + XQ_BHDR + 24);
    if n > XQ_BMAX || g >= 576460752303423488 || i >= XQ_BMAX {
        return xq_die();
    }
    if kind == XQ_CENTRAL && i != 0 {
        return xq_bspin(b, i, XQ_BREL, g, g * 32 + 17, polls);
    }
    let last = n;
    if xq_canary == 3 && kind == XQ_FLAT && i + 1 < n {
        last = n - 1;
    }
    let sl = 0;
    let j = 0;
    while j < last && j < XQ_BMAX fuel 16 {
        if j != i {
            sl = wadd(sl, xq_bspin(b, i, XQ_BP + 128 * j, g, g * 32 + j + 1, polls));
        }
        j = j + 1;
    }
    if kind == XQ_CENTRAL {
        store64(r + XQ_BREL, g);
        xo_fence();
        let woke = 0;
        j = 1;
        while j < n && j < XQ_BMAX && woke == 0 fuel 16 {
            if load64(r + XQ_BP + 128 * j + 8) == g * 32 + 17 {
                xo_wake(xq_word(b, XQ_BREL), 2147483647);
                store64(r + XQ_BP + 32, wadd(load64(r + XQ_BP + 32), 1));
                woke = 1;
            }
            j = j + 1;
        }
    }
    return sl;
}

// One bounded step of the wait for generation g (xq_barrive's): 1 when
// every participant this one waits for has arrived at g (a central leader
// then stores the release word and wakes its followers, so call it until
// it returns 1), else 0 after at most polls pause-spins and one futex sleep
// (at most the backstop) on the first word still short; polls <= XQ_PMAX. For callers that
// must bound each wait (the topology's supervisors and budgets).
// Budget: 2430 + 111 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file); target: <= XQ_PMAX polls of (pause + one word), then one futex sleep.
@insns(2430 + 111 * polls) @halts("unreviewed") @pre(polls <= XQ_PMAX) fn xq_bstep(t: XqB, g: u64, polls: u64) -> u64 {
    let b = xq_bof(t);
    let i = xq_bme(t);
    let r = xq_reg(b);
    let n = load64(r + XQ_BHDR + 8);
    let kind = load64(r + XQ_BHDR + 24);
    if n > XQ_BMAX || g >= 576460752303423488 || i >= XQ_BMAX {
        return xq_die();
    }
    // the word to wait on: the release word (a central follower), else the
    // first participant short of g
    let off = XQ_BREL;
    let flv = g * 32 + 17;
    let short = 0;
    if kind == XQ_CENTRAL && i != 0 {
        if load64(r + XQ_BREL) < g {
            short = 1;
        }
    } else {
        let j = 0;
        while j < n && j < XQ_BMAX && short == 0 fuel 16 {
            if j != i && load64(r + XQ_BP + 128 * j) < g {
                short = 1;
                off = XQ_BP + 128 * j;
                flv = g * 32 + j + 1;
            }
            j = j + 1;
        }
    }
    if short == 1 {
        let x = load64(r + off);
        let k = 0;
        while x < g && k < polls fuel XQ_PMAX {
            xo_pause();
            x = load64(r + off);
            k = k + 1;
        }
        if x < g {
            xq_sleep(b, off, x, XQ_BP + 128 * i + 8, flv, XQ_BP + 128 * i + 16, XQ_BP + 128 * i + 24);
        }
        return 0;
    }
    if kind == XQ_CENTRAL && i == 0 && load64(r + XQ_BREL) < g {
        store64(r + XQ_BREL, g);
        xo_fence();
        let woke = 0;
        let j = 1;
        while j < n && j < XQ_BMAX && woke == 0 fuel 16 {
            if load64(r + XQ_BP + 128 * j + 8) == g * 32 + 17 {
                xo_wake(xq_word(b, XQ_BREL), 2147483647);
                store64(r + XQ_BP + 32, wadd(load64(r + XQ_BP + 32), 1));
                woke = 1;
            }
            j = j + 1;
        }
    }
    return 1;
}

// Arrive and wait: the generation passed.
// Budget: 6018726650450841 + 1904 * polls instructions on the longest path (tlc check0, the largest over the builds that link this file). As xq_bawait.
@insns(6018726650450841 + 1904 * polls) @total fn xq_bar(t: XqB, polls: u64) -> u64 {
    let g = xq_barrive(t);
    xq_bawait(t, g, polls);
    return g;
}

// Barrier b's participant i, counter k: 0 sleeps, 1 of them timed out, 2
// wakes sent, 3 its generation.
@total fn xq_bstat(b: u64, i: u64, k: u64) -> u64 {
    if i >= XQ_BMAX || k > 3 {
        return 0;
    }
    let r = xq_reg(b);
    if k == 0 { return load64(r + XQ_BP + 128 * i + 16); }
    if k == 1 { return load64(r + XQ_BP + 128 * i + 24); }
    if k == 2 { return load64(r + XQ_BP + 128 * i + 32); }
    return load64(r + XQ_BP + 128 * i);
}
unitless xq_sl8.off "a byte offset into a header page, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless xq_word.off "a byte offset into a header page, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless xq_abyte.off "an arena offset, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless xq_abyte.len "a byte length, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless xq_ar.off "an arena offset, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless xq_ar.len "a byte length, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
