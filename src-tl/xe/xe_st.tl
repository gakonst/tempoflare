// xe_st.tl: xe's state interface, the layouts and calls shared by xe's hot
// tier (the arenas), its cold tier (disk3, or xe_cold_mem.tl over the
// node's in-memory store), the root engine (r3) and persistence
// (docs/engine/xe_state_iface.md). Prefixes: xs_ (layouts, the shared
// region, the owner), xk_ (the key table), xw_ (the write set and the
// shards' slices).
//
// The key table. Every key xe holds (a storage slot, or an account) has a
// key id (kid, 1..cap-1; 0 is none) and one 128-byte entry, in shared
// memory mapped before any fork, written when the key is interned:
//   hashed owner keccak(addr) 32 @0 | hashed slot keccak(slot) 32 @32 |
//   raw slot 32 @64 | raw addr 20 @96 | kind u8 @116 |
//   nibble + 1 u8 @117 | freed block u64 @120
// so neither r3, the stager nor exec hashes a key again: a write set names
// keys by kid and every reader resolves kid -> keys here. The hashed owner
// and the hashed slot are written later, in batches (xk_hseal): xk_intern
// hashes nothing, it stores the raw keys and marks the entry pending
// (XS_K_PEND in the kind byte; xk_kind and every compare mask it off),
// with the hashed owner's two words holding the owner's private list of
// pending kids. A kid's hashed keys are valid only once xk_hsealed(kid)
// is 1: the owner calls xk_hseal after interning and before anything
// reads hashed keys, emits a slot entry naming the kid or publishes a
// range naming it (the r3 feed, the stager), and xk_hseal hashes every
// pending entry's address and, for a slot, its slot 8 at a time
// (keccak256_many; an account's hashed slot is zero). A revived kid keeps its state
// (pending or sealed); a pending kid reclaimed leaves the list. Only the owner
// (xs_own: the process that called xs_open, xe's leader L) interns, frees
// and reclaims; any forked process reads entries by kid. A kid freed in
// block f (the key left xe's hot tier) stays valid, with the same keys, until
// block f is committed: the owner reuses it only once f <= the committed
// watermark (xk_reusable), which the owner publishes as
// min(stager done, r3 closed). An intern of a freed key not yet reclaimed
// revives the same kid. Kids carry no meaning: they come from one counter
// and one free stack. A slot's write-set entry carries its r3 trie key's
// first nibble instead (XS_W_NIB_SHIFT), so r3's workers split a write
// set by word 0 alone.
//
// The write set. One 40-byte entry per written key per block:
//   kid | kind << 32 | (nibble + 1) << 40 (one word) @0 |
//   value 32 (big-endian word) @8
// where nibble, a slot entry's only, is its hashed slot's first nibble,
// read from the sealed key table by the emitter (xw_put, xw_se_set; 0 when
// the kid is still pending: not carried, counted, xw_uncarried)
// in a ring of cap entries (xw_*), with a parallel ring of 32-byte old
// values (the key's committed value before the block: the undo log a fork
// switch replays backwards). Each key has exactly one emitter per block (its
// owner shard; fee accumulators and the cold tier on L), which emits only
// the key's final value, so no reader orders or dedups entries. Shards
// publish their entries on their own xq ring (xe_ring.tl, session XqBatch);
// the owner copies each ring's entries into the block's range (xw_take). A block's
// range is [off, off + n) of the ring's monotonic index (xw_end), and stays
// until the owner releases it (xw_release) once the block is committed or
// dropped.
//
// Kinds: XsKind.Slot (a storage slot) is the hot shape's only kind. The
// general tier also emits an account (one kid, interned as XsKind.ABal with
// slot zero) as three consecutive entries ABAL, ANONCE (the value's low 8
// bytes), ACH (zero: the account is absent), then ACC whenever its TIP-1108
// commitment is nonzero or changed (r3 builds the account leaf from the
// group, so a group without ACC writes cc as zero), and
// XsKind.Del (the account and its storage removed) ahead of every other
// entry of that owner in the block: the owner's own entries go first in a
// block's range.

@deterministic;

const XS_HALT = 93;

const XS_KE = 128;
const XS_K_HOWN = 0;
const XS_K_HSLOT = 32;
const XS_K_SLOTB = 64;
const XS_K_ADDR = 96;
const XS_K_KIND = 116;     // u8: the kind, | XS_K_PEND while the hashed owner is pending
const XS_K_PEND = 128;
const XS_K_NIB = 117;      // u8: a sealed slot's hashed slot's first nibble + 1 (0: pending, or an account)
const XS_K_FREED = 120;

const XS_WE = 40;
const XS_W_KK = 0;        // kid (low 32 bits) | kind << 32 | (nibble + 1) << 40
// A slot entry's word XS_W_KK carries its hashed slot's first nibble + 1
// in bits 40..44 (0: not carried, its kid pending at the emit; r3 then
// routes by kid & 15, which no longer names the nibble, and stops with
// R3_E_WS): r3's workers pick their entries by it (store/r3.tl
// R3_WS_NIB). The kind is bits 32..39, so a reader of the kind masks it
// (& 255, xw_kind).
const XS_W_NIB_SHIFT = 40;
const XS_W_VAL = 8;

const XS_SE = 72;         // a shard entry: an XS_WE entry, then the old value 32 @40
const XS_S_OLD = 40;

enum XsKind {
    Slot,
    ABal,
    ANonce,
    ACh,
    Acc,
    Del,
}

// The control page, shared: committed watermark @0 (owner) | ring head @64
// (owner) | ring tail @128 (owner) | interned @192 | reclaimed @256 |
// revived @320 | sealed (hashed at xk_hseal) @384.
const XS_CTLB = 4096;
const XS_C_DONE = 0;
const XS_C_HEAD = 64;
const XS_C_TAIL = 128;
const XS_C_NK = 192;
const XS_C_NR = 256;
const XS_C_NV = 320;
const XS_C_NS = 384;
const XS_CAPMAX = 268435456;
const XS_PMAX = 8;        // index probe length (xk_cell)
const XS_HB = 256;        // entries hashed per keccak256_many call (xk_hseal)

var xs_kt: u64;           // key table, XS_KE * xs_kcap bytes (shared)
@range(268435456) var xs_kcap: u64;
var xs_ix: u64;           // index: 8-byte cells, tag 32 | kid 32 (shared, owner-written)
@range(2147483648) var xs_icap: u64;        // cells: 8 * xs_kcap (load at most 1/8)
var xs_ctag: u64;         // the last xk_cell's tag (the index hash's high 32 bits)
var xs_fq: u64;           // freed queue: 16-byte (kid, block) entries, FIFO (private to the owner)
var xs_fh: u64;           // queue head (next push), monotonic
var xs_ft: u64;           // queue tail (next pop), monotonic
var xs_fs: u64;           // free kids: one stack of xs_kcap 8-byte entries (private)
var xs_fsn: u64;          // the free kids on it
var xs_flast: u64;        // the last free's block (frees come in block order)
var xs_nx: u64;           // the next never-used kid
var xs_wunc: u64;         // this process's slot entries emitted with no nibble (kid pending)
var xs_ph: u64;           // the pending kids (xk_hseal): the list's first, 0 when none (private)
var xs_pn: u64;           //   and their count
var xs_hsrc: [u8; 2048];  // xk_hseal's batch (XS_HB words each): addresses, lengths, digests
var xs_hlen: [u8; 2048];
var xs_hdst: [u8; 2048];
var xs_hkid: [u64; 256];  //   and their kids
var xs_ws: u64;           // write-set ring, XS_WE * xs_wcap (shared)
var xs_wo: u64;           // old values, 32 * xs_wcap (shared)
@range(268435456) var xs_wcap: u64;
var xs_ctl: u64;          // control page and slices (shared)
var xs_ctlb: u64;
var xs_wp0: u64;          // the owner's handle page (MADV_WIPEONFORK)
var xs_boff: u64;
var xs_orole: u64;         // the role xs_adopt accepts (0: the opener owns the regions)         // the open block's first ring index
var xs_m_own: [u8; 40] = "\nxe_st: owner call outside the owner: ";

// ---- memory ----

// The shared regions are xe_mem's (src-tl/xe/xe_mem.tl): xs_plan plans
// them, xm_open maps and prefaults them before any fork, xs_open takes
// them. A process forked later attaches (xm_attach) before its hot loop.

// The OS seam of the state interface (tl0c/det.tl): thin syscall wrappers.
world xe_st_os {
    spawn: xs_pmap, xs_wof, xs_getpid;
}

// n private bytes (the owner's own queues), faulted in now.
@trusted("mmap(2) MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE of n bytes; halts when it fails, so the result maps n zeroed bytes") @span(return, n) fn xs_pmap(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 0x8022, wsub(0, 1), 0);
    if p > 18446744073709547520 {
        exit(XS_HALT);
    }
    return p;
}

@trusted("mmap(2) of one private page, then madvise(2) MADV_WIPEONFORK: every later fork's child sees it zero-filled; halts when either fails") @span(return, 4096) fn xs_wof() -> u64 {
    let p = syscall6(9, 0, 4096, 3, 34, wsub(0, 1), 0);
    if p > 18446744073709547520 {
        exit(XS_HALT);
    }
    if syscall6(28, p, 4096, 18, 0, 0, 0) != 0 {
        exit(XS_HALT);
    }
    return p;
}

@trusted("raw syscall: getpid") fn xs_getpid() -> u64 {
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

// d[0..32) = s[0..32)
@total @span(d, 32, s, 32) fn xs_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

// as three words, the last at 12 (bytes 12..19, overlapping the second)
@total @span(d, 20, s, 20) fn xs_cp20(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 12, load64(s + 12));
    return 0;
}

@total @span(d, 32) fn xs_zero32(d: u64) -> u64 {
    store64(d, 0);
    store64(d + 8, 0);
    store64(d + 16, 0);
    store64(d + 24, 0);
    return 0;
}

// ---- the regions (each base was set once by xs_open) ----
//
// Each accessor gives one entry of a region whose base and capacity
// xs_open set once (their only assignment): the index is masked by, or
// checked against, the capacity, so the entry lies inside the mapping.

@trusted("xs_kt is 0 or the XS_KE * xs_kcap-byte shared region xs_open took from xe_mem's plan (xm_at); kid is checked below xs_kcap (a halt otherwise), so the entry lies inside it; halts on 0") @span(return, XS_KE) fn xk_ent(kid: u64) -> u64 {
    if xs_kt == 0 || kid == 0 || kid >= xs_kcap {
        exit(XS_HALT);
    }
    return xs_kt + kid * XS_KE;
}

@trusted("xs_ix is 0 or the 8 * xs_icap-byte shared region xs_open took from xe_mem's plan (xm_at) (xs_icap a power of two); c is masked by xs_icap - 1; halts on 0") @span(return, 8) fn xs_icell(c: u64) -> u64 {
    if xs_ix == 0 {
        exit(XS_HALT);
    }
    return xs_ix + 8 * (c & (xs_icap - 1));
}

@trusted("xs_fq is 0 or the 16 * xs_kcap-byte private mapping xs_open made (xs_kcap a power of two); i is masked by xs_kcap - 1; halts on 0") @span(return, 16) fn xs_fqe(i: u64) -> u64 {
    if xs_fq == 0 {
        exit(XS_HALT);
    }
    return xs_fq + 16 * (i & (xs_kcap - 1));
}

@trusted("xs_fs is 0 or the 8 * xs_kcap-byte private mapping xs_open made (xs_kcap a power of two); i is masked by xs_kcap - 1; halts on 0") @span(return, 8) fn xs_fse(i: u64) -> u64 {
    if xs_fs == 0 {
        exit(XS_HALT);
    }
    return xs_fs + 8 * (i & (xs_kcap - 1));
}

// Ring entry i (a monotonic index, masked), and its old value.
@trusted("xs_ws is 0 or the XS_WE * xs_wcap-byte shared region xs_open took from xe_mem's plan (xm_at) (xs_wcap a power of two); i is masked by xs_wcap - 1; halts on 0") @span(return, XS_WE) fn xw_ent(i: u64) -> u64 {
    if xs_ws == 0 {
        exit(XS_HALT);
    }
    return xs_ws + XS_WE * (i & (xs_wcap - 1));
}

@trusted("xs_wo is 0 or the 32 * xs_wcap-byte shared region xs_open took from xe_mem's plan (xm_at) (xs_wcap a power of two); i is masked by xs_wcap - 1; halts on 0") @span(return, 32) fn xw_oldp(i: u64) -> u64 {
    if xs_wo == 0 {
        exit(XS_HALT);
    }
    return xs_wo + 32 * (i & (xs_wcap - 1));
}

@trusted("xs_ctl is 0 or the xs_ctlb-byte shared region xs_open took from xe_mem's plan (xm_at), xs_ctlb >= XS_CTLB; halts on 0") @span(return, XS_CTLB) fn xs_ctlp() -> u64 {
    if xs_ctl == 0 {
        exit(XS_HALT);
    }
    return xs_ctl;
}

@span(return, 4096) fn xs_wp() -> u64 {
    if xs_wp0 == 0 {
        exit(XS_HALT);
    }
    return xs_wp0;
}

// ---- the owner ----
//
// Only the process that called xs_open interns, frees, reclaims, opens a
// block's range, copies the slices into it and moves the watermark. Its
// handle is word 0 of a private MADV_WIPEONFORK page, so a forked shard,
// root worker or stager holds none; an owner call there halts in xs_own
// (exit XS_HALT) naming the caller's site. The token goes stale at a fork
// (tl0c 118).
unit XsOwn = xs_own until fork;

@total fn xs_isown() -> u64 {
    if xs_wp0 == 0 {
        return 0;
    }
    if load64(xs_wp()) != 1 {
        return 0;
    }
    return 1;
}

// An owner call outside the owner: the message, then exit XS_HALT. Never
// returns, so its path costs nothing in xs_own's bound (tl0c ic_halt).
fn xs_own_die(site: u64) -> ! {
    flush();
    let i = 0;
    while i < 40 fuel 40 {
        let c = xs_m_own[i];
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    put_num(xs_getpid());
    put(' '); put('s'); put('i'); put('t'); put('e'); put(' ');
    put_num(site);
    put(10);
    flush();
    exit(XS_HALT);
    return 0;
}

@insns(27)
@halts("unreviewed") fn xs_own(site: u64) -> XsOwn {
    if xs_isown() == 0 {
        xs_own_die(site);
        return 0;
    }
    return 1;
}

// Plan the shared regions in xe_mem's plan (src-tl/xe/xe_mem.tl), before
// xm_open, for kcap keys (a power of two), wcap write-set entries (a power
// of two): the key table XM_R_KT, its index XM_R_KIX (8 cells, 64 bytes, a
// key: the index's load at most 1/8), the write-set ring
// XM_R_WR and its old values XM_R_WO, the control page XM_R_CTL (the
// shards' rings are xe_ring.tl's, xq_new), each on its own 2 MiB pages. 0, or 1 (a size out of range, or
// xm_plan refused one).
fn xs_plan(kcap: u64, wcap: u64) -> u64 {
    if kcap < 16 || kcap > XS_CAPMAX || kcap & (kcap - 1) != 0 {
        return 1;
    }
    if wcap < 16 || wcap > XS_CAPMAX || wcap & (wcap - 1) != 0 {
        return 1;
    }
    if xm_plan(XM_R_KT, XS_KE * kcap, 2097152) != 0 {
        return 1;
    }
    if xm_plan(XM_R_KIX, 64 * kcap, 2097152) != 0 {
        return 1;
    }
    if xm_plan(XM_R_WR, XS_WE * wcap, 2097152) != 0 {
        return 1;
    }
    if xm_plan(XM_R_WO, 32 * wcap, 2097152) != 0 {
        return 1;
    }
    if xm_plan(XM_R_CTL, XS_CTLB, 2097152) != 0 {
        return 1;
    }
    return 0;
}

// Take the regions xs_plan planned, once xm_open mapped them (before any
// fork), with the same sizes. The caller becomes the owner. 0, or 1 (owner
// already, a size out of range, the plan not open or planned with other
// sizes; nothing taken).
fn xs_open(kcap: u64, wcap: u64) -> u64 {
    return xs_open_as(kcap, wcap, 0);
}

// As xs_open, for an owner forked later: with role != 0 nobody owns the
// regions until the process with that role (xe_ring.tl's xq_role, set by the
// topology right after its fork) calls xs_adopt once; the process that maps
// them (the supervisor) never owns them. Role 0: the caller, as xs_open.
fn xs_open_as(kcap: u64, wcap: u64, role: u64) -> u64 {
    if xs_wp0 != 0 || xm_isopen() == 0 {
        return 1;
    }
    if kcap < 16 || kcap > XS_CAPMAX || kcap & (kcap - 1) != 0 {
        return 1;
    }
    if wcap < 16 || wcap > XS_CAPMAX || wcap & (wcap - 1) != 0 {
        return 1;
    }
    let ctlb = XS_CTLB;
    if xm_len(XM_R_KT) != XS_KE * kcap || xm_len(XM_R_KIX) != 64 * kcap || xm_len(XM_R_WR) != XS_WE * wcap || xm_len(XM_R_WO) != 32 * wcap || xm_len(XM_R_CTL) != ctlb {
        return 1;
    }
    xs_kcap = kcap;
    xs_kt = xm_at(XM_R_KT, XS_KE * kcap);
    xs_icap = 8 * kcap;
    xs_ix = xm_at(XM_R_KIX, 64 * kcap);
    xs_ph = 0;
    xs_pn = 0;
    xs_fq = xs_pmap(16 * kcap);
    xs_fs = xs_pmap(8 * kcap);
    // kid 0 is none
    xs_nx = 1;
    xs_fsn = 0;
    xs_wcap = wcap;
    xs_ws = xm_at(XM_R_WR, XS_WE * wcap);
    xs_wo = xm_at(XM_R_WO, 32 * wcap);
    xs_ctlb = ctlb;
    xs_ctl = xm_at(XM_R_CTL, ctlb);
    xs_wp0 = xs_wof();
    xs_orole = role;
    if role == 0 {
        store64(xs_wp(), 1);
    }
    return 0;
}

// The owner role's process takes ownership (after its fork, once): 0, or 1
// when the regions were opened for another role (or none), this process
// has another role, or it owns them already. Its handle is its own copy of
// the MADV_WIPEONFORK page, so its later forks hold none either.
// ownership: adopting writes only the process's own handle page
@ensures(result <= 1)
@modifies()
@total fn xs_adopt(site: u64) -> u64 {
    if xs_wp0 == 0 || xs_orole == 0 || xq_role() != xs_orole {
        return 1;
    }
    let w = xs_wp();
    if load64(w) != 0 {
        return 1;
    }
    store64(w, 1);
    return 0;
}

// ---- the watermark ----

// The last block committed by both the stager and r3 (0: none yet).
@total fn xs_committed() -> u64 {
    return load64(xs_ctlp() + XS_C_DONE);
}

@modifies()
@total fn xs_set_committed(o: XsOwn, n: u64) -> u64 {
    store64(xs_ctlp() + XS_C_DONE, n);
    return 0;
}

// ---- the key table ----

@total fn xs_mix(h: u64, w: u64) -> u64 {
    let x = wmul(h ^ w, 0x9E3779B97F4A7C15);
    return x ^ (x >> 29);
}

// The index hash of (addr, slot, kind): never 0 in its high 32 bits.
@insns(105) @total @span(addr20, 20, slot32, 32) fn xk_hash(addr20: u64, slot32: u64, kind: XsKind) -> u64 {
    let h = xs_mix(kind, load64(addr20));
    h = xs_mix(h, load64(addr20 + 8));
    // bytes 16..19 as one little-endian word: the high half of the word at 12
    h = xs_mix(h, load64(addr20 + 12) >> 32);
    h = xs_mix(h, load64(slot32));
    h = xs_mix(h, load64(slot32 + 8));
    h = xs_mix(h, load64(slot32 + 16));
    h = xs_mix(h, load64(slot32 + 24));
    if h >> 32 == 0 {
        h = h | 4294967296;
    }
    return h;
}

@total @span(return, 32) fn xk_hown(kid: u64) -> u64 { return xk_ent(kid) + XS_K_HOWN; }
@total @span(return, 32) fn xk_hslot(kid: u64) -> u64 { return xk_ent(kid) + XS_K_HSLOT; }
@total @span(return, 32) fn xk_slot(kid: u64) -> u64 { return xk_ent(kid) + XS_K_SLOTB; }
@total @span(return, 20) fn xk_addr(kid: u64) -> u64 { return xk_ent(kid) + XS_K_ADDR; }
@total fn xk_kind(kid: u64) -> XsKind { return XsKind(load8(xk_ent(kid) + XS_K_KIND) & 127); }
@total fn xk_freed(kid: u64) -> u64 { return load64(xk_ent(kid) + XS_K_FREED); }

// 1 when kid's hashed keys are written (sealed), 0 while pending.
@total fn xk_hsealed(kid: u64) -> u64 {
    if (load8(xk_ent(kid) + XS_K_KIND) & XS_K_PEND) != 0 {
        return 0;
    }
    return 1;
}

// 1 when kid may be given to a new key at a time block n is committed: it
// was freed (in block f != 0) and f <= n. The stager and r3 assert
// xk_reusable(kid, n) == 0 for every kid of a block n's range they hold.
@total fn xk_reusable(kid: u64, n: u64) -> u64 {
    let f = xk_freed(kid);
    if f != 0 && f <= n {
        return 1;
    }
    return 0;
}

@insns(88) @total @span(e, XS_KE, addr20, 20, slot32, 32) fn xk_same(e: u64, addr20: u64, slot32: u64, kind: XsKind) -> u64 {
    if (load8(e + XS_K_KIND) & 127) != kind {
        return 0;
    }
    // the address as three words, the last at 12 (bytes 12..19)
    if load64(e + XS_K_ADDR) != load64(addr20) || load64(e + XS_K_ADDR + 8) != load64(addr20 + 8) || load64(e + XS_K_ADDR + 12) != load64(addr20 + 12) {
        return 0;
    }
    if load64(e + XS_K_SLOTB) != load64(slot32) || load64(e + XS_K_SLOTB + 8) != load64(slot32 + 8) || load64(e + XS_K_SLOTB + 16) != load64(slot32 + 16) || load64(e + XS_K_SLOTB + 24) != load64(slot32 + 24) {
        return 0;
    }
    return 1;
}

// The index cell holding (addr, slot, kind)'s kid, else the empty cell its
// insert would take; xs_icap when neither lies within XS_PMAX cells of the
// key's home. Every indexed key lies within XS_PMAX of its home: an insert
// takes only such a cell (else the intern is refused, as a full table: at
// the index's load of at most 1/8 a run of 8 occupied cells is rare: 2^17
// simulated inserts at that load, five seeds, moved none more than 6 cells
// past its home), and a removal's backward shift only moves keys toward
// their homes; so a key not found within XS_PMAX is not indexed. Sets
// xs_ctag to the key's tag.
// budget: the static bound over the programs that link it (the
// validators'; 768 in the xe tests'): XS_PMAX = 8 trips, each counting the
// cell's load, the tag compare and xk_same (a cell of the same tag may hold
// another key); cost-model target ~100 (one probe, ~1.1 cells at the
// index's load of 1/8)
@insns(1165)
@total @span(addr20, 20, slot32, 32) fn xk_cell(addr20: u64, slot32: u64, kind: XsKind) -> u64 {
    let h = xk_hash(addr20, slot32, kind);
    let tag = h >> 32;
    xs_ctag = tag;
    let m = wsub(xs_icap, 1);
    let c = h & m;
    let i = 0;
    while i < XS_PMAX fuel 8 {
        let v = load64(xs_icell(c));
        if v == 0 {
            return c;
        }
        if v >> 32 == tag {
            if xk_same(xk_ent(v & 4294967295), addr20, slot32, kind) == 1 {
                return c;
            }
        }
        c = wadd(c, 1) & m;
        i = i + 1;
    }
    return xs_icap;
}

// (addr, slot, kind)'s kid, 0 when xe holds no such key. Owner only (the
// index changes under the owner's interns and reclaims).
// budget: xk_cell plus the cell read; target ~100
@insns(1199)
@total @span(addr20, 20, slot32, 32) fn xk_find(o: XsOwn, addr20: u64, slot32: u64, kind: XsKind) -> u64 {
    let c = xk_cell(addr20, slot32, kind);
    if c >= xs_icap {
        return 0;
    }
    return load64(xs_icell(c)) & 4294967295;
}

// The kid of (addr, slot, kind), interned now when xe held no such key
// (kind XsKind.Slot, or XsKind.ABal for an account: every entry of that
// account's group, ABAL, ANONCE, ACH, ACC and DEL, names its one kid):
// its raw keys stored and the entry left pending, with no hash: its hashed
// owner and hashed slot are written by the owner's next xk_hseal. A freed
// kid not reclaimed yet is revived (its freed block cleared), pending or
// sealed as it was. A new key takes the kid off the top of the free stack
// (xk_reclaim's), else the next never-used one. 0 when the table is full.
// budget: the static bound over the programs that link it (the
// validators'; 976 in the xe tests'): the probe (xk_cell) and the entry's
// stores; the hashes are xk_hseal's (one 8-way keccak share each at the
// seal)
@insns(1432)
@total @span(addr20, 20, slot32, 32) fn xk_intern(o: XsOwn, addr20: u64, slot32: u64, kind: XsKind) -> u64 {
    if kind > XsKind.ABal {
        return 0;
    }
    let c = xk_cell(addr20, slot32, kind);
    if c >= xs_icap {
        return 0;
    }
    let tag = xs_ctag;
    let v = load64(xs_icell(c));
    let ctl = xs_ctlp();
    if v != 0 {
        let k = v & 4294967295;
        if xk_freed(k) != 0 {
            store64(xk_ent(k) + XS_K_FREED, 0);
            store64(ctl + XS_C_NV, wadd(load64(ctl + XS_C_NV), 1));
        }
        return k;
    }
    let kid = 0;
    let fc = xs_fsn;
    let nx = xs_nx;
    if fc > 0 {
        fc = fc - 1;
        xs_fsn = fc;
        kid = load64(xs_fse(fc));
    } else if nx < xs_kcap {
        kid = nx;
        xs_nx = nx + 1;
    } else {
        return 0;
    }
    if kid == 0 || kid >= xs_kcap {
        return 0;
    }
    let e = xk_ent(kid);
    xs_cp20(e + XS_K_ADDR, addr20);
    xs_cp32(e + XS_K_SLOTB, slot32);
    store8(e + XS_K_KIND, kind | XS_K_PEND);
    store8(e + XS_K_NIB, 0);
    store64(e + XS_K_FREED, 0);
    // pending: first on the owner's list (next @0, previous @8 of the
    // hashed owner, which xk_hseal overwrites)
    let ph = xs_ph;
    xs_zero32(e + XS_K_HOWN);
    store64(e + XS_K_HOWN, ph);
    if ph != 0 {
        store64(xk_ent(ph) + XS_K_HOWN + 8, kid);
    }
    xs_ph = kid;
    xs_pn = wadd(xs_pn, 1);
    store64(xs_icell(c), (tag << 32) | kid);
    store64(ctl + XS_C_NK, wadd(load64(ctl + XS_C_NK), 1));
    return kid;
}

// Hash every pending entry's address into its hashed owner and, for a
// slot, its slot into its hashed slot (an account's hashed slot is
// zeroed), up to XS_HB messages a keccak256_many call (8 at a time after
// keccak_use_jit on an AVX-512 CPU), clear its pending bit and empty the
// list: every kid interned so far is then sealed (xk_hsealed). Owner
// only: after interning, before anything reads a kid's hashed keys, emits
// a slot entry naming it (its nibble, xw_kk) or publishes a range naming
// it (the r3 feed, the stager). The entries sealed. No @insns:
// keccak256_many has no static bound (its lengths come from memory).
fn xk_hseal(o: XsOwn) -> u64 {
    let got = 0;
    let k = xs_ph;
    let g = 0;
    while k != 0 && g < xs_kcap fuel 268435456 {
        let m = 0;
        let nk = 0;
        while k != 0 && m + 2 <= XS_HB && nk < XS_HB fuel 256 {
            let e = xk_ent(k);
            store64(bufaddr(xs_hsrc) + 8 * m, e + XS_K_ADDR);
            store64(bufaddr(xs_hlen) + 8 * m, 20);
            store64(bufaddr(xs_hdst) + 8 * m, e + XS_K_HOWN);
            m = m + 1;
            if (load8(e + XS_K_KIND) & 127) == XsKind.Slot {
                store64(bufaddr(xs_hsrc) + 8 * m, e + XS_K_SLOTB);
                store64(bufaddr(xs_hlen) + 8 * m, 32);
                store64(bufaddr(xs_hdst) + 8 * m, e + XS_K_HSLOT);
                m = m + 1;
            } else {
                xs_zero32(e + XS_K_HSLOT);
            }
            xs_hkid[nk] = k;
            nk = nk + 1;
            k = load64(e + XS_K_HOWN);
        }
        keccak256_many(m, bufaddr(xs_hsrc), bufaddr(xs_hlen), bufaddr(xs_hdst));
        let j = 0;
        while j < nk && j < XS_HB fuel 256 {
            let e2 = xk_ent(xs_hkid[j]);
            let kb = load8(e2 + XS_K_KIND) & 127;
            store8(e2 + XS_K_KIND, kb);
            if kb == XsKind.Slot {
                // the nibble a slot entry carries (xw_kk)
                store8(e2 + XS_K_NIB, (load8(e2 + XS_K_HSLOT) >> 4) + 1);
            }
            j = j + 1;
        }
        got = wadd(got, nk);
        g = g + 1;
    }
    xs_ph = 0;
    xs_pn = 0;
    let ctl = xs_ctlp();
    store64(ctl + XS_C_NS, wadd(load64(ctl + XS_C_NS), got));
    return got;
}

// The kids interned and not sealed yet.
@total fn xk_pending() -> u64 {
    return xs_pn;
}

// A pending kid off the owner's list (its reclaim): 1, or 0 when it was
// sealed already.
@insns(100) @total fn xk_unpend(kid: u64) -> u64 {
    let e = xk_ent(kid);
    let kb = load8(e + XS_K_KIND);
    if (kb & XS_K_PEND) == 0 {
        return 0;
    }
    let nx = load64(e + XS_K_HOWN);
    let pv = load64(e + XS_K_HOWN + 8);
    if pv == 0 {
        xs_ph = nx;
    } else {
        store64(xk_ent(pv) + XS_K_HOWN, nx);
    }
    if nx != 0 {
        store64(xk_ent(nx) + XS_K_HOWN + 8, pv);
    }
    store8(e + XS_K_KIND, kb & 127);
    xs_pn = wsub(xs_pn, 1);
    return 1;
}

// kid leaves xe's hot tier in block n (n >= 1): it keeps its keys and its
// index cell until block n is committed (xk_reclaim). 0, or 1 when the
// kid is already freed, n is 0 or n is below an earlier free's block.
@ensures(result <= 1)
@modifies(xs_fh, xs_flast)
@insns(91)
@total fn xk_free(o: XsOwn, kid: u64, n: u64) -> u64 {
    if n == 0 || xk_freed(kid) != 0 || n < xs_flast {
        return 1;
    }
    if wsub(xs_fh, xs_ft) >= xs_kcap {
        return 1;
    }
    store64(xk_ent(kid) + XS_K_FREED, n);
    let q = xs_fqe(xs_fh);
    store64(q, kid);
    store64(q + 8, n);
    xs_fh = wadd(xs_fh, 1);
    xs_flast = n;
    return 0;
}

// Remove index cell c (linear probing, backward shift: no tombstones).
@total fn xk_unindex(c: u64) -> u64 {
    let m = wsub(xs_icap, 1);
    let hole = c & m;
    let j = wadd(hole, 1) & m;
    let i = 0;
    while i < xs_icap fuel 2147483648 {
        let v = load64(xs_icell(j));
        if v == 0 {
            break;
        }
        let k = v & 4294967295;
        let home = xk_hash(xk_addr(k), xk_slot(k), xk_kind(k)) & m;
        // v moves into the hole when the hole lies on its probe path from home
        let dj = wsub(j, home) & m;
        let dh = wsub(hole, home) & m;
        if dh < dj {
            store64(xs_icell(hole), v);
            hole = j;
        }
        j = wadd(j, 1) & m;
        i = i + 1;
    }
    store64(xs_icell(hole), 0);
    return 0;
}

// Give back every kid freed in a block <= n that was not revived since:
// its index cell removed, the kid onto the free stack (the next new key's). Called by the owner
// once the watermark reaches n. The kids reclaimed.
@total fn xk_reclaim(o: XsOwn, n: u64) -> u64 {
    let got = 0;
    let i = 0;
    while xs_ft < xs_fh && i < xs_kcap fuel 268435456 {
        let q = xs_fqe(xs_ft);
        let kid = load64(q);
        let f = load64(q + 8);
        if f > n {
            break;
        }
        xs_ft = wadd(xs_ft, 1);
        if xk_freed(kid) == f {
            xk_unpend(kid);
            let c = xk_cell(xk_addr(kid), xk_slot(kid), xk_kind(kid));
            if c < xs_icap {
                xk_unindex(c);
            }
            store64(xk_ent(kid) + XS_K_FREED, 0);
            // onto the free stack
            let fc = xs_fsn;
            if fc < xs_kcap {
                store64(xs_fse(fc), kid);
                xs_fsn = fc + 1;
            }
            got = wadd(got, 1);
        }
        i = i + 1;
    }
    let ctl = xs_ctlp();
    store64(ctl + XS_C_NR, wadd(load64(ctl + XS_C_NR), got));
    return got;
}

// Keys interned (0), reclaimed (1), revived (2), sealed (3) so far.
@total fn xk_stat(i: u64) -> u64 {
    let ctl = xs_ctlp();
    if i == 0 {
        return load64(ctl + XS_C_NK);
    }
    if i == 1 {
        return load64(ctl + XS_C_NR);
    }
    if i == 3 {
        return load64(ctl + XS_C_NS);
    }
    return load64(ctl + XS_C_NV);
}

// ---- footprints (docs/HILLCLIMB.md 3.1) ----
//
// A general-tier op's keys known at admission: gen0's footprint functions
// (P_fp(op, c20, calldata, out, sl)) and imp_fp_call give an op's depth-0
// storage keys as 128-byte entries, slot 32 @0 | account 20 @32 | flags u64
// @56 (bits 0-1: class, 1 read, 2 additive, 3 exact; 8 written; 64 and 128
// an address key) | key words @64, @96. Each entry is interned here (one
// kid per key, so L's fill reads the cold tier for it before the tx is
// selected, and the write set names it), and its kid goes to kids with the
// entry's low flag byte at bits 32-39: the scheduler reads written (8) and
// the class there without the entry. The kids interned (an entry whose
// intern fails, the table full, gets kid 0 and stops the walk).
const XS_FPE = 128;
const XS_FP_SLOT = 0;
const XS_FP_ACCT = 32;
const XS_FP_FLAGS = 56;
const XS_FP_MAX = 48;     // entries of one op's footprint (6144 bytes, imp_fp_call's out)

// budget: XS_FP_MAX (48) interns at today's static bound
@insns(70580)
@total @span(fp, 6144, kids, 384) @pre(n <= XS_FP_MAX) fn xk_intern_fp(o: XsOwn, fp: u64, n: u64, kids: u64) -> u64 {
    let i = 0;
    while i < n && i < XS_FP_MAX fuel 48 {
        let e = fp + XS_FPE * i;
        let kid = xk_intern(o, e + XS_FP_ACCT, e + XS_FP_SLOT, XsKind.Slot);
        if kid == 0 {
            store64(kids + 8 * i, 0);
            return i;
        }
        store64(kids + 8 * i, kid | ((load64(e + XS_FP_FLAGS) & 255) << 32));
        i = i + 1;
    }
    return i;
}

// ---- the write set ----

@total fn xw_kid(i: u64) -> u64 { return load64(xw_ent(i) + XS_W_KK) & 4294967295; }
@total fn xw_kind(i: u64) -> u64 { return (load64(xw_ent(i) + XS_W_KK) >> 32) & 255; }
// Entry i's carried nibble + 1 (0: not carried).
@total fn xw_nib(i: u64) -> u64 { return (load64(xw_ent(i) + XS_W_KK) >> XS_W_NIB_SHIFT) & 31; }
@total @span(return, 32) fn xw_val(i: u64) -> u64 { return xw_ent(i) + XS_W_VAL; }

@total fn xw_head() -> u64 { return load64(xs_ctlp() + XS_C_HEAD); }
@total fn xw_tail() -> u64 { return load64(xs_ctlp() + XS_C_TAIL); }

// A block's range being written: opened by the owner, filled by xw_put
// (the owner's own entries, first) and xw_take (each shard's slice), closed
// by xw_end, which gives its entry count (its first index: xw_off).
session XwBlock {
    -> XwOpen by xw_begin;
    XwOpen: xw_put;
    XwOpen: xw_put_kk;
    XwOpen: xw_take;
    XwOpen -> by xw_end;
}

// Open block n's range (the token is n + 1; 0 when the ring is full).
// the owner opens a range: only its own range start moves
@modifies(xs_boff)
@insns(48)
@total fn xw_begin(o: XsOwn, n: u64) -> XwOpen {
    if wsub(xw_head(), xw_tail()) >= xs_wcap || n >= 18446744073709551615 {
        return 0;
    }
    xs_boff = xw_head();
    return n + 1;
}

// Word 0 of kid's entry of kind (kid 1..xs_kcap - 1, kind <= XsKind.Del):
// kid | kind << 32, and for a slot its hashed slot's first nibble + 1 at
// XS_W_NIB_SHIFT, read from the key table (XS_K_NIB, which xk_hseal writes
// from the hashed slot): the owner sealed the kid before it reached any
// emitter. A pending kid's slot entry carries 0 (not carried) and counts
// in this process's xw_uncarried: never a wrong nibble.
// one count of the emitting process's own
@modifies(xs_wunc)
@total fn xw_kk(kid: u64, kind: XsKind) -> u64 {
    let kk = kid | (kind << 32);
    if kind != XsKind.Slot {
        return kk;
    }
    let nb = load8(xk_ent(kid) + XS_K_NIB);
    if nb == 0 {
        xs_wunc = wadd(xs_wunc, 1);
    }
    return kk | (nb << XS_W_NIB_SHIFT);
}

// This process's slot entries emitted with no nibble (their kid pending).
@total fn xw_uncarried() -> u64 {
    return xs_wunc;
}

// Append an entry of word 0 kk (as xw_kk makes it, copied through), value
// and old value to the open range. 0, or 1 when the ring is full or kk's
// kid, kind or nibble is out of range (nothing written).
// an entry lands in the shared ring only: no owner state but the ring's head
@ensures(result <= 1)
@modifies()
@total @span(val32, 32, old32, 32) fn xw_put_kk(b: XwOpen, kk: u64, val32: u64, old32: u64) -> u64 {
    let h = xw_head();
    let kid = kk & 4294967295;
    if wsub(h, xw_tail()) >= xs_wcap || kid == 0 || kid >= xs_kcap || ((kk >> 32) & 255) > XsKind.Del || (kk >> XS_W_NIB_SHIFT) > 16 {
        return 1;
    }
    let e = xw_ent(h);
    store64(e + XS_W_KK, kk);
    xs_cp32(e + XS_W_VAL, val32);
    xs_cp32(xw_oldp(h), old32);
    store64(xs_ctlp() + XS_C_HEAD, wadd(h, 1));
    return 0;
}

// Append (kid, kind, value, old value) to the open range, a slot's entry
// with its nibble (xw_kk). 0, or 1 when the ring is full or kid or kind
// is out of range (nothing written).
// budget: today's static bound over the programs that link it, a slot's
// nibble (one key-table read) included; target 40 per key (ws emit)
// an entry lands in the shared ring: the emitter's own count besides
@ensures(result <= 1)
@modifies(xs_wunc)
@insns(178)
@total @span(val32, 32, old32, 32) fn xw_put(b: XwOpen, kid: u64, kind: XsKind, val32: u64, old32: u64) -> u64 {
    // the control page once: the ring's head and tail
    let ctl = xs_ctlp();
    let h = load64(ctl + XS_C_HEAD);
    if wsub(h, load64(ctl + XS_C_TAIL)) >= xs_wcap || kid == 0 || kid >= xs_kcap || kind > XsKind.Del {
        return 1;
    }
    let e = xw_ent(h);
    store64(e + XS_W_KK, xw_kk(kid, kind));
    xs_cp32(e + XS_W_VAL, val32);
    xs_cp32(xw_oldp(h), old32);
    store64(ctl + XS_C_HEAD, wadd(h, 1));
    return 0;
}

@modifies()
@insns(22)
@total fn xw_end(b: XwOpen) -> u64 {
    return wsub(xw_head(), xs_boff);
}

// The open (or last closed) range's first ring index.
@total fn xw_off() -> Off {
    return xs_boff;
}

// Release every ring entry before index i (a committed or dropped block's
// range end). 0, or 1 when i is past the head or before the tail.
@insns(42) @ensures(result <= 1)
@modifies()
@total fn xw_release(o: XsOwn, i: u64) -> u64 {
    if i > xw_head() || i < xw_tail() {
        return 1;
    }
    store64(xs_ctlp() + XS_C_TAIL, i);
    return 0;
}

// ---- the shards' entries (on xq rings, src-tl/xe/xe_ring.tl) ----
//
// Each shard publishes its entries on its own SPSC ring, made before any
// fork with xq_new(cap, XS_SLE, the shard's role, L's role, 0): the shard
// reserves k slots (xq_reserve: session XqBatch), writes each with
// xw_se_set(xq_slot(p, f, i, XS_SLE), kid, kind, val32, old32) and
// publishes them at once (xq_pub); L copies them into the block's range
// with xw_take. A slot holds an XS_SE-byte entry (the 40-byte entry, then
// the old value at XS_S_OLD) in XS_SLE bytes, so no slot straddles a line.
const XS_SLE = 128;

// Write one shard entry into a ring slot, a slot's with its nibble read
// from the shared key table (xw_kk: L sealed the kid before the shard got
// it; a pending one carries none and counts). 0, or 1 when kid or kind is
// out of range (the slot is then a no-op entry, kid 0, which xw_take
// skips; the shard should not publish it).
// budget: today's static bound over the programs that link it, a slot's
// nibble (one key-table read) included; target 40 per key (ws emit)
// a shard writes its ring slot and its own count, nothing of the owner's
@ensures(result <= 1)
@modifies(xs_wunc)
@insns(110)
@total @span(e, XS_SLE, val32, 32, old32, 32) fn xw_se_set(e: u64, kid: u64, kind: XsKind, val32: u64, old32: u64) -> u64 {
    if kid == 0 || kid >= xs_kcap || kind > XsKind.Del {
        store64(e + XS_W_KK, 0);
        return 1;
    }
    store64(e + XS_W_KK, xw_kk(kid, kind));
    xs_cp32(e + XS_W_VAL, val32);
    xs_cp32(e + XS_S_OLD, old32);
    return 0;
}

// Copy up to max of c's published entries into the open range, in their
// order (word 0, the carried nibble with it, copied through), and release
// them. The entries copied; stops early when the
// range's ring is full (the rest stay published for the next call). A kid
// 0 entry is released and not copied.
@total fn xw_take(b: XwOpen, c: XqC, max: u64) -> u64 {
    let f = xq_peek(c, max);
    if f == 0 {
        return 0;
    }
    let n = xq_full_n(f);
    let got = 0;
    let i = 0;
    // bounded by max (a linear budget in it once the ring calls are)
    while i < max && i < n && i < 268435456 fuel 268435456 {
        let e = xq_at(c, f, i, XS_SLE);
        let kk = load64(e + XS_W_KK);
        if kk != 0 {
            if xw_put_kk(b, kk, e + XS_W_VAL, e + XS_S_OLD) != 0 {
                break;
            }
            got = wadd(got, 1);
        }
        i = i + 1;
    }
    xq_rel(c, f, i);
    return got;
}
