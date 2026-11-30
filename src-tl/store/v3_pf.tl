// v3_pf.tl: batched cold reads of the committed v2 state (docs/ENGINE.md
// 3 item 2, milestone M1), prefix v3p_. A batch names the keys a block or
// a transaction will read (accounts by address, slots by address and
// slot); v3p_run answers every one as store/v2.tl's v2_account and v2_slot
// would at that moment, but with one keccak256_many for every hashed key
// and one batched device read (store/v2_file_batch.tl: io_uring, pread
// fallback) for every page the batch needs, each read once:
//   1. hash: keccak(addr) and keccak(slot) of every key, one call;
//   2. resolve: the delta layers (store/v2_delta.tl, newest first, through
//      their union) answer a key they hold with no IO; else the page index
//      (store/v2_index.tl, in RAM) names its page: id and checksum. Page
//      ids are deduplicated (keys of one owner or one account page share
//      one read);
//   3. read: pages v2's own page cache holds (v2_pget's hit rule: same id,
//      checksum and kind) are copied, the rest read in one v2d_read_batch;
//   4. check: each page against its kind and the checksum its index entry
//      names (v2_pget's check). Only v3p_check makes a V3pPage (a sealed
//      token), and the decoders take one, so no record is decoded from a
//      page that failed or was never read; a failure is v2_corrupt(2)
//      (fail-stop exits 94, as every v2 read), and the key reads absent;
//   5. decode: the account record (v2_ar_out: eng_account's 136-byte
//      layout) or the slot value (32 bytes), with a status per key.
// v2 reads pages with buffered pread64 (store/v2_file.tl, no O_DIRECT)
// into a per-process direct-mapped cache of the last 8,192 verified pages
// (v2_pget); the ring reads buffered too (IORING_OP_READ), so a batch also
// warms the OS page cache. v3p_warm 1 puts the pages it read into v2's
// cache as v2_pget would.
//
// store/v3_r3p.tl (r3's provider) shares the prefix and links into the same
// builds: this file's v3p_nk, v3p_slotk, v3p_rdpages, v3p_pfstat and
// v3p_pfcanary are named apart from its v3p_n, v3p_slot, v3p_read,
// v3p_stat and v3p_canary.
// API: v3p_reset(); v3p_acct(addr20) / v3p_slotk(addr20, slot32): the
// key's index (V3P_NONE when the batch is full); v3p_run(): the pages read
// from the device; then per index v3p_out_acct(i, dst136) (v2_account's
// contract: 1 and dst, or 0 and dst untouched), v3p_out_slot(i, out32)
// (v2_slot's: 1/0, out zero when absent), v3p_status(i) (V3P_* bits), and
// v3p_hkp(i), v3p_hsp(i), v3p_valp(i) (the hashed keys and the value, for
// a record table that keeps hashed keys).
//
// Checked: every buffer is a span global of constant size (v3p_init,
// mapped NORESERVE), read through accessors that halt outside it.

@deterministic;

const V3P_CAP = 16384;            // keys per batch
const V3P_KE = 320;               // a key: 0 kind | 8 status | 16 page slot + 1 | 32 addr (20) | 64 slot | 96 hk | 128 hs | 160 value (136)
const V3P_KB = 5242880;           // V3P_CAP * V3P_KE
const V3P_PCAP = 16384;           // distinct pages per batch (one per key at most)
const V3P_PE = 48;                // a page: 0 pid | 8 cs | 16 kind | 24 area index | 32 state | 40 dedupe cell
const V3P_PB = 786432;            // V3P_PCAP * V3P_PE
const V3P_AB = 67108864;          // V3P_PCAP * 4096: the page area
const V3P_OB = 131072;            // V3P_PCAP * 8: device offsets
const V3P_HCAP = 32768;           // dedupe cells: (page slot + 1) << 32 | pid, 0 empty
const V3P_HB = 262144;            // V3P_HCAP * 8
const V3P_MCAP = 32768;           // keccak messages: two per slot key
const V3P_MB = 262144;            // V3P_MCAP * 8
const V3P_DECB = 1048576;         // a decoded FA page (PF_AR records)
const V3P_HALT = 86;
const V3P_NONE = 18446744073709551615;

enum V3pKey {
    Acct = 1,
    Slot,
}
// status bits
const V3P_PRESENT = 1;            // the key exists (a slot: a nonzero value)
const V3P_LAYER = 2;              // a delta layer answered it (no page)
const V3P_PAGE = 4;               // its page answered it
const V3P_PCHIT = 8;              // that page came from v2's page cache
const V3P_BAD = 16;               // its page failed its check: absent (v2_corrupt)
const V3P_NOSTORE = 32;           // no store open: absent
const V3P_SIDE = 64;              // the side table answered it (v3p_sfirst: admission read it)

// page states
enum V3pPgSt {
    Io,
    Pc,
    Ok,
    Bad,
}

sealed V3pPage = v3p_check;

var v3p_ready: u64;
var v3p_ke: u64;                  // V3P_KB
var v3p_pp: u64;                  // V3P_PB
var v3p_area: u64;                // V3P_AB
var v3p_offs: u64;                // V3P_OB
var v3p_ht: u64;                  // V3P_HB
var v3p_ms: u64;                  // V3P_MB: message addresses
var v3p_ml: u64;                  // V3P_MB: lengths
var v3p_md: u64;                  // V3P_MB: digest addresses
var v3p_dec: u64;                 // V3P_DECB
@capacity(16384, drop) var v3p_nk: u64;
@capacity(16384, fatal) var v3p_np: u64;
var v3p_decs: u64;                // page slot + 1 whose records v3p_dec holds
var v3p_warm: u64;                // 1: pages read go into v2's page cache too
var v3p_nopc: u64;                // 1: never take a page from v2's page cache
var v3p_pfcanary: u64;              // tests/store/v3_pf.sh: 1 the layers ignored, 2 a layer's wipe ignored; the side table's: 3 pops not noted, 4 wipes not noted, 5 the rule not applied, 6 the seqlock not checked
var v3p_batches: u64;
var v3p_keys: u64;
var v3p_layer: u64;               // keys a layer answered
var v3p_pages: u64;               // distinct pages needed
var v3p_shared: u64;              // keys whose page another key of the batch needed too
var v3p_pchits: u64;
var v3p_ios: u64;                 // pages read from the device
var v3p_bad: u64;                 // pages that failed their check
var v3p_short: u64;               // pages the device could not read whole
var v3p_sfirst: u64;              // 1 (the validator only): v3p_run takes the side table's answers first
var v3p_sside: u64;               // keys the side table answered in v3p_run

@halts("halt primitive: stops the process") fn v3p_halt(code: u64) -> ! {
    exit(code);
    return 0;
}

@once fn v3p_init() -> u64 {
    if v3p_ready == 1 {
        return 0;
    }
    v3p_ke = mpt_block(V3P_KB, 1);
    v3p_pp = mpt_block(V3P_PB, 1);
    v3p_area = mpt_block(V3P_AB, 1);
    v3p_offs = mpt_block(V3P_OB, 1);
    v3p_ht = mpt_block(V3P_HB, 1);
    v3p_ms = mpt_block(V3P_MB, 1);
    v3p_ml = mpt_block(V3P_MB, 1);
    v3p_md = mpt_block(V3P_MB, 1);
    v3p_dec = mpt_block(V3P_DECB, 1);
    v3p_ready = 1;
    return 0;
}

// --- accessors ------------------------------------------------------------------

@span(return, V3P_KE) fn v3p_kp(i: u64) -> u64 {
    if v3p_ke == 0 || i >= V3P_CAP {
        exit(V3P_HALT);
    }
    return mpt_sl(v3p_ke, V3P_KB, i * V3P_KE, V3P_KE);
}

@span(return, V3P_PE) fn v3p_ppp(j: u64) -> u64 {
    if v3p_pp == 0 || j >= V3P_PCAP {
        exit(V3P_HALT);
    }
    return mpt_sl(v3p_pp, V3P_PB, j * V3P_PE, V3P_PE);
}

@span(return, 4096) fn v3p_areap(a: u64) -> u64 {
    if v3p_area == 0 || a >= V3P_PCAP {
        exit(V3P_HALT);
    }
    return mpt_sl(v3p_area, V3P_AB, a * 4096, 4096);
}

@span(return, PF_AR) fn v3p_decp(i: u64) -> u64 {
    if v3p_dec == 0 || i >= 5041 {
        exit(V3P_HALT);
    }
    return mpt_sl(v3p_dec, V3P_DECB, i * PF_AR, PF_AR);
}

fn v3p_count() -> u64 {
    return v3p_nk;
}

fn v3p_kind(i: u64) -> V3pKey {
    return V3pKey(pf_r64(v3p_kp(i), V3P_KE, 0));
}

fn v3p_status(i: u64) -> u64 {
    return pf_r64(v3p_kp(i), V3P_KE, 8);
}

fn v3p_st_or(i: u64, bits: u64) -> u64 {
    let e = v3p_kp(i);
    pf_w64(e, V3P_KE, 8, pf_r64(e, V3P_KE, 8) | bits);
    return 0;
}

@span(return, 20) fn v3p_addrp(i: u64) -> u64 {
    return mpt_sl(v3p_kp(i), V3P_KE, 32, 20);
}

@span(return, 32) fn v3p_slotp(i: u64) -> u64 {
    return mpt_sl(v3p_kp(i), V3P_KE, 64, 32);
}

@span(return, 32) fn v3p_hkp(i: u64) -> u64 {
    return mpt_sl(v3p_kp(i), V3P_KE, 96, 32);
}

@span(return, 32) fn v3p_hsp(i: u64) -> u64 {
    return mpt_sl(v3p_kp(i), V3P_KE, 128, 32);
}

// The account (136 bytes, eng_account's layout) or the slot value (its
// first 32 bytes); zero when absent.
@span(return, 136) fn v3p_valp(i: u64) -> u64 {
    return mpt_sl(v3p_kp(i), V3P_KE, 160, 136);
}

// --- a batch --------------------------------------------------------------------

// An empty batch (the dedupe cells the last one used cleared).
fn v3p_reset() -> u64 {
    v3p_unpage();
    v3p_nk = 0;
    return 0;
}

// The batch's pages dropped (the dedupe cells they used cleared).
fn v3p_unpage() -> u64 {
    v3p_init();
    if v3p_ht == 0 {
        return v3p_halt(V3P_HALT);
    }
    let j = 0;
    while j < v3p_np && j < V3P_PCAP fuel V3P_PCAP {
        let c = pf_r64(v3p_ppp(j), V3P_PE, 40);
        if c < V3P_HCAP {
            pf_w64(v3p_ht, V3P_HB, c * 8, 0);
        }
        j = j + 1;
    }
    v3p_np = 0;
    v3p_decs = 0;
    return 0;
}

// The same keys again, as just added: their pages and answers dropped, for
// a v3p_run that reads them anew (a reader's batch that met a page freed
// under its view, node/state_disk3_pfb.tl d3pf_run).
fn v3p_again() -> u64 {
    v3p_unpage();
    let i = 0;
    while i < v3p_nk && i < V3P_CAP fuel V3P_CAP {
        let e = v3p_kp(i);
        pf_w64(e, V3P_KE, 8, 0);
        pf_w64(e, V3P_KE, 16, 0);
        pf_zero(mpt_sl(e, V3P_KE, 160, 136), 136);
        i = i + 1;
    }
    return 0;
}

fn v3p_add(kind: V3pKey) -> u64 {
    v3p_init();
    if v3p_nk >= V3P_CAP {
        return V3P_NONE;
    }
    let i = v3p_nk;
    v3p_nk = v3p_nk + 1;
    let e = v3p_kp(i);
    pf_zero(e, V3P_KE);
    pf_w64(e, V3P_KE, 0, kind);
    return i;
}

// Account addr into the batch: its index, or V3P_NONE when it is full.
@span(addr, 20) fn v3p_acct(addr: u64) -> u64 {
    let i = v3p_add(V3pKey.Acct);
    if i == V3P_NONE {
        return V3P_NONE;
    }
    rlp_copy_from(v3p_kp(i), V3P_KE, 32, addr, 20, 0, 20);
    return i;
}

// Slot (addr, slot) into the batch: its index, or V3P_NONE when it is full.
@span(addr, 20, slot, 32) fn v3p_slotk(addr: u64, slot: u64) -> u64 {
    let i = v3p_add(V3pKey.Slot);
    if i == V3P_NONE {
        return V3P_NONE;
    }
    let e = v3p_kp(i);
    rlp_copy_from(e, V3P_KE, 32, addr, 20, 0, 20);
    rlp_copy_from(e, V3P_KE, 64, slot, 32, 0, 32);
    return i;
}

// 1. keccak(addr) and keccak(slot) of every key, in one keccak256_many.
fn v3p_hash() -> u64 {
    if v3p_ms == 0 || v3p_ml == 0 || v3p_md == 0 {
        return v3p_halt(V3P_HALT);
    }
    let m = 0;
    let i = 0;
    while i < v3p_nk && i < V3P_CAP fuel V3P_CAP {
        let e = v3p_kp(i);
        if m > V3P_MCAP - 2 {
            return v3p_halt(V3P_HALT);
        }
        pf_w64(v3p_ms, V3P_MB, m * 8, e + 32);
        pf_w64(v3p_ml, V3P_MB, m * 8, 20);
        pf_w64(v3p_md, V3P_MB, m * 8, e + 96);
        m = m + 1;
        if pf_r64(e, V3P_KE, 0) == V3pKey.Slot {
            pf_w64(v3p_ms, V3P_MB, m * 8, e + 64);
            pf_w64(v3p_ml, V3P_MB, m * 8, 32);
            pf_w64(v3p_md, V3P_MB, m * 8, e + 128);
            m = m + 1;
        }
        i = i + 1;
    }
    if m > 0 {
        keccak256_many(m, v3p_ms, v3p_ml, v3p_md);
    }
    return 0;
}

// The batch's page slot for page pid (checksum cs, kind): an existing one
// when another key needs the same page, else a new one.
fn v3p_page(pid: u64, cs: u64, kind: PageKind) -> u64 {
    if v3p_ht == 0 {
        return v3p_halt(V3P_HALT);
    }
    let h = (wmul(pid, 0x9E3779B97F4A7C15) >> 49) & (V3P_HCAP - 1);
    let t = 0;
    while t < V3P_HCAP fuel V3P_HCAP {
        let c = pf_r64(v3p_ht, V3P_HB, h * 8);
        if c == 0 {
            if v3p_np >= V3P_PCAP {
                return v3p_halt(V3P_HALT);
            }
            let j = v3p_np;
            v3p_np = v3p_np + 1;
            let p = v3p_ppp(j);
            pf_w64(p, V3P_PE, 0, pid);
            pf_w64(p, V3P_PE, 8, cs);
            pf_w64(p, V3P_PE, 16, kind);
            pf_w64(p, V3P_PE, 24, 0);
            pf_w64(p, V3P_PE, 32, V3pPgSt.Io);
            pf_w64(p, V3P_PE, 40, h);
            pf_w64(v3p_ht, V3P_HB, h * 8, ((j + 1) << 32) | pid);
            return j;
        }
        if (c & 0xFFFFFFFF) == pid {
            let j2 = wsub(c >> 32, 1);
            let p2 = v3p_ppp(j2);
            if pf_r64(p2, V3P_PE, 8) == cs && pf_r64(p2, V3P_PE, 16) == kind {
                v3p_shared = wadd(v3p_shared, 1);
                return j2;
            }
        }
        h = (h + 1) & (V3P_HCAP - 1);
        t = t + 1;
    }
    return v3p_halt(V3P_HALT);
}

// Key i's page, named by index entry x: its slot, or the key reads absent
// when the entry is out of range (v2_pget's corruption check).
fn v3p_need(i: u64, x: u64, kind: PageKind) -> u64 {
    let pid = v2x_pid(x);
    let cs = v2x_cs(x);
    if pid < 2 || pid >= v2_np || pid > 4294967295 || cs > 4294967295 {
        v2_corrupt(2);
        v3p_st_or(i, V3P_BAD);
        return 0;
    }
    let j = v3p_page(pid, cs, kind);
    pf_w64(v3p_kp(i), V3P_KE, 16, wadd(j, 1));
    v3p_st_or(i, V3P_PAGE);
    return 0;
}

// 2. Key i against the layers, else the index: answered, or its page named.
fn v3p_resolve(i: u64) -> u64 {
    let e = v3p_kp(i);
    if v2_isopen == 0 {
        pf_w64(e, V3P_KE, 8, V3P_NOSTORE);
        return 0;
    }
    let hk = mpt_sl(e, V3P_KE, 96, 32);
    if pf_r64(e, V3P_KE, 0) == V3pKey.Acct {
        if v2l_on() == 1 && v3p_pfcanary != 1 {
            let f = v2l_acct(hk);
            if f == 1 {
                v2_ar_out(mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR), mpt_sl(e, V3P_KE, 160, 136));
                pf_w64(e, V3P_KE, 8, V3P_PRESENT | V3P_LAYER);
                v3p_layer = wadd(v3p_layer, 1);
                return 0;
            }
            if f == 2 {
                pf_w64(e, V3P_KE, 8, V3P_LAYER);
                v3p_layer = wadd(v3p_layer, 1);
                return 0;
            }
        }
        let pos = v2x_find(V2Idx.Fa, 0, v2_k8(hk));
        if pos == V2X_NONE {
            return 0;
        }
        return v3p_need(i, v2x_at(V2Idx.Fa, pos), PageKind.Fa);
    }
    let hs = mpt_sl(e, V3P_KE, 128, 32);
    let val = mpt_sl(e, V3P_KE, 160, 32);
    if v2l_on() == 1 && v3p_pfcanary != 1 && v2l_slot(hk, hs, val) == 1 && (v3p_pfcanary != 2 || v2_z32(val) == 0) {
        pf_w64(e, V3P_KE, 8, V3P_LAYER | (1 - v2_z32(val)));
        v3p_layer = wadd(v3p_layer, 1);
        return 0;
    }
    let k1 = v2_k8(hk);
    let pos2 = v2x_find(V2Idx.Fs, k1, v2_k8(hs));
    if pos2 == V2X_NONE {
        return 0;
    }
    let x = v2x_at(V2Idx.Fs, pos2);
    if v2x_k1(x) != k1 {
        return 0;
    }
    return v3p_need(i, x, PageKind.Fs);
}

// 3. The batch's pages: from v2's page cache when it holds them, the rest
// in one device batch (offsets and area slots 0..m), then 4. each checked.
fn v3p_rdpages() -> u64 {
    let np = v3p_np;
    if np > V3P_PCAP || v3p_offs == 0 || v3p_area == 0 {
        return v3p_halt(V3P_HALT);
    }
    let m = 0;
    let j = 0;
    while j < np fuel V3P_PCAP {
        let p = v3p_ppp(j);
        let pid = pf_r64(p, V3P_PE, 0);
        let st = V3pPgSt.Io;
        if v3p_nopc == 0 && v2_pc != 0 {
            let s = pid & (V2_PCN - 1);
            if v2_pc_tag(s) == ((pid << 32) | pf_r64(p, V3P_PE, 8)) && pf_r8(v2_pcp(s), 4096, 0) == pf_r64(p, V3P_PE, 16) {
                st = V3pPgSt.Pc;
            }
        }
        pf_w64(p, V3P_PE, 32, st);
        if st == V3pPgSt.Io {
            if m >= V3P_PCAP {
                return v3p_halt(V3P_HALT);
            }
            pf_w64(p, V3P_PE, 24, m);
            pf_w64(v3p_offs, V3P_OB, m * 8, wmul(pid, 4096));
            m = m + 1;
        }
        j = j + 1;
    }
    let a = m;
    j = 0;
    while j < np fuel V3P_PCAP {
        let p2 = v3p_ppp(j);
        if pf_r64(p2, V3P_PE, 32) == V3pPgSt.Pc {
            if a >= V3P_PCAP {
                return v3p_halt(V3P_HALT);
            }
            let s2 = pf_r64(p2, V3P_PE, 0) & (V2_PCN - 1);
            pf_w64(p2, V3P_PE, 24, a);
            rlp_copy_from(v3p_areap(a), 4096, 0, v2_pcp(s2), 4096, 0, 4096);
            v3p_pchits = wadd(v3p_pchits, 1);
            a = a + 1;
        }
        j = j + 1;
    }
    if m > 0 {
        let bad = v2d_read_batch(v3p_offs, v3p_area, V3P_AB, m);
        v3p_short = wadd(v3p_short, bad);
        v3p_ios = wadd(v3p_ios, m);
        v2_reads = wadd(v2_reads, m);
    }
    j = 0;
    while j < np fuel V3P_PCAP {
        let p3 = v3p_ppp(j);
        let pg = v3p_areap(pf_r64(p3, V3P_PE, 24));
        let pid3 = pf_r64(p3, V3P_PE, 0);
        let cs3 = pf_r64(p3, V3P_PE, 8);
        let st3 = V3pPgSt(pf_r64(p3, V3P_PE, 32));
        if pf_page_ok(pg, 4096, PageKind(pf_r64(p3, V3P_PE, 16))) == 0 || pf_r32(pg, 4096, 12) != cs3 {
            pf_w64(p3, V3P_PE, 32, V3pPgSt.Bad);
            v3p_bad = wadd(v3p_bad, 1);
            v2_corrupt(2);
        } else {
            if st3 == V3pPgSt.Io && v3p_warm == 1 && v2_pc != 0 {
                let s3 = pid3 & (V2_PCN - 1);
                rlp_copy_from(v2_pcp(s3), 4096, 0, pg, 4096, 0, 4096);
                v2_pc_set(s3, (pid3 << 32) | cs3);
            }
            if st3 == V3pPgSt.Pc {
                pf_w64(p3, V3P_PE, 32, V3pPgSt.Ok + 16);
            } else {
                pf_w64(p3, V3P_PE, 32, V3pPgSt.Ok);
            }
        }
        j = j + 1;
    }
    v3p_pages = wadd(v3p_pages, np);
    return m;
}

// Page slot j as a checked page: j + 1, or 0 when it failed its check or
// was never read (the only maker of a V3pPage).
fn v3p_check(j: u64) -> V3pPage {
    if j >= v3p_np {
        return 0;
    }
    let st = pf_r64(v3p_ppp(j), V3P_PE, 32);
    if st != V3pPgSt.Ok && st != V3pPgSt.Ok + 16 {
        return 0;
    }
    let ok: V3pPage = j + 1;
    return ok;
}

@span(return, 4096) fn v3p_pg(ok: V3pPage) -> u64 {
    return v3p_areap(pf_r64(v3p_ppp(wsub(ok, 1)), V3P_PE, 24));
}

// The FA page's records decoded into v3p_dec (once per page): the count,
// or PF_BAD.
fn v3p_fa(ok: V3pPage) -> u64 {
    if v3p_decs == ok {
        return pf_n(v3p_pg(ok), 4096);
    }
    v3p_decs = 0;
    if v3p_dec == 0 {
        return v3p_halt(V3P_HALT);
    }
    let d = pf_fa_decode_v(v3p_pg(ok), 4096, v3p_dec, V3P_DECB);
    if d != PF_BAD {
        v3p_decs = ok;
    }
    return d;
}

// 5. Key i's record from its checked page.
fn v3p_finish(i: u64) -> u64 {
    let e = v3p_kp(i);
    let ps = pf_r64(e, V3P_KE, 16);
    if pf_r64(e, V3P_KE, 8) & V3P_PAGE == 0 || ps == 0 {
        return 0;
    }
    let ok = v3p_check(ps - 1);
    if ok == 0 {
        v3p_st_or(i, V3P_BAD);
        return 0;
    }
    if pf_r64(v3p_ppp(ps - 1), V3P_PE, 32) == V3pPgSt.Ok + 16 {
        v3p_st_or(i, V3P_PCHIT);
    }
    let hk = mpt_sl(e, V3P_KE, 96, 32);
    if pf_r64(e, V3P_KE, 0) == V3pKey.Acct {
        let d = v3p_fa(ok);
        if d == PF_BAD {
            v2_corrupt(2);
            v3p_st_or(i, V3P_BAD);
            return 0;
        }
        let k = 0;
        while k < d && k < 5041 fuel 5041 {
            let ar = v3p_decp(k);
            if v2_eq32(ar, hk) == 1 {
                v2_ar_out(ar, mpt_sl(e, V3P_KE, 160, 136));
                v3p_st_or(i, V3P_PRESENT);
                return 0;
            }
            k = k + 1;
        }
        return 0;
    }
    let pg = v3p_pg(ok);
    if pf_cmp(mpt_sl(pg, 4096, 16, 32), hk) != 1 {
        v2_corrupt(2);
        v3p_st_or(i, V3P_BAD);
        return 0;
    }
    let val = mpt_sl(e, V3P_KE, 160, 32);
    let f = pf_fs_find(pg, 4096, mpt_sl(e, V3P_KE, 128, 32), val);
    if f == PF_BAD {
        v2_corrupt(2);
        v2_zero32(val);
        v3p_st_or(i, V3P_BAD);
        return 0;
    }
    if f == 1 {
        v3p_st_or(i, V3P_PRESENT);
    }
    return 0;
}

// Answers every key of the batch: the pages read from the device.
fn v3p_run() -> u64 {
    v3p_init();
    v3p_batches = wadd(v3p_batches, 1);
    v3p_keys = wadd(v3p_keys, v3p_nk);
    v3p_hash();
    let i = 0;
    while i < v3p_nk && i < V3P_CAP fuel V3P_CAP {
        // a key admission read (the side table, its rule) needs no read
        // here; it is answered as v3p_side_get answers a miss
        if v3p_sfirst == 1 && v3p_side_take(i) == 1 {
            v3p_sside = wadd(v3p_sside, 1);
        } else {
            v3p_resolve(i);
        }
        i = i + 1;
    }
    let m = 0;
    if v3p_np > 0 {
        m = v3p_rdpages();
    }
    i = 0;
    while i < v3p_nk && i < V3P_CAP fuel V3P_CAP {
        v3p_finish(i);
        i = i + 1;
    }
    return m;
}

// Key i as v2_account answers it: 1 and the record at dst, or 0 (dst
// untouched).
@span(dst, 136) fn v3p_out_acct(i: u64, dst: u64) -> u64 {
    if v3p_status(i) & V3P_PRESENT == 0 {
        return 0;
    }
    rlp_copy_from(dst, 136, 0, v3p_valp(i), 136, 0, 136);
    return 1;
}

// Key i as v2_slot answers it: 1 or 0, the value at out (zero when absent).
@span(out, 32) fn v3p_out_slot(i: u64, out: u64) -> u64 {
    if v3p_status(i) & V3P_PRESENT == 0 {
        v2_zero32(out);
        return 0;
    }
    rlp_copy_from(out, 32, 0, v3p_valp(i), 136, 0, 32);
    return 1;
}

@total fn v3p_pfstat(k: u64) -> u64 {
    if k == 0 {
        return v3p_batches;
    }
    if k == 1 {
        return v3p_keys;
    }
    if k == 2 {
        return v3p_layer;
    }
    if k == 3 {
        return v3p_pages;
    }
    if k == 4 {
        return v3p_shared;
    }
    if k == 5 {
        return v3p_pchits;
    }
    if k == 6 {
        return v3p_ios;
    }
    if k == 7 {
        return v3p_bad;
    }
    if k == 8 {
        return v3p_short;
    }
    if k == 9 {
        return v3p_sside;
    }
    return 0;
}

// --- the side table: prefetches from another process (docs/ENGINE.md 3.2) -------
//
// Admission runs in its own process (TL_SPLITVAL's mempool process, a forked
// v2 reader with its own view of the store), the record table has one
// writer (the validator). Admission's prefetches reach the validator
// through a side table in shared memory that only admission writes: each
// entry a key, its answer (v3p_run's, at admission's view), and a tag (the
// validator's store epoch E and T, the horizon of admission's view: its
// newest delta layer's id + 1, 0 when it held none). The validator writes only its own: the
// epoch word (v3p_vctl, shared, bumped at every store open, before any view
// of the new store is published) and its write horizon (v3p_lw, v3p_lwo,
// private): per hashed key (and per owner, for wipes) the largest horizon
// (layer id + 1) that wrote it since the open, noted for every batch the
// validator makes a layer (v3p_note_staged) and, with a fresh one (v2l_next + 1, above every
// horizon any view can hold), for every layer that leaves its chain unmerged (a pop,
// a drop, a published pending layer not finalized: v3p_note_pop,
// v3p_note_unfin).
//
// The rule (v3p_side_get): an entry is taken only when its epoch is the
// validator's, its seqlock was even and unchanged around the copy, its key
// is the probed key, and lw(key) <= T (for a slot also lwo(owner) <= T: a
// slot's value does not depend on its owner's account record, so a token
// whose balances move every block keeps its untouched holders' entries). Why that proves it current: within an epoch
// the validator's chain of layers is admission's view's (layers of id < T,
// or merged into the pages it read, which merging does not change) plus
// the layers appended since, each with an id >= T (ids are never reused, a
// view holds only published layers, and a layer is published after it gets
// its id), minus layers popped since, each noted at v2l_next + 1 > T. So
// the validator's committed answer differs from the entry's only if a layer
// it appended since (horizon id + 1 > T) wrote the key or wiped its owner
// (an account: wrote it, or a slot of it, which moves its storage root), or
// a layer the entry saw left the chain:
// each raised lw or lwo above T. Merges and evictions change no logical
// state; a hash collision only raises a cell (a refusal, never an
// acceptance). Admission reads the epoch before it takes its view and
// checks it after its reads (v3p_side_put's e0), so an entry never carries
// an epoch newer than its view. Keys written in the block being executed
// are the record table's (a probe happens only on a record-table miss). A
// refusal reads the store as before: a prefetch changes timing, never
// results.
//
// Entry (V3P_SE bytes, direct-mapped by key hash, the newest wins): 0 seq
// (odd while admission writes it) | 8 kind | 16 epoch | 24 T | 32 hk | 64 hs
// | 96 status | 104 value (136).

const V3P_SN = 65536;
const V3P_SE = 256;
const V3P_SB = 16777216;          // V3P_SN * V3P_SE (shared)
const V3P_LWN = 1048576;          // write-horizon cells per key hash
const V3P_LWB = 8388608;
const V3P_LON = 65536;            // per owner hash (wipes)
const V3P_LOB = 524288;
const V3P_VB = 4096;              // the validator's control page (shared): 0 epoch

// A write horizon: a layer id + 1, so 0 is "no layer" (v3p_hz's none) and
// never a layer's (ids start at 0). Only v3p_hz makes one: a bare id where a horizon goes
// is a compile error (tl0c units 112, 113; tests/bugrev v3p_hz_raw).
unit V3pHz = v3p_hz;

@total fn v3p_hz(id: u64, none: u64) -> V3pHz {
    let h: V3pHz = wadd(id, 1);
    if none != 0 {
        h = 0;
    }
    return h;
}

var v3p_side: u64;                // V3P_SB, shared, admission writes
var v3p_vctl: u64;                // V3P_VB, shared, the validator writes
var v3p_lw: u64;                  // V3P_LWB, the validator's
var v3p_lwo: u64;                 // V3P_LOB
var v3p_sready: u64;
var v3p_spid: u64;                // the process that maps them: the validator
var v3p_epoch: u64;               // the validator's (private copy)
var v3p_sbuf: [u8; 256];          // a probe's copy of an entry
var v3p_s_put: u64;
var v3p_s_hit: u64;               // entries taken
var v3p_s_miss: u64;              // no entry for the key
var v3p_s_torn: u64;              // the seqlock moved or was odd
var v3p_s_stale: u64;             // refused by the rule
var v3p_s_epoch: Len;             // refused: another epoch
var v3p_s_notes: u64;

// The shared regions, mapped before any fork (store/v2_delta.tl's v2l_shm),
// by the validator.
@once fn v3p_side_init() -> u64 {
    if v3p_sready == 1 {
        return 0;
    }
    v3p_side = v2l_shm(V3P_SB);
    v3p_vctl = v2l_shm(V3P_VB);
    // shared: disk3's stager (node/state_disk3_stx.tl) notes the layers it
    // makes, the validator reads them
    v3p_lw = v2l_shm(V3P_LWB);
    v3p_lwo = v2l_shm(V3P_LOB);
    v3p_spid = v2l_getpid();
    v3p_sready = 1;
    return 0;
}

@span(return, V3P_SE) fn v3p_sp(i: u64) -> u64 {
    if v3p_side == 0 || i >= V3P_SN {
        exit(V3P_HALT);
    }
    return mpt_sl(v3p_side, V3P_SB, i * V3P_SE, V3P_SE);
}

// The validator's epoch word (any process).
fn v3p_vepoch() -> u64 {
    if v3p_vctl == 0 {
        return 0;
    }
    return pf_r64(v3p_vctl, V3P_VB, 0);
}

// The validator, at every store open (before any view of it is published):
// a new epoch and an empty write horizon.
fn v3p_open_epoch() -> u64 {
    v3p_side_init();
    if v3p_vctl == 0 || v3p_lw == 0 || v3p_lwo == 0 || v2l_getpid() != v3p_spid {
        return v3p_halt(V3P_HALT);
    }
    pf_zero(v3p_lw, V3P_LWB);
    pf_zero(v3p_lwo, V3P_LOB);
    v3p_epoch = wadd(v3p_epoch, 1);
    pf_w64(v3p_vctl, V3P_VB, 0, v3p_epoch);
    return 0;
}

@total @span(hk, 32, hs, 32) fn v3p_kh(kind: V3pKey, hk: u64, hs: u64) -> u64 {
    let h = v2_k8(hk);
    if kind == V3pKey.Slot {
        h = h ^ wmul(v2_k8(hs), 0x9E3779B97F4A7C15);
    }
    return h ^ (h >> 29);
}

fn v3p_lw_get(o: u64, h: u64) -> u64 {
    if v3p_lw == 0 || v3p_lwo == 0 {
        return v3p_halt(V3P_HALT);
    }
    if o == 1 {
        return pf_r64(v3p_lwo, V3P_LOB, (h & (V3P_LON - 1)) * 8);
    }
    return pf_r64(v3p_lw, V3P_LWB, (h & (V3P_LWN - 1)) * 8);
}

fn v3p_lw_max(o: u64, h: u64, id: V3pHz) -> u64 {
    if v3p_lw == 0 || v3p_lwo == 0 {
        return v3p_halt(V3P_HALT);
    }
    if o == 1 {
        let c = (h & (V3P_LON - 1)) * 8;
        if pf_r64(v3p_lwo, V3P_LOB, c) < id {
            pf_w64(v3p_lwo, V3P_LOB, c, id);
        }
        return 0;
    }
    let c2 = (h & (V3P_LWN - 1)) * 8;
    if pf_r64(v3p_lw, V3P_LWB, c2) < id {
        pf_w64(v3p_lw, V3P_LWB, c2, id);
    }
    return 0;
}

// Every key layer l writes into the write horizon at id: its accounts (and
// their owners, for a wipe), its slots (and their owners' accounts, whose
// storage roots they change).
fn v3p_note_layer(l: u64, id: V3pHz) -> u64 {
    if v3p_sready == 0 {
        return 0;
    }
    let z = bufaddr(v2l_zero);
    let na = v2l_na(l);
    let i = 0;
    while i < na && i < 4294967296 fuel 4294967296 {
        let e = v2l_ae(l, i);
        let hk = mpt_sl(e, V2L_AE, 0, 32);
        v3p_lw_max(0, v3p_kh(V3pKey.Acct, hk, z), id);
        if v3p_pfcanary != 4 && (pf_r64(e, V2L_AE, 208) & V2_OP_WIPE) != 0 {
            v3p_lw_max(1, v2_k8(hk), id);
        }
        v3p_s_notes = wadd(v3p_s_notes, 1);
        i = i + 1;
    }
    let ns = v2l_ns(l);
    let j = 0;
    while j < ns && j < 4294967296 fuel 4294967296 {
        let r = v2l_se(l, j);
        let ho = mpt_sl(r, V2_SSE, 0, 32);
        v3p_lw_max(0, v3p_kh(V3pKey.Slot, ho, mpt_sl(r, V2_SSE, 32, 32)), id);
        v3p_lw_max(0, v3p_kh(V3pKey.Acct, ho, z), id);
        v3p_s_notes = wadd(v3p_s_notes, 1);
        j = j + 1;
    }
    return 0;
}

// The validator, after a batch's last staged write and before it becomes a
// layer (v2_finalize, v2_keep_root, v2_pub_pending), with no other append
// between: every staged key noted at v2l_next + 1, at most the horizon the
// layer gets and above every horizon published before it (a merge v2_finalize
// starts may drop the layer at once, so it is noted from the staging). A
// batch then aborted leaves notes behind: refusals only.
fn v3p_note_staged() -> u64 {
    if v3p_sready == 0 {
        return 0;
    }
    let id = v3p_hz(v2l_next, 0);
    let z = bufaddr(v2l_zero);
    let i = 0;
    while i < v2_nsa && i < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(i);
        let hk = mpt_sl(a, V2_SAE, 32, 32);
        v3p_lw_max(0, v3p_kh(V3pKey.Acct, hk, z), id);
        if v3p_pfcanary != 4 && (pf_r64(a, V2_SAE, 64) & V2_OP_WIPE) != 0 {
            v3p_lw_max(1, v2_k8(hk), id);
        }
        v3p_s_notes = wadd(v3p_s_notes, 1);
        i = i + 1;
    }
    let j = 0;
    while j < v2_nss && j < V2_SSCAP fuel V2_SSCAP {
        let r = v2_ssp(j);
        let ho = mpt_sl(r, V2_SSE, 0, 32);
        v3p_lw_max(0, v3p_kh(V3pKey.Slot, ho, mpt_sl(r, V2_SSE, 32, 32)), id);
        v3p_lw_max(0, v3p_kh(V3pKey.Acct, ho, z), id);
        v3p_s_notes = wadd(v3p_s_notes, 1);
        j = j + 1;
    }
    return 0;
}

// The validator, before it pops its top layer: its keys noted at a fresh
// horizon (v2l_next + 1), above every one a view can hold.
fn v3p_note_pop() -> u64 {
    if v3p_sready == 0 || v2l_n == 0 || v3p_pfcanary == 3 {
        return 0;
    }
    return v3p_note_layer(v2l_n - 1, v3p_hz(v2l_next, 0));
}

// The validator, before it drops every unfinalized layer (v2_unfin_drop):
// each noted as a pop.
fn v3p_note_unfin() -> u64 {
    if v3p_sready == 0 || v3p_pfcanary == 3 {
        return 0;
    }
    let l = v2l_fin;
    while l < v2l_n && l < V2L_LCAP fuel V2L_LCAP {
        v3p_note_layer(l, v3p_hz(v2l_next, 0));
        l = l + 1;
    }
    return 0;
}

// The horizon of this process's view: its newest layer's (0: none), the T
// of the answers v3p_run gives now.
fn v3p_view_top() -> V3pHz {
    if v2l_n == 0 {
        return v3p_hz(0, 1);
    }
    return v3p_hz(v2l_id(v2l_n - 1), 0);
}

// Admission: every answer of the last v3p_run into the side table, tagged
// with the epoch e0 it read before taking the view the run read and that
// view's top t; nothing when the epoch moved since (the store reopened).
fn v3p_side_put(e0: u64, t: V3pHz) -> u64 {
    if v3p_side == 0 || v3p_vepoch() != e0 || e0 == 0 {
        return 0;
    }
    let i = 0;
    while i < v3p_nk && i < V3P_CAP fuel V3P_CAP {
        let st = v3p_status(i);
        if st & (V3P_BAD | V3P_NOSTORE) == 0 {
            v3p_side_put1(v3p_kind(i), v3p_hkp(i), v3p_hsp(i), st & V3P_PRESENT, v3p_valp(i), e0, t);
        }
        i = i + 1;
    }
    return 0;
}

// One entry into the side table (admission only), under its seqlock.
@span(hk, 32, hs, 32, val, 136) fn v3p_side_put1(kind: V3pKey, hk: u64, hs: u64, present: u64, val: u64, e0: u64, t: V3pHz) -> u64 {
    let s = v3p_sp(v3p_kh(kind, hk, hs) & (V3P_SN - 1));
    let q = pf_r64(s, V3P_SE, 0);
    pf_w64(s, V3P_SE, 0, q | 1);
    pf_w64(s, V3P_SE, 8, kind);
    pf_w64(s, V3P_SE, 16, e0);
    pf_w64(s, V3P_SE, 24, t);
    rlp_copy_from(s, V3P_SE, 32, hk, 32, 0, 32);
    rlp_copy_from(s, V3P_SE, 64, hs, 32, 0, 32);
    pf_w64(s, V3P_SE, 96, present & 1);
    rlp_copy_from(s, V3P_SE, 104, val, 136, 0, 136);
    pf_w64(s, V3P_SE, 0, wadd(q | 1, 1));
    v3p_s_put = wadd(v3p_s_put, 1);
    return 0;
}

// The validator, on a record-table miss of key (kind, hk, hs): 0 when the
// side table cannot answer it (read the store), else 1 (absent) or 2
// (present: the record or value at out, v3p_valp's layout).
@span(hk, 32, hs, 32, out, 136) fn v3p_side_get(kind: V3pKey, hk: u64, hs: u64, out: u64) -> u64 {
    if v3p_side == 0 {
        return 0;
    }
    let h = v3p_kh(kind, hk, hs);
    let s = v3p_sp(h & (V3P_SN - 1));
    let b = bufaddr(v3p_sbuf);
    let q0 = pf_r64(s, V3P_SE, 0);
    rlp_copy_from(b, 256, 0, s, V3P_SE, 0, V3P_SE);
    let q1 = pf_r64(s, V3P_SE, 0);
    if q0 == 0 {
        v3p_s_miss = wadd(v3p_s_miss, 1);
        return 0;
    }
    if ((q0 & 1) == 1 || q0 != q1) && v3p_pfcanary != 6 {
        v3p_s_torn = wadd(v3p_s_torn, 1);
        return 0;
    }
    if pf_r64(b, 256, 8) != kind || v2_eq32(mpt_sl(b, 256, 32, 32), hk) == 0 || (kind == V3pKey.Slot && v2_eq32(mpt_sl(b, 256, 64, 32), hs) == 0) {
        v3p_s_miss = wadd(v3p_s_miss, 1);
        return 0;
    }
    if pf_r64(b, 256, 16) != v3p_epoch || v3p_epoch == 0 {
        v3p_s_epoch = wadd(v3p_s_epoch, 1);
        return 0;
    }
    let t = pf_r64(b, 256, 24);
    let ok = 1;
    if v3p_pfcanary != 5 {
        if v3p_lw_get(0, h) > t {
            ok = 0;
        }
        if kind == V3pKey.Slot && v3p_lw_get(1, v2_k8(hk)) > t {
            ok = 0;
        }
    }
    if ok == 0 {
        v3p_s_stale = wadd(v3p_s_stale, 1);
        return 0;
    }
    rlp_copy_from(out, 136, 0, b, 256, 104, 136);
    v3p_s_hit = wadd(v3p_s_hit, 1);
    return 1 + (pf_r64(b, 256, 96) & 1);
}

// Key i of the batch from the side table (the validator, v3p_sfirst): 1
// with its status V3P_SIDE (and V3P_PRESENT) and its value in place, else 0
// (resolve and read it).
fn v3p_side_take(i: u64) -> u64 {
    let r = v3p_side_get(v3p_kind(i), v3p_hkp(i), v3p_hsp(i), v3p_valp(i));
    if r == 0 {
        return 0;
    }
    let st = V3P_SIDE;
    if r == 2 {
        st = V3P_SIDE | V3P_PRESENT;
    }
    pf_w64(v3p_kp(i), V3P_KE, 8, st);
    return 1;
}

@total fn v3p_sstat(k: u64) -> u64 {
    if k == 0 {
        return v3p_s_put;
    }
    if k == 1 {
        return v3p_s_hit;
    }
    if k == 2 {
        return v3p_s_miss;
    }
    if k == 3 {
        return v3p_s_torn;
    }
    if k == 4 {
        return v3p_s_stale;
    }
    if k == 5 {
        return v3p_s_epoch;
    }
    if k == 6 {
        return v3p_s_notes;
    }
    return 0;
}

unitless v3p_ms "the base of the message-address table (V3P_MB), not milliseconds";
unitless v3p_epoch "the number of store opens, which tags the prefetch side's entries; not a consensus epoch";
unitless v3p_open_epoch "opens a new store-open epoch and returns 0, not an epoch";
