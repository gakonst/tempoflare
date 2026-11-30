// state_disk3_stx.tl: STATE_FILES=disk3's stager (prefix d3x_), on with
// TL_D3_STX=1 at the store's open beside r3's roots with forked workers
// (TL_D3_R3=1, TL_D3_R3_W >= 1; docs/engine/disk3.md section 11). A process
// forked at the store's open owns datadir v2 from then on: it stages each
// committed block's writes, finalizes them with the root and the storage
// roots the validator hands it (store/v2_wal.tl v2_finalize_given: the WAL
// record, its sync, a delta layer, r3's bucket records, the forked merges
// and their adoption), so the validator's thread does none of v2's
// staging, layers, union, WAL, records or merges. The validator becomes a
// forked reader of v2 (node/state_disk2_rd.tl's sd2r_*, over a reader slot
// reserved before the fork) at a view V that may lag the record table:
//
//   handing    a sealed slot that disk3 keeps (state_disk3_r3.tl d3s_keep:
//              r3's last close was at it, no destroy) is built at its keep
//              into an entry of a shared byte ring: its writes as the
//              staging calls d3_stage_path would make (account deletes and
//              puts, new codes by their place in the shared code cache,
//              slots with their hashed keys), r3's storage roots and bucket
//              records of that close, its block and root. Its commit
//              publishes the entry (kept slots are a chain from the head,
//              so their entries follow the published ones in commit order;
//              popped kept slots are cut off the ring's end). A slot
//              finalized from staging (state_disk3_r3.tl d3s_fin) is built
//              and published at its commit.
//   stager     takes entries in order: v2_abort, the staging calls, the
//              side table's write horizon (store/v3_pf.tl, shared now),
//              v2g_buckets, started = the entry's epoch, v2_finalize_given,
//              then the store's root and block, done = the epoch, taken.
//   reads      the validator's misses read v2 at its view through sd2r_*;
//              the table never evicts an entry stamped after V (store/
//              v3_rt.tl v3t_evict_lim), so a key not in the table last
//              changed at or before V. The view moves on after the
//              stager's adoptions (d3x_tick), and to the committed head
//              (d3x_sync: every entry taken, then the view) before a read
//              that must see the head itself: a destroy committed (its
//              account's slots that were never read change in the store),
//              the stored-storage checks (has_storage) and r3's rebuild of
//              an undone wipe.
//   the mempool process (node/state_disk3_rd.tl) pins epoch E, waits until
//              done >= E before it takes a view, and a miss holds when
//              started is still E after the read (in place of
//              v3t_rd_miss_ok's store epoch).
//
// r3's epoch restarts do not run while the stager runs (they would fork
// workers that read the validator's summaries, which no longer follow the
// store); a restart past r3's memory budget is forked by the stager instead
// (d3x_r3_request, d3x_r3_fork; docs/engine/r3_bound.md). After an adoption that loaded a trie at a new depth
// no bucket records are handed (v2 rebuilds those buckets). The ring's
// pages under the oldest entry not taken are given back between blocks
// (d3x_reclaim). Exits: 76 the
// stager failed or died (its own code when it set one), 95 an entry that
// does not fit the ring.
//
// Checked.

@deterministic;

const D3X_NONE = 18446744073709551615; // d3x_r3_request: the stager failed
const D3X_CB = 4096;               // the control page (shared)
const D3X_RN = 1024;               // ring entries
const D3X_RE = 32;                 // an entry: start @0 | bytes @8 | block @16 | epoch @24
const D3X_RB = 32768;              // D3X_RN * D3X_RE
const D3X_CRB = 36864;             // D3X_CB + D3X_RB
const D3X_AB = 1073741824;         // the byte ring (NORESERVE; its taken pages given back, d3x_reclaim)
const D3X_HB = 128;                // an entry's header: block @0 | epoch @8 | ops @16 | op bytes @24 | srs bytes @32 | records bytes @40 | flags @48 | root @64 | xe's ws range @96, @104
const D3X_FXE = 1;                 // flags: an xe block (node/state_disk3_xe.tl): the stager stages its ws range itself
const D3X_OB = 192;                // an op's scratch
enum D3xOp {
    Del = 1,               // kind @0 | bytes @8 | addr @16 | hk @40
    Put,               //   | nonce @72 | balance @80 | code hash @112 | cc @144
    Code,              // kind | bytes | hash @16 | offset @48 | length @56 (in the shared code cache)
    Slot,              // kind | bytes | addr @16 | hk @40 | slot @72 | hs @104 | value @136
}
const D3X_SRB = 75497472;          // state_disk3_r3.tl's d3s_srs
// control words
const D3X_PUT = 0;                 // entries published (validator)
const D3X_TAKEN = 8;               // entries finalized (stager)
const D3X_STARTED = 16;            // the epoch the stager is finalizing (stager)
const D3X_DONE = 24;               // the epoch it finalized last (stager)
const D3X_ERR = 32;                // its exit code when it failed (stager)
const D3X_LOADS = 40;              // v2g_stat(11) after its last finalization (stager)
const D3X_DBLK = 48;               // the store's block (stager)
const D3X_SPID = 56;               // the stager's pid (validator)
const D3X_DROOT = 64;              // the store's root, 32 bytes (stager)
const D3X_NS = 128;                // ns the stager spent finalizing (stager)
const D3X_NREC = 136;              // records handed (stager)
const D3X_HMAX = 144;              // the ring's write end, published before the writes below it (validator; d3x_app, d3x_rsv)
const D3X_CUTLO = 152;             // the lowest position a cut moved the head back to since d3x_kid_arm (validator)
// r3 restarted under the stager (docs/engine/r3_bound.md): the validator
// asks with REQ (and ARG, FL), the stager forks the workers and answers
// with P (the first entry not in its pages) and ACK = REQ
const D3X_R3REQ = 160;             // restarts asked (validator)
const D3X_R3ARG = 168;             // workers (validator)
const D3X_R3FL = 176;              // their flush_ops (validator)
const D3X_R3P = 184;               // the first entry the new workers' pages lack (stager)
const D3X_R3ACK = 192;             // restarts done (stager)
const D3X_WDN = 208;               // r3 workers the stager reaped with a nonzero status
const D3X_WDPID = 216;             // the last of them
const D3X_WDST = 224;              // its wait status
const D3X_R3UNR = 200;             // old workers still unreaped at a fork, summed (stager; tests want 0)
// the stager's timings (A0 of docs/EXEC_ENGINE.md idea 6; the "stx" line
// and, with TL_D3X_LOG=1, its "X" lines)
const D3X_ADN = 232;               // merges adopted before an entry, timed
const D3X_ADNS = 240;              // their ns
const D3X_ADMAX = 248;             // the longest
const D3X_ADIN = 256;              // merges adopted inside a finalization (untimed)
const D3X_MGN = 264;               // merge children reaped
const D3X_MGNS = 272;              // their ns, fork to exit (exit as the stager saw it)
const D3X_MGWB = 280;              // their bytes written (/proc/<pid>/io write_bytes)
const D3X_MGMAX = 288;             // the longest
const D3X_STN = 296;               // restarts settled (d3x_r3_settle)
const D3X_STNS = 304;              // their ns
const D3X_STMAX = 312;             // the longest
const D3X_GAPMAX = 320;            // the longest finalization to finalization while entries waited
const D3X_MGCPU = 328;             // merge children's user + system ms
const D3X_R3G = 336;               // TL_D3X_SETTLE=stream: the generation the new workers forked over (stager)
const D3X_R3HELD = 344;            // and the restarts whose view the validator holds (validator)
// r3's eviction (store/r3.tl r3_evict; d3s_evict): the store's newest
// generation and the r3 close of the block its pages hold, under a seqlock
// (odd while written) (stager)
const D3X_GSEQ = 352;
const D3X_GEN = 360;               // the generation + 1 (0: none yet)
const D3X_GCL = 368;               // the close + 1 of its pages' block (0: not known)

var d3x_on: u64;                   // 1: the stager owns the store (validator, mempool process); 2 in the stager
// TL_D3X_LOG=1: the stager prints an "X" line per entry it finalizes, per
// merge child it reaps and per restart it settles, and the mempool process
// one per pin that waited 10 ms or more (each line one write)
var d3x_k_log: [u8; 16] = "TL_D3X_LOG=";
var d3x_log: u64;
// TL_D3X_SETTLE=stream: a restart under the stager forks the new workers
// over the store's pages as they are, and the validator streams the
// finalized layers above them (v3p_catchup) before the entries; merge (the
// default) merges every layer into the pages first (d3x_r3_settle)
var d3x_k_settle: [u8; 16] = "TL_D3X_SETTLE=s";
var d3x_stream: u64;
// the merge child the stager watches (d3x_mwatch): its pid, fork time,
// exit time as seen, 1 once seen gone, its bytes written and CPU ms
var d3x_mpid: u64;
var d3x_mt0: u64;
var d3x_mend: u64;
var d3x_mz: u64;
var d3x_mwb: u64;
var d3x_mcpu: u64;
var d3x_mk: u64;
var d3x_nfork: u64;                // v2m_stat(0) and (1) as the stager last saw them
var d3x_nadopt: u64;
var d3x_adtimed: u64;              // 1: the adoption d3x_mnote sees was timed (d3x_adopt_pre)
var d3x_adt: u64;                  // ns of the entry's timed adoption
var d3x_tdone: u64;                // ns at the last finalization
var d3x_bl: u64;                   // 1: an entry waited when it ended
var d3x_q: u64;                    // the entry the stager is at
var d3x_pb: [u8; 1024];            // a /proc file read
var d3x_pwn: u64;                  // the mempool process: pins that waited, their ns
var d3x_pwns: u64;
var d3x_m_x: [u8; 8] = "X n=";
var d3x_m_xm: [u8; 16] = "X merge n=";
var d3x_m_xs: [u8; 16] = "X settle q=";
var d3x_m_xp: [u8; 16] = "X pinwait ev=";
var d3x_m_q: [u8; 8] = " q=";
var d3x_m_lag: [u8; 8] = " lag=";
var d3x_m_fin: [u8; 16] = " fin_us=";
var d3x_m_gap: [u8; 16] = " gap_us=";
var d3x_m_ad: [u8; 16] = " ad_us=";
var d3x_m_wt: [u8; 8] = " w=";
var d3x_m_k: [u8; 8] = " k=";
var d3x_m_dur: [u8; 16] = " dur_ms=";
var d3x_m_wb: [u8; 8] = " wb=";
var d3x_m_cpu: [u8; 16] = " cpu_ms=";
var d3x_m_ex1: [u8; 16] = " exact=";
var d3x_m_wms: [u8; 16] = " wait_ms=";
var d3x_m_mms: [u8; 16] = " merge_ms=";
var d3x_m_mode: [u8; 8] = " mode=";
var d3x_m_ms: [u8; 8] = " ms=";
var d3x_proc: [u8; 8] = "/proc/";
var d3x_pst: [u8; 8] = "/stat";
var d3x_pio: [u8; 8] = "/io";
var d3x_pwbk: [u8; 16] = "write_bytes: ";
var d3x_dg: [u8; 24];
var d3x_vw: [u8; 48];
var d3x_key: [u8; 16] = "TL_D3_STX=";
// TL_D3X_SLOW (tests): the stager sleeps this many ms before each entry it
// takes, so entries wait in the ring when r3 restarts (a catch-up streams
// them)
var d3x_k_slow: [u8; 16] = "TL_D3X_SLOW=";
var d3x_slow: u64;
var d3x_c: u64;                    // D3X_CRB, shared
var d3x_ar: u64;                   // D3X_AB, shared
var d3x_pid: u64;                  // the stager
var d3x_slot: u64;                 // the validator's v2 reader slot (v2e_reserve's id + 1)
var d3x_head: u64;                 // the ring's next byte (absolute)
var d3x_alloc: u64;                // entries built (published ones and the kept chain's)
var d3x_put: u64;                  // entries published (the validator's copy)
var d3x_kq: [u64; 1040];           // per kept slot: its entry
var d3x_v: u64;                    // the validator's view: every block up to this epoch
var d3x_vadopt: u64;               // the stager's adoptions at the view
var d3x_norec: u64;                // 1: no bucket records (a trie's depth changed since r3 started)
var d3x_loads0: u64;               // v2g_stat(11) at the fork
var d3x_hroot: [u8; 32];           // the committed head's root
var d3x_hblk: u64;                 // its block
var d3x_ob: [u8; 192];             // an op being built or applied
var d3x_hd: [u8; 128];             // an entry's header
var d3x_ab: [u8; 112];
var d3x_sv: [u8; 32];
var d3x_bk: [u8; 296];
var d3x_ro: [u8; 512];             // the stager: regions r3's forked workers map read-only
var d3x_ron: u64;
// TL_D3X_RO (default 1): the store's shared maps read-only in r3's forked
// workers; 0 leaves them writable
var d3x_k_ro: [u8; 16] = "TL_D3X_RO=";
var d3x_ro_on: u64;
// counters
var d3x_n_built: u64;
var d3x_n_kpub: u64;               // entries published from a keep
var d3x_n_fpub: u64;               // entries published from staging
var d3x_n_cut: u64;                // kept entries cut (pops)
var d3x_n_drain: u64;
var d3x_n_adv: u64;
var d3x_n_padv: u64;               // of them, taken ahead of the reads (d3x_pre)
var d3x_n_waits: u64;              // ring waits
var d3x_n_bytes: u64;
// The ring's pages given back (d3x_reclaim): the bytes of every entry the
// stager took are dead, so the shared pages below the oldest entry still
// needed are removed (madvise MADV_REMOVE: shmem pages freed, reading back
// as zeros) once TL_D3X_PUNCH bytes (default 64 MiB; 0 off) passed, and
// a window of D3X_POPW ahead of the head is kept present (up to D3X_POPC
// more a pass; the first window at the open, before anything forks), so
// the block path's entry writes fault no page (a first-touch fault zeroes
// the page inside the seal: about half of d3x_build in a profile of
// verified blocks on a 4-core host). Without it the ring is resident whole
// after its first lap, and shared memory counts against the memory cgroup.
const D3X_PG = 4096;
var d3x_pz: u64;                   // ring bytes below this (absolute) given back
var d3x_pa: u64;                   // present up to here (absolute)
var d3x_punch: u64;                // TL_D3X_PUNCH: bytes given back at once at least
var d3x_n_punched: u64;            // bytes given back
var d3x_lastn: u64;                // the last entry built's bytes (the window covers two)
var d3x_kpunch: [u8; 16] = "TL_D3X_PUNCH=";
var d3x_kwarm: [u8; 16] = "TL_D3X_WARM=";
// TL_D3X_RING=N (MiB, 64..1024; default 512; 0 off): the ring wraps at N
// MiB of the mapping, populated whole at the open (before anything forks)
// and never given back, so the block path's entry writes fault no page and
// the node's thread makes no madvise between blocks (d3x_reclaim does
// nothing); N MiB stay resident. Off: the ring is the whole mapping, given
// back as above.
var d3x_kring: [u8; 16] = "TL_D3X_RING=";
// TL_V2_SHX (default 1; 0 off): the stager publishes each adopted
// generation's index in shared memory and the validator's view advance
// takes it instead of loading it (store/v2.tl v2sx_*); an advance after an
// adoption waits, up to D3X_SXW ns, for the stager to have handled the
// generation (d3x_sx_ready)
var d3x_ksx: [u8; 16] = "TL_V2_SHX=";
var d3x_sxt0: u64;                 // the first deferred advance's time (0: none)
var d3x_n_sxdfr: u64;              // advances deferred, and given up waiting
var d3x_n_sxto: u64;
var d3x_sxns: u64;                 // the stager: ns publishing
const D3X_SXW = 250000000;
var d3x_sxw: [u8; 64] = "v2sx inst=| fall=| bad=| pub=| skip=| pubus=| dfr=| dto=|";
var d3x_rb: u64;                   // the ring's bytes in use: D3X_AB, or TL_D3X_RING's
var d3x_res: u64;                  // 1: resident (TL_D3X_RING set)
var d3x_lim: u64;                  // the write end published last (D3X_HMAX's value: the highest since the stager's start)
var d3x_m_hmax: [u8; 48] = "state_disk3: stager write end moved back";
var d3x_ca: u64;                   // d3x_build: the account entry checked last (0: none)
var d3x_cx: u64;                   // and whether it exists at the current position
var d3x_oh: [u8; 72];              // and its slot ops' first 72 bytes
var d3x_m_on: [u8; 40] = "state_disk3: stager on, pid ";
var d3x_m_err: [u8; 48] = "\nstate_disk3: the stager failed, code ";
var d3x_m_big: [u8; 56] = "\nstate_disk3: a block does not fit the stager's ring\n";

// --- the shared regions ---------------------------------------------------------------

const D3X_POPW = 67108864;
const D3X_POPC = 16777216;

// The ring's bytes in use (a multiple of the page; D3X_AB before the open).
@total fn d3x_ringb() -> u64 {
    if d3x_rb == 0 || d3x_rb > D3X_AB {
        return D3X_AB;
    }
    return d3x_rb;
}
fn d3x_cr(off: u64) -> u64 {
    if d3x_c == 0 || off > D3X_CB - 8 {
        exit(95);
    }
    return pf_r64(d3x_c, D3X_CRB, off);
}

fn d3x_cw(off: u64, v: u64) -> u64 {
    // the write end is a high-water mark (d3x_pub_end): readers take any
    // byte past smin + D3X_AB below it as not rewritten, so a write that
    // would lower it halts with the bad offsets
    if d3x_c == 0 || off > D3X_CB - 8 || (off == D3X_HMAX && v < pf_r64(d3x_c, D3X_CRB, off)) {
        if d3x_c != 0 && off == D3X_HMAX {
            flush();
            d3_say(bufaddr(d3x_m_hmax), 48);
        }
        flush();
        exit(95);
    }
    return pf_w64(d3x_c, D3X_CRB, off, v);
}

// The ring's write end published as n bytes past the head, when that is
// past every end published before. A cut (d3x_cut) moves the head back
// below bytes already written, which stay written: the end only grows
// while the stager runs (its restart zeroes the control page), so readers
// can compare it as a high-water mark (node/state_disk3_par.tl d3w_held,
// node/state_disk3_kid.tl through d3x_ring_ok).
fn d3x_pub_end(n: u64) -> u64 {
    let e = wadd(d3x_head, n);
    if e > d3x_lim {
        d3x_lim = e;
        d3x_cw(D3X_HMAX, e);
    }
    return 0;
}

@span(return, D3X_CRB) fn d3x_cbase() -> u64 {
    if d3x_c == 0 {
        exit(95);
    }
    return mpt_sl(d3x_c, D3X_CRB, 0, D3X_CRB);
}

@span(return, 8) fn d3x_cwp(off: u64) -> u64 {
    if d3x_c == 0 || off > D3X_CB - 8 {
        exit(95);
    }
    return mpt_sl(d3x_c, D3X_CRB, off, 8);
}

@span(return, 32) fn d3x_croot() -> u64 {
    return mpt_sl(d3x_cbase(), D3X_CRB, D3X_DROOT, 32);
}

// Entry q's word w (0 start, 1 bytes, 2 block, 3 epoch).
fn d3x_er(q: u64, w: u64) -> u64 {
    return pf_r64(d3x_cbase(), D3X_CRB, D3X_CB + (q % D3X_RN) * D3X_RE + 8 * (w % 4));
}

fn d3x_ew(q: u64, w: u64, v: u64) -> u64 {
    return pf_w64(d3x_cbase(), D3X_CRB, D3X_CB + (q % D3X_RN) * D3X_RE + 8 * (w % 4), v);
}

// n bytes of src (a span of sn bytes) from si into buf (a span of cap
// bytes) at o, as rlp_copy_from: by crypto/x86_jit.tl's rep movsb
// (xj_copy) from 4 KiB on (r3's bucket records, megabytes an entry).
@span(buf, cap, src, sn) fn d3x_copy(buf: u64, cap: u64, o: u64, src: u64, sn: u64, si: u64, n: u64) -> u64 {
    if n < 4096 || xj_cpf == 0 {
        return rlp_copy_from(buf, cap, o, src, sn, si, n);
    }
    return xj_copy(mpt_sl(buf, cap, o, n), mpt_sl(src, sn, si, n), n);
}

// n bytes of src (a span of sn bytes) from si into the ring at absolute
// position pos (it wraps).
@span(src, sn) fn d3x_put_at(pos: u64, src: u64, sn: u64, si: u64, n: u64) -> u64 {
    let rb = d3x_ringb();
    let p = 0;
    if rb != 0 {
        p = pos % rb;
    }
    let a = n;
    if p < rb && a > rb - p {
        a = rb - p;
    }
    if d3x_ar == 0 || rb == 0 || n > rb || rb > D3X_AB || n > D3X_AB || p >= rb || p > D3X_AB || a > D3X_AB - p {
        exit(95);
    }
    // the wrapped tail first (rlp_copy_from keeps what is known of the
    // ring), then the head by d3x_copy
    if a < n {
        rlp_copy_from(d3x_ar, D3X_AB, 0, src, sn, wadd(si, a), n - a);
    }
    d3x_copy(d3x_ar, D3X_AB, p, src, sn, si, a);
    return 0;
}

// n bytes of the ring at absolute position pos into dst (a span of dn
// bytes) at di.
@span(dst, dn) fn d3x_get_at(pos: u64, dst: u64, dn: u64, di: u64, n: u64) -> u64 {
    let rb = d3x_ringb();
    let p = 0;
    if rb != 0 {
        p = pos % rb;
    }
    let a = n;
    if p < rb && a > rb - p {
        a = rb - p;
    }
    if d3x_ar == 0 || rb == 0 || n > rb || rb > D3X_AB || n > D3X_AB || p >= rb || p > D3X_AB || a > D3X_AB - p {
        exit(95);
    }
    rlp_copy_from(dst, dn, di, d3x_ar, D3X_AB, p, a);
    if a < n {
        rlp_copy_from(dst, dn, wadd(di, a), d3x_ar, D3X_AB, 0, n - a);
    }
    return 0;
}

// madvise(2) MADV_REMOVE (punch: 1) or MADV_POPULATE_WRITE (0) of the
// ring's absolute bytes [a, b), at most one ring long (it wraps).
fn d3x_span(a: u64, b: u64, punch: u64) -> u64 {
    if d3x_ar == 0 || b <= a {
        return 0;
    }
    let n = wsub(b, a);
    let rb = d3x_ringb();
    if rb == 0 || n > rb || rb > D3X_AB || n > D3X_AB {
        return 0;
    }
    let o = a % rb;
    if o >= D3X_AB || o >= rb {
        return 0;
    }
    if n <= rb - o && n <= D3X_AB - o {
        return d3x_madv(mpt_sl(d3x_ar, D3X_AB, o, n), n, punch);
    }
    let n1 = rb - o;
    if n1 > D3X_AB - o {
        return 0;
    }
    let n2 = wsub(n, n1);
    if n2 > D3X_AB {
        return 0;
    }
    d3x_madv(mpt_sl(d3x_ar, D3X_AB, o, n1), n1, punch);
    return d3x_madv(mpt_sl(d3x_ar, D3X_AB, 0, n2), n2, punch);
}

@span(p, n) fn d3x_madv(p: u64, n: u64, punch: u64) -> u64 {
    if punch == 1 {
        d3_punch(p, n);
        d3x_n_punched = wadd(d3x_n_punched, n);
        return 0;
    }
    return r3s_populate(p, n);
}

// Between blocks (d3x_tick), in the validator: the window ahead of the
// head present, and the pages of entries the stager took given back. Not
// while a build child is armed: it may still copy entries of its path
// that committed and were taken since its arm (node/state_disk3_kid.tl).
// The bytes below the oldest entry not taken (d3x_tail) are dead: the
// stager reads only entries from D3X_TAKEN on, the validator only the
// entries it built and has not published, a build child only its arm's.
// The floor keeps the window ahead: positions below head + D3X_POPW - D3X_AB
// share the window's pages.
fn d3x_reclaim() -> u64 {
    let t0 = r3s_now();
    let rc = d3x_reclaim0();
    d3_lt(2, t0);
    return rc;
}

fn d3x_reclaim0() -> u64 {
    if d3x_on != 1 || d3x_ar == 0 || d3x_res == 1 {
        return 0;
    }
    // the window: D3X_POPW, or two of the last entry's size when that is
    // more (an entry of a ~16k-transaction block is past 16 MiB), at most a
    // quarter of the ring; each pass fills at most D3X_POPC or that much
    let win = D3X_POPW;
    let big = wmul(d3x_lastn, 2);
    if big > d3x_ringb() / 4 {
        big = d3x_ringb() / 4;
    }
    if big > win {
        win = big;
    }
    let chunk = D3X_POPC;
    if big > chunk {
        chunk = big;
    }
    let want = wadd(d3x_head, win);
    if d3x_pa < wadd(d3x_head, win / 2) {
        let from = d3x_pa;
        if from < d3x_head {
            from = d3x_head;
        }
        let to = want;
        if to > wadd(from, chunk) {
            to = wadd(from, chunk);
        }
        d3x_span(from, to, 0);
        d3x_pa = to;
    }
    if d3x_punch == 0 || d3c_armed == 1 {
        return 0;
    }
    let hi = d3x_tail(d3x_head);
    // the test builds' canary: up to the head (tests/d3_canary.tl)
    hi = d3t_x_hi(hi, d3x_head);
    hi = wsub(hi, hi % D3X_PG);
    let lo = d3x_pz;
    if want > d3x_ringb() && lo < wsub(want, d3x_ringb()) {
        lo = wsub(want, d3x_ringb());
    }
    if lo % D3X_PG != 0 {
        lo = wadd(lo, wsub(D3X_PG, lo % D3X_PG));
    }
    if hi <= lo || wsub(hi, lo) < d3x_punch {
        return 0;
    }
    d3x_span(lo, hi, 1);
    d3x_pz = hi;
    return 0;
}

// --- the validator: the stager's state ------------------------------------------------

// The stager gone or failed: the node stops with its code (the one it set,
// else its exit status, else 76).
// r3 failed under the stager (state_disk3_r3.tl d3s_fail): the stager's
// state and each worker's words, on the error line: " stager running" or
// " stager exit C" (255: a signal or not this process's child), " err E"
// (its own code), " dead N" (workers it reaped with a nonzero status) and the
// last one's " pid P exit C" or " pid P signal S", then per worker
// " wW pid P gone G alive A" (alive: kill(P, 0) found it).
var d3x_m_st: [u8; 16] = " stager ";
var d3x_m_run: [u8; 8] = "running";
var d3x_m_ex: [u8; 8] = "exit ";
var d3x_m_er: [u8; 8] = " err ";
var d3x_m_w: [u8; 8] = " w";
var d3x_m_dd: [u8; 8] = " dead ";
var d3x_m_sg: [u8; 8] = " signal ";
var d3x_m_pid: [u8; 8] = " pid ";
var d3x_m_gone: [u8; 8] = " gone ";
var d3x_m_al: [u8; 8] = " alive ";

fn d3x_diag() -> u64 {
    if d3x_on != 1 || d3x_pid == 0 {
        return 0;
    }
    d3_say(bufaddr(d3x_m_st), 16);
    let st = v2wd_wait(d3x_pid, 1);
    if st == V2WD_RUN {
        d3_say(bufaddr(d3x_m_run), 8);
    } else {
        d3_say(bufaddr(d3x_m_ex), 8);
        put_num(st);
    }
    d3_say(bufaddr(d3x_m_er), 8);
    put_num(d3x_cr(D3X_ERR));
    d3_say(bufaddr(d3x_m_dd), 8);
    put_num(d3x_cr(D3X_WDN));
    if d3x_cr(D3X_WDN) != 0 {
        let ds = d3x_cr(D3X_WDST);
        d3_say(bufaddr(d3x_m_pid), 8);
        put_num(d3x_cr(D3X_WDPID));
        if (ds & 127) == 0 {
            d3_say(bufaddr(d3x_m_ex), 8);
            put_num((ds >> 8) & 255);
        } else {
            d3_say(bufaddr(d3x_m_sg), 8);
            put_num(ds & 127);
        }
    }
    let w = 0;
    while w < d3s_nw && w < 16 fuel 16 {
        let pid = r3_shr(1024 * w + R3_C_PID);
        d3_say(bufaddr(d3x_m_w), 8);
        put_num(w);
        d3_say(bufaddr(d3x_m_pid), 8);
        put_num(pid);
        d3_say(bufaddr(d3x_m_gone), 8);
        put_num(r3_shr(1024 * w + R3_C_GONE));
        d3_say(bufaddr(d3x_m_al), 8);
        let a = 0;
        if pid != 0 && r3s_kill(pid, 0) == 0 {
            a = 1;
        }
        put_num(a);
        w = w + 1;
    }
    return 0;
}

fn d3x_dead(st: u64) -> ! {
    let e = d3x_cr(D3X_ERR);
    if e == 0 && st != V2WD_RUN {
        e = st;
    }
    flush();
    d3_say(bufaddr(d3x_m_err), 48);
    put_num(e);
    put(10);
    flush();
    if e == 0 || e > 255 {
        e = 76;
    }
    exit(e);
    return 0;
}

fn d3x_check() -> u64 {
    let st = v2wd_wait(d3x_pid, 1);
    if st != V2WD_RUN {
        return d3x_dead(st);
    }
    if d3x_cr(D3X_ERR) != 0 {
        // it set its code and is on its way out: its status
        return d3x_dead(v2wd_wait(d3x_pid, 0));
    }
    return 0;
}

// One wait for the stager to take an entry (1 ms at most).
fn d3x_wait1() -> u64 {
    let t = d3x_cr(D3X_TAKEN);
    if t >= d3x_put {
        return 0;
    }
    d3x_check();
    r3s_wait(d3x_cwp(D3X_TAKEN), t, 1000000);
    d3x_n_waits = wadd(d3x_n_waits, 1);
    return 0;
}

// Every published entry finalized.
fn d3x_drain() -> u64 {
    if d3x_on != 1 {
        return 0;
    }
    d3x_n_drain = wadd(d3x_n_drain, 1);
    let it = 0;
    while d3x_cr(D3X_TAKEN) < d3x_put && it < 1000000000 fuel 1000000000 {
        d3x_wait1();
        it = it + 1;
    }
    d3x_check();
    return 0;
}

// The view moved to the stager's newest (every block up to its done epoch
// at least): the table may evict what changed up to it.
// The stager: the least of g and every pinned reader slot's generation
// (store/v2_merge.tl v2e_min) but r3's workers' (v3p_slot): those the
// stager forks read the pages through its own index, and those the
// validator forked at the open did before the banks were mapped, so they
// hold no bank, and their pins stay at their fork's generation until r3
// restarts (counting them, the banks would stay full: store/v2.tl
// v2sx_publish). Nor the split mempool process's with TL_D3R_SXOWN=1
// (d3_sxown, set before this process forked): it installs no bank and
// loads its own index before its first read (node/state_disk3_rd.tl
// d3r_start), and while idle it holds the generation its slot was reserved
// at. Every other slot is the validator's or a process it forked, which
// inherits its index at a generation its slot holds or a newer one.
fn d3x_sx_min(g: u64) -> u64 {
    if v2e_tab == 0 {
        return g;
    }
    let m = g;
    let i = 0;
    while i < V2E_SLOTS fuel V2E_SLOTS {
        let sp = v2e_sp(i);
        let e = pf_r64(sp, 16, 0);
        let r3w = 0;
        let w = 0;
        while w < 16 fuel 16 {
            if v3p_slot[w] == i + 1 {
                r3w = 1;
            }
            w = w + 1;
        }
        if d3_sxown == 1 && i + 1 == d3_rslot {
            r3w = 1;
        }
        if r3w == 0 && pf_r64(sp, 16, 8) == 1 && e != 0 && e - 1 < m {
            m = e - 1;
        }
        i = i + 1;
    }
    return m;
}

// The stager, after a call that may have adopted a merge: the adopted
// generation's index published (store/v2.tl v2sx_publish).
fn d3x_sx_pub() -> u64 {
    if v2sx_on() == 0 || v2sx_handled() == wadd(v2_gen, 1) {
        return 0;
    }
    let t0 = r3s_now();
    v2sx_publish(d3x_sx_min(v2_gen));
    d3x_sxns = wadd(d3x_sxns, wsub(r3s_now(), t0));
    v2sx_hw(536, d3x_sxns);
    return 0;
}

// The validator, before a view advance an adoption asks for: 1 when it
// may advance now (the stager handled the newest generation, or the
// shared index is off), 0 to keep the view a while (at most D3X_SXW ns
// from the first such answer), so the advance takes the published index.
fn d3x_sx_ready() -> u64 {
    if v2sx_view_ready() == 1 {
        d3x_sxt0 = 0;
        return 1;
    }
    let now = r3s_now();
    if d3x_sxt0 == 0 {
        d3x_sxt0 = now;
        d3x_n_sxdfr = wadd(d3x_n_sxdfr, 1);
        return 0;
    }
    if wsub(now, d3x_sxt0) > D3X_SXW {
        d3x_sxt0 = 0;
        d3x_n_sxto = wadd(d3x_n_sxto, 1);
        return 1;
    }
    return 0;
}

fn d3x_advance() -> u64 {
    if d3x_on != 1 {
        return 0;
    }
    let d = d3x_cr(D3X_DONE);
    d3x_vadopt = v2e_adoptions();
    sd2r_advance();
    d3x_v = d;
    v3t_evict_lim(v3t_own(D3Site.Evlim), wadd(d, 1));
    d3x_n_adv = wadd(d3x_n_adv, 1);
    return 0;
}

// The view at the committed head (every entry finalized first).
fn d3x_sync() -> u64 {
    if d3x_on != 1 {
        return 0;
    }
    d3x_drain();
    return d3x_advance();
}

// Between blocks (state_disk3.tl d3_idle): the view moved on after an
// adoption (its pages and index changed: a merge folded the layers it
// holds) or every 64 commits.
fn d3x_tick() -> u64 {
    if d3x_on != 1 {
        return 0;
    }
    d3x_check();
    d3x_reclaim();
    if (v2e_adoptions() != d3x_vadopt && d3x_sx_ready() == 1) || (v2e_adoptions() == d3x_vadopt && wsub(v3t_epoch, d3x_v) >= 64) {
        return d3x_advance();
    }
    return 0;
}

// At a block's begin (state_disk3.tl d3_begin), before its execution and
// read-ahead: the view moved on after an adoption since its last move, at
// a fixed point, so the block's first miss (sd2r_begin) does not pay for
// it, and with the table's eviction limit (a read's advance leaves it).
// The stager adopts after d3_idle (d3x_tick) almost always: it finalizes
// what the commit published first. Without the stager it does nothing
// (the validator reads v2 itself).
fn d3x_pre() -> u64 {
    let t0 = r3s_now();
    let rc = d3x_pre0();
    d3_lt(0, t0);
    return rc;
}

fn d3x_pre0() -> u64 {
    if d3x_on != 1 || sd2r_behind() == 0 || d3x_sx_ready() == 0 {
        return 0;
    }
    d3x_check();
    d3x_advance();
    d3x_n_padv = wadd(d3x_n_padv, 1);
    return 1;
}

// A trie's depth moved since r3 started (state_disk3_r3.tl d3s_post): 1
// when it did (r3 is not restarted: no records from now on).
fn d3x_depth_moved() -> u64 {
    if d3x_on != 1 {
        return 0;
    }
    if d3x_cr(D3X_LOADS) != d3x_loads0 {
        d3x_norec = 1;
        return 1;
    }
    return 0;
}

// The committed head's root and block, as the store will hold them.
@span(out32, 32) fn d3x_head_root(out32: u64) -> u64 {
    return v3t_cp32(out32, 32, 0, bufaddr(d3x_hroot), 32, 0);
}

fn d3x_head_block() -> u64 {
    return d3x_hblk;
}

// The store's own root (every entry finalized first): tests.
@span(out32, 32) fn d3x_store_root(out32: u64) -> u64 {
    d3x_drain();
    return v3t_cp32(out32, 32, 0, d3x_croot(), 32, 0);
}

// --- the validator: building and publishing entries ------------------------------------

// The oldest byte still needed: the oldest unfinalized entry's start, or
// from (the entry being built) when none.
fn d3x_tail(from: u64) -> u64 {
    let t = d3x_cr(D3X_TAKEN);
    if t < d3x_alloc {
        return d3x_er(t, 0);
    }
    return from;
}

// Room for n more bytes at the ring's head for an entry started at from:
// waits while the stager frees some; 95 when it cannot (the block and the
// kept chain fill the ring).
fn d3x_room(from: u64, n: u64) -> u64 {
    let it = 0;
    while it < 1000000000 fuel 1000000000 {
        let used = wsub(wadd(d3x_head, n), d3x_tail(from));
        if used <= d3x_ringb() {
            return 0;
        }
        if d3x_cr(D3X_TAKEN) >= d3x_put {
            flush();
            d3_say(bufaddr(d3x_m_big), 56);
            flush();
            break;
        }
        d3x_wait1();
        it = it + 1;
    }
    exit(95);
    return 0;
}

// n bytes of src appended to the entry started at from.
@span(src, sn) fn d3x_app(from: u64, src: u64, sn: u64, si: u64, n: u64) -> u64 {
    d3x_room(from, n);
    // a forked build child copying a kept entry checks this after its copy
    // (node/state_disk3_kid.tl, d3x_ring_ok)
    d3x_pub_end(n);
    d3x_put_at(d3x_head, src, sn, si, n);
    d3x_head = wadd(d3x_head, n);
    return 0;
}

// Room for an n-byte op at the ring's head of the entry started at from,
// to be written there in place: its offset in the ring, or D3X_AB when it
// would wrap (the caller appends it with d3x_app). The write end is
// published D3X_RSV bytes ahead at a time rather than before each op (a
// later end only makes d3x_ring_ok's check stricter).
const D3X_RSV = 65536;
fn d3x_rsv(from: u64, n: u64) -> u64 {
    let rb = d3x_ringb();
    if d3x_ar == 0 || n > D3X_RSV || rb > D3X_AB || rb < D3X_RSV {
        exit(95);
    }
    let p = d3x_head % rb;
    if p >= rb || p > rb - n {
        return D3X_AB;
    }
    if wadd(d3x_head, n) > d3x_lim {
        d3x_room(from, D3X_RSV);
        d3x_pub_end(D3X_RSV);
    }
    return p;
}

// The op in d3x_ob (its bytes at 8) appended.
fn d3x_app_op(from: u64) -> u64 {
    let n = pf_r64(bufaddr(d3x_ob), D3X_OB, 8);
    if n > D3X_OB {
        exit(95);
    }
    let p = d3x_rsv(from, n);
    if p >= D3X_AB || d3x_ar == 0 {
        return d3x_app(from, bufaddr(d3x_ob), D3X_OB, 0, n);
    }
    rlp_copy_from(d3x_ar, D3X_AB, p, bufaddr(d3x_ob), D3X_OB, 0, n);
    d3x_head = wadd(d3x_head, n);
    return 0;
}

fn d3x_op(kind: D3xOp, n: u64) -> u64 {
    let o = bufaddr(d3x_ob);
    pf_zero(o, D3X_OB);
    pf_w64(o, D3X_OB, 0, kind);
    pf_w64(o, D3X_OB, 8, n);
    return 0;
}

// Account entry e's staging calls (state_disk3.tl d3_stage_a): a wipe as a
// delete (a put after it when it exists again), else a put; its new code
// with it. The ops made.
fn d3x_stage_a(from: u64, e: u64, ep: u64) -> u64 {
    let o = bufaddr(d3x_ob);
    let b = bufaddr(d3x_ab);
    v3t_aget(e, b);
    let ex = v3t_r(b, 112, 0);
    let n = 0;
    if v3t_awipe(e) != 0 || (ex == 0 && v3t_r(v3t_a(e), V3T_AE, 80) == 1) {
        d3x_op(D3xOp.Del, 72);
        rlp_copy_from(o, D3X_OB, 16, v3t_aaddr(e), 20, 0, 20);
        rlp_copy_from(o, D3X_OB, 40, v3t_ahk(e), 32, 0, 32);
        d3x_app_op(from);
        n = 1;
    }
    if ex == 0 {
        return n;
    }
    d3x_op(D3xOp.Put, 176);
    rlp_copy_from(o, D3X_OB, 16, v3t_aaddr(e), 20, 0, 20);
    rlp_copy_from(o, D3X_OB, 40, v3t_ahk(e), 32, 0, 32);
    pf_w64(o, D3X_OB, 72, v3t_r(b, 112, 8));
    rlp_copy_from(o, D3X_OB, 80, b, 112, 16, 32);
    rlp_copy_from(o, D3X_OB, 112, b, 112, 48, 32);
    rlp_copy_from(o, D3X_OB, 144, b, 112, 80, 32);
    d3x_app_op(from);
    n = n + 1;
    let c = d3_cfind(mpt_sl(b, 112, 48, 32));
    if c != 0 {
        let ce = d3_ce(c);
        if (v3t_r(ce, D3_CE, 48) & 1) == 0 && v3t_r(ce, D3_CE, 56) != ep {
            v3t_w(ce, D3_CE, 56, ep);
            d3x_op(D3xOp.Code, 64);
            rlp_copy_from(o, D3X_OB, 16, ce, D3_CE, 0, 32);
            pf_w64(o, D3X_OB, 48, v3t_r(ce, D3_CE, 32));
            pf_w64(o, D3X_OB, 56, v3t_r(ce, D3_CE, 40));
            d3x_app_op(from);
            n = n + 1;
        }
    }
    return n;
}

// Slot entry s's staging call (d3_stage_s) when its account exists: 1, or
// 0. u is s's version in sealed slot x (x's slot list), at the current
// position x: written in place at the ring's head, its value u's own when
// u is s's newest version, x is on and nothing is wiped (what v3t_sget
// reads then), else v3t_sget's.
fn d3x_stage_s(from: u64, s: u64, u: u64, x: u64, xon: u64) -> u64 {
    let a = v3t_sacct(s);
    if a != d3x_ca {
        d3x_ca = a;
        d3x_cx = v3t_aexists(a);
        if d3x_cx != 0 {
            // the op's first 72 bytes, the same for each of a's slots
            let oh = bufaddr(d3x_oh);
            let hk = v3t_ahk(a);
            let ae = v3t_a(a);
            pf_w64(oh, 72, 0, D3xOp.Slot);
            pf_w64(oh, 72, 8, 168);
            pf_w64(oh, 72, 16, pf_r64(ae, V3T_AE, 24));
            pf_w64(oh, 72, 24, pf_r64(ae, V3T_AE, 32));
            pf_w64(oh, 72, 32, pf_r64(ae, V3T_AE, 40) & 0xFFFFFFFF);
            v3t_cp32(oh, 72, 40, hk, 32, 0);
        }
    }
    if d3x_cx == 0 {
        return 0;
    }
    let p = d3x_rsv(from, 168);
    let sp = v3t_s(s);
    if (pf_r64(sp, V3T_SE, 0) & 4) == 0 {
        v3t_shs(s);
    }
    let q = v3t_sv(u);
    let own = 0;
    if xon == 1 && v3t_nwipe == 0 && pf_r64(sp, V3T_SE, 8) == u && pf_r64(q, V3T_SV, 16) == x {
        own = 1;
    }
    if p >= D3X_AB || d3x_ar == 0 {
        return d3x_stage_s0(from, s);
    }
    v3t_cp32(d3x_ar, D3X_AB, p, bufaddr(d3x_oh), 72, 0);
    v3t_cp32(d3x_ar, D3X_AB, p + 32, bufaddr(d3x_oh), 72, 32);
    pf_w64(d3x_ar, D3X_AB, p + 64, pf_r64(bufaddr(d3x_oh), 72, 64));
    v3t_cp32(d3x_ar, D3X_AB, p + 72, sp, V3T_SE, 64);
    v3t_cp32(d3x_ar, D3X_AB, p + 104, sp, V3T_SE, 96);
    if own == 1 {
        // v3t_sget's read mark, then the value
        pf_w64(sp, V3T_SE, 0, pf_r64(sp, V3T_SE, 0) | 2);
        v3t_cp32(d3x_ar, D3X_AB, p + 136, q, V3T_SV, 40);
    } else {
        v3t_sget(s, mpt_sl(d3x_ar, D3X_AB, p + 136, 32));
    }
    d3x_head = wadd(d3x_head, 168);
    return 1;
}

// d3x_stage_s through d3x_ob (an op that wraps the ring).
fn d3x_stage_s0(from: u64, s: u64) -> u64 {
    let a = v3t_sacct(s);
    if v3t_aexists(a) == 0 {
        return 0;
    }
    let o = bufaddr(d3x_ob);
    d3x_op(D3xOp.Slot, 168);
    rlp_copy_from(o, D3X_OB, 16, v3t_aaddr(a), 20, 0, 20);
    rlp_copy_from(o, D3X_OB, 40, v3t_ahk(a), 32, 0, 32);
    rlp_copy_from(o, D3X_OB, 72, v3t_sslot32(s), 32, 0, 32);
    rlp_copy_from(o, D3X_OB, 104, v3t_shs(s), 32, 0, 32);
    v3t_sget(s, mpt_sl(o, D3X_OB, 136, 32));
    d3x_app_op(from);
    return 1;
}

// r3's bucket records of close bn appended to the entry started at from,
// in d3s_bk_copy's order (worker by worker), straight from r3's shared area
// where each worker's are one run of R3_BKE-byte records: one copy, where
// d3s_bk_copy into the records' arena and then into the ring made two, a
// record at a time (an entry of a 13k-transaction block is ~13 MB, mostly
// these). Their bytes, or 0 (none, gone, or more than V2F_PCAP).
fn d3x_bk_app(from: u64, bn: R3Close) -> u64 {
    let n = r3_bk_n(bn);
    if n == R3_SR_NONE || n == 0 || n > V2F_PCAP {
        return 0;
    }
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        if r3_shr(r3_boff(w, bn & 1)) > R3_BKCAP {
            return 0;
        }
        w = w + 1;
    }
    let at = d3x_head;
    let got = 0;
    w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let bo = r3_boff(w, bn & 1);
        r3_tag_is(bo + 16, bn);
        let k = r3_shr(bo);
        if k > 0 {
            d3x_app(from, r3_sh(), R3_SHB, wadd(bo, 64), wmul(k, R3_BKE));
            got = wadd(got, k);
        }
        // still block bn's area after the copy (store/r3.tl r3_tag_is)
        r3_tag_is(bo + 16, bn);
        w = w + 1;
    }
    // d3s_bk_copy's canary in the test builds (tests/d3_canary.tl)
    d3t_stx_bk(at, got);
    return wmul(got, R3_BKE);
}

// The cache lines of slot entry i (kind 1) or slot version i (kind 2)
// asked for (none for 0): d3x_build's walk. Budget: today's static bound.
@insns(59)
fn d3x_pf(i: u64, kind: u64) -> u64 {
    if i == 0 {
        return 0;
    }
    if kind == 1 {
        let p = v3t_s(i);
        prefetch(p);
        prefetch(wadd(p, 64));
        prefetch(wadd(p, 127));
        return 0;
    }
    let q = v3t_sv(i);
    prefetch(q);
    prefetch(wadd(q, 71));
    return 0;
}

// Sealed slot x's entry built (not published) at the ring's head, from its
// own writes at the current position's values (d3_stage_path(x, its
// parent)), r3's storage roots of close bn already in d3s_srs (srn bytes)
// and its bucket records (none when rec is 0), with root: its number.
@span(root, 32) fn d3x_build(x: u64, bn: R3Close, srn: u64, rec: u64, root: StateRoot) -> u64 {
    let t0 = r3s_now();
    let rc = d3x_build0(x, bn, srn, rec, root);
    d3_lt(1, t0);
    return rc;
}

@span(root, 32) fn d3x_build0(x: u64, bn: R3Close, srn: u64, rec: u64, root: StateRoot) -> u64 {
    if x >= D3_OV || srn > D3X_SRB {
        exit(95);
    }
    let q = d3x_alloc;
    if wsub(q, d3x_cr(D3X_TAKEN)) >= D3X_RN - 1 {
        // a full entry table: the oldest ones taken first
        let it = 0;
        while wsub(q, d3x_cr(D3X_TAKEN)) >= D3X_RN - 1 && it < 1000000000 fuel 1000000000 {
            if d3x_cr(D3X_TAKEN) >= d3x_put {
                exit(95);
            }
            d3x_wait1();
            it = it + 1;
        }
    }
    let from = d3x_head;
    let h = bufaddr(d3x_hd);
    pf_zero(h, D3X_HB);
    d3x_app(from, h, D3X_HB, 0, D3X_HB);
    let ep = v3t_stamp_new();
    let ow = v3t_own(D3Site.Stamp);
    d3x_ca = 0;
    let nops = 0;
    let v = v3t_ov_alist(x);
    let k = 0;
    while v != 0 && k < V3T_AVMAX fuel V3T_AVMAX {
        let e = v3t_av_ent(v);
        if v3t_stamp(ow, 1, e, ep) == 1 {
            nops = wadd(nops, d3x_stage_a(from, e, ep));
        }
        v = v3t_av_next(v);
        k = k + 1;
    }
    // the slot list is a chain through the versions: each step asks for
    // the version two ahead and the entry one ahead before this one's work
    let xon = 0;
    if x < V3T_OV {
        xon = v3t_on[x];
    }
    let u = v3t_ov_slist(x);
    let s = 0;
    let un = 0;
    if u != 0 {
        s = v3t_sv_ent(u);
        un = v3t_sv_next(u);
        d3x_pf(un, 2);
    }
    let k2 = 0;
    while u != 0 && k2 < V3T_SVMAX fuel V3T_SVMAX {
        let s2 = 0;
        let un2 = 0;
        if un != 0 {
            s2 = v3t_sv_ent(un);
            un2 = v3t_sv_next(un);
            d3x_pf(s2, 1);
            d3x_pf(un2, 2);
        }
        if v3t_stamp(ow, 2, s, ep) == 1 {
            nops = wadd(nops, d3x_stage_s(from, s, u, x, xon));
        }
        u = un;
        s = s2;
        un = un2;
        k2 = k2 + 1;
    }
    let opb = wsub(d3x_head, wadd(from, D3X_HB));
    if srn > 0 {
        d3x_app(from, mpt_sl(bufaddr(d3s_srs), 75497472, 0, srn), srn, 0, srn);
    }
    // r3's bucket records of the close, straight from r3's area
    let bkn = 0;
    if rec == 1 && d3x_norec == 0 {
        let got = d3x_bk_app(from, bn);
        if got > 0 {
            d3s_n_bk = wadd(d3s_n_bk, got / D3S_BKE);
        }
        bkn = got;
    }
    if bkn == 0 {
        d3s_n_bkx = wadd(d3s_n_bkx, 1);
    }
    pf_w64(h, D3X_HB, 0, d3_onum[x]);
    pf_w64(h, D3X_HB, 16, nops);
    pf_w64(h, D3X_HB, 24, opb);
    pf_w64(h, D3X_HB, 32, srn);
    pf_w64(h, D3X_HB, 40, bkn);
    // the r3 close that rooted the block + 1 (the stager's eviction map)
    pf_w64(h, D3X_HB, 56, wadd(bn, 1));
    rlp_copy_from(h, D3X_HB, 64, root, 32, 0, 32);
    d3x_put_at(from, h, D3X_HB, 0, D3X_HB);
    d3x_ew(q, 0, from);
    d3x_ew(q, 1, wsub(d3x_head, from));
    d3x_ew(q, 2, d3_onum[x]);
    d3x_alloc = wadd(q, 1);
    d3x_n_built = wadd(d3x_n_built, 1);
    d3x_n_bytes = wadd(d3x_n_bytes, wsub(d3x_head, from));
    d3x_lastn = wsub(d3x_head, from);
    return q;
}

// An xe block's entry built (not published) at the ring's head
// (node/state_disk3_xe.tl d3_commit): no ops, its ws range [off, off + n)
// in the header for the stager to stage from xe's ring and key table
// itself, then r3's storage roots (srn bytes) and bucket records (bkn) of
// its close, its number and root.
@span(srs, srn, bk, bkn, root, 32) fn d3x_build_xe(num: BlockNum, off: Off, n: Len, srs: u64, srn: u64, bk: u64, bkn: u64, root: StateRoot) -> u64 {
    if srn > D3X_SRB || bkn > D3S_BKA {
        exit(95);
    }
    let q = d3x_alloc;
    let it = 0;
    while wsub(q, d3x_cr(D3X_TAKEN)) >= D3X_RN - 1 && it < 1000000000 fuel 1000000000 {
        if d3x_cr(D3X_TAKEN) >= d3x_put {
            exit(95);
        }
        d3x_wait1();
        it = it + 1;
    }
    let from = d3x_head;
    let h = bufaddr(d3x_hd);
    pf_zero(h, D3X_HB);
    d3x_app(from, h, D3X_HB, 0, D3X_HB);
    if srn > 0 {
        d3x_app(from, srs, srn, 0, srn);
    }
    if bkn > 0 {
        d3x_app(from, bk, bkn, 0, bkn);
        d3s_n_bk = wadd(d3s_n_bk, bkn / D3S_BKE);
    } else {
        d3s_n_bkx = wadd(d3s_n_bkx, 1);
    }
    pf_w64(h, D3X_HB, 0, num);
    pf_w64(h, D3X_HB, 32, srn);
    pf_w64(h, D3X_HB, 40, bkn);
    pf_w64(h, D3X_HB, 48, D3X_FXE);
    rlp_copy_from(h, D3X_HB, 64, root, 32, 0, 32);
    pf_w64(h, D3X_HB, 96, off);
    pf_w64(h, D3X_HB, 104, n);
    d3x_put_at(from, h, D3X_HB, 0, D3X_HB);
    d3x_ew(q, 0, from);
    d3x_ew(q, 1, wsub(d3x_head, from));
    d3x_ew(q, 2, num);
    d3x_alloc = wadd(q, 1);
    d3x_n_built = wadd(d3x_n_built, 1);
    d3x_n_bytes = wadd(d3x_n_bytes, wsub(d3x_head, from));
    d3x_lastn = wsub(d3x_head, from);
    return q;
}

// Entry q published for the commit that makes epoch ep (the oldest built
// one not published: kept slots commit in their chain's order), slot x the
// head after it (root at its root).
@span(root, 32) fn d3x_publish(q: u64, ep: u64, root: StateRoot) -> u64 {
    if q != d3x_put || q >= d3x_alloc {
        exit(95);
    }
    let h = bufaddr(d3x_hd);
    pf_w64(h, 8, 0, ep);
    d3x_put_at(wadd(d3x_er(q, 0), 8), h, 8, 0, 8);
    d3x_ew(q, 3, ep);
    d3x_hblk = d3x_er(q, 2);
    v3t_cp32(bufaddr(d3x_hroot), 32, 0, root, 32, 0);
    d3x_put = wadd(q, 1);
    d3x_cw(D3X_PUT, d3x_put);
    r3s_wake(d3x_cwp(D3X_PUT));
    return 0;
}

// Built entries from q on dropped (popped kept slots: the chain's top, so
// the ring's end).
fn d3x_cut(q: u64) -> u64 {
    if q < d3x_put || q >= d3x_alloc {
        return 0;
    }
    d3x_n_cut = wadd(d3x_n_cut, wsub(d3x_alloc, q));
    // published before the head moves back (node/state_disk3_kid.tl, d3x_ring_ok;
    // each verifier workers' hand its own: node/state_disk3_par.tl d3w_cut)
    let at = d3x_er(q, 0);
    if at < d3x_cr(D3X_CUTLO) {
        d3x_cw(D3X_CUTLO, at);
    }
    d3w_cut(at);
    d3x_head = at;
    d3x_alloc = q;
    return 0;
}

// --- the forked build child's view of kept entries (node/state_disk3_kid.tl) ---------------

// Kept slot x's entry (built at its keep, not published: x is pending) into
// out: its ops' first byte (absolute), their bytes and their count. 0, or 1
// when x has none (no stager, or x was not built: the caller exports it).
@span(out, 24) fn d3x_kentry(x: u64, out: u64) -> u64 {
    if d3x_on != 1 || x >= D3_OV {
        return 1;
    }
    let q = d3x_kq[x];
    if q < d3x_put || q >= d3x_alloc || d3x_er(q, 2) != d3_onum[x] {
        return 1;
    }
    let h = bufaddr(d3x_hd);
    let pos = d3x_er(q, 0);
    d3x_get_at(pos, h, D3X_HB, 0, D3X_HB);
    pf_w64(out, 24, 0, wadd(pos, D3X_HB));
    pf_w64(out, 24, 8, pf_r64(h, D3X_HB, 24));
    pf_w64(out, 24, 16, pf_r64(h, D3X_HB, 16));
    return 0;
}

// At a build child's arm, before its entries are read: no cut since.
fn d3x_kid_arm() -> u64 {
    if d3x_on != 1 || d3x_c == 0 {
        return 0;
    }
    return d3x_cw(D3X_CUTLO, 18446744073709551615);
}

// The lowest position a cut moved the head back to since the last arm
// (18446744073709551615: none; 0 with no stager).
fn d3x_cutlo() -> u64 {
    if d3x_on != 1 || d3x_c == 0 {
        return 0;
    }
    return d3x_cr(D3X_CUTLO);
}

// In a forked build child, after copying the ring's bytes [smin, emax)
// (absolute positions) of entries handed at its arm: 1 when none of them
// can have been written since. A byte is rewritten only after a cut moves
// the head back to or below it (the cut's position published before the
// head moves, the lowest since the arm) or once the head passes it by the
// ring's size (the write end published before each write: d3x_app's, or
// d3x_rsv's up to D3X_RSV ahead once that much room was checked, so it
// never passes the oldest entry not taken by more than a ring), so a
// copy made before both words were read is the entries' when no cut went
// below emax and the write end is within a ring of smin. Entries above the
// child's (another fork's kept slots, popped) do not stop it.
fn d3x_ring_ok(smin: u64, emax: u64) -> u64 {
    if d3x_c == 0 {
        return 0;
    }
    if d3x_cr(D3X_CUTLO) < emax {
        return 0;
    }
    if d3x_cr(D3X_HMAX) > wadd(smin, d3x_ringb()) {
        return 0;
    }
    return 1;
}

// --- the stager's timings ---------------------------------------------------------------

// "/proc/<pid>/stat" (kind 0) or "/proc/<pid>/io" (1) into d3_cgp, read
// into d3x_pb: the bytes read (0: no such process).
fn d3x_pread(pid: u64, kind: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        d3_cgp[i] = d3x_proc[i];
        i = i + 1;
    }
    let n = 0;
    let v = pid;
    while n < 20 fuel 20 {
        d3x_dg[n] = '0' + v % 10;
        v = v / 10;
        n = n + 1;
        if v == 0 {
            break;
        }
    }
    let j = 0;
    while j < n && j < 20 fuel 20 {
        let x = wsub(wsub(n, 1), j);
        if x < 24 {
            d3_cgp[6 + j] = d3x_dg[x];
        }
        j = j + 1;
    }
    let o = 6 + n;
    let k = 0;
    if kind == 0 {
        while k < 5 && o + k < 64 fuel 5 {
            d3_cgp[o + k] = d3x_pst[k];
            k = k + 1;
        }
    } else {
        while k < 3 && o + k < 64 fuel 3 {
            d3_cgp[o + k] = d3x_pio[k];
            k = k + 1;
        }
    }
    if o + k < 64 {
        d3_cgp[o + k] = 0;
    }
    return d3_slurp(mpt_sl(bufaddr(d3x_pb), 1024, 0, 1024), 1023);
}

// The decimal number in d3x_pb at at (m bytes read).
fn d3x_pnum(at: u64, m: u64) -> u64 {
    let v = 0;
    let q = at;
    let t = 0;
    while t < 19 fuel 19 {
        if q >= m || q >= 1024 {
            return v;
        }
        let c = d3x_pb[q];
        if c < '0' || c > '9' {
            return v;
        }
        v = wadd(wmul(v, 10), c - '0');
        q = q + 1;
        t = t + 1;
    }
    return v;
}

// Field f of /proc/<pid>/stat (3 its state, 10 its minor faults, 12 its
// major faults; numbered from 1 with the comm in parentheses as field 2):
// 0 when it cannot be read or is not a number.
fn d3x_pfld(pid: u64, f: u64) -> u64 {
    let n = d3x_pread(pid, 0);
    if n == 0 || n > 1023 {
        return 0;
    }
    let rp = 0;
    let i = 0;
    while i < n && i < 1024 fuel 1024 {
        if d3x_pb[i] == ')' {
            rp = i;
        }
        i = i + 1;
    }
    // the space after ')' starts field 3
    let g = 2;
    i = rp + 1;
    while i < n && i < 1024 && g < f fuel 1024 {
        if d3x_pb[i] == ' ' {
            g = g + 1;
        }
        i = i + 1;
    }
    if g != f {
        return 0;
    }
    return d3x_pnum(i, n);
}

// The stager: the merge child it watches read once more: its CPU ms
// (/proc/<pid>/stat's utime and stime, 100 ticks a second), its bytes
// written (/proc/<pid>/io's write_bytes: counted as it dirties pages, so
// the last read before it exits holds nearly all), and once it is a
// zombie (or gone) the time it was seen ended; a zombie's counts are
// final (exact=1 on its line).
fn d3x_mwatch() -> u64 {
    if d3x_on != 2 || d3x_mpid == 0 || d3x_mz == 1 {
        return 0;
    }
    let n = d3x_pread(d3x_mpid, 0);
    let now = r3s_now();
    if n == 0 || n > 1023 {
        d3x_mz = 1;
        d3x_mend = now;
        return 0;
    }
    let rp = 0;
    let i = 0;
    while i < n && i < 1024 fuel 1024 {
        if d3x_pb[i] == ')' {
            rp = i;
        }
        i = i + 1;
    }
    let st = 0;
    if rp + 2 < n && rp + 2 < 1024 {
        st = d3x_pb[rp + 2];
    }
    // fields 14 and 15 (the state is field 3)
    let f = 3;
    let ut = 0;
    let stt = 0;
    i = rp + 2;
    while i < n && i < 1024 && f <= 15 fuel 1024 {
        let c = d3x_pb[i];
        if c == ' ' {
            f = f + 1;
        } else if c >= '0' && c <= '9' && ut < 1000000000000 && stt < 1000000000000 {
            if f == 14 {
                ut = ut * 10 + (c - '0');
            }
            if f == 15 {
                stt = stt * 10 + (c - '0');
            }
        }
        i = i + 1;
    }
    d3x_mcpu = wmul(wadd(ut, stt), 10);
    let m = d3x_pread(d3x_mpid, 1);
    i = 0;
    let prev = 10;
    while i < m && i < 1000 fuel 1000 {
        if prev == 10 {
            let k = 0;
            let ok = 1;
            while k < 13 && ok == 1 fuel 13 {
                if i + k >= m || i + k >= 1024 || d3x_pb[i + k] != d3x_pwbk[k] {
                    ok = 0;
                }
                k = k + 1;
            }
            if ok == 1 {
                d3x_mwb = d3x_pnum(i + 13, m);
            }
        }
        prev = d3x_pb[i];
        i = i + 1;
    }
    if st == 'Z' || st == 'X' {
        d3x_mz = 1;
        d3x_mend = now;
    }
    return 0;
}

fn d3x_cadd(off: u64, v: u64) -> u64 {
    return d3x_cw(off, wadd(d3x_cr(off), v));
}

fn d3x_cmax(off: u64, v: u64) -> u64 {
    if v > d3x_cr(off) {
        d3x_cw(off, v);
    }
    return 0;
}

fn d3x_wall() -> u64 {
    return r3s_clock(0) / 1000000;
}

// The stager, after a store call that may have forked or adopted a merge
// (v2m_stat 0 and 1 moved): an adoption reaped the watched child (its line,
// counted), a fork starts watching the new one.
fn d3x_mnote() -> u64 {
    if d3x_on != 2 {
        return 0;
    }
    let now = r3s_now();
    let a = v2m_stat(1);
    if a != d3x_nadopt {
        d3x_nadopt = a;
        if d3x_adtimed == 0 {
            d3x_cadd(D3X_ADIN, 1);
        }
        d3x_adtimed = 0;
        if d3x_mpid != 0 {
            let end = d3x_mend;
            let ex = 1;
            if d3x_mz == 0 {
                end = now;
                ex = 0;
            }
            let dur = wsub(end, d3x_mt0);
            d3x_cadd(D3X_MGN, 1);
            d3x_cadd(D3X_MGNS, dur);
            d3x_cadd(D3X_MGWB, d3x_mwb);
            d3x_cadd(D3X_MGCPU, d3x_mcpu);
            d3x_cmax(D3X_MGMAX, dur);
            if d3x_log == 1 {
                d3_say(bufaddr(d3x_m_xm), 16);
                put_num(d3x_cr(D3X_DBLK));
                d3_say(bufaddr(d3x_m_k), 8);
                put_num(d3x_mk);
                d3_say(bufaddr(d3x_m_dur), 16);
                put_num(dur / 1000000);
                d3_say(bufaddr(d3x_m_wb), 8);
                put_num(d3x_mwb);
                d3_say(bufaddr(d3x_m_cpu), 16);
                put_num(d3x_mcpu);
                d3_say(bufaddr(d3x_m_ex1), 16);
                put_num(ex);
                d3_say(bufaddr(d3x_m_wt), 8);
                put_num(d3x_wall());
                put(10);
                flush();
            }
            d3x_mpid = 0;
        }
    }
    let f = v2m_stat(0);
    if f != d3x_nfork {
        d3x_nfork = f;
        d3x_mpid = v2m_pid;
        d3x_mt0 = now;
        d3x_mend = 0;
        d3x_mz = 0;
        d3x_mwb = 0;
        d3x_mcpu = 0;
        d3x_mk = v2m_kfork;
    }
    return 0;
}

// The stager, before an entry: a merge child seen ended is adopted here,
// timed (v2m_after would adopt it at the end of this entry's
// finalization; the order of entries and adoptions is the same).
fn d3x_adopt_pre() -> u64 {
    d3x_adt = 0;
    d3x_mwatch();
    if d3x_mpid == 0 || d3x_mz == 0 || v2m_busy != 1 {
        return 0;
    }
    let t = r3s_now();
    d3x_rc(v2m_poll(0), 9);
    if v2m_stat(1) != d3x_nadopt {
        let dt = wsub(r3s_now(), t);
        d3x_adt = dt;
        d3x_cadd(D3X_ADN, 1);
        d3x_cadd(D3X_ADNS, dt);
        d3x_cmax(D3X_ADMAX, dt);
        d3x_adtimed = 1;
    }
    return d3x_mnote();
}

// The stager: the merge in flight waited for (watched, so its line has
// its counts) and adopted.
fn d3x_mwait() -> u64 {
    let it = 0;
    while v2m_busy == 1 && it < 100000000 fuel 100000000 {
        d3x_mwatch();
        if d3x_mz == 1 || d3x_mpid == 0 {
            d3x_rc(v2m_poll(1), 9);
        } else {
            v2wd_nap(1000);
        }
        it = it + 1;
    }
    d3x_adtimed = 1;
    return d3x_mnote();
}

// The stager, after entry q: its "X" line (TL_D3X_LOG=1) and the longest
// gap between finalizations while entries waited.
fn d3x_eline(q: u64, block: u64, t0: u64) -> u64 {
    let now = r3s_now();
    let gap = wsub(now, d3x_tdone);
    if d3x_bl == 1 && d3x_tdone != 0 {
        d3x_cmax(D3X_GAPMAX, gap);
    }
    let lag = wsub(d3x_cr(D3X_PUT), wadd(q, 1));
    d3x_bl = 0;
    if lag > 0 {
        d3x_bl = 1;
    }
    if d3x_log == 1 {
        d3_say(bufaddr(d3x_m_x), 8);
        put_num(block);
        d3_say(bufaddr(d3x_m_q), 8);
        put_num(q);
        d3_say(bufaddr(d3x_m_lag), 8);
        put_num(lag);
        d3_say(bufaddr(d3x_m_fin), 16);
        put_num(wsub(now, t0) / 1000);
        d3_say(bufaddr(d3x_m_gap), 16);
        if d3x_tdone == 0 {
            gap = 0;
        }
        put_num(gap / 1000);
        d3_say(bufaddr(d3x_m_ad), 16);
        put_num(d3x_adt / 1000);
        d3_say(bufaddr(d3x_m_wt), 8);
        put_num(d3x_wall());
        put(10);
        flush();
    }
    d3x_tdone = now;
    return 0;
}

// The stager's "X settle" line.
fn d3x_sline(q: u64, wns: u64, mns: u64, k: u64) -> u64 {
    if d3x_log != 1 {
        return 0;
    }
    d3_say(bufaddr(d3x_m_xs), 16);
    put_num(q);
    d3_say(bufaddr(d3x_m_wms), 16);
    put_num(wns / 1000000);
    d3_say(bufaddr(d3x_m_mms), 16);
    put_num(mns / 1000000);
    d3_say(bufaddr(d3x_m_k), 8);
    put_num(k);
    d3_say(bufaddr(d3x_m_mode), 8);
    put_num(d3x_stream);
    d3_say(bufaddr(d3x_m_wt), 8);
    put_num(d3x_wall());
    put(10);
    return flush();
}

// The value of env key (kn bytes, its '=' and the value's first bytes
// included) present: 1, else 0.
@span(key, 16) fn d3x_env_has(key: u64, kn: u64) -> u64 {
    let n = d3_env_read();
    if n > D3_ENVB || kn > 16 {
        return 0;
    }
    let i = 0;
    let prev = 0;
    while i < n && i < D3_ENVB fuel 131073 {
        if prev == 0 {
            let k = 0;
            let ok = 1;
            while k < kn && ok == 1 fuel 17 {
                let q = i + k;
                if q >= n || q >= D3_ENVB || d3_envb[q] != load8(key + k) {
                    ok = 0;
                }
                k = k + 1;
            }
            if ok == 1 {
                return 1;
            }
        }
        prev = d3_envb[i];
        i = i + 1;
    }
    return 0;
}

// --- r3 restarted under the stager ----------------------------------------------------

// The validator, r3's rings reset (store/r3.tl r3_rings_reset): the stager
// asked to fork nw workers (flush_ops fl) over its own store; returns the
// first entry their pages lack (P), or D3X_NONE when the stager failed to
// answer.
fn d3x_r3_request(nw: u64, fl: u64) -> u64 {
    let n = wadd(d3x_cr(D3X_R3ACK), 1);
    d3x_cw(D3X_R3ARG, nw);
    d3x_cw(D3X_R3FL, fl);
    d3x_cw(D3X_R3REQ, n);
    r3s_wake(d3x_cwp(D3X_PUT));
    let it = 0;
    while d3x_cr(D3X_R3ACK) != n && it < 600000 fuel 600000 {
        d3x_check();
        r3s_wait(d3x_cwp(D3X_R3ACK), d3x_cr(D3X_R3ACK), 1000000);
        it = it + 1;
    }
    if d3x_cr(D3X_R3ACK) != n {
        return D3X_NONE;
    }
    return d3x_cr(D3X_R3P);
}

// The read-only table for r3's workers: every shared, writable map the
// store made before the stager forked, but r3's own region and v2's reader
// pins (the delta control page, the epoch table), which a worker's hold
// writes. A region not mapped here is left out.
fn d3x_ro_add(a: u64, n: u64) -> u64 {
    if a == 0 || n == 0 || d3x_ron >= 32 {
        return 0;
    }
    pf_w64(bufaddr(d3x_ro), 512, wmul(d3x_ron, 16), a);
    pf_w64(bufaddr(d3x_ro), 512, wadd(wmul(d3x_ron, 16), 8), n);
    d3x_ron = wadd(d3x_ron, 1);
    return 0;
}

fn d3x_ro_fill() -> u64 {
    d3x_ron = 0;
    d3x_ro_add(v3t_aslab, V3T_ASLAB);
    d3x_ro_add(v3t_sslab, V3T_SSLAB);
    d3x_ro_add(v3t_avslab, V3T_AVSLAB);
    d3x_ro_add(v3t_svslab, V3T_SVSLAB);
    d3x_ro_add(v3t_jslab, V3T_JSLAB);
    d3x_ro_add(v3t_aix, V3T_AIXB);
    d3x_ro_add(v3t_six, V3T_SIXB);
    d3x_ro_add(v3t_hdr, V3T_HDB);
    d3x_ro_add(d3_cix, D3_CIXB);
    d3x_ro_add(d3_cent, D3_CEB);
    d3x_ro_add(d3_cb, D3_CBYTES);
    d3x_ro_add(d3h_mem, D3H_M);
    d3x_ro_add(d3hf_mem, D3HF_M);
    d3x_ro_add(d3x_c, D3X_CRB);
    d3x_ro_add(d3x_ar, D3X_AB);
    d3x_ro_add(v2l_ar, V2L_ARB);
    d3x_ro_add(v2l_tab, V2L_TB);
    d3x_ro_add(v2g_xb, V2G_XB);
    d3x_ro_add(v2k_buf, V2K_XB);
    d3x_ro_add(v2r_sj, V2R_JB);
    d3x_ro_add(v2r_sl, V2R_LB);
    d3x_ro_add(v2r_srf, V2R_RB);
    d3x_ro_add(v2r_so, V2R_OB);
    d3x_ro_add(v2r_sh, V2R_HB);
    d3x_ro_add(v2r_xj, V2R_JB);
    d3x_ro_add(v2r_xl, V2R_LB);
    d3x_ro_add(v2r_xrf, V2R_RB);
    d3x_ro_add(v2r_xo, V2R_OB);
    d3x_ro_add(v2r_xh, V2R_HB);
    d3x_ro_add(v3p_side, V3P_SB);
    d3x_ro_add(v3p_lw, V3P_LWB);
    d3x_ro_add(v3p_lwo, V3P_LOB);
    return d3x_ron;
}

// The stager, for d3x_r3_fork: every finalized layer merged into the pages
// and adopted, so no layer is left (the new workers' provider reads the
// pages alone). A merge in flight (forked by v2m_after) is waited for and
// adopted first: a second merge beside it would take the same free pages
// (the free list at its fork) and flip the same superblock. Then one merge
// of every layer left, forked and adopted as the stager's own merges are
// (in-line on the simulated device). 0, or the stager fails.
// The restart's own merge, in-line or forked, only after the merge in
// flight is adopted (d3x_mwait): both take the free pages and flip the
// superblock, so a second merge started while one runs hands the new
// workers pages that are not the store's (exit 73, 74 or 116 before).
@after(d3x_mwait) fn d3x_merge_now() -> u64 {
    return v2m_merge();
}

@after(d3x_mwait) fn d3x_merge_fork() -> u64 {
    return v2m_start();
}

fn d3x_r3_settle() -> u64 {
    let t0 = r3s_now();
    d3x_mwait();
    let t1 = r3s_now();
    let k = v2l_fcount();
    if v2l_fcount() != 0 {
        if v2wd_can_fork() == 0 {
            d3x_rc(d3x_merge_now(), 9);
        } else {
            d3x_rc(d3x_merge_fork(), 9);
            d3x_mnote();
            d3x_mwait();
        }
    }
    d3x_sx_pub();
    if v2l_fcount() != 0 {
        return d3x_fail(97);
    }
    let t2 = r3s_now();
    d3x_cadd(D3X_STN, 1);
    d3x_cadd(D3X_STNS, wsub(t2, t0));
    d3x_cmax(D3X_STMAX, wsub(t2, t0));
    d3x_sline(d3x_q, wsub(t1, t0), wsub(t2, t1), k);
    return 0;
}

// The validator, TL_D3X_SETTLE=stream, after the stager's ack: its view
// moved to the stager's store as the stager forked the workers (the
// stager waits for HELD before it takes another entry or adopts: every
// entry before P finalized, generation R3G), held (its reader slot pins
// those layers and pages), then the finalized layers above the pages
// streamed into r3 (store/v3_r3p.tl v3p_catchup, as a restart without the
// stager does). The records streamed, or D3X_NONE when the view is not
// that store. TL_D3S_XCAN=4 (the canary) streams the newest layer not.
fn d3x_r3_layers() -> u64 {
    d3x_advance();
    v2e_view(bufaddr(d3x_vw));
    if v2_gen != d3x_cr(D3X_R3G) || v2l_count() != v2l_fcount() || pf_r64(bufaddr(d3x_vw), 48, 40) != d3x_cr(D3X_DBLK) {
        return D3X_NONE;
    }
    d3x_cw(D3X_R3HELD, d3x_cr(D3X_R3REQ));
    r3s_wake(d3x_cwp(D3X_R3HELD));
    let n = v2l_fcount();
    n = d3t_s_layers(n);
    return v3p_catchup(n);
}

// The stager, at entry q (every entry before it finalized): r3's workers
// forked over its store. The old workers are gone (the validator's
// r3_stop waited for them); their reader slots are released (the ones the
// validator reserved at open, named in r3's control page, and the stager's
// own from its last fork), every layer is merged into the pages
// (d3x_r3_settle), new slots are reserved, the workers forked, then P = q
// and ACK.
fn d3x_r3_fork(q: u64) -> u64 {
    let req = d3x_cr(D3X_R3REQ);
    let nw = d3x_cr(D3X_R3ARG);
    let fl = d3x_cr(D3X_R3FL);
    if nw < 1 || nw > 16 {
        return d3x_fail(97);
    }
    // the old workers reaped before r3_fork_workers writes the new pids over
    // theirs (a pid forgotten unreaped stays a zombie, and enough of them
    // stop fork): each left on the validator's STOP or was killed, so this
    // waits until they exit, 10 s at most
    let t = 0;
    while r3_reap_forked() > 0 && t < 10000 fuel 10000 {
        r3s_wait(d3x_cwp(D3X_R3ACK), d3x_cr(D3X_R3ACK), 1000000);
        t = t + 1;
    }
    d3x_cw(D3X_R3UNR, wadd(d3x_cr(D3X_R3UNR), r3_reap_forked()));
    let w = 0;
    while w < 16 fuel 16 {
        if v3p_slot[w] != 0 {
            v2e_release(v3p_slot[w]);
            v3p_slot[w] = 0;
        }
        let os = r3_shr(1024 * w + R3_C_SLOT);
        if os != 0 {
            v2e_release(os);
            r3_shw(1024 * w + R3_C_SLOT, 0);
        }
        w = w + 1;
    }
    let t0 = r3s_now();
    let k = v2l_fcount();
    if d3x_stream == 1 {
        // the workers over the pages as they are: the validator streams
        // the layers above them (d3x_r3_layers); a merge in flight goes on
        // (it writes only pages no superblock names, and the workers'
        // slots pin this generation's)
        d3x_cw(D3X_R3G, v2_gen);
    } else {
        d3x_r3_settle();
    }
    w = 0;
    while w < nw && w < 16 fuel 16 {
        let ns = v2e_reserve_gen();
        if ns == 0 {
            return d3x_fail(97);
        }
        v3p_slot[w] = ns;
        r3_shw(1024 * w + R3_C_SLOT, ns);
        w = w + 1;
    }
    let ron = 0;
    if d3x_ro_on == 1 {
        ron = d3x_ro_fill();
    }
    // the test builds' canary: r3's own region read-only too
    // (tests/d3_canary.tl)
    ron = d3t_x_ro(ron);
    if r3_fork_workers(nw, fl, bufaddr(d3x_ro), ron) != 0 {
        return d3x_fail(97);
    }
    d3x_cw(D3X_R3P, q);
    d3x_cw(D3X_R3ACK, req);
    r3s_wake(d3x_cwp(D3X_R3ACK));
    if d3x_stream == 1 {
        // nothing taken or adopted until the validator holds this store
        let t = 0;
        while d3x_cr(D3X_R3HELD) != req && t < 600000 fuel 600000 {
            r3s_wait(d3x_cwp(D3X_R3HELD), d3x_cr(D3X_R3HELD), 1000000);
            t = t + 1;
        }
        if d3x_cr(D3X_R3HELD) != req {
            return d3x_fail(97);
        }
        let t2 = r3s_now();
        d3x_cadd(D3X_STN, 1);
        d3x_cadd(D3X_STNS, wsub(t2, t0));
        d3x_cmax(D3X_STMAX, wsub(t2, t0));
        d3x_sline(q, wsub(t2, t0), 0, k);
    }
    return 0;
}

// --- the stager -------------------------------------------------------------------------

fn d3x_fail(code: u64) -> ! {
    d3x_cw(D3X_ERR, code);
    r3s_wake(d3x_cwp(D3X_TAKEN));
    flush();
    r3s_exit(code);
    return 0;
}

fn d3x_rc(rc: u64, tag: u64) -> u64 {
    if rc != 0 {
        d3x_cw(D3X_ERR, 90 + rc % 10);
        r3s_wake(d3x_cwp(D3X_TAKEN));
        d3_rc(rc, tag);
    }
    return 0;
}

// Entry q staged and finalized.
fn d3x_apply(q: u64) -> u64 {
    let t0 = r3s_now();
    d3x_q = q;
    d3x_adopt_pre();
    let pos = d3x_er(q, 0);
    let h = bufaddr(d3x_hd);
    d3x_get_at(pos, h, D3X_HB, 0, D3X_HB);
    let block = pf_r64(h, D3X_HB, 0);
    let ep = pf_r64(h, D3X_HB, 8);
    let nops = pf_r64(h, D3X_HB, 16);
    let opb = pf_r64(h, D3X_HB, 24);
    let srn = pf_r64(h, D3X_HB, 32);
    let bkn = pf_r64(h, D3X_HB, 40);
    if srn > D3X_SRB || bkn > D3S_BKA {
        return d3x_fail(95);
    }
    v2_abort();
    let o = bufaddr(d3x_ob);
    let p = wadd(pos, D3X_HB);
    let i = 0;
    while i < nops && i < 4294967296 fuel 4294967296 {
        d3x_get_at(p, o, D3X_OB, 0, 16);
        let kind = D3xOp(pf_r64(o, D3X_OB, 0));
        let n = pf_r64(o, D3X_OB, 8);
        if n < 16 || n > D3X_OB {
            return d3x_fail(95);
        }
        d3x_get_at(wadd(p, 16), o, D3X_OB, 16, n - 16);
        if kind == D3xOp.Del {
            d3x_rc(v2_del_account_h(mpt_sl(o, D3X_OB, 16, 20), mpt_sl(o, D3X_OB, 40, 32)), 1);
        } else if kind == D3xOp.Put {
            d3x_rc(v2_put_account_h(mpt_sl(o, D3X_OB, 16, 20), mpt_sl(o, D3X_OB, 40, 32), pf_r64(o, D3X_OB, 72), mpt_sl(o, D3X_OB, 80, 32), mpt_sl(o, D3X_OB, 112, 32), mpt_sl(o, D3X_OB, 144, 32)), 2);
        } else if kind == D3xOp.Code {
            let cl = pf_r64(o, D3X_OB, 56);
            d3x_rc(v2_put_code(mpt_sl(o, D3X_OB, 16, 32), d3_cbytes(pf_r64(o, D3X_OB, 48), cl), cl), 5);
        } else if kind == D3xOp.Slot {
            d3x_rc(v2_put_slot_hh(mpt_sl(o, D3X_OB, 16, 20), mpt_sl(o, D3X_OB, 40, 32), mpt_sl(o, D3X_OB, 72, 32), mpt_sl(o, D3X_OB, 104, 32), mpt_sl(o, D3X_OB, 136, 32)), 3);
        } else {
            return d3x_fail(95);
        }
        p = wadd(p, n);
        i = i + 1;
    }
    if wsub(p, wadd(pos, D3X_HB)) != opb {
        return d3x_fail(95);
    }
    if (pf_r64(h, D3X_HB, 48) & D3X_FXE) != 0 {
        // an xe block: its writes from xe's ring and key table
        // (node/state_disk3_xe.tl)
        d3x_rc(d3e_stx_stage(pf_r64(h, D3X_HB, 96), pf_r64(h, D3X_HB, 104), block), 8);
    }
    let srs = mpt_sl(bufaddr(d3s_srs), 75497472, 0, 75497472);
    if srn > 0 {
        d3x_get_at(p, mpt_sl(srs, 75497472, 0, srn), srn, 0, srn);
        p = wadd(p, srn);
    }
    if bkn > 0 {
        d3x_get_at(p, d3s_bkat(0, bkn), bkn, 0, bkn);
        if v2g_buckets(block, d3s_bkat(0, bkn), bkn) != 0 {
            v2g_buckets(block, bufaddr(d3x_sv), 0);
        }
        d3x_cw(D3X_NREC, wadd(d3x_cr(D3X_NREC), bkn / D3S_BKE));
    } else {
        v2g_buckets(block, bufaddr(d3x_sv), 0);
    }
    // the admission side table's write horizon (store/v3_pf.tl)
    v3p_note_staged();
    d3x_cw(D3X_STARTED, ep);
    let rc = v2_finalize_given(block, mpt_sl(h, D3X_HB, 64, 32), mpt_sl(srs, 75497472, 0, srn), srn);
    if rc == 19 {
        d3x_cw(D3X_ERR, 73);
        d3s_agree(rc, block);
    }
    d3x_rc(rc, 6);
    // a merge forked by this finalize: its pages read ahead
    d3xw_after();
    d3x_sx_pub();
    d3x_mnote();
    d3x_gen_note(block, pf_r64(h, D3X_HB, 56));
    v2_root(d3x_croot());
    d3x_cw(D3X_DBLK, v2_block());
    d3x_cw(D3X_LOADS, v2g_stat(11));
    d3x_cw(D3X_DONE, ep);
    d3x_cw(D3X_NS, wadd(d3x_cr(D3X_NS), wsub(r3s_now(), t0)));
    d3x_eline(q, block, t0);
    return 0;
}

// --- r3's eviction: the newest generation and its close (stager) -------------------------

// The last D3X_GM finalized blocks and their closes + 1, and the generation
// last published. After each finalization: when the store's generation
// moved, its superblock's block (what its pages hold) and that block's
// close, published for the validator (D3X_GSEQ, D3X_GEN, D3X_GCL).
const D3X_GM = 256;
var d3x_gmb: [u64; 256];
var d3x_gmc: [u64; 256];
var d3x_gmn: u64;
var d3x_lgen: u64;                 // the generation + 1 published last
var d3x_sbb: [u8; 4096];

fn d3x_gen_note(block: u64, c1: u64) -> u64 {
    d3x_gmb[d3x_gmn % D3X_GM] = block;
    d3x_gmc[d3x_gmn % D3X_GM] = c1;
    d3x_gmn = wadd(d3x_gmn, 1);
    if wadd(v2_gen, 1) == d3x_lgen {
        return 0;
    }
    let sb = bufaddr(d3x_sbb);
    if v2d_read((v2_gen % 2) * 4096, sb, 4096) != 0 || pf_r64(sb, 4096, 16) != v2_gen {
        return 0;
    }
    let m = pf_r64(sb, 4096, 24);
    let cl = 0;
    let k = 0;
    while k < D3X_GM && k < d3x_gmn fuel 256 {
        let j = wsub(wsub(d3x_gmn, 1), k) % D3X_GM;
        if d3x_gmb[j] == m {
            cl = d3x_gmc[j];
            break;
        }
        k = k + 1;
    }
    d3x_lgen = wadd(v2_gen, 1);
    d3x_cw(D3X_GSEQ, wadd(d3x_cr(D3X_GSEQ), 1));
    d3x_cw(D3X_GCL, cl);
    d3x_cw(D3X_GEN, d3x_lgen);
    d3x_cw(D3X_GSEQ, wadd(d3x_cr(D3X_GSEQ), 1));
    return 0;
}

// The validator: the stager's newest generation + 1 and its block's close
// + 1 into gen and cl (0 0: none, or a torn read).
var d3x_ggen: u64;
var d3x_gcl: u64;

fn d3x_gen_read() -> u64 {
    d3x_ggen = 0;
    d3x_gcl = 0;
    let s1 = d3x_cr(D3X_GSEQ);
    if (s1 & 1) == 1 {
        return 0;
    }
    let g = d3x_cr(D3X_GEN);
    let c = d3x_cr(D3X_GCL);
    if d3x_cr(D3X_GSEQ) != s1 {
        return 0;
    }
    d3x_ggen = g;
    d3x_gcl = c;
    return 0;
}

// --- the merge's pages read ahead (TL_D3X_WARM) ----------------------------------------
// A merge reads every FS page its layers' slots route to (its root over the
// pages, then the copy-on-write rewrite: store/v2.tl v2_pget), one
// synchronous 4 KiB pread each. Its pages are copied on write, so the next
// merge reads the pages this one wrote: where the page cache cannot keep
// them from one merge to the next (bloat75gf under the 24 GiB cgroup, the
// warm phase), every merge read ~3.5 GB that way and took ~22 s against 1-2
// s, the stager waited for it and the block path for the stager. So when a
// finalize forks a merge (v2m_stat(0) moved) the stager forks a warmer: it
// routes every slot of the layers that merge takes (the bottom v2m_kfork)
// to its FS index position through the index both hold (the generation
// adopted at the fork, v2_route as v2_rewrite routes) and reads each page
// once in io_uring batches of D3XW_B (v2d_read_batch on a ring of its own),
// so the merge finds them in the page cache. TL_D3X_WARM=1 (the default)
// marks the positions in a bitmap and sweeps it in index order, the order
// the merge rewrites them, at most D3XW_WIN pages ahead of the merge's own
// reads (d3xw_sweep); 2 reads every page at once in layer order, which
// under the 24 GiB cgroup (~1 GB of page cache left in the warm phase)
// evicted the first pages before the merge reached them: its merges still
// took ~22 s, 57% of it waiting on reads. It reads into its own buffer and
// keeps nothing, writes no shared word and holds no reader slot: a page
// reused under it, or a layer dropped by the adoption (it stops after the
// batch that sees the adoptions count move), costs only a read. One warmer
// at a time, reaped by its pid (d3xw_reap); TL_D3X_WARM=0 forks none. It
// prints "state_disk3: merge read-ahead pages P batches B ms T skip S naps
// N" when it ends (S: positions the merge had passed, N: 0.5 ms naps ahead
// of it).
const D3XW_B = 256;
const D3XW_AB = 1048576;           // D3XW_B pages
const D3XW_SEEN = 65536;
const D3XW_WIN = 65536;            // mode 1: pages read ahead of the merge at most (256 MiB)
const D3XW_BMAX = 134217728;       // mode 1: the bitmap's bytes at most (2^30 positions)
var d3xw_on: u64;
var d3xw_pid: u64;                 // the warmer running (0: none)
var d3xw_forks: u64;               // v2m_stat(0) at the last look
var d3xw_n: u64;                   // warmers forked
var d3xw_offs: [u8; 2048];      // D3XW_B page offsets
var d3xw_area: [u8; 1048576];
var d3xw_seen: [u64; 65536];       // direct-mapped: page id + 1 of a page read
var d3xw_m: [u8; 40] = "state_disk3: merge read-ahead pages ";
var d3xw_m1: [u8; 16] = " batches ";
var d3xw_m2: [u8; 8] = " ms ";

// After a finalize in the stager: a warmer for the merge it forked.
fn d3xw_after() -> u64 {
    if d3xw_on == 0 || d3x_on != 2 {
        return 0;
    }
    let f = v2m_stat(0);
    if f == d3xw_forks {
        return 0;
    }
    d3xw_forks = f;
    if d3xw_pid != 0 || v2m_busy != 1 {
        return 0;
    }
    d3xw_mpid = v2m_pid;
    flush();
    let me = v2wd_getpid();
    let pid = v2wd_fork();
    if pid == 0 {
        d3xw_run(me);
        r3s_exit(0);
        return 0;
    }
    d3xw_pid = pid;
    d3xw_n = wadd(d3xw_n, 1);
    return 0;
}

// The stager's loop: the warmer reaped once it ended.
fn d3xw_reap() -> u64 {
    if d3xw_pid == 0 {
        return 0;
    }
    if v2wd_wait(d3xw_pid, 1) != V2WD_RUN {
        d3xw_pid = 0;
    }
    return 0;
}

// The warmer's n queued page offsets read (their bytes dropped).
fn d3xw_read(n: u64) -> u64 {
    if n == 0 || n > D3XW_B {
        return 0;
    }
    v2d_read_batch(bufaddr(d3xw_offs), bufaddr(d3xw_area), D3XW_AB, n);
    return n;
}

// The warmer's state (one warmer per process: these are its own words).
var d3xw_np: u64;                  // pages read
var d3xw_nb: u64;                  // batches
@capacity(D3XW_B, drop) var d3xw_q: u64; // offsets queued in d3xw_offs (full: read as a batch)
var d3xw_stop: u64;                // 1: an adoption moved, the merge is over
var d3xw_ad0: u64;                 // v2e_adoptions() at the fork
var d3xw_bm: u64;                  // mode 1: the positions' bitmap (D3XW_BMAX bytes mapped), 0 none
var d3xw_bmb: u64;                 // its bytes in use (8 per 64 positions)
var d3xw_npos: u64;                // positions it covers
var d3xw_mpid: u64;                // the merge's pid (its read syscalls pace the sweep)
var d3xw_nskip: u64;               // positions the merge had passed
var d3xw_nwait: u64;               // naps while a window ahead
var d3xw_io: [u8; 4096];
var d3xw_pio: [u8; 8] = "/proc/";
var d3xw_kio: [u8; 8] = "syscr: ";
var d3xw_m3: [u8; 8] = " skip ";
var d3xw_m4: [u8; 8] = " naps ";

// Page pid queued for reading; a full queue is read as one batch, and an
// adoption seen after it stops the warmer.
fn d3xw_queue(pid: u64) -> u64 {
    if pid < 2 || d3xw_q >= D3XW_B {
        return 0;
    }
    pf_w64(bufaddr(d3xw_offs), 2048, d3xw_q * 8, wmul(pid, 4096));
    d3xw_q = d3xw_q + 1;
    if d3xw_q == D3XW_B {
        d3xw_np = wadd(d3xw_np, d3xw_read(d3xw_q));
        d3xw_nb = wadd(d3xw_nb, 1);
        d3xw_q = 0;
        if v2e_adoptions() != d3xw_ad0 {
            d3xw_stop = 1;
        }
    }
    return 0;
}

// Index position pos of V2Idx.Fs, which a slot of the merge's layers routes
// to: mode 1 marks it in the bitmap (the sweep reads it in index order),
// mode 2 queues its page now (layer order, a direct-mapped filter against
// repeats).
fn d3xw_pos(pos: u64) -> u64 {
    if d3xw_bm != 0 {
        let o = pos / 64 * 8;
        if pos < d3xw_npos && o <= D3XW_BMAX - 8 {
            pf_w64(d3xw_bm, D3XW_BMAX, o, pf_r64(d3xw_bm, D3XW_BMAX, o) | (1 << (pos % 64)));
        }
        return 0;
    }
    let pid = v2x_pid(v2x_at(V2Idx.Fs, pos));
    let h = pid & (D3XW_SEEN - 1);
    if pid >= 2 && d3xw_seen[h] != wadd(pid, 1) {
        d3xw_seen[h] = wadd(pid, 1);
        d3xw_queue(pid);
    }
    return 0;
}

// Every slot of the layers the merge takes (the bottom v2m_kfork), routed
// to its FS index position once per run of equal positions.
fn d3xw_scan() -> u64 {
    let nl = v2m_kfork;
    if nl > v2l_fcount() {
        nl = v2l_fcount();
    }
    let lastk = 0;
    let have = 0;
    let first = V2X_NONE;
    let lastpos = V2X_NONE;
    let l = 0;
    while l < nl && d3xw_stop == 0 && l < V2L_LCAP fuel V2L_LCAP {
        let ns = v2l_ns(l);
        let s = 0;
        while s < ns && d3xw_stop == 0 && s < V2_SSCAP fuel V2_SSCAP {
            let r = v2l_se(l, s);
            let k1 = v2_k8(mpt_sl(r, V2_SSE, 0, 8));
            if have == 0 || k1 != lastk {
                first = v2_first(V2Idx.Fs, k1);
                lastk = k1;
                have = 1;
                lastpos = V2X_NONE;
            }
            if first != V2X_NONE {
                let pos = v2_route(V2Idx.Fs, k1, v2_k8(mpt_sl(r, V2_SSE, 32, 8)), first);
                if pos != lastpos {
                    lastpos = pos;
                    d3xw_pos(pos);
                }
            }
            s = s + 1;
        }
        l = l + 1;
    }
    return 0;
}

// The merge's read syscalls so far (/proc/<pid>/io's syscr), or V2X_NONE
// when that cannot be read (the merge ended, or no procfs).
fn d3xw_syscr() -> u64 {
    if d3xw_mpid == 0 {
        return V2X_NONE;
    }
    let i = 0;
    while i < 6 fuel 6 {
        d3_cgp[i] = d3xw_pio[i];
        i = i + 1;
    }
    // the pid's decimal digits, most significant first
    let d = 1;
    let it = 0;
    while d <= d3xw_mpid / 10 && it < 20 fuel 20 {
        d = d * 10;
        it = it + 1;
    }
    let v = d3xw_mpid;
    let j = 6;
    it = 0;
    while d > 0 && j < 40 && it < 21 fuel 21 {
        d3_cgp[j] = '0' + v / d % 10;
        j = j + 1;
        d = d / 10;
        it = it + 1;
    }
    d3_cgp[j] = '/';
    d3_cgp[j + 1] = 'i';
    d3_cgp[j + 2] = 'o';
    d3_cgp[j + 3] = 0;
    let n = d3_slurp(mpt_sl(bufaddr(d3xw_io), 4096, 0, 4095), 4095);
    if n > 4095 {
        return V2X_NONE;
    }
    let k = 0;
    while k + 7 < n && k < 4088 fuel 4096 {
        let ok = 1;
        let q = 0;
        while q < 7 && ok == 1 fuel 7 {
            if d3xw_io[k + q] != d3xw_kio[q] {
                ok = 0;
            }
            q = q + 1;
        }
        if ok == 1 {
            let x = 0;
            let e = k + 7;
            while e < n && e < 4095 fuel 4096 {
                let c = d3xw_io[e];
                if c < '0' || c > '9' {
                    break;
                }
                x = wadd(wmul(x, 10), wsub(c, '0'));
                e = e + 1;
            }
            return x;
        }
        k = k + 1;
    }
    return V2X_NONE;
}

// Word w of the bitmap (0 past it, or with none).
fn d3xw_word(w: u64) -> u64 {
    if d3xw_bm == 0 || w > D3XW_BMAX / 8 - 1 {
        return 0;
    }
    return pf_r64(d3xw_bm, D3XW_BMAX, w * 8);
}

// Mode 1's sweep: the marked positions in index order, the order the
// merge rewrites them (owners and keys ascending), each page queued at
// most D3XW_WIN pages ahead of the merge's reads so far (its syscr since
// the sweep began: one pread per page it reads, the page cache's or the
// device's) and skipped once the merge passed it. Where the page cache
// cannot hold a whole merge's pages, reading them all at once (mode 2)
// loses the first to the last before the merge gets to them.
fn d3xw_sweep() -> u64 {
    let s0 = d3xw_syscr();
    let pace = 1;
    if s0 == V2X_NONE {
        pace = 0;
    }
    let done = 0;                  // the merge's reads since s0
    let r = 0;                     // positions taken so far
    let nw = d3xw_bmb / 8;
    if nw > D3XW_BMAX / 8 {
        nw = D3XW_BMAX / 8;
    }
    let w = 0;
    while w < nw && d3xw_stop == 0 fuel 16777216 {
        let word = d3xw_word(w);
        let b = 0;
        while word != 0 && b < 64 && d3xw_stop == 0 fuel 64 {
            if (word >> b) & 1 == 1 {
                if pace == 1 && r % D3XW_B == 0 {
                    let c = d3xw_syscr();
                    if c == V2X_NONE {
                        d3xw_stop = 1;
                    } else {
                        done = wsub(c, s0);
                    }
                    let it = 0;
                    while d3xw_stop == 0 && r > wadd(done, D3XW_WIN) && it < 1000000 fuel 1000000 {
                        v2wd_nap(500);
                        d3xw_nwait = wadd(d3xw_nwait, 1);
                        c = d3xw_syscr();
                        if c == V2X_NONE || v2e_adoptions() != d3xw_ad0 {
                            d3xw_stop = 1;
                        } else {
                            done = wsub(c, s0);
                        }
                        it = it + 1;
                    }
                }
                if d3xw_stop == 0 {
                    if pace == 1 && wadd(r, D3XW_B) < done {
                        d3xw_nskip = wadd(d3xw_nskip, 1);
                    } else {
                        d3xw_queue(v2x_pid(v2x_at(V2Idx.Fs, wadd(wmul(w, 64), b))));
                    }
                }
                r = wadd(r, 1);
            }
            b = b + 1;
        }
        w = w + 1;
    }
    return 0;
}

// The warmer (a forked child of the stager; it dies with it).
fn d3xw_run(ppid: u64) -> u64 {
    v2wd_pdeath(ppid);
    let t0 = r3s_now();
    d3xw_ad0 = v2e_adoptions();
    d3xw_np = 0;
    d3xw_nb = 0;
    d3xw_q = 0;
    d3xw_stop = 0;
    d3xw_nskip = 0;
    d3xw_nwait = 0;
    d3xw_bm = 0;
    v2d_batch_open();
    if d3xw_on == 1 {
        d3xw_npos = wmul(v2x_nchunks(V2Idx.Fs), 256);
        d3xw_bmb = wadd(d3xw_npos, 63) / 64 * 8;
        if d3xw_bmb > 0 && d3xw_bmb <= D3XW_BMAX {
            // untouched pages cost nothing: the sweep reads them as zeros
            d3xw_bm = mpt_block(D3XW_BMAX, 1);
        }
    }
    d3xw_scan();
    if d3xw_bm != 0 {
        d3xw_sweep();
    }
    if d3xw_q > 0 && d3xw_stop == 0 {
        d3xw_np = wadd(d3xw_np, d3xw_read(d3xw_q));
        d3xw_nb = wadd(d3xw_nb, 1);
    }
    d3_say(bufaddr(d3xw_m), 40);
    put_num(d3xw_np);
    d3_say(bufaddr(d3xw_m1), 16);
    put_num(d3xw_nb);
    d3_say(bufaddr(d3xw_m2), 8);
    put_num(wsub(r3s_now(), t0) / 1000000);
    d3_say(bufaddr(d3xw_m3), 8);
    put_num(d3xw_nskip);
    d3_say(bufaddr(d3xw_m4), 8);
    put_num(d3xw_nwait);
    put(10);
    flush();
    return 0;
}

// The stager's loop (it never returns: it dies with the node).
fn d3x_child(ppid: u64) -> ! {
    v2wd_pdeath(ppid);
    d3x_on = 2;
    v2l_set_owner(r3s_getpid());
    // the pids in r3_pid are the validator's workers, not this process's
    // children: once they exit their pids can be a child of the stager's
    // own (a merge), whose status r3_reap_forked would take
    let w = 0;
    while w < 16 fuel 16 {
        r3_pid[w] = 0;
        w = w + 1;
    }
    d3x_nfork = v2m_stat(0);
    d3x_nadopt = v2m_stat(1);
    d3x_mpid = 0;
    let q = d3x_cr(D3X_TAKEN);
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        d3x_mwatch();
        r3_reap_forked();
        d3xw_reap();
        d3x_cw(D3X_WDN, r3_reaped(0));
        d3x_cw(D3X_WDPID, r3_reaped(1));
        d3x_cw(D3X_WDST, r3_reaped(2));
        if d3x_slow > 0 && q < d3x_cr(D3X_PUT) {
            r3s_wait(d3x_cwp(D3X_ERR), d3x_cr(D3X_ERR), wmul(d3x_slow, 1000000));
        }
        if d3x_cr(D3X_R3REQ) > d3x_cr(D3X_R3ACK) {
            d3x_r3_fork(q);
        }
        let p = d3x_cr(D3X_PUT);
        if q < p {
            d3x_apply(q);
            q = wadd(q, 1);
            d3x_cw(D3X_TAKEN, q);
            r3s_wake(d3x_cwp(D3X_TAKEN));
        } else {
            r3s_wait(d3x_cwp(D3X_PUT), p, 100000000);
        }
        it = it + 1;
    }
    r3s_exit(0);
    return 0;
}

// --- the store's open ---------------------------------------------------------------------

// At the end of sb_store_load (r3 started, every reader slot the node
// needs reserved, nothing in flight): the stager forked when TL_D3_STX=1
// and r3 roots with forked workers. The validator then reads v2 as a
// forked reader.
@after(d3c_open) fn d3x_open() -> u64 {
    d3x_on = 0;
    if d3_env_num(bufaddr(d3x_key), 10, 0, 0) != 1 || d3s_up != 1 || d3s_inl != 0 || d3_store != 1 {
        return 0;
    }
    d3x_slow = d3_env_num(bufaddr(d3x_k_slow), 12, 0, 0);
    d3x_ro_on = d3_env_num(bufaddr(d3x_k_ro), 10, 1, 0);
    d3x_log = d3_env_num(bufaddr(d3x_k_log), 11, 0, 0);
    d3x_stream = d3x_env_has(bufaddr(d3x_k_settle), 15);
    if d3x_slow > 1000 {
        d3x_slow = 1000;
    }
    if d3x_c == 0 {
        d3x_c = r3s_shm(D3X_CRB);
    }
    if d3x_ar == 0 {
        d3x_ar = r3s_shm(D3X_AB);
    }
    let slot = v2e_reserve();
    if slot == 0 {
        return 0;
    }
    d3x_slot = slot;
    v2_root(bufaddr(d3x_hroot));
    d3x_hblk = v2_block();
    pf_zero(d3x_cbase(), D3X_CRB);
    d3x_cw(D3X_CUTLO, 18446744073709551615);
    let ep = v3t_epoch;
    d3x_cw(D3X_STARTED, ep);
    d3x_cw(D3X_DONE, ep);
    d3x_cw(D3X_DBLK, d3x_hblk);
    v2_root(d3x_croot());
    d3x_loads0 = v2g_stat(11);
    d3x_cw(D3X_LOADS, d3x_loads0);
    d3x_head = 0;
    // the write end with it (the control page is zeroed): d3x_rsv checks
    // the room and publishes again from the first op on
    d3x_lim = 0;
    d3x_ca = 0;
    d3x_alloc = 0;
    d3x_put = 0;
    d3x_norec = 0;
    d3x_pz = 0;
    d3x_pa = 0;
    d3x_rb = D3X_AB;
    d3x_res = 0;
    // the default scales with the record budget (d3_mib / 16, 512 at
    // most budgets up to 8 GiB, 640 at 10 GiB, at most the mapping): one
    // block's entries and the kept chain must fit, else d3x_room exits 95
    let rdef = d3_mib / 16;
    if rdef < 512 {
        rdef = 512;
    }
    if rdef > D3X_AB / 1048576 {
        rdef = D3X_AB / 1048576;
    }
    let rmib = d3_env_num(bufaddr(d3x_kring), 12, rdef, 0);
    if rmib != 0 {
        if rmib < 64 {
            rmib = 64;
        }
        if rmib > D3X_AB / 1048576 {
            rmib = D3X_AB / 1048576;
        }
        d3x_rb = wmul(rmib, 1048576);
        d3x_res = 1;
    }
    // the ring's first window present before anything forks (d3x_reclaim
    // keeps it ahead of the head from then on), or all of it when resident
    if d3x_ar != 0 {
        if d3x_res == 1 {
            v3t_populate(d3x_ar, D3X_AB, 0, d3x_rb);
            d3x_pa = d3x_rb;
        } else {
            v3t_populate(d3x_ar, D3X_AB, 0, D3X_POPW);
            d3x_pa = D3X_POPW;
        }
    }
    d3x_punch = d3_env_num(bufaddr(d3x_kpunch), 13, 67108864, 0);
    d3t_x_env();
    d3xw_on = d3_env_num(bufaddr(d3x_kwarm), 12, 1, 0);
    // the shared index's banks, before the fork (store/v2.tl v2sx_map)
    if d3_env_num(bufaddr(d3x_ksx), 10, 1, 0) == 1 {
        v2sx_map();
        // the test builds' canary (tests/d3_canary.tl d3t_v2sx_can)
        v2sx_canary = d3t_v2sx_can();
    }
    flush();
    let me = d3_getpid();
    let pid = r3s_fork();
    if pid == 0 {
        d3x_child(me);
    }
    if pid >= 9223372036854775808 {
        v2e_release(slot);
        d3x_slot = 0;
        return 0;
    }
    d3x_pid = pid;
    d3x_cw(D3X_SPID, pid);
    // the store's shared regions are the stager's to write from here on
    v2l_set_owner(pid);
    d3x_on = 1;
    sd2r_start(slot);
    d3x_v = ep;
    d3x_vadopt = v2e_adoptions();
    v3t_evict_lim(v3t_own(D3Site.Evlim), wadd(ep, 1));
    d3_say(bufaddr(d3x_m_on), 40);
    put_num(pid);
    put(10);
    return 0;
}

// The mempool process (node/state_disk3_rd.tl d3r_pin): epoch ev's block
// finalized by the stager before a view of the store is taken.
fn d3x_pin_wait(ev: u64) -> u64 {
    if d3x_on != 1 {
        return 0;
    }
    if d3x_cr(D3X_DONE) >= ev {
        return 0;
    }
    let t0 = r3s_now();
    let it = 0;
    while d3x_cr(D3X_DONE) < ev && it < 100000000 fuel 100000000 {
        v2wd_nap(20);
        it = it + 1;
    }
    if d3x_cr(D3X_DONE) < ev {
        exit(98);
    }
    let dt = wsub(r3s_now(), t0);
    d3x_pwn = wadd(d3x_pwn, 1);
    d3x_pwns = wadd(d3x_pwns, dt);
    if d3x_log == 1 && dt >= 10000000 {
        d3_say(bufaddr(d3x_m_xp), 16);
        put_num(ev);
        d3_say(bufaddr(d3x_m_ms), 8);
        put_num(dt / 1000000);
        d3_say(bufaddr(d3x_m_wt), 8);
        put_num(d3x_wall());
        put(10);
        flush();
    }
    return 0;
}

// The stager's epochs for a reader whose view lags the table
// (node/state_disk3_rd.tl TL_D3R_LAG): the last it finalized (a view taken
// after reading it holds every block up to it) and the one it is
// finalizing (a view taken before reading it holds none past it).
fn d3x_done() -> u64 {
    return d3x_cr(D3X_DONE);
}

fn d3x_started() -> u64 {
    return d3x_cr(D3X_STARTED);
}

// The mempool process: a read of the store at the view taken for epoch ev
// holds when the stager has not started a later block (its view is ev's).
fn d3x_miss_ok(ev: u64) -> u64 {
    if d3x_cr(D3X_STARTED) != ev {
        return 0;
    }
    return 1;
}

// Counters: 0 on, 1 built, 2 published from a keep, 3 from staging, 4 cut,
// 5 drains, 6 advances, 7 ring waits, 8 bytes, 9 stager ms finalizing, 10
// records the stager handed, 11 entries taken, 12 r3 restarts it forked, 13
// records their catch-ups streamed, 14 old workers left unreaped at a fork,
// 15 ring bytes given back, 16 ring bytes not taken yet (the head past the
// oldest entry still needed), 17 views moved at a block's begin, 18-21 view
// advances (sd2r_stat), 22 merges adopted before an entry and timed, 23
// their ms, 24 the longest, 25 merges adopted inside a finalization, 26
// merge children reaped, 27 their ms fork to exit, 28 the longest, 29 their
// MiB written, 30 their CPU ms, 31 restarts settled, 32 their ms, 33 the
// longest, 34 the longest gap between finalizations while entries waited,
// 35 xe's restarts deferred (d3s_n_xdefer).
fn d3x_stat(i: u64) -> u64 {
    if i == 0 {
        return d3x_on;
    }
    if d3x_c == 0 {
        return 0;
    }
    if i == 1 {
        return d3x_n_built;
    }
    if i == 2 {
        return d3x_n_kpub;
    }
    if i == 3 {
        return d3x_n_fpub;
    }
    if i == 4 {
        return d3x_n_cut;
    }
    if i == 5 {
        return d3x_n_drain;
    }
    if i == 6 {
        return d3x_n_adv;
    }
    if i == 7 {
        return d3x_n_waits;
    }
    if i == 8 {
        return d3x_n_bytes;
    }
    if i == 9 {
        return d3x_cr(D3X_NS) / 1000000;
    }
    if i == 10 {
        return d3x_cr(D3X_NREC);
    }
    if i == 12 {
        return d3s_n_xrest;
    }
    if i == 13 {
        return d3s_n_xcatch;
    }
    if i == 14 {
        return d3x_cr(D3X_R3UNR);
    }
    if i == 15 {
        return d3x_n_punched;
    }
    if i == 16 {
        return wsub(d3x_head, d3x_tail(d3x_head));
    }
    if i == 17 {
        return d3x_n_padv;
    }
    if i == 35 {
        return d3s_n_xdefer;
    }
    if i >= 18 && i <= 21 {
        // every view advance, their us, those a read made, their us
        return sd2r_stat(i - 18);
    }
    if i == 22 {
        return d3x_cr(D3X_ADN);
    }
    if i == 23 {
        return d3x_cr(D3X_ADNS) / 1000000;
    }
    if i == 24 {
        return d3x_cr(D3X_ADMAX) / 1000000;
    }
    if i == 25 {
        return d3x_cr(D3X_ADIN);
    }
    if i == 26 {
        return d3x_cr(D3X_MGN);
    }
    if i == 27 {
        return d3x_cr(D3X_MGNS) / 1000000;
    }
    if i == 28 {
        return d3x_cr(D3X_MGMAX) / 1000000;
    }
    if i == 29 {
        return d3x_cr(D3X_MGWB) / 1048576;
    }
    if i == 30 {
        return d3x_cr(D3X_MGCPU);
    }
    if i == 31 {
        return d3x_cr(D3X_STN);
    }
    if i == 32 {
        return d3x_cr(D3X_STNS) / 1000000;
    }
    if i == 33 {
        return d3x_cr(D3X_STMAX) / 1000000;
    }
    if i == 34 {
        return d3x_cr(D3X_GAPMAX) / 1000000;
    }
    return d3x_cr(D3X_TAKEN);
}

// "stx built= kpub= fpub= cut= drains= advances= waits= bytes= stms= rec=
// taken= xrest= xcat= unreaped= punched= padv= views= viewus= radv= radvus=
// adopts= adms= admax= adin= merges= mergems= mergemax= mergemb= mergecpu=
// settles= settlems= settlemax= gapmax= xdefer="
// (tests: tests/node/state_disk3/run.sh reads it; state_disk3_r3.tl
// d3s_report prints it after r3's line).
var d3x_words: [u8; 304] = "stx built=| kpub=| fpub=| cut=| drains=| advances=| waits=| bytes=| stms=| rec=| taken=| xrest=| xcat=| unreaped=| punched=| padv=| views=| viewus=| radv=| radvus=| adopts=| adms=| admax=| adin=| merges=| mergems=| mergemax=| mergemb=| mergecpu=| settles=| settlems=| settlemax=| gapmax=| xdefer=|";

fn d3x_report() -> u64 {
    if d3x_on != 1 {
        return 0;
    }
    let k = 0;
    let i = 0;
    while k < 34 fuel 34 {
        while i < 304 && d3x_words[i] != '|' fuel 304 {
            put(d3x_words[i]);
            i = i + 1;
        }
        if i < 304 {
            i = i + 1;
        }
        let si = k + 1;
        if k >= 15 {
            si = k + 2;
        }
        put_num(d3x_stat(si));
        k = k + 1;
    }
    put(10);
    d3x_sx_report();
    flush();
    return 0;
}

unitless d3x_cr.off "an offset in the stager control page, kept u64: callers pass D3X_* consts and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
unitless d3x_cw.off "an offset in the stager control page, kept u64: callers pass D3X_* consts and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
unitless d3x_cadd.off "an offset in the stager control page, kept u64: callers pass D3X_* consts, as d3x_cr's";
unitless d3x_cmax.off "an offset in the stager control page, kept u64: callers pass D3X_* consts, as d3x_cr's";
unitless d3x_adtimed "a 0/1 flag (the adoption d3x_mnote sees was timed), not a time";
unitless d3x_cwp.off "an offset in the stager control page, kept u64: callers pass D3X_* consts and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
// The shared index's line (store/v2.tl v2sx_stat; dfr and dto the view
// advances deferred and given up waiting), when it is on.
fn d3x_sx_report() -> u64 {
    if v2sx_on() == 0 {
        return 0;
    }
    let k = 0;
    let i = 0;
    while k < 8 fuel 8 {
        while i < 64 && d3x_sxw[i] != '|' fuel 64 {
            put(d3x_sxw[i]);
            i = i + 1;
        }
        if i < 64 {
            i = i + 1;
        }
        let v = d3x_n_sxto;
        if k < 3 {
            v = v2sx_stat(k);
        } else if k < 6 {
            v = v2sx_stat(k + 1);
        } else if k == 6 {
            v = d3x_n_sxdfr;
        }
        put_num(v);
        k = k + 1;
    }
    put(10);
    return 0;
}
