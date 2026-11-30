// v3_rt.tl: the resident record table of STATE_FILES=disk3 (docs/engine/disk3.md),
// prefix v3t_. Individual account and slot records in shared memory, found
// by their raw keys (addr20; addr20 + slot32) through a keyed hash, so a
// hot read never computes keccak. Each entry holds:
//   - its COMMITTED value: what the store (datadir v2) holds after the last
//     finalized block, or an ABSENT mark (a negative cache: an account or
//     slot the store lacks is never read from it twice);
//   - its hashed key(s), keccak(addr) / keccak(slot), once computed (for
//     staging and for W2's root stream);
//   - the head of a chain of VERSIONS, one per pending block that wrote it,
//     newest first.
// Pending blocks are overlay slots (0 .. V3T_OV): the open block is one,
// every sealed block another, each with its parent slot (V3T_NONE: the
// committed head). A read at the current position takes the newest version
// whose slot is on the current path (v3t_on), else the committed value: one
// probe and one load when the entry has no versions, the common case once
// blocks are final. The open block journals every write (v3t_checkpoint,
// v3t_revert); a seal keeps its versions as they are, a drop unlinks them,
// a commit collapses them into the committed values (v3t_commit1).
//
// Destroys: an account version carries a wipe mark (the write position of
// its block's last destroy). A slot reads its newest visible version only
// when that version was written after the account's newest visible wipe,
// else zero; with no visible wipe, its version or its committed value.
// Write positions (v3t_wp) only grow, and a block opens after its parent
// sealed, so a position orders writes along any path. A committed wipe
// zeroes the committed value of every slot entry of the account (a scan of
// the slot slab, only when the account has slot entries: destroys of
// accounts with stored storage are rare and, without slot preimages, stop
// the node anyway).
//
// Memory: every region is MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE,
// mapped by v3t_init before anything forks, so a forked reader (a
// prefetcher, the admission process) can probe what the owner fills. Only
// the process that mapped them writes them (one writer per word). The
// slabs and the journal are bump-allocated with free lists, so they are
// touched as used; the indexes are sized from the budget (TL_V3_RT_MIB,
// v3t_init's mib). Eviction (v3t_evict, CLOCK) drops clean entries only
// (no version, and an account no slot entry names), between blocks.
//
// Forked readers (docs/engine/disk3.md 3.1): a process forked after
// v3t_init (the split mempool process) reads COMMITTED values only, never
// a version, through v3t_rd_a / v3t_rd_s, and never writes. Each entry's
// word 0 is its seqlock as well as its flags: bits 0-2 the flags, bit 3
// busy (set while the owner changes the committed value or reuses the
// entry), bit 4 the xe mark (v3t_xo_*), bits 5-27 a count of those
// changes, bits 28-63 the entry's
// STAMP, the epoch (commits so far, v3t_epoch) at which its committed
// value last changed; a fill stamps the store's epoch (its value is the
// store's). A shared header page publishes the table's epoch after each
// commit and the STORE's epoch, raised before the store finalizes the
// next block (v3t_store_ahead, before v2_finalize): the store runs ahead
// of the table only between the two. A reader pins a view, an epoch E
// (v3t_rd_epoch), and takes a resident entry's value only when its word
// was even and unchanged around the copy, the key matched inside it, and
// its stamp is at most E: it was the committed value at E. A stamp above E
// means the view is too old (re-pin). A key not found (0) is read from a
// store view taken after the pin (finalized layers only), which then
// holds the committed state at E exactly when the store's epoch is still E
// after the read (v3t_rd_miss_ok): no block past E was finalized before
// the view was taken. A miss never trusts the table's index (a fill's move
// may hide a resident key from a probe, v3t_ix_move, and a committed
// destroy changes slots that were never resident), only the store.
//
// Checked: every region is a span global of constant size, read through
// accessors that halt outside it (exit V3T_HALT).

@deterministic;

const V3T_AE = 224;              // account entry
const V3T_SE = 160;              // slot entry
const V3T_AV = 160;              // account version
const V3T_SV = 80;               // slot version
const V3T_JE = 144;              // journal record
const V3T_AMAX = 16777216;       // account entries (virtual)
const V3T_SMAX = 134217728;      // slot entries
const V3T_SMAX2 = 268435456;
const V3T_AMAX2 = 33554432;
const V3T_AVMAX = 16777216;      // live account versions
const V3T_SVMAX = 67108864;      // live slot versions
const V3T_JMAX = 8388608;        // journal records of the open block
const V3T_AIXMAX = 33554432;     // account index cells (2 * V3T_AMAX)
const V3T_SIXMAX = 268435456;    // slot index cells (2 * V3T_SMAX)
const V3T_ASLAB = 3758096384;    // V3T_AMAX * V3T_AE
const V3T_SSLAB = 21474836480;   // V3T_SMAX * V3T_SE
const V3T_AVSLAB = 2684354560;   // V3T_AVMAX * V3T_AV
const V3T_SVSLAB = 5368709120;   // V3T_SVMAX * V3T_SV
const V3T_JSLAB = 1207959552;    // V3T_JMAX * V3T_JE
const V3T_AIXB = 268435456;      // V3T_AIXMAX * 8
const V3T_SIXB = 2147483648;     // V3T_SIXMAX * 8
const V3T_OV = 1040;             // overlay slots: 1024 sealed, the open one, spare
const V3T_BL = 7;                // index cells per bucket: lanes 1-7 of a 64-byte line, lane 0 its header (v3t_ix_*)
const V3T_STC = 4096;            // overflow cells of each index (v3t_stc, below)
const V3T_STB = 32768;           // V3T_STC * 8
const V3T_STP = 64;              // overflow cells a probe walks at most
const V3T_STN = 2048;            // overflow entries at most (half its cells)
const V3T_STBIT = 9223372036854775808; // a fill's cell number in the overflow (bit 63)
const V3T_NONE = 18446744073709551615;
const V3T_HALT = 95;
const V3T_IDX = 2147483647;      // an index cell's entry index (low 31 bits; bit 31 V3T_CALT, the high 32 its tag)
const V3T_CALT = 2147483648;     // an index cell in its key's other bucket, not its home
const V3T_KQ = 114;              // buckets a fill's move search keeps (2 homes, 14 at one move, 98 at two)
const V3T_FLM = 23;              // word 0: the flags (bits 0-2) and the xe mark (bit 4)
const V3T_BUSY = 8;              // the owner is changing the committed value
const V3T_XO = 16;               // xe-owned: the committed value is stale until xe hands it back (v3t_xo_*)
const V3T_CNT1 = 32;             // one change (bits 5-27)
const V3T_CNTM = 268435424;      // the change count's bits
const V3T_SQM = 18446744073709551608; // the seqlock's bits (busy, count, stamp)
const V3T_STS = 28;              // the stamp's shift
const V3T_STMAX = 68719476735;   // stamps (36 bits)
const V3T_HDB = 4096;            // the shared header: 0 the table's epoch | 8 the store's | 16 the index's move sequence (odd while a fill moves index cells, v3t_ix_move, or an overflow delete shifts cells, v3t_st_del) | 24 the last epoch that committed a wipe | 32 eviction's stamp limit (v3t_evict_lim) | 40 the index hash's seed (v3t_init) | 48 account overflow entries | 56 slot overflow entries | 64 eviction's pass count (odd during a pass, v3t_hpass: the found-slot handles' stamp)

// An overlay slot (a pending block): never a block number or an entry.
unit V3Ov;
// The table's commit epoch (commits so far, v3t_epoch): an entry's stamp,
// the view a reader pins (v3t_rd_epoch).
unit V3Epoch;

// The table's one writer (docs/engine/disk3.md "Fork safety"): the process
// that mapped it (v3t_init). Its handle is word 0 of a private page v3t_wof
// maps with MADV_WIPEONFORK in v3t_init, 1 there. fork(2), and clone(2)
// without CLONE_VM, give every child the page zero-filled, so a forked copy
// of the owner (a build child, a recovery or parallel worker, the mempool
// process, a front worker, the stager, a fork site written later) holds no
// handle with nothing run at its fork site. Every function here that writes
// a shared word takes a V3Own: the inserts (v3t_afill, v3t_sfill,
// v3t_sfill_h; v3t_anew, v3t_snew, v3t_sfill1 under them), the open block's
// writes (v3t_aput, v3t_sput, v3t_akill), its undo and drops (v3t_revert,
// v3t_abort, v3t_drop), the commit (v3t_commit1), eviction (v3t_evict,
// its limit v3t_evict_lim), staging's dedup stamp (v3t_stamp),
// v3t_aset_srne, the store's published epoch (v3t_store_ahead) and every
// helper under them that writes the slabs, the journal or the index. Only
// v3t_own(site) makes one, after it reads the handle (one load, no system
// call); a token goes stale at a fork in the function that holds it (tl0c
// 118), so none is handed to a child, and a child that reaches a write, on
// a read miss or anywhere else, halts in v3t_own (exit 92, naming the
// caller's site) before it writes an index cell, a slab entry, a journal
// record or a seqlock word. What takes none writes only this process's own
// words (v3t_position, v3t_begin, v3t_seal, v3t_veil: the path marks and
// overlay slots are private), or is a hit's referenced bit (v3t_aget,
// v3t_sget: the reader dispatch, node/state_disk3.tl d3_rd, keeps a forked
// process off them), or is called from the stager (node/state_disk3_stx.tl:
// staging's dedup stamp v3t_stamp, eviction's published limit
// v3t_evict_lim), left to that file's owner. Word 8 is the forked-reader handle: 1 in the
// one process that reads through the v2 reader slot reserved for it
// (v3t_rdhold_set, node/state_disk3.tl d3_rd), zero in its own children.
unit V3Own = v3t_own until fork;

var v3t_ready: u64;
// Touched bytes (tl0c/mem.tl @mem_fill, tlc mem0's "mem fill" lines): the
// slabs' entries 1..v3t_ahw / v3t_shw and v3t_ahead's window past them
// (V3T_APOP / V3T_SPOP); the indexes' cells below v3t_acap / v3t_scap.
@mem_fill(v3t_ahw, V3T_AE, 16777216, "entries are handed out only by v3t_anew (v3t_ahw's increment, or v3t_afree's list of entries it handed out), every index read back from the index, a list or the overlay is one it handed out, and v3t_ahead populates V3T_APOP past v3t_ahw") var v3t_aslab: u64;
@mem_fill(v3t_shw, V3T_SE, 67108864, "entries are handed out only by v3t_snew (v3t_shw's increment, or v3t_sfree's list of entries it handed out), every index read back from the index, a list or the overlay is one it handed out, and v3t_ahead populates V3T_SPOP past v3t_shw") var v3t_sslab: u64;
var v3t_avslab: u64;
var v3t_svslab: u64;
var v3t_jslab: u64;
@keyed(v3t_k0) @mem_fill(v3t_acap, 8, 0, "every cell is read and written at its hash masked by v3t_acap - 1 (v3t_aixc, the probe and the eviction's shift), and v3t_pop_init populates v3t_acap cells") var v3t_aix: u64;
@keyed(v3t_k0) @mem_fill(v3t_scap, 8, 0, "every cell is read and written at its hash masked by v3t_scap - 1 (v3t_sixc, the probe and the eviction's shift), and v3t_pop_init populates v3t_scap cells") var v3t_six: u64;
// The overflow: a fill whose first empty index cell is past the probe
// limit takes a cell here instead (a second linear-probe table per index,
// V3T_STC cells, homes from v3t_sth of the key's hash, probes of at most
// V3T_STP cells; MAP_SHARED as the index). Every probe that misses in the
// index looks here too while it holds entries (v3t_ast_n / v3t_sst_n, and
// header words 48 / 56 for forked readers); eviction empties its cells as
// the index's. Counted: v3t_stat 8-11. Past V3T_STN entries, or with no
// empty cell within V3T_STP, a fill is refused as a full table.
@keyed(v3t_k0) var v3t_ast: u64;
@keyed(v3t_k0) var v3t_sst: u64;
var v3t_ast_n: u64;
var v3t_sst_n: u64;
var v3t_n_ovf_a: u64;                    // account fills that took an overflow cell
var v3t_n_ovf_s: u64;
// The table's capacities, derived from v3t_init's budget (TL_V3_RT_MIB):
// memory inputs (tl0c/mem.tl), so the resident bound names them.
@range(33554432) @mem_input("v3t_acap") var v3t_acap: u64;     // account index cells (a power of two)
@range(268435456) @mem_input("v3t_scap") var v3t_scap: u64;    // slot index cells
@range(16777216) @mem_input("v3t_amaxn") var v3t_amaxn: u64;    // account entries at most (3/4 of the cells)
@range(134217728) @mem_input("v3t_smaxn") var v3t_smaxn: u64;
// The lanes a fill may use in each bucket (V3T_BL; tests set less, so
// fills meet full buckets, move cells and are refused). Probes read every
// lane whatever it is.
var v3t_alim: u64;
var v3t_slim: u64;
// v3t_ix_move's search (breadth first from the new key's buckets): each
// node's bucket, its parent node (V3T_NONE: one of the key's buckets) and
// the parent's cell that moves into it.
var v3t_kq_b: [u64; 114];
var v3t_kq_p: [u64; 114];
var v3t_kq_l: [u64; 114];
var v3t_mvo: u64;                        // 1: a fill moved cells, the move sequence odd until v3t_ix_put
var v3t_n_mvc: u64;                      // fills that moved cells
var v3t_n_mvs: u64;                      // cells moved
var v3t_n_b2: u64;                       // keys placed in their other bucket
var v3t_abud: u64;                       // entries kept after an eviction
var v3t_sbud: u64;
@range(16777216) var v3t_ahw: u64;       // account entries ever handed out
@range(134217728) var v3t_shw: u64;
@range(16777216) var v3t_avhw: u64;
@range(67108864) var v3t_svhw: u64;
var v3t_afree: u64;                      // free lists (entry index, 0 none)
var v3t_sfree: u64;
var v3t_avfree: u64;
var v3t_svfree: u64;
@range(16777216) var v3t_an: u64;        // live account entries
@range(134217728) var v3t_sn: u64;
var v3t_avn: u64;                        // live versions
var v3t_svn: u64;
@capacity(8388608, fatal) var v3t_jn: u64;
var v3t_wp: u64;                         // write position (only grows)
var v3t_nwipe: u64;                      // live versions with a wipe mark
var v3t_ahand: u64;                      // CLOCK hands
var v3t_shand: u64;
var v3t_n_ssteps: u64;                   // the slot hand's steps so far (v3t_stat 19)
var v3t_stampc: u64;                     // v3t_stamp_new's epochs
var v3t_cur: [u8; 112];                  // v3t_aown_fill's visible state
// the overlay slots
var v3t_ov_st: [u64; 1040];              // 0 free, 1 open, 2 sealed
var v3t_ov_par: [u64; 1040];
var v3t_ov_ah: [u64; 1040];              // its account versions (list, newest first)
var v3t_ov_sh: [u64; 1040];
var v3t_ov_na: [u64; 1040];
var v3t_ov_ns: [u64; 1040];
var v3t_ov_nw: [u64; 1040];              // its versions with a wipe mark
var v3t_on: [u64; 1040];                 // 1: on the current path
var v3t_mark: [u64; 1040];               // v3t_drop's and v3t_commit1's marks
var v3t_open: u64;                       // the open slot, V3T_NONE when none
var v3t_tip: u64;                        // the sealed slot the state stands on (V3T_NONE: the head)
// counters
var v3t_n_evict_a: u64;
var v3t_n_evict_s: u64;
var v3t_ev_pin_s: u64;                   // slot and account entries the latest eviction pass walked past
var v3t_ev_pin_a: u64;                   // as pinned (a version, the xe mark, a stamp at eviction's limit, or slot entries naming the account), each once
var v3t_ev_sig: u64;                     // what could unpin an entry, as it stood after the latest pass that ended over budget (0: none)
var v3t_n_ev_skip: u64;                  // passes skipped: nothing changed since a pass that ended over budget
var v3t_n_xorel: u64;                    // xe marks cleared (v3t_xo_end)
var v3t_n_wscan: u64;
var v3t_n_xo: u64;                       // entries xe-owned now (v3t_xo_*)
var v3t_rd_xo: u64;                      // a forked reader: 1 when a probe since v3t_rd_xo_clear met an xe-owned entry
var v3t_canary: u64;                     // tests only: 11 eviction drops an xe-owned entry, 12 a reader trusts one, 13 a lagging reader answers one from a lagging view; 1 a read ignores the wipe, 2 a revert keeps created versions, 3 eviction drops a dirty entry, 4 a reader ignores the seqlock, 5 a reader trusts every miss, 6 a batched probe loses a group's first key, 7 a lagging reader ignores eviction's limit, 8 the move sequence, 9 a lagging slot read ignores the last wipe, 10 a fill trusts a stale miss (another key's, or index cells changed since), 14 a lagging reader probes while the move sequence is odd, 15 a fill's move keeps its cell's bucket flag and spill count
// The last miss (v3t_sfind / v3t_afind, in the probing process's private
// memory): the key a probe did not find, its hash, its home's header and
// cell of its tag (v3t_mcell: the fill takes the home's first free lane
// when the home holds no cell of the tag) and the index's generation (v3t_ixg: one
// more at every index cell written), so the fill that follows (v3t_sfill,
// v3t_sfill_h, v3t_afill) neither probes again nor reads the buckets again
// when the key and generation are still the same: no cell changed since,
// so the key is still absent and that cell still free.
// (A direct-mapped memo of recent cells probed before the index was
// measured and dropped: once a block's other work passed between a key's
// read and its write-back, the memo's lines were as cold as the index's,
// store/drivers/v3_rt_bench.tl's wb.)
var v3t_ixg: u64;                        // index cells written (fills, deletes)
var v3t_sm_ok: u64;                      // 1: the last slot miss below holds
var v3t_sm_h: u64;
var v3t_sm_hd: u64;                      // the home's header
var v3t_sm_tc: u64;                      // the home's cell of the key's tag (0: none)
var v3t_sm_g: u64;
var v3t_sm_k: [u8; 52];                  // its key: addr20 | slot32
var v3t_am_ok: u64;
var v3t_am_h: u64;
var v3t_am_hd: u64;
var v3t_am_tc: u64;
var v3t_am_g: u64;
var v3t_am_k: [u8; 20];
// forked readers
var v3t_hdr: u64;                        // V3T_HDB, shared
var v3t_evlim: u64;                      // eviction's stamp limit (v3t_evict_lim; 0 none; published at 32)
var v3t_evseq: u64;                      // the index's move sequence (published at 16; odd while cells move)
var v3t_hpseq: u64;                      // eviction passes * 2 (published at 64; odd during one): the handles' stamp
var v3t_wep: u64;                        // the last epoch whose commit carried a wipe (published at 24)
var v3t_epoch: V3Epoch;                      // commits so far (published at 0)
var v3t_sepoch: u64;                     // the store's epoch (published at 8): v3t_epoch, or one more while a block finalizes
var v3t_nst: u64;                        // the stamp a commit gives what it changes
var v3t_slow: u64;                       // tests only: spins inside each change, so readers meet it
var v3t_slowx: u64;
var v3t_gate: u64;                       // tests only (0 in the node): a 4096-byte page shared before fork, v3t_park's handshake
var v3t_garm: u64;                       // tests only: the park points this process parks at (v3t_pt): 1 its next v3t_spin, 2 a reader's entry copy, 4 a lagging reader's wait for an even move sequence, 8 a fill's move chain (the sequence just odd, and after the key's write)
var v3t_grole: u64;                      // tests only: v3t_park's side, 0 the owner, 1 a forked reader
var v3t_ts: [u8; 16];                    // v3t_rd_nap's timespec
var v3t_seed: u64;                       // the index hash's seed (store/seed.tl st_seed64, at v3t_init; header word 40)
var v3t_k0: u64;                         // the index hash's keys (odd multipliers, v3t_keys)
var v3t_k1: u64;
var v3t_k2: u64;
var v3t_k3: u64;
var v3t_k4: u64;
var v3t_k5: u64;
var v3t_k6: u64;
var v3t_wof0: u64;                       // the owner's handle page (v3t_wof, in v3t_init)
var v3t_m_own: [u8; 64] = "\nv3_rt: a write outside the table's owner (forked), site ";
const V3T_E_OWN = 92;                    // v3t_own's exit

@halts("halt primitive: stops the process") fn v3t_halt(code: u64) -> ! {
    exit(code);
    return 0;
}

// The v3 runtime's system calls, each the syscall(s) with argument and
// result handling only: the wipe-on-fork handle page and the shared
// mappings forked readers use (spawn), and a 20 us nanosleep (clock).
world v3_rt_os { spawn: v3t_wof, v3t_shm; clock: v3t_rd_nap; }

@trusted("raw syscalls: mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS), then madvise(p, 4096, MADV_WIPEONFORK); halts when either fails, so the result maps 4096 private bytes that every later fork's child sees as zero") @span(return, 4096) fn v3t_wof() -> u64 {
    let p = syscall6(9, 0, 4096, 3, 34, 18446744073709551615, 0);
    if p <= 18446744073709547520 && syscall6(28, p, 4096, 18, 0, 0, 0) == 0 {
        return p;
    }
    exit(V3T_HALT);
    return 0;
}

@span(return, 4096) fn v3t_wp() -> u64 {
    if v3t_wof0 == 0 {
        exit(V3T_HALT);
    }
    return v3t_wof0;
}

// 1 in the table's owner, and in a process that maps no table (nothing
// shared to protect: it was forked before v3t_init, or never ran it); 0 in
// every process forked after v3t_init.
@total fn v3t_isown() -> u64 {
    if v3t_wof0 == 0 {
        return 1;
    }
    if pf_r64(v3t_wp(), 4096, 0) != 1 {
        return 0;
    }
    return 1;
}

// The owner's token, for a write by the caller at site (a number its
// file lists; 0 the drivers); outside the owner: a message and exit 92.
@halts("unreviewed") fn v3t_own(site: u64) -> V3Own {
    if v3t_wof0 == 0 || pf_r64(v3t_wp(), 4096, 0) != 1 {
        flush();
        let i = 0;
        while i < 64 fuel 64 {
            let c = v3t_m_own[i];
            if c == 0 {
                break;
            }
            put(c);
            i = i + 1;
        }
        put_num(site);
        put(10);
        flush();
        exit(V3T_E_OWN);
        return 0;
    }
    return 1;
}

// 1 in the process that holds the v2 reader slot reserved for a forked
// reader (it set it: v3t_rdhold_set), else 0 (the owner, its other
// children, and that reader's own children).
@total fn v3t_rdheld() -> u64 {
    if v3t_wof0 == 0 {
        return 0;
    }
    if pf_r64(v3t_wp(), 4096, 8) != 1 {
        return 0;
    }
    return 1;
}

// This forked process holds the reader slot: word 8 of its own page
// (zero-filled at its fork), so its children do not.
@total fn v3t_rdhold_set() -> u64 {
    if v3t_wof0 == 0 || v3t_isown() == 1 {
        return 0;
    }
    return pf_w64(v3t_wp(), 4096, 8, 1);
}

// Huge pages where the kernel gives them to shared memory
// (shmem_enabled): a DRAM miss on the table costs 114 ns with THP against
// 140 ns on 4 KiB pages (docs/engine/microbench.md); the advice is only a
// hint, its failure changes nothing.
@trusted("raw syscalls: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE), halting when it fails, so the result maps n bytes shared with the processes forked after it; then madvise(p, n, MADV_HUGEPAGE) of that mapping, its result ignored") @span(return, n) fn v3t_shm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if p > 18446744073709547520 {
        exit(V3T_HALT);
    }
    syscall6(28, p, n, 14, 0, 0, 0);
    return p;
}

// Pages of a region made present before the owner's hot path touches them.
// The table is shared memory (shmem) and the kernel backs it with 4 KiB
// pages unless /sys/kernel/mm/transparent_hugepage/shmem_enabled says
// otherwise (the bench box: never), so every first touch is a fault that
// zeroes a page: a fresh slot entry's index cell (random over the whole
// index) and its slab page, on the validator's thread mid-block. The
// indexes are populated whole at v3t_init and the slabs a window ahead of
// their allocation (v3t_ahead, between blocks). MADV_POPULATE_WRITE
// (Linux 5.14) maps them present and writable without changing a byte;
// on a kernel without it, one word of each page is written with its own
// value (the owner is the regions' only writer).
@trusted("raw syscall: madvise(p + off, len, MADV_POPULATE_WRITE) of the n-byte mapping p names, only when off + len is within it (else 1, nothing done): its pages present and writable, their contents unchanged; the result (0, or a negative errno)") @span(p, n) fn v3t_madv_pop(p: u64, n: u64, off: Off, len: Len) -> u64 {
    if off > n || len > n - off || len == 0 {
        return 1;
    }
    return syscall6(28, p + off, len, 23, 0, 0, 0);
}

const V3T_PG = 4096;
const V3T_PGMAX = 5242880;          // pages in the largest region (V3T_SSLAB / 4096)
var v3t_npop: u64;                  // bytes populated (counter)
var v3t_popfb: u64;                 // populates done by touching (no MADV_POPULATE_WRITE)
// TL_D3_CFUSE=0 (node/state_disk3.tl): v3t_commit1 collapses the slot
// versions, then frees them in a second walk, and rewrites the account's
// storage mark under each slot (before 2026-11-30); default 1, one walk
var v3t_cnofuse: u64;
var v3t_nopop: u64;                 // tests: 1 populates nothing (the faults as before)
var v3t_popall: u64;                // 1: v3t_init populates the account and slot slabs to their budgets

// Bytes [from, to) of region p (n bytes) present, page-rounded and
// clipped to the region: 0, or 1 when nothing was asked.
@span(p, n) fn v3t_populate(p: u64, n: u64, from: u64, to: u64) -> u64 {
    if v3t_nopop == 1 {
        return 1;
    }
    let a = from / V3T_PG * V3T_PG;
    let b = to;
    if b > n {
        b = n;
    }
    b = wadd(b, V3T_PG - 1) / V3T_PG * V3T_PG;
    if b > n {
        b = n / V3T_PG * V3T_PG;
    }
    if a >= b {
        return 1;
    }
    v3t_npop = wadd(v3t_npop, b - a);
    if v3t_madv_pop(p, n, a, b - a) == 0 {
        return 0;
    }
    v3t_popfb = wadd(v3t_popfb, 1);
    let o = a;
    let k = 0;
    while o < b && k < V3T_PGMAX fuel V3T_PGMAX {
        v3t_w(p, n, o, v3t_r(p, n, o));
        o = wadd(o, V3T_PG);
        k = k + 1;
    }
    return 0;
}

// The smallest power of two >= n (at least 1024, at most lim).
@total fn v3t_pow2(n: u64, lim: u64) -> u64 {
    let c = 1024;
    let i = 0;
    while c < n && c < lim && i < 64 fuel 64 {
        c = wmul(c, 2);
        i = i + 1;
    }
    if c > lim {
        return lim;
    }
    return c;
}

// --- the index hash's seed --------------------------------------------------------
// A key's home cell is a keyed hash of its words (v3t_ahash, v3t_shash)
// under seven 64-bit keys derived from the process's seed (store/seed.tl
// st_seed64, drawn from the kernel), so which keys share a home, and so how
// long a probe run grows, depends on the seed. The owner takes it in
// v3t_init, before anything forks; every process forked after it inherits
// the keys and hashes alike. The seed is also published in the shared
// header (word 40). Tests pin it (store/seed.tl st_seed_pin before
// v3t_init; the node's TL_V3_RT_SEED) so a run repeats.
// The index (v3t_aix, v3t_six) and its overflow (v3t_ast, v3t_sst) are
// @keyed(v3t_k0) (tl0c/det.tl): v3t_k0 is the key word both hashes read.
// Their own code that reads it or names them in a loop is @keyed too (the
// two hashes, v3t_afind, v3t_sfind and the overflow walks v3t_afind_st,
// v3t_sfind_st). The rule takes one key a table, so reads of v3t_k1 ..
// v3t_k6 and v3t_seed are not checked (v3t_keys, v3t_seed_get, header
// word 40), and it sees only loops that name a table: walks through the
// accessors (v3t_aixc, v3t_sixc, v3t_stc, v3t_ixr) are probes (a bucket's
// lanes, v3t_ix_move's search, v3t_st_del's shift) and v3t_st_dmax (a
// maximum). Eviction walks the slabs in entry order, which does not depend
// on the key.

// The seven keys of seed s: odd, so each word's multiply keeps all its bits.
fn v3t_keys(s: u64) -> u64 {
    v3t_seed = s;
    v3t_k0 = st_seed_mix(wadd(s, 0x9E3779B97F4A7C15)) | 1;
    v3t_k1 = st_seed_mix(wadd(s, 0x3C6EF372FE94F82A)) | 1;
    v3t_k2 = st_seed_mix(wadd(s, 0xDAA66D2C7DDF743F)) | 1;
    v3t_k3 = st_seed_mix(wadd(s, 0x78DDE6E5FD29F054)) | 1;
    v3t_k4 = st_seed_mix(wadd(s, 0x1715609D7C746C69)) | 1;
    v3t_k5 = st_seed_mix(wadd(s, 0xB54CDA56FBBEE87E)) | 1;
    v3t_k6 = st_seed_mix(wadd(s, 0x5384540F7B096493)) | 1;
    return 0;
}

// The seed in use (v3t_init's).
fn v3t_seed_get() -> u64 {
    return v3t_seed;
}

// Maps the regions and sizes the indexes for a budget of mib MiB of
// entries (soft: eviction brings the table back to it between blocks;
// the hard cap is 3/4 of the index cells, at least 2^20 of each).
@once fn v3t_init(mib: u64) -> u64 {
    if v3t_ready == 1 {
        return 0;
    }
    v3t_aslab = v3t_shm(V3T_ASLAB);
    v3t_sslab = v3t_shm(V3T_SSLAB);
    v3t_avslab = v3t_shm(V3T_AVSLAB);
    v3t_svslab = v3t_shm(V3T_SVSLAB);
    v3t_jslab = v3t_shm(V3T_JSLAB);
    v3t_aix = v3t_shm(V3T_AIXB);
    v3t_six = v3t_shm(V3T_SIXB);
    v3t_hdr = v3t_shm(V3T_HDB);
    v3t_ast = v3t_shm(V3T_STB);
    v3t_sst = v3t_shm(V3T_STB);
    v3t_wof0 = v3t_wof();
    pf_w64(v3t_wp(), 4096, 0, 1);
    v3t_keys(st_seed64());
    v3t_w(v3t_hd(), V3T_HDB, 40, v3t_seed);
    let m = mib;
    if m == 0 {
        m = 1;
    }
    if m > 1048576 {
        m = 1048576;
    }
    let bytes = wmul(m, 1048576);
    // 1/8 of the budget to accounts, the rest to slots
    let ab = bytes / 8 / (V3T_AE + 16);
    let sb = bytes / 8 * 7 / (V3T_SE + 16);
    v3t_abud = ab;
    v3t_sbud = sb;
    let ac = v3t_pow2(wmul(ab, 2), V3T_AIXMAX);
    let sc = v3t_pow2(wmul(sb, 2), V3T_SIXMAX);
    if ac < 1048576 {
        ac = 1048576;
    }
    if sc < 1048576 {
        sc = 1048576;
    }
    if ac > V3T_AIXMAX {
        ac = V3T_AIXMAX;
    }
    if sc > V3T_SIXMAX {
        sc = V3T_SIXMAX;
    }
    v3t_acap = ac;
    v3t_scap = sc;
    let am = ac / 4 * 3;
    if am > V3T_AMAX {
        am = V3T_AMAX;
    }
    let sm = sc / 4 * 3;
    if sm > V3T_SMAX {
        sm = V3T_SMAX;
    }
    v3t_amaxn = am;
    v3t_smaxn = sm;
    v3t_alim = V3T_BL;
    v3t_slim = V3T_BL;
    v3t_open = V3T_NONE;
    v3t_tip = V3T_NONE;
    v3t_ready = 1;
    v3t_pop_init();
    return 0;
}

// Every index cell a probe or a fill can reach present now (in the process
// that mapped them: the owner, before anything forks), the journal's first
// records and each slab's first window.
fn v3t_pop_init() -> u64 {
    if v3t_aix == 0 || v3t_six == 0 || v3t_jslab == 0 || v3t_ast == 0 || v3t_sst == 0 {
        return 0;
    }
    v3t_populate(mpt_sl(v3t_aix, V3T_AIXB, 0, V3T_AIXB), V3T_AIXB, 0, wmul(v3t_acap, 8));
    v3t_populate(mpt_sl(v3t_six, V3T_SIXB, 0, V3T_SIXB), V3T_SIXB, 0, wmul(v3t_scap, 8));
    v3t_populate(v3t_hd(), V3T_HDB, 0, V3T_HDB);
    v3t_populate(mpt_sl(v3t_ast, V3T_STB, 0, V3T_STB), V3T_STB, 0, V3T_STB);
    v3t_populate(mpt_sl(v3t_sst, V3T_STB, 0, V3T_STB), V3T_STB, 0, V3T_STB);
    v3t_populate(mpt_sl(v3t_jslab, V3T_JSLAB, 0, V3T_JSLAB), V3T_JSLAB, 0, V3T_JPOP);
    if v3t_popall == 1 && v3t_aslab != 0 && v3t_sslab != 0 {
        v3t_pop_a = v3t_pop_budget(mpt_sl(v3t_aslab, V3T_ASLAB, 0, V3T_ASLAB), V3T_ASLAB, wmul(v3t_abud, V3T_AE), v3t_pop_a);
        v3t_pop_s = v3t_pop_budget(mpt_sl(v3t_sslab, V3T_SSLAB, 0, V3T_SSLAB), V3T_SSLAB, wmul(v3t_sbud, V3T_SE), v3t_pop_s);
    }
    return v3t_ahead();
}

// One slab's first want bytes (clipped to it) present now: the bytes
// v3t_ahead may count as present, have when they were not all made
// present here (no MADV_POPULATE_WRITE: the touch loop's pages are capped
// at V3T_PGMAX, so v3t_ahead tops the rest up as before).
@span(p, n) fn v3t_pop_budget(p: u64, n: u64, want: u64, have: u64) -> u64 {
    let to = want;
    if to > n {
        to = n;
    }
    if to <= have {
        return have;
    }
    let fb = v3t_popfb;
    if v3t_populate(p, n, 0, to) != 0 || v3t_popfb != fb {
        return have;
    }
    return to;
}

// TL_V3_RT_POP=2 (the node, before v3t_init): the account and slot slabs
// populated to their budgets at the open (within the budget the table is
// evicted back to), so the windows v3t_ahead keeps ahead are not paid
// between blocks until the table outgrows its budget.
fn v3t_set_popall() -> u64 {
    v3t_popall = 1;
    return 0;
}

// Slab bytes kept present ahead of each slab's allocation: slots (the
// most entries a block makes), accounts, and the two version slabs (their
// free lists keep them near their high-water mark).
const V3T_SPOP = 67108864;
const V3T_APOP = 16777216;
const V3T_VPOP = 16777216;
const V3T_JPOP = 16777216;          // the journal's first records (reused by every block)
var v3t_pop_s: u64;                 // bytes of each slab populated
var v3t_pop_a: u64;
var v3t_pop_sv: u64;
var v3t_pop_av: u64;

// One slab: when less than half a window is present past its high-water
// mark (hw entries of es bytes), a window more. The bytes populated now.
@span(p, n) fn v3t_ahead1(p: u64, n: u64, hw: u64, es: u64, have: u64, win: u64) -> u64 {
    let used = wmul(hw, es);
    if have >= wadd(used, win / 2) {
        return have;
    }
    let to = wadd(used, win);
    if to > n {
        to = n;
    }
    v3t_populate(p, n, have, to);
    return to;
}

// Between blocks (and at v3t_init), in the owner: each slab's window ahead
// of its allocation present, so the block path's fills fault no page.
fn v3t_ahead() -> u64 {
    if v3t_ready == 0 || v3t_sslab == 0 || v3t_aslab == 0 || v3t_svslab == 0 || v3t_avslab == 0 {
        return 0;
    }
    v3t_pop_s = v3t_ahead1(mpt_sl(v3t_sslab, V3T_SSLAB, 0, V3T_SSLAB), V3T_SSLAB, v3t_shw, V3T_SE, v3t_pop_s, V3T_SPOP);
    v3t_pop_a = v3t_ahead1(mpt_sl(v3t_aslab, V3T_ASLAB, 0, V3T_ASLAB), V3T_ASLAB, v3t_ahw, V3T_AE, v3t_pop_a, V3T_APOP);
    v3t_pop_sv = v3t_ahead1(mpt_sl(v3t_svslab, V3T_SVSLAB, 0, V3T_SVSLAB), V3T_SVSLAB, v3t_svhw, V3T_SV, v3t_pop_sv, V3T_VPOP);
    v3t_pop_av = v3t_ahead1(mpt_sl(v3t_avslab, V3T_AVSLAB, 0, V3T_AVSLAB), V3T_AVSLAB, v3t_avhw, V3T_AV, v3t_pop_av, V3T_VPOP);
    return 0;
}

// --- accessors (1-based indexes; 0 is none) ---------------------------------------

@span(return, V3T_AE) fn v3t_a(e: u64) -> u64 {
    if v3t_aslab == 0 || e == 0 || e > V3T_AMAX {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_aslab, V3T_ASLAB, (e - 1) * V3T_AE, V3T_AE);
}

@span(return, V3T_SE) fn v3t_s(e: u64) -> u64 {
    if v3t_sslab == 0 || e == 0 || e > V3T_SMAX {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_sslab, V3T_SSLAB, (e - 1) * V3T_SE, V3T_SE);
}

@span(return, V3T_AV) fn v3t_av(v: u64) -> u64 {
    if v3t_avslab == 0 || v == 0 || v > V3T_AVMAX {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_avslab, V3T_AVSLAB, (v - 1) * V3T_AV, V3T_AV);
}

@span(return, V3T_SV) fn v3t_sv(v: u64) -> u64 {
    if v3t_svslab == 0 || v == 0 || v > V3T_SVMAX {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_svslab, V3T_SVSLAB, (v - 1) * V3T_SV, V3T_SV);
}

@span(return, V3T_JE) fn v3t_j(i: u64) -> u64 {
    if v3t_jslab == 0 || i >= V3T_JMAX {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_jslab, V3T_JSLAB, i * V3T_JE, V3T_JE);
}

@span(return, 8) fn v3t_aixc(h: u64) -> u64 {
    if v3t_aix == 0 || v3t_acap == 0 {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_aix, V3T_AIXB, (h & (v3t_acap - 1)) * 8, 8);
}

@span(return, 8) fn v3t_sixc(h: u64) -> u64 {
    if v3t_six == 0 || v3t_scap == 0 {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_six, V3T_SIXB, (h & (v3t_scap - 1)) * 8, 8);
}

// Overflow cell i (masked) of index six (1: slots).
@span(return, 8) fn v3t_stc(six: u64, i: u64) -> u64 {
    if v3t_ast == 0 || v3t_sst == 0 {
        exit(V3T_HALT);
    }
    if six == 1 {
        return mpt_sl(v3t_sst, V3T_STB, (i & 4095) * 8, 8);
    }
    return mpt_sl(v3t_ast, V3T_STB, (i & 4095) * 8, 8);
}

// The overflow home of hash h: independent of its index home.
@total fn v3t_sth(h: u64) -> u64 {
    return st_seed_mix(h ^ 0x2545F4914F6CDD1D);
}

// Overflow entries of index six now.
@total fn v3t_st_n(six: u64) -> u64 {
    if six == 1 {
        return v3t_sst_n;
    }
    return v3t_ast_n;
}

@span(return, V3T_HDB) fn v3t_hd() -> u64 {
    if v3t_hdr == 0 {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_hdr, V3T_HDB, 0, V3T_HDB);
}

@total @span(p, n) fn v3t_r(p: u64, n: u64, i: u64) -> u64 {
    return pf_r64(p, n, i);
}

@total @span(p, n) fn v3t_w(p: u64, n: u64, i: u64, v: u64) -> u64 {
    return pf_w64(p, n, i, v);
}

// 32 bytes at d + doff (d of dn bytes) from s + soff (s of sn bytes).
@halts("unreviewed") @span(d, dn, s, sn) fn v3t_cp32(d: u64, dn: u64, doff: u64, s: u64, sn: u64, soff: u64) -> u64 {
    if doff > dn || dn - doff < 32 || soff > sn || sn - soff < 32 {
        return v3t_halt(V3T_HALT);
    }
    let dp = d + doff;
    let sp = s + soff;
    // vcopy is the same bytes as the words front to back when dp is before
    // sp, or 32 bytes or more past it
    if wsub(dp, sp) >= 32 {
        vcopy(dp, sp, 32);
        return 0;
    }
    store64(dp, load64(sp));
    store64(dp + 8, load64(sp + 8));
    store64(dp + 16, load64(sp + 16));
    store64(dp + 24, load64(sp + 24));
    return 0;
}

@halts("unreviewed") @span(d, dn) fn v3t_z32(d: u64, dn: u64, doff: u64) -> u64 {
    if doff > dn || dn - doff < 32 {
        return v3t_halt(V3T_HALT);
    }
    vzero(d + doff, 32);
    return 0;
}

// 1 when the 32 bytes at a + aoff and b + boff are equal.
@halts("unreviewed") @span(a, an, b, bn) fn v3t_eq32(a: u64, an: u64, aoff: u64, b: u64, bn: u64, boff: u64) -> u64 {
    if aoff > an || an - aoff < 32 || boff > bn || bn - boff < 32 {
        return v3t_halt(V3T_HALT);
    }
    return veq(a + aoff, b + boff, 32);
}

@total @span(a, 32) fn v3t_zero(a: u64) -> u64 {
    if viszero(a, 32) {
        return 1;
    }
    return 0;
}

// --- the entries' seqlock (word 0; forked readers above) ---------------------------

// Tests only: v3t_slow spins, so a change lasts long enough for a reader,
// and a process armed with v3t_garm parks there (v3t_park). The node keeps
// v3t_slow 0: one load and a branch, as before.
@event("DST-only delay: the node keeps v3t_slow 0, one load and a branch")
@total fn v3t_spin() -> u64 {
    if v3t_slow == 0 {
        return 0;
    }
    if (v3t_garm & 1) != 0 {
        v3t_pt(1);
    }
    let i = 0;
    let x = v3t_slowx;
    while i < v3t_slow && i < 1000000 fuel 1000000 {
        x = wadd(wmul(x, 6364136223846793005), 1442695040888963407);
        i = i + 1;
    }
    v3t_slowx = x;
    return 0;
}

// Tests only (v3t_garm is never set in the node, which keeps v3t_slow 0):
// a park point. The armed process parks there (v3t_park), so another
// process changes the table at exactly that point
// (store/drivers/v3_rt_dst.tl READER 3: a reader's copy torn by a commit,
// a miss read from a store that moved, a probe that straddles an eviction
// pass). Points 1 (the next v3t_spin: right after the index cell or entry
// word just read or written) and 2 (a reader's entry copy, between its
// seqlock reads) fire once; 4 (a lagging reader's wait for an even
// eviction sequence) and 8 (an eviction's last cell clear, the pass not
// over) at every pass until the driver disarms them.
@total fn v3t_pt(site: u64) -> u64 {
    if v3t_slow == 0 || (v3t_garm & site) == 0 {
        return 0;
    }
    if site <= 2 {
        v3t_garm = v3t_garm & (0xFFFFFFFFFFFFFFFF ^ site);
    }
    return v3t_park(site);
}

// Tests only: park at site. The gate page (v3t_gate_map) passes one turn
// between the table's owner (v3t_grole 0) and one forked reader (1), so at
// park points the two run one at a time: words 0 and 8 count the owner's
// and the reader's handoffs (the owner runs while they are equal, the
// reader while the owner's is ahead), 16 and 24 say the owner or the
// reader is done (the other no longer waits for it), 32 and 40 the site
// each last parked at. Each word has one writer: its side.
@total fn v3t_park(site: u64) -> u64 {
    let g = v3t_gatep();
    if v3t_grole == 0 {
        let a = wadd(v3t_r(g, 4096, 0), 1);
        v3t_w(g, 4096, 32, site);
        v3t_w(g, 4096, 0, a);
        let it = 0;
        while v3t_r(g, 4096, 8) != a && v3t_r(g, 4096, 24) == 0 && it < 100000000 fuel 100000000 {
            v3t_rd_nap();
            it = it + 1;
        }
        return 0;
    }
    let b = wadd(v3t_r(g, 4096, 8), 1);
    v3t_w(g, 4096, 40, site);
    v3t_w(g, 4096, 8, b);
    return v3t_gate_turn();
}

// Tests only: a reader waits for its turn (the owner's handoffs ahead of
// its own, or the owner done).
@total fn v3t_gate_turn() -> u64 {
    let g = v3t_gatep();
    let it = 0;
    while v3t_r(g, 4096, 0) <= v3t_r(g, 4096, 8) && v3t_r(g, 4096, 16) == 0 && it < 100000000 fuel 100000000 {
        v3t_rd_nap();
        it = it + 1;
    }
    return 0;
}

// Tests only: this side is done; the other never waits for it again.
@total fn v3t_gate_done() -> u64 {
    let g = v3t_gatep();
    if v3t_grole == 0 {
        return v3t_w(g, 4096, 16, 1);
    }
    return v3t_w(g, 4096, 24, 1);
}

// Tests only: v3t_park's page, mapped before the driver forks.
fn v3t_gate_map() -> u64 {
    v3t_gate = v3t_shm(4096);
    return 0;
}

@span(return, 4096) fn v3t_gatep() -> u64 {
    if v3t_gate == 0 {
        exit(V3T_HALT);
    }
    return mpt_sl(v3t_gate, 4096, 0, 4096);
}

// A change of entry p's committed value (or of the entry itself) begins:
// busy set; its word before.
@total @span(p, n) fn v3t_sq_on(p: u64, n: u64) -> u64 {
    let w = v3t_r(p, n, 0);
    v3t_w(p, n, 0, w | V3T_BUSY);
    v3t_spin();
    return w;
}

// It ends (w0: the word before, from v3t_sq_on or a fresh entry's): the
// count one more, stamp st, the flags as they are now.
@total @span(p, n) fn v3t_sq_off(p: u64, n: u64, w0: u64, st: u64) -> u64 {
    v3t_spin();
    let f = v3t_r(p, n, 0) & V3T_FLM;
    return v3t_sq_put(p, n, w0, f, st);
}

@total @span(p, n) fn v3t_sq_put(p: u64, n: u64, w0: u64, f: u64, st: u64) -> u64 {
    let c = wadd(w0 & V3T_CNTM, V3T_CNT1) & V3T_CNTM;
    return v3t_w(p, n, 0, (f & V3T_FLM) | c | ((st & V3T_STMAX) << V3T_STS));
}

// A fill's stamp: the store's epoch (what a fill reads), never below the
// table's.
@total fn v3t_fill_stamp() -> u64 {
    if v3t_sepoch > v3t_epoch {
        return v3t_sepoch;
    }
    return v3t_epoch;
}

// --- keys ------------------------------------------------------------------------


// x * y's 128-bit product, its two halves folded (xor): every bit of
// either input reaches the low bits.
@insns(23)
@total fn v3t_mum(x: u64, y: u64) -> u64 {
    return wmul(x, y) ^ mulhi(x, y);
}

// The index hash, keyed (the keys are the seed's, v3t_keys): pairs of key
// words, each xored with its own key, folded by v3t_mum, then the results
// folded once more. Budgets: v3t_ahash 53 (57 before the keys; the keyed
// hash is 6 shorter), v3t_shash 102 (97 before; the keys add 7: 82 -> 89
// in the v3_rt DST build, 102 in the disk3 validator).
@keyed(v3t_k0) @insns(53)
@total @span(addr, 20) fn v3t_ahash(addr: u64) -> u64 {
    let a = v3t_mum(load64(addr) ^ v3t_k0, load64(addr + 8) ^ v3t_k1);
    return v3t_mum(a ^ v3t_k2, (load64(addr + 12) >> 32) ^ v3t_k3);
}

@keyed(v3t_k0) @insns(102)
@total @span(addr, 20, slot, 32) fn v3t_shash(addr: u64, slot: u64) -> u64 {
    let a = v3t_mum(load64(addr) ^ v3t_k0, load64(addr + 8) ^ v3t_k1);
    let b = v3t_mum(load64(slot) ^ v3t_k2, load64(slot + 8) ^ v3t_k3);
    let c = v3t_mum(load64(slot + 16) ^ v3t_k4, load64(slot + 24) ^ v3t_k5);
    return v3t_mum(a ^ (load64(addr + 12) >> 32) ^ v3t_k6, b ^ c);
}

// 1 when entry span p (n bytes) holds the 20-byte address at off.
@halts("unreviewed") @span(p, n, addr, 20) fn v3t_aeq(p: u64, n: u64, off: u64, addr: u64) -> u64 {
    if off > n || n - off < 24 {
        return v3t_halt(V3T_HALT);
    }
    if load64(p + off) != load64(addr) || load64(p + off + 8) != load64(addr + 8) {
        return 0;
    }
    if (load64(p + off + 16) & 0xFFFFFFFF) != pf_r32(addr, 20, 16) {
        return 0;
    }
    return 1;
}

@halts("unreviewed") @span(p, n, addr, 20) fn v3t_aset(p: u64, n: u64, off: u64, addr: u64) -> u64 {
    if off > n || n - off < 24 {
        return v3t_halt(V3T_HALT);
    }
    store64(p + off, load64(addr));
    store64(p + off + 8, load64(addr + 8));
    store64(p + off + 16, pf_r32(addr, 20, 16));
    return 0;
}

// --- the indexes ------------------------------------------------------------------
// Each index (accounts v3t_aix, slots v3t_six) is a bucketized cuckoo hash
// table: its cells (cap: v3t_acap / v3t_scap, a power of two) are buckets of
// one 64-byte line each, cap / 8 of them. A bucket's cell 0 is its header:
// bytes 0-6 the fingerprints of its lanes 1-7 (0: the lane is empty), byte 7
// its spill count, how many keys of this home live in their other bucket
// (sticky at 255). A used lane holds tag << 32 | V3T_CALT (in its other
// bucket) | entry, the tag the high 32 bits of the key's hash (never 0).
// A key lives in one of two buckets: its home (the hash's low bits) or the
// other (v3t_alt: the home xor an odd offset from its tag alone, so a cell
// moves between its two buckets without reading its entry). No bucket holds
// two cells of one tag (a fill that would break it takes the other bucket,
// or is refused, as a full table, when both hold one). So a probe reads at
// most two buckets and compares at most one key in each, by construction:
// the home's header (one load: the lanes whose fingerprint matches, by word
// ops), those lanes' cells for the tag, one entry for the key; then, only
// when the home's spill count is not zero, the other bucket the same way.
// A miss of a key whose home spilled nothing reads one line. A fill takes a
// free lane of the home, else of the other bucket (the home's spill count
// one more first), else moves cells along a path to a free lane
// (v3t_ix_move: breadth first, at most two moves at two homes), its last
// cell first, so every key stays in some cell, inside the move sequence
// (header word 16: odd while cells move): a forked reader whose miss must
// see every resident key (v3t_rd_lag_ok) probes only while it is even and
// unchanged. A delete (eviction) clears its lane and moves nothing.

// The tag of hash h: its high 32 bits with bit 31 set, never 0 (an empty
// cell is 0).
@total fn v3t_tag(h: u64) -> u64 {
    return (h >> 32) | 0x80000000;
}

// Tag t's fingerprint in a bucket header: its low 7 bits with bit 7 set,
// never 0 (an empty lane).
@total fn v3t_fp(t: u64) -> u64 {
    return (t & 127) | 128;
}

// The other bucket of a cell of tag t in bucket b (bm: buckets - 1).
@total fn v3t_alt(b: u64, t: u64, bm: u64) -> u64 {
    return b ^ (((wmul(t, 0x9E3779B97F4A7C15) >> 32) | 1) & bm);
}

// Bit 7 of each of header hd's lane bytes (0-6) that equals f (f 0: the
// empty lanes), by word ops: no carry crosses a byte.
@total fn v3t_hmatch(hd: u64, f: u64) -> u64 {
    let z = hd ^ wmul(f, 0x0001010101010101);
    return ((wadd(z & 0x7F7F7F7F7F7F7F7F, 0x7F7F7F7F7F7F7F7F) | z) & 0x0080808080808080) ^ 0x0080808080808080;
}

// The lane (0-6) of a v3t_hmatch mask's lowest bit (mk not 0).
@total fn v3t_hlane(mk: u64) -> u64 {
    return wmul((mk & wsub(0, mk)) >> 7, 0x0001020304050607) >> 56;
}

// The cell of the bucket at px (its 64-byte line) holding tag t, among the
// lanes whose fingerprint (fw: the byte in each of lanes 0-6) its header
// may match, by word ops; 0: none. At most 7 loads, all of that line.
@span(px, 64) fn v3t_lcand(px: u64, fw: u64, t: u64) -> u64 {
    let z = load64(px) ^ fw;
    // bit 7 of lanes 0-6 whose byte is 0: exact for the lowest, maybe also
    // above it (a borrow), which the tag compare rejects
    let mk = wsub(z, 0x0001010101010101) & (z ^ 0xFFFFFFFFFFFFFFFF) & 0x0080808080808080;
    let j = 0;
    while j < 7 && mk != 0 fuel 7 {
        // the lowest matching lane's byte offset: lane k (0-6) at 8 (k + 1)
        let c = load64(px + ((wmul((mk & wsub(0, mk)) >> 7, 0x0810182028303840) >> 56) & 56));
        if (c >> 32) == t {
            return c;
        }
        mk = mk & wsub(mk, 1);
        j = j + 1;
    }
    return 0;
}

// 1 when the 20-byte address at p (an entry's: its last 4 bytes in the low
// half of word 16) is the one whose words are a0, a1 and a2 (its last 4
// bytes).
@span(p, 24) fn v3t_kw20(p: u64, a0: u64, a1: u64, a2: u64) -> u64 {
    if load64(p) == a0 && load64(p + 8) == a1 && (load64(p + 16) & 0xFFFFFFFF) == a2 {
        return 1;
    }
    return 0;
}

// 1 when the 32 bytes at p are the words s0-s3.
@span(p, 32) fn v3t_kw32(p: u64, s0: u64, s1: u64, s2: u64, s3: u64) -> u64 {
    if load64(p) == s0 && load64(p + 8) == s1 && load64(p + 16) == s2 && load64(p + 24) == s3 {
        return 1;
    }
    return 0;
}

// The cell a fill of a key of hash h takes after its miss in index six
// read the home's header hd and found tc, the home's cell of the key's tag
// (0: none): the home's first free lane below the lane limit when tc is 0,
// else V3T_NONE (v3t_ix_slot chooses).
fn v3t_mcell(six: u64, h: u64, hd: u64, tc: u64) -> u64 {
    let fr = v3t_hmatch(hd, 0);
    if tc != 0 || fr == 0 {
        return V3T_NONE;
    }
    let ln = v3t_hlane(fr);
    let cap = v3t_acap;
    let lim = v3t_alim;
    if six == 1 {
        cap = v3t_scap;
        lim = v3t_slim;
    }
    if ln >= lim || cap < 16 {
        return V3T_NONE;
    }
    return wadd(wmul(h & ((cap >> 3) - 1), 8), wadd(1, ln));
}

// --- account entries --------------------------------------------------------------
// 0 flags (1 used, 2 referenced, 4 hk set) | 8 version head | 16 hash |
// 24 addr (20) | 48 hk (32) | 80 exists | 88 nonce | 96 balance |
// 128 code hash | 160 cc | 192 storage (0 unknown, 1 empty, 2 not) |
// 200 slot entries naming it | 208 stamp | 216 free list link

// The entry of addr, or 0.
// v3t_sfind's form (its comment): the index and slab read from their span
// globals (v3t_aix: V3T_AIXB bytes, v3t_aslab: V3T_ASLAB), no check per
// load; at most two buckets and one key compare in each, then the overflow
// while it holds entries (@insns 3,961 in the disk3 validator's build, the
// overflow walk v3t_afind_st 3,311 of it).
@keyed(v3t_k0) @insns(3961)
@span(addr, 20) fn v3t_afind(addr: u64) -> u64 {
    let h = v3t_ahash(addr);
    if v3t_aix == 0 || v3t_aslab == 0 || v3t_acap < 16 {
        return v3t_halt(V3T_HALT);
    }
    let t = v3t_tag(h);
    let fw = wmul(v3t_fp(t), 0x0001010101010101);
    let bm = (v3t_acap >> 3) - 1;
    let a0 = load64(addr);
    let a1 = load64(addr + 8);
    let a2 = load64(addr + 12) >> 32;
    let px = v3t_aix + (h & bm & 4194303) * 64;
    let c = v3t_lcand(px, fw, t);
    if c != 0 {
        let e = c & V3T_IDX;
        if e == 0 || e > V3T_AMAX {
            return v3t_halt(V3T_HALT);
        }
        if v3t_kw20(v3t_aslab + (e - 1) * 224 + 24, a0, a1, a2) == 1 {
            return e;
        }
    }
    if (load64(px) >> 56) != 0 {
        let c2 = v3t_lcand(v3t_aix + (v3t_alt(h & bm, t, bm) & 4194303) * 64, fw, t);
        if c2 != 0 {
            let e2 = c2 & V3T_IDX;
            if e2 == 0 || e2 > V3T_AMAX {
                return v3t_halt(V3T_HALT);
            }
            if v3t_kw20(v3t_aslab + (e2 - 1) * 224 + 24, a0, a1, a2) == 1 {
                return e2;
            }
        }
    }
    // a miss in both buckets: what its fill needs (v3t_mcell)
    v3t_am_ok = 1;
    v3t_am_h = h;
    v3t_am_hd = load64(px);
    v3t_am_tc = c;
    v3t_am_g = v3t_ixg;
    v3t_cp20(bufaddr(v3t_am_k), addr);
    if v3t_ast_n != 0 && v3t_canary != 16 {
        // a fill both of whose buckets were refused (v3t_st_slot)
        let fo = v3t_afind_st(h, a0, a1, a2);
        if fo != 0 {
            v3t_am_ok = 0;
        }
        return fo;
    }
    return 0;
}

// The entry of the address whose words are a0, a1 and a2 (its last 4
// bytes; hash h) in the account overflow, or 0: at most V3T_STP cells from
// its overflow home, read straight from the span globals (v3t_ast:
// V3T_STB bytes), the key compared only in a cell of its tag.
@keyed(v3t_k0) fn v3t_afind_st(h: u64, a0: u64, a1: u64, a2: u64) -> u64 {
    if v3t_ast == 0 || v3t_aslab == 0 {
        return 0;
    }
    let t = v3t_tag(h);
    let i = v3t_sth(h);
    let n = 0;
    while n < V3T_STP fuel V3T_STP {
        let c = load64(v3t_ast + (i & 4095) * 8);
        if c == 0 {
            return 0;
        }
        if (c >> 32) == t {
            let e = c & V3T_IDX;
            if e != 0 && e <= V3T_AMAX {
                let b = v3t_aslab + (e - 1) * 224;
                if load64(b + 24) == a0 && load64(b + 32) == a1 && (load64(b + 40) & 0xFFFFFFFF) == a2 {
                    return e;
                }
            }
        }
        i = wadd(i, 1);
        n = n + 1;
    }
    return 0;
}

@insns(42)
@total @span(d, 20, s, 20) fn v3t_cp20(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 12, load64(s + 12));
    return 0;
}

// 1 when the last account miss was addr's (hash h) and no index cell
// changed since: addr is still absent and the home's header the probe
// read (v3t_am_hd) still the same.
@span(addr, 20) fn v3t_amiss_holds(addr: u64, h: u64) -> u64 {
    if v3t_canary == 10 && v3t_am_ok == 1 {
        return 1;
    }
    if v3t_am_ok != 1 || v3t_am_g != v3t_ixg || v3t_am_h != h {
        return 0;
    }
    let k = bufaddr(v3t_am_k);
    if load64(k) != load64(addr) || load64(k + 8) != load64(addr + 8) || pf_r32(k, 20, 16) != pf_r32(addr, 20, 16) {
        return 0;
    }
    return 1;
}

@halts("halt primitive: stops the process") fn v3t_table_full() -> ! {
    return v3t_halt(V3T_HALT);
}

// A fresh account entry (halts when the table is full).
fn v3t_anew(o: V3Own) -> u64 {
    if v3t_an >= v3t_amaxn {
        return v3t_table_full();
    }
    let e = v3t_afree;
    if e != 0 {
        v3t_afree = v3t_r(v3t_a(e), V3T_AE, 216);
    } else {
        if v3t_ahw >= V3T_AMAX {
            return v3t_table_full();
        }
        v3t_ahw = v3t_ahw + 1;
        e = v3t_ahw;
    }
    v3t_an = v3t_an + 1;
    let p = v3t_a(e);
    // its change count goes on (a reader may still hold the index): busy
    // until v3t_afill's v3t_sq_put
    let w = v3t_r(p, V3T_AE, 0);
    pf_zero(p, V3T_AE);
    v3t_w(p, V3T_AE, 0, (w & V3T_CNTM) | V3T_BUSY);
    return e;
}


// The entry of addr with its committed state (exists 0: absent, the rest
// ignored), or the entry already there unchanged. srne: 1 the stored
// storage is empty, 2 it is not, 0 unknown.
@span(addr, 20, bal, 32, ch, 32, cc, 32) fn v3t_afill(o: V3Own, addr: u64, exists: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64, srne: u64) -> u64 {
    let h = v3t_ahash(addr);
    if v3t_amiss_holds(addr, h) == 0 {
        let f = v3t_afind(addr);
        if f != 0 {
            return f;
        }
    }
    // the home's free lane the probe that just missed it saw, else
    // v3t_ix_slot's choice
    let cell = v3t_mcell(0, h, v3t_am_hd, v3t_am_tc);
    if cell == V3T_NONE {
        cell = v3t_ix_slot(o, 0, h);
    }
    v3t_am_ok = 0;
    let e = v3t_anew(o);
    let p = v3t_a(e);
    let w0 = v3t_r(p, V3T_AE, 0);
    v3t_w(p, V3T_AE, 16, h);
    v3t_aset(p, V3T_AE, 24, addr);
    if exists == 1 {
        v3t_w(p, V3T_AE, 80, 1);
        v3t_w(p, V3T_AE, 88, nonce);
        v3t_cp32(p, V3T_AE, 96, bal, 32, 0);
        v3t_cp32(p, V3T_AE, 128, ch, 32, 0);
        v3t_cp32(p, V3T_AE, 160, cc, 32, 0);
        v3t_w(p, V3T_AE, 192, srne);
    } else {
        v3t_w(p, V3T_AE, 192, 1);
    }
    v3t_sq_put(p, V3T_AE, w0, 3, v3t_fill_stamp());
    v3t_ix_put(o, 0, cell, h, e);
    return e;
}

// keccak(addr) of account entry e (computed once).
@span(return, 32) fn v3t_ahk(e: u64) -> u64 {
    let p = v3t_a(e);
    let hk = mpt_sl(p, V3T_AE, 48, 32);
    if (v3t_r(p, V3T_AE, 0) & 4) == 0 {
        st_keccak256(mpt_sl(p, V3T_AE, 24, 20), 20, hk);
        v3t_w(p, V3T_AE, 0, v3t_r(p, V3T_AE, 0) | 4);
    }
    return hk;
}

@span(return, 20) fn v3t_aaddr(e: u64) -> u64 {
    return mpt_sl(v3t_a(e), V3T_AE, 24, 20);
}

fn v3t_asrne(e: u64) -> u64 {
    return v3t_r(v3t_a(e), V3T_AE, 192);
}

// The stored storage's emptiness learned (the committed value is the same:
// the stamp stays).
fn v3t_aset_srne(o: V3Own, e: u64, v: u64) -> u64 {
    let p = v3t_a(e);
    let w0 = v3t_sq_on(p, V3T_AE);
    v3t_w(p, V3T_AE, 192, v);
    return v3t_sq_off(p, V3T_AE, w0, w0 >> V3T_STS);
}

fn v3t_anslots(e: u64) -> u64 {
    return v3t_r(v3t_a(e), V3T_AE, 200);
}

// --- slot entries -----------------------------------------------------------------
// 0 flags (1 used, 2 referenced, 4 hs set) | 8 version head | 16 hash |
// 24 account entry | 32 addr (20) | 56 stamp | 64 slot | 96 hs | 128 value

// The probe reads the index and the slab straight from their span globals
// (v3t_six: V3T_SIXB bytes, v3t_sslab: V3T_SSLAB bytes, both mapped once by
// v3t_init; docs/ARCHITECTURE.md "Span globals"): the cell index is masked
// to the index's largest size and an entry's index bounded by V3T_SMAX, so
// the checker proves every load and tl0c emits no bounds or halting check
// for them, and the key's words are loaded once, outside the walk.
// At most two buckets (the indexes' comment above v3t_tag): in each, its
// header, the cells of the lanes whose fingerprint matches until one holds
// the tag (at most 7, each a load and a compare in the same line), and at
// most one entry's key compared; the other bucket only when the home's
// spill count is not zero; then, only while the overflow holds entries
// (v3t_sst_n), its walk (v3t_sfind_st, a call). So the static bound
// (@insns) is two buckets' worth plus the overflow's V3T_STP cells,
// whatever the load: in the disk3 validator's build 5,661, of which the
// overflow walk is 4,847 (about 75 a cell) and the buckets the rest
// (the linear walk's was 175,300). A miss records the cell its fill takes
// (the home's first free lane when the home holds no cell of the tag; else
// V3T_NONE, v3t_ix_slot's search).
@keyed(v3t_k0) @insns(5661)
@span(addr, 20, slot, 32) fn v3t_sfind(addr: u64, slot: u64) -> u64 {
    let h = v3t_shash(addr, slot);
    if v3t_six == 0 || v3t_sslab == 0 || v3t_scap < 16 {
        return v3t_halt(V3T_HALT);
    }
    let t = v3t_tag(h);
    let fw = wmul(v3t_fp(t), 0x0001010101010101);
    let bm = (v3t_scap >> 3) - 1;
    let a0 = load64(addr);
    let a1 = load64(addr + 8);
    let a2 = load64(addr + 12) >> 32;
    let s0 = load64(slot);
    let s1 = load64(slot + 8);
    let s2 = load64(slot + 16);
    let s3 = load64(slot + 24);
    let px = v3t_six + (h & bm & 33554431) * 64;
    let c = v3t_lcand(px, fw, t);
    if c != 0 {
        let e = c & V3T_IDX;
        if e == 0 || e > V3T_SMAX {
            return v3t_halt(V3T_HALT);
        }
        let p = v3t_sslab + (e - 1) * 160;
        if v3t_kw32(p + 64, s0, s1, s2, s3) == 1 && v3t_kw20(p + 32, a0, a1, a2) == 1 {
            return e;
        }
    }
    if (load64(px) >> 56) != 0 {
        let c2 = v3t_lcand(v3t_six + (v3t_alt(h & bm, t, bm) & 33554431) * 64, fw, t);
        if c2 != 0 {
            let e2 = c2 & V3T_IDX;
            if e2 == 0 || e2 > V3T_SMAX {
                return v3t_halt(V3T_HALT);
            }
            let p2 = v3t_sslab + (e2 - 1) * 160;
            if v3t_kw32(p2 + 64, s0, s1, s2, s3) == 1 && v3t_kw20(p2 + 32, a0, a1, a2) == 1 {
                return e2;
            }
        }
    }
    v3t_sm_ok = 1;
    v3t_sm_h = h;
    v3t_sm_hd = load64(px);
    v3t_sm_tc = c;
    v3t_sm_g = v3t_ixg;
    let k = bufaddr(v3t_sm_k);
    store64(k, a0);
    store64(k + 8, a1);
    store64(k + 16, a2 | (s0 << 32));
    store64(k + 24, (s0 >> 32) | (s1 << 32));
    store64(k + 32, (s1 >> 32) | (s2 << 32));
    store64(k + 40, (s2 >> 32) | (s3 << 32));
    store64(k + 44, s3);
    if v3t_sst_n != 0 && v3t_canary != 16 {
        let fo = v3t_sfind_st(h, a0, a1, a2, s0, s1, s2, s3);
        if fo != 0 {
            v3t_sm_ok = 0;
        }
        return fo;
    }
    return 0;
}

// The entry of the key whose address words are a0-a2 and slot words
// s0-s3 (hash h) in the slot overflow, or 0: v3t_afind_st's walk.
@keyed(v3t_k0) fn v3t_sfind_st(h: u64, a0: u64, a1: u64, a2: u64, s0: u64, s1: u64, s2: u64, s3: u64) -> u64 {
    if v3t_sst == 0 || v3t_sslab == 0 {
        return 0;
    }
    let t = v3t_tag(h);
    let i = v3t_sth(h);
    let n = 0;
    while n < V3T_STP fuel V3T_STP {
        let c = load64(v3t_sst + (i & 4095) * 8);
        if c == 0 {
            return 0;
        }
        if (c >> 32) == t {
            let e = c & V3T_IDX;
            if e != 0 && e <= V3T_SMAX {
                let b = v3t_sslab + (e - 1) * 160;
                if load64(b + 64) == s0 && load64(b + 72) == s1 && load64(b + 80) == s2 && load64(b + 88) == s3 && load64(b + 32) == a0 && load64(b + 40) == a1 && (load64(b + 48) & 0xFFFFFFFF) == a2 {
                    return e;
                }
            }
        }
        i = wadd(i, 1);
        n = n + 1;
    }
    return 0;
}

// 1 when e names a live slot entry of (addr, slot): a caller's handle from
// an earlier v3t_sfind (node/state_disk3.tl's write-back hint), checked
// before it is used in place of a lookup.
@span(addr, 20, slot, 32) fn v3t_shint_ok(e: u64, addr: u64, slot: u64) -> u64 {
    if e == 0 || e > v3t_shw || e > V3T_SMAX || v3t_sslab == 0 {
        return 0;
    }
    let b = v3t_sslab + (e - 1) * 160;
    if (load64(b) & 1) == 0 {
        return 0;
    }
    if load64(b + 64) == load64(slot) && load64(b + 72) == load64(slot + 8) && load64(b + 80) == load64(slot + 16) && load64(b + 88) == load64(slot + 24) && load64(b + 32) == load64(addr) && load64(b + 40) == load64(addr + 8) && (load64(b + 48) & 0xFFFFFFFF) == (load64(addr + 12) >> 32) {
        return 1;
    }
    return 0;
}

// A cache prefetch ahead of v3t_sfind(addr, slot): stage 0 the home
// bucket's line (v3t_shome_px), stage 1 the entry its first fingerprint-
// matching cell names (its three lines) when that cell's tag is the key's,
// and the other bucket's line when the home spilled (v3t_shome_h).
// Read-only and a hint: any process may call it, and a cell or entry that
// changed meanwhile only wastes the prefetch.
@span(addr, 20, slot, 32) fn v3t_sprefetch(addr: u64, slot: u64, stage: u64) -> u64 {
    if v3t_six == 0 || v3t_sslab == 0 || v3t_scap < 16 {
        return 0;
    }
    let h = v3t_shash(addr, slot);
    if stage == 0 {
        prefetch(v3t_shome_px(h));
        return 0;
    }
    let c = v3t_shome_h(h);
    if c != 0 && (c >> 32) == v3t_tag(h) {
        let e = c & V3T_IDX;
        if e != 0 && e <= V3T_SMAX {
            let b = v3t_sslab + (e - 1) * 160;
            prefetch(b);
            prefetch(b + 64);
            prefetch(b + 128);
        }
    }
    return 0;
}

// Words 16.. of this process's private page (zero-filled in every child at
// its fork, as the owner word): a flag set here is 1 only in the process
// that set it. A caller's own use, w in [2, 512).
@total fn v3t_here(w: u64) -> u64 {
    if v3t_wof0 == 0 || w < 2 || w >= 512 {
        return 0;
    }
    return pf_r64(v3t_wp(), 4096, 8 * w);
}

@total fn v3t_here_set(w: u64) -> u64 {
    if v3t_wof0 == 0 || w < 2 || w >= 512 {
        return 0;
    }
    return pf_w64(v3t_wp(), 4096, 8 * w, 1);
}

// --- found-slot handles (v3t_h*) ------------------------------------------------------
// A handle names where a read found a record, so the write that follows it
// (the block's write-back: exec/tempo.tl tp_bat_flush through node/iface.tl
// if_shint; a serial write-back in the validator) goes there with no probe.
// 40 bits, what exec keeps per slot entry (exec/tempo.tl TP_SH_IDX): bits
// 0-27 the location, 28-37 a stamp, 38-39 the kind; 0 is no handle.
//   V3T_HK_S (1) a slot entry of this table, V3T_HK_A (2) an account entry:
//     the stamp is eviction's pass count (header word 64, v3t_hpass) halved,
//     its low 10 bits. Only an eviction pass frees an entry (which a later
//     fill gives another key), and every pass moves the count by 2, so while
//     the stamp holds the entry holds the key it held when the handle was
//     made. A fill's cuckoo move and the overflow's backward shift move index
//     cells (the move sequence, word 16), never an entry, so a handle holds
//     across them. A handle lives
//     at most one block in exec (stamped with its cache generation), and the
//     owner never evicts inside a block (v3t_evict), so the 10 bits wrap only
//     for a handle kept across 1,024 passes: v3t_hs_key also compares the
//     key, for a caller that cannot bound that.
//   V3T_HK_R (3) a record of the caller's own (a forked reader's private
//     overlay, node/state_disk3_rd.tl): the stamp is the caller's generation.
// No node code computes a table location: it keeps what v3t_hs / v3t_ha
// made and asks v3t_hs_at / v3t_hs_key / v3t_ha_at for the entry.
const V3T_HK_S = 1;
const V3T_HK_A = 2;
const V3T_HK_R = 3;
const V3T_HLOC = 268435455;      // a handle's location (bits 0-27)
const V3T_HSTM = 1023;           // its stamp (bits 28-37)
var v3t_n_hok: u64;              // table handles taken (v3t_hs_at, v3t_ha_at)
var v3t_n_hstale: u64;           // and refused

// The table's stamp now: eviction's pass count halved (low 10 bits), or
// V3T_NONE while a pass runs (odd: it may be freeing entries).
@insns(47)
fn v3t_hstamp() -> u64 {
    let s = v3t_r(v3t_hd(), V3T_HDB, 64);
    if (s & 1) == 1 {
        return V3T_NONE;
    }
    return (s >> 1) & V3T_HSTM;
}

// A handle of kind (V3T_HK_*) at loc made at stamp: 0 (none) when the kind
// is not one, loc is 0 or past the location's bits, or the stamp past its
// bits (V3T_NONE: a pass running).
@total @insns(28)
fn v3t_hmake(kind: u64, loc: u64, stamp: u64) -> u64 {
    if kind == 0 || kind > V3T_HK_R || loc == 0 || loc > V3T_HLOC || stamp > V3T_HSTM {
        return 0;
    }
    return (kind << 38) | (stamp << 28) | loc;
}

// 1 when h is a handle of kind made at stamp (canary 17: any stamp).
@total @insns(27)
fn v3t_hok(h: u64, kind: u64, stamp: u64) -> u64 {
    if h == 0 || (h >> 38) != kind {
        return 0;
    }
    if v3t_canary != 17 && ((h >> 28) & V3T_HSTM) != stamp {
        return 0;
    }
    return 1;
}

// The location h names (an entry, or the caller's record).
@total @insns(12)
fn v3t_hent(h: u64) -> u64 {
    return h & V3T_HLOC;
}

// A handle of slot entry e (account entry e), for the write that follows.
@insns(66)
fn v3t_hs(e: u64) -> u64 {
    return v3t_hmake(V3T_HK_S, e, v3t_hstamp());
}

@insns(66)
fn v3t_ha(e: u64) -> u64 {
    return v3t_hmake(V3T_HK_A, e, v3t_hstamp());
}

// The slot entry h names when no eviction pass ran since v3t_hs made it
// (it still holds the key it held then), else 0: find it again.
@insns(79)
fn v3t_hs_at(h: u64) -> u64 {
    if v3t_hok(h, V3T_HK_S, v3t_hstamp()) == 0 {
        v3t_n_hstale = wadd(v3t_n_hstale, 1);
        return 0;
    }
    let e = v3t_hent(h);
    if e > v3t_shw || e > V3T_SMAX {
        v3t_n_hstale = wadd(v3t_n_hstale, 1);
        return 0;
    }
    v3t_n_hok = wadd(v3t_n_hok, 1);
    return e;
}

@insns(79)
fn v3t_ha_at(h: u64) -> u64 {
    if v3t_hok(h, V3T_HK_A, v3t_hstamp()) == 0 {
        v3t_n_hstale = wadd(v3t_n_hstale, 1);
        return 0;
    }
    let e = v3t_hent(h);
    if e > v3t_ahw || e > V3T_AMAX {
        v3t_n_hstale = wadd(v3t_n_hstale, 1);
        return 0;
    }
    v3t_n_hok = wadd(v3t_n_hok, 1);
    return e;
}

// v3t_hs_at, and the entry still a live one of (addr, slot) (v3t_shint_ok):
// for a handle whose key the caller did not keep beside it, or kept longer.
@span(addr, 20, slot, 32) fn v3t_hs_key(h: u64, addr: u64, slot: u64) -> u64 {
    let e = v3t_hs_at(h);
    if e == 0 || v3t_shint_ok(e, addr, slot) == 0 {
        return 0;
    }
    return e;
}

// 1 when the last slot miss was (addr, slot) (hash h) and no index cell
// changed since (v3t_amiss_holds' rule).
@span(addr, 20, slot, 32) fn v3t_smiss_holds(addr: u64, slot: u64, h: u64) -> u64 {
    if v3t_canary == 10 && v3t_sm_ok == 1 {
        return 1;
    }
    if v3t_sm_ok != 1 || v3t_sm_g != v3t_ixg || v3t_sm_h != h {
        return 0;
    }
    let k = bufaddr(v3t_sm_k);
    if v3t_eq32(k, 52, 20, slot, 32, 0) == 0 || load64(k) != load64(addr) || load64(k + 8) != load64(addr + 8) || pf_r32(k, 52, 16) != pf_r32(addr, 20, 16) {
        return 0;
    }
    return 1;
}

// The index cell a fill of (addr, slot), which is not in the index, takes:
// the last miss's choice when it holds, else v3t_ix_slot's.
@span(addr, 20, slot, 32) fn v3t_scell(o: V3Own, addr: u64, slot: u64, h: u64) -> u64 {
    if v3t_smiss_holds(addr, slot, h) == 1 {
        let c = v3t_mcell(1, h, v3t_sm_hd, v3t_sm_tc);
        if c != V3T_NONE {
            return c;
        }
    }
    return v3t_ix_slot(o, 1, h);
}

fn v3t_snew(o: V3Own) -> u64 {
    if v3t_sn >= v3t_smaxn {
        return v3t_table_full();
    }
    let e = v3t_sfree;
    if e != 0 {
        v3t_sfree = v3t_r(v3t_s(e), V3T_SE, 8);
    } else {
        if v3t_shw >= V3T_SMAX {
            return v3t_table_full();
        }
        v3t_shw = v3t_shw + 1;
        e = v3t_shw;
    }
    v3t_sn = v3t_sn + 1;
    let p = v3t_s(e);
    let w = v3t_r(p, V3T_SE, 0);
    pf_zero(p, V3T_SE);
    v3t_w(p, V3T_SE, 0, (w & V3T_CNTM) | V3T_BUSY);
    return e;
}

// An overflow cell of index six for a new entry of hash h (its number with
// V3T_STBIT), for a fill both of whose buckets were refused (both hold a
// cell of its tag, or no move path frees a lane); refused as a full table
// past V3T_STN entries or with no empty cell within V3T_STP.
fn v3t_st_slot(six: u64, h: u64) -> u64 {
    if v3t_st_n(six) >= V3T_STN {
        return v3t_table_full();
    }
    let i = v3t_sth(h);
    let n = 0;
    while n < V3T_STP fuel V3T_STP {
        if v3t_r(v3t_stc(six, i), 8, 0) == 0 {
            return (i & 4095) | V3T_STBIT;
        }
        i = wadd(i, 1);
        n = n + 1;
    }
    return v3t_table_full();
}

// Overflow cell (number with V3T_STBIT, from v3t_st_slot) of index six set
// to c (tag << 32 | entry, as a lane's): counted, published for readers.
// Called by v3t_ix_put for a cell with V3T_STBIT only (v3t_stc takes the
// cell's low bits).
fn v3t_cell_put(o: V3Own, six: u64, cell: u64, c: u64) -> u64 {
    v3t_w(v3t_stc(six, cell), 8, 0, c);
    v3t_ixg = wadd(v3t_ixg, 1);
    if six == 1 {
        v3t_sst_n = wadd(v3t_sst_n, 1);
        v3t_n_ovf_s = wadd(v3t_n_ovf_s, 1);
        return v3t_w(v3t_hd(), V3T_HDB, 56, v3t_sst_n);
    }
    v3t_ast_n = wadd(v3t_ast_n, 1);
    v3t_n_ovf_a = wadd(v3t_n_ovf_a, 1);
    return v3t_w(v3t_hd(), V3T_HDB, 48, v3t_ast_n);
}

// The entry of (addr, slot) of account entry a with its committed value
// (zero: absent), or the entry already there unchanged.
@span(addr, 20, slot, 32, val, 32) fn v3t_sfill(o: V3Own, a: u64, addr: u64, slot: u64, val: u64) -> u64 {
    if v3t_smiss_holds(addr, slot, v3t_shash(addr, slot)) == 0 {
        let f = v3t_sfind(addr, slot);
        if f != 0 {
            return f;
        }
    }
    return v3t_sfill1(o, a, addr, slot, val);
}

// v3t_sfill with keccak(slot) already known (hs: the caller computed it,
// node/state_disk3_hot.tl): the entry caches it, so staging and r3's
// stream hash nothing. An entry already there is returned unchanged.
@span(addr, 20, slot, 32, val, 32, hs, 32) fn v3t_sfill_h(o: V3Own, a: u64, addr: u64, slot: u64, val: u64, hs: u64) -> u64 {
    if v3t_smiss_holds(addr, slot, v3t_shash(addr, slot)) == 0 {
        let f = v3t_sfind(addr, slot);
        if f != 0 {
            return f;
        }
    }
    let e = v3t_sfill1(o, a, addr, slot, val);
    let p = v3t_s(e);
    v3t_cp32(p, V3T_SE, 96, hs, 32, 0);
    // flag 4 (hs set) beside the fill's flags: the stamp and count stay
    v3t_w(p, V3T_SE, 0, v3t_r(p, V3T_SE, 0) | 4);
    return e;
}

// The fill of a key v3t_sfind just missed.
@span(addr, 20, slot, 32, val, 32) fn v3t_sfill1(o: V3Own, a: u64, addr: u64, slot: u64, val: u64) -> u64 {
    let pa = v3t_a(a);
    if v3t_aeq(pa, V3T_AE, 24, addr) == 0 {
        return v3t_halt(V3T_HALT);
    }
    let h = v3t_shash(addr, slot);
    let cell = v3t_scell(o, addr, slot, h);
    v3t_sm_ok = 0;
    let e = v3t_snew(o);
    let p = v3t_s(e);
    let w0 = v3t_r(p, V3T_SE, 0);
    v3t_w(p, V3T_SE, 16, h);
    v3t_w(p, V3T_SE, 24, a);
    v3t_aset(p, V3T_SE, 32, addr);
    v3t_cp32(p, V3T_SE, 64, slot, 32, 0);
    v3t_cp32(p, V3T_SE, 128, val, 32, 0);
    v3t_w(pa, V3T_AE, 200, wadd(v3t_r(pa, V3T_AE, 200), 1));
    v3t_sq_put(p, V3T_SE, w0, 3, v3t_fill_stamp());
    v3t_ix_put(o, 1, cell, h, e);
    return e;
}

@span(return, 32) fn v3t_shs(e: u64) -> u64 {
    let p = v3t_s(e);
    let hs = mpt_sl(p, V3T_SE, 96, 32);
    if (v3t_r(p, V3T_SE, 0) & 4) == 0 {
        st_keccak256(mpt_sl(p, V3T_SE, 64, 32), 32, hs);
        v3t_w(p, V3T_SE, 0, v3t_r(p, V3T_SE, 0) | 4);
    }
    return hs;
}

// Slot entry e's committed value into out32 (the store's, versions aside).
@span(out32, 32) fn v3t_scommitted(e: u64, out32: u64) -> u64 {
    return v3t_cp32(out32, 32, 0, v3t_s(e), V3T_SE, 128);
}

@span(return, 32) fn v3t_sslot32(e: u64) -> u64 {
    return mpt_sl(v3t_s(e), V3T_SE, 64, 32);
}

fn v3t_sacct(e: u64) -> u64 {
    return v3t_r(v3t_s(e), V3T_SE, 24);
}

// 1 when entry e (account: kind 1, slot: 2) was not stamped with this
// epoch yet (it is now): staging's dedup.
fn v3t_stamp(o: V3Own, kind: u64, e: u64, epoch: V3Epoch) -> u64 {
    if kind == 1 {
        let p = v3t_a(e);
        if v3t_r(p, V3T_AE, 208) == epoch {
            return 0;
        }
        v3t_w(p, V3T_AE, 208, epoch);
        return 1;
    }
    let q = v3t_s(e);
    if v3t_r(q, V3T_SE, 56) == epoch {
        return 0;
    }
    v3t_w(q, V3T_SE, 56, epoch);
    return 1;
}

@total fn v3t_stamp_new() -> u64 {
    v3t_stampc = wadd(v3t_stampc, 1);
    return v3t_stampc;
}

// --- versions ---------------------------------------------------------------------
// account: 0 next (older) | 8 entry | 16 slot | 24 slot list link |
//   32 write position | 40 wipe | 48 exists | 56 nonce | 64 balance |
//   96 code hash | 128 cc
// slot: 0 next | 8 entry | 16 slot | 24 link | 32 write position | 40 value

@pre(x < V3T_OV) fn v3t_onp(x: V3Ov) -> u64 {
    return v3t_on[x];
}

// The newest version of account entry e on the current path, or 0.
// Budget: today's static bound, a walk of up to V3T_OV (1040) versions;
// the chain holds one or two on the hot path (target ~40).
@insns(87434)
fn v3t_avis(e: u64) -> u64 {
    let v = v3t_r(v3t_a(e), V3T_AE, 8);
    let n = 0;
    while v != 0 && n < V3T_OV fuel V3T_OV {
        let q = v3t_av(v);
        let x = v3t_r(q, V3T_AV, 16);
        if x < V3T_OV && v3t_on[x] == 1 {
            return v;
        }
        v = v3t_r(q, V3T_AV, 0);
        n = n + 1;
    }
    return 0;
}

// Budget: as v3t_avis'.
@insns(87434)
fn v3t_svis(e: u64) -> u64 {
    let v = v3t_r(v3t_s(e), V3T_SE, 8);
    let n = 0;
    while v != 0 && n < V3T_OV fuel V3T_OV {
        let q = v3t_sv(v);
        let x = v3t_r(q, V3T_SV, 16);
        if x < V3T_OV && v3t_on[x] == 1 {
            return v;
        }
        v = v3t_r(q, V3T_SV, 0);
        n = n + 1;
    }
    return 0;
}

// The newest wipe mark of account entry e on the current path, or 0.
@insns(123839)
fn v3t_awipe(e: u64) -> u64 {
    if v3t_nwipe == 0 {
        return 0;
    }
    let v = v3t_r(v3t_a(e), V3T_AE, 8);
    let n = 0;
    while v != 0 && n < V3T_OV fuel V3T_OV {
        let q = v3t_av(v);
        let x = v3t_r(q, V3T_AV, 16);
        if x < V3T_OV && v3t_on[x] == 1 && v3t_r(q, V3T_AV, 40) != 0 {
            return v3t_r(q, V3T_AV, 40);
        }
        v = v3t_r(q, V3T_AV, 0);
        n = n + 1;
    }
    return 0;
}

// Account entry e as the current position sees it into out (112 bytes):
// exists @0, nonce @8, balance @16, code hash @48, cc @80 (all zero when
// it does not exist). Its version, or 0 for the committed value.
@insns(88709)
@span(out, 112) fn v3t_aget(e: u64, out: u64) -> u64 {
    let p = v3t_a(e);
    v3t_w(p, V3T_AE, 0, v3t_r(p, V3T_AE, 0) | 2);
    let v = v3t_avis(e);
    if v != 0 {
        let q = v3t_av(v);
        v3t_w(out, 112, 0, v3t_r(q, V3T_AV, 48));
        v3t_w(out, 112, 8, v3t_r(q, V3T_AV, 56));
        v3t_cp32(out, 112, 16, q, V3T_AV, 64);
        v3t_cp32(out, 112, 48, q, V3T_AV, 96);
        v3t_cp32(out, 112, 80, q, V3T_AV, 128);
        return v;
    }
    v3t_w(out, 112, 0, v3t_r(p, V3T_AE, 80));
    v3t_w(out, 112, 8, v3t_r(p, V3T_AE, 88));
    v3t_cp32(out, 112, 16, p, V3T_AE, 96);
    v3t_cp32(out, 112, 48, p, V3T_AE, 128);
    v3t_cp32(out, 112, 80, p, V3T_AE, 160);
    return 0;
}

// 1 when account entry e exists at the current position.
@insns(87563)
fn v3t_aexists(e: u64) -> u64 {
    let v = v3t_avis(e);
    if v != 0 {
        return v3t_r(v3t_av(v), V3T_AV, 48);
    }
    return v3t_r(v3t_a(e), V3T_AE, 80);
}

// Slot entry e's referenced bit set (a hit without the value read: the
// nonce feeder's window, node/state_disk3_hot.tl d3hf_adopt). CLOCK
// eviction then clears it at the slot hand's next pass over e and may drop
// e only at the pass after, a whole lap (v3t_shw steps) later at least. As
// v3t_sget's, a write of the hit's own bit: no token.
fn v3t_sref(e: u64) -> u64 {
    let p = v3t_s(e);
    return v3t_w(p, V3T_SE, 0, v3t_r(p, V3T_SE, 0) | 2);
}

// Slot entry e's value at the current position into out32.
// Budget: today's static bound (v3t_svis' and v3t_awipe's walks; target
// ~80 for the one- or two-version chains of the hot path).
@insns(211907)
@span(out32, 32) fn v3t_sget(e: u64, out32: u64) -> u64 {
    let p = v3t_s(e);
    v3t_w(p, V3T_SE, 0, v3t_r(p, V3T_SE, 0) | 2);
    let v = v3t_svis(e);
    if v3t_nwipe != 0 && v3t_canary != 1 {
        let w = v3t_awipe(v3t_r(p, V3T_SE, 24));
        if w != 0 {
            if v != 0 && v3t_r(v3t_sv(v), V3T_SV, 32) > w {
                return v3t_cp32(out32, 32, 0, v3t_sv(v), V3T_SV, 40);
            }
            return v3t_z32(out32, 32, 0);
        }
    }
    if v != 0 {
        return v3t_cp32(out32, 32, 0, v3t_sv(v), V3T_SV, 40);
    }
    return v3t_cp32(out32, 32, 0, p, V3T_SE, 128);
}

fn v3t_avnew(o: V3Own) -> u64 {
    let v = v3t_avfree;
    if v != 0 {
        v3t_avfree = v3t_r(v3t_av(v), V3T_AV, 0);
    } else {
        if v3t_avhw >= V3T_AVMAX {
            return v3t_table_full();
        }
        v3t_avhw = v3t_avhw + 1;
        v = v3t_avhw;
    }
    v3t_avn = wadd(v3t_avn, 1);
    pf_zero(v3t_av(v), V3T_AV);
    return v;
}

fn v3t_svnew(o: V3Own) -> u64 {
    let v = v3t_svfree;
    if v != 0 {
        v3t_svfree = v3t_r(v3t_sv(v), V3T_SV, 0);
    } else {
        if v3t_svhw >= V3T_SVMAX {
            return v3t_table_full();
        }
        v3t_svhw = v3t_svhw + 1;
        v = v3t_svhw;
    }
    v3t_svn = wadd(v3t_svn, 1);
    pf_zero(v3t_sv(v), V3T_SV);
    return v;
}

fn v3t_avfree1(o: V3Own, v: u64) -> u64 {
    let q = v3t_av(v);
    if v3t_r(q, V3T_AV, 40) != 0 && v3t_nwipe > 0 {
        v3t_nwipe = v3t_nwipe - 1;
    }
    v3t_w(q, V3T_AV, 16, V3T_NONE);
    v3t_w(q, V3T_AV, 0, v3t_avfree);
    v3t_avfree = v;
    v3t_avn = wsub(v3t_avn, 1);
    return 0;
}

fn v3t_svfree1(o: V3Own, v: u64) -> u64 {
    let q = v3t_sv(v);
    v3t_w(q, V3T_SV, 16, V3T_NONE);
    v3t_w(q, V3T_SV, 0, v3t_svfree);
    v3t_svfree = v;
    v3t_svn = wsub(v3t_svn, 1);
    return 0;
}

// Version v unlinked from account entry e's chain (wherever it is).
fn v3t_aunlink(o: V3Own, e: u64, v: u64) -> u64 {
    let p = v3t_a(e);
    let c = v3t_r(p, V3T_AE, 8);
    if c == v {
        v3t_w(p, V3T_AE, 8, v3t_r(v3t_av(v), V3T_AV, 0));
        return 0;
    }
    let n = 0;
    while c != 0 && n < V3T_OV fuel V3T_OV {
        let q = v3t_av(c);
        let nx = v3t_r(q, V3T_AV, 0);
        if nx == v {
            v3t_w(q, V3T_AV, 0, v3t_r(v3t_av(v), V3T_AV, 0));
            return 0;
        }
        c = nx;
        n = n + 1;
    }
    return v3t_halt(V3T_HALT);
}

fn v3t_sunlink(o: V3Own, e: u64, v: u64) -> u64 {
    let p = v3t_s(e);
    let c = v3t_r(p, V3T_SE, 8);
    if c == v {
        v3t_w(p, V3T_SE, 8, v3t_r(v3t_sv(v), V3T_SV, 0));
        return 0;
    }
    let n = 0;
    while c != 0 && n < V3T_OV fuel V3T_OV {
        let q = v3t_sv(c);
        let nx = v3t_r(q, V3T_SV, 0);
        if nx == v {
            v3t_w(q, V3T_SV, 0, v3t_r(v3t_sv(v), V3T_SV, 0));
            return 0;
        }
        c = nx;
        n = n + 1;
    }
    return v3t_halt(V3T_HALT);
}

// --- the open block's writes ------------------------------------------------------
// journal record: 0 kind (1 account changed, 2 slot changed, 3 account
// version made, 4 slot version made) | 8 version | 16 old write position |
// 24 old wipe | 32 old exists | 40 old nonce | 48 old balance (32) |
// 80 old code hash | 112 old cc; a slot's old value at 48.

@span(return, V3T_JE) fn v3t_jpush(o: V3Own) -> u64 {
    if v3t_jn == V3T_JMAX {
        // a block of more than 8,388,608 writes
        return v3t_halt(V3T_HALT);
    }
    let j = v3t_j(v3t_jn);
    v3t_jn = v3t_jn + 1;
    return j;
}

// The open block's version of account entry e (made, with the entry's
// visible state, when the block has none yet).
fn v3t_aown(o: V3Own, e: u64) -> u64 {
    let x = v3t_open;
    if x >= V3T_OV {
        return v3t_halt(V3T_HALT);
    }
    let p = v3t_a(e);
    let h = v3t_r(p, V3T_AE, 8);
    if h != 0 && v3t_r(v3t_av(h), V3T_AV, 16) == x {
        let q0 = v3t_av(h);
        let j0 = v3t_jpush(o);
        v3t_w(j0, V3T_JE, 0, 1);
        v3t_w(j0, V3T_JE, 8, h);
        v3t_w(j0, V3T_JE, 16, v3t_r(q0, V3T_AV, 32));
        v3t_w(j0, V3T_JE, 24, v3t_r(q0, V3T_AV, 40));
        v3t_w(j0, V3T_JE, 32, v3t_r(q0, V3T_AV, 48));
        v3t_w(j0, V3T_JE, 40, v3t_r(q0, V3T_AV, 56));
        v3t_cp32(j0, V3T_JE, 48, q0, V3T_AV, 64);
        v3t_cp32(j0, V3T_JE, 80, q0, V3T_AV, 96);
        v3t_cp32(j0, V3T_JE, 112, q0, V3T_AV, 128);
        return h;
    }
    let v = v3t_avnew(o);
    v3t_aown_fill(o, v, e, x, h);
    v3t_w(p, V3T_AE, 8, v);
    v3t_ov_ah[x] = v;
    v3t_ov_na[x] = wadd(v3t_ov_na[x], 1);
    let j1 = v3t_jpush(o);
    v3t_w(j1, V3T_JE, 0, 3);
    v3t_w(j1, V3T_JE, 8, v);
    return v;
}

// A new account version v of entry e for slot x, with the entry's visible
// state, linked before h (the entry's chain) and the slot's list.
@pre(x < V3T_OV) fn v3t_aown_fill(o: V3Own, v: u64, e: u64, x: u64, h: u64) -> u64 {
    let cur = bufaddr(v3t_cur);
    v3t_aget(e, cur);
    let q = v3t_av(v);
    v3t_w(q, V3T_AV, 8, e);
    v3t_w(q, V3T_AV, 16, x);
    v3t_w(q, V3T_AV, 48, v3t_r(cur, 112, 0));
    v3t_w(q, V3T_AV, 56, v3t_r(cur, 112, 8));
    v3t_cp32(q, V3T_AV, 64, cur, 112, 16);
    v3t_cp32(q, V3T_AV, 96, cur, 112, 48);
    v3t_cp32(q, V3T_AV, 128, cur, 112, 80);
    v3t_w(q, V3T_AV, 0, h);
    v3t_w(q, V3T_AV, 24, v3t_ov_ah[x]);
    return 0;
}

fn v3t_sown(o: V3Own, e: u64) -> u64 {
    let x = v3t_open;
    if x >= V3T_OV {
        return v3t_halt(V3T_HALT);
    }
    let p = v3t_s(e);
    let h = v3t_r(p, V3T_SE, 8);
    if h != 0 && v3t_r(v3t_sv(h), V3T_SV, 16) == x {
        let q0 = v3t_sv(h);
        let j0 = v3t_jpush(o);
        v3t_w(j0, V3T_JE, 0, 2);
        v3t_w(j0, V3T_JE, 8, h);
        v3t_w(j0, V3T_JE, 16, v3t_r(q0, V3T_SV, 32));
        v3t_cp32(j0, V3T_JE, 48, q0, V3T_SV, 40);
        return h;
    }
    let v = v3t_svnew(o);
    let q1 = v3t_sv(v);
    v3t_w(q1, V3T_SV, 8, e);
    v3t_w(q1, V3T_SV, 16, x);
    v3t_w(q1, V3T_SV, 0, h);
    v3t_w(q1, V3T_SV, 24, v3t_ov_sh[x]);
    v3t_w(p, V3T_SE, 8, v);
    v3t_ov_sh[x] = v;
    v3t_ov_ns[x] = wadd(v3t_ov_ns[x], 1);
    let j1 = v3t_jpush(o);
    v3t_w(j1, V3T_JE, 0, 4);
    v3t_w(j1, V3T_JE, 8, v);
    return v;
}

// Account entry e written in the open block: exists, nonce, balance, code
// hash and cc (a destroy since stays: its slots stay wiped).
@span(bal, 32, ch, 32, cc, 32) fn v3t_aput(o: V3Own, e: u64, exists: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    let v = v3t_aown(o, e);
    let q = v3t_av(v);
    v3t_wp = wadd(v3t_wp, 1);
    v3t_w(q, V3T_AV, 32, v3t_wp);
    v3t_w(q, V3T_AV, 48, exists);
    v3t_w(q, V3T_AV, 56, nonce);
    v3t_cp32(q, V3T_AV, 64, bal, 32, 0);
    v3t_cp32(q, V3T_AV, 96, ch, 32, 0);
    v3t_cp32(q, V3T_AV, 128, cc, 32, 0);
    return 0;
}

// Account entry e destroyed in the open block: absent, its storage wiped
// (every slot written before reads zero). ch: the code hash an absent
// account reads (keccak of nothing).
@span(ch, 32) fn v3t_akill(o: V3Own, e: u64, ch: u64) -> u64 {
    let v = v3t_aown(o, e);
    let q = v3t_av(v);
    v3t_wp = wadd(v3t_wp, 1);
    if v3t_r(q, V3T_AV, 40) == 0 {
        v3t_nwipe = wadd(v3t_nwipe, 1);
        let x = v3t_open;
        if x < V3T_OV {
            v3t_ov_nw[x] = wadd(v3t_ov_nw[x], 1);
        }
    }
    v3t_w(q, V3T_AV, 32, v3t_wp);
    v3t_w(q, V3T_AV, 40, v3t_wp);
    v3t_w(q, V3T_AV, 48, 0);
    v3t_w(q, V3T_AV, 56, 0);
    v3t_z32(q, V3T_AV, 64);
    v3t_cp32(q, V3T_AV, 96, ch, 32, 0);
    v3t_z32(q, V3T_AV, 128);
    return 0;
}

@span(val, 32) fn v3t_sput(o: V3Own, e: u64, val: u64) -> u64 {
    let v = v3t_sown(o, e);
    let q = v3t_sv(v);
    v3t_wp = wadd(v3t_wp, 1);
    v3t_w(q, V3T_SV, 32, v3t_wp);
    v3t_cp32(q, V3T_SV, 40, val, 32, 0);
    return 0;
}

@total fn v3t_checkpoint() -> u64 {
    return v3t_jn;
}

// Journal record j undone.
@span(jr, V3T_JE) fn v3t_undo(o: V3Own, jr: u64) -> u64 {
    let kind = v3t_r(jr, V3T_JE, 0);
    let v = v3t_r(jr, V3T_JE, 8);
    let x = v3t_open;
    if x < V3T_OV {
        if kind == 1 {
            return v3t_undo_a(o, jr, v, x);
        }
        if kind == 2 {
            let q2 = v3t_sv(v);
            v3t_w(q2, V3T_SV, 32, v3t_r(jr, V3T_JE, 16));
            v3t_cp32(q2, V3T_SV, 40, jr, V3T_JE, 48);
            return 0;
        }
        if v3t_canary == 2 {
            return 0;
        }
        if kind == 3 {
            return v3t_undo_av(o, v, x);
        }
        if kind == 4 {
            return v3t_undo_sv(o, v, x);
        }
    }
    // no block open, or a record of no kind
    return v3t_halt(V3T_HALT);
}

@span(jr, V3T_JE) @pre(x < V3T_OV) fn v3t_undo_a(o: V3Own, jr: u64, v: u64, x: u64) -> u64 {
    let q = v3t_av(v);
    let ow = v3t_r(jr, V3T_JE, 24);
    let cw = v3t_r(q, V3T_AV, 40);
    if cw != 0 && ow == 0 {
        if v3t_nwipe > 0 {
            v3t_nwipe = v3t_nwipe - 1;
        }
        v3t_ov_nw[x] = wsub(v3t_ov_nw[x], 1);
    }
    v3t_w(q, V3T_AV, 32, v3t_r(jr, V3T_JE, 16));
    v3t_w(q, V3T_AV, 40, ow);
    v3t_w(q, V3T_AV, 48, v3t_r(jr, V3T_JE, 32));
    v3t_w(q, V3T_AV, 56, v3t_r(jr, V3T_JE, 40));
    v3t_cp32(q, V3T_AV, 64, jr, V3T_JE, 48);
    v3t_cp32(q, V3T_AV, 96, jr, V3T_JE, 80);
    v3t_cp32(q, V3T_AV, 128, jr, V3T_JE, 112);
    return 0;
}

// A version the open block made, undone: the newest of its entry's chain
// and of the open block's list.
@pre(x < V3T_OV) fn v3t_undo_av(o: V3Own, v: u64, x: u64) -> u64 {
    let q = v3t_av(v);
    let e = v3t_r(q, V3T_AV, 8);
    if v3t_ov_ah[x] != v || v3t_r(v3t_a(e), V3T_AE, 8) != v {
        return v3t_halt(V3T_HALT);
    }
    if v3t_r(q, V3T_AV, 40) != 0 {
        v3t_ov_nw[x] = wsub(v3t_ov_nw[x], 1);
    }
    v3t_ov_ah[x] = v3t_r(q, V3T_AV, 24);
    v3t_ov_na[x] = wsub(v3t_ov_na[x], 1);
    v3t_w(v3t_a(e), V3T_AE, 8, v3t_r(q, V3T_AV, 0));
    return v3t_avfree1(o, v);
}

@pre(x < V3T_OV) fn v3t_undo_sv(o: V3Own, v: u64, x: u64) -> u64 {
    let q = v3t_sv(v);
    let e = v3t_r(q, V3T_SV, 8);
    if v3t_ov_sh[x] != v || v3t_r(v3t_s(e), V3T_SE, 8) != v {
        return v3t_halt(V3T_HALT);
    }
    v3t_ov_sh[x] = v3t_r(q, V3T_SV, 24);
    v3t_ov_ns[x] = wsub(v3t_ov_ns[x], 1);
    v3t_w(v3t_s(e), V3T_SE, 8, v3t_r(q, V3T_SV, 0));
    return v3t_svfree1(o, v);
}

// Every write since checkpoint cp undone: 0, or 1 when cp is not one.
fn v3t_revert(o: V3Own, cp: u64) -> u64 {
    if cp > v3t_jn {
        return 1;
    }
    let n = 0;
    while v3t_jn > cp && n < V3T_JMAX fuel V3T_JMAX {
        v3t_jn = v3t_jn - 1;
        v3t_undo(o, v3t_j(v3t_jn));
        n = n + 1;
    }
    return 0;
}

// --- positions and overlay slots --------------------------------------------------

@total fn v3t_open_slot() -> u64 {
    return v3t_open;
}

@total fn v3t_tip_slot() -> u64 {
    return v3t_tip;
}

// The open block's versions hidden from reads (on 0) or shown again (1):
// while hidden, every read sees the state at the block's parent (the
// sealed tip), as if positioned there. For staging the tip's own writes
// with a block open on it (node/state_disk3_pipe.tl d3p_keep); nothing may
// write while hidden.
@total fn v3t_veil(on: u64) -> u64 {
    let x = v3t_open;
    if x < V3T_OV {
        v3t_on[x] = on & 1;
    }
    return 0;
}

// 1 when slot x is on the current path.
fn v3t_onpath(x: u64) -> u64 {
    if x >= V3T_OV {
        return 0;
    }
    return v3t_on[x];
}

fn v3t_par(x: u64) -> u64 {
    if x >= V3T_OV {
        return v3t_halt(V3T_HALT);
    }
    return v3t_ov_par[x];
}

fn v3t_state(x: u64) -> u64 {
    if x >= V3T_OV {
        return 0;
    }
    return v3t_ov_st[x];
}

// The state positioned at sealed slot tip (V3T_NONE: the committed head),
// with no block open: only the path marks change, no record is written.
fn v3t_position(tip: u64) -> u64 {
    if v3t_open != V3T_NONE {
        return v3t_halt(V3T_HALT);
    }
    let c = v3t_tip;
    let n = 0;
    while c < V3T_OV && n < V3T_OV fuel V3T_OV {
        v3t_on[c] = 0;
        c = v3t_ov_par[c];
        n = n + 1;
    }
    c = tip;
    n = 0;
    while c < V3T_OV && n < V3T_OV fuel V3T_OV {
        if v3t_ov_st[c] != 2 {
            return v3t_halt(V3T_HALT);
        }
        v3t_on[c] = 1;
        c = v3t_ov_par[c];
        n = n + 1;
    }
    v3t_tip = tip;
    return 0;
}

// A block opened on the current position: its slot, or V3T_NONE when every
// slot is taken.
fn v3t_begin() -> u64 {
    if v3t_open != V3T_NONE {
        return v3t_halt(V3T_HALT);
    }
    let x = 0;
    while x < V3T_OV && v3t_ov_st[x] != 0 fuel V3T_OV {
        x = x + 1;
    }
    if x >= V3T_OV {
        return V3T_NONE;
    }
    v3t_ov_st[x] = 1;
    v3t_ov_par[x] = v3t_tip;
    v3t_ov_ah[x] = 0;
    v3t_ov_sh[x] = 0;
    v3t_ov_na[x] = 0;
    v3t_ov_ns[x] = 0;
    v3t_ov_nw[x] = 0;
    v3t_on[x] = 1;
    v3t_open = x;
    v3t_jn = 0;
    return x;
}

// The open block kept (sealed) as its slot; the state stays on it.
fn v3t_seal() -> u64 {
    let x = v3t_open;
    if x >= V3T_OV {
        return V3T_NONE;
    }
    v3t_ov_st[x] = 2;
    v3t_open = V3T_NONE;
    v3t_tip = x;
    v3t_jn = 0;
    return x;
}

// Every version of slot x unlinked and freed (the slot stays).
fn v3t_free_versions(o: V3Own, x: u64) -> u64 {
    if x >= V3T_OV {
        return v3t_halt(V3T_HALT);
    }
    let v = v3t_ov_ah[x];
    let n = 0;
    while v != 0 && n < V3T_AVMAX fuel V3T_AVMAX {
        let qa = v3t_av(v);
        let nx = v3t_r(qa, V3T_AV, 24);
        v3t_aunlink(o, v3t_r(qa, V3T_AV, 8), v);
        v3t_avfree1(o, v);
        v = nx;
        n = n + 1;
    }
    let u = v3t_ov_sh[x];
    let k = 0;
    while u != 0 && k < V3T_SVMAX fuel V3T_SVMAX {
        let qs = v3t_sv(u);
        let ny = v3t_r(qs, V3T_SV, 24);
        v3t_sunlink(o, v3t_r(qs, V3T_SV, 8), u);
        v3t_svfree1(o, u);
        u = ny;
        k = k + 1;
    }
    v3t_ov_ah[x] = 0;
    v3t_ov_sh[x] = 0;
    v3t_ov_na[x] = 0;
    v3t_ov_ns[x] = 0;
    v3t_ov_nw[x] = 0;
    return 0;
}

fn v3t_free_slot(o: V3Own, x: u64) -> u64 {
    if x >= V3T_OV {
        return v3t_halt(V3T_HALT);
    }
    v3t_free_versions(o, x);
    v3t_ov_st[x] = 0;
    v3t_ov_par[x] = V3T_NONE;
    v3t_on[x] = 0;
    return 0;
}

// The open block dropped; the state stays at its parent.
fn v3t_abort(o: V3Own) -> u64 {
    let x = v3t_open;
    if x >= V3T_OV {
        return 0;
    }
    v3t_open = V3T_NONE;
    v3t_jn = 0;
    return v3t_free_slot(o, x);
}

// 1 when slot i is x or descends from it.
fn v3t_under(i: u64, x: u64) -> u64 {
    let c = i;
    let n = 0;
    while c < V3T_OV && n < V3T_OV fuel V3T_OV {
        if c == x {
            return 1;
        }
        c = v3t_ov_par[c];
        n = n + 1;
    }
    return 0;
}

// Sealed slot x and its descendants dropped (no block open). When the
// state stands on one of them it moves to x's parent.
fn v3t_drop(o: V3Own, x: u64) -> u64 {
    if x >= V3T_OV || v3t_ov_st[x] != 2 || v3t_open != V3T_NONE {
        return 1;
    }
    let par = v3t_ov_par[x];
    if v3t_tip < V3T_OV && v3t_under(v3t_tip, x) == 1 {
        v3t_position(par);
    }
    let i = 0;
    while i < V3T_OV fuel V3T_OV {
        v3t_mark[i] = 0;
        if v3t_ov_st[i] == 2 && v3t_under(i, x) == 1 {
            v3t_mark[i] = 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < V3T_OV fuel V3T_OV {
        if v3t_mark[i] == 1 {
            v3t_free_slot(o, i);
        }
        i = i + 1;
    }
    return 0;
}

// Sealed slot x, a child of the committed head, made committed (no block
// open, the state positioned at x or a descendant of it): its versions
// collapse into the entries' committed values (a wipe first zeroes every
// slot entry of its account), its children become children of the head,
// and every other child of the head is dropped with its descendants.
// 0, or 1 when x is not such a slot.
fn v3t_commit1(o: V3Own, x: u64) -> u64 {
    if x >= V3T_OV || v3t_ov_st[x] != 2 || v3t_ov_par[x] != V3T_NONE || v3t_open != V3T_NONE {
        return 1;
    }
    if v3t_on[x] != 1 {
        return 1;
    }
    // what it changes is stamped with the epoch it makes, published last
    v3t_nst = wadd(v3t_epoch, 1);
    // forks of x first (they are off the path)
    let i = 0;
    while i < V3T_OV fuel V3T_OV {
        v3t_mark[i] = 0;
        if v3t_ov_st[i] == 2 && v3t_under(i, x) == 0 {
            v3t_mark[i] = 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < V3T_OV fuel V3T_OV {
        if v3t_mark[i] == 1 {
            v3t_free_slot(o, i);
        }
        i = i + 1;
    }
    v3t_collapse_a(o, x);
    v3t_collapse_s(o, x);
    v3t_on[x] = 0;
    v3t_free_slot(o, x);
    i = 0;
    while i < V3T_OV fuel V3T_OV {
        if v3t_ov_st[i] != 0 && v3t_ov_par[i] == x {
            v3t_ov_par[i] = V3T_NONE;
        }
        i = i + 1;
    }
    if v3t_tip == x {
        v3t_tip = V3T_NONE;
    }
    v3t_epoch = v3t_nst;
    if v3t_sepoch < v3t_epoch {
        v3t_store_set(o, v3t_epoch);
    }
    // before the epoch: a reader that pins it sees its wipes
    v3t_w(v3t_hd(), V3T_HDB, 24, v3t_wep);
    v3t_w(v3t_hd(), V3T_HDB, 0, v3t_epoch);
    return 0;
}

// Accounts: committed := slot x's versions (a wipe zeroes the account's
// slot entries first).
@pre(x < V3T_OV) fn v3t_collapse_a(o: V3Own, x: u64) -> u64 {
    let v = v3t_ov_ah[x];
    let n = 0;
    while v != 0 && n < V3T_AVMAX fuel V3T_AVMAX {
        let q = v3t_av(v);
        let e = v3t_r(q, V3T_AV, 8);
        let p = v3t_a(e);
        let w0 = v3t_sq_on(p, V3T_AE);
        v3t_w(p, V3T_AE, 80, v3t_r(q, V3T_AV, 48));
        v3t_w(p, V3T_AE, 88, v3t_r(q, V3T_AV, 56));
        v3t_cp32(p, V3T_AE, 96, q, V3T_AV, 64);
        v3t_cp32(p, V3T_AE, 128, q, V3T_AV, 96);
        v3t_cp32(p, V3T_AE, 160, q, V3T_AV, 128);
        if v3t_r(q, V3T_AV, 40) != 0 {
            v3t_wep = v3t_nst;
            v3t_w(p, V3T_AE, 192, 0);
            if v3t_r(p, V3T_AE, 200) > 0 {
                v3t_wipe_scan(o, e);
            }
        }
        v3t_sq_off(p, V3T_AE, w0, v3t_nst);
        v = v3t_r(q, V3T_AV, 24);
        n = n + 1;
    }
    return 0;
}

// Slots: committed := slot x's versions, unless written before their
// account's wipe in x. One walk (unless TL_D3_CFUSE=0): each version is
// unlinked and freed right after its collapse (v3t_free_versions then
// finds none), the next version's entry and the version after it are
// asked for ahead, and an account's storage mark and stamp are written
// once per run of its slots (the same values again otherwise: nothing
// else writes the account between them).
@pre(x < V3T_OV) fn v3t_collapse_s(o: V3Own, x: u64) -> u64 {
    let v = v3t_ov_sh[x];
    let n = 0;
    let la = 0;
    let fuse = 1;
    if v3t_cnofuse == 1 {
        fuse = 0;
    }
    while v != 0 && n < V3T_SVMAX fuel V3T_SVMAX {
        let q = v3t_sv(v);
        let nx = v3t_r(q, V3T_SV, 24);
        if fuse == 1 && nx != 0 {
            let qn = v3t_sv(nx);
            v3t_pf_se(v3t_r(qn, V3T_SV, 8));
            v3t_pf_sv(v3t_r(qn, V3T_SV, 24));
        }
        let e = v3t_r(q, V3T_SV, 8);
        let p = v3t_s(e);
        let a = v3t_r(p, V3T_SE, 24);
        let w = 0;
        if v3t_ov_nw[x] != 0 {
            w = v3t_awipe_in(a, x);
        }
        let w0 = v3t_sq_on(p, V3T_SE);
        if w == 0 || v3t_r(q, V3T_SV, 32) > w {
            v3t_cp32(p, V3T_SE, 128, q, V3T_SV, 40);
        }
        v3t_sq_off(p, V3T_SE, w0, v3t_nst);
        // its account's storage changed: its mark and stamp with it
        if fuse == 0 || a != la {
            let pa = v3t_a(a);
            let wa = v3t_sq_on(pa, V3T_AE);
            v3t_w(pa, V3T_AE, 192, 0);
            v3t_sq_off(pa, V3T_AE, wa, v3t_nst);
            la = a;
        }
        if fuse == 1 {
            v3t_sunlink(o, e, v);
            v3t_svfree1(o, v);
        }
        v = nx;
        n = n + 1;
    }
    if fuse == 1 {
        v3t_ov_sh[x] = 0;
        v3t_ov_ns[x] = 0;
    }
    return 0;
}

// Cache prefetches: slot entry e, slot version v (0: none).
fn v3t_pf_se(e: u64) -> u64 {
    if e == 0 || e > V3T_SMAX {
        return 0;
    }
    let p = v3t_s(e);
    prefetch(p);
    prefetch(wadd(p, 64));
    prefetch(wadd(p, 128));
    return 0;
}

fn v3t_pf_sv(v: u64) -> u64 {
    if v == 0 || v > V3T_SVMAX {
        return 0;
    }
    let q = v3t_sv(v);
    prefetch(q);
    prefetch(wadd(q, 64));
    return 0;
}

// Account entry a's wipe mark in slot x's version of it (0 none).
fn v3t_awipe_in(a: u64, x: u64) -> u64 {
    let v = v3t_r(v3t_a(a), V3T_AE, 8);
    let n = 0;
    while v != 0 && n < V3T_OV fuel V3T_OV {
        let q = v3t_av(v);
        if v3t_r(q, V3T_AV, 16) == x {
            return v3t_r(q, V3T_AV, 40);
        }
        v = v3t_r(q, V3T_AV, 0);
        n = n + 1;
    }
    return 0;
}

// Every slot entry of account entry a committed as zero (a committed wipe).
fn v3t_wipe_scan(o: V3Own, a: u64) -> u64 {
    v3t_n_wscan = wadd(v3t_n_wscan, 1);
    let i = 1;
    while i <= v3t_shw && i < V3T_SMAX fuel V3T_SMAX {
        let p = v3t_s(i);
        if (v3t_r(p, V3T_SE, 0) & 1) == 1 && v3t_r(p, V3T_SE, 24) == a {
            let w0 = v3t_sq_on(p, V3T_SE);
            v3t_z32(p, V3T_SE, 128);
            v3t_sq_off(p, V3T_SE, w0, v3t_nst);
        }
        i = i + 1;
    }
    return 0;
}

// --- overlay iteration --------------------------------------------------------------

fn v3t_ov_alist(x: u64) -> u64 {
    if x >= V3T_OV {
        return 0;
    }
    return v3t_ov_ah[x];
}

fn v3t_ov_slist(x: u64) -> u64 {
    if x >= V3T_OV {
        return 0;
    }
    return v3t_ov_sh[x];
}

fn v3t_ov_wipes(x: u64) -> u64 {
    if x >= V3T_OV {
        return 0;
    }
    return v3t_ov_nw[x];
}

fn v3t_ov_count(x: u64) -> u64 {
    if x >= V3T_OV {
        return 0;
    }
    return wadd(v3t_ov_na[x], v3t_ov_ns[x]);
}

fn v3t_av_next(v: u64) -> u64 {
    return v3t_r(v3t_av(v), V3T_AV, 24);
}

fn v3t_av_ent(v: u64) -> u64 {
    return v3t_r(v3t_av(v), V3T_AV, 8);
}

fn v3t_sv_next(v: u64) -> u64 {
    return v3t_r(v3t_sv(v), V3T_SV, 24);
}

fn v3t_sv_ent(v: u64) -> u64 {
    return v3t_r(v3t_sv(v), V3T_SV, 8);
}

// --- eviction ---------------------------------------------------------------------

// Buckets - 1 of index six (1 slots, 0 accounts).
fn v3t_ixbm(six: u64) -> u64 {
    let cap = v3t_acap;
    if six == 1 {
        cap = v3t_scap;
    }
    if cap < 16 {
        return v3t_halt(V3T_HALT);
    }
    return (cap >> 3) - 1;
}

// The lanes a fill may use in index six's buckets.
fn v3t_ixlim(six: u64) -> u64 {
    if six == 1 {
        return v3t_slim;
    }
    return v3t_alim;
}

// How many lanes of bucket b of index six hold a cell of tag t (those whose
// fingerprint the header matches: the cells of any other lane hold other
// tags).
fn v3t_bnt(six: u64, b: u64, t: u64) -> u64 {
    let x = wmul(b, 8);
    let mk = v3t_hmatch(v3t_ixr(six, x), v3t_fp(t));
    let n = 0;
    let j = 0;
    while j < 7 && mk != 0 fuel 7 {
        if (v3t_ixr(six, wadd(x, wadd(1, v3t_hlane(mk)))) >> 32) == t {
            n = wadd(n, 1);
        }
        mk = mk & wsub(mk, 1);
        j = j + 1;
    }
    return n;
}

// The cell of bucket b's first free lane below the lane limit, or V3T_NONE.
fn v3t_bfree(six: u64, b: u64) -> u64 {
    let fr = v3t_hmatch(v3t_ixr(six, wmul(b, 8)), 0);
    if fr == 0 || v3t_hlane(fr) >= v3t_ixlim(six) {
        return V3T_NONE;
    }
    return wadd(wmul(b, 8), 1 + v3t_hlane(fr));
}

// The cell of bucket b that names entry e, or V3T_NONE.
fn v3t_bfind_e(six: u64, b: u64, e: u64) -> u64 {
    let l = 0;
    while l < V3T_BL fuel 7 {
        let ci = wadd(wmul(b, 8), wadd(1, l));
        let c = v3t_ixr(six, ci);
        if c != 0 && (c & V3T_IDX) == e {
            return ci;
        }
        l = l + 1;
    }
    return V3T_NONE;
}

// The header of cell ci's bucket with ci's lane fingerprint f (0: empty).
fn v3t_hset(o: V3Own, six: u64, ci: u64, f: u64) -> u64 {
    let ln = ci & 7;
    if ln == 0 || f > 255 {
        return v3t_halt(V3T_HALT);
    }
    let sh = (ln - 1) * 8;
    let hi = wsub(ci, ln);
    let hd = v3t_ixr(six, hi);
    return v3t_ixw(o, six, hi, (hd & not(255 << sh)) | (f << sh));
}

// Bucket b's spill count one more (up 1) or one less (up 0); at 255 it
// stays (a probe then always reads the other bucket).
fn v3t_hspill(o: V3Own, six: u64, b: u64, up: u64) -> u64 {
    let hi = wmul(b, 8);
    let hd = v3t_ixr(six, hi);
    let n = hd >> 56;
    if n == 255 {
        return 0;
    }
    if up == 1 {
        n = n + 1;
    } else if n > 0 {
        n = n - 1;
    } else if v3t_canary != 15 {
        return v3t_halt(V3T_HALT);
    }
    return v3t_ixw(o, six, hi, (hd & 0x00FFFFFFFFFFFFFF) | (n << 56));
}

// The cell a fill of a new key of hash h takes in index six without moving
// a cell: a free lane (below the lane limit) of one of its two buckets that
// holds no cell of its tag, its home first; V3T_NONE when neither has one,
// V3T_NONE - 1 when both hold a cell of its tag (refused).
@insns(1343)
fn v3t_ix_free(six: u64, h: u64) -> u64 {
    let bm = v3t_ixbm(six);
    let t = v3t_tag(h);
    let b1 = h & bm;
    let b2 = v3t_alt(b1, t, bm);
    let ok = 0;
    if v3t_bnt(six, b1, t) == 0 {
        ok = 1;
        let c = v3t_bfree(six, b1);
        if c != V3T_NONE {
            return c;
        }
    }
    if v3t_bnt(six, b2, t) == 0 {
        ok = 1;
        let c = v3t_bfree(six, b2);
        if c != V3T_NONE {
            return c;
        }
    }
    if ok == 0 {
        return V3T_NONE - 1;
    }
    return V3T_NONE;
}

// The cell a fill of a new key of hash h takes in index six: v3t_ix_free's,
// else a lane v3t_ix_move frees (the move sequence then odd until
// v3t_ix_put writes the key); an overflow cell (v3t_st_slot, its number
// with V3T_STBIT) when both buckets hold a cell of its tag or no path frees
// a lane.
fn v3t_ix_slot(o: V3Own, six: u64, h: u64) -> u64 {
    let c = v3t_ix_free(six, h);
    if c < V3T_NONE - 1 {
        return c;
    }
    if c == V3T_NONE - 1 {
        return v3t_st_slot(six, h);
    }
    let bm = v3t_ixbm(six);
    let t = v3t_tag(h);
    let b1 = h & bm;
    let b2 = v3t_alt(b1, t, bm);
    let ok1 = 0;
    if v3t_bnt(six, b1, t) == 0 {
        ok1 = 1;
    }
    let ok2 = 0;
    if v3t_bnt(six, b2, t) == 0 {
        ok2 = 1;
    }
    let mc = v3t_ix_move(o, six, b1, b2, ok1, ok2, bm);
    if mc == V3T_NONE {
        return v3t_st_slot(six, h);
    }
    return mc;
}

// 1 when bucket y is node k's or one of its ancestors' (a path through a
// bucket twice would move a cell the search did not look at).
fn v3t_kq_anc(k: u64, y: u64) -> u64 {
    let x = k;
    let d = 0;
    while d < 8 fuel 8 {
        if x >= V3T_KQ {
            return 0;
        }
        if v3t_kq_b[x] == y {
            return 1;
        }
        x = v3t_kq_p[x];
        d = d + 1;
    }
    return 1;
}

// A lane of the new key's full buckets freed by moving cells (breadth
// first: each cell of a node's bucket to its other bucket, which must hold
// no cell of its tag; a node's bucket expanded only for the first 16
// nodes, so at most two moves from two homes), or V3T_NONE when no path
// frees one (nothing moved).
fn v3t_ix_move(o: V3Own, six: u64, b1: u64, b2: u64, ok1: u64, ok2: u64, bm: u64) -> u64 {
    let n = 0;
    if ok1 == 1 {
        v3t_kq_b[0] = b1;
        v3t_kq_p[0] = V3T_NONE;
        v3t_kq_l[0] = V3T_NONE;
        n = 1;
    }
    if ok2 == 1 && n < 2 {
        v3t_kq_b[n] = b2;
        v3t_kq_p[n] = V3T_NONE;
        v3t_kq_l[n] = V3T_NONE;
        n = n + 1;
    }
    let k = 0;
    while k < 16 && k < n fuel 16 {
        let b = v3t_kq_b[k];
        let l = 0;
        while l < V3T_BL fuel 7 {
            let ci = wadd(wmul(b, 8), wadd(1, l));
            let c = v3t_ixr(six, ci);
            if c != 0 {
                let tc = c >> 32;
                let y = v3t_alt(b, tc, bm);
                if v3t_kq_anc(k, y) == 0 && v3t_bnt(six, y, tc) == 0 {
                    let fc = v3t_bfree(six, y);
                    if fc != V3T_NONE {
                        return v3t_ix_chain(o, six, k, ci, fc);
                    }
                    if n < V3T_KQ {
                        v3t_kq_b[n] = y;
                        v3t_kq_p[n] = k;
                        v3t_kq_l[n] = ci;
                        n = n + 1;
                    }
                }
            }
            l = l + 1;
        }
        k = k + 1;
    }
    return V3T_NONE;
}

// The path to node k's cell ci, which moves to free cell fc: that cell
// first, then each parent's cell into the cell its child left, up to one
// of the key's buckets, whose cell (a copy of the one moved out of it) the
// key takes: the result. Every key stays in some cell all along; the move
// sequence is odd from here until v3t_ix_put.
fn v3t_ix_chain(o: V3Own, six: u64, k: u64, ci: u64, fc: u64) -> u64 {
    if v3t_mvo == 0 {
        v3t_mvo = 1;
        v3t_evmark(o);
        if v3t_garm != 0 {
            v3t_pt(8);
        }
    }
    v3t_n_mvc = wadd(v3t_n_mvc, 1);
    let dst = fc;
    let src = ci;
    let x = k;
    let d = 0;
    while d < 8 && x < V3T_KQ fuel 8 {
        v3t_ix_mv(o, six, src, dst);
        dst = src;
        if v3t_kq_p[x] == V3T_NONE {
            return dst;
        }
        src = v3t_kq_l[x];
        x = v3t_kq_p[x];
        d = d + 1;
    }
    return v3t_halt(V3T_HALT);
}

// The cell at src copied to dst (a free lane of its other bucket, or a lane
// whose cell the chain already moved on), then dst's fingerprint: leaving
// its home, the home's spill count one more first; coming home, one less
// after. Canary 15 (tests only): the move keeps the cell's bucket flag and
// spill counts as they were.
fn v3t_ix_mv(o: V3Own, six: u64, src: u64, dst: u64) -> u64 {
    let bm = v3t_ixbm(six);
    let c = v3t_ixr(six, src);
    if c == 0 {
        return v3t_halt(V3T_HALT);
    }
    let nc = c ^ V3T_CALT;
    if v3t_canary == 15 {
        nc = c;
    } else if (c & V3T_CALT) == 0 {
        v3t_hspill(o, six, (src >> 3) & bm, 1);
    }
    v3t_ixw(o, six, dst, nc);
    v3t_hset(o, six, dst, v3t_fp(c >> 32));
    if (c & V3T_CALT) != 0 && v3t_canary != 15 {
        v3t_hspill(o, six, (dst >> 3) & bm, 0);
    }
    v3t_n_mvs = wadd(v3t_n_mvs, 1);
    v3t_spin();
    return 0;
}

// Entry e of hash h into cell ci of index six (the miss's or v3t_ix_slot's
// choice): the cell, then its fingerprint, so a reader that sees the
// fingerprint finds the cell; in the key's other bucket, the home's spill
// count one more first. Ends the move sequence a chain opened.
fn v3t_ix_put(o: V3Own, six: u64, ci: u64, h: u64, e: u64) -> u64 {
    let bm = v3t_ixbm(six);
    let t = v3t_tag(h);
    let ln = ci & 7;
    // an overflow cell (V3T_STBIT, v3t_st_slot) takes no move, a bucket's
    // cell a lane
    let ov = (ci >> 63) & 1;
    if e == 0 || e > V3T_IDX || (ov == 1 && v3t_mvo != 0) || (ov == 0 && ln == 0) {
        return v3t_halt(V3T_HALT);
    }
    if ov == 1 {
        // no lane, header or move
        return v3t_cell_put(o, six, ci, (t << 32) | e);
    }
    let c = (t << 32) | e;
    let b = (ci >> 3) & bm;
    if b != (h & bm) {
        c = c | V3T_CALT;
        v3t_hspill(o, six, h & bm, 1);
        v3t_n_b2 = wadd(v3t_n_b2, 1);
    }
    // the cell, then its lane's fingerprint in the header: one line (ln is
    // 1 to 7 here)
    let sh = (wsub(ln, 1) & 7) * 8;
    if six == 1 && v3t_six != 0 {
        let ps = v3t_six + (b & 33554431) * 64;
        store64(ps + ln * 8, c);
        store64(ps, (load64(ps) & not(255 << sh)) | (v3t_fp(t) << sh));
    } else if six != 1 && v3t_aix != 0 {
        let pa = v3t_aix + (b & 4194303) * 64;
        store64(pa + ln * 8, c);
        store64(pa, (load64(pa) & not(255 << sh)) | (v3t_fp(t) << sh));
    } else {
        return v3t_halt(V3T_HALT);
    }
    v3t_ixg = wadd(v3t_ixg, 2);
    if v3t_mvo == 1 {
        if v3t_garm != 0 {
            v3t_pt(8);
        }
        v3t_mvo = 0;
        v3t_evmark(o);
    }
    return 0;
}

// v3t_ix_del in the overflow of index six (1: slots): its cell emptied by
// a backward shift, inside the move sequence (a forked reader's walk may
// meanwhile miss a key a shift moved behind it).
fn v3t_st_del(o: V3Own, six: u64, h: u64, e: u64) -> u64 {
    let i = v3t_sth(h) & 4095;
    let n = 0;
    let found = 0;
    while n < V3T_STC fuel V3T_STC {
        let c = v3t_r(v3t_stc(six, i), 8, 0);
        if c == 0 {
            break;
        }
        if (c & V3T_IDX) == e {
            found = 1;
            break;
        }
        i = (i + 1) & 4095;
        n = n + 1;
    }
    if found == 0 {
        return v3t_halt(V3T_HALT);
    }
    v3t_evmark(o);
    let hole = i;
    let j = (i + 1) & 4095;
    n = 0;
    while n < V3T_STC fuel V3T_STC {
        let c = v3t_r(v3t_stc(six, j), 8, 0);
        if c == 0 {
            break;
        }
        let ce = c & V3T_IDX;
        let ch = 0;
        if six == 1 {
            ch = v3t_r(v3t_s(ce), V3T_SE, 16);
        } else {
            ch = v3t_r(v3t_a(ce), V3T_AE, 16);
        }
        let home = v3t_sth(ch) & 4095;
        let dh = wsub(j, home) & 4095;
        let dj = wsub(j, hole) & 4095;
        if dh >= dj {
            v3t_ixg = wadd(v3t_ixg, 1);
            v3t_w(v3t_stc(six, hole), 8, 0, c);
            hole = j;
            v3t_spin();
        }
        j = (j + 1) & 4095;
        n = n + 1;
    }
    v3t_ixg = wadd(v3t_ixg, 1);
    v3t_w(v3t_stc(six, hole), 8, 0, 0);
    v3t_evmark(o);
    if six == 1 {
        v3t_sst_n = wsub(v3t_sst_n, 1);
        return v3t_w(v3t_hd(), V3T_HDB, 56, v3t_sst_n);
    }
    v3t_ast_n = wsub(v3t_ast_n, 1);
    return v3t_w(v3t_hd(), V3T_HDB, 48, v3t_ast_n);
}

// The largest distance of an overflow cell of index six from its home
// (0 when it is empty): every one is less than V3T_STP.
fn v3t_st_dmax(six: u64) -> u64 {
    let mx = 0;
    let i = 0;
    while i < V3T_STC fuel V3T_STC {
        let c = v3t_r(v3t_stc(six, i), 8, 0);
        if c != 0 {
            let ce = c & V3T_IDX;
            let ch = 0;
            if six == 1 {
                ch = v3t_r(v3t_s(ce), V3T_SE, 16);
            } else {
                ch = v3t_r(v3t_a(ce), V3T_AE, 16);
            }
            let d = wsub(i, v3t_sth(ch)) & 4095;
            if d > mx {
                mx = d;
            }
        }
        i = i + 1;
    }
    return mx;
}

// Index cell holding entry e of hash h emptied: its fingerprint, then the
// cell (a reader that saw the fingerprint finds an empty cell, or the
// entry, whose seqlock and key it checks); in the key's other bucket, the
// home's spill count one less. Nothing moves. An entry in neither bucket
// is in the overflow (v3t_st_del).
fn v3t_ix_del(o: V3Own, six: u64, h: u64, e: u64) -> u64 {
    let bm = v3t_ixbm(six);
    let b1 = h & bm;
    let ci = v3t_bfind_e(six, b1, e);
    if ci == V3T_NONE {
        ci = v3t_bfind_e(six, v3t_alt(b1, v3t_tag(h), bm), e);
    }
    if ci == V3T_NONE {
        return v3t_st_del(o, six, h, e);
    }
    let c = v3t_ixr(six, ci);
    v3t_hset(o, six, ci, 0);
    v3t_spin();
    v3t_ixw(o, six, ci, 0);
    if (c & V3T_CALT) != 0 && v3t_canary != 15 {
        v3t_hspill(o, six, b1, 0);
    }
    return 0;
}

// Index six's structure (tests, tiny indexes): how many lanes break it.
// A used lane: its fingerprint its tag's, its tag its entry's hash's, in
// the entry's home (V3T_CALT clear) or other bucket (set; the home's spill
// count then not 0), below the lane limit, the only lane of its bucket with
// its tag; an empty lane: fingerprint 0. And the spill counts add up to the
// lanes in their other bucket (one more when they do not).
fn v3t_ix_bad(six: u64) -> u64 {
    let bm = v3t_ixbm(six);
    let lim = v3t_ixlim(six);
    let bad = 0;
    let nalt = 0;
    let nsp = 0;
    let b = 0;
    while b <= bm && b < 33554432 fuel 33554432 {
        let hd = v3t_ixr(six, wmul(b, 8));
        nsp = wadd(nsp, hd >> 56);
        let l = 0;
        while l < V3T_BL fuel 7 {
            let c = v3t_ixr(six, wadd(wmul(b, 8), 1 + l));
            let fb = (hd >> (l * 8)) & 255;
            if c == 0 {
                if fb != 0 {
                    bad = wadd(bad, 1);
                }
            } else {
                let e = c & V3T_IDX;
                let eh = 0;
                if six == 1 && e != 0 && e <= V3T_SMAX {
                    eh = v3t_r(v3t_s(e), V3T_SE, 16);
                }
                if six != 1 && e != 0 && e <= V3T_AMAX {
                    eh = v3t_r(v3t_a(e), V3T_AE, 16);
                }
                let t = v3t_tag(eh);
                let home = eh & bm;
                let ok = 1;
                if e == 0 || (c >> 32) != t || fb != v3t_fp(t) || l >= lim || v3t_bnt(six, b, t) != 1 {
                    ok = 0;
                }
                if (c & V3T_CALT) == 0 && b != home {
                    ok = 0;
                }
                if (c & V3T_CALT) != 0 {
                    nalt = wadd(nalt, 1);
                    if b != v3t_alt(home, t, bm) || (v3t_ixr(six, wmul(home, 8)) >> 56) == 0 {
                        ok = 0;
                    }
                }
                if ok == 0 {
                    bad = wadd(bad, 1);
                }
            }
            l = l + 1;
        }
        b = b + 1;
    }
    if nsp != nalt {
        bad = wadd(bad, 1);
    }
    return bad;
}


// Index cell i (masked to the index) of index six (1 slots, 0 accounts),
// read or written straight from the index's span global (v3t_ixw: the
// index's generation one more).
fn v3t_ixr(six: u64, i: u64) -> u64 {
    if six == 1 {
        if v3t_six != 0 && v3t_scap != 0 {
            return load64(v3t_six + (i & (v3t_scap - 1) & 268435455) * 8);
        }
    } else if v3t_aix != 0 && v3t_acap != 0 {
        return load64(v3t_aix + (i & (v3t_acap - 1) & 33554431) * 8);
    }
    return v3t_halt(V3T_HALT);
}

fn v3t_ixw(o: V3Own, six: u64, i: u64, c: u64) -> u64 {
    v3t_ixg = wadd(v3t_ixg, 1);
    if six == 1 {
        if v3t_six != 0 && v3t_scap != 0 {
            store64(v3t_six + (i & (v3t_scap - 1) & 268435455) * 8, c);
            return 0;
        }
    } else if v3t_aix != 0 && v3t_acap != 0 {
        store64(v3t_aix + (i & (v3t_acap - 1) & 33554431) * 8, c);
        return 0;
    }
    return v3t_halt(V3T_HALT);
}

// Clean entries dropped (CLOCK: a referenced entry gets one more round)
// until at most abud accounts and sbud slots are held. Between blocks only
// (no block open): an entry with a version, or an account a slot entry
// names, stays. The entries evicted.
// Entries whose committed value changed at epoch lim - 1 or later are not
// evicted (0: no limit): disk3's stager (node/state_disk3_stx.tl) finalizes
// blocks after the table commits them, and the node reads the store at a
// view that holds every block before lim only.
// Published (header word 32) for forked readers whose store view lags the
// table (v3t_rd_lag_ok).
fn v3t_evict_lim(o: V3Own, lim: u64) -> u64 {
    v3t_evlim = lim;
    return v3t_w(v3t_hd(), V3T_HDB, 32, lim);
}

// The index's move sequence (header word 16) one more: odd while a fill
// moves cells (v3t_ix_move: a reader's probe may meanwhile miss a resident
// key, read in a bucket before it arrives and in the other after it left),
// even after it. Eviction moves no cell.
fn v3t_evmark(o: V3Own) -> u64 {
    v3t_evseq = wadd(v3t_evseq, 1);
    return v3t_w(v3t_hd(), V3T_HDB, 16, v3t_evseq);
}

// Eviction's pass count (header word 64) one more: odd while a pass may
// free entries, even after it; found-slot handles are stamped with it
// (v3t_hstamp), so a pass refuses every handle made before it.
fn v3t_hpass(o: V3Own) -> u64 {
    v3t_hpseq = wadd(v3t_hpseq, 1);
    return v3t_w(v3t_hd(), V3T_HDB, 64, v3t_hpseq);
}

fn v3t_evict(o: V3Own, abud: u64, sbud: u64) -> u64 {
    if v3t_open != V3T_NONE {
        return 0;
    }
    if v3t_sn <= sbud && v3t_an <= abud {
        return 0;
    }
    v3t_hpass(o);
    v3t_ev_pin_s = 0;
    v3t_ev_pin_a = 0;
    let gs = v3t_evict_ss(o, sbud);
    let got = wadd(gs, v3t_evict_aa(o, abud));
    v3t_hpass(o);
    v3t_ev_sig = 0;
    if v3t_sn > sbud || v3t_an > abud {
        v3t_ev_sig = v3t_ev_sig_now(abud, sbud);
    }
    return got;
}

// v3t_evict between blocks, skipped when the latest pass ended over budget
// and nothing that could unpin an entry moved since: a pass that ends over
// budget walked the over-budget kind's slab twice (the first round cleared
// every reference mark) and kept only pinned entries and ones referenced
// again since, so another pass at the same epoch, eviction limit,
// hand-backs, versions, entry counts and budgets would walk it twice for
// at most those. A hit's reference mark (v3t_aget, v3t_sget) is not in the
// signature: such an entry waits for the next commit's pass, as CLOCK
// would keep it one more round. 0 when skipped.
fn v3t_evict_idle(o: V3Own, abud: u64, sbud: u64) -> u64 {
    if v3t_ev_sig != 0 && v3t_ev_sig_now(abud, sbud) == v3t_ev_sig {
        v3t_n_ev_skip = wadd(v3t_n_ev_skip, 1);
        return 0;
    }
    return v3t_evict(o, abud, sbud);
}

// What a pass's outcome depends on besides reference marks, folded into a
// word (never 0): the epoch, eviction's limit, the hand-backs, the versions,
// the entries held and the budgets.
@total fn v3t_ev_sig_now(abud: u64, sbud: u64) -> u64 {
    let h = wmul(wadd(v3t_epoch, 0x9E3779B97F4A7C15), 0xBF58476D1CE4E5B9);
    h = wmul(h ^ wadd(v3t_evlim, 1), 0x94D049BB133111EB);
    h = wmul(h ^ wadd(v3t_n_xorel, 2), 0xBF58476D1CE4E5B9);
    h = wmul(h ^ wadd(v3t_avn, 3), 0x94D049BB133111EB);
    h = wmul(h ^ wadd(v3t_svn, 4), 0xBF58476D1CE4E5B9);
    h = wmul(h ^ wadd(v3t_an, 5), 0x94D049BB133111EB);
    h = wmul(h ^ wadd(v3t_sn, 6), 0xBF58476D1CE4E5B9);
    h = wmul(h ^ wadd(abud, 7), 0x94D049BB133111EB);
    h = wmul(h ^ wadd(sbud, 8), 0xBF58476D1CE4E5B9);
    return h | 1;
}

fn v3t_evict_ss(o: V3Own, sbud: u64) -> u64 {
    let got = 0;
    let steps = 0;
    let lim = wmul(v3t_shw, 2);
    while v3t_sn > sbud && v3t_shw > 0 && steps < lim && steps < V3T_SMAX2 fuel V3T_SMAX2 {
        let e = wadd(v3t_shand, 1);
        if e > v3t_shw || e > V3T_SMAX {
            e = 1;
        }
        v3t_shand = e;
        let r = v3t_evict_s1(o, e);
        if r == 1 {
            got = wadd(got, 1);
        }
        if r == 2 && steps < v3t_shw {
            v3t_ev_pin_s = wadd(v3t_ev_pin_s, 1);
        }
        steps = steps + 1;
    }
    v3t_n_ssteps = wadd(v3t_n_ssteps, steps);
    return got;
}

fn v3t_evict_aa(o: V3Own, abud: u64) -> u64 {
    let got = 0;
    let k = 0;
    let lim2 = wmul(v3t_ahw, 2);
    while v3t_an > abud && v3t_ahw > 0 && k < lim2 && k < V3T_AMAX2 fuel V3T_AMAX2 {
        let f = wadd(v3t_ahand, 1);
        if f > v3t_ahw || f > V3T_AMAX {
            f = 1;
        }
        v3t_ahand = f;
        let r = v3t_evict_a1(o, f);
        if r == 1 {
            got = wadd(got, 1);
        }
        if r == 2 && k < v3t_ahw {
            v3t_ev_pin_a = wadd(v3t_ev_pin_a, 1);
        }
        k = k + 1;
    }
    return got;
}

// Slot entry e evicted when clean and not referenced since the last round
// (a referenced one loses its mark): 1 when it was, 2 when it is pinned
// (a version, the xe mark, a stamp at eviction's limit), 0 when free or
// referenced.
fn v3t_evict_s1(o: V3Own, e: u64) -> u64 {
    let p = v3t_s(e);
    let fl = v3t_r(p, V3T_SE, 0);
    if (fl & 1) == 0 {
        return 0;
    }
    if v3t_r(p, V3T_SE, 8) != 0 && v3t_canary != 3 {
        return 2;
    }
    if (fl & V3T_XO) != 0 && v3t_canary != 11 {
        return 2;
    }
    if v3t_evlim != 0 && (fl >> 28) >= v3t_evlim {
        return 2;
    }
    if (fl & 2) == 2 {
        v3t_w(p, V3T_SE, 0, fl & 0xFFFFFFFFFFFFFFFD);
        return 0;
    }
    v3t_ix_del(o, 1, v3t_r(p, V3T_SE, 16), e);
    let pa = v3t_a(v3t_r(p, V3T_SE, 24));
    v3t_w(pa, V3T_AE, 200, wsub(v3t_r(pa, V3T_AE, 200), 1));
    v3t_sq_put(p, V3T_SE, fl, 0, 0);
    v3t_w(p, V3T_SE, 8, v3t_sfree);
    v3t_sfree = e;
    if v3t_sn > 0 {
        v3t_sn = v3t_sn - 1;
    }
    v3t_n_evict_s = wadd(v3t_n_evict_s, 1);
    return 1;
}

// Account entry e as v3t_evict_s1 (slot entries naming it pin it too).
fn v3t_evict_a1(o: V3Own, e: u64) -> u64 {
    let p = v3t_a(e);
    let fl = v3t_r(p, V3T_AE, 0);
    if (fl & 1) == 0 {
        return 0;
    }
    if v3t_r(p, V3T_AE, 8) != 0 || v3t_r(p, V3T_AE, 200) != 0 {
        return 2;
    }
    if (fl & V3T_XO) != 0 && v3t_canary != 11 {
        return 2;
    }
    if v3t_evlim != 0 && (fl >> 28) >= v3t_evlim {
        return 2;
    }
    if (fl & 2) == 2 {
        v3t_w(p, V3T_AE, 0, fl & 0xFFFFFFFFFFFFFFFD);
        return 0;
    }
    v3t_ix_del(o, 0, v3t_r(p, V3T_AE, 16), e);
    v3t_sq_put(p, V3T_AE, fl, 0, 0);
    v3t_w(p, V3T_AE, 216, v3t_afree);
    v3t_afree = e;
    if v3t_an > 0 {
        v3t_an = v3t_an - 1;
    }
    v3t_n_evict_a = wadd(v3t_n_evict_a, 1);
    return 1;
}

// The store is about to finalize the block the next commit makes (before
// v2_finalize): its epoch, published, runs one ahead of the table's until
// v3t_commit1.
fn v3t_store_ahead(o: V3Own) -> u64 {
    return v3t_store_set(o, wadd(v3t_epoch, 1));
}

fn v3t_store_set(o: V3Own, ep: u64) -> u64 {
    v3t_sepoch = ep;
    return v3t_w(v3t_hd(), V3T_HDB, 8, ep);
}

// --- xe-owned entries (node/state_disk3_xe.tl; docs/engine/disk3.md section 13) ------
// In xe mode the execution engine's arenas hold the tip of every key it
// loaded (node/state_disk3_xe.tl d3_fill_ahead), so from xe's first write
// to the key until it hands the key back (d3_release, once the stager
// finalized its last write) the entry's committed value is stale. The entry
// carries the xe mark (word 0 bit 4, V3T_XO) meanwhile:
//   - eviction never drops a marked entry (v3t_evict_s1 / v3t_evict_a1);
//   - a forked reader takes it as a miss (v3t_rd_a / v3t_rd_s) answered by
//     the store at its pinned epoch exactly: v3t_rd_lag_need asks a
//     lagging reader for the view at ev itself after such a probe, since
//     xe's writes are in no entry and the lag rule's "a key not resident
//     last changed below eviction's limit" does not hold for them;
//   - marking a slot entry makes its account's stored-storage mark unknown
//     (1 -> 0): xe may write the account's storage, so an empty mark would
//     answer the account's other slots zero without the store;
//   - the hand-back (v3t_xo_rel_a / v3t_xo_rel_s) writes the final committed
//     value, clears the mark and stamps the table's epoch (at least the
//     epoch of the key's last write, which committed before the release).
// The table's epoch moves at xe's commits (v3t_xe_commit; xe mode makes no
// overlay slots here), and a committed destroy zeroes the account's
// resident slot entries (v3t_xe_wipe, before that commit).

@total fn v3t_xo_a(e: u64) -> u64 {
    return (v3t_r(v3t_a(e), V3T_AE, 0) & V3T_XO) >> 4;
}

@total fn v3t_xo_s(e: u64) -> u64 {
    return (v3t_r(v3t_s(e), V3T_SE, 0) & V3T_XO) >> 4;
}

@total fn v3t_xo_n() -> u64 {
    return v3t_n_xo;
}

// Entry p (n bytes) marked xe-owned, its committed value and stamp kept: 1,
// or 0 when it already was.
@span(p, n) fn v3t_xo_set(o: V3Own, p: u64, n: u64) -> u64 {
    if (v3t_r(p, n, 0) & V3T_XO) != 0 {
        return 0;
    }
    let w0 = v3t_sq_on(p, n);
    v3t_sq_put(p, n, w0, (w0 & V3T_FLM) | V3T_XO, w0 >> V3T_STS);
    v3t_n_xo = wadd(v3t_n_xo, 1);
    return 1;
}

fn v3t_xo_mark_a(o: V3Own, e: u64) -> u64 {
    return v3t_xo_set(o, v3t_a(e), V3T_AE);
}

fn v3t_xo_mark_s(o: V3Own, e: u64) -> u64 {
    let a = v3t_r(v3t_s(e), V3T_SE, 24);
    if v3t_asrne(a) == 1 {
        v3t_aset_srne(o, a, 0);
    }
    return v3t_xo_set(o, v3t_s(e), V3T_SE);
}

// The mark cleared (it ends the change v3t_sq_on began: w0).
@span(p, n) fn v3t_xo_end(p: u64, n: u64, w0: u64) -> u64 {
    v3t_sq_put(p, n, w0, w0 & V3T_FLM & 7, v3t_epoch);
    v3t_n_xorel = wadd(v3t_n_xorel, 1);
    if v3t_n_xo > 0 {
        v3t_n_xo = v3t_n_xo - 1;
    }
    return 0;
}

// Account entry e handed back by xe with its final committed state (exists
// 0: absent, the rest ignored): 0, or 1 when it was not xe-owned (nothing
// changed).
@span(bal, 32, ch, 32, cc, 32) fn v3t_xo_rel_a(o: V3Own, e: u64, exists: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    let p = v3t_a(e);
    if (v3t_r(p, V3T_AE, 0) & V3T_XO) == 0 {
        return 1;
    }
    let w0 = v3t_sq_on(p, V3T_AE);
    if exists == 1 {
        v3t_w(p, V3T_AE, 80, 1);
        v3t_w(p, V3T_AE, 88, nonce);
        v3t_cp32(p, V3T_AE, 96, bal, 32, 0);
        v3t_cp32(p, V3T_AE, 128, ch, 32, 0);
        v3t_cp32(p, V3T_AE, 160, cc, 32, 0);
    } else {
        v3t_w(p, V3T_AE, 80, 0);
        v3t_w(p, V3T_AE, 88, 0);
        v3t_z32(p, V3T_AE, 96);
        v3t_z32(p, V3T_AE, 128);
        v3t_z32(p, V3T_AE, 160);
    }
    return v3t_xo_end(p, V3T_AE, w0);
}

// Slot entry e handed back with its final committed value: as v3t_xo_rel_a.
@span(val, 32) fn v3t_xo_rel_s(o: V3Own, e: u64, val: u64) -> u64 {
    let p = v3t_s(e);
    if (v3t_r(p, V3T_SE, 0) & V3T_XO) == 0 {
        return 1;
    }
    let w0 = v3t_sq_on(p, V3T_SE);
    v3t_cp32(p, V3T_SE, 128, val, 32, 0);
    return v3t_xo_end(p, V3T_SE, w0);
}

// Account entry a destroyed by the xe block the next v3t_xe_commit (or
// v3t_commit1) commits: every resident slot entry of it committed as zero
// (xe-owned ones too: xe hands them back with their values), its storage
// mark unknown, the wipe published with that commit.
fn v3t_xe_wipe(o: V3Own, a: u64) -> u64 {
    v3t_nst = wadd(v3t_epoch, 1);
    v3t_wep = v3t_nst;
    let pa = v3t_a(a);
    let wa = v3t_sq_on(pa, V3T_AE);
    v3t_w(pa, V3T_AE, 192, 0);
    v3t_sq_off(pa, V3T_AE, wa, wa >> V3T_STS);
    if v3t_r(pa, V3T_AE, 200) > 0 {
        v3t_wipe_scan(o, a);
    }
    return 0;
}

// An xe block committed (no overlay slot here): the table's epoch one
// more, published after its wipes (as v3t_commit1).
fn v3t_xe_commit(o: V3Own) -> u64 {
    v3t_nst = wadd(v3t_epoch, 1);
    v3t_epoch = v3t_nst;
    if v3t_sepoch < v3t_epoch {
        v3t_store_set(o, v3t_epoch);
    }
    v3t_w(v3t_hd(), V3T_HDB, 24, v3t_wep);
    v3t_w(v3t_hd(), V3T_HDB, 0, v3t_epoch);
    return v3t_epoch;
}

// A forked reader: no xe-owned entry met from here on (before a probe whose
// miss a lagging view may answer: v3t_rd_lag_need).
@total fn v3t_rd_xo_clear() -> u64 {
    v3t_rd_xo = 0;
    return 0;
}

// --- batched probes ------------------------------------------------------------------
// v3t_afind_many / v3t_sfind_many: a list of keys found (never filled) in
// groups of V3T_BG. Each group hashes its keys, loads every key's home
// index cell, then the first word of each entry those cells name (loads
// that do not depend on one another, so a core keeps the group's DRAM
// misses in flight together, docs/engine/microbench.md: 16 at ~8 ns each
// against ~115 ns for one), and only then probes each key as v3t_afind /
// v3t_sfind does, over lines now in cache. The answers are the single
// probes' by construction (the probes are those functions); the loads
// before them only warm. tests/store/v3_rt.sh compares the two on every
// key of its model.

const V3T_BG = 16;
const V3T_BMAX = 16777216;               // keys in one call at most
const V3T_BGN = 1048576;                 // groups in one call at most (V3T_BMAX / V3T_BG)
var v3t_bh: [u64; 16];
var v3t_bw: u64;                         // the warming loads' sum (kept, so no load is dropped)

// Group k0..k0+m of the keys warmed: the cells of their home buckets whose
// fingerprint matches, then the entries the cells name. kind 1 accounts (20-byte keys), 2 slots (52: addr20 |
// slot32); keys of kb bytes each.
@insns(4476)
@span(keys, kn) fn v3t_bwarm(kind: u64, keys: u64, kn: u64, kb: u64, k0: u64, m: u64) -> u64 {
    let w = v3t_bw;
    let k = 0;
    while k < m && k < V3T_BG fuel V3T_BG {
        let off = wmul(wadd(k0, k), kb);
        if kind == 1 {
            v3t_bh[k] = v3t_ahash(mpt_sl(keys, kn, off, 20));
        } else {
            let kp = mpt_sl(keys, kn, off, 52);
            v3t_bh[k] = v3t_shash(mpt_sl(kp, 52, 0, 20), mpt_sl(kp, 52, 20, 32));
        }
        k = k + 1;
    }
    k = 0;
    while k < m && k < V3T_BG fuel V3T_BG {
        let c = 0;
        if kind == 1 {
            c = v3t_ahome_h(v3t_bh[k]);
        } else {
            c = v3t_shome_h(v3t_bh[k]);
        }
        // the cell's entry index, reused below (0: an empty cell)
        v3t_bh[k] = c & V3T_IDX;
        k = k + 1;
    }
    k = 0;
    while k < m && k < V3T_BG fuel V3T_BG {
        let e = v3t_bh[k];
        if kind == 1 && v3t_aslab != 0 && e != 0 && e <= V3T_AMAX {
            w = wadd(w, load64(v3t_aslab + (e - 1) * 224 + 24));
        }
        if kind == 2 && v3t_sslab != 0 && e != 0 && e <= V3T_SMAX {
            w = wadd(w, load64(v3t_sslab + (e - 1) * 160 + 64));
        }
        k = k + 1;
    }
    v3t_bw = w;
    return 0;
}

// Warming loads for a caller that knows its keys ahead (the nonce feeder's
// adoption, node/state_disk3_hot.tl): v3t_shome loads the home bucket of
// (addr, slot) (v3t_shome_h: and prefetches the other when the home
// spilled) and returns its first fingerprint-matching cell, v3t_swent loads the first key word of
// the entry a cell names. A caller loads the homes of a group of keys,
// then their entries, then probes each (v3t_sfind), so the group's misses
// are in flight together; no answer depends on them.
@span(addr, 20, slot, 32) fn v3t_shome(addr: u64, slot: u64) -> u64 {
    return v3t_shome_h(v3t_shash(addr, slot));
}

// The address of hash h's home bucket line in the slot index (0 before
// v3t_init): what a first-stage prefetch warms.
fn v3t_shome_px(h: u64) -> u64 {
    if v3t_six == 0 || v3t_scap < 16 {
        return 0;
    }
    return v3t_six + (h & ((v3t_scap >> 3) - 1) & 33554431) * 64;
}

// The warming load of hash h's slot-index buckets, the one helper every
// caller that warms ahead of a probe goes through (v3t_shome, the nonce
// feeder's adoption; v3t_sprefetch's second stage; v3t_bwarm): the home
// line's header, a prefetch of the other bucket's line only when the
// home's spill count is not 0 (a key of this home may live there), and the
// home's first fingerprint-matching cell, loaded from the same line (0:
// none, or before v3t_init).
@insns(90)
fn v3t_shome_h(h: u64) -> u64 {
    if v3t_six == 0 || v3t_scap < 16 {
        return 0;
    }
    let bm = (v3t_scap >> 3) - 1;
    let px = v3t_six + (h & bm & 33554431) * 64;
    let hd = load64(px);
    let t = v3t_tag(h);
    if (hd >> 56) != 0 {
        prefetch(v3t_six + (v3t_alt(h & bm, t, bm) & 33554431) * 64);
    }
    let mk = v3t_hmatch(hd, v3t_fp(t));
    if mk == 0 {
        return 0;
    }
    return load64(px + ((wmul((mk & wsub(0, mk)) >> 7, 0x0810182028303840) >> 56) & 56));
}

// v3t_shome_h's for the account index (v3t_bwarm).
@insns(90)
fn v3t_ahome_h(h: u64) -> u64 {
    if v3t_aix == 0 || v3t_acap < 16 {
        return 0;
    }
    let bm = (v3t_acap >> 3) - 1;
    let px = v3t_aix + (h & bm & 4194303) * 64;
    let hd = load64(px);
    let t = v3t_tag(h);
    if (hd >> 56) != 0 {
        prefetch(v3t_aix + (v3t_alt(h & bm, t, bm) & 4194303) * 64);
    }
    let mk = v3t_hmatch(hd, v3t_fp(t));
    if mk == 0 {
        return 0;
    }
    return load64(px + ((wmul((mk & wsub(0, mk)) >> 7, 0x0810182028303840) >> 56) & 56));
}

@insns(34)
fn v3t_swent(c: u64) -> u64 {
    let e = c & V3T_IDX;
    if v3t_sslab != 0 && e != 0 && e <= V3T_SMAX {
        v3t_bw = wadd(v3t_bw, load64(v3t_sslab + (e - 1) * 160 + 64));
    }
    return 0;
}

// The account entries of the kn / 20 addresses at keys (packed) into out
// (on bytes, a word each: the entry, 0 when not resident): how many were
// found.
@span(keys, kn, out, on) fn v3t_afind_many(keys: u64, kn: u64, out: u64, on: u64) -> u64 {
    let n = kn / 20;
    if n > V3T_BMAX || on / 8 < n {
        return v3t_halt(V3T_HALT);
    }
    let got = 0;
    // group g holds keys g * V3T_BG on: a constant step, so the loop's
    // trip bound is V3T_BGN (the checker's, tl0c/cost.tl)
    let ng = (n + V3T_BG - 1) / V3T_BG;
    let g = 0;
    while g < ng && g < V3T_BGN fuel V3T_BGN {
        let k0 = g * V3T_BG;
        let m = 0;
        if n > k0 {
            m = n - k0;
        }
        if m > V3T_BG {
            m = V3T_BG;
        }
        v3t_bwarm(1, keys, kn, 20, k0, m);
        let k = 0;
        while k < m fuel V3T_BG {
            let e = v3t_afind(mpt_sl(keys, kn, wmul(wadd(k0, k), 20), 20));
            if v3t_canary == 6 && k == 0 {
                e = 0;
            }
            v3t_w(out, on, wmul(wadd(k0, k), 8), e);
            if e != 0 {
                got = wadd(got, 1);
            }
            k = k + 1;
        }
        g = g + 1;
    }
    return got;
}

// The slot entries of the kn / 52 keys at keys (each addr20 | slot32)
// into out (on bytes, a word each, 0 not resident): how many were found.
@span(keys, kn, out, on) fn v3t_sfind_many(keys: u64, kn: u64, out: u64, on: u64) -> u64 {
    let n = kn / 52;
    if n > V3T_BMAX || on / 8 < n {
        return v3t_halt(V3T_HALT);
    }
    let got = 0;
    // v3t_afind_many's groups
    let ng = (n + V3T_BG - 1) / V3T_BG;
    let g = 0;
    while g < ng && g < V3T_BGN fuel V3T_BGN {
        let k0 = g * V3T_BG;
        let m = 0;
        if n > k0 {
            m = n - k0;
        }
        if m > V3T_BG {
            m = V3T_BG;
        }
        // warm: hashes, home buckets' matching cells, the entries they name
        let w = 0;
        while w < m && w < V3T_BG fuel V3T_BG {
            let kq = mpt_sl(keys, kn, wmul(wadd(k0, w), 52), 52);
            v3t_bh[w] = v3t_shash(mpt_sl(kq, 52, 0, 20), mpt_sl(kq, 52, 20, 32));
            w = w + 1;
        }
        w = 0;
        while w < m && w < V3T_BG fuel V3T_BG {
            v3t_bh[w] = v3t_shome_h(v3t_bh[w]);
            w = w + 1;
        }
        w = 0;
        while w < m && w < V3T_BG fuel V3T_BG {
            v3t_swent(v3t_bh[w]);
            w = w + 1;
        }
        let k = 0;
        while k < m fuel V3T_BG {
            let kp = mpt_sl(keys, kn, wmul(wadd(k0, k), 52), 52);
            let e = v3t_sfind(mpt_sl(kp, 52, 0, 20), mpt_sl(kp, 52, 20, 32));
            v3t_w(out, on, wmul(wadd(k0, k), 8), e);
            if e != 0 {
                got = wadd(got, 1);
            }
            k = k + 1;
        }
        g = g + 1;
    }
    return got;
}

// --- forked readers (see the top) ----------------------------------------------------
// A process forked after v3t_init; none of these writes.

// The published epoch: a view to pin.
fn v3t_rd_epoch() -> V3Epoch {
    return v3t_r(v3t_hd(), V3T_HDB, 0);
}

// After the store answered a miss from a view taken after pinning ev
// (finalized layers only): 1 when that answer is the committed value at
// ev (no block past ev was finalized yet), else 0 (pin a newer view and
// read again).
fn v3t_rd_miss_ok(ev: u64) -> u64 {
    if v3t_canary == 5 {
        return 1;
    }
    if v3t_r(v3t_hd(), V3T_HDB, 8) != ev {
        return 0;
    }
    return 1;
}

// The committed account addr at view ev into out (128 bytes): exists @0,
// nonce @8, balance @16, code hash @48, cc @80, the stored storage's mark
// @112 (0 unknown, 1 empty, 2 not). 1 found; 0 not found (read the store,
// then v3t_rd_miss_ok); 2 the view is older than its value (pin a newer
// one); 3 it changed under the copy (read again).
@span(addr, 20, out, 128) fn v3t_rd_a(addr: u64, out: u64, ev: u64) -> u64 {
    let h = v3t_ahash(addr);
    let t = v3t_tag(h);
    let f = v3t_fp(t);
    let bm = v3t_ixbm(0);
    let x = (h & bm) << 3;
    let q = 0;
    while q < 2 fuel 2 {
        let hd = v3t_r(v3t_aixc(x), 8, 0);
        v3t_spin();
        let mk = v3t_hmatch(hd, f);
        let j = 0;
        while j < 7 && mk != 0 fuel 7 {
            let c = v3t_r(v3t_aixc(wadd(x, wadd(1, v3t_hlane(mk)))), 8, 0);
            mk = mk & wsub(mk, 1);
            let r = v3t_rd_a1(c, t, addr, out, ev);
            if r != 255 {
                return r;
            }
            j = j + 1;
        }
        // the home's spill count, from the header read above
        if (hd >> 56) == 0 {
            break;
        }
        x = v3t_alt(x >> 3, t, bm) << 3;
        q = q + 1;
    }
    // the overflow, while it holds entries (header word 48)
    if v3t_r(v3t_hd(), V3T_HDB, 48) == 0 || v3t_canary == 16 {
        return 0;
    }
    let i = v3t_sth(h);
    let n = 0;
    while n < V3T_STP fuel V3T_STP {
        let c = v3t_r(v3t_stc(0, i), 8, 0);
        if c == 0 {
            return 0;
        }
        let r = v3t_rd_a1(c, t, addr, out, ev);
        if r != 255 {
            return r;
        }
        v3t_spin();
        i = wadd(i, 1);
        n = n + 1;
    }
    return 0;
}

// v3t_rd_a's cell c (an index or overflow cell): 255 when it names no
// entry of addr, else v3t_rd_a's answer.
@span(addr, 20, out, 128) fn v3t_rd_a1(c: u64, tag: u64, addr: u64, out: u64, ev: u64) -> u64 {
    let e = c & V3T_IDX;
    if (c >> 32) != tag || e == 0 || e > V3T_AMAX {
        return 255;
    }
    let p = v3t_a(e);
    let w1 = v3t_r(p, V3T_AE, 0);
    if (w1 & 1) == 0 || v3t_aeq(p, V3T_AE, 24, addr) == 0 {
        return 255;
    }
    if (w1 & V3T_XO) != 0 && v3t_canary != 12 {
        // xe holds its value: the store's at the pinned epoch
        v3t_rd_xo = 1;
        return 0;
    }
    if v3t_garm != 0 {
        v3t_pt(2);
    }
    v3t_w(out, 128, 0, v3t_r(p, V3T_AE, 80));
    v3t_w(out, 128, 8, v3t_r(p, V3T_AE, 88));
    v3t_cp32(out, 128, 16, p, V3T_AE, 96);
    v3t_cp32(out, 128, 48, p, V3T_AE, 128);
    v3t_cp32(out, 128, 80, p, V3T_AE, 160);
    v3t_w(out, 128, 112, v3t_r(p, V3T_AE, 192));
    return v3t_rd_end(w1, v3t_r(p, V3T_AE, 0), ev);
}

// The committed slot (addr, slot) at view ev into out32: as v3t_rd_a.
@span(addr, 20, slot, 32, out32, 32) fn v3t_rd_s(addr: u64, slot: u64, out32: u64, ev: u64) -> u64 {
    let h = v3t_shash(addr, slot);
    let t = v3t_tag(h);
    let f = v3t_fp(t);
    let bm = v3t_ixbm(1);
    let x = (h & bm) << 3;
    let q = 0;
    while q < 2 fuel 2 {
        let hd = v3t_r(v3t_sixc(x), 8, 0);
        v3t_spin();
        let mk = v3t_hmatch(hd, f);
        let j = 0;
        while j < 7 && mk != 0 fuel 7 {
            let c = v3t_r(v3t_sixc(wadd(x, wadd(1, v3t_hlane(mk)))), 8, 0);
            mk = mk & wsub(mk, 1);
            let r = v3t_rd_s1(c, t, addr, slot, out32, ev);
            if r != 255 {
                return r;
            }
            j = j + 1;
        }
        // the home's spill count, from the header read above
        if (hd >> 56) == 0 {
            break;
        }
        x = v3t_alt(x >> 3, t, bm) << 3;
        q = q + 1;
    }
    // the overflow, while it holds entries (header word 56)
    if v3t_r(v3t_hd(), V3T_HDB, 56) == 0 || v3t_canary == 16 {
        return 0;
    }
    let i = v3t_sth(h);
    let n = 0;
    while n < V3T_STP fuel V3T_STP {
        let c = v3t_r(v3t_stc(1, i), 8, 0);
        if c == 0 {
            return 0;
        }
        let r = v3t_rd_s1(c, t, addr, slot, out32, ev);
        if r != 255 {
            return r;
        }
        v3t_spin();
        i = wadd(i, 1);
        n = n + 1;
    }
    return 0;
}

// v3t_rd_s's cell c: 255 when it names no entry of (addr, slot), else
// v3t_rd_s's answer.
@span(addr, 20, slot, 32, out32, 32) fn v3t_rd_s1(c: u64, tag: u64, addr: u64, slot: u64, out32: u64, ev: u64) -> u64 {
    let e = c & V3T_IDX;
    if (c >> 32) != tag || e == 0 || e > V3T_SMAX {
        return 255;
    }
    let p = v3t_s(e);
    let w1 = v3t_r(p, V3T_SE, 0);
    if (w1 & 1) == 0 || v3t_eq32(p, V3T_SE, 64, slot, 32, 0) == 0 || v3t_aeq(p, V3T_SE, 32, addr) == 0 {
        return 255;
    }
    if (w1 & V3T_XO) != 0 && v3t_canary != 12 {
        v3t_rd_xo = 1;
        return 0;
    }
    v3t_cp32(out32, 32, 0, p, V3T_SE, 128);
    return v3t_rd_end(w1, v3t_r(p, V3T_SE, 0), ev);
}

// A copy between words w1 and w2 of its entry: 1 it holds at view ev, 2
// the view is too old, 3 it was torn.
@total fn v3t_rd_end(w1: u64, w2: u64, ev: u64) -> u64 {
    if v3t_canary != 4 && ((w1 & V3T_BUSY) != 0 || ((w1 ^ w2) & V3T_SQM) != 0) {
        return 3;
    }
    if (w1 >> V3T_STS) > ev {
        return 2;
    }
    return 1;
}

// --- forked readers whose store view lags the table (node/state_disk3_rd.tl
// TL_D3R_LAG) ---------------------------------------------------------------------
// A reader that pins the table's epoch ev but answers a miss from a store
// view behind it (the stager finalizes blocks after the table commits them,
// node/state_disk3_stx.tl) waits for nobody: the miss is the committed value
// at ev when no block in (view, ev] changed the key. Every key a committed
// block changes is resident at the commit (it has a version), and eviction
// drops only entries stamped below its limit (v3t_evict_lim, published at
// 32), so a key the probe did not find last changed below that limit; the
// view holds every block up to d, so the answer holds when the limit - 1 <= d,
// the probe saw every resident key (the index's move sequence, published at
// 16, even and unchanged around the probe and the store read: a fill's move
// chain moves cells), the view holds no block past ev (u <= ev; else pin newer),
// and, for a slot, no wipe committed in (d, ev] (published at 24: a committed
// destroy changes slots that were never resident).

// The move sequence before such a probe: even (waits while a fill's move
// chain runs: a few cells).
fn v3t_rd_evseq() -> u64 {
    let s = v3t_r(v3t_hd(), V3T_HDB, 16);
    let it = 0;
    while (s & 1) == 1 && v3t_canary != 8 && v3t_canary != 14 && it < 100000000 fuel 100000000 {
        if v3t_garm != 0 {
            v3t_pt(4);
        }
        v3t_rd_nap();
        s = v3t_r(v3t_hd(), V3T_HDB, 16);
        it = it + 1;
    }
    if (s & 1) == 1 && v3t_canary != 8 && v3t_canary != 14 {
        return v3t_halt(V3T_HALT);
    }
    return s;
}

// nanosleep(2) of 20 us, its timespec in its own 16-byte v3t_ts (checked:
// tl0c/safety.tl sf_sys_ok).
@total fn v3t_rd_nap() -> u64 {
    store64(bufaddr(v3t_ts), 0);
    store64(bufaddr(v3t_ts) + 8, 20000);
    syscall6(35, bufaddr(v3t_ts), 0, 0, 0, 0, 0);
    return 0;
}

// A miss (slot 1: of a slot) answered by a store view holding every block
// up to d and none past u, its probe after v3t_rd_evseq gave s0: 1 when the
// answer is the committed value at ev; 0 not (pin the table's newest epoch,
// move the view on if it moved, and read again; v3t_rd_lag_need says what
// the view must hold).
fn v3t_rd_lag_ok(ev: u64, d: u64, u: u64, s0: u64, slot: u64) -> u64 {
    if u > ev || d > u {
        return 0;
    }
    if v3t_canary != 8 && v3t_r(v3t_hd(), V3T_HDB, 16) != s0 {
        return 0;
    }
    if v3t_canary != 7 && v3t_rd_lag_need(ev, slot) > d {
        return 0;
    }
    return 1;
}

// The oldest block a lagging view must hold for a miss at ev (slot 1: of
// a slot) to hold: eviction's limit - 1 (at most ev: with no limit, or one
// past ev, the view must be ev's), for a slot the last wipe committed
// (past ev it may hide one at or before ev: then past ev, so the reader pins
// newer), and ev itself when a probe since v3t_rd_xo_clear met an xe-owned
// entry (the lag rule's "a key not resident last changed below eviction's
// limit" does not hold for a key xe holds).
fn v3t_rd_lag_need(ev: u64, slot: u64) -> u64 {
    let lim = v3t_r(v3t_hd(), V3T_HDB, 32);
    let need = ev;
    if lim != 0 && wsub(lim, 1) < ev {
        need = wsub(lim, 1);
    }
    if slot == 1 && v3t_canary != 9 {
        let w = v3t_r(v3t_hd(), V3T_HDB, 24);
        if w > need {
            need = w;
        }
    }
    if v3t_rd_xo == 1 && v3t_canary != 13 {
        // a probe met an xe-owned entry: xe's writes are in no entry, so
        // only the view at ev itself answers it
        need = ev;
    }
    return need;
}

// The budgets v3t_init derived (entries).
@total fn v3t_budget(kind: u64) -> u64 {
    if kind == 1 {
        return v3t_abud;
    }
    return v3t_sbud;
}

// Slot entries the table holds at most (past it a fill halts, exit 95).
@total fn v3t_smax() -> u64 {
    return v3t_smaxn;
}

// Counts: 0 accounts, 1 slots, 2 account versions, 3 slot versions,
// 4 accounts evicted, 5 slots evicted, 6 wipe scans, 7 live wipes,
// 8 account and 9 slot entries in the overflow now, 10 account and 11 slot
// fills that took an overflow cell (both buckets refused), 12 slot and 13
// account entries the latest eviction pass walked past pinned, 14 passes
// skipped (nothing that could unpin an entry changed since one that ended
// over budget), 15 bytes populated (v3t_populate), 16 fills that moved
// index cells, 17 cells moved, 18 keys placed in their other bucket, 19
// the slot hand's steps so far and 20 its high-water mark (v3t_shw).
@total fn v3t_stat(i: u64) -> u64 {
    if i == 12 {
        return v3t_ev_pin_s;
    }
    if i == 13 {
        return v3t_ev_pin_a;
    }
    if i == 14 {
        return v3t_n_ev_skip;
    }
    if i == 8 {
        return v3t_ast_n;
    }
    if i == 9 {
        return v3t_sst_n;
    }
    if i == 10 {
        return v3t_n_ovf_a;
    }
    if i == 11 {
        return v3t_n_ovf_s;
    }
    if i == 0 {
        return v3t_an;
    }
    if i == 1 {
        return v3t_sn;
    }
    if i == 2 {
        return v3t_avn;
    }
    if i == 3 {
        return v3t_svn;
    }
    if i == 4 {
        return v3t_n_evict_a;
    }
    if i == 5 {
        return v3t_n_evict_s;
    }
    if i == 6 {
        return v3t_n_wscan;
    }
    if i == 15 {
        return v3t_npop;
    }
    if i == 16 {
        return v3t_n_mvc;
    }
    if i == 17 {
        return v3t_n_mvs;
    }
    if i == 18 {
        return v3t_n_b2;
    }
    if i == 19 {
        return v3t_n_ssteps;
    }
    if i == 20 {
        return v3t_shw;
    }
    return v3t_nwipe;
}

unitless v3t_sq_off "ends a seqlocked change (the seqlock's busy bit off) and returns the word, not an offset";
unitless v3t_eq32.bn "a length, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless v3t_aeq.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless v3t_aset.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
