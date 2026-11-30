// xe_x3.tl: TL_XE=3, the node pipeline's hot segment on the xe kernel over
// the pipeline's XR slab refs (docs/engine/xe_x3.md). Prefix x3_.
//
// Per proposal (xe_pipe.tl xg_propose), on the leader L:
//   x3_hot     every selected ref's record (xe_src.tl's slab) is completed
//              once as admission would (x3_prep: one walk of its raw bytes,
//              xe_fe.tl xfe_t76, the sender when missing, the replay hash and
//              seen key, account indexes and token columns from xe_idx.tl);
//              the cold cells of those that have the kernel's shape are
//              filled from the node state (x3_acc, x3_bal); the kernel
//              (xe_kern.tl xe_tx) runs them in selection order, and one it
//              does not run to a plain success (XeStat.Slow, invalid, or a
//              revert, which is taken back out of the arenas: the kernel's
//              revert rows are not yet checked against the generic path)
//              goes to the general segment while the next runs. A gas limit
//              that no longer fits the block ends it (the import's gas cut:
//              the rest back to the queue's head). The block is then ordered
//              [hot segment][the rest in selection order] (x3_order): a hot
//              transaction is an expiring-nonce one whose fee payer is its
//              sender, so no per-sender nonce order ties it to the others,
//              and the builder chooses the block's order. TL_XE3_ARRIVAL=1
//              keeps arrival order: the hot segment is the leading run only.
//              Each transaction that does not run hot has a reason (x3_rsn,
//              counted in x3_why on the XP line).
//   the general segment: xe_pipe.tl's seam executes the rest (build-mode
//              imp_execute on a block of just those refs); at its start,
//              after exec_block_begin, node/import.tl asks xe_hot_put, which
//              writes the hot segment's final values into the node state
//              (each key once: every balance cell the kernel wrote, the fee
//              manager's balance and collected_fees per fee token, the
//              evicted seen entries zeroed, each transaction's seen entry
//              and ring slot, the ring pointer), puts its receipts into the
//              open receipts trie (keys 0 .. h - 1, cumulative gas, bloom,
//              lanes, the RPC's kept receipts) and returns h, the general
//              segment's first receipt index; imp_gas_sum starts at the hot
//              segment's gas. Roots, receipts root and the seal stay the
//              node's.
//   x3_after   once the execution is final: the cache follows what the
//              general segment and the block's end wrote: the ring slots the
//              general segment wrote, from the kernel's pointer to the
//              node's, are read again with their hashes' seen values
//              (x3_ring_sync), and each cached cell whose
//              record the open block's journal shows written after the hot
//              segment's writes is refreshed in place from that record (a
//              balance slot of a token xe knows, a receive policy, a
//              user_tokens entry, an account record's code, nonce-0 and
//              commitment facts: x3_inv), with no read through the state.
//   x3_sealed  the block sealed: the cache now reflects it (x3_tag).
//
// The cache: the kernel's arenas (xe_nb.tl xe_mm: balances per token
// column, flags, ring, seen, misc) stay valid across blocks as a cache of
// the node state. An account's facts (its flags byte) and its balance per
// token are filled on first touch and tagged with the fill epoch x3_ep (its
// cache record, x3_ar). The ring and seen table are filled on demand, each
// block before its kernel runs (x3_ring_need): the ring slots the block's
// candidates can write (tagged with x3_ep when filled: x3_rsl), the seen
// value of each hash those slots hold and of each candidate's replay hash
// that the table has no cell for; then kept by the kernel and x3_ring_sync.
// A missing seen cell says nothing about the node's entry: only the hashes
// x3_ring_need read this block may be looked up without one (the argument:
// docs/engine/xe_x3.md "The ring and the seen table"). The fee manager's
// balances, collected fees and the tokens' configs are read again every
// block (xe_nb.tl xe_tcfg, xe_fee, keyed by xe_run). A proposal whose
// parent is not the block the cache reflects (a decoy, a rewind, a failed
// or never-sealed proposal) drops the cache first (x3_drop: a new epoch,
// every account and ring slot stale, the seen table emptied, nothing
// read): correctness first; x3_drop counts them.
//
// xe_ser_block is not used: it runs a whole block on xe_par.tl's own state
// and does not stop at a transaction it refuses; this loop is xe_batch's
// (the same prefetches) over xe_tx on xe_mm.
//
// Cold reads: on a backend that batches (xe_nst.tl xn_pf_on, disk3's), the
// fills' keys are queued and issued together before they are read
// (x3_pf_block for the candidates' accounts, x3_ring_need the block's ring
// slots and seen entries in two rounds, x3_ring_sync a step of the general
// segment's slots at a time). A cold cache's account fills past
// X3_FILL_SS a candidate are a one-time cost the selection does not learn
// (x3_once_us); the ring and seen fills are the block's own work.
//
// TL_XE3_CANARY=1 skips the general segment's refresh (x3_after), so a
// mixed load's chain must differ; TL_XE3_CANARY=2 skips reading the
// candidates' seen entries (x3_ring_need), so a replay of a transaction the
// cache never saw runs hot and the chain must differ
// (tests/node/xe_x3/run.sh).

@deterministic;

const X3_AR = 128;                 // an account's cache record
const X3_ARB = 134217728;          // XI_MAX * X3_AR
const X3_AFE = 0;                  // the epoch its facts (flags byte) were filled in, 0 none
const X3_ABE = 8;                  // + 8 t: the epoch its balance in token t was filled in
const X3_ADS = 40;                 // + 8 t: the block serial that listed the cell as written
const X3_ARM = 72;                 // 1: its keys are in the reverse map
const X3_AUE = 80;                 // the epoch user_tokens[account] was read in (0 none)
const X3_AUN = 88;                 // 1: it was nonzero (a stored fee token preference)
const X3_APF = 96;                 // the prefetch pass that last queued its keys << 8 | the keys queued (x3_pf_acc)
const X3_TS = 256;                 // per position of the hot segment
const X3_TSB = 8388608;            // PR_MAXTX * X3_TS
const X3_TOLD = 0;                 // the ring slot's hash before the transaction (the one it evicts)
const X3_TRK = 32;                 // the ring slot's key
const X3_TOK = 64;                 // the evicted hash's seen key
const X3_TEXP = 96;                // exp[pos] before
const X3_TPOS = 104;               // the ring position
const X3_TFL = 112;                // 1: the slot held a hash (x3_ring_need: what it reads for the slot)
const X3_TCF = 120;                // x3_ring_need: 1 the candidate's seen entry read (into X3_TSTR)
const X3_TPRE = 128;               // a keccak preimage (64)
const X3_TSTR = 192;               // the trie key of its seen entry's slot (keccak256 of the seen key)
const X3_TRTR = 224;               // the trie key of its ring slot (when the slot was empty: a new record)
const X3_RESB = 262144;            // PR_MAXTX * XE_RES: the result cells
const X3_RMN = 8388608;            // reverse map cells at most: a slot key -> account index + 1 (u32), 8 per account of the cap (xi_cap: three keys an account, load <= 3/8)
const X3_RMB = 33554432;           // X3_RMN * 4: mapped whole, touched only in the first 8 x xi_cap() cells (x3_rmask)
const X3_DLN = 98304;              // dirty cells a block (3 a transaction)
const X3_DLB = 786432;             // X3_DLN * 8
const X3_SB = 512;
const X3_SV = 0;                   // scratch: a value
const X3_SK = 32;                  // a zero word
const X3_SA = 64;                  // an address (20)
const X3_SK2 = 96;                 // a slot key (32)
const X3_SP = 128;                 // a preimage (64)
const X3_SACC = 192;               // an account's balance and code hash (64)
const X3_SCN = 256;                // the coinbase, pad32
const X3_SKP = 288;                // the ring pointer's key
const X3_SCH = 320;                // the rest unused
const X3_U32 = 4294967295;
const X3_RCH = 4096;               // ring slots a step of x3_ring_sync (their keys hashed XE_KB at a time, then queued and read together)
const X3_RCHS = 733;               // its steps for a whole ring: XE_RN / X3_RCH rounded up
const X3_RSB = 24000000;           // XE_RN * 8: each ring slot's fill epoch (x3_rsl)
const X3_HLB = 12000000;           // XE_RN * 4: the slots held this epoch, in the order they were (u32: x3_hold)
const X3_HLD = 750000;             // a drop deletes the cells of at most this many held slots' hashes, else empties the table
const X3_HDB = 48000000;           // XE_RN * 16: per ring slot, its record in the node state and the seen record of the hash it holds (x3_hdl)
const X3_R3E_N = 4096;             // the segment's writes between its streams to r3 (x3_r3_tick)
const X3_FILL_SS = 200;            // us a candidate: cold fills up to this are a block's own work, past it a cache filled from nothing (x3_once_us)
// TL_XE_VERIFY=1 (src-tl/xe/xe_x3v.tl): a peer's block's leading hot run on
// the kernel. Its records and raw bytes are arenas of their own, a ref being
// the block position (x3_srec, x3_sraw), never the pipeline's slab
const X3_VRB = 8388608;            // PR_MAXTX * XR_SZ: the block's records
const X3_VWB = 16777216;           // PR_MAXTX * XSV_RAWC: their raw bytes
var x3_vm: u64;                    // 1: x3's records are a peer block's (xe_vfy_begin to xe_vfy_end)
var x3_vrecs: [u8; X3_VRB];        // (static: no allocation on the block path; untouched pages cost nothing)
var x3_vraws: [u8; X3_VWB];
var x3_vskip: u64;                 // xe_hot_skip: the block's leading transactions xe_hot_put wrote (verifying)

var x3_k2: [u8; 16] = "TL_XE3_ARRIVAL=";
var x3_k3: [u8; 16] = "TL_XE3_NOR3E=";
var x3_k4: [u8; 16] = "TL_XE3_R3E_N=";
var x3_arr: u64;                   // TL_XE3_ARRIVAL=1: the block in arrival order, the hot segment its leading run

// x3_why's reasons, one per transaction of a block that the kernel did not
// run (x3_rsn per selection position, 0: it did): 1 TL_XE=3 off for the
// block (the fork, a zone, TL_PAR workers), 2 no hot segment (no cache this
// proposal, or no candidate); the record (x3_walk, x3_prep): 60 its raw
// bytes' length, 61 not a 0x76 transaction, 62 the walk refused it, 63 not
// the hot shape (xfe_t76's: a fee token other than pathUSD, a fee payer,
// an access or authorization list, a virtual recipient, ...), 64 not a
// transfer or transferWithMemo, 65 its signature, 66 no sender (recovery
// failed), 67 the account index or token ids full; 70 the fee token's side
// unread (xe_fee), 71 a cell the state did not answer, 72 a stored fee
// token preference; the kernel (xe_nb.tl xe_kwhy's codes): 51 a revert,
// 52-57 invalid (price, gas, time, fee, replay, the ring full), 100 + an
// XeStat.Slow case (106-109 the fee part, 110-115 the call's configs and flags,
// 116-118 TIP-1060 credits and overflow, 119 gas); 80 after a gas cut (back
// to the queue), 90 after the segment ended (TL_XE3_ARRIVAL=1).
const X3_WN = 128;
const X3_W_OFF = 1;
const X3_W_CACHE = 2;
const X3_W_RAW = 60;
const X3_W_TYPE = 61;
const X3_W_WALK = 62;
const X3_W_SHAPE = 63;
const X3_W_KIND = 64;
const X3_W_SIG = 65;
const X3_W_SENDER = 66;
const X3_W_IDX = 67;
const X3_W_FEE = 70;
const X3_W_READ = 71;
const X3_W_UTOK = 72;
const X3_W_CUT = 80;
const X3_W_AFTER = 90;
var x3_rsn: [u64; 32768];           // per selection position (PR_MAXTX)
var x3_cand: [u64; 32768];         // the candidates' positions, then the hot segment's
var x3_rkp: [u64; 32768];          // x3_ring_need: 1 + the ring position whose slot key x3_tsp(j) + X3_TRK holds (0: none); x3_keys skips hashing it again
var x3_okp: [u64; 32768];          // x3_ring_need: 1 + the ring position whose hash's seen key x3_tsp(j) + X3_TOK holds (0: none); x3_keys skips hashing it again
var x3_hdm_p: u64;
// x3_ring_need's record guesses for slots with no handle yet (the first
// pass over the ring after a start: no read or write has left one): the
// node state's records stay where they were made, and a ring loaded or
// written in order makes slot p + 1's record a fixed stride after slot p's
// and its hash's seen record a fixed offset from the slot's. Once two
// strides (offsets) in a row agree, the next slot's record (seen record)
// is offered as the read's handle, which the state checks (st_hint_slot:
// a guess that is not that slot's record only costs the line it read);
// xn_guess_on() 0 (a backend whose handles are not records) never guesses.
var x3_gr: u64;                    // the last slot record read (0: none)
var x3_gj: u64;                    // its candidate index in this x3_ring_need
var x3_gs: u64;                    // the last stride between consecutive slots' records
var x3_gok: u64;                   // 1: the last two strides agreed (guess)
var x3_go: u64;                    // the last offset from a slot's record to its hash's seen record
var x3_gook: u64;                  // 1: the last two offsets agreed (guess)
var x3_gn: u64;                    // guesses offered (run total)
var x3_gh: u64;                    // guesses right
var x3_rtmp: [u8; 131072];         // the selection's refs while x3_order reorders them (XPP_REFB)
var x3_lwhy: [u64; 128];           // this proposal's reasons
var x3_twhy: [u64; 128];           // the run's
var x3_ready: u64;
var x3_rsm_p: u64;
var x3_hlm_p: u64;
var x3_hln: u64;                   // slots held this epoch (x3_hold)
var x3_accm_p: u64;
var x3_tsm_p: u64;
var x3_rmm_p: u64;
var x3_rmask: u64;                 // the reverse map's used cells - 1: 8 x xi_cap() - 1
var x3_dlm_p: u64;
var x3_sbm_p: u64;
var x3_resm_p: u64;
var x3_tmpm_p: u64;                // XR_SZ: a record decoded

// The cache.
var x3_ep: u64;                    // the fill epoch (1 after the first fill)
var x3_valid: u64;                 // 1: the arenas reflect the post-state of block x3_tag
var x3_tag: [u8; 32];
var x3_live: u64;                  // 1: this proposal keeps the cache (x3_hot to x3_sealed)
var x3_ser: u64;                   // block serial (dirty marks)
var x3_fk: Fork;                   // the Tempo fork the cache's facts were read under (a change drops it)

// The proposal.
var x3_m: u64;                     // hot candidates
var x3_h: u64;                     // the hot segment's transactions
var x3_cut: u64;                   // 1: the block ended in it (gas)
var x3_gas: Gas;                   // its gas
var x3_now: u64;
var x3_bf: u64;
var x3_gl: u64;
var x3_ptr0: u64;
var x3_ptr1: u64;
var x3_dn: u64;
var x3_fu: [u64; 4];               // per fee token: 1 the segment paid in it
var x3_arm: u64;                   // 1: the next import's xe_hot_put writes the segment
var x3_hb: u64;                    // xe_hot_base: the receipts xe_hot_put put
var x3_jm: u64;                    // the journal's length after the segment's writes
var x3_jset: u64;                  // 1: xe_hot_put ran in the last execution
var x3_r3e: u64;                   // 1: the segment's records go to r3 at once (xe_hot_put; TL_XE3_NOR3E=1: at the root, as before)
var x3_r3n: u64;                   // with x3_r3e: they go every that many writes while the segment is written (x3_r3_tick; TL_XE3_R3E_N, default X3_R3E_N)
var x3_r3c: u64;                   // writes since the last of them

// Counters: the last proposal's, then totals.
var x3_l_hot: u64;
var x3_l_gen: u64;
var x3_l_fill: u64;
var x3_l_inv: u64;
var x3_l_ring: u64;
var x3_l_pus: u64;                 // us: the records' completion (walk, sender recovery, hashes)
var x3_l_fus: u64;                 // us: fill (the records' completion and the cold cells), kernel, emit, general
var x3_l_kus: u64;
var x3_l_eus: u64;
var x3_l_rus: u64;                 // us: emit's receipts (in x3_l_eus)
var x3_l_xus: u64;                 // us: the execution's rest (x3_done): exe less fill, kernel, emit and roots
var x3_l_rfus: u64;                // us: the ring and seen fills (x3_ring_need) and drops (x3_drop) of this proposal
var x3_l_rfn: u64;                 // the node reads they made (ring slots, seen entries)
var x3_l_t2: u64;                  // the clock when x3_hot ended (0: the first import's start taken)
var x3_l_aus: u64;                 // us: from x3_hot's end to the first import's start (the general block's assembly and decode)
var x3_l_ius: u64;                 // us: the imports (every round's imp_execute, with emit and roots)
var x3_l_afus: u64;                // us: x3_after (the cache's catch-up)
var x3_l_r3s0: u64;                // r3's streaming and wait us (xn_r3_us) at x3_hot's start
var x3_l_r3w0: u64;
var x3_l_r3s: u64;                 // us: of this proposal's roots, r3's streaming and its wait
var x3_l_r3w: u64;
var x3_l_once: u64;                // us: its one-time costs, which the selection does not learn (x3_once_us)
var x3_l_pfq: u64;                 // keys queued for prefetch (xn_pf, xn_pf_acct)
var x3_pfs: u64;                   // prefetch passes (X3_APF's serial)
var x3_u_rf: u64;                  // the run's ring-fill us
var x3_n_rfn: u64;                 // the run's ring-fill reads
var x3_u_once: u64;
var x3_n_pfq: u64;
var x3_n_hot: u64;
var x3_n_gen: u64;
var x3_n_fill: u64;
var x3_n_inv: u64;
var x3_n_drop: u64;
var x3_n_ep: u64;                  // epochs (the first one, then the drops')
var x3_n_rev: u64;
var x3_n_cut: u64;
var x3_n_ring: u64;                // ring slots caught up from general transactions
var x3_n_blk: u64;                 // proposals with a hot segment
var x3_u_prep: u64;
var x3_u_fill: u64;
var x3_u_k: u64;
var x3_u_e: u64;
var x3_u_r: u64;
var x3_u_x: u64;                   // the executions' us (xe_exec_run's clock)
var x3_u_rest: u64;                // the executions' rests (x3_l_xus) in all
var x3_u_xblk: u64;                // executions x3_done counted

// ---- memory --------------------------------------------------------------------

@span(return, X3_ARB) fn x3_accm() -> u64 {
    if x3_accm_p == 0 {
        x3_accm_p = nd_mmap(X3_ARB);
        nd_pool_note(x3_accm_p, X3_ARB, ND_P_X3_ACCM_P);
    }
    if x3_accm_p == 0 { exit(99); }
    return x3_accm_p;
}

@span(return, X3_TSB) fn x3_tsm() -> u64 {
    if x3_tsm_p == 0 {
        x3_tsm_p = nd_mmap(X3_TSB);
    }
    if x3_tsm_p == 0 { exit(99); }
    return x3_tsm_p;
}

@span(return, X3_RMB) fn x3_rmm() -> u64 {
    if x3_rmm_p == 0 {
        x3_rmm_p = nd_mmap(X3_RMB);
    }
    if x3_rmm_p == 0 { exit(99); }
    return x3_rmm_p;
}

@span(return, X3_RSB) fn x3_rsm() -> u64 {
    if x3_rsm_p == 0 {
        x3_rsm_p = nd_mmap(X3_RSB);
    }
    if x3_rsm_p == 0 { exit(99); }
    return x3_rsm_p;
}

// Ring slot p's fill epoch: x3_ep when the cache holds the node's hash for
// it this epoch (x3_ring_need, x3_ring_sync, the kernel's writes); every
// seen cell names a slot so held.
@span(return, 8) @pre(p < XE_RN) fn x3_rsl(p: u64) -> u64 {
    return mem_sl(x3_rsm(), X3_RSB, 8 * p, 8);
}

@span(return, X3_HDB) fn x3_hdm() -> u64 {
    if x3_hdm_p == 0 {
        x3_hdm_p = nd_mmap(X3_HDB);
    }
    if x3_hdm_p == 0 { exit(99); }
    return x3_hdm_p;
}

// Ring slot p's record handles (xe_nst.tl's: what a read found or a write
// left, offered to the next read or write of the same slot, which checks
// it and looks the slot up when it is stale, so a stale one is only
// slower): + 0 the slot's record, + 8 the seen record of the hash the
// slot held when it was last read or written. Kept across epochs (a drop
// changes nothing the node holds), 0 for none.
@span(return, 16) @pre(p < XE_RN) fn x3_hdl(p: u64) -> u64 {
    return mem_sl(x3_hdm(), X3_HDB, 16 * p, 16);
}

@span(return, X3_HLB) fn x3_hlm() -> u64 {
    if x3_hlm_p == 0 {
        x3_hlm_p = nd_mmap(X3_HLB);
    }
    if x3_hlm_p == 0 { exit(99); }
    return x3_hlm_p;
}

// Ring slot p held from here this epoch (it holds the node's hash): its
// epoch x3_ep, and p listed for the next drop (x3_drop), once an epoch.
@pre(p < XE_RN) fn x3_hold(p: u64) -> u64 {
    let sl = x3_rsl(p);
    if load64(sl) == x3_ep {
        return 0;
    }
    store64(sl, x3_ep);
    let n = x3_hln;
    if n < XE_RN {
        xe_st32(mem_sl(x3_hlm(), X3_HLB, 4 * n, 4), p);
    }
    x3_hln = wadd(n, 1);
    return 0;
}

@span(return, X3_DLB) fn x3_dlm() -> u64 {
    if x3_dlm_p == 0 {
        x3_dlm_p = nd_mmap(X3_DLB);
    }
    if x3_dlm_p == 0 { exit(99); }
    return x3_dlm_p;
}

@span(return, X3_SB) fn x3_sbm() -> u64 {
    if x3_sbm_p == 0 {
        x3_sbm_p = nd_alloc(X3_SB);
    }
    if x3_sbm_p == 0 { exit(99); }
    return x3_sbm_p;
}

@span(return, X3_RESB) fn x3_resm() -> u64 {
    if x3_resm_p == 0 {
        x3_resm_p = nd_mmap(X3_RESB);
    }
    if x3_resm_p == 0 { exit(99); }
    return x3_resm_p;
}

@span(return, XR_SZ) fn x3_tmpm() -> u64 {
    if x3_tmpm_p == 0 {
        x3_tmpm_p = nd_alloc(XR_SZ);
    }
    if x3_tmpm_p == 0 { exit(99); }
    return x3_tmpm_p;
}

// The walks' staging (XE_KB slots): signing payloads, signatures and
// hashes (xe_fe.tl's XFS_* layout), keccak256_many's arrays.
const X3_STPB = 540672;            // XE_KB * XFE_PBS
const X3_STSB = 65536;             // XE_KB * XFE_SLS
var x3_stpb_p: u64;
var x3_stsl_p: u64;
var x3_sref: [u64; 256];
var x3_spn: [u64; 256];            // the signing payload's length, 0: nothing to hash
var x3_spar: [u64; 256];
var x3_sq: [u64; 256];             // the recovery's queue position
var x3_sadm: [u64; 256];           // 1: admission completed the record (x3_adm): only its indexes and columns are due

// Record x completed by xe's admission (TL_XE_SRC=1, src-tl/xe/xe_in.tl:
// a ref of admission's pool, xe_src_adm.tl) as the kernel's shape: its
// hot fields from xe_fe.tl's walk (xfe_t76 with the fee token pathUSD
// named), its sender recovered and its replay hash and seen key hashed by
// the front workers (xe_fe_batch_seen, the same keccaks as x3_prep's), a
// transfer or transferWithMemo. 1 when so: x3_prep then skips its walk,
// recovery and hashes; admission's indexes and columns (its account
// index's, xe_aix.tl, and xe_adm_tcol's) are the kernel's (xe_idx.tl
// xi_ax), so they are kept, unless xi_init ran before the index opened
// (then xi's are mapped as for the v0 feed).
@span(x, XR_SZ) fn x3_adm(x: u64) -> u64 {
    if XSV_ADM == 1 {
        if xin_src_on() == 1 {
            let f = xr_flags(x);
            let kind = (f >> XR_K_SHIFT) & 15;
            if (f & 7) == 7 && (kind == XR_K_TRANSFER || kind == XR_K_MEMO) {
                return 1;
            }
        }
    }
    return 0;
}

@pre(c < XE_KB) @span(return, XFE_PBS) fn x3_stpb(c: u64) -> u64 {
    if x3_stpb_p == 0 {
        x3_stpb_p = nd_mmap(X3_STPB);
    }
    if x3_stpb_p == 0 { exit(99); }
    return mem_sl(x3_stpb_p, X3_STPB, XFE_PBS * c, XFE_PBS);
}

@pre(c < XE_KB) @span(return, XFE_SLS) fn x3_stsl(c: u64) -> u64 {
    if x3_stsl_p == 0 {
        x3_stsl_p = nd_mmap(X3_STSB);
    }
    if x3_stsl_p == 0 { exit(99); }
    return mem_sl(x3_stsl_p, X3_STSB, XFE_SLS * c, XFE_SLS);
}

@span(return, XE_KAB) fn x3_kam() -> u64 {
    return xe_kam();
}

// Account i's cache record.
@span(return, X3_AR) @pre(i < XI_MAX) fn x3_ar(i: u64) -> u64 {
    return mem_sl(x3_accm(), X3_ARB, X3_AR * i, X3_AR);
}

// Hot position i's scratch and result cell.
@insns(40) @span(return, X3_TS) @pre(i < PR_MAXTX) fn x3_tsp(i: u64) -> u64 {
    return mem_sl(x3_tsm(), X3_TSB, X3_TS * i, X3_TS);
}

@insns(40) @span(return, XE_RES) @pre(i < PR_MAXTX) fn x3_cell(i: u64) -> u64 {
    return mem_sl(x3_resm(), X3_RESB, XE_RES * i, XE_RES);
}

@span(return, 32) @pre(o < X3_SCH) fn x3_s(o: u64) -> u64 {
    return mem_sl(x3_sbm(), X3_SB, o, 32);
}

@span(return, X3_VRB) fn x3_vrecm() -> u64 {
    return bufaddr(x3_vrecs);
}

@span(return, X3_VWB) fn x3_vrawm() -> u64 {
    return bufaddr(x3_vraws);
}

// Ref r's record: the pipeline's (xe_src.tl), or verifying a peer's block
// (x3_vm), block position r's.
@span(return, XR_SZ) fn x3_srec(r: u64) -> u64 {
    if x3_vm == 1 {
        return mem_sl(x3_vrecm(), X3_VRB, wmul(XR_SZ, r), XR_SZ);
    }
    return xe_src_rec(r);
}

// Ref r's raw bytes, the first n (n <= XSV_RAWC: x3_walk and the memo's
// keys check it first).
@pre(n <= XSV_RAWC) @span(return, n) fn x3_sraw(r: u64, n: u64) -> u64 {
    if x3_vm == 1 {
        return mem_sl(x3_vrawm(), X3_VWB, wmul(XSV_RAWC, r), n);
    }
    return xe_src_raw(r, n);
}

// The ref at block position k: the selection's (xpp_refs), or k itself
// verifying a peer's block.
fn x3_ref(k: u64) -> u64 {
    if x3_vm == 1 {
        return k;
    }
    return xpp_ref(k);
}

// The record at block position k of the selection (xpp_refs), or of the
// peer's block being verified.
@insns(110) @span(return, XR_SZ) fn x3_rec(k: u64) -> u64 {
    if k >= PR_MAXTX {
        rt_fatal(98);
    }
    if x3_vm == 1 {
        return mem_sl(x3_vrecm(), X3_VRB, XR_SZ * k, XR_SZ);
    }
    return xe_src_rec(xpp_ref(k));
}

fn x3_init() -> u64 {
    if x3_ready == 1 {
        return 0;
    }
    x3_ready = 1;
    x3_arr = 0;
    if xe_getenv(bufaddr(x3_k2), 15) == 1 {
        x3_arr = 1;
    }
    x3_r3e = 1;
    if xe_getenv(bufaddr(x3_k3), 13) == 1 {
        x3_r3e = 0;
    }
    x3_r3n = xe_getenv(bufaddr(x3_k4), 13);
    if x3_r3n == 0 {
        x3_r3n = X3_R3E_N;
    }
    x3_ep = 0;
    x3_valid = 0;
    let s = x3_sbm();
    hd_zero(s, X3_SB);
    hd_u64_32(mem_sl(s, X3_SB, X3_SKP, 32), HD_RING_PTR);
    return 0;
}

// ---- the record --------------------------------------------------------------

// The leader's mark on a record: 0 not looked at, else (hardfork + 1) <<
// 16 | its reason << 8 (x3_why's code when it is not the kernel's shape) |
// X3_MNOFT when it names no fee token | 1 not the kernel's shape, or 2
// completed for the kernel under that hardfork. Kept beside the slab, never
// in the record (admission owns the slab; the record's last word is
// XR_SEEN_KID or a general record's slot): X3_MKN cells of X3_MKC bytes, one
// per ref of xe_src.tl's slab (the record's index there), each the
// arrival it was set for (the record's XR_POS and first XR_HASH word: a
// ref reused by another arrival reads 0) and the mark.
const X3_MNOFT = 16;
const X3_MKN = 131072;             // xe_src.tl's XSV_N
const X3_MKT = 163840;             // X3_MKN, then PR_MAXTX cells for the verify records (x3_vrecm)
const X3_MKC = 24;                 // XR_POS, XR_HASH's first word, the mark
const X3_MKB = 3932160;            // X3_MKT * X3_MKC
var x3_mkm_p: u64;

@span(return, X3_MKB) fn x3_mkm() -> u64 {
    if x3_mkm_p == 0 {
        x3_mkm_p = nd_mmap(X3_MKB);
    }
    if x3_mkm_p == 0 { exit(99); }
    return x3_mkm_p;
}

// Record x's index in the slab (its mark cell), X3_MKN + its position for
// a verify record (x3_vrecm), X3_MKT for a record outside both (it keeps
// no mark).
@span(x, XR_SZ) fn x3_mki(x: u64) -> u64 {
    let vb = bufaddr(x3_vrecs);
    if x >= vb {
        let ov = x - vb;
        let iv = ov / XR_SZ;
        if iv < PR_MAXTX && ov == XR_SZ * iv {
            return X3_MKN + iv;
        }
    }
    if xsv_slab == 0 || x < xsv_slab {
        return X3_MKT;
    }
    let o = x - xsv_slab;
    let i = o / XR_SZ;
    if i >= X3_MKN || o != XR_SZ * i {
        return X3_MKT;
    }
    return i;
}

@span(x, XR_SZ) fn x3_mark(x: u64) -> u64 {
    let i = x3_mki(x);
    if i >= X3_MKT {
        return 0;
    }
    let m = mem_sl(x3_mkm(), X3_MKB, X3_MKC * i, X3_MKC);
    if load64(m) != load64(x + XR_POS) || load64(m + 8) != load64(x + XR_HASH) {
        return 0;
    }
    return load64(m + 16);
}

@span(x, XR_SZ) fn x3_set_mark(x: u64, v: u64) -> u64 {
    let i = x3_mki(x);
    if i >= X3_MKT {
        return 0;
    }
    let m = mem_sl(x3_mkm(), X3_MKB, X3_MKC * i, X3_MKC);
    store64(m, load64(x + XR_POS));
    store64(m + 8, load64(x + XR_HASH));
    store64(m + 16, v & X3_U32);
    return 0;
}

// Record x not the kernel's shape under hardfork hf, for reason why: the
// reason, marked.
@span(x, XR_SZ) @pre(why < 256) fn x3_nohot(x: u64, hf: u64, why: u64) -> u64 {
    x3_set_mark(x, (wadd(hf, 1) << 16) | (why << 8) | 1);
    return why;
}

// Selection positions k0 .. k0 + c - 1 (c <= XE_KB, up to n) completed as
// admission leaves their records for the kernel (once a hardfork: the
// mark): the hot shape's fields from one walk of the raw bytes (xfe_t76,
// whose fee token is pathUSD or none), the sender when the record has none
// (the signing hashes in one keccak256_many, one batched recovery:
// xe_fe.tl's xe_fe_batch_recover), the replay hashes keccak256(signing
// payload || sender) and seen keys keccak256(replay hash || u(1)) in one
// keccak256_many each, the account indexes and token columns, flags hot,
// sender and admitted. Each position's reason (x3_rsn: 0 the kernel's
// shape, else x3_why's code) is set; returns c.
fn x3_prep(k0: u64, n: u64, hf: u64) -> u64 {
    if k0 >= n || n > PR_MAXTX {
        return 0;
    }
    let c = 0;
    // pass 1: the walks
    while c < XE_KB && wadd(k0, c) < n && wadd(k0, c) < PR_MAXTX fuel XE_KB {
        let ref = x3_ref(wadd(k0, c));
        x3_sref[c] = ref;
        x3_spn[c] = 0;
        x3_sq[c] = XE_U64;
        x3_sadm[c] = 0;
        let x = x3_srec(ref);
        let why = 0;
        if x3_adm(x) == 1 {
            x3_sadm[c] = 1;
        } else {
            let mk = x3_mark(x);
            if (mk >> 16) == wadd(hf, 1) {
                if (mk & 15) != 2 {
                    why = (mk >> 8) & 255;
                    if why == 0 {
                        why = X3_W_SHAPE;
                    }
                }
            } else {
                why = x3_walk(c, ref, hf);
            }
        }
        let p1 = wadd(k0, c);
        if p1 < PR_MAXTX {
            x3_rsn[p1] = why;
        }
        c = c + 1;
    }
    // pass 2: the signing hashes of those without a sender
    let m = 0;
    let j = 0;
    while j < c && j < XE_KB fuel XE_KB {
        let x2 = x3_srec(x3_sref[j]);
        if x3_spn[j] != 0 && (xr_flags(x2) & XR_F_SENDER) == 0 && m < XE_KB {
            xe_kput(m, x3_stpb(j), x3_spn[j], x3_stsl(j) + XFS_SH);
            m = m + 1;
        }
        j = j + 1;
    }
    xe_kmany(m);
    // pass 3: their senders, one batched recovery
    let queue = 0;
    if srq_n == 0 {
        queue = 1;
    }
    let j3 = 0;
    while j3 < c && j3 < XE_KB fuel XE_KB {
        let x3 = x3_srec(x3_sref[j3]);
        if x3_spn[j3] != 0 && (xr_flags(x3) & XR_F_SENDER) == 0 {
            let sl = x3_stsl(j3);
            let d = mem_sl(x3, XR_SZ, XR_SENDER, 20);
            let pos = XE_U64;
            if queue == 1 {
                pos = srq_arm(d);
            }
            let rc = secp256k1_recover(mem_sl(sl, XFE_SLS, XFS_SH, 32), x3_spar[j3], mem_sl(sl, XFE_SLS, XFS_R, 32), mem_sl(sl, XFE_SLS, XFS_S, 32), d);
            if queue == 1 {
                srq_disarm();
            }
            if queue == 1 && srq_n > pos {
                x3_sq[j3] = pos;
            } else if rc == 0 {
                xfe_flag(x3, XR_F_SENDER);
            }
        }
        j3 = j3 + 1;
    }
    if queue == 1 {
        srq_flush();
        let j4 = 0;
        while j4 < c && j4 < XE_KB fuel XE_KB {
            let ps = x3_sq[j4];
            if ps < 256 && srq_rc[ps] == 0 {
                xfe_flag(x3_srec(x3_sref[j4]), XR_F_SENDER);
            }
            j4 = j4 + 1;
        }
    }
    // pass 4: replay hashes, then seen keys
    m = 0;
    let j5 = 0;
    while j5 < c && j5 < XE_KB fuel XE_KB {
        let x5 = x3_srec(x3_sref[j5]);
        let pn = x3_spn[j5];
        if pn != 0 && (xr_flags(x5) & XR_F_SENDER) != 0 && pn <= XFE_PBS - 20 && m < XE_KB {
            let pb = x3_stpb(j5);
            hd_copy(mem_sl(pb, XFE_PBS, pn, 20), mem_sl(x5, XR_SZ, XR_SENDER, 20), 20);
            xe_kput(m, pb, pn + 20, x5 + XR_REPLAY);
            m = m + 1;
        }
        j5 = j5 + 1;
    }
    xe_kmany(m);
    m = 0;
    let j6 = 0;
    while j6 < c && j6 < XE_KB fuel XE_KB {
        let x6 = x3_srec(x3_sref[j6]);
        if x3_spn[j6] != 0 && (xr_flags(x6) & XR_F_SENDER) != 0 && m < XE_KB {
            let sl6 = x3_stsl(j6);
            hd_copy(mem_sl(sl6, XFE_SLS, XFS_SEEN, 32), x6 + XR_REPLAY, 32);
            hd_u64_32(mem_sl(sl6, XFE_SLS, XFS_SEEN + 32, 32), HD_SEEN);
            xe_kput(m, sl6 + XFS_SEEN, 64, x6 + XR_SEEN);
            m = m + 1;
        }
        j6 = j6 + 1;
    }
    xe_kmany(m);
    // pass 5: indexes, columns, flags, marks
    let j7 = 0;
    while j7 < c && j7 < XE_KB fuel XE_KB {
        let x7 = x3_srec(x3_sref[j7]);
        let p7 = wadd(k0, j7);
        if (x3_spn[j7] != 0 || x3_sadm[j7] == 1) && p7 < PR_MAXTX {
            let f7 = xr_flags(x7);
            if (f7 & XR_F_SENDER) == 0 {
                x3_rsn[p7] = x3_nohot(x7, hf, X3_W_SENDER);
            } else if x3_sadm[j7] == 1 && xi_ax == 1 {
                // admission's indexes and columns are the kernel's
                // (xe_idx.tl xi_ax): kept as they are, the accounts' and
                // tokens' records made on first sight; its fee column is
                // pathUSD's (an admitted record names that fee token)
                if xi_ax_acc(xr_sender_idx(x7), x7 + XR_SENDER) == 1 && xi_ax_acc(xr_recip_idx(x7), x7 + XR_TO) == 1 && xi_ax_tok(xr_token_col(x7), x7 + XR_TOKEN) == 1 && xi_ax_tok(xr_fee_col(x7), xi_fixa(XFA_PATH) + 12) == 1 {
                    x3_rsn[p7] = 0;
                } else {
                    x3_rsn[p7] = x3_nohot(x7, hf, X3_W_IDX);
                }
            } else {
                let si = xi_get(x7 + XR_SENDER);
                let ti = xi_get(x7 + XR_TO);
                let tok = xi_tokid(x7 + XR_TOKEN);
                let ftk = tok;           // no fee token named: the call's (user_tokens[sender] zero: x3_hot checks it every block)
                if (x3_mark(x7) & X3_MNOFT) == 0 {
                    ftk = xi_tokid(xi_fixa(XFA_PATH) + 12);
                }
                if si < XI_MAX && ti < XI_MAX && tok < XE_NTOK && ftk < XE_NTOK {
                    xr_set_idx(x7, si, ti);
                    xr_set_colf(x7, tok, ftk, f7 | XR_F_ADMIT);
                    x3_set_mark(x7, (wadd(hf, 1) << 16) | (x3_mark(x7) & X3_MNOFT) | 2);
                    x3_rsn[p7] = 0;
                } else {
                    x3_rsn[p7] = x3_nohot(x7, hf, X3_W_IDX);
                }
            }
        }
        j7 = j7 + 1;
    }
    return c;
}

// Position c's walk: ref's raw bytes through xfe_t76 into the scratch
// record (a 0x76 naming no fee token taken too: the call's token pays,
// marked X3_MNOFT), its hot fields copied into ref's record (its v0
// fields, the sender among them, kept), its signing payload and signature
// staged in slot c. 0 when it is a hot transfer or transferWithMemo, else
// x3_why's reason (marked not hot).
@insns(79500) @pre(c < XE_KB) fn x3_walk(c: u64, ref: u64, hf: u64) -> u64 {
    let x = x3_srec(ref);
    let n = xr_raw_len(x);
    if n < 2 || n > XFE_MAXRAW || n > XSV_RAWC {
        return x3_nohot(x, hf, X3_W_RAW);
    }
    let raw = x3_sraw(ref, n);
    if load8(raw) != 0x76 {
        return x3_nohot(x, hf, X3_W_TYPE);
    }
    let t = x3_tmpm();
    let pb = x3_stpb(c);
    xfe_okft = 1;
    let wr = xfe_t76(raw, n, t, pb, x3_stsl(c));
    xfe_okft = 0;
    if wr != 0 {
        return x3_nohot(x, hf, X3_W_WALK);
    }
    let tf = xr_flags(t);
    let kind = (tf >> XR_K_SHIFT) & 15;
    let pn = xfe_pn_set;
    if (tf & XR_F_HOT) == 0 {
        return x3_nohot(x, hf, X3_W_SHAPE);
    }
    if kind != XR_K_TRANSFER && kind != XR_K_MEMO {
        return x3_nohot(x, hf, X3_W_KIND);
    }
    if pn == 0 || pn > XFE_PBS - 20 || xfe_par_set > 1 {
        return x3_nohot(x, hf, X3_W_SIG);
    }
    let nf = 0;
    if xfe_noft == 1 {
        nf = X3_MNOFT;
    }
    x3_set_mark(x, (wadd(hf, 1) << 16) | nf);
    store64(x + XR_GAS, load64(t + XR_GAS));
    store64(x + XR_VB, load64(t + XR_VB));
    store64(x + XR_MAXFEE, load64(t + XR_MAXFEE));
    store64(x + XR_PRIO, load64(t + XR_PRIO));
    store64(x + XR_AMT, load64(t + XR_AMT));
    store64(x + XR_AMT + 8, load64(t + XR_AMT + 8));
    store64(x + XR_VA, load64(t + XR_VA));
    hd_copy(x + XR_TO, t + XR_TO, 20);
    hd_copy(x + XR_TOKEN, t + XR_TOKEN, 20);
    xr_set_len(x, n, xr_igas(t));
    // the flags: the walk's (hot, kind, calldata offset) and the sender bit the feed set
    xr_set_colf(x, XR_NOCOL, XR_NOCOL, tf | (xr_flags(x) & XR_F_SENDER));
    x3_spn[c] = pn;
    x3_spar[c] = xfe_par_set;
    return 0;
}

// ---- the reverse map: a balance, receive-policy or user-token slot key -> its account ----

// The reverse map's mask: 8 x the account cap - 1 (xe_idx.tl xi_cap, read
// once xi_init ran), so its resident part follows TL_XE_ACCTS.
fn x3_rm_mask() -> u64 {
    if x3_rmask == 0 {
        let m = wsub(wmul(xi_cap(), 8), 1);
        if m >= X3_RMN {
            m = X3_RMN - 1;
        }
        x3_rmask = m;
    }
    return x3_rmask;
}

// Account i under slot key k32 (one of its keys). A cell already naming i
// on the key's probe path serves it too (x3_rm_find compares every key of
// the account a cell names). 1, else 0 when the map is full.
@span(k32, 32) fn x3_rm_put(k32: u64, i: u64) -> u64 {
    let tb = x3_rmm();
    let mk = x3_rm_mask();
    let j = load64(k32) & mk;
    let n = 0;
    while n < X3_RMN fuel X3_RMN {
        let c = mem_sl(tb, X3_RMB, 4 * (j & (X3_RMN - 1)), 4);
        let v = xe_ld32(c);
        if v == 0 {
            xe_st32(c, wadd(i, 1) & 4294967295);
            return 1;
        }
        if v == wadd(i, 1) {
            return 1;
        }
        j = (j + 1) & mk;
        n = n + 1;
    }
    return 0;
}

// The account whose balance or receive-policy key is k32, else XI_MAX.
@span(k32, 32) fn x3_rm_find(k32: u64) -> u64 {
    let tb = x3_rmm();
    let mk = x3_rm_mask();
    let j = load64(k32) & mk;
    let n = 0;
    while n < X3_RMN fuel X3_RMN {
        let v = xe_ld32(mem_sl(tb, X3_RMB, 4 * (j & (X3_RMN - 1)), 4));
        if v == 0 {
            return XI_MAX;
        }
        let i = v - 1;
        if i < XI_MAX {
            let r = xi_rec(i);
            if xe_eq32(r + XA_BKEY, k32) == 1 || xe_eq32(r + XA_PKEY, k32) == 1 || xe_eq32(r + XA_UKEY, k32) == 1 {
                return i;
            }
        }
        j = (j + 1) & mk;
        n = n + 1;
    }
    return XI_MAX;
}

// The index of the address at a20 when it has one (no insert), else XI_MAX.
@span(a20, 20) fn x3_find(a20: u64) -> u64 {
    return xi_find(a20);
}

// ---- fills -------------------------------------------------------------------

// Account i's facts (xe_nb.tl xe_acc's: its static flags, XF_SLOW for code or
// an existing account with nonce 0, from T14 for a configuration
// commitment, XF_POLICY for a receive policy) into its
// kernel flags byte, once an epoch; its balances are then filled again (a
// balance fill ORs XF_WIDE into the byte). 1 when the state answered.
@pre(i < XI_MAX) fn x3_acc(i: u64) -> u64 {
    let a = x3_ar(i);
    if load64(a + X3_AFE) == x3_ep {
        return 1;
    }
    let r = xi_rec(i);
    let fl = load64(r + XA_SFL) & 255;
    if fl == 0 {
        let cd = xn_acct(r + 12, mem_sl(x3_sbm(), X3_SB, X3_SACC, 64));
        if cd == XE_U64 {
            return 0;
        }
        // code, or an existing empty account (nonce 0): the generic path's;
        // an account with no record (a storage-only holder) is the kernel's
        // (xe_nb.tl xe_acc's rule)
        if (cd & 1) != 0 {
            fl = XF_SLOW;
        } else if (cd >> 1) == 0 && xn_exists(r + 12) == 1 {
            fl = XF_SLOW;
        }
        let v = x3_s(X3_SV);
        let h = load64(r + XA_HP);
        if h == 0 {
            h = xn_find(xi_fixa(XFA_REG) + 12, r + XA_PKEY);
            store64(r + XA_HP, h);
        }
        if xn_rd(xi_fixa(XFA_REG) + 12, r + XA_PKEY, h, v) == 0 {
            return 0;
        }
        if load8(v + 31) != 0 {
            fl = fl | XF_POLICY;
        }
        // from T14 an account with a configuration commitment has its root
        // key retired (xe_nb.tl xe_acc's): the generic path's
        if fork_at(x3_fk, Fork.T14) {
            if xn_cc(r + 12, v) == 0 {
                return 0;
            }
            if xe_w32z(v) == 0 {
                fl = fl | XF_SLOW;
            }
        }
    }
    store8(xe_flg(i), fl);
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        store64(a + X3_ABE + 8 * t, 0);
        t = t + 1;
    }
    store64(a + X3_AUE, 0);
    if load64(a + X3_ARM) == 0 {
        if x3_rm_put(r + XA_BKEY, i) == 0 || x3_rm_put(r + XA_PKEY, i) == 0 || x3_rm_put(r + XA_UKEY, i) == 0 {
            rt_fatal(99);
            return 0;
        }
        store64(a + X3_ARM, 1);
    }
    store64(a + X3_AFE, x3_ep);
    x3_l_fill = wadd(x3_l_fill, 1);
    return 1;
}

// Account i's balance in token t into its kernel cell, once an epoch (after
// x3_acc(i)): 2^128 or more marks it XF_WIDE (the generic path). The fee
// manager's are xe_fee's, every block. 1 when the state answered.
@pre(t < XE_NTOK && i < XI_MAX) fn x3_bal(t: u64, i: u64) -> u64 {
    if i == xi_fm {
        return 1;
    }
    let a = x3_ar(i);
    if load64(a + X3_ABE + 8 * t) == x3_ep {
        return 1;
    }
    let r = xi_rec(i);
    let tr = xi_trec(t);
    let v = x3_s(X3_SV);
    let h = load64(r + XA_HB + 8 * t);
    if h == 0 {
        h = xn_find(tr + 12, r + XA_BKEY);
        store64(r + XA_HB + 8 * t, h);
    }
    if xn_rd(tr + 12, r + XA_BKEY, h, v) == 0 {
        return 0;
    }
    let lo = bswap(load64(v + 24));
    let hi = bswap(load64(v + 16));
    if (load64(v) | load64(v + 8)) != 0 {
        lo = 0;
        hi = 0;
        let f = xe_flg(i);
        store8(f, load8(f) | XF_WIDE);
    }
    let c = xe_cell(t, i);
    store64(c, lo);
    store64(c + 8, hi);
    store64(a + X3_ABE + 8 * t, x3_ep);
    x3_l_fill = wadd(x3_l_fill, 1);
    return 1;
}

// FeeManager user_tokens[account i] is zero (a transaction naming no fee
// token pays in its call's token), read once an epoch (after x3_acc(i)):
// 1, else 0 (or the state did not answer).
@pre(i < XI_MAX) fn x3_utok(i: u64) -> u64 {
    let a = x3_ar(i);
    if load64(a + X3_AUE) != x3_ep {
        let r = xi_rec(i);
        let v = x3_s(X3_SV);
        let fma = xi_fixa(XFA_FM) + 12;
        let h = load64(r + XA_HU);
        if h == 0 {
            h = xn_find(fma, r + XA_UKEY);
            store64(r + XA_HU, h);
        }
        if xn_rd(fma, r + XA_UKEY, h, v) == 0 {
            return 0;
        }
        store64(a + X3_AUN, 1 - xe_w32z(v));
        store64(a + X3_AUE, x3_ep);
        x3_l_fill = wadd(x3_l_fill, 1);
    }
    if load64(a + X3_AUN) != 0 {
        return 0;
    }
    return 1;
}

// Account i's balance cell in token t after journal entry j wrote its slot
// (the general segment): refreshed in place from the slot record's value
// now when the cell is cached (no read through the state).
@pre(t < XE_NTOK && i < XI_MAX) fn x3_bal_sync(t: u64, i: u64, j: u64) -> u64 {
    if i == xi_fm {
        return 0;                    // the fee manager's are read every block (xe_fee)
    }
    let a = x3_ar(i);
    if load64(a + X3_ABE + 8 * t) != x3_ep {
        return 0;
    }
    let v = x3_s(X3_SV);
    if xn_jval(j, v) == 0 {
        return 0;
    }
    let lo = bswap(load64(v + 24));
    let hi = bswap(load64(v + 16));
    if (load64(v) | load64(v + 8)) != 0 {
        lo = 0;
        hi = 0;
        let f = xe_flg(i);
        store8(f, load8(f) | XF_WIDE);
    }
    let c = xe_cell(t, i);
    if load64(c) != lo || load64(c + 8) != hi {
        store64(c, lo);
        store64(c + 8, hi);
        x3_l_inv = wadd(x3_l_inv, 1);
    }
    return 0;
}

// ---- prefetch ----------------------------------------------------------------

// The block's cold keys queued for a backend that batches (xn_pf_on) and
// issued at once (xn_pf_flush) ahead of the fills (x3_hot), which then read
// them in place: per candidate of the selection (x3_rsn 0; with
// TL_XE3_ARRIVAL=1 the leading run) whatever x3_acc, x3_utok and x3_bal
// would read of its sender and recipient this epoch, each account's keys
// once (X3_APF). The keys queued.
fn x3_pf_block(n: u64) -> u64 {
    x3_pfs = wadd(x3_pfs, 1);
    if x3_pfs >= 72057594037927936 {
        x3_pfs = 1;
    }
    let q = 0;
    let i = 0;
    while i < n && i < PR_MAXTX fuel PR_MAXTX {
        if x3_rsn[i] != 0 {
            if x3_arr == 1 {
                break;
            }
        } else {
            let r = x3_rec(i);
            let s = xr_sender_idx(r);
            let d = xr_recip_idx(r);
            let tk = xr_token_col(r);
            let fc = xr_fee_col(r);
            if s < XI_MAX && d < XI_MAX && tk < XE_NTOK && fc < XE_NTOK {
                let u = 0;
                if (x3_mark(r) & X3_MNOFT) != 0 {
                    u = 1;
                }
                q = wadd(q, x3_pf_acc(s, fc, tk, u));
                q = wadd(q, x3_pf_acc(d, tk, tk, 0));
            }
        }
        i = i + 1;
    }
    if q > 0 {
        xn_pf_flush();
    }
    x3_l_pfq = wadd(x3_l_pfq, q);
    x3_n_pfq = wadd(x3_n_pfq, q);
    return q;
}

// Account i's keys that this epoch's fills would read and this pass has not
// queued yet: its record and receive policy (x3_acc, unless its flags are
// static), its balances in tokens t1 and t2 (x3_bal; the fee manager's are
// read every block), with u 1 its user_tokens entry (x3_utok). Facts not of
// this epoch are filled again with every balance and the entry, so all of
// them are due. The keys queued.
@pre(i < XI_MAX && t1 < XE_NTOK && t2 < XE_NTOK) fn x3_pf_acc(i: u64, t1: u64, t2: u64, u: u64) -> u64 {
    let a = x3_ar(i);
    let r = xi_rec(i);
    let pv = load64(a + X3_APF);
    let bits = 0;
    if (pv >> 8) == x3_pfs {
        bits = pv & 255;
    }
    let fresh = 0;
    if load64(a + X3_AFE) == x3_ep {
        fresh = 1;
    }
    let q = 0;
    if fresh == 0 && (bits & 1) == 0 {
        bits = bits | 1;
        if (load64(r + XA_SFL) & 255) == 0 {
            xn_pf_acct(r + 12);
            xn_pf(xi_fixa(XFA_REG) + 12, r + XA_PKEY);
            q = q + 2;
        }
    }
    if i != xi_fm {
        let b1 = 2 << t1;
        if (bits & b1) == 0 && (fresh == 0 || load64(a + X3_ABE + 8 * t1) != x3_ep) {
            bits = bits | b1;
            xn_pf(xi_trec(t1) + 12, r + XA_BKEY);
            q = q + 1;
        }
        let b2 = 2 << t2;
        if (bits & b2) == 0 && (fresh == 0 || load64(a + X3_ABE + 8 * t2) != x3_ep) {
            bits = bits | b2;
            xn_pf(xi_trec(t2) + 12, r + XA_BKEY);
            q = q + 1;
        }
    }
    if u == 1 && (bits & 64) == 0 && (fresh == 0 || load64(a + X3_AUE) != x3_ep) {
        bits = bits | 64;
        xn_pf(xi_fixa(XFA_FM) + 12, r + XA_UKEY);
        q = q + 1;
    }
    store64(a + X3_APF, (x3_pfs << 8) | bits);
    return q;
}

// ---- the ring and the seen table ------------------------------------------------

// The NonceManager's u64 at slot key k32 (its top 24 bytes zero) into the
// scratch value; 1 when the state answered with a u64.
@span(k32, 32) fn x3_nm_u64(k32: u64) -> u64 {
    let v = x3_s(X3_SV);
    if xn_rd(xe_fixa_nm(), k32, 0, v) == 0 || hd_iszero(v, 24) == 0 {
        return 0;
    }
    return 1;
}

// x3_nm_u64 with the record handle at hp offered, and the record found
// left there (x3_hdl's cells).
@span(k32, 32, hp, 8) fn x3_nm_u64h(k32: u64, hp: u64) -> u64 {
    let v = x3_s(X3_SV);
    if xn_rdh(xe_fixa_nm(), k32, load64(hp), v) == 0 {
        return 0;
    }
    store64(hp, xn_lrec);
    if hd_iszero(v, 24) == 0 {
        return 0;
    }
    return 1;
}

// The cache's ring slots p0 .. p0 + cnt - 1 (mod XE_RN) set from the node's
// ring, oldest first (the general segment's: x3_after): the hash a slot
// held in the cache, when it held the slot this epoch, leaves the seen
// table (the node zeroed its seen entry when it evicted it), the node's
// hash takes the slot (held from here: x3_rsl) and, when its seen value is
// nonzero, a seen cell naming the slot. X3_RCH slots a step: their keys (keccak256_many, XE_KB
// at a time), the slots read, then the seen keys of the hashes they hold,
// the seen values read; on a backend that batches (xn_pf_on) each step's
// slot keys, then its seen keys, are queued and issued together (xn_pf,
// xn_pf_flush) ahead of their reads. 1, else 0 when a value did not read or
// fit.
fn x3_ring_sync(p0: u64, cnt: u64) -> u64 {
    if p0 >= XE_RN || cnt > XE_RN {
        return 0;
    }
    let mm = xe_mm();
    let nm = xe_fixa_nm();
    let pf = xn_pf_on();
    let done = 0;
    let p = p0;
    let step = 0;
    while step < X3_RCHS && done < cnt fuel X3_RCHS {
        step = step + 1;
        let k = cnt - done;
        if k > X3_RCH {
            k = X3_RCH;
        }
        let j = 0;
        let q = p;
        let kb = 0;
        while j < k fuel X3_RCH {
            let x = x3_tsp(j);
            store64(x + X3_TPOS, q);
            hd_u64_32(x + X3_TPRE, q);
            hd_u64_32(x + X3_TPRE + 32, HD_RING);
            if kb < XE_KB {
                xe_kput(kb, x + X3_TPRE, 64, x + X3_TRK);
                kb = kb + 1;
            }
            if kb >= XE_KB {
                xe_kmany(XE_KB);
                kb = 0;
            }
            q = wadd(q, 1);
            if q >= XE_RN {
                q = 0;
            }
            j = j + 1;
        }
        if kb <= XE_KB {
            xe_kmany(kb);
        }
        if pf == 1 {
            let jq = 0;
            while jq < k fuel X3_RCH {
                xn_pf(nm, x3_tsp(jq) + X3_TRK);
                jq = jq + 1;
            }
            xn_pf_flush();
        }
        let m2 = 0;
        let ns = 0;
        let j2 = 0;
        while j2 < k fuel X3_RCH {
            let x2 = x3_tsp(j2);
            if xn_rd(nm, x2 + X3_TRK, 0, x2 + X3_TOLD) == 0 {
                return 0;
            }
            store64(x2 + X3_TFL, 0);
            if xe_w32z(x2 + X3_TOLD) == 0 {
                store64(x2 + X3_TFL, 1);
                hd_copy(x2 + X3_TPRE, x2 + X3_TOLD, 32);
                hd_u64_32(x2 + X3_TPRE + 32, HD_SEEN);
                if m2 < XE_KB {
                    xe_kput(m2, x2 + X3_TPRE, 64, x2 + X3_TOK);
                    m2 = m2 + 1;
                }
                ns = 1;
                if m2 >= XE_KB {
                    xe_kmany(XE_KB);
                    m2 = 0;
                }
            }
            j2 = j2 + 1;
        }
        if m2 <= XE_KB {
            xe_kmany(m2);
        }
        if pf == 1 && ns > 0 {
            let jr = 0;
            while jr < k fuel X3_RCH {
                let xr = x3_tsp(jr);
                if load64(xr + X3_TFL) == 1 {
                    xn_pf(nm, xr + X3_TOK);
                }
                jr = jr + 1;
            }
            xn_pf_flush();
        }
        let j3 = 0;
        while j3 < k fuel X3_RCH {
            let x3 = x3_tsp(j3);
            let ps = load64(x3 + X3_TPOS);
            if ps >= XE_RN {
                return 0;
            }
            let rs = xe_ring(ps);
            let sl = x3_rsl(ps);
            if load64(sl) == x3_ep && xe_w32z(rs) == 0 {
                let c = xe_seen_find(mm, rs);
                if c != 0 && c <= XE_SCAP {
                    xe_seen_del(mm, c - 1);
                }
            }
            hd_copy(rs, x3 + X3_TOLD, 32);
            x3_hold(ps);
            x3_l_rfn = wadd(x3_l_rfn, 1);
            if load64(x3 + X3_TFL) == 1 {
                if x3_nm_u64(x3 + X3_TOK) == 0 {
                    return 0;
                }
                x3_l_rfn = wadd(x3_l_rfn, 1);
                let e = bswap(load64(x3_s(X3_SV) + 24));
                if e != 0 {
                    xe_seen_put(mm, rs, ps, e);
                }
            }
            j3 = j3 + 1;
        }
        done = done + k;
        p = q;
    }
    return 1;
}

// The node's ring pointer, XE_RN when it did not read.
fn x3_node_ptr() -> u64 {
    let kp = mem_sl(x3_sbm(), X3_SB, X3_SKP, 32);
    let v = x3_s(X3_SV);
    if xn_rd(xe_fixa_nm(), kp, xe_hptr, v) == 0 || hd_iszero(v, 24) == 0 {
        return XE_RN;
    }
    xe_hptr = xn_find(xe_fixa_nm(), kp);
    let p = bswap(load64(v + 24));
    if p >= XE_RN {
        return XE_RN;
    }
    return p;
}

// The seen table emptied (a drop: its cells name ring slots held in the
// old epoch): each listed slot's hash's cell deleted (x3_hold's list: every
// cell names a listed slot holding its hash), or with more than X3_HLD of
// them the whole table zeroed, 1 MiB at a time.
fn x3_seen_clear() -> u64 {
    let mm = xe_mm();
    let n = x3_hln;
    x3_hln = 0;
    if n <= X3_HLD {
        let hl = x3_hlm();
        let i = 0;
        while i < n && i < X3_HLD fuel X3_HLD {
            let sp = xe_ld32(mem_sl(hl, X3_HLB, 4 * i, 4));
            if sp < XE_RN {
                let rs = xe_ring(sp);
                if xe_w32z(rs) == 0 {
                    let c = xe_seen_find(mm, rs);
                    if c != 0 && c <= XE_SCAP {
                        xe_seen_del(mm, c - 1);
                    }
                }
            }
            i = i + 1;
        }
        return 0;
    }
    let o = 0;
    while o < 67108864 fuel 64 {
        hd_zero(mem_sl(mm, XE_BYTES, XE_SEEN + o, 1048576), 1048576);
        o = o + 1048576;
    }
    return 0;
}

// The cache dropped: a new epoch (every account's cells and every ring
// slot stale: x3_ar, x3_rsl), the seen table emptied, the kernel's ring
// pointer the node's. Nothing else is read: each block fills the ring
// slots and seen entries it can reach before its kernel runs
// (x3_ring_need). 1, else 0 (the node's pointer did not read).
fn x3_drop() -> u64 {
    let t0 = imp_now_us();
    x3_seen_clear();                 // (by the old epoch's list of held slots)
    x3_ep = wadd(x3_ep, 1);
    x3_n_ep = wadd(x3_n_ep, 1);
    if x3_n_ep > 1 {
        x3_n_drop = wadd(x3_n_drop, 1);
    }
    let ok = 0;
    let np = x3_node_ptr();
    if np < XE_RN {
        store64(xe_misc() + XM_PTR, np);
        ok = 1;
    }
    let t1 = imp_now_us();
    if t1 > t0 {
        x3_l_rfus = wadd(x3_l_rfus, t1 - t0);
        x3_u_rf = wadd(x3_u_rf, t1 - t0);
    }
    return ok;
}

// Before the kernel runs over the block's nc candidates (x3_cand, in the
// order it runs them), the ring and seen cells it can read, filled from the
// node state (docs/engine/xe_x3.md "The ring and the seen table"):
//   the ring slots it can write, nc from the kernel's pointer (mod XE_RN):
//     each one the cache does not hold this epoch (x3_rsl) read (its hash,
//     the one a transaction there evicts) and held from here;
//   each hash those slots hold that the seen table has no cell for: its
//     seen value (a cell naming the slot when nonzero);
//   each candidate's replay hash that the table has no cell for: its seen
//     value (XR_SEEN is its key: no hash). A candidate whose value is
//     still live (above the block time) is a replay of a transaction the
//     cache never saw; it is refused here (x3_rsn: the kernel's
//     XeStat.InvReplay), and with TL_XE3_ARRIVAL=1 the candidates after it
//     go to the general segment too (X3_W_AFTER). A value at or below the
//     block time reads as no cell does: the kernel's own insert sets it.
// On a backend that batches (xn_pf_on) the keys are queued and issued
// together in two rounds: the slots not held, the seen entries of the held
// slots' hashes and the candidates' entries; then the seen entries of the
// hashes the slots read held. TL_XE3_CANARY=2 skips the candidates'
// entries (a test: the chain must then differ). The candidates kept
// (x3_cand compacted), or XE_U64 when a value did not read or fit.
// Cache prefetches for the loops over a block's cold nonce slots (xe_nst.tl
// xn_spf: the slots table's cell X3_PFD keys ahead, the record it names
// X3_PFD / 2 ahead), so their reads and writes do not wait on memory one
// key at a time; the line holding the key itself (x3_tsp's, a record's
// XR_SEEN) X3_PFK ahead, since a pass's prefetch at X3_PFD otherwise waits
// on it (both were last touched a pass or more before). Hints only.
const X3_PFD = 32;
const X3_PFK = 48;

// A prefetch ahead of the read or write of position x's slot whose
// handle cell is hp (x3_hdl) and key k32: the handle's record when there
// is one (stage 0 only: its lines a read uses, or with w 1 every line a
// write touches, xn_hpfw), else the key's table cell and record (xn_spf).
@span(hp, 8, k32, 32) fn x3_spf_h(hp: u64, nm: u64, k32: u64, stage: u64, w: u64) -> u64 {
    let h = load64(hp);
    if h != 0 {
        if stage == 0 {
            if w == 1 {
                xn_hpfw(h);
            } else {
                xn_hpf(h);
            }
        }
        return 0;
    }
    return xn_spfb(nm, k32, stage);
}

// The guessed record of candidate j's ring slot (x3_gr's), 0 for none.
fn x3_gslot(j: u64) -> u64 {
    if x3_gok == 0 || x3_gr == 0 || j <= x3_gj {
        return 0;
    }
    return wadd(x3_gr, wmul(wsub(j, x3_gj), x3_gs));
}

// The guessed seen record of the hash ring slot record r holds, 0 for none.
@total fn x3_gseen(r: u64) -> u64 {
    if x3_gook == 0 || r == 0 {
        return 0;
    }
    return wadd(r, x3_go);
}

// x3_ring_need's ring slots read (X3_TFL 1: their keys at X3_TRK).
fn x3_spf_ring(j: u64, n: u64, nm: u64) -> u64 {
    let c = wadd(j, X3_PFK);
    if c < n && c < PR_MAXTX {
        prefetch(x3_tsp(c) + X3_TRK);
    }
    let a = wadd(j, X3_PFD);
    if a < n && a < PR_MAXTX && load64(x3_tsp(a) + X3_TFL) == 1 {
        let pa = load64(x3_tsp(a) + X3_TPOS);
        if pa < XE_RN {
            let ga = 0;
            if load64(x3_hdl(pa)) == 0 {
                ga = x3_gslot(a);
            }
            if ga != 0 {
                xn_hpf(ga);
            } else {
                x3_spf_h(x3_hdl(pa), nm, x3_tsp(a) + X3_TRK, 0, 0);
            }
        }
    }
    let b = wadd(j, X3_PFD / 2);
    if b < n && b < PR_MAXTX && load64(x3_tsp(b) + X3_TFL) == 1 {
        let pb = load64(x3_tsp(b) + X3_TPOS);
        if pb < XE_RN && (load64(x3_hdl(pb)) != 0 || x3_gslot(b) == 0) {
            x3_spf_h(x3_hdl(pb), nm, x3_tsp(b) + X3_TRK, 1, 0);
        }
    }
    return 0;
}

// x3_ring_need's seen entries of the slots' hashes read (X3_TFL f, their
// keys at X3_TOK); w 1 for x3_put_nonce's writes of them.
fn x3_spf_tok(j: u64, n: u64, nm: u64, f: u64, w: u64) -> u64 {
    let c = wadd(j, X3_PFK);
    if c < n && c < PR_MAXTX {
        prefetch(x3_tsp(c) + X3_TOK);
    }
    let a = wadd(j, X3_PFD);
    if a < n && a < PR_MAXTX && load64(x3_tsp(a) + X3_TFL) == f {
        let pa = load64(x3_tsp(a) + X3_TPOS);
        if pa < XE_RN {
            let ga = 0;
            if f == 3 && load64(x3_hdl(pa) + 8) == 0 {
                ga = x3_gseen(load64(x3_hdl(pa)));
            }
            if ga != 0 {
                xn_hpf(ga);
            } else {
                x3_spf_h(x3_hdl(pa) + 8, nm, x3_tsp(a) + X3_TOK, 0, w);
            }
        }
    }
    let b = wadd(j, X3_PFD / 2);
    if b < n && b < PR_MAXTX && load64(x3_tsp(b) + X3_TFL) == f {
        let pb = load64(x3_tsp(b) + X3_TPOS);
        if pb < XE_RN && (f != 3 || load64(x3_hdl(pb) + 8) != 0 || x3_gseen(load64(x3_hdl(pb))) == 0) {
            x3_spf_h(x3_hdl(pb) + 8, nm, x3_tsp(b) + X3_TOK, 1, w);
        }
    }
    return 0;
}

// x3_ring_need's candidates' seen entries read (X3_TCF 1).
fn x3_spf_seen(j: u64, n: u64, nm: u64) -> u64 {
    let c = wadd(j, X3_PFK);
    if c < n && c < PR_MAXTX && load64(x3_tsp(c) + X3_TCF) == 1 && x3_cand[c] < PR_MAXTX {
        prefetch(x3_rec(x3_cand[c]) + XR_SEEN);
    }
    let a = wadd(j, X3_PFD);
    if a < n && a < PR_MAXTX && load64(x3_tsp(a) + X3_TCF) == 1 && x3_cand[a] < PR_MAXTX {
        xn_spf(nm, x3_rec(x3_cand[a]) + XR_SEEN, 0);
    }
    let b = wadd(j, X3_PFD / 2);
    if b < n && b < PR_MAXTX && load64(x3_tsp(b) + X3_TCF) == 1 && x3_cand[b] < PR_MAXTX {
        xn_spf(nm, x3_rec(x3_cand[b]) + XR_SEEN, 1);
    }
    return 0;
}

// x3_put_nonce's evicted hashes' seen entries (X3_TFL 1: zeroed).
fn x3_spf_old(i: u64, h: u64, nm: u64) -> u64 {
    return x3_spf_tok(i, h, nm, 1, 1);
}

// x3_put_nonce's new seen entries and ring slots.
fn x3_spf_new(i: u64, h: u64, nm: u64) -> u64 {
    let c = wadd(i, X3_PFK);
    if c < h && c < PR_MAXTX {
        prefetch(x3_rec(c) + XR_SEEN);
        prefetch(x3_tsp(c) + X3_TRK);
        prefetch(x3_tsp(c) + X3_TPOS);
    }
    let a = wadd(i, X3_PFD);
    if a < h && a < PR_MAXTX {
        xn_spf(nm, x3_rec(a) + XR_SEEN, 0);
        let pa = load64(x3_tsp(a) + X3_TPOS);
        if pa < XE_RN {
            x3_spf_h(x3_hdl(pa), nm, x3_tsp(a) + X3_TRK, 0, 1);
        }
    }
    let b = wadd(i, X3_PFD / 2);
    if b < h && b < PR_MAXTX {
        xn_spf(nm, x3_rec(b) + XR_SEEN, 1);
        let pb = load64(x3_tsp(b) + X3_TPOS);
        if pb < XE_RN {
            x3_spf_h(x3_hdl(pb), nm, x3_tsp(b) + X3_TRK, 1, 1);
        }
    }
    return 0;
}

fn x3_ring_need(nc: u64) -> u64 {
    if nc > PR_MAXTX {
        return XE_U64;
    }
    if x4_covered() == 1 {
        return x4_ring_skip(nc);     // TL_XE=4: the ring and seen table exact in the arenas (xe_x4.tl)
    }
    let mm = xe_mm();
    let nm = xe_fixa_nm();
    let pf = xn_pf_on();
    let p0 = load64(xe_misc() + XM_PTR);
    if p0 >= XE_RN {
        return XE_U64;
    }
    // round 1's keys: X3_TFL 1 the slot (not held), 2 its hash's seen
    // entry (held, the hash has no cell), 0 nothing
    let q = 0;
    let kb = 0;
    let p = p0;
    let j = 0;
    while j < nc && j < PR_MAXTX fuel PR_MAXTX {
        let x = x3_tsp(j);
        store64(x + X3_TPOS, p);
        let fl = 0;
        let rs = xe_ring(p);
        if load64(x3_rsl(p)) != x3_ep {
            fl = 1;
            hd_u64_32(x + X3_TPRE, p);
            hd_u64_32(x + X3_TPRE + 32, HD_RING);
        } else if xe_w32z(rs) == 0 && xe_seen_find(mm, rs) == 0 {
            fl = 2;
            hd_copy(x + X3_TPRE, rs, 32);
            hd_u64_32(x + X3_TPRE + 32, HD_SEEN);
        }
        store64(x + X3_TFL, fl);
        x3_rkp[j] = 0;
        x3_okp[j] = 0;
        if fl != 0 && kb < XE_KB {
            if fl == 1 {
                xe_kput(kb, x + X3_TPRE, 64, x + X3_TRK);
                x3_rkp[j] = wadd(p, 1);
            } else {
                xe_kput(kb, x + X3_TPRE, 64, x + X3_TOK);
                x3_okp[j] = wadd(p, 1);
            }
            kb = kb + 1;
        }
        if kb >= XE_KB {
            xe_kmany(XE_KB);
            kb = 0;
        }
        p = wadd(p, 1);
        if p >= XE_RN {
            p = 0;
        }
        j = j + 1;
    }
    if kb <= XE_KB {
        xe_kmany(kb);
    }
    let jq = 0;
    while jq < nc && jq < PR_MAXTX fuel PR_MAXTX {
        let xq = x3_tsp(jq);
        let fq = load64(xq + X3_TFL);
        if fq == 1 {
            q = wadd(q, 1);
            if pf == 1 {
                xn_pf(nm, xq + X3_TRK);
            }
        } else if fq == 2 {
            q = wadd(q, 1);
            if pf == 1 {
                xn_pf(nm, xq + X3_TOK);
            }
        }
        store64(xq + X3_TCF, 0);
        let jg = wadd(jq, X3_PFK);
        if jg < nc && jg < PR_MAXTX && x3_cand[jg] < PR_MAXTX {
            prefetch(x3_rec(x3_cand[jg]) + XR_REPLAY);
        }
        let jf = wadd(jq, X3_PFD);
        if jf < nc && jf < PR_MAXTX && x3_cand[jf] < PR_MAXTX {
            xe_pf_seen(mm, load64(x3_rec(x3_cand[jf]) + XR_REPLAY));
        }
        let pk = x3_cand[jq];
        if pk < PR_MAXTX && tcx_x3() != 2 {
            let rc = x3_rec(pk);
            if xe_seen_find(mm, rc + XR_REPLAY) == 0 {
                store64(xq + X3_TCF, 1);
                q = wadd(q, 1);
                if pf == 1 {
                    xn_pf(nm, rc + XR_SEEN);
                }
            }
        }
        jq = jq + 1;
    }
    if q == 0 {
        return nc;
    }
    if pf == 1 {
        xn_pf_flush();
    }
    // round 1's reads: the slots (X3_TFL 4: read, its hash's cell not yet
    // looked for; the kernel table's cell prefetched), the held slots'
    // entries; then each hash read with no cell (X3_TFL 3: its seen entry
    // due, its key hashed for round 2). Each read offers the slot's record
    // handle (x3_hdl) and keeps the record it found.
    let rd = 0;
    let n2 = 0;
    let m2 = 0;
    let gon = xn_guess_on();
    x3_gr = 0;
    x3_gj = 0;
    let j1 = 0;
    while j1 < nc && j1 < PR_MAXTX fuel PR_MAXTX {
        x3_spf_ring(j1, nc, nm);
        x3_spf_tok(j1, nc, nm, 2, 0);
        let x1 = x3_tsp(j1);
        let ps = load64(x1 + X3_TPOS);
        if ps >= XE_RN {
            return XE_U64;
        }
        let f1 = load64(x1 + X3_TFL);
        let rs1 = xe_ring(ps);
        if f1 == 1 {
            let hd1 = x3_hdl(ps);
            let h1 = load64(hd1);
            let g1 = 0;
            if h1 == 0 && gon == 1 {
                g1 = x3_gslot(j1);
                h1 = g1;
            }
            if xn_ring_rd(ps, nm, x1 + X3_TRK, h1, x1 + X3_TOLD) == 0 {
                return XE_U64;
            }
            store64(hd1, xn_lrec);
            if g1 != 0 {
                x3_gn = wadd(x3_gn, 1);
                if xn_lrec == g1 {
                    x3_gh = wadd(x3_gh, 1);
                }
            }
            if gon == 1 {
                // the stride from the last slot read, when it was the
                // previous candidate's: guessing while two agree
                if xn_lrec != 0 && x3_gr != 0 && j1 == wadd(x3_gj, 1) {
                    let st1 = wsub(xn_lrec, x3_gr);
                    x3_gok = 0;
                    if st1 == x3_gs {
                        x3_gok = 1;
                    }
                    x3_gs = st1;
                } else {
                    x3_gok = 0;
                }
                x3_gr = xn_lrec;
                x3_gj = j1;
            }
            rd = wadd(rd, 1);
            hd_copy(rs1, x1 + X3_TOLD, 32);   // (no cell names a slot not held)
            x3_hold(ps);
            store64(x1 + X3_TFL, 4);
            if xe_w32z(rs1) == 0 {
                xe_pf_seen(mm, load64(rs1));
            }
        } else if f1 == 2 {
            if x3_nm_u64h(x1 + X3_TOK, x3_hdl(ps) + 8) == 0 {
                return XE_U64;
            }
            rd = wadd(rd, 1);
            let e1 = bswap(load64(x3_s(X3_SV) + 24));
            if e1 != 0 {
                xe_seen_put(mm, rs1, ps, e1);
            }
            store64(x1 + X3_TFL, 0);
        }
        j1 = j1 + 1;
    }
    let j4 = 0;
    while j4 < nc && j4 < PR_MAXTX fuel PR_MAXTX {
        let j5 = wadd(j4, X3_PFD);
        if j5 < nc && j5 < PR_MAXTX {
            let x5 = x3_tsp(j5);
            let p5 = load64(x5 + X3_TPOS);
            if load64(x5 + X3_TFL) == 4 && p5 < XE_RN && xe_w32z(xe_ring(p5)) == 0 {
                xe_pf_seen(mm, load64(xe_ring(p5)));
            }
        }
        let x4 = x3_tsp(j4);
        let p4 = load64(x4 + X3_TPOS);
        if load64(x4 + X3_TFL) == 4 && p4 < XE_RN {
            let rs4 = xe_ring(p4);
            store64(x4 + X3_TFL, 0);
            if xe_w32z(rs4) == 0 && xe_seen_find(mm, rs4) == 0 {
                store64(x4 + X3_TFL, 3);
                hd_copy(x4 + X3_TPRE, rs4, 32);
                hd_u64_32(x4 + X3_TPRE + 32, HD_SEEN);
                if m2 < XE_KB {
                    xe_kput(m2, x4 + X3_TPRE, 64, x4 + X3_TOK);
                    x3_okp[j4] = wadd(p4, 1);
                    m2 = m2 + 1;
                }
                n2 = wadd(n2, 1);
                if m2 >= XE_KB {
                    xe_kmany(XE_KB);
                    m2 = 0;
                }
            }
        }
        j4 = j4 + 1;
    }
    if m2 <= XE_KB {
        xe_kmany(m2);
    }
    // round 2: the seen entries of the hashes the slots read held (one a
    // cell put meanwhile already names is skipped: the same node value)
    if n2 > 0 {
        if pf == 1 {
            let jr = 0;
            while jr < nc && jr < PR_MAXTX fuel PR_MAXTX {
                let xr = x3_tsp(jr);
                if load64(xr + X3_TFL) == 3 {
                    xn_pf(nm, xr + X3_TOK);
                }
                jr = jr + 1;
            }
            xn_pf_flush();
        }
        let j2 = 0;
        while j2 < nc && j2 < PR_MAXTX fuel PR_MAXTX {
            x3_spf_tok(j2, nc, nm, 3, 0);
            let j3 = wadd(j2, X3_PFD);
            if j3 < nc && j3 < PR_MAXTX {
                let x5 = x3_tsp(j3);
                let p5 = load64(x5 + X3_TPOS);
                if load64(x5 + X3_TFL) == 3 && p5 < XE_RN {
                    xe_pf_seen(mm, load64(xe_ring(p5)));
                }
            }
            let x2 = x3_tsp(j2);
            let p2 = load64(x2 + X3_TPOS);
            if load64(x2 + X3_TFL) == 3 && p2 < XE_RN {
                let rs2 = xe_ring(p2);
                if xe_seen_find(mm, rs2) == 0 {
                    let hs2 = x3_hdl(p2);
                    let g2 = 0;
                    if gon == 1 && load64(hs2 + 8) == 0 {
                        g2 = x3_gseen(load64(hs2));
                        store64(hs2 + 8, g2);   // (offered, then the record found)
                    }
                    let nz2 = x3_nm_u64h(x2 + X3_TOK, hs2 + 8);
                    if gon == 1 {
                        let r2 = load64(hs2);
                        let s2 = load64(hs2 + 8);
                        if g2 != 0 {
                            x3_gn = wadd(x3_gn, 1);
                            if s2 == g2 {
                                x3_gh = wadd(x3_gh, 1);
                            }
                        }
                        if r2 != 0 && s2 != 0 {
                            let o2 = wsub(s2, r2);
                            x3_gook = 0;
                            if o2 == x3_go {
                                x3_gook = 1;
                            }
                            x3_go = o2;
                        }
                    }
                    if nz2 == 0 {
                        return XE_U64;
                    }
                    rd = wadd(rd, 1);
                    let e2 = bswap(load64(x3_s(X3_SV) + 24));
                    if e2 != 0 {
                        xe_seen_put(mm, rs2, p2, e2);
                    }
                }
            }
            store64(x2 + X3_TFL, 0);
            j2 = j2 + 1;
        }
    }
    // the candidates' entries: a live one refuses its candidate
    let k = 0;
    let stop = 0;
    let jc = 0;
    while jc < nc && jc < PR_MAXTX fuel PR_MAXTX {
        x3_spf_seen(jc, nc, nm);
        let xc = x3_tsp(jc);
        let pc = x3_cand[jc];
        if pc >= PR_MAXTX {
            return XE_U64;
        }
        let live = 0;
        if load64(xc + X3_TCF) == 1 {
            let v = xc + X3_TSTR;
            xn_seen_note(x3_rec(pc) + XR_SEEN);
            if xn_rd(nm, x3_rec(pc) + XR_SEEN, 0, v) == 0 {
                return XE_U64;
            }
            rd = wadd(rd, 1);
            if hd_iszero(v, 24) == 0 || bswap(load64(v + 24)) > x3_now {
                live = 1;
            }
        }
        if stop == 1 {
            x3_rsn[pc] = X3_W_AFTER;
        } else if live == 1 {
            x3_rsn[pc] = xe_kwhy(XeStat.InvReplay, 0);
            if x3_arr == 1 {
                stop = 1;
            }
        } else if k < PR_MAXTX {
            x3_cand[k] = pc;
            k = k + 1;
        }
        jc = jc + 1;
    }
    x3_l_rfn = wadd(x3_l_rfn, rd);
    return k;
}

// The us of this proposal's execution that the selection does not learn
// (xe_pipe.tl xg_propose) and its deadline leaves out (xpp_exec_once): the
// cold account fills past X3_FILL_SS a candidate, a cost of a cache filled
// from nothing rather than of the block's size (the ring and seen fills,
// x3_ring_need, are the block's own work and are learned).
@total fn x3_once_us() -> u64 {
    if xe_mode != 3 {
        return 0;
    }
    return x3_l_once;
}

// ---- the block -----------------------------------------------------------------

// This block's facts in the kernel's misc words and the coinbase's keys
// (xe_nb.tl xe_block_begin's), the per-block reads (token configs, fee
// sides) due again.
fn x3_blk(ts: Timestamp) -> u64 {
    let cn = x3_s(X3_SCN);
    hd_zero(cn, 32);
    if vt_fee_recipient != 0 {
        mem_copy(cn + 12, vt_fee_recipient, 20);
    }
    return x3_blk_at(ts, imp_next_base_fee(ts), imp_p_gas_limit);
}

// The same with the coinbase already in x3_s(X3_SCN) (a 32-byte word),
// base fee bf and gas limit gl: the leader's (x3_blk) or a peer header's
// (xe_x3v.tl).
fn x3_blk_at(ts: Timestamp, bf: u64, gl: u64) -> u64 {
    let s = xe_sbm();
    let cb = mem_sl(s, XE_SB, XB_CB, 32);
    let cn = x3_s(X3_SCN);
    if xi_eqw(cn, cb) == 0 || xe_hvt == 0 {
        hd_copy(cb, cn, 32);
        xi_map(mem_sl(s, XE_SB, XB_VTK, 32), cb, HD_FM_VALIDATOR);
        xi_map(mem_sl(s, XE_SB, XB_CK, 32), cb, HD_FM_COLLECTED);
        xe_hvt = 0;
        let t = 0;
        while t < XE_NTOK fuel XE_NTOK {
            store64(xi_trec(t) + XT_CBOK, 0);
            t = t + 1;
        }
    }
    x3_now = ts;
    x3_bf = bf;
    x3_gl = gl;
    let mi = xe_misc();
    store64(mi + XM_NOW, x3_now);
    store64(mi + XM_BASEFEE, x3_bf);
    store64(mi + XM_GASLIM, x3_gl);
    xe_run = wadd(xe_run, 1);
    xe_gn = 0;
    return 0;
}

// Tokens tok and ftk usable this block (their configs and the fee token's
// side read, once a block): 1, else 0.
@pre(tok < XE_NTOK && ftk < XE_NTOK) fn x3_toks(tok: u64, ftk: u64) -> u64 {
    xe_tcfg(tok);
    xe_tcfg(ftk);
    return xe_fee(ftk);
}

// Cell (t, i) written by the segment: listed once a block.
@insns(920) @pre(t < XE_NTOK && i < XI_MAX) fn x3_dirty(t: u64, i: u64) -> u64 {
    let a = x3_ar(i);
    if load64(a + X3_ADS + 8 * t) == x3_ser {
        return 0;
    }
    store64(a + X3_ADS + 8 * t, x3_ser);
    let n = x3_dn;
    if n >= X3_DLN {
        rt_fatal(99);
        return 0;
    }
    store64(mem_sl(x3_dlm(), X3_DLB, 8 * n, 8), t | (i << 8));
    x3_dn = n + 1;
    return 0;
}

// A reverted transaction (record r, its result cell c, the write set its
// xe_tx call left at w, its position's scratch x) taken back out of the
// arenas: its seen cell, the ring slot's hash and expiry, the pointer, and
// its fee (the payer's fee-token balance, the fee manager's, collected
// fees). The evicted hash gets its cell back with the expiry the slot had
// (at most now: the kernel refuses to evict a live one; a hash with no
// cell then has one that is not live, which reads the same). 1, else 0
// (the cache must be dropped).
@refines(rx3_ref, rx3_abs) @span(r, XR_SZ, c, XE_RES, w, XE_WSB, x, X3_TS) fn x3_undo(r: u64, c: u64, w: u64, x: u64) -> u64 {
    let mm = xe_mm();
    let e0 = load64(w);
    let p = e0 >> 32;
    if (e0 & 255) != XwKind.Nonce || p >= XE_RN || p != load64(x + X3_TPOS) {
        return 0;
    }
    let hc = xe_seen_find(mm, r + XR_REPLAY);
    if hc != 0 && hc <= XE_SCAP {
        xe_seen_del(mm, hc - 1);
    }
    let rs = xe_ring(p);
    hd_copy(rs, x + X3_TOLD, 32);
    let ex = load64(x + X3_TEXP);
    if ((e0 >> 8) & 1) == 1 && ex != 0 {
        if ex > x3_now {
            return 0;
        }
        xe_seen_put(mm, rs, p, ex);
    }
    store64(mem_sl(mm, XE_BYTES, XE_EXP + 8 * p, 8), ex);
    let mi = xe_misc();
    store64(mi + XM_PTR, p);
    let fee = xe_res_fee(mm, r, load64(c));
    let s = xr_sender_idx(r);
    let ftk = xr_fee_col(r);
    let fm = xi_fm;
    if s >= XE_MAXA || ftk >= XE_NTOK || fm >= XE_MAXA {
        return 0;
    }
    let pb = xe_cell(ftk, s);
    let lo = adc(load64(pb), fee, 0);
    let hi = adc(load64(pb + 8), 0, carry());
    store64(pb, lo);
    store64(pb + 8, hi);
    let fb = xe_cell(ftk, fm);
    let flo = sbb(load64(fb), fee, 0);
    let fhi = sbb(load64(fb + 8), 0, carry());
    store64(fb, flo);
    store64(fb + 8, fhi);
    let cl = mem_sl(mi, 512, XM_COLL + 16 * ftk, 16);
    let clo = sbb(load64(cl), fee, 0);
    let chi = sbb(load64(cl + 8), 0, carry());
    store64(cl, clo);
    store64(cl + 8, chi);
    return 1;
}

// The hot segment's keys for its writes: each position's ring slot key
// (keccak256(u(pos) . u(2))) and the evicted hash's seen key
// (keccak256(old . u(1))), XE_KB at a time.
fn x3_keys(h: u64) -> u64 {
    if h > PR_MAXTX {
        return 0;
    }
    let i = 0;
    let j = 0;
    while i < h fuel PR_MAXTX {
        if j >= XE_KB {
            xe_kmany(XE_KB);
            j = 0;
        }
        let x = x3_tsp(i);
        if x3_rkp[i] != wadd(load64(x + X3_TPOS), 1) {
            hd_u64_32(x + X3_TPRE, load64(x + X3_TPOS));
            hd_u64_32(x + X3_TPRE + 32, HD_RING);
            xe_kput(j, x + X3_TPRE, 64, x + X3_TRK);
            j = j + 1;
        }
        i = i + 1;
    }
    if j <= XE_KB {
        xe_kmany(j);
    }
    let i2 = 0;
    let j2 = 0;
    while i2 < h fuel PR_MAXTX {
        let x2 = x3_tsp(i2);
        store64(x2 + X3_TFL, 0);
        if xe_w32z(x2 + X3_TOLD) == 0 {
            store64(x2 + X3_TFL, 1);
            if x3_okp[i2] != wadd(load64(x2 + X3_TPOS), 1) {
                if j2 >= XE_KB {
                    xe_kmany(XE_KB);
                    j2 = 0;
                }
                hd_copy(x2 + X3_TPRE, x2 + X3_TOLD, 32);
                hd_u64_32(x2 + X3_TPRE + 32, HD_SEEN);
                xe_kput(j2, x2 + X3_TPRE, 64, x2 + X3_TOK);
                j2 = j2 + 1;
            }
        }
        i2 = i2 + 1;
    }
    if j2 <= XE_KB {
        xe_kmany(j2);
    }
    // the trie keys of the records the writes make (xe_nb.tl xe_gnonce's:
    // each seen entry's, and the ring slot's where it was empty), offered
    // to the state at the write (xn_offer) so it hashes none of them alone
    let i3 = 0;
    let j3 = 0;
    while i3 < h fuel PR_MAXTX {
        if j3 >= XE_KB - 1 {
            xe_kmany(j3);
            j3 = 0;
        }
        let x3 = x3_tsp(i3);
        xe_kput(j3, x3_rec(i3) + XR_SEEN, 32, x3 + X3_TSTR);
        j3 = j3 + 1;
        if load64(x3 + X3_TFL) == 0 && j3 < XE_KB {
            xe_kput(j3, x3 + X3_TRK, 32, x3 + X3_TRTR);
            j3 = j3 + 1;
        }
        i3 = i3 + 1;
    }
    if j3 <= XE_KB {
        xe_kmany(j3);
    }
    return 0;
}

// The proposal on parent (its selection in xpp_refs, xpp_n) at ts_ms: the
// cache checked against parent, the leading hot segment completed, filled
// and run on the kernel (x3_h transactions, their results in xpp_res; a gas
// cut ends the block there, its rest back to the queue's head), and the
// next import armed to write it. Nothing with TL_XE other than 3.
// budget: fill 300 ns/tx with a warm cache, kernel 250 ns/tx (5 shared vCPUs, direction only)
@refines(rx3_ref, rx3_abs) @span(parent, 32) fn x3_hot(parent: u64, ts_ms: Millis) -> u64 {
    x3_h = 0;
    x3_m = 0;
    x3_cut = 0;
    x3_gas = 0;
    x3_arm = 0;
    x3_live = 0;
    x3_jset = 0;
    x3_l_hot = 0;
    x3_l_gen = 0;
    x3_l_fill = 0;
    x3_l_inv = 0;
    x3_l_ring = 0;
    x3_l_pus = 0;
    x3_l_fus = 0;
    x3_l_kus = 0;
    x3_l_eus = 0;
    x3_l_rus = 0;
    x3_l_xus = 0;
    x3_l_rfus = 0;
    x3_l_rfn = 0;
    x3_l_once = 0;
    x3_l_t2 = 0;
    x3_l_aus = 0;
    x3_l_ius = 0;
    x3_l_afus = 0;
    x3_l_r3s = 0;
    x3_l_r3w = 0;
    x3_l_r3s0 = xn_r3_us(4);
    x3_l_r3w0 = xn_r3_us(5);
    x3_l_pfq = 0;
    let c0 = 0;
    while c0 < X3_WN fuel X3_WN {
        x3_lwhy[c0] = 0;
        c0 = c0 + 1;
    }
    if xe_mode != 3 {
        return 0;
    }
    xe_init();
    x3_init();
    let ok = 0;
    if x3_valid == 1 && mem_eq(bufaddr(x3_tag), parent, 32) == 1 {
        ok = 1;
    }
    x3_valid = 0;                    // the arenas change from here until a seal
    let n = xpp_n;
    if n == 0 || n > PR_MAXTX {
        return 0;
    }
    let t0 = imp_now_us();
    let ts: u64 = ts_ms / 1000;
    let hf = imp_hf_at(ts);
    let fk = na_tempo(hf);
    if imp_px_w != 0 || imp_pa_on != 0 || fork_before(fk, Fork.T12) || fork_after(fk, Fork.T15) || gas_zone != 0 || hf_num(hf) >= 4294967296 {
        // (TL_PAR workers would read the state before the segment's writes)
        x3_lwhy[X3_W_OFF] = n;
        return 0;
    }
    if fork_isnt(fk, x3_fk) {
        ok = 0;                      // the facts depend on the fork (T14's root-key retirement)
        x3_fk = fk;
    }
    gas_set_fork(FORK_OSAKA, fk);
    xe_fe_cfg(imp_chain, gp(GP_TX), gp(GP_TX_DATA_ZERO), gp(GP_TX_FLOOR_PER_TOKEN), HD_EXP_GAS);
    x3_blk(ts);
    x3_ser = wadd(x3_ser, 1);
    x3_dn = 0;
    let t = 0;
    while t < 4 fuel 4 {
        x3_fu[t] = 0;
        t = t + 1;
    }
    // the records, every position (x3_rsn: 0 the kernel's shape)
    let k = 0;
    let step = 0;
    while step < 129 && k < n fuel 129 {
        step = step + 1;
        let c = x3_prep(k, n, hf);
        if c == 0 {
            break;
        }
        k = wadd(k, c);
    }
    // their tokens' configs and fee sides (once a block)
    let m = 0;
    let i = 0;
    while i < n && i < PR_MAXTX fuel PR_MAXTX {
        if x3_rsn[i] == 0 {
            let xc = x3_rec(i);
            let tok = xr_token_col(xc);
            let ftk = xr_fee_col(xc);
            if tok >= XE_NTOK || ftk >= XE_NTOK {
                x3_rsn[i] = X3_W_IDX;
            } else if x3_toks(tok, ftk) == 0 {
                x3_rsn[i] = X3_W_FEE;
            } else {
                m = wadd(m, 1);
            }
        }
        i = i + 1;
    }
    x3_l_pus = wsub(imp_now_us(), t0);
    if m > 0 && ok == 0 {
        ok = x3_drop();
    }
    if m > 0 && ok == 1 && x3_node_ptr() != load64(xe_misc() + XM_PTR) {
        // (never: the cache follows the node's ring) dropped and filled again
        ok = x3_drop();
    }
    if ok == 0 || m == 0 {
        // no hot segment: the seam runs every transaction in arrival order
        let i0 = 0;
        while i0 < n && i0 < PR_MAXTX fuel PR_MAXTX {
            let w0 = x3_rsn[i0];
            if w0 == 0 {
                w0 = X3_W_CACHE;
            }
            x3_why(w0);
            i0 = i0 + 1;
        }
        x3_l_fus = wsub(imp_now_us(), t0);
        x3_l_once = 0;
        return 0;
    }
    x3_live = 1;
    // the cold keys of the block queued and issued together (a backend
    // that batches: xn_pf_on), then the fills below read them in place
    if xn_pf_on() == 1 {
        x3_pf_block(n);
    }
    // the cold cells of each candidate; with TL_XE3_ARRIVAL=1 only the
    // leading run (the rest X3_W_AFTER)
    let stop = 0;
    let nc = 0;
    let i1 = 0;
    while i1 < n && i1 < PR_MAXTX fuel PR_MAXTX {
        if x3_rsn[i1] == 0 && stop == 1 {
            x3_rsn[i1] = X3_W_AFTER;
        }
        if x3_rsn[i1] == 0 {
            let r = x3_rec(i1);
            let s = xr_sender_idx(r);
            let d = xr_recip_idx(r);
            let tk = xr_token_col(r);
            let fc = xr_fee_col(r);
            let w = 0;
            if s >= XI_MAX || d >= XI_MAX || tk >= XE_NTOK || fc >= XE_NTOK {
                w = X3_W_IDX;
            } else if x3_acc(s) == 0 || x3_acc(d) == 0 {
                w = X3_W_READ;
            } else if (x3_mark(r) & X3_MNOFT) != 0 && x3_utok(s) == 0 {
                w = X3_W_UTOK;           // a stored fee token preference: the generic path's
            } else if x3_bal(fc, s) == 0 || x3_bal(tk, s) == 0 || x3_bal(tk, d) == 0 {
                w = X3_W_READ;
            }
            x3_rsn[i1] = w;
            if w == 0 && nc < PR_MAXTX {
                x3_cand[nc] = i1;
                nc = wadd(nc, 1);
            }
        }
        if x3_rsn[i1] != 0 && x3_arr == 1 {
            stop = 1;
        }
        i1 = i1 + 1;
    }
    // the ring slots and seen entries the candidates can reach, from the
    // node (x3_ring_need); a live replay hash refuses its candidate
    let lus = 0;
    if nc > 0 && xe_x4 == 1 && x4_loaded == 0 {
        x4_ring_load();              // TL_XE=4: the whole ring once (xe_x4.tl), a one-time cost
        lus = x4_l_lus;
    }
    if nc > 0 {
        let tr0 = imp_now_us();
        let nk = x3_ring_need(nc);
        let tr1 = imp_now_us();
        if tr1 > tr0 {
            x3_l_rfus = wadd(x3_l_rfus, tr1 - tr0);
            x3_u_rf = wadd(x3_u_rf, tr1 - tr0);
        }
        if nk == XE_U64 {
            // a value did not read: no hot segment (the cache, consistent
            // but unusual, dropped next time)
            x3_live = 0;
            let jz = 0;
            while jz < nc && jz < PR_MAXTX fuel PR_MAXTX {
                if x3_cand[jz] < PR_MAXTX {
                    x3_rsn[x3_cand[jz]] = X3_W_READ;
                }
                jz = jz + 1;
            }
            nc = 0;
        } else {
            nc = nk;
        }
    }
    x3_n_rfn = wadd(x3_n_rfn, x3_l_rfn);
    x3_m = nc;
    let t1 = imp_now_us();
    // one-time costs (x3_once_us): the cold account fills past X3_FILL_SS
    // a candidate (a cache filled from nothing: the first proposal, a
    // drop); the ring and seen fills are the block's
    x3_l_once = 0;
    let el = 0;
    if t1 > t0 {
        el = t1 - t0;
    }
    let ch = wadd(wadd(x3_l_pus, x3_l_rfus), lus);
    if el > ch {
        let cold = el - ch;
        let ss = wmul(nc, X3_FILL_SS);
        if cold > ss {
            x3_l_once = wadd(x3_l_once, cold - ss);
        }
    }
    x3_l_once = wadd(x3_l_once, lus);    // TL_XE=4's ring load
    x3_u_once = wadd(x3_u_once, x3_l_once);
    // the kernel over the candidates in selection order; one it does not
    // run to a plain success (XeStat.Slow, invalid, a revert, undone) goes to
    // the general segment, the next runs (TL_XE3_ARRIVAL=1: the segment
    // ends there); a gas limit that no longer fits ends the block
    // (imp_execute1's gas cut: the rest back to the queue)
    let mm = xe_mm();
    let wsb = xe_wsm();
    let gl = imp_p_gas_limit;
    let shared = gl / 10;
    if hf_at(hf, Hardfork.T4) {
        shared = 0;
    }
    let left = wsub(gl, shared);
    x3_ptr0 = load64(xe_misc() + XM_PTR);
    let gas = 0;
    let h = 0;
    let j = 0;
    stop = 0;
    while j < nc && j < PR_MAXTX && h <= j fuel PR_MAXTX {
        let pk = x3_cand[j];
        if pk >= PR_MAXTX {
            rt_fatal(98);
            return 0;
        }
        let r2 = x3_rec(pk);
        if x3_cut == 1 {
            x3_rsn[pk] = X3_W_CUT;
        } else if stop == 1 {
            x3_rsn[pk] = X3_W_AFTER;
        } else if load64(r2 + XR_GAS) > left {
            x3_cut = 1;
            x3_rsn[pk] = X3_W_CUT;
        } else {
            let j1 = wadd(j, 8);
            if j1 < nc && j1 < PR_MAXTX && x3_cand[j1] < PR_MAXTX {
                xe_pf_tx(mm, x3_rec(x3_cand[j1]));
            }
            let j2 = wadd(j, 24);
            if j2 < nc && j2 < PR_MAXTX && x3_cand[j2] < PR_MAXTX {
                xe_pf_rec(x3_rec(x3_cand[j2]));
            }
            let p = load64(xe_misc() + XM_PTR);
            if p >= XE_RN {
                rt_fatal(92);
                return 0;
            }
            let pq = p + 8;
            if pq >= XE_RN {
                pq = pq - XE_RN;
            }
            if pq < XE_RN {
                xe_pf_ring(mm, pq);
            }
            let x = x3_tsp(h);
            hd_copy(x + X3_TOLD, xe_ring(p), 32);
            store64(x + X3_TEXP, load64(mem_sl(mm, XE_BYTES, XE_EXP + 8 * p, 8)));
            store64(x + X3_TPOS, p);
            let cl = x3_cell(h);
            xe_tx1(mm, r2, cl, wsb, 0);
            let cw = load64(cl);
            let st = XeStat(cw & 255);
            if st != XeStat.Ok {
                if st == XeStat.Revert {
                    x3_n_rev = wadd(x3_n_rev, 1);
                    if x3_undo(r2, cl, wsb, x) == 0 {
                        x3_live = 0;     // the arenas are not the node's: dropped next time
                        let i9 = 0;
                        while i9 < n && i9 < PR_MAXTX fuel PR_MAXTX {
                            x3_why(X3_W_CACHE);
                            i9 = i9 + 1;
                        }
                        return 0;
                    }
                }
                x3_rsn[pk] = x3_kwhy(r2, st, cw >> 8);
                if x3_arr == 1 {
                    stop = 1;
                }
            } else {
                let used = cw >> 8;
                left = wsub(left, used);
                gas = wadd(gas, used);
                let s2 = xr_sender_idx(r2);
                let d2 = xr_recip_idx(r2);
                let tk2 = xr_token_col(r2);
                let fc2 = xr_fee_col(r2);
                if s2 < XI_MAX && d2 < XI_MAX && tk2 < XE_NTOK && fc2 < XE_NTOK {
                    x3_dirty(fc2, s2);
                    x3_dirty(tk2, d2);
                    if tk2 != fc2 {
                        x3_dirty(tk2, s2);
                    }
                    x3_fu[fc2] = 1;
                }
                if h < PR_MAXTX {
                    x3_cand[h] = pk;     // (h <= j: a candidate already taken)
                }
                h = wadd(h, 1);
            }
        }
        j = j + 1;
    }
    if tcx_bal() == 1 && h > 0 && x3_cand[0] < PR_MAXTX {
        // TL_XE_CANARY: the first recipient's balance one higher
        let r3 = x3_rec(x3_cand[0]);
        let ti = xr_recip_idx(r3);
        let tok3 = xr_token_col(r3);
        if ti < XE_MAXA && tok3 < XE_NTOK {
            let cc = xe_cell(tok3, ti);
            store64(cc, wadd(load64(cc), 1));
            tcx_bal_spent();
        }
    }
    x3_h = h;
    x3_gas = gas;
    x3_ptr1 = load64(xe_misc() + XM_PTR);
    // the block: [the hot segment][the rest in selection order]; after a
    // gas cut the hot segment alone, the rest back to the queue's head
    x3_order(n);
    let q = 0;
    while q < h && q < PR_MAXTX fuel PR_MAXTX {
        xpp_res[q] = 1 | (((load64(x3_cell(q)) >> 8) & X3_U32) << 32);
        q = q + 1;
    }
    x3_keys(h);
    let t2 = imp_now_us();
    x3_l_t2 = t2;
    x3_l_hot = h;
    x3_l_fus = wsub(t1, t0);
    x3_l_kus = wsub(t2, t1);
    x3_u_fill = wadd(x3_u_fill, x3_l_fus);
    x3_u_prep = wadd(x3_u_prep, x3_l_pus);
    x3_u_k = wadd(x3_u_k, x3_l_kus);
    x3_n_hot = wadd(x3_n_hot, h);
    if h > 0 {
        x3_n_blk = wadd(x3_n_blk, 1);
    }
    x3_n_fill = wadd(x3_n_fill, x3_l_fill);
    if xe_x4 == 1 {
        // TL_XE=4: the hot segment's receipts to the sealer (xe_x4.tl)
        let t4 = imp_now_us();
        x4_hot(h, xpp_n);
        x3_l_t2 = imp_now_us();
        x3_l_rus = wsub(wsub(x3_l_t2, t4), x4_l_once);
        x3_l_once = wadd(x3_l_once, x4_l_once);    // the sealer's fork, once: not learned
        x3_u_once = wadd(x3_u_once, x4_l_once);
    }
    return h;
}

// The selection's n refs reordered as the block runs them: the positions
// whose x3_rsn is 0 (the kernel ran them, in that order: x3_cand) first,
// then the others in selection order, each counted in x3_why; after a gas
// cut (x3_cut) the others go back to the queue's head instead, last first.
@refines(rx3_ref, rx3_abs) fn x3_order(n: u64) -> u64 {
    let h = x3_h;
    if n > PR_MAXTX || h > n {
        rt_fatal(98);
        return 0;
    }
    let rb = bufaddr(xpp_refs);
    let tb = bufaddr(x3_rtmp);
    mem_copy(tb, rb, wmul(n, 4));
    let o = 0;
    while o < h && o < PR_MAXTX fuel PR_MAXTX {
        let pk = x3_cand[o];
        if pk >= n {
            rt_fatal(98);
            return 0;
        }
        xe_st32(mem_sl(rb, XPP_REFB, wmul(o, 4), 4), xe_ld32(mem_sl(tb, XPP_REFB, wmul(pk, 4), 4)));
        o = o + 1;
    }
    if x3_cut == 1 {
        let z = n;
        while z > 0 && z <= PR_MAXTX fuel PR_MAXTX {
            z = z - 1;
            if x3_rsn[z] != 0 {
                x3_why(x3_rsn[z]);
                xe_src_requeue(xe_ld32(mem_sl(tb, XPP_REFB, wmul(z, 4), 4)));
                xpp_l_cut = wadd(xpp_l_cut, 1);
            }
        }
        xpp_n = h;
        x3_n_cut = wadd(x3_n_cut, 1);
        return 0;
    }
    let i = 0;
    while i < n && i < PR_MAXTX && o < n fuel PR_MAXTX {
        if x3_rsn[i] != 0 {
            x3_why(x3_rsn[i]);
            xe_st32(mem_sl(rb, XPP_REFB, wmul(o, 4), 4), xe_ld32(mem_sl(tb, XPP_REFB, wmul(i, 4), 4)));
            o = wadd(o, 1);
        }
        i = i + 1;
    }
    if o != n {
        rt_fatal(98);                // every ref placed once
    }
    return 0;
}

// The x3_why reason of a kernel status st (with its XeStat.Slow case sub, the
// record's cases 1, 6 and 10 resolved as xe_nb.tl xe_slow_case does).
@insns(2600) @span(r, XR_SZ) fn x3_kwhy(r: u64, st: XeStat, sub: u64) -> u64 {
    let c = sub;
    if st == XeStat.Slow && (sub == 1 || sub == 6 || sub == 10) {
        let a0 = load64(r + XR_IDX);
        let s = a0 & 4294967295;
        let d = a0 >> 32;
        let a1 = load64(r + XR_COLF);
        let tok = a1 & 65535;
        let ftk = (a1 >> 16) & 65535;
        let xf = a1 >> 32;
        if sub == 1 {
            c = xe_slow_rec(s, d, tok, ftk, xf, (xf >> XR_K_SHIFT) & 15);
        } else if s < XE_MAXA && d < XE_MAXA && tok < XE_NTOK && ftk < XE_NTOK {
            let mi = xe_misc();
            let fs = load8(xe_flg(s));
            if sub == 10 {
                c = xe_slow_xfer(load64(mi + XM_CFG + 8 * tok), load8(xe_flg(d)), fs);
            } else {
                let gl = load64(r + XR_GAS);
                let maxf = load64(r + XR_MAXFEE);
                let prio = load64(r + XR_PRIO);
                let bf = load64(mi + XM_BASEFEE);
                let price = maxf;
                if prio <= maxf && bf <= maxf - prio {
                    price = bf + prio;
                }
                c = xe_slow_fee(xe_spend(gl, maxf), xe_spend(gl, price), load64(mi + XM_CFG + 8 * ftk), fs);
            }
        }
    }
    let w = xe_kwhy(st, c);
    if w >= X3_WN {
        return X3_W_SHAPE;
    }
    return w;
}

// One more transaction of the proposal's x3_why for reason w.
fn x3_why(w: u64) -> u64 {
    if w < X3_WN {
        x3_lwhy[w] = wadd(x3_lwhy[w], 1);
    }
    return 0;
}

// The hot transactions ahead of the general segment (xe_pipe.tl assembles
// and executes the block from this position on).
@total fn x3_base() -> u64 {
    if x3_live == 1 {
        return x3_h;
    }
    return 0;
}

// Around the general segment's import (xpp_exec_once): its xe_hot_put
// writes the segment (armed while the cache is live, a segment of 0 too:
// the journal's mark is set there).
fn x3_arm_on() -> u64 {
    if x3_l_t2 != 0 {
        x3_l_aus = wsub(imp_now_us(), x3_l_t2);
        x3_l_t2 = 0;
    }
    x3_arm = x3_live;
    x3_hb = 0;
    x3_jset = 0;
    return 0;
}

fn x3_arm_off(us: u64) -> u64 {
    x3_l_ius = wadd(x3_l_ius, us);
    x3_arm = 0;
    x3_hb = 0;
    return 0;
}

// ---- the segment into the node state -----------------------------------------------

// With the early r3 stream on (x3_r3e), n more writes of the segment into
// the node state: every x3_r3n of them the records written so far go to
// r3 (xn_root_early: store/state_r3.tl sr3_early), so its workers apply and
// hash them while the rest of the segment is written, not only after it.
// Any point between two writes is safe: a write is whole when xn_wr
// returns, and a record written again is marked and streamed again.
fn x3_r3_tick(n: u64) -> u64 {
    if x3_r3e == 0 {
        return 0;
    }
    x3_r3c = wadd(x3_r3c, n);
    if x3_r3c < x3_r3n {
        return 0;
    }
    x3_r3c = 0;
    xn_root_early();
    return 0;
}

// Every balance cell the segment wrote, its final value, then the fee
// manager's balance and collected_fees[coinbase] in each fee token it paid
// in.
@unspecced("writes each balance into its store record through xn_wr: no term names a store record") @cell(balance) fn x3_put_bal() -> u64 {
    let v = x3_s(X3_SV);
    let n = x3_dn;
    if n > X3_DLN {
        rt_fatal(99);
        return 0;
    }
    let q = 0;
    while q < n fuel X3_DLN {
        // the account's xi record (its key and handles) 16 ahead, then the
        // handle's record and the kernel's cell 8 ahead
        let qb = wadd(q, 16);
        if qb < n {
            let eb = load64(mem_sl(x3_dlm(), X3_DLB, 8 * qb, 8));
            let tb = eb & 255;
            let ib = eb >> 8;
            if tb < XE_NTOK && ib < XI_MAX {
                prefetch(xi_rec(ib) + XA_BKEY);
                prefetch(xi_rec(ib) + XA_HB + 8 * tb);
            }
        }
        let qa = wadd(q, 8);
        if qa < n {
            let ea = load64(mem_sl(x3_dlm(), X3_DLB, 8 * qa, 8));
            let ta = ea & 255;
            let ia = ea >> 8;
            if ta < XE_NTOK && ia < XI_MAX {
                xn_hpfw(load64(xi_rec(ia) + XA_HB + 8 * ta));
                if ia < XE_MAXA {
                    prefetch(xe_cell(ta, ia));
                }
            }
        }
        let e = load64(mem_sl(x3_dlm(), X3_DLB, 8 * q, 8));
        let t = e & 255;
        let i = e >> 8;
        if t < XE_NTOK && i < XI_MAX {
            let c = xe_cell(t, i);
            let r = xi_rec(i);
            xe_put128(v, load64(c), load64(c + 8));
            let h = xn_wr(xi_trec(t) + 12, r + XA_BKEY, load64(r + XA_HB + 8 * t), v);
            if h == 0 {
                rt_fatal(99);
                return 0;
            }
            store64(r + XA_HB + 8 * t, h);
            x3_r3_tick(1);
        }
        q = q + 1;
    }
    let fm = xi_fm;
    let fma = xi_fixa(XFA_FM) + 12;
    let t2 = 0;
    while t2 < XE_NTOK fuel XE_NTOK {
        if x3_fu[t2] == 1 && fm < XI_MAX {
            let tr = xi_trec(t2);
            let c2 = xe_cell(t2, fm);
            let fr = xi_rec(fm);
            xe_put128(v, load64(c2), load64(c2 + 8));
            let h2 = xn_wr(tr + 12, fr + XA_BKEY, load64(fr + XA_HB + 8 * t2), v);
            if h2 == 0 {
                rt_fatal(99);
                return 0;
            }
            store64(fr + XA_HB + 8 * t2, h2);
            let cl = mem_sl(xe_misc(), 512, XM_COLL + 16 * t2, 16);
            xe_put128(v, load64(cl), load64(cl + 8));
            let h3 = xn_wr(fma, tr + XT_COLL, load64(tr + XT_HCOLL), v);
            if h3 == 0 {
                rt_fatal(99);
                return 0;
            }
            store64(tr + XT_HCOLL, h3);
        }
        t2 = t2 + 1;
    }
    return 0;
}

// The segment's nonces: every evicted hash's seen entry zeroed, then each
// transaction's seen entry (its valid_before) and ring slot, then the ring
// pointer (xe_nb.tl xe_wb's order: evictions before inserts).
@unspecced("writes the nonce entries into store records through xn_wr: no term names a store record") @cell(nonce) fn x3_put_nonce(h: u64) -> u64 {
    if h > PR_MAXTX {
        return 0;
    }
    let nm = xe_fixa_nm();
    let v = x3_s(X3_SV);
    let z = x3_s(X3_SK);
    hd_zero(z, 32);
    let i = 0;
    while i < h fuel PR_MAXTX {
        x3_spf_old(i, h, nm);
        let x = x3_tsp(i);
        let p = load64(x + X3_TPOS);
        if p >= XE_RN {
            rt_fatal(99);
            return 0;
        }
        if load64(x + X3_TFL) == 1 {
            if xn_wr(nm, x + X3_TOK, load64(x3_hdl(p) + 8), z) == 0 {
                rt_fatal(99);
                return 0;
            }
            x3_r3_tick(1);
        }
        i = i + 1;
    }
    let i2 = 0;
    while i2 < h fuel PR_MAXTX {
        x3_spf_new(i2, h, nm);
        let x2 = x3_tsp(i2);
        let r = x3_rec(i2);
        let p2 = load64(x2 + X3_TPOS);
        if p2 >= XE_RN {
            rt_fatal(99);
            return 0;
        }
        let hd = x3_hdl(p2);
        hd_u64_32(v, load64(r + XR_VB));
        let ws = xn_wr_h(nm, r + XR_SEEN, x2 + X3_TSTR, v);
        if ws == 0 {
            rt_fatal(99);
            return 0;
        }
        store64(hd + 8, ws);
        let wr = 0;
        if load64(x2 + X3_TFL) == 0 {
            wr = xn_wr_h(nm, x2 + X3_TRK, x2 + X3_TRTR, r + XR_REPLAY);
        } else {
            wr = xn_wr(nm, x2 + X3_TRK, load64(hd), r + XR_REPLAY);
        }
        if wr == 0 {
            rt_fatal(99);
            return 0;
        }
        store64(hd, wr);
        x3_r3_tick(2);
        i2 = i2 + 1;
    }
    if h > 0 {
        hd_u64_32(v, x3_ptr1);
        let kp = mem_sl(x3_sbm(), X3_SB, X3_SKP, 32);
        let hp = xn_wr(nm, kp, xe_hptr, v);
        if hp == 0 {
            rt_fatal(99);
            return 0;
        }
        xe_hptr = hp;
    }
    return 0;
}

// Hot transaction i's receipt tail (xe_nb.tl xe_take's layouts: in xe_rt
// the bloom, Transfer(from, to, amount) by the token, Transfer(payer, fee
// manager, fee) by the fee token; transferWithMemo's in xe_rt2 with
// TransferWithMemo(from, to, memo; amount) by the token between them, its
// memo the 32 bytes at the calldata's offset + 68 of the raw bytes) and
// exec's outputs (if_success, if_gas_used, if_logs) for the RPC's kept
// receipt. The tail's address: an 8-byte length, then the bytes.
@pre(i < PR_MAXTX) fn x3_tail(i: u64) -> u64 {
    let ref = x3_ref(i);
    let r = x3_srec(ref);
    let cw = load64(x3_cell(i));
    let si = xr_sender_idx(r);
    let ti = xr_recip_idx(r);
    let tok = xr_token_col(r);
    let ftk = xr_fee_col(r);
    let fm = xi_fm;
    if si >= XI_MAX || ti >= XI_MAX || tok >= XE_NTOK || ftk >= XE_NTOK || fm >= XI_MAX {
        rt_fatal(98);
        return 0;
    }
    let sr = xi_rec(si);
    let tr = xi_rec(ti);
    let fr = xi_rec(fm);
    let kr = xi_trec(tok);
    let fk = xi_trec(ftk);
    let fee = xe_res_fee(xe_mm(), r, cw);
    let fl = xr_flags(r);
    if ((fl >> XR_K_SHIFT) & 15) == XR_K_MEMO {
        let cd = (fl >> XR_CD_SHIFT) & 4095;
        let n = xr_raw_len(r);
        if n > XSV_RAWC || cd > n || n - cd < 100 {
            rt_fatal(98);
            return 0;
        }
        let memo = mem_sl(x3_sraw(ref, n), n, cd + 68, 32);
        let md = x3_s(X3_SK2);
        keccak256(memo, 32, md);
        let b2 = xe_rt2m();
        let bl2 = b2 + 11;
        rlp_copy_s(bl2, xe_bltp(tok, ftk, 1, fm), 256);
        hd_bl_bits(bl2, load64(sr + XA_BLOOM));
        hd_bl_bits(bl2, load64(tr + XA_BLOOM));
        hd_bl_bits(bl2, xe_bl3(md));
        let p2 = b2 + 270;
        xe_cp20(p2 + 3, kr + 12);
        xe_cp32(p2 + 59, sr);
        xe_cp32(p2 + 92, tr);
        xe_put128(p2 + 125, load64(r + XR_AMT), load64(r + XR_AMT + 8));
        let m2 = b2 + 427;
        xe_cp20(m2 + 3, kr + 12);
        xe_cp32(m2 + 59, sr);
        xe_cp32(m2 + 92, tr);
        xe_cp32(m2 + 125, memo);
        xe_put128(m2 + 158, load64(r + XR_AMT), load64(r + XR_AMT + 8));
        let q2 = b2 + 617;
        xe_cp20(q2 + 3, fk + 12);
        xe_cp32(q2 + 59, sr);
        xe_cp32(q2 + 92, fr);
        xe_put128(q2 + 125, fee, 0);
        if_success = 1;
        if_gas_used = cw >> 8;
        if_logs = b2 + 267;
        if_logs_len = XE_RT2 - 267;
        return b2;
    }
    let b = xe_rtm();
    let bl = b + 11;
    rlp_copy_s(bl, xe_bltp(tok, ftk, 0, fm), 256);
    hd_bl_bits(bl, load64(sr + XA_BLOOM));
    hd_bl_bits(bl, load64(tr + XA_BLOOM));
    let p = b + 270;
    xe_cp20(p + 3, kr + 12);
    xe_cp32(p + 59, sr);
    xe_cp32(p + 92, tr);
    xe_put128(p + 125, load64(r + XR_AMT), load64(r + XR_AMT + 8));
    let q = b + 427;
    xe_cp20(q + 3, fk + 12);
    xe_cp32(q + 59, sr);
    xe_cp32(q + 92, fr);
    xe_put128(q + 125, fee, 0);
    if_success = 1;
    if_gas_used = cw >> 8;
    if_logs = b + 267;
    if_logs_len = XE_RT - 267;
    return b;
}

// node/import.tl imp_execute1 (xe_nb.tl xe_block_begin with TL_XE=3),
// after exec_block_begin with the receipts trie open and the lanes begun
// (ok: 1 in the plain build branch): when
// armed, the hot segment's writes into the node state, its receipts into
// the trie (keys 0 .. h - 1), its gas into the lanes and imp_gas_sum, its
// kept receipts; returns h, the general segment's first receipt index.
// 0 when not armed.
// budget: emit 900 ns/tx (5 shared vCPUs, direction only)
@unspecced("calls x3_put_bal and x3_put_nonce, whose cells are store records no term names") @span(env, BE_SIZE) fn xe_hot_put(ok: u64, env: u64) -> u64 {
    x3_hb = 0;
    x3_vskip = 0;
    if x3_arm == 0 {
        return 0;
    }
    x3_arm = 0;
    let h = x3_h;
    if h > PR_MAXTX {
        rt_fatal(98);
        return 0;
    }
    let facts = 1;
    if load64(env + BE_TIMESTAMP) != x3_now || load64(env + BE_BASE_FEE) != x3_bf || load64(env + BE_GAS_LIMIT) != x3_gl {
        facts = 0;
    }
    if x3_vm == 1 {
        // verifying a peer's block (xe_x3v.tl): its import's plain branch
        // (ok 2) on the header the segment ran on, else nothing written:
        // the import runs every transaction and the cache is dropped
        if ok != 2 || facts == 0 {
            x3_live = 0;
            return 0;
        }
    } else if h > 0 && (ok != 1 || facts == 0) {
        rt_fatal(98);                // the segment ran on other block facts, or the import is not the plain build
        return 0;
    }
    let t0 = imp_now_us();
    x3_r3c = 0;
    if h > 0 {
        x3_put_bal();
        x3_put_nonce(h);
        // exec's per-block cache reads the node state again (tempo.tl
        // tp_cache_bound's reset; it is empty here)
        let tm = tp_miss;
        tp_miss = 0;
        sx_reset();
        tp_miss = tm;
        // the segment's records to the root engine now (r3: its workers
        // hash them during the receipts, the general segment and the
        // receipts root rather than after the block's close)
        if x3_r3e == 1 {
            xn_root_early();
        }
    }
    // the journal from here on: a new epoch, so a record the segment wrote
    // is journaled again when the general segment or exec's batched
    // write-back writes it (state.tl journals a record once an epoch)
    x3_jm = xn_jmark();
    x3_jset = 1;
    let t1 = imp_now_us();
    if xe_x4 == 1 && x4_on == 1 && x3_vm == 0 {
        // TL_XE=4: no receipt on L: the sealer builds them (xe_x4.tl)
        x4_put(h);
        x3_hb = h;
        let t3 = imp_now_us();
        x3_l_eus = wadd(x3_l_eus, wsub(t3, t0));
        x3_l_rus = wadd(x3_l_rus, wsub(t3, t1));
        return h;
    }
    let bl = imp_bloom_m();
    let b = xe_rtm();
    let b2 = xe_rt2m();
    let cum = 0;
    let i = 0;
    while i < h fuel PR_MAXTX {
        let g = load64(x3_cell(i)) >> 8;
        cum = wadd(cum, g);
        let e = 0;
        if x3_tail(i) == xe_rtm() {
            e = imp_receipt_tail(0x76, i, 1, cum, mem_sl(b, XE_RT, 8, XE_RT - 8), XE_RT - 8, bl);
        } else {
            e = imp_receipt_tail(0x76, i, 1, cum, mem_sl(b2, XE_RT2, 8, XE_RT2 - 8), XE_RT2 - 8, bl);
        }
        if e != 0 {
            rt_fatal(98);
            return 0;
        }
        imp_lanes_tx(1, g);
        if imp_keep == 1 {
            imp_gas_sum = cum;
            imp_keep_tx(i);
        }
        i = i + 1;
    }
    imp_gas_sum = cum;
    x3_hb = h;
    if x3_vm == 1 {
        x3_vskip = h;                // the import starts at block position h
    }
    let t2 = imp_now_us();
    x3_l_eus = wadd(x3_l_eus, wsub(t2, t0));
    x3_l_rus = wadd(x3_l_rus, wsub(t2, t1));
    return h;
}

// The receipts xe_hot_put put ahead of the import's own (its kept receipt
// index base).
@total fn xe_hot_base() -> u64 {
    return x3_hb;
}

// The block's leading transactions xe_hot_put wrote that the import's own
// loop skips: a peer's block verified through xe (its block holds them,
// xe_x3v.tl); 0 on the leader, whose import's block is the general
// segment alone.
@total fn xe_hot_skip() -> u64 {
    return x3_vskip;
}

// ---- after the execution ---------------------------------------------------------

// The open block's journal from the segment's writes on: an account record
// written, or a balance slot of a token xe knows, a receive-policy slot or
// a user_tokens slot, stales its account's cells.
fn x3_inv() -> u64 {
    let jn = xn_jn();
    let a = mem_sl(x3_sbm(), X3_SB, X3_SA, 20);
    let k = x3_s(X3_SK2);
    let reg = xi_fixa(XFA_REG) + 12;
    let fma = xi_fixa(XFA_FM) + 12;
    let j = x3_jm;
    while j < jn fuel 4194304 {
        let kind = xn_jent(j, a, k);
        if kind == 1 {
            let i = x3_find(a);
            if i < XI_MAX {
                x3_facts_sync(i, j);
            }
        } else if kind == 2 {
            let i2 = x3_rm_find(k);
            if i2 < XI_MAX {
                let r = xi_rec(i2);
                let ar = x3_ar(i2);
                if xe_eq32(r + XA_BKEY, k) == 1 {
                    let t = 0;
                    while t < XE_NTOK fuel XE_NTOK {
                        let tr = xi_trec(t);
                        if load64(tr + XT_USED) == 1 && hd_eqs(a, tr + 12, 20) == 1 {
                            x3_bal_sync(t, i2, j);
                        }
                        t = t + 1;
                    }
                } else if xe_eq32(r + XA_PKEY, k) == 1 && hd_eqs(a, reg, 20) == 1 {
                    if load64(ar + X3_AFE) == x3_ep && (load64(r + XA_SFL) & 255) == 0 {
                        let v = x3_s(X3_SV);
                        if xn_jval(j, v) == 1 {
                            let f = xe_flg(i2);
                            let o = load8(f);
                            let nf = o & (255 - XF_POLICY);
                            if load8(v + 31) != 0 {
                                nf = nf | XF_POLICY;
                            }
                            if nf != o {
                                store8(f, nf);
                                x3_l_inv = wadd(x3_l_inv, 1);
                            }
                        }
                    }
                } else if xe_eq32(r + XA_UKEY, k) == 1 && hd_eqs(a, fma, 20) == 1 {
                    if load64(ar + X3_AUE) == x3_ep {
                        let v2 = x3_s(X3_SV);
                        if xn_jval(j, v2) == 1 {
                            let nz = 1 - xe_w32z(v2);
                            if nz != load64(ar + X3_AUN) {
                                store64(ar + X3_AUN, nz);
                                x3_l_inv = wadd(x3_l_inv, 1);
                            }
                        }
                    }
                }
            }
        }
        j = j + 1;
    }
    return 0;
}

// Account i's facts after journal entry j wrote its record: its flags
// byte's XF_SLOW from the record as it is now (code, an existing account
// with nonce 0, from T14 a configuration commitment: x3_acc's rule), its
// XF_POLICY and XF_WIDE kept.
@pre(i < XI_MAX) fn x3_facts_sync(i: u64, j: u64) -> u64 {
    let a = x3_ar(i);
    if load64(a + X3_AFE) != x3_ep || (load64(xi_rec(i) + XA_SFL) & 255) != 0 {
        return 0;
    }
    let v = xn_jacct(j);
    if v == XE_U64 {
        return 0;
    }
    let slow = 0;
    if (v & 2) != 0 || (v & 5) == 5 {
        slow = XF_SLOW;
    }
    if fork_at(x3_fk, Fork.T14) && (v & 8) != 0 {
        slow = XF_SLOW;
    }
    let f = xe_flg(i);
    let o = load8(f);
    let nf = (o & (XF_POLICY | XF_WIDE)) | slow;
    if nf != o {
        store8(f, nf);
        x3_l_inv = wadd(x3_l_inv, 1);
    }
    return 0;
}

// The execution done (ok 1, its state final; 0: it failed): the cache
// follows the general segment's ring slots and loses every account it
// wrote; then it is the parent's post-state plus this block's, valid once
// the block is sealed (x3_sealed).
@refines(rx3_ref, rx3_abs) fn x3_after(ok: u64) -> u64 {
    let t0 = imp_now_us();
    if ok == 1 && x3_live == 1 && x3_jset == 1 {
        x3_senders();
    }
    let t4 = x4_fin(ok);             // TL_XE=4: the general receipts to the sealer
    x3_after1(ok);
    x4_take(t4);                     // TL_XE=4: the sealer's receipts root and bloom into the import's
    x3_l_afus = wsub(imp_now_us(), t0);
    return 0;
}

// The block's senders by position for the RPC (node/import.tl imp_senders,
// which vt_rx_save keeps with the kept receipts and node/rpc.tl's store
// reads as each transaction's from and fee payer): the import executed the
// general segment alone, so its senders are at 0 .. g - 1 while its kept
// receipts start at h (xe_hot_put); they move to h .. h + g - 1, and the
// hot segment's, from its records (XR_SENDER: the kernel ran only records
// with XR_F_SENDER), go to 0 .. h - 1. Only when the receipts are kept
// (imp_keep: the RPC on).
fn x3_senders() -> u64 {
    let h = x3_h;
    let n = xpp_n;
    if imp_keep == 0 || x4_kforced == 1 || h == 0 || h > n || n > PR_MAXTX {
        return 0;
    }
    let m = imp_senders_m();
    // last first: entry k goes to k + h, past every entry not yet moved
    let k = n - h;
    while k > 0 fuel PR_MAXTX {
        k = k - 1;
        let s = mem_sl(m, IMP_KEPT_REC, k * 32, 32);
        let d = mem_sl(m, IMP_KEPT_REC, wmul(wadd(k, h), 32), 32);
        store64(d, load64(s));
        store64(d + 8, load64(s + 8));
        store64(d + 16, load64(s + 16));
        store64(d + 24, load64(s + 24));
    }
    let i = 0;
    while i < h && i < PR_MAXTX fuel PR_MAXTX {
        xe_cp20(mem_sl(m, IMP_KEPT_REC, wmul(i, 32), 20), mem_sl(x3_rec(i), XR_SZ, XR_SENDER, 20));
        i = i + 1;
    }
    return h;
}

fn x3_after1(ok: u64) -> u64 {
    if x3_live == 0 {
        return 0;
    }
    if ok == 0 || x3_jset == 0 {
        x3_live = 0;
        return 0;
    }
    let np = x3_node_ptr();
    let p = load64(xe_misc() + XM_PTR);
    if np >= XE_RN || p >= XE_RN {
        x3_live = 0;
        return 0;
    }
    if np != p {
        let cnt = wsub(wadd(np, XE_RN), p);
        if np >= p {
            cnt = np - p;
        }
        let rn0 = x3_l_rfn;
        let sy = x3_ring_sync(p, cnt);
        x3_n_rfn = wadd(x3_n_rfn, wsub(x3_l_rfn, rn0));
        if sy == 0 {
            x3_live = 0;
            return 0;
        }
        store64(xe_misc() + XM_PTR, np);
        x3_l_ring = cnt;
        x3_n_ring = wadd(x3_n_ring, cnt);
    }
    if tcx_x3() != 1 {
        x3_inv();
    }
    x3_n_inv = wadd(x3_n_inv, x3_l_inv);
    return 0;
}

// The execution took exe us in all (xe_pipe.tl xe_exec_run's clock): the
// general segment's time is what the hot segment's phases (records and
// fill, kernel, emit) and the block's roots (the P line's root_us, every
// execution's) leave of it.
fn x3_done(exe: u64) -> u64 {
    if xe_mode != 3 {
        return 0;
    }
    x3_l_xus = wsub(wsub(wsub(wsub(exe, x3_l_fus), x3_l_kus), x3_l_eus), pr_stg[PR_G_ROOT]);
    if x3_l_xus > exe {
        x3_l_xus = 0;
    }
    x3_l_r3s = wsub(xn_r3_us(4), x3_l_r3s0);
    x3_l_r3w = wsub(xn_r3_us(5), x3_l_r3w0);
    x3_u_rest = wadd(x3_u_rest, x3_l_xus);
    x3_u_xblk = wadd(x3_u_xblk, 1);
    x3_u_e = wadd(x3_u_e, x3_l_eus);
    x3_u_r = wadd(x3_u_r, x3_l_rus);
    x3_u_x = wadd(x3_u_x, exe);
    return 0;
}

// The proposal sealed (ok 1, digest out) or not.
@span(out, 32) fn x3_sealed(ok: u64, out: u64) -> u64 {
    x4_sealed(ok, bufaddr(xpp_txr));  // TL_XE4_TXR=1: the sealer's transactions root is the seal's
    if x3_live == 1 && ok == 1 {
        mem_copy(bufaddr(x3_tag), out, 32);
        x3_valid = 1;
    }
    if xe_mode == 3 && ok == 1 {
        x3_l_gen = wsub(xpp_n, x3_base());
        x3_n_gen = wadd(x3_n_gen, x3_l_gen);
        let c = 0;
        while c < X3_WN fuel X3_WN {
            x3_twhy[c] = wadd(x3_twhy[c], x3_lwhy[c]);
            c = c + 1;
        }
    }
    x3_live = 0;
    return 0;
}

// ---- counters ----------------------------------------------------------------------

var x3_w: [u8; 384] = "x3_hot x3_gen x3_fill x3_inv x3_ring x3_drop x3_rev x3_cut x3_fill_ns x3_k_ns x3_emit_ns x3_rest_us x3_prep_ns x3_rcpt_ns x3_blk x3_rfill_us x3_once_us x3_pf xpp_xns xpp_xs_max x3_rfill_n x3_asm_us x3_imp_us x3_aft_us x3_r3s_us x3_r3w_us x3_root_us x3_gn x3_gh ";

// Word k of x3_w, then "=" v.
fn x3_kv(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let w = 0;
    while i < 384 && w <= k fuel 384 {
        let c = x3_w[i];
        if c == ' ' {
            w = wadd(w, 1);
        } else if w == k {
            put(c);
        }
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

// The XP line's (the last proposal): hot and general transactions, cells
// filled from the node state, cells the general segment changed (refreshed
// in place), ring slots caught up, cache drops (total), reverts undone
// (total), the gas cut, and L's ns a transaction in each phase, from
// xe_exec_run's clock: fill (the records' completion and the cold cells; of
// it x3_prep_ns the records') and kernel (with the segment's keys) a hot
// transaction, emit (the segment's writes and receipts; of it x3_rcpt_ns
// the receipts) a hot transaction, general (the execution less those
// three and the roots) a general one; the ring and seen fills' us
// (x3_ring_need, the drops), the one-time us the selection does not learn
// (x3_once_us), the keys queued for prefetch, the selection's learned ns a
// transaction (xe_pipe.tl xpp_xns) and the values the ring and seen fills
// read (x3_rfill_n); then x3_why, why each of the rest did not run hot.
fn x3_summary() -> u64 {
    if xe_mode != 3 {
        return 0;
    }
    let h = x3_l_hot;
    let g = x3_l_gen;
    x3_kv(0, h);
    x3_kv(1, g);
    x3_kv(2, x3_l_fill);
    x3_kv(3, x3_l_inv);
    x3_kv(4, x3_l_ring);
    x3_kv(5, x3_n_drop);
    x3_kv(6, x3_n_rev);
    x3_kv(7, x3_cut);
    x3_kv(8, xe_per(x3_l_fus, 1000, h));
    x3_kv(9, xe_per(x3_l_kus, 1000, h));
    x3_kv(10, xe_per(x3_l_eus, 1000, h));
    x3_kv(11, x3_l_xus);
    x3_kv(12, xe_per(x3_l_pus, 1000, h));
    x3_kv(13, xe_per(x3_l_rus, 1000, h));
    x3_kv(15, x3_l_rfus);
    x3_kv(16, x3_l_once);
    x3_kv(17, x3_l_pfq);
    x3_kv(18, xpp_xns);
    x3_kv(20, x3_l_rfn);
    x3_kv(21, x3_l_aus);
    x3_kv(22, wsub(wsub(x3_l_ius, x3_l_eus), pr_stg[PR_G_ROOT]));
    x3_kv(23, x3_l_afus);
    x3_kv(24, x3_l_r3s);
    x3_kv(25, x3_l_r3w);
    x3_kv(26, pr_stg[PR_G_ROOT]);
    x3_kv(27, x3_gn);
    x3_kv(28, x3_gh);
    x3_wprint(0);
    x4_print(0);
    return 0;
}

// " x3_why=<reason>:<count>,..." of the proposal (t 0) or the run (t 1),
// "-" when every transaction ran hot.
fn x3_wprint(t: u64) -> u64 {
    put(' ');
    put('x');
    put('3');
    put('_');
    put('w');
    put('h');
    put('y');
    put('=');
    let any = 0;
    let c = 0;
    while c < X3_WN fuel X3_WN {
        let v = x3_lwhy[c];
        if t == 1 {
            v = x3_twhy[c];
        }
        if v != 0 {
            if any == 1 {
                put(',');
            }
            put_num(c);
            put(':');
            put_num(v);
            any = 1;
        }
        c = c + 1;
    }
    if any == 0 {
        put('-');
    }
    return 0;
}

// The builder's RESULT line: the run's totals, the phases' ns a transaction,
// the final xpp_xns and the largest sample it learned (xpp_xs_max).
fn x3_result() -> u64 {
    if xe_mode != 3 {
        return 0;
    }
    let h = x3_n_hot;
    let g = x3_n_gen;
    x3_kv(0, h);
    x3_kv(1, g);
    x3_kv(2, x3_n_fill);
    x3_kv(3, x3_n_inv);
    x3_kv(4, x3_n_ring);
    x3_kv(5, x3_n_drop);
    x3_kv(6, x3_n_rev);
    x3_kv(7, x3_n_cut);
    x3_kv(8, xe_per(x3_u_fill, 1000, h));
    x3_kv(9, xe_per(x3_u_k, 1000, h));
    x3_kv(10, xe_per(x3_u_e, 1000, h));
    x3_kv(11, xe_per(x3_u_rest, 1, x3_u_xblk));
    x3_kv(12, xe_per(x3_u_prep, 1000, h));
    x3_kv(13, xe_per(x3_u_r, 1000, h));
    x3_kv(14, x3_n_blk);
    x3_kv(15, x3_u_rf);
    x3_kv(16, x3_u_once);
    x3_kv(17, x3_n_pfq);
    x3_kv(18, xpp_xns);
    x3_kv(19, xpp_xs_max);
    x3_kv(20, x3_n_rfn);
    x3_kv(27, x3_gn);
    x3_kv(28, x3_gh);
    x3_wprint(1);
    x4_print(1);
    return 0;
}
unitless x3_arm_off "disarms the next import (arm off): us is the microseconds the import waited and its result a status (0), not an offset";
unitless x3_put_nonce "writes the hot segment's seen (nonce) entries: h is a transaction count and its result a status (0), neither one a nonce";
