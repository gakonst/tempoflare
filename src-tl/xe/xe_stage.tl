// xe_stage.tl: the TL_XE=4 stage framework (docs/engine/xe_shard_exec.md,
// "Stage interface"). Prefix xsg_. The leader L orders each block and runs
// the kernel; every other per-block stage runs in processes of its own and
// reads what L publishes per block from one shared region mapped before any
// fork: emit/keys (SCHED: the node-state writes and the keys), roots
// (ROOTS: r3's stream and the state root, deferred), seal + finalize
// (ADMIT: receipts, the header, the RPC's store), the block store and
// consensus bookkeeping.
//
// The region (xsg_open, L, before any fork; a forked stage process inherits
// it and attaches its page tables with xo_populate):
//   control  L's words (posted, closed and dropped epochs: the futex words
//            stages sleep on), then one 128-byte line per stage process
//            (its done epoch, the futex word L and later stages sleep on;
//            its error, pid, asleep flag)
//   slots    XSG_NB block slots; block epoch E uses slot E % XSG_NB: its
//            header (the block's facts, its write-set range, its phase
//            bits), its n refs (u32: admission's pool slab, XR records) and
//            n result cells (the kernel's status | gas << 8, 8 bytes; 0 for
//            a position the kernel did not run), and one output area per
//            stage (a stage's results for the block: the roots stage's state
//            root, the seal stage's digest and receipts root, ...)
// Every word has one writer: L the control words and the slots' headers,
// refs and cells; stage process (k, p) its own line and, for p 0, stage k's
// output area. x86 keeps stores in order, so a publish is a plain store of
// the epoch after its payload (xe_sys.tl's header); a waiter that sleeps
// raises its asleep flag, then xo_fence, then rereads the word (no lost
// wake), and every sleep has a timeout.
//
// A block's write set is xe_st.tl's: the range [ws_off, ws_off + ws_n) of
// its shared ring (XM_R_WR, 40-byte entries kid | kind << 32 | (nibble + 1)
// << 40 then the 32-byte value; the old values in XM_R_WO), each key once
// with its final value for the block, kids resolved to hashed keys in the
// key table (XM_R_KT, sealed by xk_hseal before the range is posted). r3's
// WSR records read such ranges in place (store/r3.tl r3_wsr).
//
// Epochs: L numbers every block it posts E = 1, 2, ... (a re-proposal or a
// block on another parent gets a new epoch). Phases of E, each a store of E
// into its control word after the payload: POSTED (header, refs, cells),
// then the write set's watermark (ws_fin: entries [ws_off, ws_off + ws_fin)
// are final; streaming stages may take them), then CLOSED (ws_n final: the
// block's last write is in, its "close N"), then SEALED (L kept it as a
// candidate: its digest in the header) or DROPPED (abandoned: stages undo
// what they applied of it, from the old values, back to the epoch the drop
// names).
//
// Ordering: each stage process takes epochs in order and finishes E before
// E + 1 (per-key order across blocks holds because every process applies
// blocks in order); stages run pipelined against each other and against L,
// which may post up to XSG_NB - 1 epochs past the slowest stage. A stage
// that needs another's output for E waits on that stage's done words
// (xsg_wait_done): the seal stage waits on the roots stage's root for E
// while L goes on to E + 1.
//
// Key-hash split: a stage of np processes (np <= XSG_NP) gives key kid to
// process ((kid & 15) * np) >> 4, the partition r3's workers use (kid & 15
// is a slot kid's hashed-slot nibble: xe_st.tl's kid classes), so process p
// of a stage with np = R processes sees r3 worker p's keys. Writes commute
// per key: a key appears once per block, with its final value, so a process
// applies its keys of a block in any order.
//
// Back-pressure: before posting E, L needs slot E % XSG_NB free: every
// registered stage process done with E - XSG_NB (or that epoch dropped).
// xsg_wait_free spins, then sleeps on the laggard's done word; a stage that
// lags holds L back by at most XSG_NB - 1 blocks, never by dropping work.
//
// Failure: stage processes are forked with PDEATHSIG (they die with L); a
// wait that sees a registered stage process gone (xo_wait4) halts L (exit
// XSG_HALT): a block's stage work is never skipped silently.

@deterministic;

const XSG_HALT = 92;
const XSG_NB = 8;                  // block slots: L runs at most XSG_NB - 1 epochs past the slowest stage
const XSG_NS = 8;                  // stages
const XSG_NP = 16;                 // processes a stage, at most (the key-hash parts)
const XSG_S_EMIT = 0;              // emit/keys: node-state writes, the keys (SCHED)
const XSG_S_ROOTS = 1;             // roots: r3's stream, the deferred state root (ROOTS)
const XSG_S_SEAL = 2;              // seal + finalize: receipts, header, RPC store (ADMIT)
const XSG_S_STORE = 3;             // the block store's writes
const XSG_S_CONS = 4;              // consensus bookkeeping

// control (XSG_CTLB bytes)
const XSG_CTLB = 32768;
const XSG_C_POST = 0;              // L: the last epoch posted (stages sleep on it)
const XSG_C_CLOSE = 64;            // L: the last epoch closed
const XSG_C_SEAL = 128;            // L: the last epoch sealed
const XSG_C_DROP = 192;            // L: the last epoch dropped
const XSG_C_DROPTO = 200;          // L: the epoch the last drop rolls back to (stages undo every applied epoch past it)
const XSG_C_NP = 256;              // L: + 8 k: stage k's process count (0: not running)
const XSG_C_LINE = 4096;           // + 128 (XSG_NP k + p): stage process (k, p)'s line
const XSG_L_DONE = 0;              //   the last epoch it finished (L and later stages sleep on it)
const XSG_L_ERR = 8;               //   0, or why it stopped
const XSG_L_PID = 16;
const XSG_L_SLP = 24;              //   1 while it sleeps

// a slot (XSG_SLOTB bytes): header, refs, cells, outputs
const XSG_SLOTB = 409600;
const XSG_B_EPOCH = 0;             // the epoch in the slot
const XSG_B_PHASE = 8;             // XSG_P_* bits
const XSG_B_NUM = 16;              // block number
field XSG_B_NUM: BlockNum;
const XSG_B_PEPOCH = 24;           // the parent's epoch (0: the committed head)
const XSG_B_N = 32;                // transactions
field XSG_B_N: Len;
const XSG_B_H = 40;                // of them the hot segment's (positions 0 .. h - 1)
field XSG_B_H: Len;
const XSG_B_TS = 48;               // timestamp (s)
field XSG_B_TS: Timestamp;
const XSG_B_BF = 56;               // base fee
field XSG_B_BF: GasPrice;
const XSG_B_GL = 64;               // gas limit
field XSG_B_GL: Gas;
const XSG_B_GAS = 72;              // gas used
field XSG_B_GAS: Gas;
const XSG_B_FORK = 80;             // Tempo fork
const XSG_B_WSOFF = 88;            // the write set: xe_st.tl ring index of its first entry
field XSG_B_WSOFF: Off;
const XSG_B_WSN = 96;              //   its entries (final at CLOSED)
field XSG_B_WSN: Len;
const XSG_B_WSFIN = 104;           //   entries final so far (the watermark streaming stages read)
field XSG_B_WSFIN: Len;
const XSG_B_CB = 128;              // coinbase (20 bytes)
const XSG_B_PDIG = 160;            // parent digest (32)
const XSG_B_DIG = 192;             // the block's digest once SEALED (32)
const XSG_B_REFS = 4096;           // n u32 refs (XSG_NMAX)
const XSG_B_CELLS = 135168;        // n result cells, 8 bytes each (XSG_B_REFS + 4 XSG_NMAX)
const XSG_B_OUT = 397312;          // + 1536 k: stage k's output area (XSG_B_CELLS + 8 XSG_NMAX)
const XSG_OUTB = 1536;
const XSG_NMAX = 32768;            // transactions a block (PR_MAXTX)
const XSG_REGB = 3309568;          // XSG_CTLB + XSG_NB * XSG_SLOTB, rounded up to 4 KiB

// phase bits
const XSG_P_POSTED = 1;
const XSG_P_CLOSED = 2;
const XSG_P_SEALED = 4;
const XSG_P_DROPPED = 8;

var xsg_reg: u64;                  // the region (shared), mapped once by xsg_open
var xsg_opened: u64;               // 1 once xsg_open ran (its @once guard)
var xsg_pid: [u64; 128];           // L: the pid of stage process (k, p), XSG_NS x XSG_NP
var xsg_spin: u64;                 // polls before a wait sleeps

@span(return, XSG_REGB) fn xsg_m() -> u64 {
    if xsg_reg == 0 { exit(XSG_HALT); }
    return xsg_reg;
}

// The region, once, before any stage process forks (L).
@once fn xsg_open() -> u64 {
    if xsg_opened == 1 {
        return 0;
    }
    xsg_opened = 1;
    if xsg_reg == 0 {
        xsg_reg = xo_map(XSG_REGB, XO_POP);
    }
    xsg_spin = 4096;
    return 0;
}

@pre(off <= 32760) fn xsg_crd(off: u64) -> u64 {
    return load64(mem_sl(xsg_m(), XSG_REGB, off, 8));
}

@pre(off <= 32760) fn xsg_cwr(off: u64, v: u64) -> u64 {
    store64(mem_sl(xsg_m(), XSG_REGB, off, 8), v);
    return 0;
}

// Stage process (k, p)'s 128-byte line.
@pre(k < XSG_NS && p < XSG_NP) @span(return, 128) fn xsg_line(k: u64, p: u64) -> u64 {
    return mem_sl(xsg_m(), XSG_REGB, XSG_C_LINE + 128 * (XSG_NP * k + p), 128);
}

// Epoch e's slot.
@span(return, XSG_SLOTB) fn xsg_slot(e: u64) -> u64 {
    return mem_sl(xsg_m(), XSG_REGB, XSG_CTLB + XSG_SLOTB * (e % XSG_NB), XSG_SLOTB);
}

// Ref and result cell i of epoch e's slot, and stage k's output area.
@pre(i < XSG_NMAX) @span(return, 4) fn xsg_ref(e: u64, i: u64) -> u64 {
    return mem_sl(xsg_slot(e), XSG_SLOTB, XSG_B_REFS + 4 * i, 4);
}

@pre(i < XSG_NMAX) @span(return, 8) fn xsg_cell(e: u64, i: u64) -> u64 {
    return mem_sl(xsg_slot(e), XSG_SLOTB, XSG_B_CELLS + 8 * i, 8);
}

@pre(k < XSG_NS) @span(return, XSG_OUTB) fn xsg_out(e: u64, k: u64) -> u64 {
    return mem_sl(xsg_slot(e), XSG_SLOTB, XSG_B_OUT + XSG_OUTB * k, XSG_OUTB);
}

// Key kid's process in a stage of np processes (r3's worker partition).
@total fn xsg_part(kid: u64, np: u64) -> u64 {
    if np == 0 || np > XSG_NP {
        return 0;
    }
    return ((kid & 15) * np) >> 4;
}

// ---- L ------------------------------------------------------------------------------

// Stage k runs np processes (L, after forking them; pid of process p).
@pre(k < XSG_NS && p < XSG_NP) fn xsg_add(k: u64, p: u64, pid: u64) -> u64 {
    xsg_pid[XSG_NP * k + p] = pid;
    let n = xsg_crd(XSG_C_NP + 8 * k);
    if p + 1 > n {
        xsg_cwr(XSG_C_NP + 8 * k, p + 1);
    }
    return 0;
}

// 1 when every process of every running stage finished epoch e.
fn xsg_all_done(e: u64) -> u64 {
    let k = 0;
    while k < XSG_NS fuel XSG_NS {
        let np = xsg_crd(XSG_C_NP + 8 * k);
        let p = 0;
        while p < np && p < XSG_NP fuel XSG_NP {
            if load64(xsg_line(k, p) + XSG_L_DONE) < e {
                return 0;
            }
            p = p + 1;
        }
        k = k + 1;
    }
    return 1;
}

// A registered stage process that exited halts L (its block's work would
// otherwise never be done).
fn xsg_alive() -> u64 {
    let k = 0;
    while k < XSG_NS fuel XSG_NS {
        let np = xsg_crd(XSG_C_NP + 8 * k);
        let p = 0;
        while p < np && p < XSG_NP fuel XSG_NP {
            let pid = xsg_pid[XSG_NP * k + p];
            if pid != 0 && xo_wait4(pid, 1) == pid {
                exit(XSG_HALT);
            }
            p = p + 1;
        }
        k = k + 1;
    }
    return 0;
}

// Back-pressure: wait until epoch e may take its slot (every stage process
// finished e - XSG_NB, or the last drop abandoned that epoch: past the
// epoch it rolls back to).
fn xsg_wait_free(e: u64) -> u64 {
    if e <= XSG_NB {
        return 0;
    }
    let old = e - XSG_NB;
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        if xsg_all_done(old) == 1 || (xsg_crd(XSG_C_DROP) >= old && xsg_crd(XSG_C_DROPTO) < old) {
            return it;
        }
        if it > xsg_spin {
            let w = xsg_lagw(XSG_NS, old);
            let d = load64(w);
            if d < old {
                xo_wait(w, d, 1000000);
            }
            if it % 256 == 0 {
                xsg_alive();
            }
        }
        it = it + 1;
    }
    return it;
}

// Epoch e posted (its header, refs and cells written into its slot first):
// its phase, then the control word, then every stage woken.
fn xsg_post(e: u64) -> u64 {
    let s = xsg_slot(e);
    store64(s + XSG_B_EPOCH, e);
    store64(s + XSG_B_PHASE, XSG_P_POSTED);
    xsg_cwr(XSG_C_POST, e);
    xo_wake(mem_sl(xsg_m(), XSG_REGB, XSG_C_POST, 8), 64);
    return e;
}

// Epoch e's write set final up to fin entries (stages streaming it may take
// them).
fn xsg_ws(e: u64, fin: u64) -> u64 {
    store64(xsg_slot(e) + XSG_B_WSFIN, fin);
    return fin;
}

// Epoch e closed: its write set's n entries final ("close N").
fn xsg_close(e: u64, n: u64) -> u64 {
    let s = xsg_slot(e);
    store64(s + XSG_B_WSN, n);
    store64(s + XSG_B_WSFIN, n);
    store64(s + XSG_B_PHASE, load64(s + XSG_B_PHASE) | XSG_P_CLOSED);
    xsg_cwr(XSG_C_CLOSE, e);
    xo_wake(mem_sl(xsg_m(), XSG_REGB, XSG_C_POST, 8), 64);
    return e;
}

// Epoch e sealed with digest d32 (kept as a candidate).
@span(d32, 32) fn xsg_sealed(e: u64, d32: u64) -> u64 {
    let s = xsg_slot(e);
    xe_cp32(s + XSG_B_DIG, d32);
    store64(s + XSG_B_PHASE, load64(s + XSG_B_PHASE) | XSG_P_SEALED);
    xsg_cwr(XSG_C_SEAL, e);
    xo_wake(mem_sl(xsg_m(), XSG_REGB, XSG_C_POST, 8), 64);
    return e;
}

// Epoch e abandoned: every stage undoes what it applied of the epochs past
// to (the state goes back to epoch to's, the common ancestor).
fn xsg_drop(e: u64, to: u64) -> u64 {
    let s = xsg_slot(e);
    store64(s + XSG_B_PHASE, load64(s + XSG_B_PHASE) | XSG_P_DROPPED);
    xsg_cwr(XSG_C_DROPTO, to);
    xsg_cwr(XSG_C_DROP, e);
    xo_wake(mem_sl(xsg_m(), XSG_REGB, XSG_C_POST, 8), 64);
    return e;
}

// ---- stages (and L reading their results) ------------------------------------------------

// 1 when every process of stage k finished epoch e.
@pre(k < XSG_NS) fn xsg_done_all(k: u64, e: u64) -> u64 {
    let np = xsg_crd(XSG_C_NP + 8 * k);
    let p = 0;
    while p < np && p < XSG_NP fuel XSG_NP {
        if load64(xsg_line(k, p) + XSG_L_DONE) < e {
            return 0;
        }
        p = p + 1;
    }
    return 1;
}

// Wait until stage k finished epoch e (its output area for e then holds its
// results): the seal stage waits so on the roots stage's root. 1, or 0 when
// e was dropped meanwhile.
@pre(k < XSG_NS) fn xsg_wait_done(k: u64, e: u64) -> u64 {
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        if xsg_done_all(k, e) == 1 {
            return 1;
        }
        if xsg_crd(XSG_C_DROP) >= e && xsg_crd(XSG_C_DROPTO) < e {
            return 0;
        }
        if it > xsg_spin {
            // the laggard's done word, slept on with the value just read
            let w = xsg_lagw(k, e);
            let d = load64(w);
            if d < e {
                xo_wait(w, d, 1000000);
            }
        }
        it = it + 1;
    }
    return 0;
}

// A stage process: the next epoch past last to work on, once posted
// (sleeping on the posted word between blocks).
@pre(k < XSG_NS && p < XSG_NP) fn xsg_next(k: u64, p: u64, last: u64) -> u64 {
    let ln = xsg_line(k, p);
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        let e = xsg_crd(XSG_C_POST);
        if e > last {
            return wadd(last, 1);
        }
        if it > xsg_spin {
            store64(ln + XSG_L_SLP, 1);
            xo_fence();
            if xsg_crd(XSG_C_POST) == e {
                xo_wait(mem_sl(xsg_m(), XSG_REGB, XSG_C_POST, 8), e, 100000000);
            }
            store64(ln + XSG_L_SLP, 0);
        }
        it = it + 1;
    }
    return last;
}

// Stage process (k, p) finished epoch e (its outputs written first): its
// done word, then its waiters woken.
@pre(k < XSG_NS && p < XSG_NP) fn xsg_done(k: u64, p: u64, e: u64) -> u64 {
    let w = xsg_line(k, p) + XSG_L_DONE;
    store64(w, e);
    xo_wake(w, 64);
    return e;
}
unitless xsg_crd.off "a byte offset into the control region, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless xsg_cwr.off "a byte offset into the control region, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";

// The done word of the first registered process of stage k (of every
// running stage when k is XSG_NS) that has not finished epoch e: the word a
// wait for e sleeps on, with the value it read there (the futex compares
// it, so a done store after that read ends the sleep at once). The posted
// word when none lags: every wait is for an epoch at or below the last one
// posted, so the caller's check of the value skips the sleep.
@span(return, 8) fn xsg_lagw(k: u64, e: u64) -> u64 {
    let j = 0;
    while j < XSG_NS fuel XSG_NS {
        if k == j || k == XSG_NS {
            let np = xsg_crd(XSG_C_NP + 8 * j);
            let p = 0;
            while p < np && p < XSG_NP fuel XSG_NP {
                let w = mem_sl(xsg_line(j, p), 128, XSG_L_DONE, 8);
                if load64(w) < e {
                    return w;
                }
                p = p + 1;
            }
        }
        j = j + 1;
    }
    return mem_sl(xsg_m(), XSG_REGB, XSG_C_POST, 8);
}
