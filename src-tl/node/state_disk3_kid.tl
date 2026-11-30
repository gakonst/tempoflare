// state_disk3_kid.tl: STATE_FILES=disk3's forked build child, the store
// side (prefix d3c_; docs/engine/disk3.md "Forked build child"). The next
// leader's build of block N+1 runs in a process forked from the validator
// on top of P: a sealed block not committed yet, possibly several pending
// slots above the committed head. The child reads as a forked reader
// (node/state_disk3_rd.tl: committed values at a pinned epoch, misses
// through a v2 reader slot of its own, never a shared write) with the
// writes of the path from the committed head to P preloaded into its
// private overlay as a base layer below its journal, executes the block
// there, and dumps its own writes (ovl_dump) for the validator to load
// into a block opened on P (ovl_load).
//
//   open    d3c_open (the store's open, before anything forks) reserves the
//           child's v2 reader slot, pinning nothing while no child is armed.
//   owner   d3c_arm(P) before the fork, positioned at P with no block open
//           (or an empty one): the path from the committed head to P; the
//           stager's ring entry of each kept slot at its bottom
//           (node/state_disk3_stx.tl, built at the keep in shared memory
//           mapped before any fork: no copy here); the rest exported into a
//           private buffer the child inherits (every key those slots wrote,
//           at its value at P; an account one of them destroyed as a
//           delete before them); the slot pinned at the store's newest view.
//           d3c_park(a, pid) after the fork; d3c_reaped() once the child
//           reads no more (reaped, or it published its write set: it reads
//           nothing after), which unpins the slot for the next one.
//   child   d3c_claim(a) right after the fork: the reader slot claimed
//           (d3r_start, v3t_rdhold_set: word 8 of its own page, so its own
//           children read nothing, exit 92), then every op applied to the
//           overlay as its base, oldest slot first, the export last: a ring
//           entry's ops read straight from the ring (no copy: its pages
//           are shared, a copy's would fault in), then checked against the
//           lowest cut since the arm and the ring's write end (moved: exit
//           81, the validator builds in its own process; what a moved ring
//           put in the overlay is the doomed child's own memory). Then state_begin_block, the block's
//           execution, ovl_seal (it keeps the digest) and ovl_dump.
//   output  ovl_dump(0 or the sealed digest, out, cap): the child's own
//           writes in node/state_full.tl's write-set records (d3r_dump),
//           with kind 4 (8 kind | 24 address) for an account it destroyed;
//           ovl_load(p, n) on the validator applies them to its open block
//           through the table's write calls (journaled, streamed into r3,
//           kept by a seal), with the checks node/state_full.tl's makes.
//
// Soundness: nothing but P and the slots below it commits while the child
// reads (a commit of anything else first kills it and refuses its write
// set: d3c_commit, from node/state_disk3.tl d3_commit1), so a committed
// epoch the child pins (at its claim, at its block's begin, or newer when a
// value it reads is newer) is a prefix of the path, whose writes the base shadows with the same values,
// destroys included (a base wipe zeroes every slot of the account the base
// does not hold); eviction and the stager's lagging view change only where
// a committed value comes from (the forked-reader rules), never which ones
// exist up to the pin. has_storage over slots the path or the block zeroed
// would need the store's slots listed: the child stops there (exit 82).
//
// Exits in the child: 81 the ring moved under its copy, 82 a has_storage
// it cannot answer exactly, 83 no claim (not a fork of the table's owner,
// not armed, a malformed op), 84 the base does not fit the overlay.
//
// Checked.

@deterministic;

const D3C_XB = 134217728;          // the export's op buffer (private, inherited by the child)
const D3C_PN = 1040;               // path slots at most (the table's overlay slots)
const D3C_OB = 192;                // an op's scratch (node/state_disk3_stx.tl D3X_OB)
enum D3cExit {
    Moved = 81,
    Hs,
    Bad,
    Full,
}
const D3C_WS_NONE = 18446744073709551615;

// One child at a time. A token is the armed reader slot (v2e_reserve's id
// + 1): made only by d3c_arm, which refuses while one is armed; it ends
// once in each process: in the child at its claim, in the validator parked
// with the child's pid (d3c_park) or given back when the fork failed
// (d3c_unarm); a parked one comes out (d3c_unpark) only to be released
// (d3c_release), which unpins the slot. Only those steps write d3c_tok
// (122), a claim takes an armed token (112, 127) and a token left unended
// or used twice is 124 or 123.
session D3cKid {
    -> D3cArmed by d3c_arm;
    D3cArmed -> by d3c_claim;
    D3cArmed -> by d3c_park;
    D3cArmed -> by d3c_unarm;
    -> D3cArmed by d3c_unpark;
    D3cArmed -> by d3c_release;
    parks d3c_tok;
}

var d3c_tok: [u64; 1];
var d3c_slot: u64;                 // the child's v2 reader slot (v2e_reserve's id + 1, 0 none)
var d3c_armed: u64;                // 1 from an arm to its release
var d3c_cpid: u64;                 // the parked child's pid
var d3c_xb: u64;                   // D3C_XB bytes, private
var d3c_path: [u64; 1040];         // the path from the committed head to P, oldest first
var d3c_pn: u64;
var d3c_kn: u64;                   // its bottom slots handed as ring entries
var d3c_rs: [u64; 1040];           // per ring slot: its ops' first byte (absolute), bytes and count
var d3c_rb: [u64; 1040];
var d3c_ro: [u64; 1040];
var d3c_xn: u64;                   // export bytes
var d3c_xo: u64;                   // export ops
var d3c_kid: u64;                  // 1 in a claimed child
var d3c_wp0: u64;                  // the child: the base's last write position
var d3c_sealed: u64;
var d3c_sdig: [u8; 32];
var d3c_pdig: [u8; 33280];         // per path slot: its digest at the arm
var d3c_nc: u64;                   // path slots committed since the arm
var d3c_taint: u64;                // 1: something off the path committed while the child was armed
// The build child's canaries live in the test builds only
// (tests/d3_canary.tl d3t_c_*; node/state_disk3_canary_none.tl here).
var d3c_ob: [u8; 192];
var d3c_ab: [u8; 112];
var d3c_hd: [u8; 24];
var d3c_h: [u8; 32];
var d3c_sv: [u8; 32];
// counters (the validator's): arms, refusals, slots handed as ring entries,
// slots exported, export ops, bytes and ns, write sets loaded and their
// records; (the child's) its base's ns, ops and bytes copied from the ring
var d3c_n_arm: u64;
var d3c_n_ref: u64;
var d3c_n_ring: u64;
var d3c_n_exp: u64;
var d3c_n_xops: u64;
var d3c_n_xbytes: u64;
var d3c_n_xns: u64;
var d3c_n_load: u64;
var d3c_n_lrec: u64;
var d3c_wk: [u8; 832];            // ovl_load's warmed keys: V3T_BG of addr20 | slot32
var d3c_n_taint: u64;
var d3c_pre_ns: u64;
var d3c_pre_ops: u64;
var d3c_pre_rbytes: u64;
var d3c_clm_ns: u64;               // the child: its claim's view (d3r_start), ns
var d3c_clm_rl: u64;               // the child: 1 when that view loaded another generation's index
var d3c_clm_t: u64;                // the child: when its claim ended (r3s_now)
var d3c_nops: [u64; 1];            // ops the last d3c_ring_apply / d3c_xapply put into the base (an array: no stored scalar, node/state_disk3_par.tl d3w_v)

// The fill log (TL_D3_KFOLD, default 1; docs/engine/disk3.md section 15):
// every committed value the armed child reads from somewhere other than the
// record table (the store, the side table, its block-begin batch) is
// appended to a shared region the validator maps at the store's open, and
// the validator folds it into the table as fills (d3c_fold): while the
// child runs, at ovl_load before the write set (so adopting its block reads
// none of its keys from the store) and after a shadowed child
// (node/state_disk3_sh.tl). One writer per word: the validator writes the
// header (its used bytes, D3C_LG0) at the arm, before the fork; the child
// appends records and then raises the header; the validator reads records
// only below the header it read. A record: kind 1, an account (8 kind | 8
// address | 32 the reader's 128-byte answer: exists, nonce, balance, code
// hash, cc, stored storage) or kind 2, a slot (8 kind | 8 address | 32 slot
// | 64 value).
// Why a fold is the committed value now: the child reads the committed
// state only for keys its base (the path from the head to P) does not
// hold, and while it is armed nothing but the path's slots commits
// (d3c_commit kills it and taints otherwise), each of whose keys the base
// holds; so a key it read from the committed state had that value at every
// epoch from its pin to now. The validator keeps checking commits against
// the path after the child is reaped, until the next arm (d3c_flive), and
// folds nothing once a commit left it (d3c_taint). A key the table holds is
// skipped (its entry is the truth), and a slot whose account the table
// does not hold is skipped (fills need the account's entry).
const D3C_LGB = 16777216;          // the log (shared, NORESERVE)
const D3C_LG0 = 64;                // its header
const D3C_LGA = 160;
const D3C_LGS = 96;
var d3c_lg: u64;                   // D3C_LGB bytes, shared
var d3c_lgon: u64;                 // TL_D3_KFOLD
var d3c_klg: [u8; 16] = "TL_D3_KFOLD=";
var d3c_flive: u64;                // 1 from an arm until the next: the log may be folded
var d3c_fpos: u64;                 // the validator: bytes of the log folded
var d3c_lgend: u64;                // the child: its log's end
var d3c_n_lg: u64;                 // the child: records logged
var d3c_n_lgdrop: u64;             // the child: records past the log's room
var d3c_n_fa: u64;                 // the validator: accounts folded
var d3c_n_fs: u64;                 // slots folded
var d3c_n_fheld: u64;              // records whose key the table held
var d3c_n_fnoa: u64;               // slots whose account it did not hold
var d3c_n_fns: u64;                // ns folding

// Counters: 0 arms, 1 refusals, 2 slots handed as ring entries, 3 slots
// exported, 4 export ops, 5 export bytes, 6 export ns, 7 write sets loaded,
// 8 their records; the child's 9 base ns, 10 base ops, 11 ring bytes
// copied, 12 path slots, 13 of them ring entries; 14 children killed by a
// commit off their path, 15 path slots committed since the last arm; the
// child's 16 claim view ns, 17 1 when it loaded another index, 18 ns
// since its claim ended, 19 its reads that missed the table (store reads).
@total fn d3c_stat(i: u64) -> u64 {
    if i == 0 {
        return d3c_n_arm;
    }
    if i == 1 {
        return d3c_n_ref;
    }
    if i == 2 {
        return d3c_n_ring;
    }
    if i == 3 {
        return d3c_n_exp;
    }
    if i == 4 {
        return d3c_n_xops;
    }
    if i == 5 {
        return d3c_n_xbytes;
    }
    if i == 6 {
        return d3c_n_xns;
    }
    if i == 7 {
        return d3c_n_load;
    }
    if i == 8 {
        return d3c_n_lrec;
    }
    if i == 9 {
        return d3c_pre_ns;
    }
    if i == 10 {
        return d3c_pre_ops;
    }
    if i == 11 {
        return d3c_pre_rbytes;
    }
    if i == 12 {
        return d3c_pn;
    }
    if i == 13 {
        return d3c_kn;
    }
    if i == 14 {
        return d3c_n_taint;
    }
    if i == 16 {
        return d3c_clm_ns;
    }
    if i == 17 {
        return d3c_clm_rl;
    }
    if i == 18 {
        return wsub(r3s_now(), d3c_clm_t);
    }
    if i == 19 {
        return d3r_n_miss;
    }
    return d3c_nc;
}


// --- the validator ------------------------------------------------------------------

// At the store's open (node/state_disk3.tl sb_store_load), before the
// stager forks: the child's reader slot reserved and its pin dropped (a
// reserved slot pins the generation it was reserved at: d3c_arm pins it
// again for each child), the op buffer mapped (the block path maps nothing).
@after(d3_open) fn d3c_open() -> u64 {
    d3t_c_env();
    if d3c_xb == 0 {
        d3c_xb = mpt_block(D3C_XB, 1);
    }
    d3c_lgon = d3_env_num(bufaddr(d3c_klg), 12, 1, 0);
    if d3c_lgon != 0 && d3c_lg == 0 {
        d3c_lg = v2wd_shm(D3C_LGB);
    }
    d3c_slot = 0;
    let s = v2e_reserve();
    if s != 0 {
        d3c_slot = s;
        d3c_unpin();
    }
    return 0;
}

// The digest of the current position's sealed tip, or 0 at the committed
// head (tests: d3c_arm of where the validator stands).
fn d3c_tip() -> u64 {
    let t = v3t_tip_slot();
    if t >= D3_OV {
        return 0;
    }
    return d3_digp(t);
}

// The op in d3c_ob (kind, its bytes n) started.
fn d3c_op(kind: D3xOp, n: u64) -> u64 {
    let o = bufaddr(d3c_ob);
    pf_zero(o, D3C_OB);
    pf_w64(o, D3C_OB, 0, kind);
    pf_w64(o, D3C_OB, 8, n);
    return 0;
}

// The op in d3c_ob appended to sink 0 (the build child's export) or 1
// (the verifier workers' shared export ring, node/state_disk3_par.tl
// d3w_xput): 0, or 1 when it does not fit.
fn d3c_put(sink: u64) -> u64 {
    if sink == 1 {
        return d3w_xput();
    }
    return d3c_xput();
}

// The op in d3c_ob appended to the export: 0, or 1 when it does not fit.
fn d3c_xput() -> u64 {
    let o = bufaddr(d3c_ob);
    let n = pf_r64(o, D3C_OB, 8);
    // no buffer (mapped at the first arm, d3c_init) fits nothing
    if n > D3C_OB || d3c_xn > D3C_XB - n || d3c_xb == 0 {
        return 1;
    }
    rlp_copy_from(mpt_sl(d3c_xb, D3C_XB, 0, D3C_XB), D3C_XB, d3c_xn, o, D3C_OB, 0, n);
    d3c_xn = wadd(d3c_xn, n);
    d3c_xo = wadd(d3c_xo, 1);
    return 0;
}

// Path slots from..to-1 exported in node/state_disk3_stx.tl's op format
// (the hashed keys left zero: the child stages nothing): every account they
// wrote once, as a delete when the position's newest wipe of it is theirs
// (no kept slot below them destroys) and as a put when it exists at P; then
// every slot they wrote once, at its value at P (zero under a wipe after
// it). The validator is positioned at P. 0, or 1 when it does not fit.
fn d3c_export(from: u64, to: u64) -> u64 {
    return d3c_export_list(from, to, 0);
}

// Path slot i of the build child's path (sink 0) or the hand being made
// (1: node/state_disk3_par.tl d3w_path).
@pre(i < D3C_PN) fn d3c_pslot(sink: u64, i: u64) -> u64 {
    if sink == 1 {
        return d3w_path[i];
    }
    return d3c_path[i];
}

// d3c_export over the path slots of sink's list (d3c_pslot), into sink
// (d3c_put): the build child's and the verifier workers' (node/
// state_disk3_par.tl d3w_hand, whose list may end with the open block's
// slot: the position's values then include its writes).
fn d3c_export_list(from: u64, to: u64, sink: u64) -> u64 {
    if from >= to {
        return 0;
    }
    let o = bufaddr(d3c_ob);
    let b = bufaddr(d3c_ab);
    let ep = v3t_stamp_new();
    let i = from;
    while i < to && i < D3C_PN fuel D3C_PN {
        let v = v3t_ov_alist(d3c_pslot(sink, i));
        let k = 0;
        while v != 0 && k < V3T_AVMAX fuel V3T_AVMAX {
            let e = v3t_av_ent(v);
            if v3t_stamp(v3t_own(D3Site.Kid), 1, e, ep) == 1 {
                v3t_aget(e, b);
                if v3t_awipe(e) != 0 {
                    d3c_op(D3xOp.Del, 72);
                    rlp_copy_from(o, D3C_OB, 16, v3t_aaddr(e), 20, 0, 20);
                    if d3c_put(sink) != 0 {
                        return 1;
                    }
                }
                if v3t_r(b, 112, 0) == 1 {
                    d3c_op(D3xOp.Put, 176);
                    rlp_copy_from(o, D3C_OB, 16, v3t_aaddr(e), 20, 0, 20);
                    pf_w64(o, D3C_OB, 72, v3t_r(b, 112, 8));
                    rlp_copy_from(o, D3C_OB, 80, b, 112, 16, 32);
                    rlp_copy_from(o, D3C_OB, 112, b, 112, 48, 32);
                    rlp_copy_from(o, D3C_OB, 144, b, 112, 80, 32);
                    if d3c_put(sink) != 0 {
                        return 1;
                    }
                }
            }
            v = v3t_av_next(v);
            k = k + 1;
        }
        i = i + 1;
    }
    i = from;
    while i < to && i < D3C_PN fuel D3C_PN {
        let u = v3t_ov_slist(d3c_pslot(sink, i));
        let k2 = 0;
        while u != 0 && k2 < V3T_SVMAX fuel V3T_SVMAX {
            let s = v3t_sv_ent(u);
            if v3t_stamp(v3t_own(D3Site.Kid), 2, s, ep) == 1 {
                d3c_op(D3xOp.Slot, 168);
                rlp_copy_from(o, D3C_OB, 16, v3t_aaddr(v3t_sacct(s)), 20, 0, 20);
                rlp_copy_from(o, D3C_OB, 72, v3t_sslot32(s), 32, 0, 32);
                v3t_sget(s, mpt_sl(o, D3C_OB, 136, 32));
                if d3c_put(sink) != 0 {
                    return 1;
                }
            }
            u = v3t_sv_next(u);
            k2 = k2 + 1;
        }
        i = i + 1;
    }
    return 0;
}

fn d3c_refuse() -> u64 {
    d3c_n_ref = wadd(d3c_n_ref, 1);
    return 0;
}

// Before forking a build child on P (digest d32; 0 or the head's: the
// committed head), with the validator positioned at P and no block open on
// it, or an empty one: the child's token (its reader slot), or 0 (refused:
// build in this process) when a child is still armed, P is not where the
// validator stands, its path is longer than the table's slots, the export
// does not fit, or no reader slot is free.
fn d3c_arm(d32: u64) -> D3cArmed {
    d3_init();
    if v3t_isown() == 0 || d3_store != 1 || d3c_armed != 0 || d3c_tok[0] != 0 || d3c_slot == 0 || d3c_xb == 0 {
        d3c_refuse();
        return 0;
    }
    let x = d3_slot_of(d32);
    if x == D3_NONE - 1 || x != v3t_tip_slot() {
        d3c_refuse();
        return 0;
    }
    let o = v3t_open_slot();
    if o != V3T_NONE && v3t_ov_count(o) != 0 {
        d3c_refuse();
        return 0;
    }
    // the path, newest first, then turned
    let n = 0;
    let y = x;
    while y != V3T_NONE && n < D3C_PN fuel D3C_PN {
        d3c_path[n] = y;
        y = v3t_par(y);
        n = n + 1;
    }
    if y != V3T_NONE {
        d3c_refuse();
        return 0;
    }
    let lo = 0;
    let hi = n;
    while lo < hi && hi <= D3C_PN fuel D3C_PN {
        hi = hi - 1;
        if lo < hi {
            let t = d3c_path[lo];
            d3c_path[lo] = d3c_path[hi];
            d3c_path[hi] = t;
        }
        lo = lo + 1;
    }
    // the kept slots at its bottom whose entries the stager's ring holds
    // (cuts counted from here: d3x_ring_ok)
    d3x_kid_arm();
    let k = 0;
    let rb = 0;
    let h = bufaddr(d3c_hd);
    while k < n && k < d3_nk && k < 64 fuel 64 {
        if d3_kept[k] != d3c_path[k] || d3x_kentry(d3c_path[k], h) != 0 {
            break;
        }
        d3c_rs[k] = pf_r64(h, 24, 0);
        d3c_rb[k] = pf_r64(h, 24, 8);
        d3c_ro[k] = pf_r64(h, 24, 16);
        rb = wadd(rb, d3c_rb[k]);
        k = k + 1;
    }
    // the rest exported
    let t0 = r3s_now();
    d3c_xn = 0;
    d3c_xo = 0;
    if d3c_export(k, n) != 0 || d3c_xn > D3C_XB || rb > D3C_XB - d3c_xn {
        d3c_refuse();
        return 0;
    }
    d3c_n_xns = wadd(d3c_n_xns, wsub(r3s_now(), t0));
    // this process's view moved on after an adoption since its last move
    // (node/state_disk3_stx.tl d3x_pre), so the child inherits the parsed
    // index of the generation it pins below and its claim loads none
    d3x_pre();
    // the slot pinned at the store's newest view: the generation and the
    // delta layers the child inherits stay until it takes its own view
    v2e_release(d3c_slot);
    let s = v2e_reserve();
    d3c_slot = s;
    if s == 0 {
        d3c_refuse();
        return 0;
    }
    d3c_pn = n;
    d3c_kn = k;
    let j = 0;
    while j < n && j < D3C_PN fuel D3C_PN {
        v3t_cp32(bufaddr(d3c_pdig), 33280, wmul(j, 32), d3_digp(d3c_path[j]), 32, 0);
        j = j + 1;
    }
    d3c_nc = 0;
    d3c_taint = 0;
    d3c_armed = 1;
    // the fill log empty for this child (written before the fork)
    d3c_flive = 0;
    if d3c_lg != 0 {
        pf_w64(mpt_sl(d3c_lg, D3C_LGB, 0, D3C_LGB), D3C_LGB, 0, D3C_LG0);
        d3c_fpos = D3C_LG0;
        d3c_flive = 1;
    }
    d3c_n_arm = wadd(d3c_n_arm, 1);
    d3c_n_ring = wadd(d3c_n_ring, k);
    d3c_n_exp = wadd(d3c_n_exp, wsub(n, k));
    d3c_n_xops = wadd(d3c_n_xops, d3c_xo);
    d3c_n_xbytes = wadd(d3c_n_xbytes, d3c_xn);
    return s;
}

// After the fork, in the validator: the child (pid) parked until it reads
// no more.
fn d3c_park(a: D3cArmed, pid: u64) -> u64 {
    d3c_tok[0] = a;
    d3c_cpid = pid;
    d3t_c_park();
    return 0;
}

// The fork failed: the slot unpinned, and counted as a refusal (the block
// is built in this process, as after one).
fn d3c_unarm(a: D3cArmed) -> u64 {
    d3c_unpin();
    d3c_refuse();
    return 0;
}

fn d3c_unpark() -> D3cArmed {
    let a = d3c_tok[0];
    d3c_tok[0] = 0;
    d3c_cpid = 0;
    return a;
}

fn d3c_release(a: D3cArmed) -> u64 {
    d3c_unpin();
    return 0;
}

// The slot still reserved, pinning nothing (the child's view goes). The
// take is a reader's step: this process's own reader generation (it reads
// the store at a view of its own with the stager) is kept as it was.
fn d3c_unpin() -> u64 {
    d3c_unpin_slot(d3c_slot);
    d3c_armed = 0;
    return 0;
}

// Reserved slot s (v2e_reserve's id + 1, 0 none) pinning nothing, this
// process's own reader generation kept (the build child's, a verifier
// worker's: node/state_disk3_par.tl).
fn d3c_unpin_slot(s: u64) -> u64 {
    if s != 0 {
        let rg = v2e_rgen;
        let p = v2e_take(s);
        if p != 0 {
            v2e_unpin(p);
        }
        v2e_rgen = rg;
    }
    return 0;
}

// The parked child reads no more (reaped, or it published its write set and
// reads nothing after): its slot free for the next one.
fn d3c_reaped() -> u64 {
    let a = d3c_unpark();
    if a != 0 {
        d3c_release(a);
    }
    return 0;
}

// The parked child's pid (0 none).
@total fn d3c_child() -> u64 {
    return d3c_cpid;
}

// Before the validator commits slot x (node/state_disk3.tl d3_commit1):
// while a child is armed, its path's slots may commit, oldest first (each
// the slot and digest the arm recorded); anything else kills the parked
// child (SIGKILL, before the commit writes anything) and refuses its write
// set (ovl_load answers IfRes.Invalid until the next arm), since an epoch
// pinned after this commit would not be a prefix of its path.
fn d3c_commit(x: u64) -> u64 {
    if (d3c_armed == 0 && d3c_flive == 0) || d3c_taint == 1 {
        return 0;
    }
    if d3c_nc < d3c_pn && d3c_nc < D3C_PN && x < D3_OV {
        if x == d3c_path[d3c_nc] && v3t_eq32(d3_digp(x), 32, 0, bufaddr(d3c_pdig), 33280, wmul(d3c_nc, 32)) == 1 {
            d3c_nc = wadd(d3c_nc, 1);
            return 0;
        }
    }
    d3c_taint = 1;
    d3c_n_taint = wadd(d3c_n_taint, 1);
    if d3c_cpid != 0 {
        v2wd_kill(d3c_cpid);
    }
    return 0;
}

// 1 when the last armed child's write set may be loaded (nothing off its
// path committed while it was armed).
@total fn d3c_ws_ok() -> u64 {
    if d3c_taint == 1 {
        return 0;
    }
    return 1;
}

// --- the child ------------------------------------------------------------------------

// Right after the fork, in the child: it reads as a forked reader over the
// armed slot with the path's writes as its overlay's base. Returns 0; exits
// (81, 83, 84) when it cannot.
fn d3c_claim(a: D3cArmed) -> u64 {
    if v3t_isown() == 1 || d3r_on != 0 || d3c_armed != 1 || d3c_slot == 0 {
        exit(D3cExit.Bad);
    }
    d3c_kid = 1;
    // it dies with the validator (exits 79 at once if that one is gone)
    v2wd_pdeath(d3_pid);
    let c0 = r3s_now();
    let g0 = v2e_rgen;
    d3r_start(d3c_slot);
    d3c_clm_ns = wsub(r3s_now(), c0);
    if v2e_rgen != g0 {
        d3c_clm_rl = 1;
    }
    v3t_rdhold_set();
    d3t_c_claim();
    let t0 = r3s_now();
    let nops = d3c_xo;
    let i = 0;
    while i < d3c_kn && i < D3C_PN fuel D3C_PN {
        nops = wadd(nops, d3c_ro[i]);
        i = i + 1;
    }
    d3r_base_begin(nops);
    if d3t_c_nobase() == 0 {
        d3c_preload();
    }
    d3c_wp0 = d3r_base_end();
    d3c_pre_ns = wsub(r3s_now(), t0);
    d3c_clm_t = r3s_now();
    return 0;
}

// The kept slots' ring entries applied, oldest first, then checked; then
// the export's ops.
fn d3c_preload() -> u64 {
    let smin = 18446744073709551615;
    let emax = 0;
    let nowipe = d3t_c_nowipe();
    let rc = 0;
    let i = 0;
    while i < d3c_kn && i < D3C_PN && rc == 0 fuel D3C_PN {
        let s = d3c_rs[i];
        let nb = d3c_rb[i];
        if s < smin {
            smin = s;
        }
        if wadd(s, nb) > emax {
            emax = wadd(s, nb);
        }
        rc = d3c_ring_apply(0, s, nb, d3c_ro[i], nowipe);
        d3c_pre_ops = wadd(d3c_pre_ops, d3c_nops[0]);
        d3c_pre_rbytes = wadd(d3c_pre_rbytes, nb);
        i = i + 1;
    }
    if d3c_kn > 0 {
        d3c_ring_check(smin, emax, rc);
    }
    let rx = d3c_xapply(d3c_xn, d3c_xo, nowipe);
    d3c_pre_ops = wadd(d3c_pre_ops, d3c_nops[0]);
    if rx != 0 {
        exit(rx);
    }
    return 0;
}

// After applying ring ops (or before giving up on one that does not parse
// or fit, code): exit 81 when the ring moved under them, else exit with code
// (0: return).
fn d3c_ring_check(smin: u64, emax: u64, code: u64) -> u64 {
    d3t_c_ring();
    if d3x_ring_ok(smin, emax) == 0 {
        exit(D3cExit.Moved);
    }
    if code != 0 {
        exit(code);
    }
    return 0;
}

// One op (its kind, n bytes at q) into the base: 0, or the exit code for a
// malformed op (83) or a full overlay (84). nowipe 1: a delete's wipe
// dropped (the test builds' canaries, tests/d3_canary.tl).
@span(q, n) fn d3c_op1(kind: D3xOp, q: u64, n: u64, nowipe: u64) -> u64 {
    if d3r_base_room() == 0 {
        return D3cExit.Full;
    }
    if kind == D3xOp.Del && n >= 72 {
        let wipe = 1;
        if nowipe == 1 {
            wipe = 0;
        }
        d3r_base_del(mpt_sl(q, n, 16, 20), wipe);
    } else if kind == D3xOp.Put && n >= 176 {
        d3r_base_put(mpt_sl(q, n, 16, 20), pf_r64(q, n, 72), mpt_sl(q, n, 80, 32), mpt_sl(q, n, 112, 32), mpt_sl(q, n, 144, 32));
    } else if kind == D3xOp.Slot && n >= 168 {
        d3r_base_slot(mpt_sl(q, n, 16, 20), mpt_sl(q, n, 72, 32), mpt_sl(q, n, 136, 32));
    } else if kind != D3xOp.Code {
        // (a code is in the shared cache already: set before the fork)
        return D3cExit.Bad;
    }
    d3c_nops[0] = wadd(d3c_nops[0], 1);
    return 0;
}

// n bytes of shared ring src (0 the stager's, node/state_disk3_stx.tl; 1
// the verifier workers' export ring, node/state_disk3_par.tl) from
// absolute position pos into the op scratch at di.
fn d3c_get(src: u64, pos: u64, di: u64, n: u64) -> u64 {
    if src == 1 {
        return d3w_get_at(pos, bufaddr(d3c_ob), D3C_OB, di, n);
    }
    return d3x_get_at(pos, bufaddr(d3c_ob), D3C_OB, di, n);
}

// A shared ring's ops (ring src as d3c_get: nb bytes from absolute position
// pos, nops of them), each read into the op scratch (the ring's pages are
// shared: nothing faults in), into the base: 0, or 83 (an op that does not
// parse) or 84 (the base full) at the first that stops it. The caller then
// checks that the ring did not move under the reads before it trusts
// either (a moved ring's bytes are anything). d3c_nops counts the ops.
fn d3c_ring_apply(src: u64, pos: u64, nb: u64, nops: u64, nowipe: u64) -> u64 {
    d3c_nops[0] = 0;
    let o = bufaddr(d3c_ob);
    let p = 0;
    let i = 0;
    while i < nops && i < 4294967296 fuel 4294967296 {
        if p > nb || nb - p < 16 {
            return D3cExit.Bad;
        }
        d3c_get(src, wadd(pos, p), 0, 16);
        let kind = D3xOp(pf_r64(o, D3C_OB, 0));
        let n = pf_r64(o, D3C_OB, 8);
        if n < 16 || n > D3C_OB || n > nb - p {
            return D3cExit.Bad;
        }
        d3c_get(src, wadd(pos, wadd(p, 16)), 16, n - 16);
        let rc = d3c_op1(kind, mpt_sl(o, D3C_OB, 0, n), n, nowipe);
        if rc != 0 {
            return rc;
        }
        p = wadd(p, n);
        i = i + 1;
    }
    if p != nb {
        return D3cExit.Bad;
    }
    return 0;
}

// The export's ops (nb bytes at the op buffer's start, nops of them): 0,
// 83 or 84.
fn d3c_xapply(nb: u64, nops: u64, nowipe: u64) -> u64 {
    d3c_nops[0] = 0;
    if nb > D3C_XB || d3c_xb == 0 {
        return D3cExit.Bad;
    }
    let buf = mpt_sl(d3c_xb, D3C_XB, 0, D3C_XB);
    let p = 0;
    let i = 0;
    while i < nops && i < 4294967296 fuel 4294967296 {
        if p > nb || nb - p < 16 {
            return D3cExit.Bad;
        }
        let kind = D3xOp(pf_r64(buf, D3C_XB, p));
        let n = pf_r64(buf, D3C_XB, wadd(p, 8));
        if n < 16 || n > D3C_OB || n > nb - p {
            return D3cExit.Bad;
        }
        let rc = d3c_op1(kind, mpt_sl(buf, D3C_XB, p, n), n, nowipe);
        if rc != 0 {
            return rc;
        }
        p = wadd(p, n);
        i = i + 1;
    }
    if p != nb {
        return D3cExit.Bad;
    }
    return 0;
}

// has_storage over slots zeroed by the base or the block, or an unknown
// stored root (node/state_disk3_rd.tl d3r_has_storage): the child, or a
// verifier worker (node/state_disk3_par.tl), stops.
fn d3c_inexact() -> u64 {
    if d3c_kid == 1 || d3w_v[7] == 1 {
        flush();
        exit(D3cExit.Hs);
    }
    return 0;
}

// ovl_seal in the child: the open block keeps the digest (ovl_dump's), and
// stays the overlay it dumps.
// (A verifier worker's block too: node/state_disk3_par.tl.)
@span(d32, 32) fn d3c_seal(d32: u64) -> u64 {
    if d3r_inblk == 0 || d3c_sealed == 1 {
        return IfRes.Invalid;
    }
    v3t_cp32(bufaddr(d3c_sdig), 32, 0, d32, 32, 0);
    d3c_sealed = 1;
    return IfRes.Ok;
}

// --- write sets ------------------------------------------------------------------------

// The block's write set at out (cap bytes) in the build child or a
// verifier worker (d32: 0, or the digest ovl_seal kept): its length, or 18446744073709551615 (anywhere
// else, or when it does not fit).
fn ovl_dump(d32: u64, out: u64, cap: u64) -> u64 {
    if (d3c_kid != 1 && d3w_v[7] != 1) || d3r_on != 1 || d3r_inblk != 1 || out == 0 || cap == 0 {
        return D3C_WS_NONE;
    }
    if d32 != 0 {
        if d3c_sealed == 0 || v3t_eq32(d3_raw(d32, 32), 32, 0, bufaddr(d3c_sdig), 32, 0) == 0 {
            return D3C_WS_NONE;
        }
    }
    let wp0 = d3c_wp0;
    if d3w_v[7] == 1 {
        wp0 = d3w_v[9];
    }
    // the child's log ends with its write set: the validator may release
    // it (d3c_reaped) and arm the next child, which rewrites the log's
    // header, before this process exits, so nothing is appended after
    d3c_lgon = 0;
    return d3r_dump(d3_raw(out, cap), cap, wp0);
}

// ovl_load's next group of slot records from byte w of the write set q (n
// bytes): the home cells of up to V3T_BG of their keys loaded, then the
// entries those cells name (store/v3_rt.tl v3t_bwarm), so their probes'
// misses are in flight together; nothing is decided by it. The offset past
// the last record looked at (n at the end or at a record it does not know:
// ovl_load checks every record itself); a code record is stepped over.
@span(q, n) fn d3c_warm(q: u64, n: u64, w0: u64) -> u64 {
    let k = bufaddr(d3c_wk);
    let m = 0;
    let w = w0;
    let it = 0;
    while w < n && m < V3T_BG && it < 64 fuel 64 {
        let left = n - w;
        if left < 8 {
            return n;
        }
        let kind = pf_r64(q, n, w);
        let sz = 0;
        if kind == 4 && left >= 32 {
            sz = 32;
        } else if kind == 1 && left >= 144 {
            sz = 144;
        } else if kind == 3 && left >= 48 {
            // a code: stepped over (ovl_load checks its length again)
            let len = pf_r64(q, n, wadd(w, 40));
            if len > D3_CODE_CAP {
                return n;
            }
            let pad = wmul(wadd(len, 7) / 8, 8);
            if pad > left - 48 {
                return n;
            }
            sz = wadd(48, pad);
        } else if kind == 2 && left >= 96 {
            sz = 96;
            rlp_copy_from(k, 832, wmul(m, 52), q, n, wadd(w, 8), 20);
            rlp_copy_from(k, 832, wadd(wmul(m, 52), 20), q, n, wadd(w, 32), 32);
            m = m + 1;
        } else {
            return n;
        }
        w = wadd(w, sz);
        it = it + 1;
    }
    if m > 0 {
        v3t_bwarm(2, k, 832, 52, 0, m);
    }
    return w;
}

// A write set (ovl_dump's, n bytes at p) applied to the validator's open
// block as execution writes (journaled, streamed into r3, kept by a seal):
// kind 4 a destroy (of an account that exists), kind 1 an account (exists 0:
// a destroy), kind 2 a slot (as an sstore: nothing when it holds the value),
// kind 3 a code into the shared cache (its hash checked). IfRes.Ok, or
// IfRes.Invalid on a bad record, no block open, another process, or a child
// whose path a commit left (d3c_commit; the caller drops the block).
fn ovl_load(p: u64, n: u64) -> u64 {
    d3_init();
    if v3t_isown() == 0 || d3_store != 1 || p == 0 || d3_need_block() == 1 || d3c_taint == 1 {
        return IfRes.Invalid;
    }
    d3_owner();
    // the child's reads first: its keys then load without a store read
    d3c_fold(18446744073709551615);
    let q = d3_raw(p, n);
    let cur = bufaddr(d3c_sv);
    let w = 0;
    let k = 0;
    let wn = 0;
    while w < n && k < 4294967296 fuel 4294967296 {
        if w >= wn {
            wn = d3c_warm(q, n, w);
        }
        let left = n - w;
        if left < 8 {
            return IfRes.Invalid;
        }
        let kind = pf_r64(q, n, w);
        if kind == 4 && left >= 32 {
            let e = d3_acct(mpt_sl(q, n, wadd(w, 8), 20));
            if v3t_aexists(e) == 1 {
                d3_wrote();
                d3s_akill(e, bufaddr(d3_kempty));
            }
            w = wadd(w, 32);
        } else if kind == 1 && left >= 144 {
            let e1 = d3_acct(mpt_sl(q, n, wadd(w, 8), 20));
            if pf_r64(q, n, wadd(w, 40)) == 0 {
                if v3t_aexists(e1) == 1 {
                    d3_wrote();
                    d3s_akill(e1, bufaddr(d3_kempty));
                }
            } else {
                d3_wrote();
                d3s_aput(e1, 1, pf_r64(q, n, wadd(w, 32)), mpt_sl(q, n, wadd(w, 48), 32), mpt_sl(q, n, wadd(w, 80), 32), mpt_sl(q, n, wadd(w, 112), 32));
            }
            w = wadd(w, 144);
        } else if kind == 2 && left >= 96 {
            let s = d3_slot(mpt_sl(q, n, wadd(w, 8), 20), mpt_sl(q, n, wadd(w, 32), 32));
            let a = v3t_sacct(s);
            let val = mpt_sl(q, n, wadd(w, 64), 32);
            v3t_sget(s, cur);
            if v3t_aexists(a) == 0 || v3t_eq32(cur, 32, 0, val, 32, 0) == 0 {
                d3_wrote();
                d3_touch(a);
                d3s_sput(s, val);
            }
            w = wadd(w, 96);
        } else if kind == 3 && left >= 48 {
            let len = pf_r64(q, n, wadd(w, 40));
            let pad = wmul(wadd(len, 7) / 8, 8);
            if len > D3_CODE_CAP || pad > left - 48 {
                return IfRes.Invalid;
            }
            let code = mpt_sl(q, n, wadd(w, 48), len);
            let hash = mpt_sl(q, n, wadd(w, 8), 32);
            st_keccak256(code, len, bufaddr(d3c_h));
            if v3t_eq32(bufaddr(d3c_h), 32, 0, hash, 32, 0) == 0 {
                return IfRes.Invalid;
            }
            if len > 0 {
                d3_cadd(v3t_own(D3Site.Load), hash, code, len, 0);
            }
            w = wadd(w, wadd(48, pad));
        } else {
            return IfRes.Invalid;
        }
        d3c_n_lrec = wadd(d3c_n_lrec, 1);
        k = k + 1;
    }
    d3c_n_load = wadd(d3c_n_load, 1);
    return IfRes.Ok;
}

// --- the fill log ----------------------------------------------------------------------


// The fill log's end (its word 0) published as v, the log mapped.
fn d3c_lgpub(v: u64) -> u64 {
    if d3c_lg != 0 {
        pf_w64(mpt_sl(d3c_lg, D3C_LGB, 0, D3C_LGB), D3C_LGB, 0, v);
    }
    return 0;
}

// 1 in a claimed child whose reads are logged.
@total fn d3c_lgk() -> u64 {
    if d3c_kid == 1 && d3c_lg != 0 && d3c_lgon != 0 {
        return 1;
    }
    return 0;
}

// The child: room for a record of n bytes at the log's end (its offset),
// else 0 (dropped).
fn d3c_lgroom(n: u64) -> u64 {
    if d3c_lgend < D3C_LG0 {
        d3c_lgend = D3C_LG0;
    }
    if d3c_lgend > D3C_LGB - n {
        d3c_n_lgdrop = wadd(d3c_n_lgdrop, 1);
        return 0;
    }
    return d3c_lgend;
}

// The child read account addr's committed answer out (the reader's 128-byte
// layout) from outside the table.
@span(addr, 20, out, 128) fn d3c_lg_a(addr: u64, out: u64) -> u64 {
    if d3c_lgk() == 0 {
        return 0;
    }
    let o = d3c_lgroom(D3C_LGA);
    // the log's page is mapped (d3c_lgk)
    if o == 0 || d3c_lg == 0 {
        return 0;
    }
    let r = mpt_sl(d3c_lg, D3C_LGB, o, D3C_LGA);
    pf_w64(r, D3C_LGA, 0, 1);
    rlp_copy_from(r, D3C_LGA, 8, addr, 20, 0, 20);
    rlp_copy_from(r, D3C_LGA, 32, out, 128, 0, 128);
    d3c_lgend = wadd(o, D3C_LGA);
    d3c_lgpub(d3c_lgend);
    d3c_n_lg = wadd(d3c_n_lg, 1);
    return 0;
}

// The child read slot (addr, slot)'s committed value v from outside the
// table.
@span(addr, 20, slot, 32, v, 32) fn d3c_lg_s(addr: u64, slot: u64, v: u64) -> u64 {
    if d3c_lgk() == 0 {
        return 0;
    }
    let o = d3c_lgroom(D3C_LGS);
    // the log's page is mapped (d3c_lgk)
    if o == 0 || d3c_lg == 0 {
        return 0;
    }
    let r = mpt_sl(d3c_lg, D3C_LGB, o, D3C_LGS);
    pf_w64(r, D3C_LGS, 0, 2);
    rlp_copy_from(r, D3C_LGS, 8, addr, 20, 0, 20);
    rlp_copy_from(r, D3C_LGS, 32, slot, 32, 0, 32);
    rlp_copy_from(r, D3C_LGS, 64, v, 32, 0, 32);
    d3c_lgend = wadd(o, D3C_LGS);
    d3c_lgpub(d3c_lgend);
    d3c_n_lg = wadd(d3c_n_lg, 1);
    return 0;
}

// The validator: up to max records of the last armed child's log, from
// where the last fold stopped to the end the child published, folded into
// the table as fills (keys it does not hold). The records folded; 0 when
// there is nothing to fold or it may not (another process, no child armed
// since the last fold may run, a commit off its path).
fn d3c_fold(max: u64) -> u64 {
    if d3c_flive == 0 || d3c_taint == 1 || v3t_isown() == 0 || d3_store != 1 || d3c_lg == 0 {
        return 0;
    }
    let lg = mpt_sl(d3c_lg, D3C_LGB, 0, D3C_LGB);
    // the child's published end: every record below it is written (it
    // raises the word after the record's bytes), and a record is folded
    // only when it ends at or below it
    let end = pf_r64(lg, D3C_LGB, 0);
    if end > D3C_LGB {
        return 0;
    }
    let t0 = r3s_now();
    let k = 0;
    let z = bufaddr(d3c_sv);
    while d3c_fpos < end && k < max && k < 1048576 fuel 1048576 {
        let kind = pf_r64(lg, D3C_LGB, d3c_fpos);
        let sz = 0;
        if kind == 1 {
            sz = D3C_LGA;
        } else if kind == 2 {
            sz = D3C_LGS;
        }
        if sz != 0 && wadd(d3c_fpos, sz) > end {
            // not below the published end whole: left for the next fold
            break;
        }
        if kind == 1 && d3c_fpos <= D3C_LGB - D3C_LGA {
            let r = mpt_sl(lg, D3C_LGB, d3c_fpos, D3C_LGA);
            let a20 = mpt_sl(r, D3C_LGA, 8, 20);
            if v3t_afind(a20) != 0 {
                d3c_n_fheld = wadd(d3c_n_fheld, 1);
            } else if pf_r64(r, D3C_LGA, 32) == 1 {
                let srne = 2;
                if pf_r64(r, D3C_LGA, 144) == 1 {
                    srne = 1;
                }
                v3t_afill(v3t_own(D3Site.Fold), a20, 1, pf_r64(r, D3C_LGA, 40), mpt_sl(r, D3C_LGA, 48, 32), mpt_sl(r, D3C_LGA, 80, 32), mpt_sl(r, D3C_LGA, 112, 32), srne);
                d3c_n_fa = wadd(d3c_n_fa, 1);
            } else {
                v3t_z32(z, 32, 0);
                v3t_afill(v3t_own(D3Site.Fold), a20, 0, 0, z, bufaddr(d3_kempty), z, 1);
                d3c_n_fa = wadd(d3c_n_fa, 1);
            }
            d3c_fpos = wadd(d3c_fpos, D3C_LGA);
        } else if kind == 2 && d3c_fpos <= D3C_LGB - D3C_LGS {
            let q = mpt_sl(lg, D3C_LGB, d3c_fpos, D3C_LGS);
            let s20 = mpt_sl(q, D3C_LGS, 8, 20);
            let s32 = mpt_sl(q, D3C_LGS, 32, 32);
            if v3t_sfind(s20, s32) != 0 {
                d3c_n_fheld = wadd(d3c_n_fheld, 1);
            } else {
                let a = v3t_afind(s20);
                if a == 0 {
                    d3c_n_fnoa = wadd(d3c_n_fnoa, 1);
                } else {
                    v3t_cp32(z, 32, 0, mpt_sl(q, D3C_LGS, 64, 32), 32, 0);
                    d3t_c_fold(z);
                    v3t_sfill(v3t_own(D3Site.Fold), a, s20, s32, z);
                    d3c_n_fs = wadd(d3c_n_fs, 1);
                }
            }
            d3c_fpos = wadd(d3c_fpos, D3C_LGS);
        } else {
            // not a record: the rest is not folded
            d3c_fpos = end;
        }
        k = k + 1;
    }
    d3c_n_fns = wadd(d3c_n_fns, wsub(r3s_now(), t0));
    return k;
}

// The fill log's counters: 0 records the child logged, 1 dropped past the
// room (the child's), 2 accounts folded, 3 slots folded, 4 records whose
// key the table held, 5 slots whose account it did not hold, 6 ns folding
// (the validator's).
@total fn d3c_fstat(i: u64) -> u64 {
    if i == 0 {
        return d3c_n_lg;
    }
    if i == 1 {
        return d3c_n_lgdrop;
    }
    if i == 2 {
        return d3c_n_fa;
    }
    if i == 3 {
        return d3c_n_fs;
    }
    if i == 4 {
        return d3c_n_fheld;
    }
    if i == 5 {
        return d3c_n_fnoa;
    }
    return d3c_n_fns;
}
