// sx_mc: explicit-state model checker over the real Simplex voter
// (consensus/simplex.tl), refined against the model (proto/simplex.tl).
//
// Build: src-tl/tests/sx_mc.files. Every transition calls the real @run
// handlers (sx_on_vote, sx_on_cert, sx_on_seed, sx_on_block,
// sx_on_timeout) or sx_restore, so the checker cannot drift from the voter.
//
// System: n = 4 validators, round-robin leaders (leader(v) = (v + 1) mod 4:
// view 2 is node 3's). Byzantine run: nodes 0..2 run the voter, node 3 is
// byzantine: it may send any vote of a finite alphabet (notarize or
// finalize of any block of views <= V, nullify of any view <= V; the
// parent view of a vote is its block's), equivocating, to any honest node
// at any time, within a budget of E votes. Honest run: all four run the
// voter. Transitions (choices) from a state:
//   deliver m       any in-flight message to its receiver (the network is a
//                   set: a message sent again while in flight is one)
//   drop m, dup m   within the budgets D and U
//   timeout j       sx_on_timeout at node j's deadline (views <= V only)
//   verify j b ok|reject, certify j b ok|reject
//                   (hooks mode 1) a hook answers pending until one of these
//                   is chosen; the node is then polled (sx_on_block after a
//                   verify answer, sx_on_seed after a certify answer).
//                   Hooks mode 0 answers ok at once.
//   crash j         sx_restore from j's journal (budget C)
//   byz j vote      node 3's vote, delivered (budget E)
//   cert j kind x   a certificate of 2f+1 votes that were sent (honest
//                   senders plus node 3), delivered with sx_on_cert
//                   (budget Q)
// Time is abstract: a node's events interleave freely (asynchrony), a
// delivery happens at the node's current time and a timeout at its
// deadline; a handler always leaves deadline = now + timeout (checked:
// code 88) and both are renormalized after each transition, so absolute
// time is not state.
//
// State and fingerprint: ss_walk serializes the whole concurrent state; it
// is both the snapshot the DFS restores (through the voter's own session
// steps for our votes) and the 64-bit fingerprint's input: every voter
// variable that can influence later behaviour (scalars, the anchor and
// older anchors with digests, every claimed view slot with its votes,
// proposals and their digests, the journal), the model's state and
// knowledge, the network, the budgets, the hook answers and the safety
// oracle's finalized blocks. What it leaves out is classified in sx_known
// (configuration, scratch written before it is read, per-handler outputs,
// write-only counters, slot data past a slot's proposal count); the lint
// fails when consensus/simplex.tl declares a global sx_known does not
// classify, and when an @run handler is not driven. The search is over
// states (a visited set of fingerprints), not prefixes: within the bounds
// (views <= V, the budgets) every reachable state is expanded once.
//
// Checks at every transition (a violation prints a trace and stops):
//   safety: every finalized digest of every node lies on one chain (86);
//   refinement: each fresh vote is an enabled action of model node j (1..3,
//     10+), each view entered is reachable (100+v), a retransmission
//     repeats a model journal entry (20+), a restore re-enters the model's
//     restored view (50, 60), the hook context is right (70, 71);
//   journal before broadcast: a fresh vote is in the journal (80);
//   finalize only after certify ok (81), notarize only after verify ok
//     (82), a vote's parent view is its block's (83);
//   a finalization the voter reports is finalized in model node j's
//     knowledge, or an ancestor of such a block (84);
//   an equivocation drop drops a signer's second vote of a view (85), and
//     a signer's second vote of another block in a view is dropped while
//     its first stays counted (91: the model counts every block a vote
//     names, so this rule is checked on the voter's own tally);
//   bounded liveness: from every state, a GST continuation (every message
//     delivered in order, no drops, hooks answer ok, no crash, node 3
//     silent, timeouts only once all is delivered) must make every honest
//     node finalize a block above every view finalized before, within K
//     rounds of timeouts (87).
//
// Parallel: the parent expands the first states breadth first (until the
// frontier holds SX_FRONT states, whatever the worker count), then forks
// one worker per CPU (sched_getaffinity), each running the DFS from its
// share of the frontier with its own copy of the visited table; the parent
// merges the fingerprints they found. The union of states, the coverage
// rows hit and the liveness rounds do not depend on the worker count; the
// transitions do (overlapping subtrees are expanded by each worker).
//
// argv: V (2), C crashes (1), E byzantine votes (2), hooks mode (1),
// D drops (1), U dups (0), Q certificates (1), mode (0: the default suite,
// then the five SXM_* mutants; 4: the heavy suite and the mutants; 1: one
// byzantine run of the arguments; 2: one honest run; 3: the mutants), K
// (3), workers (0: one per CPU), visited table log2 (24), only mutant (99:
// all), liveness (1: from every state; N: every Nth; 0: off), debug (0).
// The suites ignore V..Q (see su_row). Exit 1 on any violation, a
// truncated search, a lint failure or a mutant not caught. The last line
// is the meter line: meter: sxmc transitions R of 14 refined, S states,
// bound n=4 v=V c=C, liveness K, T s (R: coverage rows exercised and
// checked against a model action; S: the rows' states, summed).

const MN = 4;
const NETW = 832;
const SENTW = 208;
const HKN = 4400;
const CHMAX = 8192;
const SX_FRONT = 1024;
const BMAX = 65536;
const ARW = 67108864;
const SSMAX = 262144;
const OUTW = 8388608;
const OUT_FP = 4096;
const TRMAX = 512;
const NCOV = 14;
const WMAX = 16;
const FRMAX = 65536;

const CK_DELIVER = 1;
const CK_FIRE = 2;
const CK_ANSV = 3;
const CK_ANSC = 4;
const CK_BYZ = 5;
const CK_CERT = 6;
const CK_CRASH = 7;
const CK_DROP = 8;
const CK_DUP = 9;
const CK_START = 10;
const CK_GST = 11;

// Coverage rows (cov_ex: exercised, cov_ref: checked against the model).
const CV_NOTAR = 0;
const CV_NULL_TMO = 1;
const CV_NULL_REJ = 2;
const CV_FIN = 3;
const CV_ADV_NOTAR = 4;
const CV_ADV_NULL = 5;
const CV_JUMP = 6;
const CV_FIN_VOTES = 7;
const CV_FIN_CERT = 8;
const CV_ANCESTOR = 9;
const CV_PROPOSE = 10;
const CV_RETX = 11;
const CV_RESTORE = 12;
const CV_EQUIV = 13;

// configuration
@range(VMAX) var c_v: u64;
var c_c: u64;
var c_e: u64;
var c_hooks: u64;
var c_d: u64;
var c_u: u64;
var c_q: u64;
var c_byz: u64;
var c_k: u64;
var c_live: u64;
@range(4) var c_na: u64;
@range(MAXB) var c_nbs: u64;
var c_tlog: u64;
var c_dbg: u64;
var last_fp: u64;
var c_workers: u64;
var tmo: u64;

// harness state (serialized)
var net: [u64; NETW];
var sent: [u64; SENTW];
@range(3) var ver_st: [u64; HKN];
@range(3) var cer_st: [u64; HKN];
var hf_at: [u64; VS];
var hf_maxv: u64;
var h_crash: u64;
var h_drop: u64;
var h_dup: u64;
var h_byz: u64;
var h_cert: u64;

// per transition
var cur_ck: u64;
var cur_cert_b: u64;
var gst_on: u64;
var gst_dirty: u64;
var lf_view: [u64; MN];
@capacity(64, drop) var fl_n: u64;
var fl_b: [u64; 64];
var viol: u64;
var viol_j: u64;

// statistics
var cov_ex: [u64; 16];
var cov_ref: [u64; 16];
var hnd: [u64; 8];
var st_states: u64;
var st_trans: u64;
var st_depth: u64;
var st_kmax: u64;
var st_live: u64;
var st_trunc: u64;
var st_unrest: u64;

// memory: frames and BFS states (ar), the visited table (tab), the
// trace scratch (tmpw), the workers' shared output (shr, slice ow).
var ar: u64;
var ar_top: u64;
var tab: u64;
var tabp: u64;
var tabs: u64;
var tab_n: u64;
var tab_used: u64;
var tab_shared: u64;
var shr: u64;
// this worker's output slice (its first word in shr), and whether it has one
var ow: u64;
var ow_on: u64;
var tmpw: [u64; TRMAX];
var ch: [u64; CHMAX];
@capacity(CHMAX, drop) var ch_n: u64;
var seedb: [u8; 48];
var cpuset: [u8; 128];
var tsb: [u8; 16];
var wstat: [u8; 8];
var d_gen: [u8; 64];

// --- raw regions -------------------------------------------------------------

// The regions are span globals (tl0c/region.tl): each is assigned only
// from an allocator of a constant size (node/hex.tl's nd_mmap and
// nd_mmap_shared), so past their guards the checker knows their spans and
// every access below is checked, with no trusted code of its own.
const ARB = 536870912;
// The visited table's region holds 2^27 fingerprints; a run uses the first
// tab_n = 2^tlog of them (argv's table log2, at most 27).
const TABN = 134217728;
const TABB = 1073741824;
// The workers' shared output: WMAX slices of OUTW words.
const SHW = 134217728;
const SHB = 1073741824;

@span(return, ARB) fn arp() -> u64 {
    if ar == 0 {
        exit(70);
    }
    return ar;
}

@span(return, TABB) fn tabg() -> u64 {
    if tab == 0 {
        exit(70);
    }
    return tab;
}

@span(return, SHB) fn shrg() -> u64 {
    if shr == 0 {
        exit(70);
    }
    return shr;
}

// Word i of a region of n words (halts past it).
@span(base, n * 8) fn w_ld(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        rt_fatal(70);
        return 0;
    }
    return mem_ld64(base, n, i);
}

@span(base, n * 8) fn w_st(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n {
        rt_fatal(70);
        return 0;
    }
    mem_st64(base, n, i, v);
    return 0;
}

// fork(2). A worker checks that its parent lives (mc_orphan) as it
// searches, so a killed run leaves no workers behind for long.
var mc_ppid: u64;
fn mc_fork() -> u64 {
    mc_ppid = nd_getpid();
    return nd_fork();
}

fn mc_orphan() -> u64 {
    if nd_getppid() != mc_ppid {
        exit(3);
    }
    return 0;
}

fn mc_ncpu() -> u64 {
    let r = nd_getaff(bufaddr(cpuset));
    if slt(r, 0) == 1 || r > 128 {
        return 1;
    }
    let n = 0;
    let i = 0;
    while i < r && i < 128 fuel 128 {
        let b = cpuset[i];
        let k = 0;
        while k < 8 fuel 8 {
            n = wadd(n, (b >> k) & 1);
            k = k + 1;
        }
        i = i + 1;
    }
    if n == 0 {
        return 1;
    }
    return n;
}

// Monotonic time in milliseconds (clock_gettime into tsb).
fn mc_ms() -> u64 {
    let a = bufaddr(tsb);
    syscall6(228, 1, a, 0, 0, 0, 0);
    return wadd(wmul(load64(a), 1000), load64(a + 8) / 1000000);
}

fn ar_ld(i: u64) -> u64 {
    return w_ld(arp(), ARW, i);
}
fn ar_st(i: u64, v: u64) -> u64 {
    return w_st(arp(), ARW, i, v);
}
// Word i of this worker's output slice (ow: its first word).
fn out_ld(i: u64) -> u64 {
    if i >= OUTW {
        rt_fatal(70);
        return 0;
    }
    return w_ld(shrg(), SHW, wadd(ow, i));
}
fn out_st(i: u64, v: u64) -> u64 {
    if i >= OUTW {
        rt_fatal(70);
        return 0;
    }
    return w_st(shrg(), SHW, wadd(ow, i), v);
}
// Word i of worker 0's slice: the stop flag (0), the shared count of
// inserts (3000) and the next frontier state (3001).
fn sh_ld(i: u64) -> u64 {
    return w_ld(shrg(), SHW, i);
}
fn sh_st(i: u64, v: u64) -> u64 {
    return w_st(shrg(), SHW, i, v);
}

// --- strings -----------------------------------------------------------------

var tx: [u8; 4096] = "deliver \0drop \0dup \0timeout n\0verify n\0certify n\0crash+restore n\0byzantine n3 -> n\0certificate -> n\0 ok\0 reject\0notarize \0nullify v\0finalize \0 n\0->n\0start\0GST continuation (every message delivered, hooks ok, timeouts once all is delivered)\0 a vote the model forbids (model node not in that view, or a rule of F1-F4 broken)\0 a finalize vote the model does not journal (finalize after its nullify)\0 a retransmission of a vote not in the model's journal\0 a restore the model does not allow\0 restore re-entered a view the journal does not give (model restored_view)\0 hook context wrong (epoch, view, parent view or leader)\0 a proposal by a node that does not lead the view\0 a vote broadcast before it is in the journal\0 a finalize vote before node_certify answered ok\0 a notarize vote before node_verify answered ok\0 a vote names a parent view its block does not have\0 a reported finalization the model's knowledge does not finalize\0 an equivocation drop of a vote with no conflicting vote of its signer\0 safety: two different blocks finalized at one height\0 liveness: an honest node finalized no new block within K rounds after GST\0 time invariant broken (deadline != now + timeout)\0 a view the model cannot reach\0 a snapshot the voter's sessions cannot restore\0lint: consensus/simplex.tl global \0 is not in sx_mc's state map (sx_known)\0lint: @run handler \0 is not driven by sx_mc\0 was never driven\0notarize vote\0nullify on timeout\0nullify on certify reject\0finalize vote\0view advance on notarization\0view advance on nullification\0jump past views\0finalization by votes\0finalization by certificate\0ancestor reporting\0proposal\0retransmission\0restore from journal\0equivocation drop\0sxmc byzantine run:\0sxmc honest run:\0 states \0 transitions \0 depth \0 liveness K=\0 (GST from \0 states) workers \0 time_ms \0 TRUNCATED\0 VIOLATION\0 ok\0sxmc mutant \0 caught\0 NOT CAUGHT\0coverage (exercised refined):\0meter: sxmc transitions \0 of \0 refined, \0 states, bound n=4 v=\0 c=\0, liveness \0 s\0 unrestorable=\0 handlers vote cert seed block timeout:\0 byz=\0 hooks=\0 e=\0 d=\0 q=\0lint: ok, \0 globals classified, 5 handlers driven\0 the state replayed from the start differs from the restored one (a voter variable the snapshot misses)\0 a second vote of a signer in one view kept or counted (its first vote of the view not kept, or a vote of another block not dropped)\0";

// The k-th NUL-terminated string of tx.
fn ps(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 4096 && n < k fuel 4096 {
        if tx[i] == 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 4096 fuel 4096 {
        let c = tx[i];
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

fn viol_text(code: u64) -> u64 {
    put('c'); put('o'); put('d'); put('e'); put(' '); put_num(code); put(':');
    if code >= 1 && code <= 3 {
        ps(18);
    } else if code >= 10 && code < 20 {
        ps(19);
    } else if code >= 20 && code < 30 {
        ps(20);
    } else if code == 50 {
        ps(21);
    } else if code == 60 {
        ps(22);
    } else if code == 70 {
        ps(23);
    } else if code == 71 {
        ps(24);
    } else if code >= 80 && code <= 88 {
        ps(25 + code - 80);
    } else if code == 89 {
        ps(35);
    } else if code == 90 {
        ps(87);
    } else if code == 91 {
        ps(88);
    } else if code >= 100 && code < 200 {
        ps(34);
    }
    return 0;
}

// --- messages ------------------------------------------------------------------

fn msg_id(to: u64, from: u64, kind: u64, arg: u64) -> u64 {
    if to >= MN || from >= MN || kind > 2 || arg >= MAXB {
        rt_fatal(70);
        return 0;
    }
    return ((to * MN + from) * 3 + kind) * MAXB + arg;
}

fn net_add(m: u64) -> u64 {
    let w = m / 64;
    if w >= NETW {
        rt_fatal(70);
        return 0;
    }
    net[w] = net[w] | (1 << (m % 64));
    return 0;
}

fn net_del(m: u64) -> u64 {
    let w = m / 64;
    if w >= NETW {
        rt_fatal(70);
        return 0;
    }
    net[w] = net[w] & (U64_ALL ^ (1 << (m % 64)));
    return 0;
}

fn sent_id(from: u64, kind: u64, arg: u64) -> u64 {
    if from >= MN || kind > 2 || arg >= MAXB {
        rt_fatal(70);
        return 0;
    }
    return (from * 3 + kind) * MAXB + arg;
}

fn sent_has(from: u64, kind: u64, arg: u64) -> u64 {
    let m = sent_id(from, kind, arg);
    let w = m / 64;
    if w >= SENTW {
        rt_fatal(70);
        return 0;
    }
    return (sent[w] >> (m % 64)) & 1;
}

fn sent_add(from: u64, kind: u64, arg: u64) -> u64 {
    let m = sent_id(from, kind, arg);
    let w = m / 64;
    if w >= SENTW {
        rt_fatal(70);
        return 0;
    }
    sent[w] = sent[w] | (1 << (m % 64));
    return 0;
}

// Model knowledge: node j received sender i's vote (kind, arg).
fn know_set(j: u64, i: u64, kind: u64, arg: u64) -> u64 {
    if j >= N || i >= N || arg >= MAXB {
        rt_fatal(70);
        return 0;
    }
    if kind == VoteKind.Nullify {
        if arg >= VS {
            rt_fatal(70);
            return 0;
        }
        r_null[(j * N + i) * VS + arg] = 1;
    } else if kind == VoteKind.Notarize {
        r_notar[(j * N + i) * MAXB + arg] = 1;
    } else {
        r_fin[(j * N + i) * MAXB + arg] = 1;
    }
    return 0;
}

fn know_has(j: u64, i: u64, kind: u64, arg: u64) -> u64 {
    if j >= N || i >= N || arg >= MAXB {
        rt_fatal(70);
        return 0;
    }
    if kind == VoteKind.Nullify {
        if arg >= VS {
            rt_fatal(70);
            return 0;
        }
        return r_null[(j * N + i) * VS + arg];
    }
    if kind == VoteKind.Notarize {
        return r_notar[(j * N + i) * MAXB + arg];
    }
    return r_fin[(j * N + i) * MAXB + arg];
}

// The view and parent view of a vote (kind, arg).
fn arg_view(kind: u64, arg: u64) -> u64 {
    if kind == VoteKind.Nullify {
        return arg;
    }
    return bview(arg);
}

fn arg_parent(kind: u64, arg: u64) -> u64 {
    if kind == VoteKind.Nullify || arg >= MAXB {
        return 0;
    }
    return bview(b_parent[arg]);
}

// Hook answers per (node, block): 0 not asked, 1 pending, 2 ok, 3 reject.
fn hk_ix(j: u64, b: u64) -> u64 {
    if j >= MN || b >= MAXB {
        rt_fatal(70);
        return 0;
    }
    return j * MAXB + b;
}

fn hk_get(isver: u64, j: u64, b: u64) -> u64 {
    let i = hk_ix(j, b);
    if i >= HKN {
        rt_fatal(70);
        return 0;
    }
    if isver == 1 {
        return ver_st[i];
    }
    return cer_st[i];
}

fn hk_set(isver: u64, j: u64, b: u64, v: u64) -> u64 {
    let i = hk_ix(j, b);
    if i >= HKN {
        rt_fatal(70);
        return 0;
    }
    if isver == 1 {
        ver_st[i] = v & 3;
    } else {
        cer_st[i] = v & 3;
    }
    return 0;
}

fn fail(code: u64) -> u64 {
    if viol == 0 {
        viol = code;
        viol_j = sx_inst;
    }
    return 0;
}

// --- hooks -------------------------------------------------------------------------

@span(parent, 32, out, 32) fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    if sx_me[sx_inst] != mem_add(view, loff) % N {
        fail(71);
    }
    dhook(view, bview(blk_of(parent)), sx_me[sx_inst]);
    if view > dviews || view > VMAX {
        return 0;
    }
    let p = blk_of(parent);
    let b = v_first[view];
    let be = v_end[view];
    while b < be fuel MAXB {
        if b_parent[b] == p && b_payload[b] == 0 {
            sx_copy(out, dig_of(b), 32);
            return 1;
        }
        b = b + 1;
    }
    return 0;
}

// Hooks mode 0 and the GST continuation answer ok at once (a reject stays
// one); mode 1 answers pending until the search picks an answer.
fn hk_answer(isver: u64, b: u64) -> u64 {
    let j = sx_inst;
    let st = hk_get(isver, j, b);
    if st == 3 {
        return 0;
    }
    if st == 2 {
        return 1;
    }
    if gst_on == 1 || c_hooks == 0 {
        hk_set(isver, j, b, 2);
        return 1;
    }
    hk_set(isver, j, b, 1);
    return 2;
}

@span(parent, 32, digest, 32) fn node_verify(parent: u64, digest: u64) -> u64 {
    let b = blk_of(digest);
    if b != 0 && b < nblocks {
        dhook(b_view[b], bview(blk_of(parent)), (b_view[b] + loff) % N);
    }
    if b == 0 || b >= nblocks || b_parent[b] != blk_of(parent) {
        return 0;
    }
    return hk_answer(1, b);
}

@span(digest, 32) fn node_certify(digest: u64) -> u64 {
    let b = blk_of(digest);
    if b == 0 || b >= nblocks {
        return 0;
    }
    dhook(b_view[b], b_view[b_parent[b]], (b_view[b] + loff) % N);
    return hk_answer(0, b);
}

fn node_block(digest: u64, bytes: u64, len: u64) -> u64 {
    return 0;
}

fn journal_persist(addr: u64, len: u64) -> u64 {
    return 0;
}

// The safety oracle (one block per height across all nodes, ancestors
// included) at once; the report's refinement after the handler.
@span(digest, 32, cert, certlen) fn node_finalized(digest: u64, epoch: u64, view: u64, cert: u64, certlen: u64) -> u64 {
    let x = blk_of(digest);
    if x >= nblocks || b_view[x] != view {
        fail(86);
        return 0;
    }
    let j = sx_inst;
    if view > lf_view[j] {
        lf_view[j] = view;
    }
    if view > hf_maxv && gst_on == 0 {
        hf_maxv = view;
    }
    if fl_n < 64 {
        fl_b[fl_n] = x;
        fl_n = fl_n + 1;
    }
    let g = 0;
    while g < VS && x != 0 fuel VS {
        g = g + 1;
        let h = b_height[x];
        if hf_at[h] == 0 {
            hf_at[h] = x + 1;
        } else if hf_at[h] != x + 1 {
            fail(86);
            return 0;
        }
        x = b_parent[x];
    }
    return 0;
}

// --- refinement of one handler's outputs ---------------------------------------

// Vote o of the outbound queue (kind, view v, parent) is in instance j's
// journal.
fn in_journal(j: u64, o: u64, kind: u64, v: u64, parent: u64) -> u64 {
    if j >= SX_NI || o >= SX_OBMAX {
        rt_fatal(70);
        return 0;
    }
    let jl = sx_jlen[j];
    let base = j * 131072;
    let jb = sx_jbuf_m();
    let ob = sx_ob_dig_m();
    let r = 0;
    while r < 1024 && r * 64 < jl fuel 1024 {
        let w = base + r * 8;
        if w_ld(jb, 524288, w) == kind && w_ld(jb, 524288, w + 2) == v && w_ld(jb, 524288, w + 3) == parent {
            let same = 1;
            if kind != VoteKind.Nullify {
                let k = 0;
                while k < 4 fuel 4 {
                    if w_ld(jb, 524288, w + 4 + k) != w_ld(ob, 256, o * 4 + k) {
                        same = 0;
                    }
                    k = k + 1;
                }
            }
            if same == 1 {
                return 1;
            }
        }
        r = r + 1;
    }
    return 0;
}

fn cov(row: u64, ok: u64) -> u64 {
    if row >= 16 {
        return 0;
    }
    cov_ex[row] = wadd(cov_ex[row], 1);
    if ok == 1 {
        cov_ref[row] = wadd(cov_ref[row], 1);
    }
    return 0;
}

// b is an ancestor of a block the model (kself's knowledge) finalizes.
@pre(b < MAXB) fn anc_of_final(b: u64) -> u64 {
    let f = 1;
    let nb = nblocks;
    while f < nb fuel MAXB {
        if b_view[f] > b_view[b] && finalized(f) == 1 {
            let x = b_parent[f];
            let d = 0;
            while d < VS && x != 0 fuel VS {
                if x == b {
                    return 1;
                }
                x = b_parent[x];
                d = d + 1;
            }
        }
        f = f + 1;
    }
    return 0;
}

// After a handler at node j (in view v0 before it): check its votes
// against model node j and send them, check the views it entered and what
// it reported finalized.
fn after(j: u64, v0: u64) -> u64 {
    if j >= c_na || j >= N {
        rt_fatal(70);
        return 0;
    }
    kmode = 1;
    kself = j;
    let o = 0;
    while o < sx_ob_n fuel SX_OBMAX {
        let kind = sx_ob_kind[o];
        let v = sx_ob_view[o];
        let b = 0;
        if kind != VoteKind.Nullify {
            b = blk_of(mem_sl(sx_ob_dig_m(), SX_OBN, o * 32, 32));
        }
        let d0 = viol;
        if b >= nblocks || kind > 2 {
            fail(83);
            return 0;
        }
        if kind != VoteKind.Nullify && sx_ob_parent[o] != b_view[b_parent[b]] {
            fail(83);
            return 0;
        }
        if v <= dviews && v < VS {
            let arg = b;
            if kind == VoteKind.Nullify {
                arg = v;
            }
            if sx_ob_re[o] == 1 {
                let bad = 0;
                if kind == VoteKind.Notarize && s_notar[j * VS + v] != b {
                    bad = 1;
                } else if kind == VoteKind.Nullify && s_null[j * VS + v] != 1 {
                    bad = 1;
                } else if kind == VoteKind.Finalize && s_fin[j * VS + v] != b {
                    bad = 1;
                }
                if bad == 1 {
                    fail(20 + kind);
                }
                cov(CV_RETX, bad ^ 1);
            } else {
                if in_journal(j, o, kind, v, sx_ob_parent[o]) == 0 {
                    fail(80);
                }
                if kind == VoteKind.Notarize && j != leader(v) && hk_get(1, j, b) != 2 {
                    fail(82);
                }
                if kind == VoteKind.Finalize && hk_get(0, j, b) != 2 {
                    fail(81);
                }
                model_reach(j, v);
                let mk = K_NOTAR;
                if kind == VoteKind.Nullify {
                    mk = K_NULL;
                } else if kind == VoteKind.Finalize {
                    mk = K_FIN;
                }
                if s_view[j] != v || node_enabled(j, mk, arg) == 0 {
                    if c_dbg > 1 {
                        // the forbidden vote: kind, view, block, its parent
                        // view, and the model node's view
                        put('F'); put_num(kind); put(' '); put_num(v); put(' '); put_num(arg); put(' ');
                        put_num(sx_ob_parent[o]); put(' '); put_num(s_view[j]); put(' '); put_num(j);
                        if kind == VoteKind.Notarize && arg < MAXB {
                            // the model's notarize guards (kmode 1, node j)
                            let p = b_parent[arg];
                            put(' '); put('p'); put_num(p); put('/'); put_num(notarized(p));
                            put(' '); put('l'); put_num(proposed(arg));
                            put(' '); put('j'); put_num(s_notar[j * VS + v]);
                            let w = b_view[p] + 1;
                            while w < v && w <= VMAX fuel VMAX {
                                put(' '); put('n'); put_num(w); put('/'); put_num(nullified(w));
                                w = w + 1;
                            }
                        }
                        put(10);
                        flush();
                    }
                    fail(kind + 1);
                } else {
                    node_apply(j, mk, arg);
                    if kind == VoteKind.Finalize && s_fin[j * VS + v] != b {
                        fail(10 + kind);
                    }
                }
                let ok = 0;
                if viol == d0 && d_diff == 0 {
                    ok = 1;
                }
                if kind == VoteKind.Notarize {
                    if j == leader(v) {
                        cov(CV_PROPOSE, ok);
                    } else {
                        cov(CV_NOTAR, ok);
                    }
                } else if kind == VoteKind.Finalize {
                    cov(CV_FIN, ok);
                } else {
                    let sl = sxv_slot(v);
                    if sl < SX_NS && sv_certify[sl] == 3 {
                        cov(CV_NULL_REJ, ok);
                    } else {
                        cov(CV_NULL_TMO, ok);
                    }
                }
            }
            sent_add(j, kind, arg);
            let t = 0;
            while t < c_na fuel MN {
                if t != j {
                    net_add(msg_id(t, j, kind, arg));
                }
                t = t + 1;
            }
        }
        o = o + 1;
    }
    let dd = d_diff;
    model_reach(j, sx_view[j]);
    let v1 = sx_view[j];
    if v1 > v0 && v0 <= dviews {
        let ok = 0;
        if d_diff == dd && viol == 0 {
            ok = 1;
        }
        if v1 == v0 + 1 {
            let sl = sxv_slot(v0);
            if sl < SX_NS && sv_cnull[sl] != 0 {
                cov(CV_ADV_NULL, ok);
            } else {
                cov(CV_ADV_NOTAR, ok);
            }
        } else {
            cov(CV_JUMP, ok);
        }
    }
    // the finalizations this handler reported
    let f = 0;
    while f < fl_n && f < 64 fuel 64 {
        let b = fl_b[f];
        if b < nblocks && b < MAXB {
            if finalized(b) == 1 {
                if cur_ck == CK_CERT && b == cur_cert_b {
                    cov(CV_FIN_CERT, 1);
                } else {
                    cov(CV_FIN_VOTES, 1);
                }
            } else if anc_of_final(b) == 1 {
                cov(CV_ANCESTOR, 1);
            } else {
                fail(84);
            }
        }
        f = f + 1;
    }
    fl_n = 0;
    if d_diff != 0 {
        fail(d_first_diff);
    }
    // a handler leaves deadline = now + timeout; renormalize
    if sx_deadline[j] != wadd(sx_now[j], tmo) {
        fail(88);
    }
    sx_now[j] = 0;
    sx_deadline[j] = tmo;
    return 0;
}

fn begin(j: u64) -> u64 {
    sx_select(j);
    kmode = 1;
    kself = j;
    fl_n = 0;
    return 0;
}

// --- transitions -------------------------------------------------------------------

// The selected voter's vote of kind (notarize or finalize) by signer i in
// slot s: its proposal index + 1, or 0.
fn eq_held(s: u64, i: u64, kind: u64) -> u64 {
    if s >= SX_NS || i >= SX_NMAX {
        return 0;
    }
    if kind == VoteKind.Notarize {
        return vt_notar[s * SX_NMAX + i];
    }
    return vt_fin[s * SX_NMAX + i];
}

// The sum of voter j's fault counters (every dropped vote counts one).
fn faults_of(j: u64) -> u64 {
    let t = 0;
    let r = 0;
    while r < SX_NF && j < SX_NI fuel SX_NF {
        t = wadd(t, sx_faults[j * SX_NF + r]);
        r = r + 1;
    }
    return t;
}

fn deliver(j: u64, from: u64, kind: u64, arg: u64) -> u64 {
    if j >= c_na || j >= SX_NI || from >= MN || kind > 2 {
        rt_fatal(70);
        return 0;
    }
    know_set(j, from, kind, arg);
    begin(j);
    let v0 = sx_view[j];
    let eq0 = sx_faults[j * SX_NF + SX_F_EQUIV];
    let v = arg_view(kind, arg);
    let b = arg;
    if kind == VoteKind.Nullify {
        b = 0;
    }
    // The signer's vote of this kind in view v the voter held before (its
    // proposal index + 1, 0 for none): one notarize and one finalize per
    // signer and view, the first kept (proto/simplex.tl's F1 for byzantine
    // signers: the model counts a vote of each block it names, the voter
    // only the first, so a second vote of another block must be dropped).
    let s0 = SX_NS;
    let p0 = 0;
    if kind != VoteKind.Nullify && from < SX_NMAX {
        s0 = sxv_slot(v);
        if s0 < SX_NS {
            p0 = eq_held(s0, from, kind);
        }
    }
    let f0 = faults_of(j);
    hnd[0] = wadd(hnd[0], 1);
    sx_on_vote(0, VoteKind(kind), from, 0, v, arg_parent(kind, arg), dig_of(b));
    let dropped = 0;
    if sx_faults[j * SX_NF + SX_F_EQUIV] != eq0 {
        dropped = 1;
    }
    if p0 != 0 && s0 < SX_NS && sv_view[s0] == v {
        // a second vote of another block is dropped (as an equivocation,
        // or as stale in a view already finalized) and the first kept
        let k = p0 - 1;
        let other = 1;
        if k < SX_P && blk_of(sx_pdig(s0, k)) == b {
            other = 0;
        }
        if eq_held(s0, from, kind) != p0 || (other == 1 && faults_of(j) == f0) {
            fail(91);
        }
    }
    if dropped == 1 {
        // the signer's other vote of view v must be known to model node j
        let ok = 0;
        if v < VS && kind != VoteKind.Nullify {
            let c = v_first[v];
            let ce = v_end[v];
            while c < ce fuel MAXB {
                if c != b && know_has(j, from, kind, c) == 1 {
                    ok = 1;
                }
                c = c + 1;
            }
        }
        if ok == 0 {
            fail(85);
        }
        cov(CV_EQUIV, ok);
    }
    after(j, v0);
    return 0;
}

fn fire(j: u64) -> u64 {
    if j >= SX_NI {
        rt_fatal(70);
        return 0;
    }
    begin(j);
    let v0 = sx_view[j];
    hnd[4] = wadd(hnd[4], 1);
    sx_on_timeout(sx_deadline[j]);
    after(j, v0);
    return 0;
}

fn poll_block(j: u64, b: u64) -> u64 {
    if j >= SX_NI {
        rt_fatal(70);
        return 0;
    }
    begin(j);
    let v0 = sx_view[j];
    hnd[3] = wadd(hnd[3], 1);
    sx_on_block(0, dig_of(b), 0, 0);
    after(j, v0);
    return 0;
}

fn poll_seed(j: u64, v: u64) -> u64 {
    if j >= SX_NI {
        rt_fatal(70);
        return 0;
    }
    begin(j);
    let v0 = sx_view[j];
    hnd[2] = wadd(hnd[2], 1);
    sx_on_seed(0, v, mem_sl(bufaddr(seedb), 48, 0, 48));
    after(j, v0);
    return 0;
}

// Signer i of certificate (kind, arg): an honest node that sent the vote,
// or node 3 when it is byzantine (it signs anything).
fn signs(i: u64, kind: u64, arg: u64) -> u64 {
    if c_byz == 1 && i == BYZ {
        return 1;
    }
    if i < c_na && sent_has(i, kind, arg) == 1 {
        return 1;
    }
    return 0;
}

fn cert_signers(kind: u64, arg: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < MN fuel MN {
        c = wadd(c, signs(i, kind, arg));
        i = i + 1;
    }
    return c;
}

fn cert(j: u64, kind: u64, arg: u64) -> u64 {
    if j >= SX_NI || kind > 2 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < MN fuel MN {
        if signs(i, kind, arg) == 1 {
            know_set(j, i, kind, arg);
        }
        i = i + 1;
    }
    begin(j);
    let v0 = sx_view[j];
    let b = arg;
    if kind == VoteKind.Nullify {
        b = 0;
    }
    cur_cert_b = DNONE;
    if kind == VoteKind.Finalize {
        cur_cert_b = b;
    }
    hnd[1] = wadd(hnd[1], 1);
    sx_on_cert(0, VoteKind(kind), 0, arg_view(kind, arg), arg_parent(kind, arg), dig_of(b), bufaddr(seedb), 0);
    after(j, v0);
    return 0;
}

// Crash node j and restart it from its journal (as simplex_dst's dcrash).
// What a restart keeps besides the anchor: the voter journals its older
// anchors too (SX_ALTANC: a notarized view and the nullified run after it),
// and sx_restore rebuilds them, so model node j keeps that knowledge: the
// older anchor's block (1 when b is one) and the views of its run (w in
// (sa_v, sa_to]).
fn alt_null(j: u64, w: u64) -> u64 {
    let a = 0;
    while a < SX_ALT && j < SX_NI fuel SX_ALT {
        let e = j * SX_ALT + a;
        if sa_ok[e] == 1 && sa_v[e] < w && w <= sa_to[e] {
            return 1;
        }
        a = a + 1;
    }
    return 0;
}

fn alt_block(j: u64, b: u64) -> u64 {
    let a = 0;
    while a < SX_ALT && j < SX_NI fuel SX_ALT {
        let e = j * SX_ALT + a;
        if sa_ok[e] == 1 && sa_v[e] != 0 && blk_of(mem_sl(sa_dig_m(), SX_SAN, e * 32, 32)) == b {
            return 1;
        }
        a = a + 1;
    }
    return 0;
}

fn crash(j: u64) -> u64 {
    if j >= N || j >= SX_NI {
        rt_fatal(70);
        return 0;
    }
    begin(j);
    sx_restore(0);
    if node_enabled(j, K_CRASH, 0) == 1 {
        node_apply(j, K_CRASH, 0);
    } else {
        fail(50);
    }
    // every honest vote the node had received is in flight again (an
    // over-approximation of the retransmissions and duplicates that could
    // reach it after the restart, the network's set already has them, so
    // pruning loses nothing)
    let i = 0;
    while i < c_na fuel MN {
        if i != j {
            let b = 1;
            let nb = nblocks;
            while b < nb fuel MAXB {
                if know_has(j, i, VoteKind.Notarize, b) == 1 {
                    net_add(msg_id(j, i, VoteKind.Notarize, b));
                }
                if know_has(j, i, VoteKind.Finalize, b) == 1 {
                    net_add(msg_id(j, i, VoteKind.Finalize, b));
                }
                b = b + 1;
            }
            let v = 1;
            while v < VS fuel VS {
                if know_has(j, i, VoteKind.Nullify, v) == 1 {
                    net_add(msg_id(j, i, VoteKind.Nullify, v));
                }
                v = v + 1;
            }
        }
        i = i + 1;
    }
    let anc = blk_of(mem_sl(sx_anc_dig_m(), SX_IDN, j * 32, 32));
    i = 0;
    while i < N fuel N {
        let b = 0;
        while b < MAXB fuel MAXB {
            if (b != anc || sx_anc_v[j] == 0) && alt_block(j, b) == 0 {
                r_notar[(j * N + i) * MAXB + b] = 0;
                r_fin[(j * N + i) * MAXB + b] = 0;
            }
            b = b + 1;
        }
        let w = 0;
        while w < VS fuel VS {
            if (w <= sx_anc_v[j] || w > sx_null_to[j]) && alt_null(j, w) == 0 {
                r_null[(j * N + i) * VS + w] = 0;
            }
            w = w + 1;
        }
        i = i + 1;
    }
    let dd = d_diff;
    model_reach(j, sx_view[j]);
    let ok = 1;
    if s_view[j] != sx_view[j] && sx_view[j] <= dviews {
        fail(60);
        ok = 0;
    }
    if d_diff != dd || viol != 0 {
        ok = 0;
    }
    cov(CV_RESTORE, ok);
    if d_diff != 0 {
        fail(d_first_diff);
    }
    if sx_deadline[j] != wadd(sx_now[j], tmo) {
        fail(88);
    }
    sx_now[j] = 0;
    sx_deadline[j] = tmo;
    return 0;
}

fn ch_add(c: u64) -> u64 {
    if ch_n >= CHMAX {
        rt_fatal(70);
        return 0;
    }
    ch[ch_n] = c;
    ch_n = ch_n + 1;
    return 0;
}

fn mk(ck: u64, j: u64, sub: u64, arg: u64) -> u64 {
    return ((ck & 255) << 40) | ((j & 255) << 32) | ((sub & 255) << 24) | (arg & 16777215);
}

// Messages in flight: deliver (and drop, dup within budget) choices.
fn enum_net(what: u64) -> u64 {
    let w = 0;
    while w < NETW fuel NETW {
        let x = net[w];
        let k = 0;
        while x != 0 && k < 64 fuel 64 {
            if (x >> k) & 1 == 1 {
                let m = w * 64 + k;
                if what == 0 {
                    ch_add(mk(CK_DELIVER, 0, 0, m));
                } else {
                    if h_drop < c_d {
                        ch_add(mk(CK_DROP, 0, 0, m));
                    }
                    if h_dup < c_u {
                        ch_add(mk(CK_DUP, 0, 0, m));
                    }
                }
            }
            k = k + 1;
        }
        w = w + 1;
    }
    return 0;
}

// Pending hook answers (pass 1 ok, 2 reject).
fn enum_hooks(pass: u64) -> u64 {
    let j = 0;
    while j < c_na fuel MN {
        let b = 1;
        while b < c_nbs fuel MAXB {
            if hk_get(1, j, b) == 1 {
                ch_add(mk(CK_ANSV, j, pass, b));
            }
            if hk_get(0, j, b) == 1 {
                ch_add(mk(CK_ANSC, j, pass, b));
            }
            b = b + 1;
        }
        j = j + 1;
    }
    return 0;
}

// The choices enabled in the current state, in a fixed order.
fn enumerate() -> u64 {
    ch_n = 0;
    enum_net(0);
    let j = 0;
    while j < c_na fuel MN {
        if sx_view[j] <= c_v {
            ch_add(mk(CK_FIRE, j, 0, 0));
        }
        j = j + 1;
    }
    enum_hooks(1);
    if c_byz == 1 && h_byz < c_e {
        j = 0;
        while j < c_na fuel MN {
            let b = 1;
            while b < c_nbs fuel MAXB {
                if know_has(j, BYZ, VoteKind.Notarize, b) == 0 {
                    ch_add(mk(CK_BYZ, j, VoteKind.Notarize, b));
                }
                if know_has(j, BYZ, VoteKind.Finalize, b) == 0 {
                    ch_add(mk(CK_BYZ, j, VoteKind.Finalize, b));
                }
                b = b + 1;
            }
            let v = 1;
            while v <= c_v fuel VS {
                if know_has(j, BYZ, VoteKind.Nullify, v) == 0 {
                    ch_add(mk(CK_BYZ, j, VoteKind.Nullify, v));
                }
                v = v + 1;
            }
            j = j + 1;
        }
    }
    if h_cert < c_q {
        let kind = 0;
        while kind < 3 fuel 3 {
            let a = 1;
            let ae = c_nbs;
            if kind == VoteKind.Nullify {
                ae = c_v + 1;
            }
            while a < ae fuel MAXB {
                if cert_signers(kind, a) >= 3 {
                    j = 0;
                    while j < c_na fuel MN {
                        ch_add(mk(CK_CERT, j, kind, a));
                        j = j + 1;
                    }
                }
                a = a + 1;
            }
            kind = kind + 1;
        }
    }
    if h_crash < c_c {
        j = 0;
        while j < c_na fuel MN {
            ch_add(mk(CK_CRASH, j, 0, 0));
            j = j + 1;
        }
    }
    enum_hooks(2);
    if h_drop < c_d || h_dup < c_u {
        enum_net(1);
    }
    return ch_n;
}

fn msg_deliver(m: u64, keep: u64) -> u64 {
    let to = m / (12 * MAXB);
    let from = (m / (3 * MAXB)) % MN;
    let kind = (m / MAXB) % 3;
    let arg = m % MAXB;
    if keep == 0 {
        net_del(m);
    }
    deliver(to, from, kind, arg);
    return 0;
}

fn apply(c: u64) -> u64 {
    let ck = c >> 40;
    let j = (c >> 32) & 255;
    let sub = (c >> 24) & 255;
    let arg = c & 16777215;
    cur_ck = ck;
    st_trans = wadd(st_trans, 1);
    if ck == CK_DELIVER {
        msg_deliver(arg, 0);
    } else if ck == CK_DUP {
        h_dup = wadd(h_dup, 1);
        msg_deliver(arg, 1);
    } else if ck == CK_DROP {
        h_drop = wadd(h_drop, 1);
        net_del(arg);
    } else if ck == CK_FIRE {
        fire(j);
    } else if ck == CK_ANSV {
        hk_set(1, j, arg, 1 + sub);
        poll_block(j, arg);
    } else if ck == CK_ANSC {
        hk_set(0, j, arg, 1 + sub);
        poll_seed(j, bview(arg));
    } else if ck == CK_BYZ {
        h_byz = wadd(h_byz, 1);
        deliver(j, BYZ, sub, arg);
    } else if ck == CK_CERT {
        h_cert = wadd(h_cert, 1);
        cert(j, sub, arg);
    } else if ck == CK_CRASH {
        h_crash = wadd(h_crash, 1);
        crash(j);
    }
    return 0;
}

fn put_vote(kind: u64, arg: u64) -> u64 {
    if kind == VoteKind.Nullify {
        ps(12);
        put_num(arg);
    } else {
        if kind == VoteKind.Notarize {
            ps(11);
        } else {
            ps(13);
        }
        if arg < MAXB {
            put_block(arg);
        }
    }
    return 0;
}

fn put_choice(c: u64) -> u64 {
    let ck = c >> 40;
    let j = (c >> 32) & 255;
    let sub = (c >> 24) & 255;
    let arg = c & 16777215;
    if ck == CK_DELIVER || ck == CK_DROP || ck == CK_DUP {
        if ck == CK_DELIVER {
            ps(0);
        } else if ck == CK_DROP {
            ps(1);
        } else {
            ps(2);
        }
        put('n');
        put_num((arg / (3 * MAXB)) % MN);
        ps(15);
        put_num(arg / (12 * MAXB));
        put(' ');
        put_vote((arg / MAXB) % 3, arg % MAXB);
    } else if ck == CK_FIRE {
        ps(3);
        put_num(j);
    } else if ck == CK_ANSV || ck == CK_ANSC {
        ps(ck + 1);
        put_num(j);
        put(' ');
        if arg < MAXB {
            put_block(arg);
        }
        if sub == 1 {
            ps(9);
        } else {
            ps(10);
        }
    } else if ck == CK_CRASH {
        ps(6);
        put_num(j);
    } else if ck == CK_BYZ {
        ps(7);
        put_num(j);
        put(' ');
        put_vote(sub, arg);
    } else if ck == CK_CERT {
        ps(8);
        put_num(j);
        put(' ');
        put_vote(sub, arg);
    } else if ck == CK_GST {
        ps(17);
    } else {
        ps(16);
    }
    return 0;
}

// --- snapshots -----------------------------------------------------------------------

// ss_mode 0: sio appends x past the arena's top and returns it; 1: returns the next word
// of the snapshot at ar[ss_src..]. ss_walk's callers assign the result back,
// so one walk both saves and restores, field for field.
var ss_mode: u64;
var ss_hash_acc: u64;
var ss_src: u64;
var ss_len: u64;
var ss_pos: u64;

fn sio(x: u64) -> u64 {
    let p = ss_pos;
    if p >= SSMAX {
        rt_fatal(70);
        return 0;
    }
    ss_pos = p + 1;
    if ss_mode == 0 {
        // the snapshot goes to the arena's top (kept only if new)
        ar_st(wadd(ar_top, 1 + p), x);
        let h = wmul(ss_hash_acc ^ x, 0xff51afd7ed558ccd);
        ss_hash_acc = h ^ (h >> 32);
        return x;
    }
    if p >= ss_len {
        rt_fatal(70);
        return 0;
    }
    return ar_ld(wadd(ss_src, p));
}

// A view (halts at SX_VLIM or above: no run reaches one).
fn sio_v(x: u64) -> u64 {
    let v = sio(x);
    if v >= SX_VLIM {
        rt_fatal(70);
        return 0;
    }
    return v;
}

// The network and the sent set: the count of nonzero words, then (index,
// word) for each.
fn sio_bits(which: u64) -> u64 {
    let nw = NETW;
    if which == 1 {
        nw = SENTW;
    }
    let c = 0;
    let w = 0;
    if ss_mode == 0 {
        while w < nw && w < NETW fuel NETW {
            let x = net[w];
            if which == 1 && w < SENTW {
                x = sent[w];
            }
            if x != 0 {
                c = wadd(c, 1);
            }
            w = w + 1;
        }
    }
    c = sio(c);
    if ss_mode == 0 {
        w = 0;
        while w < nw && w < NETW fuel NETW {
            let x = net[w];
            if which == 1 && w < SENTW {
                x = sent[w];
            }
            if x != 0 {
                sio(w);
                sio(x);
            }
            w = w + 1;
        }
        return 0;
    }
    w = 0;
    while w < nw && w < NETW fuel NETW {
        if which == 1 && w < SENTW {
            sent[w] = 0;
        } else {
            net[w] = 0;
        }
        w = w + 1;
    }
    let k = 0;
    while k < c && k < NETW fuel NETW {
        let i = sio(0);
        let x = sio(0);
        if i >= nw || i >= NETW {
            rt_fatal(70);
            return 0;
        }
        if which == 1 && i < SENTW {
            sent[i] = x;
        } else {
            net[i] = x;
        }
        k = k + 1;
    }
    return 0;
}

// r_notar (t 0) / r_fin (t 1) at pair p = j * N + i, block b.
fn rk_get(t: u64, p: u64, b: u64) -> u64 {
    if p >= 16 || b >= MAXB {
        rt_fatal(70);
        return 0;
    }
    let i = p * MAXB + b;
    if i >= 17600 {
        rt_fatal(70);
        return 0;
    }
    if t == 1 {
        return r_fin[i];
    }
    return r_notar[i];
}

fn rk_set(t: u64, p: u64, b: u64, v: u64) -> u64 {
    if p >= 16 || b >= MAXB {
        rt_fatal(70);
        return 0;
    }
    let i = p * MAXB + b;
    if i >= 17600 {
        rt_fatal(70);
        return 0;
    }
    if t == 1 {
        r_fin[i] = v & 1;
    } else {
        r_notar[i] = v & 1;
    }
    return 0;
}

// The model's knowledge (r_notar, r_fin for blocks below c_nbs, packed;
// r_null). After a GST continuation (gst_dirty) a load also clears the
// blocks it reached above c_nbs.
fn sio_know() -> u64 {
    let nb = c_nbs;
    let p = 0;
    while p < 16 fuel 16 {
        let t = 0;
        while t < 2 fuel 2 {
            let b0 = 0;
            while b0 < nb fuel MAXB {
                let w = 0;
                if ss_mode == 0 {
                    let k = 0;
                    while k < 64 && b0 + k < nb fuel 64 {
                        w = w | (rk_get(t, p, b0 + k) << k);
                        k = k + 1;
                    }
                }
                w = sio(w);
                if ss_mode == 1 {
                    let k = 0;
                    while k < 64 && b0 + k < nb fuel 64 {
                        rk_set(t, p, b0 + k, w >> k);
                        k = k + 1;
                    }
                }
                b0 = b0 + 64;
            }
            t = t + 1;
        }
        let w = 0;
        if ss_mode == 0 {
            let v = 0;
            while v < VS fuel VS {
                w = w | (r_null[p * VS + v] << v);
                v = v + 1;
            }
        }
        w = sio(w);
        if ss_mode == 1 {
            let v = 0;
            while v < VS fuel VS {
                r_null[p * VS + v] = (w >> v) & 1;
                v = v + 1;
            }
            if gst_dirty == 1 {
                let b = nb;
                while b < MAXB fuel MAXB {
                    rk_set(0, p, b, 0);
                    rk_set(1, p, b, 0);
                    b = b + 1;
                }
            }
        }
        p = p + 1;
    }
    return 0;
}

// Hook answers, 2 bits per (node, block below c_nbs).
fn sio_hooks() -> u64 {
    let hb = c_nbs;
    let t = 0;
    while t < 2 fuel 2 {
        let j = 0;
        while j < MN fuel MN {
            let b0 = 0;
            while b0 < hb fuel MAXB {
                let w = 0;
                if ss_mode == 0 {
                    let k = 0;
                    while k < 32 && b0 + k < hb fuel 32 {
                        w = w | (hk_get(t, j, b0 + k) << (2 * k));
                        k = k + 1;
                    }
                }
                w = sio(w);
                if ss_mode == 1 {
                    let k = 0;
                    while k < 32 && b0 + k < c_nbs fuel 32 {
                        hk_set(t, j, b0 + k, w >> (2 * k));
                        k = k + 1;
                    }
                }
                b0 = b0 + 32;
            }
            if ss_mode == 1 && gst_dirty == 1 {
                // answers the GST continuation gave above c_nbs
                let b = c_nbs;
                while b < MAXB fuel MAXB {
                    hk_set(t, j, b, 0);
                    b = b + 1;
                }
            }
            j = j + 1;
        }
        t = t + 1;
    }
    return 0;
}

// 4 words (a 32-byte digest) at word i of a region of n words.
@span(base, n * 8) fn sio_dig(base: u64, n: u64, i: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let x = sio(w_ld(base, n, wadd(i, k)));
        if ss_mode == 1 {
            w_st(base, n, wadd(i, k), x);
        }
        k = k + 1;
    }
    return 0;
}

// One view slot: unclaimed (view 0) slots are all clear (sx_reset_state,
// sx_slot_clear); a proposal's fields past sv_np are written before read
// (sx_find_prop), so only the first sv_np are state.
fn sio_slot(s: u64) -> u64 {
    if s >= SX_NS {
        rt_fatal(70);
        return 0;
    }
    let vv = sio_v(sv_view[s]);
    if vv >= SX_VLIM || vv == 0 {
        rt_fatal(70);
        return 0;
    }
    if ss_mode == 1 {
        sx_slot_clear(s, vv);
    }
    let np = sio(sv_np[s]);
    let cn = sio(sv_cnotar[s]);
    let cu = sio(sv_cnull[s]);
    let cf = sio(sv_cfin[s]);
    let mt = sio(sv_mynotar[s]);
    let mu = sio(sv_mynull[s]);
    let mf = sio(sv_myfin[s]);
    let ce = sio(sv_certify[s]);
    let rp = sio(sv_rep[s]);
    let ld = sio(sv_leader[s]);
    let cl = sio(sv_certlen[s]);
    if np > 32 || cn > 32 || cu > 1 || cf > 32 || mt > 32 || mf > 32 {
        rt_fatal(70);
        return 0;
    }
    if cl != 0 {
        // the checker hands the voter no certificate bytes
        rt_fatal(70);
        return 0;
    }
    if ss_mode == 1 {
        sv_np[s] = np;
        sv_cnotar[s] = cn;
        sv_cnull[s] = cu;
        sv_cfin[s] = cf;
        sv_certify[s] = ce;
        sv_rep[s] = rp;
        sv_leader[s] = ld;
        // our votes through the sessions' own steps, in the order their
        // open tokens allow (notarize, nullify, finalize)
        if mt != 0 {
            let t = sx_open_t(s);
            if t == 0 {
                st_unrest = wadd(st_unrest, 1);
            } else {
                sx_jr_notar(t, mt);
            }
        }
        if mu != 0 {
            let t = sx_open_n(s);
            if t == 0 {
                st_unrest = wadd(st_unrest, 1);
            } else {
                sx_jr_null(t);
            }
        }
        if mf != 0 {
            let t = sx_open_f(s);
            if t == 0 {
                st_unrest = wadd(st_unrest, 1);
            } else {
                sx_jr_fin(t, mf);
            }
        }
    }
    let i = 0;
    while i < MN fuel MN {
        let x = sio(vt_notar[s * SX_NMAX + i]);
        let y = sio(vt_null[s * SX_NMAX + i]);
        let z = sio(vt_fin[s * SX_NMAX + i]);
        if x > 32 || y > 1 || z > 32 {
            rt_fatal(70);
            return 0;
        }
        if ss_mode == 1 {
            vt_notar[s * SX_NMAX + i] = x;
            vt_null[s * SX_NMAX + i] = y;
            vt_fin[s * SX_NMAX + i] = z;
        }
        i = i + 1;
    }
    let k = 0;
    while k < np && k < SX_P fuel SX_P {
        let a = sio(sp_parent[s * SX_P + k]);
        let b = sio(sp_ver[s * SX_P + k]);
        if ss_mode == 1 {
            sp_parent[s * SX_P + k] = a;
            sp_ver[s * SX_P + k] = b;
        }
        sio_dig(sx_dig_m(), 32768, (s * SX_P + k) * 4);
        k = k + 1;
    }
    return 0;
}

fn sio_inst(j: u64) -> u64 {
    if j >= SX_NI {
        rt_fatal(70);
        return 0;
    }
    sx_select(j);
    let x = sio_v(sx_view[j]);
    if x >= SX_VLIM {
        return 0;
    }
    sx_view[j] = x;
    sx_deadline[j] = sio(sx_deadline[j]);
    sx_now[j] = sio(sx_now[j]);
    x = sio_v(sx_finv[j]);
    if x >= SX_VLIM {
        return 0;
    }
    sx_finv[j] = x;
    sx_reported[j] = sio(sx_reported[j]);
    sx_proposed[j] = sio(sx_proposed[j]);
    sx_fin_total[j] = sio(sx_fin_total[j]);
    x = sio_v(sx_anc_v[j]);
    if x >= SX_VLIM {
        return 0;
    }
    sx_anc_v[j] = x;
    x = sio_v(sx_null_to[j]);
    if x >= SX_VLIM {
        return 0;
    }
    sx_null_to[j] = x;
    sx_anc_jn[j] = sio(sx_anc_jn[j]);
    sx_anc_ja[j] = sio(sx_anc_ja[j]);
    sio_dig(sx_findig_m(), 16, j * 4);
    sio_dig(sx_anc_dig_m(), 16, j * 4);
    let a = 0;
    while a < SX_ALT fuel SX_ALT {
        let e = j * SX_ALT + a;
        let ok = sio(sa_ok[e]);
        sa_ok[e] = ok;
        if ok == 1 {
            x = sio_v(sa_v[e]);
            let y = sio_v(sa_to[e]);
            if x >= SX_VLIM || y >= SX_VLIM {
                return 0;
            }
            sa_v[e] = x;
            sa_to[e] = y;
            sa_jto[e] = sio(sa_jto[e]);
            sio_dig(sa_dig_m(), 128, e * 4);
        } else {
            // read only behind sa_ok (sx_alt_find, sx_run_end, sx_alt_add)
            sa_v[e] = 0;
            sa_to[e] = 0;
            sa_jto[e] = 0;
        }
        a = a + 1;
    }
    // the claimed slots as a mask, then each of them
    let msk = 0;
    let s = 0;
    if ss_mode == 0 {
        while s < SX_W fuel SX_W {
            if sv_view[j * SX_W + s] != 0 {
                msk = msk | (1 << s);
            }
            s = s + 1;
        }
    }
    msk = sio(msk);
    s = 0;
    while s < SX_W fuel SX_W {
        let sl = j * SX_W + s;
        if (msk >> s) & 1 == 1 {
            sio_slot(sl);
        } else if ss_mode == 1 && sv_view[sl] != 0 {
            // a slot of view 0 is all clear (sx_reset_state clears every
            // slot, and only sx_claim, which sets a view, writes one)
            sx_slot_clear(sl, 0);
        }
        s = s + 1;
    }
    let jl = sio(sx_jlen[j]);
    if jl > 65536 || jl % 64 != 0 {
        rt_fatal(70);
        return 0;
    }
    sx_jlen[j] = jl;
    let base = j * 131072;
    let w = 0;
    while w < jl / 8 && w < 8192 fuel 8192 {
        let y = sio(w_ld(sx_jbuf_m(), 524288, base + w));
        if ss_mode == 1 {
            w_st(sx_jbuf_m(), 524288, base + w, y);
        }
        w = w + 1;
    }
    return 0;
}

// Save (ss_mode 0, past the arena's top) or restore (1, from ar at ss_src) the whole
// state; returns the words.
fn ss_walk() -> u64 {
    ss_pos = 0;
    ss_hash_acc = 0x9e3779b97f4a7c15;
    h_crash = sio(h_crash);
    h_drop = sio(h_drop);
    h_dup = sio(h_dup);
    h_byz = sio(h_byz);
    h_cert = sio(h_cert);
    hf_maxv = sio(hf_maxv);
    let h = 0;
    while h < VS fuel VS {
        hf_at[h] = sio(hf_at[h]);
        h = h + 1;
    }
    sio_bits(0);
    sio_bits(1);
    sio_hooks();
    let i = 0;
    while i < N fuel N {
        s_view[i] = sio(s_view[i]);
        i = i + 1;
    }
    i = 0;
    while i < 32 fuel 32 {
        s_notar[i] = sio(s_notar[i]);
        let u = sio(s_null[i]);
        if u > 1 {
            rt_fatal(70);
            return 0;
        }
        s_null[i] = u;
        s_fin[i] = sio(s_fin[i]);
        i = i + 1;
    }
    n_crash = sio(n_crash);
    x_node = sio(x_node);
    x_view = sio(x_view);
    x_notar = sio(x_notar);
    x_null = sio(x_null);
    x_fin = sio(x_fin);
    sio_know();
    let j = 0;
    while j < c_na fuel MN {
        sio_inst(j);
        j = j + 1;
    }
    if ss_mode == 1 {
        gst_dirty = 0;
    }
    return ss_pos;
}

// The fingerprint of the snapshot just saved (the splitmix64 finalizer over
// sio's running hash); never 0.
fn ss_hash() -> u64 {
    let h = ss_hash_acc;
    h = h ^ (h >> 30);
    h = wmul(h, 0xbf58476d1ce4e5b9);
    h = h ^ (h >> 27);
    h = wmul(h, 0x94d049bb133111eb);
    h = h ^ (h >> 31);
    if h == 0 {
        h = 1;
    }
    return h;
}

// Keep the snapshot just saved at the arena's top (n words): its offset.
fn ss_keep(n: u64) -> u64 {
    let off = ar_top;
    if wadd(wadd(off, n), 1) > ARW || n > SSMAX {
        rt_fatal(70);
        return 0;
    }
    ar_st(off, n);
    ar_top = wadd(off, 1 + n);
    return off;
}

fn ss_load(off: u64) -> u64 {
    ss_mode = 1;
    ss_len = ar_ld(off);
    ss_src = wadd(off, 1);
    let n = ss_walk();
    if n != ss_len {
        rt_fatal(70);
    }
    ss_mode = 0;
    return 0;
}

// --- visited table -----------------------------------------------------------------

// 1 when fp is new (inserted); 0 when seen, or the table is 70% full
// (st_trunc: the search is then not exhaustive and fails).
fn tab_insert(fp: u64) -> u64 {
    let n = tab_n;
    if n == 0 || n > TABN {
        rt_fatal(70);
        return 0;
    }
    let s = fp & (n - 1);
    let t = 0;
    while t < n && t < 1099511627776 fuel 1099511627776 {
        let e = w_ld(tabg(), TABN, s);
        if e == fp {
            return 0;
        }
        if e == 0 {
            let used = tab_used;
            if tab_shared == 1 {
                used = sh_ld(3000);
            }
            if wmul(used, 10) >= wmul(n, 7) {
                st_trunc = 1;
                return 0;
            }
            w_st(tabg(), TABN, s, fp);
            tab_used = wadd(tab_used, 1);
            if tab_shared == 1 {
                // racy count: only the fullness guard reads it
                sh_st(3000, wadd(used, 1));
            }
            return 1;
        }
        s = (s + 1) & (n - 1);
        t = t + 1;
    }
    st_trunc = 1;
    return 0;
}

// --- GST continuation (bounded liveness) ------------------------------------------

// Deliver every message in flight, lowest id first, until none is.
fn quiesce() -> u64 {
    let it = 0;
    while it < 100000 && viol == 0 fuel 100000 {
        it = it + 1;
        let m = DNONE;
        let w = 0;
        while w < NETW && m == DNONE fuel NETW {
            let x = net[w];
            if x != 0 {
                let k = 0;
                while k < 64 && m == DNONE fuel 64 {
                    if (x >> k) & 1 == 1 {
                        m = w * 64 + k;
                    }
                    k = k + 1;
                }
            }
            w = w + 1;
        }
        if m == DNONE {
            return 0;
        }
        cur_ck = CK_GST;
        if c_dbg == 1 {
            put(' '); put(' '); put_choice(mk(CK_DELIVER, 0, 0, m)); put(10);
        }
        msg_deliver(m, 0);
    }
    return 0;
}

// Blocks of views up to the highest view a node is in (votes exist only
// for those).
fn relay_nb() -> u64 {
    let m = 0;
    let j = 0;
    while j < c_na && j < SX_NI fuel MN {
        if sx_view[j] > m {
            m = sx_view[j];
        }
        j = j + 1;
    }
    if m > VMAX {
        m = VMAX;
    }
    return v_end[m];
}

// Certificates after GST: the real node assembles a certificate from 2f+1
// votes it received (consensus/certs.tl, before the voter drops an
// equivocation) and broadcasts every certificate it holds once, handing it
// to its own voter too (cct_drain). So each certificate some honest node's
// received votes make reaches every honest voter that lacks it.
fn holds(kind: u64, arg: u64) -> u64 {
    let j = 0;
    while j < c_na fuel MN {
        kmode = 1;
        kself = j;
        if kind == VoteKind.Nullify {
            if arg <= VMAX && nullified(arg) == 1 {
                return 1;
            }
        } else if arg < MAXB {
            if kind == VoteKind.Notarize && notar_votes(arg) >= 3 {
                return 1;
            }
            if kind == VoteKind.Finalize && fin_votes(arg) >= 3 {
                return 1;
            }
        }
        j = j + 1;
    }
    return 0;
}

// Voter t lacks certificate (kind, arg) and would take it.
fn lacks(t: u64, kind: u64, arg: u64) -> u64 {
    if t >= SX_NI || kind > 2 {
        return 0;
    }
    sx_select(t);
    let v = arg_view(kind, arg);
    if v == 0 || v <= sx_finv[t] {
        return 0;
    }
    let s = sxv_slot(v);
    if s >= SX_NS {
        return 1;
    }
    if kind == VoteKind.Nullify {
        if sv_cnull[s] == 0 {
            return 1;
        }
        return 0;
    }
    let k1 = sx_find_prop(s, arg_parent(kind, arg), dig_of(arg), 0);
    if k1 == 0 {
        return 1;
    }
    if kind == VoteKind.Notarize && sv_cnotar[s] != k1 && sv_cnotar[s] == 0 {
        return 1;
    }
    if kind == VoteKind.Finalize && sv_cfin[s] == 0 {
        return 1;
    }
    return 0;
}

fn relay() -> u64 {
    let n = 0;
    let nb = relay_nb();
    let kind = 0;
    while kind < 3 fuel 3 {
        let a = 1;
        let ae = nb;
        if kind == VoteKind.Nullify {
            ae = VMAX + 1;
        }
        while a < ae fuel MAXB {
            let any = 0;
            let i = 0;
            while i < c_na fuel MN {
                if sent_has(i, kind, a) == 1 {
                    any = 1;
                }
                i = i + 1;
            }
            if any == 1 && holds(kind, a) == 1 {
                let t = 0;
                while t < c_na fuel MN {
                    if lacks(t, kind, a) == 1 {
                        cur_ck = CK_CERT;
                        if c_dbg == 1 {
                            put('C'); put_num(t); put(' '); put_num(kind); put(' '); put_num(a); put(10);
                        }
                        cert(t, kind, a);
                        cur_ck = CK_GST;
                        n = wadd(n, 1);
                    }
                    t = t + 1;
                }
            }
            a = a + 1;
        }
        kind = kind + 1;
    }
    return n;
}

// The rounds of timeouts the honest nodes need after GST until each
// finalized a block above every view finalized before; c_k + 1 when they
// do not within c_k (a violation, 87).
fn gst() -> u64 {
    let dv = dviews;
    dviews = VMAX;
    gst_on = 1;
    gst_dirty = 1;
    let f0 = hf_maxv;
    let j = 0;
    while j < MN fuel MN {
        lf_view[j] = 0;
        j = j + 1;
    }
    let r = 0;
    let res = wadd(c_k, 1);
    while r <= c_k && r < 16 && viol == 0 fuel 16 {
        let rl = 0;
        while rl < 64 && viol == 0 fuel 64 {
            quiesce();
            if relay() == 0 {
                break;
            }
            rl = rl + 1;
        }
        j = 0;
        while j < c_na fuel MN {
            cur_ck = CK_GST;
            poll_block(j, 0);
            poll_seed(j, sx_view[j]);
            j = j + 1;
        }
        quiesce();
        // node j finalized above f0 in this continuation iff its finalized
        // view is above f0 (no node had one above f0 before it, and no
        // crash happens in it)
        let all = 1;
        j = 0;
        while j < c_na && j < SX_NI fuel MN {
            if sx_finv[j] <= f0 {
                all = 0;
            }
            j = j + 1;
        }
        if c_dbg == 1 {
            put('R'); put_num(r);
            j = 0;
            while j < c_na fuel MN {
                put(' '); put('v'); put_num(sx_view[j]); put('/'); put_num(lf_view[j]); put('/'); put_num(sx_finv[j]);
                j = j + 1;
            }
            put(10);
        }
        if all == 1 {
            res = r;
            break;
        }
        j = 0;
        while j < c_na fuel MN {
            if sx_view[j] <= VMAX {
                cur_ck = CK_GST;
                fire(j);
            }
            j = j + 1;
        }
        r = r + 1;
    }
    gst_on = 0;
    dviews = dv;
    if viol == 0 && res > c_k {
        fail(87);
    }
    return res;
}

// --- search --------------------------------------------------------------------------

// The initial state: model, harness and voters (each starts with a poll at
// time 0, as the node's first tick: view 1's leader proposes).
fn init_state() -> u64 {
    proto_setup(VMAX, loff, 0);
    proto_reset();
    crash_max = 1000000;
    kmode = 1;
    let x = 0;
    while x < 17600 fuel 17600 {
        r_notar[x] = 0;
        r_fin[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < 128 fuel 128 {
        r_null[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < NETW fuel NETW {
        net[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < SENTW fuel SENTW {
        sent[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < HKN fuel HKN {
        ver_st[x] = 0;
        cer_st[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < VS fuel VS {
        hf_at[x] = 0;
        x = x + 1;
    }
    hf_maxv = 0;
    h_crash = 0;
    h_drop = 0;
    h_dup = 0;
    h_byz = 0;
    h_cert = 0;
    d_diff = 0;
    d_first_diff = 0;
    viol = 0;
    gst_on = 0;
    gst_dirty = 0;
    let gen = mem_sl(bufaddr(d_gen), 64, 0, 32);
    sx_copy(gen, dig_of(0), 32);
    let j = 0;
    while j < MN fuel MN {
        sxv_init(j, 4, j, 0, 0, loff, tmo, gen);
        j = j + 1;
    }
    j = 0;
    while j < c_na && j < SX_NI fuel MN {
        cur_ck = CK_START;
        begin(j);
        let v0 = sx_view[j];
        hnd[4] = wadd(hnd[4], 1);
        sx_on_timeout(0);
        after(j, v0);
        j = j + 1;
    }
    return 0;
}

// The trace of a violation: the BFS path to the root of the DFS, the DFS
// frames' choices, then the failing choice.
var tr: [u64; TRMAX];
@capacity(TRMAX, drop) var tr_n: u64;
var bf_off: [u64; BMAX];
var bf_par: [u64; BMAX];
var bf_ch: [u64; BMAX];
@capacity(BMAX, drop) var bf_n: u64;
var fr_off: [u64; FRMAX];
var fr_next: [u64; FRMAX];
var fr_ch: [u64; FRMAX];
var w_pid: [u64; WMAX];

fn tr_add(c: u64) -> u64 {
    if tr_n < TRMAX {
        tr[tr_n] = c;
        tr_n = tr_n + 1;
    }
    return 0;
}

// The choices from the root to BFS state bi (tmpw as scratch).
fn tr_bfs(bi: u64) -> u64 {
    let tn = 0;
    let x = bi;
    while x != 0 && x < BMAX && tn < TRMAX fuel TRMAX {
        tmpw[tn] = bf_ch[x];
        tn = tn + 1;
        x = bf_par[x];
    }
    while tn > 0 fuel TRMAX {
        tn = tn - 1;
        tr_add(tmpw[tn]);
    }
    return 0;
}

// Whether delivering vote (from, kind, arg) to node j would change nothing
// but write-only counters: j's slot for the vote's view holds that very
// vote, or the view is at or below j's finalized view and not its current
// one (sx_claim refuses it). sx_on_vote then only runs sx_step, which is
// idempotent between handlers (each handler runs it to a fixpoint; only a
// hook answer, which polls by itself, changes what it does).
fn redundant(j: u64, from: u64, kind: u64, arg: u64) -> u64 {
    if j >= SX_NI || from >= SX_NMAX || kind > 2 {
        return 0;
    }
    sx_select(j);
    let v = arg_view(kind, arg);
    if v == 0 || (v <= sx_finv[j] && v != sx_view[j]) {
        return 1;
    }
    let s = sxv_slot(v);
    if s >= SX_NS {
        return 0;
    }
    if kind == VoteKind.Nullify {
        if vt_null[s * SX_NMAX + from] == 1 {
            return 1;
        }
        return 0;
    }
    let k1 = sx_find_prop(s, arg_parent(kind, arg), dig_of(arg), 0);
    if k1 == 0 {
        return 0;
    }
    if kind == VoteKind.Notarize && vt_notar[s * SX_NMAX + from] == k1 {
        return 1;
    }
    if kind == VoteKind.Finalize && vt_fin[s * SX_NMAX + from] == k1 {
        return 1;
    }
    return 0;
}

// Drop in-flight messages whose delivery would change nothing: a
// retransmission of a vote the receiver holds, or one for a view it has
// finalized. Their delivery is a no-op (redundant), so the states that keep
// them only multiply the network's subsets. A crash puts every vote the
// node had received back in flight (crash), so a vote pruned here is not
// lost to a later restart.
fn prune() -> u64 {
    let w = 0;
    while w < NETW fuel NETW {
        let x = net[w];
        let k = 0;
        while x != 0 && k < 64 fuel 64 {
            if (x >> k) & 1 == 1 {
                let m = w * 64 + k;
                let to = m / (12 * MAXB);
                let from = (m / (3 * MAXB)) % MN;
                let kind = (m / MAXB) % 3;
                if redundant(to, from, kind, m % MAXB) == 1 {
                    net_del(m);
                }
            }
            k = k + 1;
        }
        w = w + 1;
    }
    return 0;
}

// The state after a transition: the snapshot's words (past the arena's
// top) when it is new,
// else 0.
fn visit() -> u64 {
    if viol != 0 {
        return 0;
    }
    prune();
    if wadd(ar_top, SSMAX + 1) > ARW {
        rt_fatal(70);
        return 0;
    }
    let n = ss_walk();
    let fp = ss_hash();
    last_fp = fp;
    if tab_insert(fp) == 0 {
        return 0;
    }
    st_states = wadd(st_states, 1);
    if ow_on == 1 && st_states < 8384512 {
        out_st(OUT_FP + st_states, fp);
    }
    return n;
}

// Liveness from the state kept at off (restored after): every state when
// c_live is 1, the states whose fingerprint is 0 mod c_live otherwise (the
// same subset whatever the order or the workers).
fn live_check(off: u64) -> u64 {
    if c_live == 0 || viol != 0 || last_fp % c_live != 0 {
        return 0;
    }
    let r = gst();
    st_live = wadd(st_live, 1);
    if r > st_kmax && r <= c_k {
        st_kmax = r;
    }
    ss_load(off);
    return r;
}

fn tr_dfs(bi: u64, sp: u64, c: u64) -> u64 {
    tr_n = 0;
    tr_bfs(bi);
    let q = 1;
    while q < sp && q < FRMAX fuel FRMAX {
        tr_add(fr_ch[q]);
        q = q + 1;
    }
    tr_add(c);
    return 1;
}

// Replay check (every state whose fingerprint is 0 mod 64): run the path
// to the state again from the initial state, with fresh voters, and
// compare fingerprints. The search restores snapshots, so a voter variable
// the snapshot missed would carry the last transition's value into the
// next one; replayed from the start it would not, and the fingerprints
// would differ (90).
var rp: [u64; TRMAX];
var st_replay: u64;

fn replay_check(bi: u64, sp: u64, off: u64, fp: u64) -> u64 {
    if fp % 64 != 0 {
        return 0;
    }
    tr_n = 0;
    tr_bfs(bi);
    let q = 1;
    while q < sp && q < FRMAX fuel FRMAX {
        tr_add(fr_ch[q]);
        q = q + 1;
    }
    let n = tr_n;
    q = 0;
    while q < n && q < TRMAX fuel TRMAX {
        rp[q] = tr[q];
        q = q + 1;
    }
    tr_n = 0;
    let t0 = st_trans;
    init_state();
    prune();
    q = 0;
    while q < n && q < TRMAX && viol == 0 fuel TRMAX {
        apply(rp[q]);
        prune();
        q = q + 1;
    }
    st_trans = t0;
    if wadd(ar_top, SSMAX + 1) > ARW {
        rt_fatal(70);
        return 0;
    }
    ss_mode = 0;
    ss_walk();
    if viol == 0 && ss_hash() != fp {
        fail(90);
    }
    st_replay = wadd(st_replay, 1);
    if viol != 0 {
        return 1;
    }
    ss_load(off);
    return 0;
}

// DFS from BFS state bi (its snapshot at root). Stops at a violation, or
// when another worker found one (the stop flag).
fn dfs(bi: u64, root: u64) -> u64 {
    let sp = 1;
    fr_off[0] = root;
    fr_next[0] = 0;
    fr_ch[0] = 0;
    let base_top = ar_top;
    let live = 0;
    let it = 0;
    while sp > 0 && viol == 0 && it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        if ow_on == 1 && it % 1024 == 0 {
            mc_orphan();
            if sh_ld(0) != 0 {
                return 0;
            }
        }
        let top = sp - 1;
        if top >= FRMAX {
            rt_fatal(70);
            return 0;
        }
        if live != 1 {
            ss_load(fr_off[top]);
        }
        live = 0;
        let nc = enumerate();
        let k = fr_next[top];
        if k >= nc || k >= CHMAX {
            sp = top;
            if sp > 0 {
                ar_top = fr_off[top];
            } else {
                ar_top = base_top;
            }
            continue;
        }
        let c = ch[k];
        fr_next[top] = k + 1;
        apply(c);
        if viol != 0 {
            return tr_dfs(bi, sp, c);
        }
        let n = visit();
        if n == 0 {
            if viol != 0 {
                return tr_dfs(bi, sp, c);
            }
            continue;
        }
        if sp >= FRMAX {
            st_trunc = 1;
            continue;
        }
        let off = ss_keep(n);
        if c_dbg != 0 && st_states % c_dbg == 0 {
            put('#'); put_num(st_states); put(' '); put_num(sp); put(' '); put_num(n); put(' '); put_num(st_trans); put(' '); put_choice(c); put(10); flush();
        }
        fr_off[sp] = off;
        fr_next[sp] = 0;
        fr_ch[sp] = c;
        sp = sp + 1;
        if sp > st_depth {
            st_depth = sp;
        }
        live = 1;
        let fp = last_fp;
        live_check(off);
        if viol != 0 {
            tr_dfs(bi, sp, CK_GST << 40);
            return 1;
        }
        if replay_check(bi, sp, off, fp) == 1 {
            tr_dfs(bi, sp, CK_START << 40);
            return 1;
        }
    }
    return 0;
}

fn put_viol() -> u64 {
    put(' ');
    viol_text(viol);
    put(' ');
    put('a');
    put('t');
    put(' ');
    put('n');
    put_num(viol_j);
    put(10);
    let i = 0;
    while i < tr_n && i < TRMAX fuel TRMAX {
        put(' ');
        put(' ');
        put_num(i + 1);
        put('.');
        put(' ');
        put_choice(tr[i]);
        put(10);
        i = i + 1;
    }
    return 0;
}

// A worker: DFS from frontier states lo + w, lo + w + nw, ...; results to
// its slice of the shared output.
fn worker(w: u64, nw: u64, lo: u64) -> u64 {
    // only what this worker adds (the parent keeps its own counts)
    let q = 0;
    while q < 16 fuel 16 {
        cov_ex[q] = 0;
        cov_ref[q] = 0;
        if q < 8 {
            hnd[q] = 0;
        }
        q = q + 1;
    }
    st_unrest = 0;
    st_replay = 0;
    st_states = 0;
    st_trans = 0;
    st_depth = 0;
    st_kmax = 0;
    st_live = 0;
    // the next frontier state comes from a shared counter (word 3001 of
    // worker 0's slice): a racing read can hand one state to two workers
    // (expanded twice), never skip one (each write is a read + 1)
    let it = 0;
    while viol == 0 && it < BMAX fuel BMAX {
        it = it + 1;
        if sh_ld(0) != 0 {
            break;
        }
        let i = sh_ld(3001);
        if i >= bf_n || i >= BMAX {
            break;
        }
        sh_st(3001, i + 1);
        dfs(i, bf_off[i]);
    }
    out_st(1, st_states);
    out_st(2, st_trans);
    out_st(3, viol);
    out_st(4, viol_j);
    out_st(5, tr_n);
    out_st(6, st_depth);
    out_st(7, st_kmax);
    out_st(8, st_live);
    out_st(9, st_trunc);
    out_st(10, st_unrest);
    out_st(11, st_replay);
    q = 0;
    while q < 16 fuel 16 {
        out_st(16 + q, cov_ex[q]);
        out_st(32 + q, cov_ref[q]);
        q = q + 1;
    }
    q = 0;
    while q < 8 fuel 8 {
        out_st(48 + q, hnd[q]);
        q = q + 1;
    }
    q = 0;
    while q < tr_n && q < TRMAX fuel TRMAX {
        out_st(64 + q, tr[q]);
        q = q + 1;
    }
    if viol != 0 {
        sh_st(0, 1);
    }
    return 0;
}

// One search (sx_mutant set): breadth first to the frontier, then the
// workers' DFS. Returns 1 on a violation (printed with its trace).
fn search() -> u64 {
    // a fresh table per search (its pages are zero)
    tabp = nd_mmap(TABB);
    tab = tabp;
    tab_shared = 0;
    tab_used = 0;
    st_states = 0;
    st_trans = 0;
    st_depth = 0;
    st_kmax = 0;
    st_live = 0;
    st_trunc = 0;
    st_unrest = 0;
    st_replay = 0;
    ar_top = 0;
    ow = 0;
    ow_on = 0;
    init_state();
    tr_n = 0;
    if viol != 0 {
        tr_add(CK_START << 40);
        put_viol();
        return 1;
    }
    let n = visit();
    bf_n = 1;
    bf_off[0] = ss_keep(n);
    bf_par[0] = 0;
    bf_ch[0] = 0;
    live_check(bf_off[0]);
    if viol != 0 {
        tr_add(CK_GST << 40);
        put_viol();
        return 1;
    }
    // breadth first until the frontier [lo, bf_n) holds SX_FRONT states
    let lo = 0;
    let lv = 0;
    while lo < bf_n && bf_n - lo < SX_FRONT && lv < 1024 fuel 1024 {
        lv = lv + 1;
        let hi = bf_n;
        let s = lo;
        while s < hi && s < BMAX fuel BMAX {
            ss_load(bf_off[s]);
            let nc = enumerate();
            let k = 0;
            while k < nc && k < CHMAX fuel CHMAX {
                if k > 0 {
                    ss_load(bf_off[s]);
                    enumerate();
                }
                let c = ch[k];
                apply(c);
                let m = visit();
                if viol != 0 {
                    tr_n = 0;
                    tr_bfs(s);
                    tr_add(c);
                    put_viol();
                    return 1;
                }
                if m != 0 {
                    if bf_n >= BMAX {
                        rt_fatal(70);
                        return 0;
                    }
                    let off = ss_keep(m);
                    bf_off[bf_n] = off;
                    bf_par[bf_n] = s;
                    bf_ch[bf_n] = c;
                    bf_n = bf_n + 1;
                    live_check(off);
                    if viol != 0 {
                        tr_n = 0;
                        tr_bfs(wsub(bf_n, 1));
                        tr_add(CK_GST << 40);
                        put_viol();
                        return 1;
                    }
                }
                k = k + 1;
            }
            s = s + 1;
        }
        lo = hi;
    }
    if lv > st_depth {
        st_depth = lv;
    }
    // the workers
    let nw = c_workers;
    if nw == 0 {
        nw = 1;
    }
    if nw > WMAX {
        nw = WMAX;
    }
    if nw * OUTW > SHW {
        rt_fatal(70);
        return 0;
    }
    // the workers share one visited table (a copy of the BFS's): a state
    // one worker inserted is expanded by it, and skipped by the others
    // (racing inserts of one slot can lose one: that state is then expanded
    // twice, never not at all)
    let pused = tab_used;
    tabs = nd_mmap_shared(TABB);
    let ti = 0;
    while ti < tab_n && ti < TABN fuel TABN {
        let e = w_ld(tabg(), TABN, ti);
        if e != 0 {
            tab = tabs;
            w_st(tabg(), TABN, ti, e);
            tab = tabp;
        }
        ti = ti + 1;
    }
    sh_st(0, 0);
    sh_st(3000, pused);
    sh_st(3001, lo);
    flush();
    let w = 0;
    while w < nw && w < WMAX fuel WMAX {
        let pid = mc_fork();
        if pid == 0 {
            ow = w * OUTW;
            ow_on = 1;
            tab = tabs;
            tab_shared = 1;
            worker(w, nw, lo);
            exit(0);
            return 0;
        }
        if slt(pid, 0) == 1 {
            rt_fatal(70);
        }
        w_pid[w] = pid;
        w = w + 1;
    }
    w = 0;
    while w < nw && w < WMAX fuel WMAX {
        sys_wait(w_pid[w]);
        w = w + 1;
    }
    // merge (in worker order) into the parent's own table: the union
    tab = tabp;
    tab_used = pused;
    let bad = 0;
    w = 0;
    while w < nw && w < WMAX fuel WMAX {
        ow = w * OUTW;
        let ns = out_ld(1);
        st_trans = wadd(st_trans, out_ld(2));
        if out_ld(6) > st_depth {
            st_depth = out_ld(6);
        }
        if out_ld(7) > st_kmax {
            st_kmax = out_ld(7);
        }
        st_live = wadd(st_live, out_ld(8));
        st_trunc = st_trunc | out_ld(9);
        st_unrest = wadd(st_unrest, out_ld(10));
        st_replay = wadd(st_replay, out_ld(11));
        let q = 0;
        while q < 16 fuel 16 {
            cov_ex[q] = wadd(cov_ex[q], out_ld(16 + q));
            cov_ref[q] = wadd(cov_ref[q], out_ld(32 + q));
            q = q + 1;
        }
        q = 0;
        while q < 8 fuel 8 {
            hnd[q] = wadd(hnd[q], out_ld(48 + q));
            q = q + 1;
        }
        let i = 1;
        while i <= ns && i < 8384512 fuel 8388608 {
            if tab_insert(out_ld(OUT_FP + i)) == 1 {
                st_states = wadd(st_states, 1);
            }
            i = i + 1;
        }
        if out_ld(3) != 0 && bad == 0 {
            bad = 1;
            viol = out_ld(3);
            viol_j = out_ld(4);
            tr_n = 0;
            let tn2 = out_ld(5);
            q = 0;
            while q < tn2 && q < TRMAX fuel TRMAX {
                tr_add(out_ld(64 + q));
                q = q + 1;
            }
        }
        w = w + 1;
    }
    ow = 0;
    if bad == 1 {
        put_viol();
        return 1;
    }
    return 0;
}

// --- lint: every voter global classified, every @run handler driven -------------

// consensus/simplex.tl's globals by what the fingerprint does with them.
// Serialized (ss_walk): sx_view sx_deadline sx_now sx_finv sx_reported
// sx_proposed sx_fin_total sv_* sp_parent sp_ver (the first sv_np of a
// slot) vt_* sx_dig (the slots' proposals) sx_findig
// sx_jbuf (the first sx_jlen bytes) sx_jlen sx_anc_v sx_null_to sx_anc_dig
// sx_anc_jn sx_anc_ja sa_* (behind sa_ok). Configuration, set by sxv_init
// and never changed: sx_mutant sxv_n sx_me sx_passive sx_epoch sx_loff
// sx_tmo sx_elect sx_ready sxv_gen sx_pks sx_npks sx_zdig sx_mem (the
// genesis digests), and sx_cert
// (read only up to sv_certlen, which the checker keeps 0: asserted).
// Selection (sx_select before every call): sx_inst sx_ib. Scratch written
// before it is read, and the last handler's outputs (reset by sx_begin):
// sx_tmp sx_stack sx_quiet sx_ob_* sx_fin_n sx_fin_view sx_fin_dig
// sx_hook_*. Write-only counters: sx_faults.
var sxk: [u8; 1024] = " sx_view sx_deadline sx_now sx_finv sx_reported sx_proposed sx_fin_total sv_view sv_np sv_cnotar sv_cnull sv_cfin sv_mynotar sv_mynull sv_myfin sv_certify sv_rep sv_leader sv_certlen sp_parent sp_ver vt_notar vt_null vt_fin sx_dig sx_findig sx_mem sx_jbuf sx_jlen sx_anc_v sx_null_to sx_anc_dig sx_anc_jn sx_anc_ja sa_ok sa_v sa_to sa_jto sa_dig sx_mutant sxv_n sx_me sx_passive sx_epoch sx_loff sx_tmo sx_elect sx_ready sxv_gen sx_pks sx_npks sx_zdig sx_cert sx_inst sx_ib sx_tmp sx_stack sx_quiet sx_ob_n sx_ob_kind sx_ob_view sx_ob_parent sx_ob_re sx_ob_dig sx_fin_n sx_fin_view sx_fin_dig sx_hook_epoch sx_hook_view sx_hook_parent_view sx_hook_leader sx_faults ";
// The @run handlers the checker drives, in hnd's order.
var sxh: [u8; 128] = " sx_on_vote sx_on_cert sx_on_seed sx_on_block sx_on_timeout ";
var lpath: [u8; 64] = "src-tl/consensus/simplex.tl";
const LCAP = 4194304;
var lbuf: [u8; LCAP];

fn lb(i: u64) -> u64 {
    if i >= LCAP {
        return 0;
    }
    return lbuf[i];
}

fn name_ch(c: u64) -> u64 {
    if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
        return 1;
    }
    return 0;
}

// Index (word number) of the name lbuf[s..e) in sxk (t 0) or sxh (t 1),
// else DNONE.
fn in_list(t: u64, s: u64, e: u64) -> u64 {
    let n = 1024;
    if t == 1 {
        n = 128;
    }
    let k = 0;
    let i = 0;
    while i < 1023 && i + 1 < n fuel 1024 {
        let c = sxk[i];
        if t == 1 && i < 128 {
            c = sxh[i];
        }
        if c == ' ' {
            if i > 0 {
                k = wadd(k, 1);
            }
            let j = 0;
            let ok = 1;
            while wadd(s, j) < e && ok == 1 && j < 64 fuel 64 {
                let q = i + 1 + j;
                let d = 0;
                if q < 1024 {
                    d = sxk[q];
                }
                if t == 1 {
                    d = 0;
                    if q < 128 {
                        d = sxh[q];
                    }
                }
                if d != lb(wadd(s, j)) {
                    ok = 0;
                }
                j = j + 1;
            }
            let q = i + 1 + j;
            let d = 0;
            if t == 0 && q < 1024 {
                d = sxk[q];
            }
            if t == 1 && q < 128 {
                d = sxh[q];
            }
            if ok == 1 && d == ' ' && e > s {
                return k;
            }
        }
        i = i + 1;
    }
    return DNONE;
}

// lbuf[p..] starts with the 8 or fewer bytes packed little-endian in w.
fn at_word(p: u64, w: u64, n: u64) -> u64 {
    let k = 0;
    while k < n && k < 8 fuel 8 {
        if lb(wadd(p, k)) != ((w >> (8 * k)) & 255) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

fn put_name(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < 64 && wadd(s, i) < e fuel 64 {
        put(lb(wadd(s, i)));
        i = i + 1;
    }
    return 0;
}

// 0 when clean; prints each problem.
fn lint() -> u64 {
    let len = sys_read_file(bufaddr(lpath), bufaddr(lbuf), LCAP);
    if len == U64_ALL || len >= LCAP {
        ps(36);
        put('?');
        put(10);
        return 1;
    }
    let bad = 0;
    let nvars = 0;
    let seen = 0;
    let i = 0;
    let lines = 0;
    while i < len && lines < 1048576 fuel 1048576 {
        lines = lines + 1;
        let le = i;
        let lt = 0;
        while le < len && lb(le) != 10 && lt < 65536 fuel 65536 {
            le = le + 1;
            lt = lt + 1;
        }
        // a global: "var NAME" at the line's start, or after attributes
        let ns = DNONE;
        if at_word(i, 0x20726176, 4) == 1 {
            ns = wadd(i, 4);
        } else if lb(i) == '@' {
            let q = i;
            let qt = 0;
            while wadd(q, 5) <= le && ns == DNONE && qt < 4096 fuel 4096 {
                if at_word(q, 0x2072617620, 5) == 1 {
                    ns = wadd(q, 5);
                }
                q = wadd(q, 1);
                qt = qt + 1;
            }
        }
        if ns != DNONE {
            let ne = ns;
            let nt = 0;
            while ne < le && name_ch(lb(ne)) == 1 && nt < 128 fuel 128 {
                ne = wadd(ne, 1);
                nt = nt + 1;
            }
            nvars = wadd(nvars, 1);
            if in_list(0, ns, ne) == DNONE {
                ps(36);
                put_name(ns, ne);
                ps(37);
                put(10);
                bad = 1;
            }
        }
        // an @run handler
        if lb(i) == '@' {
            let q = i;
            let hs = DNONE;
            let qt = 0;
            while wadd(q, 8) <= le && hs == DNONE && qt < 4096 fuel 4096 {
                if at_word(q, 0x206e66206e757240, 8) == 1 {
                    hs = wadd(q, 8);
                }
                q = wadd(q, 1);
                qt = qt + 1;
            }
            if hs != DNONE {
                let he = hs;
                let ht = 0;
                while he < le && name_ch(lb(he)) == 1 && ht < 128 fuel 128 {
                    he = wadd(he, 1);
                    ht = ht + 1;
                }
                let k = in_list(1, hs, he);
                if k == DNONE || k >= 8 {
                    ps(38);
                    put_name(hs, he);
                    ps(39);
                    put(10);
                    bad = 1;
                } else {
                    seen = seen | (1 << k);
                    if hnd[k] == 0 {
                        ps(38);
                        put_name(hs, he);
                        ps(40);
                        put(10);
                        bad = 1;
                    }
                }
            }
        }
        i = wadd(le, 1);
    }
    if bad == 0 {
        ps(85);
        put_num(nvars);
        ps(86);
        put(10);
    }
    return bad;
}

// --- main ----------------------------------------------------------------------------

fn arg(i: u64, dflt: u64) -> u64 {
    if argc() <= i {
        return dflt;
    }
    let n = sys_argv_raw(i);
    if n > 18 {
        rt_fatal(70);
        return 0;
    }
    let v = 0;
    let k = 0;
    while k < n fuel 18 {
        let c = sys_arg[k];
        if c < '0' || c > '9' || v > 100000000000000 {
            rt_fatal(70);
            return 0;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

var run_ms: u64;

// One configuration: byzantine node 3 (byz 1) or four honest voters, voter
// mutant m. 1 on a violation.
fn run(byz: u64, m: u64) -> u64 {
    c_byz = byz;
    c_na = 4;
    if byz == 1 {
        c_na = 3;
    }
    sx_mutant = m;
    proto_setup(VMAX, 1, 0);
    c_nbs = v_end[c_v];
    dviews = c_v;
    let t = mc_ms();
    let r = search();
    run_ms = wsub(mc_ms(), t);
    return r;
}

fn put_run(k: u64, r: u64) -> u64 {
    ps(k);
    ps(80);
    put_num(c_byz);
    ps(81);
    put_num(c_hooks);
    put(' '); put('c'); put('='); put_num(c_c);
    ps(82);
    put_num(c_e);
    ps(83);
    put_num(c_d);
    ps(84);
    put_num(c_q);
    ps(57);
    put_num(st_states);
    ps(58);
    put_num(st_trans);
    ps(59);
    put_num(st_depth);
    ps(60);
    put_num(st_kmax);
    ps(61);
    put_num(st_live);
    ps(62);
    put_num(c_workers);
    put(' '); put('r'); put('e'); put('p'); put('l'); put('a'); put('y'); put('e'); put('d'); put('='); put_num(st_replay);
    ps(63);
    put_num(run_ms);
    if st_unrest != 0 {
        ps(78);
        put_num(st_unrest);
    }
    if st_trunc != 0 {
        ps(64);
    }
    if r == 1 {
        ps(65);
    } else {
        ps(66);
    }
    put(10);
    flush();
    return 0;
}

// The suites (mode 0: the default, about 15 CPU minutes, 75 s on 12
// workers; mode 4: heavy, visited table log2 26): per row byzantine (1) or four
// honest voters (0), V, C, E, hooks, D, U, Q, liveness (1 every state, N
// every Nth by fingerprint). Each row is its own exhaustive search within
// its bounds (budgets are upper bounds, so a row covers the smaller ones).
//   default: V 1 base; one drop; one crash; hooks pending; two byzantine
//            votes (equivocation drops); V 2 with a certificate (jumps
//            past views): every coverage row exercised and refined
//   heavy:   V 2 with a certificate and V 1 with two byzantine votes, GST
//            from every state; hooks pending with a certificate; one
//            crash, one drop, and V 2 with one drop, GST from every state
const SU_W = 9;
const SU0_N = 6;
const SU4_N = 6;

// Row row of a suite, 4 bits per field (field 0 lowest).
fn su_row(heavy: u64, row: u64) -> u64 {
    if heavy == 0 && row == 0 {
        return 0x100000011;
    }
    if heavy == 0 && row == 1 {
        return 0x800100011;
    }
    if heavy == 0 && row == 2 {
        return 0x800000111;
    }
    if heavy == 0 && row == 3 {
        return 0x800010011;
    }
    if heavy == 0 && row == 4 {
        return 0x800002011;
    }
    if heavy == 0 && row == 5 {
        return 0x810000021;
    }
    if heavy == 1 && row == 0 {
        return 0x110000021;
    }
    if heavy == 1 && row == 1 {
        return 0x100002011;
    }
    if heavy == 1 && row == 2 {
        return 0xf10010011;
    }
    if heavy == 1 && row == 3 {
        return 0x100000111;
    }
    if heavy == 1 && row == 4 {
        return 0x100100011;
    }
    if heavy == 1 && row == 5 {
        return 0x100100021;
    }
    rt_fatal(70);
    return 0;
}

fn su_get(heavy: u64, row: u64, col: u64) -> u64 {
    if col >= SU_W {
        rt_fatal(70);
        return 0;
    }
    return (su_row(heavy, row) >> (4 * col)) & 15;
}

var sum_states: u64;
var sum_kmax: u64;
var max_v: u64;
var max_c: u64;
var any_bad: u64;

// Run the m = 0 search of the current c_* and fold it into the sums.
fn run_m0(byz: u64) -> u64 {
    let r = run(byz, 0);
    put_run(wadd(55, byz ^ 1), r);
    if r == 1 || st_trunc != 0 || st_unrest != 0 {
        any_bad = 1;
    }
    sum_states = wadd(sum_states, st_states);
    if st_kmax > sum_kmax {
        sum_kmax = st_kmax;
    }
    if c_v > max_v {
        max_v = c_v;
    }
    if c_c > max_c {
        max_c = c_c;
    }
    return r;
}

fn main() -> u64 {
    let v = arg(1, 2);
    if v < 1 || v > 4 {
        // views <= 4: the GST continuation needs views up to 6 (VMAX)
        rt_fatal(2);
        return 2;
    }
    c_v = v;
    c_c = arg(2, 1);
    c_e = arg(3, 2);
    c_hooks = arg(4, 1);
    c_d = arg(5, 1);
    c_u = arg(6, 0);
    c_q = arg(7, 1);
    let mode = arg(8, 0);
    c_k = arg(9, 3);
    c_workers = arg(10, 0);
    let tl = arg(11, 24);
    if tl < 10 || tl > 27 || c_k > 6 {
        rt_fatal(2);
        return 2;
    }
    c_tlog = tl;
    tab_n = TABN >> (27 - tl);
    let only = arg(12, 99);
    c_live = arg(13, 1);
    c_dbg = arg(14, 0);
    if c_workers == 0 {
        c_workers = mc_ncpu();
    }
    tmo = 100;
    ar = nd_mmap(ARB);
    shr = nd_mmap_shared(SHB);
    let t0 = mc_ms();
    let bad = 0;
    if mode == 0 || mode == 4 {
        let heavy = 0;
        let nrow = SU0_N;
        if mode == 4 {
            heavy = 1;
            nrow = SU4_N;
        }
        let row = 0;
        while row < nrow && row < 8 fuel 8 {
            let x = su_get(heavy, row, 1);
            if x < 1 || x > 4 {
                rt_fatal(2);
                return 2;
            }
            c_v = x;
            c_c = su_get(heavy, row, 2);
            c_e = su_get(heavy, row, 3);
            c_hooks = su_get(heavy, row, 4);
            c_d = su_get(heavy, row, 5);
            c_u = su_get(heavy, row, 6);
            c_q = su_get(heavy, row, 7);
            c_live = su_get(heavy, row, 8);
            run_m0(su_get(heavy, row, 0));
            row = row + 1;
        }
    }
    if mode == 1 || mode == 2 {
        run_m0(wsub(2, mode));
    }
    bad = any_bad;
    let states = sum_states;
    let kmax = sum_kmax;
    let refined = 0;
    if mode != 3 {
        ps(70);
        put(10);
        let q = 0;
        while q < NCOV fuel NCOV {
            put(' ');
            put(' ');
            ps(41 + q);
            put(' ');
            put_num(cov_ex[q]);
            put(' ');
            put_num(cov_ref[q]);
            put(10);
            if cov_ref[q] != 0 {
                refined = wadd(refined, 1);
            }
            q = q + 1;
        }
        ps(79);
        q = 0;
        while q < 5 fuel 5 {
            put(' ');
            put_num(hnd[q]);
            q = q + 1;
        }
        put(10);
        if lint() != 0 {
            bad = 1;
        }
        flush();
    }
    if mode == 0 || mode == 3 || mode == 4 {
        // the mutants: byzantine, V 2, a crash, two byzantine votes, hooks
        // pending, a certificate (each search stops at its first violation)
        c_v = 2;
        c_c = 1;
        c_e = 2;
        c_hooks = 1;
        c_d = 0;
        c_u = 0;
        c_q = 1;
        c_live = 1;
        let m = 1;
        while m <= SXM_N fuel 16 {
            if only == 99 || only == m {
                let r = run(1, m);
                ps(67);
                put_num(m);
                if r == 1 {
                    ps(68);
                    put(' ');
                    viol_text(viol);
                } else {
                    ps(69);
                    bad = 1;
                }
                ps(63);
                put_num(run_ms);
                put(10);
                flush();
            }
            m = m + 1;
        }
    }
    if mode != 3 {
        let ms = wsub(mc_ms(), t0);
        ps(71);
        put_num(refined);
        ps(72);
        put_num(NCOV);
        ps(73);
        put_num(states);
        ps(74);
        put_num(max_v);
        ps(75);
        put_num(max_c);
        ps(76);
        put_num(kmax);
        put(',');
        put(' ');
        put_num(ms / 1000);
        put('.');
        put_num((ms % 1000) / 100);
        ps(77);
        put(10);
    }
    flush();
    return bad;
}
@kinds("a test or tool driver: compares its CK_ kinds as numbers");
