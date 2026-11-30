// refck_r3hot.tl: an unbounded proof that r3's hot-leaf protocol (store/r3.tl
// r3_heat, r3_written, r3_hot, r3_hot_mark_all, r3_walk_mark; R3_H_HL)
// covers every write, for every close number and every history, prefix rh_.
//
// The protocol. A leaf written twice in a block is "hot": r3_written lists
// its key in the block's hot list (r3_hlk, r3_hlrb, r3_nhl; full flag
// r3_hlfull) and sets its header's bit 40 (R3_H_HL), its later writes in the
// block mark no path, a hash-ahead pass that meets it leaves it (r3_hot),
// and the close walks every listed key and marks its path (r3_hot_mark_all,
// which clears R3_H_HL). The leaf header holds the block of its last write
// as 8 bits (r3_cur & 255, bits 24..31) and its writes in that block (bits
// 32..39), so a leaf last written 256 closes ago looks written this close:
// the 8-bit wrap is why a bounded check over a few closes cannot show the
// protocol right (1812e072 was that wrap).
//
// Abstraction. One key k of one trie (root block rb) at any moment, in any
// worker (each worker runs these functions on its own copies of the
// globals), is the protocol state
//   s = (present, ep, cnt, hl, L, F, cur, N)
// where present says whether a leaf of k is in the worker's trie, ep, cnt
// and hl are that leaf's header bits 24..31, 32..39 and 40 as stored,
// L = (rb, k) is in r3_hlk/r3_hlrb[0 .. r3_nhl), F = r3_hlfull, cur =
// r3_cur & 255 and N = r3_nohot. rh_abs reads s from the engine: the leaf
// through r3's own walk (r3_walk_get), the header word, the list.
//
// Events (the engine's steps on s):
//   W   a write of k's leaf (r3_written after the walk put it), also with
//       the list at capacity (r3_nhl = R3_HLCAP);
//   I   an insert of k into an empty child (a new leaf, then W), and a
//       reveal of k from the provider (the same path);
//   S   an insert that splits a leaf of another key (a new leaf, marked, no W);
//   R   a write that moves the value to a node of the other size (r3_setval:
//       a new leaf, then W);
//   D   a delete (the leaf freed);
//   Q   a hash-ahead pass meeting the leaf (r3_hot, under the pass's own
//       r3_nohot == 0 && r3_hlfull == 0);
//   K   the close's walk of the list (r3_hot_mark_all);
//   C   any change of r3_cur (a close's + 1, a wrap, a restart's 1);
//   F   other keys filling the list (r3_hlfull = 1).
// The reference (rh_ref_close: what the root needs; docs/engine/r3.md):
//   P1  a W that marks no path happens while (rb, k) is listed (after it);
//   P2  a Q that would leave the leaf (r3_hot true, N == 0, F == 0) happens
//       while (rb, k) is listed;
//   P3  K marks the path of every listed key that is present, and empties
//       the list (L = 0, F = 0 after).
// So every write's path is marked in the block it happens in: at the write,
// or by the close's walk.
//
// proof: unbounded (in the number of closes and every r3_cur history; per key)
// THEOREM (unbounded). For every number of closes, every r3_cur history
// (any start, any steps, the 8-bit wrap, restarts) and every interleaving of
// the events above, in any order (the walk may even come before writes of
// the same block), every reachable state satisfies the invariant
//   INV: present && hl == 1  =>  L == 1
// and every W, Q and K satisfies P1, P2 and P3.
// PROOF (mode 0): 1-step induction over EVERY concrete state, not only the
// reachable ones. INV holds initially (no leaf, empty list) and for a new
// leaf (the header r3_new_leaf makes has hl = 0, read from the real code).
// For every (ep, cnt, hl, F, N, list room or full) and every cur in 0..255
// (r3_cur's high bits varied too), the real r3_written runs on a real leaf
// whose header is set to those bits, and for each L allowed by INV the
// checker checks P1 and INV after; the real r3_hot for P2; the real
// r3_hot_mark_all over a real trie holding the leaf for every (ep, cnt, hl,
// L, F) and present or not, for P3, INV after and the closed form below; D,
// C and F keep INV (it names neither cur nor F; D removes the leaf). Each
// event's effect on s is observed, not modelled: the header word read back,
// the list counters, r3_ops (r3_mark's count) for "marked". Since INV is
// preserved by every event from every state where it holds, and implies
// P1-P3 there, it holds after any number of events: induction on the length.
//
// Assumptions (premises checked where marked):
//   A1 [checked, mode 3 over store/r3.tl] r3_heat and r3_hot read r3_cur
//      only as r3_cur & 255, r3_written, r3_walk_mark and r3_hot_mark_all
//      not at all, so the enumeration of cur in 0..255 covers every r3_cur.
//   A2 [checked, mode 3] only r3_written and r3_hot_mark_all write the list
//      (r3_nhl, r3_hlfull, r3_hlk, r3_hlrb); R3_H_HL appears only in r3_heat,
//      r3_written, r3_walk_mark and r3_hot; the one call of r3_hot is under
//      r3_nohot == 0 && r3_hlfull == 0; the close calls r3_hot_mark_all once,
//      in r3_phase1, before it hashes (r3_collect_rb).
//   A3 [tested, modes 1 and 2 on real blocks] the frame: no other code
//      changes a leaf header's bits 24..40 (the hashing, moves under a
//      split or a collapse keep them; a reused node starts from r3_new's
//      header), and a key's writes reach its leaf as the events above.
//      Modes 1 and 2 drive the real engine (inline) through blocks and
//      closes and check after every close that rh_abs of every universe key
//      is a state the events predict, each prediction made by the same real
//      functions (r3_written on the harness leaf).
//   A4 r3_written reads r3_nhl only as n >= R3_HLCAP (and as the list's
//      index), so "room" (r3_nhl = 0) and "full" (r3_nhl = R3_HLCAP) stand
//      for every r3_nhl; read off the code, not checked.
//   A5 coverage => root: a path marked before the close's hashing is hashed
//      right. That is r3's hashing, checked bounded by refck_r3 (not here).
//      Ordering: the walk runs at the close before it hashes the slot
//      tries (A2's check); account leaves are written once per close after
//      the walk (r3_pend), so their count never reaches 2 and they are never
//      listed (the witness search runs the slot keys' order).
//
// REF and ABS (for @refines): rh_abs (above); rh_ref_write (a write's
// protocol step, the real r3_written's as the reference W), rh_ref_pass
// (P2), rh_ref_close (the close: K's closed form, the list emptied). The
// engine steps they discharge, unbounded in closes: r3_close's hot-leaf
// part (r3_hot_mark_all), r3_slot's write once applied (r3_written), the
// hash-ahead pass (r3_hot). Root equality per close stays refck_r3's
// (bounded) check.
//
// Witness. When the induction fails (a counterexample to induction, CTI),
// the checker searches the reachable states (breadth first over the state
// with cur relative to ep, events in the engine's order: a block's writes
// and passes, then the walk and cur + 1 at its close) for the shortest
// history to a violation and replays it concretely through the real
// functions from r3_cur = 1; a replayed violation prints
//
//   refck_r3hot: REJECT what=P1|P2|P3|inv close=N trace=EVENTS
//
// (N: the block, r3_cur, the violation happens in) and exits 1; a CTI no
// history reaches prints "refck_r3hot: REJECT what=cti ..." (the invariant
// is not inductive) and exits 1.
//
//   refck_r3hot 0 [CANARY [INV [JOBS]]]
//     the proof (CANARY: r3_config's, 22 the rule before R3_H_HL, 8 the
//     close skips its walk; INV 0: no invariant, a canary of the checker:
//     the 1-step check must then fail). JOBS (1..4) child processes, one
//     per (N, F) quarter of the W enumeration.
//   refck_r3hot 1 SEED BLOCKS OPS NOHOT [CANARY [MC]]
//     A3's simulation on real blocks (tested, not a bound), inline r3: an
//     owner's storage trie of 6 slot keys (sharing up to 63 nibbles), each
//     block up to OPS random writes (three values, the same value, zero;
//     one in 40 removes the owner and makes it again: every leaf freed),
//     one key written two or more times on most blocks, a hash-ahead pass
//     every 2 writes (r3_start's flush_ops); MC 1 a wrong
//     prediction (K keeps R3_H_HL), which the check must reject.
//   refck_r3hot 2 GAPS NOHOT [CANARY [MC]]
//     A3's simulation, the wrap family: for every gap g in 1..GAPS a key
//     written twice in one block and once g blocks later (every other key
//     still), so the 8-bit close number comes round at g = 256, 512.
//   refck_r3hot 3 [CANARY] < src-tl/store/r3.tl
//     the static premises A1, A2 over r3's source (CANARY 1: the source
//     copy's r3_heat reads r3_cur & 511; 2: r3_phase1 writes r3_nhl).

const RH_NONE = 18446744073709551615;
const RH_CAP = 262144;          // R3_HLCAP
const RH_M = 2199006478336;     // header bits 24..40: 131071 << 24

var rh_arg: [u8; 64];
var rh_leaf: u64;               // the harness leaf (key 0, root block 1)
var rh_h0: u64;                 // its header as made (bits 24..40 cleared)
var rh_fep: u64;                // a new leaf's header bits (r3_new_leaf)
var rh_fcnt: u64;
var rh_fhl: u64;
var rh_key: [u64; 8];           // key 0 (in the trie), key 1 (absent)
var rh_inv: u64;                // 1: INV assumed (0: the no-invariant canary)

// one event's observation (rh_w, rh_k)
var rh_marked: u64;
var rh_listed: u64;
var rh_full: u64;
var rh_ep: u64;
var rh_cnt: u64;
var rh_hl: u64;

// the first violation (state and event)
var rh_bad: u64;
var rh_bwhat: u64;
var rh_bs: [u64; 10];

var rh_words: [u8; 1024] = "refck_r3hot: REJECT what=| close=| trace=| ep=| cnt=| hl=| L=| F=| N=| cap=| cur=| present=|P1|P2|P3|inv|cti|frame|form|list|static|refck_r3hot: ok mode=| W=| Q=| K=| ms=| states=| closes=| writes=| checks=| reads=| checks=| canary=| check=| line=| gaps=|refck_r3hot: CTI what=| reached=| event=| real=| model=| key=|sim|";

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte rh_arg; its length") fn rh_argv(i: u64) -> u64 {
    return argv(i, rh_arg, 0, 60);
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = rh_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = rh_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_say(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 1024 && w < k fuel 1024 {
        if rh_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 1024 && rh_words[i] != '|' fuel 1024 {
        put(rh_words[i]);
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_kv(k: u64, v: u64) -> u64 {
    rh_say(k);
    put_num(v);
    return 0;
}

// ---- the harness: a real r3 (inline, empty base) with one leaf ----

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_kset(i: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        r3_kw[j] = rh_key[((i & 1) << 2) + j];
        j = j + 1;
    }
    return 0;
}

// The harness leaf (key 0): in the account trie (root block 1) when linked
// is 1 (mode 0: the walk finds it), else linked nowhere (modes 1, 2: only
// r3_written runs on it). And a new leaf's header bits, as r3_new_leaf
// makes them.
@trusted("test driver: r3's own walk and allocation on its own globals; a trap here fails the check") fn rh_harness(linked: u64) -> u64 {
    // key 0: nibble 0 is 1; key 1: nibble 0 is 2 (never in the trie)
    rh_key[0] = 0x1123456789abcdef;
    rh_key[1] = 0x0f1e2d3c4b5a6978;
    rh_key[2] = 0x8796a5b4c3d2e1f0;
    rh_key[3] = 0x0123456789abcdef;
    rh_key[4] = 0x2123456789abcdef;
    rh_key[5] = 0x0f1e2d3c4b5a6978;
    rh_key[6] = 0x8796a5b4c3d2e1f0;
    rh_key[7] = 0x0123456789abcdef;
    rh_kset(0);
    r3_vb[0] = 5;
    if linked == 1 {
        r3_put(1, 1);
        rh_kset(0);
        rh_leaf = r3_walk_get(1);
    } else {
        rh_leaf = r3_new_leaf(1);
    }
    if rh_leaf == 0 || rh_leaf >= R3_PU - 16 {
        return 2;
    }
    rh_h0 = load64(r3_nd(rh_leaf)) & not(RH_M);
    rh_kset(0);
    let nl = r3_new_leaf(1);
    let fh = load64(r3_nd(nl));
    rh_fep = (fh >> 24) & 255;
    rh_fcnt = (fh >> 32) & 255;
    rh_fhl = (fh >> 40) & 1;
    rh_kset(0);
    return 0;
}

@trusted("test driver: r3's own setup; a trap here fails the check") fn rh_setup(canary: u64) -> u64 {
    r3_config(canary, 0);
    if r3_start(1, 1, 0) != 0 {
        return 1;
    }
    return rh_harness(1);
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_hdr(ep: u64, cnt: u64, hl: u64) -> u64 {
    return rh_h0 | ((ep & 255) << 24) | ((cnt & 255) << 32) | ((hl & 1) << 40);
}

// r3_cur for cur (0..255) with high bits that vary (A1 says they are not
// read; varying them is a cheap second look)
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_cur(cur: u64, salt: u64) -> u64 {
    return (cur & 255) | (((salt & 65535) + 1) << 8);
}

// W: the real r3_written on the harness leaf with header (ep, cnt, hl),
// r3_cur, r3_nohot n, r3_hlfull f, the list with room (cap 0) or at
// capacity (cap 1). Fills rh_marked, rh_listed, rh_full, rh_ep, rh_cnt,
// rh_hl; 0, or 1 when the leaf's other header bits, r3_cur or the list's
// entry came out wrong (rh_bwhat says).
@trusted("test driver: drives r3's own functions on its harness leaf; a trap here fails the check") fn rh_w(ep: u64, cnt: u64, hl: u64, cur: u64, n: u64, f: u64, cap: u64) -> u64 {
    let ln = r3_nd(rh_leaf);
    store64(ln, rh_hdr(ep, cnt, hl));
    let rc = rh_cur(cur, ep ^ (cnt << 7) ^ (hl << 3));
    r3_cur = rc;
    r3_nohot = n & 1;
    r3_hlfull = f & 1;
    let n0 = 0;
    if cap == 1 {
        n0 = RH_CAP;
    }
    r3_nhl = n0;
    r3_np = 0;
    rh_kset(0);
    let o = r3_ops;
    r3_written(1, rh_leaf);
    rh_marked = 0;
    if r3_ops != o {
        rh_marked = 1;
    }
    rh_listed = 0;
    if r3_nhl == n0 + 1 {
        rh_listed = 1;
        let x = n0 % RH_CAP;
        if r3_hlrb[x] != 1 || r3_hlk[x << 2] != rh_key[0] || r3_hlk[(x << 2) + 1] != rh_key[1] || r3_hlk[(x << 2) + 2] != rh_key[2] || r3_hlk[(x << 2) + 3] != rh_key[3] {
            rh_bwhat = 19;
            return 1;
        }
    } else if r3_nhl != n0 {
        rh_bwhat = 19;
        return 1;
    }
    rh_full = r3_hlfull;
    let h = load64(ln);
    rh_ep = (h >> 24) & 255;
    rh_cnt = (h >> 32) & 255;
    rh_hl = (h >> 40) & 1;
    if (h & not(RH_M)) != rh_h0 || r3_cur != rc {
        rh_bwhat = 17;
        return 1;
    }
    return 0;
}

// K: the real r3_hot_mark_all with the list holding (1, key 0) when l is 1
// and present is 1, (1, key 1: not in the trie) when l is 1 and present is
// 0, nothing when l is 0; r3_hlfull f. Fills rh_marked and the harness
// leaf's header bits. 0, or 1 when the list was not emptied or the leaf's
// other bits changed (but its dirty bit, which a mark may set).
@trusted("test driver: drives r3's own functions on its harness trie; a trap here fails the check") fn rh_k(present: u64, ep: u64, cnt: u64, hl: u64, l: u64, f: u64) -> u64 {
    let ln = r3_nd(rh_leaf);
    store64(ln, rh_hdr(ep, cnt, hl));
    r3_hlfull = f & 1;
    r3_nhl = 0;
    if l == 1 {
        r3_hlrb[0] = 1;
        let k = 1 - (present & 1);
        let j = 0;
        while j < 4 fuel 4 {
            r3_hlk[j] = rh_key[(k << 2) + j];
            j = j + 1;
        }
        r3_nhl = 1;
    }
    let o = r3_ops;
    r3_hot_mark_all();
    rh_marked = 0;
    if r3_ops != o {
        rh_marked = 1;
    }
    let h = load64(ln);
    rh_ep = (h >> 24) & 255;
    rh_cnt = (h >> 32) & 255;
    rh_hl = (h >> 40) & 1;
    if r3_nhl != 0 || r3_hlfull != 0 {
        rh_bwhat = 19;
        return 1;
    }
    if ((h & not(RH_M)) | 256) != (rh_h0 | 256) {
        rh_bwhat = 17;
        return 1;
    }
    return 0;
}

// Q: the real r3_hot of header (ep, cnt, hl) at cur.
@trusted("test driver: r3_hot reads r3_cur and r3_canary only") fn rh_q(ep: u64, cnt: u64, hl: u64, cur: u64) -> u64 {
    r3_cur = rh_cur(cur, cnt ^ (ep << 5));
    return r3_hot(rh_hdr(ep, cnt, hl));
}

// The reference's pass (P2): a pass may leave the leaf only while its key
// is listed. The engine's pass leaves it when r3_hot is 1 under its own
// r3_nohot == 0 && r3_hlfull == 0 (A2): rh_ref_pass(hot, l, n, f) is 1 when
// that is allowed.
@trusted("test driver: a predicate") fn rh_ref_pass(hot: u64, l: u64, n: u64, f: u64) -> u64 {
    if hot == 1 && n == 0 && f == 0 && l == 0 {
        return 0;
    }
    return 1;
}

// ---- the induction (mode 0) ----

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_note(what: u64, present: u64, ep: u64, cnt: u64, hl: u64, l: u64, f: u64, n: u64, cap: u64, cur: u64) -> u64 {
    rh_bad = 1;
    rh_bwhat = what;
    rh_bs[0] = present;
    rh_bs[1] = ep;
    rh_bs[2] = cnt;
    rh_bs[3] = hl;
    rh_bs[4] = l;
    rh_bs[5] = f;
    rh_bs[6] = n;
    rh_bs[7] = cap;
    rh_bs[8] = cur;
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_show_bad(ev: u64) -> u64 {
    rh_say(36);
    rh_say(rh_bwhat);
    rh_say(38);
    put(ev);
    rh_kv(11, rh_bs[0]);
    rh_kv(3, rh_bs[1]);
    rh_kv(4, rh_bs[2]);
    rh_kv(5, rh_bs[3]);
    rh_kv(6, rh_bs[4]);
    rh_kv(7, rh_bs[5]);
    rh_kv(8, rh_bs[6]);
    rh_kv(9, rh_bs[7]);
    rh_kv(10, rh_bs[8]);
    put(10);
    flush();
    return 0;
}

// Every W and Q from every state with nohot n and full flag f: 0, or 1 at
// the first violation (printed as a CTI).
@trusted("test driver: bounded by its own loops; a trap here fails the check") fn rh_ind_wq(n: u64, f: u64) -> u64 {
    let cur = 0;
    while cur < 256 fuel 256 {
        let ep = 0;
        while ep < 256 fuel 256 {
            let cnt = 0;
            while cnt < 256 fuel 256 {
                let hl = 0;
                while hl < 2 fuel 2 {
                    let cap = 0;
                    while cap < 2 fuel 2 {
                        if rh_w(ep, cnt, hl, cur, n, f, cap) != 0 {
                            rh_note(rh_bwhat, 1, ep, cnt, hl, 0, f, n, cap, cur);
                            rh_show_bad('W');
                            return 1;
                        }
                        let l = 0;
                        while l < 2 fuel 2 {
                            if hl == 0 || l == 1 || rh_inv == 0 {
                                let l2 = l | rh_listed;
                                if rh_marked == 0 && l2 == 0 {
                                    rh_note(12, 1, ep, cnt, hl, l, f, n, cap, cur);
                                    rh_show_bad('W');
                                    return 1;
                                }
                                if rh_inv == 1 && rh_hl == 1 && l2 == 0 {
                                    rh_note(15, 1, ep, cnt, hl, l, f, n, cap, cur);
                                    rh_show_bad('W');
                                    return 1;
                                }
                            }
                            l = l + 1;
                        }
                        cap = cap + 1;
                    }
                    // Q: the pass leaves the leaf when r3_hot and its own
                    // r3_nohot == 0 && r3_hlfull == 0 (A2); with l = 0
                    // allowed by INV only when hl is 0
                    if rh_ref_pass(rh_q(ep, cnt, hl, cur), 0, n, f) == 0 && (hl == 0 || rh_inv == 0) {
                        rh_note(13, 1, ep, cnt, hl, 0, f, n, 0, cur);
                        rh_show_bad('Q');
                        return 1;
                    }
                    hl = hl + 1;
                }
                cnt = cnt + 1;
            }
            ep = ep + 1;
        }
        cur = cur + 1;
    }
    return 0;
}

// Every K from every state: P3, the closed form (ep, cnt kept; hl cleared
// exactly for a listed present key; the list empty after) and INV after.
var rh_ck: u64;

@trusted("test driver: bounded by its own loops; a trap here fails the check") fn rh_ind_k() -> u64 {
    let present = 0;
    while present < 2 fuel 2 {
        let ep = 0;
        while ep < 256 fuel 256 {
            let cnt = 0;
            while cnt < 256 fuel 256 {
                let hl = 0;
                while hl < 2 fuel 2 {
                    let l = 0;
                    while l < 2 fuel 2 {
                        let f = 0;
                        while f < 2 fuel 2 {
                            if hl == 0 || l == 1 || rh_inv == 0 || present == 0 {
                                if rh_k(present, ep, cnt, hl, l, f) != 0 {
                                    rh_note(rh_bwhat, present, ep, cnt, hl, l, f, 0, 0, 0);
                                    rh_show_bad('K');
                                    return 1;
                                }
                                rh_ck = wadd(rh_ck, 1);
                                if present == 1 && l == 1 && rh_marked == 0 {
                                    rh_note(14, present, ep, cnt, hl, l, f, 0, 0, 0);
                                    rh_show_bad('K');
                                    return 1;
                                }
                                let want = hl;
                                if present == 1 && l == 1 {
                                    want = 0;
                                }
                                if rh_ep != ep || rh_cnt != cnt || rh_hl != want {
                                    rh_note(18, present, ep, cnt, hl, l, f, 0, 0, 0);
                                    rh_show_bad('K');
                                    return 1;
                                }
                                if rh_inv == 1 && present == 1 && rh_hl == 1 {
                                    rh_note(15, present, ep, cnt, hl, l, f, 0, 0, 0);
                                    rh_show_bad('K');
                                    return 1;
                                }
                            }
                            f = f + 1;
                        }
                        l = l + 1;
                    }
                    hl = hl + 1;
                }
                cnt = cnt + 1;
            }
            ep = ep + 1;
        }
        present = present + 1;
    }
    return 0;
}

// ---- the witness search: reachable states, the engine's event order ----
//
// q = present | d << 1 | c << 9 | hl << 11 | L << 12 | F << 13, d = (cur -
// ep) & 255, c = min(cnt, 3); a leaf with c = 0 is kept at d = 0. Only a
// guide: a history it finds is replayed concretely (rh_replay) before it
// is reported. Events: I S W X(W at capacity) R D Q F E(the close: K, then
// r3_cur + 1); nohot 0.
const RH_QN = 16384;
var rh_seen: [u64; 16384];
var rh_par: [u64; 16384];
var rh_pev: [u64; 16384];
var rh_qq: [u64; 16384];
var rh_ev: [u8; 16] = "ISWXRDQFE";
var rh_path: [u64; 4096];
var rh_np: u64;

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_qenc(present: u64, d: u64, c: u64, hl: u64, l: u64, f: u64) -> u64 {
    if present == 0 {
        return ((l & 1) << 12) | ((f & 1) << 13);
    }
    let dd = d & 255;
    if c == 0 {
        dd = 0;
    }
    return 1 | (dd << 1) | ((c & 3) << 9) | ((hl & 1) << 11) | ((l & 1) << 12) | ((f & 1) << 13);
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_min3(c: u64) -> u64 {
    if c > 3 {
        return 3;
    }
    return c;
}

// One concrete step: state rh_s[0..7) = present, ep, cnt, hl, l, f, cur
// (r3_cur); event e (an index of rh_ev). Returns 0, a violation's word (12
// P1, 13 P2, 14 P3, 15 inv, 17 frame, 19 list), or 99 when the event does
// not apply.
var rh_s: [u64; 8];

@trusted("test driver: drives r3's own functions; a trap here fails the check") fn rh_step(e: u64) -> u64 {
    let present = rh_s[0];
    let cur = rh_s[6] & 255;
    if e == 0 || e == 1 || e == 4 {
        if (e == 4) != (present == 1) {
            return 99;
        }
        rh_s[0] = 1;
        rh_s[1] = rh_fep;
        rh_s[2] = rh_fcnt;
        rh_s[3] = rh_fhl;
        if e == 1 {
            return 0;
        }
        present = 1;
    }
    if e == 0 || e == 2 || e == 3 || e == 4 {
        if present == 0 {
            return 99;
        }
        let cap = 0;
        if e == 3 {
            cap = 1;
        }
        if rh_w(rh_s[1], rh_s[2], rh_s[3], cur, 0, rh_s[5], cap) != 0 {
            return rh_bwhat;
        }
        let l2 = rh_s[4] | rh_listed;
        rh_s[1] = rh_ep;
        rh_s[2] = rh_cnt;
        rh_s[3] = rh_hl;
        rh_s[4] = l2;
        rh_s[5] = rh_full;
        if rh_marked == 0 && l2 == 0 {
            return 12;
        }
        if rh_hl == 1 && l2 == 0 {
            return 15;
        }
        return 0;
    }
    if e == 5 {
        if present == 0 {
            return 99;
        }
        rh_s[0] = 0;
        return 0;
    }
    if e == 6 {
        if present == 0 {
            return 99;
        }
        if rh_ref_pass(rh_q(rh_s[1], rh_s[2], rh_s[3], cur), rh_s[4], 0, rh_s[5]) == 0 {
            return 13;
        }
        return 0;
    }
    if e == 7 {
        if rh_s[5] == 1 {
            return 99;
        }
        rh_s[5] = 1;
        return 0;
    }
    // E: the walk, then r3_cur + 1
    let ep = rh_s[1];
    let cnt = rh_s[2];
    let hl = rh_s[3];
    if present == 0 {
        ep = 0;
        cnt = 0;
        hl = 0;
    }
    if rh_k(present, ep, cnt, hl, rh_s[4], rh_s[5]) != 0 {
        return rh_bwhat;
    }
    let was = rh_s[4];
    rh_s[4] = 0;
    rh_s[5] = 0;
    rh_s[6] = wadd(rh_s[6], 1);
    if present == 1 {
        rh_s[3] = rh_hl;
        if was == 1 && rh_marked == 0 {
            return 14;
        }
        if rh_hl == 1 {
            return 15;
        }
    }
    return 0;
}

// The quotient state q as a concrete state at cur 0.
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_qdec(q: u64) -> u64 {
    rh_s[0] = q & 1;
    let d = (q >> 1) & 255;
    rh_s[1] = (256 - d) & 255;
    rh_s[2] = (q >> 9) & 3;
    rh_s[3] = (q >> 11) & 1;
    rh_s[4] = (q >> 12) & 1;
    rh_s[5] = (q >> 13) & 1;
    rh_s[6] = 0;
    if rh_s[0] == 0 {
        rh_s[1] = 0;
        rh_s[2] = 0;
        rh_s[3] = 0;
    }
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_qcur() -> u64 {
    return rh_qenc(rh_s[0], wsub(rh_s[6], rh_s[1]) & 255, rh_min3(rh_s[2]), rh_s[3], rh_s[4], rh_s[5]);
}

// The shortest history to a violation (into rh_path[0 .. rh_np), its last
// event the violating one): its violation word, or 0 when none is reached
// (rh_np: the states reached).
@trusted("test driver: bounded by its own loops; a trap here fails the check") fn rh_search() -> u64 {
    let i = 0;
    while i < RH_QN fuel 16384 {
        rh_seen[i] = 0;
        i = i + 1;
    }
    let q0 = rh_qenc(0, 0, 0, 0, 0, 0);
    rh_seen[q0] = 1;
    rh_par[q0] = RH_NONE;
    rh_qq[0] = q0;
    let head = 0;
    let tail = 1;
    while head < tail && head < RH_QN fuel 16384 {
        let q = rh_qq[head];
        head = head + 1;
        let e = 0;
        while e < 9 fuel 9 {
            rh_qdec(q);
            let v = rh_step(e);
            if v != 99 && v != 0 {
                // q's events back to the start, reversed, then e
                let n = 0;
                let x = q;
                while rh_par[x % RH_QN] != RH_NONE && n < 4000 fuel 4096 {
                    rh_path[n] = rh_pev[x % RH_QN];
                    n = n + 1;
                    x = rh_par[x % RH_QN];
                }
                let a = 0;
                while a < n / 2 fuel 2048 {
                    let t = rh_path[a];
                    rh_path[a] = rh_path[n - 1 - a];
                    rh_path[n - 1 - a] = t;
                    a = a + 1;
                }
                rh_path[n] = e;
                rh_np = n + 1;
                return v;
            }
            if v == 0 {
                let q2 = rh_qcur();
                if rh_seen[q2 % RH_QN] == 0 && tail < RH_QN {
                    rh_seen[q2 % RH_QN] = 1;
                    rh_par[q2 % RH_QN] = q;
                    rh_pev[q2 % RH_QN] = e;
                    rh_qq[tail] = q2;
                    tail = tail + 1;
                }
            }
            e = e + 1;
        }
    }
    rh_np = tail;
    return 0;
}

// Replay rh_path concretely from no leaf, an empty list, r3_cur = 1: the
// violation word of its last event (0: the history does not reach it).
@trusted("test driver: bounded by its own loops; a trap here fails the check") fn rh_replay() -> u64 {
    let j = 0;
    while j < 8 fuel 8 {
        rh_s[j] = 0;
        j = j + 1;
    }
    rh_s[6] = 1;
    let i = 0;
    while i < rh_np && i < 4096 fuel 4096 {
        let v = rh_step(rh_path[i]);
        if v == 99 {
            return 0;
        }
        if v != 0 {
            if i + 1 == rh_np {
                return v;
            }
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_show_trace() -> u64 {
    let i = 0;
    while i < rh_np && i < 4096 fuel 4096 {
        let e = rh_path[i];
        let j = i;
        while j < rh_np && j < 4096 && rh_path[j] == e fuel 4096 {
            j = j + 1;
        }
        put(rh_ev[e % 16]);
        if j - i > 1 {
            put_num(j - i);
        }
        if j < rh_np {
            put(',');
        }
        i = j;
    }
    return 0;
}

// After a CTI: search, replay, report (exits 1 either way). The close
// number is r3_cur at the violation (the block it happens in).
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_witness() -> u64 {
    let v = rh_search();
    if v != 0 {
        let c = rh_replay();
        if c == v {
            let cl = rh_s[6];
            if v == 14 {
                // the close's walk: the block that closed
                cl = wsub(cl, 1);
            }
            rh_say(0);
            rh_say(c);
            rh_kv(1, cl);
            rh_say(2);
            rh_show_trace();
            put(10);
            flush();
            return 1;
        }
    }
    rh_say(0);
    rh_say(16);
    rh_kv(37, rh_np);
    put(10);
    flush();
    return 1;
}

@trusted("test driver: forks its lanes and reaps them; a trap here fails the check") fn rh_mode0(canary: u64, jobs: u64) -> u64 {
    let t0 = r3s_now();
    if rh_setup(canary) != 0 {
        return pf_halt(81);
    }
    if rh_fhl != 0 && rh_inv == 1 {
        rh_note(15, 1, rh_fep, rh_fcnt, rh_fhl, 0, 0, 0, 0, 0);
        rh_show_bad('I');
        return rh_witness();
    }
    // K from every state (in this process), then W and Q in lanes
    if rh_ind_k() != 0 {
        return rh_witness();
    }
    let nj = jobs;
    if nj < 1 {
        nj = 1;
    }
    if nj > 4 {
        nj = 4;
    }
    let bad = 0;
    let part = 0;
    while part < 4 fuel 4 {
        let lane = 0;
        let started = 0;
        while lane < nj && part + lane < 4 fuel 4 {
            let pid = r3s_fork();
            if pid > 18446744073709547520 {
                return 2;
            }
            if pid == 0 {
                let rc = rh_ind_wq((part + lane) & 1, (part + lane) >> 1);
                flush();
                return r3s_exit(rc);
            }
            lane = lane + 1;
            started = started + 1;
        }
        let k = 0;
        while k < started fuel 4 {
            r3s_reap(18446744073709551615, 0);
            if r3s_wstatus() != 0 {
                bad = 1;
            }
            k = k + 1;
        }
        part = part + started;
    }
    if bad != 0 {
        return rh_witness();
    }
    // the reachable states in the engine's event order (a second look: no
    // violation may be reachable either)
    if rh_search() != 0 {
        return rh_witness();
    }
    rh_say(21);
    put('0');
    rh_kv(26, rh_np);
    rh_kv(22, 4 * 256 * 256 * 256 * 2 * 2);
    rh_kv(23, 4 * 256 * 256 * 256 * 2);
    rh_kv(24, rh_ck);
    rh_kv(32, canary);
    rh_kv(25, wsub(r3s_now(), t0) / 1000000);
    put(10);
    flush();
    return 0;
}

// ---- the static premises (mode 3): store/r3.tl on stdin ----

var rh_pat: [u8; 2048] = "fn r3_heat(|fn r3_hot(|fn r3_written(|fn r3_walk_mark(|fn r3_hot_mark_all(|fn r3_phase1(|r3_cur|r3_cur & 255|R3_H_HL|r3_hot(|r3_nohot == 0 && r3_hlfull == 0|r3_nhl = |r3_hlfull = |r3_hlk[|r3_hlrb[|r3_hot_mark_all()|r3_collect_rb(|const R3_H_HL|r3_cur & 511|r3_ops = 0;|r3_nhl = 0;|r3_mark(|r3_mark(r3_np)|";
var rh_pb: [u8; 64];
var rh_pl: u64;

// pattern k into rh_pb (its length into rh_pl)
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_pget(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 2048 && w < k fuel 2048 {
        if rh_pat[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    let n = 0;
    while i < 2048 && rh_pat[i] != '|' && n < 64 fuel 2048 {
        rh_pb[n] = rh_pat[i];
        n = n + 1;
        i = i + 1;
    }
    rh_pl = n;
    return n;
}

// The first occurrence of pattern k in src[a .. b), or RH_NONE.
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_find(k: u64, a: u64, b: u64) -> u64 {
    rh_pget(k);
    let n = rh_pl;
    let i = a;
    while i + n <= b && i + n <= len fuel 16777216 {
        let j = 0;
        while j < n && at(i + j) == rh_pb[j] fuel 64 {
            j = j + 1;
        }
        if j == n {
            return i;
        }
        i = i + 1;
    }
    return RH_NONE;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_lstart(p: u64) -> u64 {
    let i = p;
    while i > 0 && at(i - 1) != 10 fuel 16777216 {
        i = i - 1;
    }
    return i;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_lend(p: u64) -> u64 {
    let i = p;
    while i < len && at(i) != 10 fuel 16777216 {
        i = i + 1;
    }
    return i;
}

// 1 when position p is after a // on its line.
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_incomment(p: u64) -> u64 {
    let i = rh_lstart(p);
    while i < p fuel 16777216 {
        if at(i) == '/' && at(i + 1) == '/' {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Occurrences of pattern k in src[a .. b) outside // comments.
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_count(k: u64, a: u64, b: u64) -> u64 {
    let c = 0;
    let i = a;
    let it = 0;
    while it < 1000000 fuel 1000000 {
        it = it + 1;
        let p = rh_find(k, i, b);
        if p == RH_NONE {
            return c;
        }
        if rh_incomment(p) == 0 {
            c = c + 1;
        }
        i = p + 1;
    }
    return c;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_line(p: u64) -> u64 {
    let n = 1;
    let i = 0;
    while i < p && i < len fuel 16777216 {
        if at(i) == 10 {
            n = n + 1;
        }
        i = i + 1;
    }
    return n;
}

// The body of the function whose "fn NAME(" is pattern k: [rh_ba, rh_bb).
var rh_ba: u64;
var rh_bb: u64;

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_body(k: u64) -> u64 {
    let p = rh_find(k, 0, len);
    if p == RH_NONE {
        return 1;
    }
    let i = p;
    while i < len && at(i) != '{' fuel 16777216 {
        i = i + 1;
    }
    let depth = 0;
    let a = i;
    while i < len fuel 16777216 {
        let ch = at(i);
        if ch == '{' {
            depth = depth + 1;
        } else if ch == '}' {
            depth = depth - 1;
            if depth == 0 {
                rh_ba = a;
                rh_bb = i + 1;
                return 0;
            }
        }
        i = i + 1;
    }
    return 1;
}

var rh_fa: [u64; 8];
var rh_fb: [u64; 8];

// 1 when p lies in one of the bodies 0 .. n - 1 (rh_fa, rh_fb).
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_inbodies(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 8 fuel 8 {
        if p >= rh_fa[i] && p < rh_fb[i] {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Every occurrence of pattern k outside comments lies in bodies 0 .. n - 1
// or on a line holding pattern x (RH_NONE: none): RH_NONE, else the first
// that does not.
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_only_in(k: u64, n: u64, x: u64) -> u64 {
    let i = 0;
    let it = 0;
    while it < 1000000 fuel 1000000 {
        it = it + 1;
        let p = rh_find(k, i, len);
        if p == RH_NONE {
            return RH_NONE;
        }
        if rh_incomment(p) == 0 && rh_inbodies(p, n) == 0 {
            let ok = 0;
            if x != RH_NONE && rh_find(x, rh_lstart(p), rh_lend(p)) != RH_NONE {
                ok = 1;
            }
            if ok == 0 {
                return p;
            }
        }
        i = p + 1;
    }
    return RH_NONE;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_sfail(check: u64, p: u64) -> u64 {
    rh_say(0);
    rh_say(20);
    rh_kv(33, check);
    if p != RH_NONE {
        rh_kv(34, rh_line(p));
    }
    put(10);
    flush();
    return 1;
}

// Overwrite the first occurrence of pattern k at or after position a with
// pattern r of the same length (the source canaries).
@trusted("test driver: writes inside rt.tl's src below len") fn rh_patch(k: u64, r: u64, a: u64) -> u64 {
    let p = rh_find(k, a, len);
    if p == RH_NONE {
        return 1;
    }
    rh_pget(r);
    let i = 0;
    while i < rh_pl && p + i < len fuel 64 {
        src[p + i] = rh_pb[i];
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: reads stdin into rt.tl's src; a trap here fails the check") fn rh_mode3(canary: u64) -> u64 {
    read_all();
    if canary == 1 {
        if rh_body(0) != 0 || rh_patch(7, 18, rh_ba) != 0 {
            return rh_sfail(0, RH_NONE);
        }
    }
    if canary == 2 {
        if rh_body(5) != 0 || rh_patch(19, 20, rh_ba) != 0 {
            return rh_sfail(0, RH_NONE);
        }
    }
    // bodies: 0 r3_heat, 1 r3_hot, 2 r3_written, 3 r3_walk_mark,
    // 4 r3_hot_mark_all, 5 r3_phase1
    let k = 0;
    while k < 6 fuel 6 {
        if rh_body(k) != 0 {
            return rh_sfail(1, RH_NONE);
        }
        rh_fa[k] = rh_ba;
        rh_fb[k] = rh_bb;
        k = k + 1;
    }
    // A1: r3_cur only as r3_cur & 255 in r3_heat and r3_hot, not at all in
    // r3_written, r3_walk_mark and r3_hot_mark_all
    let j = 0;
    while j < 2 fuel 2 {
        let c1 = rh_count(6, rh_fa[j], rh_fb[j]);
        let c2 = rh_count(7, rh_fa[j], rh_fb[j]);
        if c1 == 0 || c1 != c2 {
            return rh_sfail(11 + j, rh_fa[j]);
        }
        j = j + 1;
    }
    j = 2;
    while j < 5 fuel 3 {
        if rh_count(6, rh_fa[j], rh_fb[j]) != 0 {
            return rh_sfail(11 + j, rh_fa[j]);
        }
        j = j + 1;
    }
    // "marked" (mode 0 reads r3_ops) is r3_mark of the walk's own path:
    // every r3_mark call in r3_written and r3_walk_mark is r3_mark(r3_np)
    j = 2;
    while j < 4 fuel 2 {
        let c3 = rh_count(21, rh_fa[j], rh_fb[j]);
        if c3 == 0 || c3 != rh_count(22, rh_fa[j], rh_fb[j]) {
            return rh_sfail(14 + j, rh_fa[j]);
        }
        j = j + 1;
    }
    // A2: R3_H_HL only in r3_heat, r3_hot, r3_written, r3_walk_mark (and its
    // const line)
    let p = rh_only_in(8, 4, 17);
    if p != RH_NONE {
        return rh_sfail(21, p);
    }
    // the list's writes (r3_nhl =, r3_hlfull =) and its entries only in
    // r3_written and r3_hot_mark_all
    let s5a = rh_fa[5];
    let s5b = rh_fb[5];
    rh_fa[0] = rh_fa[2];
    rh_fb[0] = rh_fb[2];
    rh_fa[1] = rh_fa[4];
    rh_fb[1] = rh_fb[4];
    let w = 11;
    while w < 15 fuel 4 {
        p = rh_only_in(w, 2, RH_NONE);
        if p != RH_NONE {
            return rh_sfail(22 + w - 11, p);
        }
        w = w + 1;
    }
    // r3_hot: its definition and one call, under the pass's own guard
    if rh_count(9, 0, len) != 2 {
        return rh_sfail(26, RH_NONE);
    }
    let d = rh_find(1, 0, len);
    let c = rh_find(9, 0, len);
    let it = 0;
    while c != RH_NONE && (c == d + 3 || rh_incomment(c) == 1) && it < 1000 fuel 1000 {
        c = rh_find(9, c + 1, len);
        it = it + 1;
    }
    if c == RH_NONE || rh_find(10, rh_lstart(c), rh_lend(c)) == RH_NONE {
        return rh_sfail(27, c);
    }
    // the close: r3_hot_mark_all called once, in r3_phase1, before it hashes
    if rh_count(15, 0, len) != 2 {
        return rh_sfail(28, RH_NONE);
    }
    let m = rh_find(15, s5a, s5b);
    let h = rh_find(16, s5a, s5b);
    if m == RH_NONE || h == RH_NONE || m > h {
        return rh_sfail(29, m);
    }
    rh_say(21);
    put('3');
    rh_kv(29, 11);
    rh_kv(32, canary);
    put(10);
    flush();
    return 0;
}

// ---- A3: the simulation on real blocks (modes 1, 2) ----
//
// An owner account and NK slot keys of its storage trie: k0, k1 (63
// nibbles shared with k0), k2 (1 nibble shared with k0), k3 (2 with k2),
// k4, k5. Per key the model is a small set of protocol states (an insert
// may be I or S), each advanced through the real r3_written on the harness
// leaf (the live engine's globals saved around it) and the close's closed
// form (mode 0 checks it against the real walk); after every close the
// key's real state (rh_abs) must be in the set, which then becomes it.
const NK = 6;
const NSET = 16;
var sk_key: [u8; 192];          // slot keys, NK x 32
var sk_own: [u8; 32];           // the owner
var sk_val: [u8; 32];
var sk_bal: [u8; 32];
var sk_code: [u8; 32];
var sk_cc: [u8; 32];
var m_val: [u64; 6];            // the key's value now (0: absent)
var m_n: [u64; 6];              // states in its set
var m_st: [u64; 96];            // its set: packed (present, ep, cnt, hl, l)
var t_op: [u64; 256];           // this block's writes: key << 8 | value
@capacity(256, drop) var t_n: u64;
var g_mc: u64;                  // MC: the wrong prediction
var g_rnd: u64;
var g_cur: u64;                 // r3_cur of the block being written
var g_closes: u64;
var g_writes: u64;
var g_checks: u64;

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_pack(present: u64, ep: u64, cnt: u64, hl: u64, l: u64) -> u64 {
    return (present & 1) | ((ep & 255) << 1) | ((cnt & 255) << 9) | ((hl & 1) << 17) | ((l & 1) << 18);
}

@span(return, 32) fn sk_k(i: u64) -> u64 {
    return mpt_sl(bufaddr(sk_key), 192, 32 * (i % NK), 32);
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn sk_mk() -> u64 {
    let i = 0;
    while i < NK fuel 6 {
        let w0 = 0xa1b2c3d4e5f60718;
        if i == 2 {
            w0 = 0xa2b2c3d4e5f60718;
        } else if i == 3 {
            w0 = 0xa2c2c3d4e5f60718;
        } else if i == 4 {
            w0 = 0x51b2c3d4e5f60718;
        } else if i == 5 {
            w0 = 0xc1b2c3d4e5f60718;
        }
        pf_w64(bufaddr(sk_key), 192, 32 * i, bswap(w0));
        pf_w64(bufaddr(sk_key), 192, 32 * i + 8, bswap(0x293a4b5c6d7e8f90));
        pf_w64(bufaddr(sk_key), 192, 32 * i + 16, bswap(0x1324354657687980));
        pf_w64(bufaddr(sk_key), 192, 32 * i + 24, bswap(0x0102030405060700 | i));
        i = i + 1;
    }
    pf_zero(bufaddr(sk_own), 32);
    pf_w64(bufaddr(sk_own), 32, 0, bswap(0x7a6b5c4d3e2f1001));
    pf_w64(bufaddr(sk_own), 32, 24, bswap(0x99));
    pf_zero(bufaddr(sk_bal), 32);
    pf_w64(bufaddr(sk_bal), 32, 24, bswap(1000));
    pf_zero(bufaddr(sk_code), 32);
    pf_w64(bufaddr(sk_code), 32, 0, bswap(0xc0de));
    pf_zero(bufaddr(sk_cc), 32);
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn sk_rnd() -> u64 {
    g_rnd = g_rnd ^ (g_rnd << 13);
    g_rnd = g_rnd ^ (g_rnd >> 7);
    g_rnd = g_rnd ^ (g_rnd << 17);
    return g_rnd;
}

// the owner's root block (0: none yet), without making one
@trusted("test driver: reads r3's owner directory; a trap here fails the check") fn sk_rb() -> u64 {
    r3_kload(bufaddr(sk_own), 1);
    let i = r3_dhash();
    let l = 0;
    while l < 64 && r3_dir[i] != 0 fuel 64 {
        if r3_oeq(r3_dir[i]) == 1 {
            return r3_dir[i];
        }
        i = (i + 1) & (R3_DCAP - 1);
        l = l + 1;
    }
    return 0;
}

// rh_abs: key i's protocol state in the live engine (after a close),
// packed: its leaf through r3's own walk, its header word, its list
// membership in r3_hlk/r3_hlrb[0 .. r3_nhl).
@trusted("test driver: reads r3's trie through its own walk; a trap here fails the check") fn rh_abs(i: u64) -> u64 {
    let rb = sk_rb();
    if rb == 0 {
        return rh_pack(0, 0, 0, 0, 0);
    }
    r3_kload(sk_k(i), 0);
    let lf = r3_walk_get(rb);
    let l = 0;
    let j = 0;
    while j < r3_nhl && j < RH_CAP fuel 262144 {
        if r3_hlrb[j] == rb && r3_hlk[j << 2] == r3_kw[0] && r3_hlk[(j << 2) + 1] == r3_kw[1] && r3_hlk[(j << 2) + 2] == r3_kw[2] && r3_hlk[(j << 2) + 3] == r3_kw[3] {
            l = 1;
        }
        j = j + 1;
    }
    if lf == 0 || lf >= R3_PU {
        return rh_pack(0, 0, 0, 0, l);
    }
    let h = load64(r3_nd(lf));
    return rh_pack(1, (h >> 24) & 255, (h >> 32) & 255, (h >> 40) & 1, l);
}

// the live engine's globals the harness calls touch, saved and put back
var sv: [u64; 24];

@trusted("test driver: saves r3's globals around the harness calls") fn sv_save() -> u64 {
    sv[0] = r3_cur;
    sv[1] = r3_nohot;
    sv[2] = r3_hlfull;
    sv[3] = r3_nhl;
    sv[4] = r3_np;
    sv[5] = r3_ops;
    let j = 0;
    while j < 4 fuel 4 {
        sv[6 + j] = r3_kw[j];
        sv[10 + j] = r3_hlk[j];
        sv[14 + j] = r3_hlk[4 + j];
        j = j + 1;
    }
    sv[18] = r3_hlrb[0];
    sv[19] = r3_hlrb[1];
    return 0;
}

@trusted("test driver: puts back r3's globals saved by sv_save") fn sv_back() -> u64 {
    r3_cur = sv[0];
    r3_nohot = sv[1];
    r3_hlfull = sv[2];
    r3_nhl = sv[3] % (RH_CAP + 1);
    r3_np = sv[4] % 72;
    r3_ops = sv[5];
    let j = 0;
    while j < 4 fuel 4 {
        r3_kw[j] = sv[6 + j];
        r3_hlk[j] = sv[10 + j];
        r3_hlk[4 + j] = sv[14 + j];
        j = j + 1;
    }
    r3_hlrb[0] = sv[18];
    r3_hlrb[1] = sv[19];
    return 0;
}

var m_tmp: [u64; 96];
@capacity(96, drop) var m_tn: u64;

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn m_add(s: u64) -> u64 {
    let j = 0;
    while j < m_tn && j < 96 fuel 96 {
        if m_tmp[j] == s {
            return 0;
        }
        j = j + 1;
    }
    if m_tn < NSET {
        m_tmp[m_tn] = s;
        m_tn = m_tn + 1;
    }
    return 0;
}

// the W of packed state s at cur g_cur (nohot n), the successor packed
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn m_w(s: u64, n: u64) -> u64 {
    rh_w((s >> 1) & 255, (s >> 9) & 255, (s >> 17) & 1, g_cur, n, 0, 0);
    return rh_pack(1, rh_ep, rh_cnt, rh_hl, ((s >> 18) & 1) | rh_listed);
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn m_fresh(l: u64) -> u64 {
    return rh_pack(1, rh_fep, rh_fcnt, rh_fhl, l);
}

// Key i's write of value v (0 deletes): its set advanced.
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_ref_write(i: u64, v: u64, n: u64) -> u64 {
    let k = i % NK;
    m_tn = 0;
    let j = 0;
    while j < m_n[k] && j < NSET fuel 16 {
        let s = m_st[k * NSET + j];
        let l = (s >> 18) & 1;
        if v == 0 {
            m_add(rh_pack(0, 0, 0, 0, l));
        } else if (s & 1) == 0 {
            // I (a new leaf, then W) or S (a split: a new leaf, no W)
            m_add(m_w(m_fresh(l), n));
            m_add(m_fresh(l));
        } else if v == m_val[k] {
            // the same value: r3_veq, nothing
            m_add(s);
        } else {
            m_add(m_w(s, n));
        }
        j = j + 1;
    }
    m_n[k] = m_tn;
    j = 0;
    while j < m_tn && j < NSET fuel 16 {
        m_st[k * NSET + j] = m_tmp[j];
        j = j + 1;
    }
    m_val[k] = v;
    return 0;
}

// The close: K's closed form (mode 0 checks it against the real walk):
// hl cleared for a listed present key, the list emptied. MC 1 keeps hl
// (a wrong prediction the check must reject).
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_ref_close() -> u64 {
    let k = 0;
    while k < NK fuel 6 {
        let j = 0;
        while j < m_n[k] && j < NSET fuel 16 {
            let s = m_st[k * NSET + j];
            let hl = (s >> 17) & 1;
            if (s & 1) == 1 && ((s >> 18) & 1) == 1 && g_mc != 1 {
                hl = 0;
            }
            m_st[k * NSET + j] = rh_pack(s & 1, (s >> 1) & 255, (s >> 9) & 255, hl, 0);
            j = j + 1;
        }
        k = k + 1;
    }
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn sk_show(s: u64) -> u64 {
    rh_kv(11, s & 1);
    rh_kv(3, (s >> 1) & 255);
    rh_kv(4, (s >> 9) & 255);
    rh_kv(5, (s >> 17) & 1);
    rh_kv(6, (s >> 18) & 1);
    return 0;
}

// After a close: every key's real state in its set (then the set is it).
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn sk_check() -> u64 {
    let k = 0;
    while k < NK fuel 6 {
        let r = rh_abs(k);
        g_checks = wadd(g_checks, 1);
        let ok = 0;
        let j = 0;
        while j < m_n[k] && j < NSET fuel 16 {
            if m_st[k * NSET + j] == r {
                ok = 1;
            }
            j = j + 1;
        }
        if ok == 0 {
            rh_say(0);
            rh_say(42);
            rh_kv(1, g_closes);
            rh_kv(41, k);
            rh_say(39);
            sk_show(r);
            rh_say(40);
            if m_n[k] > 0 {
                sk_show(m_st[k * NSET]);
            }
            put(10);
            flush();
            return 1;
        }
        m_n[k] = 1;
        m_st[k * NSET] = r;
        k = k + 1;
    }
    return 0;
}

// The owner removed (its storage with it) and made again in the same block:
// every key's leaf freed, the trie's root block kept (r3_apply_del).
@trusted("test driver: the engine's own API; a trap here fails the check") fn sk_delown() -> u64 {
    r3_delacct(r3_prod(0), bufaddr(sk_own));
    r3_acct(r3_prod(0), bufaddr(sk_own), 1, bufaddr(sk_bal), bufaddr(sk_code), bufaddr(sk_cc));
    return 0;
}

@trusted("test driver: the engine's own API; a trap here fails the check") fn sk_slot(i: u64, v: u64) -> u64 {
    pf_zero(bufaddr(sk_val), 32);
    pf_w64(bufaddr(sk_val), 32, 24, bswap(v));
    r3_slot(r3_prod(0), bufaddr(sk_own), sk_k(i), bufaddr(sk_val));
    return 0;
}

// One block: the writes t_op[0 .. t_n) to the engine and its close, then
// the model's events (harness calls while the engine is quiescent) and the
// check.
@trusted("test driver: the engine's own API; a trap here fails the check") fn sk_block(bn: u64, n: u64) -> u64 {
    g_cur = r3_cur & 255;
    let i = 0;
    while i < t_n && i < 256 fuel 256 {
        if (t_op[i] >> 8) == 7 {
            sk_delown();
        } else {
            sk_slot((t_op[i] >> 8) % NK, t_op[i] & 255);
        }
        i = i + 1;
    }
    r3_close(r3_prod(0), bn);
    if r3_root(bn, bufaddr(sk_val)) != 0 {
        return 2;
    }
    g_closes = wadd(g_closes, 1);
    sv_save();
    i = 0;
    while i < t_n && i < 256 fuel 256 {
        if (t_op[i] >> 8) == 7 {
            let k = 0;
            while k < NK fuel 6 {
                rh_ref_write(k, 0, n);
                k = k + 1;
            }
        } else {
            rh_ref_write((t_op[i] >> 8) % NK, t_op[i] & 255, n);
        }
        g_writes = wadd(g_writes, 1);
        i = i + 1;
    }
    sv_back();
    rh_ref_close();
    return sk_check();
}

@trusted("test driver: the engine's own API; a trap here fails the check") fn sk_start(canary: u64, n: u64, flush_ops: u64) -> u64 {
    r3_config(canary, 0);
    if r3_start(1, 1, flush_ops) != 0 {
        return 1;
    }
    r3_config_hot(n);
    sk_mk();
    // block 1: the owner
    r3_acct(r3_prod(0), bufaddr(sk_own), 1, bufaddr(sk_bal), bufaddr(sk_code), bufaddr(sk_cc));
    r3_close(r3_prod(0), 1);
    if r3_root(1, bufaddr(sk_val)) != 0 {
        return 2;
    }
    // the harness leaf: in the account trie under its own key (nibble 1,
    // never another account's here), as mode 0's
    if rh_harness(0) != 0 {
        return 3;
    }
    let k = 0;
    while k < NK fuel 6 {
        m_val[k] = 0;
        m_n[k] = 1;
        m_st[k * NSET] = rh_pack(0, 0, 0, 0, 0);
        k = k + 1;
    }
    return sk_check();
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn sk_done(mode: u64, t0: u64, gaps: u64) -> u64 {
    rh_say(21);
    put('0' + mode);
    rh_kv(27, g_closes);
    rh_kv(28, g_writes);
    rh_kv(29, g_checks);
    if mode == 2 {
        rh_kv(35, gaps);
    }
    rh_kv(25, wsub(r3s_now(), t0) / 1000000);
    put(10);
    flush();
    return 0;
}

// mode 1: random blocks
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_mode1(seed: u64, blocks: u64, ops: u64, n: u64, canary: u64) -> u64 {
    let t0 = r3s_now();
    g_rnd = wadd(seed, 0x9e3779b97f4a7c15);
    if sk_start(canary, n, 2) != 0 {
        return 1;
    }
    let b = 0;
    while b < blocks && b < 100000000 fuel 100000000 {
        t_n = 0;
        let no = sk_rnd() % (ops + 1);
        // a hot key on most blocks: one key written two or more times
        let hk = sk_rnd() % NK;
        let i = 0;
        while i < no && t_n < 250 fuel 256 {
            let k = sk_rnd() % NK;
            if sk_rnd() % 3 != 0 {
                k = hk;
            }
            let r = sk_rnd() % 8;
            let v = 1 + (sk_rnd() % 3);
            if r == 0 {
                v = 0;
            } else if r == 1 && m_val[k % NK] != 0 {
                v = m_val[k % NK];
            }
            t_op[t_n] = (k << 8) | v;
            if sk_rnd() % 40 == 0 {
                // the owner removed and made again
                t_op[t_n] = 7 << 8;
            }
            t_n = t_n + 1;
            i = i + 1;
        }
        let rc = sk_block(b + 2, n);
        if rc != 0 {
            return rc;
        }
        b = b + 1;
    }
    return sk_done(1, t0, 0);
}

// mode 2: the wrap family; key g % NK written twice (values 1, 2) in one
// block and once (value 3) g blocks later, nothing else in between
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn rh_mode2(gaps: u64, n: u64, canary: u64) -> u64 {
    let t0 = r3s_now();
    if sk_start(canary, n, 0) != 0 {
        return 1;
    }
    let bn = 2;
    let g = 1;
    while g <= gaps && g < 100000 fuel 100000 {
        let k = g % NK;
        t_n = 2;
        t_op[0] = (k << 8) | 1;
        t_op[1] = (k << 8) | 2;
        let rc = sk_block(bn, n);
        if rc != 0 {
            return rc;
        }
        bn = bn + 1;
        let e = 1;
        while e < g && e < 100000 fuel 100000 {
            t_n = 0;
            rc = sk_block(bn, n);
            if rc != 0 {
                return rc;
            }
            bn = bn + 1;
            e = e + 1;
        }
        t_n = 1;
        t_op[0] = (k << 8) | 3;
        rc = sk_block(bn, n);
        if rc != 0 {
            return rc;
        }
        bn = bn + 1;
        g = g + 1;
    }
    return sk_done(2, t0, gaps);
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn main() -> u64 {
    let mode = rh_num(1, 0);
    rh_inv = 1;
    if mode == 0 {
        rh_inv = rh_num(3, 1);
        return rh_mode0(rh_num(2, 0), rh_num(4, 4));
    }
    if mode == 1 {
        g_mc = rh_num(7, 0);
        return rh_mode1(rh_num(2, 1), rh_num(3, 300), rh_num(4, 6), rh_num(5, 0), rh_num(6, 0));
    }
    if mode == 2 {
        g_mc = rh_num(5, 0);
        return rh_mode2(rh_num(2, 300), rh_num(3, 0), rh_num(4, 0));
    }
    if mode == 3 {
        return rh_mode3(rh_num(2, 0));
    }
    return 2;
}
