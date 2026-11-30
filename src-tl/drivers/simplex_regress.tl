// Scenario regressions for the Simplex voter (src-tl/consensus/simplex.tl),
// each a minimal deterministic repro of a bug the long-horizon DST
// (drivers/simplex_long_dst.tl) found. Build: rt.tl crypto/sha256.tl
// consensus/simplex.tl drivers/simplex_regress.tl. Prints "ok N" or
// "FAIL N" per scenario and exits 1 on any failure (the last scenario
// traps the process on a voter without the view bound):
//   1 a view finalized while certification is pending is left
//   2 certification pending, then a timeout nullify: the view is left once
//     certification answers
//   3 after 70 nullified views (past the view window) the leader proposes
//     on the last notarized view, and the parent check accepts it
//   4 a voter far behind skips ahead on a nullification certificate
//   5 no finalize in an equivocated view
//   6 a restart keeps the anchor and its nullified run
//   7 votes, certificates and seeds at any u64 view are refused, not a trap
//   8 a restart in a new epoch ignores the old epoch's journal records: it
//     re-enters view 1 and votes for the new epoch's view-1 proposal
//   9 a vote SX_W - 1 views ahead (same slot) does not evict the notarized,
//     unfinalized view behind the current one: its votes stay, and a later
//     timeout still retransmits our own vote there
//  10 view 2 both notarized and nullified, then 78 nullified views: a
//     leader that saw only view 2's nullification proposes on view 1, 80
//     views back, and we (anchored at view 2) notarize it
//  11 the same after a journal compaction and a restart: the older anchor
//     and its run come back from the journal
//  12 we never saw view 1's notarization (only its nullification); a
//     proposal on view 1 far outside the window waits, and the fetched
//     notarization of view 1 (a stale certificate) makes it valid
// n = 4, node 0 under test, round-robin leaders (view v: v mod 4).

var rg_ver: u64;
var rg_cert: u64;
var rg_prop: u64;
var rg_fin: u64;
var rg_bad: u64;
// rg_dig's 2048 digests of 32 bytes (also read as seeds), and the genesis.
const RG_DN = 65536;
var rg_d: [u8; 65536];
var rg_g: [u8; 64];

@span(out, 32) fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    rg_prop = view;
    sx_copy(out, rg_dig(mem_add(1000, view)), 32);
    return 1;
}

fn node_verify(parent: u64, digest: u64) -> u64 {
    return rg_ver;
}

fn node_certify(digest: u64) -> u64 {
    return rg_cert;
}

fn node_block(digest: u64, bytes: u64, len: u64) -> u64 {
    return 0;
}

fn node_finalized(digest: u64, epoch: u64, view: u64, cert: u64, certlen: u64) -> u64 {
    rg_fin = mem_inc(rg_fin);
    return 0;
}

fn journal_persist(addr: u64, len: u64) -> u64 {
    return 0;
}

// A digest naming x.
@span(return, 32) fn rg_dig(x: u64) -> u64 {
    let a = mem_sl(bufaddr(rg_d), RG_DN, (x % 2048) * 32, 32);
    mem_put_le64(mem_sl(a, 32, 0, 8), x);
    mem_st8(a, 32, 8, 0x7e);
    return a;
}

// The genesis digest (64 zero bytes; the voter reads its first 32).
@span(return, 32) fn rg_gen() -> u64 {
    return mem_sl(bufaddr(rg_g), 64, 0, 32);
}

// A certificate passed with length 0: sx_on_cert reads none of its bytes,
// the same as passing cert = 0 (which no span proves).
@span(return, 32) fn rg_nocert() -> u64 {
    return rg_gen();
}

// The first n bytes of the digest area, as seeds.
@span(return, n) fn rg_seeds(n: u64) -> u64 {
    return mem_sl(bufaddr(rg_d), RG_DN, 0, n);
}

fn rg_init() -> u64 {
    rg_ver = 1;
    rg_cert = 1;
    rg_prop = 0;
    rg_fin = 0;
    sxv_init(0, 4, 0, 0, 0, 0, 100, rg_gen());
    return 0;
}

// Whether the last handler sent a vote of kind at view v.
fn rg_sent(kind: u64, v: u64) -> u64 {
    let o = 0;
    while o < sx_ob_n fuel SX_OBMAX {
        if sx_ob_kind[o] == kind && sx_ob_view[o] == v {
            return 1;
        }
        o = o + 1;
    }
    return 0;
}

fn rg_report(n: u64, ok: u64) -> u64 {
    if ok == 1 {
        put('o');
        put('k');
    } else {
        put('F');
        put('A');
        put('I');
        put('L');
        rg_bad = mem_inc(rg_bad);
    }
    put(' ');
    put_num(n);
    put(10);
    flush();
    return 0;
}

// View 1's proposal (leader 1, parent genesis) notarized by votes 1, 2, 3.
fn rg_notarize_v1(x: u64) -> u64 {
    sx_on_vote(1, VoteKind.Notarize, 1, 0, 1, 0, rg_dig(x));
    sx_on_vote(2, VoteKind.Notarize, 2, 0, 1, 0, rg_dig(x));
    sx_on_vote(3, VoteKind.Notarize, 3, 0, 1, 0, rg_dig(x));
    return 0;
}

fn sc_fin_pending() -> u64 {
    rg_init();
    rg_cert = 2;
    rg_notarize_v1(11);
    let ok = 1;
    if sx_view[0] != 1 {
        ok = 0;
    }
    sx_on_vote(4, VoteKind.Finalize, 1, 0, 1, 0, rg_dig(11));
    sx_on_vote(5, VoteKind.Finalize, 2, 0, 1, 0, rg_dig(11));
    sx_on_vote(6, VoteKind.Finalize, 3, 0, 1, 0, rg_dig(11));
    sx_on_timeout(300);
    if sx_view[0] < 2 || rg_fin != 1 || sx_deadline[0] < 300 {
        ok = 0;
    }
    return rg_report(1, ok);
}

fn sc_null_then_certify() -> u64 {
    rg_init();
    rg_cert = 2;
    rg_notarize_v1(12);
    sx_on_timeout(150);
    let ok = rg_sent(VoteKind.Nullify, 1);
    rg_cert = 1;
    sx_on_timeout(160);
    if sx_view[0] < 2 {
        ok = 0;
    }
    return rg_report(2, ok);
}

// Views 2 .. last nullified by certificates.
@pre(last <= 4096) fn rg_nullify_to(last: u64) -> u64 {
    let v = 2;
    while v <= last fuel 4096 {
        sx_on_cert(v * 10, VoteKind.Nullify, 0, v, 0, rg_gen(), rg_nocert(), 0);
        v = v + 1;
    }
    return 0;
}

fn sc_long_null_run() -> u64 {
    rg_init();
    rg_notarize_v1(13);
    // View 72 is led by node 0: entering it, it proposes on view 1.
    rg_nullify_to(71);
    let ok = 1;
    if sx_view[0] != 72 || rg_prop != 72 || rg_sent(VoteKind.Notarize, 72) == 0 {
        ok = 0;
    }
    // View 73 (leader 1) on view 1 too, once 72 is nullified.
    sx_on_cert(800, VoteKind.Nullify, 0, 72, 0, rg_gen(), rg_nocert(), 0);
    sx_on_vote(801, VoteKind.Notarize, 1, 0, 73, 1, rg_dig(14));
    if sx_view[0] != 73 || rg_sent(VoteKind.Notarize, 73) == 0 {
        ok = 0;
    }
    return rg_report(3, ok);
}

fn sc_far_null() -> u64 {
    rg_init();
    sx_on_cert(10, VoteKind.Nullify, 0, 200, 0, rg_gen(), rg_nocert(), 0);
    let ok = 1;
    if sx_view[0] != 201 {
        ok = 0;
    }
    return rg_report(4, ok);
}

fn sc_equivocation() -> u64 {
    rg_init();
    // Leader 1 proposes A to us; B is notarized by the others.
    sx_on_vote(1, VoteKind.Notarize, 1, 0, 1, 0, rg_dig(15));
    let ok = rg_sent(VoteKind.Notarize, 1);
    sx_on_cert(2, VoteKind.Notarize, 0, 1, 0, rg_dig(16), rg_nocert(), 0);
    if rg_sent(VoteKind.Finalize, 1) == 1 || sx_view[0] != 2 {
        ok = 0;
    }
    return rg_report(5, ok);
}

fn sc_restore_anchor() -> u64 {
    rg_init();
    rg_notarize_v1(17);
    rg_nullify_to(70);
    sx_restore(900);
    let ok = 1;
    if sx_anc_v[0] != 1 || sx_null_to[0] != 70 || sx_view[0] < 71 {
        ok = 0;
    }
    return rg_report(6, ok);
}

fn sc_huge_view() -> u64 {
    rg_init();
    let top = 18446744073709551615;
    sx_on_vote(1, VoteKind.Nullify, 1, 0, top, 0, rg_gen());
    sx_on_vote(2, VoteKind.Notarize, 2, 0, top - 10, top - 11, rg_dig(18));
    sx_on_cert(3, VoteKind.Finalize, 0, top, top - 1, rg_dig(18), rg_nocert(), 0);
    sx_elector(0, SxElect.V0);
    sx_on_seed(4, top, rg_seeds(SX_SEEDLEN));
    sx_on_cert(5, VoteKind.Notarize, 0, top - 1, 0, rg_dig(18), rg_seeds(2 * SX_SEEDLEN), 2 * SX_SEEDLEN);
    let ok = 1;
    if sx_view[0] != 1 {
        ok = 0;
    }
    return rg_report(7, ok);
}

fn sc_restore_epoch() -> u64 {
    rg_init();
    rg_notarize_v1(19);
    rg_nullify_to(40);
    // the same journal, read back by the voter of epoch 1
    let jl = sx_jlen[0];
    sxv_init(0, 4, 0, 0, 1, 0, 100, rg_gen());
    sx_jlen[0] = jl;
    sx_restore(1000);
    let ok = 1;
    if sx_view[0] != 1 || sx_null_to[0] != 0 || sx_anc_v[0] != 0 {
        ok = 0;
    }
    sx_on_vote(1001, VoteKind.Notarize, 1, 1, 1, 0, rg_dig(20));
    if rg_sent(VoteKind.Notarize, 1) == 0 {
        ok = 0;
    }
    return rg_report(8, ok);
}

fn sc_edge_evict() -> u64 {
    rg_init();
    rg_notarize_v1(21);
    let ok = 1;
    if sx_view[0] != 2 || sxv_slot(1) == SX_W * SX_NI {
        ok = 0;
    }
    // view 65 shares view 1's slot and is 63 views ahead of view 2
    sx_on_vote(10, VoteKind.Nullify, 3, 0, 65, 0, rg_gen());
    let s = sxv_slot(1);
    if s == SX_W * SX_NI || sv_cnotar[s] == 0 || sv_mynotar[s] == 0 {
        ok = 0;
    }
    // stuck in view 2: the first deadline nullifies, the next retransmits
    // view 1's notarize
    sx_on_timeout(200);
    sx_on_timeout(400);
    if rg_sent(VoteKind.Notarize, 1) == 0 {
        ok = 0;
    }
    return rg_report(9, ok);
}

// Views 1 and 2 notarized, view 2 also nullified (both certificates),
// views 3 .. 80 nullified: we sit in view 81 (leader 1), anchored at 2.
fn rg_both_setup() -> u64 {
    rg_init();
    rg_notarize_v1(31);
    sx_on_cert(20, VoteKind.Notarize, 0, 2, 1, rg_dig(32), rg_nocert(), 0);
    sx_on_cert(21, VoteKind.Nullify, 0, 2, 0, rg_gen(), rg_nocert(), 0);
    let v = 3;
    while v <= 80 fuel 128 {
        sx_on_cert(v * 10, VoteKind.Nullify, 0, v, 0, rg_gen(), rg_nocert(), 0);
        v = v + 1;
    }
    return 0;
}

fn sc_both_older_parent() -> u64 {
    rg_both_setup();
    let ok = 1;
    if sx_view[0] != 81 || sx_anc_v[0] != 2 || sx_null_to[0] != 80 {
        ok = 0;
    }
    sx_on_vote(1000, VoteKind.Notarize, 1, 0, 81, 1, rg_dig(33));
    if rg_sent(VoteKind.Notarize, 81) == 0 {
        ok = 0;
    }
    return rg_report(10, ok);
}

fn sc_both_restart() -> u64 {
    rg_both_setup();
    sx_compact(0, mem_sub(sx_view[0], SX_W));
    sx_restore(1000);
    let ok = 1;
    if sx_anc_v[0] != 2 || sx_null_to[0] != 80 || sx_view[0] != 81 {
        ok = 0;
    }
    sx_on_vote(1001, VoteKind.Notarize, 1, 0, 81, 1, rg_dig(34));
    if rg_sent(VoteKind.Notarize, 81) == 0 {
        ok = 0;
    }
    return rg_report(11, ok);
}

fn sc_fetched_older_parent() -> u64 {
    rg_init();
    sx_on_cert(10, VoteKind.Nullify, 0, 1, 0, rg_gen(), rg_nocert(), 0);
    sx_on_cert(20, VoteKind.Notarize, 0, 2, 0, rg_dig(35), rg_nocert(), 0);
    sx_on_cert(21, VoteKind.Nullify, 0, 2, 0, rg_gen(), rg_nocert(), 0);
    let v = 3;
    while v <= 80 fuel 128 {
        sx_on_cert(v * 10, VoteKind.Nullify, 0, v, 0, rg_gen(), rg_nocert(), 0);
        v = v + 1;
    }
    let ok = 1;
    sx_on_vote(1000, VoteKind.Notarize, 1, 0, 81, 1, rg_dig(36));
    if sx_view[0] != 81 || rg_sent(VoteKind.Notarize, 81) == 1 || sx_have_notar(1) == 1 {
        ok = 0;
    }
    sx_on_cert(1010, VoteKind.Notarize, 0, 1, 0, rg_dig(37), rg_nocert(), 0);
    if rg_sent(VoteKind.Notarize, 81) == 0 || sx_have_notar(1) == 0 {
        ok = 0;
    }
    return rg_report(12, ok);
}

fn main() -> u64 {
    sc_fin_pending();
    sc_null_then_certify();
    sc_long_null_run();
    sc_far_null();
    sc_equivocation();
    sc_restore_anchor();
    sc_huge_view();
    sc_restore_epoch();
    sc_edge_evict();
    sc_both_older_parent();
    sc_both_restart();
    sc_fetched_older_parent();
    if rg_bad != 0 {
        return 1;
    }
    return 0;
}
