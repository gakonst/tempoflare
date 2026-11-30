// DST over the real Simplex voter (src-tl/consensus/simplex.tl), with a
// differential check against the model (src-tl/proto/simplex.tl).
//
// Build: rt.tl proto/simplex.tl proto/mc.tl consensus/simplex.tl
// drivers/simplex_dst.tl. argv: seeds (default 100), views (default 4, at
// most 6), base seed, only mutant (default 99 = all), byzantine (1: node 3
// is byzantine, 0: node 3 is a fourth honest voter), mutants that must be
// caught (default DSX_EXPECT), depth D (default 0: random; D > 0 runs
// every prefix of the first D choices, bounded exhaustive, see dchoice)
// and values per draw (default 2). Prints one line per mutant with its first
// failing seed and code (1..3 a vote the model forbids, 10+ a finalize the
// model would not send, 20+ a bad retransmission, 50/60 crash, 100+v a view
// the model cannot reach), replayable with: simplex_dst 1 <views> <seed> <m>.
//
// The byzantine node 3 sends random votes for any block and view, and when
// an honest node reaches a view it leads, proposes (mostly valid) blocks,
// late to one honest node, sometimes a second conflicting one.
//
// Four voter instances share a simulated network that reorders, delays,
// drops and duplicates votes; honest nodes time out, and crash and restart
// from their journal (sx_restore). Payload digests encode the model's block
// ids (node_propose builds the leader's payload-0 child, as the model's
// honest leader does), so every vote the voter emits maps to a model action.
//
// Differential check (refinement): honest node j's model state runs in
// kmode 1 with exactly the votes voter j received. Each vote voter j emits
// must be enabled for model node j (then it is applied), and each view the
// voter enters must be reachable by the model's advance, finalize or jump
// actions. A crash applies the model's K_CRASH and clears j's knowledge.
// Same schedule -> same votes: a voter vote the model forbids, or a view
// the model cannot reach, is a differential failure. Both read 2f+1
// finalize votes as a notarization (proto/simplex.tl notarized), so the
// harness grants the model nothing.
//
// node_verify and node_certify answer pending (2) one time in four (their
// own generator; counted in pend=): the voter must ask again later and
// never block, and a view whose proposal stays pending times out. Each
// node_verify / node_certify / node_propose also checks the voter's hook
// context (sx_hook_*: epoch, view, parent view, leader; hk= counts them).
//
// Safety: every finalized digest any voter reports (ancestors included)
// must sit on one chain: one block per height across all nodes.
//
// Exit 1 when the protocol fails either check or fewer than the expected
// number of the SXM_N voter mutants are caught. At 200 seeds x 4 views all
// five are caught (SxMutant.NoParentNotar the rarest, ~4% of seeds).

const DSX_EXPECT = 4;
const DQ = 16384;
const DT = 100;

var drng: u64;
var dq_to: [u64; DQ];
var dq_from: [u64; DQ];
var dq_kind: [u64; DQ];
var dq_view: [u64; DQ];
var dq_parent: [u64; DQ];
var dq_blk: [u64; DQ];
@capacity(DQ, drop) var dq_n: u64;
var dnow: u64;
var dbyz: u64;
var d_unsafe: u64;
var d_votes: u64;
var d_fin: u64;
var d_crash: u64;
var d_deliv: u64;
var d_pend: u64;
var d_prng: u64;
var d_finat: [u64; MAXB];
var d_gen: [u8; 64];
var d_byzp: [u64; 64];
@range(64) var d_late_n: u64;
var d_late_to: [u64; 64];
@range(MAXB - 1) var d_late_b: [u64; 64];

fn drnd() -> u64 {
    drng = wadd(drng, 0x9e3779b97f4a7c15);
    let z = drng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// Exhaustive mode (argv 7 = depth D > 0): the first D choices of a run
// are enumerated instead of drawn, depth first by replay from the start
// (no state is copied: each run starts over and follows the prefix), the
// rest drawn from the seed as before. A step's action (deliver, timeouts,
// a byzantine step, a crash) is one choice of 4; any other draw below n
// is one of dx_b values spread over [0, n) (0 and n - 1 at dx_b 2: both
// sides of every threshold the harness tests).
const DXD = 40;
var dx_on: u64;
var dx_b: u64;
var dx_d: u64;
var dx_pos: u64;
var dx_len: u64;
var dx_v: [u64; DXD];
var dx_n: [u64; DXD];

fn dchoice(m: u64) -> u64 {
    if m == 0 {
        rt_fatal(70);
        return 0;
    }
    if dx_pos >= dx_d {
        return drnd() % m;
    }
    let p = dx_pos;
    if p >= DXD {
        // dx_d <= DXD (main clamps it)
        rt_fatal(70);
        return 0;
    }
    let c = 0;
    if p < dx_len {
        c = dx_v[p];
    }
    dx_v[p] = c;
    dx_n[p] = m;
    dx_pos = p + 1;
    return c;
}

// The next prefix after a run (dx_pos choices made); 0 when every prefix
// of depth dx_d was run.
fn dx_next() -> u64 {
    let i = dx_pos;
    if i > DXD {
        rt_fatal(70);
        return 0;
    }
    while i > 0 fuel DXD {
        i = i - 1;
        let nx = mem_inc(dx_v[i]);
        if nx < dx_n[i] {
            dx_v[i] = nx;
            dx_len = i + 1;
            return 1;
        }
    }
    return 0;
}

fn dbelow(n: u64) -> u64 {
    if dx_on == 1 && n > 1 && dx_pos < dx_d {
        let m = n;
        if m > dx_b {
            m = dx_b;
        }
        if m < 2 {
            // n > 1 and dx_b >= 2 (main raises it)
            rt_fatal(70);
            return 0;
        }
        let c = dchoice(m);
        return wmul(c, n - 1) / (m - 1);
    }
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    return drnd() % n;
}




// A block drawn from [lo, hi) (dbelow(hi - lo) above lo): one of the
// model's (halts otherwise, as the index would trap).
fn dblk(lo: u64, hi: u64) -> u64 {
    let b = mem_add(lo, dbelow(mem_sub(hi, lo)));
    if b >= MAXB {
        rt_fatal(70);
        return 0;
    }
    return b;
}



// --- hooks -------------------------------------------------------------------


@span(parent, 32, out, 32) fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    if sx_me[sx_inst] != mem_add(view, loff) % N {
        diff_fail(71);
    }
    dhook(view, bview(blk_of(parent)), sx_me[sx_inst]);
    if view > dviews {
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

// Pending answers (2) come from their own generator, so the schedule's
// random stream does not depend on how often the voter asks again.
fn dpending() -> u64 {
    d_prng = wadd(d_prng, 0x9e3779b97f4a7c15);
    let z = d_prng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    z = z ^ (z >> 31);
    if z % 4 == 0 {
        d_pend = mem_inc(d_pend);
        return 1;
    }
    return 0;
}

@span(parent, 32, digest, 32) fn node_verify(parent: u64, digest: u64) -> u64 {
    let bv = blk_of(digest);
    if bv != 0 && bv < nblocks {
        dhook(b_view[bv], bview(blk_of(parent)), (b_view[bv] + loff) % N);
    }
    if dpending() == 1 {
        return 2;
    }
    let b = blk_of(digest);
    if b == 0 || b >= nblocks || b_parent[b] != blk_of(parent) {
        return 0;
    }
    return 1;
}

@span(digest, 32) fn node_certify(digest: u64) -> u64 {
    let bc = blk_of(digest);
    if bc != 0 && bc < nblocks {
        dhook(b_view[bc], b_view[b_parent[bc]], (b_view[bc] + loff) % N);
    }
    if dpending() == 1 {
        return 2;
    }
    return 1;
}

fn node_block(digest: u64, bytes: u64, len: u64) -> u64 {
    return 0;
}

// Safety oracle: b and its ancestors must agree with every earlier report.
@span(digest, 32, cert, certlen) fn node_finalized(digest: u64, epoch: u64, view: u64, cert: u64, certlen: u64) -> u64 {
    d_fin = mem_inc(d_fin);
    let x = blk_of(digest);
    if x >= nblocks || b_view[x] != view {
        d_unsafe = mem_inc(d_unsafe);
        return 0;
    }
    // a chain of at most VMAX + 1 blocks (one per height)
    let g = 0;
    while g < VS && x != 0 fuel VS {
        g = g + 1;
        let h = b_height[x];
        if d_finat[h] == 0 {
            d_finat[h] = x + 1;
        } else if d_finat[h] != x + 1 {
            d_unsafe = mem_inc(d_unsafe);
            return 0;
        }
        x = b_parent[x];
    }
    if x != 0 {
        rt_fatal(70);
    }
    return 0;
}

fn journal_persist(addr: u64, len: u64) -> u64 {
    return 0;
}

// --- network -----------------------------------------------------------------

fn denq(to: u64, from: u64, kind: u64, v: u64, parent: u64, blk: u64) -> u64 {
    if dq_n >= DQ {
        return 0;
    }
    dq_to[dq_n] = to;
    dq_from[dq_n] = from;
    dq_kind[dq_n] = kind;
    dq_view[dq_n] = v;
    dq_parent[dq_n] = parent;
    dq_blk[dq_n] = blk;
    dq_n = dq_n + 1;
    return 0;
}

fn dbroadcast(from: u64, kind: u64, v: u64, parent: u64, blk: u64) -> u64 {
    d_votes = mem_inc(d_votes);
    let j = 0;
    while j < 4 fuel 4 {
        if j != from {
            denq(j, from, kind, v, parent, blk);
        }
        j = j + 1;
    }
    return 0;
}




// Check voter j's outbound votes against model node j, then send them.
@pre(j < N) fn dprocess(j: u64) -> u64 {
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
        if v <= dviews && sx_ob_re[o] == 1 {
            // A retransmission must repeat a vote in model j's journal.
            if j < H {
                let bad = 0;
                if kind == VoteKind.Notarize && s_notar[j * VS + v] != b {
                    bad = 1;
                } else if kind == VoteKind.Nullify && s_null[j * VS + v] != 1 {
                    bad = 1;
                } else if kind == VoteKind.Finalize && s_fin[j * VS + v] != b {
                    bad = 1;
                }
                if bad == 1 {
                    diff_fail(20 + kind);
                }
            }
            dbroadcast(j, kind, v, sx_ob_parent[o], b);
        } else if v <= dviews {
            if j < H && (dbyz == 1 || j < 3) {
                model_reach(j, v);
                let mk = K_NOTAR;
                let arg = b;
                if kind == VoteKind.Nullify {
                    mk = K_NULL;
                    arg = v;
                } else if kind == VoteKind.Finalize {
                    mk = K_FIN;
                }
                if s_view[j] != v || node_enabled(j, mk, arg) == 0 {
                    diff_fail(kind + 1);
                } else {
                    node_apply(j, mk, arg);
                    // The vote must be in the model's journal too (the model
                    // drops a finalize after a nullify instead of sending it).
                    if kind == VoteKind.Finalize && s_fin[j * VS + v] != b {
                        diff_fail(10 + kind);
                    }
                }
            }
            dbroadcast(j, kind, v, sx_ob_parent[o], b);
        }
        o = o + 1;
    }
    if j < H {
        model_reach(j, sx_view[j]);
    }
    dbyz_react(j);
    return 0;
}

// Byzantine leader: when an honest node reaches a view node 3 leads, node 3
// proposes a random block of that view (any parent, payload 0 or 1) to all
// three honest nodes (delivered in random order, so some time out first),
// and sometimes a second, conflicting block to one of them.
@pre(j < N) fn dbyz_react(j: u64) -> u64 {
    let v = sx_view[j];
    if dbyz == 0 || j >= 3 || v > dviews || (v + loff) % N != BYZ || d_byzp[v] != 0 {
        return 0;
    }
    let b = dblk(v_first[v], v_end[v]);
    if dbelow(4) != 0 {
        // Mostly a valid proposal (j's parent, either payload).
        sx_select(j);
        let pv = sx_pick_parent(v);
        if pv < v {
            let pd = sx_notarized_dig(pv);
            if pd != 0 {
                let p = blk_of(dsx_dig(pd));
                let c = v_first[v];
                let ce = v_end[v];
                let pay = dbelow(2);
                while c < ce fuel MAXB {
                    if b_parent[c] == p && b_payload[c] == pay {
                        b = c;
                    }
                    c = c + 1;
                }
            }
        }
    }
    d_byzp[v] = b;
    let late = dbelow(3);
    let i = 0;
    while i < 3 fuel 3 {
        if i == late && d_late_n < 64 {
            d_late_to[d_late_n] = i;
            d_late_b[d_late_n] = b;
            d_late_n = d_late_n + 1;
        } else {
            denq(i, 3, VoteKind.Notarize, v, b_view[b_parent[b]], b);
        }
        i = i + 1;
    }
    if dbelow(4) == 0 {
        let c = dblk(v_first[v], v_end[v]);
        denq(dbelow(3), 3, VoteKind.Notarize, v, b_view[b_parent[c]], c);
    }
    return 0;
}

fn ddeliver(k: u64) -> u64 {
    if k >= DQ {
        rt_fatal(70);
        return 0;
    }
    let j = dq_to[k];
    let from = dq_from[k];
    let kind = VoteKind(dq_kind[k]);
    let v = dq_view[k];
    let parent = dq_parent[k];
    let b = dq_blk[k];
    if dbelow(100) >= 10 {
        if dq_n == 0 {
            // dq_n > 0 here (dst_one delivers only from a nonempty queue)
            rt_fatal(70);
            return 0;
        }
        dq_n = dq_n - 1;
        dq_to[k] = dq_to[dq_n];
        dq_from[k] = dq_from[dq_n];
        dq_kind[k] = dq_kind[dq_n];
        dq_view[k] = dq_view[dq_n];
        dq_parent[k] = dq_parent[dq_n];
        dq_blk[k] = dq_blk[dq_n];
    }
    if dbelow(100) < 5 {
        return 0;
    }
    if j == 3 && dbyz == 1 {
        return 0;
    }
    d_deliv = mem_inc(d_deliv);
    if j < H {
        // a queued vote's sender is a node and its block and view the
        // model's (denq's callers)
        if from >= N || b >= MAXB || v >= VS {
            rt_fatal(70);
            return 0;
        }
        if kind == VoteKind.Notarize {
            r_notar[(j * N + from) * MAXB + b] = 1;
        } else if kind == VoteKind.Nullify {
            r_null[(j * N + from) * VS + v] = 1;
        } else {
            r_fin[(j * N + from) * MAXB + b] = 1;
        }
    }
    sx_select(j);
    if j >= N {
        // sx_select halted already
        return 0;
    }
    sx_on_vote(dnow, kind, from, 0, v, parent, dig_of(b));
    dprocess(j);
    return 0;
}

fn dtimeouts() -> u64 {
    dnow = mem_add(mem_inc(dnow), dbelow(DT / 2));
    // Late byzantine proposals go out after some time passed.
    if d_late_n > 0 && dbelow(3) == 0 {
        let i = 0;
        while i < d_late_n fuel 64 {
            let b = d_late_b[i];
            denq(d_late_to[i], 3, VoteKind.Notarize, b_view[b], b_view[b_parent[b]], b);
            i = i + 1;
        }
        d_late_n = 0;
    }
    let j = 0;
    while j < 4 fuel 4 {
        if j < 3 || dbyz == 0 {
            sx_select(j);
            sx_on_timeout(dnow);
            dprocess(j);
        }
        j = j + 1;
    }
    return 0;
}

// Byzantine node 3: a random vote (any block, any view) to a random node.
fn dbyz_step() -> u64 {
    let to = dbelow(3);
    let k = dbelow(3);
    let b = dblk(1, nblocks);
    if dbelow(2) == 0 {
        // A proposal in a view node 3 leads, when it leads one.
        let w = 1;
        while w <= dviews fuel VS {
            if (w + loff) % N == BYZ && dbelow(2) == 0 {
                k = VoteKind.Notarize;
                b = dblk(v_first[w], v_end[w]);
            }
            w = w + 1;
        }
    }
    let v = b_view[b];
    if k == VoteKind.Nullify {
        v = mem_inc(dbelow(dviews));
    }
    denq(to, 3, k, v, b_view[b_parent[b]], b);
    return 0;
}

fn dcrash() -> u64 {
    let j = dbelow(3);
    d_crash = mem_inc(d_crash);
    sx_select(j);
    if j >= N {
        // sx_select halted already
        return 0;
    }
    sx_restore(dnow);
    kmode = 1;
    kself = j;
    if node_enabled(j, K_CRASH, 0) == 1 {
        node_apply(j, K_CRASH, 0);
    } else {
        diff_fail(50);
    }
    // The voter's journal keeps its anchor (the last notarized view and the
    // nullified run after it, from certificates it held): the model node
    // keeps the votes behind those certificates, and may advance through
    // the views they let it leave.
    let anc = blk_of(mem_sl(sx_anc_dig_m(), SX_IDN, j * 32, 32));
    let i = 0;
    while i < N fuel N {
        let b = 0;
        while b < MAXB fuel MAXB {
            if b != anc || sx_anc_v[j] == 0 {
                r_notar[(j * N + i) * MAXB + b] = 0;
                r_fin[(j * N + i) * MAXB + b] = 0;
            }
            b = b + 1;
        }
        let w = 0;
        while w < VS fuel VS {
            if w <= sx_anc_v[j] || w > sx_null_to[j] {
                r_null[(j * N + i) * VS + w] = 0;
            }
            w = w + 1;
        }
        i = i + 1;
    }
    model_reach(j, sx_view[j]);
    if s_view[j] != sx_view[j] && sx_view[j] <= dviews {
        diff_fail(60);
    }
    return 0;
}

@pre(views <= VMAX && steps <= 1048576) fn dst_one(seed: u64, views: u64, m: u64, steps: u64) -> u64 {
    drng = seed;
    d_prng = seed ^ 0x5bd1e9955bd1e995;
    dviews = views;
    sx_mutant = m;
    proto_setup(views, seed % 4, 0);
    proto_reset();
    crash_max = 1000;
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
    while x < MAXB fuel MAXB {
        d_finat[x] = 0;
        x = x + 1;
    }
    dq_n = 0;
    d_late_n = 0;
    dnow = 0;
    x = 0;
    while x < 64 fuel 64 {
        d_byzp[x] = 0;
        x = x + 1;
    }
    d_diff = 0;
    d_unsafe = 0;
    let gen = mem_sl(bufaddr(d_gen), 64, 0, 32);
    sx_copy(gen, dig_of(0), 32);
    let j = 0;
    while j < 4 fuel 4 {
        sxv_init(j, 4, j, 0, 0, seed % 4, DT, gen);
        j = j + 1;
    }
    j = 0;
    while j < 4 fuel 4 {
        sx_select(j);
        sx_on_timeout(0);
        dprocess(j);
        j = j + 1;
    }
    let crashes = 0;
    let st = 0;
    while st < steps fuel 1048576 {
        st = st + 1;
        let r = 0;
        if dx_on == 1 && dx_pos < dx_d {
            // deliver, timeouts, a byzantine step, a crash
            r = 30;
            let a = dchoice(4);
            if a == 1 {
                r = 14;
            } else if a == 2 {
                r = 29;
            } else if a == 3 {
                r = 0;
            }
        } else {
            r = dbelow(1000);
        }
        if r < 2 && crashes < 2 {
            crashes = crashes + 1;
            dcrash();
        } else if r < 15 || dq_n == 0 {
            dtimeouts();
        } else if r < 30 && dbyz == 1 {
            dbyz_step();
        } else {
            ddeliver(dbelow(dq_n));
        }
        if sx_view[0] > views && sx_view[1] > views && sx_view[2] > views {
            break;
        }
    }
    if d_diff != 0 || d_unsafe != 0 {
        return 1;
    }
    return 0;
}

fn darg(i: u64, dflt: u64) -> u64 {
    if argc() <= i {
        return dflt;
    }
    let n = sys_argv_raw(i);
    if n > 24 {
        rt_fatal(70);
        return 0;
    }
    let v = 0;
    let k = 0;
    while k < n fuel 24 {
        if v > 1844674407370955161 {
            rt_fatal(70);
            return 0;
        }
        v = mem_sub(mem_add(v * 10, sys_arg[k]), '0');
        k = k + 1;
    }
    return v;
}

fn put_str8(w: u64) -> u64 {
    put_word(w);
    return 0;
}

fn main() -> u64 {
    let seeds = darg(1, 100);
    let views = darg(2, 4);
    if views > VMAX {
        // at most 6 views (the model's VMAX)
        rt_fatal(70);
        return 0;
    }
    let base = darg(3, 1592590336);
    let only = darg(4, 99);
    dbyz = darg(5, 1);
    let expect = darg(6, DSX_EXPECT);
    dx_d = darg(7, 0);
    dx_b = darg(8, 2);
    if dx_d > DXD {
        dx_d = DXD;
    }
    if dx_d > 0 {
        dx_on = 1;
    }
    if dx_b < 2 {
        dx_b = 2;
    }
    let caught = 0;
    let honest_bad = 0;
    let m = 0;
    while m <= SXM_N fuel 16 {
        if only == 99 || only == m {
            let bad = 0;
            let first = DNONE;
            let code = 0;
            d_fin = 0;
            d_votes = 0;
            d_crash = 0;
            d_deliv = 0;
            d_pend = 0;
            d_hook = 0;
            let s = 0;
            dx_len = 0;
            let more = 1;
            let it = 0;
            while it < 1073741824 && more == 1 && (s < seeds || dx_on == 1) fuel 1073741824 {
                it = it + 1;
                dx_pos = 0;
                let sd = mem_add(base, s);
                if dx_on == 1 {
                    sd = base;
                }
                let one = dst_one(sd, views, m, 20000);
                if dx_on == 1 {
                    more = dx_next();
                }
                if one == 1 {
                    bad = mem_inc(bad);
                    if first == DNONE {
                        first = mem_add(base, s);
                        code = d_first_diff;
                        if d_diff == 0 {
                            code = 999;
                        }
                    }
                }
                s = mem_inc(s);
            }
            if more == 1 && (s < seeds || dx_on == 1) {
                // out of fuel
                rt_fatal(70);
            }
            put('m'); put_num(m); put(' ');
            put_word(0x203d646162); put_num(bad); put('/'); put_num(s);
            put(' '); put('f'); put('i'); put('n'); put('='); put_num(d_fin);
            put(' '); put('v'); put('o'); put('t'); put('e'); put('s'); put('='); put_num(d_votes);
            put(' '); put('d'); put('e'); put('l'); put('='); put_num(d_deliv);
            put(' '); put('c'); put('r'); put('a'); put('s'); put('h'); put('='); put_num(d_crash);
            put(' '); put('p'); put('e'); put('n'); put('d'); put('='); put_num(d_pend);
            put(' '); put('h'); put('k'); put('='); put_num(d_hook);
            if first != DNONE {
                put(' '); put('s'); put('e'); put('e'); put('d'); put('='); put_num(first);
                put(' '); put('c'); put('o'); put('d'); put('e'); put('='); put_num(code);
            }
            put(10);
            if m == 0 {
                honest_bad = bad;
            } else if bad > 0 {
                caught = mem_inc(caught);
            }
        }
        m = m + 1;
    }
    put('c'); put('a'); put('u'); put('g'); put('h'); put('t'); put(' '); put_num(caught);
    put(10);
    flush();
    if honest_bad != 0 {
        return 1;
    }
    if only == 99 && caught < expect {
        return 1;
    }
    return 0;
}
