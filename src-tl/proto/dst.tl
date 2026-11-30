// tl-proto's deterministic simulation test (tl0): the Simplex automaton of
// proto/simplex.tl, unchanged, driven by a simulated network from a seed.
// Nodes know only what they received (kmode 1). The network drops,
// duplicates, delays and reorders messages; honest nodes crash and restart
// (votes persisted, received messages lost) and the byzantine node 3 sends
// random equivocating votes to single nodes. Every run is a pure function of
// its seed. After each finalize vote a node learns, the finalized chains of
// all honest nodes are merged and checked for two blocks at one height; at
// the end the omniscient check of the model checker (kmode 0) runs too.
//
// Progress (liveness) after GST. Each run picks a GST step: from then on
// nothing is dropped, no node crashes (nodes already down come back at
// their down_until), and every message is delivered at its due time, within
// max_delay of its send, before time advances (timeout > 3 * max_delay).
// Let vg be the highest view any honest node had entered at GST, or, if a
// node was still down then, when the last one came back up. Every view
// v in vg + 2 .. nv - 1 whose leader is honest (and that has another
// honest-led view after it within the bound) must end up with one of its
// blocks in the finalized chain, finalized by every honest node itself
// (d_live_fail = 1 otherwise, including runs that hit the step budget). With term length 1, n = 4 and f = 1, any two
// consecutive views include an honest leader, so this bounds the finalized
// height's growth after GST to K = 2 views. vg + 1 is excluded: a node may
// have entered it before GST with its view-vg votes still lost.
//
// Crash bias: in runs with crashes, a node that has just cast a notarize or
// nullify vote crashes right then with probability p_mid / 1000, before its
// finalize for that view can follow. That window is where an unsynced
// journal (M_AMNESIA) loses a vote whose broadcast is already out.

const QCAP = 65536;
const NONE = 18446744073709551615;
var rng: u64;
var q_dst: [u64; QCAP];
var q_src: [u64; QCAP];
var q_kind: [u64; QCAP];
var q_arg: [u64; QCAP];
var q_time: [u64; QCAP];
@capacity(QCAP, drop) var q_n: u64;
var now: u64;
var p_drop: u64;
var p_dup: u64;
@range(40) var max_delay: u64;
var p_crash: u64;
var timeout: u64;
var down_until: [u64; N];
var deadline: [u64; N];
var dfin: [u8; 4400];
@range(MAXB) var ghmark: [u64; MAXB];
var d_viol: u64;
var d_sent: u64;
var d_dropped: u64;
var d_crashes: u64;
var d_mid_crashes: u64;
var p_mid: u64;
var d_fin_height: u64;
var gst: u64;
var gst_view: u64;
var gst_reached: u64;
var d_live_fail: u64;
var d_live_views: u64;
var d_node_h: [u64; N];

// Counters and times saturate at 2^62 instead of overflowing (never reached).
const D_CAP = 4611686018427387904;

fn d_add(a: u64, b: u64) -> u64 {
    if a < D_CAP && b < D_CAP {
        return a + b;
    }
    return D_CAP;
}

fn rnd() -> u64 {
    rng = wadd(rng, 0x9e3779b97f4a7c15);
    let z = rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return rnd() % n;
}

fn enqueue(dst: u64, src: u64, kind: u64, arg: u64) -> u64 {
    let n = q_n;
    if n >= QCAP {
        d_dropped = d_add(d_dropped, 1);
        return 0;
    }
    q_dst[n] = dst;
    q_src[n] = src;
    q_kind[n] = kind;
    q_arg[n] = arg;
    q_time[n] = d_add(d_add(now, 1), below(max_delay));
    q_n = n + 1;
    d_sent = d_add(d_sent, 1);
    return 0;
}

fn send(src: u64, kind: u64, arg: u64) -> u64 {
    let d = 0;
    while d < N fuel N {
        if d != src {
            if below(1000) < p_drop {
                d_dropped = d_add(d_dropped, 1);
            } else {
                enqueue(d, src, kind, arg);
                if below(1000) < p_dup {
                    enqueue(d, src, kind, arg);
                }
            }
        }
        d = d + 1;
    }
    return 0;
}

// Node j learned enough finalize votes for b: merge b's chain into the
// chain every honest node has finalized so far.
fn observe_fin(j: u64, b: u64) -> u64 {
    if j >= N || b >= MAXB {
        return 0;
    }
    kmode = 1;
    kself = j;
    if dfin[j * MAXB + b] == 1 || finalized(b) == 0 {
        return 0;
    }
    dfin[j * MAXB + b] = 1;
    if b_height[b] > d_node_h[j] {
        d_node_h[j] = b_height[b];
    }
    // Forward the finalization certificate (commonware broadcasts it once
    // assembled), so a node that skipped the view learns the finalization.
    let i = 0;
    while i < N fuel N {
        if i != j && k_fin(i, b) == 1 {
            relay(j, i, K_FIN, b);
        }
        i = i + 1;
    }
    kmode = 1;
    kself = j;
    if b_height[b] > d_fin_height {
        d_fin_height = b_height[b];
    }
    let x = b;
    let t = 0;
    while t < VS && x != 0 fuel VS {
        let y = x;
        if y >= MAXB {
            break;
        }
        let hx = b_height[y];
        if ghmark[hx] == 0 {
            ghmark[hx] = y + 1;
        } else if ghmark[hx] != y + 1 {
            d_viol = 1;
        }
        x = b_parent[y];
        t = t + 1;
    }
    return 0;
}

// The next action node j takes, in a fixed priority: finalize/advance on a
// certificate for its view, catch up to a later view, then notarize the
// leader's proposal (as leader: propose on the newest valid parent).
fn pick(j: u64) -> u64 {
    if j >= N {
        return NONE;
    }
    let v = s_view[j];
    let mv = nv;
    if v > mv {
        return NONE;
    }
    let b = v_first[v];
    let e = v_end[v];
    while b < MAXB && b < e fuel MAXB {
        if node_enabled(j, K_FIN, b) == 1 && s_fin[j * VS + v] != b {
            if mutant != M_NULL_AFTER_FIN || s_null[j * VS + v] == 0 {
                return act_id(j, K_FIN, b);
            }
        }
        b = b + 1;
    }
    if node_enabled(j, K_ADV, 0) == 1 {
        return act_id(j, K_ADV, 0);
    }
    // w from nv down to v + 1.
    let t = 0;
    while t < VMAX && t < mv fuel VMAX {
        let w = mv - t;
        if w <= v {
            break;
        }
        if node_enabled(j, K_JUMP, w) == 1 {
            return act_id(j, K_JUMP, w);
        }
        t = t + 1;
    }
    if mutant == M_LEADER_SILENT && j == leader(v) {
        return NONE;
    }
    let lo = v_first[v];
    let c = v_end[v];
    t = 0;
    while t < MAXB && c > lo fuel MAXB {
        c = c - 1;
        if c < MAXB && node_enabled(j, K_NOTAR, c) == 1 {
            return act_id(j, K_NOTAR, c);
        }
        t = t + 1;
    }
    if mutant == M_STALE_VOTE {
        c = v_first[v];
        t = 0;
        while t < MAXB && c > 1 fuel MAXB {
            c = c - 1;
            if c < MAXB && node_enabled(j, K_NOTAR, c) == 1 {
                return act_id(j, K_NOTAR, c);
            }
            t = t + 1;
        }
    }
    return NONE;
}

fn step_node(j: u64, a: u64) -> u64 {
    let nb = nblocks;
    if j >= N || nb == 0 {
        return 0;
    }
    let per = NK * nb;
    let r = a % per;
    let kind = r / nb;
    let arg = r % nb;
    let v = s_view[j];
    node_apply(j, kind, arg);
    if kind == K_NOTAR {
        send(j, K_NOTAR, arg);
    } else if kind == K_NULL {
        send(j, K_NULL, arg);
    } else if kind == K_FIN {
        if v < VS && s_fin[j * VS + v] == arg {
            send(j, K_FIN, arg);
            observe_fin(j, arg);
        }
    }
    if s_view[j] != v {
        deadline[j] = d_add(now, timeout);
        // Forward the certificates that moved it on (commonware broadcasts a
        // notarization, nullification or finalization once it assembles
        // one), so a node that missed a vote is not left a timeout behind.
        let w = v;
        let mv = nv;
        while w <= mv && w < s_view[j] fuel VS {
            relay_view(j, w);
            w = w + 1;
        }
    }
    return 0;
}

// The crash bias: after node j's notarize or nullify in its view v, before
// it finalized v, crash it with probability p_mid / 1000. Returns 1 if it
// crashed.
fn mid_crash(j: u64, kind: u64, v: u64) -> u64 {
    let mv = nv;
    if j >= N || p_mid == 0 || (kind != K_NOTAR && kind != K_NULL) || v > mv {
        return 0;
    }
    if s_fin[j * VS + v] != 0 || below(1000) >= p_mid {
        return 0;
    }
    d_mid_crashes = d_add(d_mid_crashes, 1);
    crash(j);
    return 1;
}

fn drive(j: u64) -> u64 {
    if j >= N {
        return 0;
    }
    let k = 0;
    while k < 64 fuel 64 {
        kmode = 1;
        kself = j;
        let a = pick(j);
        if a == NONE {
            break;
        }
        let v = s_view[j];
        step_node(j, a);
        let nb = nblocks;
        if nb == 0 {
            break;
        }
        if mid_crash(j, (a % (NK * nb)) / nb, v) == 1 {
            break;
        }
        k = k + 1;
    }
    return 0;
}

fn deliver(k: u64) -> u64 {
    let n = q_n;
    if k >= n {
        return 0;
    }
    let j = q_dst[k];
    let src = q_src[k];
    let kind = q_kind[k];
    let arg = q_arg[k];
    let last = n - 1;
    q_n = last;
    q_dst[k] = q_dst[last];
    q_src[k] = q_src[last];
    q_kind[k] = q_kind[last];
    q_arg[k] = q_arg[last];
    q_time[k] = q_time[last];
    if j >= N || src >= N || j == BYZ || now < down_until[j] {
        return 0;
    }
    if kind == K_NOTAR {
        if arg < MAXB {
            r_notar[(j * N + src) * MAXB + arg] = 1;
        }
    } else if kind == K_NULL {
        if arg < VS {
            r_null[(j * N + src) * VS + arg] = 1;
        }
    } else {
        if arg < MAXB {
            r_fin[(j * N + src) * MAXB + arg] = 1;
        }
    }
    drive(j);
    if kind == K_FIN {
        observe_fin(j, arg);
    }
    return 0;
}

// Node j relays the signed votes of src that make up a certificate it holds
// (a certificate is a bundle of 2f+1 signed votes).
fn relay(j: u64, src: u64, kind: u64, arg: u64) -> u64 {
    let d = 0;
    while d < N fuel N {
        if d != j && d != src && below(1000) >= p_drop {
            enqueue(d, src, kind, arg);
        }
        d = d + 1;
    }
    return 0;
}

// Broadcast every certificate node j holds for views up to its own.
fn relay_certs(j: u64) -> u64 {
    if j >= N {
        return 0;
    }
    let sv = s_view[j];
    let mv = nv;
    let w = 1;
    while w <= mv && w <= sv fuel VS {
        relay_view(j, w);
        w = w + 1;
    }
    return 0;
}

// Broadcast the certificates node j holds for view w.
fn relay_view(j: u64, w: u64) -> u64 {
    if j >= N || w > VMAX {
        return 0;
    }
    kmode = 1;
    kself = j;
    if w >= 1 {
        let i = 0;
        if nullified(w) == 1 {
            while i < N fuel N {
                if i != j && k_null(i, w) == 1 {
                    relay(j, i, K_NULL, w);
                }
                i = i + 1;
            }
        }
        let b = v_first[w];
        let e = v_end[w];
        while b < MAXB && b < e fuel MAXB {
            let nb = notarized(b);
            let fb = finalized(b);
            i = 0;
            while i < N fuel N {
                if i != j && nb == 1 && k_notar(i, b) == 1 {
                    relay(j, i, K_NOTAR, b);
                }
                if i != j && fb == 1 && k_fin(i, b) == 1 {
                    relay(j, i, K_FIN, b);
                }
                i = i + 1;
            }
            b = b + 1;
        }
    }
    return 0;
}

// The view timer: nullify the view, rebroadcast every vote cast so far (the
// certificates for entering this view; repairs drops and crashes), re-arm.
fn on_timer(j: u64) -> u64 {
    if j >= N {
        return 0;
    }
    let v = s_view[j];
    deadline[j] = d_add(now, timeout);
    let mv = nv;
    if v > mv {
        return 0;
    }
    kmode = 1;
    kself = j;
    if node_enabled(j, K_NULL, v) == 1 {
        step_node(j, act_id(j, K_NULL, v));
        if mid_crash(j, K_NULL, v) == 1 {
            return 0;
        }
    }
    let w = 1;
    while w <= v fuel VS {
        if s_notar[j * VS + w] != 0 {
            send(j, K_NOTAR, s_notar[j * VS + w]);
        }
        if s_null[j * VS + w] != 0 {
            send(j, K_NULL, w);
        }
        if s_fin[j * VS + w] != 0 {
            send(j, K_FIN, s_fin[j * VS + w]);
        }
        w = w + 1;
    }
    relay_certs(j);
    drive(j);
    return 0;
}

// The byzantine node sends one vote to one honest node: half the time a
// random vote, half the time a vote backing a block some honest node
// notarized (so every split among honest votes can reach a quorum on either
// side, as it can in kmode 0, where node 3 has sent everything).
fn byz_step() -> u64 {
    let dst = below(H);
    let kind = below(3);
    let mv = nv;
    if mv == 0 {
        return 0;
    }
    let v = 1 + rnd() % mv;
    let arg = v;
    if kind != K_NULL {
        let lo = v_first[v];
        let hi = v_end[v];
        if lo < hi {
            let span = hi - lo;
            if span > 0 {
                arg = lo + rnd() % span;
            }
        }
        if below(2) == 0 {
            let h = s_notar[(rnd() % H) * VS + v];
            if h != 0 {
                arg = h;
            }
        }
    }
    enqueue(dst, BYZ, kind, arg);
    return 0;
}

fn crash(j: u64) -> u64 {
    if j >= N {
        return 0;
    }
    d_crashes = d_add(d_crashes, 1);
    down_until[j] = d_add(d_add(now, 1), below(200));
    // The restarted node re-enters its view with a fresh view timer.
    deadline[j] = d_add(down_until[j], timeout);
    let i = 0;
    while i < N fuel N {
        let b = 0;
        let nb = nblocks;
        while b < MAXB && b < nb fuel MAXB {
            r_notar[(j * N + i) * MAXB + b] = 0;
            r_fin[(j * N + i) * MAXB + b] = 0;
            b = b + 1;
        }
        let w = 0;
        while w < VS fuel VS {
            r_null[(j * N + i) * VS + w] = 0;
            w = w + 1;
        }
        i = i + 1;
    }
    if mutant == M_AMNESIA {
        let v = s_view[j];
        if v < VS {
            s_notar[j * VS + v] = 0;
            s_null[j * VS + v] = 0;
            s_fin[j * VS + v] = 0;
        }
    }
    return 0;
}

fn all_done() -> u64 {
    let j = 0;
    while j < H fuel H {
        if s_view[j] <= nv {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// After a run: did every honest-led view in gst_view + 2 .. nv get a block
// into the finalized chain? Sets d_live_fail and counts the views checked.
fn check_progress() -> u64 {
    d_live_fail = 0;
    d_live_views = 0;
    if gst_reached != 2 {
        return 0;
    }
    let gv = gst_view;
    if gv >= VS {
        return 0;
    }
    let v = gv + 2;
    let mv = nv;
    while v < mv fuel VMAX {
        // Only views followed, within the bound, by another honest-led view
        // (v + 1, or v + 2 when v + 1 is byzantine-led): a block of view v
        // may lack a third finalize vote (an honest node that skipped v on
        // a notarization never votes there) and be finalized only as the
        // parent of the next honest-led view's block.
        let tail = 0;
        if leader(v + 1) == BYZ && v + 2 > mv {
            tail = 1;
        }
        if leader(v) != BYZ && tail == 0 {
            d_live_views = d_add(d_live_views, 1);
            // Some block of view v is in the finalized chain (height hv) and
            // every honest node has finalized up to hv itself.
            let ok = 0;
            let h = 1;
            while h < MAXB && ghmark[h] != 0 fuel MAXB {
                let g = ghmark[h];
                if g > 0 && b_view[g - 1] == v {
                    ok = 1;
                    let j = 0;
                    while j < H fuel H {
                        if d_node_h[j] < h {
                            ok = 0;
                        }
                        j = j + 1;
                    }
                }
                h = h + 1;
            }
            if ok == 0 {
                d_live_fail = 1;
            }
        }
        v = v + 1;
    }
    return d_live_fail;
}

// GST: from now on no drops and no crashes.
fn enter_gst() -> u64 {
    p_drop = 0;
    p_crash = 0;
    p_mid = 0;
    gst_reached = 1;
    return 0;
}

// Once after GST, when every honest node is up again: record vg.
fn mark_gst_view() -> u64 {
    let j = 0;
    while j < H fuel H {
        if now < down_until[j] {
            return 0;
        }
        j = j + 1;
    }
    gst_reached = 2;
    gst_view = 0;
    j = 0;
    while j < H fuel H {
        let sv = s_view[j];
        if sv > gst_view {
            gst_view = sv;
        }
        j = j + 1;
    }
    return 0;
}

// One seeded run: returns 1 if any safety check failed (d_live_fail tells
// whether progress after GST failed).
fn dst_run(seed: u64, views: u64, m: u64, max_steps: u64) -> u64 {
    rng = seed;
    if views > VMAX || max_steps > 1073741824 {
        // a configuration the tables or the step fuel cannot hold: halt
        rt_fatal(70);
        return 1;
    }
    proto_setup(views, seed % N, m);
    proto_reset();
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
    while x < 4400 fuel 4400 {
        dfin[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < MAXB fuel MAXB {
        ghmark[x] = 0;
        x = x + 1;
    }
    q_n = 0;
    now = 0;
    d_viol = 0;
    d_fin_height = 0;
    x = 0;
    while x < N fuel N {
        d_node_h[x] = 0;
        x = x + 1;
    }
    let sel = below(4);
    p_drop = 0;
    if sel == 1 {
        p_drop = 50;
    } else if sel == 2 {
        p_drop = 200;
    } else if sel == 3 {
        p_drop = 400;
    }
    p_dup = (rnd() % 2) * 100;
    max_delay = 1 + rnd() % 40;
    p_crash = (rnd() % 3) * 10;
    p_mid = 0;
    if p_crash > 0 {
        p_mid = 250;
    }
    timeout = 3 * max_delay + 10 + rnd() % 60;
    gst = 0;
    if below(2) == 1 {
        gst = below(max_steps / 4);
    }
    gst_view = 0;
    gst_reached = 0;
    if gst == 0 {
        enter_gst();
    }
    let j = 0;
    while j < N fuel N {
        down_until[j] = 0;
        deadline[j] = timeout;
        j = j + 1;
    }
    let step = 0;
    while step < 1073741824 && step < max_steps fuel 1073741824 {
        if all_done() == 1 && q_n == 0 {
            break;
        }
        if step == gst && gst != 0 {
            enter_gst();
        }
        if gst_reached == 1 {
            mark_gst_view();
        }
        j = 0;
        while j < H fuel H {
            if deadline[j] <= now && now >= down_until[j] {
                on_timer(j);
            }
            j = j + 1;
        }
        if below(10000) < p_crash {
            crash(below(H));
        }
        let e = below(100);
        if gst_reached != 0 {
            // After GST the network is synchronous: a message is delivered
            // at its due time (within max_delay of its send), before time
            // moves on; the byzantine node acts when nothing is due.
            let k = 0;
            let due = NONE;
            let qn = q_n;
            while k < qn && due == NONE fuel QCAP {
                if q_time[k] <= now {
                    due = k;
                }
                k = k + 1;
            }
            if due != NONE {
                deliver(due);
            } else if e < 10 {
                byz_step();
            } else {
                now = d_add(now, 1);
            }
        } else if e < 80 && q_n > 0 {
            let qn = q_n;
            if qn > 0 {
                let k = rnd() % qn;
                if q_time[k] <= now {
                    deliver(k);
                } else {
                    now = d_add(now, 1);
                }
            }
        } else if e < 90 {
            byz_step();
        } else {
            now = d_add(d_add(now, 1), below(10));
        }
        step = step + 1;
    }
    check_progress();
    kmode = 0;
    if proto_check() != 0 {
        d_viol = 1;
    }
    return d_viol;
}

@deterministic;
@kinds("outside the node: compares its K_, M_ kinds as numbers");
