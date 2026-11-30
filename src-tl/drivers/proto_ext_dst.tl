// DST and oracle driver for the Simplex coverage extension (built from
// rt.tl proto/simplex_ext.tl proto/mc.tl proto/simplex_oracle.tl
// drivers/proto_ext_dst.tl).
//
// The simulation is proto/dst.tl's (seeded network that drops, duplicates,
// delays and reorders; honest crashes with persisted votes; byzantine
// identities sending random equivocating votes to single nodes), adapted to
// simplex_ext.tl: votes carry their epoch, nodes enter epoch 1 on a finalized
// boundary, and Tempo's skip policy (SkipPolicy::Enabled, budget =
// participants) is implemented: on entering a view whose leader it has not
// heard from for skip_to while it has heard a quorum, and when a notarized
// block of its view fails certification, a node nullifies at once instead of
// waiting for its timer, while fewer than 4 terms were skipped since its last
// finalization. In a silent run the byzantine identities send nothing.
//
// argv: mode (0 DST sweep, 1 oracle against oracle-simplex over a pipe),
// seeds (200), views (4), base seed (0x5eed0000), cfg (99 = all for mode 0;
// mode 1 uses 0 or 2), only mutant (99). Configurations are proto_ext_mc's.
// Mode 0 prints one line per (cfg, mutant) and the first failing seed, and
// exits 1 if the protocol fails. Mode 1 writes the oracle protocol on stdout,
// reads replies on stdin and reports on stderr (see simplex_oracle.tl).

const QCAP = 65536;
const NONE = 18446744073709551615;
// Honest identities never equivocate; only byzantine ones are checked.
const BYZ_ANY = 99;
var rng: u64;
@range(H - 1) var q_dst: [u64; QCAP];
@range(NI - 1) var q_src: [u64; QCAP];
@range(2) var q_kind: [u64; QCAP];
@range(MAXB - 1) var q_arg: [u64; QCAP];
var q_time: [u64; QCAP];
@capacity(QCAP, drop) var q_n: u64;
var now: u64;
var p_drop: u64;
var p_dup: u64;
var max_delay: u64;
var p_crash: u64;
var timeout: u64;
var skip_to: u64;
var silent: u64;
var down_until: [u64; H];
var deadline: [u64; H];
var heard: [u64; 16];
var blocked: [u64; 16];
var skips: [u64; H];
var skipv: [u64; H];
var dfin: [u8; 3300];
var ghmark: [u64; 32];
var d_viol: u64;
var d_sent: u64;
var d_dropped: u64;
var d_crashes: u64;
var d_fin_height: u64;
var d_skips: u64;
var d_timers: u64;
var d_blocks: u64;

fn rnd() -> u64 {
    rng = wadd(rng, 0x9e3779b97f4a7c15);
    let z = rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn below(n: u64) -> u64 {
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    return rnd() % n;
}

// Counters and times add with or_add (a sum past 2^62 halts; never reached).
@pre(dst < H && src < NI && kind <= 2 && arg < MAXB)
fn enqueue(dst: u64, src: u64, kind: u64, arg: u64) -> u64 {
    let n = q_n;
    if n >= QCAP {
        d_dropped = or_add(d_dropped, 1);
        return 0;
    }
    q_dst[n] = dst;
    q_src[n] = src;
    q_kind[n] = kind;
    q_arg[n] = arg;
    q_time[n] = or_add(or_add(now, 1), below(max_delay));
    q_n = n + 1;
    d_sent = or_add(d_sent, 1);
    return 0;
}

// Broadcast to the honest nodes (byzantine identities ignore messages).
@pre(src < H && kind <= 2 && arg < MAXB) fn send(src: u64, kind: u64, arg: u64) -> u64 {
    let d = 0;
    while d < H fuel H {
        if d != src {
            if below(1000) < p_drop {
                d_dropped = or_add(d_dropped, 1);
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
// chain every honest node has finalized so far in b's epoch.
@pre(j < H && b < MAXB) fn observe_fin(j: u64, b: u64) -> u64 {
    kmode = 1;
    kself = j;
    if dfin[j * MAXB + b] == 1 || finalized(b) == 0 {
        return 0;
    }
    dfin[j * MAXB + b] = 1;
    let e = b_epoch[b];
    let ah = b_height[b] + e * x_bound;
    if ah > d_fin_height {
        d_fin_height = ah;
    }
    skips[j] = 0;
    let g = e_gen[e];
    let x = b;
    let t = 0;
    while t < 16 && x != g fuel 16 {
        let y = x;
        if y < MAXB {
            let hx = e * 16 + b_height[y];
            if ghmark[hx] == 0 {
                ghmark[hx] = b_content[y] + 1;
            } else if ghmark[hx] != b_content[y] + 1 {
                d_viol = 1;
            }
            if cert_ok(y) == 0 {
                d_viol = 1;
            }
            x = b_parent[y];
        } else {
            rt_fatal(70);
        }
        t = t + 1;
    }
    if x != g {
        // the chain did not reach the genesis within 16 blocks: halt
        rt_fatal(70);
    }
    return 0;
}

@pre(j < H) fn skip_ok(j: u64) -> u64 {
    if skips[j] >= 4 {
        return 0;
    }
    return 1;
}

// The leader of j's view is inactive: not heard from within skip_to while a
// quorum was (commonware batcher is_active, fail-open below a quorum). As in
// commonware, a participant never heard from since start counts as inactive
// at once; heard holds the receive time + 1, 0 for never.
@pre(j < H && i < NI) fn recent(j: u64, i: u64) -> u64 {
    if i == j {
        return 1;
    }
    if blocked[j * NI + i] == 1 {
        return 0;
    }
    let h = heard[j * NI + i];
    if h != 0 && or_add(h - 1, skip_to) > now {
        return 1;
    }
    return 0;
}

@pre(j < H) fn leader_idle(j: u64) -> u64 {
    let e = s_ep[j];
    let l = leader(e, s_view[j]);
    if l >= NI {
        rt_fatal(70);
        return 0;
    }
    if recent(j, l) == 1 {
        return 0;
    }
    let c = 0;
    let i = 0;
    while i < NI fuel NI {
        if counts(e, i) == 1 && recent(j, i) == 1 {
            c = or_add(c, 1);
        }
        i = i + 1;
    }
    if c >= 3 {
        return 1;
    }
    return 0;
}

// Only called for a view <= nv (the guard halts otherwise).
@pre(j < H) fn cert_failed(j: u64) -> u64 {
    let e = s_ep[j];
    let v = s_view[j];
    if v > VMAX {
        rt_fatal(70);
        return 0;
    }
    let b = ev_first[e * VS + v];
    let be = ev_end[e * VS + v];
    while b < be fuel MAXB {
        if cert_ok(b) == 0 && notarized(b) == 1 {
            return 1;
        }
        b = b + 1;
    }
    return 0;
}

// The next action node j takes, in a fixed priority: enter the next epoch,
// finalize/advance on a certificate for its view, catch up to a later view,
// nullify at once on a failed certification (skip policy), notarize the
// leader's proposal (as leader: propose on the newest valid parent), then a
// late finalize for an earlier view.
@pre(j < H) fn pick(j: u64) -> u64 {
    let e = s_ep[j];
    let v = s_view[j];
    let n = nv;
    let b = 0;
    if x_ne == 2 && e == 0 {
        b = ev_first[0];
        let be = ev_end[n];
        while b < be fuel MAXB {
            if node_enabled(j, K_EPOCH, b) == 1 {
                return act_id(j, K_EPOCH, b);
            }
            b = b + 1;
        }
    }
    if v > n {
        return NONE;
    }
    let s = (j * NE + e) * VS;
    b = ev_first[e * VS + v];
    let be = ev_end[e * VS + v];
    while b < be fuel MAXB {
        if node_enabled(j, K_FIN, b) == 1 && s_fin[s + v] != b {
            if mutant != M_NULL_AFTER_FIN || s_null[s + v] == 0 {
                return act_id(j, K_FIN, b);
            }
        }
        b = b + 1;
    }
    // w from nv down to 1.
    let t = 0;
    while t < n fuel VMAX {
        let w = n - t;
        if node_enabled(j, K_ADV, w) == 1 {
            return act_id(j, K_ADV, w);
        }
        t = t + 1;
    }
    // w from nv down to v + 1.
    t = 0;
    while t < n fuel VMAX {
        let w = n - t;
        if w <= v {
            break;
        }
        if node_enabled(j, K_JUMP, w) == 1 {
            return act_id(j, K_JUMP, w);
        }
        t = t + 1;
    }
    if s_null[s + v] == 0 && skipv[j] == v {
        skipv[j] = 0;
        return act_id(j, K_NULL, v);
    }
    let l = leader(e, v);
    if s_null[s + v] == 0 && l != j && skip_ok(j) == 1 && k_null(e, l, v) == 1 {
        skips[j] = or_add(skips[j], 1);
        d_skips = or_add(d_skips, 1);
        return act_id(j, K_NULL, v);
    }
    if s_null[s + v] == 0 && skip_ok(j) == 1 && cert_failed(j) == 1 {
        skips[j] = or_add(skips[j], 1);
        d_skips = or_add(d_skips, 1);
        return act_id(j, K_NULL, v);
    }
    // c from ev_end - 1 down to ev_first.
    let lo = ev_first[e * VS + v];
    let c = ev_end[e * VS + v];
    t = 0;
    while t < MAXB && c > lo fuel MAXB {
        c = c - 1;
        if c < MAXB {
            if node_enabled(j, K_NOTAR, c) == 1 {
                return act_id(j, K_NOTAR, c);
            }
        } else {
            rt_fatal(70);
        }
        t = t + 1;
    }
    let w = 1;
    while w < v fuel VMAX {
        b = ev_first[e * VS + w];
        let we = ev_end[e * VS + w];
        while b < we fuel MAXB {
            if node_enabled(j, K_FIN, b) == 1 {
                return act_id(j, K_FIN, b);
            }
            b = b + 1;
        }
        w = w + 1;
    }
    return NONE;
}

@pre(j < H) fn on_enter(j: u64) -> u64 {
    deadline[j] = or_add(now, timeout);
    kmode = 1;
    kself = j;
    let n = nv;
    if s_view[j] <= n && skip_ok(j) == 1 && leader_idle(j) == 1 {
        skips[j] = or_add(skips[j], 1);
        d_skips = or_add(d_skips, 1);
        skipv[j] = s_view[j];
    }
    return 0;
}

@pre(j < H) fn step_node(j: u64, a: u64) -> u64 {
    let nb = nblocks;
    if nb == 0 {
        rt_fatal(70);
        return 0;
    }
    let per = NK * nb;
    let r = a % per;
    let kind = r / nb;
    let arg = r % nb;
    let e = s_ep[j];
    let v = s_view[j];
    let s = (j * NE + e) * VS;
    let fb = 0;
    if kind == K_FIN {
        fb = s_fin[s + b_view[arg]];
    }
    node_apply(j, kind, arg);
    if kind == K_NOTAR {
        send(j, K_NOTAR, arg);
        or_emit(j, K_NOTAR, arg);
    } else if kind == K_NULL {
        // a nullify's arg is a view
        if arg < VS {
            send(j, K_NULL, e * VS + arg);
        } else {
            rt_fatal(70);
        }
        or_emit(j, K_NULL, arg);
    } else if kind == K_FIN {
        if fb == 0 && s_fin[s + b_view[arg]] == arg {
            send(j, K_FIN, arg);
            or_emit(j, K_FIN, arg);
            observe_fin(j, arg);
        }
    }
    if s_view[j] != v || s_ep[j] != e {
        on_enter(j);
    }
    return 0;
}

@pre(j < H) fn drive(j: u64) -> u64 {
    let k = 0;
    while k < 64 fuel 64 {
        kmode = 1;
        kself = j;
        let a = pick(j);
        if a == NONE {
            break;
        }
        step_node(j, a);
        k = k + 1;
    }
    return 0;
}

// The vote of src that j receives conflicts with one j holds from src: a
// second notarize or finalize for another block at the same view, or a
// finalize and a nullify at one view (commonware's ConflictingNotarize,
// ConflictingFinalize and NullifyFinalize evidence, after which it blocks
// the peer and drops its messages).
@pre(j < H && src < NI && arg < MAXB)
fn equivocates(j: u64, src: u64, kind: u64, arg: u64) -> u64 {
    if src < H && src != BYZ_ANY {
        return 0;
    }
    let base = (j * NI + src) * MAXB;
    let nb = (j * NI + src) * NE * VS;
    if kind == K_NULL {
        let e = arg / VS;
        let w = arg % VS;
        let n = nv;
        if w == 0 || w > n {
            return 0;
        }
        if e >= NE {
            // a nullify's arg is e * VS + view (deliver checks it)
            rt_fatal(70);
            return 0;
        }
        let b = ev_first[e * VS + w];
        let be = ev_end[e * VS + w];
        while b < be fuel MAXB {
            if r_fin[base + b] == 1 {
                return 1;
            }
            b = b + 1;
        }
        return 0;
    }
    let e = b_epoch[arg];
    let w = b_view[arg];
    let b = ev_first[e * VS + w];
    let be = ev_end[e * VS + w];
    while b < be fuel MAXB {
        if b != arg {
            if kind == K_NOTAR && r_notar[base + b] == 1 {
                return 1;
            }
            if kind == K_FIN && r_fin[base + b] == 1 {
                return 1;
            }
        }
        b = b + 1;
    }
    if kind == K_FIN && r_null[nb + e * VS + w] == 1 {
        return 1;
    }
    return 0;
}

@pre(k < QCAP) fn deliver(k: u64) -> u64 {
    let n = q_n;
    if n == 0 {
        rt_fatal(70);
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
    if now < down_until[j] {
        return 0;
    }
    if blocked[j * NI + src] == 1 {
        return 0;
    }
    if equivocates(j, src, kind, arg) == 1 {
        blocked[j * NI + src] = 1;
        d_blocks = or_add(d_blocks, 1);
        return 0;
    }
    heard[j * NI + src] = or_add(now, 1);
    if kind == K_NOTAR {
        r_notar[(j * NI + src) * MAXB + arg] = 1;
    } else if kind == K_NULL {
        if arg < 16 {
            // NE * VS
            r_null[(j * NI + src) * NE * VS + arg] = 1;
        } else {
            rt_fatal(70);
        }
    } else {
        r_fin[(j * NI + src) * MAXB + arg] = 1;
    }
    if j == 0 {
        or_begin_vote(kind, src, arg);
    }
    drive(j);
    if kind == K_FIN {
        observe_fin(j, arg);
    }
    if j == 0 {
        or_end();
    }
    return 0;
}

// Node j relays the signed votes of src that make up a certificate it holds.
@pre(j < H && src < NI && kind <= 2 && arg < MAXB)
fn relay(j: u64, src: u64, kind: u64, arg: u64) -> u64 {
    let d = 0;
    while d < H fuel H {
        if d != j && d != src && below(1000) >= p_drop {
            enqueue(d, src, kind, arg);
        }
        d = d + 1;
    }
    return 0;
}

@pre(j < H) fn relay_certs(j: u64) -> u64 {
    kmode = 1;
    kself = j;
    let e = s_ep[j];
    let n = nv;
    let sv = s_view[j];
    // w from 1 to min(s_view[j], nv)
    let w = 1;
    while w <= n fuel VS {
      if w <= sv {
        let i = 0;
        if nullified(e, w) == 1 {
            while i < NI fuel NI {
                if i != j && k_null(e, i, w) == 1 {
                    relay(j, i, K_NULL, e * VS + w);
                }
                i = i + 1;
            }
        }
        let b = ev_first[e * VS + w];
        let be = ev_end[e * VS + w];
        while b < be fuel MAXB {
            let nb = notarized(b);
            let fb = finalized(b);
            i = 0;
            while i < NI fuel NI {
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
        w = w + 1;
    }
    return 0;
}

// The view timer: nullify the view, rebroadcast every vote of the epoch,
// relay certificates, re-arm.
@pre(j < H) fn on_timer(j: u64) -> u64 {
    let v = s_view[j];
    let e = s_ep[j];
    deadline[j] = or_add(now, timeout);
    let n = nv;
    if v > n {
        return 0;
    }
    d_timers = or_add(d_timers, 1);
    if j == 0 {
        or_begin_timer();
    }
    kmode = 1;
    kself = j;
    if node_enabled(j, K_NULL, v) == 1 {
        step_node(j, act_id(j, K_NULL, v));
    }
    let s = (j * NE + e) * VS;
    let w = 1;
    while w <= v fuel VS {
        let bn = s_notar[s + w];
        if bn != 0 {
            if bn < MAXB {
                send(j, K_NOTAR, bn);
            } else {
                rt_fatal(70);
            }
        }
        if s_null[s + w] != 0 {
            send(j, K_NULL, e * VS + w);
        }
        let bf = s_fin[s + w];
        if bf != 0 {
            if bf < MAXB {
                send(j, K_FIN, bf);
            } else {
                rt_fatal(70);
            }
        }
        w = w + 1;
    }
    relay_certs(j);
    drive(j);
    if j == 0 {
        or_end();
    }
    return 0;
}

fn byz_step() -> u64 {
    if silent == 1 {
        return 0;
    }
    let src = 3;
    let e = 0;
    if x_ne == 2 && below(2) == 1 {
        e = 1;
        src = 4;
        if mutant == M_OLD_SCHEME && below(2) == 1 {
            src = 3;
        }
    }
    let n = nv;
    let dst = rnd() % H;
    let kind = rnd() % 3;
    if n == 0 || e >= NE || src >= NI {
        rt_fatal(70);
        return 0;
    }
    let v = 1 + rnd() % n;
    let arg = e * VS + v;
    if kind != K_NULL {
        let lo = ev_first[e * VS + v];
        let hi = ev_end[e * VS + v];
        let d = 0;
        if lo < hi {
            d = hi - lo;
        }
        if d > 0 && d <= MAXB {
            arg = lo + rnd() % d;
        } else {
            rt_fatal(70);
        }
    }
    if arg < MAXB {
        enqueue(dst, src, kind, arg);
    } else {
        rt_fatal(70);
    }
    return 0;
}

@pre(j < H) fn crash(j: u64) -> u64 {
    if or_on == 1 && j == 0 {
        return 0;
    }
    d_crashes = or_add(d_crashes, 1);
    down_until[j] = or_add(or_add(now, 1), below(200));
    deadline[j] = down_until[j];
    let nb = nblocks;
    let i = 0;
    while i < NI fuel NI {
        let b = 0;
        while b < nb fuel MAXB {
            r_notar[(j * NI + i) * MAXB + b] = 0;
            r_fin[(j * NI + i) * MAXB + b] = 0;
            b = b + 1;
        }
        let w = 0;
        while w < 16 fuel 16 {
            r_null[(j * NI + i) * NE * VS + w] = 0;
            w = w + 1;
        }
        i = i + 1;
    }
    if mutant == M_AMNESIA {
        let v = s_view[j];
        let s = (j * NE + s_ep[j]) * VS;
        if v < VS {
            s_notar[s + v] = 0;
            s_null[s + v] = 0;
            s_fin[s + v] = 0;
        }
    }
    return 0;
}

fn all_done() -> u64 {
    let n = nv;
    let j = 0;
    while j < H fuel H {
        if s_view[j] <= n {
            return 0;
        }
        if x_ne == 2 && s_ep[j] == 0 {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// One seeded run: returns 1 if any safety check failed (2 if the
// configuration does not fit).
fn dst_run(seed: u64, views: u64, m: u64, max_steps: u64) -> u64 {
    rng = seed;
    if max_steps > 1073741824 {
        // more steps than the run loop's fuel: halt
        rt_fatal(70);
        return 2;
    }
    if proto_setup(views, seed % 4, m) != 0 {
        return 2;
    }
    proto_reset();
    let x = 0;
    while x < 16500 fuel 16500 {
        r_notar[x] = 0;
        r_fin[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < 240 fuel 240 {
        r_null[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < 3300 fuel 3300 {
        dfin[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < 32 fuel 32 {
        ghmark[x] = 0;
        x = x + 1;
    }
    x = 0;
    while x < 16 fuel 16 {
        blocked[x] = 0;
        heard[x] = 0;
        x = x + 1;
    }
    q_n = 0;
    now = 0;
    d_viol = 0;
    d_fin_height = 0;
    let sel = below(4);
    p_drop = 0;
    if sel == 1 {
        p_drop = 50;
    } else if sel == 2 {
        p_drop = 200;
    } else if sel == 3 {
        p_drop = 400;
    }
    // below(k) is rnd() % k; inlined so the ranges are known.
    p_dup = (rnd() % 2) * 100;
    let md = 1 + rnd() % 40;
    max_delay = md;
    p_crash = (rnd() % 3) * 10;
    let to = 3 * md + 10 + rnd() % 60;
    timeout = to;
    skip_to = 2 * to;
    silent = 0;
    if below(4) == 0 {
        silent = 1;
    }
    if or_on == 1 {
        p_crash = 0;
        skip_to = 1000000000000;
        or_run_begin(seed);
    }
    let j = 0;
    while j < H fuel H {
        down_until[j] = 0;
        deadline[j] = to;
        skips[j] = 0;
        skipv[j] = 0;
        j = j + 1;
    }
    j = 0;
    while j < H fuel H {
        if j == 0 {
            or_begin_start();
        }
        drive(j);
        if j == 0 {
            or_end();
        }
        j = j + 1;
    }
    let step = 0;
    while step < max_steps fuel 1073741824 {
        if all_done() == 1 && q_n == 0 {
            break;
        }
        j = 0;
        while j < H fuel H {
            if deadline[j] <= now && now >= down_until[j] {
                on_timer(j);
            }
            j = j + 1;
        }
        if below(10000) < p_crash {
            let cj = below(H);
            if cj < H {
                crash(cj);
            } else {
                rt_fatal(70);
            }
        }
        let ev = below(100);
        let qn = q_n;
        if ev < 80 && qn > 0 {
            let k = below(qn);
            if k < qn {
                if q_time[k] <= now {
                    deliver(k);
                } else {
                    now = or_add(now, 1);
                }
            } else {
                rt_fatal(70);
            }
        } else if ev < 90 {
            byz_step();
        } else {
            now = or_add(or_add(now, 1), below(10));
        }
        step = step + 1;
    }
    kmode = 0;
    if proto_check() != 0 {
        d_viol = 1;
    }
    if or_on == 1 {
        or_run_end();
    }
    return d_viol;
}

fn cfg_apply(c: u64) -> u64 {
    if c == 0 {
        ext_config(1, 1, 0, 1);
    } else if c == 1 {
        ext_config(2, 1, 0, 1);
    } else if c == 2 {
        ext_config(1, 1, 1, 1);
    } else if c == 3 {
        ext_config(1, 2, 0, 1);
    } else {
        ext_config(1, 2, 1, 1);
    }
    return 0;
}

fn applies(c: u64, m: u64) -> u64 {
    if m == M_NO_FIN_GATE || m == M_COVER_BACK {
        if c == 1 {
            return 1;
        }
        return 0;
    }
    if m == M_FIN_UNCERT || m == M_BUILD_UNCERT {
        if c == 2 || c == 4 {
            return 1;
        }
        return 0;
    }
    if m == M_EPOCH_NULL_REPLAY || m == M_OLD_SCHEME || m == M_EARLY_EPOCH {
        if c == 3 || c == 4 {
            return 1;
        }
        return 0;
    }
    return 1;
}

var caught_m: [u64; 32];

fn dst_sweep(seeds: u64, views_arg: u64, base: u64, only_c: u64, only_m: u64) -> u64 {
    if seeds > 1073741824 {
        // more seeds than the sweep loop's fuel: halt
        rt_fatal(70);
        return 1;
    }
    let honest_viol = 0;
    let m = 0;
    while m <= N_MUTANTS fuel 64 {
        caught_m[m] = 0;
        m = m + 1;
    }
    let c = 0;
    while c < 5 fuel 5 {
        if only_c == 99 || only_c == c {
            cfg_apply(c);
            let views = views_arg;
            if x_ne == 2 && views > 3 {
                views = 3;
            }
            m = 0;
            while m <= N_MUTANTS fuel 64 {
                if (only_m == 99 || only_m == m) && applies(c, m) == 1 {
                    let bad = 0;
                    let first = NONE;
                    let fin = 0;
                    let sent = 0;
                    d_skips = 0;
                    d_timers = 0;
                    let s = 0;
                    while s < seeds fuel 1073741824 {
                        d_sent = 0;
                        if dst_run(or_add(base, s), views, m, 20000) == 1 {
                            bad = or_add(bad, 1);
                            if first == NONE {
                                first = or_add(base, s);
                            }
                        }
                        fin = or_add(fin, d_fin_height);
                        sent = or_add(sent, d_sent);
                        s = s + 1;
                    }
                    put_word(0x6766632074736478);
                    put(' ');
                    put_num(c);
                    put_word(0x2074756d20);
                    put_num(m);
                    put_word(0x20736465657320);
                    put_num(seeds);
                    put_word(0x206c6f697620);
                    put_num(bad);
                    put_word(0x20686e696620);
                    put_num(fin);
                    put_word(0x207367736d20);
                    put_num(sent);
                    put_word(0x207370696b7320);
                    put_num(d_skips);
                    put_word(0x2073726d697420);
                    put_num(d_timers);
                    if first != NONE {
                        put_word(0x206465657320);
                        put_num(first);
                    }
                    put('\n');
                    flush();
                    if m == 0 {
                        honest_viol = or_add(honest_viol, bad);
                    } else if bad > 0 && caught_m[m] == 0 {
                        caught_m[m] = c + 1;
                    }
                }
                m = m + 1;
            }
        }
        c = c + 1;
    }
    let caught = 0;
    put_word(0x203a746867756163);
    m = 1;
    while m <= N_MUTANTS fuel 64 {
        if caught_m[m] != 0 {
            caught = or_add(caught, 1);
            put('m');
            put_num(m);
            put(' ');
        }
        m = m + 1;
    }
    put('\n');
    put_word(0x7478652d747364);
    put_word(0x206c6f697620);
    put_num(honest_viol);
    put_word(0x2074686775616320);
    put_num(caught);
    put_word(0x20666f20);
    put_num(N_MUTANTS);
    put('\n');
    flush();
    if honest_viol > 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let mode = mc_arg(1, 0);
    let seeds = mc_arg(2, 200);
    let views = mc_arg(3, 4);
    let base = mc_arg(4, 1592590336);
    let only_c = mc_arg(5, 99);
    let only_m = mc_arg(6, 99);
    if mode == 1 {
        return or_main(seeds, views, base, only_c);
    }
    return dst_sweep(seeds, views, base, only_c, only_m);
}
@kinds("a test or tool driver: compares its K_, M_ kinds as numbers");
