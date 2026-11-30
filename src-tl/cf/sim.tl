// The simulated Cloudflare host (TEMPOFLARE.md, "The ABI in detail (host
// branch)"): the tf world (src-tl/cf/abi.tl) for one Durable Object, its
// SQLite pages, R2, the upstream and the alarm, in world/sim.tl's style.
// Everything is a function of the seed: one splitmix64 PRNG, one virtual
// clock in ns advanced only here, no syscall; the file is @deterministic,
// so tl0c proves it (tl0c/det.tl). The scenario (src-tl/cf/dst.tl) links
// the core (tf_init, tf_step) and defines the hooks this file calls:
//
//   cs_cfg_write() -> len        the config at tf_in() for tf_init
//   cs_up_status(q) -> status    the upstream's status for queued FETCH q
//   cs_up_body(q, off) -> len    its body, written at tf_in() + off
//   cs_rpc_body() -> len         an RPC request at tf_in()
//   cs_committed()               after every commit of a step that wrote
//   cs_settled()                 after every step's actions ran (or not)
//   cs_reply(off, n)             a REPLY's n bytes at tf_out() + off
//
// One step, as the host runs it inside transactionSync:
//
//   isolate  a dead isolate (the first step, or after a crash or a halt)
//            boots first: config at tf_in(), tf_init. The core's memory is
//            the same on x86, so tf_init must set every global; on wasm it
//            is fresh
//   step     tf_step(kind, len); pg_get reads the step's own writes over
//            the durable pages, pg_put / pg_del append to the step's write
//            set, pg_sync marks the commit point
//   outcome  rolled back, actions dropped and the isolate dropped (as
//            host/worker.js does): a seeded crash before the commit, a
//            halt, a trap (a limit breach, a write after pg_sync, a second
//            pg_sync, more than TF_OUT_CAP of actions or TF_ACTIONS_MAX
//            records, a malformed record), or writes without pg_sync.
//            Otherwise the writes commit (a step that wrote nothing needs
//            no pg_sync)
//   actions  in record order; a seeded crash after the commit runs only a
//            prefix of them and the isolate dies. FETCH: dropped past
//            TF_FETCH_MAX in flight (as the host does), lost, an error
//            (status 0 or 500), or the upstream's answer after a delay of
//            min + uniform(0, 2 (mean - min)) ms with a 1-in-20 tail ten
//            times longer, maybe a duplicate later (reordering follows
//            from the delays). BLOB_PUT lands in R2 at once but a BLOB_GET
//            sees it only after a seeded lag. ALARM (the last wins) fires
//            up to a seeded time late
//   alarm    after every step the host re-arms TF_ALARM_FLOOR_MS ahead when
//            no alarm is pending, so a TICK always comes
//
// A dead isolate's outstanding FETCH and BLOB_GET answers are dropped with
// a seeded chance (a real eviction loses them; those that come anyway are
// the duplicates the core must take). RPC requests arrive at seeded times.

const CS_SLOTS = 4096;                  // store cells: pages and R2 objects
const CS_KCAP = 64;                     // the sim's own key and value limits
const CS_VCAP = 512;                    // (under the ABI's; a breach fails)
const CS_R2 = 16;                       // R2's namespace in the store
const CS_OPS = 128;                     // writes in one step
const CS_Q = 1024;                      // answers in flight
const CS_MS = 1000000;                  // ns per ms
const CS_NONE = 18446744073709551615;

var cs_s: u64;                          // the PRNG state
var cs_now: u64;                        // virtual ns

// The store: per cell a state (0 empty, 1 live, 2 deleted), its table
// (0..15, or CS_R2), key, value and (R2) the time it becomes visible.
var cs_st: [u8; 4096];
var cs_tab: [u64; 4096];
var cs_kl: [u64; 4096];
var cs_key: [u8; 262144];               // CS_SLOTS * CS_KCAP
var cs_vl: [u64; 4096];
var cs_val: [u8; 2097152];              // CS_SLOTS * CS_VCAP
var cs_vis: [u64; 4096];
var cs_live: u64;

// The key and value an operation works on.
var cs_k: [u8; 64];
@range(CS_KCAP) var cs_kn: u64;
var cs_v: [u8; 512];
@range(CS_VCAP) var cs_vn: u64;

// The step's write set, in order: 1 put, 2 delete.
var cs_op: [u64; 128];
var cs_otab: [u64; 128];
var cs_okl: [u64; 128];
var cs_okey: [u8; 8192];                // CS_OPS * CS_KCAP
var cs_ovl: [u64; 128];
var cs_oval: [u8; 65536];               // CS_OPS * CS_VCAP
@range(CS_OPS) var cs_on: u64;

// The step.
var cs_wrote: u64;
var cs_synced: u64;
var cs_trap: u64;
var cs_halted: u64;
var cs_halt_code: u64;
var cs_cap: u64;                        // the sim's own limits ran out
var cs_kind: u64;                       // the step's event
var cs_replied: u64;
var cs_dead: u64;                       // the isolate must boot
var cs_alarm: u64;                      // the pending alarm (ns), CS_NONE

// Answers in flight: due time (CS_NONE: a free cell), event kind, word
// (FETCHED: status), name (url or key).
var cs_qat: [u64; 1024];
var cs_qkind: [u64; 1024];
var cs_qword: [u64; 1024];
var cs_qkl: [u64; 1024];
var cs_qdup: [u8; 1024];                // 1: a network copy, not a FETCH
var cs_qk: [u8; 65536];                 // CS_Q * CS_KCAP
@range(CS_Q) var cs_qn: u64;            // cells in use (a high-water mark)
var cs_rpc_at: u64;

// Fault options (ppm = chance in a million; times in ms).
var cs_o_crash_pre: u64;                // a step dies before its commit
var cs_o_crash_act: u64;                // ... after it, among its actions
var cs_o_loss: u64;                     // a FETCH gets no answer
var cs_o_err: u64;                      // a FETCH answers 0 or 500
var cs_o_dup: u64;                      // an answer comes twice
var cs_o_dmin: u64;
var cs_o_dmean: u64;
var cs_o_lag: u64;                      // R2 visibility lag, at most
var cs_o_late: u64;                     // an alarm fires late, at most
var cs_o_drop: u64;                     // a death drops an answer in flight
var cs_o_rpc: u64;                      // ms between RPCs (0: none)

// Counters.
var cs_n_steps: u64;
var cs_n_commit: u64;
var cs_n_roll: u64;
var cs_n_nosync: u64;
var cs_n_crash: u64;
var cs_n_halt: u64;
var cs_n_trap: u64;
var cs_n_boot: u64;
var cs_n_fetch: u64;
var cs_n_lost: u64;
var cs_n_err: u64;
var cs_n_dup: u64;
var cs_n_put: u64;
var cs_n_get: u64;
var cs_n_absent: u64;                   // BLOB_GETs that saw nothing
var cs_n_rpc: u64;
var cs_n_floor: u64;
var cs_n_log: u64;
var cs_n_drop: u64;
var cs_n_over: u64;                     // FETCHes over TF_FETCH_MAX dropped
var cs_hash: u64;                       // the trace
var cs_trace: u64;

// ---- PRNG ----

@total fn cs_seed(seed: u64) -> u64 {
    cs_s = seed ^ 0x243f6a8885a308d3;
    return 0;
}

@total fn cs_rand() -> u64 {
    cs_s = wadd(cs_s, 0x9e3779b97f4a7c15);
    let z = cs_s;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

@total fn cs_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return cs_rand() % n;
}

// [lo, hi]
@total fn cs_range(lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    return wadd(lo, cs_below(wadd(hi - lo, 1)));
}

@total fn cs_ppm(p: u64) -> u64 {
    return cs_below(1000000) < p;
}

@total fn cs_th(x: u64) -> u64 {
    let z = wmul(cs_hash ^ x, 0x100000001b3);
    cs_hash = z ^ (z >> 29);
    return 0;
}

// ---- the store ----

@total fn cs_khash(t: u64) -> u64 {
    let h = wmul(0xcbf29ce484222325 ^ t, 0x100000001b3);
    let i = 0;
    let n = cs_kn;
    while i < n && i < CS_KCAP fuel CS_KCAP {
        h = wmul(h ^ cs_k[i], 0x100000001b3);
        i = i + 1;
    }
    return (h ^ (h >> 31)) % CS_SLOTS;
}

// 1 when cell c holds table t's key cs_k.
@total fn cs_keq(c: u64, t: u64) -> u64 {
    if c >= CS_SLOTS || cs_st[c] != 1 || cs_tab[c] != t || cs_kl[c] != cs_kn {
        return 0;
    }
    let n = cs_kn;
    let i = 0;
    while i < n && i < CS_KCAP fuel CS_KCAP {
        if cs_key[c * CS_KCAP + i] != cs_k[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The live cell of table t's key cs_k, CS_NONE when there is none.
@total fn cs_find(t: u64) -> u64 {
    let c = cs_khash(t);
    let k = 0;
    while k < CS_SLOTS fuel CS_SLOTS {
        if c >= CS_SLOTS || cs_st[c] == 0 {
            return CS_NONE;
        }
        if cs_keq(c, t) == 1 {
            return c;
        }
        c = (c + 1) % CS_SLOTS;
        k = k + 1;
    }
    return CS_NONE;
}

// Table t's key cs_k gets the value cs_v: its cell, CS_NONE when the store
// is full (the sim's limit).
@total fn cs_store(t: u64) -> u64 {
    let c = cs_find(t);
    if c == CS_NONE {
        // the first free cell on the probe path
        c = cs_khash(t);
        let k = 0;
        while k < CS_SLOTS && c < CS_SLOTS && cs_st[c] == 1 fuel CS_SLOTS {
            c = (c + 1) % CS_SLOTS;
            k = k + 1;
        }
        if k == CS_SLOTS || c >= CS_SLOTS || cs_st[c] == 1 {
            cs_cap = 1;
            return CS_NONE;
        }
        cs_st[c] = 1;
        cs_tab[c] = t;
        let n = cs_kn;
        cs_kl[c] = n;
        let i = 0;
        while i < n && i < CS_KCAP fuel CS_KCAP {
            cs_key[c * CS_KCAP + i] = cs_k[i];
            i = i + 1;
        }
        cs_live = wadd(cs_live, 1);
    }
    if c >= CS_SLOTS {
        return CS_NONE;
    }
    let m = cs_vn;
    cs_vl[c] = m;
    let j = 0;
    while j < m && j < CS_VCAP fuel CS_VCAP {
        cs_val[c * CS_VCAP + j] = cs_v[j];
        j = j + 1;
    }
    return c;
}

@total fn cs_erase(t: u64) -> u64 {
    let c = cs_find(t);
    if c < CS_SLOTS {
        cs_st[c] = 2;
        if cs_live > 0 {
            cs_live = cs_live - 1;
        }
    }
    return 0;
}

// cs_k = the n bytes at a: 1, or 0 when n is over the sim's key limit.
@total @span(a, n) fn cs_setk(a: u64, n: u64) -> u64 {
    if n > CS_KCAP {
        cs_cap = 1;
        return 0;
    }
    let i = 0;
    while i < n && i < CS_KCAP fuel CS_KCAP {
        cs_k[i] = load8(a + i);
        i = i + 1;
    }
    cs_kn = n;
    return 1;
}

// The byte i of cell c's value (0 past it), and the value's length.
@total fn cs_vbyte(c: u64, i: u64) -> u64 {
    if c >= CS_SLOTS || i >= CS_VCAP {
        return 0;
    }
    return cs_val[c * CS_VCAP + i];
}

@total fn cs_vlen(c: u64) -> u64 {
    if c >= CS_SLOTS {
        return 0;
    }
    return cs_vl[c];
}

// ---- the world (the core's imports) ----

@total fn tf_now() -> u64 {
    return cs_now;
}

@total @span(p, n) fn tf_rand(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < TF_VAL_CAP fuel TF_VAL_CAP {
        store8(p + i, cs_rand() & 255);
        i = i + 1;
    }
    return 0;
}

@total @span(p, n) fn tf_log(p: u64, n: u64) -> u64 {
    cs_n_log = wadd(cs_n_log, 1);
    return 0;
}

@total fn tf_halt(code: u64) -> u64 {
    if cs_halted == 0 {
        cs_halted = 1;
        cs_halt_code = code;
    }
    return 0;
}

// The commit point; a second call in one step traps (host/worker.js).
@total fn pg_sync() -> u64 {
    if cs_synced == 1 {
        cs_trap = 1;
    }
    cs_synced = 1;
    return 0;
}

// The write set's newest op on table t's key cs_k, CS_NONE when none.
@total fn cs_op_find(t: u64) -> u64 {
    let j = cs_on;
    let k = 0;
    while j > 0 && k < CS_OPS fuel CS_OPS {
        j = j - 1;
        k = k + 1;
        if j < CS_OPS && cs_otab[j] == t && cs_okl[j] == cs_kn {
            let n = cs_kn;
            let i = 0;
            let eq = 1;
            while i < n && i < CS_KCAP fuel CS_KCAP {
                if cs_okey[j * CS_KCAP + i] != cs_k[i] {
                    eq = 0;
                    break;
                }
                i = i + 1;
            }
            if eq == 1 {
                return j;
            }
        }
    }
    return CS_NONE;
}

@total @span(kp, kl, vp, vc) fn pg_get(t: u64, kp: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    if t >= TF_TABLES || kl > TF_KEY_CAP || vc > TF_VAL_CAP {
        cs_trap = 1;
        return TF_NONE;
    }
    if cs_setk(kp, kl) == 0 {
        return TF_NONE;
    }
    let j = cs_op_find(t);
    if j < CS_OPS {
        if cs_op[j] == 2 {
            return TF_NONE;
        }
        let m = cs_ovl[j];
        let i = 0;
        while i < m && i < vc && i < CS_VCAP fuel CS_VCAP {
            store8(vp + i, cs_oval[j * CS_VCAP + i]);
            i = i + 1;
        }
        return m;
    }
    let c = cs_find(t);
    if c >= CS_SLOTS {
        return TF_NONE;
    }
    let n = cs_vl[c];
    let i = 0;
    while i < n && i < vc && i < CS_VCAP fuel CS_VCAP {
        store8(vp + i, cs_val[c * CS_VCAP + i]);
        i = i + 1;
    }
    return n;
}

// Appends an op (1 put of the vl bytes at vp, 2 delete) on table t's key
// cs_k to the write set.
@total @span(vp, vl) fn cs_op_add(op: u64, t: u64, vp: u64, vl: u64) -> u64 {
    let j = cs_on;
    if j >= CS_OPS || vl > CS_VCAP {
        cs_cap = 1;
        return 0;
    }
    cs_op[j] = op;
    cs_otab[j] = t;
    let n = cs_kn;
    cs_okl[j] = n;
    let i = 0;
    while i < n && i < CS_KCAP fuel CS_KCAP {
        cs_okey[j * CS_KCAP + i] = cs_k[i];
        i = i + 1;
    }
    cs_ovl[j] = vl;
    i = 0;
    while i < vl && i < CS_VCAP fuel CS_VCAP {
        cs_oval[j * CS_VCAP + i] = load8(vp + i);
        i = i + 1;
    }
    cs_on = j + 1;
    cs_wrote = 1;
    return 1;
}

@total @span(kp, kl, vp, vl) fn pg_put(t: u64, kp: u64, kl: u64, vp: u64, vl: u64) -> u64 {
    if cs_synced == 1 || t >= TF_TABLES || kl > TF_KEY_CAP || vl > TF_VAL_CAP {
        cs_trap = 1;
        return 0;
    }
    if cs_setk(kp, kl) == 0 {
        return 0;
    }
    cs_op_add(1, t, vp, vl);
    return 0;
}

@total @span(kp, kl) fn pg_del(t: u64, kp: u64, kl: u64) -> u64 {
    if cs_synced == 1 || t >= TF_TABLES || kl > TF_KEY_CAP {
        cs_trap = 1;
        return 0;
    }
    if cs_setk(kp, kl) == 0 {
        return 0;
    }
    cs_op_add(2, t, bufaddr(cs_v), 0);
    return 0;
}

// The write set lands in the durable pages, in order.
@total fn cs_commit() -> u64 {
    let j = 0;
    let n = cs_on;
    while j < n && j < CS_OPS fuel CS_OPS {
        let kl = cs_okl[j];
        if kl > CS_KCAP {
            cs_cap = 1;
            return 0;
        }
        let i = 0;
        while i < kl && i < CS_KCAP fuel CS_KCAP {
            cs_k[i] = cs_okey[j * CS_KCAP + i];
            i = i + 1;
        }
        cs_kn = kl;
        if cs_op[j] == 2 {
            cs_erase(cs_otab[j]);
        } else {
            let vl = cs_ovl[j];
            if vl > CS_VCAP {
                cs_cap = 1;
                return 0;
            }
            i = 0;
            while i < vl && i < CS_VCAP fuel CS_VCAP {
                cs_v[i] = cs_oval[j * CS_VCAP + i];
                i = i + 1;
            }
            cs_vn = vl;
            cs_store(cs_otab[j]);
        }
        j = j + 1;
    }
    cs_on = 0;
    return 0;
}

// ---- answers in flight ----

// A free cell, CS_NONE when all are in use (the sim's limit).
@total fn cs_qalloc() -> u64 {
    let c = 0;
    while c < cs_qn && c < CS_Q && cs_qat[c] != CS_NONE fuel CS_Q {
        c = c + 1;
    }
    if c >= CS_Q {
        cs_cap = 1;
        return CS_NONE;
    }
    if c == cs_qn {
        cs_qn = c + 1;
    }
    return c;
}

@total fn cs_qfree(c: u64) -> u64 {
    if c < CS_Q {
        cs_qat[c] = CS_NONE;
    }
    let k = 0;
    while cs_qn > 0 && k < CS_Q fuel CS_Q {
        let t = cs_qn - 1;
        if cs_qat[t] != CS_NONE {
            return 0;
        }
        cs_qn = t;
        k = k + 1;
    }
    return 0;
}

// Queue an answer of the kind with the name cs_k due in d ns: its cell.
@total fn cs_qput(kind: u64, word: u64, d: u64) -> u64 {
    let c = cs_qalloc();
    if c >= CS_Q {
        return CS_NONE;
    }
    cs_qat[c] = wadd(cs_now, d);
    cs_qkind[c] = kind;
    cs_qdup[c] = 0;
    cs_qword[c] = word;
    let n = cs_kn;
    cs_qkl[c] = n;
    let i = 0;
    while i < n && i < CS_KCAP fuel CS_KCAP {
        cs_qk[c * CS_KCAP + i] = cs_k[i];
        i = i + 1;
    }
    return c;
}

// cs_k = queued cell c's name.
@total fn cs_qname(c: u64) -> u64 {
    if c >= CS_Q {
        cs_kn = 0;
        return 0;
    }
    let n = cs_qkl[c];
    if n > CS_KCAP {
        cs_kn = 0;
        return 0;
    }
    let i = 0;
    while i < n && i < CS_KCAP fuel CS_KCAP {
        cs_k[i] = cs_qk[c * CS_KCAP + i];
        i = i + 1;
    }
    cs_kn = n;
    return n;
}

// A delay in ns: min + uniform(0, 2 (mean - min)) ms, 1 in 20 ten times
// longer (sw_delay's shape).
@total fn cs_delay() -> u64 {
    let span = 0;
    if cs_o_dmean > cs_o_dmin {
        span = wmul(2, cs_o_dmean - cs_o_dmin);
    }
    let d = wadd(cs_o_dmin, cs_below(wadd(span, 1)));
    if cs_below(20) == 0 {
        d = wadd(wmul(d, 10), 1);
    }
    return wadd(wmul(d, CS_MS), cs_below(CS_MS));
}

// The isolate dies: the next event boots a new one; each answer in flight
// is dropped with a chance.
@total fn cs_die() -> u64 {
    cs_dead = 1;
    cs_n_crash = wadd(cs_n_crash, 1);
    let c = 0;
    while c < cs_qn && c < CS_Q fuel CS_Q {
        if cs_qat[c] != CS_NONE && cs_ppm(cs_o_drop) {
            cs_qfree(c);
            cs_n_drop = wadd(cs_n_drop, 1);
        }
        c = c + 1;
    }
    return 0;
}

// ---- actions ----

// cs_k = the record at off's bytes up to its NUL (u of them): 1, or 0 when
// over the sim's key limit.
@total fn cs_rec_name(off: u64, u: u64) -> u64 {
    if u > CS_KCAP {
        cs_cap = 1;
        return 0;
    }
    let i = 0;
    while i < u && i < CS_KCAP fuel CS_KCAP {
        cs_k[i] = tf_out8(wadd(off, TF_HDR + i));
        i = i + 1;
    }
    cs_kn = u;
    return 1;
}

@total fn cs_do_fetch(off: u64) -> u64 {
    let u = tf_rec_nul(off);
    if u == TF_NONE || cs_rec_name(off, u) == 0 {
        return 0;
    }
    cs_n_fetch = wadd(cs_n_fetch, 1);
    // the host keeps at most TF_FETCH_MAX in flight and drops the rest
    let fl = 0;
    let q = 0;
    while q < cs_qn && q < CS_Q fuel CS_Q {
        if cs_qat[q] != CS_NONE && cs_qkind[q] == TF_EV_FETCHED && cs_qdup[q] == 0 {
            fl = fl + 1;
        }
        q = q + 1;
    }
    if fl >= TF_FETCH_MAX {
        cs_n_over = wadd(cs_n_over, 1);
        return 0;
    }
    if cs_ppm(cs_o_loss) {
        cs_n_lost = wadd(cs_n_lost, 1);
        return 0;
    }
    let c = cs_qput(TF_EV_FETCHED, 0, cs_delay());
    if c >= CS_Q {
        return 0;
    }
    let st = 0;
    if cs_ppm(cs_o_err) {
        cs_n_err = wadd(cs_n_err, 1);
        if cs_below(2) == 1 {
            st = 500;
        }
    } else {
        st = cs_up_status(c);
    }
    cs_qword[c] = st;
    if cs_ppm(cs_o_dup) {
        cs_n_dup = wadd(cs_n_dup, 1);
        let d = cs_qput(TF_EV_FETCHED, st, wadd(wsub(cs_qat[c], cs_now), cs_delay()));
        if d < CS_Q {
            cs_qdup[d] = 1;
        }
    }
    return 0;
}

@total fn cs_do_put(off: u64) -> u64 {
    let u = tf_rec_nul(off);
    let n = tf_rec_len(off);
    if u == TF_NONE || cs_rec_name(off, u) == 0 {
        return 0;
    }
    if u >= n {
        return 0;
    }
    let m = n - u;
    if m == 0 {
        return 0;
    }
    m = m - 1;
    if m > CS_VCAP {
        cs_cap = 1;
        return 0;
    }
    let b = wadd(off, wadd(TF_HDR, wadd(u, 1)));
    let i = 0;
    while i < m && i < CS_VCAP fuel CS_VCAP {
        cs_v[i] = tf_out8(wadd(b, i));
        i = i + 1;
    }
    cs_vn = m;
    cs_n_put = wadd(cs_n_put, 1);
    // the same bytes again keep their visibility; new bytes wait out a lag
    let c = cs_find(CS_R2);
    let same = 0;
    if c < CS_SLOTS && cs_vl[c] == m {
        same = 1;
        let j = 0;
        while j < m && j < CS_VCAP fuel CS_VCAP {
            if cs_val[c * CS_VCAP + j] != cs_v[j] {
                same = 0;
                break;
            }
            j = j + 1;
        }
    }
    let lag = wmul(cs_below(wadd(cs_o_lag, 1)), CS_MS);
    c = cs_store(CS_R2);
    if c < CS_SLOTS && same == 0 {
        cs_vis[c] = wadd(cs_now, lag);
    }
    return 0;
}

@total fn cs_do_get(off: u64) -> u64 {
    let n = tf_rec_len(off);
    if cs_rec_name(off, n) == 0 {
        return 0;
    }
    cs_n_get = wadd(cs_n_get, 1);
    cs_qput(TF_EV_BLOB, 0, cs_delay());
    if cs_ppm(cs_o_dup) {
        cs_n_dup = wadd(cs_n_dup, 1);
        cs_qput(TF_EV_BLOB, 0, cs_delay());
    }
    return 0;
}

@total fn cs_do_alarm(off: u64) -> u64 {
    let t = tf_out_le64(wadd(off, TF_HDR));
    if t < cs_now {
        t = cs_now;
    }
    cs_alarm = wadd(t, wmul(cs_below(wadd(cs_o_late, 1)), CS_MS));
    return 0;
}

// ---- one step ----

// Boots the isolate when it is dead: 0, or 1 when tf_init refused.
fn cs_boot() -> u64 {
    if cs_dead == 0 {
        return 0;
    }
    cs_n_boot = wadd(cs_n_boot, 1);
    let len = cs_cfg_write();
    if tf_init(tf_in(), len) != 0 {
        return 1;
    }
    cs_dead = 0;
    return 0;
}

@total fn cs_rollback() -> u64 {
    cs_on = 0;
    cs_n_roll = wadd(cs_n_roll, 1);
    return 0;
}

// Runs the event of the kind whose len bytes are at tf_in() (the isolate
// booted) as the host does: the step, its outcome, its actions.
fn cs_exec(kind: u64, len: u64) -> u64 {
    cs_on = 0;
    cs_wrote = 0;
    cs_synced = 0;
    cs_trap = 0;
    cs_halted = 0;
    cs_kind = kind;
    cs_replied = 0;
    let ret = tf_step(kind, len);
    cs_n_steps = wadd(cs_n_steps, 1);
    cs_th(kind);
    cs_th(len);
    cs_th(ret);
    if cs_ppm(cs_o_crash_pre) {
        cs_rollback();
        cs_die();
        cs_settled();
        return 0;
    }
    if cs_halted == 1 {
        cs_n_halt = wadd(cs_n_halt, 1);
        cs_rollback();
        cs_die();
        cs_settled();
        return 0;
    }
    let count = tf_acts_count(ret);
    if cs_trap == 1 || count == TF_NONE || count >= TF_ACTIONS_MAX {
        cs_n_trap = wadd(cs_n_trap, 1);
        cs_rollback();
        cs_die();
        cs_settled();
        return 0;
    }
    if cs_cap == 1 {
        cs_rollback();
        return 0;
    }
    if cs_wrote == 1 && cs_synced == 0 {
        // rolled back, and the host drops the instance too
        cs_n_nosync = wadd(cs_n_nosync, 1);
        cs_rollback();
        cs_die();
        cs_settled();
        return 0;
    }
    let wrote = cs_wrote;
    cs_commit();
    cs_n_commit = wadd(cs_n_commit, 1);
    if wrote == 1 {
        cs_committed();
    }
    // the actions: all of them, or a prefix and the isolate dies
    let run = count;
    let crash = 0;
    if cs_ppm(cs_o_crash_act) {
        run = cs_below(wadd(count, 1));
        crash = 1;
    }
    let off = 0;
    let k = 0;
    while k < run && k < 524288 fuel 524288 {
        let e = tf_rec_next(off, ret);
        if e == TF_NONE {
            break;
        }
        let ak = tf_rec_kind(off);
        cs_th(ak);
        cs_th(tf_rec_len(off));
        if ak == TF_ACT_FETCH {
            cs_do_fetch(off);
        } else if ak == TF_ACT_BLOB_PUT {
            cs_do_put(off);
        } else if ak == TF_ACT_BLOB_GET {
            cs_do_get(off);
        } else if ak == TF_ACT_REPLY {
            if kind == TF_EV_RPC && cs_replied == 0 {
                cs_replied = 1;
                cs_reply(wadd(off, TF_HDR), tf_rec_len(off));
            }
        } else if ak == TF_ACT_ALARM {
            cs_do_alarm(off);
        }
        off = e;
        k = k + 1;
    }
    if crash == 1 {
        cs_die();
    } else if kind == TF_EV_RPC && cs_replied == 0 {
        // no REPLY: the client gets a 500
        cs_reply(0, TF_NONE);
    }
    cs_settled();
    return 0;
}

// After a step: the host keeps an alarm armed.
@total fn cs_floor() -> u64 {
    if cs_alarm == CS_NONE {
        cs_alarm = wadd(cs_now, wadd(wmul(TF_ALARM_FLOOR_MS, CS_MS), wmul(cs_below(wadd(cs_o_late, 1)), CS_MS)));
        cs_n_floor = wadd(cs_n_floor, 1);
    }
    return 0;
}

// The payload of answer cell c at tf_in(): its length.
fn cs_payload(c: u64) -> u64 {
    cs_qname(c);
    let kind = cs_qkind[c % CS_Q];
    let w = cs_qword[c % CS_Q];
    if kind == TF_EV_FETCHED {
        let o = tf_ev_put_head(w, bufaddr(cs_k), cs_kn);
        if o > TF_IN_CAP {
            return 8;
        }
        if w != 200 {
            return o;
        }
        let n = cs_up_body(c, o);
        if n > TF_IN_CAP - o {
            return o;
        }
        return o + n;
    }
    // BLOB: R2 as a reader sees it now
    let r = cs_find(CS_R2);
    let found = 0;
    if r < CS_SLOTS && cs_vis[r] <= cs_now {
        found = 1;
    }
    if found == 0 {
        cs_n_absent = wadd(cs_n_absent, 1);
    }
    let o = tf_ev_put_head(found, bufaddr(cs_k), cs_kn);
    if o == TF_NONE {
        return 8;
    }
    if found == 0 {
        return o;
    }
    let m = cs_vlen(r);
    let i = 0;
    while i < m && i < CS_VCAP fuel CS_VCAP {
        tf_in_set8(wadd(o, i), cs_vbyte(r, i));
        i = i + 1;
    }
    return wadd(o, m);
}

// One move of the world: the earliest pending time, or one of the events
// due now (the seed picks which). 0 while it runs, 1 when tf_init refused.
fn cs_next() -> u64 {
    let nq = 0;
    let c = 0;
    while c < cs_qn && c < CS_Q fuel CS_Q {
        if cs_qat[c] <= cs_now {
            nq = nq + 1;
        }
        c = c + 1;
    }
    let na = 0;
    if cs_alarm <= cs_now {
        na = 1;
    }
    let nr = 0;
    if cs_o_rpc != 0 && cs_rpc_at <= cs_now {
        nr = 1;
    }
    let due = wadd(nq, wadd(na, nr));
    if due == 0 {
        let t = cs_alarm;
        if cs_o_rpc != 0 && cs_rpc_at < t {
            t = cs_rpc_at;
        }
        c = 0;
        while c < cs_qn && c < CS_Q fuel CS_Q {
            if cs_qat[c] < t {
                t = cs_qat[c];
            }
            c = c + 1;
        }
        if t == CS_NONE || t <= cs_now {
            t = wadd(cs_now, CS_MS);
        }
        cs_now = t;
        return 0;
    }
    let pick = cs_below(due);
    if pick < na {
        cs_alarm = CS_NONE;
        if cs_boot() != 0 {
            return 1;
        }
        tf_in_set_le64(0, cs_now);
        cs_exec(TF_EV_TICK, 8);
        cs_floor();
        return 0;
    }
    if pick < wadd(na, nr) {
        cs_rpc_at = wadd(cs_now, wmul(cs_range(1, wmul(cs_o_rpc, 2)), CS_MS));
        cs_n_rpc = wadd(cs_n_rpc, 1);
        if cs_boot() != 0 {
            return 1;
        }
        cs_exec(TF_EV_RPC, cs_rpc_body());
        cs_floor();
        return 0;
    }
    let want = wsub(pick, wadd(na, nr));
    let k = 0;
    c = 0;
    while c < cs_qn && c < CS_Q fuel CS_Q {
        if cs_qat[c] <= cs_now {
            if k == want {
                break;
            }
            k = k + 1;
        }
        c = c + 1;
    }
    if c >= CS_Q {
        return 0;
    }
    if cs_boot() != 0 {
        return 1;
    }
    let kind = cs_qkind[c];
    let len = cs_payload(c);
    cs_qfree(c);
    cs_exec(kind, len);
    cs_floor();
    return 0;
}

// A fresh host for seed: empty pages and R2, nothing in flight, the
// isolate dead, the alarm due now. Fault options are the caller's.
@total fn cs_reset(seed: u64) -> u64 {
    cs_seed(seed);
    cs_now = 0;
    let i = 0;
    while i < CS_SLOTS fuel CS_SLOTS {
        cs_st[i] = 0;
        cs_vis[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < CS_Q fuel CS_Q {
        cs_qat[i] = CS_NONE;
        i = i + 1;
    }
    cs_qn = 0;
    cs_live = 0;
    cs_on = 0;
    cs_kn = 0;
    cs_vn = 0;
    cs_cap = 0;
    cs_dead = 1;
    cs_alarm = 0;
    cs_rpc_at = 0;
    cs_hash = 0;
    cs_n_steps = 0;
    cs_n_commit = 0;
    cs_n_roll = 0;
    cs_n_nosync = 0;
    cs_n_crash = 0;
    cs_n_halt = 0;
    cs_n_trap = 0;
    cs_n_boot = 0;
    cs_n_fetch = 0;
    cs_n_lost = 0;
    cs_n_err = 0;
    cs_n_dup = 0;
    cs_n_put = 0;
    cs_n_get = 0;
    cs_n_absent = 0;
    cs_n_rpc = 0;
    cs_n_floor = 0;
    cs_n_log = 0;
    cs_n_drop = 0;
    cs_n_over = 0;
    return 0;
}

// Liveness mode: no crashes, losses, errors or drops from here on.
@total fn cs_heal() -> u64 {
    cs_o_crash_pre = 0;
    cs_o_crash_act = 0;
    cs_o_loss = 0;
    cs_o_err = 0;
    cs_o_drop = 0;
    return 0;
}

// The u64 value of table t's key cs_k in the durable pages: CS_NONE when
// absent or not 8 bytes.
@total fn cs_get_u64(t: u64) -> u64 {
    let c = cs_find(t);
    if c >= CS_SLOTS || cs_vl[c] != 8 {
        return CS_NONE;
    }
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = v | (cs_val[c * CS_VCAP + i] << (8 * i));
        i = i + 1;
    }
    return v;
}

@deterministic;
