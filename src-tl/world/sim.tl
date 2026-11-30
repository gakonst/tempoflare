// The simulation world (docs/HILLCLIMB.md, "Implemented: determinism"):
// what TigerBeetle's VOPR swaps in for its IO, Time and Storage, for tl0
// programs that run several nodes in one process (drivers/vopr.tl).
// Everything here is a function of the seed: there is no syscall, no clock
// and no address in any output, and the file is @deterministic, so tl0c
// proves it (tl0c/det.tl).
//
//   PRNG     splitmix64 from the seed (sw_rand, sw_below, sw_ppm)
//   time     one virtual clock in ms (sw_now), advanced only by the
//            simulator; each node reads it through its own offset and
//            linear drift (sw_node_now), as TigerBeetle's TimeSim
//   network  a packet simulator over SW_PQ packets of six words: per send
//            a loss and a replay (duplicate) chance, a delay of
//            min + uniform(0, 2 (mean - min)) with a 1-in-20 tail ten times
//            longer (reordering follows from the delays), clogged paths
//            (a path holds its packets until a time), and partitions:
//            uniform-size, isolate-one or uniform-partition sides,
//            symmetric or asymmetric, with stability times
//   storage  per node a durable image of SW_DCAP bytes; a write's bytes
//            reach it at once, or (sw_tear) only a prefix when the node
//            crashes during the write; reads fail transiently with a
//            chance (the reader retries); latent corruption flips a byte
//            of a durable sector (only when its option is on: a journal
//            with no copy elsewhere cannot repair it)
//   schedule each node is up or down (crash, restart after a seed-chosen
//            time) and paused until a time (a GC pause, a descheduled
//            process): a paused node's packets and timers wait, then run
//            late. Which ready event runs next is the seed's choice.

const SW_NMAX = 4;
const SW_PQ = 65536;             // packets in flight
const SW_DCAP = 1048576;         // durable bytes per node
const SW_SECT = 512;
const SW_NONE = 18446744073709551615;

var sw_s: u64;                   // the PRNG state
var sw_now: u64;                 // virtual ms
var sw_n: u64;                   // nodes

// Per node: clock offset (ms, signed as wrapped u64), drift (ppm, signed),
// up, paused until, down until (restart time), crash count.
var sw_off: [u64; SW_NMAX];
var sw_drift: [u64; SW_NMAX];
var sw_up: [u64; SW_NMAX];
var sw_pause: [u64; SW_NMAX];
var sw_down: [u64; SW_NMAX];

// Fault options (ppm = chance in a million).
var sw_loss_ppm: u64;
var sw_dup_ppm: u64;
var sw_dmin: u64;
var sw_dmean: u64;
var sw_clog_ppm: u64;
var sw_clog_ms: u64;
var sw_part_ppm: u64;
var sw_unpart_ppm: u64;
var sw_part_mode: u64;           // 0 none, 1 uniform size, 2 isolate one, 3 uniform partition
var sw_part_sym: u64;            // 1 symmetric
var sw_part_stab: u64;           // ms a partition lasts at least
var sw_unpart_stab: u64;         // ms the network stays whole at least
var sw_rerr_ppm: u64;            // a sector read fails (transient)
var sw_corrupt_ppm: u64;         // per write: a durable sector of the node rots

// The partition: side per node, active, the time the state last changed.
var sw_side: [u64; SW_NMAX];
var sw_part_on: u64;
var sw_part_t: u64;
// Clogged paths: until when, per (from, to).
var sw_clog: [u64; 16];

// Packets: delivery time (SW_NONE: a free cell), from, to, six words.
var sw_pat: [u64; SW_PQ];
var sw_pfrom: [u64; SW_PQ];
var sw_pto: [u64; SW_PQ];
var sw_pw: [u64; 393216];        // SW_PQ * 6
@capacity(SW_PQ, drop) var sw_pn: u64;   // cells in use (a high-water mark)
var sw_plive: u64;               // packets in flight

// Durable images, their lengths, sector rot bits.
var sw_img: [u8; 4194304];       // SW_NMAX * SW_DCAP
var sw_ilen: [u64; SW_NMAX];
var sw_rot: [u8; 8192];          // SW_NMAX * SW_DCAP / SW_SECT

// Counters.
var sw_n_sent: u64;
var sw_n_lost: u64;
var sw_n_dup: u64;
var sw_n_part: u64;
var sw_n_clog: u64;
var sw_n_full: u64;
var sw_n_rerr: u64;
var sw_n_rot: u64;
var sw_n_torn: u64;

// ---- PRNG ----

fn sw_seed(seed: u64) -> u64 {
    sw_s = seed ^ 0x6a09e667f3bcc909;
    return 0;
}

fn sw_rand() -> u64 {
    sw_s = wadd(sw_s, 0x9e3779b97f4a7c15);
    let z = sw_s;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn sw_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return sw_rand() % n;
}

// [lo, hi]
fn sw_range(lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    return wadd(lo, sw_below(wadd(hi - lo, 1)));
}

fn sw_ppm(p: u64) -> u64 {
    return sw_below(1000000) < p;
}

// ---- time ----

fn sw_reset(n: u64) -> u64 {
    sw_now = 0;
    sw_n = n;
    let i = 0;
    while i < SW_NMAX fuel SW_NMAX {
        sw_off[i] = 0;
        sw_drift[i] = 0;
        sw_up[i] = 1;
        sw_pause[i] = 0;
        sw_down[i] = 0;
        sw_side[i] = 0;
        sw_ilen[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        sw_clog[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 8192 fuel 8192 {
        sw_rot[i] = 0;
        i = i + 1;
    }
    sw_part_on = 0;
    sw_part_t = 0;
    sw_pn = 0;
    sw_plive = 0;
    sw_n_sent = 0;
    sw_n_lost = 0;
    sw_n_dup = 0;
    sw_n_part = 0;
    sw_n_clog = 0;
    sw_n_full = 0;
    sw_n_rerr = 0;
    sw_n_rot = 0;
    sw_n_torn = 0;
    return 0;
}

// Node j's clock: the virtual time through its offset and its linear drift
// (drift ppm of the elapsed time), never below 0.
fn sw_node_now(j: u64) -> u64 {
    if j >= SW_NMAX {
        return sw_now;
    }
    let t = wadd(sw_now, sw_off[j]);
    let d = sw_drift[j];
    if slt(d, 0) == 1 {
        let nd = wsub(0, d) % 1000001;
        let back = wadd(wmul(sw_now / 1000000, nd), wmul(sw_now % 1000000, nd) / 1000000);
        if back > t {
            return 0;
        }
        return t - back;
    }
    let pd = d % 1000001;
    return wadd(t, wadd(wmul(sw_now / 1000000, pd), wmul(sw_now % 1000000, pd) / 1000000));
}

// Whether node j runs now: up and not paused.
fn sw_runs(j: u64) -> u64 {
    if j >= SW_NMAX {
        return 0;
    }
    return sw_up[j] == 1 && sw_pause[j] <= sw_now;
}

// ---- network ----

fn sw_linked(from: u64, to: u64) -> u64 {
    if sw_part_on == 0 || from >= SW_NMAX || to >= SW_NMAX {
        return 1;
    }
    if sw_side[from] == sw_side[to] {
        return 1;
    }
    // asymmetric: only side 0 -> side 1 is cut
    if sw_part_sym == 0 && sw_side[from] == 1 {
        return 1;
    }
    return 0;
}

fn sw_delay() -> u64 {
    let span = 0;
    if sw_dmean > sw_dmin {
        span = wmul(2, sw_dmean - sw_dmin);
    }
    let d = wadd(sw_dmin, sw_below(wadd(span, 1)));
    if sw_below(20) == 0 {
        d = wadd(wmul(d, 10), 1);
    }
    return d;
}

fn sw_put(at: u64, from: u64, to: u64, w0: u64, w1: u64, w2: u64, w3: u64, w4: u64, w5: u64) -> u64 {
    // the first free cell, else a new one
    let c = 0;
    while c < sw_pn && sw_pat[c] != SW_NONE fuel SW_PQ {
        c = c + 1;
    }
    if c == sw_pn {
        if sw_pn >= SW_PQ {
            sw_n_full = wadd(sw_n_full, 1);
            return 0;
        }
        sw_pn = sw_pn + 1;
    }
    if c >= SW_PQ {
        return 0;
    }
    sw_pat[c] = at;
    sw_pfrom[c] = from;
    sw_pto[c] = to;
    let b = c * 6;
    sw_pw[b] = w0;
    sw_pw[b + 1] = w1;
    sw_pw[b + 2] = w2;
    sw_pw[b + 3] = w3;
    sw_pw[b + 4] = w4;
    sw_pw[b + 5] = w5;
    sw_plive = wadd(sw_plive, 1);
    return 1;
}

// A send: lost, delivered once, or replayed (a second copy, later).
fn sw_send(from: u64, to: u64, w0: u64, w1: u64, w2: u64, w3: u64, w4: u64, w5: u64) -> u64 {
    sw_n_sent = wadd(sw_n_sent, 1);
    if sw_ppm(sw_loss_ppm) {
        sw_n_lost = wadd(sw_n_lost, 1);
        return 0;
    }
    let at = wadd(sw_now, sw_delay());
    let p = (from % SW_NMAX) * SW_NMAX + (to % SW_NMAX);
    if sw_clog[p] > at {
        at = sw_clog[p];
    }
    sw_put(at, from, to, w0, w1, w2, w3, w4, w5);
    if sw_ppm(sw_dup_ppm) {
        sw_n_dup = wadd(sw_n_dup, 1);
        sw_put(wadd(at, sw_delay()), from, to, w0, w1, w2, w3, w4, w5);
    }
    return 1;
}

fn sw_pfree(c: u64) -> u64 {
    if c < SW_PQ && sw_pat[c] != SW_NONE {
        sw_pat[c] = SW_NONE;
        if sw_plive > 0 {
            sw_plive = sw_plive - 1;
        }
    }
    while sw_pn > 0 && sw_pat[sw_pn - 1] == SW_NONE fuel SW_PQ {
        sw_pn = sw_pn - 1;
    }
    return 0;
}

fn sw_pword(c: u64, k: u64) -> u64 {
    return sw_pw[(c % SW_PQ) * 6 + (k % 6)];
}

// A packet delivered across a cut link is lost there (the partition is
// checked at delivery, as TigerBeetle's link filter).
fn sw_cut(c: u64) -> u64 {
    if c >= SW_PQ {
        return 0;
    }
    if sw_linked(sw_pfrom[c], sw_pto[c]) == 0 {
        sw_n_part = wadd(sw_n_part, 1);
        return 1;
    }
    return 0;
}

// The earliest delivery time of any packet, SW_NONE when none.
fn sw_next_at() -> u64 {
    let m = SW_NONE;
    let c = 0;
    while c < sw_pn fuel SW_PQ {
        if sw_pat[c] < m {
            m = sw_pat[c];
        }
        c = c + 1;
    }
    return m;
}

// Network faults for one step of dt ms: partitions start and heal, paths clog.
fn sw_net_tick() -> u64 {
    if sw_part_mode != 0 {
        if sw_part_on == 0 && sw_now >= wadd(sw_part_t, sw_unpart_stab) && sw_ppm(sw_part_ppm) {
            sw_partition();
        } else if sw_part_on == 1 && sw_now >= wadd(sw_part_t, sw_part_stab) && sw_ppm(sw_unpart_ppm) {
            sw_part_on = 0;
            sw_part_t = sw_now;
        }
    }
    if sw_ppm(sw_clog_ppm) {
        let p = sw_below(SW_NMAX * SW_NMAX);
        sw_clog[p % 16] = wadd(sw_now, sw_below(wadd(sw_clog_ms, 1)));
        sw_n_clog = wadd(sw_n_clog, 1);
    }
    return 0;
}

// Two sides, both non-empty.
fn sw_partition() -> u64 {
    let n = sw_n;
    if n < 2 {
        return 0;
    }
    let i = 0;
    while i < SW_NMAX fuel SW_NMAX {
        sw_side[i] = 0;
        i = i + 1;
    }
    if sw_part_mode == 2 {
        sw_side[sw_below(n) % SW_NMAX] = 1;
    } else if sw_part_mode == 1 {
        // a random size in [1, n - 1], random members
        let k = 1 + sw_below(n - 1);
        let put = 0;
        let it = 0;
        while it < 64 && put < k fuel 64 {
            it = it + 1;
            let j = sw_below(n) % SW_NMAX;
            if sw_side[j] == 0 {
                sw_side[j] = 1;
                put = put + 1;
            }
        }
    } else {
        let ones = 0;
        i = 0;
        while i < n && i < SW_NMAX fuel SW_NMAX {
            sw_side[i] = sw_below(2);
            ones = wadd(ones, sw_side[i]);
            i = i + 1;
        }
        if ones == 0 {
            sw_side[sw_below(n) % SW_NMAX] = 1;
        } else if ones == n {
            sw_side[sw_below(n) % SW_NMAX] = 0;
        }
    }
    sw_part_on = 1;
    sw_part_t = sw_now;
    return 0;
}

// Liveness mode: the network heals and stays whole, no clogs, no loss.
fn sw_heal() -> u64 {
    sw_part_on = 0;
    sw_part_mode = 0;
    sw_loss_ppm = 0;
    sw_dup_ppm = 0;
    sw_clog_ppm = 0;
    sw_rerr_ppm = 0;
    sw_corrupt_ppm = 0;
    let i = 0;
    while i < 16 fuel 16 {
        sw_clog[i] = 0;
        i = i + 1;
    }
    return 0;
}

// ---- storage ----

// Node j writes n bytes at src to its durable image at off; with torn = 1
// it crashes during the write and only a prefix lands (0..n-1 bytes).
// Returns the bytes that landed.
@span(src, n) fn sw_dwrite(j: u64, off: u64, src: u64, n: u64, torn: u64) -> u64 {
    if j >= SW_NMAX || off > SW_DCAP || n > SW_DCAP - off {
        return 0;
    }
    let k = n;
    if torn == 1 {
        k = sw_below(n);
        sw_n_torn = wadd(sw_n_torn, 1);
    }
    let b = j * SW_DCAP + off;
    let i = 0;
    while i < k && i < n fuel SW_DCAP {
        sw_img[b + i] = load8(src + i);
        i = i + 1;
    }
    if wadd(off, k) > sw_ilen[j] {
        sw_ilen[j] = wadd(off, k);
    }
    if sw_corrupt_ppm != 0 && sw_ilen[j] > 0 && sw_ppm(sw_corrupt_ppm) {
        let s = sw_below(wadd(sw_ilen[j], SW_SECT - 1) / SW_SECT) % (SW_DCAP / SW_SECT);
        sw_rot[j * (SW_DCAP / SW_SECT) + s] = 1;
        sw_n_rot = wadd(sw_n_rot, 1);
    }
    return k;
}

// Byte off of node j's image as a read sees it: a rotten sector reads
// with a flipped byte (the journal's checksum catches it).
fn sw_dbyte(j: u64, off: u64) -> u64 {
    if j >= SW_NMAX || off >= SW_DCAP {
        return 0;
    }
    let v = sw_img[j * SW_DCAP + off];
    if sw_rot[j * (SW_DCAP / SW_SECT) + off / SW_SECT] == 1 && off % SW_SECT == 7 {
        v = v ^ 0x5a;
    }
    return v;
}

// A read of sector s of node j: 1 when it fails this time (transient).
fn sw_dread_fails(j: u64) -> u64 {
    if sw_ppm(sw_rerr_ppm) {
        sw_n_rerr = wadd(sw_n_rerr, 1);
        return 1;
    }
    return 0;
}

@deterministic;
