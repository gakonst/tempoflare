// mc: a model checker that runs the real code of a shared-memory protocol
// under a controlled scheduler (docs/ARCHITECTURE.md, "Concurrency: model
// checking the real code"; tests/conc/run.sh).
//
// tests/conc/inst.pl copies a protocol's source file with every load64,
// store64, load8 and store8 turned into mc_ld64 / mc_st64 / mc_ld8 / mc_st8
// and its xo_fence, xo_sfence, xo_wait, xo_wake, xo_ntcpy and xo_pause into
// the hooks below, each given its source line (file id * 100000 + line). A
// harness (src-tl/tests/mc_*.tl) defines mch_np, mch_setup and mch_proc: the
// run root sets the protocol's regions up with the real code (mch_setup),
// registers them (mc_shared: synchronization words; mc_data: payload,
// checked for races; mc_quiet: counters nobody synchronizes on;
// mc_handoff: data whose writer changes hands through synchronization, such
// as a word one process zeroes before another takes it over: race-checked,
// exempt from the single-writer check), and forks
// mch_np participants that run real entry points (mch_proc).
//
// One participant runs at a time. Every load of a shared word, every
// futex wait and wake is a scheduling point; a store goes to its process's
// store buffer (x86-TSO: FIFO, a load forwards from its own buffer, a fence
// or a futex call drains it) and reaches memory when a flusher agent is
// scheduled. Agents are the participants and one flusher per participant.
// The controller explores every schedule with at most PB preemptions (a
// switch away from an agent that could go on: CHESS's bound), depth first,
// replaying each prefix from a fresh fork of the run root. Futex waits
// never time out unless the run allows it (then a timeout is one more
// choice), so a wake that is lost shows as a process blocked forever.
//
// A run fails on (status):
//   deadlock  no agent can move and a participant has not finished
//             (a lost wake, a barrier that never opens, a cycle of waits)
//   race      two accesses to a data word, one a write, of different
//             participants, not ordered by happens-before (program order,
//             a load of a synchronization word reading a flushed store,
//             futex wake to the woken): vector clocks, FastTrack's checks
//   writers   a word of a single-writer region stored by two participants
//   assert    the harness's own check failed (mc_fail)
//   crash     a participant exited other than through mch_proc's end
//   nondet    two complete runs ended with different results (mc_result)
//   depth     a run past MC_MAXD scheduling points
// and prints the run's last events with their source lines.

const MC_WORDS = 1048576;           // the MC page: 8 MiB, shared by every process
const MC_MAXP = 8;                  // participants
const MC_MAXD = 16384;              // scheduling points of one run
const MC_BUFN = 32;                 // store buffer entries
const MC_MT = 8192;                 // metadata table entries (words touched)
const MC_MTW = 40;                  // words per metadata entry
const MC_EVMAX = 65536;             // events per run
const MC_REGMAX = 64;

// header words
const MCH_STATUS = 0;
const MCH_NP = 1;
const MCH_LAST = 2;
const MCH_STEP = 3;
const MCH_PREFN = 4;
const MCH_PRE = 5;
const MCH_PB = 6;
const MCH_ENTERED = 7;
const MCH_TOUT = 8;
const MCH_ERRK = 9;
const MCH_ERRL = 10;
const MCH_ERRA = 11;
const MCH_ERRB = 12;
const MCH_ERRP = 13;
const MCH_ERRL2 = 14;
const MCH_ERRQ = 15;
const MCH_RES = 16;
const MCH_HASRES = 17;
const MCH_NREG = 18;
const MCH_CUR = 19;
const MCH_NEV = 20;
const MCH_SW = 21;                  // single-writer checks on (all shared words)
const MCH_ERRC = 22;
const MCH_PARK = 23;                // a futex word nobody wakes
const MCH_NTO = 24;                 // timeouts this run has taken (at most MCH_TOUT)
const MCH_DSC = 25;                 // data accesses are no scheduling points (mc_data_sc)

// areas (word offsets)
const MC_REG = 64;                  // regions: base, len, kind (3 words each)
const MC_PB0 = 512;                 // process blocks
const MC_PBW = 1024;
const MC_LOG = 16384;               // per scheduling point: choice, enabled, default, pre, cost
const MC_LOGW = 5;
const MC_PREF = 98304;              // the prefix to replay
const MC_MT0 = 131072;              // metadata table
const MC_EV0 = 458752;              // events: proc, kind, line, addr, val
const MC_EVW = 5;
const MC_COV = 786432;              // coverage: one byte per (file, line), 16 files of 16384 lines

// process block words
const PS_STATE = 0;
const PS_KIND = 1;
const PS_LINE = 2;
const PS_ADDR = 3;
const PS_WADDR = 4;
const PS_WRES = 5;
const PS_BH = 6;
const PS_BT = 7;
const PS_PID = 8;
const PS_SPIN = 9;                  // scheduling points since this participant last stored
const PS_YIELD = 10;                // it yielded (sched_yield, a nap) at its last point
const PS_VC = 16;
const PS_BUF = 64;                  // MC_BUFN entries of 16 words: addr, val, width, line, vc[8]
const PS_BUFW = 16;

// process states
const MCP_NONE = 0;
const MCP_READY = 1;
const MCP_BLOCKED = 2;
const MCP_DONE = 3;
const MCP_DEAD = 4;                  // ended by mc_die (a death the harness injects)

@kinds("a test harness: the model checker compares its MCP_, MS_ and event kinds as numbers");

// statuses
const MS_IDLE = 0;
const MS_RUN = 1;
const MS_DONE = 2;
const MS_DEADLOCK = 3;
const MS_RACE = 4;
const MS_ASSERT = 5;
const MS_CRASH = 6;
const MS_DEPTH = 7;
const MS_WRITERS = 8;
const MS_REPLAY = 9;
const MS_NONDET = 10;
const MS_HANG = 11;

// event kinds
const ME_LD = 1;
const ME_ST = 2;
const ME_FLUSH = 3;
const ME_FENCE = 4;
const ME_SLEEP = 5;
const ME_NOSLEEP = 6;
const ME_WAKE = 7;
const ME_EXIT = 8;
const ME_TIMEOUT = 9;
const ME_WOKEN = 10;
const ME_START = 11;

// region kinds
const MR_SYNC = 1;
const MR_DATA = 2;
const MR_QUIET = 3;
const MR_HAND = 4;                  // data handed from writer to writer (mc_handoff)

const MC_NONE = 18446744073709551615;
const MC_FUEL = 1099511627776;
const MC_SPIN = 24;                 // points without a store: a spin, the default moves on

var mc_pg: u64;                     // the MC page (mapped by mc_init before any fork)
var mc_me: u64;                     // this process's participant index + 1; 0 outside a run
var mc_st: [u8; 16];
var mc_ts: [u8; 16];

// ---- the page ----

@trusted("mc: word i of the MC page, which mc_init maps MC_WORDS words long; i is checked (exit 97 past it)") fn mw(i: u64) -> u64 {
    if i >= MC_WORDS || mc_pg == 0 {
        exit(97);
    }
    return load64(mc_pg + i * 8);
}

@trusted("mc: word i of the MC page, which mc_init maps MC_WORDS words long; i is checked (exit 97 past it)") fn mws(i: u64, v: u64) -> u64 {
    if i >= MC_WORDS || mc_pg == 0 {
        exit(97);
    }
    store64(mc_pg + i * 8, v);
    return 0;
}

@trusted("mc: the address of word i of the MC page (a futex word), i checked") fn mwa(i: u64) -> u64 {
    if i >= MC_WORDS || mc_pg == 0 {
        exit(97);
    }
    return mc_pg + i * 8;
}

@trusted("mc: harness bookkeeping over the MC page") fn pw(p: u64, k: u64) -> u64 {
    return mw(MC_PB0 + p * MC_PBW + k);
}

@trusted("mc: harness bookkeeping over the MC page") fn pws(p: u64, k: u64, v: u64) -> u64 {
    return mws(MC_PB0 + p * MC_PBW + k, v);
}

@trusted("raw syscall: mmap(NULL, 8 MiB, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS); halts when it fails") fn mc_init() -> u64 {
    if mc_pg == 0 {
        let a = syscall6(9, 0, MC_WORDS * 8, 3, 33, 18446744073709551615, 0);
        if a > 140737488355328 {
            exit(97);
        }
        mc_pg = a;
    }
    return 0;
}

@trusted("raw syscall: futex(a, FUTEX_WAIT, v, 2 ms) on an MC page word") fn mc_fwait(a: u64, v: u64) -> u64 {
    store64(bufaddr(mc_ts), 0);
    store64(bufaddr(mc_ts) + 8, 2000000);
    return syscall6(202, a, 0, v & 4294967295, bufaddr(mc_ts), 0, 0);
}

@trusted("raw syscall: futex(a, FUTEX_WAKE, all) on an MC page word") fn mc_fwake(a: u64) -> u64 {
    return syscall6(202, a, 1, 2147483647, 0, 0, 0);
}

@trusted("raw syscall: fork") fn mc_fork1() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

var mc_nap: [u8; 16];

// fork, again after a 2 ms nap while it fails (EAGAIN at the user's process
// limit, which several explorers at once reach: a participant that never
// started would read as a deadlock), for 10 s at most; then exit 97.
@trusted("raw syscalls: fork; nanosleep of 2 ms on its own 16-byte mc_nap between tries") fn mc_fork() -> u64 {
    let i = 0;
    while i < 5000 fuel 5000 {
        let pid = mc_fork1();
        if pid < 9223372036854775808 {
            return pid;
        }
        store64(bufaddr(mc_nap), 0);
        store64(bufaddr(mc_nap) + 8, 2000000);
        syscall6(35, bufaddr(mc_nap), 0, 0, 0, 0, 0);
        i = i + 1;
    }
    put('m'); put('c'); put(':'); put(' '); put('f'); put('o'); put('r'); put('k'); put(10);
    flush();
    exit(97);
    return 0;
}

@trusted("raw syscall: wait4(pid, mc_st, options): the pid, its status in mc_st") fn mc_wait4(pid: u64, opt: u64) -> u64 {
    store64(bufaddr(mc_st), 0);
    return syscall6(61, pid, bufaddr(mc_st), opt, 0, 0, 0);
}

@trusted("mc: harness bookkeeping") fn mc_wstat() -> u64 {
    return mc_st[0] | (mc_st[1] << 8) | (mc_st[2] << 16) | (mc_st[3] << 24);
}

@trusted("raw syscall: kill(pid, SIGKILL)") fn mc_kill(pid: u64) -> u64 {
    return syscall6(62, pid, 9, 0, 0, 0, 0);
}

@trusted("raw syscall: exit_group(code), stdout flushed first") fn mc_exit_now(code: u64) -> ! {
    flush();
    syscall6(231, code, 0, 0, 0, 0, 0);
    return 0;
}

// ---- regions ----

// Bytes [a, a + n) are shared: kind MR_SYNC, MR_DATA or MR_QUIET.
@trusted("mc: harness bookkeeping over the MC page") fn mc_region(a: u64, n: u64, kind: u64) -> u64 {
    let k = mw(MCH_NREG);
    if k >= MC_REGMAX {
        exit(97);
    }
    mws(MC_REG + 3 * k, a);
    mws(MC_REG + 3 * k + 1, n);
    mws(MC_REG + 3 * k + 2, kind);
    mws(MCH_NREG, k + 1);
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_shared(a: u64, n: u64) -> u64 { return mc_region(a, n, MR_SYNC); }
@trusted("mc: harness bookkeeping") fn mc_data(a: u64, n: u64) -> u64 { return mc_region(a, n, MR_DATA); }
@trusted("mc: harness bookkeeping") fn mc_quiet(a: u64, n: u64) -> u64 { return mc_region(a, n, MR_QUIET); }
@trusted("mc: harness bookkeeping") fn mc_handoff(a: u64, n: u64) -> u64 { return mc_region(a, n, MR_HAND); }

// The kind of address a: the last region registered that holds it wins (a
// data or quiet range inside a shared mapping); 0 when none.
@trusted("mc: harness bookkeeping over the MC page") fn mc_kind(a: u64) -> u64 {
    let n = mw(MCH_NREG);
    let k = n;
    while k > 0 fuel MC_REGMAX {
        k = k - 1;
        let b = mw(MC_REG + 3 * k);
        if a >= b && a - b < mw(MC_REG + 3 * k + 1) {
            return mw(MC_REG + 3 * k + 2);
        }
    }
    return 0;
}

// Region index and offset of a, for the reports: index * 2^32 + offset.
@trusted("mc: harness bookkeeping over the MC page") fn mc_where(a: u64) -> u64 {
    let n = mw(MCH_NREG);
    let k = 0;
    while k < n fuel MC_REGMAX {
        let b = mw(MC_REG + 3 * k);
        if a >= b && a - b < mw(MC_REG + 3 * k + 1) {
            return (k << 32) | (a - b);
        }
        k = k + 1;
    }
    return MC_NONE;
}

// ---- events, coverage ----

@trusted("mc: harness bookkeeping over the MC page") fn mc_ev(p: u64, kind: u64, line: u64, a: u64, v: u64) -> u64 {
    let n = mw(MCH_NEV);
    if n < MC_EVMAX {
        let b = MC_EV0 + n * MC_EVW;
        mws(b, p);
        mws(b + 1, kind);
        mws(b + 2, line);
        mws(b + 3, a);
        mws(b + 4, v);
    }
    mws(MCH_NEV, wadd(n, 1));
    return 0;
}

@trusted("mc: one byte of the coverage map (16 * 16384 bytes at word MC_COV) set; the index is checked") fn mc_cov(line: u64) -> u64 {
    let f = line / 100000;
    let l = line % 100000;
    if f < 16 && l < 16384 && mc_pg != 0 {
        store8(mc_pg + MC_COV * 8 + f * 16384 + l, 1);
    }
    return 0;
}

@trusted("mc: one byte of the coverage map read; the index is checked") fn mc_covd(f: u64, l: u64) -> u64 {
    if f < 16 && l < 16384 && mc_pg != 0 {
        return load8(mc_pg + MC_COV * 8 + f * 16384 + l);
    }
    return 0;
}

// ---- metadata of a word (races, single writer, release clocks) ----
//
// entry: 0 key (word address + 1), 1 owner (participant + 1), 2 last
// writer (+ 1), 3 its epoch, 4 its line, 5 the owner's line, 8..15 read
// epoch per participant, 16..23 read line, 24..31 release clock.

@trusted("mc: harness bookkeeping over the MC page") fn mc_mt(w: u64) -> u64 {
    let key = w + 1;
    let h = wmul(w >> 3, 2654435761) & (MC_MT - 1);
    let i = 0;
    while i < MC_MT fuel MC_MT {
        let e = MC_MT0 + ((h + i) & (MC_MT - 1)) * MC_MTW;
        let k = mw(e);
        if k == key {
            return e;
        }
        if k == 0 {
            mws(e, key);
            return e;
        }
        i = i + 1;
    }
    exit(97);
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_vc(p: u64, q: u64) -> u64 {
    return pw(p, PS_VC + q);
}

@trusted("mc: harness bookkeeping") fn mc_tick(p: u64) -> u64 {
    pws(p, PS_VC + p, wadd(pw(p, PS_VC + p), 1));
    return 0;
}

// p's clock joined with the 8 words at word src of the page.
@trusted("mc: harness bookkeeping") fn mc_join(p: u64, src: u64) -> u64 {
    let q = 0;
    while q < MC_MAXP fuel MC_MAXP {
        let v = mw(src + q);
        if v > pw(p, PS_VC + q) {
            pws(p, PS_VC + q, v);
        }
        q = q + 1;
    }
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_violate(st: u64, p: u64, line: u64, a: u64, b: u64, q: u64, line2: u64) -> u64 {
    if mw(MCH_STATUS) == MS_RUN {
        mws(MCH_ERRP, p);
        mws(MCH_ERRL, line);
        mws(MCH_ERRA, a);
        mws(MCH_ERRB, b);
        mws(MCH_ERRQ, q);
        mws(MCH_ERRL2, line2);
        mws(MCH_STATUS, st);
        mc_fwake(mwa(MCH_STATUS));
    }
    return 0;
}

// A read of data word w by p: no write of another participant may be
// unordered before it.
@trusted("mc: harness bookkeeping") fn mc_race_rd(p: u64, w: u64, line: u64) -> u64 {
    let e = mc_mt(w);
    let lw = mw(e + 2);
    if lw != 0 && lw - 1 != p && lw - 1 < MC_MAXP && mw(e + 3) > mc_vc(p, lw - 1) {
        mc_violate(MS_RACE, p, line, w, 1, lw - 1, mw(e + 4));
    }
    if p < MC_MAXP {
        mws(e + 8 + p, mc_vc(p, p));
        mws(e + 16 + p, line);
    }
    return 0;
}

// A write of data word w by p: no read or write of another participant may
// be unordered before it.
@trusted("mc: harness bookkeeping") fn mc_race_wr(p: u64, w: u64, line: u64) -> u64 {
    let e = mc_mt(w);
    let lw = mw(e + 2);
    if lw != 0 && lw - 1 != p && lw - 1 < MC_MAXP && mw(e + 3) > mc_vc(p, lw - 1) {
        mc_violate(MS_RACE, p, line, w, 2, lw - 1, mw(e + 4));
    }
    let q = 0;
    while q < MC_MAXP fuel MC_MAXP {
        if q != p && mw(e + 8 + q) > mc_vc(p, q) {
            mc_violate(MS_RACE, p, line, w, 3, q, mw(e + 16 + q));
        }
        mws(e + 8 + q, 0);
        q = q + 1;
    }
    mws(e + 2, p + 1);
    mws(e + 3, mc_vc(p, p));
    mws(e + 4, line);
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_owner(p: u64, w: u64, line: u64) -> u64 {
    if mw(MCH_SW) == 0 {
        return 0;
    }
    let e = mc_mt(w);
    let o = mw(e + 1);
    if o == 0 {
        mws(e + 1, p + 1);
        mws(e + 5, line);
    } else if o != p + 1 {
        mc_violate(MS_WRITERS, p, line, w, 0, o - 1, mw(e + 5));
    }
    return 0;
}

// ---- store buffers ----

@trusted("mc: a store of width 1 or 8 at a, an address in a region the harness registered (mapped shared before the fork)") fn mc_raw_st(a: u64, v: u64, wd: u64) -> u64 {
    if wd == 1 {
        store8(a, v & 255);
    } else {
        store64(a, v);
    }
    return 0;
}

@trusted("mc: a load of width 1 or 8 at a, an address the instrumented code loads from") fn mc_raw_ld(a: u64, wd: u64) -> u64 {
    if wd == 1 {
        return load8(a);
    }
    return load64(a);
}

// Flush p's oldest buffered store to memory: a release of the clock it was
// issued with when it is a synchronization word.
@trusted("mc: harness bookkeeping") fn mc_flush1(p: u64) -> u64 {
    let h = pw(p, PS_BH);
    if h == pw(p, PS_BT) {
        return 0;
    }
    let e = PS_BUF + (h % MC_BUFN) * PS_BUFW;
    let a = pw(p, e);
    let v = pw(p, e + 1);
    let wd = pw(p, e + 2);
    mc_raw_st(a, v, wd);
    if mc_kind(a) == MR_SYNC {
        let m = mc_mt(a - (a & 7));
        let q = 0;
        while q < MC_MAXP fuel MC_MAXP {
            mws(m + 24 + q, pw(p, e + 4 + q));
            q = q + 1;
        }
    }
    mc_ev(p, ME_FLUSH, pw(p, e + 3), a, v);
    pws(p, PS_BH, h + 1);
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_drain(p: u64) -> u64 {
    let i = 0;
    while pw(p, PS_BH) != pw(p, PS_BT) && i < MC_BUFN fuel MC_BUFN {
        mc_flush1(p);
        i = i + 1;
    }
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_push(p: u64, a: u64, v: u64, wd: u64, line: u64) -> u64 {
    if pw(p, PS_BT) - pw(p, PS_BH) >= MC_BUFN {
        mc_flush1(p);
    }
    let t = pw(p, PS_BT);
    let e = PS_BUF + (t % MC_BUFN) * PS_BUFW;
    pws(p, e, a);
    pws(p, e + 1, v);
    pws(p, e + 2, wd);
    pws(p, e + 3, line);
    let q = 0;
    while q < MC_MAXP fuel MC_MAXP {
        pws(p, e + 4 + q, pw(p, PS_VC + q));
        q = q + 1;
    }
    pws(p, PS_BT, t + 1);
    return 0;
}

// The byte at x as p sees it: its newest buffered store over memory; bit
// 8 set when it came from the buffer.
@trusted("mc: harness bookkeeping") fn mc_byte(p: u64, x: u64) -> u64 {
    let h = pw(p, PS_BH);
    let t = pw(p, PS_BT);
    let i = t;
    while i > h fuel MC_BUFN {
        i = i - 1;
        let e = PS_BUF + (i % MC_BUFN) * PS_BUFW;
        let a = pw(p, e);
        let wd = pw(p, e + 2);
        if x >= a && x - a < wd {
            return ((pw(p, e + 1) >> (8 * (x - a))) & 255) | 256;
        }
    }
    return mc_raw_ld(x, 1);
}

// ---- scheduling ----

@trusted("mc: harness bookkeeping") fn mc_np() -> u64 {
    return mw(MCH_NP);
}

// The agents that can move: bit p a participant that is ready, bit 8 + p
// p's flusher. With the backstop on (MCH_TOUT != 0) a participant blocked
// in a futex wait can move too (its timeout): always when nothing else
// can, and while the run has taken fewer than MCH_TOUT - 1 timeouts that
// it chose over another agent.
@trusted("mc: harness bookkeeping") fn mc_enabled() -> u64 {
    let n = mc_np();
    let m = 0;
    let p = 0;
    while p < n && p < MC_MAXP fuel MC_MAXP {
        if pw(p, PS_STATE) == MCP_READY {
            m = m | (1 << p);
        }
        if pw(p, PS_BH) != pw(p, PS_BT) {
            m = m | (1 << (8 + p));
        }
        p = p + 1;
    }
    let t = mw(MCH_TOUT);
    if t != 0 && (m == 0 || mw(MCH_NTO) + 1 < t) {
        m = m | mc_blocked();
    }
    return m;
}

// The participants blocked in a futex wait.
@trusted("mc: harness bookkeeping") fn mc_blocked() -> u64 {
    let n = mc_np();
    let m = 0;
    let p = 0;
    while p < n && p < MC_MAXP fuel MC_MAXP {
        if pw(p, PS_STATE) == MCP_BLOCKED {
            m = m | (1 << p);
        }
        p = p + 1;
    }
    return m;
}

@trusted("mc: harness bookkeeping") fn mc_low(m: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        if (m >> i) & 1 == 1 {
            return i;
        }
        i = i + 1;
    }
    return MC_NONE;
}

@trusted("mc: harness bookkeeping") fn mc_alldone() -> u64 {
    let n = mc_np();
    let p = 0;
    while p < n && p < MC_MAXP fuel MC_MAXP {
        if pw(p, PS_STATE) != MCP_DONE && pw(p, PS_STATE) != MCP_DEAD {
            return 0;
        }
        p = p + 1;
    }
    return 1;
}

// Park this process until the run ends (the run root kills it).
@trusted("mc: harness bookkeeping") fn mc_park() -> u64 {
    let i = 0;
    while i < MC_FUEL fuel MC_FUEL {
        mc_fwait(mwa(MCH_PARK), 0);
        i = i + 1;
    }
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_stop(me: u64) -> u64 {
    if me == MC_NONE {
        return 0;
    }
    if pw(me, PS_STATE) == MCP_DONE || pw(me, PS_STATE) == MCP_DEAD {
        return 0;
    }
    return mc_park();
}

// Decide who moves next, as participant me (MC_NONE: the run root), until
// the choice is me; flushes run here. Returns when me may go on.
@trusted("mc: harness bookkeeping") fn mc_sched(me: u64) -> u64 {
    let it = 0;
    while it < MC_FUEL fuel MC_FUEL {
        it = it + 1;
        if mw(MCH_STATUS) != MS_RUN {
            return mc_stop(me);
        }
        let en = mc_enabled();
        if en == 0 {
            if mc_alldone() == 1 {
                mws(MCH_STATUS, MS_DONE);
                mc_fwake(mwa(MCH_STATUS));
            } else {
                let n = mc_np();
                let p = 0;
                let bp = MC_NONE;
                while p < n && p < MC_MAXP fuel MC_MAXP {
                    if pw(p, PS_STATE) == MCP_BLOCKED && bp == MC_NONE {
                        bp = p;
                    }
                    p = p + 1;
                }
                if bp == MC_NONE {
                    mc_violate(MS_DEADLOCK, 0, 0, 0, 0, MC_NONE, 0);
                } else {
                    mc_violate(MS_DEADLOCK, bp, pw(bp, PS_LINE), pw(bp, PS_WADDR), 0, MC_NONE, 0);
                }
            }
            return mc_stop(me);
        }
        let d = mw(MCH_STEP);
        if d >= MC_MAXD {
            mc_violate(MS_DEPTH, 0, 0, d, 0, MC_NONE, 0);
            return mc_stop(me);
        }
        // a timeout is never the default while anything else can move
        let base = en & (mc_blocked() ^ MC_NONE);
        let last = mw(MCH_LAST);
        let cost = 0;
        let def = mc_low(base);
        if base == 0 {
            // only backstops can fire: round robin from the last agent, so
            // no sleeper times out forever while another never does
            base = en;
            cost = 1;
            def = mc_low(en);
            if last < 16 {
                let r = mc_low(en >> (last + 1));
                if r != MC_NONE {
                    def = last + 1 + r;
                }
            }
        } else if last < 16 && (base >> last) & 1 == 1 {
            cost = 1;
            def = last;
            if last < 8 && (pw(last, PS_YIELD) == 1 || pw(last, PS_SPIN) >= MC_SPIN) {
                // it yields or spins: the default is the next agent round
                // robin (staying is the alternative that costs one)
                pws(last, PS_SPIN, 0);
                let o = base & ((1 << last) ^ MC_NONE);
                if o != 0 {
                    def = mc_low(o);
                    let rr = mc_low(o >> (last + 1));
                    if rr != MC_NONE {
                        def = last + 1 + rr;
                    }
                }
            }
        }
        if last < 8 {
            pws(last, PS_YIELD, 0);
        }
        let ch = def;
        if d < mw(MCH_PREFN) {
            ch = mw(MC_PREF + d);
            if ch >= 16 || (en >> ch) & 1 == 0 {
                mc_violate(MS_REPLAY, 0, 0, d, ch, MC_NONE, 0);
                return mc_stop(me);
            }
        }
        let pre = mw(MCH_PRE);
        if ch != def && cost == 1 {
            mws(MCH_PRE, pre + 1);
        }
        let lb = MC_LOG + d * MC_LOGW;
        mws(lb, ch);
        mws(lb + 1, en);
        mws(lb + 2, def);
        mws(lb + 3, pre);
        mws(lb + 4, cost);
        mws(MCH_STEP, d + 1);
        mws(MCH_LAST, ch);
        if ch >= 8 {
            mc_flush1(ch - 8);
        } else {
            if pw(ch, PS_STATE) == MCP_BLOCKED {
                // the schedule chose its futex wait's timeout
                if base != en {
                    mws(MCH_NTO, mw(MCH_NTO) + 1);
                }
                pws(ch, PS_STATE, MCP_READY);
                pws(ch, PS_WRES, 1);
            }
            if ch == me {
                return 0;
            }
            mws(MCH_CUR, ch + 1);
            mc_fwake(mwa(MCH_CUR));
            if me == MC_NONE {
                return 0;
            }
            if pw(me, PS_STATE) == MCP_DONE || pw(me, PS_STATE) == MCP_DEAD {
                return 0;
            }
            // wait for the baton
            let w = 0;
            while mw(MCH_CUR) != me + 1 && w < MC_FUEL fuel MC_FUEL {
                if mw(MCH_STATUS) != MS_RUN {
                    return mc_park();
                }
                mc_fwait(mwa(MCH_CUR), mw(MCH_CUR));
                w = w + 1;
            }
            if mw(MCH_STATUS) != MS_RUN {
                return mc_park();
            }
            return 0;
        }
    }
    return 0;
}

// A scheduling point of the running participant before an operation.
@trusted("mc: harness bookkeeping") fn mc_point(kind: u64, line: u64, a: u64) -> u64 {
    let p = mc_me - 1;
    pws(p, PS_SPIN, wadd(pw(p, PS_SPIN), 1));
    pws(p, PS_KIND, kind);
    pws(p, PS_LINE, line);
    pws(p, PS_ADDR, a);
    return mc_sched(p);
}

// ---- the hooks (the instrumented protocol file calls these) ----

var mc_sonly: u64;                  // 1: only loads of synchronization words count toward MC_SPIN

// Which loads count toward a spin (MC_SPIN points without a store move
// the default on): every load (0, the default), or with on = 1 only loads
// of synchronization words, so a participant that copies a long record of
// data words (mc_data) is not taken for a spinner and needs no preemption
// to keep running through it.
@trusted("mc: harness bookkeeping") fn mc_spin_sync_only(on: u64) -> u64 {
    mc_sonly = on;
    return 0;
}

@trusted("mc: the load hook: a raw load of width wd at a outside a run or outside the registered regions") fn mc_ld(line: u64, a: u64, wd: u64) -> u64 {
    if mc_me == 0 {
        return mc_raw_ld(a, wd);
    }
    let k = mc_kind(a);
    if k == 0 || k == MR_QUIET {
        return mc_raw_ld(a, wd);
    }
    if k == MR_DATA && mw(MCH_DSC) == 1 {
        return mc_ld_sc(line, a, wd);
    }
    let p = mc_me - 1;
    mc_cov(line);
    if k == MR_DATA && mc_sonly == 1 {
        // a load of payload is no spin: only loads of synchronization
        // words count toward MC_SPIN (mc_point adds the one back)
        pws(p, PS_SPIN, wsub(pw(p, PS_SPIN), 1));
    }
    mc_point(ME_LD, line, a);
    let v = 0;
    let own = 1;
    let i = 0;
    while i < wd && i < 8 fuel 8 {
        let b = mc_byte(p, a + i);
        if b < 256 {
            own = 0;
        }
        v = v | ((b & 255) << (8 * i));
        i = i + 1;
    }
    mc_tick(p);
    let w = a - (a & 7);
    if k == MR_DATA || k == MR_HAND {
        mc_race_rd(p, w, line);
        if wd == 8 && (a & 7) != 0 {
            mc_race_rd(p, w + 8, line);
        }
    } else if own == 0 {
        mc_join(p, mc_mt(w) + 24);
    }
    mc_ev(p, ME_LD, line, a, v);
    return v;
}

@trusted("mc: the store hook: a raw store of width wd at a outside a run or outside the registered regions") fn mc_st(line: u64, a: u64, v: u64, wd: u64) -> u64 {
    if mc_me == 0 {
        return mc_raw_st(a, v, wd);
    }
    let k = mc_kind(a);
    if k == 0 || k == MR_QUIET {
        return mc_raw_st(a, v, wd);
    }
    if k == MR_DATA && mw(MCH_DSC) == 1 {
        return mc_st_sc(line, a, v, wd);
    }
    let p = mc_me - 1;
    mc_cov(line);
    mc_tick(p);
    let w = a - (a & 7);
    if k != MR_HAND {
        mc_owner(p, w, line);
    }
    if k == MR_DATA || k == MR_HAND {
        mc_race_wr(p, w, line);
        if wd == 8 && (a & 7) != 0 {
            mc_race_wr(p, w + 8, line);
        }
    }
    mc_ev(p, ME_ST, line, a, v);
    pws(p, PS_SPIN, 0);
    return mc_push(p, a, v, wd, line);
}

// Data accesses with mc_data_sc on: race-checked (vector clocks) but no
// scheduling points, and a store goes straight to memory rather than
// through the store buffer (no single-writer check either: data words
// change hands across phases; the races say whether they may). For a
// protocol whose payload is ordered only by its synchronization words
// this loses no schedule that matters: a run with no race reads every data
// word's one HB-latest write whatever the order of the data accesses
// between the synchronization points (the DRF reduction CHESS makes), and
// a run with one is reported as a race. It cuts the points per run to the
// synchronization words' (xe_par's phases touch thousands of data words).
@trusted("mc: the data load hook with mc_data_sc on: a raw load of width wd at a, an address in a registered data region") fn mc_ld_sc(line: u64, a: u64, wd: u64) -> u64 {
    let p = mc_me - 1;
    mc_cov(line);
    let v = mc_raw_ld(a, wd);
    mc_tick(p);
    let w = a - (a & 7);
    mc_race_rd(p, w, line);
    if wd == 8 && (a & 7) != 0 {
        mc_race_rd(p, w + 8, line);
    }
    return v;
}

@trusted("mc: the data store hook with mc_data_sc on: a raw store of width wd at a, an address in a registered data region") fn mc_st_sc(line: u64, a: u64, v: u64, wd: u64) -> u64 {
    let p = mc_me - 1;
    mc_cov(line);
    mc_tick(p);
    let w = a - (a & 7);
    mc_race_wr(p, w, line);
    if wd == 8 && (a & 7) != 0 {
        mc_race_wr(p, w + 8, line);
    }
    pws(p, PS_SPIN, 0);
    return mc_raw_st(a, v, wd);
}

// The load hooks return their value through a load (mc_ldw), as the load
// they replace does: tl0c/taint.tl follows no load, so a protocol loop
// bounded by a loaded word is checked as the real one is (error 211
// otherwise, through mc's own argument-sized globals).
var mc_ldw: [u8; 8];
@trusted("mc: hook") fn mc_ld64(line: u64, a: u64) -> u64 { store64(bufaddr(mc_ldw), mc_ld(line, a, 8)); return load64(bufaddr(mc_ldw)); }
@trusted("mc: hook") fn mc_ld8(line: u64, a: u64) -> u64 { store64(bufaddr(mc_ldw), mc_ld(line, a, 1)); return load64(bufaddr(mc_ldw)); }
@trusted("mc: hook") fn mc_st64(line: u64, a: u64, v: u64) -> u64 { return mc_st(line, a, v, 8); }
@trusted("mc: hook") fn mc_st8(line: u64, a: u64, v: u64) -> u64 { return mc_st(line, a, v & 255, 1); }

@trusted("mc: the fence hook: drains this participant's store buffer") fn mc_fence(line: u64) -> u64 {
    if mc_me == 0 {
        return 0;
    }
    let p = mc_me - 1;
    mc_cov(line);
    mc_ev(p, ME_FENCE, line, 0, 0);
    return mc_drain(p);
}

@trusted("mc: hook") fn mc_pause(line: u64) -> u64 {
    return 0;
}

// n bytes from s to d (xo_ntcpy): word stores through the store buffer
// (non-temporal stores' weaker order is not modelled).
@trusted("mc: hook") fn mc_cpy(line: u64, d: u64, s: u64, n: u64) -> u64 {
    let j = 0;
    while j + 8 <= n fuel 1048576 {
        mc_st(line, d + j, mc_ld(line, s + j, 8), 8);
        j = j + 8;
    }
    return 0;
}

// futex(a, FUTEX_WAIT, v): 0 woken, -11 when the word no longer holds v,
// -110 on a timeout the schedule chose.
@trusted("mc: the futex wait hook") fn mc_wait(line: u64, a: u64, v: u64, ns: u64) -> u64 {
    if mc_me == 0 {
        return 18446744073709551605;
    }
    let p = mc_me - 1;
    mc_cov(line);
    mc_point(ME_SLEEP, line, a);
    mc_drain(p);
    let cur = mc_raw_ld(a, 8);
    if (cur & 4294967295) != (v & 4294967295) {
        mc_ev(p, ME_NOSLEEP, line, a, cur);
        return 18446744073709551605;
    }
    mc_ev(p, ME_SLEEP, line, a, v);
    pws(p, PS_WADDR, a);
    pws(p, PS_WRES, 0);
    pws(p, PS_STATE, MCP_BLOCKED);
    mc_sched(p);
    pws(p, PS_STATE, MCP_READY);
    if pw(p, PS_WRES) == 1 {
        mc_ev(p, ME_TIMEOUT, line, a, 0);
        return 18446744073709551506;
    }
    mc_ev(p, ME_WOKEN, line, a, 0);
    return 0;
}

// futex(a, FUTEX_WAKE, n): the sleepers woken.
@trusted("mc: the futex wake hook") fn mc_wake(line: u64, a: u64, n: u64) -> u64 {
    if mc_me == 0 {
        return 0;
    }
    let p = mc_me - 1;
    mc_cov(line);
    mc_point(ME_WAKE, line, a);
    mc_drain(p);
    mc_tick(p);
    let k = 0;
    let q = 0;
    let np = mc_np();
    while q < np && q < MC_MAXP fuel MC_MAXP {
        if k < n && pw(q, PS_STATE) == MCP_BLOCKED && pw(q, PS_WADDR) == a {
            pws(q, PS_STATE, MCP_READY);
            pws(q, PS_WRES, 0);
            mc_join(q, MC_PB0 + p * MC_PBW + PS_VC);
            k = k + 1;
        }
        q = q + 1;
    }
    mc_ev(p, ME_WAKE, line, a, k);
    return k;
}

// sched_yield or a nap: a scheduling point whose default moves on.
@trusted("mc: the yield hook") fn mc_yield(line: u64) -> u64 {
    if mc_me == 0 {
        return 0;
    }
    let p = mc_me - 1;
    mc_cov(line);
    pws(p, PS_YIELD, 1);
    mc_point(ME_LD, line, 0);
    return 0;
}

// A raw futex syscall (syscall6(202, a, op, v, ts, ...)): op 0 waits (the
// timeout only as the run's backstop allows), op 1 wakes; the private flag
// (128) is ignored.
@trusted("mc: the raw futex hook") fn mc_futex(line: u64, a: u64, op: u64, v: u64, ts: u64, x: u64, y: u64) -> u64 {
    let o = op & 127;
    if o == 0 {
        return mc_wait(line, a, v, ts);
    }
    if o == 1 {
        return mc_wake(line, a, v);
    }
    return 0;
}

var mc_clock: u64;

// The TSC and the monotonic clock: a private counter that jumps 2^20 a
// read, so a spin budget in ticks or ns runs out after a few reads.
@trusted("mc: the clock hook") fn mc_tsc(line: u64) -> u64 {
    mc_clock = wadd(mc_clock, 1048576);
    return mc_clock;
}

// A participant dies here (the harness injects a crash): its stores still
// in the buffer are lost, it never runs again, and no violation is
// recorded; the others must cope.
@trusted("mc: harness bookkeeping") fn mc_die() -> u64 {
    if mc_me == 0 {
        return 0;
    }
    let p = mc_me - 1;
    pws(p, PS_BH, pw(p, PS_BT));
    mc_ev(p, ME_EXIT, 1, 0, 0);
    pws(p, PS_STATE, MCP_DEAD);
    mc_sched(p);
    mc_me = 0;
    return mc_exit_now(0);
}

// 1 when participant q has not died (mc_die) or finished.
@trusted("mc: harness bookkeeping") fn mc_alive(q: u64) -> u64 {
    if q >= MC_MAXP {
        return 0;
    }
    let s = pw(q, PS_STATE);
    if s == MCP_DEAD || s == MCP_DONE {
        return 0;
    }
    return 1;
}

// ---- harness calls ----

// The harness's check failed (code, a, b) in the running participant (or
// the run root).
@trusted("mc: harness bookkeeping") fn mc_fail(code: u64, a: u64, b: u64) -> u64 {
    let p = MC_NONE;
    if mc_me != 0 {
        p = mc_me - 1;
    }
    mws(MCH_ERRC, code);
    mc_violate(MS_ASSERT, p, 0, a, b, MC_NONE, 0);
    if mc_me != 0 {
        mc_park();
    }
    return 0;
}

@trusted("mc: harness bookkeeping") fn mc_mix(x: u64) -> u64 {
    let z = wmul(x ^ 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9);
    return z ^ (z >> 31);
}

// Fold h into the run's result (compared across complete runs: a result
// that depends on the schedule is nondet).
@trusted("mc: harness bookkeeping") fn mc_result(h: u64) -> u64 {
    mws(MCH_RES, wadd(mc_mix(mw(MCH_RES)), h));
    mws(MCH_HASRES, 1);
    return 0;
}

// Single-writer checks over every shared word (the protocol's own rule).
@trusted("mc: harness bookkeeping") fn mc_single_writer(on: u64) -> u64 {
    mws(MCH_SW, on);
    return 0;
}

// Data accesses race-checked without scheduling points (mc_ld_sc); the
// run root's setup turns it on (mc_reset clears it every run).
@trusted("mc: harness bookkeeping") fn mc_data_sc(on: u64) -> u64 {
    mws(MCH_DSC, on);
    return 0;
}

// The harness's own accesses to shared words (its payload through the
// protocol's slots), line 0 of file 0.
@trusted("mc: hook") fn mc_hld(a: u64) -> u64 { return mc_ld(0, a, 8); }
@trusted("mc: hook") fn mc_hst(a: u64, v: u64) -> u64 { return mc_st(0, a, v, 8); }

// ---- a run ----

// Clear the run's state (the prefix, the options and coverage stay; the
// regions go: the run root registers its own).
@trusted("mc: harness bookkeeping") fn mc_reset() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        if i != MCH_PREFN && i != MCH_PB && i != MCH_TOUT && i != MCH_SW {
            mws(i, 0);
        }
        i = i + 1;
    }
    i = MC_PB0;
    while i < MC_PB0 + MC_MAXP * MC_PBW fuel 16384 {
        mws(i, 0);
        i = i + 1;
    }
    i = MC_MT0;
    while i < MC_MT0 + MC_MT * MC_MTW fuel 400000 {
        mws(i, 0);
        i = i + 1;
    }
    return 0;
}

// Participant p of the run: wait to be scheduled, run the harness's body,
// end.
@trusted("mc: harness bookkeeping") fn mc_part(p: u64) -> ! {
    mc_me = p + 1;
    pws(p, PS_VC + p, 1);
    pws(p, PS_KIND, ME_START);
    pws(p, PS_STATE, MCP_READY);
    mc_fwake(mwa(MCH_ENTERED));
    let i = 0;
    while mw(MCH_CUR) != p + 1 && i < MC_FUEL fuel MC_FUEL {
        if mw(MCH_STATUS) > MS_RUN {
            mc_park();
        }
        mc_fwait(mwa(MCH_CUR), mw(MCH_CUR));
        i = i + 1;
    }
    mc_ev(p, ME_START, 0, 0, 0);
    mch_proc(p);
    mc_ev(p, ME_EXIT, 0, 0, 0);
    pws(p, PS_STATE, MCP_DONE);
    mc_sched(p);
    mc_me = 0;
    return mc_exit_now(0);
}

@trusted("mc: harness bookkeeping") fn mc_nready(n: u64) -> u64 {
    let k = 0;
    let p = 0;
    while p < n && p < MC_MAXP fuel MC_MAXP {
        if pw(p, PS_STATE) == MCP_READY {
            k = k + 1;
        }
        p = p + 1;
    }
    return k;
}

@trusted("raw syscall: prctl(PR_SET_PDEATHSIG, SIGKILL): this process dies with its parent") fn mc_pdeath() -> u64 {
    return syscall6(157, 1, 9, 0, 0, 0, 0);
}

// The run root: the harness's setup, the participants forked, the first
// choice made; then wait until the run ends or a participant dies.
@trusted("mc: harness bookkeeping") fn mc_root() -> ! {
    mc_reset();
    mch_setup();
    let n = mch_np();
    if n == 0 || n > MC_MAXP {
        // not exit(): a setup that reaches an outlives; session's park table
        // (xe_topo's xn_pid) may exit only through its drain (tl0c 124)
        mc_exit_now(97);
    }
    mws(MCH_NP, n);
    let p = 0;
    while p < n && p < MC_MAXP fuel MC_MAXP {
        let pid = mc_fork();
        if pid == 0 {
            mc_pdeath();
            mc_part(p);
            mc_exit_now(0);
        }
        pws(p, PS_PID, pid);
        p = p + 1;
    }
    // every participant ready (each sets only its own state word)
    let i = 0;
    while mc_nready(n) < n && i < 100000 fuel 100000 {
        mc_fwait(mwa(MCH_ENTERED), 0);
        i = i + 1;
    }
    mws(MCH_LAST, MC_NONE);
    mws(MCH_STATUS, MS_RUN);
    mc_sched(MC_NONE);
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        if mw(MCH_STATUS) != MS_RUN {
            break;
        }
        mc_fwait(mwa(MCH_STATUS), MS_RUN);
        if it > 5000 {
            // 10 s with no end: the harness's code waits outside the hooks
            mc_violate(MS_HANG, mw(MCH_CUR), 0, 0, 0, MC_NONE, 0);
        }
        let r = mc_wait4(18446744073709551615, 1);
        if r != 0 && r < 140737488355328 {
            let q = 0;
            while q < n && q < MC_MAXP fuel MC_MAXP {
                if pw(q, PS_PID) == r {
                    pws(q, PS_PID, 0);
                    if pw(q, PS_STATE) != MCP_DONE && pw(q, PS_STATE) != MCP_DEAD && mw(MCH_STATUS) == MS_RUN {
                        mc_violate(MS_CRASH, q, pw(q, PS_LINE), mc_wstat(), 0, MC_NONE, 0);
                    }
                }
                q = q + 1;
            }
        }
    }
    p = 0;
    while p < n && p < MC_MAXP fuel MC_MAXP {
        let pid = pw(p, PS_PID);
        if pid > 1 {
            mc_kill(pid);
            mc_wait4(pid, 0);
        }
        p = p + 1;
    }
    return mc_exit_now(0);
}

// ---- reports ----

var mc_s_st: [u8; 112] = "?\0done\0deadlock\0race\0assert\0crash\0depth\0writers\0replay\0nondet\0hang\0";
var mc_s_ev: [u8; 112] = "?\0ld\0st\0flush\0fence\0sleep\0nosleep\0wake\0exit\0timeout\0woken\0start\0";

// Print the k-th 0-terminated string of the 112-byte table at s.
@trusted("mc: reads bytes of a 112-byte constant message table until its k-th 0-terminated string ends; every index stays below 112") fn mc_pk(s: u64, k: u64) -> u64 {
    let i = 0;
    let j = 0;
    while j < k && i < 112 fuel 112 {
        if load8(s + i) == 0 {
            j = j + 1;
        }
        i = i + 1;
    }
    while i < 112 && load8(s + i) != 0 fuel 112 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

@trusted("mc: report") fn mc_pline(l: u64) -> u64 {
    put('@');
    put_num(l / 100000);
    put(':');
    put_num(l % 100000);
    return 0;
}

@trusted("mc: report") fn mc_paddr(a: u64) -> u64 {
    let w = mc_where(a);
    if w == MC_NONE {
        put_num(a);
        return 0;
    }
    put('r');
    put_num(w >> 32);
    put('+');
    put_num(w & 4294967295);
    return 0;
}

@trusted("mc: report") fn mc_sp() -> u64 { return put(' '); }

@trusted("mc: report") fn mc_word(a: u64, b: u64, c: u64, d: u64) -> u64 {
    put(' ');
    put(a);
    if b != 0 { put(b); }
    if c != 0 { put(c); }
    if d != 0 { put(d); }
    put(' ');
    return 0;
}

var mc_show: u64;                   // events a report prints (0: the last 64)

// A report prints the last n events of the failing run (0: 64).
@trusted("mc: harness bookkeeping") fn mc_set_show(n: u64) -> u64 {
    mc_show = n;
    return 0;
}

// The violation of the last run, its last events and its schedule's
// preemptions (d:pN a participant, d:fN a flusher chosen off the default).
@trusted("mc: report") fn mc_report(runs: u64) -> u64 {
    let st = mw(MCH_STATUS);
    flush();
    put('m'); put('c'); put(':'); put(' '); put('e'); put('r'); put('r'); put('o'); put('r'); mc_sp();
    mc_pk(bufaddr(mc_s_st), st - 1);
    mc_sp();
    mc_pline(mw(MCH_ERRL));
    put(' '); put('p'); put_num(mw(MCH_ERRP));
    if st == MS_RACE {
        mc_word('w', 'o', 'r', 'd'); mc_paddr(mw(MCH_ERRA));
        mc_word('k', 0, 0, 0); put_num(mw(MCH_ERRB));
        mc_word('v', 's', 0, 0); put('p'); put_num(mw(MCH_ERRQ)); mc_sp(); mc_pline(mw(MCH_ERRL2));
    } else if st == MS_WRITERS {
        mc_word('w', 'o', 'r', 'd'); mc_paddr(mw(MCH_ERRA));
        mc_word('a', 'l', 's', 'o'); put('p'); put_num(mw(MCH_ERRQ)); mc_sp(); mc_pline(mw(MCH_ERRL2));
    } else if st == MS_DEADLOCK {
        mc_word('o', 'n', 0, 0); mc_paddr(mw(MCH_ERRA));
        // who last stored the word it sleeps on (the wake that never came)
        let k = mw(MCH_NEV);
        if k > MC_EVMAX {
            k = MC_EVMAX;
        }
        let found = 0;
        while k > 0 && found == 0 fuel MC_EVMAX {
            k = k - 1;
            let b = MC_EV0 + k * MC_EVW;
            if mw(b + 1) == ME_ST && mw(b + 3) == mw(MCH_ERRA) && mw(MCH_ERRA) != 0 {
                mc_word('s', 'e', 't', 0); put('p'); put_num(mw(b)); mc_sp(); mc_pline(mw(b + 2));
                found = 1;
            }
        }
    } else if st == MS_ASSERT {
        mc_word('c', 'h', 'e', 'k'); put_num(mw(MCH_ERRC));
        mc_sp(); put_num(mw(MCH_ERRA)); mc_sp(); put_num(mw(MCH_ERRB));
    } else if st == MS_CRASH {
        mc_word('s', 't', 'a', 't'); put_num(mw(MCH_ERRA));
    } else if st == MS_NONDET {
        mc_word('w', 'a', 's', 0); put_num(mw(MCH_ERRA));
        mc_word('n', 'o', 'w', 0); put_num(mw(MCH_ERRB));
    }
    mc_word('r', 'u', 'n', 0); put_num(runs);
    mc_word('p', 'r', 'e', 0); put_num(mw(MCH_PRE));
    put(10);
    let n = mw(MCH_NEV);
    if n > MC_EVMAX {
        n = MC_EVMAX;
    }
    let i = 0;
    let show = 64;
    if mc_show > 0 {
        show = mc_show;
    }
    if n > show {
        i = n - show;
    }
    while i < n fuel MC_EVMAX {
        let b = MC_EV0 + i * MC_EVW;
        put(' '); put(' '); put('p'); put_num(mw(b)); mc_sp();
        mc_pk(bufaddr(mc_s_ev), mw(b + 1));
        mc_sp();
        mc_pline(mw(b + 2));
        mc_sp();
        mc_paddr(mw(b + 3));
        put('='); put_num(mw(b + 4));
        put(10);
        i = i + 1;
    }
    put(' '); put(' '); put('s'); put('w'); put('i'); put('t'); put('c'); put('h'); put('e'); put('s'); put(':');
    let d = 0;
    let nd = mw(MCH_STEP);
    let shown = 0;
    while d < nd && d < MC_MAXD && shown < 40 fuel MC_MAXD {
        let c = mw(MC_LOG + d * MC_LOGW);
        if c != mw(MC_LOG + d * MC_LOGW + 2) {
            shown = shown + 1;
            mc_sp(); put_num(d); put(':');
            if c >= 8 { put('f'); put_num(c - 8); } else { put('p'); put_num(c); }
        }
        d = d + 1;
    }
    put(10);
    flush();
    return 0;
}

// ---- exploration ----

var mc_tried: [u64; 16384];
var mc_shard: u64;                  // this explorer's slice of the first deviations
var mc_nshard: u64;

// Explore only the schedules whose first choice off the default, at depth
// d to agent a, has (16 d + a) % n == i (n explorers split the tree).
@trusted("mc: harness bookkeeping") fn mc_set_shard(i: u64, n: u64) -> u64 {
    mc_shard = i;
    mc_nshard = n;
    return 0;
}

var mc_pfx: [u64; 16384];

@trusted("mc: report") fn mc_summary(runs: u64, pb: u64, maxd: u64, complete: u64) -> u64 {
    put('m'); put('c'); put(':'); put(' '); put('o'); put('k');
    mc_word('r', 'u', 'n', 's'); put_num(runs);
    mc_word('p', 'b', 0, 0); put_num(pb);
    mc_word('d', 'e', 'p', 't'); put_num(maxd);
    if complete == 1 {
        mc_word('a', 'l', 'l', 0);
    } else {
        mc_word('c', 'u', 't', 0);
    }
    put(10);
    flush();
    return 0;
}

// Explore every schedule with at most pb preemptions (at most maxruns
// runs; tout 1 lets a futex wait time out). 0 when every run passed.
@trusted("mc: the explorer over its own 16384-entry tables, indexes below MC_MAXD") fn mc_explore(pb: u64, maxruns: u64, tout: u64, sw: u64) -> u64 {
    mc_init();
    mws(MCH_PB, pb);
    mws(MCH_TOUT, tout);
    mws(MCH_SW, sw);
    let prefn = 0;
    let runs = 0;
    let res0 = 0;
    let have0 = 0;
    let maxd = 0;
    let it = 0;
    while it < maxruns fuel 1073741824 {
        it = it + 1;
        let d = 0;
        while d < prefn && d < MC_MAXD fuel MC_MAXD {
            mws(MC_PREF + d, mc_pfx[d]);
            d = d + 1;
        }
        mws(MCH_PREFN, prefn);
        mws(MCH_STATUS, MS_IDLE);
        flush();
        let pid = mc_fork();
        if pid == 0 {
            mc_pdeath();
            mc_root();
            mc_exit_now(0);
        }
        mc_wait4(pid, 0);
        runs = runs + 1;
        let st = mw(MCH_STATUS);
        if st != MS_DONE {
            if st == MS_IDLE || st == MS_RUN {
                mws(MCH_STATUS, MS_CRASH);
            }
            mc_report(runs);
            return 1;
        }
        if mw(MCH_HASRES) == 1 {
            if have0 == 0 {
                res0 = mw(MCH_RES);
                have0 = 1;
            } else if mw(MCH_RES) != res0 {
                mws(MCH_STATUS, MS_NONDET);
                mws(MCH_ERRA, res0);
                mws(MCH_ERRB, mw(MCH_RES));
                mc_report(runs);
                return 1;
            }
        }
        let n = mw(MCH_STEP);
        if n > maxd {
            maxd = n;
        }
        d = prefn;
        while d < n && d < MC_MAXD fuel MC_MAXD {
            mc_tried[d] = 1 << mw(MC_LOG + d * MC_LOGW);
            mc_pfx[d] = mw(MC_LOG + d * MC_LOGW);
            d = d + 1;
        }
        // the run's first choice off the default
        let fd = 0;
        while fd < n && fd < MC_MAXD && mw(MC_LOG + fd * MC_LOGW) == mw(MC_LOG + fd * MC_LOGW + 2) fuel MC_MAXD {
            fd = fd + 1;
        }
        // back to the deepest point with an untried choice in budget (in
        // this explorer's slice when it would be the first deviation)
        let found = 0;
        d = n;
        if d > MC_MAXD {
            d = MC_MAXD;
        }
        while d > 0 && found == 0 fuel MC_MAXD {
            d = d - 1;
            let lb = MC_LOG + d * MC_LOGW;
            if mw(lb + 3) + mw(lb + 4) <= pb {
                let k = 0;
                while k < 16 && found == 0 fuel 16 {
                    let avail = mw(lb + 1) & (mc_tried[d] ^ MC_NONE);
                    if avail == 0 {
                        break;
                    }
                    let a = mc_low(avail);
                    mc_tried[d] = mc_tried[d] | (1 << a);
                    if d > fd || mc_nshard < 2 || mc_mix(16 * d + a) % mc_nshard == mc_shard {
                        mc_pfx[d] = a;
                        prefn = d + 1;
                        found = 1;
                    }
                    k = k + 1;
                }
            }
        }
        if found == 0 {
            return mc_summary(runs, pb, maxd, 1);
        }
    }
    mc_summary(runs, pb, maxd, 0);
    return 0;
}

// Every line of files 0..nf-1 the runs reached through a hook: "cov F:L".
@trusted("mc: report") fn mc_dump_cov(nf: u64) -> u64 {
    let f = 0;
    while f < nf && f < 16 fuel 16 {
        let l = 0;
        while l < 16384 fuel 16384 {
            if mc_covd(f, l) != 0 {
                put('c'); put('o'); put('v'); put(' ');
                put_num(f); put(':'); put_num(l); put(10);
            }
            l = l + 1;
        }
        f = f + 1;
    }
    flush();
    return 0;
}
