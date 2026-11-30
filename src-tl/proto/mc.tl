// tl-proto's explicit-state bounded model checker (tl0). Protocol-generic:
// it explores every reachable global state of an I/O automaton breadth first
// and checks the protocol's safety predicate on each one. The protocol file
// built before this one defines the interface:
//
//   const KW                  words in one packed global state (<= 64)
//   fn proto_reset()          set the current state to the initial one
//   fn proto_pack(addr)       write the current state as KW words at addr
//   fn proto_unpack(addr)     load the current state from KW words at addr
//   fn proto_n_actions()      action ids are 0 .. proto_n_actions() - 1
//   fn proto_enabled(a)       1 if action a is enabled in the current state
//   fn proto_apply(a)         take action a (only called when enabled)
//   fn proto_check()          0 when every safety invariant holds, else a code
//   fn proto_put_action(a)    print action a for counterexample traces
//
// and one hook file (proto/mc_hooks.tl: identity defaults; or a protocol's
// own, e.g. proto/simplex_sym.tl) the reduction hooks shared with mc_hc.tl:
//
//   fn proto_canon(addr)      canonicalize the packed state at addr in place:
//                             a member of its orbit under a symmetry group G
//                             of the automaton (g maps transitions to
//                             transitions and the initial state to itself,
//                             proto_check is G-invariant). Must leave the
//                             current (unpacked) state unchanged.
//   fn proto_next_action(a)   the smallest action id >= a that may be enabled
//                             in the current state, or proto_n_actions(); it
//                             never skips an enabled action
//   fn proto_ample()          0, or a + 1 for one enabled action a that is an
//                             ample set {a} of the current state on its own
//                             (C0-C3 below)
//
// Build: tlc build0 rt.tl proto/<p>.tl proto/mc.tl <hooks>.tl [proto/mc_hc.tl]
// drivers/<d>.tl. Handlers must be total: an enabled action never traps.
//
// Options (globals the driver sets before mc_run; 0 is the plain search):
//   mc_sym   1: store proto_canon of every state (one representative per
//            orbit; sound for any proto_canon that stays in the orbit, a
//            weaker form only saves less).
//   mc_por   1: partial-order reduction (also read by mc_hc.tl). When
//            proto_ample returns a + 1 the state is expanded by a alone. The
//            hook guarantees for {a}: C0 a is enabled; C1 on every path from
//            the state, no action dependent on a runs before one with a's
//            effect (or the hook argues the path's state is reached through
//            a); C2 a is invisible (changes no variable proto_check reads);
//            C3 the state graph is acyclic (a ranking every action strictly
//            increases), so no cycle postpones a. Safety is preserved.
//
// Memory: every state (KW words), a trace link (parent << 24 | action) and a
// table of 2 * cap slots holding index + 1, all from mmap rather than the
// arena, so cap is bounded only by RAM (mc_hc.tl is the compact store).
//
// Counterexample traces are replayed: with mc_sym the stored actions act on
// representatives, so mc_put_trace re-finds at each step a concrete enabled
// action whose canonical successor is the stored state, printing a concrete
// run from the initial state.

const MC_FUEL = 1099511627776;
const MC_ACT_BITS = 24;

var mc_sym: u64;
var mc_por: u64;

var mc_cap: u64;
var mc_n: u64;
var mc_head: u64;
var mc_edges: u64;
var mc_violation: u64;
var mc_code: u64;
var mc_truncated: u64;
var mc_depth_max: u64;
var mc_ample: u64;
var mc_peak_front: u64;

var mc_alloc: u64;
var mc_slots: u64;
var mc_states_mem: u64;
var mc_table: u64;
var mc_info: u64;
var mc_tmp: u64;
var mc_r1: u64;
var mc_r2: u64;
var mc_r3: u64;
var mc_r4: u64;

// Word i of a span of n words at base; halts past it.
@span(base, n * 8) fn mc_ld(base: u64, n: u64, i: u64) -> u64 {
    if i < n {
        return mem_ld64(base, n, i);
    }
    rt_fatal(70);
    return 0;
}

@span(base, n * 8) fn mc_st(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i < n {
        mem_st64(base, n, i, v);
        return 0;
    }
    rt_fatal(70);
    return 0;
}

// x + 1, saturating (counters and depths).
fn mc_inc(x: u64) -> u64 {
    if x < 18446744073709551615 {
        return x + 1;
    }
    return x;
}

// The address of state k's slot (KW words) in the state store.
@trusted("mc_states_mem maps mc_alloc * KW words (mc_init sets both together); k < mc_alloc is checked, so the slot's KW words lie inside it") @span(return, KW * 8) fn mc_slot(k: u64) -> u64 {
    let n = mc_alloc;
    if n < MC_FUEL && k < n {
        let nb = n * KW * 8;
        let off = k * KW * 8;
        if off < nb {
            return mem_at(mc_states_mem, nb, off);
        }
    }
    rt_fatal(70);
    return 0;
}

fn mc_copy(dst: u64, src: u64) -> u64 {
    let i = 0;
    while i < KW fuel 64 {
        mem_st64(dst, KW, i, mem_ld64(src, KW, i));
        i = i + 1;
    }
    return 0;
}

// Empty the table the last run filled, then size the regions for this run.
// Regions only grow (there is no munmap), so one sized for the largest run
// is reused.
fn mc_init(cap: u64) -> u64 {
    if mc_tmp == 0 {
        mc_tmp = mem_alloc8(KW * 8 + 8);
        mc_r1 = mem_alloc8(KW * 8 + 8);
        mc_r2 = mem_alloc8(KW * 8 + 8);
        mc_r3 = mem_alloc8(KW * 8 + 8);
        mc_r4 = mem_alloc8(KW * 8 + 8);
    }
    mc_clear();
    let c = cap;
    if c >= MC_FUEL {
        rt_fatal(70);
        return 0;
    }
    if mc_alloc < c {
        mc_alloc = c;
        mc_slots = c * 2;
        mc_states_mem = rt_mmap(c * KW * 8);
        mc_table = rt_mmap(c * 2 * 8);
        mc_info = rt_mmap(c * 8);
    }
    mc_cap = c;
    mc_n = 0;
    mc_head = 0;
    mc_edges = 0;
    mc_violation = 0;
    mc_code = 0;
    mc_truncated = 0;
    mc_depth_max = 0;
    mc_ample = 0;
    mc_peak_front = 0;
    return 0;
}

// The regions mc_init maps, through halting getters the checker trusts:
// each global is 0 or the mapping mc_init made (their only assignments).
@span(return, KW * 8) fn mc_tp() -> u64 {
    if mc_tmp == 0 {
        rt_fatal(70);
        return 0;
    }
    return mc_tmp;
}

@trusted("mc_r1..mc_r4 are 0 or the KW * 8 + 8-byte mappings mc_init made (their only assignments); halts on 0 or k past 4") @span(return, KW * 8) fn mc_rp(k: u64) -> u64 {
    let p = 0;
    if k == 1 {
        p = mc_r1;
    } else if k == 2 {
        p = mc_r2;
    } else if k == 3 {
        p = mc_r3;
    } else if k == 4 {
        p = mc_r4;
    }
    if p == 0 {
        rt_fatal(70);
        return 0;
    }
    return p;
}

// The hash table (mc_slots words) and the parent/action info (mc_alloc
// words), word i read or written through mc_ld/mc_st, whose @span(base,
// n * 8) the checker proves inside. The checker cannot carry a getter's
// scaled @span(return, n * 8) to its callers, so the trusted part (the
// global maps n words) and the access are one function each.
@trusted("mc_table maps mc_slots words (mc_init sets both together); halts unless n is mc_slots and the table is mapped; mc_ld checks i < n") fn mc_tab_ld(n: u64, i: u64) -> u64 {
    if n != mc_slots || mc_table == 0 {
        rt_fatal(70);
        return 0;
    }
    return mc_ld(mc_table, n, i);
}

@trusted("mc_table maps mc_slots words (mc_init sets both together); halts unless n is mc_slots and the table is mapped; mc_st checks i < n") fn mc_tab_st(n: u64, i: u64, v: u64) -> u64 {
    if n != mc_slots || mc_table == 0 {
        rt_fatal(70);
        return 0;
    }
    return mc_st(mc_table, n, i, v);
}

@trusted("mc_info maps mc_alloc words (mc_init sets both together); halts unless n is mc_alloc and it is mapped; mc_ld checks i < n") fn mc_inf_ld(n: u64, i: u64) -> u64 {
    if n != mc_alloc || mc_info == 0 {
        rt_fatal(70);
        return 0;
    }
    return mc_ld(mc_info, n, i);
}

@trusted("mc_info maps mc_alloc words (mc_init sets both together); halts unless n is mc_alloc and it is mapped; mc_st checks i < n") fn mc_inf_st(n: u64, i: u64, v: u64) -> u64 {
    if n != mc_alloc || mc_info == 0 {
        rt_fatal(70);
        return 0;
    }
    return mc_st(mc_info, n, i, v);
}

// Empty the hash table by visiting only the slots the last run filled.
fn mc_clear() -> u64 {
    let n = mc_n;
    let slots = mc_slots;
    if n == 0 || slots == 0 {
        return 0;
    }
    let k = 0;
    while k < MC_FUEL fuel MC_FUEL {
        if k >= n {
            break;
        }
        let s = mc_hash(mc_slot(k)) % slots;
        let t = 0;
        while t < MC_FUEL fuel MC_FUEL {
            if t >= slots || mc_tab_ld(slots, s) == k + 1 {
                break;
            }
            if s < slots {
                s = s + 1;
            }
            if s >= slots {
                s = 0;
            }
            t = t + 1;
        }
        if mc_tab_ld(slots, s) == k + 1 {
            mc_tab_st(slots, s, 0);
        } else {
            rt_fatal(70);
        }
        k = k + 1;
    }
    return 0;
}

// 64-bit hash of a packed state: a multiply-xorshift chain over the words
// and the splitmix64 finalizer; never 0.
fn mc_hash(addr: u64) -> u64 {
    let h = 0x9e3779b97f4a7c15;
    let i = 0;
    while i < KW fuel 64 {
        h = wmul(h ^ mem_ld64(addr, KW, i), 0xff51afd7ed558ccd);
        h = h ^ (h >> 32);
        i = i + 1;
    }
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

fn mc_eq(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < KW fuel 64 {
        if mem_ld64(a, KW, i) != mem_ld64(b, KW, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Insert the packed state at mc_tmp: its index + 1 if new, 0 if seen, and
// sets mc_truncated (returning 0) when the store is full.
fn mc_insert(parent: u64, act: u64, depth: u64) -> u64 {
    let slots = mc_slots;
    if slots == 0 {
        rt_fatal(70);
        return 0;
    }
    let s = mc_hash(mc_tp()) % slots;
    let t = 0;
    while t < MC_FUEL fuel MC_FUEL {
        if t >= slots {
            rt_fatal(70);
            return 0;
        }
        let e = mc_tab_ld(slots, s);
        if e == 0 {
            break;
        } else if mc_eq(mc_slot(e - 1), mc_tp()) == 1 {
            return 0;
        }
        if s < slots {
            s = s + 1;
        }
        if s >= slots {
            s = 0;
        }
        t = t + 1;
    }
    let n = mc_n;
    if n == mc_cap {
        mc_truncated = 1;
        return 0;
    }
    if n >= MC_FUEL {
        rt_fatal(70);
        return 0;
    }
    mc_copy(mc_slot(n), mc_tp());
    mc_tab_st(slots, s, n + 1);
    let al = mc_alloc;
    mc_inf_st(al, n, (parent << MC_ACT_BITS) | act);
    if depth > mc_depth_max {
        mc_depth_max = depth;
    }
    let n1 = n + 1;
    mc_n = n1;
    let h = mc_head;
    if h <= n1 {
        let fr = n1 - h;
        if fr > mc_peak_front {
            mc_peak_front = fr;
        }
    }
    return n1;
}

// Take enabled action a from the state being expanded (packed at src) and
// store its successor. Returns 1 when the successor breaks an invariant.
fn mc_step(src: u64, a: u64, dep: u64) -> u64 {
    proto_apply(a);
    mc_edges = mc_inc(mc_edges);
    proto_pack(mc_tp());
    if mc_sym == 1 {
        proto_canon(mc_tp());
    }
    let k = mc_insert(mc_head, a, dep);
    if k != 0 {
        let c = proto_check();
        if c != 0 {
            mc_violation = k;
            mc_code = c;
            return 1;
        }
    }
    proto_unpack(src);
    return 0;
}

// Breadth-first search from the initial state. Stops at the first state that
// breaks an invariant (mc_violation = its index + 1, mc_code = the code).
fn mc_run(cap: u64) -> u64 {
    mc_init(cap);
    let na = proto_n_actions();
    if na >= (1 << MC_ACT_BITS) {
        mc_truncated = 1;
        return 0;
    }
    proto_reset();
    proto_pack(mc_tp());
    if mc_sym == 1 {
        proto_canon(mc_tp());
    }
    mc_insert(0, 0, 0);
    let c0 = proto_check();
    if c0 != 0 {
        mc_violation = 1;
        mc_code = c0;
        return 1;
    }
    let layer = 0;
    let layer_end = 1;
    let it = 0;
    while it < MC_FUEL fuel MC_FUEL {
        let h = mc_head;
        if h >= mc_n {
            break;
        }
        if h == layer_end {
            layer = mc_inc(layer);
            layer_end = mc_n;
        }
        let src = mc_slot(h);
        proto_unpack(src);
        let amp = 0;
        if mc_por == 1 {
            amp = proto_ample();
        }
        if amp != 0 {
            mc_ample = mc_inc(mc_ample);
            if mc_step(src, amp - 1, mc_inc(layer)) == 1 {
                return 1;
            }
        } else {
            let a = proto_next_action(0);
            let j = 0;
            while j < MC_FUEL fuel MC_FUEL {
                if a >= na {
                    break;
                } else {
                    if proto_enabled(a) == 1 {
                        if mc_step(src, a, mc_inc(layer)) == 1 {
                            return 1;
                        }
                    }
                    a = proto_next_action(a + 1);
                }
                j = j + 1;
            }
        }
        mc_head = mc_inc(h);
        it = it + 1;
    }
    return 0;
}

// Print the counterexample: one action per line from the initial state.
fn mc_put_trace() -> u64 {
    let v = mc_violation;
    if v == 0 {
        return 0;
    }
    let path = mem_alloc8(32768);
    let al = mc_alloc;
    let k = v - 1;
    let n = 0;
    while n < 4096 fuel 4096 {
        if k == 0 {
            break;
        }
        let w = mc_inf_ld(al, k);
        mem_st64(path, 4096, n, w & ((1 << MC_ACT_BITS) - 1));
        k = w >> MC_ACT_BITS;
        n = n + 1;
    }
    if k != 0 {
        rt_fatal(70);
    }
    if mc_sym == 0 {
        let q = 0;
        while q < 4096 fuel 4096 {
            if n == 0 || n > 4096 {
                break;
            } else {
                n = n - 1;
                put_word(0x20706574732020);
                proto_put_action(mem_ld64(path, 4096, n));
                put('\n');
            }
            q = q + 1;
        }
        return 0;
    }
    let na = proto_n_actions();
    proto_reset();
    proto_pack(mc_rp(3));
    mc_copy(mc_rp(1), mc_rp(3));
    proto_canon(mc_rp(1));
    let q = 0;
    while q < 4096 fuel 4096 {
        if n == 0 || n > 4096 {
            break;
        }
        n = n - 1;
        let a = mem_ld64(path, 4096, n);
        proto_unpack(mc_rp(1));
        proto_apply(a);
        proto_pack(mc_rp(2));
        proto_canon(mc_rp(2));
        let found = 0;
        let b = 0;
        while b < MC_FUEL fuel MC_FUEL {
            if b >= na || found != 0 {
                break;
            }
            proto_unpack(mc_rp(3));
            if proto_enabled(b) == 1 {
                proto_apply(b);
                proto_pack(mc_rp(4));
                mc_copy(mc_tp(), mc_rp(4));
                proto_canon(mc_tp());
                if mc_eq(mc_tp(), mc_rp(2)) == 1 {
                    found = 1;
                    put_word(0x20706574732020);
                    proto_put_action(b);
                    put('\n');
                    mc_copy(mc_rp(3), mc_rp(4));
                }
            }
            b = b + 1;
        }
        if found == 0 {
            // Unreachable for a correct proto_canon: print the
            // representative step and continue from it.
            put_word(0x203f706574732020);
            proto_put_action(a);
            put('\n');
            mc_copy(mc_rp(3), mc_rp(2));
        }
        mc_copy(mc_rp(1), mc_rp(2));
        q = q + 1;
    }
    return 0;
}

// Print up to 8 ASCII bytes packed little-endian in w.
@total fn put_word(w: u64) -> u64 {
    let x = w;
    let k = 0;
    while k < 8 fuel 8 {
        if x == 0 {
            break;
        }
        put(x & 255);
        x = x >> 8;
        k = k + 1;
    }
    return 0;
}

// The world seam of the model-checking drivers' arguments (tl0c/det.tl).
world mc_args { env: mc_arg; }

// Decimal command-line argument i of a model-checking driver, dflt when
// absent (read through sys.tl's sys_argv_raw); anything else (or an
// overflow) halts.
fn mc_arg(i: u64, dflt: u64) -> u64 {
    if argc() <= i {
        return dflt;
    }
    let n = sys_argv_raw(i);
    if n > 23 {
        rt_fatal(70);
        return dflt;
    }
    let v = 0;
    let k = 0;
    while k < n fuel 23 {
        let c = sys_arg[k];
        if c >= '0' && c <= '9' && v < 1000000000000000000 {
            v = v * 10 + (c - '0');
        } else {
            rt_fatal(70);
        }
        k = k + 1;
    }
    return v;
}

@deterministic;
