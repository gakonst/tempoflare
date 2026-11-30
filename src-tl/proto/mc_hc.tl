// tl-proto's hash-compaction model checker (tl0): the breadth-first search of
// mc.tl with SPIN-style hash compaction and a frontier-only state store.
// Built after mc.tl (it reuses mc_hash, put_word and the mc_* result globals)
// and after one file defining the optional hooks (mc_hooks.tl gives the
// identity defaults; a protocol may give its own, e.g. proto/simplex_sym.tl;
// proto_ample is used when mc_por = 1, see mc.tl):
//
//   fn proto_canon(addr)      canonicalize the packed state at addr in place
//                             (symmetry reduction; must map every state to a
//                             representative of its orbit under a group that
//                             preserves proto_enabled/apply/check)
//   fn proto_next_action(a)   the smallest action id >= a that may be enabled
//                             in the current state, or proto_n_actions(); a
//                             sound hook never skips an enabled action
//
// Visited set: one 48-bit fingerprint per state in an open-addressing table of
// 6-byte slots (home slot from the high bits of one 64-bit hash, fingerprint
// from a second mix), so a visited state costs 6 / load bytes. Frontier: a
// FIFO ring of full packed states (KW words each), the only full states kept.
// A fingerprint match with a different state omits that state; hc_cmp counts
// the stored fingerprints compared against, so hc_cmp / 2^48 bounds the
// expected number of omitted states (union bound, random hash).
//
// Counterexamples: no parent pointers are stored. On a violation the search
// keeps the violating state; mc_hc_put_trace rebuilds a chain of canonical
// states backwards (one bounded BFS per step to the predecessor's depth) and
// replays it forwards from the initial state, so the printed trace is a
// concrete run ending in a state symmetric to the violating one.

// hc_verbose = 1 prints one line per BFS layer of a full search.

const HC_M48 = 0xffffffffffff;
const HC_HI16 = 0xffff000000000000;
const HC_FUEL = 1099511627776;
const HC_U64MAX = 0xffffffffffffffff;
// Bounds the checker relies on (hc_init halts past them): table slots
// 2^1..2^40, frontier ring at most 2^32 states, traces at most 4095 steps.
const HC_LGMAX = 40;
const HC_SLOTMAX = 1099511627776;
const HC_QMAX = 4294967296;
const HC_CHAIN = 4096;

@range(HC_LGMAX) var hc_lg: u64;
@range(HC_SLOTMAX) var hc_slots: u64;
var hc_limit: u64;
var hc_talloc: u64;
var hc_table: u64;
@range(HC_QMAX) var hc_qalloc: u64;
@range(HC_QMAX) var hc_qcap: u64;
var hc_q: u64;
@range(HC_QMAX) var hc_head: u64;
@range(HC_QMAX) var hc_qlen: u64;
@range(HC_QMAX) var hc_qmax: u64;
var hc_cmp: u64;
var hc_tmp: u64;
var hc_cur: u64;
var hc_viol_state: u64;
var hc_viol_depth: u64;
var hc_target: u64;
var hc_pred: u64;
var hc_chain: u64;
var hc_chain_n: u64;
var hc_verbose: u64;

fn hc_mix(x: u64) -> u64 {
    let h = x ^ (x >> 33);
    h = wmul(h, 0xff51afd7ed558ccd);
    h = h ^ (h >> 33);
    h = wmul(h, 0xc4ceb9fe1a85ec53);
    return h ^ (h >> 33);
}

// Table slot s of a table of n 6-byte slots (n * 6 + 8 bytes at base, as
// hc_init allocates it): the low 48 bits of the 8 bytes at base + s * 6.
@trusted("unaligned 6-byte slot load from hc_table, which maps hc_talloc bytes (hc_init sets both together, its only assignments); halts unless the table is mapped, 6 * n + 8 <= hc_talloc and s < n, so the 8 bytes at 6 * s lie inside it") @pre(s < n) fn hc_ld48(n: u64, s: u64) -> u64 {
    let base = hc_table;
    let m = hc_talloc;
    if base == 0 || m < 8 || n > (m - 8) / 6 || s >= n {
        exit(MEM_BAD);
    }
    return load64(base + s * 6) & HC_M48;
}

// Store fingerprint fp (< 2^48) into slot s, keeping the next slot's bytes.
@trusted("unaligned 6-byte slot store into hc_table, which maps hc_talloc bytes (hc_init sets both together, its only assignments); halts unless the table is mapped, 6 * n + 8 <= hc_talloc and s < n, so the 8 bytes at 6 * s lie inside it") @pre(s < n) fn hc_st48(n: u64, s: u64, fp: u64) -> u64 {
    let base = hc_table;
    let m = hc_talloc;
    if base == 0 || m < 8 || n > (m - 8) / 6 || s >= n {
        exit(MEM_BAD);
    }
    let a = base + s * 6;
    store64(a, (load64(a) & HC_HI16) | (fp & HC_M48));
    return 0;
}

// hc_table is 0 or a mapping of hc_talloc bytes: hc_init assigns both together.
// Word k of its first n words set to v, through mem_st64, in one trusted
// function: the checker cannot carry a getter's scaled @span(return, n * 8)
// to its callers.
@trusted("hc_table maps hc_talloc bytes (hc_init sets both together, its only assignments); halts unless n <= hc_talloc / 8 (so n * 8 <= hc_talloc), the table is mapped and k < n") fn hc_tab_st(n: u64, k: u64, v: u64) -> u64 {
    if n > hc_talloc / 8 || hc_table == 0 || k >= n {
        rt_fatal(70);
        return 0;
    }
    return mem_st64(hc_table, n, k, v);
}

// The address of frontier ring entry t (KW words).
@trusted("hc_q maps hc_qalloc * KW words (hc_init sets both together); off + KW * 8 <= hc_qalloc * KW * 8 is checked, else it halts") @span(return, KW * 8) fn hc_qat(t: u64) -> u64 {
    if t < HC_QMAX {
        let qb = hc_qalloc * KW * 8;
        let off = t * KW * 8;
        let end = off + KW * 8;
        if off < qb && end <= qb {
            return mem_at(hc_q, qb, off);
        }
    }
    rt_fatal(70);
    return hc_q;
}

// The address of trace chain entry k (KW words).
@trusted("hc_chain is 0 or the KW * 8 * HC_CHAIN-byte mapping hc_init made (its only assignment); halts on 0 or k past HC_CHAIN") @span(return, KW * 8) fn hc_chat(k: u64) -> u64 {
    if hc_chain == 0 {
        rt_fatal(70);
        return 0;
    }
    if k < HC_CHAIN {
        return mem_at(hc_chain, HC_CHAIN * KW * 8, k * KW * 8);
    }
    rt_fatal(70);
    return hc_chain;
}

// Allocate (the arena only grows, so regions are reused) and zero the table.
// lg: log2 of the slot count; qcap: frontier ring capacity in states.
fn hc_init(lg: u64, qcap: u64) -> u64 {
    if lg == 0 {
        rt_fatal(70);
        return 0;
    }
    if lg > HC_LGMAX {
        rt_fatal(70);
        return 0;
    }
    if qcap > HC_QMAX {
        rt_fatal(70);
        return 0;
    }
    if hc_tmp == 0 {
        hc_tmp = mem_alloc8(KW * 8 + 8);
        hc_cur = mem_alloc8(KW * 8 + 8);
        hc_viol_state = mem_alloc8(KW * 8 + 8);
        hc_target = mem_alloc8(KW * 8 + 8);
        hc_pred = mem_alloc8(KW * 8 + 8);
        hc_chain = mem_alloc8(KW * 8 * HC_CHAIN);
    }
    hc_lg = lg;
    let slots = 1 << lg;
    hc_slots = slots;
    hc_limit = slots / 10 * 8;
    let tbytes = slots * 6 + 8;
    if hc_talloc < tbytes {
        hc_table = mem_alloc8(tbytes);
        hc_talloc = tbytes;
    } else {
        let tb = hc_talloc;
        let tw = tb / 8;
        let k = 0;
        let nw = tbytes / 8 + 1;
        while k < nw fuel HC_FUEL {
            if k < tw {
                hc_tab_st(tw, k, 0);
            }
            k = k + 1;
        }
    }
    if hc_qalloc < qcap {
        hc_q = mem_alloc8(qcap * KW * 8);
        hc_qalloc = qcap;
    }
    hc_qcap = qcap;
    hc_head = 0;
    hc_qlen = 0;
    hc_qmax = 0;
    hc_cmp = 0;
    mc_n = 0;
    mc_edges = 0;
    mc_violation = 0;
    mc_code = 0;
    mc_truncated = 0;
    mc_depth_max = 0;
    hc_viol_depth = 0;
    return 0;
}

// The regions hc_init maps, through halting getters the checker trusts.
@trusted("hc_tmp, hc_cur, hc_viol_state, hc_target and hc_pred are 0 or the KW * 8 + 8-byte mappings hc_init made (their only assignments); halts on 0 or k past 5") @span(return, KW * 8) fn hc_sp(k: u64) -> u64 {
    let p = 0;
    if k == 1 {
        p = hc_tmp;
    } else if k == 2 {
        p = hc_cur;
    } else if k == 3 {
        p = hc_viol_state;
    } else if k == 4 {
        p = hc_target;
    } else if k == 5 {
        p = hc_pred;
    }
    if p == 0 {
        rt_fatal(70);
        return 0;
    }
    return p;
}

// Canonicalize the packed state at addr and look it up: 1 if new (its
// fingerprint is now stored), 0 if seen or the table is full (mc_truncated).
fn hc_visit(addr: u64) -> u64 {
    proto_canon(addr);
    let h = hc_mix(mc_hash(addr));
    let fp = hc_mix(h ^ 0x5bd1e9955bd1e995) & HC_M48;
    if fp == 0 {
        fp = 1;
    }
    let lg = hc_lg;
    let n = hc_slots;
    if lg == 0 {
        rt_fatal(70);
        return 0;
    }
    let s = h >> (64 - lg);
    let empty = 0;
    let p = 0;
    while p < n fuel HC_SLOTMAX {
        if s < n {
            let e = hc_ld48(n, s);
            if e == 0 {
                empty = 1;
                break;
            }
            let cm = hc_cmp;
            if cm < HC_U64MAX {
                hc_cmp = cm + 1;
            }
            if e == fp {
                return 0;
            }
            s = s + 1;
            if s == n {
                s = 0;
            }
        } else {
            s = 0;
        }
        p = p + 1;
    }
    let cnt = mc_n;
    let lim = hc_limit;
    if empty == 0 {
        mc_truncated = 1;
        return 0;
    }
    if cnt >= lim {
        mc_truncated = 1;
        return 0;
    }
    if s < n {
        hc_st48(n, s, fp);
    }
    mc_n = cnt + 1;
    return 1;
}

fn hc_copy(dst: u64, src: u64) -> u64 {
    let i = 0;
    while i < KW fuel 64 {
        mem_st64(dst, KW, i, mem_ld64(src, KW, i));
        i = i + 1;
    }
    return 0;
}

// Append the state at addr to the frontier ring (mc_truncated when full).
fn hc_push(addr: u64) -> u64 {
    let ql = hc_qlen;
    let qc = hc_qcap;
    if ql < qc {
        let t = hc_head + ql;
        if t >= qc {
            t = t - qc;
        }
        hc_copy(hc_qat(t), addr);
        let nl = ql + 1;
        hc_qlen = nl;
        if nl > hc_qmax {
            hc_qmax = nl;
        }
        return 1;
    }
    mc_truncated = 1;
    return 0;
}

// The search. stop = 0: the full search, checking every new state (returns 1
// on a violation, keeping it in hc_viol_state at depth hc_viol_depth). stop >
// 0: expand only to depth stop - 1 and return 2 once a state there has a
// successor canonically equal to hc_target (the state is left in hc_pred), 3
// if none has.
fn hc_bfs(lg: u64, qcap: u64, stop: u64) -> u64 {
    hc_init(lg, qcap);
    proto_reset();
    proto_pack(hc_sp(1));
    hc_visit(hc_sp(1));
    hc_push(hc_sp(1));
    if stop == 0 {
        let c0 = proto_check();
        if c0 != 0 {
            mc_violation = 1;
            mc_code = c0;
            hc_copy(hc_sp(3), hc_sp(1));
            return 1;
        }
    }
    let na = proto_n_actions();
    let popped = 0;
    let pushed = 1;
    let layer_end = 1;
    let depth = 0;
    while popped < HC_FUEL fuel HC_FUEL {
        if hc_qlen == 0 {
            break;
        }
        if popped == layer_end && depth < HC_FUEL {
            depth = depth + 1;
            layer_end = pushed;
            if hc_verbose == 1 && stop == 0 {
                put_word(0x20726579616c);
                put_num(depth);
                put_word(0x2073657461747320);
                put_num(mc_n);
                put_word(0x20746e6f726620);
                put_num(hc_qlen);
                put('\n');
                flush();
            }
        }
        if stop != 0 && depth >= stop {
            return 3;
        }
        let src = hc_qat(hc_head);
        proto_unpack(src);
        let a = proto_next_action(0);
        // Partial-order reduction (mc_por, see mc.tl): expand the ample
        // action alone. The trace rebuild's bounded searches take the same
        // reduced graph, so the predecessor chain stays inside it.
        let amp = 0;
        if mc_por == 1 {
            amp = proto_ample();
        }
        let a_end = na;
        if amp != 0 {
            a = amp - 1;
            a_end = amp;
        }
        let it = 0;
        while it < HC_FUEL fuel HC_FUEL {
            if a < a_end {
                if proto_enabled(a) == 1 {
                    proto_apply(a);
                    let me = mc_edges;
                    if me < HC_U64MAX {
                        mc_edges = me + 1;
                    }
                    proto_pack(hc_sp(1));
                    let last = 0;
                    if stop != 0 {
                        if depth == stop - 1 {
                            last = 1;
                        }
                    }
                    if last == 1 {
                        proto_canon(hc_sp(1));
                        if mc_eq(hc_sp(1), hc_sp(4)) == 1 {
                            hc_copy(hc_sp(5), src);
                            return 2;
                        }
                    } else if hc_visit(hc_sp(1)) == 1 {
                        if depth < HC_FUEL {
                            if depth + 1 > mc_depth_max {
                                mc_depth_max = depth + 1;
                            }
                            if stop == 0 {
                                let c = proto_check();
                                if c != 0 {
                                    mc_violation = mc_n;
                                    mc_code = c;
                                    hc_copy(hc_sp(3), hc_sp(1));
                                    hc_viol_depth = depth + 1;
                                    return 1;
                                }
                            }
                        }
                        if hc_push(hc_sp(1)) == 1 && pushed < HC_U64MAX {
                            pushed = pushed + 1;
                        }
                    }
                    proto_unpack(src);
                }
                a = proto_next_action(a + 1);
            } else {
                break;
            }
            it = it + 1;
        }
        let hd = hc_head + 1;
        let qc = hc_qcap;
        if hd < qc {
            hc_head = hd;
        } else {
            hc_head = 0;
        }
        let ql = hc_qlen;
        if ql != 0 {
            hc_qlen = ql - 1;
        }
        popped = popped + 1;
    }
    return 0;
}

// The full search: 1 on a violation, else 0 (check mc_truncated).
fn mc_hc_run(lg: u64, qcap: u64) -> u64 {
    return hc_bfs(lg, qcap, 0);
}

// Print a counterexample for the last mc_hc_run violation, one action per
// line as mc_put_trace does. Clobbers the run's counters (print them first).
// Returns 1 if a trace was printed.
fn mc_hc_put_trace(lg: u64, qcap: u64) -> u64 {
    if mc_violation == 0 {
        return 0;
    }
    let d = hc_viol_depth;
    if d >= HC_CHAIN {
        rt_fatal(70);
        return 0;
    }
    hc_chain_n = d;
    hc_copy(hc_chat(d), hc_sp(3));
    let j = 0;
    while j < d fuel HC_CHAIN {
        let k = d - j;
        if k != 0 {
            hc_copy(hc_sp(4), hc_chat(k));
            if hc_bfs(lg, qcap, k) != 2 {
                put_word(0x6563617274206f6e);
                put('\n');
                return 0;
            }
            hc_copy(hc_chat(k - 1), hc_sp(5));
        }
        j = j + 1;
    }
    let na = proto_n_actions();
    proto_reset();
    let k = 1;
    while k <= d fuel HC_CHAIN {
        proto_pack(hc_sp(2));
        let a = proto_next_action(0);
        let found = 0;
        let it = 0;
        while it < HC_FUEL fuel HC_FUEL {
            if a < na && found == 0 {
                if proto_enabled(a) == 1 {
                    proto_apply(a);
                    proto_pack(hc_sp(1));
                    proto_canon(hc_sp(1));
                    if mc_eq(hc_sp(1), hc_chat(k)) == 1 {
                        found = 1;
                        put_word(0x20706574732020);
                        proto_put_action(a);
                        put('\n');
                    } else {
                        proto_unpack(hc_sp(2));
                    }
                }
                if found == 0 {
                    a = proto_next_action(a + 1);
                }
            } else {
                break;
            }
            it = it + 1;
        }
        if found == 0 {
            put_word(0x6563617274206f6e);
            put('\n');
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

@deterministic;
