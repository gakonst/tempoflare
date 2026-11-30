// tl-exec alist.tl: the access-list inspector of eth_createAccessList
// (node/rpc_access.tl), as evm2's AccessListInspector (crates/inspectors
// src/access_list.rs, which reth runs): before each opcode runs (its step
// hook, so also when the opcode then fails for gas), SLOAD / SSTORE add
// the key on the stack top to the running storage context (cf_self),
// EXTCODECOPY / EXTCODEHASH / EXTCODESIZE / BALANCE / SELFDESTRUCT add the
// address on the stack top, and CALL / CALLCODE / DELEGATECALL /
// STATICCALL the second item once five are on the stack; an address goes
// in only when it is not excluded (the caller, the top-level frames'
// destinations and the fork's built-in precompiles, which the caller sets
// up). evm.tl's dispatch loop calls ev_al_step only while ev_trace is 2
// (from its existing trace test and its out-of-gas exit), so blocks never
// run any of it.
//
//   al_reset()                 empties the list and the exclusions (al_pre 1)
//   al_exclude(a20)            excludes an address
//   al_add_addr(a20)           adds an address (no keys)
//   al_add_key(a20, k32)       adds a key under an address
//   al_an / al_kn              addresses and keys held; al_full when a cap was hit
//   al_addr(i), al_key(j), al_key_acct(j)   the entries (20 / 32 bytes, owner index)

@deterministic;

const AL_AMAX = 16384;
const AL_AHT = 32768;
const AL_KMAX = 65536;
const AL_KHT = 131072;
const AL_AHT_BYTES = 262144;   // 8 * AL_AHT
const AL_KA_BYTES = 524288;    // 8 * AL_KMAX
const AL_KHT_BYTES = 1048576;  // 8 * AL_KHT
const AL_XMAX = 128;
const AL_XBYTES = 2560;   // 20 * AL_XMAX
const AL_KBYTES = 2097152;   // 32 * AL_KMAX
const AL_ABYTES = 327680;   // 20 * AL_AMAX

var al_ready: u64;
@range(140737488355328) var al_a: u64;          // AL_AMAX x 20
@capacity(AL_AMAX, drop) var al_an: u64;
@range(140737488355328) var al_aht: u64;        // AL_AHT u64: index + 1
@range(140737488355328) var al_k: u64;          // AL_KMAX x 32
@range(140737488355328) var al_ka: u64;         // AL_KMAX u64: owning address index
@capacity(AL_KMAX, drop) var al_kn: u64;
@range(140737488355328) var al_kht: u64;        // AL_KHT u64: index + 1
@range(140737488355328) var al_x: u64;          // AL_XMAX x 20
@capacity(AL_XMAX, drop) var al_xn: u64;
var al_full: u64;
var al_pre: u64;        // 1: the fork's built-in precompiles are excluded
@range(140737488355328) var al_t: u64;          // 64 scratch

@once @total fn al_init() -> u64 {
    if al_ready == 1 {
        return 0;
    }
    al_a = rt_alloc(20 * AL_AMAX);
    al_aht = rt_alloc(8 * AL_AHT);
    al_k = rt_alloc(32 * AL_KMAX);
    al_ka = rt_alloc(8 * AL_KMAX);
    al_kht = rt_alloc(8 * AL_KHT);
    al_x = rt_alloc(20 * AL_XMAX);
    al_t = rt_alloc(64);
    al_ready = 1;
    return 0;
}

@span(return, AL_ABYTES) fn al_ap() -> u64 {
    if al_a == 0 { rt_fatal(99); return 0; }
    return al_a;
}

@span(return, AL_AHT_BYTES) fn al_ahtp() -> u64 {
    if al_aht == 0 { rt_fatal(99); return 0; }
    return al_aht;
}

@span(return, AL_KBYTES) fn al_kp() -> u64 {
    if al_k == 0 { rt_fatal(99); return 0; }
    return al_k;
}

@span(return, AL_KA_BYTES) fn al_kap() -> u64 {
    if al_ka == 0 { rt_fatal(99); return 0; }
    return al_ka;
}

@span(return, AL_KHT_BYTES) fn al_khtp() -> u64 {
    if al_kht == 0 { rt_fatal(99); return 0; }
    return al_kht;
}

@span(return, AL_XBYTES) fn al_xp() -> u64 {
    if al_x == 0 { rt_fatal(99); return 0; }
    return al_x;
}

@span(return, 64) fn al_tp() -> u64 {
    if al_t == 0 { rt_fatal(99); return 0; }
    return al_t;
}

// Entry windows for al_eq and the access-list key/address scratch.
@pre(i < AL_AMAX) @span(return, 20) fn al_aat(i: u64) -> u64 {
    if al_a == 0 || i >= AL_AMAX { rt_fatal(99); return 0; }
    return al_a + 20 * i;
}

@pre(j < AL_KMAX) @span(return, 32) fn al_kat(j: u64) -> u64 {
    if al_k == 0 || j >= AL_KMAX { rt_fatal(99); return 0; }
    return al_k + 32 * j;
}

@pre(i < AL_XMAX) @span(return, 20) fn al_xat(i: u64) -> u64 {
    if al_x == 0 || i >= AL_XMAX { rt_fatal(99); return 0; }
    return al_x + 20 * i;
}

@span(return, 20) fn al_tw() -> u64 {
    if al_t == 0 { rt_fatal(99); return 0; }
    return al_t + 32;
}

@span(return, 20) fn al_tk() -> u64 {
    if al_t == 0 { rt_fatal(99); return 0; }
    return al_t + 44;
}

@total fn al_reset() -> u64 {
    al_init();
    let i = 0;
    while i < AL_AHT fuel AL_AHT {
        span_st64(al_ahtp(), AL_AHT, i, 0);
        i = i + 1;
    }
    i = 0;
    while i < AL_KHT fuel AL_KHT {
        span_st64(al_khtp(), AL_KHT, i, 0);
        i = i + 1;
    }
    al_an = 0;
    al_kn = 0;
    al_xn = 0;
    al_full = 0;
    al_pre = 1;
    return 0;
}

@total @pre(i < AL_AMAX) fn al_addr(i: u64) -> u64 {
    return al_a + 20 * i;
}

@total @pre(j < AL_KMAX) fn al_key(j: u64) -> u64 {
    return al_k + 32 * j;
}

@total @pre(j < AL_KMAX) fn al_key_acct(j: u64) -> u64 {
    return span_ld64(al_kap(), AL_KMAX, j);
}

// Whether the n bytes at a and at b are equal (n <= 32).
@total @pre(n <= 32) @span(a, n, b, n) fn al_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        if span_ld8(a, n, i) != span_ld8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total @pre(n <= 32) @span(p, n) fn al_mix(p: u64, n: u64, seed: u64) -> u64 {
    let h = wmul(seed ^ 0x6a09e667f3bcc908, 0x9e3779b97f4a7c15);
    let i = 0;
    while i < n fuel 32 {
        h = wmul(h ^ span_ld8(p, n, i), 0x100000001b3);
        i = i + 1;
    }
    return h ^ (h >> 29);
}

// Index of address a20, added when absent (add 1); AL_AMAX when absent and
// not added or full. The table (AL_AHT slots, at most AL_AMAX used) always
// has an empty slot, so the probe ends within AL_AHT steps.
@halts("unreviewed") @span(a20, 20) fn al_find(a20: u64, add: u64) -> u64 {
    al_init();
    let h = al_mix(a20, 20, 0) % AL_AHT;
    let c = 0;
    while c < AL_AHT fuel AL_AHT {
        if h >= AL_AHT { rt_fatal(99); return AL_AMAX; }
        let e = span_ld64(al_ahtp(), AL_AHT, h);
        if e == 0 {
            if add == 0 {
                return AL_AMAX;
            }
            let i = al_an;
            if i >= AL_AMAX {
                al_full = 1;
                return AL_AMAX;
            }
            let k = 0;
            while k < 20 fuel 20 {
                span_st8(al_ap(), 20 * AL_AMAX, 20 * i + k, span_ld8(a20, 20, k) & 255);
                k = k + 1;
            }
            al_an = i + 1;
            span_st64(al_ahtp(), AL_AHT, h, i + 1);
            return i;
        }
        if e > AL_AMAX { rt_fatal(99); return AL_AMAX; }
        if al_eq(al_aat(e - 1), a20, 20) == 1 {
            return e - 1;
        }
        h = (h + 1) % AL_AHT;
        c = c + 1;
    }
    rt_fatal(99);
    return AL_AMAX;
}

@total @span(a20, 20) fn al_add_addr(a20: u64) -> u64 {
    al_find(a20, 1);
    return 0;
}

@halts("unreviewed") @span(a20, 20, k32, 32) fn al_add_key(a20: u64, k32: u64) -> u64 {
    let a = al_find(a20, 1);
    if a >= AL_AMAX {
        return 0;
    }
    let h = al_mix(k32, 32, a + 1) % AL_KHT;
    let c = 0;
    while c < AL_KHT fuel AL_KHT {
        if h >= AL_KHT { rt_fatal(99); return 0; }
        let e = span_ld64(al_khtp(), AL_KHT, h);
        if e == 0 {
            let j = al_kn;
            if j >= AL_KMAX {
                al_full = 1;
                return 0;
            }
            let k = 0;
            while k < 32 fuel 32 {
                span_st8(al_kp(), 32 * AL_KMAX, 32 * j + k, span_ld8(k32, 32, k) & 255);
                k = k + 1;
            }
            span_st64(al_kap(), AL_KMAX, j, a);
            al_kn = j + 1;
            span_st64(al_khtp(), AL_KHT, h, j + 1);
            return 0;
        }
        if e > AL_KMAX { rt_fatal(99); return 0; }
        if span_ld64(al_kap(), AL_KMAX, e - 1) == a && al_eq(al_kat(e - 1), k32, 32) == 1 {
            return 0;
        }
        h = (h + 1) % AL_KHT;
        c = c + 1;
    }
    rt_fatal(99);
    return 0;
}

@total @span(a20, 20) fn al_exclude(a20: u64) -> u64 {
    al_init();
    let xn = al_xn;
    if xn < AL_XMAX {
        let k = 0;
        while k < 20 fuel 20 {
            span_st8(al_xp(), 20 * AL_XMAX, 20 * xn + k, span_ld8(a20, 20, k) & 255);
            k = k + 1;
        }
        al_xn = xn + 1;
    }
    return 0;
}

// Whether a20 is excluded: listed, or (al_pre) a built-in precompile of
// the fork.
@halts("unreviewed") @span(a20, 20) fn al_excluded(a20: u64) -> u64 {
    let xn = al_xn;
    if xn > AL_XMAX { rt_fatal(99); return 0; }
    let i = 0;
    while i < xn fuel AL_XMAX {
        if al_eq(al_xat(i), a20, 20) == 1 {
            return 1;
        }
        i = i + 1;
    }
    if al_pre == 0 {
        return 0;
    }
    let z = 0;
    while z < 12 fuel 12 {
        if span_ld8(a20, 20, z) != 0 {
            return 0;
        }
        z = z + 1;
    }
    let n = 0;
    let y = 0;
    while y < 8 fuel 8 {
        n = (n << 8) | span_ld8(a20, 20, 12 + y);
        y = y + 1;
    }
    return pc_is_precompile(n, tp_pc_fork(ev_fork));
}

// The address (low 160 bits) of word w as 20 big-endian bytes at al_t + 32.
@total @span(return, 20) fn al_waddr(w: u64) -> u64 {
    w_to_be(al_t, 0, w);
    let k = 0;
    while k < 20 fuel 20 {
        span_st8(al_tp(), 64, 32 + k, span_ld8(al_tp(), 64, 12 + k) & 255);
        k = k + 1;
    }
    return al_tw();
}

fn ev_al_step(op: u64) -> u64 {
    if op == 0x54 || op == 0x55 {
        if cf_sp >= 1 {
            // the key at al_t, the storage context's address word after it
            w_to_be(al_t, 0, ev_a(0));
            let self_i = cf_self;
            if self_i < SX_MAXA {
                w_to_be(al_t + 32, 0, acct_addr(self_i));
            }
            al_add_key(al_tk(), al_tp());
        }
        return 0;
    }
    if op == 0x3c || op == 0x3f || op == 0x3b || op == 0x31 || op == 0xff {
        if cf_sp >= 1 {
            al_waddr(ev_a(0));
            if al_excluded(al_tw()) == 0 {
                al_add_addr(al_tw());
            }
        }
        return 0;
    }
    if op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xfa {
        if cf_sp >= 5 {
            al_waddr(ev_a(1));
            if al_excluded(al_tw()) == 0 {
                al_add_addr(al_tw());
            }
        }
    }
    return 0;
}
