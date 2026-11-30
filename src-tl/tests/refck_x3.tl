// refck_x3: a bounded refinement check of xe's TL_XE=3 block split
// (src-tl/xe/xe_x3.tl, docs/engine/xe_x3.md): a block is the hot segment
// the kernel runs (x3_hot: records, cache fills, xe_tx in selection order,
// x3_undo of a revert, x3_order's [hot][rest]) written into the node state
// by xe_hot_put, then the general segment through the node's import, then
// x3_after (the RPC's senders by position, x3_senders; the cache follows
// the general segment's writes) and x3_sealed. Built by tests/xe/refck_x3.sh
// over the offline builder's own source (STATE_FILES=xe XE_PIPE=1: every
// engine and node function here is the one the builder links), its main
// renamed and this file appended, with the RPC's receipts kept
// (src-tl/tests/refck_x3_rpc.tl).
//
// The step: one block through xe's pipeline (xe_pipe.tl xg_propose on the
// tip: selection, xe_exec_run with x3_hot, the general segment's rounds,
// x3_after; the seal; x3_sealed), optionally after a decoy proposal on the
// same parent (another view, never finalized: the cache then reflects the
// decoy and the real proposal drops it), then finalized
// (vt_node_finalized). Transactions reach it as they reach the builder: the
// mempool (mp_add) and xe's v0 feed, in the letter's order.
//
// The reference step: the node's generic import of the same block bytes
// (xe_mode 0: no hot segment, no X-M1; vt_node_block, vt_node_verify on
// the same parent, which recomputes and checks the header's state root,
// receipts root, bloom and gas, then vt_node_finalized), from the same
// pre-state: a process forked before the engine's step (rx3_ref), which
// also verifies the decoy as a peer's block.
//
// rx3_abs (ABS): the engine's whole state read back:
//   - the node state through the node's own read calls (state_account,
//     state_exists, state_sload): the universe's accounts (the four
//     senders a, b, c, d, the fee manager) nonce and existence, their balance in
//     pathUSD and AlphaUSD, the senders' user_tokens, NonceManager's ring
//     pointer, a window of ring slots around it (wrapping at 3,000,000),
//     the seen entry of every replay hash the run signed, and the state
//     root (state_root, over everything else);
//   - what the block step leaves for the RPC (vt_rx_load of the block's
//     digest: node/rpc.tl's store): the transaction count, each position's
//     sender (the from and feePayer the RPC serves), each kept receipt word
//     (status, gas, cumulative gas, its logs' place) and the logs' bytes;
//     and the same for the decoy;
//   - the kernel's arenas as a cache of that state (rx3_cache, the engine
//     side only): every cell tagged with the current fill epoch (x3_ep)
//     while the cache says it reflects the tip (x3_valid, x3_tag): each
//     balance cell equals the node's balance slot, each user_tokens flag
//     the node's entry, each held ring slot the node's ring slot (I1), the
//     kernel's ring pointer the node's, each seen cell names a held slot
//     holding its hash and its expiry is the node's seen value, or the node
//     holds 0 and the expiry is at most the block's time (I2). A cache that
//     does not say it reflects the tip is dropped by the next proposal
//     (x3_hot's x3_drop), so it maps to nothing.
// After every step: ABS(engine after the step) == the reference's state
// after its generic import of the block on ABS(engine before) (the same
// process image), observation for observation, and the cache's map holds.
//
// The scope (each transaction signed by this driver at its step, unique):
//   h  hot: 0x76 expiring nonce, fee token pathUSD, pathUSD transfer a -> b
//   m  hot: the same shape, transferWithMemo b -> a
//   r  hot shape that reverts: c sends 2^101 pathUSD (it holds 2^100): the
//      kernel's XeStat.Revert, taken back out of the arenas by x3_undo, then the
//      general segment's (a failed receipt)
//   f  hot shape from d, which holds 1,000 pathUSD units, below the fee it
//      offers: the kernel's invalid (XeStat.InvFee: nothing written), then the
//      general segment's, which refuses it too (struck, retried)
//   g  general: EIP-1559 pathUSD transfer a -> c on a's protocol nonce (the
//      tip's, plus the g transactions before it in the block: x3_order must
//      keep their order) (writes a's balance the cache holds: x3_inv
//      refreshes it)
//   e  general: 0x76 expiring nonce naming AlphaUSD as its fee token (not
//      the hot shape), AlphaUSD transfer b -> c (writes the nonce ring and
//      seen table: x3_ring_sync follows them)
//   p  the latest h or m an earlier step signed, sent again with its v byte
//      27/28 written as 0/1 (another hash, the same replay hash): invalid on
//      both paths (x3_ring_need's seen read, or the kernel's replay check)
// A letter is a block: a sequence of 0..N transactions over the kinds,
// arriving in that order; with "d", also a decoy proposal of every block of
// at most one transaction first.
//
// usage: refck_x3 MODE ARG... [c K]
//   x D N KINDS [d]   exhaustive: every sequence of D letters (blocks of up
//                     to N transactions over KINDS, decoys with d), from
//                     genesis; checked after every step
//   b B KINDS         family: B blocks in a row, each holding every kind
//                     of KINDS in order (the sealed-block ring, the voter's
//                     slots, the RPC's receipt ring and, with TL_NB_RING,
//                     the nonce ring's pointer wrap)
//   r S N L KINDS     random (tested, not exhaustive): N runs of L letters
//                     of up to 3 transactions, a quarter of them decoys,
//                     from seed S
// The exhaustive tree's first letters run on RX3_J (4) workers at once,
// each with its own counters and slots; below them one process steps at a
// time. The environment: TL_XE=3 (refck_x3.sh sets it); TL_NB_RING=n lays
// out a nonce ring that has come round with its pointer n/2 slots before
// the wrap (drivers/node_build.tl nb_ring_fill); RX3_GL=<gas> (refck_x3.sh)
// the genesis's block gas limit, so the block's gas cut falls inside the
// hot segment; the engine's own canaries (TL_XE_CANARY=1, TL_XE3_CANARY=1
// or 2).
// Canaries of the checker ("c K"): 1 the first cached balance cell bumped
// after the step (a cache the engine left wrong), 2 the engine's state
// root observation flipped (the comparison itself).
// Prints "refck_x3 ok ..." (exit 0) or "refck_x3: FAIL <check> ..." lines
// and "refck_x3: FAILED ..." (exit 1).

const RX3_BMS = 1000;            // a block's timestamp step (ms)
const RX3_CHAIN = 1337;
const RX3_MAXF = 40000000000;
const RX3_GAS = 100000;          // every transaction's gas limit
const RX3_VB = 100;              // valid_before: the block's time + this (s)
const RX3_NA = 4;                // the senders a, b, c, d
const RX3_NU = 5;                // the universe: the senders, the fee manager
const RX3_RW = 24;               // the ring window's slots
const RX3_MAXD = 12;             // steps a sequence holds (slots)
const RX3_SLOT = 1048576;        // a step's shared slot
const RX3_J = 4;                 // the exhaustive tree's first letters run this many at a time (workers)
const RX3_SHM = 50339840;        // 8192: a 256-byte header a worker, then RX3_J x RX3_MAXD slots (48 MiB)
const RX3_REPN = 64;             // replay hashes kept for the seen window
const RX3_OB = 262144;           // an observation's room

// slot fields
const RS_FLAG = 0;
const RS_OK = 8;
const RS_NUM = 16;
const RS_TS = 24;
const RS_DIG = 32;
const RS_DOK = 64;
const RS_DDIG = 72;
const RS_BLEN = 104;
const RS_DLEN = 112;
const RS_OLEN = 120;
const RS_DOLEN = 128;
const RS_NREP = 136;
const RS_TIP = 144;
const RS_REPS = 1024;
const RS_BLK = 4096;
const RS_DBLK = 135168;
const RS_OBS = 266240;
const RS_DOBS = 528384;
const RS_BMAX = 131072;

// header fields (shared counters)
const RH_FAIL = 0;
const RH_STEP = 8;
const RH_SEQ = 16;
const RH_HOT = 24;
const RH_GEN = 32;
const RH_REV = 40;
const RH_DROP = 48;
const RH_INV = 56;
const RH_RING = 64;
const RH_STRUCK = 72;
const RH_DEC = 80;
const RH_CCHK = 88;
const RH_TICK = 96;
const RH_PRINTED = 104;
const RH_CUT = 112;

var rx3_shmp: u64;
var rx3_w: u64;                  // this process's worker (its header and slots)
var rx3_wp: [u64; 4];            // the root: each worker's process (0 free)
var rx3_wcode: u64;              // rx3_wait_any's exit code
var rx3_canary: u64;
var rx3_mode: u64;
var rx3_D: u64;
var rx3_N: u64;
var rx3_dec: u64;
var rx3_kinds: [u8; 16];
var rx3_nk: u64;
var rx3_nl: u64;                 // letters
var rx3_ncont: u64;              // contents (blocks): the first rx3_ncont letters
var rx3_ncont1: u64;             // decoy letters: contents of at most one transaction
var rx3_seq: [u64; 64];          // the letters so far
var rx3_rng: u64;

// the chain as the driver sees it
var rx3_ts: u64;                 // the tip's timestamp (ms)
var rx3_num: u64;
var rx3_ctr: u64;                // transactions signed (amounts unique)
var rx3_gk: u64;                 // this block's g transactions so far (their nonces follow the tip's)
var rx3_prv: [u8; 1024];         // the latest hot transaction signed (p sends it again)
var rx3_prvn: u64;
var rx3_reps: [u8; 2048];        // RX3_REPN replay hashes signed
@capacity(64, drop) var rx3_nrep: u64;
var rx3_rb: u64;                 // the ring window's first slot

// accounts
var rx3_key: [u8; 128];
var rx3_adr: [u8; 192];          // 32 a slot: a, b, c, d, the fee manager, the nonce manager
var rx3_tok: [u8; 64];           // pathUSD, AlphaUSD (32 each, 20 used)

// transaction building
var rx3_o: u64;
var rx3_cd: [u8; 128];
var rx3_c: [u8; 256];
var rx3_p: [u8; 1024];
var rx3_pay: [u8; 1100];
var rx3_raw: [u8; 1100];
var rx3_rawn: u64;
var rx3_h: [u8; 32];
var rx3_sig: [u8; 72];
var rx3_rep: [u8; 32];
var rx3_tmp: [u8; 256];
var rx3_v: [u8; 64];
var rx3_k: [u8; 64];
var rx3_pre: [u8; 64];

// observations
var rx3_ob: u64;                 // RX3_OB bytes: the reference's
var rx3_obn: u64;
var rx3_dob: u64;
var rx3_stk: [u64; 4];

var rx3_names: [u8; 512] = "root|nonce|exists|balance|user-token|ring-ptr|ring|seen|rpc-n|rpc-sender|rpc-receipt|rpc-logs|cache-balance|cache-utok|cache-ring|cache-ptr|cache-seen|cache-cell|propose|ref-verify|ref-decoy|engine-exit|tip|decoy-propose|decoy-rpc|";
var rx3_isz: [u64; 16];
var rx3_m_fail: [u8; 24] = "refck_x3: FAIL ";
var rx3_hexd: [u8; 16] = "0123456789abcdef";
var rx3_ts_b: [u8; 16];
var rx3_st: [u8; 16];
var rx3_t0: u64;

// ---- output ------------------------------------------------------------------------

@trusted("test driver: the item sizes of the observations' sections") fn rx3_isz_init() -> u64 {
    rx3_isz[0] = 32;
    rx3_isz[1] = 8;
    rx3_isz[2] = 8;
    rx3_isz[3] = 32;
    rx3_isz[4] = 32;
    rx3_isz[5] = 32;
    rx3_isz[6] = 32;
    rx3_isz[7] = 32;
    rx3_isz[8] = 8;
    rx3_isz[9] = 32;
    rx3_isz[10] = 32;
    rx3_isz[11] = 1;
    return 0;
}

@trusted("test driver: the k-th name of rx3_names") fn rx3_name(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 512 fuel 512 {
        let c = rx3_names[i];
        if c == 0 {
            return 0;
        }
        if c == '|' {
            w = w + 1;
            if w > k {
                return 0;
            }
        } else if w == k {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: a word's text") fn rx3_kv(a: u64, b: u64, v: u64) -> u64 {
    put(' ');
    put(a);
    if b != 0 {
        put(b);
    }
    put('=');
    put_num(v);
    return 0;
}

@trusted("test driver: n bytes as hex") fn rx3_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        let x = load8(p + i);
        put(rx3_hexd[x >> 4]);
        put(rx3_hexd[x & 15]);
        i = i + 1;
    }
    return 0;
}

// letter l's text
@trusted("test driver: a letter") fn rx3_put_letter(l: u64) -> u64 {
    let c = l;
    if l >= rx3_ncont {
        put('D');
        put(':');
        c = l - rx3_ncont;
    }
    let len = rx3_clen(c);
    if len == 0 {
        put('-');
        return 0;
    }
    let i = 0;
    while i < len fuel 8 {
        put(rx3_kinds[rx3_cdig(c, i)]);
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: the sequence so far") fn rx3_put_seq(d: u64) -> u64 {
    put(' ');
    put('s'); put('e'); put('q'); put('=');
    let i = 0;
    while i <= d && i < 64 fuel 64 {
        if i > 0 {
            put('.');
        }
        rx3_put_letter(rx3_seq[i]);
        i = i + 1;
    }
    return 0;
}

// A failure of check k at step d (item i), byte strings of n bytes at ea
// and ra (n 0: the values ea and ra): its line, counted in the header.
@trusted("test driver: the failure line") fn rx3_fail(k: u64, d: u64, i: u64, ea: u64, ra: u64, n: u64) -> u64 {
    let h = rx3_shmp + 256 * rx3_w;
    store64(h + RH_FAIL, wadd(load64(h + RH_FAIL), 1));
    if load64(h + RH_PRINTED) >= 12 {
        return 0;
    }
    store64(h + RH_PRINTED, wadd(load64(h + RH_PRINTED), 1));
    let j = 0;
    while j < 15 fuel 15 {
        put(rx3_m_fail[j]);
        j = j + 1;
    }
    rx3_name(k);
    rx3_kv('s', 't', d + 1);
    rx3_kv('i', 0, i);
    if n > 0 {
        put(' '); put('e'); put('n'); put('g'); put('i'); put('n'); put('e'); put('=');
        rx3_hex(ea, n);
        put(' '); put('r'); put('e'); put('f'); put('=');
        rx3_hex(ra, n);
    } else {
        put(' '); put('e'); put('n'); put('g'); put('i'); put('n'); put('e'); put('=');
        put_num(ea);
        put(' '); put('r'); put('e'); put('f'); put('=');
        put_num(ra);
    }
    rx3_put_seq(d);
    put('\n');
    flush();
    return 0;
}

// ---- system ------------------------------------------------------------------------

@trusted("raw syscall: mmap(MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE) of n bytes, shared with the processes forked after it") fn rx3_mshm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, wsub(0, 1), 0);
    if p > 140737488355328 {
        px_exit(74);
    }
    return p;
}

@trusted("raw syscall: fork") fn rx3_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscall: getppid") fn rx3_ppid() -> u64 {
    return syscall6(110, 0, 0, 0, 0, 0, 0);
}

@trusted("raw syscall: getpid") fn rx3_pid() -> u64 {
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

// wait4(pid): its exit code, 128 + the signal
@trusted("raw syscall: wait4(pid, rx3_st, 0, 0), retried on EINTR") fn rx3_wait(pid: u64) -> u64 {
    let it = 0;
    while it < 1000000 fuel 1000000 {
        let r = syscall6(61, pid, bufaddr(rx3_st), 0, 0, 0, 0);
        if r != wsub(0, 4) {
            break;
        }
        it = it + 1;
    }
    let s = load64(bufaddr(rx3_st)) & 65535;
    if (s & 127) == 0 {
        return (s >> 8) & 255;
    }
    return 128 + (s & 127);
}

@trusted("raw syscall: nanosleep of 20 us") fn rx3_nap() -> u64 {
    let t = bufaddr(rx3_ts_b);
    store64(t, 0);
    store64(t + 8, 20000);
    syscall6(35, t, 0, 0, 0, 0, 0);
    return 0;
}

@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) in ms") fn rx3_ms() -> u64 {
    let t = bufaddr(rx3_ts_b);
    syscall6(228, 1, t, 0, 0, 0, 0);
    return wadd(wmul(load64(t), 1000), load64(t + 8) / 1000000);
}

@trusted("test driver: slot d") fn rx3_slot(d: u64) -> u64 {
    if d >= RX3_MAXD {
        px_exit(75);
    }
    return rx3_shmp + 8192 + (rx3_w * RX3_MAXD + d) * RX3_SLOT;
}

@trusted("test driver: a counter of this worker's header") fn rx3_hd(o: u64) -> u64 {
    return load64(rx3_shmp + 256 * rx3_w + o);
}

// (one process of a worker steps at a time: no two writers of a header)
@trusted("test driver: a shared counter") fn rx3_add(o: u64, v: u64) -> u64 {
    let p = rx3_shmp + 256 * rx3_w + o;
    store64(p, wadd(load64(p), v));
    return 0;
}

@trusted("test driver: argv into a u64") fn rx3_arg(i: u64, def: u64) -> u64 {
    if i >= argc() {
        return def;
    }
    let a = sys_argv(i);
    let n = sys_n;
    if n == 0 || n > 19 {
        return def;
    }
    let v = 0;
    let k = 0;
    while k < n fuel 20 {
        let c = load8(a + k);
        if c < '0' || c > '9' {
            return def;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

@trusted("test driver: argv's first byte") fn rx3_arg0(i: u64) -> u64 {
    if i >= argc() {
        return 0;
    }
    let a = sys_argv(i);
    if sys_n == 0 {
        return 0;
    }
    return load8(a);
}

@trusted("test driver: splitmix") fn rx3_rand() -> u64 {
    rx3_rng = wadd(rx3_rng, 11400714819323198485);
    let z = rx3_rng;
    z = wmul(z ^ (z >> 30), 13787848793156543417);
    z = wmul(z ^ (z >> 27), 10723151780598845931);
    return z ^ (z >> 31);
}

// ---- the alphabet -------------------------------------------------------------------

// contents: every sequence of 0..N kinds, by length, then digits (the first
// kind most significant)
@trusted("test driver: content c's length") fn rx3_clen(c: u64) -> u64 {
    let len = 0;
    let base = 0;
    let cnt = 1;
    while len <= 8 fuel 9 {
        if c < base + cnt {
            return len;
        }
        base = base + cnt;
        cnt = cnt * rx3_nk;
        len = len + 1;
    }
    return 0;
}

@trusted("test driver: content c's i-th kind") fn rx3_cdig(c: u64, i: u64) -> u64 {
    let len = 0;
    let base = 0;
    let cnt = 1;
    while len <= 8 fuel 9 {
        if c < base + cnt {
            break;
        }
        base = base + cnt;
        cnt = cnt * rx3_nk;
        len = len + 1;
    }
    let x = c - base;
    let j = len;
    let v = 0;
    while j > i fuel 9 {
        v = x % rx3_nk;
        x = x / rx3_nk;
        j = j - 1;
    }
    return v;
}

@trusted("test driver: the number of contents of 0..n kinds") fn rx3_count(n: u64) -> u64 {
    let s = 0;
    let p = 1;
    let i = 0;
    while i <= n fuel 9 {
        s = s + p;
        p = p * rx3_nk;
        i = i + 1;
    }
    return s;
}

@trusted("test driver: the kinds argument") fn rx3_set_kinds(i: u64) -> u64 {
    rx3_nk = 0;
    if i >= argc() {
        return 0;
    }
    let a = sys_argv(i);
    let n = sys_n;
    let k = 0;
    while k < n && k < 16 fuel 16 {
        rx3_kinds[k] = load8(a + k);
        k = k + 1;
    }
    rx3_nk = k;
    return rx3_nk;
}

// ---- RLP ------------------------------------------------------------------------------

@trusted("test driver: one byte at b + rx3_o (callers size b)") fn rx3_w8(b: u64, v: u64) -> u64 {
    store8(b + rx3_o, v & 255);
    rx3_o = wadd(rx3_o, 1);
    return 0;
}

@trusted("test driver: n bytes") fn rx3_wn(b: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        rx3_w8(b, load8(s + i));
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: rlp") fn rx3_wint(b: u64, v: u64) -> u64 {
    if v == 0 {
        return rx3_w8(b, 0x80);
    }
    if v < 128 {
        return rx3_w8(b, v);
    }
    let n = 0;
    let x = v;
    while x != 0 fuel 9 {
        n = n + 1;
        x = x >> 8;
    }
    rx3_w8(b, 0x80 + n);
    while n > 0 fuel 9 {
        n = n - 1;
        rx3_w8(b, (v >> (8 * n)) & 255);
    }
    return 0;
}

@trusted("test driver: rlp") fn rx3_wstr(b: u64, s: u64, n: u64) -> u64 {
    if n == 1 && load8(s) < 128 {
        return rx3_w8(b, load8(s));
    }
    if n < 56 {
        rx3_w8(b, 0x80 + n);
    } else if n < 256 {
        rx3_w8(b, 0xb8);
        rx3_w8(b, n);
    } else {
        rx3_w8(b, 0xb9);
        rx3_w8(b, n >> 8);
        rx3_w8(b, n & 255);
    }
    return rx3_wn(b, s, n);
}

// a 32-byte big-endian integer, leading zeros trimmed
@trusted("test driver: rlp") fn rx3_wint32(b: u64, s: u64) -> u64 {
    let z = 0;
    while z < 32 && load8(s + z) == 0 fuel 32 {
        z = z + 1;
    }
    if z == 32 {
        return rx3_w8(b, 0x80);
    }
    return rx3_wstr(b, s + z, 32 - z);
}

@trusted("test driver: rlp") fn rx3_wlist(b: u64, n: u64) -> u64 {
    if n < 56 {
        return rx3_w8(b, 0xc0 + n);
    }
    if n < 256 {
        rx3_w8(b, 0xf8);
        return rx3_w8(b, n);
    }
    rx3_w8(b, 0xf9);
    rx3_w8(b, n >> 8);
    return rx3_w8(b, n & 255);
}

@trusted("test driver: rlp") fn rx3_lhl(n: u64) -> u64 {
    if n < 56 {
        return 1;
    }
    if n < 256 {
        return 2;
    }
    return 3;
}

// ---- transactions ---------------------------------------------------------------------

@trusted("test driver: account k's address (20 bytes)") fn rx3_a(k: u64) -> u64 {
    return bufaddr(rx3_adr) + 32 * k;
}

// transfer (memo 0) or transferWithMemo to account to of amount 1 +
// rx3_ctr (big 0) or 2^101 (big 1) into rx3_cd: its length
@trusted("test driver: rx3_cd holds 128 bytes") fn rx3_calldata(to: u64, memo: u64, big: u64) -> u64 {
    let c = bufaddr(rx3_cd);
    hd_zero(c, 128);
    let n = 68;
    if memo == 1 {
        n = 100;
        store8(c, 0x95);
        store8(c + 1, 0x77);
        store8(c + 2, 0x7d);
        store8(c + 3, 0x59);
        store8(c + 99, 0x7e);
        store8(c + 98, rx3_ctr & 255);
    } else {
        store8(c, 0xa9);
        store8(c + 1, 0x05);
        store8(c + 2, 0x9c);
        store8(c + 3, 0xbb);
    }
    hd_copy(c + 16, rx3_a(to), 20);
    if big == 1 {
        store8(c + 55, 0x20);
    } else {
        hd_u64_32(c + 36, wadd(rx3_ctr, 1));
    }
    return n;
}

// rx3_h signed with account k's key into rx3_sig (r, s, parity): the parity
@trusted("test driver: signs") fn rx3_sign(k: u64) -> u64 {
    if sign_hash(bufaddr(rx3_h), bufaddr(rx3_key) + 32 * k, bufaddr(rx3_sig)) != 0 {
        px_exit(76);
    }
    return load8(bufaddr(rx3_sig) + 64) & 1;
}

// A 0x76 transaction from account s: an expiring nonce, one call of token
// tk (0 pathUSD, 1 AlphaUSD) to account to, fee token ft (0 none, 1
// pathUSD, 2 AlphaUSD); into rx3_raw (rx3_rawn), its replay hash rx3_rep.
@trusted("test driver: builds and signs a 0x76 transaction") fn rx3_t76(s: u64, to: u64, tk: u64, ft: u64, memo: u64, big: u64, vb: u64) -> u64 {
    let cn = rx3_calldata(to, memo, big);
    let cb = bufaddr(rx3_c);
    rx3_o = 0;
    rx3_wstr(cb, bufaddr(rx3_tok) + 32 * tk, 20);
    rx3_w8(cb, 0x80);
    rx3_wstr(cb, bufaddr(rx3_cd), cn);
    let cl = rx3_o;
    let p = bufaddr(rx3_p);
    rx3_o = 0;
    rx3_wint(p, RX3_CHAIN);
    rx3_wint(p, 0);
    rx3_wint(p, RX3_MAXF);
    rx3_wint(p, RX3_GAS);
    rx3_wlist(p, cl + rx3_lhl(cl));
    rx3_wlist(p, cl);
    rx3_wn(p, cb, cl);
    rx3_w8(p, 0xc0);
    rx3_w8(p, 0xa0);
    let k = 0;
    while k < 32 fuel 32 {
        rx3_w8(p, 0xff);
        k = k + 1;
    }
    rx3_wint(p, 0);
    rx3_wint(p, vb);
    rx3_wint(p, 0);
    if ft == 0 {
        rx3_w8(p, 0x80);
    } else {
        rx3_wstr(p, bufaddr(rx3_tok) + 32 * (ft - 1), 20);
    }
    rx3_w8(p, 0x80);
    rx3_w8(p, 0xc0);
    let pl = rx3_o;
    let sp = bufaddr(rx3_pay);
    rx3_o = 0;
    rx3_w8(sp, 0x76);
    rx3_wlist(sp, pl);
    rx3_wn(sp, p, pl);
    let spn = rx3_o;
    keccak256(sp, spn, bufaddr(rx3_h));
    let par = rx3_sign(s);
    let sig = bufaddr(rx3_sig);
    store8(sig + 64, 27 + par);
    // the replay hash: keccak(signing payload || sender)
    hd_copy(sp + spn, rx3_a(s), 20);
    keccak256(sp, spn + 20, bufaddr(rx3_rep));
    let rw = bufaddr(rx3_raw);
    rx3_o = 0;
    rx3_w8(rw, 0x76);
    rx3_wlist(rw, pl + 67);
    rx3_wn(rw, p, pl);
    rx3_wstr(rw, sig, 65);
    rx3_rawn = rx3_o;
    return rx3_rawn;
}

// An EIP-1559 pathUSD transfer from account s to account to, on s's
// protocol nonce as the node state holds it at the tip.
@trusted("test driver: builds and signs an EIP-1559 transaction") fn rx3_t1559(s: u64, to: u64) -> u64 {
    let cn = rx3_calldata(to, 0, 0);
    state_account(rx3_a(s), bufaddr(rx3_v), bufaddr(rx3_v) + 32);
    let nonce = wadd(if_nonce, rx3_gk);
    let p = bufaddr(rx3_p);
    rx3_o = 0;
    rx3_wint(p, RX3_CHAIN);
    rx3_wint(p, nonce);
    rx3_wint(p, 0);
    rx3_wint(p, RX3_MAXF);
    rx3_wint(p, RX3_GAS);
    rx3_wstr(p, bufaddr(rx3_tok), 20);
    rx3_w8(p, 0x80);
    rx3_wstr(p, bufaddr(rx3_cd), cn);
    rx3_w8(p, 0xc0);
    let pl = rx3_o;
    let sp = bufaddr(rx3_pay);
    rx3_o = 0;
    rx3_w8(sp, 2);
    rx3_wlist(sp, pl);
    rx3_wn(sp, p, pl);
    keccak256(sp, rx3_o, bufaddr(rx3_h));
    let par = rx3_sign(s);
    let sig = bufaddr(rx3_sig);
    // the fields again, then y parity, r, s
    rx3_o = pl;
    rx3_wint(p, par);
    rx3_wint32(p, sig);
    rx3_wint32(p, sig + 32);
    let tot = rx3_o;
    let rw = bufaddr(rx3_raw);
    rx3_o = 0;
    rx3_w8(rw, 2);
    rx3_wlist(rw, tot);
    rx3_wn(rw, p, tot);
    rx3_rawn = rx3_o;
    hd_zero(bufaddr(rx3_rep), 32);
    return rx3_rawn;
}

@trusted("test driver: keeps a replay hash for the seen window") fn rx3_keep_rep() -> u64 {
    if rx3_nrep < RX3_REPN {
        hd_copy(bufaddr(rx3_reps) + 32 * rx3_nrep, bufaddr(rx3_rep), 32);
        rx3_nrep = rx3_nrep + 1;
    }
    return 0;
}

// kind ch's transaction for the block at ts_ms, into the mempool: 1 when
// one was added
@trusted("test driver: one transaction of the letter") fn rx3_tx(ch: u64, ts_ms: u64) -> u64 {
    let vb = wadd(ts_ms / 1000, RX3_VB);
    let n = 0;
    if ch == 'h' {
        n = rx3_t76(0, 1, 0, 1, 0, 0, vb);
    } else if ch == 'm' {
        n = rx3_t76(1, 0, 0, 1, 1, 0, vb);
    } else if ch == 'r' {
        n = rx3_t76(2, 1, 0, 1, 0, 1, vb);
    } else if ch == 'f' {
        n = rx3_t76(3, 1, 0, 1, 0, 0, vb);
    } else if ch == 'g' {
        n = rx3_t1559(0, 2);
        rx3_gk = wadd(rx3_gk, 1);
    } else if ch == 'e' {
        n = rx3_t76(1, 2, 1, 2, 0, 0, vb);
    } else if ch == 'p' {
        if rx3_prvn == 0 {
            return 0;
        }
        n = rx3_prvn;
        hd_copy(bufaddr(rx3_raw), bufaddr(rx3_prv), n);
        let lb = bufaddr(rx3_raw) + n - 1;
        let v = load8(lb);
        if v == 27 {
            store8(lb, 0);
        } else if v == 28 {
            store8(lb, 1);
        } else if v == 0 {
            store8(lb, 27);
        } else {
            store8(lb, 28);
        }
    } else {
        return 0;
    }
    rx3_ctr = wadd(rx3_ctr, 1);
    if ch == 'h' || ch == 'm' || ch == 'r' || ch == 'e' || ch == 'f' {
        rx3_keep_rep();
    }
    if ch == 'h' || ch == 'm' {
        hd_copy(bufaddr(rx3_prv), bufaddr(rx3_raw), n);
        rx3_prvn = n;
    }
    mp_now = imp_now_ms();
    mp_add(bufaddr(rx3_raw), n);
    return 1;
}

// ---- observations ---------------------------------------------------------------------

@trusted("test driver: an observation section begins") fn rx3_sec(ob: u64, id: u64) -> u64 {
    store64(ob + rx3_obn, id);
    store64(ob + rx3_obn + 8, 0);
    rx3_stk[0] = rx3_obn;
    rx3_obn = rx3_obn + 16;
    return 0;
}

@trusted("test driver: an observation section ends") fn rx3_secend(ob: u64) -> u64 {
    let s = rx3_stk[0];
    store64(ob + s + 8, rx3_obn - s - 16);
    return 0;
}

@trusted("test driver: n bytes observed") fn rx3_put(ob: u64, p: u64, n: u64) -> u64 {
    if rx3_obn + n > RX3_OB - 64 {
        px_exit(77);
    }
    hd_copy(ob + rx3_obn, p, n);
    rx3_obn = rx3_obn + n;
    return 0;
}

@trusted("test driver: a word observed") fn rx3_put64(ob: u64, v: u64) -> u64 {
    store64(bufaddr(rx3_tmp), v);
    return rx3_put(ob, bufaddr(rx3_tmp), 8);
}

// The node's storage slot k32 of a20 into rx3_v (0xdead when it did not read).
@trusted("test driver: the node's read") fn rx3_sload(a20: u64, k32: u64) -> u64 {
    hd_zero(bufaddr(rx3_v), 32);
    if state_sload(a20, k32, bufaddr(rx3_v)) != IfRes.Ok {
        hd_u64_32(bufaddr(rx3_v), 0xdead);
    }
    return bufaddr(rx3_v);
}

@trusted("test driver: NonceManager's ring slot p's key into rx3_k") fn rx3_ringkey(p: u64) -> u64 {
    hd_u64_32(bufaddr(rx3_pre), p);
    hd_u64_32(bufaddr(rx3_pre) + 32, HD_RING);
    keccak256(bufaddr(rx3_pre), 64, bufaddr(rx3_k));
    return bufaddr(rx3_k);
}

@trusted("test driver: NonceManager's seen key of hash h into rx3_k") fn rx3_seenkey(h: u64) -> u64 {
    hd_copy(bufaddr(rx3_pre), h, 32);
    hd_u64_32(bufaddr(rx3_pre) + 32, HD_SEEN);
    keccak256(bufaddr(rx3_pre), 64, bufaddr(rx3_k));
    return bufaddr(rx3_k);
}

// The node state's part of ABS, into ob (from rx3_obn).
@trusted("test driver: the node state read back") fn rx3_obs_state(ob: u64, reps: u64, nrep: u64) -> u64 {
    let w = bufaddr(rx3_tmp) + 64;
    rx3_sec(ob, 0);
    if state_root(w) != IfRes.Ok {
        hd_zero(w, 32);
    }
    rx3_put(ob, w, 32);
    rx3_secend(ob);
    rx3_sec(ob, 1);
    let i = 0;
    while i < RX3_NU fuel 8 {
        state_account(rx3_a(i), w, w + 32);
        rx3_put64(ob, if_nonce);
        i = i + 1;
    }
    rx3_secend(ob);
    rx3_sec(ob, 2);
    i = 0;
    while i < RX3_NU fuel 8 {
        rx3_put64(ob, state_exists(rx3_a(i)));
        i = i + 1;
    }
    rx3_secend(ob);
    rx3_sec(ob, 3);
    i = 0;
    while i < RX3_NU fuel 8 {
        let t = 0;
        while t < 2 fuel 2 {
            np_bal_slot(bufaddr(rx3_k) + 32, rx3_a(i));
            rx3_put(ob, rx3_sload(bufaddr(rx3_tok) + 32 * t, bufaddr(rx3_k) + 32), 32);
            t = t + 1;
        }
        i = i + 1;
    }
    rx3_secend(ob);
    rx3_sec(ob, 4);
    i = 0;
    while i < RX3_NA fuel 8 {
        hd_map(bufaddr(rx3_k) + 32, rx3_a(i), 20, 1);
        rx3_put(ob, rx3_sload(rx3_a(4), bufaddr(rx3_k) + 32), 32);
        i = i + 1;
    }
    rx3_secend(ob);
    rx3_sec(ob, 5);
    hd_u64_32(bufaddr(rx3_k) + 32, HD_RING_PTR);
    rx3_put(ob, rx3_sload(rx3_a(5), bufaddr(rx3_k) + 32), 32);
    rx3_secend(ob);
    rx3_sec(ob, 6);
    i = 0;
    while i < RX3_RW fuel RX3_RW {
        let p = (rx3_rb + i) % XE_RN;
        rx3_put(ob, rx3_sload(rx3_a(5), rx3_ringkey(p)), 32);
        i = i + 1;
    }
    rx3_secend(ob);
    rx3_sec(ob, 7);
    i = 0;
    while i < nrep && i < RX3_REPN fuel RX3_REPN {
        rx3_put(ob, rx3_sload(rx3_a(5), rx3_seenkey(reps + 32 * i)), 32);
        i = i + 1;
    }
    rx3_secend(ob);
    return 0;
}

// The RPC's view of block d32 (node/rpc.tl's store: vt_rx_load), into ob.
@trusted("test driver: the RPC's kept receipts and senders read back") fn rx3_obs_rpc(ob: u64, d32: u64) -> u64 {
    let ok = vt_rx_load(d32);
    rx3_sec(ob, 8);
    if ok == 0 {
        rx3_put64(ob, 9223372036854775808);
        rx3_secend(ob);
        return 0;
    }
    let n = imp_kept_n;
    rx3_put64(ob, n);
    rx3_secend(ob);
    if n > 4096 {
        return 0;
    }
    rx3_sec(ob, 9);
    rx3_put(ob, imp_senders_m(), n * 32);
    rx3_secend(ob);
    rx3_sec(ob, 10);
    rx3_put(ob, imp_kept_m(), n * 32);
    rx3_secend(ob);
    rx3_sec(ob, 11);
    let u = imp_kept_used;
    if u > 65536 {
        u = 65536;
    }
    rx3_put64(ob, imp_kept_used);
    rx3_put(ob, imp_kept_logs_m(), u);
    rx3_secend(ob);
    return 0;
}

// ABS (the node state and the block's RPC view; the cache's map is
// rx3_cache's): its length at ob
@trusted("test driver: abs") fn rx3_abs(ob: u64, d32: u64, reps: u64, nrep: u64) -> u64 {
    rx3_obn = 0;
    rx3_obs_state(ob, reps, nrep);
    rx3_obs_rpc(ob, d32);
    return rx3_obn;
}


// Two observations compared section by section: each section's first
// difference reported (the check is the section's name); 0 when equal.
@trusted("test driver: compares two observations") fn rx3_cmp(e: u64, en: u64, r: u64, rn: u64, d: u64) -> u64 {
    let bad = 0;
    let oe = 0;
    let orr = 0;
    while oe + 16 <= en && orr + 16 <= rn fuel 64 {
        let id = load64(e + oe);
        let le = load64(e + oe + 8);
        let lr = load64(r + orr + 8);
        if load64(r + orr) != id {
            rx3_fail(21, d, 2, id, load64(r + orr), 0);
            return 1;
        }
        let isz = 1;
        if id < 16 && rx3_isz[id] != 0 {
            isz = rx3_isz[id];
        }
        let m = le;
        if lr < m {
            m = lr;
        }
        let j = 0;
        let diff = RX3_OB;
        while j < m fuel RX3_OB {
            if load8(e + oe + 16 + j) != load8(r + orr + 16 + j) {
                diff = j;
                break;
            }
            j = j + 1;
        }
        if diff < RX3_OB {
            let it = diff / isz;
            let n = isz;
            if (it + 1) * isz > m {
                n = 1;
                it = diff;
            }
            rx3_fail(id, d, it, e + oe + 16 + it * n, r + orr + 16 + it * n, n);
            bad = 1;
        } else if le != lr {
            rx3_fail(id, d, m / isz, le, lr, 0);
            bad = 1;
        }
        oe = oe + 16 + le;
        orr = orr + 16 + lr;
    }
    if oe != en || orr != rn {
        rx3_fail(21, d, 3, en, rn, 0);
        bad = 1;
    }
    return bad;
}

// 1 when a cached expiry ex agrees with the node's seen value nv (I2):
// equal, or the node's is 0 and ex is at most the tip's time
@trusted("test driver: I2") fn rx3_i2(ex: u64, nv: u64) -> u64 {
    if ex == nv {
        return 1;
    }
    if nv == 0 && ex <= rx3_ts / 1000 {
        return 1;
    }
    return 0;
}

// seen cell c (1-based) of hash h: it names a held slot holding h, and its
// expiry agrees with the node's (I2); item it for the failure line
@trusted("test driver: one seen cell against the node") fn rx3_cell(mm: u64, c: u64, h: u64, d: u64, it: u64) -> u64 {
    let pos = wsub(load64(mm + XE_SEEN + 8 * (c - 1)) & XE_PMASK, 1);
    if pos >= XE_RN {
        rx3_fail(17, d, it, pos, 0, 0);
        return 0;
    }
    if load64(x3_rsl(pos)) != x3_ep || mem_eq(xe_ring(pos), h, 32) == 0 {
        rx3_fail(17, d, it, pos, 1, 0);
    }
    let ex = xe_seen_exp(mm, c - 1);
    let sv = rx3_sload(rx3_a(5), rx3_seenkey(h));
    let nv = bswap(load64(sv + 24));
    if hd_iszero(sv, 24) == 0 || rx3_i2(ex, nv) == 0 {
        rx3_fail(16, d, it, ex, nv, 0);
    }
    return 0;
}

// The kernel's arenas against the node state they cache (the engine's
// process after its step; the cache part of ABS): 1 when the cache says
// it reflects the tip, its every tagged cell checked (each disagreement a
// FAIL line); 0 when it does not say so (the next proposal drops it).
@trusted("test driver: the cache read back against the node state") fn rx3_cache(d: u64) -> u64 {
    if x3_valid == 0 || mem_eq(bufaddr(x3_tag), bufaddr(vt_tip), 32) == 0 {
        return 0;
    }
    rx3_add(RH_CCHK, 1);
    let ep = x3_ep;
    let mm = xe_mm();
    let n = xi_n;
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        let a = x3_ar(i);
        let r = xi_rec(i);
        let t = 0;
        while t < XE_NTOK fuel XE_NTOK {
            if load64(xi_trec(t) + XT_USED) == 1 && load64(a + X3_ABE + 8 * t) == ep && i != xi_fm && (load8(xe_flg(i)) & XF_WIDE) == 0 {
                np_bal_slot(bufaddr(rx3_k) + 32, r + 12);
                let v = rx3_sload(xi_trec(t) + 12, bufaddr(rx3_k) + 32);
                let c = xe_cell(t, i);
                if hd_iszero(v, 16) == 0 || bswap(load64(v + 24)) != load64(c) || bswap(load64(v + 16)) != load64(c + 8) {
                    let x = bufaddr(rx3_tmp) + 224;
                    store64(x, bswap(load64(c + 8)));
                    store64(x + 8, bswap(load64(c)));
                    rx3_fail(12, d, i * 8 + t, x, v + 16, 16);
                }
            }
            t = t + 1;
        }
        if load64(a + X3_AUE) == ep {
            hd_map(bufaddr(rx3_k) + 32, r + 12, 20, 1);
            let u = rx3_sload(rx3_a(4), bufaddr(rx3_k) + 32);
            let nz = 1 - hd_iszero(u, 32);
            if load64(a + X3_AUN) != nz {
                rx3_fail(13, d, i, load64(a + X3_AUN), nz, 0);
            }
        }
        i = i + 1;
    }
    // the held ring slots (I1) and the cells of the hashes they hold
    let hl = x3_hlm();
    let k = 0;
    while k < x3_hln && k < 65536 fuel 65536 {
        let p = xe_ld32(hl + 4 * k);
        if p < XE_RN && load64(x3_rsl(p)) == ep {
            let v2 = rx3_sload(rx3_a(5), rx3_ringkey(p));
            if mem_eq(v2, xe_ring(p), 32) == 0 {
                rx3_fail(14, d, p, xe_ring(p), v2, 32);
            }
            if hd_iszero(xe_ring(p), 32) == 0 {
                hd_copy(bufaddr(rx3_tmp) + 224, xe_ring(p), 32);
                let c2 = xe_seen_find(mm, bufaddr(rx3_tmp) + 224);
                if c2 != 0 && c2 <= XE_SCAP {
                    rx3_cell(mm, c2, bufaddr(rx3_tmp) + 224, d, p);
                }
            }
        }
        k = k + 1;
    }
    // the pointer
    hd_u64_32(bufaddr(rx3_k) + 32, HD_RING_PTR);
    let pv = rx3_sload(rx3_a(5), bufaddr(rx3_k) + 32);
    let np = bswap(load64(pv + 24));
    let kp = load64(xe_misc() + XM_PTR);
    if np != kp {
        rx3_fail(15, d, 0, kp, np, 0);
    }
    // every replay hash the run signed: a cell, when it has one, agrees
    let j = 0;
    while j < rx3_nrep && j < RX3_REPN fuel RX3_REPN {
        let h = bufaddr(rx3_reps) + 32 * j;
        let c3 = xe_seen_find(mm, h);
        if c3 != 0 && c3 <= XE_SCAP {
            rx3_cell(mm, c3, h, d, 1000000 + j);
        }
        j = j + 1;
    }
    return 1;
}

// canary 1: the first cached balance cell one higher after the step (a
// cache the engine left wrong)
@trusted("test driver: canary 1") fn rx3_canary_cell() -> u64 {
    if x3_valid == 0 {
        return 0;
    }
    let i = 0;
    while i < xi_n && i < 4096 fuel 4096 {
        let a = x3_ar(i);
        let t = 0;
        while t < XE_NTOK fuel XE_NTOK {
            if i != xi_fm && load64(a + X3_ABE + 8 * t) == x3_ep {
                let c = xe_cell(t, i);
                store64(c, wadd(load64(c), 1));
                return 1;
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- the step ---------------------------------------------------------------------------

// The engine's step of letter l at depth d, in this process (which then
// holds the post-state): the letter's transactions into the mempool, the
// decoy (when the letter has one), the block through xe's pipeline,
// finalized; slot d filled for the reference; the cache's map checked. 1
// when the block was proposed.
@trusted("test driver: the engine's block step") fn rx3_engine(l: u64, d: u64) -> u64 {
    let s = rx3_slot(d);
    store64(s + RS_OK, 0);
    store64(s + RS_DOK, 0);
    let ts = wadd(rx3_ts, RX3_BMS);
    let num = wadd(rx3_num, 1);
    hd_copy(s + RS_TIP, bufaddr(vt_tip), 32);
    let c = l;
    let dec = 0;
    if l >= rx3_ncont {
        dec = 1;
        c = l - rx3_ncont;
    }
    let len = rx3_clen(c);
    let i = 0;
    rx3_gk = 0;
    while i < len fuel 8 {
        rx3_tx(rx3_kinds[rx3_cdig(c, i)], ts);
        i = i + 1;
    }
    let hot0 = x3_n_hot;
    let gen0 = x3_n_gen;
    let rev0 = x3_n_rev;
    let drop0 = x3_n_drop;
    let inv0 = x3_n_inv;
    let ring0 = x3_n_ring;
    let st0 = xpp_n_struck;
    let cut0 = x3_n_cut;
    let bh = bufaddr(rx3_tmp) + 128;
    let out = bufaddr(rx3_tmp) + 160;
    let dg = bufaddr(rx3_tmp) + 192;
    if dec == 1 {
        hd_copy(bh, bufaddr(vt_tip), 32);
        if xg_propose(bh, wadd(num, 100000), ts, dg) == 1 {
            store64(s + RS_DOK, 1);
            hd_copy(s + RS_DDIG, dg, 32);
            let dn = xpp_len;
            if dn > RS_BMAX {
                px_exit(78);
            }
            hd_copy(s + RS_DBLK, xpp_buf, dn);
            store64(s + RS_DLEN, dn);
            rx3_obn = 0;
            rx3_obs_rpc(s + RS_DOBS, dg);
            store64(s + RS_DOLEN, rx3_obn);
            rx3_add(RH_DEC, 1);
        } else {
            rx3_fail(23, d, 0, vt_propose_code, 0, 0);
        }
    }
    hd_copy(bh, bufaddr(vt_tip), 32);
    let pr = xg_propose(bh, num, ts, out);
    if pr != 1 {
        rx3_fail(18, d, 0, vt_propose_code, 0, 0);
        return 0;
    }
    let bn = xpp_len;
    if bn > RS_BMAX {
        px_exit(78);
    }
    hd_copy(s + RS_BLK, xpp_buf, bn);
    store64(s + RS_BLEN, bn);
    hd_copy(s + RS_DIG, out, 32);
    store64(s + RS_NUM, num);
    store64(s + RS_TS, ts);
    vt_node_finalized(out, 0, num, 0, 0);
    if mem_eq(bufaddr(vt_tip), out, 32) == 0 {
        rx3_fail(22, d, 0, 0, 0, 0);
        return 0;
    }
    rx3_ts = ts;
    rx3_num = num;
    if rx3_canary == 1 {
        rx3_canary_cell();
    }
    store64(s + RS_NREP, rx3_nrep);
    hd_copy(s + RS_REPS, bufaddr(rx3_reps), 32 * RX3_REPN);
    let on = rx3_abs(s + RS_OBS, out, bufaddr(rx3_reps), rx3_nrep);
    if rx3_canary == 2 {
        store8(s + RS_OBS + 16, load8(s + RS_OBS + 16) ^ 1);
    }
    store64(s + RS_OLEN, on);
    store64(s + RS_OK, 1);
    rx3_cache(d);
    rx3_add(RH_STEP, 1);
    rx3_add(RH_HOT, wsub(x3_n_hot, hot0));
    rx3_add(RH_GEN, wsub(x3_n_gen, gen0));
    rx3_add(RH_REV, wsub(x3_n_rev, rev0));
    rx3_add(RH_DROP, wsub(x3_n_drop, drop0));
    rx3_add(RH_INV, wsub(x3_n_inv, inv0));
    rx3_add(RH_RING, wsub(x3_n_ring, ring0));
    rx3_add(RH_STRUCK, wsub(xpp_n_struck, st0));
    rx3_add(RH_CUT, wsub(x3_n_cut, cut0));
    return 1;
}

// The reference's step (REF) of slot d, in a process forked before the
// engine's step (the same pre-state): the node's generic import of the
// engine's block (and of its decoy first, as a peer's), finalized, then
// ABS compared with the engine's. 0 when equal.
@trusted("test driver: the reference's block step") fn rx3_ref(d: u64) -> u64 {
    let s = rx3_slot(d);
    xe_mode = 0;                     // the generic path: no hot segment, no X-M1
    let bad = 0;
    let tip = bufaddr(rx3_tmp) + 128;
    hd_copy(tip, s + RS_TIP, 32);
    if load64(s + RS_DOK) == 1 {
        let dg = bufaddr(rx3_tmp) + 192;
        hd_copy(dg, s + RS_DDIG, 32);
        vt_node_block(dg, s + RS_DBLK, load64(s + RS_DLEN));
        let v = vt_node_verify(tip, dg);
        if v != 1 {
            rx3_fail(20, d, 0, v, vt_last_code, 0);
            bad = 1;
        } else {
            rx3_obn = 0;
            rx3_obs_rpc(rx3_dob, dg);
            if rx3_cmp(s + RS_DOBS, load64(s + RS_DOLEN), rx3_dob, rx3_obn, d) != 0 {
                bad = 1;
            }
        }
    }
    let dd = bufaddr(rx3_tmp) + 160;
    hd_copy(dd, s + RS_DIG, 32);
    vt_node_block(dd, s + RS_BLK, load64(s + RS_BLEN));
    let v2 = vt_node_verify(tip, dd);
    if v2 != 1 {
        rx3_fail(19, d, 0, v2, vt_last_code, 0);
        return 1;
    }
    vt_node_finalized(dd, 0, load64(s + RS_NUM), 0, 0);
    if mem_eq(bufaddr(vt_tip), dd, 32) == 0 {
        rx3_fail(22, d, 1, 0, 0, 0);
        return 1;
    }
    rx3_ts = load64(s + RS_TS);
    let rn = rx3_abs(rx3_ob, dd, s + RS_REPS, load64(s + RS_NREP));
    if rx3_cmp(s + RS_OBS, load64(s + RS_OLEN), rx3_ob, rn, d) != 0 {
        bad = 1;
    }
    return bad;
}

// One checked step at depth d: a reference process forked from this
// pre-state waits for the engine's block (slot d's ticket), the engine's
// step runs here, then the reference compares. 1 when the engine proposed
// (this process then holds the post-state).
@trusted("test driver: one checked block step") fn rx3_step(l: u64, d: u64) -> u64 {
    rx3_seq[d] = l;
    let s = rx3_slot(d);
    rx3_add(RH_TICK, 1);
    let tk = rx3_hd(RH_TICK);
    store64(s + RS_FLAG, 0);
    let me = rx3_pid();
    flush();
    let pid = rx3_fork();
    if pid == 0 {
        // the reference: waits for the engine's block
        let it = 0;
        while load64(s + RS_FLAG) != tk && it < 3000000 fuel 3000000 {
            if rx3_ppid() != me {
                px_exit(0);
            }
            rx3_nap();
            it = it + 1;
        }
        if load64(s + RS_FLAG) != tk {
            rx3_fail(21, d, 5, 0, 0, 0);
        } else if load64(s + RS_OK) == 1 {
            rx3_ref(d);
        }
        flush();
        px_exit(0);
    }
    let ok = rx3_engine(l, d);
    flush();
    store64(s + RS_FLAG, tk);
    let code = rx3_wait(pid);
    if code != 0 {
        rx3_fail(21, d, 1, code, 0, 0);
    }
    return ok;
}

// ---- the modes --------------------------------------------------------------------------

// wait4(-1): the child's pid (its exit code, 128 + its signal, in
// rx3_wcode), 0 when none is left
@trusted("raw syscall: wait4(-1, rx3_st, 0, 0), retried on EINTR") fn rx3_wait_any() -> u64 {
    let it = 0;
    let r = 0;
    while it < 1000000 fuel 1000000 {
        r = syscall6(61, wsub(0, 1), bufaddr(rx3_st), 0, 0, 0, 0);
        if r != wsub(0, 4) {
            break;
        }
        it = it + 1;
    }
    if r > 4294967296 {
        return 0;
    }
    let st = load64(bufaddr(rx3_st)) & 65535;
    rx3_wcode = 128 + (st & 127);
    if (st & 127) == 0 {
        rx3_wcode = (st >> 8) & 255;
    }
    return r;
}

// The root: a free worker, RX3_J when none is
@trusted("test driver: a free worker") fn rx3_free() -> u64 {
    let j = 0;
    while j < RX3_J fuel RX3_J {
        if rx3_wp[j] == 0 {
            return j;
        }
        j = j + 1;
    }
    return RX3_J;
}

// The root: waits for one worker's tree, frees its worker.
@trusted("test driver: a worker's tree ended") fn rx3_reap() -> u64 {
    let pid = rx3_wait_any();
    let w = 0;
    while w < RX3_J fuel RX3_J {
        if pid != 0 && rx3_wp[w] == pid {
            rx3_wp[w] = 0;
            if rx3_wcode != 0 {
                rx3_w = w;
                rx3_fail(21, 0, 4, rx3_wcode, 0, 0);
                rx3_w = 0;
            }
        }
        w = w + 1;
    }
    return pid;
}

// exhaustive: every sequence of rx3_D letters, each step in a process of
// its own forked from its prefix's (no recursion: a process at depth d
// runs its letters' children one after another; a child that stepped goes
// on at depth d + 1 in the same loop, then exits). The first letters'
// trees run on RX3_J workers at once (each its own header and slots);
// within a tree one process steps at a time.
@trusted("test driver: the exhaustive tree") fn rx3_dfs() -> u64 {
    let d = 0;
    let l = 0;
    while d < 64 fuel 100000000 {
        if d >= rx3_D {
            rx3_add(RH_SEQ, 1);
            flush();
            px_exit(0);
        }
        if l >= rx3_nl || rx3_hd(RH_PRINTED) >= 12 {
            if d == 0 {
                while rx3_reap() != 0 fuel 64 {
                }
                return 0;
            }
            flush();
            px_exit(0);
        }
        if d == 0 {
            // a free worker for letter l's tree
            let w = rx3_free();
            if w == RX3_J {
                rx3_reap();
                w = rx3_free();
            }
            if w == RX3_J {
                px_exit(79);
            }
            rx3_w = w;
        }
        flush();
        let pid = rx3_fork();
        if pid == 0 {
            if rx3_step(l, d) == 1 {
                d = d + 1;
                l = 0;
            } else {
                rx3_add(RH_SEQ, 1);
                flush();
                px_exit(0);
            }
        } else if d == 0 {
            rx3_wp[rx3_w] = pid;
            rx3_w = 0;
            l = l + 1;
        } else {
            let code = rx3_wait(pid);
            if code != 0 {
                rx3_seq[d] = l;
                rx3_fail(21, d, 0, code, 0, 0);
            }
            l = l + 1;
        }
    }
    return 0;
}

// the content holding every kind of KINDS once, in order
@trusted("test driver: the family's letter") fn rx3_all() -> u64 {
    let v = 0;
    let i = 0;
    while i < rx3_nk && i < 8 fuel 8 {
        v = v * rx3_nk + i;
        i = i + 1;
    }
    return rx3_count(rx3_nk - 1) + v;
}

// a run of n letters (the family and random modes): each step checked, the
// engine going on in this process
@trusted("test driver: a run") fn rx3_run(n: u64, fam: u64) -> u64 {
    let k = 0;
    while k < n fuel 100000 {
        let l = 0;
        if fam == 1 {
            l = rx3_all();           // every kind of KINDS, in order
        } else if rx3_ncont1 > 0 && rx3_rand() % 4 == 0 {
            l = rx3_ncont + rx3_rand() % rx3_ncont1;
        } else {
            l = rx3_rand() % rx3_ncont;
        }
        if rx3_step(l, k % RX3_MAXD) == 0 {
            return 0;
        }
        if rx3_hd(RH_FAIL) > 0 {
            return 0;
        }
        k = k + 1;
    }
    rx3_add(RH_SEQ, 1);
    return 0;
}

// ---- set-up -----------------------------------------------------------------------------

@trusted("test driver: the accounts' keys and addresses") fn rx3_accounts() -> u64 {
    let k = 0;
    while k < RX3_NA fuel 4 {
        let key = bufaddr(rx3_key) + 32 * k;
        hd_zero(key, 32);
        store8(key, 0x7c);
        store8(key + 31, 0x31 + k);
        hd_zero(bufaddr(rx3_h), 32);
        store8(bufaddr(rx3_h), 0x11);
        if sign_hash(bufaddr(rx3_h), key, bufaddr(rx3_sig)) != 0 {
            px_exit(76);
        }
        let j = 0;
        while j < 32 fuel 32 {
            ec_in[j] = rx3_h[j];
            j = j + 1;
        }
        j = 0;
        while j < 64 fuel 64 {
            ec_in[32 + j] = rx3_sig[j];
            j = j + 1;
        }
        if ecrecover_address(rx3_sig[64]) != 1 {
            px_exit(76);
        }
        hd_zero(rx3_a(k), 32);
        hd_copy(rx3_a(k), bufaddr(ec_addr), 20);
        k = k + 1;
    }
    // the fee manager 0xfeec00.., the nonce manager 0x4e4f4e4345..
    hd_zero(rx3_a(4), 32);
    store8(rx3_a(4), 0xfe);
    store8(rx3_a(4) + 1, 0xec);
    hd_zero(rx3_a(5), 32);
    store8(rx3_a(5), 0x4e);
    store8(rx3_a(5) + 1, 0x4f);
    store8(rx3_a(5) + 2, 0x4e);
    store8(rx3_a(5) + 3, 0x43);
    store8(rx3_a(5) + 4, 0x45);
    hd_zero(bufaddr(rx3_tok), 64);
    rx3_tok[0] = 0x20;
    rx3_tok[1] = 0xc0;
    rx3_tok[32] = 0x20;
    rx3_tok[33] = 0xc0;
    rx3_tok[51] = 1;
    return 0;
}

// The builder's start (drivers/node_build.tl's main) over the genesis
// lines on stdin, the senders funded (nb_fund: nonce 1, 2^100 of both
// tokens), the ring laid out (nb_ring_fill, TL_NB_RING), block 0 anchored,
// the RPC's receipts kept.
@trusted("test driver: the builder's set-up") fn rx3_setup() -> u64 {
    tempo_schemas();
    raw = nd_alloc(RAW_CAP);
    let pa = nd_alloc(64);
    let pb = nd_alloc(64);
    let pc = nd_alloc(1048576);
    nb_one[31] = 1;
    nb_big[19] = 16;
    nb_tok0[0] = 0x20;
    nb_tok0[1] = 0xc0;
    nb_tok1[0] = 0x20;
    nb_tok1[1] = 0xc0;
    nb_tok1[19] = 1;
    nb_hold = NB_TXN;
    nb_txb = nd_alloc(NB_TXB);
    if_txquiet = 1;
    pr_init();
    nb_blk = pr_buf;
    mp_enable();
    let chain = 1337;
    let inited = 0;
    let it = 0;
    while it < 100000 fuel 100000 {
        it = it + 1;
        nb_fill();
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'V' {
            if imp_v_line() != 0 {
                px_exit(41);
            }
        } else if tag == 'C' {
            chain = get_dec();
        } else if tag == 'E' {
            if inited == 0 {
                if imp_cfg_any == 0 {
                    imp_init(imp_sched_builtin(chain));   // no V lines: the chain id's built-in schedule (1337 when no C line)
                } else {
                    imp_init(imp_sched_spec(chain));
                }
                vt_init();
                inited = 1;
            }
            prestate_reset();
            nb_gen_line();
        } else if tag == 'A' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            let pnonce = get_dec();
            let cl = get_hex(pc, 1048576);
            if cl > 1048576 {
                px_exit(41);
            }
            prestate_account(pa, pb, pnonce, pc, cl);
        } else if tag == 'S' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            get_hex(pc, 1048576);
            prestate_slot(pa, pb, pc);
        } else {
            skip_line();
        }
    }
    if inited == 0 {
        px_exit(60);
    }
    rx3_accounts();
    let k = 0;
    while k < 3 fuel 4 {
        nb_fund(rx3_a(k));
        k = k + 1;
    }
    // d: nonce 1 and 1,000 units of pathUSD, below any fee it can offer
    // (100,000 gas at 40 gwei: 4,000 units)
    hd_zero(pa, 64);
    prestate_account(rx3_a(3), pa, 1, pa, 0);
    xe_seed(rx3_a(3));
    np_bal_slot(pb, rx3_a(3));
    hd_u64_32(pa, 1000);
    prestate_slot(bufaddr(nb_tok0), pb, pa);
    nb_ring_fill();
    prestate_reset();
    let n0 = nb_gen_synth();
    if n0 > NB_G0 {
        px_exit(60);
    }
    if vt_anchor(bufaddr(nb_g0), n0) != 0 {
        px_exit(60);
    }
    xe_init();
    imp_keep = 1;

    imp_kept_m();
    imp_kept_logs_m();
    pr_lead_first(wadd(wmul(nb_e_ts, 1000), RX3_BMS));
    rx3_ts = wmul(nb_e_ts, 1000);
    rx3_num = 0;
    // the ring window: from 4 slots before the node's pointer
    hd_u64_32(bufaddr(rx3_k) + 32, HD_RING_PTR);
    let pv = rx3_sload(rx3_a(5), bufaddr(rx3_k) + 32);
    let p0 = bswap(load64(pv + 24));
    rx3_rb = (wadd(p0, XE_RN) - 4) % XE_RN;
    return 0;
}

// the workers' headers summed into worker 0's room past them (8192 - 256)
@trusted("test driver: the workers' counters summed") fn rx3_sum() -> u64 {
    let h = rx3_shmp + 4096;
    let o = 0;
    while o < 256 fuel 32 {
        let v = 0;
        let w = 0;
        while w < RX3_J fuel RX3_J {
            v = wadd(v, load64(rx3_shmp + 256 * w + o));
            w = w + 1;
        }
        store64(h + o, v);
        o = o + 8;
    }
    return h;
}

@trusted("test driver: the summary line") fn rx3_summary() -> u64 {
    let h = rx3_sum();
    let f = load64(h + RH_FAIL);
    put('r'); put('e'); put('f'); put('c'); put('k'); put('_'); put('x'); put('3');
    if f == 0 {
        put(' '); put('o'); put('k');
    } else {
        put(':'); put(' '); put('F'); put('A'); put('I'); put('L'); put('E'); put('D');
    }
    rx3_kv('s', 'q', load64(h + RH_SEQ));
    rx3_kv('s', 't', load64(h + RH_STEP));
    rx3_kv('h', 'o', load64(h + RH_HOT));
    rx3_kv('g', 'e', load64(h + RH_GEN));
    rx3_kv('u', 'n', load64(h + RH_REV));
    rx3_kv('d', 'r', load64(h + RH_DROP));
    rx3_kv('d', 'c', load64(h + RH_DEC));
    rx3_kv('i', 'n', load64(h + RH_INV));
    rx3_kv('r', 'g', load64(h + RH_RING));
    rx3_kv('s', 'k', load64(h + RH_STRUCK));
    rx3_kv('c', 'c', load64(h + RH_CCHK));
    rx3_kv('c', 't', load64(h + RH_CUT));
    rx3_kv('f', 0, f);
    rx3_kv('p', '0', (rx3_rb + 4) % XE_RN);
    rx3_kv('m', 's', wsub(rx3_ms(), rx3_t0));
    put('\n');
    flush();
    return f;
}

@trusted("test driver: main") fn main() -> u64 {
    rx3_t0 = rx3_ms();
    rx3_isz_init();
    rx3_shmp = rx3_mshm(RX3_SHM);
    rx3_ob = nd_alloc(RX3_OB);
    rx3_dob = nd_alloc(RX3_OB);
    rx3_mode = rx3_arg0(1);
    // a canary: "c K" after the arguments
    let i = 2;
    while i + 1 < argc() && i < 16 fuel 16 {
        if rx3_arg0(i) == 'c' && rx3_arg(i + 1, 0) != 0 {
            rx3_canary = rx3_arg(i + 1, 0);
        }
        i = i + 1;
    }
    let ka = 4;
    if rx3_mode == 'x' {
        rx3_D = rx3_arg(2, 2);
        rx3_N = rx3_arg(3, 1);
        if rx3_arg0(5) == 'd' {
            rx3_dec = 1;
        }
    } else if rx3_mode == 'b' {
        rx3_D = rx3_arg(2, 10);
        ka = 3;
    } else if rx3_mode == 'r' {
        rx3_rng = rx3_arg(2, 1);
        rx3_D = rx3_arg(4, 10);
        ka = 5;
        rx3_N = 3;
        rx3_dec = 1;
    } else {
        put('u'); put('s'); put('a'); put('g'); put('e'); put('\n');
        flush();
        px_exit(2);
    }
    if rx3_set_kinds(ka) == 0 {
        px_exit(2);
    }
    if rx3_nk > 8 {
        px_exit(2);
    }
    if rx3_mode == 'b' {
        rx3_N = rx3_nk;
    }
    rx3_ncont = rx3_count(rx3_N);
    rx3_ncont1 = 0;
    if rx3_dec == 1 {
        rx3_ncont1 = rx3_count(1);
    }
    rx3_nl = rx3_ncont + rx3_ncont1;
    if rx3_D > RX3_MAXD && rx3_mode == 'x' {
        px_exit(2);
    }
    rx3_setup();
    if rx3_mode == 'x' {
        rx3_dfs();
    } else if rx3_mode == 'b' {
        rx3_run(rx3_D, 1);
    } else {
        let runs = rx3_arg(3, 1);
        let r = 0;
        let seed = rx3_rng;
        while r < runs fuel 1000000 {
            rx3_rng = wadd(wmul(seed, 1000003), wmul(r, 2654435761));
            flush();
            let pid = rx3_fork();
            if pid == 0 {
                rx3_run(rx3_D, 0);
                flush();
                px_exit(0);
            }
            rx3_wait(pid);
            if rx3_hd(RH_FAIL) > 0 {
                break;
            }
            r = r + 1;
        }
    }
    if rx3_summary() != 0 {
        px_exit(1);
    }
    return 0;
}
